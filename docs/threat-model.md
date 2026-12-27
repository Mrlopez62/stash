# Threat model

This document covers what stash protects against, how it does it, and what it doesn't protect against. It describes **v0.20**: an encrypted vault file (format 3), the CLI, Touch ID unlock, sessions scoped to your shell, `stash run` / `stash inject`, the MCP server for AI agents, the SSH agent, the Mac app, and browser autofill.

## What we protect

The names and values of the secrets in your vault, with the most protection for cards, bank accounts, and SSH keys.

## Vault format (version 3)

The vault is a single SQLite file, `~/.stash/vault.db` by default.

| Piece | How it's protected |
|---|---|
| Master password | Never stored. It goes through **Argon2id** (256 MiB, 3 passes, 4 lanes) with a random 16-byte salt to produce a key-encryption key (KEK). The settings are checked against fixed bounds *before* Argon2 runs, so an edited file can't make an unlock exhaust memory. Vaults with weaker settings are re-wrapped with these on their next master-password unlock. |
| Two vault keys | 32 random bytes each, from the operating system's random number generator, each wrapped with the KEK using **XChaCha20-Poly1305**, bound to which key it is, the format version, the KDF settings, and the salt. The **main key** reads every item's name and non-secret parts; sessions and Touch ID unlocks hold it. The **sensitive key** alone reads the secret values of cards, bank accounts, and SSH keys. |
| Subkeys | Derived from the main key with HMAC-SHA256 and distinct labels: one encrypts items, one makes row ids, one authenticates the vault, one checks that a key belongs to this vault. |
| Item names | Never stored in plaintext. Each row's id is `HMAC-SHA256(index key, name)`. The name is also encrypted along with the contents. |
| Item contents | Encrypted with XChaCha20-Poly1305, a fresh random 24-byte nonce each time, bound to the row id, so an encrypted item can't be moved to a different row. |
| Cards, bank accounts, SSH keys | Stored twice: a **redacted copy** under the item key, so lists and the app can show them, and the **full item** under the sensitive key. The redacted copy keeps values only from a fixed list of non-secret fields (cardholder, expiry, billing ZIP, and a card's color when it's one of the fixed color names; bank, holder, account type, routing number, SWIFT; SSH public key and fingerprint); matched however the label is written (case, spaces, dashes, and underscores aside) and only in its own kind of item; every other value is blanked, whatever kind a client labels it, and the secret fields are always stored as concealed. A redacted copy must be a card, bank account, or SSH key and match its sealed item's kind (stash refuses one relabeled as another kind), and the app won't change such an item into another kind. A session, or any program that gets the main key, can't decrypt a card number, CVV, PIN, account number, or private key. |
| Summaries | A redacted copy also holds what lists and card faces show that its public fields don't: a card's brand, and the last four digits of each card number, account number, and IBAN. Never more than the last four. Copies saved by older versions hold the same thing as one line of text instead ("Visa •••• 4242 · 08/27"), which also still accompanies new copies for older apps. |
| The whole vault | **A vault-wide MAC** over every row (its id and the hashes of both encrypted parts) and a write counter. It's checked on every open (in one read transaction), and again at the start of every write, under the write lock, before the change and the new MAC are written in the same transaction. Removing, adding, swapping, or rolling back individual items makes stash refuse the vault, and a later write can't sign over the tampering. The MAC covers rows, not the file's structure, so stash separately refuses a vault whose tables aren't exactly the ones it creates (on every open, and again under the write lock), and turns off triggers, views, and foreign key actions on every connection. Otherwise something planted there, like a trigger, could change other items during a write and have the result signed. Every write also checks that this process's keys still match the file, so a process that unlocked before `stash passwd` or `rekey` gets "unlock again" instead of corrupting the vault. |
| Deleted items | SQLite's `secure_delete` overwrites freed pages in the vault file with zeros. Copies elsewhere aren't covered: SQLite's rollback journal, APFS snapshots, and backups can hold earlier versions of the file. They stay encrypted, under the keys and password of the moment they were made. |
| File permissions | The vault file is created with mode `0600`, and new parent directories with `0700`. |

**Upgrading from versions 1 and 2.** They open, read-only, with the master password, Touch ID, or a session. A master-password unlock (or `stash upgrade`) upgrades them: stash copies the old file to `vault.db.v2-backup` (mode `0600`), then in one transaction generates new keys, re-encrypts every item (splitting the sensitive kinds), writes the MAC, and strengthens the KDF settings. Touch ID is re-enrolled with the new keys and sessions holding the old key end.

**Replacing keys.** `stash passwd` (change the master password) and `stash rekey` both generate new main and sensitive keys and re-encrypt every item, so an old copy of the vault and an old (perhaps leaked) password open nothing current. Old copies remain readable with the password they were made with. During the change, stash keeps a safety copy (`vault.db.rekey-backup`, old keys) under the write lock and deletes it as soon as the new vault opens, decrypts, and holds the same items; it stays only if that final check fails, and the error names it.

**Concurrency.** Upgrades, key replacement, and the automatic KDF strengthening each run under SQLite's write lock with the same checks as any write, so two stash processes can't both upgrade a vault, and a process that unlocked earlier can't put old keys back.

## Threats and how stash handles them

| Threat | Protected? | How |
|---|---|---|
| Someone copies your vault file (stolen laptop backup, synced folder, etc.) | ✅ | Without the master password they only have ciphertext. Argon2id at 256 MiB per guess makes guessing slow and expensive. |
| Someone without your keys edits the vault file: changes, swaps, removes, adds, or rolls back items, plants a trigger to do so later, or tampers with the KDF settings | ✅ detected | Per-item authenticated encryption, the vault-wide MAC, and a check of the file's structure, on open and before every write: stash refuses the vault. It **can't** stop someone deleting the whole file, or replacing it with an entire older copy of itself (which is self-consistent), so keep backups and protect them. |
| A program that has the main key editing the vault | Partial | The MAC key comes from the main key, so such a program can delete or roll back items (including a card's sealed part) and re-sign. It still can't *read* sensitive values, and stash refuses a card or SSH key that isn't split. |
| A program that gets the main key (from a session, or a running stash process) reading your cards or SSH keys | ✅ | Those values are sealed under the sensitive key, which no session holds. Every use needs a fresh Touch ID or the master password, and long-lived processes forget the key right after each use. |
| An old backup plus an old password | ✅ after `stash passwd` | Changing the password replaces the keys, so the old pair decrypts only that old copy. |
| Someone learns what services you use from the secret names | Partial | Names are encrypted, and so is each audit log entry (see "The audit log" below). The number of items and their encrypted sizes are visible (sizes can hint at an item's kind), as are the number and times of audit entries. |
| Other user accounts on the same Mac | ✅ | File permissions keep them out. |
| Secrets left lying around in memory | Partial | Keys, passwords, and values are wiped when they're no longer needed (`zeroize`), including card numbers during validation. But temporary copies made by the OS, the terminal, JSON parsing, growing buffers, or the library Password Check uses to judge how guessable a password is (`zxcvbn`) can't all be guaranteed wiped. |
| Weak master password | Partial | stash requires at least 8 characters and Argon2id slows guessing down. A short password can still be cracked offline. Use a long passphrase. |
| A future quantum computer reading a copy taken today ("harvest now, decrypt later") | ✅ / Partial | See "Quantum computers" below. The vault itself is symmetric (256-bit keys, Argon2id), which stays secure. The audit log, Touch ID and Face ID data are hybrid post-quantum (since v0.20, on macOS/iOS 26 or later for Touch ID and Face ID). |

## Programs running as you (including AI agents)

The most likely attacker on a developer's Mac isn't a stranger: it's a program running *as you*. That includes an AI coding agent with a shell, possibly steered by prompt injection, or a malicious package script. stash can't stop such a program from running commands, but it makes sure the vault key never reaches it without a prompt that tells the truth about who's asking.

- **No key for impostors.** The command that unlocks starts the session agent itself and passes it the main key over a private channel. The key never goes to a listener found by its path, whatever program that listener appears to be (`an_impostor_agent_never_gets_the_vault_key`, `a_listener_disguised_as_stash_never_gets_the_vault_key`).
- **The Touch ID helper can't be swapped.** Release builds use only the `stash-touchid.app` bundle installed next to `stash` (or a bare `stash-touchid` from before v0.16), never `$PATH` or `$STASH_TOUCHID_HELPER` (honored only in debug builds, for tests). The helper itself checks that it was started by the `stash` next to it (next to its bundle). That stops ordinary misuse, but macOS doesn't fully separate programs running as you, so it isn't proof against one that takes `stash`'s place. Such a program could show a convincing prompt, and one approved fingerprint would give it both keys. Decline any prompt you didn't expect.
- **Prompts are recognizably stash's.** macOS shows the icon and name of the program asking for a fingerprint. The helper is a small app bundle named "stash" with the stash icon, so every prompt (from the CLI, the app, the SSH agent, the browser, or an AI agent's request) shows the stash logo and reads "stash is trying to…", followed by what's being asked and who's asking.
- **Backends check who started them.** `stash app-server`, which can read the whole vault once unlocked, refuses to run unless it was started by the stash app it ships inside. Like the helper's check, this stops ordinary misuse, not every program running as you. The Mac app runs only the backend sealed in its own bundle.
- **Prompts name the real requester.** Requester names come from the kernel, not from what a program says about itself. `stash mcp` prompts show both the client's self-chosen name and the process chain that started the server, plus risky options in effect (`--allow-reveal on`). Invisible Unicode formatting characters (bidirectional overrides, zero-width characters) are stripped from everything shown in a prompt, so a command can't be disguised.
- **`stash mcp --no-approval` needs `STASH_PASSWORD`.** Otherwise an agent that edits its own MCP configuration could turn off approvals.
- **No debuggers or core dumps.** Every `stash` process denies debugger attach (`PT_DENY_ATTACH` on macOS, `PR_SET_DUMPABLE=0` on Linux) and disables core dumps, so another program running as you can't read keys from its memory.

What stays possible for a program running as you, and how to limit it:

| Risk | Why | What to do |
|---|---|---|
| Reading the environment of a running `stash run` (or MCP `run_with_secrets`) command | macOS and Linux let any process of the same user read another's environment (`ps eww`). Secrets passed as environment variables are visible while that command runs. | MCP prompts say how long a command may run; approve short commands. Run AI agents in a sandbox that can't inspect other processes. |
| Reading the clipboard | Any app can read the clipboard while a copied secret is on it (30 seconds by default, at most a minute in the app). | Prefer `stash run` and `stash inject` while an AI agent is active. |
| Typing into your unlocked terminal | With macOS Automation permission for your terminal, a program can run commands inside it (`osascript … do script`), reusing that shell's session. **Mitigated:** sessions pause while a known AI coding agent is running (by process name: `claude`, `codex`, `gemini`, `cursor-agent`, `aider`, and others, including when run by `node` or `python`), so every command asks for Touch ID, and the prompt says why. Turning that off (`stash agents --allow-sessions`) needs a fresh Touch ID or the master password and is stored as a vault-keyed tag, so a program can't turn it off for itself. An agent stash doesn't recognize, or one renamed on purpose, isn't caught. | Don't grant Automation access to terminals to agents; `stash lock` (or `STASH_SESSION_TIMEOUT=0`) while unknown agents run. |
| Replacing the `stash` binary or editing shell startup files | Files you can write, a program running as you can write. | Install `stash.app` in `/Applications` (admin-owned). Signed, notarized releases are planned. |
| Editing the audit log | It's a file you own, and anyone can add entries (that's how locked processes write). Entries can be deleted, and fake ones added. | Treat the log as a record, not proof. Entries stash can't decrypt are counted, not shown. |

## What stash does *not* protect against

- **Malware running as your user,** beyond what the section above covers. It can read your keystrokes or simply run `stash get` and hope you approve the prompt. Read every prompt; decline anything you didn't cause. No local password manager can fully defend against this.
- **`STASH_PASSWORD`.** If you set this environment variable, any process that can read your environment can read your master password. It's meant only for scripts and CI.
- **Secrets after you use them.** Once `stash get` prints a value, stash can't control what your shell, terminal scrollback, or the receiving program does with it. `stash run` and `stash inject` reduce this exposure.
- **Losing your master password.** There's no recovery. Without the password, the vault can't be opened.

## Touch ID unlock (macOS)

`stash touchid enable` asks for the master password once. Then the `stash-touchid` helper:

1. creates a P-256 key **inside the Secure Enclave**, with the access control `privateKeyUsage + biometryCurrentSet`, and, on macOS 26 or later, an **ML-KEM-768** Secure Enclave key with the same access control
2. encrypts the vault's two keys (main and sensitive) to them: an ephemeral ECDH key exchange plus an ML-KEM encapsulation, both secrets through HKDF-SHA256, then ChaCha20-Poly1305. Reading the keys needs *both* Secure Enclave keys, so breaking P-256 (with a quantum computer, say) isn't enough. Before macOS 26 it's P-256 alone (version 1 data), and version 1 data is rewrapped as version 2 after the next Touch ID unlock on a Mac that can. `stash touchid status` shows which you have.
3. saves the result as `<vault>.touchid` (mode `0600`). The file holds the encrypted keys and encrypted handles to the Secure Enclave keys, which are useless on any other Mac.

To unlock, the helper asks for a fingerprint and then has the Secure Enclave do the key exchange. The keys are passed back to `stash` over a pipe, never as a command-line argument. Before using them, `stash` checks each against the vault's check values, so a stale or swapped `.touchid` file is rejected. Every fingerprint recovers both keys, but only the main key ever goes to a session: whenever a card, bank account, or SSH key is used, it's from a fresh fingerprint. The helper refuses to attach debuggers.

| Threat | Protected? | How |
|---|---|---|
| Someone copies `vault.db` and `vault.db.touchid` to another machine | ✅ | The Secure Enclave key can't leave this Mac's chip, so the `.touchid` file is useless elsewhere. They're left with the master-password protection described above. |
| ...and keeps the copy until quantum computers can break P-256 | ✅ version 2, Partial version 1 | Version 2 data also needs the ML-KEM-768 key. Version 1 data doesn't store the Secure Enclave's public key, which an attacker would need, but stash doesn't rely on that. |
| Someone with your unlocked Mac but not your finger | ✅ | The Secure Enclave won't use the key without a fingerprint match. |
| Someone enrolls their own fingerprint on your Mac | ✅ | `biometryCurrentSet` makes the key unusable after any fingerprint change. Run `stash touchid enable` again (with the master password). |
| Malware running as your user calling the helper directly | Partial | The helper serves only the `stash` installed next to it (checked from the kernel's view of who started it). A program that gets around that check could show a convincing prompt, and one fingerprint would give it both keys, so decline prompts you didn't expect. |
| Malware running as your user running `stash` itself | Partial | `stash` shows a prompt naming the process chain behind the request, so read what the dialog says. |

## Unlocked sessions (the agent)

After an unlock, `stash` starts `stash agent` in the background. The agent keeps the vault's main key in memory so one fingerprint covers several commands, but only for the process that unlocked. Each session (a vault, and the shell that unlocked it) has its own agent.

- **The key is handed over privately.** The unlocking command starts the agent and passes the key over an unnamed socket pair that only the two of them hold. The agent's own socket has no request that stores a key.
- **Socket:** `~/.stash/agent.sock-<hash of the vault and shell>`, mode `0600`, inside the `0700` directory `~/.stash`. It only answers requests to read the session or to lock.
- **Same-user check:** the agent checks every connection's user id (`getpeereid` / `SO_PEERCRED`) and ignores other users.
- **Sessions are scoped to the unlocking process's parent,** usually your shell, by pid *and* start time, read from the kernel by the command that unlocked. A later request gets the key only if the kernel says the requester's parent is that same process (`LOCAL_PEERPID` / `SO_PEERCRED`). A recycled pid doesn't match, because its start time differs. Callers never state who they are.
- **Anyone else unlocks for themselves.** The prompt names the request and the process chain behind it, so an unexpected prompt is visible.
- **Timeout:** a session ends after 10 minutes without use (`STASH_SESSION_TIMEOUT`), or when its shell exits. `stash lock` ends every session immediately, including one left by an older version. An agent exits as soon as its session ends, or if its socket is removed or replaced, so none is ever out of reach of `stash lock`.
- **Memory only:** keys are never written to disk and are wiped from memory when dropped.
- **Only the main key.** Sessions never hold the sensitive key, so a program that reaches a session (see below) still can't read cards, bank accounts, or SSH private keys: those always prompt.
- **A program listening in an agent's place learns only the vault's path.** A key it answers with is checked against the vault. stash warns about it and carries on without a session, so it can't stop you unlocking either.

| Threat | Protected? | How |
|---|---|---|
| A program posing as the session agent | ✅ | Keys are never sent to a socket found by its path. |
| Other user accounts | ✅ | Socket permissions plus the user id check on every connection. |
| A command launched by `stash run` reading other secrets | ✅ | It isn't a child of your shell, so it gets no session. Any `stash` call it makes triggers a prompt naming it (e.g. `sh ← stash`). Covered by the `run_children_cannot_ride_the_session` test. |
| Scripts, other terminals, and AI agents' shells | ✅ | Each has a different parent, so each must unlock with its own prompt. If you approve one, the new session belongs to that process. |
| Orphaned or daemonized processes | ✅ | Their parent becomes `launchd`/`init`, which never owns a session. |
| A program you start *directly from the unlocked shell* during a session | ❌ | Its parent *is* your shell, so it can reach the agent, just as with `ssh-agent` or 1Password's CLI. This applies to programs you type yourself, like `node script.js`, not to what those programs spawn. Run untrusted programs through `stash run`, use `stash lock`, or set `STASH_SESSION_TIMEOUT=0`. |
| A forgotten unlocked session | Partial | It ends by itself after 10 idle minutes, and `stash lock` ends it at once. |
| Malware that can inject code into your shell (ptrace and similar) | ❌ | It can act as your shell. On macOS this needs privileges that ordinary processes don't have. |

## `stash run` and `stash inject`

`stash run` puts secret values into one child process's environment. `stash inject` writes them into one output file.

- **No secrets on the command line.** References are resolved inside stash, and values reach the child only through its environment. They never appear in arguments, which other users can see with `ps`.
- **The master password stays behind.** `STASH_PASSWORD` is always removed from the child's environment.
- **Keys are wiped before the command starts.** stash drops the vault, and its keys, before the child starts.
- **Output files are private.** `stash inject` creates its output with mode `0600` and writes nothing if any reference fails to resolve.

| Threat | Protected? | How |
|---|---|---|
| Secrets in shell history, dotfiles, or committed `.env` files | ✅ | Files hold only `stash://` references. |
| The child echoing a secret into logs or a terminal recording | Partial | Output masking replaces exact matches of each secret (4 bytes or longer) in stdout and stderr. Encoded or transformed copies (base64, URL-encoding, split lines) aren't caught. Masking also makes the child's output a pipe rather than a terminal, so some tools turn off colors. `--no-masking` restores the terminal. |
| Other processes reading the child's environment | Partial | Other users can't. Processes running as *you* can read it (for example, with `ps eww` on some systems). That's inherent to environment variables. |
| The child itself misusing the secrets it was given | ❌ | You're choosing to give that program those secrets. It can't reach *other* secrets without a prompt (see sessions above). Only `stash run` programs you trust. |
| Rendered `stash inject` files left on disk | Partial | They're `0600`, but they hold plaintext. Prefer `stash run` where possible, and keep rendered files out of git. |
| A cloned repository's `.env` file or template choosing your secrets | ✅ | The first time a file asks for secrets, and whenever the set of secrets (or the variables they go to) changes, stash asks for a fresh Touch ID or the master password, naming every secret (each once, so repeats can't hide one) and the file. If that's too long for the dialog, stash prints all of it in the terminal first, and the dialog gives the total and says it was cut. Unlocking through a dialog that was cut doesn't approve the file: a second prompt asks for that, so approving takes a deliberate second yes. In an unlocked session, a file that also asks for a card, bank account, or SSH key gets one prompt for both, and that starts by saying it uses one, so a long list can't push it out of sight. So if a dialog says it was cut and you can't see the terminal, cancel. Characters in a file's name that can't be seen, or that reorder text, are spelled out on every prompt, in Touch ID and in the terminal. A session isn't enough. Plain values can change freely. With several files, a secret one file asks for is shown even when a later file overrides it, since the approval covers each file whole. Covered by the `new_or_changed_env_files_and_templates_need_a_fresh_approval_even_in_a_session`, `a_file_cant_hide_a_secret_behind_others`, `a_file_name_cant_disguise_the_prompt`, `an_unlock_cut_short_never_approves_a_file`, `a_secret_a_later_file_overrides_is_still_shown_before_approval`, `a_new_file_or_a_batch_with_cards_asks_once_from_a_session`, and `a_long_prompt_for_both_still_says_it_uses_a_card` tests. |
| A program running as you approving a file for itself | ✅ | Approvals are kept in `vault.db.trusted` (one list per vault) as HMAC tags under a key derived from the vault's main key (`stash/v3/trust-key`), over the file's canonical path and its references. Without the key, a tag can't be made, so the list can only be deleted (which means being asked again). It reveals no paths or names. `stash trust` itself needs the same fresh approval. |
| A program running as you editing an approved file's plain values | ❌ | Approvals cover which secrets go to which variables, not the rest of the file or the command. `NODE_OPTIONS` or a changed script can still misuse secrets given to a command you run. Read a repository before running it. |
| `STASH_PASSWORD` | — | With the master password in the environment, files aren't asked about: whoever set it can unlock everything anyway. |

## Replacing keys (`stash rotate`)

`stash rotate` swaps a secret's value for a new key you made at its provider, and keeps the old key until you confirm it's revoked. See the [design](design/rotation.md).

- **Revoking is up to you.** stash never contacts a provider and can't check, so a rotation stays unfinished until you say the old key is revoked. Until then the old key may still work for whoever has it.
- **The old key stays in the vault,** encrypted like any other value and hidden until revealed. It's kept with no time limit while the rotation is unfinished, and for 3 days after you confirm. Another rotation is refused until then, so none can push it out early. The next command or unlock then deletes it. The 3 days follow the Mac's clock. Backups and older copies of the vault file still hold it.
- **Replacing a secret's value needs a fresh approval,** through `stash rotate`, `stash edit`, `stash add --force`, or the Mac app, so nothing can use an unlocked session to swap a key in place. The prompt names the item, says whether the old key is kept, and says when the new one came from another program. It can't show the new value. What was approved is checked again in the transaction that saves it. If the item became a secret meanwhile, or a rotation of it started or ended, nothing is saved.
- **Deleting a secret needs one too,** with `stash rm` or in the Mac app, so nothing can delete a secret and add another under its name. While a rotation is unfinished, deleting is refused.
- **So does turning a secret into a login, or renaming one,** since either would let its key be replaced afterwards without asking.
- **Not covered: logins.** Changing a login's password, or deleting a login, needs only a session, even if a command uses it through a `stash://` reference. Keep keys that commands use as secrets.
- **Confirming needs only an unlock.** A program that reaches a session could confirm falsely, which starts the 3 days.
- **An AI agent that pipes in a new key** keeps it out of its conversation, but wrote the command that made it. It could save a copy, or supply a key it knows. Read the command before approving.
- **An import can't touch a rotation.** Fields that only a rotation writes are left out of an imported secret, and said so. Otherwise a made-up export could pass off your old key as already revoked, and have it deleted.
- **The Mac app stays unlocked while its Replace Key sheet is open,** for up to half an hour, so it doesn't lock while you're at the provider. After that it locks when idle, as usual.
- **A `key page` must be an `https` address,** and `stash rotate` prints it without opening it. The Mac app opens it only when you click, and shows the whole address beside the button. If someone else wrote the item, check the address first.

## Clipboard copy (`--copy`)

- **No secrets in arguments:** the value reaches `pbcopy` (or `wl-copy` / `xclip`) through a pipe, never as an argument.
- **Clearing is hash-based:** a detached `stash clipboard-clear` process gets only a SHA-256 hash of the value. After 30 seconds it clears the clipboard only if it still matches, so it never wipes something you copied since.

| Threat | Protected? | How |
|---|---|---|
| A secret left on the clipboard | ✅ | Cleared after 30 seconds (`STASH_CLIPBOARD_TIMEOUT`). |
| Clipboard history managers and Universal Clipboard (Handoff) | ✅ on macOS | The app, and the CLI through `stash-touchid copy`, mark copies `org.nspasteboard.ConcealedType` and `TransientType`, so well-behaved managers skip them, and keep them on this Mac only (no Universal Clipboard). If the helper is missing, the CLI falls back to `pbcopy` and says so. On Linux, `wl-copy` and `xclip` can't mark copies. |
| Apps that read the clipboard while it holds the secret | ❌ | Any app can read the clipboard. Prefer `stash run` where you can. |

## The iPhone app

The iPhone holds a separate vault with your cards and bank accounts, written by `stash export --phone` (and your logins with `--logins`), or made on the phone if you skip that. Either way it's the same format and encryption. A vault made on the phone has at least an 8-character password, is built aside and moved into place only once complete, and is the only copy: it isn't backed up, so losing the phone, or the password once Face ID stops working, loses it. Only a vault made on the phone can be changed there; the app can add, edit, and delete logins, cards, and bank accounts, and nothing else. Choosing a card's color writes to either kind of vault, since it changes only how the card looks. Replacing that vault with a file waits until it's unlocked. Someone with your passcode can still delete the app, and the vault with it.

- **Same vault format and code.** It's a normal vault (Argon2id, sealed items, the separate sensitive key, tamper detection), opened by the same Rust code through `crates/stash-ffi`. Its password is chosen for the phone and needn't be your master password.
- **Less to lose, by your choice.** A lost or seized phone holds no notes or SSH keys. An export copies only standard fields, never notes, recovery codes, custom fields, or a login's password history. The phone keeps no history of its own either. The phone holds logins only if you added them there or exported with `--logins`; those include their 2FA secrets, so anyone who gets past the vault's password or Face ID has both factors for those sites. Passwords stay hidden until revealed, and the app never reads a 2FA secret back: it asks the core for the current code.
- **Face ID.** It's your choice: after a password unlock stash asks once, and saying no, or turning it off in Settings, sticks. If you say yes, the vault's two keys are encrypted to Secure Enclave keys that work only after a Face ID match on that iPhone (`biometryCurrentSet`), the same scheme as Touch ID on the Mac: P-256 and ML-KEM-768 on iOS 26 or later, P-256 alone before (rewrapped after the next Face ID unlock once the phone can). Adding or removing a face makes the saved keys unusable and turns Face ID off; it stays off, like one you turned off yourself, until you turn it back on from the unlocked app. A password unlock never turns it back on. The encrypted keys and the vault live in the app's private storage with complete file protection (unreadable while the phone is locked), and are left out of iCloud and computer backups, where only the vault's password would protect them. A new phone gets a new export.
- **Camera.** It's on only while a scanner is open: the 2FA scanner, or the card scanner when adding a card. Frames stay in memory, are never written to disk, and are read on the phone by Apple's Vision; the app keeps no images and has no network code. The 2FA scanner reads one code, which goes through the core's checks like a typed one. The card scanner passes each picture's text to the core, which picks out a card number that passes its checks, an expiry, and a likely name, remembers nothing between pictures, and wipes its copies of the text. A number is used only once three pictures agree on it, and then only to fill in the new card's form: it's saved, like a typed card, only when you check it and choose Save. The security code, PIN, and ZIP are never scanned. There's no choosing a photo from your library, so stash never asks you to keep a picture of a card. The recognized text passes through Swift strings, which can't be reliably wiped.
- **Values on demand.** The list and card faces show only the brand and last four digits; each number, security code, or account number is decrypted when you tap to see or copy it, and hidden again after 30 seconds.
- **Clipboard.** Copies are local-only (no Universal Clipboard) and expire after a minute. Any app in the foreground can read the clipboard while a value is on it; iOS shows a paste notice when one does.
- **Locking.** The vault closes, and its keys are dropped, whenever the app goes to the background; the app switcher shows a cover instead of its screen.
- **The export file.** `phone.stashvault` is encrypted, but delete it from your Mac after copying it over, so it doesn't linger in backups or sync folders. The phone checks an incoming file is a stash vault before it can replace anything, asks before replacing, and removes the copy it was handed.
- **Not covered:** a jailbroken phone, or malware with access to the app's memory while it's unlocked. Anyone who can see your screen, or another camera pointed at your card, while you scan it. An app you install with a free Apple ID is a development build: someone with your passcode who can pair a Mac could probably copy its encrypted vault file, and then try to guess its password offline. Use a strong phone password. Revealed values pass through Swift strings, which can't be reliably wiped from memory. With a free Apple ID the app is signed for 7 days at a time; it's built on your Mac from this source.

## Importing from other password managers

`stash import` and the app's File → Import read another password manager's export.

- **The export is the risk.** It holds every password in plain text, in a file any program running as you can read. stash reads it once into memory that's wiped afterwards (JSON and CSV parsing make copies that can't all be), writes nothing else to disk, and offers to delete it. If an item or part of one wasn't imported, the CLI keeps the file, since it may be the only copy, and says to delete it later. Data stash doesn't recognize counts as not imported; old passwords and housekeeping (dates, tags, favorites) don't count. The app deletes it outright rather than moving it to the Trash, where it would stay readable.
- **A fresh approval.** The CLI asks for Touch ID or the master password even in an unlocked session, since one import writes many items. If it includes cards or bank accounts, the same prompt says so and unlocks them too; declining it imports nothing. In the app, the import is your own action in an unlocked app; cards and bank accounts still need Touch ID, as when you add them.
- **Nothing is overwritten.** An existing item with the same name is never replaced, so a crafted export can't swap one of your passwords for an attacker's. A different item gets a `-2` name instead.
- **The preview carries no secrets.** The app's backend sends the app only names, kinds, usernames, websites, card summaries ("Visa •••• 4242"), and the names of parts it leaves out, never their values.
- **Not covered:** a malicious export can still add items you didn't expect (review the list in the app, or use `--dry-run`), and stash can't do anything about copies of the export made before you imported it (backups, sync folders).

## The audit log

`audit.log` (mode `0600`, next to the vault) records requests from AI agents (`stash mcp`), the browser (`stash native-host`), and SSH clients (`stash ssh-agent`): who asked, the tool, secret names, sites, commands, and outcomes, never values.

- **Each entry is encrypted to the vault.** Entries are sealed to an **X-Wing** public key (X25519 + ML-KEM-768, a fresh encapsulation per entry, then XChaCha20-Poly1305), so a copy of the log stays unreadable even to a future quantum computer. The secret key is derived from the vault's main key (`stash/v3/audit-key`, and the X-Wing seed from that), so only an unlocked vault reads the log (`stash audit`). Processes that are locked can still write, because writing needs only the public key.
- **Older entries** (before v0.20) were sealed to X25519 alone. They still open, and `stash audit` reseals them to the hybrid key. Copies of the log taken before that stay X25519-only. A stash older than v0.20 still writes X25519 entries; the next `stash audit` moves them.
- **The public key is published in the vault file** by every unlock, which also puts it back if it was replaced. Long-lived processes (the MCP server, the browser host, the SSH agent) seal to the key they derived themselves at their last unlock, so swapping the published key doesn't affect them. A program running as you could swap it for other writers between unlocks so that their entries are sealed to its own key; those entries then show up in `stash audit` as unreadable, and the next unlock repairs the key.
- **Before the first unlock** with v0.14, there's no public key yet, so an entry keeps only who asked, the tool, and the outcome.
- **Older plain-text entries** are read, then encrypted, by `stash audit`. `stash passwd` and `stash rekey` re-encrypt the history to the new keys.
- **What's still visible:** the number of entries, their sizes, and the file's timestamps.

## The Mac app

`stash.app` is UI only. When it starts, it launches its own `stash app-server` child and talks to it with JSON-RPC over that process's stdin and stdout.

- **Only the app can talk to its backend.** There's no socket and no port. The pipes belong to the app.
- **The vault key stays in the backend.** It's held in the Rust process's memory, never sent to the app or to the session agent, and dropped on lock and after 10 idle minutes.
- **Values only on demand.**
  - Listing items and opening one never sends passwords, 2FA secrets, or notes to the app.
  - A value crosses over only when you click to reveal or copy it, one at a time.
  - Editing doesn't need values: untouched secret fields are saved as "keep".
- **Touch ID** works the same as in the CLI, through `stash-touchid.app` inside the bundle (`Contents/Helpers`).
- **Password Check never sends the app a password.** The backend compares the logins and sends only which ones have a problem and why. That does tell the app which logins share a password.
- **Password history** (a login's last 5 replaced passwords) is encrypted with the login and crosses over one password at a time, like any other value. Clearing it removes those passwords from the vault file; backups can still hold them. An old password may still be in use on another site, so clear the history if you'd rather not keep it.
- **One outside service, only if you turn it on.** The breach check asks Have I Been Pwned's Pwned Passwords. The app makes the request, not the backend that holds the vault key, and the backend gives it only 5-character hash prefixes.

| Threat | Protected? | How |
|---|---|---|
| Other apps reading the vault through the app | ✅ | No IPC endpoint exists. The backend is a private child process. |
| Secrets lingering in the app's memory | Partial | Only values you revealed or copied ever reach the app, and revealed values hide again after 30 seconds. Swift strings can't be reliably wiped, so a revealed value may stay in the app's memory until it's reused. |
| Showing a 2FA QR code for an authenticator app | Partial | The QR code contains the 2FA secret, because that's how authenticator apps import it, so anyone who sees or photographs it can generate your codes. It's fetched only when you click the QR button, is never shown as text, and closes after 60 seconds. |
| Scanning a 2FA QR code from the screen | ✅ | Scanning needs macOS's Screen Recording permission, which you grant once in System Settings. It runs only when you choose **Scan QR**. The capture leaves out stash's own windows, is decoded locally with Vision, and stays in memory: it's never written to disk or sent anywhere. Only an `otpauth://totp` code is used, and the backend validates it like a pasted one. Pasting or dropping an image needs no permission. |
| Scanning a card by camera or photo | ✅ | Adding a card can fill in its number, expiry, and name from the Mac's camera (an iPhone nearby works as one, through Continuity Camera) or a pasted or dropped photo. The camera needs macOS's Camera permission and is on only while the scanner is open. Frames and photos are read on the Mac by Vision, stay in memory, and are never written to disk or sent anywhere by stash; with Continuity Camera, the picture itself comes from your iPhone over Apple's own wireless link. A dropped picture is read from the data it carries, never fetched from a web address. The backend picks the card details out of each picture's text, remembers nothing between pictures, and wipes its working copies (the JSON messages carrying the text over the pipe aren't wiped, as with revealed values); the app fills in the form, and the card is saved only when you choose Save, with Touch ID as for a typed card. The security code, PIN, and ZIP are never scanned. The recognized text passes through Swift strings, which can't be reliably wiped. |
| Someone seeing the card while you scan it | ❌ | Anyone who can see your screen, or another camera pointed at your card, while the scanner is open. |
| Have I Been Pwned, or someone watching the network, learning a password from the breach check | ✅ | It's off by default. For each different password, stash sends the first 5 of the 40 characters of its SHA-1 hash, over HTTPS, and compares the hundreds of returned hashes on your Mac. No password, full hash, username, or website is sent. Answers are padded, so their size says little. |
| Have I Been Pwned learning that you use stash | ❌ | It sees your IP address, that the request came from stash, and about how many different passwords you have. |
| A wrong answer to the breach check | Partial | An answer that isn't a list of hashes is an error, never "not breached". A service that lied could still hide a breach. A password that isn't listed can still be unsafe, and the app says so. |
| A modified `stash.app` | ❌ | The app is ad-hoc signed, so macOS can't vouch for who built it. Build it yourself from source, or wait for a signed and notarized release. |

## The MCP server (`stash mcp`)

AI agents talk to `stash mcp` over stdio. The design assumes the agent may be confused or manipulated, for example by prompt injection in a file it reads. So the agent is never the authority on what it may do. The user's fingerprint is.

- **Per-use approval:** every `run_with_secrets` and `request_secret` call needs a Touch ID match.
  - The system dialog shows the client's name and everything the agent chose: the program's full path and arguments, the directory it runs in, every variable it sets, and which variable gets which secret. Characters that can't be seen, or that reorder text, are spelled out (`<U+202E>`). The prompt, the audit log, and the command that runs all come from one description.
  - Nothing is shortened. A request whose prompt would be over 500 characters, counting the agent's name and what started it, is refused before any prompt. (With `--no-approval` there's no prompt, so no limit.)
  - The program is found on the *server's* `PATH`, never one the agent sets, and the path shown is the one that runs.
  - For a command that gets secrets, variables known to change which code runs or where it connects are refused: `PATH`, `HOME`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHON*`, `BASH_ENV`, `GIT_SSH_COMMAND`, `GIT_CONFIG*`, proxies, certificate settings, `STASH_*`, and similar. No list can name them all (`OPENAI_BASE_URL`, say), which is why the rest are shown.
  - The first request's unlock prompt counts as its approval, so there's one prompt per request, not two.
  - A declined request never starts its command.
- **Declining pauses requests.** For 10 seconds after a declined prompt, every request that would prompt is refused without one (logged as `blocked`). An agent can retry on its own, so without this a confused or manipulated agent could keep asking until a prompt is approved out of habit.
- **No values in the conversation:** `run_with_secrets` returns output with injected values masked, and `request_secret` is off unless the server is started with `--allow-reveal`.
- **Allowlists:** with `--allow`, secrets outside the patterns are refused before any prompt, and the refusal is logged as `blocked`.
- **No shell sessions:** the server never creates or reuses agent sessions. It keeps the key in its own memory, which isn't reachable from the agent's shell commands, and forgets it after the idle timeout.
- **Bounded commands:** commands get no stdin, no `STASH_PASSWORD`, and their own process group, which is killed after the timeout. Output is capped at 64 KB per stream.
- **Nothing left running:** each command's environment carries a random marker (`STASH_MCP_RUN`), which every process it starts inherits. When the command ends (or times out), stash stops every process still carrying it, including ones that detached with `setsid`, `nohup`, or a double fork, then kills what's left in its process group. Limits: a process that clears its environment isn't found, and macOS hides the environment of its own system programs (`/bin/sh`, `/bin/sleep`, `/usr/bin/perl`), so one of those detached on purpose can outlive the command there. Third-party programs (node, python, your builds) are always found, as is everything on Linux.
- **Audit log:** `audit.log` next to the vault, mode `0600`, one JSON line per request, with the full command, its directory, the names of the variables it set, and the outcome, but never a secret's value or a plain variable's.

| Threat | Protected? | How |
|---|---|---|
| A prompt-injected agent quietly using secrets | ✅ | Every use needs a fingerprint, on a dialog that shows the whole request: program path, arguments, directory, variables, and secrets. |
| What a program or script named in the prompt does | ❌ | The prompt names files, not what's in them. An agent that can write to your project can change the script that `npm test` runs, before or after you approve. Check the directory, and review an agent's changes before giving its commands secrets. |
| An agent reading values from a command's output | Partial | Exact matches are masked. A command written to *transform* the secret (base64, reversing it) can leak it in that form, so read the command in the prompt before approving. |
| An agent using payment cards or bank accounts | ✅ | Refused unless the server is started with `--allow-payments`. They're also left out of `list_secrets`, and the refusal comes before any approval prompt, so you're never asked to approve a payment use you didn't expect. |
| An agent using secrets it shouldn't need | ✅ | `--allow` patterns. They work per **item**: allowing `github` also allows `github#notes`, `github#recovery-codes`, custom fields, and live `#otp` codes. Keep 2FA and sensitive notes in separate items if an agent shouldn't reach them. |
| An agent reading the vault through its own shell | ✅ | Its shell commands have no session (see sessions above), and any `stash` call they make shows its own prompt naming the process chain. |
| Approving a request without reading it | ❌ | The prompt can only inform you. Check the command, especially `sh -c` scripts, and any address in the variables. |
| `--no-approval` | ❌ | It turns off the main protection. It exists only for headless setups with `STASH_PASSWORD`. |

## The SSH agent (`stash ssh agent`)

The agent serves the vault's SSH keys over the standard agent protocol on `~/.stash/ssh-agent.sock` (mode `0600`, in a `0700` directory). It answers only processes running as the same user.

- **Every signature needs Touch ID, on a prompt that names it.** The prompt says the key, what the data is for, and the requesting process chain (for example "sign a git commit or tag with SSH key “ssh/github”, for ssh-keygen ← git ← zsh").
  - The purpose is read from the data being signed: an SSH login names the remote user, and an `ssh-keygen -Y sign` signature names its namespace (`git` for commits). An `SSHSIG` signature can't double as a login, so the purpose can't be faked to get a login signed.
  - The user name and namespace come from the requesting program, so they're shown only if short and plain (letters, digits, `._@-`). Anything else is left out instead of being allowed to dress up the prompt.
  - When the vault is locked, the unlock prompt *is* the signature's prompt, so there's one prompt, not two. An unlock done for anything else, like listing keys, never approves a signature.
  - **Process names can be faked.** They come from the executable's name, so a program named `git` shows as `git`. Treat a prompt you didn't cause as suspicious whatever it says.
- **Declining pauses signing.** For 10 seconds after a declined prompt, every signature is refused without a prompt (logged as `blocked`), so a process can't keep asking until a prompt is approved out of habit.
- **Listing isn't secret.** After the first unlock, public keys stay listed even when the vault relocks (after `--lock-after`, 10 minutes by default), so `ssh` can choose a key without a prompt. The list is refreshed whenever the vault is unlocked, and lives only in the agent's memory.
- **No changes from outside.** Requests to add, remove, or lock keys, and protocol extensions, are refused. A compromised process can't plant its own key or wipe yours.
- **Keys stay in the vault.** Each signature decrypts the key, signs, and drops it. Keys are stored unencrypted *inside* the encrypted vault, so the agent never needs a passphrase. Imports read a passphrase only to decrypt the file, and refuse files asking for more than 2,000 bcrypt rounds (`ssh-keygen` uses 16), so a crafted file can't hang the import.
- **AI agents can't get private keys.** `stash mcp` doesn't list SSH items and refuses references to them before any prompt.
- **Audit log:** each signature, approved, declined, or failed, is logged by key name and purpose.

| Threat | Protected? | How |
|---|---|---|
| Malware quietly using your key (to push code, or log in to servers) | ✅ | Every signature needs a fingerprint, on a dialog naming the purpose and the process. |
| Stealing the key file | ✅ | There's no key file. Keys are only in the encrypted vault. |
| A rogue process adding its own key to the agent | ✅ | Add, remove, and lock requests are refused. |
| Agent forwarding (`ssh -A`) to a compromised server | Partial | The server can ask for signatures, but each one still needs your fingerprint, and the prompt shows the request came through `ssh`. Don't forward agents to hosts you don't trust. |
| Approving a prompt without reading it | ❌ | The prompt can only inform you. An unexpected prompt, especially one you didn't cause, should be declined. |
| `--no-approval` | ❌ | It turns off the main protection. It exists only for headless setups with `STASH_PASSWORD`. |

Git signing uses a small wrapper (`~/.stash/git-ssh-sign`) that runs `ssh-keygen` with the agent's socket, so `SSH_AUTH_SOCK` doesn't have to change for the rest of the system.

## Browser autofill

The browser extension fills pages; the vault and every rule stay in `stash native-host`, which the browser starts over native messaging.

- **Only a real browser reaches the host.** The host checks the process that started it: on macOS, a browser app that macOS itself confirms has a Developer ID signature issued by Apple, for a maker's Team ID *and* an app identifier on a fixed list (`com.google.Chrome`, `org.mozilla.firefox`, `com.brave.Browser`, `com.microsoft.edgemac`, `company.thebrowser.Browser`, and the Chrome, Brave, and Edge beta/dev channels; not Firefox Developer Edition or Nightly, which can be set to run unsigned add-ons). The Team alone isn't enough: Google also signs Chrome for Testing, which loads any extension from the command line, and a rogue extension can copy stash's public manifest key to get stash's ID. If the parent is a helper, it must be one inside that same browser app, signed by the same maker, so another extension's native helper can't pass itself off as the browser. On Linux, a root-owned system browser. The prompt names the actual app. A program that runs `stash native-host` itself is refused before it can ask for anything.
- **A changed extension is refused.** Browsers don't verify unpacked extensions, so the host compares `~/.stash/browser-extension` with the copy built into `stash` and refuses everything if a file was changed or added. (An extension loaded from somewhere else can't be checked; store-signed releases will close this.)
- **Logins fill only on their site.** A login fills only where a saved website matches the page by registrable domain (Public Suffix List), compared in punycode, on https pages (or `localhost`). The check runs in the host on every fill, not only when suggesting, and the page address comes from the browser, not from the page.
- **One unlock covers logins everywhere, and says so.** The unlock prompt reads "unlock stash for autofill in Google Chrome: logins on any site for the next 10 minutes, starting with github.com", because that's what it allows.
- **Payments always ask.** Every card or bank fill needs Touch ID, on a prompt naming the item and the site, even while unlocked. A fill that arrives while locked unlocks with that same prompt. After any declined prompt, the host shows no prompt for 10 seconds, so an extension can't switch to login unlocks to keep asking. Fills that need no prompt still work.
- **Fills need a click in stash's own interface.** By default there's no content script on any page: the extension uses `activeTab`, so it can touch only the tab whose toolbar button you clicked. Pages can't message the extension.
- **Sign-in field icons and saving (opt-in).** Turning on *Show stash in sign-in fields* grants access to https sites (and `localhost`) and registers a content script; turning it off removes both.
  - The content script draws only a small button, in a closed shadow root. The button opens the stash menu only for a trusted click (`isTrusted`), and the menu is an extension page in a frame, so the page can't read it, script it, or forge a choice in it. Fills from the menu follow every rule above.
  - **The page can still cover or move the menu, so a click in it isn't trusted by itself.** A page could draw a fake button over stash's menu, or slide the menu under your pointer, and borrow your click. A login fill from the menu reuses an unlock only when the page is on *exactly* the login's saved host and port (not a sibling like `pages.example.com`), and the browser confirmed the menu was in plain view. Otherwise the host asks for Touch ID, on a prompt that names the login and the page's host and says when that isn't the website it's saved for. The save prompt needs the same confirmation, or a Touch ID prompt that names what would be replaced or created. Fills from the toolbar popup, which no page can cover, are unchanged.
  - **What "in plain view" means.** The browser's own visibility tracking (`IntersectionObserver` with `trackVisibility`) reports stash's header and the item you picked as uncovered, fully shown, and free of see-through effects for at least half a second, and your pointer (or, for Enter, the keyboard) was in the frame that long. Firefox has no such tracking, so it always asks. The host makes the decision, and a request that doesn't say, like one from an older extension, counts as unconfirmed.
  - The content script may send the background exactly one kind of message: "a form was submitted with this username and password", from the page itself or a same-origin frame. The background asks the host whether it's already saved (`check_saved` returns only new/same/changed/locked) and, if not, shows stash's own save prompt, also an extension page in a frame. Only a click there saves.
  - **A save only ever affects the page's own site.** The host creates a login named after the page's registrable domain with the page's origin as its website, or updates the login already saved for that site and username. A page can't overwrite another site's login. Updates keep the replaced password in the item.
  - Pending sign-ins are held in the background's memory only, for at most 3 minutes.
  - **Cards at checkout:** the content script may also report a submitted card, only when the form is really submitted (its submit button or a `submit` event; not "Apply coupon" or other buttons), and only a number that passes the card checksum. A pending card waits in the background's memory for at most 60 seconds. The host decides whether it's new by comparing summaries (brand, last four, expiry) without decrypting anything, and saving needs Touch ID on a prompt naming the card and the site, because the card is sealed under the sensitive key. A page can make stash *offer* to save a card it typed itself; only your click and fingerprint save it.
- **Frames.** Logins fill only in frames of exactly the approved origin. Cards also fill in the card frames of two payment processors (Stripe, Braintree), only on https pages, and only when that frame sits *directly* in the approved page (its parent is the top page, and where the browser reports ancestors, the nearest one is the approved origin), never nested inside another frame like an ad. Each frame is asked first whether it may be filled; values are sent only to the frames that may.
- **Navigation during Touch ID.** If the tab moved to another site while the prompt was up, nothing is filled.
- **Hidden fields are never filled.** Fields must be visible (size, `display`, `visibility`, opacity), enabled, and editable, in a visible document.
- **Nothing kept in the browser.** The extension has no storage. Values go from the host straight into the page.
- **Audit:** each fill, and each refusal, is logged by item name and site.

| Threat | Protected? | How |
|---|---|---|
| A phishing site (`github.com.evil.io`, `githuЬ.com`) | ✅ | Registrable-domain matching in punycode; the login isn't even suggested. |
| A malicious page triggering a fill | ✅ | Fills start only from a click in stash's popup or in-page menu (an extension frame the page can't script). |
| A page covering, hiding, or moving the in-page menu to borrow a click (clickjacking) | ✅ | Without the browser's word that the menu was in plain view, the fill or save needs Touch ID. A click replaces a saved password only if the prompt it was on offered to *Update* it, on exactly the login's saved website, with stash unlocked; a click on *Save* (offered when stash was locked and couldn't tell) covers only a new login. Otherwise, including whenever stash was locked at the click and the unlock's prompt couldn't name the login, replacing a password asks for Touch ID, naming the login. Covered by the `an_in_page_login_fill_asks_unless_the_menu_was_seen_on_the_exact_host`, `an_in_page_save_asks_unless_the_prompt_was_seen`, `an_in_page_save_while_locked_asks_before_replacing_a_password`, `a_seen_save_click_replaces_a_password_only_if_it_offered_to`, `a_seen_update_click_replaces_a_password_only_on_its_exact_website_and_while_unlocked`, `background.test.mjs`, and `seen.test.mjs` tests. |
| A compromised sibling site (`pages.example.com`) asking for `example.com`'s login | Partial | It's the same site, so stash still offers the login there. From the in-page menu it always needs Touch ID, on a prompt saying it isn't the saved website. From the toolbar, your pick is enough, so check the host shown. |
| A malicious page faking a sign-in to plant or change a saved login | Partial | It can make stash *offer* to save, but only for its own site, and only your click in stash's prompt, seen in plain view or confirmed with Touch ID, saves. Another site's logins can't be touched; a changed password keeps the old one. |
| A page detecting that stash is installed | ❌ (opt-in mode) | With field icons on, the page can see stash's element in the DOM. |
| Invisible forms harvesting autofill | ✅ | Hidden and zero-size fields are skipped. |
| A malicious page reading a payment card | Partial | A card fills only after a Touch ID prompt naming the site, so read it. After filling, the page has what it asked for, as with typing it yourself. |
| A program running `stash native-host` to read the vault | ✅ | Refused unless started by a listed browser with its maker's Apple-issued signature. A program that only claims a browser's name is refused; covered by the `a_program_cant_call_itself_a_browser` test. |
| A program starting `stash native-host` from inside the browser (another extension's helper) | ✅ | Only the browser itself, or one of its own signed helpers, may be the parent. |
| An automation build of a browser (Chrome for Testing) with a rogue extension using stash's ID | ✅ | The app identifier must be on the list, not just the maker's Team ID. |
| A program launching a separate Firefox with a temporary add-on that claims stash's ID | Partial | Release Firefox loads temporary add-ons through its remote-debugging interface, and a Firefox add-on ID isn't tied to a key, so such an add-on can reach the host. It still needs your Touch ID to unlock, on a prompt naming Firefox; if you're not using Firefox right then, decline. Store-signed releases with a key-bound channel are planned. |
| Edited files in the unpacked extension | Partial | Detected for `~/.stash/browser-extension`; not for an extension loaded from elsewhere. |
| A compromised browser, or a program adding an extension to your browser profile | ❌ | The browser sees what it fills. |

**Idle locks** in the Mac app, `stash mcp`, the SSH agent, and the browser bridge are checked when the next request arrives: the main key stays in that process's memory until then (never the sensitive key, which each of them forgets right after use).

## Quantum computers

None exists today that can break the public-key algorithms stash uses. But anything encrypted to a public key can be copied now and read once one does ("harvest now, decrypt later"), and NSA and NIST now urge moving to post-quantum algorithms quickly. stash's approach is in [design/post-quantum.md](design/post-quantum.md). In short:

| Part | Algorithm | Against a future quantum computer |
|---|---|---|
| Vault, phone export | Argon2id, XChaCha20-Poly1305 (256-bit keys), HMAC-SHA256 | ✅ Symmetric. Grover's algorithm at most halves the key strength, leaving ~128 bits. |
| Audit log | X-Wing (X25519 + ML-KEM-768) | ✅ Hybrid: needs both broken. Entries from before v0.20 are resealed by `stash audit`. |
| Touch ID, Face ID | Secure Enclave P-256 + ML-KEM-768 | ✅ on macOS/iOS 26 or later. Partial before (P-256 only). |
| SSH keys | Ed25519 | ❌ for future forgery: once quantum computers exist, a published public key could be used to forge signatures. Nothing can be decrypted from a past signature. stash stays on Ed25519 until forges and servers accept a post-quantum type (OpenSSH's `ssh-mldsa44-ed25519` is experimental). Session encryption is your `ssh` client's job; OpenSSH 10 uses hybrid ML-KEM by default. |
| Local channels (sessions, the app, the browser bridge, MCP) | No cryptography; OS permissions and process checks | Not affected. |

**ML-KEM is never used alone.** Research published in late 2026 lowered confidence in structured lattices in the long run (no practical attack), so every post-quantum use in stash keeps the classical algorithm alongside it.

## Planned features and their open questions

- **Repeated approvals:** a prompt for every agent request is safe but can get tiring. A future option may let you approve one exact command for a few minutes.
- **Programs started directly from the unlocked shell** can still use its session (see sessions above). Tighter options, like checking the requesting executable or binding sessions to a terminal device, are being considered.
- **Linux:** there's no Touch ID equivalent yet, so `stash mcp`, SSH agent, and browser autofill approvals only work on macOS for now.
- **SSH approvals for a while:** a prompt per signature is the safe default. A future option may approve one key for one program for a few minutes, as 1Password does.
- **More SSH key types:** RSA and ECDSA keys aren't supported yet; Ed25519 is what GitHub, GitLab, and `ssh-keygen` recommend.
- **Post-quantum SSH keys:** once forges and servers accept a post-quantum or composite signature type (such as OpenSSH's experimental `ssh-mldsa44-ed25519@openssh.com`), stash can generate and sign with it next to Ed25519.
