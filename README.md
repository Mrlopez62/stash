<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo-light.svg" alt="stash" width="340">
  </picture>
</h1>

<p align="center"><strong>Your secrets, one fingerprint away.</strong></p>

<p align="center">
  <a href="https://github.com/Mrlopez62/stash/actions/workflows/ci.yml"><img src="https://github.com/Mrlopez62/stash/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F5B544.svg?labelColor=0E1116" alt="License: MIT"></a>
</p>

A free, open-source password and secrets manager for macOS, built for developers. Unlock with Touch ID, fill passwords and cards in your browser, sign git commits with keys kept inside the encrypted vault instead of `~/.ssh`, pass API tokens into commands safely, and let AI agents use your secrets with your approval each time, without the values going into their context.

> **Status: early development (v0.20).** Everything below works today:
> - **The stash Mac app:** menu bar, Quick Access (⇧⌘Space), vault browser and editor
> - **Items:** logins with 2FA codes, secrets, notes, **payment cards and bank accounts**, **SSH keys**
> - **Browser autofill** in Chrome, Brave, Edge, Arc, and Firefox, with saving new logins and cards
> - **Developer tools:** `stash://` references, `stash run`, `stash inject`, an SSH agent with git commit signing
> - **AI agents:** an MCP server with Touch ID approval for every use, and an encrypted audit log
> - **The stash iPhone app:** your logins, cards, and bank accounts, with Face ID, copied from your Mac or added on the phone
>
> stash hasn't had an outside security review yet, so don't trust it with production secrets. There are no prebuilt downloads yet: you build it from source, which takes a few minutes.

## The Mac app

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vault-dark.png">
    <img src="docs/screenshots/vault.png" alt="The stash vault: sidebar with categories and folders, a table of items, and an inspector showing a GitHub login with a live 2FA code" width="820">
  </picture>
</p>
<p align="center"><img src="docs/screenshots/quick-access.png" alt="Quick Access search panel" width="560"></p>
<p align="center"><img src="docs/screenshots/card.png" alt="A payment card in stash, shown as a card face with only the last four digits" width="820"></p>

```sh
git clone https://github.com/Mrlopez62/stash.git && cd stash
./scripts/build-app.sh --install     # builds stash.app into ~/Applications
open ~/Applications/stash.app
```

- **Vault browser.** Search logins, secrets, notes, cards, bank accounts, and SSH keys, with copy buttons for every field and live 2FA codes with a countdown. Cards get a card face showing only the last four digits.
- **Quick Access** with **⇧⌘Space** from anywhere. Type a few letters, press Return, and the password is on your clipboard.
- **Menu bar icon.** Quick Access, lock and unlock, open stash.
- **Set up 2FA from the QR code.** In a login's Two-factor field, choose **Scan QR**: stash reads the code straight off your screen, even from a window behind stash. You can also paste or drop a screenshot. It fills in the item's name and username from the code.
- **Add a login's 2FA to your phone.** The QR button on the one-time password shows a code that Google Authenticator, Authy, or the iOS Passwords app can scan. It never shows the secret as text, and it closes itself after a minute.
- **Recovery codes.** Paste a site's 2FA backup codes into a login, one per line. They stay hidden until you reveal them, and each has its own copy button.
- **Password Check.** Lists logins with weak, reused, or similar passwords, says why, and links to where you change them. It can also check for leaked passwords with Have I Been Pwned: that's off until you turn it on, and sends only the first 5 characters of each password's hash.
- **Password history.** A login keeps its last 5 replaced passwords, hidden until you reveal them, in case a change goes wrong.
- **Touch ID unlock** and a built-in **password generator**. The app locks itself after 10 idle minutes.
- **Safer copies.** They're marked concealed, so clipboard-history apps skip them. They stay on this Mac (no Universal Clipboard) and are cleared after 30 seconds.
- **The same vault as the CLI.** Everything you add in the app works with `stash run`, `stash inject`, and the MCP server, and the other way round.

Building needs Rust and the free Xcode Command Line Tools (`xcode-select --install`), not Xcode. The app is ad-hoc signed. If you build it yourself, macOS opens it normally.

## The iPhone app

Keep your cards, bank accounts, and logins on your iPhone, unlocked with Face ID. Notes and SSH keys never go to the phone, and logins go only if you add them there or export them.

<p align="center">
  <img src="docs/screenshots/iphone-list.png" alt="The stash iPhone app: cards, bank accounts, and logins, showing only the last four digits and usernames" width="260">
  <img src="docs/screenshots/iphone-card.png" alt="A Visa card in the stash iPhone app, with its number and security code hidden, and a choice of card colors" width="260">
</p>

```sh
stash export --phone ~/Desktop/phone.stashvault   # asks for Touch ID, then a password for the phone
./scripts/ios-install.sh                          # build and install the app on your plugged-in iPhone
```

Then AirDrop `phone.stashvault` to your iPhone and open it in stash (or, in Finder, drop it on your iPhone under Files → stash), unlock it with the password you chose, and delete the file from your Desktop. stash then asks whether to use Face ID from now on, and you can change that in Settings.

To bring your logins and their 2FA too, add `--logins` to the export. Exports never include notes, recovery codes, or custom fields.

**No Mac vault to copy?** Tap **Skip** on the first screen, choose a password, and add your logins, cards, and bank accounts on the phone. That vault exists only on that iPhone: it isn't in iCloud or any backup, and nothing syncs it to your Mac.

- **What it does:** shows your cards (with the same card face as the Mac app) and bank accounts, reveals a number or security code when you tap the eye, and copies values to the clipboard, where they stay on the phone (no Universal Clipboard) and clear after a minute. It locks as soon as you leave the app and hides itself in the app switcher. Settings (the gear) holds Face ID and replacing or removing the vault.
- **A vault from your Mac is read-only:** to change something, change it on your Mac and export again; opening the new file replaces the old one. Syncing is planned.
- **Logins** show their username and website, with the password hidden until you ask, and live 2FA codes. Set up 2FA by scanning a site's QR code or pasting its key, and keep its recovery codes in the same login. Copy them into the site or app: stash doesn't fill passwords on the iPhone yet.
- **Card colors:** choose a color for any card. It's saved in the vault on the phone, and doesn't show on the Mac.
- **A vault made on the phone** can have logins, cards, and bank accounts added, edited, and deleted there (swipe right on one to delete it). Opening a file from your Mac replaces it, after asking.
- **Installing:** needs Xcode (free) and an Apple ID: sign in under Xcode → Settings → Accounts, plug in your iPhone, and turn on Developer Mode (Settings → Privacy & Security). With a free Apple ID, Apple lets the app open for 7 days at a time: run `./scripts/ios-install.sh` again to renew it; your cards stay on the phone. A paid developer account ($99/yr) makes it last a year.
- **Build for the simulator** with `./scripts/ios-build.sh` (needs `brew install xcodegen`).

## Getting started

Requires [Rust](https://rustup.rs) 1.89 or newer. On macOS, the Touch ID helper also needs Xcode or the Command Line Tools (`xcode-select --install`).

```sh
git clone https://github.com/Mrlopez62/stash.git
cd stash
./scripts/install.sh                  # installs `stash` (and the Touch ID helper on macOS)

stash init                            # create a vault (asks for a new master password)
stash touchid enable                  # macOS: unlock with your fingerprint from now on
stash add github/token                # prompts for the value without echoing it
stash add github --login --username octocat --url https://github.com --generate
echo "$OPENAI_KEY" | stash add openai/api-key   # or pipe it in
stash ls                              # names only
stash get github/token                # prints the value
stash get github/token --copy         # copies it instead; cleared after 30s
stash otp github/2fa                  # current 2FA code (from an otpauth:// URI or base32 secret)
stash rm github/token
stash lock                            # end the unlocked session now
```

How unlocking works:
- **The first command unlocks the vault.** With Touch ID turned on, that's a fingerprint prompt. Otherwise you type the master password. If Touch ID is cancelled or unavailable (for example, the lid is closed), stash asks for the master password instead.
- **Then a session starts, for that terminal only.** stash commands you run from the same shell in the next **10 minutes** don't ask again, and each use restarts the 10-minute timer. A small background agent holds the session, like `ssh-agent`. It ends when you close the shell, too. Run `stash lock` to end every session early.
- **Everything else has to ask.** That includes commands started by `stash run`, scripts, other terminals, and AI agents. They all get their own Touch ID prompt, which says what they want and who is asking, for example: *stash is trying to unlock your vault for “get stripe/secret”, requested by sh ← stash*, next to the stash icon.
- **Sessions pause while an AI agent runs.** An AI coding agent that's allowed to script your terminal app could type `stash` commands into your unlocked shell. So while one is running (Claude Code, Codex, Gemini CLI, Cursor's agent, Aider, and others), every command asks for Touch ID again, and the prompt says why. `stash agents` shows what's running. If you'd rather keep sessions, `stash agents --allow-sessions` turns this off after a Touch ID check (`--pause-sessions` turns it back on).

| Setting | What it does |
|---|---|
| `--vault <path>` / `STASH_VAULT` | Use a vault other than `~/.stash/vault.db` |
| `STASH_SESSION_TIMEOUT` | How many seconds a session lasts without use. `0` turns sessions off |
| `STASH_PASSWORD` | Supply the master password for scripts and CI. This skips Touch ID and sessions. Any process that can read your environment can read it, so avoid it on your own machine |

## Why

1Password is great for developers: the `op` CLI, `op run`, `op://` secret references, Touch ID unlock, and the SSH agent make handling API tokens painless. But it's a paid subscription.

`stash` aims to give you that same developer workflow for free:

- **Free and open source.** No subscription, no account.
- **Your data stays on your devices.** One encrypted vault file, no account, no cloud. The iPhone gets only a separate file you copy over yourself, or a vault you make on it.
- **Built for the terminal.** Every feature works from the CLI first.
- **A full password manager, too.** A native Mac app, browser autofill, cards and bank accounts, and an SSH agent, all from the same vault.
- **Ready for AI agents.** A built-in MCP server lets tools like Claude Code use secrets without the secret values ending up in the model's context.

## Not planned yet

- Team or family sharing
- Android, or a full vault on the iPhone (it holds logins, cards, and bank accounts for now)
- Cloud sync (planned for later as encrypted sync through iCloud Drive or Git; see the Roadmap)

## Moving from another password manager

Export your passwords from the app you're leaving, then import the file:

| From | How to export | File |
|---|---|---|
| Chrome, Brave, Edge, Arc | Settings → Passwords (Password Manager) → Export passwords | `.csv` |
| Safari / Apple Passwords | Passwords app → File → Export All Passwords | `.csv` |
| Firefox | Settings → Passwords → ⋯ → Export Passwords | `.csv` |
| 1Password | File → Export → choose the 1PUX format | `.1pux` |
| Bitwarden | Tools → Export vault → `.json` (not "encrypted") | `.json` |
| LastPass, Proton Pass, Dashlane, others | their CSV export | `.csv` |

```sh
stash import ~/Downloads/export.1pux --dry-run   # what would come in, and under which names
stash import ~/Downloads/export.1pux             # import it
```

In the Mac app, use **File → Import Passwords…** (⇧⌘I): you see every item first, with a checkbox for each, and import only the ones you keep checked.

- **Logins** come with their usernames, websites, notes, extra fields, and 2FA codes. **Cards** and **bank accounts** are checked like ones you add yourself; any that fail (a mistyped card number, say) are listed, never dropped silently. 1Password's Password and API Credential items come in as secrets. Notes, and kinds stash has no form for (like identities), come in as notes.
- **Names** come from each item's title and folder (`work/github`), or its website.
- **Nothing in your vault is replaced.** An identical item already there is left alone; a different one with the same name gets the new one named `github-2`.
- **Delete the export when you're done.** It holds every password in plain text. stash reads it once, writes nothing else to disk, and offers to delete it (`--delete-file` skips the question). If anything in it wasn't imported, like a card stash couldn't unlock, an SSH key, or a login's passkey, the CLI lists it and keeps the file. Old passwords, dates, tags, and favorites aren't imported and don't count. In the app, it's deleted outright, not moved to the Trash.
- Importing writes many items at once, so the CLI asks for Touch ID (or your master password) even in an unlocked session.

## Use secrets in your projects

### `stash run`: secrets for one command only

Put references instead of secret values in your `.env` file. It's safe to commit:

```sh
# .env
GITHUB_TOKEN=stash://github/token
OPENAI_API_KEY=stash://openai/api-key
PORT=3000
```

Then run your command through stash:

```sh
stash run --env-file .env -- npm start
```
```
✓ unlocked · injected 2 secrets into npm
> app@1.0.0 start · listening on :3000
```

- **What gets replaced:** any variable whose whole value is `stash://<name>` is swapped for the secret, only inside that one command. Your shell, your history, and your files never hold the secret.
- **Where references come from:** the current environment works too, for example `GITHUB_TOKEN=stash://github/token stash run -- gh repo list`. Values from `--env-file` take priority, and later files win.
- **Output masking:** if the command prints a secret, stash replaces it with `<concealed by stash>`. Use `--no-masking` to turn this off. Values shorter than 4 characters aren't masked.
- **Ctrl-C and exit codes:** both behave as if you ran the command directly.
- **No unlock without references:** if no references are found, stash runs the command without unlocking anything.
- **New `.env` files ask first:** a `.env` file in a repository you cloned was written by someone else, and it chooses which of your secrets the command gets. So the first time a file asks for secrets, and whenever the secrets it asks for change, stash asks for Touch ID (or your master password) naming the file and every secret, even in an unlocked session. (A list too long for the prompt is printed in your terminal first.) Changing plain values like `PORT` doesn't ask again. Approve ahead of time with `stash trust .env`, and withdraw with `stash trust --remove .env` (or `stash trust --reset` for all). Templates for `stash inject -i` work the same way. With `STASH_PASSWORD` set (scripts and CI), files aren't asked about.

### `stash inject`: fill in config templates

```yaml
# config.tpl.yml (commit this)
database_url: {{ stash://db/url }}
api_key: {{ stash://openai/api-key }}
```

```sh
stash inject -i config.tpl.yml -o config.yml   # config.yml is created readable only by you
stash inject < config.tpl.yml                  # or print to stdout
```

If any reference is missing, nothing is written. Existing files are only overwritten with `--force`.

`stash get` also accepts a reference: `stash get stash://github/token`.

### Replace a leaked key

```sh
stash rotate github/token             # step by step: revoke, make a new key, paste it
stash rotate github/token --revoked   # later, once the old key is revoked
stash rotate github/token --undo      # the new key doesn't work: put the old one back
stash rotate                          # rotations you haven't finished
```

In the Mac app, choose **Replace Key…** from the secret's `…` menu. A secret with an unfinished rotation is marked in the list.

- **You make and revoke keys at the provider;** stash never contacts it. A leak ends when the old key is revoked, so stash keeps the rotation unfinished until you say it is.
- **The old key is kept** as `github/token#value-before-rotation`, and deleted 3 days after you confirm it's revoked. While a rotation is unfinished, the item can't be deleted or overwritten. It can't be rotated again until the old key is deleted; if the new key leaks before then, revoke it and use `stash edit github/token --password`.
- **It shows where the key was used,** as far as the audit log knows. That leaves out what you ran yourself, so it also gives you a `grep` for your projects.
- **Key pairs change together.** Keep the ID as a field on the secret (`stash edit aws/key --set 'access key id=AKIA…'`), and `stash rotate` asks for both.
- **From another program,** without the new key being shown to you or an AI agent:
  ```sh
  aws iam create-access-key --user-name deploy --output json \
    --query 'AccessKey.{value: SecretAccessKey, "access key id": AccessKeyId}' \
    | stash rotate aws/key --json
  ```
- **Touch ID each time.** Replacing a secret's value changes the key your commands use, so an unlocked session isn't enough. That goes for `stash edit --password`, `stash add --force`, and `stash rm` on a secret too, which don't keep the old value. So does turning a secret into a login, or renaming one in the Mac app, since either would let its key be replaced afterwards without asking.
- **Save the provider's key page** with `stash edit github/token --set 'key page=https://github.com/settings/tokens'`, and `stash rotate` shows it.

### Payment cards and bank accounts

```sh
stash add cards/visa --card --cardholder "Samus Aran" --expiry 08/27   # asks for the number and security code
stash add banks/chase --bank --bank-name Chase --routing 021000021 --account-type checking
stash get cards/visa            # the card number
stash get cards/visa#cvv        # also #expiry, #name, #zip
stash ls --long                 # "Visa •••• 4242 · 08/27"
```

- **Typos are caught before they're saved.** Card numbers must pass their Luhn checksum and match the brand's length, and expiry must be a real MM/YY no more than 20 years away (an expired card gets a warning but can be kept). Routing numbers are checked with the ABA checksum and IBANs with mod-97.
- **Last four only in lists.** `show`, `ls --long`, and the app show just the last four digits until you reveal. In the app, a card gets a card face.
- **Off-limits to AI agents by default.** `stash mcp` won't list or use cards and bank accounts unless you start it with `--allow-payments`. Blocked attempts go in the audit log.

### SSH keys and git commit signing

Keep SSH keys in the vault instead of `~/.ssh`. The stash SSH agent hands them to `ssh` and `git`, and every signature asks for Touch ID.

```sh
stash ssh generate ssh/github            # a new Ed25519 key; prints the public key for GitHub
stash ssh import ssh/work ~/.ssh/id_ed25519   # or move an existing key in (asks for its passphrase)
stash ssh install                        # run the agent at login, and print the ~/.ssh/config line
stash ssh git-setup ssh/github --global  # sign every commit and tag with it
```

Then add the `IdentityAgent` line that `install` prints to the top of `~/.ssh/config`, and `ssh`, `git push`, and `git commit` use your stash keys.

- **Touch ID per signature,** on a prompt that names the key, what it's for ("log in as git", "sign a git commit"), and the process asking.
- **Private keys never leave stash.** Not to disk, not to AI agents: `stash mcp` refuses SSH keys outright, since commands that need them get them through the agent.
- **Ed25519 keys,** in OpenSSH's format. Keys made by stash work with `ssh-keygen`, and `ssh-keygen` keys (including passphrase-protected ones) import into stash.
- **Every signature is logged** in the audit log (`stash audit`), by key name.

### Browser autofill

Fill sign-in forms and checkout pages from the vault, in Chrome, Brave, Edge, Arc, and Firefox.

```sh
stash browser install     # connects your browsers, then shows how to load the extension
```

Click the stash icon in the toolbar (or press ⌘⇧L) on a page: you'll see the logins saved for that site, plus your cards and bank accounts. Pick one and stash fills it in.

- **Logins only fill on their own site.** `github.com.evil.io` never gets your GitHub password; it isn't even suggested. Pages must be https (except `localhost`).
- **Every card or bank fill asks for Touch ID,** on a prompt that names the card and the site.
- **Nothing fills by itself.** Only your click in the stash popup fills a page, and the extension can only touch the tab you clicked it on. Hidden fields are never filled.
- **2FA codes too:** on a sign-in page's 2FA step, the same pick fills the current code.
- **No secrets in the browser.** The extension holds no data; it asks the vault for one item at a time, right before filling.

**Optional: stash in sign-in fields, and saving logins.** In the extension's Settings, turn on *Show stash in sign-in fields*. A stash icon then appears in username and password fields, and after you sign in or sign up, stash offers to save the login (or to update a password you changed, keeping the old one in the item). At checkout, it offers to save a new card (with Touch ID). It's off by default because it needs access to the sites you visit; with it off, stash only touches the tab whose toolbar button you click.

A web page can cover or move things inside it, so stash asks for Touch ID on a login picked in the page unless your browser confirms its menu was in plain view and you're on exactly the website the login is saved for (a login for `example.com` asks on `www.example.com`). Firefox can't confirm that, so there it asks every time. The toolbar button works as before.

### Logins, notes, and passwords

Items come in three kinds: a single **secret** (an API token), a **login** (username, password, website, optional 2FA), or a **note**.

```sh
stash add github --login --username octocat --url https://github.com --generate
stash add github --login --otp           # type the password, then paste the 2FA secret
stash add notes/wifi --note

stash show github                        # fields, with passwords and codes hidden
stash show github --reveal
stash ls --long                          # kind, username, website, 2FA for every item

stash edit github --generate             # new random password
stash edit github --otp                  # add or replace 2FA
stash edit github --clear-history        # clear its password history
stash edit github --set recovery-email=me@example.com --unset website

stash generate --length 32 --no-symbols  # just a password
```

**Reference one field with `#`:**
- `stash://github` is a login's password, so existing references keep working.
- `stash://github#username` is its username.
- `stash://github#otp` is the **current 2FA code**.

These work everywhere references do: `stash get github#username`, `.env` files for `stash run`, `stash inject` templates, and the MCP server.

Passwords, 2FA secrets, and notes are only ever read from a hidden prompt or stdin, never from flags, so they stay out of your shell history.
- **`--set` is for visible fields only.** It refuses password, 2FA, and notes fields, plus common secret-sounding labels like `token`, `api key`, `client secret`, and `pin`. That label check is a safety net, not a guarantee: never put a secret value on the command line. Store it as its own item and reference it.
- **`--set` on a secret keeps it a secret.** An API key with a `scope` field is still an API key. Only `--username`, `--url`, and `--otp` turn an item into a login.
- **The note prompt reads one line.** Pipe multi-line notes in instead: `stash add notes/x --note < notes.txt`.
- **Generated passwords** use the OS random number generator with uniform sampling and always include each enabled character type. Symbols like `$` and `#` mean something in shells and some `.env` parsers, so quote them, or use `--no-symbols`.
- **Older vaults need one upgrade.** A vault made before v0.6 can store logins and notes once you've unlocked it with your master password once. Until then, stash asks you to.

### Clipboard and 2FA codes

- **`stash get <name> --copy`** puts a secret on the clipboard instead of printing it.
  - On macOS, it's marked concealed so clipboard-history apps skip it, and it stays on this Mac (no Universal Clipboard), just like copies from the app.
  - It's cleared after 30 seconds, but only if the clipboard still holds that secret, so something you've copied since is left alone.
  - `STASH_CLIPBOARD_TIMEOUT` changes the delay, and `0` keeps the value.
- **`stash otp <name>`** prints the current 2FA code, from a 2FA secret or a login's 2FA field. Add `--copy` to copy it instead.
  - **Adding a 2FA item:** store either the `otpauth://totp/...` URI from the 2FA setup QR code or the base32 secret shown under "can't scan it?", with `stash add github/2fa`.
  - **Code formats:** 6–8 digits, any period, and SHA-1, SHA-256, or SHA-512, checked against the RFC 6238 test vectors.

## AI and MCP integration

`stash mcp` is an MCP server that lets AI agents like Claude Code and Cursor *use* your secrets without the values going into their context. A command written to transform a secret (base64, say) can still leak it in that form, so read what you approve; the [threat model](docs/threat-model.md) covers this.

```sh
# Claude Code
claude mcp add stash -- stash mcp --allow 'github/*' --allow 'openai/*'
```

```json
// Other MCP clients
{ "mcpServers": { "stash": { "command": "stash", "args": ["mcp", "--allow", "github/*"] } } }
```

| Tool | What the agent gets |
|---|---|
| `list_secrets` | Names of the secrets it's allowed to use. Never values |
| `run_with_secrets` | Runs a command with `stash://` env vars filled in, and gets back the exit code and output, with secret values replaced by `<concealed by stash>` |
| `request_secret` | A raw value. Only offered with `--allow-reveal` |

**You approve every use with your fingerprint.** Each `run_with_secrets` call (and each reveal) shows a Touch ID prompt with the whole request, for example: *stash is trying to let claude-code run \`/opt/homebrew/bin/npm test\` with github/token as GITHUB_TOKEN, in /Users/you/app, for up to 120s*. That includes the program's full path, the directory, and every variable the agent sets. Requests too long to show in full are refused, and so are variables like `PATH` or `NODE_OPTIONS` that could quietly change what runs. The agent can't answer or fake that dialog. Cancel it, and the command never runs.

| Option | What it does |
|---|---|
| `--allow <pattern>` | Only let agents touch matching items (`*` matches anything, repeatable). Anything else is refused before any prompt. An allowed login's fields are all reachable (`#username`, `#notes`, `#otp`, `#recovery-codes`), so keep anything an agent shouldn't see in a separate item |
| `--allow-reveal` | Offer `request_secret`. Off by default; prefer `run_with_secrets` |
| `--allow-payments` | Let agents use payment cards and bank accounts. Off by default; most agents never need them |
| `--no-approval` | Skip the Touch ID approvals. Only for headless setups that use `STASH_PASSWORD` |

More safeguards:
- **No shell session.** The MCP server never creates or reuses one, so the agent's own shell commands can't read your vault either. It keeps the key in its own memory and forgets it after 10 idle minutes.
- **A clean environment for commands.** Commands get no stdin, and they're killed after a timeout (120 s by default, 900 s at most).
- **Nothing keeps running with your secrets.** When a command ends, stash stops anything it left running, even processes it detached with `nohup` or `setsid`, and says so in the result.
- **An encrypted audit log.** Every request from an AI agent, the browser, or an SSH client (who, what, which secret names, approved/denied/blocked, exit code) goes to `~/.stash/audit.log`. What you do yourself, in the apps or the terminal, isn't logged. It never holds values, and each entry is encrypted to the vault, so the names of your secrets and sites aren't readable without unlocking. View it with `stash audit` (`--json` for one JSON object per line).

## Security model

- **Vault:** one SQLite file at `~/.stash/vault.db`. Each item is encrypted separately with XChaCha20-Poly1305. Secret names are encrypted too, so the file doesn't reveal which services you use. A MAC over the whole vault detects items being removed, added, or rolled back.
- **Keys:** the master password goes through Argon2id (256 MiB) to produce a key-encryption key. That wraps two random 256-bit keys: the *main key* for everyday items, and a *sensitive key* that alone can read card numbers, CVVs, PINs, bank account numbers, and SSH private keys. Sessions only ever hold the main key, so those always need a fresh Touch ID or the master password.
- **Changing keys:** `stash passwd` changes the master password and replaces both keys (re-encrypting everything), so an old copy of the vault with an old password opens nothing current. `stash rekey` replaces the keys alone.
- **Touch ID:** the vault's keys are encrypted to a Secure Enclave key that only works after a fingerprint match (`biometryCurrentSet`). The Secure Enclave key never leaves the chip, and no Keychain entitlements or code signing are needed. If someone adds or removes a fingerprint, Touch ID unlock stops working until you run `stash touchid enable` again.
- **Sessions:** each unlocked shell gets its own small agent, started by the unlock itself and given the main key over a private channel, never through a socket another program could listen on. It keeps the key only in memory, answers only that shell's commands, and exits when the session ends.
- **Memory:** secrets are wiped from memory after use (`zeroize`) and never logged.
- **Audit log:** requests from AI agents, the browser, and SSH clients are logged by name, never by value, and each entry is encrypted so only an unlocked vault can read it.
- **Files from other people:** a `.env` file or template that asks for secrets needs your approval the first time, so a cloned repository can't choose which of your secrets it gets.
- **Threat model:** see [docs/threat-model.md](docs/threat-model.md), including what `stash` does *not* protect against, such as malware already running as your user.

## Architecture

```
stash
├── crates/stash-core      crypto, vault format, items, site matching
├── crates/stash-cli       the `stash` command: CLI, session agent, MCP server,
│                          SSH agent, browser bridge (native host), app backend
├── swift/stash-touchid    small Swift helper: Touch ID + Secure Enclave via CryptoKit
├── macos/StashApp         the Mac app (SwiftUI); UI only, it talks to `stash app-server`
├── browser/extension      the browser extension (Chrome, Brave, Edge, Arc, Firefox)
├── crates/stash-ffi       a small C interface to stash-core, for the iPhone app
└── ios/                   the iPhone app (SwiftUI); shares the Mac app's card views
```

Rust handles everything that is security-critical: the vault, keys, and every decision about who gets what. On the Mac, the Swift helper only does the Touch ID and Secure Enclave work, and the app and browser extension never hold the vault key; they talk to `stash` over pipes. The iPhone app links the same Rust code directly, and holds the keys only while it's unlocked.

## Roadmap

| Version | Scope |
|---|---|
| v0.1 ✅ | Encrypted vault, CLI (`init`/`add`/`get`/`ls`/`rm`), master password |
| v0.2 ✅ | Touch ID unlock + agent sessions |
| v0.3 ✅ | `stash://` references, `run`, `inject` |
| v0.4 ✅ | MCP server with Touch ID approvals, allowlists, and an audit log; sessions scoped to your shell |
| v0.5 ✅ | `stash get --copy` with a self-clearing clipboard, 2FA (TOTP) codes |
| v0.6 ✅ | 1Password-style items: logins with username, password, URL, 2FA, and notes; `#field` references; password generator |
| v0.7 ✅ | **The stash Mac app:** menu bar, Quick Access (⇧⌘Space), vault browser and editor, Touch ID, concealed clipboard. Ships the CLI and helpers inside `stash.app` |
| v0.7.1 ✅ | 1Password-style redesign, bundled brand fonts, 2FA QR scanning and authenticator QR export |
| v0.8 ✅ | **Payment cards** (card face, brand and checksum validation) and **bank accounts** (routing and IBAN validation), kept away from AI agents by default |
| v0.9 ✅ | **SSH keys:** an SSH agent with Touch ID per signature, git commit signing, Ed25519 generate and import |
| v0.10 ✅ | **Browser autofill** for logins, 2FA codes, cards, and bank accounts in Chrome, Brave, Edge, Arc, and Firefox, with Touch ID for every payment fill. See the [design](docs/design/autofill.md) |
| v0.11 ✅ | Autofill (opt-in): a stash icon in sign-in fields, and saving new logins and changed passwords |
| v0.12 ✅ | **Security:** vault format 3 (a separate key for cards, bank accounts, and SSH keys; tamper detection for the whole vault), `stash passwd` and `stash rekey`, stronger Argon2id |
| v0.13 ✅ | Saving new cards at checkout (opt-in, Touch ID to save) |
| v0.14 ✅ | Hardening: new or changed `.env` files and templates need a fresh approval (`stash trust`), an encrypted audit log |
| v0.15 ✅ | Hardening: sessions pause while AI agents run (`stash agents`), concealed CLI clipboard copies, MCP commands can't leave processes running with your secrets |
| v0.16 ✅ | Touch ID prompts show the stash icon and name, wherever the request comes from |
| v0.16.1 ✅ | New Item asks what you're saving first; locking stays locked |
| v0.17 ✅ | A new item always shows up: if the list you're on wouldn't show it, the app switches to its category |
| v0.18 ✅ | Import from Chrome, Safari, Firefox, 1Password, Bitwarden, and other password managers (`stash import`, File → Import in the app) |
| v0.19 ✅ | **The stash iPhone app:** your logins, cards, and bank accounts on your iPhone, with Face ID, 2FA codes, and QR setup (`stash export --phone`, or make a vault on the phone) |
| v0.20 ✅ | **Security fixes** for sessions, AI agent approvals, the vault file, `.env` approvals, and the browser (see the [advisory](https://github.com/Mrlopez62/stash/security/advisories/GHSA-g37r-wj8h-88m5)); scan a card with the Mac or iPhone camera; recovery codes |
| v0.21 | Safari (needs a signed release); syncing the phone with the Mac |
| v0.x | A configurable Quick Access shortcut, launch at login, a signed and notarized download |
| Later | Encrypted sync (iCloud Drive or Git), Linux support |

## How it compares

| | stash | 1Password | Bitwarden | KeePassXC | pass / gopass |
|---|---|---|---|---|---|
| Price | Free | Paid | Free tier / paid | Free | Free |
| Independent security audit | ❌ not yet | ✅ | ✅ | ✅ | — |
| Platforms | macOS (CLI also builds on Linux) | All | All | Windows, macOS, Linux | macOS, Linux |
| Phone | iPhone: logins, cards, and bank accounts | ✅ | ✅ | Third-party apps | Third-party apps |
| Data stays local | ✅ | ❌ (cloud) | ❌ unless self-hosted | ✅ | ✅ |
| Touch ID in the CLI | ✅ | ✅ | Partial | App only | ❌ |
| Secret references + `run` | ✅ | ✅ | Partial (Secrets Manager) | ❌ | ❌ |
| Secrets for AI agents | ✅ MCP server, Touch ID for every use | Not over MCP, by design | Official MCP server (no per-use approval that we know of) | ❌ | ❌ |
| SSH agent + git signing | ✅ Touch ID per signature | ✅ | ✅ | ✅ SSH agent | ❌ |
| Browser autofill | ✅ Touch ID per payment | ✅ | ✅ | ✅ | Via plugins |

This is our best reading of each project as of October 2026. If something here is wrong, please [open an issue](https://github.com/Mrlopez62/stash/issues).

**Why not just use one of those?** If you need an audited manager today, or cross-platform support, they're the better choice, and KeePassXC and Bitwarden are excellent free options. stash is for developers on a Mac who want 1Password's `op run` workflow for free, with a fingerprint for every sensitive use (each SSH signature, payment fill, and AI-agent request), and a design built around one specific threat: a program or AI agent running as you.

## Brand

The logo, colors, and type are documented in [docs/brand](docs/brand/README.md).

## Contributing

Contributions are welcome! Start with [CONTRIBUTING.md](docs/CONTRIBUTING.md). In short: branch from `main` and open pull requests against `main`.

Report security issues privately as described in [SECURITY.md](docs/SECURITY.md). Please don't open public issues for them.

## License

[MIT](LICENSE)

Visa and Mastercard names and logos are trademarks of their owners, shown only to identify a card's network. stash isn't affiliated with or endorsed by them.
