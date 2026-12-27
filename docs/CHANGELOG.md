# Changelog

All notable changes to stash. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may change behavior).

## [Unreleased]

### Added
- **`stash rotate` replaces a leaked API key or token** and keeps track of the old one. It tells you to revoke a leaked key first, shows where the audit log saw it used, takes the new key, and keeps the old one until you confirm it's revoked at the provider (`--revoked`), then deletes it 3 days later. `--undo` puts the old key back if the new one doesn't work, and `stash rotate` alone lists unfinished rotations. It replaces a key pair's ID along with its secret, and can take the new key from another program, with `--json` for a pair. While a rotation is unfinished, the item can't be deleted or overwritten. It can't be rotated again until its old key is deleted.
- **Replace Key in the Mac app,** in a secret's `…` menu, does the same step by step. A secret whose old key isn't confirmed revoked is marked in the list, and its details show the old key with buttons to finish or undo.
- **A `key page` for secrets:** the https address where you manage a key, which `stash rotate` shows and the Mac app can open.
- **Password Check in the Mac app.** A new sidebar list shows logins whose passwords are weak, reused, or a small variation of another's, and each of those logins says why, with links to change it. You can dismiss a warning; it comes back if you change the password or it turns up in a breach. Everything is checked on your Mac.
- **A breach check, off until you turn it on.** stash can ask [Have I Been Pwned](https://haveibeenpwned.com/Passwords) whether your passwords have leaked. It sends the first 5 characters of each password's hash, never the password or the full hash. It's the only thing that makes stash contact an outside service.
- **Password history.** A login keeps its last 5 replaced passwords and when each was replaced, whether you changed it in the app, the terminal, or the browser. They stay hidden until revealed, and you can clear them. `stash show --reveal` lists them, and `stash edit --clear-history` forgets them. Replacing a login with `stash add --login --force` keeps its history. They're never exported to the iPhone.
- **Use the Mac app's item list from the keyboard.** Tab to the list or click an item, then use the up and down arrows to move, Return to copy the item's password or main value (⇧Return for its username, ⌥Return for its 2FA code), and Escape to close it. VoiceOver reads each item as one button, with its copy actions.

### Changed
- **Replacing a secret's value takes Touch ID (or your master password), even in an unlocked session.** `stash edit --password`, `stash edit --generate`, `stash add --force`, and the Mac app's editor now ask once before changing a key your commands use, and say that the old value isn't kept. Logins and scripts using `STASH_PASSWORD` work as before.
- **Deleting a secret takes Touch ID (or your master password) too,** with `stash rm` or in the Mac app. Otherwise, deleting a key and adding another under its name would replace it without asking. For the same reason, it's needed to turn a secret into a login (`stash edit --username`, `--url`, or `--otp`) or to rename one in the Mac app.
- **A login's `previous password` field** moves into its password history the next time its password changes. `stash://github#previous-password` still works, and gives the last one replaced. Older versions of stash can open these logins, but editing one with them drops its history.
- **The Mac app catches up when you come back to it,** so a login you changed in the browser or a terminal shows its new details right away.
- **iPhone forms and the lock screen keep a label above each field,** so you can tell what each one holds once it's filled in. The hints in empty fields are darker, too, and VoiceOver names each field, filled or not.
- **One prompt instead of two when a new request also uses a card.** In an unlocked session, `stash run` and `stash inject` with a new or changed file that asks for a card, bank account, or SSH key, `stash import` with cards or bank accounts, and `stash export --phone` asked for Touch ID (or your master password) twice in a row. Now one prompt covers both, and it starts by saying it uses a card, bank account, or SSH key. Declining it stops the command, so a declined import adds nothing. Before, declining only the cards still imported the rest.
- **`STASH_PASSWORD` that isn't valid text is an error.** Before, stash ignored it and asked in the terminal.

### Fixed
- **The iPhone app's logo is drawn whole.** A dark notch cut through its keyhole.
- **"Save", "Scan Card", and the unlock arrow on the iPhone, and the outline around the field you're typing in on the Mac, are easy to see in light mode.**
- **Copying from the Mac app's item list asks for your master password when it's needed.** For a card or bank account without Touch ID, the copy button did nothing, because the prompt and any error went to Quick Access instead.
- **The Mac app always shows the item you picked last,** even if an earlier one was slow to load.
- **An empty category in the Mac app says so,** like "No SSH keys yet", instead of "No items match “”".
- **`stash import` keeps the export when something in it wasn't imported.** With `--delete-file`, stash deleted the file even if cards were left out, an item couldn't be saved, or it held something stash doesn't import, like an SSH key, and that could be your only copy. Now it keeps the file, says how many items weren't imported or only partly, and reminds you to delete it later. Without the option, it does the same instead of asking. Empty rows don't count, and neither do old passwords, dates, tags, and favorites.
- **Imports say what they leave out of each item.** Passkeys, attached files, extra websites, custom fields on cards, fields with a repeated name, and columns stash doesn't know were dropped without a word. Now `stash import`, `--dry-run`, and the Mac app's review name them.
- **Imports bring over a row with only a 2FA secret,** which was skipped as empty, and the whole of a 1Password address, not just one line of it.
- **A revealed value in the Mac app stays up for its full 30 seconds.** Before, hiding a value and revealing it again soon after could hide it early.

## [0.20.0] - 2026-12-20

This release fixes six security weaknesses: see [GHSA-g37r-wj8h-88m5](https://github.com/Mrlopez62/stash/security/advisories/GHSA-g37r-wj8h-88m5). After upgrading, run `stash lock` once, then `stash browser install` and reload the extension.

### Added
- **Scan a card on the iPhone.** When adding a card, point the camera at its front to fill in the number, expiry, and name, then check them, add the security code, and save. Nothing is saved until you do, the camera is on only while scanning, and no picture is kept.
- **Scan a card on the Mac.** When adding a card, use the Mac's camera (or a nearby iPhone, through Continuity Camera), or paste or drop a photo of its front, to fill in the number, expiry, and name. Nothing is saved until you check them and save, and no picture is kept.
- **Both read cards the same way,** through stash's core: a number only when it passes the card checks using every printed group, the date after "VALID THRU", "EXP", and similar labels (or else the latest one that hasn't passed), and a name only when exactly one line reads as one. Anything the text leaves in doubt is left blank. The security code, PIN, and ZIP are never read.
- **Recovery codes for logins,** in the Mac and iPhone apps. Paste the backup codes a site gives you with 2FA, one per line, when adding or editing a login. They stay hidden until revealed, and each has its own copy button. From the terminal, `stash://github#recovery-codes` reads them. `stash export --phone --logins` leaves them on your Mac.

### Changed
- **A picture dropped or pasted to scan a 2FA QR code is read only from this Mac.** stash reads the picture's own data or a picture file, and never fetches a copied or dragged web address. A dropped file stash can't read now says so, instead of doing nothing.
- **A declined prompt in the browser pauses all of its prompts.** For 10 seconds after you decline any browser autofill prompt, stash shows no other, including unlocks for login fills. Before, only payment fills paused. Login fills that need no prompt still work.
- **`stash mcp` pauses after a declined prompt.** For 10 seconds after you decline an AI agent's request, its next requests are refused without a prompt, as the SSH agent and browser already do, so an agent can't keep asking until you approve out of habit.
- **The Mac app asks for your master password when Touch ID can't be used** to show, copy, add, change, or import a card, bank account, or SSH key: when Touch ID isn't set up, or after too many failed attempts. The prompt names what it's for, opens in the main window or in Quick Access, and asks again each time. Before, it showed an error and there was no way in.
- **Locking clears every part of the Mac app.** When the vault locks, Quick Access forgets its item list too, and an open editor or import sheet closes.

### Fixed
- **The menu in sign-in fields and the save prompt work in current Chrome again.** Chrome now gives the extension a random address for those pages, so stash didn't recognize its own menu and it showed "Something went wrong".
- **A card's expiry is checked against today's calendar year.** Around New Year, stash could count the year from seconds since 1970 and be a day out, so a card expiring this year might be refused or allowed for a day.
- **Mac app errors no longer vanish.** A failed reveal, copy, or 2FA code in the main window now shows a dismissable message, and Quick Access shows its own. Before, nothing appeared.
- **A new item follows the same rules as an edit,** from the Mac and iPhone apps, the CLI, and the browser. One with two fields of the same name (`password` and `Password`), or a card color stash doesn't have, is refused, as an edit already refused it. Blank fields are left out. Imports and `stash export --phone` still copy items as they are.
- **The iPhone app adds items the way the Mac app does,** so a field the Mac app allows is no longer refused with "can't be added on this iPhone".
- **A bank account's IBAN row in the Mac app showed the account number's last four digits** when the account has both. Each hidden number now shows its own last four, or only dots when an account saved by an older version doesn't say. Card faces, lists, and the browser's "already saved" check for cards now use the summary's facts (brand, last four, expiry) instead of reading them back out of its text.
- **`stash export --phone` keeps a card's color.** Before, the phone vault left it out and counted the card as having custom fields left behind.
- **A card or bank field is recognized however its label is written.** A CVV added as `CVV` or a PIN as `Pin` is now always stored hidden, as `cvv` and `pin` were. Before, `stash show` could print it.
- **2FA is found the same way everywhere:** an item's first 2FA field, whatever it's called, or a secret's own value. A text field called `otp` no longer hides a login's real 2FA from `stash otp` and the Mac app, and the Mac app now offers to copy the code of a secret holding an `otpauth://` link, from the list and Quick Access. A secret holding a bare 2FA secret still works with `stash otp`, but the app doesn't offer it, since ordinary passwords can look the same.
- **New items are named the same way everywhere.** The Mac and iPhone apps now ask stash's core for a new item's name, as the browser and imports already did. The iPhone app names a login for `accounts.github.com` `github.com` at the top level, as the browser does, where it gave `logins/accounts`. Items you already have keep their names. The Mac app's name for a scanned 2FA QR code is now always one stash accepts. Before, an issuer like "Ünion Bank" suggested `ünion-bank`, which saving then refused.
- **Field aliases only work in their kind of item.** `#pan`, `#cvc`, and `#zip` name card fields, and `#routing`, `#account`, and `#bic` bank fields. Before, `#pan` could also find a login's field called `number`.

### Security
- **The vault key never goes to a listening program.** After an unlock, `stash` handed the main key to whatever listened on `~/.stash/agent.sock`, if the kernel said it was the `stash` program. A program could get around that by sharing the socket with a child and then turning into `stash`, and so receive the key to every everyday item. The unlocking command now starts the session agent itself and gives it the key over a private channel, and no socket accepts keys at all. Each shell's session has its own agent, which also ends when the shell closes. On Linux, the session agent is now protected from debuggers like every other stash process. After upgrading, run `stash lock` once to end a session left by the old version.
- **AI agent approvals show the whole request.** The `run_with_secrets` prompt left out the directory and the plain variables an agent set, so an agent could make a harmless-looking command run its own program or send your token elsewhere. The prompt now shows the program's full path, every argument and variable, the directory, and which variable gets which secret, with hidden characters spelled out. The program is found on the server's `PATH`, never the agent's. With secrets, a request whose prompt would be over 500 characters, counting the agent's name and what started it, is refused instead of shortened, and so are variables that change which program runs, where it connects, or which certificates it trusts, like `PATH`, `NODE_OPTIONS`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, and `EDITOR`. If your network needs a custom certificate bundle, set it where the AI agent's server starts, not in the request. The audit log keeps the full command, directory, and variable names.
- **A vault file with anything planted in its structure is refused.** Someone who could write to your vault file, without any key, could add a database trigger that deleted or rolled back items the next time you saved, and stash then signed the result as genuine. stash now opens only a file with exactly the tables it creates, checks again before every write, and never runs triggers. `stash passwd` and `stash rekey` also check that no item went missing before deleting their safety copy.
- **A `.env` file or template can't disguise its approval.** The prompt named three secrets and then "and 2 more", counting repeats, so a cloned repository could hide the one it wanted by asking for a harmless one three times. Every secret is now listed once, with the total if there are more than three (with several files, including one a later file overrides), and a list too long for the dialog is printed in the terminal first, and then needs a second approval: unlocking through a dialog that was cut short doesn't count. File names are quoted, and hidden characters in them are spelled out on every prompt, so a name can't add lines to it or reverse its text.
- **A program can't pass itself off as your browser.** On macOS, the check for which browser started `stash native-host` read text printed by `codesign`, which includes the program's path. A program with no Apple-issued signature, in a folder whose name held the right lines, passed as Google Chrome and could ask for your logins. macOS now enforces the rule itself: a Developer ID signature issued by Apple, from a listed maker, for a listed browser. Browser helpers are held to the same rule.
- **A web page can't borrow your click to take or change a login.** With *Show stash in sign-in fields* on, a page could cover stash's menu or slide it under your pointer, so a click meant for something else filled a login, even on a sibling site like `pages.example.com`. A pick in the page now reuses an unlock only on exactly the saved website, and only if the browser confirms the menu was in plain view for half a second. Otherwise stash asks for Touch ID, naming the login and the site. Saving a login from a page follows the same rule, and a click replaces a password only if its prompt said *Update*, on exactly the login's saved website, with stash unlocked. Otherwise (a prompt that said *Save*, as it does when stash was locked, a sibling site, or stash locked when you clicked), replacing one asks for Touch ID, naming the login. You'll see more prompts in Firefox, which can't confirm it, and on addresses like `www.example.com` when the login is saved for `example.com`. The toolbar button is unchanged. Run `stash browser install` and reload the extension after upgrading; an older extension's fills always ask.
- **Post-quantum protection where stash uses public-key encryption**, so copies taken today can't be read by a future quantum computer. Each uses a hybrid that keeps the classical algorithm, so breaking it needs both broken. See `docs/design/post-quantum.md`.
  - **The audit log** is sealed with X-Wing (X25519 + ML-KEM-768). Older entries still open, and `stash audit` reseals them.
  - **Touch ID** (macOS 26 or later) wraps the vault's keys under both a P-256 and an ML-KEM-768 Secure Enclave key. Existing Touch ID data moves over after your next Touch ID unlock, without an extra prompt. `stash touchid status` shows which kind you have.
  - **Face ID on the iPhone** (iOS 26 or later) works the same way, and moves over after your next Face ID unlock.
- The vault format doesn't change: it was already all symmetric (Argon2id, 256-bit XChaCha20-Poly1305), which stays secure. SSH keys stay Ed25519, which is what servers and forges accept today.

## [0.19.0] - 2026-11-03

### Added
- **The stash iPhone app.** Your cards and bank accounts on your iPhone: Face ID to unlock, the Mac app's card face, tap to reveal a number or security code, and copies that stay on the phone and clear after a minute. It locks when you leave it and hides from the app switcher. A vault from your Mac is read-only there.
- **Skip the Mac file.** Tap Skip on the iPhone's first screen to make a vault on the phone, with its own password and Face ID, and add, edit, or delete cards and bank accounts there. It's the only copy: it isn't backed up or synced. Opening a file from your Mac later asks before replacing it.
- **Logins on the iPhone.** Add, edit, and delete them in a vault made on the phone, with a password generator, 2FA codes, and search. `stash export --phone --logins` brings them from your Mac; without that flag, an export still holds only cards and bank accounts. Exports copy only standard fields, never notes or custom fields.
- **Cards that catch the light.** On the iPhone, a card at rest has no shine. Move the phone and light slides across it: a soft bloom, a long streak with a faint prism, and the edge catching the light. Held still, it fades out. Off with Reduce Motion. Motion readings stay in the app and aren't stored.
- **Expiry dates are checked as you type.** An impossible month, or a year more than 20 years away, is refused by the vault everywhere and flagged in the Mac and iPhone forms. An expired card gets a warning but can still be saved. Valid numbers and dates show a green check.
- **Scan 2FA QR codes.** When adding or editing a login on the iPhone, scan the QR code a site shows to set up its 2FA codes, or paste the key.
- **Card colors.** Choose graphite, midnight, forest, plum, oxblood, copper, or titanium for any card on the iPhone.
- **iPhone settings.** A Settings screen holds Face ID, replacing the vault, and removing it. stash asks before turning Face ID on, and the password generator lets you choose the length and turn off symbols for sites that refuse them.
- **An unlock animation.** In one motion, the stash mark's prompt slides into the keyhole as it turns, and light opens outward from the keyhole to reveal the vault. A quick fade with Reduce Motion.
- **Real network logos.** Visa and Mastercard cards show their logos on the card and under the card number as you type it, on the Mac and iPhone. Card numbers group into fours as you type on the iPhone.
- **`stash export --phone FILE.stashvault`** writes a separate encrypted vault with only your cards and bank accounts, under a password you choose for the phone (Touch ID or the master password first). Open it on the iPhone through AirDrop, the Files app, or Finder.
- **`crates/stash-ffi`**, a small C interface to the vault, so the iPhone app uses the same Rust code and vault format as the Mac. `scripts/ios-build.sh` builds the app for the simulator, `scripts/ios-install.sh` installs it on your iPhone with your own Apple ID, and CI builds it.

### Changed
- **The Mac list shows which account or card each row is.** A Details column (username, or `Visa •••• 4242`) replaces the Kind column, and stays visible with the detail panel open; the icon already shows the kind.
- **Amber is reserved for what matters,** as the brand guide says: the primary action, the selection, the keyhole. API keys no longer get amber tiles, and the iPhone's icons are neutral.
- **Muted text in light mode is darker,** and now passes 4.5:1 contrast on every background, in the Mac app, the iPhone app, and the browser extension.
- The iPhone app uses the real wordmark.

### Fixed
- List rows in the Mac app no longer have notched corners on recent macOS.

## [0.18.0] - 2026-10-21

### Added
- **Import from other password managers.** `stash import FILE` reads exports from Chrome, Brave, Edge, and Arc (CSV), Safari and Apple Passwords (CSV), Firefox (CSV), 1Password (`.1pux`), Bitwarden (JSON and CSV), and other CSVs with the usual columns (LastPass, Proton Pass, Dashlane). Logins bring their usernames, websites, notes, extra fields, and 2FA; cards and bank accounts are validated like ones you add; anything that can't come in is listed with the reason. `--dry-run` shows names and kinds without importing.
- **File → Import Passwords… (⇧⌘I) in the Mac app**, and an Import button on an empty vault: review every item with a checkbox, import the ones you keep, then delete the export file from the same window.
- Nothing in your vault is ever replaced: identical items are left alone (also under a `-2` name from an earlier import), and a different item with a taken name gets a `-2` name.
- 1Password's Password and API Credential items come in as secrets. If you decline Touch ID for cards and bank accounts, the rest is still imported and they're listed as left out.
- In the app, the import is refused if the file changed after you reviewed it, and imported items are shown even if the list was filtered to another category.
- The export holds every password in plain text: stash reads it once, never copies it, and offers to delete it (`--delete-file`). The CLI asks for Touch ID or the master password even in an unlocked session, since an import writes many items at once.

## [0.17.0] - 2026-10-21

### Changed
- **A new item always shows up in the list.** In the Mac app, if the list you're on wouldn't show an item you just created (say, a login made while viewing SSH Keys, or one outside the folder you're in), the app switches to that item's category and selects it, with a "Saved to Logins" notice. A search that would hide it is cleared. Items made in All Items, in their own category, or in their own folder stay where you are, and editing never moves you.

### Added
- `Stash --modeltest` checks the app's behavior on sample data; CI runs it on macOS.

## [0.16.1] - 2026-10-21

### Changed
- **New Item asks what you're saving first.** In the Mac app, New Item (⌘N) opens a picker with every kind (login, secret, secure note, payment card, bank account, SSH key), each with a line about what it's for. The category you're viewing is preselected (say, Bank Account in Bank Accounts), and picking one opens that kind's own form, with a Back button to the picker. Before, New Item always opened a login form, and the other kinds hid in a small menu.

### Fixed
- **Locking the app now stays locked.** The lock screen asked for Touch ID by itself every time it appeared, so "Lock stash" led straight back into a fingerprint prompt. It now asks by itself only when the app opens; after you lock (or it locks when idle), it waits for you to click "Unlock with Touch ID".

## [0.16.0] - 2026-10-21

### Changed
- **Touch ID prompts show the stash icon and name.** The Touch ID helper is now a small app bundle (`stash-touchid.app`, named "stash"), so every fingerprint prompt, from the app, the CLI, the SSH agent, the browser, or an AI agent's request, shows the stash logo and reads "stash is trying to…" instead of a terminal icon and "stash-touchid is trying to…".
- Prompts say "unlock your vault" instead of "unlock stash", so they don't read "stash is trying to unlock stash".
- `./scripts/install.sh` installs `stash-touchid.app` next to `stash` and removes the old bare `stash-touchid`. Touch ID keeps working without enabling it again, and a bare helper from an older install still works. It also restarts the stash SSH agent if it's installed, so the running agent picks up the new helper (an agent still running the old code would no longer find a helper and couldn't sign).

## [0.15.0] - 2026-10-20

### Added
- **Sessions pause while an AI agent runs.** An AI coding agent allowed to script your terminal (macOS Automation) could type `stash` commands into a shell with an unlocked session. While a known agent is running (Claude Code, Codex, Gemini CLI, Cursor's agent, Aider, Goose, OpenCode, Amp, Copilot CLI, and others, also when run by `node` or `python`), every command asks for Touch ID again, on a prompt that says why.
- **`stash agents`** lists the AI agents running now, with each one's process ID and path (some names, like `goose`, are shared with unrelated tools), and whether sessions pause for them. `--allow-sessions` keeps sessions open anyway (after a Touch ID or master password check, stored so other programs can't set it), and `--pause-sessions` restores the default.
- **MCP commands can't leave processes running with your secrets.** When a `run_with_secrets` command ends, stash stops anything it left behind, including processes detached with `nohup`, `setsid`, or a double fork, and reports how many in the result (`stopped_background`) and the audit log.

### Changed
- **`stash get --copy` and `stash otp --copy` on macOS** mark copies concealed and transient (clipboard-history apps skip them) and keep them off your other devices, like the app, through the `stash-touchid` helper. Without the helper, they fall back to `pbcopy` with a warning.
- The Mac app's clipboard timer goes up to a minute (was two).

### Fixed
- The Mac app applied your clipboard timer setting only after you opened Settings; until then it always used 30 seconds.

## [0.14.0] - 2026-10-19

### Added
- **New `.env` files and templates ask first.** The first time `stash run --env-file` or `stash inject -i` uses a file that asks for secrets, and whenever the secrets it asks for change, stash asks for Touch ID or your master password, naming the file and the secrets, even in an unlocked session. A repository you clone can no longer pick your secrets with a `.env` file. Changing plain values doesn't ask again. When the unlock itself was a fresh Touch ID or password prompt, it counts.
- **`stash trust FILE…`** approves files ahead of time (after the same check); `--remove` withdraws an approval, and `--reset` withdraws them all.
- **`stash audit --json`** prints one JSON object per line.

### Changed
- **The audit log is encrypted.** Each entry is sealed to a key only the unlocked vault has, so the names of your secrets, your commands, and the sites you fill aren't in plain text anymore. Locked processes (the SSH agent, the browser host, the MCP server) can still add entries. `stash audit` now unlocks the vault, encrypts older plain-text entries, and also shows browser and SSH entries.
- `stash passwd` and `stash rekey` move the audit history to the new keys, and withdraw file approvals (they're asked for again).

## [0.13.0] - 2026-10-19

### Added
- **Saving cards at checkout** (with *Show stash in sign-in fields* on): after you submit a checkout form (its real submit button, not "Apply coupon" or "Back") with a card number that passes its checksum, stash offers to save the card, unless one with the same brand, last four digits, and expiry is already saved. Saving asks for Touch ID on a prompt naming the card and the site, since cards are sealed under the sensitive key. Cards are named like `cards/visa-4242`.
- **Native host requests** `check_card` (compares summaries only; never decrypts) and `save_card`.
- A pending card (number and security code) waits in memory for at most 60 seconds, and is dropped as soon as the prompt is dismissed.
- A form with both a sign-up and a card (sign up and pay) offers both.

### Fixed
- Saving logins no longer mistakes a dropdown (like a country picker) for the username.

### Known limits
- Card fields inside payment processors' frames (Stripe, Braintree) aren't captured, only checkout forms on the page itself.
- Safari still waits for a signed release.

## [0.12.0] - 2026-10-19

A security release, from an audit of how stash encrypts your data.

### Security
- **Vault format 3,** upgraded automatically on your next master-password unlock (or with `stash upgrade`), after copying the old file to `vault.db.v2-backup`:
  - **A separate key for cards, bank accounts, and SSH keys.** Their secret values are sealed under a *sensitive key* that sessions never hold; a redacted copy (cardholder, expiry, "Visa •••• 4242", SSH public keys) keeps lists working. Every use takes a fresh Touch ID or the master password, so the prompts for payment fills, SSH signatures, AI-agent requests, and `stash get cards/…` are now enforced by encryption, not just by policy.
  - **Tamper detection for the whole vault:** a MAC over every item and a write counter, checked on every open. Removing, adding, swapping, or rolling back items is now detected (before, only changes *within* an item were).
  - **New keys on upgrade**, and subkeys derived per purpose (item encryption, row ids, the vault MAC, key checks).
- **`stash passwd`** changes the master password and replaces both keys, re-encrypting every item, so an old copy of the vault with an old password opens nothing current. **`stash rekey`** replaces the keys without changing the password.
- **Stronger key derivation:** Argon2id now uses 256 MiB, 3 passes, 4 lanes (was 64 MiB, 1 lane); older vaults are re-wrapped on their next password unlock. Settings in the file are bounded before Argon2 runs, so an edited file can't make an unlock exhaust memory.
- **Touch ID carries both keys**; the helper denies debugger attach.
- **Card numbers and IBANs** are no longer copied into un-wiped memory while validating, summarizing, or normalizing.
- **`stash add --card`** asks for the cardholder, expiry, and ZIP when they aren't given as flags, keeping them out of shell history.
- **Clearer errors:** "wrong master password (or the vault's header was modified)", and a distinct error for a tampered vault.
- **Fixes from a second audit of format 3** (before release):
  - A process that unlocked before `stash passwd` or `rekey` could write with the old keys and leave the vault unopenable; every write now checks the keys still match ("unlock again") and `rekey` keeps a safety copy until the new vault verifies.
  - The vault-wide MAC is checked again under the write lock before every write, so a write can't sign over tampering done since the vault was opened; open-time checks run in one read transaction (no false "tampered" during concurrent writes).
  - The redacted copy of a card, bank account, or SSH key keeps values only from a fixed list of non-secret fields, whatever kind a client sends, and secret fields are always stored concealed (a crafted edit could otherwise have copied an SSH private key into it); the app server keeps a kept value's stored kind.
  - Unsplit card or SSH items are refused; upgrades through `stash mcp` and the SSH agent re-enroll Touch ID and end sessions too (or turn Touch ID off if they can't); backups use SQLite's `VACUUM INTO`, and a failed backup opens the old vault read-only instead of failing; `rekey` reads under the write lock; the sensitive key is dropped on every error path; the SSH agent no longer counts a password-from-the-environment unlock as approving a signature.
- **Fixes from a third audit** (also before release): a redacted copy relabeled as another kind is refused, and the app won't change a card's or SSH key's kind (either could have let an edit save hidden values under the main key); KDF strengthening, upgrades, and key replacement all run under the write lock with full checks (a concurrent rekey or a second upgrading process could otherwise lose data); the rekey safety copy is taken under the lock and removed on every failure; sessions and Touch ID follow new keys even if the post-rekey check fails.
- **The threat model** describes format 3, and corrects two claims: deleted items can survive in journals, snapshots, and backups (still encrypted), and the audit log records item names in plain text.

### Changed
- In the Mac app, revealing or editing a card, bank account, or SSH key asks for Touch ID each time. The app keeps only the main key.

## [0.11.0] - 2026-10-19

### Added
- **stash in sign-in fields (opt-in):** with *Show stash in sign-in fields* on in the extension's Settings, a stash icon appears in username and password fields. Clicking it opens the stash menu right there: logins for the site, cards, and bank accounts, with the same rules as the toolbar popup.
- **Saving logins:** after you sign in or sign up, stash offers to save the login; after a password change, to update it. Updates keep the old password in the item as `previous password`. A login is only ever saved for the page's own site, over https.
- **Native host requests** `check_saved` (never returns a value) and `save_login` (unlocks with a prompt naming the site if needed); saves are logged in the audit log.

### Security
- The feature is **off by default**: turning it on is what grants the extension access to sites, and turning it off removes it. With it off, nothing runs on any page.
- The menu and the save prompt are **extension pages in frames**, inside a closed shadow root: the page can't read your logins in them or click them for you. The icon only opens for a real click.

## [0.10.0] - 2026-10-18

### Added
- **Browser autofill** for Chrome, Brave, Edge, Arc, and Firefox: the stash extension's toolbar popup (⌘⇧L) lists the logins saved for the page, plus your cards and bank accounts, and fills the one you pick.
  - **Logins** fill only on their own site, matched by registrable domain (`github.com.evil.io` never matches `github.com`), on https pages or `localhost`. A 2FA step gets the current code.
  - **Cards and bank accounts** fill on any https page, with Touch ID every time, on a prompt naming the card and the site. Cards also fill Stripe and Braintree card frames inside the approved page.
  - **Fields are found** by the HTML `autocomplete` standard, then by names and labels; hidden fields are never filled.
- **`stash browser install | uninstall | status`:** connects your browsers to the vault and unpacks the extension to `~/.stash/browser-extension/chrome` (Chrome, Brave, Edge, Arc) and `.../firefox`, each with a manifest for that browser so neither shows warnings about the other's settings.
- **`stash native-host`:** the extension's bridge to the vault.
  - It serves only an allowed browser (a valid signature from a listed maker *and* a listed app identifier, so Chrome for Testing and other automation builds are refused), started directly or by one of that browser's own signed helpers, and only stash's extension IDs.
  - It refuses everything if the unpacked extension's files were changed.
  - It re-checks the site on every fill, pauses payment fills for 10 seconds after a declined prompt, and logs every fill in the audit log.
- **The extension** asks each frame whether it may be filled before sending any value, fills card frames only when they sit directly in the approved page, and fills nothing if the page changed while Touch ID was up.

## [0.9.1] - 2026-10-18

A security release, from a review of what a program running as you (an AI agent's shell, a malicious package script) could do.

### Security
- **The vault key goes only to the real session agent.** `stash` used to hand it to whatever listened on `~/.stash/agent.sock`; now it checks, through the kernel, that the listener runs the same `stash` executable, and warns if something else is there.
- **The Touch ID helper can't be swapped.** Release builds no longer look for `stash-touchid` on `$PATH` or in `$STASH_TOUCHID_HELPER` (now honored only in debug builds for tests), and the helper refuses every caller except the `stash` installed next to it.
- **`stash app-server` serves only the stash app it ships inside**, and the Mac app runs only its bundled backend (no `$STASH_BIN` or `$PATH` in release builds).
- **`stash mcp --no-approval` now requires `STASH_PASSWORD`**, so an agent that edits its own MCP config can't turn approvals off.
- **Prompts tell the truth about who's asking.** MCP prompts add the real process chain behind the server and any risky options (`--allow-reveal on`), say how long a command may run, and strip invisible Unicode formatting (bidirectional overrides, zero-width characters) that could disguise a command. Process names are cleaned the same way everywhere.
- **No debugger attach or core dumps** for any `stash` process.
- **The threat model has a new section** on programs running as you, including what's still possible (reading a running command's environment, the clipboard) and how to limit it.

## [0.9.0] - 2026-10-17

### Added
- **SSH keys in the vault:** `stash ssh generate` makes an Ed25519 key, and `stash ssh import` moves in an existing OpenSSH key file (passphrase-protected keys too). `stash ssh public` prints the public key; `stash ssh ls` lists keys with fingerprints.
- **The stash SSH agent** (`stash ssh agent`, or `stash ssh install` to run it at login with launchd):
  - Every signature asks for Touch ID, on a prompt naming the key, its purpose (an SSH login as a user, or a git commit signature), and the process asking.
  - Public keys stay listed while the vault is locked, so `ssh` picks a key without a prompt.
  - When the vault is locked, the unlock prompt names the signature it approves; an unlock for anything else never counts as approval.
  - Text from the requesting program (user names, namespaces) appears in the prompt only if short and plain.
  - After a declined prompt, signing is refused for 10 seconds, so a process can't keep asking.
  - Keys added while the agent runs are offered right away.
  - Requests to add, remove, or lock keys are refused.
  - Each signature is written to the audit log.
- **Git commit signing:** `stash ssh git-setup <key> [--global]` configures git to sign commits and tags through the agent, and records your key in an allowed-signers file so `git log --show-signature` verifies them.
- **In the Mac app:** an SSH Keys category; a key panel with its fingerprint, `ssh-keygen`-style randomart, and Copy Public Key; generating and importing keys from New Item. Copying an SSH key from the list copies its public key.

### Changed
- **`stash mcp` refuses SSH keys** (they're not listed, and references to them are blocked), since commands that need them get them through the agent.
- **`stash ls --long`'s third column is now DETAILS:** a login's username, or a card's, bank account's, or SSH key's summary, sized to fit.
- **Snapshot mode exits directly** instead of hanging when an editor sheet is open.

## [0.8.0] - 2026-10-17

### Added
- **Payment cards:** cardholder, number, expiry, security code, PIN, and billing ZIP.
  - **Validation:** the number must pass the Luhn checksum and match the brand's length (Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay are detected), expiry must be MM/YY, and the security code must be 3–4 digits.
  - **Display:** lists show "Visa •••• 4242 · 08/27". The app shows a 3D card:
    - It tilts toward the pointer under a moving highlight, and a foil sheen crosses it when it opens.
    - Clicking it turns it over to the security code, which is fetched only then. It turns back by itself after 30 seconds.
    - The editor shows a live card that fills in as you type and turns over while you enter the security code.
    - With Reduce Motion on, there's no tilt or sheen, and flips become fades.
- **Bank accounts:** bank, holder, type, routing number (ABA checksum), account number, IBAN (mod-97), SWIFT/BIC, and PIN.
- **Payment items in the CLI:** `stash add --card` and `--bank`. Numbers come only from hidden prompts (or one per line from stdin). New field aliases: `#cvv`, `#cvc`, `#expiry`, `#name`, `#zip`, `#routing`, `#account`.
- **`stash mcp --allow-payments`:** without it, AI agents can't list or use payment items.
- **Design doc for browser autofill** of logins and payments ([docs/design/autofill.md](design/autofill.md)).

### Changed
- **Every save normalizes and validates payment fields** (card numbers, expiry, routing numbers, IBANs) in the core, so edits from the CLI, the app, and future clients are held to the same rules.

## [0.7.1] - 2026-10-17

### Changed
- **A redesigned Mac app.** It was rebuilt in the style of 1Password's app and reviewed twice by an independent UI-design agent.
  - **Layout:** a sidebar with sections and counts (kinds, two-factor, and folders), a page title with one primary action, and a card holding a dense item table.
  - **Table:** columns adapt to the window width and always leave room for names. Copy buttons appear on hover.
  - **Inspector:** the selected item opens in a panel beside the table.
  - **Editor:** rebuilt from the app's own components.
- **No "Two-Factor" sidebar filter.** It duplicated the table's 2FA column. The 2FA field and codes are unchanged.
- **Brand look throughout.** The app follows the system light or dark appearance, in the brand palette. It bundles JetBrains Mono and IBM Plex Sans (OFL), and keeps amber for the primary action, the selection, secrets, and 2FA timers.
- **Quick Access.** Keycap hints, ⌥↩ to copy a 2FA code, and a no-results state.

### Added
- **Scan 2FA QR codes** in the editor's Two-factor field.
  - Read the code from the screen (stash's own windows are left out of the capture), paste a screenshot, choose an image, or drop one onto the field.
  - Decoding is local, with Vision, and captures stay in memory.
  - New logins get their name and username filled in from the code.

- **Authenticator QR codes.** The QR button on a login's one-time password shows a code that phone authenticator apps can scan, built from the stored secret (setup keys work too). It's never shown as text, and it closes itself after 60 seconds.

### Fixed
- **Password generator** text was unreadable in light mode.
- **Cut-off window.** The window could be resized smaller than its content, which clipped the sidebar and inspector. It now has a real minimum size. At medium widths the sidebar tucks away while an item is open, and at the narrowest the inspector floats over the table.

## [0.7.0] - 2026-10-17

### Added
- **The stash Mac app (`stash.app`)** has a vault browser with search, item details with reveal and copy, live 2FA codes, an editor, and the password generator. It also adds a menu bar icon, Quick Access from anywhere with **⇧⌘Space**, and settings. It's built with `./scripts/build-app.sh` and needs only the Xcode Command Line Tools.
- **`stash app-server`** is the app's private backend: JSON-RPC over stdio, with values sent only on demand and an idle auto-lock.
- **Concealed clipboard.** Copies from the app are marked concealed and transient, kept off Universal Clipboard, and cleared after 30 seconds.

## [0.6.1] - 2026-10-17

Security and correctness fixes for 0.6.0, found by an independent security review. **Upgrade if you use 0.6.0.**

### Fixed
- **Older vaults.** A vault created before 0.6, unlocked with Touch ID or a session, accepted logins and notes. Older versions of stash then misread those items, and for items of 64 KiB or more could print their contents as a name. stash now refuses to store logins and notes until the vault has been unlocked once with the master password, and says so before asking for anything.
- **Lost notes and fields.** Notes or extra fields on a single-value secret were silently dropped. So were notes when you changed a secret's value. Both are now kept.
- **`--set` and secrets.** `--set` could put passwords and 2FA secrets on the command line, where shell history and `ps` can see them, and turn them into visible fields. It now refuses password, 2FA, and notes fields and common secret-sounding labels, and it keeps an existing field's type.
- **`--set` on a secret.** It no longer turns the secret into a login.
- **Empty values.** `--unset` could remove a secret's value, and empty piped input was saved as an empty secret. Both are refused.
- **2FA items from 0.5.** Short 2FA secrets saved by 0.5 stopped working. The 80-bit minimum now applies only to newly entered secrets.
- **MCP 2FA codes.** `stash mcp` generated 2FA codes before your approval, so they could expire while you approved. Values are now produced after approval, and a slow approval no longer asks twice.
- **Vault upgrade errors.** The upgrade to format 2 tolerates only a read-only or busy vault file (with a 5-second wait for other stash processes), and says clearly when that blocked it. Any other failure is reported.
- **Wiping secrets.** Old values are wiped from memory when replaced, revealed `show` output is wiped, and listing names no longer decrypts item contents.
- **Creation times.** `add --force` no longer keeps the replaced item's creation time.

### Changed
- **Docs.** The docs no longer overstate protection. An item's encrypted size can hint at its kind, MCP allowlists work per item, and generated symbols may need quoting in shells.

## [0.6.0] - 2026-10-17

### Added
- **New item kinds:** logins (username, password, website, 2FA, notes) and secure notes, alongside single-value secrets.
- **Field references:** `stash://github#username`, and `stash://github#otp` for the current 2FA code, in `get`, `run`, `inject`, and MCP.
- **Item commands:** `add --login` / `add --note`, `edit`, `show [--reveal]`, `ls --long`, and `generate` (password generator).

### Changed
- **Vault format 2.** Logins and notes use a new encrypted encoding, and older vaults upgrade when unlocked with the master password.

## [0.5.0] - 2026-10-17

### Added
- **`stash get --copy`:** copies to the clipboard, which is cleared after 30 seconds if it still holds the secret.
- **`stash otp`:** time-based 2FA codes (RFC 6238).

## [0.4.0] - 2026-10-17

### Added
- **`stash mcp`:** an MCP server for AI agents (`list_secrets`, `run_with_secrets`, and an opt-in `request_secret`), with a Touch ID approval for every use, `--allow` patterns, and an audit log (`stash audit`).

### Security
- **Scoped sessions.** Sessions now belong to the process that unlocked them. Commands started by `stash run`, scripts, and AI agents' shells must unlock for themselves, and the prompt says who's asking.

## [0.3.0] - 2026-10-17

### Added
- **References and injection:** `stash://` references, `stash run` (secrets for one command, with output masking), and `stash inject` (templates).

## [0.2.0] - 2026-10-17

### Added
- **Touch ID and sessions:** Touch ID unlock through the Secure Enclave, and unlocked sessions held by a background agent.

## [0.1.0] - 2026-10-17

### Added
- **The first release:** an encrypted vault (Argon2id + XChaCha20-Poly1305) and the `init`, `add`, `get`, `ls`, and `rm` commands.

[0.13.0]: https://github.com/Mrlopez62/stash/pull/17
[0.12.0]: https://github.com/Mrlopez62/stash/pull/16
[0.11.0]: https://github.com/Mrlopez62/stash/pull/16
[0.10.0]: https://github.com/Mrlopez62/stash/pull/15
[0.9.1]: https://github.com/Mrlopez62/stash/pull/14
[0.9.0]: https://github.com/Mrlopez62/stash/pull/13
[0.8.0]: https://github.com/Mrlopez62/stash/pull/12
[0.7.1]: https://github.com/Mrlopez62/stash/pull/11
[0.7.0]: https://github.com/Mrlopez62/stash/pull/10
[0.6.1]: https://github.com/Mrlopez62/stash/pull/9
[0.6.0]: https://github.com/Mrlopez62/stash/pull/8
[0.5.0]: https://github.com/Mrlopez62/stash/pull/7
[0.4.0]: https://github.com/Mrlopez62/stash/pull/6
[0.3.0]: https://github.com/Mrlopez62/stash/pull/5
[0.2.0]: https://github.com/Mrlopez62/stash/pull/4
[0.1.0]: https://github.com/Mrlopez62/stash/pull/1
