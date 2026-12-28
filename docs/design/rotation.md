# Feature: guided rotation for API keys and tokens

**Status:** built, in the core, the CLI, and the Mac app.

## Goal

When an API key or token leaks, help its owner replace it quickly without losing track of the old one. You make the new key and revoke the old one at the provider. stash swaps the value, keeps the old key until after you say it's revoked, and shows where the key was used.

**The leak ends when the old key is revoked, not when stash has a new value.** stash can't check that, so it never says a key is "rotated" until you confirm it.

**In scope:** items of kind *secret* that hold text, including key pairs such as AWS's access key ID and secret access key.

**Out of scope:**
- **Creating or revoking keys at a provider.** That needs an integration per provider, credentials that can mint keys, and network access, which stash doesn't have.
- **Logins, cards, bank accounts, and SSH keys.** A login already keeps its previous password when the browser saves a new one, and SSH keys are replaced with `stash ssh generate --force`.
- **Binary secrets.** `stash edit` can't change them either. Use `stash add --force`.
- **Expiry reminders, and rotating many keys at once.**

## In the terminal

```
$ stash rotate aws/key
If this key leaked, revoke it now. Don't wait for the steps below.

  Key page   https://console.aws.amazon.com/iam
  Old key    stash get aws/key --copy

Used by (from the audit log):
  2026-12-21  claude-code   aws s3 ls   in ~/code/site

Not every use is listed. stash doesn't log what you run yourself.
To find references in a folder: grep -rnF 'stash://aws/key' <folder>

New value for aws/key:
access key id [AKIAOLD…] (Enter to keep): AKIANEW…
✓ replaced the key in aws/key

Restart anything already running with the old key. Run `stash inject` again
for files it wrote, and update copies outside stash (CI, hosting).

Is the old key revoked? [y/N] n
When it is, run: stash rotate aws/key --revoked
```

| Command | What it does |
|---|---|
| `stash rotate <name>` | The flow above. With the new value on stdin, it asks nothing and leaves the rotation unfinished |
| `stash rotate <name> --json` | Reads the new value and visible fields together from stdin: `{"value": "…", "access key id": "…"}`. A name that isn't one of the item's visible fields is an error |
| `stash rotate <name> --revoked` | Confirms the old key is revoked, which finishes the rotation |
| `stash rotate <name> --undo` | Puts the old key back, if the new one doesn't work. Discards the new key, and says to revoke that one too. Visible fields changed since, such as a new ID filled in later, go back too. Only for an unfinished rotation |
| `stash rotate` | Lists unfinished rotations |

**There's no "it leaked" option.** The advice to revoke first is always the first line, because someone in a hurry won't look for a flag.

**Visible fields.** stash can't tell a key's ID from an unrelated field, so it asks about each visible text field, shows its current value, and keeps it on Enter. Web addresses and rotation's own fields aren't asked about.

**Key page.** An optional web address on the item, set with `stash edit aws/key --set 'key page=https://…'`. The CLI prints it and doesn't open it. Without one, that line is left out.

## In the Mac app

- **Replace Key…** in a secret's `…` menu opens a sheet with the same steps: revoke first if it leaked, a button for the key page, the known uses, and fields for the new value and visible fields. Then it says what still has the old key, and asks whether that's revoked.
- **An unfinished rotation shows** as a mark on the item's row and a banner in the inspector: *"Old key not confirmed revoked. Replaced 22 December 2026."* It holds the old key, hidden, and the buttons **It's Revoked**, **Put Old Key Back**, and **Open Key Page**. The first two say what they do before doing it. Replace Key and Delete are off until it's finished.
- **After you confirm,** the inspector shows the old key, hidden, with the date it will be deleted. Replace Key is off until then.
- **The core decides** which fields to ask about and which a rotation keeps, and sends both with the item.

The iPhone app doesn't change, since secrets never go to the phone.

## The old key

1. **While the rotation is unfinished,** the old key is kept with no time limit. A timer could delete the only copy of a key that still works.
2. **When you confirm it's revoked,** it's kept for 3 more days, in case you revoked the wrong key or confirmed by mistake. You can look it up, but `--undo` no longer works, so a revoked key can't go back into use by accident.
3. **After the 3 days,** the next command or unlock deletes it. stash has nothing running while the vault is locked that could delete it on the hour.
4. **Until then, the item can't be rotated again,** since that would push the old key out early. If the new key leaks in those 3 days, revoke it, then change the value with `stash edit <name> --password` or the app's editor. That doesn't keep the leaked key, and leaves the older one alone. Deleting or overwriting the item still deletes both, after asking.

## When stash asks for approval

**stash asks only when an action changes which key your commands use, or would let the next one do so without asking.** Each prompt says what changes and what happens to the old key, then who's asking.

| Action | Asks | What the prompt says, after "stash is trying to" |
|---|---|---|
| Rotate | Once | replace the key your commands get from github/token, and keep the old one |
| Rotate, piped in | Once | replace the key your commands get from github/token with one from another program, not typed by you, and keep the old one |
| Undo | Once | put the old key back in github/token, which is still unsafe if it leaked |
| `stash edit` or the app's editor, on a secret's value | Once | edit github/token, replacing its current value without keeping it |
| `stash add --force`, on a secret | Once | add github/token, replacing any item already there without keeping it |
| `stash ssh generate` or `import` with `--force`, on a secret | Once | add SSH key github/token, replacing any item already there without keeping it |
| `stash edit` or the app's editor, during an unfinished rotation | Once | edit github/token, correcting its new key and still keeping the old one |
| `stash rm`, or Delete in the app, on a secret | Once | delete github/token, which can't be undone |
| `stash edit --username`, `--url`, or `--otp`, on a secret | Once | turn github/token into a login, whose password can then change without asking |
| Rename in the app, on a secret | Once | rename github/token to github/old, freeing the old name for another key |
| Confirm it's revoked, or list unfinished rotations | No | An unlock is enough: neither changes a key in use |

- **Deleting, renaming, and becoming a login ask because** each would otherwise let the key be replaced in two steps without asking.
- **An approval is a fresh Touch ID,** or the master password if Touch ID doesn't work. The Mac app's password prompt says the same as Touch ID's. A session isn't enough. Cancelling Touch ID in an unlocked session stops the command.
- **`--force` replaces only what was approved.** What's under the name is checked again as the new item is stored, so a secret added while the command waits for its value isn't replaced.
- **An edit is saved only as it was approved.** If the item became a secret, or its rotation started or ended, since the prompt was worded, nothing is saved and you're told to try again. Otherwise an edit approved as keeping the old key could replace it, if `--undo` ran meanwhile.
- **What can't be done is refused first,** in an unlocked session, so nobody approves something that then fails.
- **At most one prompt per command.** If the vault is locked, the unlock's prompt carries this wording and approves both. stash can't tell yet what kind of item it is, so for `edit` and `add --login --force` the prompt says what's true of any: “edit github/token, replacing its current value, which is kept only if it's a login, and still keeping any old key from a rotation”.
- **`edit` and `add --force` are included** because they'd otherwise be a way around the rule. They only ask for secrets. They stay a plain overwrite: if they kept the old value, fixing a typo would push out the real old key. Their help points to `stash rotate`.
- **Scripts using `STASH_PASSWORD`** aren't asked, as today.

## The rules

1. **Everything is saved together.** The new key, its visible fields, and the kept old ones are saved in one transaction, and undone in one.
2. **One unfinished rotation per item.** Starting another is refused until the first is confirmed or undone, and then until the old key's 3 days are up, so an old key is never pushed out. To fix a mistyped new value, use `stash edit <name> --password`.
3. **The same value is refused.** Pasting the old key again isn't a rotation.
4. **Deleting or overwriting waits.** `stash rm`, `stash add --force`, and Delete in the app are refused while a rotation is unfinished, and say how to finish it.
5. **The list of uses never claims to be complete.** It covers approved requests in the audit log, under the item's current name. It misses your own `stash run` and `stash inject`, values you copied, and uses from before a rename.
6. **stash still doesn't log what you do yourself.** Logging it would make the list better, but the README promises otherwise.

## AI agents

`stash mcp` gets no rotation tool. Where a provider's command-line tool can create keys, an agent can pipe its output into stash, so the new key never enters the agent's conversation:

```sh
aws iam create-access-key --user-name deploy \
  --query 'AccessKey.{value: SecretAccessKey, "access key id": AccessKeyId}' \
  --output json | stash rotate aws/key --json
```

- **You approve it** on the "from another program" prompt, which names the agent's process.
- **This prevents accidental exposure, not a dishonest agent.** The agent wrote the command, so it could save a copy elsewhere or supply a key it knows. A dedicated tool couldn't prevent that either.
- **Some keys can only be made on a website,** such as GitHub personal access tokens. There, the agent asks you to run `stash rotate` yourself.
- **An agent can ask to use the old key by reference,** for example to revoke it with a provider's tool, with the usual approval naming it.

## How it's stored

New standard fields, for secrets only:

| Field | Stored as | Holds |
|---|---|---|
| `key page` | URL, `https` only | Where to manage the key |
| `value before rotation` | Concealed | The old value |
| `<field> before rotation` | Text | The old value of each visible field changed by the rotation, or by an edit while it's unfinished |
| `replaced on` | Text | When the key was replaced (UTC) |
| `old key revoked` | Text | When you confirmed it (UTC). **Without this, a rotation with an old value is unfinished** |

- **Fields, not a new part of the item.** An older stash keeps fields it doesn't know when it edits an item, but drops item properties it doesn't know. That could silently lose the old key. This also needs no new vault format. An older stash doesn't delete the old key after 3 days; a newer one does at its next unlock.
- **The secret's value stays first,** because a secret's first field is its value. References like `stash://github/token` give the new value from the next run.
- **`#username` must skip rotation's fields.** That lookup falls back to an item's first text field, so without this, `stash://github/token#username` would return a date instead of an error.
- **Only a rotation changes its fields,** apart from `key page`. Ordinary edits to them are refused, imports leave them out, and the app's editor doesn't show them. If a secret already has one from an older stash, its next rotation adds “(earlier)” to that field's name.
- **A secret can't become a login** while it holds an old key.

## Changes to the code

| Where | Change |
|---|---|
| `stash-core/src/item.rs`, `field.rs` | The fields, an `https`-only value rule, and the `#username` fix |
| `stash-core/src/edit.rs` | Changes to rotate, confirm, and undo. The old value is read inside the edit's transaction, never sent by a client |
| `stash-core/src/vault/mod.rs` | `Listing` says whether a rotation is unfinished. Delete old keys that are due |
| `stash-cli/src/rotate_cmd.rs` (new) | The command |
| `stash-cli/src/approval.rs`, `unlock.rs` | Ask for an approval once the vault is open and the item turns out to be a secret, as already happens for cards. Delete due old keys |
| `stash-cli/src/audit.rs` | Find approved requests for one item, grouped by client, command, and folder |
| `stash-cli/src/main.rs`, `app_server.rs` | The approvals and refusals above. The app rotates through the existing `edit` request, plus a new one for the uses |
| `macos/StashApp` | The menu item, sheet, banner, and row mark |
| `app-views.json` | An item with an unfinished rotation, decoded by both the Rust and Swift tests |

## Threat model

- **The old key stays in the vault longer.** It's encrypted like any other value and hidden until revealed. That's the cost of being able to identify it at the provider and undo.
- **Deleting it covers this vault only.** Backups and older copies of the vault file still hold it, so revoking is what counts.
- **The 3 days follow the Mac's clock.** Moving it forward deletes a confirmed old key early. It never affects an unfinished rotation.
- **Logins aren't covered.** Changing a login's password takes no approval, even if a command uses it through a `stash://` reference.
- **Confirming takes only an unlock.** Something using your open session could confirm falsely, starting the 3 days.
- **The vault stays unlocked while you fetch the new key,** as it does while `stash edit` waits for a value, but probably for longer. The Mac app holds off its idle lock for up to half an hour while the Replace Key sheet is open, then locks as usual, which closes the sheet. If the vault's keys are replaced meanwhile, saving fails and nothing changes.
- **A key page could be a phishing link** if someone else wrote the item, such as in an import. Only `https` addresses are allowed, imports leave others out, and the full address is shown before you open it.

## Build phases

1. **Core and CLI:** the fields, the changes, `stash rotate`, the approvals and refusals, timed deletion, and the list of uses.
2. **Mac app:** the sheet, banner, and row mark.

The two are released together, so the app never shows an unfinished rotation it can't explain or finish.

## Acceptance criteria

- After `stash rotate`, `stash://name` gives the new value and `stash://name#value-before-rotation` the old one.
- If anything fails before the save, the item is unchanged.
- `--undo` restores the exact old value and visible fields, and is refused once the old key is confirmed revoked.
- A confirmed old key is still there just before 3 days and gone after the first command or unlock from then on. An unconfirmed one is never deleted by time.
- A second rotation, the same value, an empty value, `rm`, and `add --force` are each refused without changing anything during an unfinished rotation. A second rotation is also refused until a confirmed old key's 3 days are up.
- In an unlocked session, each action in the approval table asks exactly as often as it says, with that wording. From a locked vault, no command asks twice.
- An item with an unfinished rotation survives an ordinary edit, a rename, `stash passwd`, and `stash rekey`.
- No prompt, error, or log line contains a secret value.
- No message says a key is rotated or safe before you confirm the old one is revoked.
- The threat model and README are updated before release, and the changelog says that `edit` and `add --force` now ask before replacing a secret's value.
