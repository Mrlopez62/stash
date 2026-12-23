# stash

A local vault for secrets, logins, cards, bank accounts, notes, and SSH keys, used from the command line, the Mac and iPhone apps, a browser, and AI agents.

## Language

**Item**:
One named entry in the vault, of a single kind, made up of fields and optional notes.
_Avoid_: Entry, record

**Field**:
One labelled value in an item. Labels that differ only in case, spaces, dashes, or underscores name the same field, and an item has at most one of each. A new item, or a replaced one, can't have two of the same field.
_Avoid_: Attribute, property

**Standard field**:
A field stash knows by its label within a kind of item, such as a card's number or a login's website. Whether it's secret, how it's stored, and whether it goes to the phone are known from that label.
_Avoid_: Built-in field, known field

**Custom field**:
Any field that isn't a standard field for its item's kind, including a card label on a bank account. It's treated as secret and never goes to the phone.
_Avoid_: Extra field, user field

**Edit**:
A set of changes to one existing item, which may include its name. Anything the edit doesn't mention is kept, and removing a field is always explicit.
_Avoid_: Save, update

**Draft**:
An item being written in a form: a new one, or an edit in progress. It knows what stops it being saved. Each hidden field in a draft of an existing item is untouched, replaced, or removed, and only replaced and removed ones change.
_Avoid_: Form state, editor model

**Rotation**:
Replacing a secret's value with a new key from its provider, and revoking the old key there. It's unfinished until the user confirms the old key is revoked, which stash can't check.
_Avoid_: Refresh, renewal, "rotated" for a value that has only been replaced

**Old key**:
The value a rotation replaced, with any visible fields that changed with it. It's kept while the rotation is unfinished, and for three days after the user confirms it's revoked.
_Avoid_: Previous password (a login's), backup, history

**Hidden field**:
A field whose value stays masked until someone asks to reveal it, such as a password or a 2FA secret. It can be in any kind of item.
_Avoid_: Sensitive field, concealed field

**Sensitive item**:
A card, bank account, or SSH key. Its hidden values are sealed under a second key, which takes a fresh Touch ID or the master password each time.
_Avoid_: Payment item, protected item

**Summary**:
What can be shown about a sensitive item without its second key: a card's brand, last four digits, and expiry; a bank account's bank, type, and the last four digits of each of its numbers; an SSH key's fingerprint. Its one-line text is made from it, never the other way round.
_Avoid_: Subtitle (for the facts)

**Unlock**:
Opening the vault, with Touch ID, the master password, or a session. An unlock lasts until the vault sits unused for a while or is locked.
_Avoid_: Open, log in

**Approval**:
A fresh Touch ID or master password, on a prompt that names the request it's for. An unlock counts as an approval only if its prompt named that request; a session never does.
_Avoid_: Confirm, consent, gate

**Session**:
A shell's unlock, kept for a while by a background helper so later commands in that shell don't ask again.
_Avoid_: Login, cache

**Weak password**:
A login's current password that could be guessed easily, judged by how guessable it is rather than by which characters it has. The login's own username, website, and item name count as easy guesses.
_Avoid_: Unsafe password, simple password

**Reused password**:
A login's current password that is exactly the same as another account's. Two accounts on one site count.
_Avoid_: Duplicate password, shared password

**Duplicate login**:
A login for the same site and username as another login: one account saved twice, so a password they share isn't reused.
_Avoid_: Reused login

**Similar password**:
A login's current password that is a small variation of another account's, such as a changed year. It's a milder finding than a reused password.
_Avoid_: Near match, partial reuse

**Password history**:
A login's last few replaced passwords, each with the date it was replaced.
_Avoid_: Old passwords, versions

**Bulk reset**:
One run that changes the passwords of a fixed list of logins on their own websites, all under a single approval of that list.
_Avoid_: Auto-fix, mass update

**Breached password**:
A login's current password that appears in a public collection of leaked passwords. A password that doesn't appear isn't proven safe.
_Avoid_: Compromised password, hacked password

**Pending password**:
A new password saved in a login before its site has confirmed the change. The current password stays current until then.
_Avoid_: Temporary password, draft password

**Critical account**:
A login whose loss could lock someone out of other accounts or their money, such as email or banking. A bulk reset leaves it out unless the user adds it.
_Avoid_: Sensitive item, important login
