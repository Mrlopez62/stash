# stash

A local vault for secrets, logins, cards, bank accounts, notes, and SSH keys, used from the command line, the Mac and iPhone apps, a browser, and AI agents.

## Language

**Item**:
One named entry in the vault, of a single kind, made up of fields and optional notes.
_Avoid_: Entry, record

**Field**:
One labelled value in an item. Labels that differ only in case, spaces, dashes, or underscores name the same field, and an item has at most one of each.
_Avoid_: Attribute, property

**Edit**:
A set of changes to one existing item, which may include its name. Anything the edit doesn't mention is kept, and removing a field is always explicit.
_Avoid_: Save, update

**Draft**:
An item being written in a form: a new one, or an edit in progress. It knows what stops it being saved. Each hidden field in a draft of an existing item is untouched, replaced, or removed, and only replaced and removed ones change.
_Avoid_: Form state, editor model

**Hidden field**:
A field whose value stays masked until someone asks to reveal it, such as a password or a 2FA secret. It can be in any kind of item.
_Avoid_: Sensitive field, concealed field

**Sensitive item**:
A card, bank account, or SSH key. Its hidden values are sealed under a second key, which takes a fresh Touch ID or the master password each time.
_Avoid_: Payment item, protected item

**Unlock**:
Opening the vault, with Touch ID, the master password, or a session. An unlock lasts until the vault sits unused for a while or is locked.
_Avoid_: Open, log in

**Approval**:
A fresh Touch ID or master password, on a prompt that names the request it's for. An unlock counts as an approval only if its prompt named that request; a session never does.
_Avoid_: Confirm, consent, gate

**Session**:
A shell's unlock, kept for a while by a background helper so later commands in that shell don't ask again.
_Avoid_: Login, cache
