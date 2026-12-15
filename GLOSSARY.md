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

**Hidden field**:
A field whose value stays masked until someone asks to reveal it, such as a password or a 2FA secret. It can be in any kind of item.
_Avoid_: Sensitive field, concealed field

**Sensitive item**:
A card, bank account, or SSH key. Its hidden values are sealed under a second key, which takes a fresh Touch ID or the master password each time.
_Avoid_: Payment item, protected item
