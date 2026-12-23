---
status: accepted
---

# Save a new password before sending it to the site

When stash changes a password on a website, it saves the new one in the vault as pending before the site sees it, and keeps the old one as current until the site confirms. The vault and the site can't be updated in one step, so a crash between them is always possible. Saving first means one of the two saved passwords should work, where saving afterwards could leave an account whose password nobody knows.

If the pending password can't be saved, nothing is submitted.

## Consequences

A login can hold two possible passwords after an interruption. stash has to show that plainly and help the user find which one works, instead of guessing.
