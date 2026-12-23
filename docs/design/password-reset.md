# Feature: finding and resetting unsafe passwords

**Status:** phase 1 (findings) is built for the Mac app. The rest is agreed but not built. Terms in this document (weak, reused, similar, bulk reset, and so on) are defined in the [glossary](../../GLOSSARY.md).

## Goal

Find a vault's unsafe passwords, and change as many of them as possible for the user. Someone who imports hundreds of logins won't fix them by hand: they'd tire after a handful. So the user reviews one list, approves it once, and only the logins stash couldn't change are left for them.

**It won't reach every login.** Sites have no shared way to change a password, and some ask for a CAPTCHA, a texted code, or an emailed link. How many work is unknown until the prototype in phase 2 measures it.

**Out of scope:**
- An AI model built into stash. Users' own agents come in phase 4.
- Logins with no website. They're checked, but stash can't reset them.
- Getting past CAPTCHAs or other bot checks.

## Finding unsafe passwords

Only a login's **current password** is checked, not secrets, custom fields, or the password history.

| Finding | Rule | Ticked for bulk reset |
|---|---|---|
| Breached | Found in Pwned Passwords | Yes, listed first |
| Weak | An offline estimate ([zxcvbn](https://github.com/shssoichiro/zxcvbn-rs), a score below 3 of 4) says it's easy to guess. The login's username, website, and item name count as easy guesses. | Yes |
| Reused | Exactly the same as another account's. Every copy is changed, not all but one. | Yes |
| Similar | A small variation of another account's: the same word (5 letters or more) with different digits or symbols around it, or at most 2 characters different when both have 8 or more. Case is ignored. | No |

- **Duplicate logins aren't reuse.** The same site and username saved twice is one account.
- **It lives in the shared core,** and shows first in the Mac app: a sidebar list, and a notice on each affected login. The app gets findings only, never passwords.
- **A finding can be dismissed** for one login, such as a site that only allows a short PIN. It comes back if the password changes or turns up in a breach. A dismissal covers only the password whose warning was shown: if it changed since, stash refuses and shows what it finds now.

### The breach check

It uses [Have I Been Pwned's Pwned Passwords](https://haveibeenpwned.com/Passwords), and is **off until the user turns it on**. It's the first time stash itself contacts an outside service, so the setting says what's sent.

stash hashes the password on the Mac, sends the first 5 characters of the hash, and compares the returned list locally. The password and its full hash never leave the Mac. A match means the password has leaked. No match doesn't prove it's safe, and the wording must not suggest it does.

## Password history

Each login keeps its **last 5 replaced passwords** with the dates they were replaced, however the change was made: app, CLI, extension, or bulk reset. They're encrypted, hidden, can be cleared, and never go to the iPhone. 

They're stored as an optional part of the item, without a new vault format version, as `masked` was. An older stash still opens the vault, but drops the history and any dismissed warning of a login it edits.

## Bulk reset

1. **Review.** The user sees every login found, with what's ticked and why. Logins with no website are listed separately. The screen also says that:
   - stash and the browser must stay open;
   - stash enters 2FA codes itself where it holds the secret;
   - some sites may sign the user out on other devices;
   - an iPhone copy will keep the old passwords.
2. **Approve.** One Touch ID or master password covers the whole list ([ADR 0001](../adr/0001-one-approval-per-bulk-reset.md)).
3. **Run.** The extension works through the list in a visible window of the user's own browser, a few sites at a time. They're already signed in to many sites there, and a familiar browser should set off fewer security checks.
4. **Finish.** A summary shows what changed, what needs the user, and what needs checking. If logins are kept on an iPhone, it reminds them to export again.

**Critical accounts are unticked by default,** with the reason shown: email, banking, and Apple, Google, and Microsoft accounts. Email is how every other account is recovered, so losing it is the worst outcome. stash guides the user through these one at a time.

### Changing one password

1. Find the change-password page: a recipe if there is one, else the site's [`/.well-known/change-password`](https://www.w3.org/TR/change-password-url/) address (a draft standard that not every site supports), else the saved website.
2. Generate a new password and save it as **pending** in the vault. If that save fails, stop: the site isn't touched ([ADR 0002](../adr/0002-save-new-password-before-sending.md)).
3. Fill the old and new passwords, and submit.
4. When the site confirms, the pending password becomes current and the old one goes to the history.
5. If the site clearly rejects the new password, try **once more** with one that fits its rules. If it's rejected again, move the login to "Needs you".
6. If the result is unclear, keep both and mark it "Needs checking". Never retry blindly.

Pages are worked out by **general rules** that recognise common password forms, plus small recipes for popular sites that need them.

**Sites that need a person** don't pause the run. They're skipped and collected under "Needs you".

### Progress and interruptions

The progress page shows a progress bar, a count ("43 of 214 done"), the current site, a Stop button, and "Keep stash and your browser open". Progress also shows in the menu bar. Time left is a rough estimate, shown only after the first several sites. The Mac is kept from idling to sleep.

The page helps avoid interruptions, but nothing can prevent a crash, a dead battery, or a force quit. Safety comes from saving first:

| Interrupted… | What's left |
|---|---|
| Before the new password is sent | The old password still works |
| After it's sent, before the site confirms | One of the two works, and the vault has both |
| After the site confirms | The new password works and is saved |

- **Closing the stash window** doesn't stop the run.
- **Stop, or quitting stash:** stash warns first when quitting, starts no new sites, finishes the ones in progress within a time limit, then stops or quits.
- **Closing the browser** can't be blocked, so the warning comes before the run.
- **After an interruption,** finished changes stay. Continuing with the rest needs a new approval.
- **"Needs checking":** with the user's approval, stash tries the new password once, then the old one once, and keeps whichever works. It stops there, so repeated failures don't lock the account. If neither works, the user resets it with the site's "Forgot password".

## Build phases

Each is useful on its own.

1. **Findings:** detection, the opt-in breach check, password history, and links to change-password pages. Mac app first; the CLI and iPhone can follow.
2. **Guided reset:** first a throwaway prototype on about 20 sites with test accounts, to measure how many work. Then resetting one login at a time.
3. **Bulk reset.**
4. **Users' own AI agents,** through `stash mcp`: the agent finds its way around the site, and asks stash to fill the passwords. stash still checks the website. An agent controlling the browser may be able to read a password once it's filled, which must be solved or clearly warned about first. Phases 2 and 3 should keep "find the page" separate from "fill the passwords", so an agent can take over the first part.

## Acceptance criteria

- **Findings hold no passwords.** Nothing sent to the app for a finding contains one.
- **Nothing is sent with the breach check off,** and only 5 hash characters per password with it on.
- **No submit without a save.** Tests make the vault save fail and confirm nothing reaches the page.
- **Every interruption point leaves a working password in the vault.** Tests stop the run at each step.
- **An approval covers only its list.** Other logins, other websites, and later runs are refused.
- **Pending passwords and history never reach an iPhone export.**
- **The threat model is updated** before each phase ships.

## Open questions

- **Joining the app and the extension.** The Mac app's backend and the browser's `stash native-host` are separate processes with no connection today. How does an approved list get from one to the other without opening a way in for other programs?
- **Storing the pending password.** Losing the history to an older stash is acceptable; losing a pending password isn't. Does it need a new vault format version?
- **Sibling hosts.** Many sites change passwords on another host of the same site (`accounts.example.com`). Is matching the site enough during a bulk reset, or must a recipe name the host?
- **Recognising critical accounts:** a built-in list of sites will miss smaller banks and email hosts. How does the user mark their own?
