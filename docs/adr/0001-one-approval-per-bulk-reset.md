---
status: accepted
---

# One approval covers a whole bulk reset

Every browser fill otherwise starts from the user's click. A bulk reset is a deliberate exception: one approval lets stash fill and change passwords for every login on a list the user has just reviewed, because asking hundreds of times would lead people to give up, or to approve without reading.

The approval covers only the listed logins, each on its own saved website. It ends when the run finishes, the user stops it, or stash locks. Continuing after an interruption needs a new one.

## Considered options

- **An approval per login:** the safest, but unusable for a vault with hundreds of unsafe passwords.
- **Relying on the unlock:** no extra prompt, but an unlock wasn't given for changing passwords.

## Consequences

While a run is going, the extension can get and change the listed passwords with no further prompt, so a compromised browser has more to gain than it does today. The threat model must say so.
