//! Which passwords are in known breaches, from Have I Been Pwned's
//! [Pwned Passwords](https://haveibeenpwned.com/Passwords).
//!
//! Its range lookup takes the first 5 characters of a password's SHA-1 hash
//! and returns the rest of every leaked hash that starts that way, so the
//! service never learns the password or its full hash. **Nothing here uses
//! the network:** [`Breaches::to_check`] says which ranges to ask for, the
//! app fetches them, and [`Breaches::record`] reads the answers.
//!
//! What's been learned is kept in memory only, under tags that mean nothing
//! without the vault's key, so it can outlive a lock.

use std::collections::{BTreeSet, HashMap};

use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result, Vault, unix_now};

/// How long an answer is good for, in seconds: the list grows. By the clock,
/// not `Instant`, which stops while a Mac sleeps.
const FRESH_FOR: u64 = 24 * 60 * 60;
const PREFIX_LEN: usize = 5;
const SUFFIX_LEN: usize = 35;

/// What's known so far about a vault's passwords.
#[derive(Default)]
pub struct Breaches {
    /// By the password's tag: how often it's been seen in breaches (0 for
    /// never), and when that was looked up, in Unix seconds.
    known: HashMap<[u8; 32], (u64, u64)>,
}

/// A password's SHA-1, in upper-case hex, as the service writes it.
fn hash(password: &str) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut hex = Zeroizing::new(String::with_capacity(PREFIX_LEN + SUFFIX_LEN));
    let mut digest = Sha1::digest(password.as_bytes());
    for byte in &digest {
        let _ = write!(hex, "{byte:02X}");
    }
    digest.as_mut_slice().zeroize();
    hex
}

fn tag(vault: &Vault, hash: &str) -> Result<[u8; 32]> {
    // The hash is as good as the password to someone guessing it.
    let labeled = Zeroizing::new(format!("breach-check/{hash}"));
    vault.trust_tag(labeled.as_bytes())
}

impl Breaches {
    /// The hash prefixes to look up, for passwords with no recent answer.
    /// Sorted, so their order says nothing about which login is which.
    pub fn to_check(&self, vault: &Vault) -> Result<Vec<String>> {
        self.to_check_at(vault, unix_now())
    }

    fn to_check_at(&self, vault: &Vault, now: u64) -> Result<Vec<String>> {
        let mut prefixes = BTreeSet::new();
        for password in vault.login_passwords()? {
            let hash = hash(&password);
            let recent = self
                .known
                .get(&tag(vault, &hash)?)
                // An answer from the future means the clock was set back.
                .is_some_and(|(_, at)| now.checked_sub(*at).is_some_and(|age| age < FRESH_FOR));
            if !recent {
                prefixes.insert(hash[..PREFIX_LEN].to_owned());
            }
        }
        Ok(prefixes.into_iter().collect())
    }

    /// Learn from the service's answer for `prefix`: lines of
    /// `<35 hex digits>:<count>`. Anything else (a sign-in page from a hotel
    /// network, say) is refused whole, so it can't pass for "not breached".
    pub fn record(&mut self, vault: &Vault, prefix: &str, answer: &str) -> Result<()> {
        let unreadable = || Error::BreachCheck("the answer wasn't a list of hashes".into());
        let mut counts: HashMap<String, u64> = HashMap::new();
        for line in answer.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (suffix, count) = line.split_once(':').ok_or_else(unreadable)?;
            if suffix.len() != SUFFIX_LEN || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(unreadable());
            }
            let count = count.trim().parse().map_err(|_| unreadable())?;
            counts.insert(suffix.to_ascii_uppercase(), count);
        }
        if counts.is_empty() {
            return Err(unreadable());
        }
        for password in vault.login_passwords()? {
            let hash = hash(&password);
            let (start, rest) = hash.split_at(PREFIX_LEN);
            if start == prefix {
                // Padding, added to hide the answer's size, has a count of 0.
                let count = counts.get(rest).copied().unwrap_or(0);
                self.known.insert(tag(vault, &hash)?, (count, unix_now()));
            }
        }
        Ok(())
    }

    /// How often `password` has been seen in breaches; `None` if never, or
    /// if it hasn't been looked up.
    pub fn count(&self, vault: &Vault, password: &str) -> Option<u64> {
        let tag = tag(vault, &hash(password)).ok()?;
        self.known.get(&tag).map(|(n, _)| *n).filter(|n| *n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, KdfParams};

    /// SHA-1 of "password".
    const PREFIX: &str = "5BAA6";
    const SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    fn vault(logins: &[(&str, &str)]) -> (tempfile::TempDir, Vault) {
        let dir = tempfile::TempDir::new().unwrap();
        let params = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let mut vault = Vault::create(&dir.path().join("v.db"), b"password", params).unwrap();
        for (name, password) in logins {
            vault
                .put(name, &Item::login(None, password, None), false)
                .unwrap();
        }
        vault.put("token", &Item::secret("tok"), false).unwrap();
        (dir, vault)
    }

    #[test]
    fn asks_for_five_characters_once_per_password() {
        let (_dir, v) = vault(&[("a", "password"), ("b", "password"), ("c", "other")]);
        let mut b = Breaches::default();
        let ask = b.to_check(&v).unwrap();
        assert_eq!(ask.len(), 2);
        assert!(ask.iter().all(|p| p.len() == 5));
        assert!(ask.contains(&PREFIX.to_owned()));

        b.record(
            &v,
            PREFIX,
            &format!("{SUFFIX}:42\r\n{}:0\r\n", "0".repeat(35)),
        )
        .unwrap();
        assert_eq!(b.count(&v, "password"), Some(42));
        assert_eq!(b.count(&v, "other"), None);
        assert!(!b.to_check(&v).unwrap().contains(&PREFIX.to_owned()));
        let found = v.findings(Some(&b)).unwrap();
        assert_eq!(found[0].breached, Some(42));
        // Without the check, nothing is said about breaches.
        assert!(
            v.findings(None)
                .unwrap()
                .iter()
                .all(|f| f.breached.is_none())
        );
    }

    #[test]
    fn not_in_the_list_is_an_answer_too() {
        let (_dir, v) = vault(&[("a", "password")]);
        let mut b = Breaches::default();
        // Listed only as padding.
        b.record(&v, PREFIX, &format!("{SUFFIX}:0")).unwrap();
        assert_eq!(b.count(&v, "password"), None);
        assert!(b.to_check(&v).unwrap().is_empty());
    }

    #[test]
    fn answers_go_stale_after_a_day() {
        let (_dir, v) = vault(&[("a", "password")]);
        let mut b = Breaches::default();
        b.record(&v, PREFIX, &format!("{SUFFIX}:3")).unwrap();
        let now = unix_now();
        assert!(b.to_check_at(&v, now + FRESH_FOR - 60).unwrap().is_empty());
        assert_eq!(b.to_check_at(&v, now + FRESH_FOR + 60).unwrap(), [PREFIX]);
        // Nor is one trusted from after the clock was set back.
        assert_eq!(b.to_check_at(&v, now - 60).unwrap(), [PREFIX]);
    }

    #[test]
    fn anything_but_a_list_is_refused() {
        let (_dir, v) = vault(&[("a", "password")]);
        let mut b = Breaches::default();
        for bad in [
            "",
            "<html>Sign in to Wi-Fi</html>",
            "ABC:1",
            &format!("{SUFFIX}:many"),
            &format!("{SUFFIX}:1\noops"),
        ] {
            assert!(b.record(&v, PREFIX, bad).is_err(), "{bad}");
        }
        assert_eq!(b.to_check(&v).unwrap(), [PREFIX]);
    }
}
