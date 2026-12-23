//! Findings: what's wrong with a vault's passwords.
//!
//! Only logins' current passwords are checked, all on this computer. A
//! [`Finding`] says which login and why, never the password, so the apps can
//! show it freely. Whether a password is breached comes from
//! [`crate::breach`], if the user turned that on.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use zeroize::Zeroizing;
use zxcvbn::{Score, zxcvbn};

use crate::item::{Dismissed, FieldKind, Item, Kind, PASSWORD};
use crate::site;

/// Passwords scoring below this are weak: under about 10^8 guesses, by an
/// estimate that knows common passwords, names, dates, and keyboard patterns.
const STRONG: Score = Score::Three;

/// What's wrong with one login's password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub name: String,
    pub username: Option<String>,
    pub url: Option<String>,
    /// How often it's in known breaches, if it is.
    pub breached: Option<u64>,
    pub weak: bool,
    /// Other accounts' logins with exactly this password.
    pub reused_with: Vec<String>,
    /// Other accounts' logins with a small variation of it.
    pub similar_to: Vec<String>,
    /// The user chose not to be warned about it.
    pub dismissed: bool,
    /// Stands for the password this is about, so dismissing it can't touch
    /// a newer one. Says nothing without the vault's key; empty for a vault
    /// that needs an upgrade, which can't be changed anyway.
    pub password_tag: String,
    /// Where to change it, if the website is one that may say.
    pub change_url: Option<String>,
}

/// One login's part in the checks.
pub(crate) struct Login {
    name: String,
    username: Option<String>,
    url: Option<String>,
    /// Every site it's saved for.
    sites: Vec<String>,
    /// Words in those websites' addresses.
    site_words: Vec<String>,
    password: Zeroizing<String>,
    dismissed: Option<Dismissed>,
}

impl Login {
    /// `None` if it isn't a login, or has no password.
    pub(crate) fn of(name: String, item: &Item) -> Option<Self> {
        let password = item.labeled(PASSWORD).filter(|f| !f.value.is_empty())?;
        (item.kind == Kind::Login).then(|| Self {
            name,
            username: item.username().map(str::to_owned),
            url: item.url().map(str::to_owned),
            sites: item
                .fields
                .iter()
                .filter(|f| f.kind == FieldKind::Url)
                .filter_map(|f| site::same_site_key(&f.value))
                .collect(),
            site_words: item
                .fields
                .iter()
                .filter(|f| f.kind == FieldKind::Url)
                .flat_map(|f| site::host_words(&f.value))
                .collect(),
            password: Zeroizing::new(password.value.clone()),
            dismissed: item.dismissed,
        })
    }

    /// Whether these are one account saved twice: the same username on the
    /// same site.
    fn same_account(&self, other: &Login) -> bool {
        let user = |l: &Login| l.username.as_deref().unwrap_or("").trim().to_lowercase();
        self.sites.iter().any(|s| other.sites.contains(s)) && user(self) == user(other)
    }

    fn is_weak(&self) -> bool {
        // What someone attacking this account would try first.
        let mut known: Vec<&str> = Vec::new();
        let username = self.username.as_deref().unwrap_or_default();
        known.push(username);
        known.extend(username.split('@'));
        known.extend(self.sites.iter().map(String::as_str));
        known.extend(self.site_words.iter().map(String::as_str));
        known.extend(self.name.split('/'));
        let parts = [words(username), words(&self.name)].concat();
        known.extend(parts.iter().map(String::as_str));
        known.retain(|w| !w.is_empty());
        // It copies the password into memory stash can't wipe: see "Secrets
        // left lying around in memory" in the threat model.
        zxcvbn(&self.password, &known).score() < STRONG
    }
}

/// The words in a name or address, without ones too short to matter (`com`,
/// `www`).
pub(crate) fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 4)
        .map(str::to_owned)
        .collect()
}

/// Every login with something wrong, worst first and dismissed ones last.
/// `breached` says how often a password is in known breaches, and `tag`
/// makes its [`Finding::password_tag`].
pub(crate) fn check(
    logins: &[Login],
    breached: impl Fn(&str) -> Option<u64>,
    tag: impl Fn(&str) -> String,
) -> Vec<Finding> {
    // Logins by password: reuse is within a group, similarity between two.
    let mut groups: BTreeMap<&str, Vec<&Login>> = BTreeMap::new();
    for login in logins {
        groups.entry(&login.password).or_default().push(login);
    }
    let shapes: Vec<(Shape, &Vec<&Login>)> =
        groups.iter().map(|(p, g)| (Shape::of(p), g)).collect();
    let mut similar: HashMap<&str, Vec<&Login>> = HashMap::new();
    for (i, (a, a_logins)) in shapes.iter().enumerate() {
        for (b, b_logins) in &shapes[i + 1..] {
            if a.similar(b) {
                for login in *a_logins {
                    similar.entry(&login.name).or_default().extend(*b_logins);
                }
                for login in *b_logins {
                    similar.entry(&login.name).or_default().extend(*a_logins);
                }
            }
        }
    }
    let others = |login: &Login, found: &[&Login]| -> Vec<String> {
        let mut names: Vec<String> = found
            .iter()
            .filter(|o| o.name != login.name && !login.same_account(o))
            .map(|o| o.name.clone())
            .collect();
        names.sort();
        names
    };

    let mut out = Vec::new();
    for (password, group) in &groups {
        let breached = breached(password);
        let password_tag = tag(password);
        for login in group {
            let weak = login.is_weak();
            let reused_with = others(login, group);
            let similar_to = similar
                .get(login.name.as_str())
                .map(|found| others(login, found))
                .unwrap_or_default();
            if breached.is_none() && !weak && reused_with.is_empty() && similar_to.is_empty() {
                continue;
            }
            out.push(Finding {
                name: login.name.clone(),
                username: login.username.clone(),
                url: login.url.clone(),
                breached,
                weak,
                reused_with,
                similar_to,
                dismissed: login
                    .dismissed
                    .is_some_and(|d| breached.is_none() || d.breached),
                password_tag: password_tag.clone(),
                change_url: login.url.as_deref().and_then(site::change_password_url),
            });
        }
    }
    out.sort_by(|a, b| {
        let rank = |f: &Finding| {
            (
                f.dismissed,
                f.breached.is_none(),
                !f.weak,
                f.reused_with.is_empty(),
            )
        };
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// A password, ready to compare with many others.
struct Shape {
    chars: Zeroizing<Vec<char>>,
    /// Its middle, from the first letter to the last, without the digits and
    /// symbols people add around a word: `summer` for `Summer2024!`.
    stem: Zeroizing<String>,
}

impl Shape {
    /// Letters. Stems with fewer match by chance.
    const MIN_STEM: usize = 5;
    /// Shorter passwords are within two changes of too much.
    const MIN_LEN: usize = 8;
    const MAX_CHANGES: usize = 2;

    fn of(password: &str) -> Self {
        let lower = Zeroizing::new(password.to_lowercase());
        // Sized first: growing would leave copies behind.
        let mut chars = Zeroizing::new(Vec::with_capacity(lower.len()));
        chars.extend(lower.chars());
        Self {
            chars,
            stem: Zeroizing::new(lower.trim_matches(|c: char| !c.is_alphabetic()).to_owned()),
        }
    }

    /// The same word dressed differently, or at most two characters apart,
    /// ignoring case.
    fn similar(&self, other: &Shape) -> bool {
        let letters = self.stem.chars().filter(|c| c.is_alphabetic()).count();
        if self.stem == other.stem && letters >= Self::MIN_STEM {
            return true;
        }
        self.chars.len().min(other.chars.len()) >= Self::MIN_LEN
            && self.chars.len().abs_diff(other.chars.len()) <= Self::MAX_CHANGES
            && distance(&self.chars, &other.chars) <= Self::MAX_CHANGES
    }
}

/// How many characters must be added, removed, or changed to turn one into
/// the other.
fn distance(a: &[char], b: &[char]) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let changed = diagonal + usize::from(x != y);
            diagonal = row[j + 1];
            row[j + 1] = changed.min(row[j] + 1).min(row[j + 1] + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "v9#Tq2!mXw7Lz";
    const ALSO_GOOD: &str = "Kd4&pR8^sNb3Hy";

    fn login(name: &str, user: &str, site: &str, password: &str) -> Login {
        Login::of(
            name.to_owned(),
            &Item::login(Some(user), password, Some(site)),
        )
        .unwrap()
    }

    fn found(logins: &[Login]) -> Vec<Finding> {
        check(logins, |_| None, |_| String::new())
    }

    #[test]
    fn strong_different_passwords_are_fine() {
        assert!(
            found(&[
                login("a", "me", "a.com", GOOD),
                login("b", "me", "b.com", ALSO_GOOD),
                login("c", "me", "c.com", "marble otter lantern quietly"),
            ])
            .is_empty()
        );
    }

    #[test]
    fn weak_is_about_guessing_not_characters() {
        for weak in [
            "Password123!",
            "hunter2",
            "qwertyuiop",
            "1234",
            "Summer2024",
        ] {
            assert!(found(&[login("a", "me", "a.com", weak)])[0].weak, "{weak}");
        }
        // The account's own username and site are easy guesses.
        for easy in ["zanzibarium87", "velocifero87"] {
            let own = login("shop", "zanzibarium@mail.com", "velocifero.com", easy);
            assert!(own.is_weak(), "{easy}");
            assert!(!login("x", "me", "x.com", easy).is_weak(), "{easy}");
        }
        // Wherever the word is in the address, username, or item name.
        for (name, user, site) in [
            ("x", "me", "https://velocifero.x.com/login"),
            ("x", "me", "http://velocifero"),
            ("x", "ana.velocifero@x.com", "x.com"),
            ("velocifero/me", "me", "x.com"),
            ("work/velocifero-2", "me", "x.com"),
        ] {
            assert!(
                login(name, user, site, "velocifero87").is_weak(),
                "{name} {user} {site}"
            );
        }
    }

    #[test]
    fn reused_is_between_accounts() {
        let f = found(&[
            login("github", "me", "https://github.com", GOOD),
            login("gitlab", "me", "https://gitlab.com", GOOD),
            // The same account, saved twice.
            login("github-2", "Me", "https://www.github.com/login", GOOD),
        ]);
        let with = |name: &str| &f.iter().find(|f| f.name == name).unwrap().reused_with;
        assert_eq!(*with("github"), ["gitlab"]);
        assert_eq!(*with("gitlab"), ["github", "github-2"]);

        // Two accounts on one site are two accounts.
        let f = found(&[
            login("g1", "me@x.com", "google.com", GOOD),
            login("g2", "you@x.com", "google.com", GOOD),
        ]);
        assert_eq!(f.len(), 2);

        // One account saved twice, and nothing else, is no finding.
        assert!(
            found(&[
                login("a", "me", "a.com", GOOD),
                login("a-2", "me", "a.com", GOOD),
            ])
            .is_empty()
        );
    }

    #[test]
    fn similar_is_a_small_variation() {
        let similar = |a: &str, b: &str| Shape::of(a).similar(&Shape::of(b));
        assert!(similar("Summer2024", "Summer2025"));
        assert!(similar("Summer2024!", "summer1"));
        assert!(similar("correct-horse-1x", "correct-horse-2y"));
        assert!(!similar(GOOD, ALSO_GOOD));
        assert!(!similar("cat1", "cat2"));
        // Digits inside the stem don't count as letters.
        assert!(!similar("a1b2c", "a1b2c!!!99999"));
        assert!(!similar("12345678", "87654321"));

        let f = found(&[
            login("a", "me", "a.com", "v9#Tq2!mXw7Lz"),
            login("b", "me", "b.com", "v9#Tq2!mXw7La"),
        ]);
        assert_eq!(f[0].similar_to, ["b"]);
        assert!(f[0].reused_with.is_empty() && !f[0].weak);
    }

    #[test]
    fn distances() {
        let d = |a: &str, b: &str| {
            distance(
                &a.chars().collect::<Vec<_>>(),
                &b.chars().collect::<Vec<_>>(),
            )
        };
        assert_eq!(d("kitten", "sitting"), 3);
        assert_eq!(d("", "abc"), 3);
        assert_eq!(d("abc", "abc"), 0);
        assert_eq!(d("abcd", "bcd"), 1);
    }

    #[test]
    fn worst_first_and_dismissed_last() {
        let mut weak = login("weak", "me", "a.com", "hunter2");
        let leaked = login("leaked", "me", "b.com", GOOD);
        let mut quiet = login("a-quiet", "me", "c.com", "1234");
        quiet.dismissed = Some(Dismissed { breached: false });
        let check_all = |weak: &Login, all: &[&Login]| {
            let copies: Vec<Login> = all
                .iter()
                .chain([&weak])
                .map(|l| Login {
                    name: l.name.clone(),
                    username: l.username.clone(),
                    url: l.url.clone(),
                    sites: l.sites.clone(),
                    site_words: l.site_words.clone(),
                    password: l.password.clone(),
                    dismissed: l.dismissed,
                })
                .collect();
            check(
                &copies,
                |p| (p == GOOD || p == "hunter2").then_some(7),
                |_| String::new(),
            )
        };
        let f = check_all(&weak, &[&quiet, &leaked]);
        let names: Vec<_> = f.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["weak", "leaked", "a-quiet"]);
        assert_eq!(f[0].breached, Some(7));
        assert!(f[2].dismissed);

        // A breach warns again, unless it was known when dismissed.
        weak.dismissed = Some(Dismissed { breached: false });
        assert!(!check_all(&weak, &[])[0].dismissed);
        weak.dismissed = Some(Dismissed { breached: true });
        assert!(check_all(&weak, &[])[0].dismissed);
    }

    #[test]
    fn only_logins_with_a_password_count() {
        assert!(Login::of("s".into(), &Item::secret("1234")).is_none());
        assert!(Login::of("l".into(), &Item::login(Some("me"), "", None)).is_none());
    }
}
