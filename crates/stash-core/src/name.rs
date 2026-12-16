//! Item names: what's allowed, and the one rule every frontend uses to
//! suggest one.

use crate::{Error, Kind, site};

pub const MAX_NAME_LEN: usize = 128;

/// Check that a secret name looks like `github/token`: path-like segments of
/// ASCII letters, digits, `.`, `_`, and `-`, separated by single slashes.
pub fn validate_name(name: &str) -> Result<(), Error> {
    let invalid = |why| Err(Error::InvalidName(name.to_owned(), why));
    if name.is_empty() {
        return invalid("name is empty");
    }
    if name.len() > MAX_NAME_LEN {
        return invalid("name is longer than 128 characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return invalid("only letters, digits, `.`, `_`, `-`, and `/` are allowed");
    }
    for segment in name.split('/') {
        if segment.is_empty() {
            return invalid("leading, trailing, or repeated `/`");
        }
        if segment == "." || segment == ".." {
            return invalid("`.` and `..` segments are not allowed");
        }
    }
    Ok(())
}

/// "GitHub (work)" → "github-work": lowercase, keeping ASCII letters,
/// digits, `.` and `_`, with anything else (`-` too) run together into one `-`,
/// trimmed of `-` and `.`, and at most 60 characters.
pub fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.trim().chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '.');
    out.chars()
        .take(60)
        .collect::<String>()
        .trim_end_matches(['-', '.'])
        .to_owned()
}

/// A name for a new item, before checking it's free (see
/// [`crate::Vault::suggest_name`]): the text's slug, else the website's
/// site (`github.com`), else the kind's word (`card`); in the folder, else
/// the kind's folder (`cards/`). Always a valid name.
pub fn suggest(kind: Kind, folder: Option<&str>, text: &str, website: Option<&str>) -> String {
    let word = kind_word(kind);
    let base = Some(slug(text))
        .filter(|s| !s.is_empty())
        .or_else(|| website.and_then(site::website_name))
        .unwrap_or_else(|| word.to_owned());
    let folder = folder
        .map(|f| {
            f.split('/')
                .map(slug)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("/")
        })
        .filter(|f| !f.is_empty())
        .or_else(|| kind_folder(kind).map(str::to_owned));
    let Some(folder) = folder else {
        return if validate_name(&base).is_ok() {
            base
        } else {
            word.to_owned()
        };
    };
    [format!("{folder}/{base}"), format!("{folder}/{word}")]
        .into_iter()
        .find(|name| validate_name(name).is_ok())
        .unwrap_or_else(|| word.to_owned())
}

/// What the apps send to ask for a new item's name: `{"kind": "login",
/// "text": "GitHub", "website": "https://github.com", "editing": "github"}`.
/// See [`crate::Vault::suggest_name`].
#[derive(Debug, serde::Deserialize)]
pub struct NameRequest {
    pub kind: Kind,
    #[serde(default)]
    pub folder: Option<String>,
    /// A nickname, a 2FA issuer, "visa 4242": whatever names it.
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub website: Option<String>,
    /// The name of the item being edited, if it's not new.
    #[serde(default)]
    pub editing: Option<String>,
}

/// What an item of this kind is called when nothing better is known.
fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "login",
        Kind::Card => "card",
        Kind::Bank => "bank-account",
        Kind::Note => "note",
        Kind::Secret => "secret",
        Kind::Ssh => "ssh-key",
    }
}

/// Where a new item of this kind goes when no folder is given.
fn kind_folder(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Card => Some("cards"),
        Kind::Bank => Some("banks"),
        Kind::Note => Some("notes"),
        Kind::Login | Kind::Secret | Kind::Ssh => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_keep_what_names_allow() {
        assert_eq!(slug("Chase Checking!"), "chase-checking");
        assert_eq!(slug("my_app.v2"), "my_app.v2");
        assert_eq!(slug("  "), "");
        assert_eq!(slug("Ünion Bank"), "nion-bank");
        assert_eq!(slug(&"a".repeat(90)).len(), 60);
        assert_eq!(slug(".hidden-"), "hidden");
        assert_eq!(slug("a -- b"), "a-b");
    }

    #[test]
    fn a_suggestion_comes_from_the_text_then_the_site_then_the_kind() {
        let login = |text, site| suggest(Kind::Login, None, text, site);
        assert_eq!(login("GitHub (work)", Some("github.com")), "github-work");
        assert_eq!(
            login("", Some("https://accounts.github.com/login")),
            "github.com"
        );
        assert_eq!(login("", Some("accounts.github.com")), "github.com");
        assert_eq!(login("", Some("http://localhost:3000")), "localhost-3000");
        assert_eq!(login("", None), "login");
        assert_eq!(
            suggest(Kind::Card, None, "Visa 4242", None),
            "cards/visa-4242"
        );
        assert_eq!(suggest(Kind::Bank, None, "", None), "banks/bank-account");
        assert_eq!(
            suggest(Kind::Note, Some("Work Stuff"), "", None),
            "work-stuff/note"
        );
    }

    #[test]
    fn suggestions_are_always_valid() {
        for title in [
            "",
            "  ",
            "日本語",
            "../../etc",
            "a/b//c",
            &"x".repeat(300),
            "Ünïcödé Bank",
        ] {
            let name = suggest(Kind::Login, Some("../Work//"), title, None);
            assert!(validate_name(&name).is_ok(), "{title:?} → {name:?}");
        }
        let deep = vec!["folder"; 30].join("/");
        assert_eq!(suggest(Kind::Card, Some(&deep), "visa", None), "card");
    }

    #[test]
    fn accepts_typical_names() {
        for name in [
            "github",
            "github/token",
            "aws/prod/ACCESS_KEY",
            "my-app.v2/api_key",
        ] {
            assert!(validate_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn rejects_bad_names() {
        let long = "a".repeat(MAX_NAME_LEN + 1);
        for name in [
            "",
            "/a",
            "a/",
            "a//b",
            "a/../b",
            ".",
            "has space",
            "emoji🔑",
            &long,
        ] {
            assert!(validate_name(name).is_err(), "{name}");
        }
    }
}
