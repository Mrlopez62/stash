//! Standard fields: everything stash knows about a field from its label.
//!
//! A standard field is known by its label within a kind of item: a card's
//! `number`, a login's `website`. Every fact about one (whether it's safe to
//! show without the sensitive key, the kind it's stored as, how its value is
//! cleaned up, whether it goes to the phone) is one entry in [`STANDARD`], so
//! a new field is one entry and every reader agrees on it.
//!
//! Any other field is a custom field: secret, shown as its kind says, left
//! as typed, and kept off the phone. Nothing here can make an unknown field
//! public.

use zeroize::Zeroizing;

use crate::item::{
    ACCOUNT_HOLDER, ACCOUNT_NUMBER, ACCOUNT_TYPE, BANK_NAME, BILLING_ZIP, CARD_COLOR, CARD_COLORS,
    CARD_NUMBER, CARDHOLDER, CVV, EXPIRY, FINGERPRINT, IBAN, KEY_PAGE, KEY_REVOKED,
    ONE_TIME_PASSWORD, PASSWORD, PIN, PREVIOUS_PASSWORD, PRIVATE_KEY, PUBLIC_KEY, RECOVERY_CODES,
    REPLACED_ON, ROUTING_NUMBER, SWIFT, USERNAME, VALUE_BEFORE_ROTATION, WEBSITE,
};
use crate::otp::Totp;
use crate::{Error, Field, FieldKind, Kind, Result, payment};

/// Whether a field's value is safe to show without the sensitive key, in an
/// item's redacted copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secrecy {
    Secret,
    /// Shown, as long as its value is one [`Value`] allows.
    Public,
}

/// What a field's value may be, and how it's cleaned up on every save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// Anything, kept as typed.
    Any,
    /// Digits only: card and routing numbers.
    Digits,
    /// MM/YY.
    Expiry,
    /// No whitespace, upper case: an IBAN.
    Compact,
    /// Trimmed, upper case: a SWIFT code.
    Upper,
    /// One entry per line, no blank lines or stray spaces: recovery codes.
    Lines,
    /// An `https://` address, so opening it can't start anything else.
    HttpsUrl,
    /// Only one of these; an edit to anything else is refused.
    OneOf(&'static [&'static str]),
}

/// How a hidden-by-default field is shown before it's revealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// As its field kind says.
    AsKind,
    /// Its last four, like a statement: card and account numbers.
    LastFour,
    /// Not as a value at all: it's how the apps draw the item.
    Appearance,
}

/// Everything stash knows about one standard field.
#[derive(Debug)]
pub struct StandardField {
    pub label: &'static str,
    /// The kinds of item it's standard in. The same label in any other kind
    /// is a custom field.
    pub kinds: &'static [Kind],
    /// Other names `stash://item#name` finds it by, as [`label_key`]s.
    pub aliases: &'static [&'static str],
    pub secrecy: Secrecy,
    /// The kind it's always stored as, whatever a client sent; `None` leaves
    /// the kind to whoever edits it.
    pub stored_as: Option<FieldKind>,
    pub value: Value,
    pub shown: Shown,
    /// Whether `stash export --phone` copies it.
    pub to_phone: bool,
}

impl StandardField {
    /// Whether `value` is one this field may hold.
    pub fn allows(&self, value: &str) -> bool {
        match self.value {
            Value::OneOf(allowed) => allowed.contains(&value),
            Value::HttpsUrl => {
                url::Url::parse(value).is_ok_and(|u| u.scheme() == "https" && u.has_host())
            }
            _ => true,
        }
    }

    /// Whether the redacted copy shows `value`.
    pub fn shows_redacted(&self, value: &str) -> bool {
        self.secrecy == Secrecy::Public && self.allows(value)
    }

    /// `value` in canonical form, or `None` if it's already canonical or
    /// can't be read (an expiry that doesn't parse is left for `validate`).
    pub(crate) fn clean(&self, value: &str) -> Option<Zeroizing<String>> {
        let clean = match self.value {
            Value::Any | Value::HttpsUrl | Value::OneOf(_) => return None,
            Value::Digits => payment::digits(value),
            Value::Expiry => {
                let (m, y) = payment::parse_expiry(value).ok()?;
                Zeroizing::new(payment::format_expiry(m, y))
            }
            Value::Compact => {
                let mut out = Zeroizing::new(String::with_capacity(value.len()));
                out.extend(
                    value
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .flat_map(char::to_uppercase),
                );
                out
            }
            Value::Upper => Zeroizing::new(value.trim().to_uppercase()),
            Value::Lines => {
                let mut out = Zeroizing::new(String::with_capacity(value.len()));
                for line in value.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(line);
                }
                out
            }
        };
        (*clean != value).then_some(clean)
    }
}

const SECRET: &[Kind] = &[Kind::Secret];
const LOGIN: &[Kind] = &[Kind::Login];
const CARD: &[Kind] = &[Kind::Card];
const BANK: &[Kind] = &[Kind::Bank];
const SSH: &[Kind] = &[Kind::Ssh];

const fn public(label: &'static str, kinds: &'static [Kind]) -> StandardField {
    StandardField {
        label,
        kinds,
        aliases: &[],
        secrecy: Secrecy::Public,
        stored_as: None,
        value: Value::Any,
        shown: Shown::AsKind,
        to_phone: true,
    }
}

const fn secret(label: &'static str, kinds: &'static [Kind]) -> StandardField {
    StandardField {
        label,
        kinds,
        aliases: &[],
        secrecy: Secrecy::Secret,
        stored_as: Some(FieldKind::Concealed),
        value: Value::Any,
        shown: Shown::AsKind,
        to_phone: true,
    }
}

/// Every standard field.
pub static STANDARD: &[StandardField] = &[
    // Secrets, which never go to the phone. The last three are written only
    // by a rotation (see `crate::rotation`).
    StandardField {
        stored_as: Some(FieldKind::Url),
        value: Value::HttpsUrl,
        to_phone: false,
        ..public(KEY_PAGE, SECRET)
    },
    StandardField {
        to_phone: false,
        ..secret(VALUE_BEFORE_ROTATION, SECRET)
    },
    StandardField {
        stored_as: Some(FieldKind::Text),
        to_phone: false,
        ..public(REPLACED_ON, SECRET)
    },
    StandardField {
        stored_as: Some(FieldKind::Text),
        to_phone: false,
        ..public(KEY_REVOKED, SECRET)
    },
    // Logins.
    public(USERNAME, LOGIN),
    StandardField {
        // A login's password is left as its owner set it.
        stored_as: None,
        ..secret(PASSWORD, LOGIN)
    },
    public(WEBSITE, LOGIN),
    StandardField {
        // A 2FA secret, which a client stores as `otp`.
        stored_as: None,
        ..secret(ONE_TIME_PASSWORD, LOGIN)
    },
    StandardField {
        // They get someone past the login's 2FA.
        aliases: &["recoverycode", "backupcode", "backupcodes"],
        value: Value::Lines,
        to_phone: false,
        ..secret(RECOVERY_CODES, LOGIN)
    },
    StandardField {
        // Of no use on a phone.
        to_phone: false,
        ..secret(PREVIOUS_PASSWORD, LOGIN)
    },
    // Cards.
    StandardField {
        aliases: &["name", "nameoncard", "holder"],
        ..public(CARDHOLDER, CARD)
    },
    StandardField {
        aliases: &["cardnumber", "card", "pan"],
        value: Value::Digits,
        shown: Shown::LastFour,
        ..secret(CARD_NUMBER, CARD)
    },
    StandardField {
        aliases: &["exp", "expiration", "expirationdate", "expires"],
        value: Value::Expiry,
        ..public(EXPIRY, CARD)
    },
    StandardField {
        aliases: &["cvc", "csc", "securitycode", "cvv2"],
        ..secret(CVV, CARD)
    },
    secret(PIN, &[Kind::Card, Kind::Bank]),
    StandardField {
        aliases: &["zip", "postcode", "postalcode"],
        ..public(BILLING_ZIP, CARD)
    },
    StandardField {
        stored_as: Some(FieldKind::Text),
        value: Value::OneOf(CARD_COLORS),
        shown: Shown::Appearance,
        ..public(CARD_COLOR, CARD)
    },
    // Bank accounts.
    public(BANK_NAME, BANK),
    public(ACCOUNT_HOLDER, BANK),
    public(ACCOUNT_TYPE, BANK),
    StandardField {
        aliases: &["routing", "aba", "routingno"],
        value: Value::Digits,
        ..public(ROUTING_NUMBER, BANK)
    },
    StandardField {
        aliases: &["account", "accountno"],
        shown: Shown::LastFour,
        ..secret(ACCOUNT_NUMBER, BANK)
    },
    StandardField {
        value: Value::Compact,
        shown: Shown::LastFour,
        ..secret(IBAN, BANK)
    },
    StandardField {
        aliases: &["bic", "swiftcode"],
        value: Value::Upper,
        ..public(SWIFT, BANK)
    },
    // SSH keys, which never go to the phone. The public key and fingerprint
    // are derived from the private key.
    StandardField {
        to_phone: false,
        ..secret(PRIVATE_KEY, SSH)
    },
    StandardField {
        stored_as: Some(FieldKind::Text),
        to_phone: false,
        ..public(PUBLIC_KEY, SSH)
    },
    StandardField {
        stored_as: Some(FieldKind::Text),
        to_phone: false,
        ..public(FINGERPRINT, SSH)
    },
];

/// The standard field `label` names in an item of `kind`, if any.
pub fn standard(kind: Kind, label: &str) -> Option<&'static StandardField> {
    let key = label_key(label);
    STANDARD
        .iter()
        .find(|f| f.kinds.contains(&kind) && label_key(f.label) == key)
}

/// The standard field an alias names in an item of `kind`, if any.
pub(crate) fn aliased(kind: Kind, key: &str) -> Option<&'static StandardField> {
    STANDARD
        .iter()
        .find(|f| f.kinds.contains(&kind) && f.aliases.contains(&key))
}

/// Check a typed field against the rules for its item's kind: a 2FA secret
/// must be real, and a standard field's value one it allows. Edits check the
/// fields they change, and new items every field, so both mean the same by
/// "allowed". Values saved long ago aren't checked again.
pub(crate) fn check(kind: Kind, field: &Field) -> Result<()> {
    if field.kind == FieldKind::Otp {
        Totp::parse_new(&field.value)?;
    }
    if let Some(standard) = standard(kind, &field.label)
        && !standard.allows(&field.value)
    {
        return Err(Error::InvalidItem(match standard.value {
            Value::HttpsUrl => format!("the {} must be an https:// address", standard.label),
            _ => format!("unknown {}", standard.label),
        }));
    }
    Ok(())
}

/// Whether a field other than the one at `except` is already called
/// `label`.
pub(crate) fn taken(fields: &[Field], except: Option<usize>, label: &str) -> bool {
    let wanted = label_key(label);
    fields
        .iter()
        .enumerate()
        .any(|(i, f)| Some(i) != except && label_key(&f.label) == wanted)
}

/// What a label is, for matching: case, spaces, dashes, and underscores
/// aside. Two labels with the same key name the same field.
pub fn label_key(label: &str) -> String {
    label
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: &[Kind] = &[
        Kind::Secret,
        Kind::Login,
        Kind::Note,
        Kind::Card,
        Kind::Bank,
        Kind::Ssh,
    ];

    #[test]
    fn every_label_and_alias_names_one_field_per_kind() {
        for &kind in KINDS {
            let mut names: Vec<String> = Vec::new();
            for f in STANDARD.iter().filter(|f| f.kinds.contains(&kind)) {
                for name in std::iter::once(label_key(f.label))
                    .chain(f.aliases.iter().map(|a| (*a).to_owned()))
                {
                    assert!(!names.contains(&name), "{name} twice in {kind}");
                    names.push(name);
                }
                for alias in f.aliases {
                    assert_eq!(label_key(alias), *alias, "alias {alias} isn't a key");
                }
            }
        }
    }

    #[test]
    fn every_field_is_found_by_its_label_written_any_way() {
        for f in STANDARD {
            for &kind in f.kinds {
                let shouted = f.label.to_uppercase().replace(' ', "_");
                assert!(std::ptr::eq(standard(kind, &shouted).unwrap(), f));
                for alias in f.aliases {
                    assert!(std::ptr::eq(aliased(kind, alias).unwrap(), f));
                }
            }
            for &kind in KINDS.iter().filter(|k| !f.kinds.contains(k)) {
                assert!(
                    standard(kind, f.label).is_none_or(|other| !std::ptr::eq(other, f)),
                    "{} leaks into {kind}",
                    f.label
                );
            }
        }
    }

    #[test]
    fn secret_fields_are_stored_hidden_and_shown_masked() {
        for f in STANDARD.iter().filter(|f| f.secrecy == Secrecy::Secret) {
            assert_ne!(f.stored_as, Some(FieldKind::Text), "{}", f.label);
            assert_ne!(f.shown, Shown::Appearance, "{}", f.label);
            assert!(!f.shows_redacted("anything"), "{}", f.label);
        }
        for f in STANDARD.iter().filter(|f| f.shown == Shown::LastFour) {
            assert_eq!(f.secrecy, Secrecy::Secret, "{}", f.label);
        }
    }

    #[test]
    fn unknown_fields_are_custom() {
        assert!(standard(Kind::Card, "security answer").is_none());
        assert!(standard(Kind::Bank, EXPIRY).is_none());
        assert!(standard(Kind::Login, CARD_NUMBER).is_none());
        assert!(standard(Kind::Note, USERNAME).is_none());
    }

    #[test]
    fn values_are_cleaned_up() {
        let clean = |label: &str, kind: Kind, v: &str| {
            standard(kind, label)
                .unwrap()
                .clean(v)
                .map(|s| s.to_string())
        };
        assert_eq!(
            clean(CARD_NUMBER, Kind::Card, "4242 4242").as_deref(),
            Some("42424242")
        );
        assert_eq!(clean(CARD_NUMBER, Kind::Card, "42424242"), None);
        assert_eq!(
            clean(EXPIRY, Kind::Card, "8/2027").as_deref(),
            Some("08/27")
        );
        assert_eq!(clean(EXPIRY, Kind::Card, "soon"), None);
        assert_eq!(
            clean(IBAN, Kind::Bank, "gb82 west").as_deref(),
            Some("GB82WEST")
        );
        assert_eq!(clean(SWIFT, Kind::Bank, " deut ").as_deref(), Some("DEUT"));
        assert_eq!(
            clean(RECOVERY_CODES, Kind::Login, " a b \n\n c ").as_deref(),
            Some("a b\nc")
        );
        assert_eq!(clean(CARD_COLOR, Kind::Card, "plum"), None);
    }

    #[test]
    fn a_card_color_is_one_of_the_known_ones() {
        let color = standard(Kind::Card, CARD_COLOR).unwrap();
        assert!(color.shows_redacted("plum"));
        assert!(!color.shows_redacted("pin is 1234"));
        assert!(!color.allows("pin is 1234"));
    }
}
