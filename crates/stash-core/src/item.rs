//! Items: what a vault entry holds.
//!
//! - **secret**: one value (an API token, a key). The original kind, stored
//!   in the original encoding so any bytes work.
//! - **login**: username, password, website, optional 2FA and recovery
//!   codes, notes.
//! - **note**: free text.
//! - **card**: a payment card (number, expiry, security code, PIN).
//! - **bank**: a bank account (routing and account numbers, IBAN, SWIFT).
//! - **ssh**: an Ed25519 SSH key, for the SSH agent and git signing.
//!
//! An item is an ordered list of labeled fields, each with a type that says
//! how to treat it (concealed fields are hidden by default, `otp` fields
//! produce codes). This mirrors how 1Password models items, so the Mac app
//! can show and edit any of them the same way.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, payment, ssh};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Secret,
    Login,
    Note,
    Card,
    Bank,
    Ssh,
}

impl Kind {
    /// Cards and bank accounts: kept away from AI agents unless allowed.
    pub fn is_payment(self) -> bool {
        matches!(self, Kind::Card | Kind::Bank)
    }

    /// Items sealed under the vault's separate *sensitive* key (cards, bank
    /// accounts, SSH keys): their secret values can't be read with the key
    /// a session holds, only after a fresh Touch ID or master password.
    pub fn is_sensitive(self) -> bool {
        matches!(self, Kind::Card | Kind::Bank | Kind::Ssh)
    }

    /// "a login", "an SSH key": for messages.
    pub(crate) fn with_article(self) -> &'static str {
        match self {
            Kind::Secret => "a secret",
            Kind::Login => "a login",
            Kind::Note => "a note",
            Kind::Card => "a card",
            Kind::Bank => "a bank account",
            Kind::Ssh => "an SSH key",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Secret => "secret",
            Kind::Login => "login",
            Kind::Note => "note",
            Kind::Card => "card",
            Kind::Bank => "bank",
            Kind::Ssh => "ssh",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Text,
    Concealed,
    Url,
    Email,
    /// An `otpauth://` URI or base32 secret; references to it yield the
    /// current code.
    Otp,
}

impl FieldKind {
    /// Whether the value should be hidden unless explicitly revealed.
    pub fn is_sensitive(self) -> bool {
        matches!(self, FieldKind::Concealed | FieldKind::Otp)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub label: String,
    pub kind: FieldKind,
    pub value: String,
}

impl Field {
    pub fn new(label: &str, kind: FieldKind, value: impl Into<String>) -> Self {
        Self {
            label: label.to_owned(),
            kind,
            value: value.into(),
        }
    }
}

impl Drop for Field {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.kind.is_sensitive() {
            "<concealed>"
        } else {
            &self.value
        };
        f.debug_struct("Field")
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("value", &value)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub kind: Kind,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Unix seconds. 0 when unknown (items from before v0.6).
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    /// Set only on the redacted copy of a sensitive item (see
    /// [`Item::redacted`]): its summary, since the values it's computed
    /// from aren't there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl Drop for Item {
    fn drop(&mut self) {
        self.notes.zeroize();
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("kind", &self.kind)
            .field("fields", &self.fields)
            .field("notes", &if self.notes.is_empty() { "" } else { "<notes>" })
            .finish()
    }
}

/// What a field reference points at.
pub enum FieldValue<'a> {
    Plain(&'a str),
    /// An OTP secret; the caller turns it into the current code.
    Otp(&'a str),
}

pub const USERNAME: &str = "username";
pub const PASSWORD: &str = "password";
pub const WEBSITE: &str = "website";
pub const ONE_TIME_PASSWORD: &str = "one-time password";
/// A login's recovery (or backup) codes, for getting in without its 2FA: one
/// per line, always concealed.
pub const RECOVERY_CODES: &str = "recovery codes";
pub const CARDHOLDER: &str = "cardholder";
pub const CARD_NUMBER: &str = "number";
pub const EXPIRY: &str = "expiry";
pub const CVV: &str = "cvv";
pub const PIN: &str = "pin";
pub const BILLING_ZIP: &str = "billing zip";
/// The field that holds a card's color: how the apps draw it, not a value
/// to show. Only one of [`CARD_COLORS`] counts; no field means the card's
/// network picks.
pub const CARD_COLOR: &str = "card color";
/// The colors a card can be.
pub const CARD_COLORS: &[&str] = &[
    "graphite", "midnight", "forest", "plum", "oxblood", "copper", "titanium",
];
pub const BANK_NAME: &str = "bank";
pub const ACCOUNT_HOLDER: &str = "account holder";
pub const ACCOUNT_TYPE: &str = "account type";
pub const ROUTING_NUMBER: &str = "routing number";
pub const ACCOUNT_NUMBER: &str = "account number";
pub const IBAN: &str = "iban";
pub const SWIFT: &str = "swift";
pub const PRIVATE_KEY: &str = "private key";
pub const PUBLIC_KEY: &str = "public key";
pub const FINGERPRINT: &str = "fingerprint";

/// The parts of a payment card, as entered.
#[derive(Default)]
pub struct CardDetails<'a> {
    pub cardholder: Option<&'a str>,
    pub number: &'a str,
    pub expiry: Option<&'a str>,
    pub cvv: Option<&'a str>,
    pub pin: Option<&'a str>,
    pub billing_zip: Option<&'a str>,
}

/// The parts of a bank account, as entered.
#[derive(Default)]
pub struct BankDetails<'a> {
    pub bank: Option<&'a str>,
    pub holder: Option<&'a str>,
    pub account_type: Option<&'a str>,
    pub routing: Option<&'a str>,
    pub account_number: Option<&'a str>,
    pub iban: Option<&'a str>,
    pub swift: Option<&'a str>,
    pub pin: Option<&'a str>,
}

impl Item {
    pub fn secret(value: impl Into<String>) -> Self {
        Self::with(
            Kind::Secret,
            vec![Field::new("value", FieldKind::Concealed, value)],
        )
    }

    pub fn login(username: Option<&str>, password: &str, url: Option<&str>) -> Self {
        let mut fields = Vec::new();
        if let Some(u) = username {
            let kind = if u.contains('@') {
                FieldKind::Email
            } else {
                FieldKind::Text
            };
            fields.push(Field::new(USERNAME, kind, u));
        }
        fields.push(Field::new(PASSWORD, FieldKind::Concealed, password));
        if let Some(url) = url {
            fields.push(Field::new(WEBSITE, FieldKind::Url, url));
        }
        Self::with(Kind::Login, fields)
    }

    /// A payment card, validated and normalized: digits-only number,
    /// expiry as MM/YY.
    pub fn card(c: &CardDetails<'_>) -> Result<Self, Error> {
        let mut fields = Vec::new();
        let mut push = |label: &str, kind: FieldKind, value: Option<&str>| {
            if let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) {
                fields.push(Field::new(label, kind, v));
            }
        };
        push(CARDHOLDER, FieldKind::Text, c.cardholder);
        let number = payment::digits(c.number);
        push(CARD_NUMBER, FieldKind::Concealed, Some(&number));
        if let Some(expiry) = c.expiry {
            payment::validate_expiry(expiry)?;
        }
        let expiry = c
            .expiry
            .map(payment::parse_expiry)
            .transpose()?
            .map(|(m, y)| payment::format_expiry(m, y));
        push(EXPIRY, FieldKind::Text, expiry.as_deref());
        push(CVV, FieldKind::Concealed, c.cvv);
        push(PIN, FieldKind::Concealed, c.pin);
        push(BILLING_ZIP, FieldKind::Text, c.billing_zip);
        let item = Self::with(Kind::Card, fields);
        item.validate()?;
        Ok(item)
    }

    /// A bank account, validated: routing checksum and IBAN mod-97.
    pub fn bank(b: &BankDetails<'_>) -> Result<Self, Error> {
        let mut fields = Vec::new();
        let mut push = |label: &str, kind: FieldKind, value: Option<&str>| {
            if let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) {
                fields.push(Field::new(label, kind, v));
            }
        };
        push(BANK_NAME, FieldKind::Text, b.bank);
        push(ACCOUNT_HOLDER, FieldKind::Text, b.holder);
        push(ACCOUNT_TYPE, FieldKind::Text, b.account_type);
        push(
            ROUTING_NUMBER,
            FieldKind::Text,
            b.routing
                .map(payment::digits)
                .as_deref()
                .map(String::as_str),
        );
        push(ACCOUNT_NUMBER, FieldKind::Concealed, b.account_number);
        let iban = b.iban.map(|i| {
            let mut compact = Zeroizing::new(String::with_capacity(i.len()));
            compact.extend(
                i.chars()
                    .filter(|c| !c.is_whitespace())
                    .map(|c| c.to_ascii_uppercase()),
            );
            compact
        });
        push(
            IBAN,
            FieldKind::Concealed,
            iban.as_deref().map(String::as_str),
        );
        push(
            SWIFT,
            FieldKind::Text,
            b.swift.map(str::to_uppercase).as_deref(),
        );
        push(PIN, FieldKind::Concealed, b.pin);
        let item = Self::with(Kind::Bank, fields);
        item.validate()?;
        Ok(item)
    }

    /// An SSH key item. Its public key and fingerprint are derived from the
    /// private key (on every save, too), so they can't disagree.
    pub fn ssh_key(pair: &ssh::KeyPair) -> Self {
        let mut item = Self::with(
            Kind::Ssh,
            vec![Field::new(
                PRIVATE_KEY,
                FieldKind::Concealed,
                pair.to_openssh().as_str(),
            )],
        );
        item.normalize();
        item
    }

    /// The key pair in an SSH key item.
    pub fn ssh_key_pair(&self) -> Result<ssh::KeyPair, Error> {
        let text = self
            .labeled(PRIVATE_KEY)
            .ok_or_else(|| Error::InvalidSshKey("an SSH key item needs its private key".into()))?;
        ssh::KeyPair::from_openssh(&text.value, None)
    }

    /// Put payment fields in their canonical form (digits-only card and
    /// routing numbers, MM/YY expiry, compact uppercase IBAN). Done on every
    /// save, so edits from any client end up the same as new items.
    pub fn normalize(&mut self) {
        // The secret parts of cards, bank accounts, and SSH keys are always
        // concealed, whatever kind a client sent them as.
        let secret_labels: &[&str] = match self.kind {
            Kind::Card => &[CARD_NUMBER, CVV, PIN],
            Kind::Bank => &[ACCOUNT_NUMBER, IBAN, PIN],
            Kind::Ssh => &[PRIVATE_KEY],
            _ => &[],
        };
        for field in &mut self.fields {
            if secret_labels.contains(&field.label.as_str()) {
                field.kind = FieldKind::Concealed;
            }
        }
        if self.kind == Kind::Login {
            self.normalize_recovery_codes();
        }
        if self.kind == Kind::Ssh {
            self.derive_ssh_fields();
            return;
        }
        if !self.kind.is_payment() {
            return;
        }
        for field in &mut self.fields {
            let normalized = match field.label.as_str() {
                CARD_NUMBER | ROUTING_NUMBER => Some(payment::digits(&field.value).to_string()),
                EXPIRY => payment::parse_expiry(&field.value)
                    .ok()
                    .map(|(m, y)| payment::format_expiry(m, y)),
                IBAN => Some(
                    field
                        .value
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                        .to_uppercase(),
                ),
                SWIFT => Some(field.value.trim().to_uppercase()),
                _ => None,
            };
            match normalized {
                Some(v) if v != field.value => {
                    field.value.zeroize();
                    field.value = v;
                }
                // Unchanged: wipe the copy before it's freed.
                Some(mut v) => v.zeroize(),
                None => {}
            }
        }
    }

    /// Recovery codes are concealed however they were added, one per line with
    /// no stray spaces or blank lines. Spaces inside a code are kept.
    fn normalize_recovery_codes(&mut self) {
        let wanted = normalize(RECOVERY_CODES);
        for field in &mut self.fields {
            if normalize(&field.label) != wanted || field.kind == FieldKind::Otp {
                continue;
            }
            field.kind = FieldKind::Concealed;
            // Never longer than the original, so it's not reallocated (which
            // would leave an unwiped copy behind).
            let mut clean = String::with_capacity(field.value.len());
            for line in field.value.lines().map(str::trim) {
                if line.is_empty() {
                    continue;
                }
                if !clean.is_empty() {
                    clean.push('\n');
                }
                clean.push_str(line);
            }
            field.value.zeroize();
            field.value = clean;
        }
    }

    fn derive_ssh_fields(&mut self) {
        let Ok(pair) = self.ssh_key_pair() else {
            return;
        };
        let derived = [
            (PUBLIC_KEY, pair.public_line()),
            (FINGERPRINT, pair.fingerprint()),
        ];
        for (label, value) in derived {
            match self.fields.iter_mut().find(|f| f.label == label) {
                Some(f) => {
                    f.kind = FieldKind::Text;
                    f.value = value;
                }
                None => self.fields.push(Field::new(label, FieldKind::Text, value)),
            }
        }
    }

    /// Check a card's, bank account's, or SSH key's fields. Other kinds
    /// always pass.
    pub fn validate(&self) -> Result<(), Error> {
        let value = |label: &str| self.labeled(label).map(|f| f.value.as_str());
        match self.kind {
            Kind::Card => {
                let number = value(CARD_NUMBER)
                    .ok_or_else(|| Error::InvalidPayment("a card needs its number".into()))?;
                let brand = payment::validate_card_number(number)?;
                if let Some(expiry) = value(EXPIRY) {
                    payment::validate_expiry(expiry)?;
                }
                if let Some(cvv) = value(CVV) {
                    payment::validate_cvv(cvv, brand)?;
                }
                Ok(())
            }
            Kind::Bank => {
                if value(ACCOUNT_NUMBER).is_none() && value(IBAN).is_none() {
                    return Err(Error::InvalidPayment(
                        "a bank account needs an account number or an IBAN".into(),
                    ));
                }
                if let Some(routing) = value(ROUTING_NUMBER) {
                    payment::validate_routing(routing)?;
                }
                if let Some(iban) = value(IBAN) {
                    payment::validate_iban(iban)?;
                }
                Ok(())
            }
            Kind::Ssh => self.ssh_key_pair().map(|_| ()),
            _ => Ok(()),
        }
    }

    /// A one-line description with nothing sensitive in it, for lists:
    /// "Visa •••• 4242 · 08/27", "Chase · Checking •••• 6789".
    pub fn subtitle(&self) -> Option<String> {
        if let Some(summary) = &self.summary {
            return Some(summary.clone());
        }
        let value = |label: &str| self.labeled(label).map(|f| f.value.as_str());
        match self.kind {
            Kind::Card => {
                let number = value(CARD_NUMBER)?;
                let mut s = format!(
                    "{} •••• {}",
                    payment::brand(number).name(),
                    payment::last4(number)
                );
                if let Some(expiry) = value(EXPIRY) {
                    s.push_str(&format!(" · {expiry}"));
                }
                Some(s)
            }
            Kind::Bank => {
                let tail = value(ACCOUNT_NUMBER).or(value(IBAN)).map(payment::last4);
                let parts: Vec<String> = [
                    value(BANK_NAME).map(str::to_owned),
                    match (value(ACCOUNT_TYPE), tail) {
                        (Some(t), Some(l)) => Some(format!("{} •••• {l}", capitalize(t))),
                        (None, Some(l)) => Some(format!("•••• {l}")),
                        (Some(t), None) => Some(capitalize(t)),
                        (None, None) => None,
                    },
                ]
                .into_iter()
                .flatten()
                .collect();
                (!parts.is_empty()).then(|| parts.join(" · "))
            }
            Kind::Ssh => {
                let fp = value(FINGERPRINT)?;
                Some(format!("Ed25519 · {}…", &fp[..fp.len().min(19)]))
            }
            _ => None,
        }
    }

    pub fn note(text: impl Into<String>) -> Self {
        let mut item = Self::with(Kind::Note, Vec::new());
        item.notes = text.into();
        item
    }

    fn with(kind: Kind, fields: Vec<Field>) -> Self {
        Self {
            kind,
            fields,
            notes: String::new(),
            created: 0,
            updated: 0,
            summary: None,
        }
    }

    /// The value `stash get` and plain `stash://name` references return: a
    /// login's password, a note's text, a secret's value.
    pub fn primary(&self) -> Option<&str> {
        match self.kind {
            Kind::Note => Some(&self.notes),
            Kind::Login => self
                .labeled(PASSWORD)
                .or_else(|| self.fields.iter().find(|f| f.kind == FieldKind::Concealed))
                .map(|f| f.value.as_str()),
            Kind::Secret => self.fields.first().map(|f| f.value.as_str()),
            Kind::Card => self.labeled(CARD_NUMBER).map(|f| f.value.as_str()),
            Kind::Bank => self
                .labeled(ACCOUNT_NUMBER)
                .or_else(|| self.labeled(IBAN))
                .map(|f| f.value.as_str()),
            Kind::Ssh => self.labeled(PRIVATE_KEY).map(|f| f.value.as_str()),
        }
    }

    /// Look up a field the way references do (`stash://github#username`).
    ///
    /// Labels match ignoring case, spaces, `-`, and `_`. A few names also
    /// work by type: `password` (first concealed field), `username` (first
    /// text or email field), `url`/`website` (first URL), `otp`/`totp`/`2fa`/
    /// `code` (first one-time password), and `notes`.
    pub fn field(&self, selector: &str) -> Option<FieldValue<'_>> {
        let wanted = normalize(selector);
        if let Some(f) = self.fields.iter().find(|f| normalize(&f.label) == wanted) {
            return Some(value_of(f));
        }
        let by_kind = |pred: fn(&Field) -> bool| self.fields.iter().find(|f| pred(f)).map(value_of);
        // Common names for payment fields.
        let alias = match wanted.as_str() {
            "cardnumber" | "card" | "pan" => Some(CARD_NUMBER),
            "cvc" | "csc" | "securitycode" | "cvv2" => Some(CVV),
            "exp" | "expiration" | "expirationdate" | "expires" => Some(EXPIRY),
            "name" | "nameoncard" | "holder" if self.kind == Kind::Card => Some(CARDHOLDER),
            "zip" | "postcode" | "postalcode" => Some(BILLING_ZIP),
            "account" | "accountno" => Some(ACCOUNT_NUMBER),
            "routing" | "aba" | "routingno" => Some(ROUTING_NUMBER),
            "bic" | "swiftcode" => Some(SWIFT),
            "recoverycode" | "backupcode" | "backupcodes" => Some(RECOVERY_CODES),
            _ => None,
        };
        if let Some(f) = alias.and_then(|label| self.labeled(label)) {
            return Some(value_of(f));
        }
        match wanted.as_str() {
            "password" => by_kind(|f| f.kind == FieldKind::Concealed),
            "username" | "user" | "email" => {
                by_kind(|f| matches!(f.kind, FieldKind::Text | FieldKind::Email))
            }
            "url" | "website" => by_kind(|f| f.kind == FieldKind::Url),
            "otp" | "totp" | "2fa" | "code" | "onetimepassword" => {
                by_kind(|f| f.kind == FieldKind::Otp)
            }
            "notes" if !self.notes.is_empty() => Some(FieldValue::Plain(&self.notes)),
            _ => None,
        }
    }

    pub fn labeled(&self, label: &str) -> Option<&Field> {
        let wanted = normalize(label);
        self.fields.iter().find(|f| normalize(&f.label) == wanted)
    }

    /// Set a field's value and kind, adding the field if it doesn't exist.
    pub fn set(&mut self, label: &str, kind: FieldKind, value: impl Into<String>) {
        let wanted = normalize(label);
        match self
            .fields
            .iter_mut()
            .find(|f| normalize(&f.label) == wanted)
        {
            Some(field) => {
                // Wipe the old value before it's freed.
                field.value.zeroize();
                field.value = value.into();
                field.kind = kind;
            }
            None => self.fields.push(Field::new(label, kind, value)),
        }
    }

    /// The first username-like field, for listings.
    pub fn username(&self) -> Option<&str> {
        self.labeled(USERNAME).map(|f| f.value.as_str())
    }

    /// The first URL field, for listings.
    pub fn url(&self) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.kind == FieldKind::Url)
            .map(|f| f.value.as_str())
    }

    /// The copy of a sensitive item that the session key can read: every
    /// field's label and kind, non-secret values (cardholder, expiry, SSH
    /// public key), and the summary, but no concealed or 2FA value and no
    /// notes. The full item is sealed separately.
    pub fn redacted(&self) -> Item {
        let mut copy = self.clone();
        copy.summary = self.subtitle();
        // An allowlist, not the field's kind: a kind can be changed by
        // whoever edits the item, but a value is only shown here if it's
        // one of these known non-secret details.
        let public: &[&str] = match self.kind {
            Kind::Card => &[CARDHOLDER, EXPIRY, BILLING_ZIP],
            Kind::Bank => &[
                BANK_NAME,
                ACCOUNT_HOLDER,
                ACCOUNT_TYPE,
                ROUTING_NUMBER,
                SWIFT,
            ],
            Kind::Ssh => &[PUBLIC_KEY, FINGERPRINT],
            _ => &[],
        };
        for field in &mut copy.fields {
            // A card's color is how the apps draw it, so it's shown without
            // the sensitive key, but only as one of the known color names.
            let color = self.kind == Kind::Card
                && field.label == CARD_COLOR
                && CARD_COLORS.contains(&field.value.as_str());
            if color {
                field.kind = FieldKind::Text;
            } else if !public.contains(&field.label.as_str()) {
                field.value.zeroize();
                field.value.clear();
                field.kind = FieldKind::Concealed;
            }
        }
        copy.notes.zeroize();
        copy.notes.clear();
        copy
    }

    /// Whether this is a redacted copy (see [`Item::redacted`]).
    pub fn is_redacted(&self) -> bool {
        self.summary.is_some()
    }

    pub fn has_otp(&self) -> bool {
        self.fields.iter().any(|f| f.kind == FieldKind::Otp)
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

fn value_of(f: &Field) -> FieldValue<'_> {
    if f.kind == FieldKind::Otp {
        FieldValue::Otp(&f.value)
    } else {
        FieldValue::Plain(&f.value)
    }
}

/// What a label is, for matching: case, spaces, dashes, and underscores aside.
pub(crate) fn normalize(label: &str) -> String {
    label
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn github() -> Item {
        let mut item = Item::login(Some("octocat"), "hunter2!", Some("https://github.com"));
        item.set(ONE_TIME_PASSWORD, FieldKind::Otp, "JBSWY3DPEHPK3PXP");
        item.notes = "recovery codes in the safe".into();
        item
    }

    #[test]
    fn primary_values_by_kind() {
        assert_eq!(github().primary(), Some("hunter2!"));
        assert_eq!(Item::note("hello").primary(), Some("hello"));
        assert_eq!(Item::secret("tok").primary(), Some("tok"));
    }

    #[test]
    fn field_lookup_by_label_and_alias() {
        let item = github();
        let plain = |s: &str| match item.field(s) {
            Some(FieldValue::Plain(v)) => Some(v.to_owned()),
            _ => None,
        };
        assert_eq!(plain("username").as_deref(), Some("octocat"));
        assert_eq!(plain("USER_NAME").as_deref(), Some("octocat"));
        assert_eq!(plain("password").as_deref(), Some("hunter2!"));
        assert_eq!(plain("url").as_deref(), Some("https://github.com"));
        assert_eq!(
            plain("notes").as_deref(),
            Some("recovery codes in the safe")
        );
        assert!(matches!(
            item.field("otp"),
            Some(FieldValue::Otp("JBSWY3DPEHPK3PXP"))
        ));
        assert!(matches!(
            item.field("one-time password"),
            Some(FieldValue::Otp(_))
        ));
        assert!(item.field("nope").is_none());
    }

    #[test]
    fn emails_are_typed_and_set_replaces_values() {
        let mut item = Item::login(Some("me@example.com"), "pw", None);
        assert_eq!(item.labeled(USERNAME).unwrap().kind, FieldKind::Email);
        item.set("Password", FieldKind::Concealed, "new");
        assert_eq!(item.primary(), Some("new"));
        assert_eq!(item.fields.len(), 2);
    }

    #[test]
    fn recovery_codes_are_concealed_and_tidied() {
        let mut item = github();
        // However a client labels or types them.
        item.set(
            "Recovery-Codes",
            FieldKind::Text,
            "  1234 5678 \r\n\n abcd-efgh\n",
        );
        item.normalize();
        let field = item.labeled(RECOVERY_CODES).unwrap();
        assert_eq!(field.kind, FieldKind::Concealed);
        assert_eq!(field.value, "1234 5678\nabcd-efgh");
        assert!(!format!("{item:?}").contains("abcd-efgh"));
        assert!(matches!(
            item.field("backup codes"),
            Some(FieldValue::Plain("1234 5678\nabcd-efgh"))
        ));
        // The password is still what the item stands for.
        assert_eq!(item.primary(), Some("hunter2!"));
    }

    #[test]
    fn debug_output_never_shows_secrets() {
        let shown = format!("{:?}", github());
        assert!(!shown.contains("hunter2!"));
        assert!(!shown.contains("JBSWY3DP"));
        assert!(!shown.contains("recovery"));
        assert!(shown.contains("octocat"));
    }

    #[test]
    fn round_trips_through_json() {
        let item = github();
        let json = serde_json::to_string(&item).unwrap();
        let back: Item = serde_json::from_str(&json).unwrap();
        assert_eq!(back, item);
        assert!(json.contains(r#""kind":"login""#));
    }

    fn visa() -> Item {
        Item::card(&CardDetails {
            cardholder: Some("Samus Aran"),
            number: "4242 4242 4242 4242",
            expiry: Some("8/2027"),
            cvv: Some("123"),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn cards_are_normalized_and_summarized_safely() {
        let card = visa();
        assert_eq!(card.primary(), Some("4242424242424242"));
        assert_eq!(card.labeled(EXPIRY).unwrap().value, "08/27");
        assert_eq!(card.subtitle().as_deref(), Some("Visa •••• 4242 · 08/27"));
        let plain = |s: &str| match card.field(s) {
            Some(FieldValue::Plain(v)) => v.to_owned(),
            _ => panic!("{s}"),
        };
        assert_eq!(plain("cvc"), "123");
        assert_eq!(plain("expiration"), "08/27");
        assert_eq!(plain("card number"), "4242424242424242");
        assert_eq!(plain("name"), "Samus Aran");
        assert!(!format!("{card:?}").contains("4242424242424242"));
    }

    #[test]
    fn bad_cards_are_refused() {
        let base = || CardDetails {
            number: "4242424242424242",
            ..Default::default()
        };
        assert!(
            Item::card(&CardDetails {
                number: "4242424242424241",
                ..base()
            })
            .is_err()
        );
        assert!(
            Item::card(&CardDetails {
                expiry: Some("13/27"),
                ..base()
            })
            .is_err()
        );
        assert!(
            Item::card(&CardDetails {
                cvv: Some("12"),
                ..base()
            })
            .is_err()
        );
        assert!(Item::card(&base()).is_ok(), "expiry and cvv are optional");
    }

    #[test]
    fn bank_accounts_validate_and_summarize() {
        let us = Item::bank(&BankDetails {
            bank: Some("Chase"),
            account_type: Some("checking"),
            routing: Some("021000021"),
            account_number: Some("000123456789"),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(us.primary(), Some("000123456789"));
        assert_eq!(us.subtitle().as_deref(), Some("Chase · Checking •••• 6789"));

        let eu = Item::bank(&BankDetails {
            iban: Some("gb82 west 1234 5698 7654 32"),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(eu.primary(), Some("GB82WEST12345698765432"));
        assert_eq!(eu.subtitle().as_deref(), Some("•••• 5432"));

        assert!(
            Item::bank(&BankDetails {
                bank: Some("Chase"),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            Item::bank(&BankDetails {
                routing: Some("021000022"),
                account_number: Some("1"),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            Item::bank(&BankDetails {
                iban: Some("GB82WEST12345698765433"),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn ssh_keys_derive_their_public_halves() {
        let pair = crate::ssh::KeyPair::generate("me@laptop").unwrap();
        let mut item = Item::ssh_key(&pair);
        assert_eq!(item.kind, Kind::Ssh);
        let public = |item: &Item| item.labeled(PUBLIC_KEY).unwrap().value.clone();
        assert_eq!(public(&item), pair.public_line());
        assert!(item.labeled(PRIVATE_KEY).unwrap().kind.is_sensitive());
        assert!(item.subtitle().unwrap().starts_with("Ed25519 · SHA256:"));
        // A tampered public key is put back on save.
        item.fields
            .iter_mut()
            .find(|f| f.label == PUBLIC_KEY)
            .unwrap()
            .value = "ssh-ed25519 AAAAforged".into();
        item.normalize();
        assert_eq!(public(&item), pair.public_line());
        assert!(item.validate().is_ok());
        item.fields[0].value = "not a key".into();
        assert!(item.validate().is_err());
    }

    #[test]
    fn redaction_keeps_a_cards_color_but_nothing_else_under_that_label() {
        let mut card = Item::card(&CardDetails {
            number: "4242424242424242",
            ..Default::default()
        })
        .unwrap();
        card.set(CARD_COLOR, FieldKind::Text, "plum");
        let redacted = card.redacted();
        assert_eq!(redacted.labeled(CARD_COLOR).unwrap().value, "plum");
        assert_eq!(redacted.labeled(CARD_NUMBER).unwrap().value, "");

        // Anything that isn't a known color is blanked, like any other field.
        card.set(CARD_COLOR, FieldKind::Text, "pin is 1234");
        assert_eq!(card.redacted().labeled(CARD_COLOR).unwrap().value, "");

        // And only on cards.
        let mut bank = Item::bank(&BankDetails {
            account_number: Some("12345678"),
            ..Default::default()
        })
        .unwrap();
        bank.set(CARD_COLOR, FieldKind::Text, "plum");
        assert_eq!(bank.redacted().labeled(CARD_COLOR).unwrap().value, "");
    }

    #[test]
    fn redaction_ignores_what_kind_a_client_says_a_field_is() {
        let pair = crate::ssh::KeyPair::generate("me").unwrap();
        let mut item = Item::ssh_key(&pair);
        // A client (or someone who edited the redacted copy) marks the
        // private key as plain text, and adds a custom field.
        item.fields[0].kind = FieldKind::Text;
        item.set("recovery note", FieldKind::Text, "my secret phrase");
        let redacted = item.redacted();
        assert_eq!(redacted.labeled(PRIVATE_KEY).unwrap().value, "");
        assert_eq!(redacted.labeled("recovery note").unwrap().value, "");
        assert_eq!(
            redacted.labeled(PUBLIC_KEY).unwrap().value,
            pair.public_line()
        );
        // And on save, the private key is concealed again.
        item.normalize();
        assert_eq!(
            item.labeled(PRIVATE_KEY).unwrap().kind,
            FieldKind::Concealed
        );

        let mut card = Item::card(&CardDetails {
            number: "4242424242424242",
            cvv: Some("123"),
            cardholder: Some("J"),
            ..Default::default()
        })
        .unwrap();
        card.fields
            .iter_mut()
            .for_each(|f| f.kind = FieldKind::Text);
        let redacted = card.redacted();
        assert_eq!(redacted.labeled(CARD_NUMBER).unwrap().value, "");
        assert_eq!(redacted.labeled(CVV).unwrap().value, "");
        assert_eq!(redacted.labeled(CARDHOLDER).unwrap().value, "J");
        card.normalize();
        assert_eq!(card.labeled(CVV).unwrap().kind, FieldKind::Concealed);
    }
}
