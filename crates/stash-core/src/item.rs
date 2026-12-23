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

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::field::{self, Shown, Value, label_key};
use crate::otp::Totp;
pub use crate::summary::{Masked, Summary};
use crate::{Error, payment, rotation, ssh};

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

/// A password a login used to have.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldPassword {
    pub password: String,
    /// When it was replaced, in Unix seconds. 0 when unknown (kept by a
    /// version from before the history).
    pub replaced: u64,
}

impl Drop for OldPassword {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for OldPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OldPassword")
            .field("password", &"<concealed>")
            .field("replaced", &self.replaced)
            .finish()
    }
}

/// The user's choice not to be warned about a login's current password.
/// Gone when the password changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dismissed {
    /// Whether they knew it was breached. If not, a breach warns again.
    pub breached: bool,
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
    /// [`Item::redacted`]): what its summary needs that its public fields
    /// don't show. Copies saved before this have only `summary_text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked: Option<Masked>,
    /// Set only on the redacted copy: its summary's text, for older stash
    /// versions, which read only this. Never parsed, except in a copy that
    /// has no `masked`.
    #[serde(default, rename = "summary", skip_serializing_if = "Option::is_none")]
    pub summary_text: Option<String>,
    /// A login's last few replaced passwords, newest first. Written by
    /// edits, and when a login replaces one. Versions of stash from before it ignore it, and lose it if
    /// they edit the item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<OldPassword>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed: Option<Dismissed>,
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
/// How many replaced passwords a login keeps.
pub const PASSWORD_HISTORY_LEN: usize = 5;
/// A login's password from before the browser saved a new one. Older versions
/// kept it as this field; now it's the newest in the password history, and
/// the field moves there when the password next changes.
pub const PREVIOUS_PASSWORD: &str = "previous password";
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
/// Where to manage a secret at its provider.
pub const KEY_PAGE: &str = "key page";
/// What a rotation keeps (see [`crate::rotation`]): the old key, when it was
/// replaced, and when its owner said it was revoked. Visible fields replaced
/// with it are kept as `<label> before rotation`.
pub const VALUE_BEFORE_ROTATION: &str = "value before rotation";
pub const REPLACED_ON: &str = "replaced on";
pub const KEY_REVOKED: &str = "old key revoked";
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

    /// Put standard fields in their canonical form (see [`field::STANDARD`]):
    /// the kind each is stored as (a card's number is always concealed,
    /// whatever kind a client sent), digits-only card and routing numbers,
    /// MM/YY expiry, compact uppercase IBAN, one recovery code per line.
    /// Done on every save, so edits from any client end up the same as new
    /// items. Custom fields are left as they are.
    pub fn normalize(&mut self) {
        for f in &mut self.fields {
            let Some(standard) = field::standard(self.kind, &f.label) else {
                continue;
            };
            // A 2FA secret labelled as recovery codes is left alone.
            if standard.value == Value::Lines && f.kind == FieldKind::Otp {
                continue;
            }
            if let Some(kind) = standard.stored_as {
                f.kind = kind;
            }
            if let Some(clean) = standard.clean(&f.value) {
                // Wipe the old value before it's freed.
                f.value.zeroize();
                f.value = clean.to_string();
            }
        }
        if self.kind == Kind::Ssh {
            self.derive_ssh_fields();
        }
        // Only logins have either, so neither can end up in the redacted
        // copy of a card or SSH key.
        if self.kind != Kind::Login {
            self.password_history.clear();
            self.dismissed = None;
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
            match self
                .fields
                .iter_mut()
                .find(|f| label_key(&f.label) == label_key(label))
            {
                Some(f) => {
                    f.kind = FieldKind::Text;
                    f.value = value;
                }
                None => self.fields.push(Field::new(label, FieldKind::Text, value)),
            }
        }
    }

    /// A secret's value is its first field, so it must have one.
    pub(crate) fn check_secret(&self) -> Result<(), Error> {
        if self.kind == Kind::Secret && self.fields.first().is_none_or(|f| f.value.is_empty()) {
            return Err(Error::InvalidItem("a secret needs a value".into()));
        }
        Ok(())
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

    /// What can be shown about a card, bank account, or SSH key without its
    /// sensitive key, from the item or its redacted copy alike. `None` for
    /// other kinds.
    pub fn summary(&self) -> Option<Summary> {
        let masked = match (&self.masked, &self.summary_text) {
            (Some(masked), _) => Cow::Borrowed(masked),
            (None, Some(text)) => Cow::Owned(Masked::from_legacy(self, text)),
            (None, None) => Cow::Owned(Masked::of(self)),
        };
        Summary::from_parts(self, &masked)
    }

    /// The summary's one line, for lists: "Visa •••• 4242 · 08/27",
    /// "Chase · Checking •••• 6789". For people only: never parse it.
    pub fn subtitle(&self) -> Option<String> {
        self.summary()
            .map(|s| s.text())
            .filter(|t| !t.is_empty())
            .or_else(|| self.summary_text.clone())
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
            masked: None,
            summary_text: None,
            password_history: Vec::new(),
            dismissed: None,
        }
    }

    /// Keep a password that was just replaced, newest first, dropping the
    /// oldest past [`PASSWORD_HISTORY_LEN`].
    pub(crate) fn remember_password(&mut self, old: &str, now: u64) {
        self.move_previous_password();
        self.add_to_history(old, now);
    }

    /// Carry on the history of the login this one replaces, and its
    /// dismissed warning if the password is the same.
    pub(crate) fn continue_history(&mut self, mut replaced: Item, now: u64) {
        if self.kind != Kind::Login || replaced.kind != Kind::Login {
            return;
        }
        replaced.move_previous_password();
        self.password_history = std::mem::take(&mut replaced.password_history);
        let password = |item: &Item| {
            item.labeled(PASSWORD)
                .map(|f| Zeroizing::new(f.value.clone()))
                .filter(|p| !p.is_empty())
        };
        let old = password(&replaced);
        if old == password(self) {
            self.dismissed = replaced.dismissed;
        } else if let Some(old) = old {
            self.add_to_history(&old, now);
        }
    }

    /// Forget every replaced password, wherever it's kept.
    pub(crate) fn clear_password_history(&mut self) {
        self.move_previous_password();
        self.password_history.clear();
    }

    fn add_to_history(&mut self, password: &str, replaced: u64) {
        self.password_history.retain(|o| o.password != password);
        self.password_history.insert(
            0,
            OldPassword {
                password: password.to_owned(),
                replaced,
            },
        );
        self.password_history.truncate(PASSWORD_HISTORY_LEN);
    }

    /// Move the field older versions kept a replaced password in to the
    /// history.
    fn move_previous_password(&mut self) {
        let key = label_key(PREVIOUS_PASSWORD);
        if let Some(at) = self.fields.iter().position(|f| label_key(&f.label) == key) {
            let field = self.fields.remove(at);
            if !field.value.is_empty() {
                self.add_to_history(&field.value, 0);
            }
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
        let wanted = label_key(selector);
        if let Some(f) = self.fields.iter().find(|f| label_key(&f.label) == wanted) {
            return Some(value_of(f));
        }
        // What a rotation keeps is only ever found by its own label.
        let by_kind = |pred: fn(&Field) -> bool| {
            self.fields
                .iter()
                .find(|f| pred(f) && !rotation::owns(self.kind, &f.label))
                .map(value_of)
        };
        // Other names for standard fields: `#pan`, `#cvc`, `#bic`.
        let alias = field::aliased(self.kind, &wanted).map(|f| f.label);
        if let Some(f) = alias.and_then(|label| self.labeled(label)) {
            return Some(value_of(f));
        }
        match wanted.as_str() {
            "previouspassword" => self
                .password_history
                .first()
                .map(|old| FieldValue::Plain(&old.password)),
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
        let wanted = label_key(label);
        self.fields.iter().find(|f| label_key(&f.label) == wanted)
    }

    /// Set a field's value and kind, adding the field if it doesn't exist.
    pub fn set(&mut self, label: &str, kind: FieldKind, value: impl Into<String>) {
        let wanted = label_key(label);
        match self
            .fields
            .iter_mut()
            .find(|f| label_key(&f.label) == wanted)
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
        copy.masked = Some(Masked::of(self));
        copy.summary_text = self.subtitle();
        // An allowlist of standard fields, not the field's kind: a kind can
        // be changed by whoever edits the item, but a value is only shown
        // here if it's a known non-secret detail (cardholder, expiry, SSH
        // public key, a card's color if it's one of the known ones).
        for f in &mut copy.fields {
            match field::standard(self.kind, &f.label) {
                Some(standard) if standard.shows_redacted(&f.value) => {
                    if standard.shown == Shown::Appearance {
                        f.kind = FieldKind::Text;
                    }
                }
                _ => {
                    f.value.zeroize();
                    f.value.clear();
                    f.kind = FieldKind::Concealed;
                }
            }
        }
        copy.notes.zeroize();
        copy.notes.clear();
        copy.password_history.clear();
        copy.dismissed = None;
        copy
    }

    /// Whether this is a redacted copy (see [`Item::redacted`]).
    pub fn is_redacted(&self) -> bool {
        self.masked.is_some() || self.summary_text.is_some()
    }

    /// This item's 2FA: its first 2FA field, or a secret's own value.
    /// `None` when it has neither; an error when the value isn't a usable
    /// 2FA secret. Labels play no part.
    pub fn totp(&self) -> Result<Option<Totp>, Error> {
        let value = match self.fields.iter().find(|f| f.kind == FieldKind::Otp) {
            Some(f) => &f.value,
            None if self.kind == Kind::Secret => match self.primary() {
                Some(value) => value,
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        Totp::parse(value).map(Some)
    }

    /// Whether the apps should offer a 2FA code: a 2FA field, or a secret
    /// whose value is an `otpauth://` link. A secret's bare base32 value
    /// still gives a code when asked ([`Item::totp`]), but ordinary
    /// passwords look like one, so it isn't offered.
    pub fn has_otp(&self) -> bool {
        self.fields.iter().any(|f| f.kind == FieldKind::Otp)
            || (self.kind == Kind::Secret && self.primary().is_some_and(Totp::is_link))
    }
}

fn value_of(f: &Field) -> FieldValue<'_> {
    if f.kind == FieldKind::Otp {
        FieldValue::Otp(&f.value)
    } else {
        FieldValue::Plain(&f.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_items_2fa_is_its_2fa_field_or_a_secrets_value() {
        const SECRET: &str = "JBSWY3DPEHPK3PXP";
        let expected = Some(Totp::parse(SECRET).unwrap().at(59).code);
        let code = |item: &Item| item.totp().unwrap().map(|t| t.at(59).code);
        // By kind, whatever the label: a text field called "otp" isn't one.
        let mut login = Item::login(Some("samus"), "pw", None);
        login.set("otp", FieldKind::Text, "123456");
        assert_eq!(code(&login), None);
        assert!(!login.has_otp());
        login.set("Authenticator", FieldKind::Otp, SECRET);
        assert_eq!(code(&login), expected);
        assert!(login.has_otp());
        // A secret's own value gives a code when asked, but only a link is
        // offered: ordinary passwords look like bare base32.
        let bare = Item::secret(SECRET);
        assert_eq!(code(&bare), expected);
        assert!(!bare.has_otp());
        let link = Item::secret(format!("otpauth://totp/AWS:me?secret={SECRET}"));
        assert_eq!(code(&link), expected);
        assert!(link.has_otp());
        assert!(!Item::secret("correct horse battery staple").has_otp());
        // A broken secret is an error, not "no 2FA".
        let mut broken = Item::login(None, "pw", None);
        broken.set(ONE_TIME_PASSWORD, FieldKind::Otp, "not base32!");
        assert!(matches!(broken.totp(), Err(Error::InvalidOtp(_))));
        assert!(Item::login(None, "pw", None).totp().unwrap().is_none());
    }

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

    #[test]
    fn standard_fields_match_however_their_label_is_written() {
        let mut card = visa();
        card.fields.retain(|f| f.label != CVV);
        // Added through an edit as typed, and as text.
        card.fields.push(Field::new("CVV", FieldKind::Text, "123"));
        card.fields
            .push(Field::new("Billing-Zip", FieldKind::Text, "94110"));
        card.normalize();
        assert_eq!(card.labeled(CVV).unwrap().kind, FieldKind::Concealed);
        let redacted = card.redacted();
        assert_eq!(redacted.labeled(CVV).unwrap().value, "");
        assert_eq!(redacted.labeled(BILLING_ZIP).unwrap().value, "94110");
    }

    #[test]
    fn aliases_only_name_fields_in_their_kind_of_item() {
        assert!(matches!(visa().field("pan"), Some(FieldValue::Plain(n)) if n.len() == 16));
        let mut login = github();
        login.set("number", FieldKind::Text, "42");
        assert!(login.field("pan").is_none());
    }

    /// Every standard field, in an item of each kind it belongs to: the
    /// redacted copy shows the public ones and blanks the secret ones, and a
    /// custom field is blanked whatever its kind.
    #[test]
    fn redaction_follows_every_standard_field() {
        for kind in [Kind::Card, Kind::Bank, Kind::Ssh] {
            let mut item = Item::with(kind, Vec::new());
            for f in field::STANDARD.iter().filter(|f| f.kinds.contains(&kind)) {
                let value = match f.value {
                    Value::OneOf(allowed) => allowed[0],
                    _ => "value",
                };
                item.fields
                    .push(Field::new(f.label, FieldKind::Text, value));
            }
            item.fields
                .push(Field::new("security answer", FieldKind::Text, "ridley"));
            let redacted = item.redacted();
            for (f, original) in redacted.fields.iter().zip(&item.fields) {
                match field::standard(kind, &f.label) {
                    Some(s) if s.secrecy == field::Secrecy::Public => {
                        assert_eq!(f.value, original.value, "{kind} {}", f.label);
                    }
                    _ => {
                        assert_eq!(f.value, "", "{kind} {}", f.label);
                        assert_eq!(f.kind, FieldKind::Concealed);
                    }
                }
            }
        }
    }
}
