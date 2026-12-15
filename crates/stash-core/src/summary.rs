//! Summaries: what can be shown about a card, bank account, or SSH key
//! without its sensitive key, and the one line of text made from that.
//!
//! Readers compare and draw the facts ([`Summary`]); the text
//! ([`Summary::text`]) is only ever shown, never read back. A redacted copy
//! stores the facts its public fields don't already show ([`Masked`]: a
//! card's brand and the last four digits of each number); copies saved
//! before that stored only the text, which [`Masked::from_legacy`] reads
//! once, here, so nothing else has to.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::item::{
    ACCOUNT_NUMBER, ACCOUNT_TYPE, BANK_NAME, CARD_NUMBER, EXPIRY, FINGERPRINT, IBAN, Item, Kind,
};
use crate::payment;

/// What can be shown about a sensitive item without its sensitive key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Summary {
    Card {
        /// The card network: "Visa", "Mastercard", ….
        brand: String,
        last4: String,
        /// "08/27".
        expiry: Option<String>,
    },
    Bank {
        bank: Option<String>,
        account_type: Option<String>,
        /// Of the account number.
        account_last4: Option<String>,
        /// Of the IBAN.
        iban_last4: Option<String>,
    },
    Ssh {
        /// "SHA256:…".
        fingerprint: String,
    },
}

impl Summary {
    /// A card's summary from its number, which must be a real card number.
    pub fn card(number: &str, expiry: Option<&str>) -> Self {
        Self::Card {
            brand: payment::brand(number).name().to_owned(),
            last4: payment::last4(number),
            expiry: expiry.map(str::to_owned),
        }
    }

    /// The one line for lists: "Visa •••• 4242 · 08/27", "Chase · Checking
    /// •••• 6789", "Ed25519 · SHA256:2OdYwq/ygWHl…". For people only: its
    /// wording may change, so never parse it.
    pub fn text(&self) -> String {
        match self {
            Self::Card {
                brand,
                last4,
                expiry,
            } => match expiry {
                Some(expiry) => format!("{brand} •••• {last4} · {expiry}"),
                None => format!("{brand} •••• {last4}"),
            },
            Self::Bank {
                bank,
                account_type,
                account_last4,
                iban_last4,
            } => {
                let tail = account_last4.as_ref().or(iban_last4.as_ref());
                let account = match (account_type, tail) {
                    (Some(t), Some(l)) => Some(format!("{} •••• {l}", capitalize(t))),
                    (None, Some(l)) => Some(format!("•••• {l}")),
                    (Some(t), None) => Some(capitalize(t)),
                    (None, None) => None,
                };
                [bank.clone(), account]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" · ")
            }
            Self::Ssh { fingerprint } => {
                let end = fingerprint
                    .char_indices()
                    .nth(19)
                    .map_or(fingerprint.len(), |(i, _)| i);
                format!("Ed25519 · {}…", &fingerprint[..end])
            }
        }
    }

    /// The last four digits of each number field that has them, by field
    /// label: `number` for a card, `account number` and `iban` for a bank
    /// account.
    pub fn last4s(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Card { last4, .. } => vec![(CARD_NUMBER, last4.as_str())],
            Self::Bank {
                account_last4,
                iban_last4,
                ..
            } => [(ACCOUNT_NUMBER, account_last4), (IBAN, iban_last4)]
                .into_iter()
                .filter_map(|(label, l)| Some((label, l.as_deref()?)))
                .collect(),
            Self::Ssh { .. } => Vec::new(),
        }
    }

    /// An item's summary, from its public fields and `masked`.
    pub(crate) fn from_parts(item: &Item, masked: &Masked) -> Option<Self> {
        let public = |label: &str| {
            item.labeled(label)
                .map(|f| f.value.clone())
                .filter(|v| !v.is_empty())
        };
        let last4 = |label: &str| masked.last4.get(label).cloned();
        match item.kind {
            Kind::Card => Some(Self::Card {
                brand: masked.brand.clone()?,
                last4: last4(CARD_NUMBER)?,
                expiry: public(EXPIRY),
            }),
            Kind::Bank => Some(Self::Bank {
                bank: public(BANK_NAME),
                account_type: public(ACCOUNT_TYPE),
                account_last4: last4(ACCOUNT_NUMBER),
                iban_last4: last4(IBAN),
            }),
            Kind::Ssh => Some(Self::Ssh {
                fingerprint: public(FINGERPRINT)?,
            }),
            _ => None,
        }
    }
}

/// What a redacted copy stores for its summary beyond its public fields: a
/// card's brand and the last four digits of each number field, by label.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Masked {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub last4: BTreeMap<String, String>,
}

impl Masked {
    /// From a full item's values.
    pub(crate) fn of(item: &Item) -> Self {
        let mut masked = Self::default();
        let value = |label: &str| {
            item.labeled(label)
                .map(|f| f.value.as_str())
                .filter(|v| !v.is_empty())
        };
        let numbers: &[&str] = match item.kind {
            Kind::Card => &[CARD_NUMBER],
            Kind::Bank => &[ACCOUNT_NUMBER, IBAN],
            _ => &[],
        };
        for &label in numbers {
            if let Some(number) = value(label) {
                if item.kind == Kind::Card {
                    masked.brand = Some(payment::brand(number).name().to_owned());
                }
                masked
                    .last4
                    .insert(label.to_owned(), payment::last4(number));
            }
        }
        masked
    }

    /// From the one line an older redacted copy stored instead ("Visa ••••
    /// 4242 · 08/27", "Chase · Checking •••• 6789"). That line held one
    /// bank number's last four: the account number's if the item has one,
    /// else the IBAN's.
    pub(crate) fn from_legacy(item: &Item, text: &str) -> Self {
        let mut masked = Self::default();
        let tail = text
            .rsplit_once("•••• ")
            .map(|(_, rest)| {
                rest.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .filter(|t| !t.is_empty());
        let label = match item.kind {
            Kind::Card => {
                masked.brand = text.split_once(" •••• ").map(|(b, _)| b.to_owned());
                CARD_NUMBER
            }
            Kind::Bank if item.labeled(ACCOUNT_NUMBER).is_some() => ACCOUNT_NUMBER,
            Kind::Bank => IBAN,
            _ => return masked,
        };
        if let Some(tail) = tail {
            masked.last4.insert(label.to_owned(), tail);
        }
        masked
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{BankDetails, CardDetails, FieldKind};

    fn visa() -> Item {
        Item::card(&CardDetails {
            number: "4242 4242 4242 4242",
            expiry: Some("08/27"),
            ..Default::default()
        })
        .unwrap()
    }

    fn both_numbers() -> Item {
        Item::bank(&BankDetails {
            bank: Some("Chase"),
            account_type: Some("checking"),
            account_number: Some("000123456789"),
            iban: Some("GB82WEST12345698765432"),
            ..Default::default()
        })
        .unwrap()
    }

    /// A redacted copy as an older stash saved it: the text, no facts.
    fn legacy(item: &Item) -> Item {
        let mut copy = item.redacted();
        copy.masked = None;
        copy
    }

    #[test]
    fn a_redacted_copy_has_the_same_summary_as_its_item() {
        let ssh = Item::ssh_key(&crate::ssh::KeyPair::generate("me").unwrap());
        for item in [visa(), both_numbers(), ssh] {
            let redacted = item.redacted();
            assert!(redacted.masked.is_some());
            assert_eq!(redacted.summary(), item.summary());
            assert_eq!(redacted.subtitle(), item.subtitle());
        }
    }

    #[test]
    fn each_bank_number_keeps_its_own_last_four() {
        let summary = both_numbers().redacted().summary().unwrap();
        assert_eq!(summary.last4s(), [(ACCOUNT_NUMBER, "6789"), (IBAN, "5432")]);
        // The line still shows the account number's.
        assert_eq!(summary.text(), "Chase · Checking •••• 6789");
    }

    #[test]
    fn older_copies_are_read_from_their_text() {
        let card = legacy(&visa());
        assert!(card.is_redacted());
        assert_eq!(card.summary(), visa().summary());

        // The one last four an older copy kept belongs to the account
        // number, so the IBAN's is unknown rather than wrong.
        let bank = legacy(&both_numbers()).summary().unwrap();
        assert_eq!(bank.last4s(), [(ACCOUNT_NUMBER, "6789")]);
        assert_eq!(bank.text(), "Chase · Checking •••• 6789");

        let iban_only = Item::bank(&BankDetails {
            iban: Some("GB82WEST12345698765432"),
            ..Default::default()
        })
        .unwrap();
        let summary = legacy(&iban_only).summary().unwrap();
        assert_eq!(summary.last4s(), [(IBAN, "5432")]);
    }

    #[test]
    fn older_text_that_isnt_facts_is_still_shown() {
        let mut card = legacy(&visa());
        card.summary_text = Some("My card".into());
        assert_eq!(card.summary(), None);
        assert_eq!(card.subtitle().as_deref(), Some("My card"));
    }

    #[test]
    fn a_bank_account_with_no_numbers_shown_is_still_redacted() {
        let mut bank = both_numbers();
        bank.fields
            .retain(|f| ![ACCOUNT_NUMBER, IBAN].contains(&f.label.as_str()));
        bank.set(ACCOUNT_NUMBER, FieldKind::Concealed, "");
        let redacted = bank.redacted();
        assert!(redacted.is_redacted());
        assert!(redacted.summary().unwrap().last4s().is_empty());
    }

    #[test]
    fn the_text_is_built_from_the_facts() {
        let card = Summary::card("5555555555554444", None);
        assert_eq!(card.text(), "Mastercard •••• 4444");
        let bank = Summary::Bank {
            bank: None,
            account_type: Some("savings".into()),
            account_last4: None,
            iban_last4: None,
        };
        assert_eq!(bank.text(), "Savings");
    }
}
