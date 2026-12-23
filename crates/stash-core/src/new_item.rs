//! New items: whole items a person just typed, in an app, the CLI, or a
//! browser page.
//!
//! [`crate::Vault::add_item`] checks every field of one the way an
//! [`crate::Edit`] checks the fields it changes, so a new item can't hold
//! what an edit would refuse. Items that already exist elsewhere (an import,
//! the phone's copy of a vault) are stored with [`crate::Vault::put`]
//! instead, which doesn't refuse what was saved before a rule existed.

use serde::Deserialize;
use zeroize::Zeroize;

use crate::field::{self, label_key};
use crate::{Error, Field, Item, Kind, Result, rotation};

/// A new item as the apps send it: `{"kind": "login", "fields": [{"label":
/// "username", "kind": "text", "value": "octocat"}], "notes": "…"}`.
/// Other keys (the Mac app sends the item's `name` alongside) are ignored.
#[derive(Deserialize)]
pub struct NewItem {
    pub kind: Kind,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub notes: String,
}

impl Drop for NewItem {
    fn drop(&mut self) {
        self.notes.zeroize();
    }
}

impl NewItem {
    pub fn into_item(mut self) -> Item {
        let mut item = Item {
            kind: self.kind,
            fields: std::mem::take(&mut self.fields),
            notes: String::new(),
            created: 0,
            updated: 0,
            masked: None,
            summary_text: None,
            password_history: Vec::new(),
            dismissed: None,
        };
        std::mem::swap(&mut item.notes, &mut self.notes);
        item
    }
}

/// Make `item` ready to store as new input: blank fields are left out, and
/// it's refused if two fields have the same label, a field breaks its rules,
/// or a secret has no value.
pub(crate) fn check(item: &mut Item) -> Result<()> {
    item.fields.retain(|f| !f.value.is_empty());
    for (at, f) in item.fields.iter().enumerate() {
        if label_key(&f.label).is_empty() {
            return Err(invalid("a field needs a label"));
        }
        if field::taken(&item.fields[..at], None, &f.label) {
            return Err(invalid(format!(
                "there's already a field called `{}`",
                f.label
            )));
        }
        rotation::check_not_owned(item, &f.label)?;
        field::check(item.kind, f)?;
    }
    item.check_secret()
}

fn invalid(why: impl Into<String>) -> Error {
    Error::InvalidItem(why.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{CARD_COLOR, CardDetails, ONE_TIME_PASSWORD, PASSWORD};
    use crate::{FieldKind, KdfParams, Vault};

    const OTP: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    fn vault(dir: &tempfile::TempDir) -> Vault {
        let fast = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        Vault::create(&dir.path().join("vault.db"), b"correct horse", fast).unwrap()
    }

    fn login(fields: &[(&str, FieldKind, &str)]) -> Item {
        NewItem {
            kind: Kind::Login,
            fields: fields
                .iter()
                .map(|(l, k, v)| Field::new(l, *k, *v))
                .collect(),
            notes: String::new(),
        }
        .into_item()
    }

    fn card() -> Item {
        Item::card(&CardDetails {
            cardholder: Some("Sam"),
            number: "4242 4242 4242 4242",
            expiry: Some("08/30"),
            cvv: None,
            pin: None,
            billing_zip: None,
        })
        .unwrap()
    }

    fn refusal(vault: &mut Vault, item: &Item) -> String {
        vault.add_item("x", item, false).unwrap_err().to_string()
    }

    #[test]
    fn decodes_what_the_apps_send() {
        let new: NewItem = serde_json::from_str(
            r#"{"name": "github", "kind": "login", "notes": "ask Sam", "fields": [
                {"label": "username", "kind": "text", "value": "octocat"},
                {"label": "password", "kind": "concealed", "value": "hunter2!"}
            ]}"#,
        )
        .unwrap();
        let item = new.into_item();
        assert_eq!(item.kind, Kind::Login);
        assert_eq!(item.notes, "ask Sam");
        assert_eq!(item.primary(), Some("hunter2!"));
        assert!(serde_json::from_str::<NewItem>(r#"{"fields": []}"#).is_err());
    }

    #[test]
    fn one_field_per_label() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let item = login(&[
            (PASSWORD, FieldKind::Concealed, "a"),
            ("Password", FieldKind::Concealed, "b"),
            ("pass_word", FieldKind::Concealed, "c"),
        ]);
        assert_eq!(
            refusal(&mut vault, &item),
            "there's already a field called `Password`"
        );
        assert!(!vault.contains("x").unwrap());
    }

    #[test]
    fn standard_fields_hold_only_what_they_allow() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let mut item = card();
        item.set(CARD_COLOR, FieldKind::Text, "pin is 1234");
        assert_eq!(refusal(&mut vault, &item), "unknown card color");
        let mut item = card();
        item.set(CARD_COLOR, FieldKind::Text, "graphite");
        vault.add_item("cards/visa", &item, false).unwrap();
    }

    #[test]
    fn two_factor_secrets_must_be_real() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let item = login(&[
            (PASSWORD, FieldKind::Concealed, "a"),
            (ONE_TIME_PASSWORD, FieldKind::Otp, "JBSWY3DP"),
        ]);
        assert!(refusal(&mut vault, &item).contains("too short"));
        let item = login(&[
            (PASSWORD, FieldKind::Concealed, "a"),
            (ONE_TIME_PASSWORD, FieldKind::Otp, OTP),
        ]);
        vault.add_item("github", &item, false).unwrap();
    }

    #[test]
    fn blank_fields_are_left_out_but_a_secret_needs_a_value() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let item = login(&[
            ("username", FieldKind::Text, ""),
            (PASSWORD, FieldKind::Concealed, "a"),
            ("Password", FieldKind::Concealed, ""),
        ]);
        vault.add_item("github", &item, false).unwrap();
        let stored = vault.item("github").unwrap();
        let labels: Vec<&str> = stored.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, [PASSWORD]);

        let blank = NewItem {
            kind: Kind::Secret,
            fields: vec![Field::new("value", FieldKind::Concealed, "")],
            notes: String::new(),
        }
        .into_item();
        assert_eq!(refusal(&mut vault, &blank), "a secret needs a value");
        let unlabelled = login(&[(" - ", FieldKind::Text, "x")]);
        assert_eq!(refusal(&mut vault, &unlabelled), "a field needs a label");
    }

    #[test]
    fn replacing_an_item_is_checked_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        vault
            .add_item("github", &Item::login(None, "a", None), false)
            .unwrap();
        let twice = login(&[
            (PASSWORD, FieldKind::Concealed, "a"),
            ("PASSWORD", FieldKind::Concealed, "b"),
        ]);
        assert!(vault.add_item("github", &twice, true).is_err());
        assert!(matches!(
            vault.add_item("github", &Item::login(None, "b", None), false),
            Err(Error::AlreadyExists(_))
        ));
        vault
            .add_item("github", &Item::login(None, "b", None), true)
            .unwrap();
        let replaced = vault.item("github").unwrap();
        assert_eq!(replaced.primary(), Some("b"));
        // The login it replaced leaves its password in the history, once.
        for _ in 0..2 {
            vault
                .add_item("github", &Item::login(None, "c", None), true)
                .unwrap();
        }
        let item = vault.item("github").unwrap();
        let history: Vec<_> = item.password_history.iter().map(|o| &o.password).collect();
        assert_eq!(history, ["b", "a"]);
        // So does a `previous password` field from an older version, and a
        // dismissed warning stays while the password does.
        let mut older = Item::login(None, "d", None);
        older.set("previous password", FieldKind::Concealed, "z");
        older.dismissed = Some(crate::item::Dismissed { breached: false });
        vault.put("older", &older, false).unwrap();
        let replace = |vault: &mut Vault, password: &str| {
            let new = Item::login(None, password, None);
            vault.add_item("older", &new, true).unwrap();
            vault.item("older").unwrap()
        };
        let same = replace(&mut vault, "d");
        assert!(same.dismissed.is_some());
        assert_eq!(same.password_history[0].password, "z");
        let changed = replace(&mut vault, "e");
        assert!(changed.dismissed.is_none());
        let history: Vec<_> = changed
            .password_history
            .iter()
            .map(|o| &o.password)
            .collect();
        assert_eq!(history, ["d", "z"]);
        // Only a login carries it on.
        vault.add_item("github", &Item::note("n"), true).unwrap();
        assert!(vault.item("github").unwrap().password_history.is_empty());
    }

    #[test]
    fn items_from_elsewhere_are_stored_as_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let twice = login(&[
            (PASSWORD, FieldKind::Concealed, "a"),
            ("Password", FieldKind::Concealed, "b"),
        ]);
        vault.put("old", &twice, false).unwrap();
        assert_eq!(vault.item("old").unwrap().fields.len(), 2);
    }
}
