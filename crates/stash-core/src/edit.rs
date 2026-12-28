//! Edits: changes to an item that's already in the vault.
//!
//! An [`Edit`] lists only what changes. Every field it doesn't mention is
//! kept, so a client can edit an item without ever loading its secrets, and
//! removing a field is always explicit. [`crate::Vault::edit`] applies it to
//! the item as stored at that moment, in one transaction.

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::field::{self, label_key};
use crate::item::{ACCOUNT_NUMBER, CARD_NUMBER, Dismissed, IBAN, PASSWORD, RECOVERY_CODES};
use crate::rotation::{self, NewField, Rotation};
use crate::{Error, Field, FieldKind, Item, Kind, Result};

/// Changes to one existing item. Clients send it as JSON:
/// `{"rename": "work/github", "notes": "…", "changes": [{"op": "set",
/// "label": "username", "kind": "text", "value": "octocat"}, {"op":
/// "remove", "label": "website"}]}`, every key optional.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Edit {
    /// The item's new name.
    pub rename: Option<String>,
    /// New notes (empty removes them).
    pub notes: Option<Zeroizing<String>>,
    /// Applied in order.
    pub changes: Vec<Change>,
}

/// One change to an item's fields. Labels match ignoring case, spaces, `-`,
/// and `_`. In JSON, `op` names the change: `set`, `set_main`, `remove`,
/// `relabel`, `rotate`, `confirm_revoked`, `undo_rotation`, `make_login`,
/// `clear_password_history`, `dismiss_finding`, or `restore_finding`.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    /// Give a field a value, adding the field if it isn't there. Without a
    /// `kind`, a field keeps the one it has, and a new one is text. A hidden
    /// field stays hidden whatever `kind` says.
    Set {
        label: String,
        #[serde(default)]
        kind: Option<FieldKind>,
        value: Zeroizing<String>,
    },
    /// Replace the item's main value: a login's password, a card's or bank
    /// account's number, a secret's value.
    SetMain { value: Zeroizing<String> },
    /// Remove a field. One that's already gone is fine.
    Remove { label: String },
    /// Rename a visible field, keeping its value and place. Hidden fields
    /// can't be: some labels (a card's `cardholder`, a login's `username`)
    /// are shown without revealing anything.
    Relabel { from: String, to: String },
    /// Replace a secret's value, and any visible fields issued with it (a
    /// key's ID), keeping the old ones until [`Change::ConfirmRevoked`].
    Rotate {
        value: Zeroizing<String>,
        #[serde(default)]
        fields: Vec<NewField>,
    },
    /// The user says the old key is revoked. It's deleted 3 days later.
    ConfirmRevoked,
    /// Put the old key back.
    UndoRotation,
    /// Turn a secret into a login: its value becomes the password. A login
    /// stays as it is; nothing else can change kind.
    MakeLogin,
    /// Clear a login's password history, including a password this edit
    /// replaces and an older version's `previous password` field.
    ClearPasswordHistory,
    /// Stop warning about a login's current password. `breached` says
    /// whether the warning included a breach; if not, a breach warns again.
    /// `password` is the one the warning was about: if the login has another
    /// by now, this fails with [`Error::PasswordChanged`].
    DismissFinding {
        breached: bool,
        password: Zeroizing<String>,
    },
    /// Undo `DismissFinding`.
    RestoreFinding,
}

impl Change {
    pub fn set(label: &str, kind: FieldKind, value: &str) -> Self {
        Self::Set {
            label: label.to_owned(),
            kind: Some(kind),
            value: Zeroizing::new(value.to_owned()),
        }
    }
}

impl Edit {
    /// Make these changes to `item`, stored as `name`, at `now` (Unix
    /// seconds). Not its name: the vault does that. A login's replaced
    /// password goes to its history, whichever client changed it.
    pub(crate) fn apply(&self, name: &str, item: &mut Item, now: u64) -> Result<()> {
        let before = current_password(item);
        for change in &self.changes {
            match change {
                Change::Set { label, kind, value } => set(item, label, *kind, value)?,
                Change::SetMain { value } => set_main(name, item, value)?,
                Change::Remove { label } => remove(name, item, label)?,
                Change::Relabel { from, to } => relabel(name, item, from, to)?,
                Change::Rotate { value, fields } => item.rotate(name, value, fields, now)?,
                Change::ConfirmRevoked => item.confirm_revoked(name, now)?,
                Change::UndoRotation => item.undo_rotation(name)?,
                Change::MakeLogin => make_login(name, item)?,
                // After the password change, below.
                Change::ClearPasswordHistory => {}
                Change::DismissFinding { breached, password } => {
                    if before.as_ref() != Some(password) {
                        return Err(Error::PasswordChanged(name.to_owned()));
                    }
                    item.dismissed = Some(Dismissed {
                        breached: *breached,
                    });
                }
                Change::RestoreFinding => item.dismissed = None,
            }
        }
        if current_password(item) != before {
            // It was a choice about the old password.
            item.dismissed = None;
            if let Some(old) = before {
                item.remember_password(&old, now);
            }
        }
        if self
            .changes
            .iter()
            .any(|c| matches!(c, Change::ClearPasswordHistory) && item.kind == Kind::Login)
        {
            item.clear_password_history();
        }
        if let Some(notes) = &self.notes {
            item.notes.zeroize();
            item.notes = notes.to_string();
        }
        Ok(())
    }
}

/// A login's password, if it has one.
fn current_password(item: &Item) -> Option<Zeroizing<String>> {
    item.labeled(PASSWORD)
        .filter(|f| item.kind == Kind::Login && !f.value.is_empty())
        .map(|f| Zeroizing::new(f.value.clone()))
}

fn invalid(why: impl Into<String>) -> Error {
    Error::InvalidItem(why.into())
}

/// Where a label's field is. Items saved before labels had to differ can
/// hold two that match, so an exact match comes first.
fn position(item: &Item, label: &str) -> Option<usize> {
    let wanted = label_key(label);
    item.fields
        .iter()
        .position(|f| f.label == label)
        .or_else(|| {
            item.fields
                .iter()
                .position(|f| label_key(&f.label) == wanted)
        })
}

fn new_label(label: &str) -> Result<&str> {
    let label = label.trim();
    if label_key(label).is_empty() {
        return Err(invalid("a field needs a label"));
    }
    Ok(label)
}

fn set(item: &mut Item, label: &str, kind: Option<FieldKind>, value: &str) -> Result<()> {
    rotation::check_not_owned(item, label)?;
    let Some(at) = position(item, label) else {
        let field = Field::new(new_label(label)?, kind.unwrap_or(FieldKind::Text), value);
        field::check(item.kind, &field)?;
        // 2FA goes before recovery codes, however they were added.
        let codes = (field.kind == FieldKind::Otp)
            .then(|| position(item, RECOVERY_CODES))
            .flatten();
        item.fields
            .insert(codes.unwrap_or(item.fields.len()), field);
        return item.check_secret();
    };
    if item.fields[at].value != value {
        item.keep_for_undo(at);
    }
    let field = &mut item.fields[at];
    if let Some(kind) = kind
        && (kind.is_sensitive() || !field.kind.is_sensitive())
    {
        field.kind = kind;
    }
    field.value.zeroize();
    field.value = value.to_owned();
    field::check(item.kind, &item.fields[at])?;
    item.check_secret()
}

fn set_main(name: &str, item: &mut Item, value: &str) -> Result<()> {
    let label = match item.kind {
        Kind::Login => PASSWORD,
        Kind::Card => CARD_NUMBER,
        Kind::Bank
            if position(item, ACCOUNT_NUMBER).is_none() && position(item, IBAN).is_some() =>
        {
            IBAN
        }
        Kind::Bank => ACCOUNT_NUMBER,
        // A secret's first field is its value, whatever it's called.
        Kind::Secret => {
            match item.fields.first_mut() {
                Some(first) => {
                    first.kind = FieldKind::Concealed;
                    first.value.zeroize();
                    first.value = value.to_owned();
                }
                None => item
                    .fields
                    .push(Field::new("value", FieldKind::Concealed, value)),
            }
            return item.check_secret();
        }
        Kind::Note | Kind::Ssh => {
            return Err(invalid(format!(
                "{name} is {}, which has no password",
                item.kind.with_article()
            )));
        }
    };
    set(item, label, Some(FieldKind::Concealed), value)
}

fn remove(name: &str, item: &mut Item, label: &str) -> Result<()> {
    rotation::check_not_owned(item, label)?;
    let Some(at) = position(item, label) else {
        return Ok(());
    };
    // Removing a secret's value would quietly make the next field the secret.
    if item.kind == Kind::Secret && at == 0 {
        return Err(invalid(format!(
            "`{label}` is {name}'s value, so it can't be removed"
        )));
    }
    item.keep_for_undo(at);
    item.fields.remove(at);
    Ok(())
}

fn relabel(name: &str, item: &mut Item, from: &str, to: &str) -> Result<()> {
    let to = new_label(to)?;
    rotation::check_not_owned(item, from)?;
    rotation::check_not_owned(item, to)?;
    let at =
        position(item, from).ok_or_else(|| Error::NoSuchField(name.to_owned(), from.to_owned()))?;
    if item.fields[at].kind.is_sensitive() {
        return Err(invalid(format!(
            "`{from}` is hidden, so it can't be renamed"
        )));
    }
    check_free(item, at, to)?;
    item.relabel_kept(at, to);
    item.fields[at].label = to.to_owned();
    field::check(item.kind, &item.fields[at])
}

fn make_login(name: &str, item: &mut Item) -> Result<()> {
    match item.kind {
        Kind::Login => return Ok(()),
        Kind::Secret if item.rotation() != Rotation::None => {
            return Err(invalid(format!(
                "{name} can't become a login while it keeps an old key (see `stash rotate`)"
            )));
        }
        Kind::Secret => {}
        _ => {
            return Err(invalid(format!(
                "{name} is {}, which can't become a login",
                item.kind.with_article()
            )));
        }
    }
    if !item.fields.is_empty() {
        check_free(item, 0, PASSWORD)?;
        item.fields[0].label = PASSWORD.to_owned();
        item.fields[0].kind = FieldKind::Concealed;
    }
    item.kind = Kind::Login;
    Ok(())
}

/// No field but the one at `at` may already be called `label`.
fn check_free(item: &Item, at: usize, label: &str) -> Result<()> {
    if field::taken(&item.fields, Some(at), label) {
        return Err(invalid(format!("there's already a field called `{label}`")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{
        CARD_COLOR, CARDHOLDER, CVV, CardDetails, ONE_TIME_PASSWORD, USERNAME, WEBSITE,
    };

    const OTP: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    fn login() -> Item {
        let mut item = Item::login(Some("octocat"), "hunter2!", Some("https://github.com"));
        item.notes = "ask Sam".into();
        item
    }

    #[test]
    fn decodes_from_json() {
        let edit: Edit = serde_json::from_str(
            r#"{"rename": "work/github", "notes": "new", "changes": [
                {"op": "set", "label": "team", "value": "core"},
                {"op": "set", "label": "website", "kind": "url", "value": "https://github.com/x"},
                {"op": "set_main", "value": "s3cret"},
                {"op": "remove", "label": "username"},
                {"op": "relabel", "from": "team", "to": "squad"},
                {"op": "make_login"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(edit.rename.as_deref(), Some("work/github"));
        let mut item = login();
        edit.apply("github", &mut item, 0).unwrap();
        assert_eq!(item.notes, "new");
        let labels: Vec<&str> = item.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, [PASSWORD, WEBSITE, "squad"]);
        assert_eq!(item.fields[2].value, "core");
        assert_eq!(item.fields[1].value, "https://github.com/x");
        assert_eq!(item.primary(), Some("s3cret"));

        let empty: Edit = serde_json::from_str("{}").unwrap();
        assert!(empty.rename.is_none() && empty.notes.is_none() && empty.changes.is_empty());
        for bad in [
            r#"{"changes": [{"op": "replace_all"}]}"#,
            r#"{"changes": [{"op": "remove", "label": "x", "value": "y"}]}"#,
            r#"{"name": "x"}"#,
        ] {
            assert!(serde_json::from_str::<Edit>(bad).is_err(), "{bad}");
        }
    }

    fn card() -> Item {
        Item::card(&CardDetails {
            cardholder: Some("Sam Doe"),
            number: "4242424242424242",
            expiry: None,
            cvv: Some("123"),
            pin: None,
            billing_zip: None,
        })
        .unwrap()
    }

    const NOW: u64 = 1_700_000_000;

    fn apply(item: &mut Item, changes: Vec<Change>) -> Result<()> {
        let edit = Edit {
            changes,
            ..Edit::default()
        };
        edit.apply("it", item, NOW)
    }

    fn why(result: Result<()>) -> String {
        result.unwrap_err().to_string()
    }

    fn remove(label: &str) -> Change {
        Change::Remove {
            label: label.into(),
        }
    }

    fn relabel(from: &str, to: &str) -> Change {
        Change::Relabel {
            from: from.into(),
            to: to.into(),
        }
    }

    fn main(value: &str) -> Change {
        Change::SetMain {
            value: Zeroizing::new(value.into()),
        }
    }

    fn history(item: &Item) -> Vec<&str> {
        item.password_history
            .iter()
            .map(|o| o.password.as_str())
            .collect()
    }

    #[test]
    fn a_replaced_password_goes_to_the_history() {
        let mut item = login();
        apply(&mut item, vec![main("two")]).unwrap();
        assert_eq!(history(&item), ["hunter2!"]);
        assert_eq!(item.password_history[0].replaced, NOW);
        // Setting the field, the same password again, and unrelated edits.
        apply(
            &mut item,
            vec![Change::set(PASSWORD, FieldKind::Concealed, "three")],
        )
        .unwrap();
        apply(&mut item, vec![main("three")]).unwrap();
        apply(&mut item, vec![remove(USERNAME)]).unwrap();
        assert_eq!(history(&item), ["two", "hunter2!"]);
        // Only the newest five.
        for p in ["4", "5", "6", "7"] {
            apply(&mut item, vec![main(p)]).unwrap();
        }
        assert_eq!(history(&item), ["6", "5", "4", "three", "two"]);
        // Going back to an old one doesn't list it twice.
        apply(&mut item, vec![main("5")]).unwrap();
        apply(&mut item, vec![main("8")]).unwrap();
        assert_eq!(history(&item), ["5", "7", "6", "4", "three"]);
        // Removing the password keeps it too.
        apply(&mut item, vec![remove(PASSWORD)]).unwrap();
        assert_eq!(history(&item)[0], "8");
        // Clearing forgets everything, even what the same edit replaced.
        apply(&mut item, vec![main("9")]).unwrap();
        apply(&mut item, vec![Change::ClearPasswordHistory, main("10")]).unwrap();
        assert!(history(&item).is_empty());
    }

    #[test]
    fn the_old_previous_password_field_joins_the_history() {
        let mut item = login();
        item.set("Previous-Password", FieldKind::Concealed, "older");
        apply(&mut item, vec![main("new")]).unwrap();
        assert_eq!(history(&item), ["hunter2!", "older"]);
        assert_eq!(item.password_history[1].replaced, 0);
        assert!(item.labeled(crate::item::PREVIOUS_PASSWORD).is_none());
        // Its reference still works.
        assert!(matches!(
            item.field("previous-password"),
            Some(crate::item::FieldValue::Plain("hunter2!"))
        ));
    }

    #[test]
    fn clearing_the_history_forgets_the_old_field_too() {
        let mut item = login();
        item.set("previous password", FieldKind::Concealed, "older");
        apply(&mut item, vec![Change::ClearPasswordHistory]).unwrap();
        assert!(history(&item).is_empty());
        assert!(item.field("previous-password").is_none());
        assert_eq!(item.primary(), Some("hunter2!"));
    }

    #[test]
    fn only_logins_keep_a_history() {
        let mut secret = Item::secret("a");
        apply(&mut secret, vec![main("b")]).unwrap();
        assert!(secret.password_history.is_empty());
    }

    #[test]
    fn a_dismissed_finding_comes_back_with_a_new_password() {
        let dismiss = |breached, password: &str| Change::DismissFinding {
            breached,
            password: Zeroizing::new(password.to_owned()),
        };
        let mut item = login();
        let password = current_password(&item).unwrap();
        apply(&mut item, vec![dismiss(false, &password)]).unwrap();
        apply(&mut item, vec![remove(USERNAME)]).unwrap();
        assert!(item.dismissed.is_some());
        apply(&mut item, vec![main("new")]).unwrap();
        assert!(item.dismissed.is_none());
        // A warning about the password from before says nothing about this one.
        assert!(matches!(
            apply(&mut item, vec![dismiss(true, &password)]),
            Err(Error::PasswordChanged(_))
        ));
        assert!(item.dismissed.is_none());
        apply(&mut item, vec![dismiss(true, "new")]).unwrap();
        assert!(item.dismissed.is_some());
        apply(&mut item, vec![Change::RestoreFinding]).unwrap();
        assert!(item.dismissed.is_none());
    }

    fn labels(item: &Item) -> Vec<&str> {
        item.fields.iter().map(|f| f.label.as_str()).collect()
    }

    #[test]
    fn whatever_an_edit_leaves_out_is_kept() {
        let mut item = login();
        apply(
            &mut item,
            vec![Change::set("User-Name", FieldKind::Text, "hubot")],
        )
        .unwrap();
        assert_eq!(labels(&item), [USERNAME, PASSWORD, WEBSITE]);
        assert_eq!(item.username(), Some("hubot"));
        assert_eq!(item.primary(), Some("hunter2!"));
        assert_eq!(item.notes, "ask Sam");
    }

    #[test]
    fn notes_are_replaced_only_when_sent() {
        let mut item = login();
        let edit = Edit {
            notes: Some(Zeroizing::new(String::new())),
            ..Edit::default()
        };
        edit.apply("it", &mut item, 0).unwrap();
        assert_eq!(item.notes, "");
    }

    #[test]
    fn removing_is_explicit_and_fine_when_already_gone() {
        let mut item = login();
        apply(&mut item, vec![remove("Website"), remove("website")]).unwrap();
        assert_eq!(labels(&item), [USERNAME, PASSWORD]);
    }

    #[test]
    fn a_hidden_field_never_becomes_visible() {
        let mut item = login();
        apply(
            &mut item,
            vec![Change::set(PASSWORD, FieldKind::Text, "new")],
        )
        .unwrap();
        let password = item.labeled(PASSWORD).unwrap();
        assert_eq!(
            (password.kind, password.value.as_str()),
            (FieldKind::Concealed, "new")
        );
        // Nor by taking a label that's shown without the sensitive key.
        let mut item = card();
        let result = apply(
            &mut item,
            vec![remove(CARDHOLDER), relabel(CVV, CARDHOLDER)],
        );
        assert!(why(result).contains("hidden"));
    }

    #[test]
    fn a_kind_can_be_left_to_the_field() {
        let mut item = login();
        for label in [WEBSITE, "team"] {
            let change = Change::Set {
                label: label.into(),
                kind: None,
                value: Zeroizing::new("x".into()),
            };
            apply(&mut item, vec![change]).unwrap();
        }
        assert_eq!(item.labeled(WEBSITE).unwrap().kind, FieldKind::Url);
        assert_eq!(item.labeled("team").unwrap().kind, FieldKind::Text);
    }

    #[test]
    fn relabeling_keeps_the_place_and_refuses_a_taken_label() {
        let mut item = login();
        apply(&mut item, vec![relabel(USERNAME, "User Name")]).unwrap();
        assert_eq!(labels(&item), ["User Name", PASSWORD, WEBSITE]);
        assert!(why(apply(&mut item, vec![relabel(WEBSITE, "user_name")])).contains("already"));
        assert!(why(apply(&mut item, vec![relabel(WEBSITE, " - ")])).contains("label"));
        assert!(matches!(
            apply(&mut item, vec![relabel("nope", "x")]),
            Err(Error::NoSuchField(..))
        ));
    }

    #[test]
    fn labels_that_already_clash_can_each_be_reached() {
        let mut item = login();
        for (label, value) in [("team", "a"), ("Team", "b")] {
            item.fields.push(Field::new(label, FieldKind::Text, value));
        }
        apply(&mut item, vec![remove("Team")]).unwrap();
        assert_eq!(item.labeled("team").unwrap().value, "a");
    }

    #[test]
    fn two_factor_is_checked_and_goes_before_recovery_codes() {
        let mut item = login();
        apply(
            &mut item,
            vec![
                Change::set(RECOVERY_CODES, FieldKind::Concealed, "aaaa"),
                Change::set(ONE_TIME_PASSWORD, FieldKind::Otp, OTP),
                Change::set("team", FieldKind::Text, "core"),
            ],
        )
        .unwrap();
        assert_eq!(
            labels(&item)[3..],
            [ONE_TIME_PASSWORD, RECOVERY_CODES, "team"]
        );
        assert!(matches!(
            apply(
                &mut item,
                vec![Change::set(ONE_TIME_PASSWORD, FieldKind::Otp, "short")]
            ),
            Err(Error::InvalidOtp(_))
        ));
    }

    #[test]
    fn card_colors_are_known_or_removed() {
        let mut item = card();
        let color = |c: &str| Change::set(CARD_COLOR, FieldKind::Text, c);
        apply(&mut item, vec![color("plum")]).unwrap();
        assert!(why(apply(&mut item, vec![color("neon")])).contains("card color"));
        apply(&mut item, vec![remove(CARD_COLOR)]).unwrap();
        assert!(item.labeled(CARD_COLOR).is_none());
    }

    #[test]
    fn the_main_value_depends_on_the_kind() {
        let mut item = login();
        apply(&mut item, vec![main("new")]).unwrap();
        assert_eq!(item.labeled(PASSWORD).unwrap().value, "new");

        let mut item = card();
        apply(&mut item, vec![main("5555555555554444")]).unwrap();
        assert_eq!(item.labeled(CARD_NUMBER).unwrap().value, "5555555555554444");

        let bank = |labels: &[&str]| {
            let mut item = login();
            item.kind = Kind::Bank;
            item.fields = labels
                .iter()
                .map(|l| Field::new(l, FieldKind::Concealed, "old"))
                .collect();
            apply(&mut item, vec![main("new")]).unwrap();
            item
        };
        assert_eq!(bank(&[IBAN]).labeled(IBAN).unwrap().value, "new");
        let both = bank(&[IBAN, ACCOUNT_NUMBER]);
        assert_eq!(both.labeled(IBAN).unwrap().value, "old");
        assert_eq!(both.labeled(ACCOUNT_NUMBER).unwrap().value, "new");

        assert!(why(apply(&mut Item::note("x"), vec![main("new")])).contains("note"));
    }

    #[test]
    fn a_secret_keeps_a_value() {
        let mut item = Item::secret("tok");
        let label = item.fields[0].label.clone();
        item.set("scope", FieldKind::Text, "read-only");
        assert!(why(apply(&mut item, vec![remove(&label)])).contains("can't be removed"));
        let mut emptied = item.clone();
        assert!(why(apply(&mut emptied, vec![main("")])).contains("needs a value"));
        apply(&mut item, vec![main("new"), remove("scope")]).unwrap();
        assert_eq!(item.primary(), Some("new"));
    }

    #[test]
    fn only_a_secret_becomes_a_login() {
        let mut item = Item::secret("tok");
        item.set("scope", FieldKind::Text, "read-only");
        apply(
            &mut item,
            vec![
                Change::MakeLogin,
                Change::set(USERNAME, FieldKind::Text, "svc"),
            ],
        )
        .unwrap();
        assert_eq!(item.kind, Kind::Login);
        assert_eq!(labels(&item), [PASSWORD, "scope", USERNAME]);
        assert_eq!(item.primary(), Some("tok"));
        assert!(why(apply(&mut card(), vec![Change::MakeLogin])).contains("can't become"));
    }
}
