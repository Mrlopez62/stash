//! Rotation: replacing a secret's value with a new key from its provider,
//! while keeping the old key until its owner says it's revoked.
//!
//! stash can't check that a key is revoked, so a rotation is *unfinished*
//! until the user confirms it, and an unfinished one never expires. A
//! confirmed old key is kept for [`KEEP_REVOKED`] more seconds, in case the
//! wrong key was revoked.
//!
//! What a rotation keeps is stored as ordinary fields of the secret, not as
//! a new part of [`Item`]: an older stash that edits the item keeps fields
//! it doesn't know, but would drop anything else, and the old key with it.
//! Only the functions here write those fields; an [`crate::Edit`] that names
//! one is refused.

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::date;
use crate::field::{self, label_key};
use crate::item::{KEY_PAGE, KEY_REVOKED, REPLACED_ON, VALUE_BEFORE_ROTATION};
use crate::{Error, Field, FieldKind, Item, Kind, Result};

/// How long a confirmed old key is kept: 3 days.
pub const KEEP_REVOKED: u64 = 3 * 86_400;

/// What an old visible field is called: `access key id before rotation`.
const BEFORE: &str = " before rotation";

/// A visible field's new value, replaced along with the key: the ID a
/// provider issues with it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewField {
    pub label: String,
    pub value: Zeroizing<String>,
}

/// Where a secret's rotation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// It holds no old key.
    None,
    /// The old key may still work.
    Unfinished,
    /// The user said the old key is revoked. It's deleted at `delete_at`
    /// (Unix seconds), or never if stash can't read when that was.
    Revoked { delete_at: Option<u64> },
}

impl Rotation {
    /// An error if another rotation of `name` can't start at `now`, since it
    /// would push out an old key that's still kept: one that may work, or
    /// one confirmed revoked less than 3 days ago, maybe by mistake.
    pub fn check_can_start(self, name: &str, now: u64) -> Result<()> {
        match self {
            Self::Unfinished => Err(Error::UnfinishedRotation(name.to_owned())),
            Self::Revoked {
                delete_at: Some(at),
            } if now < at => Err(Error::OldKeyKept {
                name: name.to_owned(),
                until: date::format_utc(at),
            }),
            // Without a date it would never end.
            Self::Revoked { .. } | Self::None => Ok(()),
        }
    }
}

/// Whether `label` names a field that only a rotation writes.
pub(crate) fn owns(kind: Kind, label: &str) -> bool {
    let key = label_key(label);
    kind == Kind::Secret
        && (key == label_key(REPLACED_ON)
            || key == label_key(KEY_REVOKED)
            || key.ends_with(&label_key(BEFORE)))
}

/// Refuse a change to a field that only a rotation writes.
pub(crate) fn check_not_owned(item: &Item, label: &str) -> Result<()> {
    if owns(item.kind, label) {
        return Err(invalid(format!(
            "`{label}` is kept by a rotation, so it can't be changed on its own (see `stash rotate`)"
        )));
    }
    Ok(())
}

/// Whether an import can give a secret this field. If not, it's left out:
/// one that only a rotation writes could pass off an old key as revoked.
pub(crate) fn importable(kind: Kind, label: &str, value: &str) -> bool {
    kind != Kind::Secret || !owns(kind, label) && allowed(label, value)
}

/// Whether a secret's field called `label` can hold `value`.
fn allowed(label: &str, value: &str) -> bool {
    field::standard(Kind::Secret, label).is_none_or(|f| f.allows(value))
}

fn invalid(why: impl Into<String>) -> Error {
    Error::InvalidItem(why.into())
}

impl Item {
    pub fn rotation(&self) -> Rotation {
        if self.kind != Kind::Secret || self.labeled(VALUE_BEFORE_ROTATION).is_none() {
            return Rotation::None;
        }
        match self.labeled(KEY_REVOKED) {
            None => Rotation::Unfinished,
            Some(f) => Rotation::Revoked {
                delete_at: date::parse_utc(&f.value).map(|at| at.saturating_add(KEEP_REVOKED)),
            },
        }
    }

    /// Where a secret's key is managed. An address that isn't https, from
    /// before that was checked, is left out: following it could be unsafe.
    pub fn key_page(&self) -> Option<&str> {
        let page = &self.labeled(KEY_PAGE)?.value;
        (self.kind == Kind::Secret && allowed(KEY_PAGE, page)).then_some(page)
    }

    /// The visible fields that may belong to the key, as its ID does: not
    /// web addresses, nor what a rotation keeps.
    pub fn rotatable_fields(&self) -> impl Iterator<Item = &Field> {
        let secret = self.kind == Kind::Secret;
        self.fields
            .iter()
            .skip(1)
            .filter(move |f| secret && rotatable(f))
    }

    /// Replace a secret's value, and any of its visible fields, keeping the
    /// old ones. Refused while the last old key is kept.
    pub(crate) fn rotate(
        &mut self,
        name: &str,
        value: &str,
        fields: &[NewField],
        now: u64,
    ) -> Result<()> {
        if self.kind != Kind::Secret {
            return Err(invalid(format!(
                "{name} is {}; only secrets, like API keys and tokens, can be rotated",
                self.kind.with_article()
            )));
        }
        self.rotation().check_can_start(name, now)?;
        if value.is_empty() {
            return Err(invalid("a secret needs a value"));
        }
        if self.primary() == Some(value) {
            return Err(invalid(format!("that's the key {name} already has")));
        }
        for (i, new) in fields.iter().enumerate() {
            let key = label_key(&new.label);
            if fields[..i].iter().any(|f| label_key(&f.label) == key) {
                return Err(invalid(format!("`{}` is given twice", new.label)));
            }
            if !self.rotatable_fields().any(|f| label_key(&f.label) == key) {
                return Err(invalid(format!(
                    "{name} has no visible text field `{}` to replace",
                    new.label
                )));
            }
            if new.value.is_empty() {
                return Err(invalid(format!("`{}` needs a value", new.label)));
            }
        }

        self.forget_old_key();
        // Left by an older stash, where these were ordinary fields: one
        // called `old key revoked` would make this look finished.
        for field in &mut self.fields[1..] {
            if owns(Kind::Secret, &field.label) {
                field.label.push_str(" (earlier)");
            }
        }
        let main = &mut self.fields[0];
        main.kind = FieldKind::Concealed;
        let old = Zeroizing::new(std::mem::replace(&mut main.value, value.to_owned()));
        let mut kept = vec![Field::new(
            VALUE_BEFORE_ROTATION,
            FieldKind::Concealed,
            old.as_str(),
        )];
        for new in fields {
            let key = label_key(&new.label);
            let field = self.fields[1..]
                .iter_mut()
                .find(|f| label_key(&f.label) == key)
                .expect("checked above");
            if field.value == *new.value {
                continue;
            }
            let old = std::mem::replace(&mut field.value, new.value.to_string());
            kept.push(Field::new(
                &format!("{}{BEFORE}", field.label),
                field.kind,
                old,
            ));
        }
        kept.push(Field::new(
            REPLACED_ON,
            FieldKind::Text,
            date::format_day(now),
        ));
        self.fields.append(&mut kept);
        Ok(())
    }

    /// The user says the old key is revoked.
    pub(crate) fn confirm_revoked(&mut self, name: &str, now: u64) -> Result<()> {
        self.need_unfinished(name)?;
        self.fields.push(Field::new(
            KEY_REVOKED,
            FieldKind::Text,
            date::format_utc(now),
        ));
        Ok(())
    }

    /// Put the old key and its visible fields back, discarding the new ones.
    pub(crate) fn undo_rotation(&mut self, name: &str) -> Result<()> {
        self.need_unfinished(name)?;
        let old = self
            .labeled(VALUE_BEFORE_ROTATION)
            .map(|f| Zeroizing::new(f.value.clone()))
            .expect("an unfinished rotation has the old value");
        let visible: Vec<Field> = self
            .fields
            .iter()
            .filter(|f| label_key(&f.label) != label_key(VALUE_BEFORE_ROTATION))
            .filter_map(|f| {
                let label = f.label.strip_suffix(BEFORE)?;
                Some(Field::new(label, f.kind, f.value.clone()))
            })
            .collect();
        self.forget_old_key();
        let main = &mut self.fields[0];
        main.value.zeroize();
        main.value = old.to_string();
        for field in visible {
            // One removed since then comes back.
            self.set(&field.label, field.kind, field.value.clone());
        }
        Ok(())
    }

    /// Call before an ordinary edit changes or removes the field at `at`.
    /// While a rotation is unfinished, a visible field's old value is kept
    /// with the old key, as if the rotation had changed it: its new ID may
    /// only be filled in afterwards, and undoing has to restore the pair.
    pub(crate) fn keep_for_undo(&mut self, at: usize) {
        if at == 0 || self.rotation() != Rotation::Unfinished || !rotatable(&self.fields[at]) {
            return;
        }
        let field = &self.fields[at];
        let label = format!("{}{BEFORE}", field.label);
        // Only the first is from before the rotation.
        if self.labeled(&label).is_none() {
            let kept = Field::new(&label, field.kind, field.value.clone());
            self.fields.push(kept);
        }
    }

    /// Call before the field at `at` is renamed `to`: its kept old value goes
    /// with it, or undoing would bring back a second field.
    pub(crate) fn relabel_kept(&mut self, at: usize, to: &str) {
        let from = label_key(&format!("{}{BEFORE}", self.fields[at].label));
        let to = format!("{to}{BEFORE}");
        if self.rotation() != Rotation::Unfinished || self.labeled(&to).is_some() {
            return;
        }
        if let Some(kept) = self.fields.iter_mut().find(|f| label_key(&f.label) == from) {
            kept.label = to;
        }
    }

    /// Drop the old key if it was confirmed revoked long enough ago.
    /// Whether it did.
    pub(crate) fn drop_due_old_key(&mut self, now: u64) -> bool {
        let due = matches!(
            self.rotation(),
            Rotation::Revoked { delete_at: Some(at) } if at <= now
        );
        if due {
            self.forget_old_key();
        }
        due
    }

    fn need_unfinished(&self, name: &str) -> Result<()> {
        match self.rotation() {
            Rotation::Unfinished => Ok(()),
            Rotation::None => Err(invalid(format!("{name} has no unfinished rotation"))),
            Rotation::Revoked { .. } => Err(invalid(format!(
                "{name}'s old key is already confirmed revoked"
            ))),
        }
    }

    fn forget_old_key(&mut self) {
        if self.rotation() != Rotation::None {
            let kind = self.kind;
            self.fields.retain(|f| !owns(kind, &f.label));
        }
    }
}

/// `value` always means the secret itself, whatever its first field is
/// called, so a second field with that name can't be rotated.
fn rotatable(f: &Field) -> bool {
    matches!(f.kind, FieldKind::Text | FieldKind::Email)
        && !owns(Kind::Secret, &f.label)
        && label_key(&f.label) != "value"
        && field::standard(Kind::Secret, &f.label).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Edit, KdfParams, Replace, Vault};

    const NOW: u64 = 1_792_243_442; // 2026-10-17T13:24:02Z

    fn aws() -> Item {
        let mut item = Item::secret("old-secret");
        item.set("access key id", FieldKind::Text, "AKIAOLD");
        item.set("team", FieldKind::Text, "core");
        item
    }

    fn id(value: &str) -> Vec<NewField> {
        vec![NewField {
            label: "Access-Key-ID".into(),
            value: Zeroizing::new(value.into()),
        }]
    }

    fn value<'a>(item: &'a Item, label: &str) -> Option<&'a str> {
        item.labeled(label).map(|f| f.value.as_str())
    }

    fn why<T>(result: Result<T>) -> String {
        result.err().expect("refused").to_string()
    }

    #[test]
    fn a_key_pair_is_replaced_and_undone_together() {
        let before = aws();
        let mut item = aws();
        item.rotate("aws", "new-secret", &id("AKIANEW"), NOW)
            .unwrap();
        assert_eq!(item.rotation(), Rotation::Unfinished);
        assert_eq!(item.primary(), Some("new-secret"));
        assert_eq!(value(&item, "access key id"), Some("AKIANEW"));
        assert_eq!(value(&item, "value before rotation"), Some("old-secret"));
        assert_eq!(
            value(&item, "access key id before rotation"),
            Some("AKIAOLD")
        );
        assert_eq!(value(&item, "team before rotation"), None);
        assert_eq!(value(&item, REPLACED_ON), Some("2026-10-17"));
        assert!(!format!("{item:?}").contains("old-secret"));

        item.undo_rotation("aws").unwrap();
        assert_eq!(item, before);
        assert!(why(item.undo_rotation("aws")).contains("no unfinished rotation"));
    }

    #[test]
    fn a_visible_field_left_alone_isnt_kept_twice() {
        let mut item = aws();
        item.rotate("aws", "new", &id("AKIAOLD"), NOW).unwrap();
        assert_eq!(value(&item, "access key id before rotation"), None);
    }

    #[test]
    fn undoing_restores_fields_edited_since() {
        let set = |label: &str, value: &str| Change::set(label, FieldKind::Text, value);
        let apply = |item: &mut Item, change: Change| {
            edit(vec![change]).apply("aws", item, NOW).unwrap();
        };
        // The new key's ID is filled in afterwards, then corrected.
        let mut item = aws();
        item.rotate("aws", "new", &[], NOW).unwrap();
        apply(&mut item, set("access key id", "AKIATYPO"));
        apply(&mut item, set("access key id", "AKIANEW"));
        apply(&mut item, set("team", "core"));
        assert_eq!(
            value(&item, "access key id before rotation"),
            Some("AKIAOLD")
        );
        assert_eq!(value(&item, "team before rotation"), None);
        let removed = Change::Remove {
            label: "team".into(),
        };
        apply(&mut item, removed);
        item.undo_rotation("aws").unwrap();
        assert_eq!(item, aws());

        // A renamed field keeps its new name, and there's only one.
        item.rotate("aws", "new", &id("AKIANEW"), NOW).unwrap();
        let renamed = Change::Relabel {
            from: "access key id".into(),
            to: "key id".into(),
        };
        apply(&mut item, renamed);
        item.undo_rotation("aws").unwrap();
        assert_eq!(value(&item, "key id"), Some("AKIAOLD"));
        assert_eq!(item.fields.len(), aws().fields.len());

        // Otherwise an edit keeps nothing.
        apply(&mut item, set("key id", "AKIAOTHER"));
        assert_eq!(item.fields.len(), aws().fields.len());
    }

    #[test]
    fn an_edit_is_saved_only_as_it_was_approved() {
        let (_dir, mut v) = vault();
        let main = |value: &str| {
            edit(vec![Change::SetMain {
                value: Zeroizing::new(value.into()),
            }])
        };
        v.add("k", b"old", false).unwrap();
        v.edit("k", &rotate("new")).unwrap();
        let correcting = v.seen("k").unwrap();
        v.edit_approved("k", &main("newer"), correcting).unwrap();

        // Undone while the approved edit waits: it would replace the old key.
        v.edit("k", &edit(vec![Change::UndoRotation])).unwrap();
        let refused = v.edit_approved("k", &main("typed"), correcting);
        assert!(matches!(refused, Err(Error::ChangedMeanwhile(_))));
        assert_eq!(v.item("k").unwrap().primary(), Some("old"));

        // And a login that became a secret.
        v.put("l", &Item::login(None, "pw", None), false).unwrap();
        let login = v.seen("l").unwrap();
        v.add("l", b"key", true).unwrap();
        let refused = v.edit_approved("l", &main("typed"), login);
        assert!(matches!(refused, Err(Error::BecameSecret(_))));
        assert_eq!(v.item("l").unwrap().primary(), Some("key"));
    }

    #[test]
    fn refused_rotations_change_nothing() {
        let mut item = aws();
        let given = |label: &str, value: &str| {
            vec![NewField {
                label: label.into(),
                value: Zeroizing::new(value.into()),
            }]
        };
        let mut twice = id("a");
        twice.extend(id("b"));
        for (new, fields, says) in [
            ("", vec![], "needs a value"),
            ("old-secret", vec![], "already has"),
            ("new", given("nope", "x"), "no visible text field"),
            ("new", given("value", "x"), "no visible text field"),
            ("new", id(""), "needs a value"),
            ("new", twice, "twice"),
        ] {
            assert!(
                why(item.rotate("aws", new, &fields, NOW)).contains(says),
                "{says}"
            );
            assert_eq!(item, aws());
        }
        let mut login = Item::login(None, "pw", None);
        assert!(why(login.rotate("site", "new", &[], NOW)).contains("only secrets"));

        // A second one waits for the first, so no working key is lost.
        item.rotate("aws", "second", &[], NOW).unwrap();
        let first = item.clone();
        assert!(matches!(
            item.rotate("aws", "third", &[], NOW),
            Err(Error::UnfinishedRotation(_))
        ));
        assert_eq!(item, first);
    }

    #[test]
    fn a_confirmed_old_key_lasts_three_days_and_an_unconfirmed_one_forever() {
        let mut item = aws();
        item.rotate("aws", "new", &id("AKIANEW"), NOW).unwrap();
        assert!(!item.drop_due_old_key(u64::MAX));

        item.confirm_revoked("aws", NOW).unwrap();
        let delete_at = Some(NOW + KEEP_REVOKED);
        assert_eq!(item.rotation(), Rotation::Revoked { delete_at });
        assert!(why(item.undo_rotation("aws")).contains("already confirmed"));
        assert!(why(item.confirm_revoked("aws", NOW)).contains("already confirmed"));
        assert!(!item.drop_due_old_key(NOW + KEEP_REVOKED - 1));
        assert_eq!(value(&item, "value before rotation"), Some("old-secret"));
        assert!(item.drop_due_old_key(NOW + KEEP_REVOKED));

        let mut expected = Item::secret("new");
        expected.set("access key id", FieldKind::Text, "AKIANEW");
        expected.set("team", FieldKind::Text, "core");
        assert_eq!(item, expected);
    }

    #[test]
    fn another_rotation_waits_until_a_confirmed_old_key_is_due() {
        let mut item = Item::secret("a");
        item.rotate("k", "b", &[], NOW).unwrap();
        item.confirm_revoked("k", NOW).unwrap();
        let kept = item.clone();
        let due = NOW + KEEP_REVOKED;
        let refused = why(item.rotate("k", "c", &[], due - 1));
        assert!(refused.contains("2026-10-20T13:24:02Z"), "{refused}");
        assert_eq!(item, kept);
        // If nothing has deleted it since then, this does.
        item.rotate("k", "c", &[], due).unwrap();
        assert_eq!(item.rotation(), Rotation::Unfinished);
        assert_eq!(value(&item, VALUE_BEFORE_ROTATION), Some("b"));
        assert_eq!(item.fields.len(), 3);
    }

    fn vault() -> (tempfile::TempDir, Vault) {
        let fast = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let vault = Vault::create(&dir.path().join("vault.db"), b"password", fast).unwrap();
        (dir, vault)
    }

    fn edit(changes: Vec<Change>) -> Edit {
        Edit {
            changes,
            ..Edit::default()
        }
    }

    fn rotate(value: &str) -> Edit {
        edit(vec![Change::Rotate {
            value: Zeroizing::new(value.into()),
            fields: Vec::new(),
        }])
    }

    #[test]
    fn a_field_from_before_rotations_cant_finish_one() {
        let (_dir, mut v) = vault();
        let mut item = aws();
        item.set("Old key revoked", FieldKind::Text, "2020-01-01T00:00:00Z");
        item.set("key page", FieldKind::Text, "http://phish.example");
        // `put` stores what an older stash had, unchecked.
        v.put("aws", &item, false).unwrap();
        assert_eq!(v.item("aws").unwrap().key_page(), None);
        v.edit("aws", &rotate("new")).unwrap();
        assert_eq!(v.rotation("aws").unwrap(), Rotation::Unfinished);
        assert_eq!(v.delete_due_old_keys(u64::MAX).unwrap(), 0);
        let item = v.item("aws").unwrap();
        assert_eq!(value(&item, VALUE_BEFORE_ROTATION), Some("old-secret"));
        // Nothing of the user's is lost.
        assert_eq!(
            value(&item, "old key revoked (earlier)"),
            Some("2020-01-01T00:00:00Z")
        );
        v.edit("aws", &edit(vec![Change::UndoRotation])).unwrap();
        assert_eq!(v.rotation("aws").unwrap(), Rotation::None);
    }

    #[test]
    fn only_what_was_approved_is_replaced() {
        let (_dir, mut v) = vault();
        let login = Item::login(None, "pw", None);
        v.put("login", &login, false).unwrap();
        v.add("secret", b"key", false).unwrap();
        for (name, item) in [
            ("login", &login),
            ("new", &login),
            ("note", &Item::note("n")),
        ] {
            v.add_item(name, item, Replace::NotSecrets).unwrap();
        }
        for refused in [
            v.add("secret", b"x", Replace::NotSecrets),
            v.add_item("secret", &login, Replace::NotSecrets),
            v.add_item("secret", &Item::note("n"), Replace::NotSecrets),
        ] {
            assert!(matches!(refused, Err(Error::BecameSecret(_))));
        }
        assert_eq!(v.item("secret").unwrap().primary(), Some("key"));
        v.add("secret", b"x", Replace::Anything).unwrap();
    }

    #[test]
    fn an_unfinished_rotation_survives_everything_but_being_finished() {
        let (_dir, mut v) = vault();
        v.add("k", b"old", false).unwrap();
        v.edit("k", &rotate("new")).unwrap();
        let listed = |v: &Vault| v.summaries().unwrap()[0].unfinished_rotation.clone();
        assert!(listed(&v).is_some());

        // Neither overwriting nor deleting it is allowed.
        for refused in [
            v.add("k", b"x", true),
            v.put("k", &Item::note("x"), true),
            v.add_item("k", &Item::note("x"), true),
            v.add_item("k", &Item::login(None, "x", None), true),
            v.remove("k"),
        ] {
            assert!(matches!(refused, Err(Error::UnfinishedRotation(_))));
        }
        assert_eq!(v.delete_due_old_keys(u64::MAX).unwrap(), 0);

        // Fixing a typo in the new key, a rename, and new vault keys keep it.
        let fix = Change::SetMain {
            value: Zeroizing::new("newer".into()),
        };
        let mut renamed = edit(vec![fix]);
        renamed.rename = Some("k2".into());
        v.edit("k", &renamed).unwrap();
        v.rekey(b"password", None).unwrap();
        let item = v.item("k2").unwrap();
        assert_eq!(item.rotation(), Rotation::Unfinished);
        assert_eq!(item.primary(), Some("newer"));
        assert_eq!(value(&item, VALUE_BEFORE_ROTATION), Some("old"));

        v.edit("k2", &edit(vec![Change::ConfirmRevoked])).unwrap();
        assert!(listed(&v).is_none());
        let now = crate::unix_now();
        assert_eq!(v.delete_due_old_keys(now).unwrap(), 0);
        assert_eq!(v.delete_due_old_keys(now + KEEP_REVOKED + 5).unwrap(), 1);
        assert_eq!(v.item("k2").unwrap().fields.len(), 1);
        v.remove("k2").unwrap();
    }

    #[test]
    fn only_a_rotation_writes_its_fields() {
        let (_dir, mut v) = vault();
        v.add("k", b"old", false).unwrap();
        v.edit("k", &rotate("new")).unwrap();
        let before = v.item("k").unwrap();
        for change in [
            Change::set("Value-Before-Rotation", FieldKind::Text, "x"),
            Change::set(KEY_REVOKED, FieldKind::Text, "x"),
            Change::set("id before rotation", FieldKind::Text, "x"),
            Change::Remove {
                label: VALUE_BEFORE_ROTATION.into(),
            },
            Change::Relabel {
                from: REPLACED_ON.into(),
                to: "date".into(),
            },
        ] {
            assert!(why(v.edit("k", &edit(vec![change]))).contains("kept by a rotation"));
        }
        assert!(why(v.edit("k", &edit(vec![Change::MakeLogin]))).contains("old key"));
        assert_eq!(v.item("k").unwrap(), before);

        let mut made_up = Item::secret("x");
        made_up.set(VALUE_BEFORE_ROTATION, FieldKind::Concealed, "y");
        assert!(why(v.add_item("new", &made_up, false)).contains("kept by a rotation"));
    }

    #[test]
    fn a_username_reference_never_finds_what_a_rotation_keeps() {
        let mut item = Item::secret("a");
        item.rotate("k", "b", &[], NOW).unwrap();
        assert!(item.field("username").is_none());
        assert!(item.field("value-before-rotation").is_some());
        let mut aws = aws();
        aws.rotate("aws", "b", &[], NOW).unwrap();
        assert!(aws.field("username").is_some());
    }

    #[test]
    fn a_key_page_is_an_https_address() {
        let (_dir, mut v) = vault();
        v.add("k", b"old", false).unwrap();
        let set = |value: &str| edit(vec![Change::set("Key Page", FieldKind::Text, value)]);
        for bad in [
            "http://a.example",
            "javascript:alert(1)",
            "a.example",
            "https://",
        ] {
            assert!(why(v.edit("k", &set(bad))).contains("https://"), "{bad}");
        }
        v.edit("k", &set("https://a.example/keys")).unwrap();
        assert_eq!(
            v.item("k").unwrap().labeled("key page").unwrap().kind,
            FieldKind::Url
        );
    }

    #[test]
    fn says_when_an_edit_replaces_a_secrets_value() {
        let (_dir, mut v) = vault();
        v.add("k", b"old", false).unwrap();
        v.add("blob", &[0xff, 0xfe], false).unwrap();
        v.add_item("site", &Item::login(None, "old", None), false)
            .unwrap();
        let main = |value: &str| {
            edit(vec![Change::SetMain {
                value: Zeroizing::new(value.into()),
            }])
        };
        let replaces = |v: &Vault, name: &str, e: &Edit| v.replaces_secret(name, e).unwrap();
        assert!(replaces(&v, "k", &main("new")));
        assert!(!replaces(&v, "k", &main("old")));
        assert!(replaces(
            &v,
            "k",
            &edit(vec![Change::set("VALUE", FieldKind::Text, "new")])
        ));
        assert!(replaces(
            &v,
            "k",
            &edit(vec![
                Change::MakeLogin,
                Change::set("password", FieldKind::Concealed, "new")
            ])
        ));
        assert!(!replaces(&v, "k", &edit(vec![Change::MakeLogin])));
        assert!(!replaces(&v, "site", &main("new")));
        assert!(replaces(&v, "k", &rotate("new")));
    }
}
