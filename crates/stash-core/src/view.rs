//! What the apps show of one item: its shape, with every hidden value left
//! out. Built once here, so the Mac app and the iPhone get the same thing.

use serde::Serialize;

use crate::field::label_key;
use crate::item::{Field, Item, Kind, REPLACED_ON, Summary};
use crate::rotation::{self, Rotation};

/// One item, for an app to show. A hidden field has no `value`; the app
/// reveals it on its own, one at a time.
#[derive(Debug, Serialize)]
pub struct ItemView {
    pub name: String,
    pub kind: Kind,
    /// The summary's one line: "Visa •••• 4242 · 08/27". For people only.
    pub subtitle: Option<String>,
    /// For drawing a card: never the full number.
    pub card: Option<CardFace>,
    pub fields: Vec<FieldView>,
    pub has_notes: bool,
    /// A secret that isn't text: it can be listed but not shown.
    pub binary: bool,
    /// For a secret whose key can be replaced: where that is.
    pub rotation: Option<RotationView>,
    pub created: u64,
    pub updated: u64,
    /// When each password in a login's history was replaced, newest first
    /// (0 when unknown). The passwords are revealed one at a time.
    pub password_history: Vec<u64>,
}

/// Where a secret's rotation is, and which of its fields that involves, so
/// the app needs no rules of its own (see [`crate::rotation`]).
#[derive(Debug, Serialize)]
pub struct RotationView {
    pub state: RotationState,
    /// The day the key was last replaced, while the old one is kept.
    pub replaced_on: Option<String>,
    /// When a confirmed old key is deleted (Unix seconds).
    pub delete_at: Option<u64>,
    /// Where to manage the key: always an `https` address.
    pub key_page: Option<String>,
    /// The visible fields to ask about when replacing the key.
    pub asks: Vec<String>,
    /// The fields the rotation keeps, which can't be edited.
    pub keeps: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationState {
    /// It holds no old key.
    None,
    /// The old key may still work.
    Unfinished,
    /// The user said the old key is revoked.
    Revoked,
}

impl RotationView {
    fn of(item: &Item) -> Option<Self> {
        if item.kind != Kind::Secret {
            return None;
        }
        let value = |label: &str| item.labeled(label).map(|f| f.value.clone());
        let (state, delete_at) = match item.rotation() {
            Rotation::None => (RotationState::None, None),
            Rotation::Unfinished => (RotationState::Unfinished, None),
            Rotation::Revoked { delete_at } => (RotationState::Revoked, delete_at),
        };
        Some(Self {
            state,
            replaced_on: value(REPLACED_ON),
            delete_at,
            key_page: item.key_page().map(str::to_owned),
            asks: item.rotatable_fields().map(|f| f.label.clone()).collect(),
            keeps: item
                .fields
                .iter()
                .filter(|f| rotation::owns(item.kind, &f.label))
                .map(|f| f.label.clone())
                .collect(),
        })
    }
}

/// What's needed to draw a card face: its brand and last four digits.
#[derive(Debug, Serialize)]
pub struct CardFace {
    pub brand: String,
    pub last4: String,
}

/// One field of an [`ItemView`].
#[derive(Debug, Serialize)]
pub struct FieldView {
    pub label: String,
    pub kind: crate::FieldKind,
    /// Left out for a hidden field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// A hidden card or account number's last four digits, to show while
    /// it's hidden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
}

impl ItemView {
    pub(crate) fn of(name: &str, item: &Item) -> Self {
        let summary = item.summary();
        let last4s = summary.as_ref().map(Summary::last4s).unwrap_or_default();
        let last4 = |f: &Field| {
            let key = label_key(&f.label);
            last4s
                .iter()
                .find(|(label, _)| label_key(label) == key)
                .map(|(_, digits)| (*digits).to_owned())
        };
        Self {
            name: name.to_owned(),
            kind: item.kind,
            subtitle: item.subtitle(),
            card: match &summary {
                Some(Summary::Card { brand, last4, .. }) => Some(CardFace {
                    brand: brand.clone(),
                    last4: last4.clone(),
                }),
                _ => None,
            },
            fields: item
                .fields
                .iter()
                .map(|f| FieldView {
                    label: f.label.clone(),
                    kind: f.kind,
                    value: (!f.kind.is_sensitive()).then(|| f.value.clone()),
                    last4: f.kind.is_sensitive().then(|| last4(f)).flatten(),
                })
                .collect(),
            has_notes: !item.notes.is_empty(),
            binary: false,
            rotation: RotationView::of(item),
            created: item.created,
            updated: item.updated,
            password_history: item.password_history.iter().map(|o| o.replaced).collect(),
        }
    }

    /// A secret that isn't text: shown as a hidden value that can't be
    /// revealed.
    pub(crate) fn binary(name: &str) -> Self {
        Self {
            binary: true,
            rotation: None,
            ..Self::of(name, &Item::secret(""))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::{Change, Edit, KdfParams, Vault};

    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };

    fn vault() -> (tempfile::TempDir, Vault) {
        let dir = tempfile::TempDir::new().unwrap();
        let vault = Vault::create(&dir.path().join("vault.db"), b"password", FAST).unwrap();
        (dir, vault)
    }

    fn view(vault: &Vault, name: &str) -> Value {
        serde_json::to_value(vault.item_view(name).unwrap()).unwrap()
    }

    fn add(vault: &mut Vault, name: &str, item: Value) {
        let item: crate::NewItem = serde_json::from_value(item).unwrap();
        vault.add_item(name, &item.into_item(), false).unwrap();
    }

    #[test]
    fn a_secret_says_where_its_rotation_is() {
        let (_dir, mut v) = vault();
        v.add("aws", b"old", false).unwrap();
        v.add("blob", &[0xff], false).unwrap();
        add(
            &mut v,
            "note",
            json!({"kind": "note", "fields": [], "notes": "x"}),
        );
        let change = |v: &mut Vault, change: Value| {
            let edit: Edit = serde_json::from_value(json!({ "changes": change })).unwrap();
            v.edit("aws", &edit).unwrap();
        };
        change(
            &mut v,
            json!([
                {"op": "set", "label": "access key id", "value": "AKIAOLD"},
                {"op": "set", "label": "key page", "value": "https://example.com/keys"},
            ]),
        );
        let before = view(&v, "aws")["rotation"].clone();
        assert_eq!(
            before,
            json!({"state": "none", "replaced_on": null, "delete_at": null,
                "key_page": "https://example.com/keys", "asks": ["access key id"], "keeps": []})
        );

        change(
            &mut v,
            json!([{"op": "rotate", "value": "new",
                "fields": [{"label": "access key id", "value": "AKIANEW"}]}]),
        );
        let during = view(&v, "aws")["rotation"].clone();
        assert_eq!(during["state"], "unfinished");
        assert!(during["replaced_on"].is_string() && during["delete_at"].is_null());
        assert_eq!(during["asks"], json!(["access key id"]));
        assert_eq!(
            during["keeps"],
            json!([
                "value before rotation",
                "access key id before rotation",
                "replaced on"
            ])
        );

        change(&mut v, json!([{"op": "confirm_revoked"}]));
        let after = view(&v, "aws")["rotation"].clone();
        assert_eq!(after["state"], "revoked");
        assert!(after["delete_at"].as_u64() > Some(crate::unix_now()));

        for other in ["blob", "note"] {
            assert!(view(&v, other)["rotation"].is_null(), "{other}");
        }
    }

    #[test]
    fn hidden_values_are_left_out() {
        let (_dir, mut v) = vault();
        add(
            &mut v,
            "github",
            json!({"kind": "login", "fields": [
                {"label": "username", "kind": "text", "value": "samus"},
                {"label": "password", "kind": "concealed", "value": "hunter2"},
                {"label": "otp", "kind": "otp", "value": "JBSWY3DPEHPK3PXP"},
            ], "notes": "ridley"}),
        );
        let shown = view(&v, "github");
        assert_eq!(
            shown["fields"],
            json!([
                {"label": "username", "kind": "text", "value": "samus"},
                {"label": "password", "kind": "concealed"},
                {"label": "otp", "kind": "otp"},
            ])
        );
        assert_eq!(shown["has_notes"], true);
        let text = shown.to_string();
        for secret in ["hunter2", "JBSWY3DPEHPK3PXP", "ridley"] {
            assert!(!text.contains(secret), "{secret}");
        }
    }

    #[test]
    fn a_card_shows_its_face_color_and_last_four() {
        let (_dir, mut v) = vault();
        add(
            &mut v,
            "visa",
            json!({"kind": "card", "fields": [
                {"label": "number", "kind": "concealed", "value": "4242424242424242"},
                {"label": "cvv", "kind": "concealed", "value": "123"},
                {"label": "card color", "kind": "text", "value": "plum"},
            ]}),
        );
        let shown = view(&v, "visa");
        assert_eq!(shown["card"], json!({"brand": "Visa", "last4": "4242"}));
        assert_eq!(
            shown["fields"],
            json!([
                {"label": "number", "kind": "concealed", "last4": "4242"},
                {"label": "cvv", "kind": "concealed"},
                {"label": "card color", "kind": "text", "value": "plum"},
            ])
        );
        assert!(!shown.to_string().contains("4242424242424242"));
    }

    #[test]
    fn a_locked_sensitive_item_shows_the_same() {
        let (_dir, mut v) = vault();
        add(
            &mut v,
            "chase",
            json!({"kind": "bank", "fields": [
                {"label": "bank", "kind": "text", "value": "Chase"},
                {"label": "Account Number", "kind": "concealed", "value": "000123456789"},
            ]}),
        );
        let unlocked = view(&v, "chase");
        v.lock_sensitive();
        assert_eq!(view(&v, "chase"), unlocked);
        assert_eq!(
            unlocked["fields"][1],
            json!({"label": "Account Number", "kind": "concealed", "last4": "6789"})
        );
    }

    #[test]
    fn a_binary_secret_is_listed_but_not_shown() {
        let (_dir, mut v) = vault();
        v.add("blob", &[0xff, 0xfe, 0x00], false).unwrap();
        let shown = view(&v, "blob");
        assert_eq!(shown["binary"], true);
        assert_eq!(shown["kind"], "secret");
        assert_eq!(
            shown["fields"],
            json!([{"label": "value", "kind": "concealed"}])
        );
    }

    #[test]
    fn edits_show_up_in_the_view() {
        let (_dir, mut v) = vault();
        add(
            &mut v,
            "note",
            json!({"kind": "note", "fields": [{"label": "topic", "kind": "text", "value": "a"}]}),
        );
        let before = view(&v, "note");
        v.edit(
            "note",
            &Edit {
                rename: None,
                notes: None,
                changes: vec![Change::set("topic", crate::FieldKind::Text, "b")],
            },
        )
        .unwrap();
        let after = view(&v, "note");
        assert_eq!(after["fields"][0]["value"], "b");
        assert_eq!(after["created"], before["created"]);
    }
}
