//! The JSON the Mac app and the iPhone decode: one list row and one item
//! view per kind, pinned in `tests/data/app-views.json`. The Swift tests
//! decode the same file, so a change here that the apps can't read fails
//! on both sides.
//!
//! After a deliberate change, rewrite the file with
//! `STASH_BLESS=1 cargo test -p stash-core --test app_views`.

use std::path::Path;

use serde_json::{Value, json};
use stash_core::ssh::KeyPair;
use stash_core::{Item, KdfParams, NewItem, Vault};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/app-views.json");

fn add(vault: &mut Vault, name: &str, item: Value) {
    let item: NewItem = serde_json::from_value(item).unwrap();
    vault.add_item(name, &item.into_item(), false).unwrap();
}

fn views() -> Value {
    let dir = tempfile::TempDir::new().unwrap();
    let params = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let mut v = Vault::create(&dir.path().join("vault.db"), b"password", params).unwrap();
    add(
        &mut v,
        "logins/github",
        json!({"kind": "login", "fields": [
            {"label": "username", "kind": "text", "value": "samus@example.com"},
            {"label": "password", "kind": "concealed", "value": "hunter2"},
            {"label": "website", "kind": "url", "value": "https://github.com"},
            {"label": "one-time password", "kind": "otp", "value": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"},
        ], "notes": "backup codes in the safe"}),
    );
    add(
        &mut v,
        "cards/visa",
        json!({"kind": "card", "fields": [
            {"label": "cardholder", "kind": "text", "value": "Samus Aran"},
            {"label": "number", "kind": "concealed", "value": "4242424242424242"},
            {"label": "expiry", "kind": "text", "value": "08/27"},
            {"label": "cvv", "kind": "concealed", "value": "123"},
            {"label": "card color", "kind": "text", "value": "plum"},
        ]}),
    );
    add(
        &mut v,
        "banks/chase",
        json!({"kind": "bank", "fields": [
            {"label": "bank", "kind": "text", "value": "Chase"},
            {"label": "account type", "kind": "text", "value": "checking"},
            {"label": "routing number", "kind": "text", "value": "021000021"},
            {"label": "account number", "kind": "concealed", "value": "000123456789"},
        ]}),
    );
    add(
        &mut v,
        "notes/wifi",
        json!({"kind": "note", "fields": [], "notes": "the password is on the router"}),
    );
    v.add("api/token", b"tok_live_123", false).unwrap();
    v.add("api/rotating", b"old_live_123", false).unwrap();
    let rotate = json!({"changes": [
        {"op": "set", "label": "key page", "value": "https://example.com/keys"},
        {"op": "rotate", "value": "new_live_123"},
    ]});
    v.edit("api/rotating", &serde_json::from_value(rotate).unwrap())
        .unwrap();
    v.add("api/blob", &[0xff, 0xfe, 0x00], false).unwrap();
    let key = include_str!("data/ed25519");
    let pair = KeyPair::from_openssh(key, None).unwrap();
    v.add_item("ssh/laptop", &Item::ssh_key(&pair), false)
        .unwrap();
    // A sensitive item reads the same without its key.
    v.lock_sensitive();

    let rows = json!(v.summaries().unwrap());
    let items: Vec<Value> = v
        .names()
        .unwrap()
        .iter()
        .map(|name| json!(v.item_view(name).unwrap()))
        .collect();
    let mut out = json!({ "list": rows, "items": items });
    pin_times(&mut out);
    out
}

/// Times change every run; the fixture keeps one.
fn pin_times(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if map.get("label") == Some(&json!("replaced on")) {
                map.insert("value".into(), json!("2023-11-14"));
            }
            for (key, v) in map.iter_mut() {
                if matches!(key.as_str(), "created" | "updated") && v.as_u64() != Some(0) {
                    *v = json!(1_700_000_000);
                } else if matches!(key.as_str(), "unfinished_rotation" | "replaced_on")
                    && v.is_string()
                {
                    *v = json!("2023-11-14");
                } else {
                    pin_times(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(pin_times),
        _ => {}
    }
}

#[test]
fn the_apps_get_what_the_fixture_says() {
    let views = views();
    let text = serde_json::to_string_pretty(&views).unwrap() + "\n";
    for secret in [
        "hunter2",
        "JBSWY3DP",
        "4242424242424242",
        "\"123\"",
        "000123456789",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    for secret in [
        "backup codes",
        "the password is on the router",
        "tok_live_123",
        "old_live_123",
        "new_live_123",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    if std::env::var_os("STASH_BLESS").is_some() {
        std::fs::write(Path::new(FIXTURE), &text).unwrap();
        return;
    }
    let pinned = std::fs::read_to_string(FIXTURE).unwrap_or_default();
    assert!(
        pinned == text,
        "the apps' JSON changed; if that's meant, rerun with STASH_BLESS=1 \
         and update the Swift types to match.\n{text}"
    );
}
