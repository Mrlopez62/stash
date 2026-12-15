//! A small C interface to the vault, for the stash iPhone app (Swift calls
//! it through `include/stash.h`). The phone uses the same vault format and
//! crypto as the Mac, from this same Rust code.
//!
//! The app opens a vault, lists it, shows an item without its secret values,
//! and reveals one value on demand. For a vault made on the phone, it can
//! also create the vault, and add, change, and remove logins, cards, and bank
//! accounts.
//!
//! Rules for callers:
//! - A `StashVault` is used from one thread at a time.
//! - Every returned string is freed with [`stash_string_free`], which wipes
//!   it first (revealed values are secrets).
//! - On failure, functions return null and set `*error` (if non-null) to a
//!   message, also freed with `stash_string_free`.

use std::ffi::{CStr, CString, c_char};
use std::path::Path;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use stash_core::field::{self, Shown};
use stash_core::item::{
    BankDetails, CARD_COLOR, CardDetails, FieldValue, ONE_TIME_PASSWORD, RECOVERY_CODES, Summary,
};
use stash_core::otp::Totp;
use stash_core::{Edit, FieldKind, Item, KdfParams, Kind, Vault, generate};
use zeroize::{Zeroize, Zeroizing};

/// An open vault (opaque to C).
pub struct StashVault {
    vault: Vault,
}

fn set_error(error: *mut *mut c_char, message: impl Into<String>) {
    if !error.is_null() {
        // SAFETY: the caller passed a valid `char **` (or null, checked).
        unsafe { *error = to_c(message.into()) };
    }
}

/// A Rust string as a C string the caller frees. Interior NULs are dropped.
fn to_c(mut s: String) -> *mut c_char {
    let bytes: Vec<u8> = s.bytes().filter(|&b| b != 0).collect();
    s.zeroize();
    CString::new(bytes).map_or(ptr::null_mut(), CString::into_raw)
}

/// SAFETY: `s` is null or a valid NUL-terminated string.
unsafe fn from_c<'a>(s: *const c_char) -> Option<&'a str> {
    if s.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(s) }.to_str().ok()
}

fn boxed(vault: Vault) -> *mut StashVault {
    Box::into_raw(Box::new(StashVault { vault }))
}

/// Whether the file at `path` is a current stash vault, without any
/// password. False sets `*error`.
///
/// # Safety
/// `path` is a NUL-terminated UTF-8 path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_check_vault(path: *const c_char, error: *mut *mut c_char) -> bool {
    let Some(path) = (unsafe { from_c(path) }) else {
        set_error(error, "invalid path");
        return false;
    };
    match Vault::check_file(Path::new(path)) {
        Ok(()) => true,
        Err(_) => {
            set_error(
                error,
                "That file isn't a stash vault from this version. On your Mac, run `stash export --phone` again.",
            );
            false
        }
    }
}

/// The shortest password a new vault accepts, as on the Mac.
const MIN_PASSWORD_LEN: usize = 8;

/// Create a new, empty vault with this password, and open it.
///
/// # Safety
/// `path` is a NUL-terminated UTF-8 path; `password` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_create(
    path: *const c_char,
    password: *const u8,
    len: usize,
    error: *mut *mut c_char,
) -> *mut StashVault {
    let Some(path) = (unsafe { from_c(path) }) else {
        set_error(error, "invalid path");
        return ptr::null_mut();
    };
    if password.is_null() {
        set_error(error, "no password");
        return ptr::null_mut();
    }
    // SAFETY: the caller guarantees `len` readable bytes.
    let password = unsafe { std::slice::from_raw_parts(password, len) };
    let long_enough =
        std::str::from_utf8(password).is_ok_and(|p| p.chars().count() >= MIN_PASSWORD_LEN);
    if !long_enough {
        set_error(
            error,
            format!("The password must be at least {MIN_PASSWORD_LEN} characters."),
        );
        return ptr::null_mut();
    }
    match Vault::create(Path::new(path), password, KdfParams::default()) {
        Ok(vault) => boxed(vault),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// A login, card, or bank account from JSON (`{"kind": "card", "number", ...}`),
/// checked the same way as on the Mac.
fn phone_item(json: &str) -> Result<Item, String> {
    let v: Value = serde_json::from_str(json).map_err(|_| "invalid item".to_owned())?;
    let text = |key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    match text("kind") {
        Some("login") => {
            // Spaces can be part of a password.
            let password = v
                .get("password")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .ok_or("Enter a password.")?;
            let mut item = Item::login(text("username"), password, text("website"));
            if let Some(otp) = text("otp") {
                Totp::parse_new(otp).map_err(|e| e.to_string())?;
                item.set(ONE_TIME_PASSWORD, FieldKind::Otp, otp);
            }
            if let Some(codes) = text("recovery_codes") {
                item.set(RECOVERY_CODES, FieldKind::Concealed, codes);
            }
            Ok(item)
        }
        Some("card") => {
            let mut item = Item::card(&CardDetails {
                cardholder: text("cardholder"),
                number: text("number").ok_or("Enter the card number.")?,
                expiry: text("expiry"),
                cvv: text("cvv"),
                pin: text("pin"),
                billing_zip: text("billing_zip"),
            })
            .map_err(|e| e.to_string())?;
            if let Some(color) = text("card_color") {
                if !field::standard(Kind::Card, CARD_COLOR).is_some_and(|s| s.allows(color)) {
                    return Err("unknown card color".to_owned());
                }
                item.set(CARD_COLOR, FieldKind::Text, color);
            }
            Ok(item)
        }
        Some("bank") => Item::bank(&BankDetails {
            bank: text("bank"),
            holder: text("holder"),
            account_type: text("account_type"),
            routing: text("routing"),
            account_number: text("account_number"),
            iban: text("iban"),
            swift: text("swift"),
            pin: text("pin"),
        })
        .map_err(|e| e.to_string()),
        _ => Err("only logins, cards, and bank accounts can be added here".to_owned()),
    }
}

/// Add a login, card, or bank account under `name`, never replacing an item. `json`
/// describes it (see `phone_item`). False sets `*error`.
///
/// # Safety
/// `vault` came from a `stash_open_*` or `stash_create` call and holds no
/// other reference; `name` and `json` are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_add_item(
    vault: *mut StashVault,
    name: *const c_char,
    json: *const c_char,
    error: *mut *mut c_char,
) -> bool {
    let (Some(v), Some(name), Some(json)) =
        (unsafe { vault.as_mut() }, unsafe { from_c(name) }, unsafe {
            from_c(json)
        })
    else {
        set_error(error, "invalid arguments");
        return false;
    };
    let result = phone_item(json)
        .and_then(|item| v.vault.put(name, &item, false).map_err(|e| e.to_string()));
    match result {
        Ok(()) => true,
        Err(why) => {
            set_error(error, why);
            false
        }
    }
}

/// Change an existing item. `edit` is the JSON [`Edit`] decodes, the same
/// the Mac app sends: `{"rename", "notes", "changes": [{"op": "set",
/// "label", "kind", "value"}, {"op": "remove", "label"}, …]}`. Only what's
/// listed changes; everything else is kept. False sets `*error`.
///
/// # Safety
/// `vault` came from a `stash_open_*` or `stash_create` call and holds no
/// other reference; `name` and `edit` are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_edit_item(
    vault: *mut StashVault,
    name: *const c_char,
    edit: *const c_char,
    error: *mut *mut c_char,
) -> bool {
    let (Some(v), Some(name), Some(edit)) =
        (unsafe { vault.as_mut() }, unsafe { from_c(name) }, unsafe {
            from_c(edit)
        })
    else {
        set_error(error, "invalid arguments");
        return false;
    };
    let result = serde_json::from_str::<Edit>(edit)
        .map_err(|e| format!("invalid edit: {e}"))
        .and_then(|edit| v.vault.edit(name, &edit).map_err(|e| e.to_string()));
    match result {
        Ok(()) => true,
        Err(why) => {
            set_error(error, why);
            false
        }
    }
}

/// A login's current 2FA code, as JSON: `{"code", "remaining", "period"}`.
/// The secret itself never crosses this interface.
///
/// # Safety
/// `vault` came from a `stash_open_*` call; `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_otp(
    vault: *const StashVault,
    name: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(v), Some(name)) = (unsafe { vault.as_ref() }, unsafe { from_c(name) }) else {
        set_error(error, "invalid arguments");
        return ptr::null_mut();
    };
    let result = (|| {
        let item = v.vault.item(name).map_err(|e| e.to_string())?;
        let Some(FieldValue::Otp(secret)) = item.field("otp") else {
            return Err(format!("“{name}” has no 2FA"));
        };
        let totp = Totp::parse(secret).map_err(|e| e.to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(json!({
            "code": totp.code_at(now),
            "remaining": totp.remaining(now),
            "period": totp.period,
        }))
    })();
    match result {
        Ok(value) => to_c(value.to_string()),
        Err(why) => {
            set_error(error, why);
            ptr::null_mut()
        }
    }
}

/// Whether this is a usable 2FA key or `otpauth://` link, as a save would
/// judge it. False sets `*error`.
///
/// # Safety
/// `value` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_check_otp(value: *const c_char, error: *mut *mut c_char) -> bool {
    let Some(value) = (unsafe { from_c(value) }) else {
        set_error(error, "invalid arguments");
        return false;
    };
    match Totp::parse_new(value) {
        Ok(_) => true,
        Err(e) => {
            set_error(error, e.to_string());
            false
        }
    }
}

/// A new random password of letters and digits, and symbols if asked for (some
/// sites refuse them). Free it with [`stash_string_free`], which wipes it.
#[unsafe(no_mangle)]
pub extern "C" fn stash_generate_password(
    length: usize,
    symbols: bool,
    error: *mut *mut c_char,
) -> *mut c_char {
    let rules = generate::Rules {
        length,
        symbols,
        ..generate::Rules::default()
    };
    match generate::password(rules) {
        Ok(password) => to_c(password.to_string()),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// Delete an item. False sets `*error`.
///
/// # Safety
/// `vault` came from a `stash_open_*` or `stash_create` call and holds no
/// other reference; `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_remove(
    vault: *mut StashVault,
    name: *const c_char,
    error: *mut *mut c_char,
) -> bool {
    let (Some(v), Some(name)) = (unsafe { vault.as_mut() }, unsafe { from_c(name) }) else {
        set_error(error, "invalid arguments");
        return false;
    };
    match v.vault.remove(name) {
        Ok(()) => true,
        Err(e) => {
            set_error(error, e.to_string());
            false
        }
    }
}

/// Open a vault with its password. This unlock can read cards and bank
/// accounts. A vault in an older format is refused rather than upgraded.
///
/// # Safety
/// `path` is a NUL-terminated UTF-8 path; `password` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_open_password(
    path: *const c_char,
    password: *const u8,
    len: usize,
    error: *mut *mut c_char,
) -> *mut StashVault {
    let Some(path) = (unsafe { from_c(path) }) else {
        set_error(error, "invalid path");
        return ptr::null_mut();
    };
    if password.is_null() {
        set_error(error, "no password");
        return ptr::null_mut();
    }
    // SAFETY: the caller guarantees `len` readable bytes.
    let password = unsafe { std::slice::from_raw_parts(password, len) };
    match Vault::open(Path::new(path), password) {
        Ok(vault) if vault.is_current() => boxed(vault),
        Ok(_) => {
            set_error(
                error,
                "this vault is in an older format; export it again from your Mac",
            );
            ptr::null_mut()
        }
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// Open a vault with its two keys (as saved for Face ID by
/// [`stash_copy_keys`]): `keys` is 64 bytes, the main key then the
/// sensitive key.
///
/// # Safety
/// `path` is a NUL-terminated UTF-8 path; `keys` points to 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_open_keys(
    path: *const c_char,
    keys: *const u8,
    error: *mut *mut c_char,
) -> *mut StashVault {
    let Some(path) = (unsafe { from_c(path) }) else {
        set_error(error, "invalid path");
        return ptr::null_mut();
    };
    if keys.is_null() {
        set_error(error, "no keys");
        return ptr::null_mut();
    }
    // SAFETY: the caller guarantees 64 readable bytes.
    let keys = unsafe { std::slice::from_raw_parts(keys, 64) };
    let main: Zeroizing<[u8; 32]> = Zeroizing::new(keys[..32].try_into().expect("32 bytes"));
    let sensitive: Zeroizing<[u8; 32]> = Zeroizing::new(keys[32..].try_into().expect("32 bytes"));
    let opened = Vault::open_with_key(Path::new(path), &main).and_then(|mut vault| {
        vault.unlock_sensitive_with_key(&sensitive)?;
        Ok(vault)
    });
    match opened {
        Ok(vault) => boxed(vault),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// Copy the vault's two keys (64 bytes: main, then sensitive) into `out`,
/// for wrapping with a Face ID key. False if this unlock doesn't hold the
/// sensitive key.
///
/// # Safety
/// `vault` came from a `stash_open_*` call; `out` points to 64 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_copy_keys(vault: *const StashVault, out: *mut u8) -> bool {
    let (Some(v), false) = (unsafe { vault.as_ref() }, out.is_null()) else {
        return false;
    };
    let Some(sensitive) = v.vault.sensitive_key() else {
        return false;
    };
    // SAFETY: 64 writable bytes, per the contract.
    let out = unsafe { std::slice::from_raw_parts_mut(out, 64) };
    out[..32].copy_from_slice(v.vault.key());
    out[32..].copy_from_slice(sensitive);
    true
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "login",
        Kind::Secret => "secret",
        Kind::Note => "note",
        Kind::Card => "card",
        Kind::Bank => "bank",
        Kind::Ssh => "ssh",
    }
}

/// The items, as JSON: `[{"name", "kind", "subtitle"}]`. No values.
///
/// # Safety
/// `vault` came from a `stash_open_*` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_list(
    vault: *const StashVault,
    error: *mut *mut c_char,
) -> *mut c_char {
    let Some(v) = (unsafe { vault.as_ref() }) else {
        set_error(error, "no vault");
        return ptr::null_mut();
    };
    match v.vault.summaries() {
        Ok(summaries) => {
            let items: Vec<Value> = summaries
                .iter()
                .map(|s| {
                    // A login has no summary line: its username stands in.
                    let subtitle = s.subtitle.clone().or_else(|| s.username.clone());
                    json!({ "name": s.name, "kind": kind_name(s.kind), "subtitle": subtitle })
                })
                .collect();
            to_c(Value::Array(items).to_string())
        }
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// For a card face: the brand and last four digits only.
fn card_face(summary: &Summary) -> Option<Value> {
    match summary {
        Summary::Card { brand, last4, .. } => Some(json!({ "brand": brand, "last4": last4 })),
        _ => None,
    }
}

/// For a hidden card or account number: its last four digits, by field
/// label.
fn last4s(summary: &Summary) -> Value {
    summary
        .last4s()
        .into_iter()
        .map(|(label, last4)| (label.to_owned(), json!(last4)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// One item, as JSON, without secret values: `{"name", "kind",
/// "subtitle", "card": {"brand", "last4"}?, "last4": {label: digits}?,
/// "fields": [{"label", "kind",
/// "value"?}], "has_notes"}`. Concealed fields have no `value`; reveal them
/// with [`stash_reveal`].
///
/// # Safety
/// `vault` came from a `stash_open_*` call; `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_item(
    vault: *const StashVault,
    name: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(v), Some(name)) = (unsafe { vault.as_ref() }, unsafe { from_c(name) }) else {
        set_error(error, "invalid arguments");
        return ptr::null_mut();
    };
    let item = match v.vault.item(name) {
        Ok(item) => item,
        Err(e) => {
            set_error(error, e.to_string());
            return ptr::null_mut();
        }
    };
    let fields: Vec<Value> = item
        .fields
        .iter()
        // A card's color is how it's drawn, sent as `card_color`.
        .filter(|f| {
            field::standard(item.kind, &f.label).is_none_or(|s| s.shown != Shown::Appearance)
        })
        .map(|f| {
            let mut field = json!({ "label": f.label, "kind": f.kind });
            if !f.kind.is_sensitive() && f.kind != FieldKind::Otp {
                field["value"] = json!(f.value);
            }
            field
        })
        .collect();
    let summary = item.summary();
    to_c(
        json!({
            "name": name,
            "kind": kind_name(item.kind),
            "subtitle": item.subtitle(),
            "card": summary.as_ref().and_then(card_face),
            "last4": summary.as_ref().map(last4s),
            "card_color": item.labeled(CARD_COLOR).map(|f| f.value.clone()),
            "fields": fields,
            "has_notes": !item.notes.is_empty(),
        })
        .to_string(),
    )
}

/// One value, by field label (or `notes`). Free it with
/// [`stash_string_free`], which wipes it.
///
/// # Safety
/// `vault` came from a `stash_open_*` call; `name` and `field` are
/// NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_reveal(
    vault: *const StashVault,
    name: *const c_char,
    field: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(v), Some(name), Some(field)) =
        (unsafe { vault.as_ref() }, unsafe { from_c(name) }, unsafe {
            from_c(field)
        })
    else {
        set_error(error, "invalid arguments");
        return ptr::null_mut();
    };
    let item = match v.vault.item(name) {
        Ok(item) => item,
        Err(e) => {
            set_error(error, e.to_string());
            return ptr::null_mut();
        }
    };
    let value = if field == "notes" {
        Some(item.notes.clone())
    } else {
        item.labeled(field)
            .filter(|f| f.kind != FieldKind::Otp)
            .map(|f| f.value.clone())
    };
    match value {
        Some(value) => to_c(value),
        None => {
            set_error(error, format!("“{name}” has no {field}"));
            ptr::null_mut()
        }
    }
}

/// Close a vault, wiping its keys.
///
/// # Safety
/// `vault` came from a `stash_open_*` call and isn't used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_close(vault: *mut StashVault) {
    if !vault.is_null() {
        // SAFETY: created by Box::into_raw in `boxed`.
        drop(unsafe { Box::from_raw(vault) });
    }
}

/// Wipe and free a string returned by this library.
///
/// # Safety
/// `s` is null or a string returned by this library, not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    // SAFETY: created by CString::into_raw in `to_c`.
    let s = unsafe { CString::from_raw(s) };
    let mut bytes = s.into_bytes_with_nul();
    bytes.zeroize();
}

#[cfg(test)]
mod tests {
    use stash_core::KdfParams;
    use stash_core::item::CardDetails;

    use super::*;

    fn take(s: *mut c_char) -> String {
        assert!(!s.is_null());
        let out = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_owned();
        unsafe { stash_string_free(s) };
        out
    }

    #[test]
    fn creates_a_vault_and_adds_and_removes_payments() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("phone.stashvault");
        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        let mut error: *mut c_char = ptr::null_mut();

        let short = b"short";
        assert!(
            unsafe { stash_create(c_path.as_ptr(), short.as_ptr(), short.len(), &mut error) }
                .is_null()
        );
        assert!(take(error).contains("at least 8"));
        assert!(!path.exists());

        let pw = b"phone-password";
        let v = unsafe { stash_create(c_path.as_ptr(), pw.as_ptr(), pw.len(), ptr::null_mut()) };
        assert!(!v.is_null());
        assert!(unsafe { stash_check_vault(c_path.as_ptr(), ptr::null_mut()) });

        let name = CString::new("cards/visa-4242").unwrap();
        let card = CString::new(
            r#"{"kind":"card","cardholder":"Samus Aran","number":"4242 4242 4242 4242","expiry":"08/27","cvv":"123","pin":""}"#,
        )
        .unwrap();
        assert!(unsafe { stash_add_item(v, name.as_ptr(), card.as_ptr(), &mut error) });
        let field = CString::new("number").unwrap();
        assert_eq!(
            take(unsafe { stash_reveal(v, name.as_ptr(), field.as_ptr(), ptr::null_mut()) }),
            "4242424242424242"
        );

        // An existing item is never replaced.
        assert!(!unsafe { stash_add_item(v, name.as_ptr(), card.as_ptr(), &mut error) });
        take(error);

        // An edit changes only what it lists, and only items that exist.
        let edit = |name: &CString, edit: Value| -> Result<(), String> {
            let edit = CString::new(edit.to_string()).unwrap();
            let mut error: *mut c_char = ptr::null_mut();
            if unsafe { stash_edit_item(v, name.as_ptr(), edit.as_ptr(), &mut error) } {
                Ok(())
            } else {
                Err(take(error))
            }
        };
        edit(
            &name,
            json!({"changes": [{"op": "set", "label": "number", "kind": "concealed", "value": "5555 5555 5555 4444"}]}),
        )
        .unwrap();
        assert_eq!(
            take(unsafe { stash_reveal(v, name.as_ptr(), field.as_ptr(), ptr::null_mut()) }),
            "5555555555554444"
        );
        let cvv = CString::new("cvv").unwrap();
        assert_eq!(
            take(unsafe { stash_reveal(v, name.as_ptr(), cvv.as_ptr(), ptr::null_mut()) }),
            "123",
            "the CVV wasn't in the edit, so it's kept"
        );
        let missing = CString::new("cards/missing").unwrap();
        assert!(edit(&missing, json!({})).is_err());
        assert!(
            edit(&name, json!({"changes": [{"op": "replace"}]}))
                .unwrap_err()
                .contains("invalid edit")
        );

        // A mistyped card is refused, as on the Mac.
        let typo_name = CString::new("cards/typo").unwrap();
        let typo = CString::new(r#"{"kind":"card","number":"4242424242424241"}"#).unwrap();
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), typo.as_ptr(), &mut error) });
        assert!(take(error).contains("typo"));

        // Nothing else can be added this way.
        let note = CString::new(r#"{"kind":"note","notes":"x"}"#).unwrap();
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), note.as_ptr(), &mut error) });
        take(error);

        // Logins: the password stays out of the item, and is revealed on request.
        let login_name = CString::new("logins/github").unwrap();
        let login = CString::new(
            r#"{"kind":"login","username":"samus@example.com","password":" s3cret ","website":"https://github.com","otp":"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}"#,
        )
        .unwrap();
        assert!(unsafe { stash_add_item(v, login_name.as_ptr(), login.as_ptr(), &mut error) });
        let shown = take(unsafe { stash_item(v, login_name.as_ptr(), ptr::null_mut()) });
        assert!(!shown.contains("s3cret") && !shown.contains("JBSWY3"));
        assert!(take(unsafe { stash_list(v, ptr::null_mut()) }).contains("samus@example.com"));
        let password = CString::new("password").unwrap();
        assert_eq!(
            take(unsafe {
                stash_reveal(v, login_name.as_ptr(), password.as_ptr(), ptr::null_mut())
            }),
            " s3cret "
        );
        let code = take(unsafe { stash_otp(v, login_name.as_ptr(), ptr::null_mut()) });
        let code: Value = serde_json::from_str(&code).unwrap();
        assert_eq!(code["code"].as_str().unwrap().len(), 6);

        // A rename moves the login, 2FA and all, and never replaces another item.
        let renamed = CString::new("logins/gh").unwrap();
        edit(
            &login_name,
            json!({"rename": "logins/gh", "changes": [{"op": "set", "label": "username", "kind": "text", "value": "samus"}]}),
        )
        .unwrap();
        take(unsafe { stash_otp(v, renamed.as_ptr(), ptr::null_mut()) });
        assert!(unsafe { stash_otp(v, login_name.as_ptr(), &mut error) }.is_null());
        take(error);
        assert!(edit(&renamed, json!({"rename": "cards/visa-4242"})).is_err());
        edit(&renamed, json!({"rename": "logins/github", "changes": [{"op": "remove", "label": "one-time password"}]})).unwrap();
        assert!(unsafe { stash_otp(v, login_name.as_ptr(), &mut error) }.is_null());
        take(error);

        // What a QR code holds: checked before it's accepted, then saved like a key.
        let scanned = CString::new(
            "otpauth://totp/GitHub:samus%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=GitHub",
        )
        .unwrap();
        assert!(unsafe { stash_check_otp(scanned.as_ptr(), &mut error) });
        for bad in [
            "https://example.com",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "short",
        ] {
            let bad = CString::new(bad).unwrap();
            assert!(!unsafe { stash_check_otp(bad.as_ptr(), &mut error) });
            take(error);
        }
        let from_qr = json!({"kind": "login", "password": "x", "otp": scanned.to_str().unwrap()});
        let from_qr = CString::new(from_qr.to_string()).unwrap();
        let qr_name = CString::new("logins/from-qr").unwrap();
        assert!(unsafe { stash_add_item(v, qr_name.as_ptr(), from_qr.as_ptr(), &mut error) });
        let code = take(unsafe { stash_otp(v, qr_name.as_ptr(), ptr::null_mut()) });
        assert!(code.contains("\"code\""));
        assert!(unsafe { stash_remove(v, qr_name.as_ptr(), &mut error) });

        // A mistyped 2FA secret is refused.
        let bad_otp = CString::new(r#"{"kind":"login","password":"x","otp":"short"}"#).unwrap();
        let bad_name = CString::new("logins/bad").unwrap();
        assert!(!unsafe { stash_add_item(v, bad_name.as_ptr(), bad_otp.as_ptr(), &mut error) });
        take(error);

        // Card colors: known ones only, kept across edits, not shown as a field.
        let color = |c: &str| json!({"changes": [{"op": "set", "label": "card color", "kind": "text", "value": c}]});
        edit(&name, color("plum")).unwrap();
        edit(&name, json!({"changes": [{"op": "set", "label": "expiry", "kind": "text", "value": "09/29"}]})).unwrap();
        let shown = take(unsafe { stash_item(v, name.as_ptr(), ptr::null_mut()) });
        let shown: Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(shown["card_color"], "plum");
        assert!(
            shown["fields"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["label"] != "card color")
        );
        assert!(edit(&name, color("neon")).is_err());
        edit(
            &name,
            json!({"changes": [{"op": "remove", "label": "card color"}]}),
        )
        .unwrap();
        assert!(
            take(unsafe { stash_item(v, name.as_ptr(), ptr::null_mut()) })
                .contains(r#""card_color":null"#)
        );

        let generated = take(stash_generate_password(24, true, ptr::null_mut()));
        assert_eq!(generated.chars().count(), 24);
        let plain = take(stash_generate_password(16, false, ptr::null_mut()));
        assert_eq!(plain.chars().count(), 16);
        assert!(plain.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(stash_generate_password(1, true, &mut error).is_null());
        take(error);

        let bank_name = CString::new("banks/chase-6789").unwrap();
        let bank = CString::new(
            r#"{"kind":"bank","bank":"Chase","routing":"021000021","account_number":"000123456789","account_type":"checking"}"#,
        )
        .unwrap();
        assert!(unsafe { stash_add_item(v, bank_name.as_ptr(), bank.as_ptr(), &mut error) });
        let list = take(unsafe { stash_list(v, ptr::null_mut()) });
        assert!(list.contains("cards/visa-4242") && list.contains("banks/chase-6789"));

        assert!(unsafe { stash_remove(v, name.as_ptr(), &mut error) });
        assert!(!take(unsafe { stash_list(v, ptr::null_mut()) }).contains("cards/visa-4242"));
        unsafe { stash_close(v) };

        // It's a normal vault: it reopens with its password.
        let v =
            unsafe { stash_open_password(c_path.as_ptr(), pw.as_ptr(), pw.len(), ptr::null_mut()) };
        assert!(!v.is_null());
        assert!(take(unsafe { stash_list(v, ptr::null_mut()) }).contains("banks/chase-6789"));

        // Face ID opens it with the saved keys, and can still add to it.
        let mut keys = [0u8; 64];
        assert!(unsafe { stash_copy_keys(v, keys.as_mut_ptr()) });
        unsafe { stash_close(v) };
        let v = unsafe { stash_open_keys(c_path.as_ptr(), keys.as_ptr(), ptr::null_mut()) };
        assert!(!v.is_null());
        assert!(unsafe { stash_add_item(v, name.as_ptr(), card.as_ptr(), &mut error) });
        unsafe { stash_close(v) };
    }

    #[test]
    fn opens_lists_shows_and_reveals() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("phone.stashvault");
        {
            let mut vault = Vault::create(
                &path,
                b"phone-password",
                KdfParams {
                    m_cost_kib: 8,
                    t_cost: 1,
                    p_cost: 1,
                },
            )
            .unwrap();
            let card = Item::card(&CardDetails {
                cardholder: Some("Samus Aran"),
                number: "4242424242424242",
                expiry: Some("08/27"),
                cvv: Some("123"),
                ..CardDetails::default()
            })
            .unwrap();
            vault.put("cards/visa", &card, false).unwrap();
        }
        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        let mut error: *mut c_char = ptr::null_mut();

        assert!(unsafe { stash_check_vault(c_path.as_ptr(), ptr::null_mut()) });
        let junk = dir.path().join("junk.stashvault");
        std::fs::write(&junk, "not a vault").unwrap();
        let c_junk = CString::new(junk.to_str().unwrap()).unwrap();
        assert!(!unsafe { stash_check_vault(c_junk.as_ptr(), &mut error) });
        assert!(take(error).contains("isn't a stash vault"));

        let wrong =
            unsafe { stash_open_password(c_path.as_ptr(), b"nope".as_ptr(), 4, &mut error) };
        assert!(wrong.is_null());
        assert!(take(error).contains("wrong"));

        let pw = b"phone-password";
        let v =
            unsafe { stash_open_password(c_path.as_ptr(), pw.as_ptr(), pw.len(), ptr::null_mut()) };
        assert!(!v.is_null());

        let list = take(unsafe { stash_list(v, ptr::null_mut()) });
        assert!(list.contains("cards/visa") && list.contains("Visa •••• 4242"));
        assert!(!list.contains("4242424242424242"));

        let name = CString::new("cards/visa").unwrap();
        let item = take(unsafe { stash_item(v, name.as_ptr(), ptr::null_mut()) });
        assert!(item.contains("\"last4\":\"4242\"") && item.contains("Samus Aran"));
        assert!(!item.contains("4242424242424242") && !item.contains("\"123\""));

        let field = CString::new("cvv").unwrap();
        assert_eq!(
            take(unsafe { stash_reveal(v, name.as_ptr(), field.as_ptr(), ptr::null_mut()) }),
            "123"
        );

        // The keys reopen it (the Face ID path) with cards readable.
        let mut keys = [0u8; 64];
        assert!(unsafe { stash_copy_keys(v, keys.as_mut_ptr()) });
        unsafe { stash_close(v) };
        let v = unsafe { stash_open_keys(c_path.as_ptr(), keys.as_ptr(), ptr::null_mut()) };
        assert!(!v.is_null());
        let number = CString::new("number").unwrap();
        assert_eq!(
            take(unsafe { stash_reveal(v, name.as_ptr(), number.as_ptr(), ptr::null_mut()) }),
            "4242424242424242"
        );
        unsafe { stash_close(v) };

        keys[0] ^= 1;
        let bad = unsafe { stash_open_keys(c_path.as_ptr(), keys.as_ptr(), &mut error) };
        assert!(bad.is_null());
        take(error);
    }
}
