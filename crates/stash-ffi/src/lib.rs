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

use serde_json::json;
use stash_core::otp::Totp;
use stash_core::{Change, Edit, FieldKind, KdfParams, NewItem, Vault, VaultKeys, generate};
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
    match Vault::create(Path::new(path), password, KdfParams::default()) {
        Ok(vault) => boxed(vault),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// Add an item under `name`, never replacing one. `json` is the new item
/// as the Mac app sends it (`{"kind", "fields": [{"label", "kind",
/// "value"}], "notes"}`), checked by the core as new input. False sets
/// `*error`.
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
    let result = serde_json::from_str::<NewItem>(json)
        .map_err(|e| format!("invalid item: {e}"))
        .and_then(|new| {
            v.vault
                .add_item(name, &new.into_item(), false)
                .map_err(|e| e.to_string())
        });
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
        .and_then(|mut edit| {
            // The phone has no screen that shows a password history, or
            // clears it, so it doesn't keep one.
            edit.changes.push(Change::ClearPasswordHistory);
            v.vault.edit(name, &edit).map_err(|e| e.to_string())
        });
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
    let result = (|| -> Result<serde_json::Value, String> {
        let item = v.vault.item(name).map_err(|e| e.to_string())?;
        let totp = item
            .totp()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| stash_core::Error::NoTwoFactor(name.to_owned()).to_string())?;
        Ok(json!(totp.at(stash_core::unix_now())))
    })();
    match result {
        Ok(value) => to_c(value.to_string()),
        Err(why) => {
            set_error(error, why);
            ptr::null_mut()
        }
    }
}

/// A free name for a new item, by the core's one rule. `request` is a
/// `stash_core::name::NameRequest` as JSON: `{"kind", "folder"?, "text"?,
/// "website"?, "editing"?}`.
///
/// # Safety
/// `vault` came from a `stash_open_*` call; `request` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_suggest_name(
    vault: *const StashVault,
    request: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(v), Some(request)) = (unsafe { vault.as_ref() }, unsafe { from_c(request) }) else {
        set_error(error, "invalid arguments");
        return ptr::null_mut();
    };
    let result = serde_json::from_str::<stash_core::name::NameRequest>(request)
        .map_err(|e| format!("invalid name request: {e}"))
        .and_then(|request| v.vault.suggest_name(&request).map_err(|e| e.to_string()));
    match result {
        Ok(name) => to_c(name),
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

/// A card's number, expiry, and cardholder from the text the card scanner
/// read in one picture. `lines` is a JSON array of strings, in reading order.
/// Returns `{"number"?, "expiry"?, "cardholder"?}` as JSON, leaving out what
/// wasn't found; free it with [`stash_string_free`], which wipes it. Needs
/// no vault, and remembers nothing between calls.
///
/// # Safety
/// `lines` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stash_scan_card(
    lines: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let Some(lines) = (unsafe { from_c(lines) }) else {
        set_error(error, "invalid arguments");
        return ptr::null_mut();
    };
    let lines: Zeroizing<Vec<String>> = match serde_json::from_str(lines) {
        Ok(lines) => Zeroizing::new(lines),
        // Not the parser's message, which can quote a value from the text.
        Err(_) => {
            set_error(
                error,
                "invalid scanned text: expected a JSON list of strings",
            );
            return ptr::null_mut();
        }
    };
    let card = stash_core::card_scan::card_from_text(&lines);
    match serde_json::to_string(&card) {
        Ok(json) => to_c(json),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// The shortest master password a new vault accepts, in characters.
#[unsafe(no_mangle)]
pub extern "C" fn stash_min_password_length() -> usize {
    stash_core::MIN_PASSWORD_LEN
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
    let keys = VaultKeys::from_bytes(keys).expect("64 bytes is both keys");
    match Vault::open_with_keys(Path::new(path), &keys) {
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
    let keys = v.vault.keys();
    if keys.sensitive.is_none() {
        return false;
    }
    // SAFETY: 64 writable bytes, per the contract.
    let out = unsafe { std::slice::from_raw_parts_mut(out, 64) };
    out.copy_from_slice(&keys.to_bytes());
    true
}

/// The items, as JSON: an array of `stash_core::Listing` rows. No values.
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
        Ok(rows) => to_c(json!(rows).to_string()),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
}

/// One item, as JSON, without secret values: a
/// `stash_core::view::ItemView`. Hidden fields have no `value`; reveal them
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
    match v.vault.item_view(name) {
        Ok(view) => to_c(json!(view).to_string()),
        Err(e) => {
            set_error(error, e.to_string());
            ptr::null_mut()
        }
    }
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
    use serde_json::Value;
    use stash_core::Item;
    use stash_core::KdfParams;
    use stash_core::item::CardDetails;

    use super::*;

    fn take(s: *mut c_char) -> String {
        assert!(!s.is_null());
        let out = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_owned();
        unsafe { stash_string_free(s) };
        out
    }

    /// A new item as the apps send it.
    fn new_item(kind: &str, fields: &[(&str, &str, &str)]) -> CString {
        let fields: Vec<Value> = fields
            .iter()
            .map(|(label, kind, value)| json!({"label": label, "kind": kind, "value": value}))
            .collect();
        CString::new(json!({"kind": kind, "fields": fields}).to_string()).unwrap()
    }

    #[test]
    fn reads_a_card_from_scanned_text() {
        let lines =
            CString::new(r#"["VISA","4242 4242 4242 4242","VALID THRU 08/29","SAMUS ARAN"]"#)
                .unwrap();
        let card: Value = serde_json::from_str(&take(unsafe {
            stash_scan_card(lines.as_ptr(), ptr::null_mut())
        }))
        .unwrap();
        assert_eq!(
            card,
            json!({ "number": "4242424242424242", "expiry": "08/29", "cardholder": "SAMUS ARAN" })
        );

        let nothing = CString::new(r#"["no card here"]"#).unwrap();
        assert_eq!(
            take(unsafe { stash_scan_card(nothing.as_ptr(), ptr::null_mut()) }),
            "{}"
        );

        let mut error: *mut c_char = ptr::null_mut();
        let bad = CString::new(r#"{"lines": []}"#).unwrap();
        assert!(unsafe { stash_scan_card(bad.as_ptr(), &mut error) }.is_null());
        assert!(take(error).contains("invalid scanned text"));

        // An error never quotes the text, which may hold a card number.
        let number = CString::new("[4242424242424242]").unwrap();
        assert!(unsafe { stash_scan_card(number.as_ptr(), &mut error) }.is_null());
        assert!(!take(error).contains("4242"));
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
        let card = new_item(
            "card",
            &[
                ("cardholder", "text", "Samus Aran"),
                ("number", "concealed", "4242 4242 4242 4242"),
                ("expiry", "text", "08/27"),
                ("cvv", "concealed", "123"),
                ("pin", "concealed", ""),
            ],
        );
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
        let typo = new_item("card", &[("number", "concealed", "4242424242424241")]);
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), typo.as_ptr(), &mut error) });
        assert!(take(error).contains("typo"));

        // The same rules as an edit: one field per label, however it's
        // written, and only the card colors there are.
        let twice = new_item(
            "login",
            &[
                ("password", "concealed", "a"),
                ("Password", "concealed", "b"),
            ],
        );
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), twice.as_ptr(), &mut error) });
        assert_eq!(take(error), "there's already a field called `Password`");
        let neon = new_item(
            "card",
            &[
                ("number", "concealed", "4242424242424242"),
                ("card color", "text", "neon"),
            ],
        );
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), neon.as_ptr(), &mut error) });
        assert_eq!(take(error), "unknown card color");
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), ptr::null(), &mut error) });
        take(error);
        let garbled = CString::new(r#"{"number":"4242"}"#).unwrap();
        assert!(!unsafe { stash_add_item(v, typo_name.as_ptr(), garbled.as_ptr(), &mut error) });
        assert!(take(error).starts_with("invalid item"));

        // Logins: the password stays out of the item, and is revealed on request.
        let login_name = CString::new("logins/github").unwrap();
        let login = new_item(
            "login",
            &[
                ("username", "text", "samus@example.com"),
                ("password", "concealed", " s3cret "),
                ("website", "url", "https://github.com"),
                (
                    "one-time password",
                    "otp",
                    "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                ),
            ],
        );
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

        // The phone keeps no password history: nothing there shows it.
        edit(
            &renamed,
            json!({"changes": [{"op": "set_main", "value": "another"}]}),
        )
        .unwrap();
        let shown = take(unsafe { stash_item(v, renamed.as_ptr(), ptr::null_mut()) });
        let shown: Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(shown["password_history"], json!([]));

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
        let from_qr = new_item(
            "login",
            &[
                ("password", "concealed", "x"),
                ("one-time password", "otp", scanned.to_str().unwrap()),
            ],
        );
        let qr_name = CString::new("logins/from-qr").unwrap();
        assert!(unsafe { stash_add_item(v, qr_name.as_ptr(), from_qr.as_ptr(), &mut error) });
        let code = take(unsafe { stash_otp(v, qr_name.as_ptr(), ptr::null_mut()) });
        assert!(code.contains("\"code\""));
        assert!(unsafe { stash_remove(v, qr_name.as_ptr(), &mut error) });

        // A mistyped 2FA secret is refused.
        let bad_otp = new_item(
            "login",
            &[
                ("password", "concealed", "x"),
                ("one-time password", "otp", "short"),
            ],
        );
        let bad_name = CString::new("logins/bad").unwrap();
        assert!(!unsafe { stash_add_item(v, bad_name.as_ptr(), bad_otp.as_ptr(), &mut error) });
        take(error);

        // Card colors: known ones only, kept across edits, sent as a field.
        let color = |c: &str| json!({"changes": [{"op": "set", "label": "card color", "kind": "text", "value": c}]});
        let shown_color = || {
            let shown = take(unsafe { stash_item(v, name.as_ptr(), ptr::null_mut()) });
            let shown: Value = serde_json::from_str(&shown).unwrap();
            shown["fields"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["label"] == "card color")
                .map(|f| f["value"].clone())
        };
        edit(&name, color("plum")).unwrap();
        edit(&name, json!({"changes": [{"op": "set", "label": "expiry", "kind": "text", "value": "09/29"}]})).unwrap();
        assert_eq!(shown_color(), Some(json!("plum")));
        assert!(edit(&name, color("neon")).is_err());
        edit(
            &name,
            json!({"changes": [{"op": "remove", "label": "card color"}]}),
        )
        .unwrap();
        assert_eq!(shown_color(), None);

        // Names come from the core: the card's is taken, so it's numbered.
        let suggest = |request: Value| {
            let request = CString::new(request.to_string()).unwrap();
            take(unsafe { stash_suggest_name(v, request.as_ptr(), ptr::null_mut()) })
        };
        assert_eq!(
            suggest(json!({"kind": "card", "text": "Visa 4242"})),
            "cards/visa-4242-2"
        );
        assert_eq!(
            suggest(json!({"kind": "login", "website": "accounts.github.com"})),
            "github.com"
        );
        let bad = CString::new("{}").unwrap();
        let mut error: *mut c_char = ptr::null_mut();
        assert!(unsafe { stash_suggest_name(v, bad.as_ptr(), &mut error) }.is_null());
        assert!(take(error).starts_with("invalid name request"));

        // A card has no 2FA, and says so the way the Mac app does.
        let mut error: *mut c_char = ptr::null_mut();
        assert!(unsafe { stash_otp(v, name.as_ptr(), &mut error) }.is_null());
        assert!(take(error).ends_with("has no 2FA"));

        assert_eq!(stash_min_password_length(), stash_core::MIN_PASSWORD_LEN);
        let generated = take(stash_generate_password(24, true, ptr::null_mut()));
        assert_eq!(generated.chars().count(), 24);
        let plain = take(stash_generate_password(16, false, ptr::null_mut()));
        assert_eq!(plain.chars().count(), 16);
        assert!(plain.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(stash_generate_password(1, true, &mut error).is_null());
        take(error);

        let bank_name = CString::new("banks/chase-6789").unwrap();
        let bank = new_item(
            "bank",
            &[
                ("bank", "text", "Chase"),
                ("routing number", "text", "021000021"),
                ("account number", "concealed", "000123456789"),
                ("account type", "text", "checking"),
            ],
        );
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
