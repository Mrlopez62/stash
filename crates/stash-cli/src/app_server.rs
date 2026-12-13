//! `stash app-server`: the backend of the stash Mac app.
//!
//! The app launches this as a child process and speaks JSON-RPC 2.0 to it
//! over stdin/stdout, one message per line. All vault logic stays here in
//! Rust; the app is only UI.
//!
//! Security model:
//! - **Only the app can talk to it.** There's no socket: the pipes belong
//!   to the parent that started it.
//! - **The key stays here.** It's held in this process's memory, never sent
//!   to the app or to the session agent, and dropped on `lock` or after the
//!   idle timeout.
//! - **Values only on demand.** `list` and `item` never include passwords,
//!   2FA secrets, or notes. The app asks for one value at a time (`reveal`,
//!   `otp`) when you click to show or copy it.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use stash_core::generate::{self, Rules};
use stash_core::import;
use stash_core::item::FieldValue;
use stash_core::otp::Totp;
use stash_core::{Error, Field, FieldKind, Item, KdfParams, Kind, Vault};
use zeroize::Zeroizing;

use crate::{text, touchid};

/// JSON-RPC error codes, so the app can react (e.g. show the lock screen).
mod code {
    pub const INVALID_PARAMS: i64 = -32602;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const PARSE: i64 = -32700;
    pub const FAILED: i64 = -32000;
    pub const LOCKED: i64 = -32001;
    pub const NOT_FOUND: i64 = -32002;
    pub const WRONG_PASSWORD: i64 = -32003;
    pub const CANCELLED: i64 = -32004;
    pub const NEEDS_UPGRADE: i64 = -32005;
    pub const ALREADY_EXISTS: i64 = -32006;
    pub const NEEDS_PASSPHRASE: i64 = -32007;
    /// Cards, bank accounts, and SSH keys need Touch ID, or the master
    /// password (`password` param) where Touch ID isn't set up.
    pub const NEEDS_PASSWORD: i64 = -32008;
}

struct Failure {
    code: i64,
    message: String,
}

impl Failure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::NotFound(_) | Error::NoSuchField(..) => code::NOT_FOUND,
            Error::WrongPassword => code::WRONG_PASSWORD,
            Error::NeedsUpgrade | Error::UpgradeBlocked => code::NEEDS_UPGRADE,
            Error::AlreadyExists(_) => code::ALREADY_EXISTS,
            Error::SshPassphrase => code::NEEDS_PASSPHRASE,
            _ => code::FAILED,
        };
        Failure::new(code, e.to_string())
    }
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Failure::new(code::FAILED, format!("{e:#}"))
    }
}

type Reply = std::result::Result<Value, Failure>;

/// The stash app this backend belongs to: the app bundle it ships inside
/// (`stash.app/Contents/Helpers/stash`, started by
/// `stash.app/Contents/MacOS/Stash`).
///
/// Anything else that starts `stash app-server` is refused: after one
/// unlock it can read the whole vault, so it must not be usable by any
/// program that can run a command. Debug builds allow any parent, so the
/// app can be developed against `cargo build`.
fn started_by_our_app() -> bool {
    let parent = std::os::unix::process::parent_id() as i32;
    let Some(parent_exe) = crate::procinfo::exe_path(parent) else {
        return false;
    };
    let Some(me) = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
    else {
        return false;
    };
    // .../stash.app/Contents/Helpers/stash → .../stash.app/Contents/MacOS/Stash
    let Some(contents) = me.parent().and_then(Path::parent) else {
        return false;
    };
    me.parent().is_some_and(|d| d.ends_with("Contents/Helpers"))
        && parent_exe == contents.join("MacOS/Stash")
}

pub fn serve(vault_path: PathBuf, idle_timeout: Duration) -> Result<()> {
    if !cfg!(debug_assertions) && !started_by_our_app() {
        anyhow::bail!(
            "stash app-server only serves the stash app it ships with (it was started by {})",
            crate::procinfo::requester_chain(2)
        );
    }
    let mut server = Server {
        vault_path,
        idle_timeout,
        unlocked: None,
    };
    let stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    for line in stdin.lines() {
        let line = Zeroizing::new(line?);
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = server.handle_line(&line) {
            let mut bytes = Zeroizing::new(serde_json::to_vec(&response)?);
            bytes.push(b'\n');
            stdout.write_all(&bytes)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

struct Unlocked {
    vault: Vault,
    last_used: Instant,
}

struct Server {
    vault_path: PathBuf,
    idle_timeout: Duration,
    unlocked: Option<Unlocked>,
}

impl Server {
    fn handle_line(&mut self, line: &str) -> Option<Value> {
        let message: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(error(
                    Value::Null,
                    code::PARSE,
                    &format!("parse error: {e}"),
                ));
            }
        };
        let id = message.get("id").cloned()?;
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let params = message.get("params").cloned().unwrap_or(json!({}));
        let reply = match method {
            "status" => Ok(self.status()),
            "create_vault" => self.create_vault(&params),
            "unlock" => self.unlock(&params),
            "lock" => {
                self.unlocked = None;
                Ok(json!({}))
            }
            "list" => self.list(),
            "item" => self.item(&params),
            "reveal" => self.reveal(&params),
            "otp" => self.otp(&params),
            "otp_uri" => self.otp_uri(&params),
            "save" => self.save(&params),
            "delete" => self.delete(&params),
            "ssh_generate" => self.ssh_generate(&params),
            "ssh_import" => self.ssh_import(&params),
            "import_preview" => import_preview(&params),
            "import" => self.import(&params),
            "generate" => generate_password(&params),
            "enable_touch_id" => self.enable_touch_id(&params),
            _ => Err(Failure::new(
                code::METHOD_NOT_FOUND,
                format!("unknown method `{method}`"),
            )),
        };
        Some(match reply {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(f) => error(id, f.code, &f.message),
        })
    }

    fn is_unlocked(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|u| u.last_used.elapsed() < self.idle_timeout)
    }

    /// The unlocked vault, refreshing the idle timer, or `LOCKED`.
    fn vault(&mut self) -> std::result::Result<&mut Vault, Failure> {
        if !self.is_unlocked() {
            self.unlocked = None;
            return Err(Failure::new(code::LOCKED, "stash is locked"));
        }
        let unlocked = self.unlocked.as_mut().expect("checked above");
        unlocked.last_used = Instant::now();
        Ok(&mut unlocked.vault)
    }

    fn status(&mut self) -> Value {
        if !self.is_unlocked() {
            self.unlocked = None;
        }
        let helper = touchid::helper();
        let touch_id_available = helper
            .as_deref()
            .is_some_and(|h| touchid::availability(h).is_ok());
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "vault_path": self.vault_path.display().to_string(),
            "vault_exists": self.vault_path.exists(),
            "locked": self.unlocked.is_none(),
            "touch_id_available": touch_id_available,
            "touch_id_enabled": touchid::is_enrolled(&self.vault_path),
            "needs_upgrade": self.unlocked.as_ref().is_some_and(|u| !u.vault.is_current()),
            "idle_timeout_seconds": self.idle_timeout.as_secs(),
        })
    }

    fn create_vault(&mut self, params: &Value) -> Reply {
        let password = password_param(params)?;
        if password.chars().count() < crate::MIN_PASSWORD_LEN {
            return Err(Failure::params(format!(
                "the master password must be at least {} characters",
                crate::MIN_PASSWORD_LEN
            )));
        }
        let mut vault = Vault::create(&self.vault_path, password.as_bytes(), KdfParams::default())?;
        // Like every unlock here: only the main key stays.
        vault.lock_sensitive();
        self.unlocked = Some(Unlocked {
            vault,
            last_used: Instant::now(),
        });
        Ok(json!({}))
    }

    fn unlock(&mut self, params: &Value) -> Reply {
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("password");
        let vault = match method {
            "password" => {
                let password = password_param(params)?;
                let mut vault = Vault::open(&self.vault_path, password.as_bytes())?;
                crate::after_password_unlock(&self.vault_path, &vault);
                // The app keeps only the main key; each use of a card, bank
                // account, or SSH key asks again.
                vault.lock_sensitive();
                vault
            }
            "touch_id" => {
                let helper = touchid::helper()
                    .ok_or_else(|| Failure::new(code::FAILED, "the Touch ID helper is missing"))?;
                if !touchid::is_enrolled(&self.vault_path) {
                    return Err(Failure::new(
                        code::FAILED,
                        "Touch ID unlock isn't turned on",
                    ));
                }
                let keys = touchid::unlock(&helper, &self.vault_path, &unlock_reason())
                    .map_err(touch_id_failure)?;
                Vault::open_with_key(&self.vault_path, &keys.main)?
            }
            other => return Err(Failure::params(format!("unknown unlock method `{other}`"))),
        };
        self.unlocked = Some(Unlocked {
            vault,
            last_used: Instant::now(),
        });
        Ok(json!({}))
    }

    fn enable_touch_id(&mut self, params: &Value) -> Reply {
        // Like `stash touchid enable`: a new way in needs the master password.
        let password = password_param(params)?;
        let helper = touchid::helper()
            .ok_or_else(|| Failure::new(code::FAILED, "the Touch ID helper is missing"))?;
        let vault = Vault::open(&self.vault_path, password.as_bytes())?;
        crate::after_password_unlock(&self.vault_path, &vault);
        touchid::enroll(
            &helper,
            &self.vault_path,
            vault.key(),
            vault.sensitive_key(),
        )?;
        Ok(json!({}))
    }

    /// Unlock the sensitive key for one request: with `password` if the
    /// request has one, or else a fresh Touch ID naming `reason`.
    fn unlock_sensitive_for(
        &mut self,
        params: &Value,
        reason: &str,
    ) -> std::result::Result<(), Failure> {
        let path = self.vault_path.clone();
        let vault = self.vault()?;
        if vault.has_sensitive() || !vault.is_current() {
            return Ok(());
        }
        if let Some(password) = params.get("password").and_then(Value::as_str) {
            let password = Zeroizing::new(password.to_owned());
            vault.unlock_sensitive(password.as_bytes())?;
            return Ok(());
        }
        let needs_password = |why: &str| Failure::new(code::NEEDS_PASSWORD, why);
        let helper = touchid::helper()
            .filter(|_| touchid::is_enrolled(&path))
            .ok_or_else(|| {
                needs_password(
                    "Cards, bank accounts, and SSH keys need Touch ID or your master password.",
                )
            })?;
        let keys = touchid::unlock(&helper, &path, reason).map_err(touch_id_failure)?;
        let sensitive = keys.sensitive.ok_or_else(|| {
            needs_password("Touch ID needs updating for this vault: turn it off and on again, or use your master password.")
        })?;
        self.vault()?.unlock_sensitive_with_key(&sensitive)?;
        Ok(())
    }

    /// Run `op` with the sensitive key, then forget it again.
    fn with_sensitive(
        &mut self,
        params: &Value,
        reason: &str,
        op: impl FnOnce(&mut Self) -> Reply,
    ) -> Reply {
        self.unlock_sensitive_for(params, reason)?;
        let result = op(self);
        if let Some(unlocked) = self.unlocked.as_mut() {
            unlocked.vault.lock_sensitive();
        }
        result
    }

    /// Is `name` a card, bank account, or SSH key (sealed separately)?
    fn is_sensitive(&mut self, name: &str) -> std::result::Result<bool, Failure> {
        Ok(match self.vault()?.item_redacted(name) {
            Ok(item) => item.is_redacted(),
            Err(_) => false,
        })
    }

    fn list(&mut self) -> Reply {
        let summaries = self.vault()?.summaries()?;
        let items: Vec<Value> = summaries
            .into_iter()
            .map(|s| {
                json!({
                    "name": s.name,
                    "kind": s.kind,
                    "username": s.username,
                    "url": s.url,
                    "has_otp": s.has_otp,
                    "updated": s.updated,
                    "subtitle": s.subtitle,
                })
            })
            .collect();
        Ok(json!({ "items": items }))
    }

    /// An item's shape, with every sensitive value left out.
    fn item(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let vault = self.vault()?;
        let (item, binary) = match vault.item_redacted(&name) {
            Ok(item) => (item, false),
            // Binary secrets can't be shown, but they can still be listed.
            Err(Error::NotText(_)) => (Item::secret(""), true),
            Err(e) => return Err(e.into()),
        };
        let fields: Vec<Value> = item
            .fields
            .iter()
            .map(|f| {
                let mut field = json!({ "label": f.label, "kind": f.kind });
                if !f.kind.is_sensitive() {
                    field["value"] = json!(f.value);
                }
                field
            })
            .collect();
        // For drawing a card face: the brand and last four digits only.
        let card = (item.kind == Kind::Card)
            .then(|| card_face(&item))
            .flatten();
        Ok(json!({
            "name": name,
            "kind": item.kind,
            "subtitle": item.subtitle(),
            "card": card,
            "fields": fields,
            "has_notes": !item.notes.is_empty(),
            "binary": binary,
            "created": item.created,
            "updated": item.updated,
        }))
    }

    /// One value, on demand: a field by label, or `notes`. A card's, bank
    /// account's, or SSH key's values each take a fresh Touch ID.
    fn reveal(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let field = string_param(params, "field")?;
        if self.is_sensitive(&name)? {
            let shown = crate::text::clean(&field, 40);
            let reason = format!("show the {shown} of “{name}” in the stash app");
            return self.with_sensitive(params, &reason, |me| me.reveal_now(&name, &field));
        }
        self.reveal_now(&name, &field)
    }

    fn reveal_now(&mut self, name: &str, field: &str) -> Reply {
        let (name, field) = (name.to_owned(), field.to_owned());
        let item = self.vault()?.item(&name)?;
        let value = if field == "notes" {
            Zeroizing::new(item.notes.clone())
        } else {
            let found = item
                .labeled(&field)
                .ok_or_else(|| Error::NoSuchField(name.clone(), field.clone()))?;
            if found.kind == FieldKind::Otp {
                return Err(Failure::params("use `otp` for 2FA codes"));
            }
            Zeroizing::new(found.value.clone())
        };
        Ok(json!({ "value": value.as_str() }))
    }

    fn otp(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let item = self.vault()?.item(&name)?;
        let secret = match item.kind {
            Kind::Secret => item.primary().unwrap_or("").to_owned(),
            _ => match item.field("otp") {
                Some(FieldValue::Otp(s)) => s.to_owned(),
                _ => return Err(Error::NoSuchField(name, "otp".into()).into()),
            },
        };
        let secret = Zeroizing::new(secret);
        let totp = Totp::parse(&secret)?;
        let now = crate::unix_now();
        Ok(json!({
            "code": totp.code_at(now),
            "remaining": totp.remaining(now),
            "period": totp.period,
        }))
    }

    /// An `otpauth://` link for adding this item's 2FA to an authenticator
    /// app (the app shows it as a QR code, never as text). It contains the
    /// 2FA secret, so the app asks for it only when you click to show it.
    fn otp_uri(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let item = self.vault()?.item(&name)?;
        let secret = Zeroizing::new(match item.kind {
            Kind::Secret => item.primary().unwrap_or("").to_owned(),
            _ => match item.field("otp") {
                Some(FieldValue::Otp(s)) => s.to_owned(),
                _ => return Err(Error::NoSuchField(name, "otp".into()).into()),
            },
        });
        let totp = Totp::parse(&secret)?;
        let title = name.rsplit('/').next().unwrap_or(&name).to_owned();
        let issuer = totp.issuer.clone().unwrap_or(title);
        let account = item
            .username()
            .map(str::to_owned)
            .unwrap_or_else(|| name.clone());
        let uri = totp.to_uri(&issuer, &account);
        Ok(json!({ "uri": uri.as_str(), "issuer": issuer, "account": account }))
    }

    /// Create or update an item. Fields sent without a `value` keep their
    /// stored value, so the app can edit an item without ever loading its
    /// secrets. `notes: null` keeps the stored notes.
    fn save(&mut self, params: &Value) -> Reply {
        let request: SaveRequest = serde_json::from_value(params.clone())
            .map_err(|e| Failure::params(format!("invalid item: {e}")))?;
        let touches_sensitive = request.kind.is_sensitive()
            || match &request.original_name {
                Some(original) => self.is_sensitive(original)?,
                None => false,
            };
        if touches_sensitive {
            let reason = format!("save changes to “{}” in the stash app", request.name);
            return self.with_sensitive(params, &reason, |me| me.save_now(request));
        }
        self.save_now(request)
    }

    fn save_now(&mut self, request: SaveRequest) -> Reply {
        let vault = self.vault()?;
        let existing = match &request.original_name {
            Some(original) => Some(vault.item(original)?),
            None => None,
        };
        // A card, bank account, or SSH key keeps its kind: turning one into
        // another kind would let kept values land outside the sensitive seal.
        if let Some(old) = &existing
            && old.kind.is_sensitive()
            && old.kind != request.kind
        {
            return Err(Failure::params(format!(
                "a {} can't be changed into a {}",
                old.kind, request.kind
            )));
        }
        let renamed = request
            .original_name
            .as_deref()
            .is_some_and(|o| o != request.name);
        if (existing.is_none() || renamed) && vault.contains(&request.name)? {
            return Err(Error::AlreadyExists(request.name.clone()).into());
        }

        let mut fields = Vec::with_capacity(request.fields.len());
        for f in &request.fields {
            // A kept value keeps its stored kind too: a client can't turn a
            // concealed value (a private key, say) into a visible one.
            let mut kind = f.kind;
            let value = match &f.value {
                Some(v) => {
                    if f.kind == FieldKind::Otp {
                        Totp::parse_new(v)
                            .map_err(|e| Failure::params(format!("{}: {e}", f.label)))?;
                    }
                    Zeroizing::new(v.clone())
                }
                None => {
                    let kept = existing
                        .as_ref()
                        .and_then(|item| item.fields.iter().find(|old| old.label == f.label));
                    match kept {
                        Some(old) => {
                            kind = old.kind;
                            Zeroizing::new(old.value.clone())
                        }
                        None => {
                            return Err(Failure::params(format!(
                                "`{}` has no stored value to keep",
                                f.label
                            )));
                        }
                    }
                }
            };
            fields.push(Field::new(&f.label, kind, value.as_str()));
        }
        if request.kind == Kind::Secret && fields.first().is_none_or(|f| f.value.is_empty()) {
            return Err(Failure::params("a secret needs a value"));
        }
        let notes = match (&request.notes, &existing) {
            (Some(n), _) => n.clone(),
            (None, Some(item)) => item.notes.clone(),
            (None, None) => String::new(),
        };
        let mut item = Item {
            kind: request.kind,
            fields,
            notes,
            created: existing.as_ref().map_or(0, |i| i.created),
            updated: 0,
            summary: None,
        };
        vault.put(&request.name, &item, true)?;
        if renamed {
            vault.remove(request.original_name.as_deref().expect("renamed"))?;
        }
        item.notes.clear();
        Ok(json!({}))
    }

    /// A new Ed25519 key. Returns only the public half.
    fn ssh_generate(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let comment = params
            .get("comment")
            .and_then(Value::as_str)
            .unwrap_or(&name)
            .to_owned();
        let pair = stash_core::ssh::KeyPair::generate(&comment)?;
        self.save_ssh_key(params, &name, &pair)
    }

    /// An OpenSSH private key file's contents, with its passphrase if it
    /// has one (`NEEDS_PASSPHRASE` asks for it).
    fn ssh_import(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let text = Zeroizing::new(string_param(params, "key")?);
        let passphrase = params
            .get("passphrase")
            .and_then(Value::as_str)
            .map(|p| Zeroizing::new(p.to_owned()));
        let pair = stash_core::ssh::KeyPair::from_openssh(
            &text,
            passphrase.as_ref().map(|p| p.as_bytes()),
        )?;
        self.save_ssh_key(params, &name, &pair)
    }

    fn save_ssh_key(
        &mut self,
        params: &Value,
        name: &str,
        pair: &stash_core::ssh::KeyPair,
    ) -> Reply {
        let reason = format!("add the SSH key “{name}” in the stash app");
        self.with_sensitive(params, &reason, |me| me.save_ssh_key_now(name, pair))
    }

    fn save_ssh_key_now(&mut self, name: &str, pair: &stash_core::ssh::KeyPair) -> Reply {
        let vault = self.vault()?;
        if vault.contains(name)? {
            return Err(Error::AlreadyExists(name.to_owned()).into());
        }
        vault.put(name, &Item::ssh_key(pair), false)?;
        Ok(json!({ "public_key": pair.public_line(), "fingerprint": pair.fingerprint() }))
    }

    fn delete(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        self.vault()?.remove(&name)?;
        Ok(json!({}))
    }

    /// Import the chosen entries (`indices`, from `import_preview`) of an
    /// export file. Never overwrites; cards and bank accounts need the
    /// sensitive key.
    fn import(&mut self, params: &Value) -> Reply {
        let found = read_export(params)?;
        let indices: Vec<usize> = params
            .get("indices")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::params("missing `indices`"))?
            .iter()
            .filter_map(Value::as_u64)
            .map(|i| i as usize)
            .collect();
        // The file is read again: make sure it still holds what was
        // reviewed (the app sends the names it showed for those indices).
        let names: Vec<&str> = params
            .get("names")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::params("missing `names`"))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let chosen: Vec<&import::Entry> = indices
            .iter()
            .filter_map(|&i| found.entries.get(i))
            .collect();
        if chosen.len() != indices.len()
            || names.len() != chosen.len()
            || chosen.iter().zip(&names).any(|(e, n)| e.name != *n)
        {
            return Err(Failure::params(
                "the file changed since you reviewed it; open it again to review it",
            ));
        }
        let add = |me: &mut Self| -> Reply {
            let outcome = crate::import_cmd::add_all(me.vault()?, chosen.iter().copied())?;
            Ok(json!({
                "added": outcome.added.iter().map(|e| e.item.kind).collect::<Vec<_>>(),
                "same": outcome.same,
                "renamed": outcome.renamed.iter().map(|(from, to)| json!({ "from": from, "to": to })).collect::<Vec<_>>(),
                "failed": outcome.failed.iter().map(|(title, why)| json!({ "title": title, "why": why })).collect::<Vec<_>>(),
            }))
        };
        if chosen.iter().any(|e| e.item.kind.is_sensitive()) {
            let reason = format!(
                "import {} in the stash app",
                import::summarize(chosen.iter().map(|e| &e.item))
            );
            return self.with_sensitive(params, &reason, add);
        }
        add(self)
    }
}

/// Exports bigger than this aren't password exports.
const MAX_EXPORT_SIZE: u64 = 64 * 1024 * 1024;

fn read_export(params: &Value) -> std::result::Result<import::Import, Failure> {
    let path = PathBuf::from(string_param(params, "path")?);
    let size = std::fs::metadata(&path)
        .map_err(|e| Failure::params(format!("could not read {}: {e}", path.display())))?
        .len();
    if size > MAX_EXPORT_SIZE {
        return Err(Failure::params(format!(
            "{} is too big to be a password export",
            path.display()
        )));
    }
    let bytes = Zeroizing::new(
        std::fs::read(&path)
            .map_err(|e| Failure::params(format!("could not read {}: {e}", path.display())))?,
    );
    Ok(import::read(&bytes)?)
}

/// What an export file holds, for the app to show before importing:
/// names, kinds, usernames, and websites, never passwords.
fn import_preview(params: &Value) -> Reply {
    let found = read_export(params)?;
    let entries: Vec<Value> = found
        .entries
        .iter()
        .enumerate()
        .map(|(index, e)| {
            json!({
                "index": index,
                "title": text::clean(&e.title, 120),
                "name": e.name,
                "kind": e.item.kind,
                "username": e.item.username(),
                "website": e.item.url(),
                "subtitle": e.item.subtitle(),
                "warnings": e.warnings,
            })
        })
        .collect();
    let skipped: Vec<Value> = found
        .skipped
        .iter()
        .map(|s| json!({ "title": text::clean(&s.title, 120), "why": s.why }))
        .collect();
    Ok(json!({ "format": found.format, "entries": entries, "skipped": skipped }))
}

#[derive(Deserialize)]
struct SaveField {
    label: String,
    kind: FieldKind,
    #[serde(default)]
    value: Option<String>,
}

impl Drop for SaveField {
    fn drop(&mut self) {
        if let Some(v) = &mut self.value {
            zeroize::Zeroize::zeroize(v);
        }
    }
}

#[derive(Deserialize)]
struct SaveRequest {
    name: String,
    #[serde(default)]
    original_name: Option<String>,
    kind: Kind,
    #[serde(default)]
    fields: Vec<SaveField>,
    #[serde(default)]
    notes: Option<String>,
}

impl Drop for SaveRequest {
    fn drop(&mut self) {
        if let Some(n) = &mut self.notes {
            zeroize::Zeroize::zeroize(n);
        }
    }
}

fn generate_password(params: &Value) -> Reply {
    let flag = |key: &str| params.get(key).and_then(Value::as_bool).unwrap_or(true);
    let rules = Rules {
        length: params
            .get("length")
            .and_then(Value::as_u64)
            .map_or(Rules::default().length, |n| n as usize),
        uppercase: flag("uppercase"),
        digits: flag("digits"),
        symbols: flag("symbols"),
    };
    let password = generate::password(rules)?;
    Ok(json!({ "password": password.as_str() }))
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn string_param(params: &Value, key: &str) -> std::result::Result<String, Failure> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::params(format!("missing `{key}`")))
}

/// The Touch ID prompt's reason. Names the requester unless it's verified
/// to be the stash app.
fn unlock_reason() -> String {
    if started_by_our_app() {
        "unlock your vault for the stash app".to_owned()
    } else {
        format!(
            "unlock your vault for the app backend, requested by {}",
            crate::procinfo::requester_chain(2)
        )
    }
}

fn touch_id_failure(e: touchid::UnlockError) -> Failure {
    match e {
        touchid::UnlockError::Cancelled => Failure::new(code::CANCELLED, "Touch ID was cancelled"),
        touchid::UnlockError::Unavailable(why) | touchid::UnlockError::Failed(why) => {
            Failure::new(code::FAILED, why)
        }
    }
}

/// The brand and last four digits, for drawing a card face: from the
/// number when it's there, or from the redacted copy's summary
/// ("Visa •••• 4242 · 08/27").
fn card_face(item: &Item) -> Option<Value> {
    if let Some(number) = item.primary().filter(|n| !n.is_empty()) {
        return Some(json!({
            "brand": stash_core::payment::brand(number).name(),
            "last4": stash_core::payment::last4(number),
        }));
    }
    let summary = item.summary.as_deref()?;
    let (brand, rest) = summary.split_once(" •••• ")?;
    let last4: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some(json!({ "brand": brand, "last4": last4 }))
}

fn name_param(params: &Value, key: &str) -> std::result::Result<String, Failure> {
    let name = string_param(params, key)?;
    stash_core::validate_name(&name)?;
    Ok(name)
}

fn password_param(params: &Value) -> std::result::Result<Zeroizing<String>, Failure> {
    let password = Zeroizing::new(string_param(params, "password")?);
    if password.is_empty() {
        return Err(Failure::params("the password is empty"));
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    struct Fixture {
        _dir: TempDir,
        server: Server,
        next_id: u64,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let server = Server {
                vault_path: dir.path().join("vault.db"),
                idle_timeout: Duration::from_secs(60),
                unlocked: None,
            };
            let mut f = Self {
                _dir: dir,
                server,
                next_id: 0,
            };
            f.ok("create_vault", json!({ "password": "correct horse" }));
            f
        }

        fn call(&mut self, method: &str, params: Value) -> Value {
            self.next_id += 1;
            let line =
                json!({ "jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params });
            self.server.handle_line(&line.to_string()).unwrap()
        }

        fn ok(&mut self, method: &str, params: Value) -> Value {
            let r = self.call(method, params);
            assert!(r.get("error").is_none(), "{method}: {r}");
            r["result"].clone()
        }

        fn err(&mut self, method: &str, params: Value) -> (i64, String) {
            let r = self.call(method, params);
            let e = &r["error"];
            (
                e["code"].as_i64().unwrap(),
                e["message"].as_str().unwrap().to_owned(),
            )
        }

        fn github(&mut self) {
            self.ok(
                "save",
                json!({
                    "name": "github",
                    "kind": "login",
                    "fields": [
                        { "label": "username", "kind": "text", "value": "octocat" },
                        { "label": "password", "kind": "concealed", "value": "hunter2!" },
                        { "label": "website", "kind": "url", "value": "https://github.com" },
                        { "label": "one-time password", "kind": "otp", "value": "JBSWY3DPEHPK3PXP" },
                    ],
                    "notes": "recovery codes in the safe",
                }),
            );
        }
    }

    #[test]
    fn lists_and_shows_items_without_secret_values() {
        let mut f = Fixture::new();
        f.github();
        let list = f.ok("list", json!({}));
        assert_eq!(list["items"][0]["name"], "github");
        assert_eq!(list["items"][0]["username"], "octocat");
        assert_eq!(list["items"][0]["has_otp"], true);

        let item = f.ok("item", json!({ "name": "github" }));
        let shown = item.to_string();
        assert!(shown.contains("octocat") && shown.contains("https://github.com"));
        for secret in ["hunter2!", "JBSWY3DP", "recovery codes"] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert_eq!(item["has_notes"], true);
    }

    #[test]
    fn reveals_one_value_at_a_time() {
        let mut f = Fixture::new();
        f.github();
        let pw = f.ok("reveal", json!({ "name": "github", "field": "password" }));
        assert_eq!(pw["value"], "hunter2!");
        let notes = f.ok("reveal", json!({ "name": "github", "field": "notes" }));
        assert_eq!(notes["value"], "recovery codes in the safe");
        let code = f.ok("otp", json!({ "name": "github" }));
        assert_eq!(code["code"].as_str().unwrap().len(), 6);
        assert!(code["remaining"].as_u64().unwrap() <= 30);
        // 2FA secrets themselves are never revealed.
        let (c, _) = f.err(
            "reveal",
            json!({ "name": "github", "field": "one-time password" }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
        // But they can be exported as an authenticator link (shown as a QR).
        let link = f.ok("otp_uri", json!({ "name": "github" }));
        assert_eq!(link["issuer"], "github");
        assert_eq!(link["account"], "octocat");
        let uri = link["uri"].as_str().unwrap();
        assert!(
            uri.starts_with("otpauth://totp/github:octocat?secret=JBSWY3DPEHPK3PXP"),
            "{uri}"
        );
        let code = |s: &str| stash_core::otp::Totp::parse(s).unwrap().code_at(0);
        assert_eq!(code(uri), code("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn edits_keep_values_the_app_never_loaded() {
        let mut f = Fixture::new();
        f.github();
        f.ok(
            "save",
            json!({
                "name": "github",
                "original_name": "github",
                "kind": "login",
                "fields": [
                    { "label": "username", "kind": "text", "value": "hubot" },
                    { "label": "password", "kind": "concealed" },
                    { "label": "one-time password", "kind": "otp" },
                ],
            }),
        );
        assert_eq!(
            f.ok("reveal", json!({ "name": "github", "field": "password" }))["value"],
            "hunter2!"
        );
        assert_eq!(
            f.ok("reveal", json!({ "name": "github", "field": "notes" }))["value"],
            "recovery codes in the safe"
        );
        let item = f.ok("item", json!({ "name": "github" }));
        assert_eq!(
            item["fields"].as_array().unwrap().len(),
            3,
            "website was removed"
        );
        assert_eq!(item["fields"][0]["value"], "hubot");
    }

    #[test]
    fn recovery_codes_are_hidden_kept_replaced_and_removed() {
        let mut f = Fixture::new();
        let save = |f: &mut Fixture, from: Option<&str>, name: &str, codes: Option<Value>| {
            let mut fields =
                vec![json!({ "label": "password", "kind": "concealed", "value": "pw" })];
            fields.extend(codes);
            let mut params = json!({ "name": name, "kind": "login", "fields": fields });
            if let Some(from) = from {
                params["original_name"] = json!(from);
            }
            f.ok("save", params);
        };
        let reveal = |name: &str| json!({ "name": name, "field": "recovery codes" });

        // Sent as plain text, they're still concealed, and tidied.
        let typed = json!({ "label": "recovery codes", "kind": "text", "value": " aaaa 1111 \n\nbbbb-2222\n" });
        save(&mut f, None, "github", Some(typed));
        let item = f.ok("item", json!({ "name": "github" }));
        assert_eq!(item["fields"][1]["kind"], "concealed");
        assert!(item["fields"][1].get("value").is_none(), "{item}");
        assert_eq!(
            f.ok("reveal", reveal("github"))["value"],
            "aaaa 1111\nbbbb-2222"
        );

        // Sent without a value, they're kept, through a rename too.
        let kept = json!({ "label": "recovery codes", "kind": "concealed" });
        save(&mut f, Some("github"), "work/github", Some(kept));
        assert_eq!(
            f.ok("reveal", reveal("work/github"))["value"],
            "aaaa 1111\nbbbb-2222"
        );

        // A new list replaces them; leaving the field out removes them.
        let fewer = json!({ "label": "recovery codes", "kind": "concealed", "value": "bbbb-2222" });
        save(&mut f, Some("work/github"), "work/github", Some(fewer));
        assert_eq!(f.ok("reveal", reveal("work/github"))["value"], "bbbb-2222");
        save(&mut f, Some("work/github"), "work/github", None);
        let (_, message) = f.err("reveal", reveal("work/github"));
        assert!(message.contains("no field"), "{message}");
    }

    #[test]
    fn renames_and_refuses_clobbering() {
        let mut f = Fixture::new();
        f.github();
        f.ok("save", json!({ "name": "other", "kind": "secret", "fields": [{ "label": "value", "kind": "concealed", "value": "x" }] }));
        let (c, _) = f.err(
            "save",
            json!({ "name": "other", "original_name": "github", "kind": "login", "fields": [] }),
        );
        assert_eq!(c, code::ALREADY_EXISTS);
        f.ok(
            "save",
            json!({ "name": "work/github", "original_name": "github", "kind": "login",
                    "fields": [{ "label": "password", "kind": "concealed" }] }),
        );
        let names: Vec<String> = f.ok("list", json!({}))["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["other", "work/github"]);
        assert_eq!(
            f.ok(
                "reveal",
                json!({ "name": "work/github", "field": "password" })
            )["value"],
            "hunter2!"
        );
        let (c, _) = f.err(
            "save",
            json!({ "name": "new", "kind": "login",
            "fields": [{ "label": "password", "kind": "concealed" }] }),
        );
        assert_eq!(c, code::INVALID_PARAMS, "nothing to keep on a new item");
    }

    #[test]
    fn locks_explicitly_and_when_idle() {
        let mut f = Fixture::new();
        f.github();
        f.ok("lock", json!({}));
        assert_eq!(f.err("list", json!({})).0, code::LOCKED);
        assert_eq!(f.ok("status", json!({}))["locked"], true);

        assert_eq!(
            f.err("unlock", json!({ "password": "wrong" })).0,
            code::WRONG_PASSWORD
        );
        f.ok("unlock", json!({ "password": "correct horse" }));
        f.ok("list", json!({}));

        f.server.idle_timeout = Duration::ZERO;
        assert_eq!(f.err("list", json!({})).0, code::LOCKED);
        assert!(f.server.unlocked.is_none(), "the key is dropped when idle");
    }

    #[test]
    fn validates_input() {
        let mut f = Fixture::new();
        let (c, m) = f.err(
            "save",
            json!({ "name": "x", "kind": "login",
            "fields": [{ "label": "one-time password", "kind": "otp", "value": "short" }] }),
        );
        assert_eq!(c, code::INVALID_PARAMS, "{m}");
        let (c, _) = f.err(
            "save",
            json!({ "name": "../x", "kind": "note", "notes": "hi" }),
        );
        assert_eq!(c, code::FAILED);
        let (c, _) = f.err(
            "save",
            json!({ "name": "x", "kind": "secret", "fields": [] }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
        assert_eq!(f.err("nope", json!({})).0, code::METHOD_NOT_FOUND);
        let g = f.ok("generate", json!({ "length": 30, "symbols": false }));
        assert_eq!(g["password"].as_str().unwrap().len(), 30);
    }

    #[test]
    fn cards_show_brand_and_last_four_but_never_the_number() {
        let mut f = Fixture::new();
        // Without Touch ID set up, saving a card needs the master password.
        let (c, _) = f.err(
            "save",
            json!({ "name": "visa", "kind": "card", "fields": [
                { "label": "number", "kind": "concealed", "value": "4242 4242 4242 4242" } ]}),
        );
        assert_eq!(c, code::NEEDS_PASSWORD);
        f.ok(
            "save",
            json!({ "name": "visa", "kind": "card", "password": "correct horse", "fields": [
                { "label": "cardholder", "kind": "text", "value": "Samus Aran" },
                { "label": "number", "kind": "concealed", "value": "4242 4242 4242 4242" },
                { "label": "expiry", "kind": "text", "value": "8/27" },
                { "label": "cvv", "kind": "concealed", "value": "123" },
            ]}),
        );
        let list = f.ok("list", json!({}));
        assert_eq!(list["items"][0]["subtitle"], "Visa •••• 4242 · 08/27");
        let item = f.ok("item", json!({ "name": "visa" }));
        assert_eq!(item["card"]["brand"], "Visa");
        assert_eq!(item["card"]["last4"], "4242");
        let shown = format!("{list}{item}");
        assert!(
            !shown.contains("4242424242424242") && !shown.contains("\"123\""),
            "{shown}"
        );
        // Revealing asks again every time, and the key isn't kept.
        let (c, _) = f.err("reveal", json!({ "name": "visa", "field": "number" }));
        assert_eq!(c, code::NEEDS_PASSWORD);
        assert_eq!(
            f.ok(
                "reveal",
                json!({ "name": "visa", "field": "number", "password": "correct horse" })
            )["value"],
            "4242424242424242"
        );
        let (c, _) = f.err("reveal", json!({ "name": "visa", "field": "cvv" }));
        assert_eq!(
            c,
            code::NEEDS_PASSWORD,
            "the sensitive key was forgotten after the reveal"
        );

        // The backend validates whatever the app sends.
        let (c, m) = f.err(
            "save",
            json!({ "name": "bad", "kind": "card", "password": "correct horse", "fields": [
            { "label": "number", "kind": "concealed", "value": "4242424242424241" } ]}),
        );
        assert_eq!(c, code::FAILED);
        assert!(m.contains("typo"), "{m}");
    }

    #[test]
    fn makes_and_imports_ssh_keys() {
        let mut f = Fixture::new();
        let made = f.ok(
            "ssh_generate",
            json!({ "name": "ssh/github", "comment": "me@mac", "password": "correct horse" }),
        );
        assert!(made["public_key"].as_str().unwrap().ends_with(" me@mac"));
        let listed = f.ok("list", json!({}));
        let row = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "ssh/github")
            .unwrap()
            .clone();
        assert_eq!(row["kind"], "ssh");
        assert!(
            row["subtitle"]
                .as_str()
                .unwrap()
                .starts_with("Ed25519 · SHA256:")
        );
        let item = f.ok("item", json!({ "name": "ssh/github" }));
        let private = item["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["label"] == "private key")
            .unwrap()
            .clone();
        assert!(
            private.get("value").is_none_or(Value::is_null),
            "the private key isn't sent: {private}"
        );

        let encrypted = include_str!("../../stash-core/tests/data/ed25519-encrypted");
        let needs = f.call(
            "ssh_import",
            json!({ "name": "ssh/old", "key": encrypted, "password": "correct horse" }),
        );
        assert_eq!(needs["error"]["code"], code::NEEDS_PASSPHRASE);
        let ok = f.ok(
            "ssh_import",
            json!({ "name": "ssh/old", "key": encrypted, "passphrase": "correct horse", "password": "correct horse" }),
        );
        assert!(ok["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
        let dup = f.call(
            "ssh_generate",
            json!({ "name": "ssh/old", "password": "correct horse" }),
        );
        assert_eq!(dup["error"]["code"], code::ALREADY_EXISTS);
    }
}
