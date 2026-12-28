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
//! - **No network.** `breach_prefixes` gives the app 5-character hash
//!   prefixes to look up, and `breach_answer` takes what came back. The
//!   app never gets a password or a full hash.
//! - **Card scans only echo.** `scan_card` returns the card number, expiry,
//!   and name found in text the app itself sent, and keeps nothing.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use stash_core::breach::Breaches;
use stash_core::generate::{self, Rules};
use stash_core::name::NameRequest;
use stash_core::otp::Totp;
use stash_core::rotation::Rotation;
use stash_core::{Change, Edit, Error, FieldKind, Item, KdfParams, Kind, NewItem, Vault};
use stash_core::{card_scan, import};
use zeroize::Zeroizing;

use crate::unlock::{Guard, Needs, Open, Password, Policy, Prompt, Refusal, TouchId};
use crate::{audit, rotate_cmd, text, touchid};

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
    /// What a password would approve, where the app has to ask for one (or
    /// for another), if its own words for the request don't say all of it.
    approves: Option<String>,
}

impl Failure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            approves: None,
        }
    }

    fn params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::NotFound(_) | Error::NoSuchField(..) | Error::NoTwoFactor(_) => code::NOT_FOUND,
            Error::InvalidItem(_) | Error::InvalidOtp(_) => code::INVALID_PARAMS,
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
    let mut server = Server::new(vault_path, idle_timeout, TouchId);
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

/// What a card, bank account, or SSH key needs: the sensitive key, which
/// takes a fresh Touch ID or the master password. (Vaults from before the
/// sensitive key have none, so nothing is asked.)
const SENSITIVE: Needs = Needs {
    approval: false,
    sensitive: true,
};

struct Server<P: Prompt> {
    vault_path: PathBuf,
    idle_timeout: Duration,
    guard: Guard<P>,
    /// Which passwords were in breaches, for this run of the app.
    breaches: Breaches,
    /// What the app was told the password it's asking for approves.
    asked: Option<String>,
}

impl<P: Prompt> Server<P> {
    /// The app unlocks with a password it sends or Touch ID, never one in
    /// the environment, and the app is the only one that can prompt, so a
    /// decline doesn't pause anything.
    fn new(vault_path: PathBuf, idle_timeout: Duration, prompt: P) -> Self {
        let policy = Policy {
            idle: idle_timeout,
            pause_after_decline: false,
            password: Password::None,
        };
        Self {
            guard: Guard::new(vault_path.clone(), policy, prompt),
            vault_path,
            idle_timeout,
            breaches: Breaches::default(),
            asked: None,
        }
    }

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
                self.guard.lock();
                Ok(json!({}))
            }
            "list" => self.list(),
            "item" => self.item(&params),
            "reveal" => self.reveal(&params),
            "otp" => self.otp(&params),
            "otp_uri" => self.otp_uri(&params),
            "suggest_name" => self.suggest_name(&params),
            "save" => self.save(&params),
            "edit" => self.edit(&params),
            "delete" => self.delete(&params),
            "key_uses" => self.key_uses(&params),
            "findings" => self.findings(&params),
            "dismiss_finding" => self.dismiss_finding(&params),
            "breach_prefixes" => self.breach_prefixes(),
            "breach_answer" => self.breach_answer(&params),
            "reveal_old_password" => self.reveal_old_password(&params),
            "ssh_generate" => self.ssh_generate(&params),
            "ssh_import" => self.ssh_import(&params),
            "import_preview" => import_preview(&params),
            "import" => self.import(&params),
            "generate" => generate_password(&params),
            "scan_card" => scan_card(&params),
            "enable_touch_id" => self.enable_touch_id(&params),
            _ => Err(Failure::new(
                code::METHOD_NOT_FOUND,
                format!("unknown method `{method}`"),
            )),
        };
        Some(match reply {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(f) => {
                let mut reply = error(id, f.code, &f.message);
                if let Some(approves) = f.approves {
                    reply["error"]["data"] = json!({ "approves": approves });
                    self.asked = Some(approves);
                }
                reply
            }
        })
    }

    /// The unlocked vault, refreshing the idle timer, or `LOCKED`.
    fn vault(&mut self) -> std::result::Result<Open<'_, P>, Failure> {
        self.guard
            .current()
            .ok_or_else(|| Failure::new(code::LOCKED, "stash is locked"))
    }

    /// The unlocked vault with its sensitive key, for one request: with the
    /// request's `password` if it has one, or else a fresh Touch ID naming
    /// `reason`. Never unlocks a locked vault.
    fn sensitive_vault(
        &mut self,
        params: &Value,
        reason: &str,
    ) -> std::result::Result<Open<'_, P>, Failure> {
        self.asking_vault(params, reason, SENSITIVE)
            .map_err(|why| asking_failure(why, "Cards, bank accounts, and SSH keys need"))
    }

    /// The unlocked vault for one request that has to be approved, in the
    /// same ways. `wording` says what for. Where the app asks for the
    /// password, it shows that too, so one typed for something else isn't
    /// taken: the app has to ask again.
    fn approved_vault(
        &mut self,
        params: &Value,
        wording: &str,
    ) -> std::result::Result<Open<'_, P>, Failure> {
        const WHAT: &str = "Replacing, renaming, or deleting a secret needs";
        let refused = |refusal| {
            let mut failure = asking_failure(refusal, WHAT);
            if matches!(failure.code, code::NEEDS_PASSWORD | code::WRONG_PASSWORD) {
                failure.approves = Some(wording.to_owned());
            }
            failure
        };
        let asked = self.asked.take();
        if params.get("password").is_some() && asked.is_some_and(|asked| asked != wording) {
            return Err(refused(Some(Refusal::NotSetUp)));
        }
        let needs = Needs {
            approval: true,
            sensitive: false,
        };
        let reason = format!("{wording}, in the stash app");
        self.asking_vault(params, &reason, needs).map_err(refused)
    }

    fn asking_vault(
        &mut self,
        params: &Value,
        reason: &str,
        needs: Needs,
    ) -> std::result::Result<Open<'_, P>, Option<Refusal>> {
        if !self.guard.is_unlocked() {
            return Err(None);
        }
        let opened = match params.get("password").and_then(Value::as_str) {
            Some(password) => {
                let password = Zeroizing::new(password.to_owned());
                self.guard.open_with_password(password.as_bytes(), needs)
            }
            None => self.guard.open(reason, needs),
        };
        opened.map_err(Some)
    }

    fn status(&mut self) -> Value {
        let locked = !self.guard.is_unlocked();
        let needs_upgrade = self.guard.peek().is_some_and(|v| !v.is_current());
        let helper = touchid::helper();
        let touch_id_available = helper
            .as_deref()
            .is_some_and(|h| touchid::availability(h).is_ok());
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "vault_path": self.vault_path.display().to_string(),
            "vault_exists": self.vault_path.exists(),
            "locked": locked,
            "touch_id_available": touch_id_available,
            "touch_id_enabled": touchid::is_enrolled(&self.vault_path),
            "needs_upgrade": needs_upgrade,
            "idle_timeout_seconds": self.idle_timeout.as_secs(),
            "min_password_length": stash_core::MIN_PASSWORD_LEN,
        })
    }

    fn create_vault(&mut self, params: &Value) -> Reply {
        let password = password_param(params)?;
        stash_core::check_new_password(password.as_bytes())
            .map_err(|e| Failure::params(e.to_string()))?;
        let vault = Vault::create(&self.vault_path, password.as_bytes(), KdfParams::default())?;
        // Like every unlock here: only the main key stays.
        self.guard.adopt(vault);
        Ok(json!({}))
    }

    fn unlock(&mut self, params: &Value) -> Reply {
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("password");
        // An unlock replaces any vault already open.
        self.guard.lock();
        match method {
            "password" => {
                let password = password_param(params)?;
                // The app keeps only the main key; each use of a card, bank
                // account, or SSH key asks again.
                self.guard
                    .open_with_password(password.as_bytes(), Needs::default())
                    .map_err(unlock_failure)?;
            }
            "touch_id" => {
                self.guard
                    .open(&unlock_reason(), Needs::default())
                    .map_err(unlock_failure)?;
            }
            other => return Err(Failure::params(format!("unknown unlock method `{other}`"))),
        }
        Ok(json!({}))
    }

    fn enable_touch_id(&mut self, params: &Value) -> Reply {
        // Like `stash touchid enable`: a new way in needs the master password.
        let password = password_param(params)?;
        let helper = touchid::helper()
            .ok_or_else(|| Failure::new(code::FAILED, "the Touch ID helper is missing"))?;
        let mut vault = Vault::open(&self.vault_path, password.as_bytes())?;
        crate::key_change::opened(&self.vault_path, &mut vault);
        touchid::enroll(&helper, &self.vault_path, &vault.keys())?;
        Ok(json!({}))
    }

    /// Is `name` a card, bank account, or SSH key (sealed separately)?
    /// Is this item a card, bank account or SSH key whose key isn't held?
    fn is_sensitive(&mut self, name: &str) -> std::result::Result<bool, Failure> {
        let vault = self.vault()?;
        Ok(!vault.has_sensitive() && vault.kind(name).is_ok_and(|k| k.is_sensitive()))
    }

    /// A free name for a new item, by the core's one rule.
    fn suggest_name(&mut self, params: &Value) -> Reply {
        let request: NameRequest = serde_json::from_value(params.clone())
            .map_err(|e| Failure::params(format!("invalid name request: {e}")))?;
        Ok(json!({ "name": self.vault()?.suggest_name(&request)? }))
    }

    fn list(&mut self) -> Reply {
        Ok(json!({ "items": self.vault()?.summaries()? }))
    }

    /// An item's shape, with every sensitive value left out.
    fn item(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        Ok(json!(self.vault()?.item_view(&name)?))
    }

    /// One value, on demand: a field by label, or `notes`. A card's, bank
    /// account's, or SSH key's values each take a fresh Touch ID.
    fn reveal(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let field = string_param(params, "field")?;
        if self.is_sensitive(&name)? {
            let shown = crate::text::clean(&field, 40);
            let reason = format!("show the {shown} of “{name}” in the stash app");
            let vault = self.sensitive_vault(params, &reason)?;
            return reveal_value(&vault, &name, &field);
        }
        let vault = self.vault()?;
        reveal_value(&vault, &name, &field)
    }

    fn otp(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let totp = two_factor(&self.vault()?.item(&name)?, &name)?;
        Ok(json!(totp.at(stash_core::unix_now())))
    }

    /// Where a secret was used, latest first, as far as the audit log knows:
    /// a few of them, and how many `more` there are.
    fn key_uses(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let log = audit::path_for(&self.vault_path);
        let uses = audit::uses(&log, &*self.vault()?.audit_secret()?, &name)?;
        let shown: Vec<Value> = uses
            .iter()
            .take(rotate_cmd::USES_SHOWN)
            .map(audit::Use::view)
            .collect();
        Ok(json!({ "more": uses.len() - shown.len(), "uses": shown }))
    }

    /// An `otpauth://` link for adding this item's 2FA to an authenticator
    /// app (the app shows it as a QR code, never as text). It contains the
    /// 2FA secret, so the app asks for it only when you click to show it.
    fn otp_uri(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let item = self.vault()?.item(&name)?;
        let totp = two_factor(&item, &name)?;
        let title = name.rsplit('/').next().unwrap_or(&name).to_owned();
        let issuer = totp.issuer.clone().unwrap_or(title);
        let account = item
            .username()
            .map(str::to_owned)
            .unwrap_or_else(|| name.clone());
        let uri = totp.to_uri(&issuer, &account);
        Ok(json!({ "uri": uri.as_str(), "issuer": issuer, "account": account }))
    }

    /// Create an item. Changing one that exists is `edit`.
    fn save(&mut self, params: &Value) -> Reply {
        if params.get("original_name").is_some() {
            return Err(Failure::params(
                "`save` only creates items: send changes with `edit`",
            ));
        }
        let request: SaveRequest = serde_json::from_value(params.clone())
            .map_err(|e| Failure::params(format!("invalid item: {e}")))?;
        if request.item.kind.is_sensitive() {
            let reason = format!("save “{}” in the stash app", request.name);
            let mut vault = self.sensitive_vault(params, &reason)?;
            return save_item(&mut vault, request);
        }
        let mut vault = self.vault()?;
        save_item(&mut vault, request)
    }

    /// Change an existing item: `{"name": …, "edit": {"rename", "notes",
    /// "changes"}}`, as [`Edit`] decodes it. Only what's listed changes, so a
    /// field another client changed meanwhile is kept, and values the app
    /// never loaded stay as they are.
    fn edit(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let edit: Edit = serde_json::from_value(params.get("edit").cloned().unwrap_or(json!({})))
            .map_err(|e| Failure::params(format!("invalid edit: {e}")))?;
        if self.is_sensitive(&name)? {
            let reason = format!("save changes to “{name}” in the stash app");
            self.sensitive_vault(params, &reason)?.edit(&name, &edit)?;
        } else {
            let (seen, wording) = {
                let vault = self.vault()?;
                // First, so that a change after it is noticed.
                let seen = vault.seen(&name)?;
                (seen, secret_edit_wording(&vault, &name, &edit)?)
            };
            if let Some(wording) = wording {
                // It changes the key your commands use, or would let the next
                // edit do so without asking, so an unlock isn't enough.
                self.approved_vault(params, &wording)?
                    .edit_approved(&name, &edit, seen)?;
            } else {
                self.vault()?.edit_approved(&name, &edit, seen)?;
            }
        }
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
        let mut vault = self.sensitive_vault(params, &reason)?;
        if vault.contains(name)? {
            return Err(Error::AlreadyExists(name.to_owned()).into());
        }
        vault.add_item(name, &Item::ssh_key(pair), false)?;
        Ok(json!({ "public_key": pair.public_line(), "fingerprint": pair.fingerprint() }))
    }

    fn delete(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        // What can't be deleted is refused below, before anyone is asked.
        let asks = {
            let vault = self.vault()?;
            vault.is_current()
                && vault.kind(&name)? == Kind::Secret
                && vault.rotation(&name)? != Rotation::Unfinished
        };
        if asks {
            let wording = rotate_cmd::delete_wording(&name);
            self.approved_vault(params, &wording)?.remove(&name)?;
        } else {
            self.vault()?.remove(&name)?;
        }
        Ok(json!({}))
    }

    /// What's wrong with the logins' passwords, never the passwords. Says
    /// nothing about breaches unless `breaches` is true: the user turns that
    /// on.
    fn findings(&mut self, params: &Value) -> Reply {
        let breaches = bool_param(params, "breaches")?;
        // Locked first, so the borrow of what's known can go alongside.
        let known = std::mem::take(&mut self.breaches);
        let reply = self.vault().and_then(|vault| {
            let found = vault.findings(breaches.then_some(&known))?;
            Ok(json!({ "findings": found }))
        });
        self.breaches = known;
        reply
    }

    /// Stop warning about a login's current password, or start again.
    /// `password_tag` and `breached` come from the warning shown: which
    /// password it was about, and whether it included a breach.
    fn dismiss_finding(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let dismissed = bool_param(params, "dismissed")?;
        let mut vault = self.vault()?;
        if vault.kind(&name)? != stash_core::Kind::Login {
            return Err(Failure::params("only logins have password findings"));
        }
        if dismissed {
            let tag = string_param(params, "password_tag")?;
            vault.dismiss_finding(&name, &tag, bool_param(params, "breached")?)?;
        } else {
            let edit = Edit {
                changes: vec![Change::RestoreFinding],
                ..Edit::default()
            };
            vault.edit(&name, &edit)?;
        }
        Ok(json!({}))
    }

    /// The hash prefixes to look up, for the app to fetch.
    fn breach_prefixes(&mut self) -> Reply {
        let known = std::mem::take(&mut self.breaches);
        let reply = self
            .vault()
            .and_then(|vault| Ok(json!({ "prefixes": known.to_check(&vault)? })));
        self.breaches = known;
        reply
    }

    /// The service's answer for one prefix.
    fn breach_answer(&mut self, params: &Value) -> Reply {
        let prefix = string_param(params, "prefix")?;
        let answer = string_param(params, "answer")?;
        let mut known = std::mem::take(&mut self.breaches);
        let reply = self.vault().and_then(|vault| {
            known.record(&vault, &prefix, &answer)?;
            Ok(json!({}))
        });
        self.breaches = known;
        reply
    }

    /// One password from a login's history, on demand: by its place, and
    /// when it was replaced, so a change in the meantime can't show another.
    fn reveal_old_password(&mut self, params: &Value) -> Reply {
        let name = name_param(params, "name")?;
        let number = |key: &str| {
            params
                .get(key)
                .and_then(Value::as_u64)
                .ok_or_else(|| Failure::params(format!("missing `{key}`")))
        };
        let (index, replaced) = (number("index")?, number("replaced")?);
        let item = self.vault()?.item(&name)?;
        let old = usize::try_from(index)
            .ok()
            .and_then(|i| item.password_history.get(i))
            .filter(|old| old.replaced == replaced)
            .ok_or_else(|| {
                Failure::new(code::NOT_FOUND, "that password is no longer in the history")
            })?;
        Ok(json!({ "value": old.password }))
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
        let add = |vault: &mut Vault| -> Reply {
            let outcome = crate::import_cmd::add_all(vault, chosen.iter().copied())?;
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
            let mut vault = self.sensitive_vault(params, &reason)?;
            return add(&mut vault);
        }
        let mut vault = self.vault()?;
        add(&mut vault)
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
                "warnings": e.remarks().iter().map(|r| text::clean(r, 300)).collect::<Vec<_>>(),
            })
        })
        .collect();
    let skipped: Vec<Value> = found
        .skipped
        .iter()
        .map(|s| json!({ "title": text::clean(&s.title, 120), "why": text::clean(&s.why, 300) }))
        .collect();
    Ok(json!({ "format": found.format, "entries": entries, "skipped": skipped }))
}

/// `{"name": …}` alongside the item as [`NewItem`] decodes it.
#[derive(Deserialize)]
struct SaveRequest {
    name: String,
    #[serde(flatten)]
    item: NewItem,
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

/// A card's number, expiry, and cardholder from the text the app's card
/// scanner read in one picture: `{"lines": [...]}`, in reading order. Each
/// part is left out of the reply when it wasn't found. Remembers nothing;
/// the app decides when a number has been read often enough to trust.
fn scan_card(params: &Value) -> Reply {
    let lines: Zeroizing<Vec<String>> = Zeroizing::new(
        params
            .get("lines")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::params("missing `lines`"))?
            .iter()
            .map(|line| line.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| Failure::params("`lines` holds only text"))?,
    );
    serde_json::to_value(card_scan::card_from_text(&lines))
        .map_err(|e| Failure::new(code::FAILED, e.to_string()))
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

fn bool_param(params: &Value, key: &str) -> std::result::Result<bool, Failure> {
    params
        .get(key)
        .and_then(Value::as_bool)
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

/// Why an unlock failed, for the app.
fn unlock_failure(refusal: Refusal) -> Failure {
    match refusal {
        Refusal::Declined => Failure::new(code::CANCELLED, "Touch ID was cancelled"),
        Refusal::WrongPassword => Error::WrongPassword.into(),
        Refusal::NotSetUp => Failure::new(code::FAILED, "Touch ID unlock isn't turned on"),
        Refusal::OutOfDate => Failure::new(
            code::FAILED,
            "Touch ID needs updating for this vault: turn it off and on again",
        ),
        Refusal::Unavailable(why) | Refusal::Failed(why) => Failure::new(code::FAILED, why),
        Refusal::Paused => Failure::new(code::FAILED, "try again in a few seconds"),
    }
}

/// Why a request wasn't approved (`None`: the vault is locked). Where Touch
/// ID can't do it, the app asks for the master password instead. `what`
/// starts the sentence that says so: "Cards need".
fn asking_failure(refusal: Option<Refusal>, what: &str) -> Failure {
    match refusal {
        None => Failure::new(code::LOCKED, "stash is locked"),
        Some(Refusal::NotSetUp | Refusal::Unavailable(_)) => Failure::new(
            code::NEEDS_PASSWORD,
            format!("{what} Touch ID or your master password."),
        ),
        Some(Refusal::OutOfDate) => Failure::new(
            code::NEEDS_PASSWORD,
            "Touch ID needs updating for this vault: turn it off and on again, or use your master password.",
        ),
        Some(other) => unlock_failure(other),
    }
}

/// What approving `edit` says, if `name` is a secret and the edit needs an
/// approval. An edit that can't be done is an error, before anyone is asked.
fn secret_edit_wording(
    vault: &Vault,
    name: &str,
    edit: &Edit,
) -> stash_core::Result<Option<String>> {
    if !vault.is_current() || vault.kind(name)? != Kind::Secret {
        return Ok(None);
    }
    let value = if vault.replaces_secret(name, edit)? {
        Some(replace_wording(name, edit, vault.rotation(name)?))
    } else {
        None
    };
    let login = edit.changes.iter().any(|c| matches!(c, Change::MakeLogin));
    let new_name = edit.rename.as_deref().filter(|new| *new != name);
    if let Some(new) = new_name {
        stash_core::validate_name(new)?;
        if vault.contains(new)? {
            return Err(Error::AlreadyExists(new.to_owned()));
        }
    }
    Ok(rotate_cmd::secret_edit_wording(
        name, value, login, new_name,
    ))
}

/// What approving an edit that replaces a secret's value says.
fn replace_wording(name: &str, edit: &Edit, rotation: Rotation) -> String {
    for change in &edit.changes {
        match change {
            Change::Rotate { .. } => return rotate_cmd::rotate_wording(name, false),
            Change::UndoRotation => return rotate_cmd::undo_wording(name),
            _ => {}
        }
    }
    rotate_cmd::edit_wording(name, rotation)
}

/// One value of an item: a field by label, or `notes`.
fn reveal_value(vault: &Vault, name: &str, field: &str) -> Reply {
    let (name, field) = (name.to_owned(), field.to_owned());
    let item = vault.item(&name)?;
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

/// Create an item from what the app sent, checked as new input.
fn save_item(vault: &mut Vault, request: SaveRequest) -> Reply {
    let item = request.item.into_item();
    vault.add_item(&request.name, &item, false)?;
    Ok(json!({}))
}

/// An item's 2FA, or why it has none.
fn two_factor(item: &Item, name: &str) -> stash_core::Result<Totp> {
    item.totp()?
        .ok_or_else(|| Error::NoTwoFactor(name.to_owned()))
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
    use crate::unlock::testing::TestPrompt;

    struct Fixture {
        _dir: TempDir,
        server: Server<TestPrompt>,
        /// Touch ID, which isn't set up unless a test says so.
        prompt: TestPrompt,
        next_id: u64,
    }

    impl Fixture {
        fn new() -> Self {
            Self::with_idle(Duration::from_secs(60))
        }

        fn with_idle(idle: Duration) -> Self {
            let dir = TempDir::new().unwrap();
            let prompt = TestPrompt::default();
            prompt.not_set_up(true);
            prompt.password("correct horse");
            let server = Server::new(dir.path().join("vault.db"), idle, prompt.clone());
            let mut f = Self {
                _dir: dir,
                server,
                prompt,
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
    fn findings_say_whats_wrong_without_the_password() {
        let mut f = Fixture::new();
        f.github();
        let r = f.ok("findings", json!({ "breaches": false }));
        let found = &r["findings"][0];
        assert_eq!(found["name"], "github");
        assert_eq!(found["weak"], true);
        assert_eq!(
            found["change_url"],
            "https://github.com/.well-known/change-password"
        );
        assert!(!r.to_string().contains("hunter2!"));

        let tag = found["password_tag"].clone();
        let dismiss = |on: bool| json!({ "name": "github", "dismissed": on, "breached": false, "password_tag": tag });
        f.ok("dismiss_finding", dismiss(true));
        let r = f.ok("findings", json!({ "breaches": false }));
        assert_eq!(r["findings"][0]["dismissed"], true);
        f.ok("dismiss_finding", dismiss(false));
        let r = f.ok("findings", json!({ "breaches": false }));
        assert_eq!(r["findings"][0]["dismissed"], false);

        // The password changed since that warning was shown, say in the
        // browser: the new one's warning stays.
        f.ok(
            "edit",
            json!({ "name": "github", "edit": { "changes": [{ "op": "set_main", "value": "hunter3!" }] } }),
        );
        let (c, why) = f.err("dismiss_finding", dismiss(true));
        assert_eq!(c, code::FAILED);
        assert!(why.contains("changed") && !why.contains("hunter"), "{why}");
        let r = f.ok("findings", json!({ "breaches": false }));
        assert_eq!(r["findings"][0]["dismissed"], false);
    }

    #[test]
    fn only_a_logins_warning_can_be_dismissed() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "wifi", "kind": "note", "fields": [], "notes": "n" }),
        );
        let (c, _) = f.err(
            "dismiss_finding",
            json!({ "name": "wifi", "dismissed": true, "breached": false, "password_tag": "" }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
    }

    #[test]
    fn breaches_are_looked_up_by_prefix_and_only_shown_if_asked() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "a", "kind": "login", "fields": [
                { "label": "password", "kind": "concealed", "value": "password" }]}),
        );
        // SHA-1 of "password".
        let asked = f.ok("breach_prefixes", json!({}));
        assert_eq!(asked, json!({ "prefixes": ["5BAA6"] }));
        let (c, _) = f.err(
            "breach_answer",
            json!({ "prefix": "5BAA6", "answer": "<html>" }),
        );
        assert_eq!(c, code::FAILED);
        f.ok(
            "breach_answer",
            json!({ "prefix": "5BAA6", "answer": "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9\r\n" }),
        );
        assert_eq!(f.ok("breach_prefixes", json!({}))["prefixes"], json!([]));
        let breached = |f: &mut Fixture, on: bool| {
            f.ok("findings", json!({ "breaches": on }))["findings"][0]["breached"].clone()
        };
        assert_eq!(breached(&mut f, true), 9);
        assert_eq!(breached(&mut f, false), Value::Null);

        // Locked, nothing is said; unlocked again, it's still known.
        f.ok("lock", json!({}));
        for (method, params) in [
            ("findings", json!({ "breaches": true })),
            ("breach_prefixes", json!({})),
        ] {
            assert_eq!(f.err(method, params).0, code::LOCKED);
        }
        f.ok(
            "unlock",
            json!({ "method": "password", "password": "correct horse" }),
        );
        assert_eq!(breached(&mut f, true), 9);
    }

    #[test]
    fn old_passwords_are_revealed_one_at_a_time() {
        let mut f = Fixture::new();
        f.github();
        f.ok(
            "edit",
            json!({ "name": "github", "edit": { "changes": [
                { "op": "set_main", "value": "brand-new" }] } }),
        );
        let item = f.ok("item", json!({ "name": "github" }));
        assert!(!item.to_string().contains("hunter2!"));
        let replaced = item["password_history"][0].clone();
        let ask = |replaced: &Value| json!({ "name": "github", "index": 0, "replaced": replaced });
        assert_eq!(
            f.ok("reveal_old_password", ask(&replaced))["value"],
            "hunter2!"
        );
        let (c, _) = f.err("reveal_old_password", ask(&json!(1)));
        assert_eq!(c, code::NOT_FOUND);
        f.ok(
            "edit",
            json!({ "name": "github", "edit": { "changes": [
                { "op": "clear_password_history" }] } }),
        );
        let (c, _) = f.err("reveal_old_password", ask(&replaced));
        assert_eq!(c, code::NOT_FOUND);
    }

    #[test]
    fn an_item_without_2fa_says_so() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "plain", "kind": "login", "fields": [
                { "label": "password", "kind": "concealed", "value": "pw" },
                { "label": "otp", "kind": "text", "value": "123456" },
            ]}),
        );
        for method in ["otp", "otp_uri"] {
            let (c, message) = f.err(method, json!({ "name": "plain" }));
            assert_eq!(
                (c, message.as_str()),
                (code::NOT_FOUND, "`plain` has no 2FA")
            );
        }
    }

    #[test]
    fn names_are_suggested_by_the_core() {
        let mut f = Fixture::new();
        f.github();
        let ask = |f: &mut Fixture, params| f.ok("suggest_name", params)["name"].clone();
        let login = json!({ "kind": "login", "website": "https://accounts.github.com" });
        assert_eq!(ask(&mut f, login), "github.com");
        assert_eq!(
            ask(&mut f, json!({ "kind": "login", "text": "GitHub" })),
            "github-2"
        );
        let editing = json!({ "kind": "login", "text": "GitHub", "editing": "github" });
        assert_eq!(ask(&mut f, editing), "github");
        let card = json!({ "kind": "card", "text": "Visa 4242" });
        assert_eq!(ask(&mut f, card), "cards/visa-4242");
        let (c, _) = f.err("suggest_name", json!({ "text": "x" }));
        assert_eq!(c, code::INVALID_PARAMS);
    }

    #[test]
    fn edits_change_only_what_they_list() {
        let mut f = Fixture::new();
        f.github();
        // Another client adds a field after the app loaded the item.
        f.ok(
            "edit",
            json!({ "name": "github", "edit": { "changes": [
                { "op": "set", "label": "team", "value": "core" } ] } }),
        );
        f.ok(
            "edit",
            json!({ "name": "github", "edit": {
                "rename": "work/github",
                "changes": [
                    { "op": "set", "label": "username", "kind": "text", "value": "hubot" },
                    { "op": "remove", "label": "website" },
                ] } }),
        );
        let item = f.ok("item", json!({ "name": "work/github" }));
        let labels: Vec<&str> = item["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["label"].as_str().unwrap())
            .collect();
        assert_eq!(
            labels,
            ["username", "password", "one-time password", "team"]
        );
        assert_eq!(item["fields"][0]["value"], "hubot");
        let reveal = |field: &str| json!({ "name": "work/github", "field": field });
        assert_eq!(f.ok("reveal", reveal("password"))["value"], "hunter2!");
        assert_eq!(
            f.ok("reveal", reveal("notes"))["value"],
            "recovery codes in the safe"
        );
        assert_eq!(
            f.err("item", json!({ "name": "github" })).0,
            code::NOT_FOUND
        );

        // A login without a password can still be edited.
        let edit =
            |changes: Value| json!({ "name": "work/github", "edit": { "changes": changes } });
        f.ok(
            "edit",
            edit(json!([{ "op": "remove", "label": "password" }])),
        );
        f.ok(
            "edit",
            edit(json!([{ "op": "set", "label": "team", "value": "infra" }])),
        );

        // The rules hold, and renaming onto another item is refused.
        let (c, m) = f.err(
            "edit",
            edit(json!([{ "op": "set", "label": "Team", "kind": "otp", "value": "short" }])),
        );
        assert_eq!(c, code::INVALID_PARAMS, "{m}");
        let (c, _) = f.err("edit", edit(json!([{ "op": "rewrite" }])));
        assert_eq!(c, code::INVALID_PARAMS);
        f.ok("save", json!({ "name": "other", "kind": "secret", "fields": [{ "label": "value", "kind": "concealed", "value": "x" }] }));
        let (c, _) = f.err(
            "edit",
            json!({ "name": "work/github", "edit": { "rename": "other" } }),
        );
        assert_eq!(c, code::ALREADY_EXISTS);
    }

    #[test]
    fn replacing_a_secrets_value_asks_and_says_why() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "k", "kind": "secret", "fields": [
            { "label": "value", "kind": "concealed", "value": "one" }] }),
        );
        f.github();
        let edit =
            |name: &str, change: Value| json!({ "name": name, "edit": { "changes": [change] } });
        let main = |value: &str| json!({ "op": "set_main", "value": value });
        let rotate = |value: &str| json!({ "op": "rotate", "value": value });
        f.prompt.clear();

        // What doesn't change a secret's value asks nothing.
        f.ok("edit", edit("github", main("other")));
        f.ok(
            "edit",
            edit(
                "k",
                json!({ "op": "set", "label": "team", "value": "core" }),
            ),
        );
        assert!(f.prompt.reasons().is_empty());

        f.ok("edit", edit("k", main("two")));
        f.ok("edit", edit("k", rotate("three")));
        f.ok("edit", edit("k", main("four")));
        // Refused before anyone is asked.
        assert!(
            f.err("edit", edit("k", rotate("five")))
                .1
                .contains("unfinished rotation")
        );
        assert!(
            f.err("delete", json!({ "name": "k" }))
                .1
                .contains("unfinished rotation")
        );
        f.ok("edit", edit("k", json!({ "op": "undo_rotation" })));
        assert_eq!(
            f.prompt.reasons(),
            [
                "edit k, replacing its current value without keeping it, in the stash app",
                "replace the key your commands get from k, and keep the old one, in the stash app",
                "edit k, correcting its new key and still keeping the old one, in the stash app",
                "put the old key back in k, which is still unsafe if it leaked, in the stash app",
            ]
        );
        let value = json!({ "name": "k", "field": "value" });
        assert_eq!(f.ok("reveal", value.clone())["value"], "two");

        // Declining changes nothing, and the master password works too.
        f.prompt.decline(true);
        assert_eq!(f.err("edit", edit("k", main("no"))).0, code::CANCELLED);
        assert_eq!(f.ok("reveal", value.clone())["value"], "two");
        let mut typed = edit("k", main("typed"));
        typed["password"] = json!("wrong");
        assert_eq!(f.err("edit", typed.clone()).0, code::WRONG_PASSWORD);
        typed["password"] = json!("correct horse");
        f.ok("edit", typed);
        assert_eq!(f.ok("reveal", value)["value"], "typed");
    }

    #[test]
    fn the_password_approves_only_what_was_asked() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "k", "kind": "secret", "fields": [
            { "label": "value", "kind": "concealed", "value": "one" }] }),
        );
        let edit = |change: Value, password: Option<&str>| {
            let mut params = json!({ "name": "k", "edit": { "changes": [change] } });
            if let Some(password) = password {
                params["password"] = json!(password);
            }
            params
        };
        let main = |password| edit(json!({ "op": "set_main", "value": "typed" }), password);
        let change = |op: &str| edit(json!({ "op": op, "value": "two" }), Some("correct horse"));
        let undo = edit(json!({ "op": "undo_rotation" }), Some("correct horse"));
        let refused = |f: &mut Fixture, params: Value| {
            let error = f.call("edit", params)["error"].clone();
            (error["code"].clone(), error["data"]["approves"].clone())
        };
        let correcting = "edit k, correcting its new key and still keeping the old one";
        let replacing = "edit k, replacing its current value without keeping it";

        f.prompt.unavailable(true);
        f.ok("edit", change("rotate"));
        assert_eq!(
            refused(&mut f, main(None)),
            (json!(code::NEEDS_PASSWORD), json!(correcting))
        );
        assert_eq!(
            refused(&mut f, main(Some("wrong"))),
            (json!(code::WRONG_PASSWORD), json!(correcting))
        );
        // The rotation is undone elsewhere while the app's prompt is open.
        let mut other = Vault::open(&f.server.vault_path, b"correct horse").unwrap();
        let undone: Edit = serde_json::from_value(undo["edit"].clone()).unwrap();
        other.edit("k", &undone).unwrap();
        assert_eq!(
            refused(&mut f, main(Some("correct horse"))),
            (json!(code::NEEDS_PASSWORD), json!(replacing))
        );
        let value = json!({ "name": "k", "field": "value" });
        assert_eq!(f.ok("reveal", value.clone())["value"], "one");
        // Asked again, it's approved as it is now.
        f.ok("edit", main(Some("correct horse")));
        assert_eq!(f.ok("reveal", value)["value"], "typed");
        let deleting = f.call("delete", json!({ "name": "k" }));
        assert_eq!(
            deleting["error"]["data"]["approves"],
            "delete k, which can't be undone"
        );
    }

    #[test]
    fn says_where_a_key_was_used() {
        let mut f = Fixture::new();
        assert_eq!(
            f.ok("key_uses", json!({ "name": "k" })),
            json!({ "uses": [], "more": 0 })
        );
        let log = audit::path_for(&f.server.vault_path);
        for i in 0..12 {
            let event = audit::Event {
                time: format!("2026-12-{:02}T00:00:00Z", i + 1),
                client: "claude\u{202e}".into(),
                tool: "run".into(),
                secrets: vec!["k".into()],
                command: Some(format!("deploy {i}")),
                cwd: Some("~/code".into()),
                env: Vec::new(),
                outcome: "approved".into(),
                exit_code: None,
                detail: None,
            };
            audit::record(&log, &event).unwrap();
        }
        let found = f.ok("key_uses", json!({ "name": "k" }));
        assert_eq!(found["more"], 2);
        assert_eq!(found["uses"].as_array().unwrap().len(), 10);
        assert_eq!(
            found["uses"][0],
            json!({ "day": "2026-12-12", "client": "claude<U+202E>", "what": "deploy 11", "cwd": "~/code" })
        );
        f.ok("lock", json!({}));
        let (c, _) = f.err("key_uses", json!({ "name": "k" }));
        assert_eq!(c, code::LOCKED);
    }

    #[test]
    fn renaming_a_secret_or_making_it_a_login_asks() {
        let mut f = Fixture::new();
        f.ok(
            "save",
            json!({ "name": "k", "kind": "secret", "fields": [
            { "label": "value", "kind": "concealed", "value": "one" }] }),
        );
        f.github();
        let edit = |name: &str, edit: Value| json!({ "name": name, "edit": edit });
        let login = json!({ "op": "make_login" });
        f.prompt.clear();

        // Nothing to ask: a login, the same name, or what can't be done.
        f.ok("edit", edit("github", json!({ "rename": "work/github" })));
        f.ok("edit", edit("k", json!({ "rename": "k", "notes": "hi" })));
        f.err("edit", edit("k", json!({ "rename": "work/github" })));
        f.err("edit", edit("k", json!({ "rename": "" })));
        assert!(f.prompt.reasons().is_empty());

        f.prompt.decline(true);
        let (c, _) = f.err("edit", edit("k", json!({ "rename": "k2" })));
        assert_eq!(c, code::CANCELLED);
        f.ok("item", json!({ "name": "k" }));
        f.prompt.decline(false);
        f.prompt.clear();

        f.ok("edit", edit("k", json!({ "rename": "k2" })));
        f.ok(
            "edit",
            edit(
                "k2",
                json!({ "rename": "k3", "changes": [
            { "op": "set_main", "value": "two" }] }),
            ),
        );
        f.ok("edit", edit("k3", json!({ "changes": [login] })));
        // It's a login now, like any other.
        f.ok("edit", edit("k3", json!({ "rename": "k4" })));
        assert_eq!(
            f.prompt.reasons(),
            [
                "rename k to k2, freeing the old name for another key, in the stash app",
                "edit k2, replacing its current value without keeping it, and rename it to k3, freeing the old name for another key, in the stash app",
                "turn k3 into a login, whose password can then change without asking, in the stash app",
            ]
        );
    }

    #[test]
    fn deleting_a_secret_asks_but_other_items_dont() {
        let mut f = Fixture::new();
        for name in ["k", "k2"] {
            f.ok(
                "save",
                json!({ "name": name, "kind": "secret", "fields": [
                { "label": "value", "kind": "concealed", "value": "one" }] }),
            );
        }
        f.github();
        f.prompt.clear();

        f.ok("delete", json!({ "name": "github" }));
        f.err("delete", json!({ "name": "nope" }));
        assert!(f.prompt.reasons().is_empty());

        f.prompt.decline(true);
        assert_eq!(f.err("delete", json!({ "name": "k" })).0, code::CANCELLED);
        f.ok("item", json!({ "name": "k" }));
        f.ok(
            "delete",
            json!({ "name": "k2", "password": "correct horse" }),
        );
        f.err("item", json!({ "name": "k2" }));

        f.prompt.decline(false);
        f.prompt.clear();
        f.ok("delete", json!({ "name": "k" }));
        assert_eq!(
            f.prompt.reasons(),
            ["delete k, which can't be undone, in the stash app"]
        );
    }

    #[test]
    fn save_refuses_what_an_edit_would() {
        let mut f = Fixture::new();
        let (c, m) = f.err(
            "save",
            json!({ "name": "github", "kind": "login", "fields": [
                { "label": "password", "kind": "concealed", "value": "a" },
                { "label": "Password", "kind": "concealed", "value": "b" },
                { "label": "pass_word", "kind": "concealed", "value": "c" },
            ] }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
        assert_eq!(m, "there's already a field called `Password`");
        f.prompt.not_set_up(false);
        let (c, m) = f.err(
            "save",
            json!({ "name": "cards/visa", "kind": "card", "fields": [
                { "label": "number", "kind": "concealed", "value": "4242424242424242" },
                { "label": "card color", "kind": "text", "value": "pin is 1234" },
            ] }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
        assert_eq!(m, "unknown card color");
        assert_eq!(f.ok("list", json!({}))["items"], json!([]));
    }

    #[test]
    fn save_only_creates() {
        let mut f = Fixture::new();
        f.github();
        let (c, _) = f.err(
            "save",
            json!({ "name": "github", "kind": "login", "fields": [] }),
        );
        assert_eq!(c, code::ALREADY_EXISTS);
        let (c, m) = f.err(
            "save",
            json!({ "name": "work/github", "original_name": "github", "kind": "login", "fields": [] }),
        );
        assert_eq!(c, code::INVALID_PARAMS);
        assert!(m.contains("edit"), "{m}");
        let (c, _) = f.err(
            "save",
            json!({ "name": "new", "kind": "login",
                    "fields": [{ "label": "password", "kind": "concealed" }] }),
        );
        assert_eq!(c, code::INVALID_PARAMS, "a new field needs a value");

        // Recovery codes sent as plain text are still hidden, and tidied.
        f.ok(
            "save",
            json!({ "name": "gitlab", "kind": "login", "fields": [
                { "label": "password", "kind": "concealed", "value": "pw" },
                { "label": "recovery codes", "kind": "text", "value": " aaaa 1111 \n\nbbbb-2222\n" },
            ] }),
        );
        let item = f.ok("item", json!({ "name": "gitlab" }));
        assert_eq!(item["fields"][1]["kind"], "concealed");
        assert!(item["fields"][1].get("value").is_none(), "{item}");
        assert_eq!(
            f.ok(
                "reveal",
                json!({ "name": "gitlab", "field": "recovery codes" })
            )["value"],
            "aaaa 1111\nbbbb-2222"
        );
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

        let mut f = Fixture::with_idle(Duration::ZERO);
        assert_eq!(f.err("list", json!({})).0, code::LOCKED);
        assert_eq!(f.ok("status", json!({}))["locked"], true);
    }

    #[test]
    fn touch_id_unlocks_and_approves_each_sensitive_value() {
        let mut f = Fixture::new();
        f.prompt.not_set_up(false);
        f.ok(
            "save",
            json!({ "name": "visa", "kind": "card", "fields": [
                { "label": "number", "kind": "concealed", "value": "4242 4242 4242 4242" },
                { "label": "cvv", "kind": "concealed", "value": "123" } ]}),
        );
        f.ok("lock", json!({}));
        f.ok("unlock", json!({ "method": "touch_id" }));
        assert_eq!(
            f.ok("reveal", json!({ "name": "visa", "field": "cvv" }))["value"],
            "123"
        );
        f.prompt.decline(true);
        let (c, _) = f.err("reveal", json!({ "name": "visa", "field": "cvv" }));
        assert_eq!(c, code::CANCELLED);
        f.prompt.decline(false);
        // Never paused: only the app can make it prompt.
        f.ok("reveal", json!({ "name": "visa", "field": "cvv" }));
        let reasons = f.prompt.reasons();
        assert_eq!(reasons.len(), 5, "{reasons:?}");
        assert_eq!(reasons[0], "save “visa” in the stash app");
        assert!(
            reasons[1].starts_with("unlock your vault for "),
            "{reasons:?}"
        );
        assert_eq!(reasons[2], "show the cvv of “visa” in the stash app");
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
    fn reads_a_card_from_scanned_text() {
        let mut f = Fixture::new();
        let card = f.ok(
            "scan_card",
            json!({ "lines": ["VISA", "4242 4242 4242 4242", "VALID THRU 08/29", "SAMUS ARAN"] }),
        );
        assert_eq!(
            card,
            json!({ "number": "4242424242424242", "expiry": "08/29", "cardholder": "SAMUS ARAN" })
        );
        // Only what it found.
        let card = f.ok("scan_card", json!({ "lines": ["4242 4242 4242 4241"] }));
        assert_eq!(card, json!({}));
        assert_eq!(f.err("scan_card", json!({})).0, code::INVALID_PARAMS);
        assert_eq!(
            f.err("scan_card", json!({ "lines": ["ok", 4] })).0,
            code::INVALID_PARAMS
        );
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
        assert_eq!(item["fields"][1]["last4"], "4242");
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

        // Changing a card needs the key too, and its rules hold.
        let color = |color: &str| {
            json!({ "name": "visa", "password": "correct horse", "edit": { "changes": [
                { "op": "set", "label": "card color", "value": color } ] } })
        };
        let mut no_password = color("midnight");
        no_password.as_object_mut().unwrap().remove("password");
        assert_eq!(f.err("edit", no_password).0, code::NEEDS_PASSWORD);
        f.ok("edit", color("midnight"));
        assert_eq!(f.err("edit", color("plaid")).0, code::INVALID_PARAMS);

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
