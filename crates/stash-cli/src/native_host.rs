//! `stash native-host`: the bridge between the stash browser extension and
//! the vault, over the browser's native messaging (a 4-byte length, then
//! JSON, on stdin and stdout).
//!
//! The browser starts it when the extension connects. The rules that keep
//! autofill safe are enforced here, not in the extension:
//!
//! - **Only a real browser can use it.** The process that started us must be
//!   a browser signed by its maker (checked through the code signature's
//!   Team ID on macOS), and the browser must name one of stash's extension
//!   IDs. Any other program running `stash native-host` is refused before
//!   it can ask for anything.
//! - **A login fills only where its website matches the page**
//!   (`stash_core::site`), checked again on every fill.
//! - **A click on a page's own ground isn't trusted by itself.** A page can
//!   cover or move stash's in-page menu to borrow a click. So a login fill
//!   from a page reuses an unlock only on the login's exact host, and only
//!   if the browser confirmed the menu was in plain view; anything else
//!   needs a fresh approval naming the login and the host. Saves from a page
//!   need the same confirmation or approval. A request that doesn't say
//!   counts as unconfirmed.
//! - **Every card or bank fill needs Touch ID**, on a prompt naming the card
//!   and the site, even while unlocked. Cards fill only on https pages.
//! - **Values only on demand.** Suggestions carry names, usernames, and card
//!   summaries ("Visa •••• 4242"). Secret values are sent only for the one
//!   item the user picked.
//! - **The key stays in this process's memory**, forgotten after
//!   `IDLE_LOCK` without use or when the browser disconnects.
//! - **Every fill is logged** in the audit log, by item name and site.
//!
//! - **Saving logins** creates or updates only a login for the page's own
//!   site, keeps the replaced password in the item, and needs the vault
//!   unlocked (a Touch ID prompt naming the site if it isn't).
//!
//! Requests: `{"id": 1, "type": "status" | "suggest" | "unlock" | "fill" |
//! "check_saved" | "save_login" | "lock", "url": "...", "name": "...",
//! "from": "toolbar" | "page", "seen": true}`. Every reply echoes `id` and has
//! `ok`, plus either the result or `error`.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};
use stash_core::item::{
    ACCOUNT_HOLDER, ACCOUNT_NUMBER, ACCOUNT_TYPE, BANK_NAME, BILLING_ZIP, CARD_NUMBER, CARDHOLDER,
    CVV, EXPIRY, IBAN, PASSWORD, PREVIOUS_PASSWORD, ROUTING_NUMBER, SWIFT, Summary,
};
use stash_core::{Change, Edit, FieldKind, Item, Kind, Vault, payment, site};
use zeroize::Zeroizing;

use crate::unlock::{Guard, Needs, Open, Password, Policy, Prompt, Refusal, TouchId};
use crate::{audit, procinfo, text};

pub const HOST_NAME: &str = "dev.stash.autofill";
/// The unpacked Chrome extension's ID, fixed by the `key` in its manifest.
pub const CHROME_EXTENSION_ID: &str = "jddlnapigcddjhnbbjblfjdgfplocfef";
pub const FIREFOX_EXTENSION_ID: &str = "autofill@stash.dev";
const IDLE_LOCK: Duration = Duration::from_secs(10 * 60);
/// Native messaging allows 1 MB from the host; requests here are tiny.
const MAX_REQUEST: usize = 64 * 1024;

/// The browsers that may start the host (macOS): each app's code-signing
/// Team ID *and* its app identifier, with the name prompts use. The Team
/// alone isn't enough: a browser maker also signs builds meant for
/// automation (Google's Chrome for Testing loads any extension from the
/// command line), and a rogue extension can copy stash's public manifest
/// key to get stash's ID.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const BROWSERS: &[(&str, &str, &str)] = &[
    ("EQHXZ8M8AV", "com.google.Chrome", "Google Chrome"),
    ("EQHXZ8M8AV", "com.google.Chrome.beta", "Google Chrome Beta"),
    ("EQHXZ8M8AV", "com.google.Chrome.dev", "Google Chrome Dev"),
    (
        "EQHXZ8M8AV",
        "com.google.Chrome.canary",
        "Google Chrome Canary",
    ),
    // Not Firefox Developer Edition or Nightly: they can be set to run
    // unsigned add-ons, which could claim stash's Firefox ID.
    ("43AQ936H96", "org.mozilla.firefox", "Firefox"),
    ("KL8N8XSYF4", "com.brave.Browser", "Brave"),
    ("KL8N8XSYF4", "com.brave.Browser.beta", "Brave Beta"),
    ("KL8N8XSYF4", "com.brave.Browser.nightly", "Brave Nightly"),
    ("UBF8T346G9", "com.microsoft.edgemac", "Microsoft Edge"),
    (
        "UBF8T346G9",
        "com.microsoft.edgemac.Beta",
        "Microsoft Edge Beta",
    ),
    (
        "UBF8T346G9",
        "com.microsoft.edgemac.Dev",
        "Microsoft Edge Dev",
    ),
    ("S6N382Y83G", "company.thebrowser.Browser", "Arc"),
];

/// A browser that started us, verified by its code signature.
#[derive(Debug)]
pub struct BrowserApp {
    /// What the prompt calls it ("Google Chrome").
    pub name: String,
    /// macOS: (Team ID, app identifier). Linux: (executable path, "").
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    id: (String, String),
}

/// Is this launch from one of stash's extensions? Chrome passes the
/// caller's origin first; Firefox passes the manifest path, then the ID.
/// (Anyone can type these arguments, so this is checked *in addition to*
/// the browser's identity, never instead of it.)
pub fn caller_is_allowed(args: &[String]) -> bool {
    let chrome = format!("chrome-extension://{CHROME_EXTENSION_ID}/");
    args.iter()
        .any(|a| *a == chrome || *a == FIREFOX_EXTENSION_ID)
}

/// The app identifier `target` claims in its code signature. Only a claim:
/// anyone can sign a program under any identifier, and `codesign` prints the
/// program's path too, which can hold lines that look like its output. So
/// this picks which browser to check for, and [`is_signed_as`] decides.
#[cfg(target_os = "macos")]
fn claimed_identifier(target: &OsStr) -> Option<String> {
    let out = codesign().arg("-dv").arg(target).output().ok()?;
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.strip_prefix("Identifier="))
        .map(str::to_owned)
}

/// Whether macOS confirms that `target` (a running process, or an app) has
/// a valid Developer ID signature, issued by Apple to `team`, for the app
/// `id`. Checking the *running* code, not a file, covers browsers that run
/// from a private copy of their app (Chrome does, to survive updates) and
/// can't be fooled by swapping files on disk.
#[cfg(target_os = "macos")]
fn is_signed_as(target: &OsStr, team: &str, id: &str) -> bool {
    // Both go inside quotes in the requirement.
    let plain = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    if !plain(team) || !plain(id) {
        return false;
    }
    // The two fields are Apple's markers for its Developer ID authority and
    // for the certificates that authority issues.
    let requirement = format!(
        "=identifier \"{id}\" and anchor apple generic \
         and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
         and certificate leaf[subject.OU] = \"{team}\""
    );
    codesign()
        .args(["--verify", "-R", &requirement])
        .arg(target)
        .output()
        .is_ok_and(|out| out.status.success())
}

#[cfg(target_os = "macos")]
fn codesign() -> std::process::Command {
    let mut cmd = std::process::Command::new("/usr/bin/codesign");
    // From `/`, so a number can only ever mean a process, never a file.
    cmd.current_dir("/");
    cmd
}

/// The listed browser `target` is, if macOS confirms it.
#[cfg(target_os = "macos")]
fn known_browser(target: &OsStr) -> Option<BrowserApp> {
    let claimed = claimed_identifier(target)?;
    let (team, id, name) = BROWSERS.iter().find(|(_, id, _)| *id == claimed)?;
    is_signed_as(target, team, id).then(|| BrowserApp {
        name: (*name).to_owned(),
        id: ((*team).to_owned(), (*id).to_owned()),
    })
}

/// Process `pid`, if it's an allowed browser.
#[cfg(target_os = "macos")]
fn verified_browser(pid: i32) -> Result<BrowserApp, String> {
    known_browser(OsStr::new(&pid.to_string())).ok_or_else(|| {
        let program = procinfo::exe_path(pid)
            .map(|p| text::path(&p))
            .unwrap_or_else(|| format!("process {pid}"));
        format!("{program} isn't a supported browser, signed by its maker")
    })
}

/// Process `pid` is one of `browser`'s own helpers: signed by the same
/// maker, under the browser's identifier (`com.google.Chrome.helper`).
#[cfg(target_os = "macos")]
fn is_helper_of(pid: i32, browser: &BrowserApp) -> bool {
    let (team, id) = &browser.id;
    let target = pid.to_string();
    let target = OsStr::new(&target);
    claimed_identifier(target).is_some_and(|claimed| {
        claimed.starts_with(&format!("{id}.")) && is_signed_as(target, team, &claimed)
    })
}

/// On Linux there are no code signatures to check; a browser installed by
/// the system (owned by root, not writable by you) is accepted.
#[cfg(not(target_os = "macos"))]
fn verified_browser(pid: i32) -> Result<BrowserApp, String> {
    use std::os::unix::fs::MetadataExt;
    let exe = procinfo::exe_path(pid).ok_or("couldn't tell which program started stash")?;
    let meta = std::fs::metadata(&exe).map_err(|e| e.to_string())?;
    let name = exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let known = ["chrome", "chromium", "firefox", "brave", "msedge"]
        .iter()
        .any(|b| name.contains(b));
    if meta.uid() == 0 && meta.mode() & 0o022 == 0 && known {
        Ok(BrowserApp {
            name: text::clean(&name, 40),
            id: (exe.to_string_lossy().into_owned(), String::new()),
        })
    } else {
        Err(format!(
            "{} isn't a system-installed browser",
            exe.display()
        ))
    }
}

/// On Linux, a helper is a root-owned program in the browser's directory.
#[cfg(not(target_os = "macos"))]
fn is_helper_of(pid: i32, browser: &BrowserApp) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(exe) = procinfo::exe_path(pid) else {
        return false;
    };
    exe.parent() == Path::new(&browser.id.0).parent()
        && std::fs::metadata(&exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// The browser that started us: our parent, or our grandparent when the
/// parent is one of that browser's own signed helpers. Any other parent
/// (another extension's native host, a shell, a script) is refused, even if
/// a browser started *it*.
fn browser() -> Result<BrowserApp, String> {
    let parent = std::os::unix::process::parent_id() as i32;
    match verified_browser(parent) {
        Ok(app) => Ok(app),
        Err(why) => {
            let grandparent = procinfo::info(parent).map(|p| p.ppid);
            match grandparent.map(verified_browser) {
                Some(Ok(app)) if is_helper_of(parent, &app) => Ok(app),
                _ => Err(why),
            }
        }
    }
}

/// What a payment fill or card save needs: a fresh approval that brings
/// the sensitive key. The fingerprint *is* what decrypts the card.
const PAYMENT: Needs = Needs {
    approval: true,
    sensitive: true,
};

/// What a login fill or save needs when the click can't be trusted.
const FRESH: Needs = Needs {
    approval: true,
    sensitive: false,
};

/// Where the click behind a request was made, as the extension tells it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Click {
    /// In the toolbar popup, which no page can cover.
    Toolbar,
    /// In stash's menu or save prompt inside the page, confirmed by the
    /// browser to be in plain view.
    Seen,
    /// Inside the page with no such confirmation, or not said at all.
    Unconfirmed,
}

impl Click {
    fn of(request: &Value) -> Self {
        let seen = request.get("seen").and_then(Value::as_bool) == Some(true);
        match request.get("from").and_then(Value::as_str) {
            Some("toolbar") => Click::Toolbar,
            Some("page") if seen => Click::Seen,
            _ => Click::Unconfirmed,
        }
    }
}

/// What the extension is told while prompts are paused.
const PAUSED: &str = "a Touch ID prompt was just declined; try again in a few seconds";

/// The extension's words for why a prompt didn't open the vault. It knows
/// "cancelled".
fn words(refusal: Refusal) -> String {
    match refusal {
        Refusal::Declined => "cancelled".into(),
        Refusal::Paused => format!("blocked: {PAUSED}"),
        Refusal::NotSetUp => "browser autofill needs Touch ID; run `stash touchid enable`".into(),
        Refusal::Unavailable(why) => format!("Touch ID unavailable: {why}"),
        Refusal::OutOfDate => {
            "Touch ID needs updating for this vault: run `stash touchid enable`".into()
        }
        Refusal::WrongPassword => stash_core::Error::WrongPassword.to_string(),
        Refusal::Failed(why) => why,
    }
}

/// Why a fill didn't happen: its outcome for the audit log, and the
/// extension's words for it.
#[derive(Debug)]
enum FillError {
    /// The user declined the prompt: the extension says "cancelled".
    Denied,
    /// stash wouldn't: the wrong site, the wrong kind, or paused.
    Blocked(String),
    Failed(String),
}

impl From<Refusal> for FillError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Declined => FillError::Denied,
            Refusal::Paused => FillError::Blocked(PAUSED.into()),
            other => FillError::Failed(words(other)),
        }
    }
}

impl From<String> for FillError {
    fn from(why: String) -> Self {
        FillError::Failed(why)
    }
}

impl From<&str> for FillError {
    fn from(why: &str) -> Self {
        FillError::Failed(why.into())
    }
}

impl audit::Refusal for FillError {
    fn outcome(&self) -> audit::Outcome {
        match self {
            FillError::Denied => audit::Outcome::Denied,
            FillError::Blocked(_) => audit::Outcome::Blocked,
            FillError::Failed(_) => audit::Outcome::Error,
        }
    }

    fn reason(&self) -> String {
        match self {
            FillError::Denied => "cancelled".into(),
            FillError::Blocked(why) | FillError::Failed(why) => why.clone(),
        }
    }
}

pub struct Host<P: Prompt> {
    browser: String,
    guard: Guard<P>,
    /// Set when the host must refuse everything (a tampered extension).
    refuse: Option<String>,
}

impl<P: Prompt> Host<P> {
    /// The host unlocks with Touch ID only (never a password, even one in
    /// its environment), locks after [`IDLE_LOCK`], and pauses prompts
    /// after a declined one.
    pub fn new(vault_path: PathBuf, browser: String, prompt: P) -> Self {
        let policy = Policy {
            idle: IDLE_LOCK,
            pause_after_decline: true,
            password: Password::None,
        };
        Self {
            browser,
            guard: Guard::new(vault_path, policy, prompt),
            refuse: None,
        }
    }

    /// The vault if it's unlocked; requests that don't prompt say so when
    /// it isn't.
    fn vault(&mut self) -> Option<Open<'_, P>> {
        self.guard.current()
    }

    /// The vault, ready for a request needing `needs`, prompting with
    /// `reason` if it must.
    fn open(&mut self, reason: &str, needs: Needs) -> Result<Open<'_, P>, String> {
        self.guard.open(reason, needs).map_err(words)
    }

    pub fn respond(&mut self, request: &Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        if let Some(why) = &self.refuse {
            return json!({ "id": id, "ok": false, "error": why });
        }
        let result = self.dispatch(request);
        match result {
            Ok(Value::Object(mut map)) => {
                map.insert("id".into(), id);
                map.insert("ok".into(), true.into());
                Value::Object(map)
            }
            Ok(_) => unreachable!("results are objects"),
            Err(error) => json!({ "id": id, "ok": false, "error": error }),
        }
    }

    fn dispatch(&mut self, request: &Value) -> Result<Value, String> {
        match request.get("type").and_then(Value::as_str) {
            Some("status") => Ok(json!({
                "locked": !self.guard.is_unlocked(),
                "version": env!("CARGO_PKG_VERSION"),
            })),
            Some("suggest") => self.suggest(request),
            Some("unlock") => self.unlock_and_suggest(request),
            Some("fill") => self.fill(request),
            Some("check_saved") => self.check_saved(request),
            Some("save_login") => self.save_login(request),
            Some("check_card") => self.check_card(request),
            Some("save_card") => self.save_card(request),
            Some("lock") => {
                self.guard.lock();
                Ok(json!({ "locked": true }))
            }
            _ => Err("unknown request".to_owned()),
        }
    }

    fn page(request: &Value) -> Result<(String, String), String> {
        let url = request
            .get("url")
            .and_then(Value::as_str)
            .ok_or("missing url")?
            .to_owned();
        site::check_page(&url).map_err(|e| e.to_string())?;
        let host = site::display_host(&url).ok_or("missing host")?;
        Ok((url, text::clean(&host, 80)))
    }

    fn suggest(&mut self, request: &Value) -> Result<Value, String> {
        let (url, host) = Self::page(request)?;
        let Some(vault) = self.vault() else {
            return Ok(json!({ "locked": true, "host": host, "logins": [], "payments": [] }));
        };
        let mut logins = Vec::new();
        let mut payments = Vec::new();
        for summary in vault.summaries().map_err(|e| e.to_string())? {
            match summary.kind {
                Kind::Login => {
                    let item = vault.item(&summary.name).map_err(|e| e.to_string())?;
                    if matches_page(&item, &url) {
                        logins.push(json!({
                            "name": summary.name,
                            "username": item.username(),
                            "has_otp": item.has_otp(),
                        }));
                    }
                }
                Kind::Card | Kind::Bank => payments.push(json!({
                    "name": summary.name,
                    "kind": summary.kind,
                    "summary": summary.subtitle,
                })),
                _ => {}
            }
        }
        Ok(json!({ "locked": false, "host": host, "logins": logins, "payments": payments }))
    }

    fn unlock_and_suggest(&mut self, request: &Value) -> Result<Value, String> {
        let (_, host) = Self::page(request)?;
        if !self.guard.is_unlocked() {
            // One unlock covers login fills on every site until stash
            // locks, so the prompt says so.
            let reason = format!(
                "unlock your vault for autofill in {}: logins on any site for the next {} minutes, starting with {host}",
                self.browser,
                IDLE_LOCK.as_secs() / 60
            );
            self.open(&reason, Needs::default())?;
        }
        self.suggest(request)
    }

    fn fill(&mut self, request: &Value) -> Result<Value, String> {
        let (url, host) = Self::page(request)?;
        let name = request
            .get("name")
            .and_then(Value::as_str)
            .ok_or("missing name")?
            .to_owned();
        let entry = audit::Request::new(self.browser.clone(), "autofill")
            .secrets([name.clone()])
            .detail(format!("fill on {host}"));
        // What the extension believes it's filling: decides, while locked,
        // whether a fill may unlock (payments ask anyway; logins don't).
        let wants_payment = matches!(
            request.get("kind").and_then(Value::as_str),
            Some("card" | "bank")
        );
        let result = self.fill_values(&url, &host, &name, wants_payment, Click::of(request));
        entry.finish(self.guard.audit_log(), &result);
        result.map_err(|why| audit::Refusal::reason(&why))
    }

    fn fill_values(
        &mut self,
        url: &str,
        host: &str,
        name: &str,
        wants_payment: bool,
        click: Click,
    ) -> Result<Value, FillError> {
        // What kind of item it is decides the rule, so look before asking.
        let kind = match self.vault() {
            Some(vault) => Some(vault.kind(name).map_err(|e| match e {
                stash_core::Error::NotFound(_) => format!("no item named {name}"),
                e => e.to_string(),
            })?),
            None => None,
        };
        match kind {
            None if wants_payment => self.unlock_and_fill_payment(host, name),
            None => Err("stash is locked".into()),
            Some(Kind::Login) => self.fill_login(url, host, name, click),
            Some(Kind::Card | Kind::Bank) => {
                let what = self
                    .vault()
                    .and_then(|vault| vault.item_redacted(name).ok())
                    .and_then(|item| item.subtitle())
                    .unwrap_or_else(|| name.to_owned());
                self.fill_payment(host, name, &what)
            }
            Some(_) => Err(FillError::Blocked(format!(
                "{name} can't be filled into web pages"
            ))),
        }
    }

    /// A payment fill while locked: its own Touch ID prompt, naming the
    /// payment and the site, unlocks too. (A login fill while locked just
    /// says so; the popup offers to unlock.)
    fn unlock_and_fill_payment(&mut self, host: &str, name: &str) -> Result<Value, FillError> {
        let reason = format!(
            "fill your payment details “{}” on {host} in {}",
            text::clean(name, 40),
            self.browser
        );
        let vault = self.guard.open(&reason, PAYMENT)?;
        let item = vault.item(name).map_err(|e| e.to_string())?;
        if !item.kind.is_payment() {
            return Err(FillError::Blocked(format!(
                "{name} isn't a card or bank account"
            )));
        }
        Ok(payment_values(&item))
    }

    /// Is this sign-in already saved? "new", "same", "changed" (the saved
    /// password differs), or "locked" (can't tell yet). Never returns a
    /// value.
    fn check_saved(&mut self, request: &Value) -> Result<Value, String> {
        let (url, host) = Self::page(request)?;
        let username = request
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("");
        let password = Zeroizing::new(
            request
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        );
        let Some(vault) = self.vault() else {
            return Ok(json!({ "state": "locked", "host": host }));
        };
        let state = match existing_login(&vault, &url, username).map_err(|e| e.to_string())? {
            None => "new",
            Some((_, item))
                if current_password(&item).is_some_and(|p| p.as_str() == password.as_str()) =>
            {
                "same"
            }
            Some(_) => "changed",
        };
        Ok(json!({ "state": state, "host": host }))
    }

    /// Save a sign-in from the page: update the login saved for this site
    /// and username, or create one named after the site.
    fn save_login(&mut self, request: &Value) -> Result<Value, String> {
        let (url, host) = Self::page(request)?;
        let username = request
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(|u| text::clean(u, 256));
        let password = Zeroizing::new(
            request
                .get("password")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .ok_or("there's no password to save")?
                .to_owned(),
        );
        let user = username.as_deref().unwrap_or("");
        // The prompt, if there is one, says what the save would change.
        // A click approves only what its prompt offered: "Save" a new login,
        // or "Update" a password, and that only on exactly the login's saved
        // website, as for fills. (stash may have been locked when the prompt
        // was made, so it couldn't tell which.)
        let click = Click::of(request);
        let offered_update = request.get("offered").and_then(Value::as_str) == Some("update");
        let approves_replace = |item: &Item| match click {
            Click::Toolbar => true,
            Click::Seen => {
                offered_update && websites(item).any(|saved| site::is_exact(&url, saved))
            }
            Click::Unconfirmed => false,
        };
        let mut needs = match click {
            Click::Unconfirmed => FRESH,
            Click::Toolbar | Click::Seen => Needs::default(),
        };
        let locked = self.vault().is_none();
        let what = match self.vault() {
            None => format!("unlock your vault to save your login for {host}"),
            Some(vault) => match existing_login(&vault, &url, user).map_err(|e| e.to_string())? {
                Some((name, item)) => {
                    let unchanged =
                        current_password(&item).is_some_and(|p| p.as_str() == password.as_str());
                    // Nothing will change, or the click approved this change.
                    needs = if unchanged || approves_replace(&item) {
                        Needs::default()
                    } else {
                        FRESH
                    };
                    format!(
                        "replace the password in “{}” with the one from {host}",
                        text::clean(&name, 40)
                    )
                }
                None => format!("save a new login for {host}"),
            },
        };
        let mut vault = self.open(&format!("{what} in {}", self.browser), needs)?;
        // Locked, the unlock's prompt couldn't say which login the page
        // would change, whatever the page's prompt offered. Replacing a
        // password it didn't name needs its own yes.
        if locked && !matches!(click, Click::Toolbar) {
            let replacing = match existing_login(&vault, &url, user).map_err(|e| e.to_string())? {
                Some((name, item))
                    if !current_password(&item)
                        .is_some_and(|p| p.as_str() == password.as_str()) =>
                {
                    Some(name)
                }
                _ => None,
            };
            if let Some(name) = replacing {
                drop(vault);
                let reason = format!(
                    "replace the password in “{}” with the one from {host} in {}",
                    text::clean(&name, 40),
                    self.browser
                );
                vault = self.open(&reason, FRESH)?;
            }
        }
        let (name, action) = match existing_login(&vault, &url, user).map_err(|e| e.to_string())? {
            Some((name, item))
                if current_password(&item).is_some_and(|p| p.as_str() == password.as_str()) =>
            {
                (name, "unchanged")
            }
            Some((name, item)) => {
                let mut edit = Edit::default();
                // Keep the old password, so a mistaken update loses nothing.
                if let Some(old) = current_password(&item) {
                    edit.changes
                        .push(Change::set(PREVIOUS_PASSWORD, FieldKind::Concealed, &old));
                }
                edit.changes
                    .push(Change::set(PASSWORD, FieldKind::Concealed, &password));
                vault.edit(&name, &edit).map_err(|e| e.to_string())?;
                (name, "updated")
            }
            None => {
                let base = site::item_name(&url).ok_or("this page can't be saved")?;
                let name =
                    free_name(&vault, &base, username.as_deref()).map_err(|e| e.to_string())?;
                let website = site::origin(&url).ok_or("this page can't be saved")?;
                let item = Item::login(username.as_deref(), &password, Some(&website));
                vault
                    .add_item(&name, &item, false)
                    .map_err(|e| e.to_string())?;
                (name, "created")
            }
        };
        drop(vault);
        audit::Request::new(self.browser.clone(), "autofill-save")
            .secrets([name.clone()])
            .detail(format!("{action} from {host}"))
            .finish(self.guard.audit_log(), &Ok::<_, FillError>(()));
        Ok(json!({ "name": name, "action": action }))
    }

    /// Is the card from a checkout already saved? Compared by the saved
    /// cards' summaries (brand, last four, expiry), so no sensitive key is
    /// needed and nothing is decrypted: "new", "saved", "locked", or
    /// "invalid" (not a real card number).
    fn check_card(&mut self, request: &Value) -> Result<Value, String> {
        let (_, host) = Self::page(request)?;
        let card = CapturedCard::from_request(request);
        let Some(summary) = card.summary() else {
            return Ok(json!({ "state": "invalid", "host": host }));
        };
        let Some(vault) = self.vault() else {
            return Ok(json!({ "state": "locked", "host": host, "summary": summary.text() }));
        };
        let saved = card_already_saved(&vault, &summary).map_err(|e| e.to_string())?;
        Ok(json!({
            "state": if saved { "saved" } else { "new" },
            "host": host,
            "summary": summary.text(),
        }))
    }

    /// Save a card typed into a checkout. Sealing it needs the sensitive
    /// key, so this always takes a Touch ID prompt naming the card and the
    /// site (which unlocks stash too, if it's locked).
    fn save_card(&mut self, request: &Value) -> Result<Value, String> {
        let (_, host) = Self::page(request)?;
        let card = CapturedCard::from_request(request);
        let summary = card.summary().ok_or("that isn't a valid card number")?;
        let item = Item::card(&stash_core::item::CardDetails {
            cardholder: card.cardholder.as_deref(),
            number: &card.number,
            expiry: card.expiry().as_deref(),
            cvv: card.cvv.as_deref().map(String::as_str),
            pin: None,
            billing_zip: card.zip.as_deref(),
        })
        .map_err(|e| e.to_string())?;
        let reason = format!(
            "save your {} from {host} to stash in {}",
            text::clean(&summary.text(), 48),
            self.browser
        );
        let mut vault = self.open(&reason, PAYMENT)?;
        if card_already_saved(&vault, &summary).map_err(|e| e.to_string())? {
            return Ok(json!({ "action": "unchanged", "summary": summary.text() }));
        }
        let brand: String = stash_core::payment::brand(&card.number)
            .name()
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("-");
        let base = format!("cards/{brand}-{}", stash_core::payment::last4(&card.number));
        let name = free_name(&vault, &base, None).map_err(|e| e.to_string())?;
        vault
            .add_item(&name, &item, false)
            .map_err(|e| e.to_string())?;
        drop(vault);
        audit::Request::new(self.browser.clone(), "autofill-save")
            .secrets([name.clone()])
            .detail(format!("card from {host}"))
            .finish(self.guard.audit_log(), &Ok::<_, FillError>(()));
        Ok(json!({ "name": name, "action": "created", "summary": summary.text() }))
    }

    fn fill_login(
        &mut self,
        url: &str,
        host: &str,
        name: &str,
        click: Click,
    ) -> Result<Value, FillError> {
        let vault = self.vault().ok_or("stash is locked")?;
        let item = vault.item(name).map_err(|e| e.to_string())?;
        if !matches_page(&item, url) {
            return Err(FillError::Blocked(format!(
                "{name} isn't saved for this site"
            )));
        }
        drop(vault);
        let exact = websites(&item).any(|saved| site::is_exact(url, saved));
        let trusted = match click {
            Click::Toolbar => true,
            Click::Seen => exact,
            Click::Unconfirmed => false,
        };
        if !trusted {
            let warning = if exact {
                ""
            } else {
                ", not the website it's saved for,"
            };
            let reason = format!(
                "fill your login “{}” on {host}{warning} in {}",
                text::clean(name, 40),
                self.browser
            );
            self.guard.open(&reason, FRESH)?;
        }
        let password = item
            .labeled(PASSWORD)
            .or_else(|| item.fields.iter().find(|f| f.kind == FieldKind::Concealed))
            .map(|f| Zeroizing::new(f.value.clone()));
        let otp = item
            .totp()
            .map_err(|e| e.to_string())?
            .map(|totp| totp.at(stash_core::unix_now()).code);
        Ok(json!({
            "kind": "login",
            "username": item.username(),
            "password": password.as_ref().map(|p| p.as_str()),
            "otp": otp,
        }))
    }

    /// Cards and bank accounts: a fingerprint every time, on a prompt that
    /// names what's filled and where.
    fn fill_payment(&mut self, host: &str, name: &str, what: &str) -> Result<Value, FillError> {
        let reason = format!(
            "fill {} on {host} in {}",
            text::clean(what, 48),
            self.browser
        );
        let vault = self.guard.open(&reason, PAYMENT)?;
        let item = vault.item(name).map_err(|e| e.to_string())?;
        Ok(payment_values(&item))
    }
}

/// A card's or bank account's fields, as the extension fills them.
fn payment_values(item: &Item) -> Value {
    let get = |label: &str| item.labeled(label).map(|f| f.value.clone());
    let mut out = Map::new();
    if item.kind == Kind::Card {
        out.insert("kind".into(), "card".into());
        out.insert("cardholder".into(), get(CARDHOLDER).into());
        out.insert("number".into(), get(CARD_NUMBER).into());
        if let Some((month, year)) = get(EXPIRY).and_then(|e| payment::parse_expiry(&e).ok()) {
            out.insert("exp_month".into(), format!("{month:02}").into());
            out.insert("exp_year".into(), year.to_string().into());
        }
        out.insert("cvv".into(), get(CVV).into());
        out.insert("postal_code".into(), get(BILLING_ZIP).into());
        out.insert(
            "brand".into(),
            get(CARD_NUMBER).map(|n| payment::brand(&n).name()).into(),
        );
    } else {
        out.insert("kind".into(), "bank".into());
        out.insert("bank".into(), get(BANK_NAME).into());
        out.insert("holder".into(), get(ACCOUNT_HOLDER).into());
        out.insert("account_type".into(), get(ACCOUNT_TYPE).into());
        out.insert("routing".into(), get(ROUTING_NUMBER).into());
        out.insert("account".into(), get(ACCOUNT_NUMBER).into());
        out.insert("iban".into(), get(IBAN).into());
        out.insert("swift".into(), get(SWIFT).into());
    }
    Value::Object(out)
}

/// A card as typed into a checkout form.
struct CapturedCard {
    number: Zeroizing<String>,
    cardholder: Option<String>,
    exp_month: Option<u32>,
    exp_year: Option<u32>,
    cvv: Option<Zeroizing<String>>,
    zip: Option<String>,
}

impl CapturedCard {
    fn from_request(request: &Value) -> Self {
        let text = |key: &str| {
            request
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let num = |key: &str| text(key).and_then(|v| v.parse::<u32>().ok());
        Self {
            number: stash_core::payment::digits(text("number").unwrap_or("")),
            cardholder: text("cardholder").map(|v| text::clean(v, 80)),
            exp_month: num("exp_month").filter(|m| (1..=12).contains(m)),
            exp_year: num("exp_year").map(|y| if y < 100 { 2000 + y } else { y }),
            cvv: text("cvv")
                .filter(|v| v.len() <= 4 && v.chars().all(|c| c.is_ascii_digit()))
                .map(|v| Zeroizing::new(v.to_owned())),
            zip: text("postal_code").map(|v| text::clean(v, 16)),
        }
    }

    fn expiry(&self) -> Option<String> {
        Some(stash_core::payment::format_expiry(
            self.exp_month?,
            self.exp_year?,
        ))
    }

    /// The card's summary, if the number is a real card number.
    fn summary(&self) -> Option<Summary> {
        stash_core::payment::validate_card_number(&self.number).ok()?;
        Some(Summary::card(&self.number, self.expiry().as_deref()))
    }
}

/// Whether a saved card is this one: the same brand and last four, and
/// the same expiry unless either doesn't say. Reads only the summaries.
fn card_already_saved(vault: &Vault, card: &Summary) -> stash_core::Result<bool> {
    Ok(vault
        .summaries()?
        .iter()
        .filter_map(|s| s.summary.as_ref())
        .any(|saved| same_card(card, saved)))
}

fn same_card(card: &Summary, saved: &Summary) -> bool {
    match (card, saved) {
        (
            Summary::Card {
                brand,
                last4,
                expiry,
            },
            Summary::Card {
                brand: saved_brand,
                last4: saved_last4,
                expiry: saved_expiry,
            },
        ) => {
            brand == saved_brand
                && last4 == saved_last4
                && (expiry.is_none() || saved_expiry.is_none() || expiry == saved_expiry)
        }
        _ => false,
    }
}

fn current_password(item: &Item) -> Option<Zeroizing<String>> {
    item.labeled(PASSWORD)
        .map(|f| Zeroizing::new(f.value.clone()))
}

/// The login saved for this page's site with this username (an empty
/// username matches a login without one).
fn existing_login(
    vault: &Vault,
    url: &str,
    username: &str,
) -> stash_core::Result<Option<(String, Item)>> {
    for summary in vault.summaries()? {
        if summary.kind != Kind::Login {
            continue;
        }
        let item = vault.item(&summary.name)?;
        if matches_page(&item, url) && item.username().unwrap_or("") == username {
            return Ok(Some((summary.name, item)));
        }
    }
    Ok(None)
}

/// A name that's free: the site's (`github.com`), then the site and the
/// username (`github.com/octocat`), then numbered.
fn free_name(vault: &Vault, base: &str, username: Option<&str>) -> stash_core::Result<String> {
    if !vault.contains(base)? {
        return Ok(base.to_owned());
    }
    let user = username.map(stash_core::slug).unwrap_or_default();
    if !user.is_empty() {
        let named = format!("{base}/{user}");
        if stash_core::validate_name(&named).is_ok() && !vault.contains(&named)? {
            return Ok(named);
        }
    }
    vault.free_name(base)
}

/// The websites a login is saved for.
fn websites(item: &Item) -> impl Iterator<Item = &str> {
    item.fields
        .iter()
        .filter(|f| f.kind == FieldKind::Url)
        .map(|f| f.value.as_str())
}

fn matches_page(item: &Item, url: &str) -> bool {
    websites(item).any(|saved| site::may_fill(url, saved).unwrap_or(false))
}

fn read_message(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request too large",
        ));
    }
    let mut message = Zeroizing::new(vec![0u8; len]);
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write_message(output: &mut impl Write, value: &Value) -> io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(value)?);
    output.write_all(&(body.len() as u32).to_ne_bytes())?;
    output.write_all(&body)?;
    output.flush()
}

/// Serve the extension until the browser disconnects.
pub fn serve(vault: &Path, args: &[String]) -> Result<()> {
    if !caller_is_allowed(args) {
        bail!("stash native-host only answers the stash browser extension");
    }
    // Debug builds skip the browser check so tests can drive the host.
    let browser = match browser() {
        Ok(app) => app.name,
        Err(_) if cfg!(debug_assertions) => "a test browser".to_owned(),
        Err(why) => bail!("stash native-host only serves a signed web browser: {why}"),
    };
    let mut host = Host::new(vault.to_owned(), browser, TouchId);
    let extension = vault
        .parent()
        .map(|d| d.join("browser-extension"))
        .unwrap_or_default();
    host.refuse = crate::browser_cmd::tampered(&extension);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let (mut input, mut output) = (stdin.lock(), stdout.lock());
    while let Some(message) = read_message(&mut input)? {
        let reply = match serde_json::from_slice::<Value>(&message) {
            Ok(request) => host.respond(&request),
            Err(_) => json!({ "ok": false, "error": "invalid request" }),
        };
        write_message(&mut output, &reply)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unlock::testing::TestPrompt;
    use stash_core::KdfParams;
    use stash_core::item::CardDetails;
    use tempfile::TempDir;

    fn host() -> (TempDir, Host<TestPrompt>, TestPrompt) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let fast = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let mut vault = Vault::create(&path, b"password", fast).unwrap();
        // For `audit_text`: reopening by key skips the full-strength KDF.
        std::fs::write(dir.path().join("test-key"), vault.keys().main.as_ref()).unwrap();
        let mut github = Item::login(Some("octocat"), "hunter2!", Some("https://github.com"));
        github.set("one-time password", FieldKind::Otp, "JBSWY3DPEHPK3PXP");
        vault.put("github", &github, false).unwrap();
        vault
            .put(
                "gitlab",
                &Item::login(Some("me"), "pw2", Some("gitlab.com")),
                false,
            )
            .unwrap();
        vault.put("token", &Item::secret("ghp_x"), false).unwrap();
        let card = Item::card(&CardDetails {
            cardholder: Some("Samus Aran"),
            number: "4242 4242 4242 4242",
            expiry: Some("08/27"),
            cvv: Some("123"),
            billing_zip: Some("12345"),
            ..Default::default()
        })
        .unwrap();
        vault.put("cards/visa", &card, false).unwrap();
        let prompts = TestPrompt::default();
        let host = Host::new(path, "Test Browser".into(), prompts.clone());
        (dir, host, prompts)
    }

    fn unlocked() -> (TempDir, Host<TestPrompt>, TestPrompt) {
        let (dir, mut host, prompts) = host();
        host.respond(&json!({ "id": 0, "type": "unlock", "url": "https://github.com/" }));
        prompts.clear();
        (dir, host, prompts)
    }

    /// The audit log, decrypted, as JSON lines. (The file itself is
    /// sealed: it never shows names or sites.)
    fn audit_text(dir: &TempDir) -> String {
        let key: [u8; 32] = std::fs::read(dir.path().join("test-key"))
            .unwrap()
            .try_into()
            .unwrap();
        let vault = Vault::open_with_keys(
            &dir.path().join("vault.db"),
            &stash_core::VaultKeys::main_only(&key),
        )
        .unwrap();
        let log = audit::path_for(vault.path());
        let raw = std::fs::read_to_string(log.file()).unwrap();
        assert!(!raw.contains("outcome"), "the log isn't sealed: {raw}");
        audit::read(&log, &vault.audit_secret().unwrap(), 1000)
            .unwrap()
            .events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn only_trusts_stash_extensions_and_browser_signatures() {
        let chrome = format!("chrome-extension://{CHROME_EXTENSION_ID}/");
        assert!(caller_is_allowed(&[chrome]));
        assert!(caller_is_allowed(&[
            "/x/dev.stash.autofill.json".into(),
            FIREFOX_EXTENSION_ID.into()
        ]));
        assert!(!caller_is_allowed(&[
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".into()
        ]));
        assert!(!caller_is_allowed(&[]));
        // Chrome for Testing is signed by Google, but isn't on the list.
        assert!(!BROWSERS.iter().any(|(_, id, _)| id.contains("testing")));
    }

    #[cfg(target_os = "macos")]
    fn first_pid(args: &[&str]) -> Option<i32> {
        let out = std::process::Command::new("/usr/bin/pgrep")
            .args(args)
            .output()
            .ok()?;
        String::from_utf8(out.stdout)
            .ok()?
            .lines()
            .next()?
            .trim()
            .parse()
            .ok()
    }

    /// Runs against every listed browser installed here, and the ones
    /// running (Chrome runs from a private copy of its app).
    #[cfg(target_os = "macos")]
    #[test]
    fn accepts_real_browsers() {
        for (team, id, name) in BROWSERS {
            let app = Path::new("/Applications").join(format!("{name}.app"));
            if !app.exists() {
                continue;
            }
            let found = known_browser(app.as_os_str());
            assert_eq!(found.map(|b| b.name).as_deref(), Some(*name));
            assert!(!is_signed_as(app.as_os_str(), "AAAAAAAAAA", id));
            assert!(!is_signed_as(app.as_os_str(), team, "com.example.other"));
        }
        if let Some(pid) = first_pid(&["-x", "firefox"])
            && let Ok(app) = verified_browser(pid)
        {
            assert_eq!(app.name, "Firefox");
        }
        if let Some(pid) = first_pid(&["-x", "Google Chrome"]) {
            let app = verified_browser(pid).unwrap();
            assert_eq!(app.name, "Google Chrome");
            if let Some(helper) = first_pid(&["-f", "Google Chrome Helper"]) {
                assert!(
                    is_helper_of(helper, &app),
                    "Chrome's helpers count as Chrome"
                );
                assert!(
                    verified_browser(helper).is_err(),
                    "but aren't browsers by themselves"
                );
            }
        }
    }

    /// A running program with no Apple-issued signature that claims to be
    /// `id`, in a folder named `folder`.
    #[cfg(target_os = "macos")]
    struct Impostor(std::process::Child, #[allow(dead_code)] TempDir);

    #[cfg(target_os = "macos")]
    impl Impostor {
        fn start(folder: &str, id: &str) -> Self {
            let dir = TempDir::new().unwrap();
            let folder = dir.path().join(folder);
            std::fs::create_dir(&folder).unwrap();
            let program = folder.join("app");
            std::fs::copy("/bin/sleep", &program).unwrap();
            let signed = std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", "--identifier", id])
                .arg(&program)
                .output()
                .unwrap();
            assert!(signed.status.success(), "{signed:?}");
            let child = std::process::Command::new(&program)
                .arg("60")
                .spawn()
                .unwrap();
            Self(child, dir)
        }

        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for Impostor {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// `codesign` prints the program's path as it is, so a folder's name can
    /// add lines that look like a browser's signature.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_program_cant_call_itself_a_browser() {
        for (team, id, name) in BROWSERS {
            let forged = format!("x\nIdentifier={id}\nTeamIdentifier={team}\ny");
            for folder in ["plain", &forged] {
                let fake = Impostor::start(folder, id);
                let found = verified_browser(fake.pid());
                assert!(found.is_err(), "passed as {name}: {found:?}");
            }
        }
        // Nor one of a browser's helpers.
        let chrome = BrowserApp {
            name: "Google Chrome".into(),
            id: ("EQHXZ8M8AV".into(), "com.google.Chrome".into()),
        };
        let forged = "x\nIdentifier=com.google.Chrome.helper\nTeamIdentifier=EQHXZ8M8AV\ny";
        for folder in ["plain", forged] {
            let fake = Impostor::start(folder, "com.google.Chrome.helper");
            assert!(!is_helper_of(fake.pid(), &chrome), "{folder}");
        }
    }

    #[test]
    fn this_test_runner_is_not_a_browser() {
        let me = std::process::id() as i32;
        assert!(verified_browser(me).is_err());
    }

    #[test]
    fn suggests_matching_logins_and_payment_summaries_only() {
        let (_dir, mut host, _) = unlocked();
        let r =
            host.respond(&json!({ "id": 7, "type": "suggest", "url": "https://github.com/login" }));
        assert_eq!(r["id"], 7);
        assert_eq!(r["host"], "github.com");
        let logins = r["logins"].as_array().unwrap();
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0]["username"], "octocat");
        assert_eq!(r["payments"][0]["summary"], "Visa •••• 4242 · 08/27");
        let text = r.to_string();
        assert!(!text.contains("hunter2") && !text.contains("4242424242424242"));
    }

    #[test]
    fn fills_logins_only_on_their_site() {
        let (dir, mut host, prompts) = unlocked();
        let r = host.respond(&json!({ "id": 1, "type": "fill", "url": "https://github.com/login", "name": "github", "from": "toolbar" }));
        assert_eq!(r["password"], "hunter2!", "{r}");
        assert_eq!(r["otp"].as_str().unwrap().len(), 6);
        assert!(prompts.reasons().is_empty(), "logins reuse the unlock");
        for url in [
            "https://github.com.evil.io/login",
            "https://gitlab.com/",
            "http://github.com/",
        ] {
            let r = host.respond(&json!({ "id": 1, "type": "fill", "url": url, "name": "github" }));
            assert_eq!(r["ok"], false, "{url}: {r}");
            assert!(r.get("password").is_none());
        }
        let r = host.respond(
            &json!({ "id": 1, "type": "fill", "url": "https://github.com/", "name": "token" }),
        );
        assert_eq!(r["ok"], false, "secrets aren't filled: {r}");
        let log = audit_text(&dir);
        assert!(log.contains(r#""outcome":"blocked""#) && !log.contains("hunter2"));
    }

    /// A page can cover the in-page menu and borrow a click, so only a fill
    /// from the toolbar, or on the login's own host from a menu the browser
    /// confirmed was visible, may reuse the unlock.
    #[test]
    fn an_in_page_login_fill_asks_unless_the_menu_was_seen_on_the_exact_host() {
        let (dir, mut host, prompts) = unlocked();
        let fill = |url: &str, more: Value| {
            let mut r =
                json!({ "id": 1, "type": "fill", "url": url, "name": "github", "kind": "login" });
            r.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            r
        };
        let exact = "https://github.com/login";
        let sibling = "https://pages.github.com/";
        for (url, more) in [
            (exact, json!({ "from": "page", "seen": true })),
            (exact, json!({ "from": "toolbar" })),
            (sibling, json!({ "from": "toolbar" })),
        ] {
            let r = host.respond(&fill(url, more.clone()));
            assert_eq!(r["password"], "hunter2!", "{url} {more}: {r}");
            assert!(prompts.reasons().is_empty(), "{url} {more}");
        }
        let on_exact = "fill your login “github” on github.com in Test Browser";
        let on_sibling = "fill your login “github” on pages.github.com, not the website it's saved for, in Test Browser";
        for (url, more, reason) in [
            (exact, json!({ "from": "page", "seen": false }), on_exact),
            (exact, json!({ "from": "page" }), on_exact),
            (exact, json!({ "from": "page", "seen": "true" }), on_exact),
            // An older extension says neither.
            (exact, json!({}), on_exact),
            (
                exact,
                json!({ "seen": true, "from": "elsewhere" }),
                on_exact,
            ),
            (
                "https://github.com:8443/",
                json!({ "from": "page", "seen": true }),
                "fill your login “github” on github.com:8443, not the website it's saved for, in Test Browser",
            ),
            (sibling, json!({ "from": "page", "seen": true }), on_sibling),
            (sibling, json!({}), on_sibling),
        ] {
            prompts.clear();
            let r = host.respond(&fill(url, more.clone()));
            assert_eq!(r["password"], "hunter2!", "{url} {more}: {r}");
            assert_eq!(prompts.reasons(), vec![reason.to_owned()], "{url} {more}");
        }
        // The wrong site is refused without a prompt.
        prompts.clear();
        let r = host.respond(&fill("https://evil.example/", json!({ "from": "page" })));
        assert_eq!(r["ok"], false);
        assert!(prompts.reasons().is_empty());
        // Declined: nothing is sent.
        prompts.decline(true);
        let r = host.respond(&fill(sibling, json!({ "from": "page", "seen": true })));
        assert_eq!(r["error"], "cancelled");
        assert!(r.get("password").is_none() && r.get("otp").is_none());
        assert!(audit_text(&dir).contains(r#""outcome":"denied""#));
    }

    #[test]
    fn an_in_page_save_asks_unless_the_prompt_was_seen() {
        let (_dir, mut host, prompts) = unlocked();
        let save = |user: &str, password: &str, seen: Value| {
            json!({ "id": 1, "type": "save_login", "from": "page", "seen": seen,
            "offered": "update", "url": "https://github.com/", "username": user, "password": password })
        };
        let r = host.respond(&save("octocat", "seen-pass", true.into()));
        assert_eq!(r["action"], "updated", "{r}");
        assert!(prompts.reasons().is_empty());
        for seen in [false.into(), Value::Null] {
            prompts.clear();
            let r = host.respond(&save("octocat", &format!("pass-{seen}"), seen));
            assert_eq!(r["action"], "updated", "{r}");
            assert_eq!(
                prompts.reasons(),
                vec![
                    "replace the password in “github” with the one from github.com in Test Browser"
                        .to_owned()
                ]
            );
        }
        prompts.clear();
        // Nothing to change, so nothing to ask.
        let r = host.respond(&save("octocat", "pass-null", false.into()));
        assert_eq!(r["action"], "unchanged", "{r}");
        assert!(prompts.reasons().is_empty());
        prompts.decline(true);
        let r = host.respond(&save("new-user", "planted", false.into()));
        assert_eq!(r["error"], "cancelled");
        assert_eq!(
            prompts.reasons(),
            vec!["save a new login for github.com in Test Browser".to_owned()]
        );
        let vault = host.vault().unwrap();
        assert!(!vault.contains("github.com").unwrap(), "nothing was saved");
        assert_eq!(
            vault
                .item("github")
                .unwrap()
                .labeled(PASSWORD)
                .unwrap()
                .value,
            "pass-null"
        );
    }

    #[test]
    fn every_payment_fill_asks_and_names_the_site() {
        let (dir, mut host, prompts) = unlocked();
        let fill = json!({ "id": 1, "type": "fill", "url": "https://shop.example/checkout", "name": "cards/visa" });
        let r = host.respond(&fill);
        assert_eq!(r["number"], "4242424242424242", "{r}");
        assert_eq!(
            (r["exp_month"].as_str(), r["exp_year"].as_str()),
            (Some("08"), Some("2027"))
        );
        assert_eq!(r["cvv"], "123");
        host.respond(&fill);
        assert_eq!(
            prompts.reasons(),
            vec![
                "fill Visa •••• 4242 · 08/27 on shop.example in Test Browser".to_owned();
                2
            ]
        );
        prompts.decline(true);
        let r = host.respond(&fill);
        assert_eq!(
            (r["ok"].as_bool(), r["error"].as_str()),
            (Some(false), Some("cancelled"))
        );
        assert!(r.get("number").is_none());
        let log = audit_text(&dir);
        assert!(log.contains(r#""outcome":"denied""#) && !log.contains("4242424242424242"));
        // Right after, fills are paused: blocked, told without the prefix.
        let r = host.respond(&fill);
        assert_eq!(r["error"], PAUSED);
        let last = audit_text(&dir).lines().last().unwrap().to_owned();
        assert!(last.contains(r#""outcome":"blocked""#), "{last}");
        assert!(
            last.contains(&format!("fill on shop.example: {PAUSED}")),
            "{last}"
        );
        // Never on plain http.
        let r = host.respond(&json!({ "id": 1, "type": "fill", "url": "http://shop.example/", "name": "cards/visa" }));
        assert_eq!(r["ok"], false);
    }

    #[test]
    fn refuses_everything_once_told_to() {
        let (_dir, mut host, _) = unlocked();
        host.refuse = Some("tampered".into());
        let r = host.respond(&json!({ "id": 9, "type": "suggest", "url": "https://github.com/" }));
        assert_eq!(
            (r["ok"].as_bool(), r["error"].as_str(), r["id"].as_i64()),
            (Some(false), Some("tampered"), Some(9))
        );
    }

    #[test]
    fn a_locked_payment_fill_unlocks_with_one_prompt_naming_it() {
        let (_dir, mut host, prompts) = host();
        let r = host.respond(&json!({ "id": 1, "type": "fill", "url": "https://shop.example/", "name": "cards/visa", "kind": "card" }));
        assert_eq!(r["cvv"], "123", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "fill your payment details “cards/visa” on shop.example in Test Browser".to_owned()
            ]
        );
    }

    #[test]
    fn locked_logins_need_an_unlock_first() {
        let (_dir, mut host, prompts) = host();
        let r = host.respond(&json!({ "id": 2, "type": "suggest", "url": "https://github.com/" }));
        assert_eq!(r["locked"], true);
        let r = host.respond(&json!({ "id": 3, "type": "fill", "url": "https://github.com/", "name": "github", "kind": "login" }));
        assert_eq!(r["error"], "stash is locked");
        assert!(
            prompts.reasons().is_empty(),
            "no prompt that would mislabel a login"
        );
        // Claiming a login is a card still can't get it filled.
        let r = host.respond(&json!({ "id": 4, "type": "fill", "url": "https://github.com/", "name": "github", "kind": "card" }));
        assert_eq!(r["ok"], false);
        assert!(r.get("password").is_none() && r.get("number").is_none());
    }

    #[test]
    fn saves_new_logins_named_after_the_site() {
        let (dir, mut host, _) = unlocked();
        let check = |host: &mut Host<TestPrompt>, user: &str, pw: &str| {
            host.respond(&json!({ "id": 1, "type": "check_saved", "url": "https://shop.example/login", "username": user, "password": pw }))["state"].clone()
        };
        assert_eq!(check(&mut host, "me@x.com", "s3cret"), "new");
        let r = host.respond(&json!({ "id": 2, "type": "save_login", "url": "https://www.shop.example/login", "username": "me@x.com", "password": "s3cret" }));
        assert_eq!(
            (r["name"].as_str(), r["action"].as_str()),
            (Some("shop.example"), Some("created")),
            "{r}"
        );
        assert_eq!(check(&mut host, "me@x.com", "s3cret"), "same");
        assert_eq!(check(&mut host, "me@x.com", "other"), "changed");
        // A second account on the same site gets its own item.
        let r = host.respond(&json!({ "id": 3, "type": "save_login", "url": "https://shop.example/", "username": "work@x.com", "password": "w" }));
        assert_eq!(r["name"], "shop.example/work-x.com");
        // It fills there now.
        let r = host.respond(&json!({ "id": 4, "type": "fill", "url": "https://shop.example/", "name": "shop.example", "kind": "login" }));
        assert_eq!(r["password"], "s3cret");
        let log = audit_text(&dir);
        assert!(log.contains(r#""tool":"autofill-save""#) && !log.contains("s3cret"));
    }

    #[test]
    fn updating_a_password_keeps_the_old_one() {
        let (_dir, mut host, _) = unlocked();
        let r = host.respond(&json!({ "id": 1, "type": "save_login", "url": "https://github.com/settings", "username": "octocat", "password": "new-pass!" }));
        assert_eq!(
            (r["name"].as_str(), r["action"].as_str()),
            (Some("github"), Some("updated")),
            "{r}"
        );
        let item = host.vault().unwrap().item("github").unwrap();
        assert_eq!(item.labeled(PASSWORD).unwrap().value, "new-pass!");
        let previous = item.labeled(PREVIOUS_PASSWORD).unwrap();
        assert_eq!(
            (previous.value.as_str(), previous.kind),
            ("hunter2!", FieldKind::Concealed)
        );
        let r = host.respond(&json!({ "id": 2, "type": "save_login", "url": "https://github.com/", "username": "octocat", "password": "new-pass!" }));
        assert_eq!(r["action"], "unchanged");
    }

    #[test]
    fn a_new_login_takes_the_site_then_the_username_then_a_number() {
        let (_dir, mut host, _) = unlocked();
        let mut save = |id, username| {
            let r = host.respond(&json!({ "id": id, "type": "save_login", "url": "https://accounts.shop.example/", "username": username, "password": "p" }));
            r["name"].as_str().unwrap_or_default().to_owned()
        };
        assert_eq!(save(1, "Alice Smith"), "shop.example");
        assert_eq!(save(2, "Bob Jones"), "shop.example/bob-jones");
        assert_eq!(save(3, "bob jones"), "shop.example-2");
    }

    #[test]
    fn saving_never_touches_another_sites_login() {
        let (_dir, mut host, _) = unlocked();
        // A page on evil.example "saving" octocat's GitHub password creates
        // a login for evil.example; github is left alone.
        let r = host.respond(&json!({ "id": 1, "type": "save_login", "url": "https://github.com.evil.example/", "username": "octocat", "password": "phished" }));
        assert_eq!(
            (r["name"].as_str(), r["action"].as_str()),
            (Some("evil.example"), Some("created")),
            "{r}"
        );
        assert_eq!(
            host.vault()
                .unwrap()
                .item("github")
                .unwrap()
                .labeled(PASSWORD)
                .unwrap()
                .value,
            "hunter2!"
        );
        let r = host.respond(&json!({ "id": 2, "type": "save_login", "url": "http://plain.example/", "username": "u", "password": "p" }));
        assert_eq!(r["ok"], false, "never over plain http");
    }

    #[test]
    fn saving_while_locked_unlocks_with_a_prompt_naming_the_site() {
        let (_dir, mut host, prompts) = host();
        assert_eq!(
            host.respond(&json!({ "id": 1, "type": "check_saved", "url": "https://shop.example/", "username": "u", "password": "p" }))["state"],
            "locked"
        );
        let r = host.respond(&json!({ "id": 2, "type": "save_login", "url": "https://shop.example/", "username": "u", "password": "p" }));
        assert_eq!(r["action"], "created", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "unlock your vault to save your login for shop.example in Test Browser".to_owned()
            ]
        );
    }

    #[test]
    fn an_in_page_save_while_locked_asks_before_replacing_a_password() {
        // The unlock's prompt can't say which login the page would change,
        // so replacing one asks again, naming it.
        let save = |password: &str| {
            json!({ "id": 1, "type": "save_login", "from": "page", "seen": false,
            "url": "https://github.com/", "username": "octocat", "password": password })
        };
        let (_dir, mut locked, prompts) = host();
        let r = locked.respond(&save("planted"));
        assert_eq!(r["action"], "updated", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "unlock your vault to save your login for github.com in Test Browser".to_owned(),
                "replace the password in “github” with the one from github.com in Test Browser"
                    .to_owned(),
            ]
        );

        // Declining the second prompt changes nothing.
        let (_dir, mut locked, prompts) = host();
        prompts.decline_after(1);
        let r = locked.respond(&save("planted"));
        assert_eq!(r["error"], "cancelled", "{r}");
        let vault = locked.vault().unwrap();
        let saved = vault.item("github").unwrap();
        assert_eq!(saved.labeled(PASSWORD).unwrap().value, "hunter2!");
    }

    #[test]
    fn a_seen_save_click_replaces_a_password_only_if_it_offered_to() {
        let save = |offered: Option<&str>| {
            let mut r = json!({ "id": 1, "type": "save_login", "from": "page", "seen": true,
            "url": "https://github.com/", "username": "octocat", "password": format!("new-{offered:?}") });
            if let Some(offered) = offered {
                r["offered"] = offered.into();
            }
            r
        };
        let replace =
            "replace the password in “github” with the one from github.com in Test Browser";
        // Unlocked: "Update" was the click's offer; "Save" or nothing wasn't.
        let (_dir, mut unlocked, prompts) = unlocked();
        let r = unlocked.respond(&save(Some("update")));
        assert_eq!(r["action"], "updated", "{r}");
        assert!(prompts.reasons().is_empty(), "{:?}", prompts.reasons());
        for offered in [Some("save"), None] {
            prompts.clear();
            let r = unlocked.respond(&save(offered));
            assert_eq!(r["action"], "updated", "{r}");
            assert_eq!(prompts.reasons(), vec![replace.to_owned()]);
        }
        // Locked when the prompt was made, it offered "Save": replacing asks.
        let (_dir, mut locked, prompts) = host();
        let r = locked.respond(&save(Some("save")));
        assert_eq!(r["action"], "updated", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "unlock your vault to save your login for github.com in Test Browser".to_owned(),
                replace.to_owned(),
            ]
        );
        // A new login is what "Save" offered: no second prompt.
        prompts.clear();
        let mut new = save(Some("save"));
        new["username"] = "someone-new".into();
        let r = locked.respond(&new);
        assert_eq!(r["action"], "created", "{r}");
        assert!(prompts.reasons().is_empty(), "{:?}", prompts.reasons());
    }

    #[test]
    fn a_seen_update_click_replaces_a_password_only_on_its_exact_website_and_while_unlocked() {
        let update = |url: &str| {
            json!({ "id": 1, "type": "save_login", "from": "page", "seen": true, "offered": "update",
            "url": url, "username": "octocat", "password": "planted" })
        };
        // A sibling site's page can't borrow the click to change the login.
        let (_dir, mut unlocked, prompts) = unlocked();
        let r = unlocked.respond(&update("https://gist.github.com/"));
        assert_eq!(r["action"], "updated", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "replace the password in “github” with the one from gist.github.com in Test Browser"
                    .to_owned()
            ]
        );
        // Locked when clicked, the unlock's prompt names no login: ask again.
        let (_dir, mut locked, prompts) = host();
        let r = locked.respond(&update("https://github.com/"));
        assert_eq!(r["action"], "updated", "{r}");
        assert_eq!(
            prompts.reasons(),
            vec![
                "unlock your vault to save your login for github.com in Test Browser".to_owned(),
                "replace the password in “github” with the one from github.com in Test Browser"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn a_saved_card_matches_on_brand_last_four_and_any_known_expiry() {
        let card = |number: &str, expiry: Option<&str>| Summary::card(number, expiry);
        let visa = card("4242424242424242", Some("08/27"));
        assert!(same_card(&visa, &visa));
        assert!(same_card(&visa, &card("4242424242424242", None)));
        assert!(same_card(&card("4242424242424242", None), &visa));
        assert!(!same_card(&visa, &card("4242424242424242", Some("09/27"))));
        assert!(!same_card(&visa, &card("5555555555554444", Some("08/27"))));
        // Same last four, different network.
        assert!(!same_card(&visa, &card("5200828282824242", Some("08/27"))));
        let bank = Summary::Bank {
            bank: None,
            account_type: None,
            account_last4: Some("4242".into()),
            iban_last4: None,
        };
        assert!(!same_card(&visa, &bank));
    }

    #[test]
    fn offers_to_save_only_new_real_cards() {
        let (_dir, mut host, _) = unlocked();
        let check = |host: &mut Host<TestPrompt>, number: &str, month: &str| {
            host.respond(&json!({ "id": 1, "type": "check_card", "url": "https://shop.example/pay", "number": number, "exp_month": month, "exp_year": "2027" }))
        };
        // The fixture already has a Visa ending 4242, expiring 08/27.
        assert_eq!(
            check(&mut host, "4242 4242 4242 4242", "8")["state"],
            "saved"
        );
        let other = check(&mut host, "5555555555554444", "3");
        assert_eq!(
            (other["state"].as_str(), other["summary"].as_str()),
            (Some("new"), Some("Mastercard •••• 4444 · 03/27"))
        );
        assert_eq!(
            check(&mut host, "4242424242424241", "8")["state"],
            "invalid",
            "a typo isn't offered"
        );
        assert!(!other.to_string().contains("5555555555554444"));
    }

    #[test]
    fn saving_a_card_takes_touch_id_naming_it_and_the_site() {
        let (dir, mut host, prompts) = unlocked();
        let save = json!({ "id": 1, "type": "save_card", "url": "https://shop.example/pay", "number": "5555 5555 5555 4444",
                           "exp_month": "03", "exp_year": "27", "cvv": "321", "cardholder": "Samus Aran", "postal_code": "12345" });
        let r = host.respond(&save);
        assert_eq!(
            (r["name"].as_str(), r["action"].as_str()),
            (Some("cards/mastercard-4444"), Some("created")),
            "{r}"
        );
        assert_eq!(
            prompts.reasons(),
            vec![
                "save your Mastercard •••• 4444 · 03/27 from shop.example to stash in Test Browser"
                    .to_owned()
            ]
        );
        // It's a full card, sealed, and filled like any other.
        let r = host.respond(&json!({ "id": 2, "type": "fill", "url": "https://other.example/", "name": "cards/mastercard-4444", "kind": "card" }));
        assert_eq!(
            (r["cvv"].as_str(), r["exp_month"].as_str()),
            (Some("321"), Some("03"))
        );
        // Saving it again changes nothing; declining saves nothing.
        assert_eq!(host.respond(&save)["action"], "unchanged");
        prompts.decline(true);
        let r = host.respond(&json!({ "id": 3, "type": "save_card", "url": "https://shop.example/", "number": "378282246310005", "exp_month": "1", "exp_year": "2030" }));
        assert_eq!(r["ok"], false);
        let log = audit_text(&dir);
        assert!(
            log.contains("card from shop.example")
                && !log.contains("5555555555554444")
                && !log.contains("321")
        );
    }

    #[test]
    fn frames_messages_like_browsers_do() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({ "a": 1 })).unwrap();
        assert_eq!(
            u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize,
            buf.len() - 4
        );
        let mut input = &buf[..];
        let message = read_message(&mut input).unwrap().unwrap();
        assert_eq!(&message[..], br#"{"a":1}"#);
        assert!(read_message(&mut input).unwrap().is_none());
        let mut huge = ((MAX_REQUEST + 1) as u32).to_ne_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(read_message(&mut &huge[..]).is_err());
    }
}
