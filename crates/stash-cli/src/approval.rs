//! Unlocking the vault for one command, and approving what it's about to do.
//!
//! A command says everything it needs at once, in a [`Request`]: what it's
//! doing, the items it reads, the files that chose them, and whether a
//! session is enough. It gets back a vault that's ready for all of it, or an
//! error, so no command has an order of prompts to remember. (A process that
//! keeps running looks in the vault before it knows what it needs, and shows
//! no terminal prompts: it uses [`crate::unlock::Guard`].)
//!
//! What the module decides:
//!
//! - **How to unlock:** `STASH_PASSWORD` if it's set; or else this shell's
//!   session, then Touch ID, then the master password typed in the terminal.
//!   Cancelling Touch ID here is how you choose to type the password. A fresh
//!   unlock starts a session.
//! - **What a session isn't enough for:** a request that must be approved,
//!   and a file that's new or changed. A fresh unlock approves both, unless
//!   its dialog had to be cut short: then they're approved separately.
//! - **When to take the sensitive key** (cards, bank accounts, SSH keys): a
//!   fresh unlock brings it, a session never does.
//!
//! Whatever the unlock didn't cover is asked for on one prompt, and
//! declining that one always stops the command.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use stash_core::crypto::SecretKey;
use stash_core::{Vault, VaultKeys};
use zeroize::Zeroizing;

use crate::unlock::{self, Prompt, Refusal, TouchId};
use crate::{PASSWORD_ENV, agent, key_change, procinfo, text, trust};

/// Seconds an unlocked session lasts without use. `0` turns sessions off.
const SESSION_TIMEOUT_ENV: &str = "STASH_SESSION_TIMEOUT";
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// The setting (see `trust::setting`) that keeps sessions open while AI
/// agents run.
pub const SESSIONS_WITH_AGENTS: &str = "sessions-with-ai-agents";

/// What one command needs from the vault.
pub struct Request<'a> {
    purpose: String,
    items: Vec<&'a str>,
    sensitive: bool,
    files: Option<(&'a [trust::Request], String)>,
    fresh: Option<String>,
    look: Option<Box<Look<'a>>>,
}

/// See [`Request::look`].
type Look<'a> = dyn Fn(&Vault) -> Result<Option<String>> + 'a;

impl<'a> Request<'a> {
    /// `purpose` names the request on its prompts: "get github/token". It
    /// has to name everything that needs approving, files and secrets too:
    /// the unlock's prompt, and one that also takes the sensitive key,
    /// approve all of it by showing only this.
    pub fn new(purpose: impl Into<String>) -> Self {
        Self {
            purpose: purpose.into(),
            items: Vec::new(),
            sensitive: false,
            files: None,
            fresh: None,
            look: None,
        }
    }

    /// The items whose hidden values it reads or changes. If any is a card,
    /// a bank account, or an SSH key, it gets the sensitive key.
    pub fn items(mut self, names: impl IntoIterator<Item = &'a str>) -> Self {
        self.items.extend(names);
        self
    }

    /// It needs the sensitive key whatever is in the vault, because it adds
    /// a card, a bank account, or an SSH key, or copies them all.
    pub fn sensitive(mut self, sensitive: bool) -> Self {
        self.sensitive = sensitive;
        self
    }

    /// The files that chose its secrets. Any that are new or changed are
    /// approved first, and remembered. The prompt says what they're for
    /// (`action`) and lists them, unless it also takes the sensitive key.
    pub fn files(mut self, files: &'a [trust::Request], action: impl Into<String>) -> Self {
        self.files = Some((files, action.into()));
        self
    }

    /// A session isn't enough: unless the unlock approved it, a prompt asks
    /// for it. The prompt says `wording`, unless it also takes the sensitive
    /// key.
    pub fn fresh(mut self, wording: impl Into<String>) -> Self {
        self.fresh = Some(wording.into());
        self
    }

    /// Look at the open vault before asking for anything more. An error
    /// stops the command, so nobody approves what can't be done, and a
    /// wording needs an approval, as with [`Request::fresh`]: for a command
    /// that only knows then what it changes.
    pub fn look(mut self, look: impl Fn(&Vault) -> Result<Option<String>> + 'a) -> Self {
        self.look = Some(Box::new(look));
        self
    }
}

/// The vault at `path`, ready for `request`.
pub fn open(path: &Path, request: &Request) -> Result<Vault> {
    Approver::from_env(path)?.with_session()?.open(request)
}

/// [`open`], for a command that can do some of its work without the
/// sensitive key: if the request was approved but that key couldn't be
/// unlocked, the vault comes back without it, along with why.
pub fn open_partly(path: &Path, request: &Request) -> Result<(Vault, Option<anyhow::Error>)> {
    Approver::from_env(path)?
        .with_session()?
        .open_partly(request)
}

/// The vault at `path`, opened with the master password itself, from the
/// environment or the terminal: for commands that Touch ID can't approve.
pub fn open_with_password(path: &Path, purpose: &str) -> Result<Vault> {
    Approver::from_env(path)?.unlock_with_password(purpose)
}

/// This shell's session, if it has one, without any prompt. Only for
/// reading settings.
pub fn session_vault(path: &Path) -> Option<Vault> {
    if std::env::var_os(PASSWORD_ENV).is_some() || session_timeout().ok()?.is_none() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    let key = agent::get(&agent::default_socket().ok()?, &canonical)?;
    Vault::open_with_keys(path, &VaultKeys::main_only(&key)).ok()
}

/// How long a session lasts without use, or `None` if they're turned off.
pub fn session_timeout() -> Result<Option<Duration>> {
    match std::env::var(SESSION_TIMEOUT_ENV) {
        Err(_) => Ok(Some(DEFAULT_SESSION_TIMEOUT)),
        Ok(value) => {
            let secs: u64 = value
                .trim()
                .parse()
                .with_context(|| format!("{SESSION_TIMEOUT_ENV} must be a number of seconds"))?;
            Ok((secs > 0).then(|| Duration::from_secs(secs)))
        }
    }
}

/// Do any of these items need the sensitive key (cards, bank accounts,
/// SSH keys)?
pub fn needs_sensitive<'a>(
    vault: &Vault,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<bool> {
    if !vault.is_current() || vault.has_sensitive() {
        return Ok(false);
    }
    for name in names {
        match vault.kind(name) {
            Ok(kind) if kind.is_sensitive() => return Ok(true),
            Ok(_) | Err(stash_core::Error::NotFound(_) | stash_core::Error::InvalidName(..)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// The terminal a command runs in, where the master password is typed.
pub trait Terminal {
    /// Say what a request is for.
    fn tell(&mut self, request: &str);
    fn password(&mut self) -> Result<Zeroizing<String>>;
}

/// The real terminal.
pub struct Tty;

impl Terminal for Tty {
    fn tell(&mut self, request: &str) {
        // Cleaned like the Touch ID dialog's text.
        eprintln!("stash: {}", text::exact(request));
    }

    fn password(&mut self) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(rpassword::prompt_password(
            "Master password: ",
        )?))
    }
}

/// Where this shell's unlock is kept between commands. Sessions belong to
/// the process that ran `stash` (see `agent.rs`), so only later commands
/// from that same parent reuse one.
trait Session {
    /// The main key, if there's a session.
    fn key(&self, vault: &Path) -> Option<SecretKey>;
    fn start(&mut self, vault: &Path, main: &[u8; 32]) -> Result<()>;
    /// The AI agents running now, by name.
    fn ai_agents(&self) -> Vec<String>;
}

struct ShellSession {
    socket: PathBuf,
    idle: Duration,
}

impl Session for ShellSession {
    fn key(&self, vault: &Path) -> Option<SecretKey> {
        agent::get(&self.socket, vault)
    }

    fn start(&mut self, vault: &Path, main: &[u8; 32]) -> Result<()> {
        agent::put(&self.socket, vault, main, self.idle)
    }

    fn ai_agents(&self) -> Vec<String> {
        procinfo::agent_names(&procinfo::running_ai_agents())
    }
}

/// Carries out a [`Request`], asking through whatever it was given.
struct Approver<P: Prompt> {
    path: PathBuf,
    /// `STASH_PASSWORD`, for scripts and CI: it skips sessions and Touch ID,
    /// so scripts never start background processes or show prompts, and
    /// counts as holding the master password for every approval.
    password: Option<Zeroizing<String>>,
    prompt: P,
    terminal: Box<dyn Terminal>,
    /// `None` when sessions are turned off.
    session: Option<Box<dyn Session>>,
}

impl Approver<TouchId> {
    fn from_env(path: &Path) -> Result<Self> {
        let password = match std::env::var(PASSWORD_ENV) {
            Ok(password) => Some(Zeroizing::new(password)),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => bail!("{PASSWORD_ENV} isn't valid text"),
        };
        Ok(Self {
            path: path.to_owned(),
            password,
            prompt: TouchId,
            terminal: Box::new(Tty),
            session: None,
        })
    }

    fn with_session(mut self) -> Result<Self> {
        if self.password.is_none() {
            self.check_exists()?;
            let idle = session_timeout()?;
            let socket = agent::default_socket()?;
            self.session = idle.map(|idle| Box::new(ShellSession { socket, idle }) as _);
        }
        Ok(self)
    }
}

impl<P: Prompt> Approver<P> {
    fn open(&mut self, request: &Request) -> Result<Vault> {
        match self.open_partly(request)? {
            (vault, None) => Ok(vault),
            (_, Some(why)) => Err(why),
        }
    }

    fn open_partly(&mut self, request: &Request) -> Result<(Vault, Option<anyhow::Error>)> {
        let purpose = &request.purpose;
        let (mut vault, approved) = self.unlock(purpose)?;
        // Tidying up: if it can't be written now, the next command tries.
        let _ = vault.delete_due_old_keys(stash_core::unix_now());
        let changes = match &request.look {
            Some(look) => look(&vault)?,
            None => None,
        };
        let mut new_files = Vec::new();
        if let Some((files, _)) = &request.files {
            for file in *files {
                if !trust::is_trusted(&vault, file)? {
                    new_files.push(file);
                }
            }
        }
        // What the unlock didn't approve, in its own words.
        let mut wanted = Vec::new();
        if !approved {
            wanted.extend(request.fresh.clone());
            wanted.extend(changes);
            if let Some((_, action)) = &request.files
                && !new_files.is_empty()
            {
                let described: Vec<String> = new_files.iter().map(|f| f.describe()).collect();
                wanted.push(format!("{action}: {}", described.join("; ")));
            }
        }
        let approval = (!wanted.is_empty()).then(|| wanted.join("; "));
        let sensitive = vault.is_current()
            && !vault.has_sensitive()
            && (request.sensitive || needs_sensitive(&vault, request.items.iter().copied())?);

        const SENSITIVE_ITEM: &str = "a card, bank account, or SSH key";
        let no_sensitive = match (approval, sensitive) {
            (None, false) => None,
            // Nothing to approve but the key itself.
            (None, true) => {
                let reason = format!("use {SENSITIVE_ITEM} for “{purpose}”");
                let typed = format!("“{purpose}” uses {SENSITIVE_ITEM}");
                self.approve(&mut vault, &reason, &typed, true, true)?
            }
            (Some(wording), sensitive) => {
                // One prompt for both. Like the unlock's, the purpose names
                // everything that's approved. The key comes first, so that's
                // never the part a long prompt leaves out.
                let wording = if sensitive {
                    format!("use {SENSITIVE_ITEM} to {purpose}")
                } else {
                    wording
                };
                let answer = self.approve(&mut vault, &wording, &wording, false, sensitive);
                if new_files.is_empty() {
                    answer?
                } else {
                    answer.context("not allowed (approve it once with Touch ID or your master password, or run `stash trust <file>`)")?
                }
            }
        };
        for file in new_files {
            trust::remember(&vault, file)?;
        }
        Ok((vault, no_sensitive))
    }

    /// The vault, and whether the unlock counts as approving `purpose`: a
    /// fresh Touch ID or master password (not a session), whose prompt
    /// showed the purpose in full. A Touch ID dialog that had to be cut
    /// short doesn't count, so what it was for is approved separately.
    fn unlock(&mut self, purpose: &str) -> Result<(Vault, bool)> {
        if self.password.is_some() {
            return Ok((self.unlock_with_password(purpose)?, true));
        }
        self.check_exists()?;
        let canonical = self.path.canonicalize()?;
        let mut purpose = purpose.to_owned();
        if let Some(session) = &self.session
            && let Some(key) = session.key(&canonical)
            && let Ok(vault) = Vault::open_with_keys(&self.path, &VaultKeys::main_only(&key))
        {
            // An AI agent that can script your terminal could type into this
            // shell, so its session pauses while one runs (unless allowed).
            let agents = session.ai_agents();
            if agents.is_empty() || trust::setting(&vault, SESSIONS_WITH_AGENTS).unwrap_or(false) {
                return Ok((vault, false));
            }
            purpose.push_str(&format!(
                " (sessions pause while {} runs)",
                agents.join(", ")
            ));
        }

        // The master password is typed under the whole request, in the terminal.
        let (vault, approves) = match self.unlock_with_touch_id(&purpose) {
            Some(unlocked) => unlocked,
            None => (self.unlock_with_password(&purpose)?, true),
        };
        if let Some(session) = &mut self.session
            && let Err(e) = session.start(&canonical, &vault.keys().main)
        {
            eprintln!("stash: warning: could not start a session ({e:#}); you'll be asked again");
        }
        Ok((vault, approves))
    }

    /// The vault, and whether the dialog showed `purpose` in full (measured
    /// on the whole text it shows). `None` means "fall back to the master
    /// password".
    fn unlock_with_touch_id(&mut self, purpose: &str) -> Option<(Vault, bool)> {
        // A fresh fingerprint: this command may read cards, bank accounts, and
        // SSH keys too. (Only the main key goes to the session agent.)
        let (shown, in_full) =
            self.dialog(&requested(&format!("unlock your vault for “{purpose}”")));
        match unlock::touch_id_unlock(&mut self.prompt, &self.path, &shown) {
            Ok(vault) => Some((vault, in_full)),
            Err(Refusal::NotSetUp) => None,
            Err(why) => {
                eprintln!("stash: {}; using the master password", words(&why));
                None
            }
        }
    }

    fn unlock_with_password(&mut self, purpose: &str) -> Result<Vault> {
        let password = match &self.password {
            Some(password) => password.clone(),
            None => {
                self.check_exists()?;
                self.terminal
                    .tell(&requested(&format!("unlocking for “{purpose}”")));
                self.terminal.password()?
            }
        };
        let vault = Vault::open(&self.path, password.as_bytes())?;
        key_change::opened(&self.path, &vault);
        Ok(vault)
    }

    /// A fresh approval: Touch ID or the master password, never a session.
    /// `reason` is shown on the prompt, and `typed` in the terminal if the
    /// password is typed instead. Declining either is an error.
    ///
    /// With `sensitive`, it also unlocks the sensitive key for this command.
    /// If that couldn't be done, but the request was approved, by this prompt
    /// or before it (`approved`), this returns why.
    fn approve(
        &mut self,
        vault: &mut Vault,
        reason: &str,
        typed: &str,
        approved: bool,
        sensitive: bool,
    ) -> Result<Option<anyhow::Error>> {
        let (shown, _) = self.dialog(&requested(reason));
        let (approved, why) = match unlock::approval_keys(&mut self.prompt, vault, &shown) {
            Ok(_) if !sensitive => return Ok(None),
            Ok(keys) => match unlock::take_sensitive(vault, &keys) {
                Ok(()) => return Ok(None),
                Err(why) => (true, why),
            },
            Err(Refusal::Declined) => bail!("Touch ID was cancelled"),
            Err(why) => (approved, why),
        };
        // Say why the password is needed, unless Touch ID simply isn't set up.
        if why != Refusal::NotSetUp {
            eprintln!("stash: {}", words(&why));
        }
        match self.type_password(vault, typed, sensitive) {
            Ok(()) => Ok(None),
            Err(e) if approved && !was_cancelled(&e) => Ok(Some(e)),
            Err(e) => Err(e),
        }
    }

    /// Check a typed master password against the open vault, keeping the
    /// sensitive key it unwraps only if this command needs it.
    fn type_password(&mut self, vault: &mut Vault, typed: &str, sensitive: bool) -> Result<()> {
        self.terminal.tell(&requested(typed));
        let password = self.terminal.password()?;
        let keep = sensitive || vault.has_sensitive();
        vault.unlock_sensitive(password.as_bytes())?;
        if !keep {
            vault.lock_sensitive();
        }
        Ok(())
    }

    /// A request's wording for the Touch ID dialog, and whether that's all of
    /// it. One too long to show in full is printed in the terminal first, and
    /// the dialog says so.
    fn dialog(&mut self, reason: &str) -> (String, bool) {
        let reason = text::exact(reason);
        match text::cut_for_dialog(&reason) {
            Some(cut) => {
                self.terminal.tell(&reason);
                (cut, false)
            }
            None => (reason, true),
        }
    }

    fn check_exists(&self) -> Result<()> {
        if !self.path.exists() {
            return Err(stash_core::Error::VaultMissing(self.path.clone()).into());
        }
        Ok(())
    }
}

/// `what`, and who is asking.
pub fn requested(what: &str) -> String {
    format!("{what}, requested by {}", procinfo::requester_chain(2))
}

/// Was the master password's prompt cancelled (Ctrl-D), not answered wrong
/// or impossible to show?
fn was_cancelled(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::Interrupted))
}

/// What a command says when Touch ID didn't approve, before it asks for the
/// master password instead.
fn words(why: &Refusal) -> String {
    match why {
        Refusal::Declined => "Touch ID was cancelled".into(),
        Refusal::Paused => "Touch ID is paused after a declined prompt".into(),
        Refusal::NotSetUp => "Touch ID isn't set up for this vault".into(),
        Refusal::Unavailable(why) => why.clone(),
        Refusal::OutOfDate => {
            "Touch ID data doesn't match this vault; run `stash touchid enable` again".into()
        }
        Refusal::WrongPassword => stash_core::Error::WrongPassword.to_string(),
        Refusal::Failed(why) => why.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use stash_core::{Item, KdfParams, item::CardDetails};
    use tempfile::TempDir;

    use super::*;
    use crate::unlock::testing::TestPrompt;

    /// A terminal that types `password`, or can't be typed in without one.
    /// With `cancel`, it presses Ctrl-D instead.
    #[derive(Clone, Default)]
    struct TestTerminal {
        password: Rc<RefCell<Option<String>>>,
        cancel: Rc<RefCell<bool>>,
        told: Rc<RefCell<Vec<String>>>,
    }

    impl Terminal for TestTerminal {
        fn tell(&mut self, request: &str) {
            self.told.borrow_mut().push(request.to_owned());
        }
        fn password(&mut self) -> Result<Zeroizing<String>> {
            if *self.cancel.borrow() {
                return Err(std::io::Error::from(ErrorKind::UnexpectedEof).into());
            }
            let password = self.password.borrow().clone();
            Ok(Zeroizing::new(password.context("no terminal")?))
        }
    }

    #[derive(Clone, Default)]
    struct TestSession {
        key: Rc<RefCell<Option<[u8; 32]>>>,
        agents: Rc<RefCell<Vec<String>>>,
    }

    impl Session for TestSession {
        fn key(&self, _: &Path) -> Option<SecretKey> {
            self.key.borrow().map(Zeroizing::new)
        }
        fn start(&mut self, _: &Path, main: &[u8; 32]) -> Result<()> {
            *self.key.borrow_mut() = Some(*main);
            Ok(())
        }
        fn ai_agents(&self) -> Vec<String> {
            self.agents.borrow().clone()
        }
    }

    struct Fixture {
        dir: TempDir,
        approver: Approver<TestPrompt>,
        prompt: TestPrompt,
        terminal: TestTerminal,
        session: TestSession,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("vault.db");
            let fast = KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            };
            let mut vault = Vault::create(&path, b"password", fast).unwrap();
            vault.put("token", &Item::secret("x"), false).unwrap();
            let card = Item::card(&CardDetails {
                cardholder: None,
                number: "4242424242424242",
                expiry: None,
                cvv: None,
                pin: None,
                billing_zip: None,
            })
            .unwrap();
            vault.put("visa", &card, false).unwrap();
            let (prompt, terminal, session) = Default::default();
            let approver = Approver {
                path,
                password: None,
                prompt: TestPrompt::clone(&prompt),
                terminal: Box::new(TestTerminal::clone(&terminal)),
                session: Some(Box::new(TestSession::clone(&session))),
            };
            Self {
                dir,
                approver,
                prompt,
                terminal,
                session,
            }
        }

        /// One whose shell has a session.
        fn in_session() -> Self {
            let mut f = Self::new();
            f.approver.open(&Request::new("start")).unwrap();
            f.prompt.clear();
            f
        }

        fn env_file(&self, contents: &str) -> [trust::Request; 1] {
            let path = self.dir.path().join(".env");
            std::fs::write(&path, contents).unwrap();
            [trust::Request::new(trust::Kind::Env, &path, contents)
                .unwrap()
                .unwrap()]
        }

        /// The prompts since the last look, without who asked.
        fn prompts(&self) -> Vec<String> {
            let shown = self.prompt.reasons();
            self.prompt.clear();
            shown
                .iter()
                .map(|r| r.split_once(", requested by ").expect(r).0.to_owned())
                .collect()
        }

        fn error(&mut self, request: &Request) -> String {
            format!("{:#}", self.approver.open(request).err().expect("refused"))
        }
    }

    #[test]
    fn a_command_deletes_an_old_key_that_is_due() {
        use stash_core::FieldKind;
        let mut f = Fixture::in_session();
        // Its old key was confirmed revoked long ago.
        let mut item = Item::secret("new");
        item.set("value before rotation", FieldKind::Concealed, "old");
        item.set("old key revoked", FieldKind::Text, "2020-01-01T00:00:00Z");
        let mut vault = Vault::open(&f.approver.path, b"password").unwrap();
        vault.put("rotated", &item, false).unwrap();
        let vault = f.approver.open(&Request::new("list")).unwrap();
        assert_eq!(vault.item("rotated").unwrap(), Item::secret("new"));
        assert!(f.prompts().is_empty());
    }

    #[test]
    fn one_fresh_unlock_covers_everything_a_request_needs() {
        let mut f = Fixture::new();
        let files = f.env_file("V=stash://visa\n");
        let request = Request::new("all of it")
            .items(["visa"])
            .files(&files, "use a file")
            .fresh("approve it");
        let vault = f.approver.open(&request).unwrap();
        assert!(vault.has_sensitive() && trust::is_trusted(&vault, &files[0]).unwrap());
        assert_eq!(f.prompts(), ["unlock your vault for “all of it”"]);
        assert!(f.session.key.borrow().is_some(), "it started a session");
    }

    #[test]
    fn a_session_gives_ordinary_items_only() {
        let mut f = Fixture::in_session();
        let vault = f
            .approver
            .open(&Request::new("get").items(["token", "missing"]))
            .unwrap();
        assert!(!vault.has_sensitive());
        assert!(f.prompts().is_empty());

        let card = "use a card, bank account, or SSH key for “get”";
        let by_name = Request::new("get").items(["token", "visa"]);
        assert!(f.approver.open(&by_name).unwrap().has_sensitive());
        assert_eq!(f.prompts(), [card]);
        let adding = Request::new("get").sensitive(true);
        assert!(f.approver.open(&adding).unwrap().has_sensitive());
        assert_eq!(f.prompts(), [card]);
    }

    #[test]
    fn a_session_approves_nothing() {
        let mut f = Fixture::in_session();
        f.approver
            .open(&Request::new("copy").fresh("allow a copy"))
            .unwrap();
        assert_eq!(f.prompts(), ["allow a copy"]);

        // One that also has a new file names both.
        let files = f.env_file("V=stash://token\nX=stash://token\n");
        let both = Request::new("copy")
            .fresh("allow a copy")
            .files(&files, "give secrets");
        f.approver.open(&both).unwrap();
        let shown = f.prompts();
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(shown[0].starts_with("allow a copy; give secrets: token from "));

        // A file is asked about once, until what it asks for changes.
        for (contents, asks) in [
            ("V=stash://token\n", true),
            ("V=stash://token\nPORT=1\n", false),
            ("W=stash://token\n", true),
        ] {
            let files = f.env_file(contents);
            f.approver
                .open(&Request::new("run").files(&files, "give secrets"))
                .unwrap();
            let shown = f.prompts();
            assert_eq!(shown.len(), usize::from(asks), "{contents}: {shown:?}");
            assert!(
                shown
                    .iter()
                    .all(|p| p.starts_with("give secrets: token from "))
            );
        }
    }

    #[test]
    fn declining_with_the_vault_open_stops_the_command() {
        let mut f = Fixture::in_session();
        // Even though the password could be typed.
        *f.terminal.password.borrow_mut() = Some("password".into());
        f.prompt.decline(true);
        let files = f.env_file("V=stash://token\n");
        assert_eq!(
            f.error(&Request::new("get").items(["visa"])),
            "Touch ID was cancelled"
        );
        assert_eq!(
            f.error(&Request::new("copy").fresh("allow a copy")),
            "Touch ID was cancelled"
        );
        let error = f.error(&Request::new("run").files(&files, "give secrets"));
        assert!(error.starts_with("not allowed"), "{error}");
        assert_eq!(f.prompts().len(), 3);
        f.prompt.decline(false);
        let vault = f.approver.open(&Request::new("look")).unwrap();
        assert!(!trust::is_trusted(&vault, &files[0]).unwrap());
    }

    #[test]
    fn a_sensitive_key_that_cant_be_unlocked_can_leave_the_rest() {
        let mut f = Fixture::in_session();
        f.prompt.main_only(true);
        let request = Request::new("import").fresh("allow it").sensitive(true);
        let (vault, no_sensitive) = f.approver.open_partly(&request).unwrap();
        assert!(!vault.has_sensitive());
        assert_eq!(no_sensitive.unwrap().to_string(), "no terminal");
        assert_eq!(f.error(&request), "no terminal");
        // The password can still unlock it.
        *f.terminal.password.borrow_mut() = Some("password".into());
        let (vault, no_sensitive) = f.approver.open_partly(&request).unwrap();
        assert!(vault.has_sensitive() && no_sensitive.is_none());
        // A wrong one can't, but cancelling it leaves nothing.
        *f.terminal.password.borrow_mut() = Some("wrong".into());
        assert!(f.approver.open_partly(&request).unwrap().1.is_some());
        *f.terminal.cancel.borrow_mut() = true;
        assert!(f.approver.open_partly(&request).is_err());
        *f.terminal.cancel.borrow_mut() = false;

        // It's the same when the unlock is what approved the request.
        let session = f.approver.session.take();
        *f.terminal.password.borrow_mut() = None;
        let (vault, no_sensitive) = f.approver.open_partly(&request).unwrap();
        assert!(!vault.has_sensitive() && no_sensitive.is_some());
        // But declining the prompt for the key leaves nothing.
        f.prompt.decline_after(1);
        let declined = f.approver.open_partly(&request).err().unwrap();
        assert_eq!(declined.to_string(), "Touch ID was cancelled");
        f.prompt.decline_after(usize::MAX / 2);
        f.approver.session = session;

        // Without an approval there's nothing: declined, or keys that aren't
        // this vault's and no password.
        *f.terminal.password.borrow_mut() = None;
        f.prompt.main_only(false);
        f.prompt.stale(true);
        assert!(f.approver.open_partly(&request).is_err());
        f.prompt.decline(true);
        assert!(f.approver.open_partly(&request).is_err());
    }

    #[test]
    fn an_approval_and_the_sensitive_key_take_one_prompt() {
        let mut f = Fixture::in_session();
        let files = f.env_file("V=stash://visa\n");
        let both = "use a card, bank account, or SSH key to do it";
        let copy = Request::new("do it").fresh("allow a copy").sensitive(true);
        let run = Request::new("do it")
            .items(["visa"])
            .files(&files, "give secrets");

        // Declined, it leaves nothing behind.
        f.prompt.decline(true);
        assert!(f.error(&run).starts_with("not allowed"));
        assert_eq!(f.prompts(), [both]);
        f.prompt.decline(false);

        for request in [&copy, &run] {
            assert!(f.approver.open(request).unwrap().has_sensitive());
            assert_eq!(f.prompts(), [both]);
        }
        // The file was remembered, so only its card is left to ask for.
        assert!(f.approver.open(&run).unwrap().has_sensitive());
        assert_eq!(
            f.prompts(),
            ["use a card, bank account, or SSH key for “do it”"]
        );

        // The typed password is asked for once too.
        f.prompt.not_set_up(true);
        *f.terminal.password.borrow_mut() = Some("password".into());
        assert!(f.approver.open(&copy).unwrap().has_sensitive());
        let told = f.terminal.told.borrow();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with(&format!("{both}, requested by ")));
    }

    #[test]
    fn a_long_prompt_for_both_still_says_it_uses_a_card() {
        let mut f = Fixture::in_session();
        let long = "x".repeat(600);
        let request = Request::new(&*long).fresh("allow it").sensitive(true);
        f.approver.open(&request).unwrap();
        let shown = f.prompt.reasons();
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(shown[0].starts_with("use a card, bank account, or SSH key to xxx"));
        assert!(shown[0].contains("the full request is in the terminal"));
        assert!(f.terminal.told.borrow()[0].contains(&long), "all of it");
    }

    #[test]
    fn cancelling_an_unlock_moves_on_to_the_typed_password() {
        let mut f = Fixture::new();
        f.prompt.decline(true);
        assert_eq!(f.error(&Request::new("get")), "no terminal");
        assert!(f.session.key.borrow().is_none());

        *f.terminal.password.borrow_mut() = Some("password".into());
        f.terminal.told.borrow_mut().clear();
        f.prompt.clear();
        let request = Request::new("copy").fresh("allow a copy").sensitive(true);
        assert!(f.approver.open(&request).unwrap().has_sensitive());
        assert_eq!(f.prompts(), ["unlock your vault for “copy”"]);
        let told = f.terminal.told.borrow();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("unlocking for “copy”, requested by "));
    }

    #[test]
    fn without_touch_id_the_typed_password_approves() {
        let mut f = Fixture::in_session();
        f.prompt.not_set_up(true);
        *f.terminal.password.borrow_mut() = Some("password".into());
        // An approval alone doesn't leave the sensitive key behind.
        let approval = Request::new("copy").fresh("allow a copy");
        assert!(!f.approver.open(&approval).unwrap().has_sensitive());
        let card = Request::new("get").items(["visa"]);
        assert!(f.approver.open(&card).unwrap().has_sensitive());
        let told = f.terminal.told.borrow().clone();
        assert!(told[0].starts_with("allow a copy, requested by "));
        assert!(told[1].starts_with("“get” uses a card, bank account, or SSH key, requested by "));

        *f.terminal.password.borrow_mut() = Some("wrong".into());
        for request in [&approval, &card] {
            assert!(f.error(request).starts_with("wrong master password"));
        }
    }

    #[test]
    fn an_unlock_cut_short_brings_the_card_but_approves_nothing() {
        let mut f = Fixture::new();
        f.approver.session = None;
        let long = "x".repeat(600);
        let card = Request::new(&*long).items(["visa"]);
        assert!(f.approver.open(&card).unwrap().has_sensitive());
        assert_eq!(f.prompt.reasons().len(), 1);
        assert!(f.terminal.told.borrow()[0].contains(&long), "all of it");
        f.prompt.clear();

        let files = f.env_file("V=stash://token\n");
        for request in [
            Request::new(&*long).fresh("allow a copy"),
            Request::new(&*long).files(&files, "allow a copy"),
        ] {
            f.approver.open(&request).unwrap();
            let shown = f.prompt.reasons();
            assert_eq!(shown.len(), 2, "{shown:?}");
            assert!(shown[1].starts_with("allow a copy"), "{shown:?}");
            f.prompt.clear();
        }
    }

    #[test]
    fn sessions_pause_while_ai_agents_run() {
        let mut f = Fixture::in_session();
        f.session.agents.borrow_mut().push("robot".into());
        let vault = f.approver.open(&Request::new("ls")).unwrap();
        assert_eq!(
            f.prompts(),
            ["unlock your vault for “ls (sessions pause while robot runs)”"]
        );
        trust::set_setting(&vault, SESSIONS_WITH_AGENTS, true).unwrap();
        f.approver.open(&Request::new("ls")).unwrap();
        assert!(f.prompts().is_empty());
    }

    #[test]
    fn a_password_from_the_environment_never_prompts() {
        let mut f = Fixture::new();
        f.approver.password = Some(Zeroizing::new("password".into()));
        let files = f.env_file("V=stash://visa\n");
        let request = Request::new("all of it")
            .items(["visa"])
            .files(&files, "use a file")
            .fresh("approve it");
        assert!(f.approver.open(&request).unwrap().has_sensitive());
        f.approver.password = Some(Zeroizing::new("wrong".into()));
        assert!(f.error(&request).starts_with("wrong master password"));
        assert!(f.prompts().is_empty() && f.terminal.told.borrow().is_empty());
        assert!(f.session.key.borrow().is_none(), "no session either");
    }
}
