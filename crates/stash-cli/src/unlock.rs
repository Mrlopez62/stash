//! The open vault of a long-running process (the SSH agent, the browser
//! host, the app backend, `stash mcp`), and the rules that guard it.
//! Callers open the vault once per request, saying what the request needs;
//! this module decides whether that takes a prompt, and enforces the rules
//! every caller shares:
//!
//! - **An approval names its request.** A fresh unlock approves only the
//!   request its prompt was for; an earlier unlock never counts.
//! - **The sensitive key lasts one request.** It's dropped when the
//!   request's [`Open`] goes away, on every path.
//! - **Idle vaults lock.** A vault unused for the policy's idle time locks;
//!   a request that is under way is never cut off by that.
//! - **Declining can pause prompts.** If the policy says so, no prompt is
//!   shown for [`DECLINE_PAUSE`] after a declined one, so a program can't
//!   keep asking until a prompt is approved out of habit.
//! - **Touch ID data must match the open vault**, or it's refused as out
//!   of date.
//! - **Every unlock pins the audit log's key**, and a password unlock that
//!   upgraded the vault refreshes the other unlock methods.
//!
//! One-off commands (the CLI) hold no vault between requests; they go
//! through [`crate::approval`], which uses [`touch_id_unlock`] and
//! [`approval_keys`] here, so the same Touch ID rules apply.
//!
//! Where approvals come from is the [`Prompt`] seam: Touch ID in real use,
//! [`testing::TestPrompt`] in tests. Nothing else calls the Touch ID helper
//! to prompt.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use stash_core::{Vault, VaultKeys};
use zeroize::Zeroizing;

use crate::{audit, touchid};

/// How long prompts are refused after a declined one, where the policy
/// asks for it.
pub const DECLINE_PAUSE: Duration = Duration::from_secs(10);

/// Why the vault wasn't made ready for a request. Callers word these
/// themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The user dismissed the prompt.
    Declined,
    /// A prompt was declined moments ago, so none is shown yet.
    Paused,
    /// Touch ID isn't set up for this vault.
    NotSetUp,
    /// Touch ID can't be used right now (no helper or sensor, lid closed,
    /// lockout).
    Unavailable(String),
    /// The Touch ID data doesn't match the vault (or predates its
    /// sensitive key): `stash touchid enable` fixes it.
    OutOfDate,
    /// A typed master password was wrong.
    WrongPassword,
    /// Anything else: a damaged vault, an I/O error.
    Failed(String),
}

impl Refusal {
    /// The audit log's outcome for it, the same for every frontend: a
    /// declined prompt is denied, a paused one blocked, the rest errors.
    pub fn outcome(&self) -> crate::audit::Outcome {
        match self {
            Refusal::Declined => crate::audit::Outcome::Denied,
            Refusal::Paused => crate::audit::Outcome::Blocked,
            _ => crate::audit::Outcome::Error,
        }
    }
}

impl From<stash_core::Error> for Refusal {
    fn from(e: stash_core::Error) -> Self {
        match e {
            stash_core::Error::WrongPassword => Self::WrongPassword,
            e => Self::Failed(e.to_string()),
        }
    }
}

fn from_touch_id(e: touchid::UnlockError) -> Refusal {
    match e {
        touchid::UnlockError::Cancelled => Refusal::Declined,
        touchid::UnlockError::Unavailable(why) => Refusal::Unavailable(why),
        touchid::UnlockError::Failed(why) => Refusal::Failed(format!("Touch ID failed: {why}")),
    }
}

/// Where approvals come from. Touch ID in real use.
pub trait Prompt: Send {
    /// A prompt that, approved, recovers the vault's keys. `reason`
    /// finishes the sentence "stash-touchid is trying to …".
    fn ask(&mut self, vault: &Path, reason: &str) -> Result<VaultKeys, Refusal>;
    /// A prompt that only confirms the user is there and approves; it
    /// recovers nothing, so it works without Touch ID unlock set up.
    fn confirm(&mut self, reason: &str) -> Result<(), Refusal>;
}

pub struct TouchId;

fn helper() -> Result<PathBuf, Refusal> {
    touchid::helper()
        .ok_or_else(|| Refusal::Unavailable("the stash-touchid helper was not found".into()))
}

impl Prompt for TouchId {
    fn ask(&mut self, vault: &Path, reason: &str) -> Result<VaultKeys, Refusal> {
        if !touchid::is_enrolled(vault) {
            return Err(Refusal::NotSetUp);
        }
        touchid::unlock(&helper()?, vault, reason).map_err(from_touch_id)
    }

    fn confirm(&mut self, reason: &str) -> Result<(), Refusal> {
        touchid::confirm(&helper()?, reason).map_err(from_touch_id)
    }
}

/// The master password, for headless use without a person at the keyboard.
pub enum Password {
    /// Only prompts unlock.
    None,
    /// The password unlocks, but approvals still need a prompt.
    Unlocks(Zeroizing<String>),
    /// The password unlocks and stands in for every approval
    /// (`--no-approval`).
    Approves(Zeroizing<String>),
}

impl Password {
    /// The password from `STASH_PASSWORD`, if it's set. The one place a
    /// long-running process reads it.
    pub fn from_env(approves: bool) -> Self {
        match std::env::var(crate::PASSWORD_ENV) {
            Ok(p) if approves => Self::Approves(Zeroizing::new(p)),
            Ok(p) => Self::Unlocks(Zeroizing::new(p)),
            Err(_) => Self::None,
        }
    }
}

/// A caller's choices.
pub struct Policy {
    /// Lock after the vault goes unused this long.
    pub idle: Duration,
    /// Refuse prompts for [`DECLINE_PAUSE`] after a declined one: for
    /// processes that other programs can make prompt.
    pub pause_after_decline: bool,
    pub password: Password,
}

/// What one request needs.
#[derive(Clone, Copy, Default)]
pub struct Needs {
    /// A fresh approval on a prompt naming this request.
    pub approval: bool,
    /// The sensitive key, for cards, bank accounts and SSH keys. Taking it
    /// is always approved.
    pub sensitive: bool,
}

pub struct Guard<P: Prompt> {
    path: PathBuf,
    policy: Policy,
    prompt: P,
    audit_log: audit::Log,
    unlocked: Option<(Vault, Instant)>,
    last_decline: Option<Instant>,
}

impl<P: Prompt> Guard<P> {
    pub fn new(path: PathBuf, policy: Policy, prompt: P) -> Self {
        Self {
            audit_log: audit::path_for(&path),
            path,
            policy,
            prompt,
            unlocked: None,
            last_decline: None,
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The audit log, with its key pinned by the latest unlock.
    pub fn audit_log(&self) -> &audit::Log {
        &self.audit_log
    }

    /// Whether the vault is open now (an idle vault locks here).
    pub fn is_unlocked(&mut self) -> bool {
        self.expire();
        self.unlocked.is_some()
    }

    /// The vault if it's open, for a look that doesn't count as use (so it
    /// doesn't hold off the idle lock).
    pub fn peek(&mut self) -> Option<&Vault> {
        self.expire();
        self.unlocked.as_ref().map(|(vault, _)| vault)
    }

    /// The vault if it's open, without any prompt: for requests that need
    /// neither an approval nor the sensitive key, and that just say so
    /// when locked.
    pub fn current(&mut self) -> Option<Open<'_, P>> {
        self.is_unlocked().then(|| Open {
            guard: self,
            reason: String::new(),
            approved: false,
        })
    }

    /// The vault, ready for a request needing `needs`, prompting with
    /// `reason` if it must. `reason` names the request; a locked vault
    /// unlocks with it, and that unlock approves this request.
    pub fn open(&mut self, reason: &str, needs: Needs) -> Result<Open<'_, P>, Refusal> {
        self.expire();
        let approved = match self.unlocked {
            Some(_) => false,
            None => {
                let result = self.unlock(reason);
                self.note_decline(&result);
                result?
            }
        };
        let mut open = Open {
            guard: self,
            reason: reason.to_owned(),
            approved,
        };
        open.require(needs)?;
        Ok(open)
    }

    /// The vault, ready for a request needing `needs`, with the master
    /// password the user just typed: it unlocks if need be, and approves.
    pub fn open_with_password(
        &mut self,
        password: &[u8],
        needs: Needs,
    ) -> Result<Open<'_, P>, Refusal> {
        self.expire();
        match &mut self.unlocked {
            None => {
                let mut vault = Vault::open(&self.path, password)?;
                crate::key_change::opened(&self.path, &mut vault);
                self.adopt(vault);
            }
            Some((vault, _)) => {
                if vault.is_current() {
                    // Checks the password, whether or not the key is needed.
                    vault.unlock_sensitive(password)?;
                } else {
                    let check = Vault::open(&self.path, password)?;
                    if !vault.opened_by(&check.keys()) {
                        return Err(Refusal::WrongPassword);
                    }
                }
            }
        }
        let (vault, _) = self.unlocked.as_mut().expect("unlocked above");
        if needs.sensitive && vault.is_current() && !vault.has_sensitive() {
            vault.unlock_sensitive(password)?;
        }
        Ok(Open {
            guard: self,
            reason: String::new(),
            approved: true,
        })
    }

    /// Take a vault the user just made with a password they typed.
    pub fn adopt(&mut self, mut vault: Vault) {
        vault.lock_sensitive();
        delete_due_old_keys(&mut vault);
        self.audit_log.pin(&vault);
        self.unlocked = Some((vault, Instant::now()));
    }

    /// Lock now.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    fn expire(&mut self) {
        if self
            .unlocked
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() >= self.policy.idle)
        {
            self.unlocked = None;
        }
    }

    fn note_decline<T>(&mut self, result: &Result<T, Refusal>) {
        if matches!(result, Err(Refusal::Declined)) && self.policy.pause_after_decline {
            self.last_decline = Some(Instant::now());
        }
    }

    /// Unlock with `reason`. Returns whether the unlock approved the
    /// request it was for. The sensitive key, if the unlock brought it,
    /// stays until the request's [`Open`] goes away.
    fn unlock(&mut self, reason: &str) -> Result<bool, Refusal> {
        let (mut vault, approved) = match &self.policy.password {
            Password::Unlocks(password) | Password::Approves(password) => {
                let mut vault = Vault::open(&self.path, password.as_bytes())?;
                crate::key_change::opened(&self.path, &mut vault);
                let approves = matches!(self.policy.password, Password::Approves(_));
                (vault, approves)
            }
            Password::None => {
                self.check_pause()?;
                (touch_id_unlock(&mut self.prompt, &self.path, reason)?, true)
            }
        };
        delete_due_old_keys(&mut vault);
        self.audit_log.pin(&vault);
        self.unlocked = Some((vault, Instant::now()));
        Ok(approved)
    }

    fn check_pause(&self) -> Result<(), Refusal> {
        if self.policy.pause_after_decline
            && self
                .last_decline
                .is_some_and(|at| at.elapsed() < DECLINE_PAUSE)
        {
            return Err(Refusal::Paused);
        }
        Ok(())
    }

    fn vault_mut(&mut self) -> &mut Vault {
        &mut self.unlocked.as_mut().expect("an Open keeps it unlocked").0
    }
}

/// Tidying up at an unlock: if it can't be written now, the next one tries.
pub fn delete_due_old_keys(vault: &mut Vault) {
    let _ = vault.delete_due_old_keys(stash_core::unix_now());
}

/// Unlock the vault at `path` on a prompt saying `reason`, with its
/// sensitive key too if the prompt brought it. For one-off commands; a
/// long-running process holds its vault in a [`Guard`].
pub fn touch_id_unlock(
    prompt: &mut impl Prompt,
    path: &Path,
    reason: &str,
) -> Result<Vault, Refusal> {
    let keys = prompt.ask(path, reason)?;
    // Open with the main key alone, and take the sensitive key only for a
    // current vault: an old vault has none, so handing it both keys (as
    // `open_with_keys(&keys)` would) fails the whole unlock.
    let mut vault =
        Vault::open_with_keys(path, &VaultKeys::main_only(&keys.main)).map_err(|e| match e {
            stash_core::Error::WrongKey => Refusal::OutOfDate,
            e => e.into(),
        })?;
    if keys.sensitive.is_some() && vault.is_current() {
        take_sensitive(&mut vault, &keys)?;
    }
    Ok(vault)
}

/// A fresh approval of `reason` for an open vault: a prompt whose keys
/// must be this vault's. It returns them, for [`take_sensitive`] if the
/// request needs that too. For one-off commands; a long-running process
/// uses [`Open`].
pub fn approval_keys(
    prompt: &mut impl Prompt,
    vault: &Vault,
    reason: &str,
) -> Result<VaultKeys, Refusal> {
    let keys = prompt.ask(vault.path(), reason)?;
    if !vault.opened_by(&keys) {
        return Err(Refusal::OutOfDate);
    }
    Ok(keys)
}

/// Why an approval brought no sensitive key.
fn no_sensitive(vault: &Vault) -> Refusal {
    if vault.is_current() {
        Refusal::OutOfDate
    } else {
        Refusal::Failed("this vault needs `stash upgrade`".into())
    }
}

/// Unlock the sensitive key with the keys a prompt brought.
pub fn take_sensitive(vault: &mut Vault, keys: &VaultKeys) -> Result<(), Refusal> {
    let key = match &keys.sensitive {
        Some(key) if vault.is_current() => key,
        _ => return Err(no_sensitive(vault)),
    };
    vault
        .unlock_sensitive_with_key(key)
        .map_err(|_| Refusal::OutOfDate)
}

/// The vault, ready for one request. It stays open while the request is
/// under way; when it goes away the sensitive key is dropped and the idle
/// clock restarts.
pub struct Open<'a, P: Prompt> {
    guard: &'a mut Guard<P>,
    /// The prompt wording of the request this is for.
    reason: String,
    /// Whether this request has been approved already (by the unlock its
    /// prompt named, or a typed password).
    approved: bool,
}

impl<P: Prompt> Open<'_, P> {
    /// Make this request's vault ready for more than it was opened with:
    /// for requests that look at the vault before they know what they
    /// need. A prompt already approved for this request isn't shown again.
    pub fn require(&mut self, needs: Needs) -> Result<(), Refusal> {
        let result = self.prepare(needs);
        self.guard.note_decline(&result);
        result
    }

    fn prepare(&mut self, needs: Needs) -> Result<(), Refusal> {
        let approves = matches!(self.guard.policy.password, Password::Approves(_));
        let vault = self.guard.vault_mut();
        // Vaults from before the sensitive key have none to take.
        let sensitive = needs.sensitive && vault.is_current() && !vault.has_sensitive();
        if self.approved && sensitive && !approves {
            // The prompt that approved this request didn't bring the key.
            return Err(no_sensitive(vault));
        }
        if !sensitive && (self.approved || !needs.approval) {
            return Ok(());
        }
        if approves {
            if sensitive {
                let Password::Approves(password) = &self.guard.policy.password else {
                    unreachable!()
                };
                let password = password.clone();
                self.guard
                    .vault_mut()
                    .unlock_sensitive(password.as_bytes())?;
            }
        } else {
            self.guard.check_pause()?;
            if sensitive {
                let guard = &mut *self.guard;
                let (vault, _) = guard.unlocked.as_mut().expect("an Open keeps it unlocked");
                let keys = approval_keys(&mut guard.prompt, vault, &self.reason)?;
                take_sensitive(vault, &keys)?;
            } else {
                self.guard.prompt.confirm(&self.reason)?;
            }
        }
        self.approved = true;
        Ok(())
    }
}

impl<P: Prompt> std::ops::Deref for Open<'_, P> {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        &self
            .guard
            .unlocked
            .as_ref()
            .expect("an Open keeps it unlocked")
            .0
    }
}

impl<P: Prompt> std::ops::DerefMut for Open<'_, P> {
    fn deref_mut(&mut self) -> &mut Vault {
        self.guard.vault_mut()
    }
}

impl<P: Prompt> Drop for Open<'_, P> {
    fn drop(&mut self) {
        if let Some((vault, at)) = self.guard.unlocked.as_mut() {
            vault.lock_sensitive();
            *at = Instant::now();
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A prompt for tests: approves with the vault's keys (its password is
    /// `pw` unless told otherwise) unless told to decline, and records every
    /// reason it showed.
    #[derive(Clone, Default)]
    pub struct TestPrompt(Arc<Mutex<State>>);

    #[derive(Default)]
    struct State {
        decline: bool,
        /// Approve this many prompts, then decline.
        decline_after: Option<usize>,
        stale: bool,
        not_set_up: bool,
        unavailable: bool,
        main_only: bool,
        password: Option<String>,
        reasons: Vec<String>,
    }

    impl TestPrompt {
        pub fn decline(&self, decline: bool) {
            self.0.lock().unwrap().decline = decline;
        }
        /// Approve the next `approved` prompts, then decline the rest.
        pub fn decline_after(&self, approved: usize) {
            let mut s = self.0.lock().unwrap();
            s.decline_after = Some(s.reasons.len() + approved);
        }
        /// Answer with keys that don't belong to the vault.
        pub fn stale(&self, stale: bool) {
            self.0.lock().unwrap().stale = stale;
        }
        /// Act as if Touch ID unlock isn't set up for the vault.
        pub fn not_set_up(&self, not_set_up: bool) {
            self.0.lock().unwrap().not_set_up = not_set_up;
        }
        /// Act as if this Mac has no Touch ID to use, even just to approve.
        pub fn unavailable(&self, unavailable: bool) {
            self.0.lock().unwrap().unavailable = unavailable;
        }
        /// Answer with the main key alone, like Touch ID data from before
        /// the sensitive key.
        pub fn main_only(&self, main_only: bool) {
            self.0.lock().unwrap().main_only = main_only;
        }
        /// The vault's master password, if it isn't `pw`.
        pub fn password(&self, password: &str) {
            self.0.lock().unwrap().password = Some(password.to_owned());
        }
        pub fn reasons(&self) -> Vec<String> {
            self.0.lock().unwrap().reasons.clone()
        }
        pub fn clear(&self) {
            self.0.lock().unwrap().reasons.clear();
        }
    }

    impl Prompt for TestPrompt {
        fn ask(&mut self, vault: &Path, reason: &str) -> Result<VaultKeys, Refusal> {
            if self.0.lock().unwrap().not_set_up {
                return Err(Refusal::NotSetUp);
            }
            self.confirm(reason)?;
            let password = self.0.lock().unwrap().password.clone();
            if self.0.lock().unwrap().stale {
                return Ok(VaultKeys {
                    main: Zeroizing::new([7; 32]),
                    sensitive: Some(Zeroizing::new([7; 32])),
                });
            }
            let password = password.unwrap_or_else(|| "password".into());
            let full = Vault::open(vault, password.as_bytes())?;
            let mut keys = full.keys();
            if self.0.lock().unwrap().main_only {
                keys.sensitive = None;
            }
            Ok(keys)
        }

        fn confirm(&mut self, reason: &str) -> Result<(), Refusal> {
            let mut s = self.0.lock().unwrap();
            if s.unavailable {
                return Err(Refusal::Unavailable("no Touch ID here".into()));
            }
            s.reasons.push(reason.to_owned());
            if s.decline || s.decline_after.is_some_and(|n| s.reasons.len() > n) {
                return Err(Refusal::Declined);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestPrompt;
    use super::*;
    use stash_core::{Item, KdfParams};
    use tempfile::TempDir;

    const APPROVE: Needs = Needs {
        approval: true,
        sensitive: false,
    };
    const SENSITIVE: Needs = Needs {
        approval: true,
        sensitive: true,
    };

    fn vault() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let fast = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let mut vault = Vault::create(&path, b"password", fast).unwrap();
        vault.put("token", &Item::secret("x"), false).unwrap();
        (dir, path)
    }

    fn guard(policy: Policy) -> (TempDir, Guard<TestPrompt>, TestPrompt) {
        let (dir, path) = vault();
        let prompt = TestPrompt::default();
        (dir, Guard::new(path, policy, prompt.clone()), prompt)
    }

    fn touch_id(pause: bool) -> Policy {
        Policy {
            idle: Duration::from_secs(60),
            pause_after_decline: pause,
            password: Password::None,
        }
    }

    #[test]
    fn an_unlock_deletes_an_old_key_that_is_due() {
        use stash_core::FieldKind;
        for typed in [false, true] {
            let (_dir, mut g, _) = guard(touch_id(false));
            // Its old key was confirmed revoked long ago.
            let mut item = Item::secret("new");
            item.set("value before rotation", FieldKind::Concealed, "old");
            item.set("old key revoked", FieldKind::Text, "2020-01-01T00:00:00Z");
            let mut vault = Vault::open(g.path(), b"password").unwrap();
            vault.put("rotated", &item, false).unwrap();
            let open = if typed {
                g.open_with_password(b"password", Needs::default())
            } else {
                g.open("unlock", Needs::default())
            };
            let Ok(open) = open else { panic!("refused") };
            let found = open.item("rotated").unwrap();
            assert_eq!(found, Item::secret("new"));
        }
    }

    #[test]
    fn an_unlock_approves_only_its_own_request() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        assert!(g.open("first", APPROVE).is_ok());
        assert!(g.open("second", APPROVE).is_ok());
        assert!(g.open("third", Needs::default()).is_ok());
        assert_eq!(prompt.reasons(), ["first", "second"]);
    }

    #[test]
    fn the_sensitive_key_lasts_one_request() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        // An unlock's key lasts only as long as its own request.
        drop(g.open("unlock", Needs::default()).unwrap());
        assert!(!g.current().unwrap().has_sensitive());
        {
            let open = g.open("pay", SENSITIVE).unwrap();
            assert!(open.has_sensitive());
        }
        assert!(!g.current().unwrap().has_sensitive());
        assert!(g.open("pay again", SENSITIVE).unwrap().has_sensitive());
        assert_eq!(prompt.reasons(), ["unlock", "pay", "pay again"]);
    }

    #[test]
    fn a_locked_vaults_unlock_can_carry_the_sensitive_key() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        assert!(g.open("pay", SENSITIVE).unwrap().has_sensitive());
        assert_eq!(prompt.reasons(), ["pay"], "one prompt, not two");
    }

    #[test]
    fn idle_vaults_lock() {
        let (_dir, mut g, prompt) = guard(Policy {
            idle: Duration::ZERO,
            ..touch_id(false)
        });
        drop(g.open("one", Needs::default()).unwrap());
        assert!(g.current().is_none());
        assert!(!g.is_unlocked());
        drop(g.open("two", Needs::default()).unwrap());
        assert_eq!(prompt.reasons(), ["one", "two"]);
    }

    #[test]
    fn an_approval_just_given_outlasts_the_idle_time() {
        // Even with no idle time at all, the request that was just approved
        // gets its vault.
        let (_dir, mut g, _) = guard(Policy {
            idle: Duration::ZERO,
            ..touch_id(false)
        });
        let open = g.open("now", SENSITIVE).unwrap();
        assert!(open.item("token").is_ok());
    }

    #[test]
    fn declining_pauses_prompts_where_the_policy_says() {
        let (_dir, mut g, prompt) = guard(touch_id(true));
        prompt.decline(true);
        assert_eq!(g.open("one", APPROVE).err(), Some(Refusal::Declined));
        prompt.decline(false);
        assert_eq!(g.open("two", APPROVE).err(), Some(Refusal::Paused));
        assert_eq!(prompt.reasons(), ["one"], "no prompt while paused");
        g.last_decline = Some(Instant::now() - DECLINE_PAUSE);
        assert!(g.open("three", APPROVE).is_ok());

        let (_dir, mut g, prompt) = guard(touch_id(false));
        prompt.decline(true);
        assert_eq!(g.open("one", APPROVE).err(), Some(Refusal::Declined));
        prompt.decline(false);
        assert!(g.open("two", APPROVE).is_ok());
    }

    #[test]
    fn a_pause_still_serves_requests_that_need_no_prompt() {
        let (_dir, mut g, prompt) = guard(touch_id(true));
        drop(g.open("unlock", Needs::default()).unwrap());
        prompt.decline(true);
        assert_eq!(g.open("pay", SENSITIVE).err(), Some(Refusal::Declined));
        assert!(g.open("list", Needs::default()).is_ok());
    }

    #[test]
    fn touch_id_data_must_match_the_vault() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        prompt.stale(true);
        assert_eq!(g.open("one", APPROVE).err(), Some(Refusal::OutOfDate));
        prompt.stale(false);
        drop(g.open("two", Needs::default()).unwrap());
        prompt.stale(true);
        assert_eq!(g.open("three", SENSITIVE).err(), Some(Refusal::OutOfDate));
    }

    #[test]
    fn a_password_unlocks_but_approvals_still_prompt() {
        let (_dir, mut g, prompt) = guard(Policy {
            password: Password::Unlocks(Zeroizing::new("password".into())),
            ..touch_id(false)
        });
        drop(g.open("list", Needs::default()).unwrap());
        assert!(prompt.reasons().is_empty());
        assert!(g.open("sign", SENSITIVE).unwrap().has_sensitive());
        assert_eq!(prompt.reasons(), ["sign"]);
    }

    #[test]
    fn a_password_that_approves_never_prompts() {
        let (_dir, mut g, prompt) = guard(Policy {
            password: Password::Approves(Zeroizing::new("password".into())),
            ..touch_id(false)
        });
        assert!(g.open("sign", SENSITIVE).unwrap().has_sensitive());
        assert!(g.open("sign again", SENSITIVE).unwrap().has_sensitive());
        assert!(prompt.reasons().is_empty());
    }

    #[test]
    fn unlocking_pins_the_audit_key() {
        let (_dir, mut g, _) = guard(touch_id(false));
        drop(g.open("unlock", Needs::default()).unwrap());
        let event = audit::Event {
            time: audit::now_rfc3339(),
            client: "test".into(),
            tool: "test".into(),
            secrets: vec![],
            command: None,
            cwd: None,
            env: vec![],
            outcome: "approved".into(),
            exit_code: None,
            detail: None,
        };
        audit::record(g.audit_log(), &event).unwrap();
        let vault = Vault::open(g.path(), b"password").unwrap();
        let log = audit::read(g.audit_log(), &vault.audit_secret().unwrap(), 10).unwrap();
        assert_eq!(log.events.len(), 1);
    }

    #[test]
    fn lock_locks_now() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        drop(g.open("one", Needs::default()).unwrap());
        g.lock();
        assert!(g.current().is_none());
        drop(g.open("two", Needs::default()).unwrap());
        assert_eq!(prompt.reasons().len(), 2);
    }

    #[test]
    fn an_approval_carries_through_its_request() {
        // A locked vault's unlock names the request, so the request may
        // look first and approve after, without a second prompt.
        let (_dir, mut g, prompt) = guard(touch_id(false));
        let mut open = g.open("use token", Needs::default()).unwrap();
        assert!(open.contains("token").unwrap());
        open.require(SENSITIVE).unwrap();
        assert!(open.has_sensitive());
        drop(open);
        assert_eq!(prompt.reasons(), ["use token"]);

        // An unlocked vault asks once, on the request's own prompt.
        let mut open = g.open("again", Needs::default()).unwrap();
        open.require(APPROVE).unwrap();
        open.require(APPROVE).unwrap();
        drop(open);
        assert_eq!(prompt.reasons(), ["use token", "again"]);
    }

    #[test]
    fn a_decline_part_way_through_a_request_pauses_too() {
        let (_dir, mut g, prompt) = guard(touch_id(true));
        drop(g.open("unlock", Needs::default()).unwrap());
        prompt.decline(true);
        let mut open = g.open("use", Needs::default()).unwrap();
        assert_eq!(open.require(APPROVE), Err(Refusal::Declined));
        drop(open);
        prompt.decline(false);
        assert_eq!(g.open("use", APPROVE).err(), Some(Refusal::Paused));
    }

    #[test]
    fn a_typed_password_unlocks_and_approves() {
        let (_dir, mut g, prompt) = guard(touch_id(false));
        assert_eq!(
            g.open_with_password(b"wrong", Needs::default()).err(),
            Some(Refusal::WrongPassword)
        );
        drop(g.open_with_password(b"password", Needs::default()).unwrap());
        assert!(!g.current().unwrap().has_sensitive());
        assert_eq!(
            g.open_with_password(b"wrong", SENSITIVE).err(),
            Some(Refusal::WrongPassword)
        );
        assert!(
            g.open_with_password(b"password", SENSITIVE)
                .unwrap()
                .has_sensitive()
        );
        assert!(prompt.reasons().is_empty());
    }

    #[test]
    fn an_adopted_vault_is_unlocked_without_its_sensitive_key() {
        let (dir, mut g, prompt) = guard(touch_id(false));
        let fresh = Vault::open(&dir.path().join("vault.db"), b"password").unwrap();
        g.adopt(fresh);
        assert!(!g.current().unwrap().has_sensitive());
        assert!(prompt.reasons().is_empty());
    }

    #[test]
    fn one_off_commands_unlock_and_approve_through_the_same_rules() {
        let (_dir, path) = vault();
        let mut prompt = TestPrompt::default();
        let mut vault = touch_id_unlock(&mut prompt, &path, "unlock").unwrap();
        assert!(vault.has_sensitive(), "the unlock's own prompt brings it");
        vault.lock_sensitive();

        approval_keys(&mut prompt, &vault, "confirm").unwrap();
        assert!(!vault.has_sensitive());
        let keys = approval_keys(&mut prompt, &vault, "pay").unwrap();
        take_sensitive(&mut vault, &keys).unwrap();
        assert!(vault.has_sensitive());

        prompt.stale(true);
        assert_eq!(
            approval_keys(&mut prompt, &vault, "stale").err(),
            Some(Refusal::OutOfDate)
        );
        assert_eq!(
            touch_id_unlock(&mut prompt, &path, "stale").err(),
            Some(Refusal::OutOfDate)
        );
        prompt.stale(false);
        prompt.decline(true);
        assert_eq!(
            approval_keys(&mut prompt, &vault, "no").err(),
            Some(Refusal::Declined)
        );
        assert_eq!(
            prompt.reasons(),
            ["unlock", "confirm", "pay", "stale", "stale", "no"]
        );
    }
}
