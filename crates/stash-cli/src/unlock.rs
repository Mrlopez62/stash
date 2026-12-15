//! The open vault of a long-running process (the SSH agent, the browser
//! host), and the rules that guard it. Callers ask for the vault once per
//! request, saying what the request needs; this module decides whether that
//! takes a prompt, and enforces the rules every caller shares:
//!
//! - **An approval names its request.** A fresh unlock approves only the
//!   request its prompt was for; an earlier unlock never counts.
//! - **The sensitive key lasts one request.** It's dropped when the
//!   request's [`Open`] goes away, on every path.
//! - **Idle vaults lock.** A vault unused for the policy's idle time locks;
//!   a request that has just been approved is never cut off by that.
//! - **Declining can pause prompts.** If the policy says so, no prompt is
//!   shown for [`DECLINE_PAUSE`] after a declined one, so a program can't
//!   keep asking until a prompt is approved out of habit.
//! - **Touch ID data must match the open vault**, or it's refused as out
//!   of date.
//! - **Every unlock pins the audit log's key**, and a password unlock that
//!   upgraded the vault refreshes the other unlock methods.
//!
//! Where approvals come from is the [`Prompt`] seam: Touch ID in real use,
//! [`testing::TestPrompt`] in tests.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use stash_core::Vault;
use stash_core::crypto::ct_eq;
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
    /// Anything else: a wrong password, a damaged vault.
    Failed(String),
}

impl Refusal {
    fn failed(e: impl std::fmt::Display) -> Self {
        Self::Failed(e.to_string())
    }
}

/// Where approvals come from: a prompt that, when approved, recovers the
/// vault's keys. Touch ID in real use.
pub trait Prompt: Send {
    /// Show a prompt finishing the sentence "stash-touchid is trying to …".
    fn ask(&mut self, vault: &Path, reason: &str) -> Result<touchid::Keys, Refusal>;
}

pub struct TouchId;

impl Prompt for TouchId {
    fn ask(&mut self, vault: &Path, reason: &str) -> Result<touchid::Keys, Refusal> {
        let helper = touchid::helper()
            .ok_or_else(|| Refusal::Unavailable("the stash-touchid helper was not found".into()))?;
        if !touchid::is_enrolled(vault) {
            return Err(Refusal::NotSetUp);
        }
        touchid::unlock(&helper, vault, reason).map_err(|e| match e {
            touchid::UnlockError::Cancelled => Refusal::Declined,
            touchid::UnlockError::Unavailable(why) => Refusal::Unavailable(why),
            touchid::UnlockError::Failed(why) => Refusal::Failed(format!("Touch ID failed: {why}")),
        })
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
    pub fn current(&mut self) -> Option<Open<'_>> {
        self.expire();
        let (vault, at) = self.unlocked.as_mut()?;
        *at = Instant::now();
        Some(Open { vault, at })
    }

    /// The vault, ready for a request needing `needs`, prompting with
    /// `reason` if it must. `reason` names the request.
    pub fn open(&mut self, reason: &str, needs: Needs) -> Result<Open<'_>, Refusal> {
        self.expire();
        let result = self.prepare(reason, needs);
        if result == Err(Refusal::Declined) && self.policy.pause_after_decline {
            self.last_decline = Some(Instant::now());
        }
        result?;
        let (vault, at) = self.unlocked.as_mut().expect("prepare unlocks");
        *at = Instant::now();
        Ok(Open { vault, at })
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

    fn prepare(&mut self, reason: &str, needs: Needs) -> Result<(), Refusal> {
        let mut approved = false;
        if self.unlocked.is_none() {
            approved = self.unlock(reason)?;
        }
        let password_approves = matches!(self.policy.password, Password::Approves(_));
        let (vault, _) = self.unlocked.as_mut().expect("unlocked above");
        let has_sensitive = vault.has_sensitive();
        if approved && needs.sensitive && !has_sensitive && !password_approves {
            // The prompt just shown didn't recover the sensitive key.
            return Err(no_sensitive(vault));
        }
        if (needs.approval && !approved) || (needs.sensitive && !has_sensitive) {
            if password_approves {
                if needs.sensitive && !has_sensitive {
                    let Password::Approves(password) = &self.policy.password else {
                        unreachable!()
                    };
                    vault
                        .unlock_sensitive(password.as_bytes())
                        .map_err(Refusal::failed)?;
                }
            } else {
                self.check_pause()?;
                let keys = self.prompt.ask(&self.path, reason)?;
                let (vault, _) = self.unlocked.as_mut().expect("unlocked above");
                if !ct_eq(keys.main.as_ref(), vault.key()) {
                    return Err(Refusal::OutOfDate);
                }
                if needs.sensitive {
                    take_sensitive(vault, &keys)?;
                }
            }
        }
        if !needs.sensitive
            && let Some((vault, _)) = self.unlocked.as_mut()
        {
            // Only this request's own approval may leave it, and it didn't ask.
            vault.lock_sensitive();
        }
        Ok(())
    }

    /// Unlock with `reason`. Returns whether the unlock approved the
    /// request it was for.
    fn unlock(&mut self, reason: &str) -> Result<bool, Refusal> {
        let (vault, approved) = match &self.policy.password {
            Password::Unlocks(password) | Password::Approves(password) => {
                let vault =
                    Vault::open(&self.path, password.as_bytes()).map_err(Refusal::failed)?;
                crate::after_password_unlock(&self.path, &vault);
                let approves = matches!(self.policy.password, Password::Approves(_));
                (vault, approves)
            }
            Password::None => {
                self.check_pause()?;
                let keys = self.prompt.ask(&self.path, reason)?;
                let mut vault =
                    Vault::open_with_key(&self.path, &keys.main).map_err(|e| match e {
                        stash_core::Error::WrongKey => Refusal::OutOfDate,
                        e => Refusal::failed(e),
                    })?;
                if keys.sensitive.is_some() && vault.is_current() {
                    take_sensitive(&mut vault, &keys)?;
                }
                (vault, true)
            }
        };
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
}

/// Why an approval brought no sensitive key.
fn no_sensitive(vault: &Vault) -> Refusal {
    if vault.is_current() {
        Refusal::OutOfDate
    } else {
        Refusal::Failed("this vault needs `stash upgrade`".into())
    }
}

fn take_sensitive(vault: &mut Vault, keys: &touchid::Keys) -> Result<(), Refusal> {
    let key = match &keys.sensitive {
        Some(key) if vault.is_current() => key,
        _ => return Err(no_sensitive(vault)),
    };
    vault
        .unlock_sensitive_with_key(key)
        .map_err(|_| Refusal::OutOfDate)
}

/// The vault, ready for one request. When it goes away the sensitive key
/// is dropped and the idle clock restarts.
pub struct Open<'a> {
    vault: &'a mut Vault,
    at: &'a mut Instant,
}

impl std::ops::Deref for Open<'_> {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        self.vault
    }
}

impl std::ops::DerefMut for Open<'_> {
    fn deref_mut(&mut self) -> &mut Vault {
        self.vault
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.vault.lock_sensitive();
        *self.at = Instant::now();
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A prompt for tests: approves with the vault's keys (its password is
    /// `pw`) unless told to decline, and records every reason it showed.
    #[derive(Clone, Default)]
    pub struct TestPrompt(Arc<Mutex<State>>);

    #[derive(Default)]
    struct State {
        decline: bool,
        stale: bool,
        reasons: Vec<String>,
    }

    impl TestPrompt {
        pub fn decline(&self, decline: bool) {
            self.0.lock().unwrap().decline = decline;
        }
        /// Answer with keys that don't belong to the vault.
        pub fn stale(&self, stale: bool) {
            self.0.lock().unwrap().stale = stale;
        }
        pub fn reasons(&self) -> Vec<String> {
            self.0.lock().unwrap().reasons.clone()
        }
        pub fn clear(&self) {
            self.0.lock().unwrap().reasons.clear();
        }
    }

    impl Prompt for TestPrompt {
        fn ask(&mut self, vault: &Path, reason: &str) -> Result<touchid::Keys, Refusal> {
            let mut s = self.0.lock().unwrap();
            s.reasons.push(reason.to_owned());
            if s.decline {
                return Err(Refusal::Declined);
            }
            if s.stale {
                return Ok(touchid::Keys {
                    main: Zeroizing::new([7; 32]),
                    sensitive: Some(Zeroizing::new([7; 32])),
                });
            }
            let full = Vault::open(vault, b"pw").map_err(Refusal::failed)?;
            Ok(touchid::Keys {
                main: Zeroizing::new(*full.key()),
                sensitive: full.sensitive_key().map(|k| Zeroizing::new(*k)),
            })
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
        let mut vault = Vault::create(&path, b"pw", fast).unwrap();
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
        assert!(!g.open("unlock", Needs::default()).unwrap().has_sensitive());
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
        assert_eq!(g.open("three", APPROVE).err(), Some(Refusal::OutOfDate));
        assert_eq!(g.open("four", SENSITIVE).err(), Some(Refusal::OutOfDate));
    }

    #[test]
    fn a_password_unlocks_but_approvals_still_prompt() {
        let (_dir, mut g, prompt) = guard(Policy {
            password: Password::Unlocks(Zeroizing::new("pw".into())),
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
            password: Password::Approves(Zeroizing::new("pw".into())),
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
            outcome: "approved".into(),
            exit_code: None,
            detail: None,
        };
        audit::record(g.audit_log(), &event).unwrap();
        let vault = Vault::open(g.path(), b"pw").unwrap();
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
}
