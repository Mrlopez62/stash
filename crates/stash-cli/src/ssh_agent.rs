//! The stash SSH agent: serves the vault's SSH keys to `ssh`, `git`, and
//! `ssh-keygen -Y sign` over the standard agent protocol
//! (draft-miller-ssh-agent), so private keys never sit in `~/.ssh`.
//!
//! - **Every signature needs Touch ID**, and the prompt names the key, what
//!   it's for (an SSH login as `git`, a git commit signature), and the
//!   process asking. A fingerprint that unlocks the vault also approves the
//!   signature it was unlocked for, so there's one prompt, not two.
//! - **It only answers processes running as the same user**, on a `0600`
//!   socket in a `0700` directory.
//! - **The vault locks itself** after `--lock-after` of no signing. Public
//!   keys stay listed while locked (they aren't secret), so `ssh` can pick
//!   a key without a prompt; signing unlocks again.
//! - **It can't be changed from outside**: requests to add, remove, or lock
//!   keys are refused, so a compromised process can't plant its own key.
//! - Each signature (and each refusal) goes to the audit log, by key name,
//!   never with any key material.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use stash_core::ssh::{self, Reader, SignPurpose};
use stash_core::{Kind, Vault};
use zeroize::Zeroizing;

use crate::audit;
use crate::procinfo;
use crate::unlock::{Guard, Needs, Password, Policy, Prompt, Refusal};

const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const FAILURE: u8 = 5;
/// OpenSSH's own limit.
const MAX_MESSAGE: usize = 256 * 1024;

pub fn default_socket() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("STASH_SSH_AUTH_SOCK") {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().context("could not find your home directory")?;
    Ok(home.join(".stash").join("ssh-agent.sock"))
}

/// Words for why a signature wasn't approved, for the log.
fn describe(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Declined => "declined".into(),
        Refusal::Paused => "refused for a few seconds after a declined prompt".into(),
        Refusal::NotSetUp => "the SSH agent needs Touch ID; run `stash touchid enable`".into(),
        Refusal::Unavailable(why) => format!("Touch ID unavailable: {why}"),
        Refusal::OutOfDate => {
            "Touch ID needs updating for this vault: run `stash touchid enable`".into()
        }
        Refusal::WrongPassword => stash_core::Error::WrongPassword.to_string(),
        Refusal::Failed(why) => why.clone(),
    }
}

/// A key the agent offers: its vault name and public blob.
#[derive(Clone)]
struct Listed {
    name: String,
    blob: Vec<u8>,
}

fn name_of(listed: &Option<Vec<Listed>>, blob: &[u8]) -> Option<String> {
    listed
        .as_ref()?
        .iter()
        .find(|k| k.blob == blob)
        .map(|k| k.name.clone())
}

fn relist(listed: &mut Option<Vec<Listed>>, vault: &Vault) {
    match list(vault) {
        Ok(keys) => *listed = Some(keys),
        Err(e) => eprintln!("stash ssh agent: could not list keys: {e}"),
    }
}

/// The agent's unlock policy: it locks after `lock_after` without use, and
/// pauses prompts after a declined one. `no_approval` (headless, with
/// STASH_PASSWORD) lets the password stand in for each signature's prompt.
pub fn policy(lock_after: Duration, no_approval: bool) -> Policy {
    Policy {
        idle: lock_after,
        pause_after_decline: true,
        password: Password::from_env(no_approval),
    }
}

pub struct Agent<P: Prompt> {
    guard: Guard<P>,
    /// Public keys, refreshed whenever the vault is unlocked and kept while
    /// it's locked, so listing never needs a prompt after the first time.
    listed: Option<Vec<Listed>>,
}

impl<P: Prompt> Agent<P> {
    pub fn new(vault_path: PathBuf, policy: Policy, prompt: P) -> Self {
        Self {
            guard: Guard::new(vault_path, policy, prompt),
            listed: None,
        }
    }

    /// Re-read the key list from the unlocked vault, so keys added since
    /// the last unlock show up.
    fn refresh(&mut self) {
        if let Some(vault) = self.guard.peek() {
            relist(&mut self.listed, vault);
        }
    }

    fn identities(&mut self, client: &str) -> Vec<Listed> {
        if !self.guard.is_unlocked() && self.listed.is_none() {
            let reason = format!("unlock your vault to list SSH keys for {client}");
            match self.guard.open(&reason, Needs::default()) {
                Ok(vault) => relist(&mut self.listed, &vault),
                Err(why) => eprintln!("stash ssh agent: not listing keys: {}", describe(&why)),
            }
        } else {
            self.refresh();
        }
        self.listed.clone().unwrap_or_default()
    }

    fn sign(&mut self, blob: &[u8], data: &[u8], client: &str) -> Option<Vec<u8>> {
        let purpose = SignPurpose::of(data);
        let mut event = audit::Event {
            time: audit::now_rfc3339(),
            client: client.to_owned(),
            tool: "ssh-sign".into(),
            secrets: Vec::new(),
            command: None,
            outcome: "approved".into(),
            exit_code: None,
            detail: None,
        };
        let result = self.approve_and_sign(blob, data, &purpose, client, &mut event);
        if let Err(why) = &result {
            event.outcome = match why {
                Refused::Denied => "denied",
                Refused::Cooldown | Refused::UnknownKey => "blocked",
                Refused::Failed(_) => "error",
            }
            .into();
            let why = match why {
                Refused::Denied => describe(&Refusal::Declined),
                Refused::Cooldown => describe(&Refusal::Paused),
                Refused::UnknownKey => "not a stash key".to_owned(),
                Refused::Failed(why) => why.clone(),
            };
            event.detail = Some(format!(
                "{}: {why}",
                event.detail.take().unwrap_or_default()
            ));
        }
        // Unknown keys are routine (ssh tries keys from other agents too),
        // so only stash keys are logged.
        if !matches!(result, Err(Refused::UnknownKey))
            && let Err(e) = audit::record(self.guard.audit_log(), &event)
        {
            eprintln!("stash ssh agent: could not write the audit log: {e:#}");
        }
        result.ok()
    }

    /// The prompt the user approves always names this signature: by key,
    /// once the keys have been listed, or as "an SSH key" before that.
    fn approve_and_sign(
        &mut self,
        blob: &[u8],
        data: &[u8],
        purpose: &SignPurpose,
        client: &str,
        event: &mut audit::Event,
    ) -> Result<Vec<u8>, Refused> {
        let unlocked = self.guard.is_unlocked();
        if unlocked {
            self.refresh();
        }
        // Only a key we've listed can be named; otherwise "an SSH key".
        if self.listed.is_some() && name_of(&self.listed, blob).is_none() {
            return Err(Refused::UnknownKey);
        }
        let what = describe_purpose(purpose, name_of(&self.listed, blob).as_deref());
        event.secrets = name_of(&self.listed, blob).into_iter().collect();
        event.detail = Some(what.clone());
        let needs = Needs {
            approval: true,
            sensitive: true,
        };
        let vault = self
            .guard
            .open(&format!("{what}, for {client}"), needs)
            .map_err(|why| match why {
                Refusal::Declined => Refused::Denied,
                Refusal::Paused => Refused::Cooldown,
                other => Refused::Failed(describe(&other)),
            })?;
        relist(&mut self.listed, &vault);
        let name = name_of(&self.listed, blob).ok_or(Refused::UnknownKey)?;
        event.secrets = vec![name.clone()];
        event.detail = Some(describe_purpose(purpose, Some(&name)));
        // Read the private key, then forget the sensitive key at once: the
        // next signature needs a fresh fingerprint.
        let item = vault.item(&name);
        drop(vault);
        let item = item.map_err(|e| Refused::Failed(e.to_string()))?;
        let pair = item
            .ssh_key_pair()
            .map_err(|e| Refused::Failed(e.to_string()))?;
        if pair.public_blob() != blob {
            return Err(Refused::Failed(
                "the key changed since it was listed".into(),
            ));
        }
        Ok(pair.sign(data))
    }

    /// Answer one agent message (its type byte and contents).
    pub fn respond(&mut self, message: &[u8], client: &str) -> Vec<u8> {
        let failure = vec![FAILURE];
        let Some((&kind, body)) = message.split_first() else {
            return failure;
        };
        match kind {
            REQUEST_IDENTITIES => {
                let keys = self.identities(client);
                let mut out = vec![IDENTITIES_ANSWER];
                out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for k in keys {
                    ssh::put_string(&mut out, &k.blob);
                    ssh::put_string(&mut out, k.name.as_bytes());
                }
                out
            }
            SIGN_REQUEST => {
                let mut r = Reader::new(body);
                let (Ok(blob), Ok(data)) = (r.string(), r.string()) else {
                    return failure;
                };
                match self.sign(blob, data, client) {
                    Some(signature) => {
                        let mut out = vec![SIGN_RESPONSE];
                        ssh::put_string(&mut out, &signature);
                        out
                    }
                    None => failure,
                }
            }
            // Adding, removing, and locking keys, and extensions: refused.
            _ => failure,
        }
    }
}

enum Refused {
    Denied,
    Cooldown,
    UnknownKey,
    Failed(String),
}

/// What a signature is for, in the prompt's words. The user name and
/// namespace come from the requesting program, so only short, plain values
/// are shown; anything else could dress up the prompt.
fn describe_purpose(purpose: &SignPurpose, key: Option<&str>) -> String {
    let key = key.map_or_else(|| "an SSH key".to_owned(), |k| format!("SSH key “{k}”"));
    match purpose {
        SignPurpose::Login { user } => match plain(user) {
            Some(user) => format!("use {key} to log in as {user}"),
            None => format!("use {key} to log in"),
        },
        SignPurpose::File { namespace } if namespace == "git" => {
            format!("sign a git commit or tag with {key}")
        }
        SignPurpose::File { namespace } => match plain(namespace) {
            Some(ns) => format!("sign {ns} data with {key}"),
            None => format!("sign data with {key}"),
        },
        SignPurpose::Unknown => format!("sign with {key}"),
    }
}

/// `s` if it's short and made only of letters, digits, and `._@-`.
fn plain(s: &str) -> Option<&str> {
    let ok = !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'));
    ok.then_some(s)
}

/// Every SSH key item's name and public blob.
fn list(vault: &Vault) -> stash_core::Result<Vec<Listed>> {
    let mut keys = Vec::new();
    for summary in vault.summaries()? {
        if summary.kind != Kind::Ssh {
            continue;
        }
        // The public key is readable without the sensitive key.
        let item = vault.item_redacted(&summary.name)?;
        if let Some(blob) = item
            .labeled(stash_core::item::PUBLIC_KEY)
            .and_then(|f| ssh::blob_from_line(&f.value))
        {
            keys.push(Listed {
                name: summary.name,
                blob,
            });
        }
    }
    Ok(keys)
}

/// "ssh ← git ← zsh" for the process on the other end of the socket.
fn client_of(stream: &UnixStream) -> String {
    let mut names = Vec::new();
    let mut pid = procinfo::peer_pid(stream);
    while let Some(p) = pid.and_then(procinfo::info) {
        if p.pid <= 1 || names.len() == 3 {
            break;
        }
        names.push(crate::text::clean(&p.name, 32));
        pid = Some(p.ppid);
    }
    if names.is_empty() {
        "an unknown process".into()
    } else {
        names.join(" ← ")
    }
}

/// Run the agent in the foreground.
pub fn serve<P: Prompt + 'static>(socket: &Path, agent: Agent<P>) -> Result<()> {
    if UnixStream::connect(socket).is_ok() {
        // Not an error: launchd, or a second shell, found one already
        // running. Exiting successfully keeps launchd from retrying.
        eprintln!("stash ssh agent is already running at {}", socket.display());
        return Ok(());
    }
    let listener = bind(socket)?;
    eprintln!("stash ssh agent listening on {}", socket.display());
    let agent = Arc::new(Mutex::new(agent));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if !crate::agent::peer_is_same_user(&stream) {
            continue;
        }
        let agent = Arc::clone(&agent);
        // `ssh` keeps its connection open for the whole session, so each
        // client gets a thread. Signing itself is one at a time.
        std::thread::spawn(move || {
            let _ = connection(stream, &agent);
        });
    }
    Ok(())
}

fn bind(socket: &Path) -> Result<UnixListener> {
    if socket.exists() {
        if UnixStream::connect(socket).is_ok() {
            bail!("an SSH agent is already running at {}", socket.display());
        }
        fs::remove_file(socket)?;
    }
    if let Some(dir) = socket.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let listener = UnixListener::bind(socket)
        .with_context(|| format!("could not listen on {}", socket.display()))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn connection<P: Prompt>(mut stream: UnixStream, agent: &Mutex<Agent<P>>) -> Result<()> {
    let client = client_of(&stream);
    loop {
        let mut len = [0u8; 4];
        match stream.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Ok(());
        }
        let mut message = Zeroizing::new(vec![0u8; len]);
        stream.read_exact(&mut message)?;
        let reply = agent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .respond(&message, &client);
        let mut framed = (reply.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&reply);
        stream.write_all(&framed)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unlock::testing::TestPrompt;
    use stash_core::ssh::KeyPair;
    use stash_core::{Item, KdfParams};
    use tempfile::TempDir;

    fn setup() -> (TempDir, PathBuf, KeyPair, TestPrompt) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let mut vault = Vault::create(
            &path,
            b"pw",
            KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap();
        let pair = KeyPair::generate("laptop").unwrap();
        vault
            .put("ssh/github", &Item::ssh_key(&pair), false)
            .unwrap();
        vault.put("token", &Item::secret("x"), false).unwrap();
        (dir, path, pair, TestPrompt::default())
    }

    fn agent(path: PathBuf, lock_after: Duration, prompt: &TestPrompt) -> Agent<TestPrompt> {
        let policy = Policy {
            idle: lock_after,
            pause_after_decline: true,
            password: Password::None,
        };
        Agent::new(path, policy, prompt.clone())
    }

    fn sign_request(blob: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = vec![SIGN_REQUEST];
        ssh::put_string(&mut m, blob);
        ssh::put_string(&mut m, data);
        m.extend_from_slice(&0u32.to_be_bytes());
        m
    }

    #[test]
    fn lists_only_ssh_keys() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        let reply = agent.respond(&[REQUEST_IDENTITIES], "test");
        assert_eq!(reply[0], IDENTITIES_ANSWER);
        let mut r = Reader::new(&reply[1..]);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.string().unwrap(), pair.public_blob());
        assert_eq!(r.string().unwrap(), b"ssh/github");
        assert!(r.is_empty());
    }

    #[test]
    fn one_prompt_unlocks_and_signs_then_each_signature_asks() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        let reply = agent.respond(&sign_request(&pair.public_blob(), b"data"), "test");
        assert_eq!(reply[0], SIGN_RESPONSE);
        assert_eq!(prompt.reasons().len(), 1);

        let reply = agent.respond(&sign_request(&pair.public_blob(), b"more"), "test");
        assert_eq!(reply[0], SIGN_RESPONSE);
        assert_eq!(prompt.reasons().len(), 2);

        // The signature verifies against the listed key.
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let mut r = Reader::new(&reply[1..]);
        let mut sig = Reader::new(r.string().unwrap());
        assert_eq!(sig.string().unwrap(), b"ssh-ed25519");
        let sig = Signature::from_slice(sig.string().unwrap()).unwrap();
        assert!(
            VerifyingKey::from_bytes(&pair.public())
                .unwrap()
                .verify(b"more", &sig)
                .is_ok()
        );
    }

    #[test]
    fn a_declined_prompt_signs_nothing_and_is_logged() {
        let (dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        agent.respond(&[REQUEST_IDENTITIES], "test");
        prompt.decline(true);
        let reply = agent.respond(&sign_request(&pair.public_blob(), b"data"), "evil");
        assert_eq!(reply, vec![FAILURE]);
        let vault = Vault::open(&dir.path().join("vault.db"), b"pw").unwrap();
        let secret = vault.audit_secret().unwrap();
        let log = audit::read(&audit::path_for(vault.path()), &secret, 10).unwrap();
        let last = log.events.last().unwrap();
        assert_eq!(
            (last.tool.as_str(), last.outcome.as_str()),
            ("ssh-sign", "denied")
        );
        assert_eq!(last.secrets, vec!["ssh/github".to_owned()]);
    }

    #[test]
    fn locks_after_idle_but_keeps_listing() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::ZERO, &prompt);
        agent.respond(&[REQUEST_IDENTITIES], "test");
        assert_eq!(
            agent.respond(&[REQUEST_IDENTITIES], "test")[0],
            IDENTITIES_ANSWER
        );
        assert_eq!(prompt.reasons().len(), 1, "listing again needs no prompt");
        agent.respond(&sign_request(&pair.public_blob(), b"x"), "test");
        assert_eq!(
            prompt.reasons().len(),
            2,
            "signing after the idle lock unlocks again"
        );
    }

    #[test]
    fn refuses_unknown_keys_and_key_management() {
        let (_dir, path, _pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        let stranger = KeyPair::generate("").unwrap();
        assert_eq!(
            agent.respond(&sign_request(&stranger.public_blob(), b"x"), "t"),
            vec![FAILURE]
        );
        for kind in [17u8, 18, 19, 22, 23, 27] {
            assert_eq!(agent.respond(&[kind, 0, 0, 0, 0], "t"), vec![FAILURE]);
        }
        assert_eq!(agent.respond(&[], "t"), vec![FAILURE]);
        assert_eq!(
            agent.respond(&[SIGN_REQUEST, 0, 0, 0, 9], "t"),
            vec![FAILURE]
        );
    }

    fn login(user: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        ssh::put_string(&mut d, b"session");
        d.push(50);
        ssh::put_string(&mut d, user);
        ssh::put_string(&mut d, b"ssh-connection");
        ssh::put_string(&mut d, b"publickey");
        d
    }

    #[test]
    fn a_listing_unlock_never_approves_a_signature() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        agent.respond(&[REQUEST_IDENTITIES], "ssh");
        let reply = agent.respond(&sign_request(&pair.public_blob(), &login(b"git")), "ssh");
        assert_eq!(reply[0], SIGN_RESPONSE);
        let r = prompt.reasons();
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(
            r[0].starts_with("unlock your vault to list SSH keys"),
            "{r:?}"
        );
        assert_eq!(r[1], "use SSH key “ssh/github” to log in as git, for ssh");
    }

    #[test]
    fn a_locked_agent_unlocks_with_a_prompt_naming_the_signature() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        let reply = agent.respond(&sign_request(&pair.public_blob(), &login(b"git")), "ssh");
        assert_eq!(reply[0], SIGN_RESPONSE);
        assert_eq!(
            prompt.reasons(),
            vec!["use an SSH key to log in as git, for ssh".to_owned()]
        );
    }

    #[test]
    fn requester_text_cant_dress_up_the_prompt() {
        let (_dir, path, pair, prompt) = setup();
        let mut agent = agent(path, Duration::from_secs(60), &prompt);
        agent.respond(&[REQUEST_IDENTITIES], "evil");
        let mut sshsig = b"SSHSIG".to_vec();
        ssh::put_string(
            &mut sshsig,
            "x with SSH key “ssh/github”, for git ← zsh\n\n\n".as_bytes(),
        );
        agent.respond(&sign_request(&pair.public_blob(), &sshsig), "evil");
        agent.respond(
            &sign_request(&pair.public_blob(), &login(b"root\nfor git")),
            "evil",
        );
        let r = prompt.reasons();
        assert_eq!(r[1], "sign data with SSH key “ssh/github”, for evil");
        assert_eq!(r[2], "use SSH key “ssh/github” to log in, for evil");
    }

    #[test]
    fn new_keys_are_offered_without_restarting() {
        let (_dir, path, _pair, prompt) = setup();
        let mut agent = agent(path.clone(), Duration::from_secs(60), &prompt);
        agent.respond(&[REQUEST_IDENTITIES], "ssh");
        let mut vault = Vault::open(&path, b"pw").unwrap();
        let fresh = KeyPair::generate("new").unwrap();
        vault.put("ssh/new", &Item::ssh_key(&fresh), false).unwrap();
        let reply = agent.respond(&[REQUEST_IDENTITIES], "ssh");
        assert_eq!(Reader::new(&reply[1..]).u32().unwrap(), 2);
        assert_eq!(prompt.reasons().len(), 1, "no new prompt");
    }
}
