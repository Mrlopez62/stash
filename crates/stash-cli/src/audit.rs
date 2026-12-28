//! The audit log: one line per request from an AI agent, the browser, or an
//! SSH client, appended to `audit.log` next to the vault (mode `0600`). It
//! records who asked, for what, which secret *names*, and what happened. It
//! never records values.
//!
//! Each line is sealed to the vault's audit public key (see
//! `Vault::audit_public_key`), so processes can add to the log while the
//! vault is locked, but reading it takes an unlocked vault: the names of
//! your secrets and the sites you fill aren't left in plain text.
//!
//! Since v0.20 that key is X-Wing (X25519 + ML-KEM-768), so a copy of the
//! log taken today can't be read later with a quantum computer. Lines
//! sealed to the older X25519-only key still open, and are resealed to the
//! hybrid key by the next `stash audit` (or new keys).

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
pub(crate) use stash_core::date::format_utc;
use stash_core::{AuditPublicKey, Vault, audit_hybrid_seed, crypto};

use crate::{filelock, text};

/// Binds sealed lines to this use.
const SEAL_LABEL: &[u8] = b"stash/v3/audit-line";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    /// UTC, RFC 3339.
    pub time: String,
    /// The MCP client, as it named itself (e.g. `claude-code`).
    pub client: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Where the command ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// The variables the client set for the command: names only, or
    /// `NAME=stash://…` for one filled from a secret. Never plain values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// `approved`, `denied`, `blocked` (outside --allow), or `error`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// How a request ended, as the log words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Approved,
    /// The user said no.
    Denied,
    /// stash said no: outside `--allow`, the wrong site, or paused after a
    /// declined prompt.
    Blocked,
    Error,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Approved => "approved",
            Outcome::Denied => "denied",
            Outcome::Blocked => "blocked",
            Outcome::Error => "error",
        }
    }
}

/// An error a request can end in: which outcome it is, and why, as the log
/// records it.
pub trait Refusal {
    fn outcome(&self) -> Outcome;
    fn reason(&self) -> String;
}

/// A request from another program, recorded once it ends with
/// [`Request::finish`].
#[derive(Debug, Clone)]
pub struct Request {
    client: String,
    tool: String,
    pub secrets: Vec<String>,
    pub command: Option<String>,
    pub cwd: Option<String>,
    /// See [`Event::env`].
    pub env: Vec<String>,
    pub exit_code: Option<i32>,
    /// What was asked: `fill on github.com`. A refusal's reason follows it.
    pub detail: Option<String>,
}

impl Request {
    pub fn new(client: impl Into<String>, tool: impl Into<String>) -> Self {
        Self {
            client: client.into(),
            tool: tool.into(),
            secrets: Vec::new(),
            command: None,
            cwd: None,
            env: Vec::new(),
            exit_code: None,
            detail: None,
        }
    }

    pub fn secrets(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.secrets = names.into_iter().map(Into::into).collect();
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Record how the request ended. A log that can't be written is
    /// reported on stderr; the request's own result stands.
    pub fn finish<T, E: Refusal>(self, log: &Log, result: &Result<T, E>) {
        let event = self.event(result.as_ref().err().map(|e| (e.outcome(), e.reason())));
        if let Err(e) = record(log, &event) {
            eprintln!("stash: could not write the audit log: {e:#}");
        }
    }

    fn event(self, refused: Option<(Outcome, String)>) -> Event {
        let (outcome, detail) = match refused {
            None => (Outcome::Approved, self.detail),
            Some((outcome, why)) => (
                outcome,
                Some(match self.detail {
                    Some(what) => format!("{what}: {why}"),
                    None => why,
                }),
            ),
        };
        Event {
            time: now_rfc3339(),
            client: self.client,
            tool: self.tool,
            secrets: self.secrets,
            command: self.command,
            cwd: self.cwd,
            env: self.env,
            outcome: outcome.as_str().into(),
            exit_code: self.exit_code,
            detail,
        }
    }
}

/// One line of the file.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Sealed {
        sealed: String,
    },
    /// Written before v0.14, or while the vault had no audit key yet
    /// (names withheld then).
    Plain(Event),
}

/// Where a vault's log is, and which vault it's sealed for.
#[derive(Debug, Clone)]
pub struct Log {
    file: PathBuf,
    vault: PathBuf,
    /// The public key derived at this process's last unlock (see
    /// [`Log::pin`]).
    pinned: Option<AuditPublicKey>,
}

impl Log {
    /// Seal from now on to the key this vault derives, rather than the one
    /// published in the vault file, which a program running as you could
    /// swap. Long-lived processes call this after each unlock.
    pub fn pin(&mut self, vault: &Vault) {
        if let Ok(secret) = vault.audit_secret() {
            self.pinned = Some(AuditPublicKey::from_secret(&secret));
        }
    }

    #[cfg(test)]
    pub fn file(&self) -> &Path {
        &self.file
    }
}

pub fn path_for(vault: &Path) -> Log {
    Log {
        file: vault.with_file_name("audit.log"),
        vault: vault.to_owned(),
        pinned: None,
    }
}

/// Add an event, sealed to the vault's audit key. If the vault doesn't
/// have one yet (it hasn't been unlocked since v0.14), the line keeps only
/// who asked, the tool, and the outcome: no names, commands, or sites.
pub fn record(log: &Log, event: &Event) -> Result<()> {
    let public = log
        .pinned
        .clone()
        .or_else(|| Vault::audit_public_key(&log.vault).ok().flatten());
    let line = match public {
        Some(public) => seal(&public, event)?,
        None => serde_json::to_vec(&Line::Plain(Event {
            secrets: Vec::new(),
            command: None,
            cwd: None,
            env: Vec::new(),
            detail: Some("details withheld: unlock stash once to turn on the encrypted log".into()),
            ..event.clone()
        }))?,
    };
    let mut file = filelock::open_locked(&log.file)?;
    let mut line = line;
    line.push(b'\n');
    file.write_all(&line)?;
    Ok(())
}

/// Sealed to the hybrid key when there is one; to the X25519 key only for
/// a vault an older stash last unlocked.
fn seal(public: &AuditPublicKey, event: &Event) -> Result<Vec<u8>> {
    let plain = zeroize::Zeroizing::new(serde_json::to_vec(event)?);
    let sealed = match &public.hybrid {
        Some(hybrid) => crypto::hybrid_seal_to(hybrid, SEAL_LABEL, &plain)?,
        None => crypto::seal_to(&public.classic, SEAL_LABEL, &plain)?,
    };
    Ok(serde_json::to_vec(&Line::Sealed {
        sealed: BASE64.encode(sealed),
    })?)
}

/// What [`read`] found.
pub struct Contents {
    /// The last events asked for, oldest first.
    pub events: Vec<Event>,
    /// Sealed lines this vault's key can't open: written for older keys
    /// (before `stash rekey` couldn't reseal them) or not by stash.
    pub unreadable: usize,
    /// Lines still in plain text (from before the log was encrypted).
    pub plain: usize,
    /// Lines sealed only to the X25519 key (before v0.20, or by an older
    /// stash since), which [`rewrite`] moves to the hybrid key.
    pub classic: usize,
}

/// Read the log with an unlocked vault. Unparseable lines are skipped.
pub fn read(log: &Log, secret: &[u8; 32], limit: usize) -> Result<Contents> {
    let mut contents = Contents {
        events: Vec::new(),
        unreadable: 0,
        plain: 0,
        classic: 0,
    };
    for line in lines(&log.file)? {
        match line {
            Line::Plain(event) => {
                contents.plain += 1;
                contents.events.push(event);
            }
            Line::Sealed { sealed } => match open(secret, &sealed) {
                Some((event, how)) => {
                    if how == Sealing::Classic {
                        contents.classic += 1;
                    }
                    contents.events.push(event);
                }
                None => contents.unreadable += 1,
            },
        }
    }
    let skip = contents.events.len().saturating_sub(limit);
    contents.events.drain(..skip);
    Ok(contents)
}

/// One way a secret was used, however many times.
#[derive(Debug, PartialEq, Eq)]
pub struct Use {
    /// The last time.
    pub time: String,
    pub client: String,
    /// The command, or the tool if it ran none.
    pub what: String,
    pub cwd: Option<String>,
}

impl Use {
    /// For an app to show, with nothing in it that can't be seen.
    pub fn view(&self) -> serde_json::Value {
        serde_json::json!({
            "day": self.day(),
            "client": text::exact(&self.client),
            "what": text::exact(&self.what),
            "cwd": self.cwd.as_deref().map(text::exact),
        })
    }

    fn day(&self) -> &str {
        self.time.split('T').next().unwrap_or_default()
    }

    pub fn describe(&self) -> String {
        let mut line = format!("{}  {}  {}", self.day(), self.client, self.what);
        if let Some(cwd) = &self.cwd {
            line.push_str(&format!("  in {cwd}"));
        }
        line
    }
}

/// The approved uses of the item `name` or its fields, latest first. Only
/// what the log covers: not what the user ran, nor uses under another name.
pub fn uses(log: &Log, secret: &[u8; 32], name: &str) -> Result<Vec<Use>> {
    let mut uses: Vec<Use> = Vec::new();
    for event in read(log, secret, usize::MAX)?.events.into_iter().rev() {
        let used = event
            .secrets
            .iter()
            .any(|s| s.split('#').next() == Some(name));
        if !used || event.outcome != Outcome::Approved.as_str() {
            continue;
        }
        let found = Use {
            time: event.time,
            client: event.client,
            what: event.command.unwrap_or(event.tool),
            cwd: event.cwd,
        };
        if !uses
            .iter()
            .any(|u| (&u.client, &u.what, &u.cwd) == (&found.client, &found.what, &found.cwd))
        {
            uses.push(found);
        }
    }
    Ok(uses)
}

fn lines(path: &Path) -> Result<Vec<Line>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
    };
    Ok(BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str(&line).ok())
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sealing {
    Hybrid,
    Classic,
}

/// Open a line sealed either way. Lines don't say which: an older stash
/// rewriting the log keeps lines it can't open as they are, but would drop
/// any marker it doesn't know, so both are tried (hybrid first).
fn open(secret: &[u8; 32], sealed: &str) -> Option<(Event, Sealing)> {
    let blob = BASE64.decode(sealed).ok()?;
    let (plain, how) = if blob.len() > crypto::HYBRID_CIPHERTEXT_LEN
        && let Ok(plain) = crypto::hybrid_open_sealed(&audit_hybrid_seed(secret), SEAL_LABEL, &blob)
    {
        (plain, Sealing::Hybrid)
    } else {
        (
            crypto::open_sealed(secret, SEAL_LABEL, &blob).ok()?,
            Sealing::Classic,
        )
    };
    Some((serde_json::from_slice(&plain).ok()?, how))
}

/// Seal every line to the hybrid key of `secret` (the vault's audit
/// secret): plain-text lines from before the log was encrypted, lines
/// sealed only to its X25519 key, and (with `old`) lines sealed to a
/// vault's previous key, so `stash passwd` and `stash rekey` don't lose the
/// history. Lines that can't be opened are kept as they are.
pub fn rewrite(log: &Log, old: Option<&[u8; 32]>, secret: &[u8; 32]) -> Result<()> {
    let public = AuditPublicKey::from_secret(secret);
    let guard = filelock::open_locked(&log.file)?;
    let mut out = Vec::new();
    let mut changed = false;
    for line in lines(&log.file)? {
        let event = match &line {
            Line::Plain(event) => Some(event.clone()),
            Line::Sealed { sealed } => match open(secret, sealed) {
                Some((_, Sealing::Hybrid)) => None,
                Some((event, Sealing::Classic)) => Some(event),
                None => old
                    .and_then(|old| open(old, sealed))
                    .map(|(event, _)| event),
            },
        };
        let bytes = match event {
            Some(event) => {
                changed = true;
                seal(&public, &event)?
            }
            None => serde_json::to_vec(&line)?,
        };
        out.extend(bytes);
        out.push(b'\n');
    }
    if !changed {
        return Ok(());
    }
    filelock::replace(&log.file, &out)?;
    drop(guard);
    Ok(())
}

pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_utc(secs)
}

/// One line for `stash audit`.
pub fn describe(e: &Event) -> String {
    let mut line = format!(
        "{}  {:<12} {:<17} {:<8}",
        e.time.replace('T', " ").trim_end_matches('Z'),
        e.client,
        e.tool,
        e.outcome
    );
    if let Some(command) = &e.command {
        line.push_str(&format!(" `{command}`"));
    }
    if !e.secrets.is_empty() {
        line.push_str(&format!(" [{}]", e.secrets.join(", ")));
    }
    if !e.env.is_empty() {
        line.push_str(&format!(" env {}", e.env.join(" ")));
    }
    if let Some(cwd) = &e.cwd {
        line.push_str(&format!(" in {cwd}"));
    }
    if let Some(code) = e.exit_code {
        line.push_str(&format!(" exit {code}"));
    }
    if let Some(detail) = &e.detail {
        line.push_str(&format!(" ({detail})"));
    }
    line
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn formats_utc_dates() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc(1_792_243_442), "2026-10-17T13:24:02Z");
    }

    fn event(i: u64, secret: &str) -> Event {
        Event {
            time: format_utc(i),
            client: "test".into(),
            tool: "get_secret".into(),
            secrets: vec![secret.into()],
            command: Some("deploy".into()),
            cwd: None,
            env: Vec::new(),
            outcome: "approved".into(),
            exit_code: None,
            detail: Some("from example.com".into()),
        }
    }

    fn vault(dir: &TempDir) -> Vault {
        Vault::create(
            &dir.path().join("vault.db"),
            b"password",
            stash_core::KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap()
    }

    /// A refusal as a test says it.
    struct Said(Outcome, &'static str);

    impl Refusal for Said {
        fn outcome(&self) -> Outcome {
            self.0
        }
        fn reason(&self) -> String {
            self.1.into()
        }
    }

    #[test]
    fn uses_of_a_secret_are_grouped_and_only_the_approved_ones() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let log = path_for(vault.path());
        let mut denied = event(5, "k");
        denied.outcome = "denied".into();
        let mut other_command = event(3, "k#id");
        other_command.command = Some("build".into());
        for e in [
            event(1, "k"),
            event(86_400, "k"),
            other_command,
            denied,
            event(6, "k2"),
        ] {
            record(&log, &e).unwrap();
        }
        let secret = vault.audit_secret().unwrap();
        let found: Vec<String> = uses(&log, &secret, "k")
            .unwrap()
            .iter()
            .map(Use::describe)
            .collect();
        assert_eq!(
            found,
            ["1970-01-01  test  build", "1970-01-02  test  deploy"]
        );
    }

    #[test]
    fn a_request_is_recorded_with_how_it_ended() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let log = path_for(vault.path());
        let fill = || {
            Request::new("Safari", "autofill")
                .secrets(["github"])
                .detail("fill on github.com")
        };
        fill().finish(&log, &Ok::<_, Said>(()));
        fill().finish(&log, &Err::<(), _>(Said(Outcome::Denied, "cancelled")));
        let mut run = Request::new("claude-code", "run_with_secrets");
        run.command = Some("deploy".into());
        run.exit_code = Some(1);
        run.finish(
            &log,
            &Err::<(), _>(Said(Outcome::Blocked, "outside --allow")),
        );
        Request::new("ssh", "ssh-sign").finish(&log, &Err::<(), _>(Said(Outcome::Error, "boom")));

        let events = read(&log, &vault.audit_secret().unwrap(), 10)
            .unwrap()
            .events;
        let seen: Vec<_> = events
            .iter()
            .map(|e| (e.outcome.as_str(), e.detail.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                ("approved", Some("fill on github.com")),
                ("denied", Some("fill on github.com: cancelled")),
                ("blocked", Some("outside --allow")),
                ("error", Some("boom")),
            ]
        );
        assert_eq!(
            (events[0].client.as_str(), events[0].tool.as_str()),
            ("Safari", "autofill")
        );
        assert_eq!(events[0].secrets, ["github"]);
        assert_eq!(
            (events[2].command.as_deref(), events[2].exit_code),
            (Some("deploy"), Some(1))
        );
        assert!(!events[0].time.is_empty());
    }

    #[test]
    fn a_log_that_cant_be_written_leaves_the_request_alone() {
        let dir = TempDir::new().unwrap();
        let log = path_for(&dir.path().join("missing/vault.db"));
        let result = Err::<(), _>(Said(Outcome::Denied, "cancelled"));
        Request::new("Safari", "autofill").finish(&log, &result);
        assert!(!log.file().exists());
    }

    #[test]
    fn events_are_sealed_and_read_back_only_with_the_vault() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let log = path_for(vault.path());
        for i in 0..5 {
            record(&log, &event(i, "github/token")).unwrap();
        }
        let raw = std::fs::read_to_string(log.file()).unwrap();
        assert_eq!(raw.lines().count(), 5);
        for hidden in ["github", "deploy", "example.com", "get_secret"] {
            assert!(!raw.contains(hidden), "{hidden} is in the log file");
        }

        let secret = vault.audit_secret().unwrap();
        let read = read(&log, &secret, 2).unwrap();
        assert_eq!(
            read.events,
            vec![event(3, "github/token"), event(4, "github/token")]
        );
        assert_eq!((read.unreadable, read.plain, read.classic), (0, 0, 0));
        let other = Vault::create(
            &dir.path().join("other.db"),
            b"password",
            stash_core::KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap();
        let wrong = super::read(&log, &other.audit_secret().unwrap(), 10).unwrap();
        assert_eq!((wrong.events.len(), wrong.unreadable), (0, 5));

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(log.file()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn old_plain_lines_are_read_then_sealed_and_rekeys_keep_history() {
        let dir = TempDir::new().unwrap();
        let mut vault = vault(&dir);
        let log = path_for(vault.path());
        let mut legacy = serde_json::to_vec(&event(1, "legacy-plain-name")).unwrap();
        legacy.push(b'\n');
        std::fs::write(log.file(), legacy).unwrap();
        record(&log, &event(2, "github/token")).unwrap();

        let secret = vault.audit_secret().unwrap();
        let before = read(&log, &secret, 10).unwrap();
        assert_eq!((before.events.len(), before.plain), (2, 1));
        rewrite(&log, None, &secret).unwrap();
        // Long enough that random base64 can't contain it by chance.
        assert!(
            !std::fs::read_to_string(log.file())
                .unwrap()
                .contains("legacy-plain-name")
        );
        assert_eq!(read(&log, &secret, 10).unwrap().events, before.events);

        // New keys: the history is resealed to them.
        vault.rekey(b"password", None).unwrap();
        let new = vault.audit_secret().unwrap();
        assert_eq!(read(&log, &new, 10).unwrap().unreadable, 2);
        rewrite(&log, Some(&secret), &new).unwrap();
        assert_eq!(read(&log, &new, 10).unwrap().events, before.events);
    }

    #[test]
    fn lines_are_sealed_post_quantum_and_old_x25519_lines_are_moved_over() {
        let dir = TempDir::new().unwrap();
        let mut vault = vault(&dir);
        let log = path_for(vault.path());
        let secret = vault.audit_secret().unwrap();

        // Lines from stash before v0.20: sealed to the X25519 key alone.
        let classic = AuditPublicKey {
            classic: crypto::x25519_public(&secret),
            hybrid: None,
        };
        let mut old = Vec::new();
        for i in 0..2 {
            old.extend(seal(&classic, &event(i, "github/token")).unwrap());
            old.push(b'\n');
        }
        std::fs::write(log.file(), old).unwrap();
        // A new line is hybrid: an X-Wing ciphertext leads it.
        record(&log, &event(2, "github/token")).unwrap();
        let last = std::fs::read_to_string(log.file()).unwrap();
        let last: serde_json::Value = serde_json::from_str(last.lines().last().unwrap()).unwrap();
        let blob = BASE64.decode(last["sealed"].as_str().unwrap()).unwrap();
        assert!(blob.len() > crypto::HYBRID_CIPHERTEXT_LEN);
        assert!(crypto::open_sealed(&secret, SEAL_LABEL, &blob).is_err());

        let before = read(&log, &secret, 10).unwrap();
        assert_eq!(before.events.len(), 3);
        assert_eq!((before.classic, before.unreadable), (2, 0));

        // `stash audit` reseals the old lines, and nothing is lost.
        rewrite(&log, None, &secret).unwrap();
        let after = read(&log, &secret, 10).unwrap();
        assert_eq!(after.events, before.events);
        assert_eq!((after.classic, after.unreadable), (0, 0));

        // So do new keys.
        vault.rekey(b"password", None).unwrap();
        let new = vault.audit_secret().unwrap();
        rewrite(&log, Some(&secret), &new).unwrap();
        let moved = read(&log, &new, 10).unwrap();
        assert_eq!(moved.events, before.events);
        assert_eq!((moved.classic, moved.unreadable), (0, 0));
    }

    #[test]
    fn an_older_stash_can_still_write_lines_that_open() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        // The vault as stash before v0.20 leaves it: X25519 key only.
        rusqlite::Connection::open(vault.path())
            .unwrap()
            .execute("DELETE FROM meta WHERE key = 'audit_hybrid_key'", [])
            .unwrap();
        let log = path_for(vault.path());
        record(&log, &event(1, "github/token")).unwrap();
        let read = read(&log, &vault.audit_secret().unwrap(), 10).unwrap();
        assert_eq!((read.events.len(), read.classic), (1, 1));
    }

    #[test]
    fn a_pinned_key_ignores_a_swapped_public_key() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let mut log = path_for(vault.path());
        log.pin(&vault);
        // Another program puts its own key in the vault file.
        let attacker = crypto::random_key().unwrap();
        rusqlite::Connection::open(vault.path())
            .unwrap()
            .execute(
                "UPDATE meta SET value = ?1 WHERE key = 'audit_public_key'",
                [crypto::x25519_public(&attacker).as_slice()],
            )
            .unwrap();
        record(&log, &event(1, "github/token")).unwrap();
        assert_eq!(
            read(&log, &vault.audit_secret().unwrap(), 10)
                .unwrap()
                .events
                .len(),
            1
        );
        assert!(read(&log, &attacker, 10).unwrap().events.is_empty());
    }

    #[test]
    fn without_an_audit_key_names_are_withheld() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        // A vault that hasn't been unlocked since the log was encrypted.
        rusqlite::Connection::open(vault.path())
            .unwrap()
            .execute("DELETE FROM meta WHERE key = 'audit_public_key'", [])
            .unwrap();
        let log = path_for(vault.path());
        record(&log, &event(1, "github/token")).unwrap();
        let raw = std::fs::read_to_string(log.file()).unwrap();
        assert!(raw.contains("approved") && !raw.contains("github") && !raw.contains("deploy"));
    }
}
