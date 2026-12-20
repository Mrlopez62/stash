//! The session agent: a short-lived background process that keeps an unlocked
//! vault's main key in memory, so one Touch ID or password unlock covers the
//! next few commands. It works like `ssh-agent`.
//!
//! - **The key never goes to a listener found by its path.** The command that
//!   unlocked starts the agent itself and passes the key over a private
//!   socket pair only the two of them hold ([`put`]). The agent's own socket
//!   has no request that stores a key, so a program listening in its place
//!   can learn the vault's path and nothing more.
//! - **One agent per session:** a vault, and the process that unlocked it
//!   (the unlocking command's parent, usually your shell), each with its own
//!   socket (`~/.stash/agent.sock-<hash>`, mode `0600`). It only answers
//!   processes running as the same user.
//! - **Sessions are scoped to their owner.** A `GET` succeeds only if the
//!   kernel says the requester's parent is the owner (pid and start time), so
//!   commands you type in that shell reuse the session. Anything else, like a
//!   command launched by `stash run`, a script, or an AI agent's shell, has a
//!   different parent and must unlock for itself, with a prompt saying who is
//!   asking.
//! - The agent exits, forgetting the key, once it has gone unused for its
//!   idle timeout, its owner has exited, it's told to lock, or its socket is
//!   no longer the one at its path (so no agent is ever out of reach of
//!   `stash lock`).
//!
//! Protocol: one request line and one response line per connection.
//!
//! ```text
//! GET <vault>  -> KEY <hex> | NONE
//! LOCK         -> OK
//! ```

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use stash_core::crypto::{self, SecretKey};
use zeroize::Zeroizing;

use crate::procinfo::{self, Identity};

/// How long a new agent and the command starting it wait for each other.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How often an agent checks its owner and its socket.
const CHECK_INTERVAL: Duration = Duration::from_millis(500);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST_LEN: u64 = 8 * 1024;
/// `sun_path` is 104 bytes on macOS (108 on Linux), including the NUL.
const MAX_SOCKET_PATH_LEN: usize = 103;

/// What session sockets are named after (see [`session_socket`]). Versions
/// before 0.21 listened here, with one agent for every session.
pub fn default_socket() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("STASH_AGENT_SOCK") {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().context("could not find your home directory")?;
    Ok(home.join(".stash").join("agent.sock"))
}

/// The socket for one session: `base`, plus a name for its vault and owner.
fn session_socket(base: &Path, vault: &str, owner: Identity) -> PathBuf {
    let id = format!("{} {} {vault}", owner.pid, owner.start);
    let hash = Sha256::digest(id.as_bytes());
    let mut path = base.as_os_str().to_owned();
    path.push("-");
    path.push(&*crypto::to_hex(&hash[..8]));
    PathBuf::from(path)
}

/// Every session socket there is now.
fn session_sockets(base: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (base.parent(), base.file_name()) else {
        return Vec::new();
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefix = format!("{}-", name.to_string_lossy());
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
        .map(|e| e.path())
        .collect()
}

/// The process a session belongs to when `pid` asks: its parent. Never
/// `launchd`/`init`, which adopts every orphan.
fn owner_for(pid: i32) -> Option<Identity> {
    let parent = procinfo::info(pid)?.ppid;
    if parent <= 1 {
        return None;
    }
    Some(procinfo::info(parent)?.identity())
}

// ---- the agent ----

/// A session, as the unlocking command hands it over.
struct Session {
    key: SecretKey,
    vault: String,
    owner: Identity,
    idle_timeout: Duration,
    last_used: Instant,
}

impl Session {
    fn to_line(
        key: &[u8; 32],
        vault: &str,
        owner: Identity,
        idle_timeout: Duration,
    ) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{} {} {} {} {vault}\n",
            crypto::to_hex(key).as_str(),
            idle_timeout.as_secs(),
            owner.pid,
            owner.start
        ))
    }

    fn from_line(line: &str) -> Option<Self> {
        let mut parts = line.strip_suffix('\n')?.splitn(5, ' ');
        Some(Self {
            key: crypto::key_from_hex(parts.next()?)?,
            idle_timeout: Duration::from_secs(parts.next()?.parse().ok()?),
            owner: Identity {
                pid: parts.next()?.parse().ok()?,
                start: parts.next()?.parse().ok()?,
            },
            vault: parts.next()?.to_owned(),
            last_used: Instant::now(),
        })
    }

    fn over(&self) -> bool {
        self.last_used.elapsed() >= self.idle_timeout
    }
}

/// A listening socket, and the file it's reached by.
struct Bound {
    listener: UnixListener,
    path: PathBuf,
    file: (u64, u64),
}

fn file_id(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

impl Bound {
    /// Listen at `path`, replacing a socket nobody listens on any more.
    fn new(path: &Path) -> Result<Self> {
        if file_id(path).is_some() {
            if connect(path).is_ok() {
                bail!("another program is listening on {}", path.display());
            }
            fs::remove_file(path)?;
        }
        if let Some(dir) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            file: file_id(path).context("the socket is gone")?,
        })
    }

    /// Whether the path still leads here.
    fn reachable(&self) -> bool {
        file_id(&self.path) == Some(self.file)
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        // Never another agent's socket.
        if self.reachable() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Run the agent started by [`put`], which holds the other end of stdin.
pub fn serve_from_stdin(socket: &Path) -> Result<()> {
    let stdin = std::io::stdin().as_fd().try_clone_to_owned()?;
    let channel = UnixStream::from(stdin);
    channel
        .peer_addr()
        .context("the session agent is started by stash itself, when you unlock")?;
    serve(socket, channel)
}

/// Take a session over `channel`, then serve it at `socket` until it ends.
fn serve(socket: &Path, channel: UnixStream) -> Result<()> {
    channel.set_read_timeout(Some(STARTUP_TIMEOUT))?;
    channel.set_write_timeout(Some(STARTUP_TIMEOUT))?;
    let bound = match Bound::new(socket) {
        Ok(bound) => bound,
        Err(e) => {
            let _ = writeln!(&channel, "{}", format!("{e:#}").replace('\n', " "));
            return Err(e);
        }
    };
    // Asked for only now: this process is hardened, and its socket is ready.
    (&channel).write_all(b"READY\n")?;
    let mut line = Zeroizing::new(String::with_capacity(MAX_REQUEST_LEN as usize));
    BufReader::new(&channel)
        .take(MAX_REQUEST_LEN)
        .read_line(&mut line)?;
    let mut session = Session::from_line(&line).context("malformed session")?;
    drop(line);
    (&channel).write_all(b"OK\n")?;
    drop(channel);

    let here = socket.to_owned();
    std::thread::spawn(move || sweep(&here));

    let mut checked = Instant::now();
    while !session.over() {
        match bound.listener.accept() {
            // A misbehaving client must not take the agent down.
            Ok((stream, _)) => {
                if handle(stream, &mut session).unwrap_or(false) {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL_INTERVAL),
            Err(e) => return Err(e.into()),
        }
        if checked.elapsed() >= CHECK_INTERVAL {
            checked = Instant::now();
            let owner = procinfo::info(session.owner.pid).map(|p| p.identity());
            if owner != Some(session.owner) || !bound.reachable() {
                break;
            }
        }
    }
    Ok(())
}

/// Remove sockets that killed agents left next to `socket`.
fn sweep(socket: &Path) {
    /// Not one that's only just being set up.
    const OLD: Duration = Duration::from_secs(60);
    let name = socket.to_string_lossy();
    let Some((base, _)) = name.rsplit_once('-') else {
        return;
    };
    for path in session_sockets(Path::new(base)) {
        let old = fs::symlink_metadata(&path)
            .and_then(|m| m.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > OLD));
        if old && connect(&path).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Answer one request. Whether it was to lock.
fn handle(stream: UnixStream, session: &mut Session) -> Result<bool> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    if !peer_is_same_user(&stream) {
        return Ok(false);
    }
    let requester = || procinfo::peer_pid(&stream).and_then(owner_for);
    // Looked up before and after, so a pid that's reused while the request
    // comes in doesn't count as the process it now belongs to.
    let before = requester();
    let mut line = String::new();
    BufReader::new(&stream)
        .take(MAX_REQUEST_LEN)
        .read_line(&mut line)?;
    let owner = requester().filter(|now| Some(*now) == before);
    let request = line.trim_end_matches('\n');
    let response = respond(request, owner, session);
    (&stream).write_all(response.as_bytes())?;
    Ok(request == "LOCK")
}

fn respond(request: &str, owner: Option<Identity>, session: &mut Session) -> Zeroizing<String> {
    let reply = |s: &str| Zeroizing::new(format!("{s}\n"));
    match request.split_once(' ') {
        Some(("GET", vault)) => {
            if owner != Some(session.owner) || vault != session.vault || session.over() {
                return reply("NONE");
            }
            session.last_used = Instant::now();
            let hex = crypto::to_hex(session.key.as_ref());
            Zeroizing::new(format!("KEY {}\n", hex.as_str()))
        }
        None if request == "LOCK" => {
            session.key = SecretKey::from([0; 32]);
            session.idle_timeout = Duration::ZERO;
            reply("OK")
        }
        _ => reply("ERR"),
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub(crate) fn peer_is_same_user(stream: &UnixStream) -> bool {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the fd is a valid, open socket owned by `stream`.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    rc == 0 && uid == unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_is_same_user(stream: &UnixStream) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes of the sizes given.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0 && cred.uid == unsafe { libc::geteuid() }
}

// ---- client side ----

/// Do something that could block on another program, but not for long: a
/// listener that isn't stash could keep us waiting forever.
fn within<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> impl FnOnce() -> Option<T> {
    let (done, result) = mpsc::channel();
    let deadline = Instant::now() + limit;
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    move || {
        result
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
    }
}

fn connect(socket: &Path) -> std::io::Result<UnixStream> {
    let socket = socket.to_owned();
    within(IO_TIMEOUT, move || UnixStream::connect(socket))()
        .unwrap_or_else(|| Err(ErrorKind::TimedOut.into()))
}

/// Send one request, which never holds a secret: there's no telling who is
/// listening. The result waits for the answer.
fn request(socket: &Path, line: &str) -> impl FnOnce() -> Option<Zeroizing<String>> + use<> {
    let (socket, line) = (socket.to_owned(), format!("{line}\n"));
    let answer = within(IO_TIMEOUT, move || -> Option<Zeroizing<String>> {
        let mut stream = UnixStream::connect(socket).ok()?;
        stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
        stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
        stream.write_all(line.as_bytes()).ok()?;
        let mut response = Zeroizing::new(String::with_capacity(128));
        BufReader::new(stream)
            .take(MAX_REQUEST_LEN)
            .read_line(&mut response)
            .ok()?;
        Some(Zeroizing::new(response.trim_end().to_owned()))
    });
    move || answer().flatten()
}

/// Paths are sent on one line, so a vault path containing a newline can't
/// have sessions.
fn usable(vault: &Path) -> Option<&str> {
    vault.to_str().filter(|p| !p.contains('\n'))
}

fn my_owner() -> Option<Identity> {
    owner_for(std::process::id() as i32)
}

/// The vault's key, if this process's parent has a session. The caller
/// checks it against the vault: whatever answered may not be stash.
pub fn get(base: &Path, vault: &Path) -> Option<SecretKey> {
    let vault = usable(vault)?;
    get_from(&session_socket(base, vault, my_owner()?), vault)
}

fn get_from(socket: &Path, vault: &str) -> Option<SecretKey> {
    let response = request(socket, &format!("GET {vault}"))()?;
    crypto::key_from_hex(response.strip_prefix("KEY ")?)
}

/// Start a session: an agent of our own, holding `key` for this process's
/// parent.
pub fn put(base: &Path, vault: &Path, key: &[u8; 32], idle_timeout: Duration) -> Result<()> {
    let vault = usable(vault).context("this vault's path can't be used with sessions")?;
    let owner = my_owner().context("couldn't tell which program started stash")?;
    let socket = session_socket(base, vault, owner);
    let len = socket.as_os_str().len();
    if len > MAX_SOCKET_PATH_LEN {
        bail!(
            "the session socket's path is {len} bytes, over the {MAX_SOCKET_PATH_LEN}-byte limit \
             for Unix sockets ({}); set STASH_AGENT_SOCK to a shorter path",
            socket.display()
        );
    }
    // Only an agent that was given this key can answer with it.
    let running = || get_from(&socket, vault).is_some_and(|k| *k == *key);
    if running() {
        return Ok(());
    }
    // Otherwise whoever is there (an agent with an older key, if it's
    // stash) is asked to leave. An agent takes its socket with it.
    if connect(&socket).is_ok() {
        let there = file_id(&socket);
        request(&socket, "LOCK")();
        let deadline = Instant::now() + Duration::from_secs(1);
        while file_id(&socket) == there && Instant::now() < deadline {
            std::thread::sleep(POLL_INTERVAL);
        }
        if connect(&socket).is_ok() {
            bail!(
                "another program (not stash) is listening on {}, where your session would be. \
                 It wasn't given your key. If you didn't expect that, something on this \
                 computer may be trying to steal it",
                socket.display()
            );
        }
    }
    let line = Session::to_line(key, vault, owner, idle_timeout);
    match start(&socket, &line) {
        // Another command in this shell got there first.
        Err(_) if running() => Ok(()),
        result => result.context("could not start the session agent"),
    }
}

/// Start an agent and hand it a session. The channel is a socket pair
/// rather than a pipe: on Linux, a pipe can be opened through `/proc`.
fn start(socket: &Path, session: &str) -> Result<()> {
    let (ours, theirs) = UnixStream::pair()?;
    Command::new(std::env::current_exe()?)
        .arg("agent")
        .arg("--socket")
        .arg(socket)
        .stdin(OwnedFd::from(theirs))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Own process group, so Ctrl-C in the terminal doesn't kill it.
        .process_group(0)
        .spawn()?;
    hand_over(&ours, session)
}

fn hand_over(channel: &UnixStream, session: &str) -> Result<()> {
    channel.set_read_timeout(Some(STARTUP_TIMEOUT))?;
    channel.set_write_timeout(Some(STARTUP_TIMEOUT))?;
    let mut replies = BufReader::new(channel.take(MAX_REQUEST_LEN));
    let mut expect = |word: &str| -> Result<()> {
        let mut line = String::new();
        replies.read_line(&mut line)?;
        match line.trim_end() {
            got if got == word => Ok(()),
            "" => Err(anyhow!("it exited")),
            why => Err(anyhow!("{why}")),
        }
    };
    expect("READY")?;
    (&*channel).write_all(session.as_bytes())?;
    expect("OK")
}

/// End every session, and those of an agent from before 0.21. Returns
/// whether there were any.
pub fn lock(base: &Path) -> bool {
    let mut sockets = session_sockets(base);
    sockets.push(base.to_owned());
    // All are told before any answer is waited for, so none can hold up
    // the others.
    let answers: Vec<_> = sockets.iter().map(|s| request(s, "LOCK")).collect();
    answers
        .into_iter()
        .filter_map(|answer| answer())
        .filter(|answer| answer.as_str() == "OK")
        .count()
        > 0
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    const KEY: [u8; 32] = [9; 32];

    /// An agent for this process's parent, as [`put`] would start (which
    /// runs the current executable: here, the tests).
    fn start_agent(base: &Path, vault: &str, idle: Duration) -> PathBuf {
        let owner = my_owner().unwrap();
        let socket = session_socket(base, vault, owner);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let path = socket.clone();
        std::thread::spawn(move || serve(&path, theirs));
        hand_over(&ours, &Session::to_line(&KEY, vault, owner, idle)).unwrap();
        socket
    }

    fn eventually(what: &str, check: impl Fn() -> bool) {
        let deadline = Instant::now() + IO_TIMEOUT;
        while !check() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn each_vault_has_its_own_agent_and_lock_ends_them_all() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("agent.sock");
        assert!(!lock(&base));
        let a = start_agent(&base, "/v/a b.db", MINUTE);
        let b = start_agent(&base, "/v/b.db", MINUTE);
        assert_ne!(a, b);
        assert_eq!(*get(&base, Path::new("/v/a b.db")).unwrap(), KEY);
        assert!(get(&base, Path::new("/v/other.db")).is_none());
        // One vault's agent never answers for another.
        assert!(get_from(&a, "/v/b.db").is_none());
        let mode = fs::metadata(&a).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        assert!(lock(&base));
        assert!(get(&base, Path::new("/v/a b.db")).is_none());
        assert!(get(&base, Path::new("/v/b.db")).is_none());
        eventually("the agents stay", || !a.exists() && !b.exists());
    }

    #[test]
    fn forgets_the_key_after_the_idle_timeout_and_exits() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("agent.sock");
        let socket = start_agent(&base, "/v.db", Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(get(&base, Path::new("/v.db")).is_none());
        eventually("the agent stays", || !socket.exists());
    }

    #[test]
    fn an_agent_whose_socket_was_replaced_exits_and_leaves_it_alone() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("agent.sock");
        let owner = my_owner().unwrap();
        let socket = session_socket(&base, "/v.db", owner);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let path = socket.clone();
        let agent = std::thread::spawn(move || serve(&path, theirs));
        hand_over(&ours, &Session::to_line(&KEY, "/v.db", owner, MINUTE)).unwrap();
        fs::remove_file(&socket).unwrap();
        let _squatter = UnixListener::bind(&socket).unwrap();
        eventually("it can't be locked any more, so it must exit", || {
            agent.is_finished()
        });
        assert!(socket.exists());
    }

    #[test]
    fn a_taken_socket_is_refused_before_the_key_is_asked_for() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock-1");
        let _squatter = UnixListener::bind(&socket).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let path = socket.clone();
        std::thread::spawn(move || serve(&path, theirs));
        let why = hand_over(&ours, "key").unwrap_err().to_string();
        assert!(why.contains("another program is listening"), "{why}");
    }

    const OWNER: Identity = Identity { pid: 100, start: 1 };

    fn session() -> Session {
        Session::from_line(&Session::to_line(&KEY, "/v.db", OWNER, MINUTE)).unwrap()
    }

    #[test]
    fn sessions_only_serve_the_process_that_owns_them() {
        let mut session = session();
        let mut get = |owner| {
            respond("GET /v.db", owner, &mut session)
                .as_str()
                .to_owned()
        };
        assert!(get(Some(OWNER)).starts_with("KEY "));
        // Another process, or the same pid reused by a newer process: refused.
        assert_eq!(get(Some(Identity { pid: 101, start: 1 })), "NONE\n");
        assert_eq!(get(Some(Identity { pid: 100, start: 2 })), "NONE\n");
        // Unknown requester (its info couldn't be read): refused.
        assert_eq!(get(None), "NONE\n");
    }

    #[test]
    fn the_socket_takes_no_keys() {
        let mut session = session();
        let hex = crypto::to_hex(&[3; 32]);
        for bad in [
            format!("PUT 60 {} /v.db", *hex),
            "GET".into(),
            "NOPE".into(),
        ] {
            assert_eq!(respond(&bad, Some(OWNER), &mut session).as_str(), "ERR\n");
        }
        assert_eq!(*session.key, KEY);
    }

    #[test]
    fn too_long_socket_paths_get_a_clear_error() {
        let base = PathBuf::from(format!("/tmp/{}/agent.sock", "x".repeat(120)));
        let err = put(&base, Path::new("/v.db"), &KEY, MINUTE)
            .unwrap_err()
            .to_string();
        assert!(err.contains("over the 103-byte limit"), "{err}");
    }
}
