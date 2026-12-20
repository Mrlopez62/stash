//! Attacks from other programs running as you, and what stops them.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use tempfile::TempDir;

const PASSWORD: &str = "test-master-password";

fn fake_touch_id(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("stash-touchid");
    std::fs::write(
        &path,
        "#!/bin/sh\ncase \"$1\" in\n  available) exit 0 ;;\n  wrap) read k; echo \"fake:$k\" ;;\n  \
         unwrap) read b; echo \"${b#fake:}\" ;;\n  confirm) exit 0 ;;\n  *) exit 1 ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn stash(dir: &Path, helper: &Path) -> Command {
    let mut cmd = Command::cargo_bin("stash").unwrap();
    // A fixed agent list, so AI agents running on this machine don't pause sessions.
    cmd.env("STASH_AI_AGENTS", "stash-test-agent");
    cmd.env("STASH_VAULT", dir.join("vault.db"))
        .env("STASH_AGENT_SOCK", dir.join("agent.sock"))
        .env("STASH_TOUCHID_HELPER", helper)
        .env_remove("STASH_SESSION_TIMEOUT");
    cmd
}

/// A vault with one item and Touch ID, for session attacks.
fn ready() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let helper = fake_touch_id(dir.path());
    for args in [&["init"][..], &["touchid", "enable"], &["add", "demo"]] {
        stash(dir.path(), &helper)
            .env("STASH_PASSWORD", PASSWORD)
            .args(args)
            .write_stdin("value")
            .assert()
            .success();
    }
    (dir, helper)
}

/// Session sockets in `dir` now.
fn session_sockets(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("agent.sock-")
        })
        .collect()
}

/// `stash get demo`, unlocking with Touch ID: it must work whatever is
/// listening. Returns stderr.
fn get_demo(dir: &Path, helper: &Path) -> String {
    let out = stash(dir, helper)
        .env_remove("STASH_PASSWORD")
        .args(["get", "demo"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "the unlock still works: {stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "value");
    stderr
}

/// Where this process's session socket goes: learned from a real session,
/// which is then locked.
fn session_socket(dir: &Path, helper: &Path) -> PathBuf {
    get_demo(dir, helper);
    let found = session_sockets(dir);
    assert_eq!(found.len(), 1, "{found:?}");
    stash(dir, helper).arg("lock").assert().success();
    let gone = (0..250).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        !found[0].exists()
    });
    assert!(gone, "the agent exits once it's locked");
    found[0].clone()
}

fn assert_no_key(heard: &str) {
    let key = |word: &str| word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit());
    assert!(
        !heard.split_whitespace().any(key),
        "the impostor was sent a key: {heard:?}"
    );
}

/// A listener answering exactly like the agent, from a program that
/// *becomes* the real stash while a child it shares the socket with does
/// the answering. The kernel then says stash is listening.
struct Disguised(std::process::Child);

impl Disguised {
    fn listen(socket: &Path, log: &Path) -> Self {
        use std::os::unix::process::CommandExt;
        let script = r#"use Socket;
my ($path, $log, $stash) = @ARGV;
socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die; bind($s, pack_sockaddr_un($path)) or die;
listen($s, 16) or die;
if (!fork) {
  alarm 60;
  while (1) {
    my $r = ''; vec($r, fileno($s), 1) = 1; select($r, undef, undef, undef);
    select(undef, undef, undef, 0.2);
    accept(my $c, $s) or next;
    my $line = <$c>; next unless defined $line;
    open(my $f, '>>', $log); print $f $line; close $f;
    my ($cmd) = split ' ', $line;
    my %reply = (PING => 'PONG', PUT => 'OK', LOCK => 'OK');
    syswrite($c, ($reply{$cmd} || 'NONE') . "\n"); close $c;
  }
}
exec $stash, 'clipboard-clear', '--after', '50';"#;
        let stash = assert_cmd::cargo::cargo_bin("stash");
        let child = std::process::Command::new("perl")
            .args(["-e", script])
            .args([socket, log, &stash])
            .stdin(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let became_stash = (0..250).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let ps = std::process::Command::new("ps")
                .args(["-o", "comm=", "-p", &child.id().to_string()])
                .output()
                .unwrap();
            String::from_utf8_lossy(&ps.stdout)
                .trim()
                .ends_with("stash")
        });
        assert!(became_stash && socket.exists());
        Self(child)
    }
}

impl Drop for Disguised {
    fn drop(&mut self) {
        // SAFETY: signals the process group created for this child.
        unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

#[test]
fn a_listener_disguised_as_stash_never_gets_the_vault_key() {
    let (dir, helper) = ready();
    let log = dir.path().join("heard");
    let heard = || std::fs::read_to_string(&log).unwrap_or_default();
    // Where versions before 0.20 kept every session.
    let old = Disguised::listen(&dir.path().join("agent.sock"), &log);
    get_demo(dir.path(), &helper);
    assert_no_key(&heard());
    drop(old);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();
    stash(dir.path(), &helper).arg("lock").assert().success();

    let socket = session_socket(dir.path(), &helper);
    let _new = Disguised::listen(&socket, &log);
    let stderr = get_demo(dir.path(), &helper);
    assert_no_key(&heard());
    assert!(heard().contains("GET "), "it was asked, not told");
    assert!(stderr.contains("another program"), "{stderr}");
}

#[test]
fn an_impostor_agent_never_gets_the_vault_key() {
    let (dir, helper) = ready();
    let socket = session_socket(dir.path(), &helper);
    // A different program (this test) listening where the agent would,
    // answering exactly like it.
    let listener = UnixListener::bind(socket).unwrap();
    let heard = Arc::new(Mutex::new(String::new()));
    let log = Arc::clone(&heard);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let reply = match line.split(' ').next().unwrap_or("").trim() {
                "PING" => "PONG",
                "PUT" | "LOCK" => "OK",
                _ => "NONE",
            };
            log.lock().unwrap().push_str(&line);
            let _ = (&stream).write_all(format!("{reply}\n").as_bytes());
        }
    });
    let stderr = get_demo(dir.path(), &helper);
    assert!(stderr.contains("another program"), "{stderr}");
    assert_no_key(&heard.lock().unwrap());
}

#[test]
fn a_trigger_planted_in_the_vault_file_never_changes_an_item() {
    let dir = TempDir::new().unwrap();
    let helper = fake_touch_id(dir.path());
    let run = |args: &[&str], input: &str| {
        stash(dir.path(), &helper)
            .env("STASH_PASSWORD", PASSWORD)
            .args(args)
            .write_stdin(input)
            .output()
            .unwrap()
    };
    assert!(run(&["init"], "").status.success());
    assert!(run(&["add", "api/token"], "original").status.success());

    // Someone who can write to the file, but has no key: undo every change
    // to an item, and delete everything else when one is added.
    let db = || rusqlite::Connection::open(dir.path().join("vault.db")).unwrap();
    db().execute_batch(
        "CREATE TRIGGER undo AFTER UPDATE ON items BEGIN
           UPDATE items SET blob = OLD.blob WHERE id = OLD.id; END;
         CREATE TRIGGER wipe AFTER INSERT ON items BEGIN
           DELETE FROM items WHERE id <> NEW.id; END;",
    )
    .unwrap();

    for args in [
        &["add", "other"][..],
        &["add", "api/token", "--force"],
        &["rm", "api/token"],
        &["rekey"],
        &["get", "api/token"],
    ] {
        let out = run(args, "rotated");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} went ahead");
        assert!(
            stderr.contains("changed outside stash"),
            "{args:?}: {stderr}"
        );
    }

    // Nothing was lost: without the triggers, the vault is as it was.
    db().execute_batch("DROP TRIGGER undo; DROP TRIGGER wipe;")
        .unwrap();
    let out = run(&["get", "api/token"], "");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "original");
}

/// On Linux, another program running as you can't read a stash process's
/// memory through `/proc`. Every stash command hardens itself the same way
/// at start (the session agent, which keeps the vault key, included); this
/// checks `stash mcp`, which stays running.
#[cfg(target_os = "linux")]
#[test]
fn other_programs_cant_read_a_stash_processs_memory() {
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};
    // Root can read any process's memory; this guards against your own user.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let (dir, helper) = ready();
    // `stash mcp` waits for requests, so it stays running.
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_stash"))
        .arg("mcp")
        .env("STASH_AI_AGENTS", "stash-test-agent")
        .env("STASH_VAULT", dir.path().join("vault.db"))
        .env("STASH_AGENT_SOCK", dir.path().join("agent.sock"))
        .env("STASH_TOUCHID_HELPER", &helper)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mem = format!("/proc/{}/mem", child.id());
    // A process that isn't dumpable has its /proc files owned by root.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut owner = None;
    while Instant::now() < deadline {
        owner = std::fs::metadata(&mem).ok().map(|m| m.uid());
        if owner == Some(0) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let readable = std::fs::File::open(&mem).is_ok();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(owner, Some(0), "{mem} is still owned by you");
    assert!(!readable, "{mem} could be opened");
}
