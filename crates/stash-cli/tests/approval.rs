//! End-to-end tests for what one-off commands ask: the exact Touch ID
//! prompts of each kind of command, from a session and without one.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use assert_cmd::Command;
use tempfile::TempDir;

const PASSWORD: &str = "test-master-password";

/// Logs each prompt's reason, and declines once it has shown as many as
/// `approve` says (all are approved without it). With a `main-only` file,
/// it gives back only the main key.
fn fake_touch_id(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("stash-touchid");
    std::fs::write(
        &path,
        r#"#!/bin/sh
d="$(dirname "$0")"
case "$1" in
  available) exit 0 ;;
  wrap) read k; echo "fake:$k" ;;
  unwrap)
    echo "$2" >> "$d/prompts"
    [ -e "$d/approve" ] && [ "$(wc -l < "$d/prompts")" -gt "$(cat "$d/approve")" ] && exit 2
    read b; b="${b#fake:}"
    # The main key alone: the first 32 bytes, in hex.
    [ -e "$d/main-only" ] && b="$(printf %.64s "$b")"
    echo "$b" ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

struct Fixture {
    dir: TempDir,
    helper: PathBuf,
}

/// A command line, what it reads from stdin, and the prompts it shows.
type Case<'a> = (&'a [&'a str], &'a str, &'a [&'a str]);

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let helper = fake_touch_id(dir.path());
        let f = Self { dir, helper };
        for (args, stdin) in [
            (&["init"][..], ""),
            (&["touchid", "enable"], ""),
            (&["add", "token"], "tok_123"),
            (&["add", "cards/visa", "--card"], "4242424242424242\n123\n"),
        ] {
            let out = f
                .stash("0")
                .env("STASH_PASSWORD", PASSWORD)
                .args(args)
                .write_stdin(stdin)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
        }
        f.file("token.env", "T=stash://token\n");
        f.file("card.env", "T=stash://cards/visa#cvv\n");
        f.file("card.tpl", "{{ stash://cards/visa#cvv }}");
        f.file(
            "logins.csv",
            "name,url,username,password,note\nSite,https://s.example,me,pw,\n",
        );
        f.file(
            "cards.json",
            r#"{"encrypted":false,"items":[
                {"type":3,"name":"Amex","card":{"number":"378282246310005","expMonth":"8","expYear":"2028","code":"1234"}},
                {"type":1,"name":"Shop","login":{"username":"me","password":"pw"}}]}"#,
        );
        f
    }

    fn file(&self, name: &str, contents: &str) {
        std::fs::write(self.dir.path().join(name), contents).unwrap();
    }

    /// Like a user's shell, in the fixture's folder: no password in the
    /// environment, and sessions that last `session` seconds.
    fn stash(&self, session: &str) -> Command {
        self.configure(Command::cargo_bin("stash").unwrap(), session)
    }

    fn configure(&self, mut cmd: Command, session: &str) -> Command {
        cmd.current_dir(self.dir.path())
            // A fixed agent list, so AI agents running on this machine don't pause sessions.
            .env("STASH_AI_AGENTS", "stash-test-agent")
            .env("STASH_VAULT", self.dir.path().join("vault.db"))
            .env("STASH_AGENT_SOCK", self.dir.path().join("agent.sock"))
            .env("STASH_TOUCHID_HELPER", &self.helper)
            .env("STASH_SESSION_TIMEOUT", session)
            .env_remove("STASH_PASSWORD");
        cmd
    }

    /// Every prompt so far, without who asked, and with the fixture's
    /// folder as `DIR`.
    fn prompts(&self) -> Vec<String> {
        let dir = self.dir.path().canonicalize().unwrap();
        std::fs::read_to_string(self.dir.path().join("prompts"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let (reason, who) = line.split_once(", requested by ").expect(line);
                assert!(!who.is_empty(), "{line}");
                reason.replace(dir.to_str().unwrap(), "DIR")
            })
            .collect()
    }

    /// Run it, and return what it showed and did.
    fn run(&self, session: &str, args: &[&str], stdin: &str) -> (Vec<String>, Output) {
        let before = self.prompts().len();
        let out = self
            .stash(session)
            .args(args)
            .write_stdin(stdin)
            .output()
            .unwrap();
        (self.prompts().split_off(before), out)
    }

    fn check(&self, session: &str, cases: &[Case]) {
        for (args, stdin, expected) in cases {
            let (shown, out) = self.run(session, args, stdin);
            assert!(out.status.success(), "{args:?}: {out:?}");
            assert_eq!(shown, *expected, "{args:?}");
        }
    }

    /// Approve `more` prompts from here on, then decline.
    fn approve_only(&self, more: usize) {
        self.file("approve", &(self.prompts().len() + more).to_string());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.stash("30").arg("lock").output();
    }
}

#[test]
fn a_session_covers_ordinary_secrets_and_nothing_more() {
    let f = Fixture::new();
    f.check(
        "30",
        &[
            (&["ls"], "", &["unlock your vault for “list secret names”"]),
            // The session is enough.
            (&["ls", "--long"], "", &[]),
            (&["get", "token"], "", &[]),
            (&["show", "token", "--reveal"], "", &[]),
            (&["show", "cards/visa"], "", &[]),
            (&["add", "other"], "x", &[]),
            (&["edit", "other", "--set", "team=core"], "", &[]),
            (&["rm", "other"], "", &[]),
            (&["audit"], "", &[]),
            (&["ssh", "ls"], "", &[]),
            (&["agents"], "", &[]),
            (&["agents", "--pause-sessions"], "", &[]),
            // Cards and SSH keys take the second key.
            (
                &["get", "cards/visa#cvv"],
                "",
                &["use a card, bank account, or SSH key for “get cards/visa#cvv”"],
            ),
            (
                &["show", "cards/visa", "--reveal"],
                "",
                &["use a card, bank account, or SSH key for “show cards/visa”"],
            ),
            (
                &["edit", "cards/visa", "--set", "nickname=main"],
                "",
                &["use a card, bank account, or SSH key for “edit cards/visa”"],
            ),
            (
                &["add", "cards/two", "--card"],
                "5555555555554444\n123\n",
                &["use a card, bank account, or SSH key for “add cards/two”"],
            ),
            (
                &["add", "banks/one", "--bank"],
                "12345678\n",
                &["use a card, bank account, or SSH key for “add banks/one”"],
            ),
            (
                &["ssh", "generate", "ssh/new"],
                "",
                &["use a card, bank account, or SSH key for “add SSH key ssh/new”"],
            ),
            (&["ssh", "public", "ssh/new"], "", &[]),
            // A session never approves.
            (
                &["agents", "--allow-sessions"],
                "",
                &["keep sessions open while AI agents run"],
            ),
            (
                &["import", "logins.csv"],
                "",
                &["allow stash to import 1 login from logins.csv"],
            ),
            (
                &["trust", "token.env"],
                "",
                &["give secrets to commands: token from DIR/token.env"],
            ),
            (&["run", "--env-file", "token.env", "--", "true"], "", &[]),
        ],
    );
}

#[test]
fn a_new_file_or_a_batch_with_cards_asks_once_from_a_session() {
    let f = Fixture::new();
    f.check(
        "30",
        &[
            (&["ls"], "", &["unlock your vault for “list secret names”"]),
            (
                &["run", "--env-file", "card.env", "--", "true"],
                "",
                &["use a card, bank account, or SSH key to run true with cards/visa#cvv from DIR/card.env"],
            ),
            // The file is trusted now; its card still takes the second key.
            (
                &["run", "--env-file", "card.env", "--", "true"],
                "",
                &["use a card, bank account, or SSH key for “run true with cards/visa#cvv from DIR/card.env”"],
            ),
            (
                &["inject", "-i", "card.tpl"],
                "",
                &["use a card, bank account, or SSH key to inject cards/visa#cvv into stdout from DIR/card.tpl"],
            ),
            (
                &["import", "cards.json"],
                "",
                &["use a card, bank account, or SSH key to import 1 card, 1 login from cards.json"],
            ),
        ],
    );
}

#[test]
fn without_a_session_one_unlock_covers_the_whole_request() {
    let f = Fixture::new();
    f.check(
        "0",
        &[
            (
                &["get", "cards/visa#cvv"],
                "",
                &["unlock your vault for “get cards/visa#cvv”"],
            ),
            (
                &["add", "cards/two", "--card"],
                "5555555555554444\n123\n",
                &["unlock your vault for “add cards/two”"],
            ),
            (
                &["run", "--env-file", "card.env", "--", "true"],
                "",
                &["unlock your vault for “run true with cards/visa#cvv from DIR/card.env”"],
            ),
            (
                &["inject", "-i", "card.tpl"],
                "",
                &["unlock your vault for “inject cards/visa#cvv into stdout from DIR/card.tpl”"],
            ),
            (
                &["trust", "token.env"],
                "",
                &["unlock your vault for “give secrets to commands: token from DIR/token.env”"],
            ),
            (
                &["import", "cards.json"],
                "",
                &["unlock your vault for “import 1 card, 1 login from cards.json”"],
            ),
            (
                &["agents", "--allow-sessions"],
                "",
                &["unlock your vault for “keep sessions open while AI agents run”"],
            ),
        ],
    );
}

/// With no cards to copy, `export` stops right after its prompts, before it
/// asks for the phone vault's password in the terminal.
#[test]
fn exporting_for_the_phone_asks_once_from_a_session() {
    let f = Fixture::new();
    f.check(
        "30",
        &[
            (&["ls"], "", &["unlock your vault for “list secret names”"]),
            (&["rm", "cards/visa"], "", &[]),
        ],
    );
    let export = ["export", "--phone", "my.stashvault"];
    for (session, expected) in [
        (
            "30",
            &[
                "use a card, bank account, or SSH key to copy your cards and bank accounts to my.stashvault",
            ][..],
        ),
        (
            "0",
            &["unlock your vault for “copy your cards and bank accounts to my.stashvault”"],
        ),
    ] {
        let (shown, out) = f.run(session, &export, "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("there are no cards"), "{stderr}");
        assert_eq!(shown, expected);
    }
}

#[test]
fn declining_an_approval_stops_the_command() {
    let f = Fixture::new();
    f.check(
        "30",
        &[(&["ls"], "", &["unlock your vault for “list secret names”"])],
    );
    f.approve_only(0);
    for (args, says) in [
        (&["get", "cards/visa#cvv"][..], "Touch ID was cancelled"),
        (&["agents", "--allow-sessions"], "Touch ID was cancelled"),
        (&["import", "cards.json"], "Touch ID was cancelled"),
        (
            &["export", "--phone", "my.stashvault"],
            "Touch ID was cancelled",
        ),
        (
            &["run", "--env-file", "card.env", "--", "echo", "ran"],
            "not allowed",
        ),
        (&["inject", "-i", "card.tpl"], "not allowed"),
        (&["trust", "token.env"], "not allowed"),
    ] {
        let (shown, out) = f.run("30", args, "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains(says), "{stderr}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        assert_eq!(shown.len(), 1, "{args:?}: {shown:?}");
    }
    assert!(!f.dir.path().join("my.stashvault").exists());
    assert!(!f.dir.path().join("vault.db.trusted").exists());

    // Nothing came in from the declined import, not even the login.
    let (_, out) = f.run("30", &["ls"], "");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "cards/visa\ntoken\n");
}

/// The unlock approves the import, but Touch ID data from before the second
/// key can't unlock the cards. Declining the prompt for them still stops it.
#[test]
fn declining_the_cards_after_an_unlock_imports_nothing() {
    let f = Fixture::new();
    f.file("main-only", "");
    f.approve_only(1);
    let (shown, out) = f.run("0", &["import", "cards.json"], "");
    assert_eq!(
        shown,
        [
            "unlock your vault for “import 1 card, 1 login from cards.json”",
            "use a card, bank account, or SSH key for “import 1 card, 1 login from cards.json”",
        ]
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("Touch ID was cancelled")
            && !stderr.contains("Imported"),
        "{stderr}"
    );
    let out = f
        .stash("0")
        .env("STASH_PASSWORD", PASSWORD)
        .arg("ls")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "cards/visa\ntoken\n");
}

/// Touch ID data from before the second key approves the import, but can't
/// unlock the cards, and there's no terminal to type the password in.
#[test]
fn an_approved_import_leaves_out_cards_it_cant_unlock() {
    let f = Fixture::new();
    f.check(
        "30",
        &[(&["ls"], "", &["unlock your vault for “list secret names”"])],
    );
    f.file("main-only", "");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_stash"));
    // SAFETY: setsid is async-signal-safe. It leaves the terminal the tests
    // may run in, so the password prompt can't wait there for an answer.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let out = f
        .configure(cmd.into(), "30")
        .args(["import", "cards.json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        f.prompts()[1..],
        ["use a card, bank account, or SSH key to import 1 card, 1 login from cards.json"]
    );
    assert!(
        out.status.success()
            && stderr.contains("leaving out 1 card(s) and bank account(s): ")
            && stderr.contains("Imported 1 item: 1 login"),
        "{stderr}"
    );
}
