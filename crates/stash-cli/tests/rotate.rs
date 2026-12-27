//! End-to-end tests for `stash rotate`, with the new key piped in or typed.
//! What it asks for approval is in `approval.rs`.

mod terminal;

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin;
use predicates::prelude::*;
use predicates::str::contains;
use stash_core::{FieldKind, Vault};
use tempfile::TempDir;

fn stash(dir: &TempDir) -> Command {
    Command::from_std(command(dir))
}

fn command(dir: &TempDir) -> std::process::Command {
    let mut cmd = std::process::Command::new(cargo_bin("stash"));
    // A fixed agent list, so AI agents running on this machine don't pause sessions.
    cmd.env("STASH_AI_AGENTS", "stash-test-agent")
        .env("STASH_VAULT", dir.path().join("vault.db"))
        .env("STASH_AGENT_SOCK", dir.path().join("agent.sock"))
        .env("STASH_PASSWORD", "test-master-password");
    cmd
}

/// A vault with `aws`, a key pair.
fn init() -> TempDir {
    let dir = TempDir::new().unwrap();
    stash(&dir).arg("init").assert().success();
    ok(&dir, &["add", "aws"], "old-secret");
    ok(&dir, &["edit", "aws", "--set", "access key id=AKIAOLD"], "");
    dir
}

/// Run it, and return its stdout.
fn ok(dir: &TempDir, args: &[&str], stdin: &str) -> String {
    let run = stash(dir).args(args).write_stdin(stdin).assert().success();
    let out = run.get_output();
    for shown in [&out.stdout, &out.stderr] {
        let shown = String::from_utf8_lossy(shown);
        // Only `get` prints a secret.
        assert!(args[0] == "get" || !shown.contains("-secret"), "{shown}");
    }
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn refused(dir: &TempDir, args: &[&str], stdin: &str, says: &str) {
    stash(dir)
        .args(args)
        .write_stdin(stdin)
        .assert()
        .failure()
        .stderr(contains(says).and(contains("new-secret").not()));
}

#[test]
fn a_piped_key_pair_is_replaced_together_and_can_be_undone() {
    let dir = init();
    let pair = r#"{"value": "new-secret", "access key id": "AKIANEW"}"#;
    ok(&dir, &["rotate", "aws", "--json"], pair);
    for (reference, value) in [
        ("aws", "new-secret"),
        ("aws#access-key-id", "AKIANEW"),
        ("aws#value-before-rotation", "old-secret"),
        ("aws#access-key-id-before-rotation", "AKIAOLD"),
    ] {
        assert_eq!(ok(&dir, &["get", reference], ""), value);
    }
    assert!(ok(&dir, &["rotate"], "").starts_with("aws  replaced 20"));

    ok(&dir, &["rotate", "aws", "--undo"], "");
    assert_eq!(ok(&dir, &["get", "aws"], ""), "old-secret");
    assert_eq!(ok(&dir, &["get", "aws#access-key-id"], ""), "AKIAOLD");
    assert_eq!(ok(&dir, &["rotate"], ""), "");
}

#[test]
fn confirming_finishes_it_and_keeps_the_old_key_for_now() {
    let dir = init();
    stash(&dir)
        .args(["rotate", "aws"])
        .write_stdin("new-secret\n")
        .assert()
        .success()
        .stderr(contains("stash rotate aws --revoked").and(contains("rotated").not()));
    stash(&dir)
        .args(["rotate", "aws", "--revoked"])
        .assert()
        .success()
        .stderr(contains("deletes the old key in 3 days"));
    assert_eq!(
        ok(&dir, &["get", "aws#value-before-rotation"], ""),
        "old-secret"
    );
    refused(&dir, &["rotate", "aws", "--undo"], "", "already confirmed");
    // Another rotation would push the old key out early. A new key that
    // leaks can still be changed.
    refused(
        &dir,
        &["rotate", "aws"],
        "new-secret-2",
        "still keeps its last old key",
    );
    refused(&dir, &["rotate", "aws"], "x", "`stash edit aws --password`");
    ok(&dir, &["edit", "aws", "--password"], "new-secret-2");
    assert_eq!(ok(&dir, &["get", "aws"], ""), "new-secret-2");
    refused(
        &dir,
        &["rotate", "aws", "--revoked"],
        "",
        "already confirmed",
    );
    assert_eq!(ok(&dir, &["rotate"], ""), "");
    ok(&dir, &["rm", "aws"], "");
}

#[test]
fn bad_input_changes_nothing_and_is_never_repeated() {
    let dir = init();
    let shape = "expected JSON like";
    for (input, says) in [
        ("new-secret", shape),
        (r#"{"value": "new-secret""#, shape),
        (r#"["new-secret"]"#, shape),
        (r#"{"value": 12345}"#, shape),
        (r#"{"access key id": "new-secret"}"#, "no `value`"),
        (
            r#"{"value": "new-secret", "nope": "x"}"#,
            "no visible text field `nope`",
        ),
        (r#"{"value": "new-secret", "Value": "x"}"#, "given twice"),
        (r#"{"value": "old-secret"}"#, "already has"),
    ] {
        refused(&dir, &["rotate", "aws", "--json"], input, says);
    }
    refused(&dir, &["rotate", "aws"], "", "empty");
    refused(&dir, &["rotate", "--undo"], "", "NAME");
    assert_eq!(ok(&dir, &["get", "aws"], ""), "old-secret");
    assert_eq!(ok(&dir, &["rotate"], ""), "");
}

/// Run it in a terminal, answering each prompt, and return what it showed.
fn typed(dir: &TempDir, args: &[&str], answers: &[(&str, &str)]) -> String {
    let mut cmd = command(dir);
    cmd.args(args);
    let mut steps: Vec<_> = answers
        .iter()
        .map(|&(prompt, answer)| terminal::Step {
            prompt,
            hidden: prompt.starts_with("New value"),
            answer: Box::new(|| answer.to_owned()),
        })
        .collect();
    let (shown, status) = terminal::run(cmd, &mut steps);
    assert!(status.success(), "{shown}");
    assert!(!shown.contains("-secret"), "{shown}");
    shown
}

#[test]
fn typing_a_new_key_goes_step_by_step() {
    let dir = init();
    let set = [
        "--set",
        "team=core",
        "--set",
        "key page=https://example.com/keys",
    ];
    ok(&dir, &[&["edit", "aws"][..], &set].concat(), "");
    let shown = typed(
        &dir,
        &["rotate", "aws"],
        &[
            ("New value for aws", "new-secret"),
            ("New access key id [AKIAOLD] (Enter to keep)", "AKIANEW"),
            ("New team [core] (Enter to keep)", ""),
            ("Is the old key revoked? [y/N]", ""),
        ],
    );
    // In this order: revoking comes before anything is asked for.
    let mut rest = shown.as_str();
    for part in [
        "If this key leaked, revoke it now",
        "https://example.com/keys",
        "stash get aws --copy",
        "The audit log has no uses of it",
        "grep -rnF 'stash://aws'",
        "New value for aws",
        "Replaced the key in aws",
        "Is the old key revoked?",
        "stash rotate aws --revoked",
    ] {
        let at = rest
            .find(part)
            .unwrap_or_else(|| panic!("no `{part}`: {shown}"));
        rest = &rest[at..];
    }
    // Nothing claims it's done.
    assert!(!shown.contains("Finished") && !shown.contains("rotated"));
    for (reference, value) in [
        ("aws", "new-secret"),
        ("aws#access-key-id", "AKIANEW"),
        ("aws#team", "core"),
        ("aws#access-key-id-before-rotation", "AKIAOLD"),
    ] {
        assert_eq!(ok(&dir, &["get", reference], ""), value);
    }
    refused(&dir, &["get", "aws#team-before-rotation"], "", "team");
    assert!(ok(&dir, &["rotate"], "").starts_with("aws  replaced 20"));
}

#[test]
fn saying_its_revoked_finishes_it_at_once() {
    let dir = init();
    let answers = [
        ("New value for aws", "new-secret"),
        ("New access key id", ""),
        ("Is the old key revoked?", "Yes"),
    ];
    let shown = typed(&dir, &["rotate", "aws"], &answers);
    assert!(shown.contains("deletes the old key in 3 days"), "{shown}");
    assert_eq!(ok(&dir, &["rotate"], ""), "");
    refused(&dir, &["rotate", "aws", "--undo"], "", "already confirmed");
}

#[test]
fn an_id_filled_in_afterwards_is_undone_with_the_key() {
    let dir = init();
    ok(&dir, &["rotate", "aws"], "new-secret");
    ok(&dir, &["edit", "aws", "--set", "access key id=AKIANEW"], "");
    ok(&dir, &["rotate", "aws", "--undo"], "");
    assert_eq!(ok(&dir, &["get", "aws"], ""), "old-secret");
    assert_eq!(ok(&dir, &["get", "aws#access-key-id"], ""), "AKIAOLD");
}

/// Every command that opens the vault deletes an old key that's due, also
/// those that replace the vault's keys.
#[test]
fn a_due_old_key_goes_with_passwd_and_rekey() {
    const PASSWORD: &str = "test-master-password";
    for command in ["passwd", "rekey"] {
        let dir = init();
        ok(&dir, &["rotate", "aws"], "new-secret");
        let open = || Vault::open(&dir.path().join("vault.db"), PASSWORD.as_bytes()).unwrap();
        let mut vault = open();
        let mut item = vault.item("aws").unwrap();
        item.set("old key revoked", FieldKind::Text, "2026-01-01T00:00:00Z");
        vault.put("aws/due", &item, false).unwrap();
        drop(vault);
        stash(&dir)
            .arg(command)
            .env("STASH_NEW_PASSWORD", PASSWORD)
            .assert()
            .success();
        let item = open().item("aws/due").unwrap();
        assert_eq!(item.primary(), Some("new-secret"));
        assert!(item.labeled("value before rotation").is_none(), "{command}");
    }
}
