//! End-to-end tests for `stash rotate` with the new key piped in. What it
//! asks for approval is in `approval.rs`.

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use tempfile::TempDir;

fn stash(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("stash").unwrap();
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
