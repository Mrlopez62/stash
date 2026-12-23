//! End-to-end tests for deleting an export after `stash import`: only once
//! nothing in it is missing from the vault, since it can be the only copy.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;

/// A Touch ID that gives back only the main key (the first 32 bytes, in
/// hex), like one set up before cards had a key of their own.
const MAIN_KEY_ONLY: &str = r#"#!/bin/sh
case "$1" in
  available) exit 0 ;;
  wrap) read k; echo "fake:$k" ;;
  unwrap) read b; printf '%.64s\n' "${b#fake:}" ;;
  *) exit 1 ;;
esac
"#;

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let f = Self {
            dir: TempDir::new().unwrap(),
        };
        let helper = f.file("stash-touchid", MAIN_KEY_ONLY);
        std::fs::set_permissions(helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        for args in [&["init"][..], &["touchid", "enable"]] {
            let out = f.with_password(args);
            assert!(out.status.success(), "{args:?}: {out:?}");
        }
        f
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// Without a session or a master password, and without the terminal the
    /// tests may run in, so a password prompt can't wait there for an answer.
    fn stash(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_stash"));
        cmd.args(args)
            .current_dir(self.dir.path())
            .stdin(std::process::Stdio::null())
            .env("STASH_AI_AGENTS", "stash-test-agent")
            .env("STASH_VAULT", self.dir.path().join("vault.db"))
            .env("STASH_AGENT_SOCK", self.dir.path().join("agent.sock"))
            .env(
                "STASH_TOUCHID_HELPER",
                self.dir.path().join("stash-touchid"),
            )
            .env("STASH_SESSION_TIMEOUT", "0")
            .env_remove("STASH_PASSWORD");
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd
    }

    fn with_password(&self, args: &[&str]) -> Output {
        self.stash(args)
            .env("STASH_PASSWORD", "test-master-password")
            .output()
            .unwrap()
    }
}

/// It worked, and said `says`.
fn assert_said(out: &Output, says: &[&str]) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    for s in says {
        assert!(stderr.contains(s), "no “{s}” in: {stderr}");
    }
}

#[test]
fn an_export_with_cards_left_out_is_kept() {
    let f = Fixture::new();
    let file = f.file(
        "export.json",
        r#"{"encrypted":false,"items":[
            {"type":3,"name":"Amex","card":{"number":"378282246310005","expMonth":"8","expYear":"2028","code":"1234"}},
            {"type":1,"name":"Shop","login":{"username":"me","password":"pw"}}]}"#,
    );
    let import = ["import", "--delete-file", "export.json"];
    let out = f.stash(&import).output().unwrap();
    assert_said(
        &out,
        &[
            "Imported 1 item: 1 login",
            "Kept export.json: 1 item in it wasn't imported, so",
        ],
    );
    assert!(file.exists(), "the only copy of the card was deleted");

    // Running it again with the cards unlocked adds the card, and then
    // there's nothing to keep the file for.
    assert_said(
        &f.with_password(&import),
        &["Imported 1 item: 1 card", "Deleted export.json"],
    );
    assert!(!file.exists());
}

#[test]
fn an_export_with_items_stash_cant_import_is_kept() {
    let f = Fixture::new();
    let file = f.file(
        "export.json",
        r#"{"encrypted":false,"items":[
            {"type":5,"name":"Deploy key","sshKey":{"privateKey":"k"}},
            {"type":3,"name":"Typo","card":{"number":"378282246310006"}},
            {"type":1,"name":"Shop","login":{"username":"me","password":"pw"}}]}"#,
    );
    assert_said(
        &f.with_password(&["import", "--delete-file", "export.json"]),
        &[
            "Imported 1 item: 1 login",
            "Kept export.json: 2 items in it weren't imported, so",
        ],
    );
    assert!(file.exists(), "the only copy of the key was deleted");
}

#[test]
fn an_empty_row_doesnt_keep_the_export() {
    let f = Fixture::new();
    let file = f.file(
        "export.csv",
        "name,url,username,password,note\n\
         Shop,https://shop.example,me,pw,\nBlank,https://blank.example,,,\n",
    );
    assert_said(
        &f.with_password(&["import", "--delete-file", "export.csv"]),
        &["skipping “Blank”: it's empty", "Deleted export.csv"],
    );
    assert!(!file.exists());
}

/// Parts of an item count too: the item is in the vault, but the file may
/// hold the only copy of the rest.
#[test]
fn an_export_with_parts_left_out_is_kept() {
    let f = Fixture::new();
    let file = f.file(
        "export.json",
        r#"{"encrypted":false,"items":[
            {"type":3,"name":"Visa","card":{"number":"4242424242424242"},
             "fields":[{"name":"Bank PIN","value":"9999","type":1}]},
            {"type":1,"name":"Shop","login":{"username":"me","password":"pw",
             "fido2Credentials":[{"credentialId":"c","keyValue":"k"}]}},
            {"type":5,"name":"Deploy key","sshKey":{"privateKey":"k"}}]}"#,
    );
    let import = ["import", "--delete-file", "export.json"];
    let kept = "Kept export.json: 1 item in it wasn't imported and 2 were only partly imported, so";
    let out = f.with_password(&import);
    assert_said(
        &out,
        &[
            "“Visa”: left out “Bank PIN”",
            "“Shop”: left out a passkey",
            kept,
        ],
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("9999"));
    // The same when the items were already there.
    assert_said(
        &f.with_password(&import),
        &["2 already in your vault", kept],
    );
    assert!(file.exists(), "the only copy of the passkey was deleted");
}

/// A row with only a 2FA secret isn't empty: it's imported.
#[test]
fn a_row_with_only_a_2fa_secret_is_imported() {
    let f = Fixture::new();
    let file = f.file(
        "export.csv",
        "Title,URL,Username,Password,Notes,OTPAuth\n\
         Codes,https://codes.example,,,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n",
    );
    assert_said(
        &f.with_password(&["import", "--delete-file", "export.csv"]),
        &["Imported 1 item: 1 login", "Deleted export.csv"],
    );
    let code = f.with_password(&["otp", "codes"]);
    assert!(code.status.success(), "{code:?}");
    assert!(!file.exists());
}
