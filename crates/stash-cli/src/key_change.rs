//! Everything that follows a change of the vault's keys.
//!
//! Keys change two ways: an unlock with the master password that upgrades
//! an old-format vault, and `stash rekey` / `stash passwd`. Either way,
//! what still holds the old keys must follow, in this order:
//!
//! 1. sessions holding the old key end;
//! 2. Touch ID gets the new keys (or is turned off, so the old ones don't
//!    stay wrapped there);
//! 3. the audit log's history is resealed to the new keys;
//! 4. trusted files are forgotten (they're asked for again).
//!
//! An upgrade does only 1 and 2: an old-format vault can't make an audit
//! key or a trust tag, so nothing was sealed or tagged with its keys.
//!
//! Every step is best effort: a failure is a warning, never a reason to
//! stop the others.

use std::path::{Path, PathBuf};

use stash_core::Vault;

use crate::{agent, audit, touchid, trust, unlock};

/// After an unlock with the master password: if it upgraded the vault,
/// say so, and bring sessions and Touch ID along. Like any unlock, it also
/// deletes the old keys that are due.
pub fn opened(path: &Path, vault: &mut Vault) {
    unlock::delete_due_old_keys(vault);
    // Most unlocks upgrade nothing: look nothing up for them.
    if let Some(backup) = vault.upgrade_backup() {
        KeyHolders::default().upgraded(path, vault, backup);
    }
}

/// Replace the vault's keys (and the master password, if `new_password`
/// is given), then bring everything else along. That happens even if the
/// rekey's final check fails ([`stash_core::Error::RekeyUnverified`]): the
/// keys changed all the same.
pub fn replace(
    path: &Path,
    vault: &mut Vault,
    password: &[u8],
    new_password: Option<&[u8]>,
) -> stash_core::Result<()> {
    KeyHolders::default().replace(path, vault, password, new_password)
}

/// Where the vault's keys are held outside it: the session agent, and
/// the Touch ID helper that wraps them.
struct KeyHolders {
    agent_socket: Option<PathBuf>,
    touch_id_helper: Option<PathBuf>,
}

impl Default for KeyHolders {
    fn default() -> Self {
        Self {
            agent_socket: agent::default_socket().ok(),
            touch_id_helper: touchid::helper(),
        }
    }
}

enum Change<'a> {
    Upgraded,
    Replaced { old_audit: &'a [u8; 32] },
}

impl KeyHolders {
    fn upgraded(&self, path: &Path, vault: &Vault, backup: &Path) {
        eprintln!(
            "stash: upgraded your vault to the current format: new keys, a separate key for cards, \
             bank accounts, and SSH keys, and tamper detection. The old file is at {} (delete it \
             once everything works).",
            backup.display()
        );
        self.follow(path, vault, Change::Upgraded);
    }

    fn replace(
        &self,
        path: &Path,
        vault: &mut Vault,
        password: &[u8],
        new_password: Option<&[u8]>,
    ) -> stash_core::Result<()> {
        let old_audit = vault.audit_secret()?;
        let result = vault.rekey(password, new_password);
        self.settle(path, vault, &old_audit, result)
    }

    /// After a rekey: if the keys changed, whether or not the final check
    /// passed, everything follows. The rekey's result is returned as is.
    fn settle(
        &self,
        path: &Path,
        vault: &Vault,
        old_audit: &[u8; 32],
        result: stash_core::Result<()>,
    ) -> stash_core::Result<()> {
        if matches!(result, Ok(()) | Err(stash_core::Error::RekeyUnverified(..))) {
            self.follow(path, vault, Change::Replaced { old_audit });
        }
        result
    }

    fn follow(&self, path: &Path, vault: &Vault, change: Change) {
        // 1. Sessions with the old key end.
        if let Some(socket) = &self.agent_socket {
            agent::lock(socket);
        }
        // 2. Touch ID gets the new keys.
        if touchid::is_enrolled(path) {
            match &self.touch_id_helper {
                Some(helper) => {
                    if let Err(e) = touchid::enroll(helper, path, &vault.keys()) {
                        // Don't leave the old keys wrapped there.
                        let _ = touchid::disable(path);
                        eprintln!(
                            "stash: couldn't update Touch ID ({e:#}), so it's off; run `stash touchid enable`"
                        );
                    }
                }
                None => {
                    let _ = touchid::disable(path);
                    eprintln!(
                        "stash: Touch ID is off until you run `stash touchid enable` (the helper wasn't found)"
                    );
                }
            }
        }
        let Change::Replaced { old_audit } = change else {
            return;
        };
        // 3. The audit log's history moves to the new keys.
        let resealed = vault
            .audit_secret()
            .map_err(anyhow::Error::from)
            .and_then(|new| audit::rewrite(&audit::path_for(path), Some(old_audit), &new));
        if let Err(e) = resealed {
            eprintln!("stash: warning: could not move the audit log to the new keys ({e:#})");
        }
        // 4. Trusted files, tagged with the old keys, are forgotten.
        trust::forget_all(path);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use tempfile::TempDir;

    use super::*;
    use crate::touchid::tests::{fake_helper, fake_wrapped};
    use stash_core::VaultKeys;

    const PASSWORD: &[u8] = b"password";

    /// A session agent that answers `OK` to anything and passes on each
    /// request it got.
    fn stand_in_agent(dir: &TempDir) -> (PathBuf, mpsc::Receiver<String>) {
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                if tx.send(line.trim_end().to_owned()).is_err() {
                    break;
                }
                let _ = stream.write_all(b"OK\n");
            }
        });
        (socket, rx)
    }

    /// A Touch ID helper that fails everything.
    fn broken_helper(dir: &TempDir) -> PathBuf {
        let path = dir.path().join("broken-touchid");
        fs::write(&path, "#!/bin/sh\necho 'no Secure Enclave' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A vault with Touch ID on, one line in its audit log, and one
    /// trusted file; and key holders pointing at stand-ins.
    struct Setup {
        dir: TempDir,
        path: PathBuf,
        vault: Vault,
        holders: KeyHolders,
        agent: mpsc::Receiver<String>,
    }

    impl Setup {
        fn new(helper: fn(&TempDir) -> PathBuf) -> Self {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("vault.db");
            let vault = Vault::create(
                &path,
                PASSWORD,
                stash_core::KdfParams {
                    m_cost_kib: 8,
                    t_cost: 1,
                    p_cost: 1,
                },
            )
            .unwrap();
            let touch_id_helper = helper(&dir);
            touchid::enroll(
                &fake_helper(&dir, true),
                &path,
                &VaultKeys::main_only(&vault.keys().main),
            )
            .unwrap();
            audit::Request::new("test", "a-request")
                .finish(&audit::path_for(&path), &Ok::<_, Never>(()));
            fs::write(trust::file_for(&path), "a-tag\n").unwrap();
            let (agent_socket, agent) = stand_in_agent(&dir);
            Self {
                holders: KeyHolders {
                    agent_socket: Some(agent_socket),
                    touch_id_helper: Some(touch_id_helper),
                },
                dir,
                path,
                vault,
                agent,
            }
        }

        fn sessions_ended(&self) -> bool {
            self.agent.try_iter().any(|line| line == "LOCK")
        }

        fn touch_id(&self) -> Option<String> {
            fs::read_to_string(touchid::blob_path(&self.path)).ok()
        }

        /// What Touch ID holds if it was given this vault's keys now.
        fn touch_id_for_these_keys(&self) -> String {
            fake_wrapped(&self.vault.keys())
        }

        fn audit_log_opens(&self) -> bool {
            let secret = self.vault.audit_secret().unwrap();
            audit::read(&audit::path_for(&self.path), &secret, 10)
                .is_ok_and(|log| log.events.len() == 1 && log.unreadable == 0)
        }

        fn audit_log(&self) -> Vec<u8> {
            fs::read(audit::path_for(&self.path).file()).unwrap()
        }

        fn trusted_files_kept(&self) -> bool {
            trust::file_for(&self.path).exists()
        }
    }

    enum Never {}

    impl audit::Refusal for Never {
        fn outcome(&self) -> audit::Outcome {
            match *self {}
        }
        fn reason(&self) -> String {
            match *self {}
        }
    }

    #[test]
    fn a_rekey_brings_everything_along() {
        let mut s = Setup::new(|dir| fake_helper(dir, true));
        // A wrong password changes nothing, so nothing follows.
        let path = s.path.clone();
        assert!(
            s.holders
                .replace(&path, &mut s.vault, b"wrong", None)
                .is_err()
        );
        assert!(!s.sessions_ended());
        assert!(s.trusted_files_kept());

        s.holders
            .replace(&path, &mut s.vault, PASSWORD, Some(b"new password"))
            .unwrap();
        assert!(s.sessions_ended());
        assert_eq!(s.touch_id(), Some(s.touch_id_for_these_keys()));
        assert!(s.audit_log_opens());
        assert!(!s.trusted_files_kept());
    }

    #[test]
    fn a_rekey_that_fails_its_last_check_still_brings_everything_along() {
        let mut s = Setup::new(|dir| fake_helper(dir, true));
        let old_audit = s.vault.audit_secret().unwrap();
        s.vault.rekey(PASSWORD, None).unwrap();
        let unverified = stash_core::Error::RekeyUnverified("bad".into(), s.dir.path().into());
        let result = s
            .holders
            .settle(&s.path, &s.vault, &old_audit, Err(unverified));
        assert!(matches!(
            result,
            Err(stash_core::Error::RekeyUnverified(..))
        ));
        assert!(s.sessions_ended());
        assert_eq!(s.touch_id(), Some(s.touch_id_for_these_keys()));
        assert!(s.audit_log_opens());
        assert!(!s.trusted_files_kept());
    }

    #[test]
    fn an_unlock_that_upgraded_nothing_changes_nothing() {
        let mut s = Setup::new(|dir| fake_helper(dir, true));
        let (touch_id, log) = (s.touch_id(), s.audit_log());
        opened(&s.path, &mut s.vault);
        assert_eq!(s.touch_id(), touch_id);
        assert_eq!(s.audit_log(), log);
        assert!(s.trusted_files_kept());
    }

    #[test]
    fn an_upgrade_brings_sessions_and_touch_id_only() {
        let s = Setup::new(|dir| fake_helper(dir, true));
        let log = s.audit_log();
        s.holders.upgraded(&s.path, &s.vault, s.dir.path());
        assert!(s.sessions_ended());
        assert_eq!(s.touch_id(), Some(s.touch_id_for_these_keys()));
        // Nothing was sealed or tagged with an old-format vault's keys.
        assert_eq!(s.audit_log(), log);
        assert!(s.trusted_files_kept());
    }

    #[test]
    fn touch_id_that_cant_take_the_new_keys_is_turned_off() {
        let mut s = Setup::new(broken_helper);
        let path = s.path.clone();
        s.holders
            .replace(&path, &mut s.vault, PASSWORD, None)
            .unwrap();
        assert_eq!(s.touch_id(), None);
        // The rest still followed.
        assert!(s.sessions_ended());
        assert!(s.audit_log_opens());
        assert!(!s.trusted_files_kept());
    }
}
