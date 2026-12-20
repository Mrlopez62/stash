//! Version 1 and 2 vaults ("legacy"): the old key layout, and the
//! one-way upgrade to version 3.
//!
//! An old vault used its main key directly to seal items, kept no
//! sensitive key and no vault MAC. It can still be opened and read with
//! its key, but changes only after a password unlock upgrades it (after a
//! backup copy). If the upgrade can't write, the old vault opens
//! read-only.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, TransactionBehavior};
use zeroize::Zeroizing;

use super::{
    FORMAT_VERSION, Keys, Vault, bump_mac, check_structure, copy_private, decode_item, insert_row,
    meta, sibling_path, strengthen_target, write_header,
};
use crate::crypto::{self, SecretKey};
use crate::{Error, Result};

/// The newest format version that is legacy.
pub(super) const LAST_VERSION: i64 = 2;

/// The label of a legacy vault's key check.
pub(super) const KEY_CHECK: &[u8] = b"stash/key-check/v1";

/// The start of a legacy item's associated data (its row id follows).
pub(super) const ITEM_AAD: &[u8] = b"stash/item/v1";

/// A legacy vault's items table (its `meta` is the same as today's).
pub(super) const ITEMS_TABLE: &str =
    "CREATE TABLE items (id BLOB PRIMARY KEY, blob BLOB NOT NULL) STRICT";

/// A legacy row has no sealed secret column.
pub(super) const ROW_SQL: &str = "SELECT blob, NULL FROM items WHERE id = ?1";

/// A legacy vault's keys: items are sealed with the main key itself.
pub(super) fn keys(main: SecretKey) -> Keys {
    Keys {
        item: Zeroizing::new(*main),
        index: Zeroizing::new(crypto::hmac(main.as_ref(), b"stash/index-key/v1")),
        mac: Zeroizing::new([0u8; crypto::KEY_LEN]),
        main,
        legacy: true,
    }
}

/// A password unlock of a legacy vault: upgrade it, or open it read-only
/// if it can't be upgraded.
pub(super) fn open(
    mut conn: Connection,
    path: &Path,
    main: &SecretKey,
    version: i64,
    password: &[u8],
) -> Result<Vault> {
    let legacy = keys(Zeroizing::new(**main));
    match tolerate_unwritable(upgrade(&mut conn, path, &legacy, password)) {
        // Another stash process upgraded it first: open the result.
        Ok(Some(None)) => {
            drop(conn);
            Vault::open(path, password)
        }
        Ok(Some(Some((keys, sensitive, backup)))) => {
            let mut vault = Vault::from_parts(conn, keys, Some(sensitive), path, FORMAT_VERSION);
            vault.backup = Some(backup);
            vault.publish_audit_key();
            Ok(vault)
        }
        Ok(None) => {
            let mut vault = Vault::from_parts(conn, legacy, None, path, version);
            vault.upgrade_blocked = true;
            Ok(vault)
        }
        // A backup that couldn't be made (a full disk, say) still
        // lets the old vault open, read-only.
        Err(Error::UpgradeFailed(why)) => {
            let mut vault = Vault::from_parts(conn, legacy, None, path, version);
            vault.upgrade_problem = Some(why);
            Ok(vault)
        }
        Err(e) => Err(e),
    }
}

/// Upgrade a version 1 or 2 vault to version 3, in one transaction, after
/// copying the file to a backup next to it: new keys, every item
/// re-encrypted (sensitive kinds split), a MAC over the whole vault, and
/// today's KDF settings. Returns the new keys and the backup's path.
fn upgrade(
    conn: &mut Connection,
    path: &Path,
    legacy: &Keys,
    password: &[u8],
) -> Result<Option<(Keys, SecretKey, PathBuf)>> {
    // Everything under one write lock: two stash processes unlocking the
    // old vault at once must not both upgrade it.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = meta(&tx, "format_version")?;
    if version >= FORMAT_VERSION {
        // Someone else just did it.
        return Ok(None);
    }
    check_structure(&tx, version)?;
    // Read everything first, so a damaged item stops the upgrade before
    // anything changes.
    let mut items = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT id, blob FROM items")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: Vec<u8> = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            let payload = crypto::open(&legacy.item, &legacy.item_aad(&id), &blob)?;
            items.push(decode_item(&payload)?);
        }
    }
    // The backup, taken while we hold the lock, so it's consistent.
    let backup = sibling_path(path, &format!("v{version}-backup"));
    copy_private(path, &backup).map_err(|e| match e {
        Error::Io(io) if io.kind() == ErrorKind::PermissionDenied => Error::Io(io),
        other => Error::UpgradeFailed(format!("couldn't make the backup copy first ({other})")),
    })?;

    let result = (|| {
        let main = crypto::random_key()?;
        let sensitive = crypto::random_key()?;
        let keys = Keys::new(Zeroizing::new(*main), FORMAT_VERSION);
        tx.execute_batch(&format!("DROP TABLE items; {};", super::ITEMS_TABLE))?;
        for (name, stored) in &items {
            insert_row(&tx, &keys, &sensitive, name, stored)?;
        }
        write_header(&tx, password, strengthen_target(), &main, &sensitive)?;
        bump_mac(&tx, &keys)?;
        tx.commit()?;
        Ok((keys, sensitive))
    })();
    match result {
        Ok((keys, sensitive)) => Ok(Some((keys, sensitive, backup))),
        Err(e) => {
            // Nothing changed; the copy isn't needed.
            let _ = fs::remove_file(&backup);
            Err(e)
        }
    }
}

/// `Ok(None)` if the write failed only because the vault is read-only or
/// another process holds it; other errors pass through.
fn tolerate_unwritable<T>(result: Result<T>) -> Result<Option<T>> {
    use rusqlite::ErrorCode::{CannotOpen, DatabaseBusy, DatabaseLocked, ReadOnly};
    match result {
        Ok(v) => Ok(Some(v)),
        Err(Error::Database(rusqlite::Error::SqliteFailure(e, _)))
            if matches!(
                e.code,
                ReadOnly | DatabaseBusy | DatabaseLocked | CannotOpen
            ) =>
        {
            Ok(None)
        }
        Err(Error::Io(e)) if e.kind() == ErrorKind::PermissionDenied => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use rusqlite::{Connection, params};
    use secrecy::ExposeSecret;
    use tempfile::TempDir;
    use zeroize::Zeroizing;

    use super::super::tests::{FAST, github_login, visa};
    use super::super::{
        FORMAT_VERSION, STRUCTURED, Vault, VaultKeys, connect_existing, encode_secret, encode_with,
        header_aad,
    };
    use super::*;
    use crate::crypto::SALT_LEN;

    fn value(vault: &Vault, name: &str) -> Vec<u8> {
        vault.get(name).unwrap().expose_secret().to_vec()
    }

    fn legacy_vault(dir: &TempDir, version: i64) -> (PathBuf, SecretKey) {
        let path = dir.path().join(format!("v{version}.db"));
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta  (key TEXT PRIMARY KEY, value ANY NOT NULL) STRICT;
             CREATE TABLE items (id BLOB PRIMARY KEY, blob BLOB NOT NULL) STRICT;",
        )
        .unwrap();
        let salt: [u8; SALT_LEN] = crypto::random_bytes().unwrap();
        let kek = crypto::derive_kek(b"correct horse", &salt, FAST).unwrap();
        let main = crypto::random_key().unwrap();
        let wrapped = crypto::seal(
            &kek,
            &header_aad(b"stash/vault-key/v1", version, FAST, &salt),
            main.as_ref(),
        )
        .unwrap();
        let keys = Keys::new(Zeroizing::new(*main), version);
        for (k, v) in [
            ("format_version", rusqlite::types::Value::Integer(version)),
            (
                "kdf_m_cost_kib",
                rusqlite::types::Value::Integer(FAST.m_cost_kib.into()),
            ),
            (
                "kdf_t_cost",
                rusqlite::types::Value::Integer(FAST.t_cost.into()),
            ),
            (
                "kdf_p_cost",
                rusqlite::types::Value::Integer(FAST.p_cost.into()),
            ),
            ("kdf_salt", rusqlite::types::Value::Blob(salt.to_vec())),
            ("wrapped_key", rusqlite::types::Value::Blob(wrapped)),
            (
                "key_check",
                rusqlite::types::Value::Blob(keys.check().to_vec()),
            ),
        ] {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![k, v],
            )
            .unwrap();
        }
        let mut rows: Vec<(String, Zeroizing<Vec<u8>>)> = vec![(
            "api/token".into(),
            encode_secret("api/token", b"ghp_legacy"),
        )];
        if version >= 2 {
            rows.push((
                "github".into(),
                encode_with(&STRUCTURED, "github", &github_login()).unwrap(),
            ));
            rows.push((
                "cards/visa".into(),
                encode_with(&STRUCTURED, "cards/visa", &visa()).unwrap(),
            ));
        }
        for (name, payload) in rows {
            let id = crypto::hmac(keys.index.as_ref(), name.as_bytes());
            let blob = crypto::seal(&keys.item, &keys.item_aad(&id), &payload).unwrap();
            conn.execute(
                "INSERT INTO items (id, blob) VALUES (?1, ?2)",
                params![id.as_slice(), blob],
            )
            .unwrap();
        }
        (path, main)
    }

    #[test]
    fn a_planted_trigger_stops_the_upgrade() {
        for version in [1, 2] {
            let dir = TempDir::new().unwrap();
            let (path, main) = legacy_vault(&dir, version);
            Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER t AFTER INSERT ON meta BEGIN DELETE FROM items; END;",
                )
                .unwrap();
            let before = fs::read(&path).unwrap();
            assert!(matches!(
                Vault::open(&path, b"correct horse"),
                Err(Error::Tampered)
            ));
            assert!(matches!(
                Vault::open_with_keys(&path, &VaultKeys::main_only(&main)),
                Err(Error::Tampered)
            ));
            assert_eq!(before, fs::read(&path).unwrap());
            // Not even a backup was made.
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn old_vaults_read_with_their_key_but_change_only_after_upgrading() {
        let dir = TempDir::new().unwrap();
        let (path, old_key) = legacy_vault(&dir, 2);
        let mut by_key = Vault::open_with_keys(&path, &VaultKeys::main_only(&old_key)).unwrap();
        assert!(!by_key.is_current());
        assert_eq!(value(&by_key, "api/token"), b"ghp_legacy");
        assert_eq!(
            by_key
                .item("cards/visa")
                .unwrap()
                .labeled("cvv")
                .unwrap()
                .value,
            "123"
        );
        assert!(matches!(
            by_key.add("x", b"y", false),
            Err(Error::NeedsUpgrade)
        ));
        assert!(matches!(
            by_key.remove("api/token"),
            Err(Error::NeedsUpgrade)
        ));
    }

    #[test]
    fn a_password_unlock_upgrades_old_vaults_after_a_backup() {
        for version in [1, 2] {
            let dir = TempDir::new().unwrap();
            let (path, old_key) = legacy_vault(&dir, version);
            let vault = Vault::open(&path, b"correct horse").unwrap();
            assert!(vault.is_current(), "v{version}");
            let backup = vault.upgrade_backup().unwrap().to_owned();
            assert_eq!(
                backup,
                dir.path().join(format!("v{version}.db.v{version}-backup"))
            );
            assert_eq!(value(&vault, "api/token"), b"ghp_legacy");
            let main = *vault.keys().main;
            drop(vault);

            // The backup is the old vault, untouched, and private.
            assert_eq!(
                Vault::open_with_keys(&backup, &VaultKeys::main_only(&old_key))
                    .unwrap()
                    .version,
                version
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            // The upgraded vault has new keys: the old one no longer opens it.
            assert!(matches!(
                Vault::open_with_keys(&path, &VaultKeys::main_only(&old_key)),
                Err(Error::WrongKey)
            ));
            let session = Vault::open_with_keys(&path, &VaultKeys::main_only(&main)).unwrap();
            assert_eq!(session.version, FORMAT_VERSION);
            if version >= 2 {
                assert_eq!(
                    session
                        .item("github")
                        .unwrap()
                        .labeled("password")
                        .unwrap()
                        .value,
                    "hunter2!"
                );
                // The card moved under the sensitive key.
                assert!(matches!(
                    session.item("cards/visa"),
                    Err(Error::SensitiveLocked(_))
                ));
                let full = Vault::open(&path, b"correct horse").unwrap();
                assert_eq!(
                    full.item("cards/visa")
                        .unwrap()
                        .labeled("cvv")
                        .unwrap()
                        .value,
                    "123"
                );
            }
            // A second unlock doesn't upgrade or back up again.
            let again = Vault::open(&path, b"correct horse").unwrap();
            assert!(again.upgrade_backup().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_old_vault_opens_without_upgrading() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let (path, _) = legacy_vault(&dir, 2);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let result = Vault::open(&path, b"correct horse");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut vault = result.unwrap();
        assert!(!vault.is_current());
        assert_eq!(value(&vault, "api/token"), b"ghp_legacy");
        assert!(matches!(
            vault.add("x", b"y", false),
            Err(Error::UpgradeBlocked)
        ));
    }

    #[test]
    fn only_one_process_upgrades_an_old_vault() {
        let dir = TempDir::new().unwrap();
        let (path, old_key) = legacy_vault(&dir, 2);
        // Process A opened the old vault before B upgraded it.
        let (mut a_conn, _) = connect_existing(&path).unwrap();
        let legacy = Keys::new(Zeroizing::new(*old_key), 2);
        let mut b = Vault::open(&path, b"correct horse").unwrap();
        b.add("added-by-b", b"keep me", false).unwrap();
        // A's upgrade sees it's done and backs off, instead of rewriting.
        assert!(
            upgrade(&mut a_conn, &path, &legacy, b"correct horse")
                .unwrap()
                .is_none()
        );
        drop(b);
        let after = Vault::open(&path, b"correct horse").unwrap();
        assert_eq!(value(&after, "added-by-b"), b"keep me");
    }

    #[test]
    fn only_read_only_and_busy_errors_are_tolerated() {
        use rusqlite::ffi;
        let failure = |code| {
            Err::<(), _>(Error::Database(rusqlite::Error::SqliteFailure(
                ffi::Error::new(code),
                None,
            )))
        };
        for code in [ffi::SQLITE_READONLY, ffi::SQLITE_BUSY, ffi::SQLITE_LOCKED] {
            assert!(
                matches!(tolerate_unwritable(failure(code)), Ok(None)),
                "{code}"
            );
        }
        for code in [ffi::SQLITE_CORRUPT, ffi::SQLITE_FULL, ffi::SQLITE_IOERR] {
            assert!(tolerate_unwritable(failure(code)).is_err(), "{code}");
        }
        assert!(tolerate_unwritable(Err::<(), _>(Error::Decrypt)).is_err());
        assert!(matches!(tolerate_unwritable(Ok(5)), Ok(Some(5))));
    }
}
