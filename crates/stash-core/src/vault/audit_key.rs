//! The audit log's keys, kept in the vault file.
//!
//! The audit log is sealed to a public key that every unlock publishes in
//! the vault file, so processes can add to the log while the vault is
//! locked, and only an unlocked vault (which can derive the secret key)
//! can read it. The vault publishes it on every open, so no caller can
//! forget to.

use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::Result;
use crate::crypto::{self, SecretKey};

/// The public half of a vault's audit key, which the audit log is sealed
/// to.
///
/// `hybrid` is X-Wing (X25519 + ML-KEM-768), so log lines copied today
/// stay unreadable to a future quantum computer. `classic` is the X25519
/// key stash used before v0.20, kept so those versions can still write to
/// the log. A vault last unlocked by one of them has no `hybrid` key yet
/// (or a stale one, which is ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPublicKey {
    pub classic: [u8; 32],
    pub hybrid: Option<Vec<u8>>,
}

impl AuditPublicKey {
    /// Both public keys for an audit secret ([`Vault::audit_secret`](super::Vault::audit_secret)).
    pub fn from_secret(secret: &[u8; crypto::KEY_LEN]) -> Self {
        Self {
            classic: crypto::x25519_public(secret),
            hybrid: Some(crypto::hybrid_public(&audit_hybrid_seed(secret))),
        }
    }

    /// As stored: the X25519 key, then the X-Wing key.
    fn hybrid_record(&self) -> Option<Vec<u8>> {
        let hybrid = self.hybrid.as_ref()?;
        let mut record = self.classic.to_vec();
        record.extend_from_slice(hybrid);
        Some(record)
    }
}

/// The X-Wing private key (a 32-byte seed) that goes with an audit secret.
pub fn audit_hybrid_seed(secret: &[u8; crypto::KEY_LEN]) -> SecretKey {
    Zeroizing::new(crypto::hmac(secret, b"stash/v3/audit-hybrid-seed"))
}

/// The audit keys published in the vault file, if any. A hybrid key is used
/// only if it was published alongside the current X25519 one: an older
/// stash that replaced the X25519 key (after `stash rekey`, say) leaves the
/// hybrid key behind, and sealing to that would lose the line.
pub(super) fn stored(conn: &Connection) -> Option<AuditPublicKey> {
    let get = |key: &str| -> Option<Vec<u8>> {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    };
    let classic: [u8; 32] = get("audit_public_key")?.try_into().ok()?;
    let hybrid = get("audit_hybrid_key").and_then(|record| {
        let (prefix, key) = record.split_first_chunk::<32>()?;
        (*prefix == classic && key.len() == crypto::HYBRID_PUBLIC_LEN).then(|| key.to_vec())
    });
    Some(AuditPublicKey { classic, hybrid })
}

/// Put the public keys for `secret` in the vault file, if they're missing
/// or were replaced, so locked processes seal log lines to the right key.
///
/// Two keys go there: the X25519 one older stash versions read, and the
/// post-quantum hybrid one (see [`AuditPublicKey`]), stored with the
/// X25519 key in front so a reader can tell it belongs with it.
pub(super) fn publish(conn: &Connection, secret: &[u8; crypto::KEY_LEN]) -> Result<()> {
    let public = AuditPublicKey::from_secret(secret);
    if stored(conn).as_ref() == Some(&public) {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    super::check_structure(&tx, super::FORMAT_VERSION)?;
    let mut set = tx.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?;
    set.execute(params!["audit_public_key", public.classic.as_slice()])?;
    set.execute(params!["audit_hybrid_key", public.hybrid_record()])?;
    drop(set);
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::new_vault;
    use super::super::{Vault, VaultKeys};
    use super::*;

    #[test]
    fn the_audit_key_is_published_and_put_back() {
        let (dir, path, vault) = new_vault();
        let secret = vault.audit_secret().unwrap();
        let public = AuditPublicKey::from_secret(&secret);
        assert_eq!(public.classic, crypto::x25519_public(&secret));
        assert_eq!(
            public.hybrid.as_ref().unwrap().len(),
            crypto::HYBRID_PUBLIC_LEN
        );
        assert_eq!(
            Vault::audit_public_key(&path).unwrap(),
            Some(public.clone())
        );

        // A replaced public key is put back by the next unlock.
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'audit_public_key'",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        drop(Vault::open_with_keys(&path, &VaultKeys::main_only(&vault.keys().main)).unwrap());
        assert_eq!(Vault::audit_public_key(&path).unwrap(), Some(public));
        assert!(Vault::audit_public_key(&dir.path().join("missing.db")).is_err());
    }

    #[test]
    fn vaults_from_before_the_hybrid_audit_key_get_one_on_the_next_unlock() {
        let (_dir, path, vault) = new_vault();
        let public = AuditPublicKey::from_secret(&vault.audit_secret().unwrap());
        // As stash before v0.20 left it: only the X25519 key.
        let conn = Connection::open(&path).unwrap();
        conn.execute("DELETE FROM meta WHERE key = 'audit_hybrid_key'", [])
            .unwrap();
        assert_eq!(
            Vault::audit_public_key(&path).unwrap(),
            Some(AuditPublicKey {
                classic: public.classic,
                hybrid: None
            })
        );
        drop(Vault::open_with_keys(&path, &VaultKeys::main_only(&vault.keys().main)).unwrap());
        assert_eq!(
            Vault::audit_public_key(&path).unwrap(),
            Some(public.clone())
        );

        // An older stash replaced the X25519 key (new keys) and left the
        // hybrid one behind: that one is stale and isn't used.
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'audit_public_key'",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        assert_eq!(
            Vault::audit_public_key(&path).unwrap(),
            Some(AuditPublicKey {
                classic: [7u8; 32],
                hybrid: None
            })
        );
        // A truncated hybrid key isn't used either.
        drop(Vault::open_with_keys(&path, &VaultKeys::main_only(&vault.keys().main)).unwrap());
        conn.execute(
            "UPDATE meta SET value = substr(value, 1, 100) WHERE key = 'audit_hybrid_key'",
            [],
        )
        .unwrap();
        assert_eq!(
            Vault::audit_public_key(&path).unwrap().unwrap().hybrid,
            None
        );
    }
}
