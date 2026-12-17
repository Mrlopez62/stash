//! Low-level cryptographic building blocks.
//!
//! Everything secret-bearing is wrapped in [`Zeroizing`] so it is wiped from
//! memory when dropped.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::MontgomeryPoint;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, KeyExport, TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Argon2id cost parameters used to turn the master password into a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Degree of parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 4 lanes: about a quarter of a second per unlock on
    /// a laptop, and four times the memory an offline guesser needs per
    /// guess compared with stash before v0.12 (which used 64 MiB). Vaults
    /// with weaker settings are re-wrapped with these on their next master
    /// password unlock.
    fn default() -> Self {
        Self {
            m_cost_kib: 256 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| Error::Rng)?;
    Ok(buf)
}

pub fn random_key() -> Result<SecretKey, Error> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut()).map_err(|_| Error::Rng)?;
    Ok(key)
}

/// Derive a key-encryption key from the master password with Argon2id.
pub fn derive_kek(password: &[u8], salt: &[u8], params: KdfParams) -> Result<SecretKey, Error> {
    let params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Corrupt(format!("invalid KDF parameters: {e}")))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| Error::Corrupt(format!("key derivation failed: {e}")))?;
    Ok(out)
}

/// Encrypt with XChaCha20-Poly1305. Returns `nonce || ciphertext`.
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce: [u8; NONCE_LEN] = random_bytes()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a blob produced by [`seal`]. Fails if the key, AAD, or blob is wrong.
pub fn open(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if blob.len() < NONCE_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// The X25519 public key for a secret key.
pub fn x25519_public(secret: &[u8; KEY_LEN]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// Encrypt to a public key: anyone holding `public` can write, only the
/// holder of its secret key can read. An ephemeral X25519 key agrees a
/// one-time key with `public`, then [`seal`] encrypts. Returns
/// `ephemeral public key || nonce || ciphertext`.
pub fn seal_to(public: &[u8; 32], label: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let ephemeral = random_key()?;
    let ephemeral_public = x25519_public(&ephemeral);
    let shared = Zeroizing::new(MontgomeryPoint(*public).mul_clamped(*ephemeral).to_bytes());
    let key = sealed_key(&shared, label, &ephemeral_public, public)?;
    let mut out = ephemeral_public.to_vec();
    out.extend(seal(&key, label, plaintext)?);
    Ok(out)
}

/// Decrypt a blob produced by [`seal_to`] with the matching secret key.
pub fn open_sealed(
    secret: &[u8; KEY_LEN],
    label: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (ephemeral_public, sealed) = blob.split_first_chunk::<32>().ok_or(Error::Decrypt)?;
    let shared = Zeroizing::new(
        MontgomeryPoint(*ephemeral_public)
            .mul_clamped(*secret)
            .to_bytes(),
    );
    let key = sealed_key(&shared, label, ephemeral_public, &x25519_public(secret))?;
    open(&key, label, sealed)
}

fn sealed_key(
    shared: &[u8; 32],
    label: &[u8],
    ephemeral_public: &[u8; 32],
    public: &[u8; 32],
) -> Result<SecretKey, Error> {
    // A low-order public key makes the shared secret all zeros: refuse it
    // rather than encrypt under a key anyone can compute.
    if ct_eq(shared, &[0u8; 32]) {
        return Err(Error::Decrypt);
    }
    let mut data = label.to_vec();
    data.extend_from_slice(ephemeral_public);
    data.extend_from_slice(public);
    Ok(Zeroizing::new(hmac(shared, &data)))
}

/// Size of an X-Wing (X25519 + ML-KEM-768) public key.
pub const HYBRID_PUBLIC_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Size of an X-Wing ciphertext, which starts every [`hybrid_seal_to`] blob.
pub const HYBRID_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;

/// The X-Wing public key for a 32-byte secret seed (X-Wing's private key
/// is the seed itself: it's expanded into an ML-KEM-768 and an X25519 key).
pub fn hybrid_public(seed: &[u8; KEY_LEN]) -> Vec<u8> {
    DecapsulationKeyRejectNonContrib::from(*seed)
        .encapsulation_key()
        .to_bytes()
        .to_vec()
}

/// Like [`seal_to`], but post-quantum: X-Wing, the hybrid of X25519 and
/// ML-KEM-768 (RustCrypto's `x-wing`, draft-connolly-cfrg-xwing-kem-06),
/// agrees the one-time key. Reading needs *both* halves broken: a quantum
/// computer that solves X25519 still faces ML-KEM, and a flaw in ML-KEM
/// still faces X25519. Returns `X-Wing ciphertext || nonce || ciphertext`.
pub fn hybrid_seal_to(public: &[u8], label: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let public = x_wing::EncapsulationKey::try_from(public).map_err(|_| Error::Decrypt)?;
    let (ct, shared) = public.encapsulate();
    let shared = Zeroizing::new(<[u8; 32]>::from(shared));
    let key = hybrid_key(&shared, label);
    let mut out = ct.to_vec();
    out.extend(seal(&key, label, plaintext)?);
    Ok(out)
}

/// Decrypt a blob produced by [`hybrid_seal_to`] with the matching seed.
pub fn hybrid_open_sealed(
    seed: &[u8; KEY_LEN],
    label: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (ct, sealed) = blob
        .split_first_chunk::<HYBRID_CIPHERTEXT_LEN>()
        .ok_or(Error::Decrypt)?;
    let shared = DecapsulationKeyRejectNonContrib::from(*seed)
        .try_decapsulate(&(*ct).into())
        .map_err(|_| Error::Decrypt)?;
    let shared = Zeroizing::new(<[u8; 32]>::from(shared));
    open(&hybrid_key(&shared, label), label, sealed)
}

/// X-Wing's shared secret already binds both ciphertexts and the X25519
/// public key; the label keeps one use's key from opening another's.
fn hybrid_key(shared: &[u8; 32], label: &[u8]) -> SecretKey {
    let mut data = b"stash/hybrid-seal/v1".to_vec();
    data.extend_from_slice(label);
    Zeroizing::new(hmac(shared, &data))
}

/// HMAC-SHA256, used to derive subkeys and opaque item ids.
pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time equality, so comparisons don't leak how many bytes matched.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Lowercase hex encoding, for passing keys between processes.
pub fn to_hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 0xf)]));
    }
    out
}

/// Decode a 32-byte key from hex. Returns `None` on any malformed input.
pub fn key_from_hex(hex: &str) -> Option<SecretKey> {
    let bytes = from_hex(hex)?;
    if bytes.len() != KEY_LEN {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&bytes);
    Some(key)
}

/// Decode hex (surrounding whitespace ignored). Returns `None` on any
/// malformed input.
pub fn from_hex(hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    let (pairs, rest) = hex.trim().as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Zeroizing::new(Vec::with_capacity(pairs.len()));
    for pair in pairs {
        out.push(nibble(pair[0])? << 4 | nibble(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_to_a_public_key_opens_only_with_its_secret() {
        let secret = random_key().unwrap();
        let public = x25519_public(&secret);
        let blob = seal_to(&public, b"label", b"hello").unwrap();
        assert_eq!(
            open_sealed(&secret, b"label", &blob).unwrap().as_slice(),
            b"hello"
        );
        assert!(open_sealed(&secret, b"other", &blob).is_err());
        assert!(open_sealed(&random_key().unwrap(), b"label", &blob).is_err());
        let mut flipped = blob.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(open_sealed(&secret, b"label", &flipped).is_err());
        assert!(open_sealed(&secret, b"label", &blob[..20]).is_err());
        // Two seals of the same message differ.
        assert_ne!(blob, seal_to(&public, b"label", b"hello").unwrap());
        // A low-order "public key" is refused.
        assert!(seal_to(&[0u8; 32], b"label", b"hello").is_err());
    }

    #[test]
    fn hybrid_sealing_opens_only_with_its_seed() {
        let seed = random_key().unwrap();
        let public = hybrid_public(&seed);
        assert_eq!(public.len(), HYBRID_PUBLIC_LEN);
        // The same seed always gives the same public key.
        assert_eq!(public, hybrid_public(&seed));
        let blob = hybrid_seal_to(&public, b"label", b"hello").unwrap();
        assert_eq!(
            hybrid_open_sealed(&seed, b"label", &blob)
                .unwrap()
                .as_slice(),
            b"hello"
        );
        assert!(hybrid_open_sealed(&seed, b"other", &blob).is_err());
        assert!(hybrid_open_sealed(&random_key().unwrap(), b"label", &blob).is_err());
        // Tampering with either half of the ciphertext, or the box, fails.
        for i in [0, HYBRID_CIPHERTEXT_LEN - 1, blob.len() - 1] {
            let mut flipped = blob.clone();
            flipped[i] ^= 1;
            assert!(hybrid_open_sealed(&seed, b"label", &flipped).is_err());
        }
        assert!(hybrid_open_sealed(&seed, b"label", &blob[..HYBRID_CIPHERTEXT_LEN]).is_err());
        assert!(hybrid_open_sealed(&seed, b"label", &blob[..20]).is_err());
        assert_ne!(blob, hybrid_seal_to(&public, b"label", b"hello").unwrap());
        // Not a public key at all.
        assert!(hybrid_seal_to(&public[..32], b"label", b"hello").is_err());
        // A classic X25519 blob isn't a hybrid one, and the other way round.
        assert!(open_sealed(&seed, b"label", &blob).is_err());
        let classic = seal_to(&x25519_public(&seed), b"label", b"hello").unwrap();
        assert!(hybrid_open_sealed(&seed, b"label", &classic).is_err());
    }

    #[test]
    fn a_low_order_x25519_half_never_opens() {
        // An X-Wing public key whose X25519 half is the all-zero point:
        // sealing to it must not quietly lean on ML-KEM alone.
        let mut public = hybrid_public(&random_key().unwrap());
        let n = public.len();
        public[n - 32..].fill(0);
        let blob = hybrid_seal_to(&public, b"label", b"hello").unwrap();
        // Nobody can open it either (decapsulation refuses the zero share).
        assert!(hybrid_open_sealed(&random_key().unwrap(), b"label", &blob).is_err());
    }

    #[test]
    fn seal_then_open_round_trips() {
        let key = random_key().unwrap();
        let blob = seal(&key, b"aad", b"hello").unwrap();
        assert_eq!(open(&key, b"aad", &blob).unwrap().as_slice(), b"hello");
    }

    #[test]
    fn open_rejects_wrong_aad_or_key() {
        let key = random_key().unwrap();
        let blob = seal(&key, b"aad", b"hello").unwrap();
        assert!(matches!(open(&key, b"other", &blob), Err(Error::Decrypt)));
        let other = random_key().unwrap();
        assert!(matches!(open(&other, b"aad", &blob), Err(Error::Decrypt)));
    }

    #[test]
    fn open_rejects_truncated_blob() {
        let key = random_key().unwrap();
        assert!(matches!(open(&key, b"", &[0u8; 10]), Err(Error::Decrypt)));
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        let key = random_key().unwrap();
        let hex = to_hex(key.as_ref());
        assert_eq!(*key_from_hex(&hex).unwrap(), *key);
        assert!(key_from_hex("abc").is_none());
        assert!(key_from_hex(&"zz".repeat(KEY_LEN)).is_none());
    }

    #[test]
    fn ct_eq_compares_contents() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
