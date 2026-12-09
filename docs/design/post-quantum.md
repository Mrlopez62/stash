# Post-quantum readiness

**Status:** built for v0.20. The audit log and the Touch ID and Face ID key wrapping are hybrid post-quantum. The vault format is unchanged, because its encryption was already quantum-safe. SSH stays Ed25519 for now (see below).

## Why now

In early December 2026, Anthropic published research on lattice problems, and US agencies and the industry responded:

- **The research** (Anthropic, published November 30) gives a quantum algorithm that runs in quasi-polynomial time against *some* module-lattice problems, the family ML-KEM and ML-DSA are built on. It isn't a practical break. Anthropic says it changes nothing for systems in use today. The Cryptography Industry Research Group (CIRG) calls the attack's cost against ML-KEM "galactic". Cloudflare, the UK NCSC and NIST all say the deployed standards are unaffected. What changed is confidence: structured lattices may hold up less well over time than assumed.
- **The NSA** (December 2) told national security system operators to "immediately accelerate" the move to post-quantum cryptography (CNSA 2.0), noting that adversaries "are already collecting encrypted information". Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed the guidance in a joint statement the same day. NIST plans a faster deprecation timeline for RSA and elliptic curves. Its current target removes them by 2035, and federal systems need post-quantum key establishment by 2030.

Two lessons for stash:

1. **Harvest now, decrypt later.** Data encrypted to a public key today can be copied now and read once a large enough quantum computer exists (Shor's algorithm breaks X25519, P-256 and Ed25519). So the priority is anything public-key-encrypted that sits in a file someone could copy, such as a backup, a synced folder or a stolen laptop.
2. **Hybrid, not ML-KEM alone.** ML-KEM is the standard, but the new research is exactly why every place stash adds it, it *also* keeps the classical algorithm. Breaking the result needs both broken.

## Audit of stash's cryptography

| Where | What it uses | Quantum exposure | Action |
|---|---|---|---|
| **Vault format** (`crypto.rs`, `vault.rs`) | Argon2id → KEK; XChaCha20-Poly1305 with 256-bit keys; HMAC-SHA256 subkeys, row ids and vault MAC; separate sensitive key | **None that matters.** Symmetric only. Grover's algorithm at best halves the effective key size: 256-bit keys keep ~128-bit security, which NIST and NSA (CNSA 2.0, AES-256) treat as quantum-safe. Grover doesn't usefully speed up memory-hard Argon2id password guessing, which parallelizes classically anyway. | **None.** No format bump (see below). |
| **Audit log** (`audit.rs`, `Vault::audit_public_key`) | Each line sealed to an X25519 public key (ephemeral ECDH + HMAC + XChaCha20-Poly1305) | **Yes: harvest-now-decrypt-later.** `audit.log` and the public key in `vault.db` sit in backups. A future quantum computer recovers the X25519 secret from the public key and reads every line: secret names, sites, commands. It does *not* reach the vault: the audit secret is an HMAC subkey of the main key, which is one-way. | **Done: X-Wing** (X25519 + ML-KEM-768). |
| **Touch ID** (`touchid.rs`, `swift/stash-touchid`) | The vault's two keys encrypted to a Secure Enclave P-256 key (ECDH + HKDF + ChaChaPoly), saved as `<vault>.touchid` | **Yes, in principle.** The file holds the ephemeral P-256 public key; the Secure Enclave's public key isn't stored, but stash shouldn't rely on a public key staying secret. Someone with a copy of the file and a quantum computer could then recover the vault keys, without the Mac or a fingerprint. | **Done: v2 blobs**, P-256 **and** ML-KEM-768 Secure Enclave keys (macOS 26+). |
| **Face ID** (`ios/Stash/FaceIDKeys.swift`) | Same scheme as Touch ID, in the app's private storage with complete file protection | Same as Touch ID, though the file is harder to get (excluded from backups, encrypted while the phone is locked). | **Done: v2 files** (iOS 26+). |
| **Phone export** (`export_cmd.rs`) and **FFI** (`crates/stash-ffi`) | A normal vault under its own password; the FFI calls the same Rust code | None: symmetric, like the vault. | None. |
| **SSH keys and agent** (`ssh.rs`, `ssh_agent.rs`) | Ed25519 signatures (logins, `ssh-keygen -Y sign` for git commits) | **Not harvest-now-decrypt-later.** A signature encrypts nothing. The risk is *future forgery*: once quantum computers exist, anyone with your public key (on GitHub, in `authorized_keys`) could forge signatures. That can't be done retroactively to break past sessions. Session *encryption* is negotiated by your `ssh` client, not stash's agent. | **Documented.** Keep Ed25519 (see below). |
| **Session agent, Mac app, browser native messaging, MCP server** | Local pipes and Unix sockets (mode `0600`), OS process checks, code-signature checks of the browser (Apple's) | No stash cryptography on the wire, so nothing for stash to change. Apple's code signing is Apple's to migrate. | None. |
| **Random numbers, hashes** | `getrandom`, SHA-256, SHA-1 (TOTP only, as RFC 6238 specifies), bcrypt-pbkdf (importing OpenSSH keys) | None. | None. |

## What was built

### Audit log: X-Wing

- **Algorithm:** [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (draft 06), a hybrid KEM of X25519 and ML-KEM-768 with a SHA3-256 combiner that has a security proof. It's the same construction Apple ships in CryptoKit (`XWingMLKEM768X25519`). Implemented by RustCrypto's `x-wing` crate over `ml-kem` (FIPS 203) and `x25519-dalek`; nothing hand-rolled. The decapsulator that rejects a non-contributory (low-order) X25519 share is used, matching `seal_to`.
- **Sealing:** `crypto::hybrid_seal_to` = `X-Wing ciphertext (1120 bytes) || nonce || XChaCha20-Poly1305(HMAC(shared, label), label, line)`.
- **Keys:** X-Wing's private key is a 32-byte seed, derived as `HMAC(audit secret, "stash/v3/audit-hybrid-seed")`. So one audit secret still opens both kinds of line, and `stash passwd`/`rekey` move both.
- **Publishing:** every unlock writes `audit_hybrid_key` = `X25519 public key || X-Wing public key` next to the existing `audit_public_key`. A hybrid key is used only if its prefix matches the current X25519 key. That way, if an older stash (v0.19) replaces the X25519 key after a rekey, the stale hybrid key is ignored and lines don't become unreadable. Writers that pinned their key at unlock pin both.
- **Migration:** old X25519 lines still open (each line is tried as hybrid, then classic). `stash audit` reseals them to the hybrid key, as it already did for plain-text lines, and so do `stash passwd` and `stash rekey`. Lines don't carry a marker, because v0.19's `rewrite` would drop an unknown field when it keeps a line it can't open. A v0.19 stash counts hybrid lines as unreadable but keeps them.
- **Cost:** a hybrid line is ~1.6 KB of base64 larger. That's fine for a log of human-scale events.

### Touch ID and Face ID: Secure Enclave P-256 + ML-KEM-768

The Secure Enclave can hold ML-KEM-768 keys since macOS 26 and iOS 26 (`SecureEnclave.MLKEM768`, behind the same biometric access control). There's no Secure Enclave X-Wing, so the wrap combines two Secure Enclave keys:

1. Create a P-256 and an ML-KEM-768 Secure Enclave key, both `privateKeyUsage + biometryCurrentSet`.
2. ECDH with an ephemeral P-256 key, and ML-KEM encapsulation to the ML-KEM key.
3. Derive the wrapping key: `HKDF-SHA256(ikm = ecdh_secret || mlkem_secret, salt = ephemeral pub || P-256 pub || ML-KEM ciphertext || ML-KEM pub, info = "stash/touchid-wrap/v2")`. This is the concatenate-then-KDF combiner of TLS's hybrid key exchange (and allowed by NIST SP 800-56C), with the whole public transcript in the KDF. The combining is a few lines of CryptoKit calls, not a new primitive.
4. ChaChaPoly-seal the keys.

One LAContext authenticates both keys, so it's still one fingerprint or face. Formats:

- **Mac:** `stash-touchid-v2:` + base64(`u16 len | P-256 handle | u16 len | ML-KEM handle | ephemeral pub (65) | ML-KEM ct (1088) | box`).
- **iPhone:** `stash-faceid-v2\n` + the same layout. A v1 file starts with a handle length, which can't look like this.

**Upgrade path.** v1 data keeps working. After a Touch ID unlock with v1 data, `stash` asks the helper whether this Mac can make v2 data (`stash-touchid hybrid-available`). If it can, `stash` wraps the same keys again and atomically replaces the file, but only if the file is still the one it just unlocked. Wrapping needs no fingerprint, so there's no extra prompt. The iPhone does the same after a Face ID unlock that opened the vault. `stash touchid status` says which kind you have. On macOS or iOS before 26, v1 is all there is; the threat model says so.

### Why the vault format stays at 3

Bumping `FORMAT_VERSION` means a migration with a backup copy, and locks older clients (an iPhone app not yet updated) out of the file, so it should buy something. Here it wouldn't: the vault's encryption is all symmetric at 256 bits, which is already where post-quantum guidance lands. The one public key in the file (the audit key) gets a new header entry that old versions ignore. A format bump is the right tool when the on-disk encryption itself changes. If a future need arises, the format 3 upgrade machinery (`upgrade()`: backup, one transaction, re-encrypt, new MAC) is ready.

### SSH stays Ed25519

- **What the ecosystem accepts today.** Ed25519 is what GitHub, GitLab, servers and git's SSH signing accept. OpenSSH 10.4 added an *experimental* composite key type, `ssh-mldsa44-ed25519@openssh.com` (an IETF draft), and it's off by default; no major forge accepts it. Making it stash's default would leave keys you can't use, and its wire format may still change.
- **What matters now** is the encryption of SSH sessions, which your `ssh` client negotiates: OpenSSH 10 uses the hybrid `mlkem768x25519-sha256` key exchange by default, so recorded sessions are already protected. The agent only signs, and signatures can't be harvested and decrypted later.
- **Later:** when GitHub and OpenSSH settle on a post-quantum or composite signature type, stash can add it to `ssh.rs` (generate, import, list, sign) next to Ed25519, using RustCrypto's `ml-dsa`. Moving off Ed25519 then means adding the new public key to each forge and server, which stash can't do for you.

## Not covered

- **Before macOS/iOS 26** Touch ID and Face ID data stays P-256 only.
- **Old copies.** Audit logs and Touch ID files copied *before* the upgrade stay classically protected. The Touch ID file holds no recipient public key, so that risk is small; old audit-log copies can be read by a future quantum attacker. Run `stash audit` once to reseal the live log; `stash rekey` makes old copies' keys useless for anything current.
- **Your master password** protects everything else, as before. A quantum computer doesn't make a weak password much weaker, and doesn't make a strong one weak.
