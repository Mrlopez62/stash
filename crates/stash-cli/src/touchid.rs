//! Touch ID unlock through the `stash-touchid` Swift helper.
//!
//! On `stash touchid enable`, the helper encrypts the vault's keys (the main
//! key and the sensitive key, together) to a Secure Enclave key that only
//! works after a Touch ID match. The result is an
//! opaque blob saved next to the vault as `<vault>.touchid`. Unlocking hands
//! the blob back to the helper, which prompts for a fingerprint and returns
//! the vault key. Keys always travel over pipes, never in arguments.
//!
//! Version 2 blobs (`stash-touchid-v2:`, macOS 26 and later) are
//! post-quantum: the keys are wrapped under both a P-256 and an ML-KEM-768
//! Secure Enclave key (see `swift/stash-touchid`). A version 1 blob is
//! rewrapped as version 2 after the next Touch ID unlock that recovers the
//! keys, on a Mac that can.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use stash_core::crypto::{self, SecretKey};
use zeroize::Zeroizing;

const HELPER_NAME: &str = "stash-touchid";
const V1_PREFIX: &str = "stash-touchid-v1:";
const V2_PREFIX: &str = "stash-touchid-v2:";

pub fn blob_path(vault: &Path) -> PathBuf {
    let mut path = vault.as_os_str().to_owned();
    path.push(".touchid");
    PathBuf::from(path)
}

/// Find the helper: `stash-touchid.app` installed next to this binary (an app
/// bundle, so Touch ID prompts show the stash icon and name), or a bare
/// `stash-touchid` from before v0.16.
///
/// Never from `$PATH` or the environment in release builds: whoever picks
/// the helper sees the vault key it returns, so a line in a shell profile
/// pointing at a "helper" that relays to the real one would steal the key
/// on your next, perfectly normal-looking, Touch ID unlock.
/// `$STASH_TOUCHID_HELPER` works only in debug builds, for tests.
pub fn helper() -> Option<PathBuf> {
    if cfg!(debug_assertions)
        && let Some(path) = std::env::var_os("STASH_TOUCHID_HELPER")
    {
        return Some(PathBuf::from(path));
    }
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let dir = exe.parent()?;
    let bundled = dir
        .join(format!("{HELPER_NAME}.app"))
        .join("Contents/MacOS")
        .join(HELPER_NAME);
    let bare = dir.join(HELPER_NAME);
    [bundled, bare].into_iter().find(|p| p.is_file())
}

pub enum UnlockError {
    /// The user dismissed the Touch ID prompt.
    Cancelled,
    /// Touch ID can't be used right now (no sensor, lid closed, lockout,
    /// fingerprints changed). Falling back to the password is expected.
    Unavailable(String),
    Failed(String),
}

struct Output {
    code: Option<i32>,
    stdout: Zeroizing<String>,
    stderr: String,
}

fn run(helper: &Path, args: &[&str], stdin: &str) -> Result<Output> {
    let mut child = Command::new(helper)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("could not run {}", helper.display()))?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(stdin.as_bytes())?;
    let out = child.wait_with_output()?;
    Ok(Output {
        code: out.status.code(),
        stdout: Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_owned()),
        stderr: String::from_utf8_lossy(&out.stderr)
            .trim()
            .trim_start_matches("stash-touchid: ")
            .to_owned(),
    })
}

/// Whether Touch ID is usable right now, or why not.
pub fn availability(helper: &Path) -> Result<(), String> {
    match run(helper, &["available"], "") {
        Ok(out) if out.code == Some(0) => Ok(()),
        Ok(out) => Err(out.stderr),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// What a Touch ID unlock recovers: the main key, and the sensitive key
/// (for cards, bank accounts, SSH keys) unless the Touch ID data predates
/// version 3 vaults.
pub struct Keys {
    pub main: SecretKey,
    pub sensitive: Option<SecretKey>,
}

/// Protect the vault's keys with Touch ID and save the blob next to it.
pub fn enroll(
    helper: &Path,
    vault: &Path,
    main: &[u8; 32],
    sensitive: Option<&[u8; 32]>,
) -> Result<()> {
    if let Err(why) = availability(helper) {
        bail!("{why}");
    }
    let mut both = Zeroizing::new([0u8; 64]);
    both[..32].copy_from_slice(main);
    let keys: &[u8] = match sensitive {
        Some(s) => {
            both[32..].copy_from_slice(s);
            both.as_slice()
        }
        None => &both[..32],
    };
    let blob = wrap(helper, keys)?;
    write_blob(vault, &blob)
}

fn wrap(helper: &Path, keys: &[u8]) -> Result<Zeroizing<String>> {
    let hex = crypto::to_hex(keys);
    let out = run(helper, &["wrap"], &hex)?;
    if out.code != Some(0) || out.stdout.is_empty() {
        bail!("Touch ID enrollment failed: {}", out.stderr);
    }
    Ok(out.stdout)
}

/// Save the blob next to the vault (mode `0600`), replacing any old one in
/// one step, so a reader never sees half of it.
fn write_blob(vault: &Path, blob: &str) -> Result<()> {
    let path = blob_path(vault);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("could not write {}", tmp.display()))?;
        writeln!(file, "{blob}")?;
        file.sync_all()?;
        fs::rename(&tmp, &path).with_context(|| format!("could not write {}", path.display()))?;
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Whether the saved Touch ID data is post-quantum (version 2).
pub fn is_post_quantum(vault: &Path) -> bool {
    fs::read_to_string(blob_path(vault)).is_ok_and(|blob| blob.starts_with(V2_PREFIX))
}

/// After a Touch ID unlock of version 1 data: wrap the same keys again as
/// version 2, if this Mac can, and swap the file. Best effort and silent;
/// the old data keeps working if anything fails. The file is only replaced
/// if it's still the one just unlocked (not turned off or re-enabled in
/// the meantime).
fn upgrade(helper: &Path, vault: &Path, unlocked_blob: &str, keys: &Keys) {
    if !unlocked_blob.starts_with(V1_PREFIX)
        || !matches!(run(helper, &["hybrid-available"], ""), Ok(out) if out.code == Some(0))
    {
        return;
    }
    let mut both = Zeroizing::new(Vec::with_capacity(64));
    both.extend_from_slice(keys.main.as_ref());
    if let Some(sensitive) = &keys.sensitive {
        both.extend_from_slice(sensitive.as_ref());
    }
    let Ok(blob) = wrap(helper, &both) else {
        return;
    };
    let unchanged = fs::read_to_string(blob_path(vault)).is_ok_and(|now| now == unlocked_blob);
    if blob.starts_with(V2_PREFIX) && unchanged {
        let _ = write_blob(vault, &blob);
    }
}

pub fn is_enrolled(vault: &Path) -> bool {
    blob_path(vault).is_file()
}

pub fn disable(vault: &Path) -> Result<bool> {
    match fs::remove_file(blob_path(vault)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Prompt for a fingerprint and recover the vault's keys.
/// `reason` finishes the system dialog's sentence "stash-touchid is trying to …".
pub fn unlock(helper: &Path, vault: &Path, reason: &str) -> Result<Keys, UnlockError> {
    let blob = fs::read_to_string(blob_path(vault))
        .map_err(|e| UnlockError::Failed(format!("could not read Touch ID data: {e}")))?;
    let out = run(helper, &["unwrap", reason], &blob)
        .map_err(|e| UnlockError::Unavailable(format!("{e:#}")))?;
    let malformed = || UnlockError::Failed("helper returned a malformed key".into());
    let keys = match out.code {
        Some(0) => {
            let hex = out.stdout.trim();
            if !hex.is_ascii() {
                return Err(malformed());
            }
            match hex.len() {
                64 => Ok(Keys {
                    main: crypto::key_from_hex(hex).ok_or_else(malformed)?,
                    sensitive: None,
                }),
                128 => Ok(Keys {
                    main: crypto::key_from_hex(&hex[..64]).ok_or_else(malformed)?,
                    sensitive: Some(crypto::key_from_hex(&hex[64..]).ok_or_else(malformed)?),
                }),
                _ => Err(malformed()),
            }
        }
        Some(2) => Err(UnlockError::Cancelled),
        Some(3) => Err(UnlockError::Unavailable(out.stderr)),
        _ => Err(UnlockError::Failed(out.stderr)),
    }?;
    upgrade(helper, vault, &blob, &keys);
    Ok(keys)
}

/// Ask for a fingerprint to approve an action, without unwrapping anything.
/// `reason` finishes the sentence "stash-touchid is trying to …".
pub fn confirm(helper: &Path, reason: &str) -> Result<(), UnlockError> {
    let out = run(helper, &["confirm", reason], "")
        .map_err(|e| UnlockError::Unavailable(format!("{e:#}")))?;
    match out.code {
        Some(0) => Ok(()),
        Some(2) => Err(UnlockError::Cancelled),
        Some(3) => Err(UnlockError::Unavailable(out.stderr)),
        _ => Err(UnlockError::Failed(out.stderr)),
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    const MAIN: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const SENSITIVE: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// A stand-in for the Swift helper: unwraps any blob to fixed keys,
    /// wraps to `stash-touchid-v<version>:` plus the keys it was given, and
    /// logs each call.
    pub(crate) fn fake_helper(dir: &TempDir, hybrid: bool) -> PathBuf {
        let path = dir.path().join("stash-touchid");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$1\" >> '{log}'\n\
             case \"$1\" in\n\
             unwrap) cat >/dev/null; echo {MAIN}{SENSITIVE} ;;\n\
             wrap) read keys; echo \"stash-touchid-v{version}:$keys\" ;;\n\
             hybrid-available) exit {hybrid_code} ;;\n\
             *) exit 0 ;;\n\
             esac\n",
            log = dir.path().join("calls").display(),
            version = if hybrid { 2 } else { 1 },
            hybrid_code = if hybrid { 0 } else { 3 },
        );
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// What [`fake_helper`] (post-quantum) leaves on disk for these keys.
    pub(crate) fn fake_wrapped(main: &[u8; 32], sensitive: Option<&[u8; 32]>) -> String {
        let mut keys = crypto::to_hex(main).to_string();
        if let Some(s) = sensitive {
            keys.push_str(&crypto::to_hex(s));
        }
        format!("{V2_PREFIX}{keys}\n")
    }

    fn calls(dir: &TempDir) -> Vec<String> {
        fs::read_to_string(dir.path().join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn unlock_ok(helper: &Path, vault: &Path) -> Keys {
        match unlock(helper, vault, "test") {
            Ok(keys) => keys,
            Err(_) => panic!("unlock failed"),
        }
    }

    #[test]
    fn version_1_data_is_rewrapped_post_quantum_after_an_unlock() {
        let dir = TempDir::new().unwrap();
        let helper = fake_helper(&dir, true);
        let vault = dir.path().join("vault.db");
        fs::write(blob_path(&vault), "stash-touchid-v1:old\n").unwrap();
        assert!(!is_post_quantum(&vault));

        let keys = unlock_ok(&helper, &vault);
        assert_eq!(crypto::to_hex(keys.main.as_ref()).as_str(), MAIN);
        // The same keys, wrapped again, and still private.
        assert_eq!(
            fs::read_to_string(blob_path(&vault)).unwrap(),
            format!("stash-touchid-v2:{MAIN}{SENSITIVE}\n")
        );
        assert!(is_post_quantum(&vault));
        let mode = fs::metadata(blob_path(&vault))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(calls(&dir), ["unwrap", "hybrid-available", "wrap"]);

        // Version 2 data is left alone.
        unlock_ok(&helper, &vault);
        assert_eq!(calls(&dir).len(), 4);
        assert!(is_post_quantum(&vault));
        // No temporary files are left behind.
        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn a_mac_without_post_quantum_secure_enclave_keys_keeps_version_1() {
        let dir = TempDir::new().unwrap();
        let helper = fake_helper(&dir, false);
        let vault = dir.path().join("vault.db");
        fs::write(blob_path(&vault), "stash-touchid-v1:old\n").unwrap();
        unlock_ok(&helper, &vault);
        assert_eq!(
            fs::read_to_string(blob_path(&vault)).unwrap(),
            "stash-touchid-v1:old\n"
        );
        // It asked, but made no new Secure Enclave keys.
        assert_eq!(calls(&dir), ["unwrap", "hybrid-available"]);
    }

    #[test]
    fn enrolling_writes_what_the_helper_wraps() {
        let dir = TempDir::new().unwrap();
        let helper = fake_helper(&dir, true);
        let vault = dir.path().join("vault.db");
        let main = crypto::key_from_hex(MAIN).unwrap();
        let sensitive = crypto::key_from_hex(SENSITIVE).unwrap();
        enroll(&helper, &vault, &main, Some(&sensitive)).unwrap();
        assert!(is_post_quantum(&vault));
        assert!(is_enrolled(&vault));
        assert!(disable(&vault).unwrap());
        assert!(!is_post_quantum(&vault));
    }
}
