//! Core library for `stash`: the encrypted vault format and its operations.
//!
//! See `docs/threat-model.md` in the repository for the security design.

pub mod breach;
pub mod card_scan;
pub mod crypto;
pub mod date;
mod edit;
mod error;
pub mod field;
pub mod finding;
pub mod generate;
pub mod import;
pub mod item;
pub mod name;
mod new_item;
pub mod otp;
pub mod payment;
pub mod reference;
pub mod rotation;
pub mod site;
pub mod ssh;
pub mod summary;
mod vault;
pub mod view;

pub use crypto::KdfParams;
pub use edit::{Change, Edit};
pub use error::Error;
pub use item::{Field, FieldKind, Item, Kind};
pub use name::{slug, validate_name};
pub use new_item::NewItem;
pub use vault::{
    AuditPublicKey, Listing, MIN_PASSWORD_LEN, Replace, Seen, Vault, VaultKeys, audit_hybrid_seed,
    check_new_password,
};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Seconds since the Unix epoch, now. The one clock for 2FA codes and item
/// times; code that takes a time takes it as an argument.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
