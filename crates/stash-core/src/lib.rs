//! Core library for `stash`: the encrypted vault format and its operations.
//!
//! See `docs/threat-model.md` in the repository for the security design.

pub mod crypto;
mod edit;
mod error;
pub mod field;
pub mod generate;
pub mod import;
pub mod item;
mod name;
mod new_item;
pub mod otp;
pub mod payment;
pub mod reference;
pub mod site;
pub mod ssh;
pub mod summary;
mod vault;
pub mod view;

pub use crypto::KdfParams;
pub use edit::{Change, Edit};
pub use error::Error;
pub use item::{Field, FieldKind, Item, Kind};
pub use name::validate_name;
pub use new_item::NewItem;
pub use vault::{AuditPublicKey, Listing, Vault, audit_hybrid_seed};

pub type Result<T, E = Error> = std::result::Result<T, E>;
