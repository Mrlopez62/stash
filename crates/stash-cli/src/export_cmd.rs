//! `stash export --phone FILE`: a separate vault, for the stash iPhone app,
//! with only your cards and bank accounts in it, and your logins if you ask
//! with `--logins`.
//!
//! It's a normal encrypted vault (same format, same Argon2id and sealing),
//! under its own password, so a lost phone holds no notes or SSH keys, and no
//! logins unless you chose to bring them, and its password needn't be your
//! master password. Writing it needs
//! a fresh Touch ID or the master password, since it copies every card.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use stash_core::field;
use stash_core::{FieldKind, Item, KdfParams, Kind, MIN_PASSWORD_LEN, Vault};
use zeroize::Zeroizing;

use crate::approval::{self, Request};

/// The extension the iPhone app opens (from Files, AirDrop, or Finder).
pub const PHONE_EXTENSION: &str = "stashvault";

pub struct Options {
    pub file: PathBuf,
    pub force: bool,
    /// Bring logins along too.
    pub logins: bool,
}

/// Only standard fields marked for the phone go there (see
/// [`stash_core::field::STANDARD`]). Notes and custom fields can hold anything
/// (security answers), recovery codes get someone past a login's 2FA, and a
/// login's password history is of no use there. Labels match however
/// they're written ("Password", "one_time password"), and a login keeps its
/// 2FA whatever it's called, so nothing standard is lost to how it was
/// written.
fn for_phone(item: &Item) -> Item {
    let mut copy = item.clone();
    copy.notes.clear();
    copy.password_history.clear();
    copy.dismissed = None;
    copy.fields.retain(|f| {
        (item.kind == Kind::Login && f.kind == FieldKind::Otp)
            || field::standard(item.kind, &f.label).is_some_and(|s| s.to_phone)
    });
    copy
}

pub fn export_phone(opts: Options, path: &Path) -> Result<()> {
    if opts.file.extension().and_then(|e| e.to_str()) != Some(PHONE_EXTENSION) {
        bail!(
            "name the file with a .{PHONE_EXTENSION} extension (like phone.{PHONE_EXTENSION}), so the iPhone app can open it"
        );
    }
    if opts.file.exists() && !opts.force {
        bail!(
            "{} already exists (use --force to replace it)",
            opts.file.display()
        );
    }

    // The path goes in an approval prompt, so it can't be allowed to disguise itself.
    let what = if opts.logins {
        "cards, bank accounts, and logins"
    } else {
        "cards and bank accounts"
    };
    // Otherwise something that can't type your master password could choose the
    // password on a file holding everything, needing only your one approval.
    if std::env::var_os("STASH_NEW_PASSWORD").is_some()
        && std::env::var_os("STASH_PASSWORD").is_none()
    {
        bail!("STASH_NEW_PASSWORD only works together with STASH_PASSWORD");
    }

    let purpose = format!("copy your {what} to {}", crate::text::path(&opts.file));
    // Every card at once, into a new file: a session isn't enough.
    let wording = format!("allow stash to {purpose}");
    let request = Request::new(purpose).fresh(wording).sensitive(true);
    let vault = approval::open(path, &request)?;

    let mut items = Vec::new();
    let mut left_out = 0;
    for summary in vault.summaries()? {
        if matches!(summary.kind, Kind::Card | Kind::Bank)
            || (opts.logins && summary.kind == Kind::Login)
        {
            let item = vault.item(&summary.name)?;
            let copy = for_phone(&item);
            if copy.fields.len() < item.fields.len() || !item.notes.is_empty() {
                left_out += 1;
            }
            items.push((summary.name.clone(), copy));
        }
    }
    if items.is_empty() {
        bail!(
            "there are no {} to copy",
            if opts.logins {
                "cards, bank accounts, or logins"
            } else {
                "cards or bank accounts"
            }
        );
    }
    drop(vault);

    let password = phone_password()?;
    if opts.file.exists() {
        std::fs::remove_file(&opts.file)
            .with_context(|| format!("could not replace {}", opts.file.display()))?;
    }
    let mut phone = Vault::create(&opts.file, password.as_bytes(), KdfParams::default())?;
    for (name, item) in &items {
        phone.put(name, item, false)?;
    }
    let cards = items.iter().filter(|(_, i)| i.kind == Kind::Card).count();
    let logins = items.iter().filter(|(_, i)| i.kind == Kind::Login).count();
    let banks = items.len() - cards - logins;
    eprintln!(
        "Wrote {} with {cards} card{} and {banks} bank account{}{}.",
        opts.file.display(),
        if cards == 1 { "" } else { "s" },
        if banks == 1 { "" } else { "s" },
        match (opts.logins, logins) {
            (false, _) => String::new(),
            (true, 1) => ", and 1 login".to_owned(),
            (true, n) => format!(", and {n} logins"),
        },
    );
    if left_out > 0 {
        eprintln!(
            "Notes, recovery codes, and custom fields stay on your Mac: {left_out} item{} had some.",
            if left_out == 1 { "" } else { "s" }
        );
    }
    eprintln!(
        "AirDrop it to your iPhone (or drag it onto the iPhone in Finder → Files → stash), open it in stash, and delete this copy."
    );
    Ok(())
}

/// The phone vault's password: `STASH_NEW_PASSWORD`, or asked for twice.
fn phone_password() -> Result<Zeroizing<String>> {
    let password = match std::env::var("STASH_NEW_PASSWORD") {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            eprintln!(
                "Choose a password for the phone vault. It can differ from your master password; you'll type it once on the phone, then use Face ID."
            );
            let first = Zeroizing::new(rpassword::prompt_password("Phone vault password: ")?);
            let second = Zeroizing::new(rpassword::prompt_password(
                "Confirm phone vault password: ",
            )?);
            if first != second {
                bail!("passwords do not match");
            }
            first
        }
    };
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!("the password must be at least {MIN_PASSWORD_LEN} characters");
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use stash_core::item::{
        CARD_COLOR, CardDetails, ONE_TIME_PASSWORD, PASSWORD, PREVIOUS_PASSWORD, RECOVERY_CODES,
        USERNAME, WEBSITE,
    };

    use super::*;

    #[test]
    fn only_standard_fields_go_to_the_phone() {
        let mut login = Item::login(Some("samus"), "secret", Some("https://example.com"));
        login.notes = "recovery codes".to_owned();
        login.set(PREVIOUS_PASSWORD, FieldKind::Concealed, "old");
        login.password_history.push(stash_core::item::OldPassword {
            password: "older".into(),
            replaced: 1,
        });
        login.set(RECOVERY_CODES, FieldKind::Concealed, "aaaa-1111");
        login.set("security answer", FieldKind::Concealed, "ridley");
        login.set(ONE_TIME_PASSWORD, FieldKind::Otp, "JBSWY3DPEHPK3PXP");
        let phone = for_phone(&login);
        assert!(phone.notes.is_empty());
        let labels: Vec<&str> = phone.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, [USERNAME, PASSWORD, WEBSITE, ONE_TIME_PASSWORD]);
        assert!(phone.password_history.is_empty());
    }

    #[test]
    fn a_cards_color_goes_to_the_phone() {
        let mut card = Item::card(&CardDetails {
            number: "4242 4242 4242 4242",
            ..Default::default()
        })
        .unwrap();
        card.set(CARD_COLOR, FieldKind::Text, "plum");
        let phone = for_phone(&card);
        assert_eq!(phone.fields.len(), card.fields.len());
        assert_eq!(phone.labeled(CARD_COLOR).unwrap().value, "plum");
    }

    #[test]
    fn labels_written_differently_still_go() {
        let mut login = Item::login(None, "", None);
        login.fields.clear();
        login.set("Password", FieldKind::Concealed, "secret");
        login.set("User_Name", FieldKind::Text, "samus");
        login.set("Authenticator", FieldKind::Otp, "JBSWY3DPEHPK3PXP");
        let phone = for_phone(&login);
        let labels: Vec<&str> = phone.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["Password", "User_Name", "Authenticator"]);
    }
}
