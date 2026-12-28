//! `stash rotate`: replace a leaked key, and keep track of the old one until
//! its owner says it's revoked (see `docs/design/rotation.md`).
//!
//! The wording matters here. stash can't check that a key is revoked, so
//! nothing says a key is rotated, or safe, before the user confirms it. And
//! each prompt says what changes and what happens to the old key.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::Args;
use stash_core::field::label_key;
use stash_core::item::VALUE_BEFORE_ROTATION;
use stash_core::rotation::{KEEP_REVOKED, NewField, Rotation};
use stash_core::{Change, Edit, Kind, Replace, Vault};
use zeroize::Zeroizing;

use crate::approval::{self, Request};
use crate::{audit, items, read_input, stdin_is_terminal, text};

/// How many uses to show before the rest are only counted.
pub const USES_SHOWN: usize = 10;

#[derive(Args, Debug)]
pub struct RotateArgs {
    /// The secret to rotate. Leave out to list unfinished rotations
    pub name: Option<String>,
    /// Read the new value and visible fields together from stdin, as
    /// {"value": "...", "access key id": "..."}
    #[arg(long, requires = "name", conflicts_with_all = ["revoked", "undo"])]
    pub json: bool,
    /// Confirm that the old key is revoked, which finishes the rotation
    #[arg(long, requires = "name", conflicts_with = "undo")]
    pub revoked: bool,
    /// Put the old key back, if the new one doesn't work
    #[arg(long, requires = "name")]
    pub undo: bool,
}

/// What approving a rotation's change to `name` says.
pub fn rotate_wording(name: &str, piped: bool) -> String {
    if piped {
        format!(
            "replace the key your commands get from {name} with one from another program, not typed by you, and keep the old one"
        )
    } else {
        format!("replace the key your commands get from {name}, and keep the old one")
    }
}

pub fn undo_wording(name: &str) -> String {
    format!("put the old key back in {name}, which is still unsafe if it leaked")
}

/// What approving a plain edit of a secret's value says.
pub fn edit_wording(name: &str, rotation: Rotation) -> String {
    if rotation == Rotation::Unfinished {
        format!("edit {name}, correcting its new key and still keeping the old one")
    } else {
        format!("edit {name}, replacing its current value without keeping it")
    }
}

/// What approving an edit of the secret `name` says, or `None` if it needs
/// no approval. `value` says how its value changes, if it does. Becoming a
/// login or getting a new name asks too: either would let the key be
/// replaced afterwards without asking.
pub fn secret_edit_wording(
    name: &str,
    value: Option<String>,
    becomes_login: bool,
    new_name: Option<&str>,
) -> Option<String> {
    let mut parts: Vec<String> = value.into_iter().collect();
    if becomes_login {
        let it = if parts.is_empty() { name } else { "it" };
        parts.push(format!(
            "turn {it} into a login, whose password can then change without asking"
        ));
    }
    if let Some(new_name) = new_name {
        let it = if parts.is_empty() { name } else { "it" };
        parts.push(format!(
            "rename {it} to {new_name}, freeing the old name for another key"
        ));
    }
    (!parts.is_empty()).then(|| parts.join(", and "))
}

/// What `stash edit` says when it unlocks the vault. It can't tell yet what
/// `name` is, so this has to be true of any item: a login keeps its last
/// password, and a secret may hold an old key.
pub fn edit_purpose(name: &str, changes_password: bool, touches_login: bool) -> String {
    let edit = if changes_password {
        format!(
            "edit {name}, replacing its current value, which is kept only if it's a login, and still keeping any old key from a rotation"
        )
    } else {
        format!("edit {name}")
    };
    match (touches_login, changes_password) {
        (false, _) => edit,
        (true, false) => format!("{edit}, turning it into a login if it's a secret"),
        (true, true) => format!("{edit}, and turning it into a login if it's a secret"),
    }
}

/// What approving a delete says.
pub fn delete_wording(name: &str) -> String {
    format!("delete {name}, which can't be undone")
}

/// What approving a `--force` says. `add` names what's added: "add
/// github/token".
pub fn overwrite_wording(add: &str) -> String {
    format!("{add}, replacing any item already there without keeping it")
}

/// The same for a login, before the vault is open: if one is already there,
/// its password goes to the new one's history.
pub fn overwrite_with_login_wording(add: &str) -> String {
    format!("{add}, replacing any item already there and keeping only a login's old password")
}

/// What `--force` may replace once the vault is open: a secret, only if
/// that's approved. An error if what's there can't be replaced now.
pub fn overwrites(vault: &Vault, name: &str) -> Result<Replace> {
    if !vault.contains(name)? {
        return Ok(Replace::NotSecrets);
    }
    if vault.rotation(name)? == Rotation::Unfinished {
        return Err(stash_core::Error::UnfinishedRotation(name.to_owned()).into());
    }
    Ok(match vault.kind(name)? {
        Kind::Secret => Replace::Anything,
        _ => Replace::NotSecrets,
    })
}

pub fn rotate(args: &RotateArgs, path: &Path) -> Result<()> {
    let Some(name) = args.name.as_deref() else {
        return list(path);
    };
    stash_core::validate_name(name)?;
    if args.revoked {
        confirm_revoked(name, path)
    } else if args.undo {
        undo(name, path)
    } else {
        replace(name, args.json, path)
    }
}

fn list(path: &Path) -> Result<()> {
    let vault = approval::open(path, &Request::new("list unfinished rotations"))?;
    let mut out = io::stdout().lock();
    let mut any = false;
    for item in vault.summaries()? {
        if let Some(day) = item.unfinished_rotation {
            any = true;
            writeln!(
                out,
                "{}  replaced {day}, old key not confirmed revoked",
                item.name
            )?;
        }
    }
    if any {
        eprintln!("\nWhen an old key is revoked: stash rotate <name> --revoked");
    } else {
        eprintln!("No unfinished rotations.");
    }
    Ok(())
}

/// An error unless `name` is a secret with an unfinished rotation.
fn check_unfinished(vault: &Vault, name: &str) -> Result<()> {
    match vault.rotation(name)? {
        Rotation::Unfinished => Ok(()),
        Rotation::None => bail!("{name} has no unfinished rotation"),
        Rotation::Revoked { .. } => bail!("{name}'s old key is already confirmed revoked"),
    }
}

/// An error unless `name` is a secret that a rotation can start on.
fn check_can_rotate(vault: &Vault, name: &str) -> Result<()> {
    if !vault.is_current() {
        return Err(vault.upgrade_error().into());
    }
    let kind = vault.kind(name)?;
    if kind != Kind::Secret {
        bail!("{name} is a {kind} item; only secrets, like API keys and tokens, can be rotated");
    }
    vault
        .rotation(name)?
        .check_can_start(name, stash_core::unix_now())?;
    // Binary secrets can't be edited either.
    vault.item(name)?;
    Ok(())
}

fn change(vault: &mut Vault, name: &str, change: Change) -> Result<()> {
    let edit = Edit {
        changes: vec![change],
        ..Edit::default()
    };
    Ok(vault.edit(name, &edit)?)
}

fn confirm_revoked(name: &str, path: &Path) -> Result<()> {
    let request = Request::new(format!("confirm that {name}'s old key is revoked"));
    let mut vault = approval::open(path, &request)?;
    finish(&mut vault, name)
}

fn finish(vault: &mut Vault, name: &str) -> Result<()> {
    change(vault, name, Change::ConfirmRevoked)?;
    eprintln!(
        "Finished rotating {name}. stash deletes the old key in {} days.",
        KEEP_REVOKED / 86_400
    );
    Ok(())
}

fn undo(name: &str, path: &Path) -> Result<()> {
    let wording = undo_wording(name);
    let request = Request::new(wording.clone()).look(move |vault| {
        check_unfinished(vault, name)?;
        Ok(Some(wording.clone()))
    });
    let mut vault = approval::open(path, &request)?;
    change(&mut vault, name, Change::UndoRotation)?;
    eprintln!(
        "Put the old key back in {name}, and discarded the new one.\n\
         Revoke the new key at the provider if it works. If the old key leaked, it's still unsafe."
    );
    Ok(())
}

fn replace(name: &str, json: bool, path: &Path) -> Result<()> {
    let piped = !stdin_is_terminal();
    if json && !piped {
        bail!("--json reads from another program: pipe the new key in");
    }
    let wording = rotate_wording(name, piped);
    let request = Request::new(wording.clone()).look(move |vault| {
        check_can_rotate(vault, name)?;
        Ok(Some(wording.clone()))
    });
    let mut vault = approval::open(path, &request)?;

    if !piped {
        introduce(&vault, name, path)?;
    }
    let (value, fields) = if json {
        read_json()?
    } else {
        let value = items::read_text(&format!("New value for {name}: "))?;
        let fields = if piped {
            Vec::new()
        } else {
            ask_fields(&vault, name)?
        };
        (value, fields)
    };
    change(&mut vault, name, Change::Rotate { value, fields })?;
    eprintln!(
        "Replaced the key in {name}. The old one is kept as {}.\n\n\
         Restart anything already running with the old key. Run `stash inject` again\n\
         for files it wrote, and update copies outside stash (CI, hosting).\n",
        text::quoted(&format!(
            "{name}#{}",
            VALUE_BEFORE_ROTATION.replace(' ', "-")
        ))
    );
    if !piped {
        let answer = ask("Is the old key revoked? [y/N] ")?.to_lowercase();
        if matches!(answer.as_str(), "y" | "yes") {
            return finish(&mut vault, name);
        }
    }
    eprintln!("When the old key is revoked, run: stash rotate {name} --revoked");
    Ok(())
}

/// What to do first, and what's known about the key.
fn introduce(vault: &Vault, name: &str, path: &Path) -> Result<()> {
    eprintln!("If this key leaked, revoke it now. Don't wait for the steps below.\n");
    let item = vault.item(name)?;
    if let Some(page) = item.key_page() {
        eprintln!("  Key page   {}", text::exact(page));
    }
    eprintln!("  Old key    stash get {name} --copy\n");

    let log = audit::path_for(path);
    let uses = audit::uses(&log, &*vault.audit_secret()?, name)?;
    if uses.is_empty() {
        eprintln!("The audit log has no uses of it.");
    } else {
        eprintln!("Used by (from the audit log):");
        for used in uses.iter().take(USES_SHOWN) {
            eprintln!("  {}", text::exact(&used.describe()));
        }
        if uses.len() > USES_SHOWN {
            eprintln!("  and {} more (see `stash audit`)", uses.len() - USES_SHOWN);
        }
    }
    eprintln!(
        "\nNot every use is listed. stash doesn't log what you run yourself.\n\
         To find references in a folder: grep -rnF 'stash://{name}' <folder>\n"
    );
    Ok(())
}

/// New values for the secret's visible fields, any of which may be the key's
/// ID. Enter keeps one.
fn ask_fields(vault: &Vault, name: &str) -> Result<Vec<NewField>> {
    let item = vault.item(name)?;
    let mut fields = Vec::new();
    for field in item.rotatable_fields() {
        let value = ask(&format!(
            "New {} [{}] (Enter to keep): ",
            text::exact(&field.label),
            text::exact(&field.value)
        ))?;
        if !value.is_empty() {
            fields.push(NewField {
                label: field.label.clone(),
                value: Zeroizing::new(value),
            });
        }
    }
    Ok(fields)
}

/// A visible prompt on the terminal.
fn ask(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// `{"value": …, "<visible field>": …}` from stdin. Errors never quote it.
fn read_json() -> Result<(Zeroizing<String>, Vec<NewField>)> {
    let bytes = read_input("")?;
    // The parser's own message can hold part of the input.
    let object: HashMap<String, Zeroizing<String>> = serde_json::from_slice(&bytes)
        .ok()
        .context(r#"expected JSON like {"value": "...", "access key id": "..."}, all text"#)?;
    let mut value = None;
    let mut fields = Vec::new();
    for (label, given) in object {
        if label_key(&label) != "value" {
            fields.push(NewField {
                label,
                value: given,
            });
        } else if value.replace(given).is_some() {
            bail!("`value` is given twice");
        }
    }
    Ok((value.context("the JSON has no `value`")?, fields))
}
