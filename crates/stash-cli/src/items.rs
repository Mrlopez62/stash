//! Commands for structured items: logins, notes, editing, showing, and
//! generating passwords.
//!
//! Non-secret values (username, website, custom text fields) can be given
//! as flags. Secret ones (passwords, 2FA secrets, notes) are only ever read
//! from a hidden prompt or stdin, so they stay out of shell history.

use std::io::{self, Write};

use anyhow::{Context, Result, bail};
use clap::Args;
use stash_core::field::{self, Shown};
use stash_core::generate::{self, Rules};
use stash_core::item::{CARD_NUMBER, ONE_TIME_PASSWORD, USERNAME, WEBSITE};
use stash_core::otp::Totp;
use stash_core::{Change, Edit, FieldKind, Item, Kind, Replace, Seen, Vault};
use zeroize::Zeroizing;

use crate::{read_input, stdin_is_terminal, ui};

#[derive(Args, Debug, Clone)]
pub struct GenerateArgs {
    /// Password length
    #[arg(long, default_value_t = 24)]
    pub length: usize,
    /// Leave out symbols
    #[arg(long)]
    pub no_symbols: bool,
    /// Leave out digits
    #[arg(long)]
    pub no_digits: bool,
    /// Leave out uppercase letters
    #[arg(long)]
    pub no_uppercase: bool,
}

impl GenerateArgs {
    pub fn rules(&self) -> Rules {
        Rules {
            length: self.length,
            uppercase: !self.no_uppercase,
            digits: !self.no_digits,
            symbols: !self.no_symbols,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct LoginArgs {
    /// Username or email
    #[arg(long)]
    pub username: Option<String>,
    /// Website, e.g. https://github.com
    #[arg(long)]
    pub url: Option<String>,
    /// Add a 2FA secret (asked for without echo: paste the otpauth:// URI or
    /// base32 secret)
    #[arg(long)]
    pub otp: bool,
    /// Generate a random password instead of typing one
    #[arg(long)]
    pub generate: bool,
    #[command(flatten)]
    pub rules: GenerateArgs,
}

impl LoginArgs {
    /// An error if they can't make a new login, whatever is typed.
    pub fn check_new(&self) -> Result<()> {
        self.check_rules()?;
        check_one_piped_secret(!self.generate, self.otp)
    }

    fn check_rules(&self) -> Result<()> {
        if self.generate {
            generate::password(self.rules.rules())?;
        }
        Ok(())
    }
}

fn read_otp() -> Result<Zeroizing<String>> {
    let secret = read_text("2FA secret (otpauth:// URI or base32): ")?;
    Totp::parse_new(&secret).context("that isn't a 2FA secret")?;
    Ok(secret)
}

pub(crate) fn read_text(prompt: &str) -> Result<Zeroizing<String>> {
    let bytes = read_input(prompt)?;
    let text = String::from_utf8(bytes.to_vec()).context("the value must be text")?;
    Ok(Zeroizing::new(text))
}

/// "4242 4242 4242 4242", or 4-6-5 for American Express.
fn group_card_number(number: &str) -> String {
    let groups: &[usize] = if number.len() == 15 {
        &[4, 6, 5]
    } else {
        &[4, 4, 4, 4, 4]
    };
    let mut out = Vec::new();
    let mut rest = number;
    for &g in groups {
        if rest.is_empty() {
            break;
        }
        let (head, tail) = rest.split_at(g.min(rest.len()));
        out.push(head);
        rest = tail;
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out.join(" ")
}

fn new_password(login: &LoginArgs) -> Result<Zeroizing<String>> {
    if login.generate {
        let pw = generate::password(login.rules.rules())?;
        ui::success(&format!(
            "generated a {}-character password",
            login.rules.length
        ));
        Ok(pw)
    } else {
        read_text("Password: ")
    }
}

/// Only one secret can come from piped stdin.
fn check_one_piped_secret(needs_password: bool, otp: bool) -> Result<()> {
    if needs_password && otp && !stdin_is_terminal() {
        bail!(
            "stdin can supply either the password or the 2FA secret, not both; \
             use --generate, or add 2FA afterwards with `stash edit <name> --otp`"
        );
    }
    Ok(())
}

/// Checks to run before asking for an approval or any secret, so you never
/// approve something, or type a password, only to hit an error.
pub fn check_can_add(vault: &Vault, name: &str, replace: Replace, structured: bool) -> Result<()> {
    if replace == Replace::Nothing && vault.contains(name)? {
        bail!("{name} already exists (use --force to overwrite)");
    }
    if structured && !vault.is_current() {
        return Err(vault.upgrade_error().into());
    }
    Ok(())
}

pub fn add_login(vault: &mut Vault, name: &str, login: &LoginArgs, replace: Replace) -> Result<()> {
    let password = new_password(login)?;
    let mut item = Item::login(login.username.as_deref(), &password, login.url.as_deref());
    if login.otp {
        item.set(ONE_TIME_PASSWORD, FieldKind::Otp, read_otp()?.as_str());
    }
    vault.add_item(name, &item, replace)?;
    eprintln!("Saved login {name}");
    Ok(())
}

#[derive(Args, Debug, Clone)]
pub struct PaymentArgs {
    /// Name on the card (leave out to be asked, which keeps it out of your
    /// shell history)
    #[arg(long, value_name = "NAME")]
    pub cardholder: Option<String>,
    /// Card expiry, MM/YY (leave out to be asked)
    #[arg(long, value_name = "MM/YY")]
    pub expiry: Option<String>,
    /// Billing ZIP or postal code (leave out to be asked)
    #[arg(long, value_name = "ZIP")]
    pub zip: Option<String>,
    /// Also store a PIN (asked for without echo)
    #[arg(long)]
    pub pin: bool,
    /// Bank name
    #[arg(long, value_name = "NAME")]
    pub bank_name: Option<String>,
    /// Account holder's name
    #[arg(long, value_name = "NAME")]
    pub holder: Option<String>,
    /// Account type, e.g. checking or savings
    #[arg(long, value_name = "TYPE")]
    pub account_type: Option<String>,
    /// US routing (ABA) number
    #[arg(long, value_name = "NUMBER")]
    pub routing: Option<String>,
    /// SWIFT/BIC code
    #[arg(long, value_name = "CODE")]
    pub swift: Option<String>,
    /// Store an IBAN (asked for without echo) instead of, or as well as, an
    /// account number
    #[arg(long)]
    pub iban: bool,
}

impl PaymentArgs {
    /// An error if no card can have these details, whatever is typed.
    pub fn check_card(&self) -> Result<()> {
        Item::card(&stash_core::item::CardDetails {
            cardholder: self.cardholder.as_deref(),
            // A number that passes, in place of the one that's asked for.
            number: "4242424242424242",
            expiry: self.expiry.as_deref(),
            cvv: None,
            pin: None,
            billing_zip: self.zip.as_deref(),
        })?;
        Ok(())
    }

    /// The same for a bank account.
    pub fn check_bank(&self) -> Result<()> {
        Item::bank(&stash_core::item::BankDetails {
            bank: self.bank_name.as_deref(),
            holder: self.holder.as_deref(),
            account_type: self.account_type.as_deref(),
            routing: self.routing.as_deref(),
            account_number: Some("12345678"),
            iban: None,
            swift: self.swift.as_deref(),
            pin: None,
        })?;
        Ok(())
    }
}

/// Secret values for one command: hidden prompts on a terminal, otherwise
/// one per line from stdin, in the order they're asked for.
struct Secrets {
    piped: Option<std::vec::IntoIter<Zeroizing<String>>>,
}

impl Secrets {
    fn new() -> Result<Self> {
        if stdin_is_terminal() {
            return Ok(Self { piped: None });
        }
        let mut all = Zeroizing::new(String::new());
        io::Read::read_to_string(&mut io::stdin(), &mut all)?;
        let lines: Vec<Zeroizing<String>> = all
            .lines()
            .map(|l| Zeroizing::new(l.trim_end_matches('\r').to_owned()))
            .collect();
        Ok(Self {
            piped: Some(lines.into_iter()),
        })
    }

    /// A detail that isn't secret but shouldn't be in shell history either
    /// (cardholder, expiry, ZIP): the flag if given, else, on a terminal, a
    /// visible prompt. Piped input is only ever for the secret values.
    fn detail(&self, flag: Option<&str>, prompt: &str) -> Result<Option<String>> {
        if flag.is_some() || self.piped.is_some() {
            return Ok(flag.map(str::to_owned));
        }
        eprint!("{prompt}");
        io::Write::flush(&mut io::stderr())?;
        let mut line = String::new();
        io::BufRead::read_line(&mut io::stdin().lock(), &mut line)?;
        let line = line.trim().to_owned();
        Ok((!line.is_empty()).then_some(line))
    }

    /// The next value; empty or missing is `None`.
    fn next(&mut self, prompt: &str) -> Result<Option<Zeroizing<String>>> {
        let value = match &mut self.piped {
            Some(lines) => lines.next(),
            None => Some(Zeroizing::new(rpassword::prompt_password(prompt)?)),
        };
        Ok(value.filter(|v| !v.trim().is_empty()))
    }

    fn required(&mut self, prompt: &str, what: &str) -> Result<Zeroizing<String>> {
        self.next(prompt)?
            .with_context(|| format!("{what} is required"))
    }
}

pub fn add_card(vault: &mut Vault, name: &str, p: &PaymentArgs, replace: Replace) -> Result<()> {
    let mut secrets = Secrets::new()?;
    let cardholder = secrets.detail(
        p.cardholder.as_deref(),
        "Name on the card (Enter to skip): ",
    )?;
    let number = secrets.required("Card number: ", "the card number")?;
    let expiry = secrets.detail(p.expiry.as_deref(), "Expiry, MM/YY (Enter to skip): ")?;
    let brand = stash_core::payment::validate_card_number(&number)?;
    let cvv = secrets.next(&format!(
        "Security code ({} digits, Enter to skip): ",
        brand.cvv_length()
    ))?;
    let pin = if p.pin { secrets.next("PIN: ")? } else { None };
    let zip = secrets.detail(
        p.zip.as_deref(),
        "Billing ZIP or postal code (Enter to skip): ",
    )?;
    let card = Item::card(&stash_core::item::CardDetails {
        cardholder: cardholder.as_deref(),
        number: &number,
        expiry: expiry.as_deref(),
        cvv: cvv.as_deref().map(String::as_str),
        pin: pin.as_deref().map(String::as_str),
        billing_zip: zip.as_deref(),
    })?;
    vault.add_item(name, &card, replace)?;
    eprintln!(
        "Saved card {name} ({})",
        card.subtitle().unwrap_or_default()
    );
    Ok(())
}

pub fn add_bank(vault: &mut Vault, name: &str, p: &PaymentArgs, replace: Replace) -> Result<()> {
    let mut secrets = Secrets::new()?;
    let account = secrets.next(if p.iban {
        "Account number (Enter to skip): "
    } else {
        "Account number: "
    })?;
    let iban = if p.iban {
        secrets.next("IBAN: ")?
    } else {
        None
    };
    let pin = if p.pin { secrets.next("PIN: ")? } else { None };
    let bank = Item::bank(&stash_core::item::BankDetails {
        bank: p.bank_name.as_deref(),
        holder: p.holder.as_deref(),
        account_type: p.account_type.as_deref(),
        routing: p.routing.as_deref(),
        account_number: account.as_deref().map(String::as_str),
        iban: iban.as_deref().map(String::as_str),
        swift: p.swift.as_deref(),
        pin: pin.as_deref().map(String::as_str),
    })?;
    vault.add_item(name, &bank, replace)?;
    eprintln!(
        "Saved bank account {name} ({})",
        bank.subtitle().unwrap_or_default()
    );
    Ok(())
}

pub fn add_note(vault: &mut Vault, name: &str, replace: Replace) -> Result<()> {
    let text = read_text("Note: ")?;
    vault.add_item(name, &Item::note(text.as_str()), replace)?;
    eprintln!("Saved note {name}");
    Ok(())
}

#[derive(Args, Debug, Clone)]
pub struct EditArgs {
    #[command(flatten)]
    pub login: LoginArgs,
    /// Read a new password (or a secret's new value) from a prompt or stdin
    #[arg(long, conflicts_with = "generate")]
    pub password: bool,
    /// Set a visible text field (repeatable)
    #[arg(long, value_name = "LABEL=VALUE")]
    pub set: Vec<String>,
    /// Remove a field (repeatable)
    #[arg(long, value_name = "LABEL")]
    pub unset: Vec<String>,
    /// Replace the notes (read from a prompt or stdin)
    #[arg(long)]
    pub notes: bool,
    /// Clear a login's password history
    #[arg(long)]
    pub clear_history: bool,
}

impl EditArgs {
    /// Whether it gives the item a new password or main value.
    pub fn changes_password(&self) -> bool {
        self.password || self.login.generate
    }

    /// Whether it gives the item login details. Username, website, and 2FA
    /// make a secret a login. Custom fields (--set) don't: an API token with
    /// a `scope` field is still a secret.
    pub fn touches_login(&self) -> bool {
        self.login.username.is_some() || self.login.url.is_some() || self.login.otp
    }

    /// An error if it can't be done whatever the item is.
    pub fn check(&self) -> Result<()> {
        let inputs = [self.password, self.login.otp, self.notes];
        if inputs.iter().filter(|&&x| x).count() > 1 && !stdin_is_terminal() {
            bail!("only one of --password, --otp, and --notes can read from piped stdin at a time");
        }
        if !(self.changes_password()
            || self.touches_login()
            || !self.set.is_empty()
            || !self.unset.is_empty()
            || self.notes
            || self.clear_history)
        {
            bail!("nothing to change (see `stash edit --help`)");
        }
        self.login.check_rules()
    }

    /// An error if it can't be done to `name`, as far as can be told before
    /// anyone is asked for an approval or a value.
    pub fn check_can_edit(&self, vault: &Vault, name: &str) -> Result<()> {
        if !vault.is_current() {
            return Err(vault.upgrade_error().into());
        }
        let kind = vault.kind(name)?;
        self.check_kind(name, kind)?;
        if kind.is_sensitive() {
            // Its fields can't be read yet. `edit` checks them.
            return Ok(());
        }
        let item = vault.item(name)?;
        self.check_item(name, &item)?;
        // Stand-ins that are allowed, for what's asked for later.
        let typed = Typed {
            password: self
                .changes_password()
                .then(|| Zeroizing::new("a new value".to_owned())),
            otp: self
                .login
                .otp
                .then(|| Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned())),
            notes: None,
        };
        Ok(vault.check_edit(name, &self.changes(&item, typed)?)?)
    }

    /// Whether it replaces the value of a secret, which takes an approval.
    pub fn replaces_secret(&self, vault: &Vault, name: &str) -> Result<bool> {
        if vault.kind(name)? != Kind::Secret {
            return Ok(false);
        }
        if self.changes_password() {
            return Ok(true);
        }
        // A secret's first field is its value, whatever it's called.
        let item = vault.item(name)?;
        let main = item.fields.first().map(|f| field::label_key(&f.label));
        Ok(self
            .set
            .iter()
            .filter_map(|pair| pair.split_once('='))
            .any(|(label, _)| Some(field::label_key(label)) == main))
    }
}

/// What an edit asks for.
struct Typed {
    password: Option<Zeroizing<String>>,
    otp: Option<Zeroizing<String>>,
    notes: Option<Zeroizing<String>>,
}

impl EditArgs {
    /// An error if it can't be done to any item of this kind.
    fn check_kind(&self, name: &str, kind: Kind) -> Result<()> {
        if kind.is_payment() && self.touches_login() {
            bail!(
                "{name} is a {}, which has no username, website, or 2FA",
                kind
            );
        }
        if kind == Kind::Ssh && (self.touches_login() || self.changes_password()) {
            bail!(
                "{name} is an SSH key; to replace it, use `stash ssh generate` or `stash ssh import` with --force"
            );
        }
        if kind == Kind::Note && (self.changes_password() || self.login.otp) {
            bail!("{name} is a note, which has no password or 2FA");
        }
        Ok(())
    }

    /// An error if it can't be done to `item`. `Vault::edit` has the last
    /// word on what's allowed: these say it in the command's own terms.
    fn check_item(&self, name: &str, item: &Item) -> Result<()> {
        for pair in &self.set {
            let label = pair
                .split_once('=')
                .map_or(pair.as_str(), |(l, _)| l)
                .trim();
            check_settable(item, label)?;
        }
        // A secret's first field *is* its value: removing it would quietly make
        // the next field the secret.
        for label in &self.unset {
            let is_value = item.kind == Kind::Secret
                && item.labeled(label).is_some_and(|f| {
                    std::ptr::eq(f, item.fields.first().expect("labeled found a field"))
                });
            if is_value {
                bail!("that's {name}'s value; to delete the item, use `stash rm {name}`");
            }
            if item.labeled(label).is_none() {
                bail!("{name} has no field `{label}`");
            }
        }
        Ok(())
    }

    fn changes(&self, item: &Item, typed: Typed) -> Result<Edit> {
        let login = &self.login;
        let mut edit = Edit::default();
        // A secret that gains login details becomes a login.
        if item.kind == Kind::Secret && self.touches_login() {
            edit.changes.push(Change::MakeLogin);
        }
        if let Some(value) = typed.password {
            edit.changes.push(Change::SetMain { value });
        }
        if let Some(username) = &login.username {
            let kind = if username.contains('@') {
                FieldKind::Email
            } else {
                FieldKind::Text
            };
            edit.changes.push(Change::set(USERNAME, kind, username));
        }
        if let Some(url) = &login.url {
            edit.changes.push(Change::set(WEBSITE, FieldKind::Url, url));
        }
        if let Some(otp) = &typed.otp {
            edit.changes
                .push(Change::set(ONE_TIME_PASSWORD, FieldKind::Otp, otp));
        }
        for pair in &self.set {
            let (label, value) = pair
                .split_once('=')
                .with_context(|| format!("--set expects LABEL=VALUE, got `{pair}`"))?;
            edit.changes.push(Change::Set {
                label: label.trim().to_owned(),
                // Updating a visible field keeps its type (a website stays a URL).
                kind: None,
                value: Zeroizing::new(value.to_owned()),
            });
        }
        for label in &self.unset {
            edit.changes.push(Change::Remove {
                label: label.clone(),
            });
        }
        edit.notes = typed.notes;
        if self.clear_history {
            edit.changes.push(Change::ClearPasswordHistory);
        }
        Ok(edit)
    }
}

/// Make an edit that was approved for the item as it was `seen`.
pub fn edit(vault: &mut Vault, name: &str, args: &EditArgs, seen: Seen) -> Result<()> {
    let item = vault.item(name)?;
    args.check_item(name, &item)?;
    let typed = Typed {
        password: args
            .changes_password()
            .then(|| new_password(&args.login))
            .transpose()?,
        otp: args.login.otp.then(read_otp).transpose()?,
        notes: args.notes.then(|| read_text("Notes: ")).transpose()?,
    };
    vault.edit_approved(name, &args.changes(&item, typed)?, seen)?;
    eprintln!("Updated {name}");
    Ok(())
}

/// `--set` puts its value on the command line, where shell history and
/// `ps` can see it, so it's only for visible fields. Secrets have their own
/// flags, which read from a prompt or stdin.
fn check_settable(item: &Item, label: &str) -> Result<()> {
    if label.is_empty() {
        bail!("--set needs a label");
    }
    let normalized: String = label
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect();
    let hint = match normalized.as_str() {
        "password" | "pass" | "pw" | "passcode" | "pin" => Some("--password or --generate"),
        "number" | "cardnumber" | "cvv" | "cvc" | "csc" | "securitycode" | "accountnumber"
        | "iban" => Some("--password (for the card or account number), or the Mac app"),
        // Labels that almost always hold a secret. Store those as their own
        // secret item instead (`stash add <name>`), and reference it.
        "token" | "secret" | "apikey" | "apisecret" | "privatekey" | "secretkey" | "accesskey"
        | "clientsecret" => Some("a separate secret item (`stash add <name>`)"),
        "otp" | "totp" | "2fa" | "code" | "onetimepassword" => Some("--otp"),
        "recoverycodes" | "recoverycode" | "backupcodes" | "backupcode" => {
            Some("the Mac app (Recovery codes, when editing a login)")
        }
        "notes" | "note" => Some("--notes"),
        _ => None,
    };
    let sensitive = item.labeled(label).is_some_and(|f| f.kind.is_sensitive());
    if let Some(hint) = hint.or(sensitive.then_some("--password or --otp")) {
        bail!(
            "`{label}` looks like a secret, and --set would put it in your shell history; \
             use {hint} instead, which reads from a hidden prompt or stdin"
        );
    }
    Ok(())
}

const HIDDEN: &str = "••••••••";

pub fn show(vault: &Vault, name: &str, reveal: bool) -> Result<()> {
    // Without --reveal, a card's or SSH key's shape needs no Touch ID.
    let item = if reveal {
        vault.item(name)?
    } else {
        vault.item_redacted(name)?
    };
    let mut out = io::stdout().lock();
    writeln!(out, "{name}  ({})", item.kind)?;
    let width = item
        .fields
        .iter()
        .map(|f| f.label.chars().count())
        .max()
        .unwrap_or(0)
        .max(8);
    let now = stash_core::unix_now();
    for field in &item.fields {
        // Revealed values are wiped once printed.
        let shown: Zeroizing<String> = Zeroizing::new(match (field.kind, reveal) {
            (FieldKind::Otp, true) => match Totp::parse(&field.value) {
                Ok(totp) => {
                    let code = totp.at(now);
                    format!("{}  (valid for {}s)", code.code, code.remaining)
                }
                Err(_) => "(invalid 2FA secret)".into(),
            },
            (FieldKind::Otp, false) => {
                format!("{HIDDEN}  (code with --reveal or `stash otp {name}`)")
            }
            // Card and account numbers show their last four, like a statement.
            (FieldKind::Concealed, false)
                if field::standard(item.kind, &field.label)
                    .is_some_and(|s| s.shown == Shown::LastFour) =>
            {
                format!("•••• {}", stash_core::payment::last4(&field.value))
            }
            (FieldKind::Concealed, false) => HIDDEN.into(),
            (FieldKind::Concealed, true)
                if field::standard(item.kind, &field.label)
                    .is_some_and(|s| s.label == CARD_NUMBER) =>
            {
                group_card_number(&field.value)
            }
            _ => field.value.clone(),
        });
        // Recovery codes are one per line: keep them in the value column.
        for (i, line) in shown.split('\n').enumerate() {
            let label = if i == 0 { field.label.as_str() } else { "" };
            writeln!(out, "  {label:<width$}  {line}")?;
        }
    }
    if !item.notes.is_empty() {
        if reveal {
            writeln!(out, "  notes")?;
            for line in item.notes.lines() {
                writeln!(out, "    {line}")?;
            }
        } else {
            writeln!(out, "  {:<width$}  (hidden; --reveal to show)", "notes")?;
        }
    }
    for (i, old) in item.password_history.iter().enumerate() {
        let label = if i == 0 { "history" } else { "" };
        let shown = if reveal { &old.password } else { HIDDEN };
        let when = match old.replaced {
            0 => "replaced earlier".to_owned(),
            at => format!("replaced {}", crate::audit::format_utc(at)),
        };
        writeln!(out, "  {label:<width$}  {shown}  ({when})")?;
    }
    if item.updated > 0 {
        writeln!(
            out,
            "  {:<width$}  {}",
            "updated",
            crate::audit::format_utc(item.updated)
        )?;
    }
    if !reveal && item.fields.iter().any(|f| f.kind.is_sensitive()) {
        writeln!(
            out,
            "\nUse --reveal to show hidden values, or `stash get {name}#<field>`."
        )?;
    }
    Ok(())
}

/// The 2FA behind `stash otp <name>` (see [`stash_core::Item::totp`]).
pub fn totp(vault: &Vault, name: &str) -> Result<Totp> {
    match vault.item(name)?.totp() {
        Ok(Some(totp)) => Ok(totp),
        Ok(None) => bail!(
            "{}; add it with `stash edit {name} --otp`",
            stash_core::Error::NoTwoFactor(name.to_owned())
        ),
        Err(e) => Err(e).with_context(|| format!("{name} isn't a 2FA secret")),
    }
}

pub fn list_long(vault: &Vault) -> Result<()> {
    let rows = vault.summaries()?;
    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).max(4);
    // A login's username, or a card's, account's, or key's summary.
    let detail = |username: &Option<String>, subtitle: &Option<String>| -> String {
        username
            .as_deref()
            .or(subtitle.as_deref())
            .unwrap_or("")
            .to_owned()
    };
    let user_w = rows
        .iter()
        .map(|r| detail(&r.username, &r.subtitle).chars().count())
        .max()
        .unwrap_or(7)
        .max(7);
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{:<name_w$}  {:<6}  {:<user_w$}  {:<3}  WEBSITE",
        "NAME", "KIND", "DETAILS", "2FA"
    )?;
    for r in rows {
        writeln!(
            out,
            "{:<name_w$}  {:<6}  {:<user_w$}  {:<3}  {}",
            r.name,
            r.kind.to_string(),
            detail(&r.username, &r.subtitle),
            if r.has_otp { "yes" } else { "" },
            r.url.as_deref().unwrap_or("")
        )?;
    }
    Ok(())
}
