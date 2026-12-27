mod agent;
mod app_server;
mod approval;
mod audit;
mod browser_cmd;
mod clipboard;
mod envfile;
mod export_cmd;
mod filelock;
mod harden;
mod import_cmd;
mod inject;
mod items;
mod key_change;
mod mask;
mod mcp;
mod native_host;
mod procinfo;
mod rotate_cmd;
mod run;
mod ssh_agent;
mod ssh_cmd;
mod text;
mod touchid;
mod trust;
mod ui;
mod unlock;

use std::cell::Cell;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use stash_core::reference;
use stash_core::rotation::Rotation;
use stash_core::{KdfParams, Kind, Replace, Vault};
use zeroize::Zeroizing;

use crate::approval::{Request, SESSIONS_WITH_AGENTS, Terminal, Tty};

/// A free, developer-first secrets manager.
#[derive(Parser)]
#[command(name = "stash", version, about)]
struct Cli {
    /// Path to the vault file [default: ~/.stash/vault.db]
    #[arg(long, global = true, env = "STASH_VAULT")]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault protected by a master password
    Init,
    /// Store a secret, login, or note (secret values are read from stdin or
    /// a prompt without echo, never from flags)
    #[command(
        after_help = "Examples:\n  stash add openai/api-key                     # a single secret\n  stash add github --login --username octocat --url https://github.com --generate\n  stash add github --login --otp               # asks for the password and 2FA secret\n  stash add notes/wifi --note\n  stash add cards/visa --card --cardholder 'Samus Aran' --expiry 08/27\n  stash add banks/chase --bank --bank-name Chase --routing 021000021 --account-type checking"
    )]
    Add {
        /// Item name, e.g. `github/token`
        name: String,
        /// Overwrite the item if it already exists
        #[arg(long, short)]
        force: bool,
        /// Create a login (username, password, website, 2FA)
        #[arg(long, conflicts_with_all = ["note", "card", "bank"])]
        login: bool,
        /// Create a secure note
        #[arg(long, conflicts_with_all = ["card", "bank"])]
        note: bool,
        /// Create a payment card (number and security code are asked for
        /// without echo)
        #[arg(long, conflicts_with = "bank")]
        card: bool,
        /// Create a bank account (account number is asked for without echo)
        #[arg(long)]
        bank: bool,
        #[command(flatten)]
        fields: items::LoginArgs,
        #[command(flatten)]
        payment: items::PaymentArgs,
    },
    /// Change an item's fields
    ///
    /// Replacing a secret's value needs a fresh Touch ID or your master
    /// password, and doesn't keep the old value: for a leaked key, use
    /// `stash rotate`. So does giving a secret a username, website, or 2FA,
    /// which makes it a login.
    #[command(
        after_help = "Examples:\n  stash edit github --generate               # new random password\n  stash edit github --otp                    # add or replace 2FA\n  stash edit github --set recovery-email=me@example.com --unset website"
    )]
    Edit {
        /// Item name
        name: String,
        #[command(flatten)]
        args: items::EditArgs,
    },
    /// Replace a leaked API key or token, keeping the old one until it's revoked
    ///
    /// You make the new key and revoke the old one at the provider. stash
    /// swaps the value, shows where the key was used, and keeps the old key
    /// until 3 days after you confirm it's revoked. Needs a fresh Touch ID or
    /// your master password, since it changes the key your commands use.
    #[command(
        after_help = "Examples:\n  stash rotate github/token              # replace it, step by step\n  stash rotate github/token --revoked    # the old key is revoked: finish\n  stash rotate github/token --undo       # the new key doesn't work: put the old one back\n  stash rotate                           # list unfinished rotations\n  make-key | stash rotate github/token   # take the new key from another program"
    )]
    Rotate {
        #[command(flatten)]
        args: rotate_cmd::RotateArgs,
    },
    /// Show an item's fields (hidden values stay hidden unless --reveal)
    Show {
        /// Item name
        name: String,
        /// Show passwords, 2FA codes, and notes
        #[arg(long)]
        reveal: bool,
    },
    /// Generate a random password
    Generate {
        #[command(flatten)]
        rules: items::GenerateArgs,
        /// Copy it to the clipboard instead of printing it
        #[arg(long, short)]
        copy: bool,
    },
    /// Print a value: an item's main value (a login's password), or one field
    Get {
        /// Item name, `name#field` (e.g. `github#username`, `github#otp`), or a
        /// `stash://` reference
        name: String,
        /// Copy to the clipboard instead of printing; cleared after 30 seconds
        /// (STASH_CLIPBOARD_TIMEOUT) if it hasn't changed
        #[arg(long, short)]
        copy: bool,
    },
    /// Print the current 2FA code for a TOTP secret
    ///
    /// The secret's value is an `otpauth://totp/...` URI (what a 2FA QR code
    /// contains) or a bare base32 secret.
    #[command(
        after_help = "Example:\n  stash add github/2fa          # paste the otpauth:// URI or base32 secret\n  stash otp github/2fa --copy"
    )]
    Otp {
        /// Secret name or reference
        name: String,
        /// Copy the code to the clipboard instead of printing it
        #[arg(long, short)]
        copy: bool,
    },
    /// List item names (never values)
    #[command(alias = "list")]
    Ls {
        /// Also show each item's kind, username, website, and 2FA
        #[arg(long, short)]
        long: bool,
    },
    /// Delete an item
    ///
    /// This can't be undone. Deleting a secret needs a fresh Touch ID or your
    /// master password, even in an unlocked session.
    #[command(alias = "remove")]
    Rm {
        /// Secret name, e.g. `github/token`
        name: String,
    },
    /// Run a command with `stash://` references in its environment replaced by secrets
    ///
    /// Any environment variable (inherited or from --env-file) whose whole
    /// value is `stash://<name>` is replaced with that secret, only for the
    /// command being run. Secret values in its output are hidden unless
    /// --no-masking is given. The command's exit code is passed through.
    #[command(
        after_help = "Example:\n  echo 'GITHUB_TOKEN=stash://github/token' > .env\n  stash run --env-file .env -- npm start"
    )]
    Run {
        /// Load variables from a .env file (repeatable; later files win)
        #[arg(long = "env-file", value_name = "FILE")]
        env_files: Vec<PathBuf>,
        /// Show secret values in the command's output instead of hiding them
        #[arg(long)]
        no_masking: bool,
        /// The command to run and its arguments
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<OsString>,
    },
    /// Fill `{{ stash://<name> }}` placeholders in a template with secrets
    #[command(after_help = "Example:\n  stash inject -i config.tpl.yml -o config.yml")]
    Inject {
        /// Template file [default: stdin]
        #[arg(long, short)]
        input: Option<PathBuf>,
        /// Output file, created readable only by you [default: stdout]
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Overwrite the output file if it exists
        #[arg(long, short)]
        force: bool,
    },
    /// Serve MCP over stdio, so AI agents can use secrets without seeing them
    ///
    /// Agents can list secret names and run commands with secrets injected.
    /// Each run (and each reveal, if allowed) needs your Touch ID approval,
    /// and the prompt names the exact command and secrets. Every request is
    /// written to the audit log (`stash audit`).
    #[command(
        after_help = "Add to Claude Code:\n  claude mcp add stash -- stash mcp --allow 'github/*'"
    )]
    Mcp {
        /// Only let agents use secrets matching this pattern (`*` matches anything;
        /// repeatable) [default: all secrets]
        #[arg(long, value_name = "PATTERN")]
        allow: Vec<String>,
        /// Offer the request_secret tool, which returns raw values to the agent
        #[arg(long)]
        allow_reveal: bool,
        /// Let agents use payment cards and bank accounts (off by default)
        #[arg(long)]
        allow_payments: bool,
        /// Don't ask for Touch ID per request (headless use with STASH_PASSWORD only)
        #[arg(long)]
        no_approval: bool,
    },
    /// Write a vault for the stash iPhone app with your cards and bank accounts
    ///
    /// The file is a separate encrypted vault under a password you choose
    /// for the phone, so a lost phone holds none of your notes or SSH keys,
    /// and no logins unless you add --logins. Needs a fresh Touch ID or your
    /// master password.
    #[command(after_help = "Example:\n  stash export --phone ~/Desktop/phone.stashvault --logins")]
    Export {
        /// Where to write the phone vault (a .stashvault file)
        #[arg(long, value_name = "FILE")]
        phone: PathBuf,
        /// Replace the file if it exists
        #[arg(long)]
        force: bool,
        /// Bring your logins too, with their 2FA secrets (never notes, recovery codes, or custom fields)
        #[arg(long)]
        logins: bool,
    },
    /// Import logins, notes, cards, and bank accounts from another password manager
    ///
    /// Reads an export file: Chrome, Brave, Edge, or Arc (CSV), Safari or
    /// Apple Passwords (CSV), Firefox (CSV), Bitwarden (JSON or CSV),
    /// 1Password (.1pux), and other CSVs with the usual columns (LastPass,
    /// Proton Pass). Nothing in your vault is overwritten. Needs a fresh
    /// Touch ID or your master password, then offers to delete the file,
    /// since it holds every password in plain text.
    #[command(
        after_help = "Examples:\n  stash import ~/Downloads/passwords.csv\n  stash import export.1pux --dry-run"
    )]
    Import {
        /// The export file
        file: PathBuf,
        /// Show what would be imported, and under which names, without importing
        #[arg(long)]
        dry_run: bool,
        /// Delete the export file afterwards without asking, unless something
        /// in it wasn't imported
        #[arg(long)]
        delete_file: bool,
    },
    /// Approve a .env file or template to give its secrets to commands
    ///
    /// The first time `stash run --env-file` or `stash inject -i` uses a
    /// file that asks for secrets (and whenever the secrets it asks for
    /// change), stash asks for Touch ID or your master password, even in an
    /// unlocked session. This approves files ahead of time, after the same
    /// check.
    Trust {
        /// The .env files or templates
        #[arg(required_unless_present = "reset", value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Withdraw the approval for these files instead
        #[arg(long, conflicts_with = "reset")]
        remove: bool,
        /// Withdraw every approval
        #[arg(long)]
        reset: bool,
    },
    /// Show the AI agents running now, and whether sessions pause for them
    ///
    /// An AI agent that can script your terminal (macOS Automation) could
    /// type `stash` commands into a shell with an unlocked session. So while
    /// an AI coding agent (claude, codex, gemini, cursor-agent, aider, ...)
    /// is running, sessions pause: every command asks for Touch ID again.
    Agents {
        /// Keep using sessions while AI agents run (asks for Touch ID or
        /// your master password)
        #[arg(long, conflicts_with = "pause_sessions")]
        allow_sessions: bool,
        /// Pause sessions while AI agents run (the default)
        #[arg(long)]
        pause_sessions: bool,
    },
    /// Show recent requests from AI agents, the browser, and SSH from the audit log
    Audit {
        /// How many entries to show
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
        /// One JSON object per line
        #[arg(long)]
        json: bool,
    },
    /// End the unlocked session, so the next command asks again
    Lock,
    /// Upgrade the vault to the current format (asks for the master
    /// password, and keeps a copy of the old file)
    Upgrade,
    /// Change the master password. Also replaces the vault's keys, so an
    /// old copy of the vault and the old password open nothing new
    Passwd,
    /// Replace the vault's keys (keeping the password), re-encrypting
    /// everything
    Rekey,
    /// SSH keys: generate or import them, serve them to ssh and git with
    /// Touch ID, and sign git commits
    #[command(
        after_help = "Get started:\n  stash ssh generate ssh/github        # prints the public key for GitHub\n  stash ssh install                    # runs the agent at login\n  stash ssh git-setup ssh/github --global   # sign commits with it"
    )]
    Ssh {
        #[command(subcommand)]
        action: SshAction,
    },
    /// Unlock with your fingerprint instead of the master password (macOS)
    #[command(name = "touchid")]
    TouchId {
        #[command(subcommand)]
        action: TouchIdAction,
    },
    /// Backend for the stash Mac app (JSON-RPC over stdio; not for direct use)
    #[command(hide = true)]
    AppServer,
    /// Browser autofill: connect the stash extension to this vault
    #[command(
        after_help = "Set up:\n  stash browser install    # then load the extension it prints (chrome://extensions → Load unpacked)"
    )]
    Browser {
        #[command(subcommand)]
        action: BrowserAction,
    },
    /// Bridge for the stash browser extension (started by the browser; not for direct use)
    #[command(hide = true)]
    NativeHost {
        /// What the browser passes: the extension's origin (Chrome) or its
        /// manifest path and ID (Firefox)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
    /// Clear the clipboard later if unchanged (started automatically)
    #[command(hide = true)]
    ClipboardClear {
        #[arg(long)]
        after: u64,
    },
    /// Run the session agent (started automatically; not for direct use)
    #[command(hide = true)]
    Agent {
        #[arg(long)]
        socket: PathBuf,
    },
}

#[derive(Subcommand)]
enum BrowserAction {
    /// Register the native host with your browsers and unpack the extension
    Install,
    /// Remove the native host registrations
    Uninstall,
    /// Show which browsers are set up
    Status,
}

#[derive(Subcommand)]
enum SshAction {
    /// Make a new Ed25519 key and print its public key
    Generate {
        /// Item name, e.g. `ssh/github`
        name: String,
        /// The comment shown with the public key [default: the item name]
        #[arg(long, short = 'C')]
        comment: Option<String>,
        #[arg(long, short)]
        force: bool,
    },
    /// Move an existing OpenSSH private key file into the vault
    Import {
        /// Item name, e.g. `ssh/github`
        name: String,
        /// The private key file, e.g. ~/.ssh/id_ed25519
        file: PathBuf,
        #[arg(long, short)]
        force: bool,
    },
    /// Print a key's public key (for authorized_keys or GitHub)
    Public { name: String },
    /// List SSH keys with their fingerprints
    Ls,
    /// Run the SSH agent in the foreground
    Agent {
        /// Where to listen [default: ~/.stash/ssh-agent.sock]
        #[arg(long, env = "STASH_SSH_AUTH_SOCK")]
        socket: Option<PathBuf>,
        /// Lock the vault after this long without signing (10m, 1h, 600)
        #[arg(long, default_value = "10m")]
        lock_after: String,
        /// Sign without asking for Touch ID (headless use with STASH_PASSWORD only)
        #[arg(long)]
        no_approval: bool,
    },
    /// Start the agent at login (macOS launchd) and show the SSH config line
    Install {
        #[arg(long, env = "STASH_SSH_AUTH_SOCK")]
        socket: Option<PathBuf>,
        #[arg(long, default_value = "10m")]
        lock_after: String,
    },
    /// Stop starting the agent at login
    Uninstall,
    /// Sign git commits and tags with this key (in this repository, or
    /// --global for all)
    GitSetup {
        name: String,
        #[arg(long)]
        global: bool,
        #[arg(long, env = "STASH_SSH_AUTH_SOCK")]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TouchIdAction {
    /// Turn on Touch ID unlock (asks for the master password once)
    Enable,
    /// Turn off Touch ID unlock
    Disable,
    /// Show whether Touch ID unlock is available and turned on
    Status,
}

/// Read from the environment instead of prompting. Meant for scripts and CI:
/// anything that can read your environment can read this password.
pub(crate) const PASSWORD_ENV: &str = "STASH_PASSWORD";

fn main() -> ExitCode {
    let cli = Cli::parse();
    harden::process();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("stash: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match &cli.command {
        Command::Agent { socket } => {
            agent::serve_from_stdin(socket)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::ClipboardClear { after } => {
            clipboard::clear_if_unchanged(Duration::from_secs(*after))?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }
    let path = match cli.vault {
        Some(path) => path,
        None => default_vault_path()?,
    };

    match cli.command {
        Command::Init => {
            let password = new_password()?;
            Vault::create(&path, password.as_bytes(), KdfParams::default())?;
            eprintln!("Created vault at {}", path.display());
            if cfg!(target_os = "macos") {
                eprintln!("Tip: run `stash touchid enable` to unlock with your fingerprint.");
            }
        }
        Command::Add {
            name,
            force,
            login,
            note,
            card,
            bank,
            fields,
            payment,
        } => {
            stash_core::validate_name(&name)?;
            let structured = login || note || card || bank;
            if login {
                fields.check_new()?;
            } else if card {
                payment.check_card()?;
            } else if bank {
                payment.check_bank()?;
            } else if !note
                && (fields.username.is_some()
                    || fields.url.is_some()
                    || fields.otp
                    || fields.generate)
            {
                bail!("--username, --url, --otp, and --generate need --login");
            }
            // Replacing a secret changes the key your commands use.
            let add = format!("add {name}");
            let wording = rotate_cmd::overwrite_wording(&add);
            let purpose = match (force, login) {
                (false, _) => add,
                (true, false) => wording.clone(),
                (true, true) => rotate_cmd::overwrite_with_login_wording(&add),
            };
            // Settled before the prompt, since what's there can change while
            // this waits for the new value.
            let replace = Cell::new(Replace::Nothing);
            let request = Request::new(purpose).sensitive(card || bank).look(|vault| {
                if force {
                    replace.set(rotate_cmd::overwrites(vault, &name)?);
                }
                items::check_can_add(vault, &name, replace.get(), structured)?;
                Ok((replace.get() == Replace::Anything).then(|| wording.clone()))
            });
            let mut vault = approval::open(&path, &request)?;
            let replace = replace.get();
            if login {
                items::add_login(&mut vault, &name, &fields, replace)?;
            } else if card {
                items::add_card(&mut vault, &name, &payment, replace)?;
            } else if bank {
                items::add_bank(&mut vault, &name, &payment, replace)?;
            } else if note {
                items::add_note(&mut vault, &name, replace)?;
            } else {
                let value = read_value(&name)?;
                vault.add(&name, &value, replace)?;
                eprintln!("Saved {name}");
            }
        }
        Command::Edit { name, args } => {
            stash_core::validate_name(&name)?;
            args.check()?;
            let purpose =
                rotate_cmd::edit_purpose(&name, args.changes_password(), args.touches_login());
            // What the prompt's wording is based on, which can change while
            // this waits for the new value.
            let seen = Cell::new(None);
            let request = Request::new(purpose).items([name.as_str()]).look(|vault| {
                seen.set(Some(vault.seen(&name)?));
                args.check_can_edit(vault, &name)?;
                let login = args.touches_login() && vault.kind(&name)? == Kind::Secret;
                let value = if args.replaces_secret(vault, &name)? {
                    Some(rotate_cmd::edit_wording(&name, vault.rotation(&name)?))
                } else {
                    None
                };
                Ok(rotate_cmd::secret_edit_wording(&name, value, login, None))
            });
            let mut vault = approval::open(&path, &request)?;
            let seen = seen.get().expect("an open request has looked");
            items::edit(&mut vault, &name, &args, seen)?;
        }
        Command::Rotate { args } => rotate_cmd::rotate(&args, &path)?,
        Command::Show { name, reveal } => {
            let r = reference::parse_arg(&name)?;
            // Without --reveal it shows no hidden values.
            let hidden = reveal.then_some(r.name);
            let request = Request::new(format!("show {}", r.name)).items(hidden);
            let vault = approval::open(&path, &request)?;
            items::show(&vault, r.name, reveal)?;
        }
        Command::Generate { rules, copy } => {
            let password = stash_core::generate::password(rules.rules())?;
            if copy {
                copy_to_clipboard(password.as_bytes(), "a new password")?;
            } else {
                print_secret(password.as_bytes())?;
            }
        }
        Command::Get { name, copy } => {
            let r = reference::parse_arg(&name)?;
            let shown = r.describe();
            let request = Request::new(format!("get {shown}")).items([r.name]);
            let vault = approval::open(&path, &request)?;
            let value = vault.resolve(&r, stash_core::unix_now())?;
            if copy {
                copy_to_clipboard(&value, &shown)?;
            } else {
                print_secret(&value)?;
            }
        }
        Command::Otp { name, copy } => {
            let name = reference::parse_arg(&name)?.name;
            let vault = approval::open(&path, &Request::new(format!("get a 2FA code for {name}")))?;
            let totp = items::totp(&vault, name)?;
            let now = totp.at(stash_core::unix_now());
            let code = Zeroizing::new(now.code);
            if copy {
                copy_to_clipboard(code.as_bytes(), &format!("the code for {name}"))?;
            } else {
                print_secret(code.as_bytes())?;
            }
            ui::success(&format!("valid for {}s", now.remaining));
        }
        Command::Ls { long } => {
            let vault = approval::open(&path, &Request::new("list secret names"))?;
            if long {
                items::list_long(&vault)?;
            } else {
                let mut out = io::stdout().lock();
                for name in vault.names()? {
                    writeln!(out, "{name}")?;
                }
            }
        }
        Command::Rm { name } => {
            let wording = rotate_cmd::delete_wording(&name);
            let request = Request::new(wording.clone()).look(|vault| {
                if !vault.is_current() {
                    return Err(vault.upgrade_error().into());
                }
                if vault.rotation(&name)? == Rotation::Unfinished {
                    return Err(stash_core::Error::UnfinishedRotation(name.clone()).into());
                }
                // Otherwise deleting it and adding another would replace a
                // key your commands use without asking.
                let secret = vault.kind(&name)? == Kind::Secret;
                Ok(secret.then(|| wording.clone()))
            });
            let mut vault = approval::open(&path, &request)?;
            vault.remove(&name)?;
            eprintln!("Removed {name}");
        }
        Command::Run {
            env_files,
            no_masking,
            command,
        } => {
            let opts = run::Options {
                env_files,
                no_masking,
                command,
            };
            return run::run(opts, &path);
        }
        Command::Inject {
            input,
            output,
            force,
        } => {
            let opts = inject::Options {
                input,
                output,
                force,
            };
            inject::inject(opts, &path)?;
        }
        Command::Mcp {
            allow,
            allow_reveal,
            allow_payments,
            no_approval,
        } => {
            for pattern in &allow {
                if pattern.is_empty() {
                    bail!("--allow patterns can't be empty");
                }
            }
            // Without a fingerprint per request, anything that can edit the
            // MCP client's config (an AI agent included) could read every
            // secret after one unlock. Only allow it where there's no Touch
            // ID to ask anyway: headless use with the password in the env.
            if no_approval && std::env::var_os(PASSWORD_ENV).is_none() {
                bail!("--no-approval is only for headless use with {PASSWORD_ENV} set");
            }
            let opts = mcp::Options {
                allow,
                allow_reveal,
                allow_payments,
                no_approval,
                idle_timeout: approval::session_timeout()?.unwrap_or(Duration::ZERO),
            };
            mcp::serve(path, opts)?;
        }
        Command::Export {
            phone,
            force,
            logins,
        } => {
            let opts = export_cmd::Options {
                file: phone,
                force,
                logins,
            };
            export_cmd::export_phone(opts, &path)?;
        }
        Command::Import {
            file,
            dry_run,
            delete_file,
        } => {
            let opts = import_cmd::Options {
                file,
                dry_run,
                delete_file,
            };
            import_cmd::import(opts, &path)?;
        }
        Command::Trust {
            files,
            remove,
            reset,
        } => {
            if reset {
                trust::forget_all(&path);
                eprintln!("Withdrew every approval; files will ask again.");
                return Ok(ExitCode::SUCCESS);
            }
            let mut requests = Vec::new();
            for file in &files {
                let contents = std::fs::read_to_string(file)
                    .with_context(|| format!("could not read {}", file.display()))?;
                let mut found = Vec::new();
                let mut problems = Vec::new();
                for (kind, what) in [
                    (trust::Kind::Env, "as a .env file"),
                    (trust::Kind::Template, "as a template"),
                ] {
                    match trust::Request::new(kind, file, &contents) {
                        Ok(Some(request)) => found.push(request),
                        Ok(None) => {}
                        Err(e) => problems.push(format!("{what}: {e:#}")),
                    }
                }
                if found.is_empty() {
                    if problems.is_empty() {
                        bail!("{} asks for no secrets", file.display());
                    }
                    bail!(
                        "{} asks for no secrets stash can read ({})",
                        file.display(),
                        problems.join("; ")
                    );
                }
                requests.extend(found);
            }
            if remove {
                let vault = approval::open(&path, &Request::new("withdraw approvals"))?;
                for request in &requests {
                    if trust::forget(&vault, request)? {
                        eprintln!("Withdrew {}", text::path(&request.path));
                    }
                }
            } else {
                // The unlock prompt names every file and its secrets, so a
                // fresh unlock that showed it in full is itself the approval.
                let described: Vec<String> = requests.iter().map(|r| r.describe()).collect();
                let purpose = format!("give secrets to commands: {}", described.join("; "));
                let request = Request::new(purpose).files(&requests, "give secrets to commands");
                approval::open(&path, &request)?;
                for request in &requests {
                    eprintln!("Allowed: {}", request.describe());
                }
            }
        }
        Command::Agents {
            allow_sessions,
            pause_sessions,
        } => {
            if allow_sessions {
                let what = "keep sessions open while AI agents run";
                let vault = approval::open(&path, &Request::new(what).fresh(what))?;
                trust::set_setting(&vault, SESSIONS_WITH_AGENTS, true)?;
                eprintln!(
                    "Sessions stay open while AI agents run. `stash agents --pause-sessions` undoes this."
                );
            } else if pause_sessions {
                let vault =
                    approval::open(&path, &Request::new("pause sessions while AI agents run"))?;
                trust::set_setting(&vault, SESSIONS_WITH_AGENTS, false)?;
                eprintln!("Sessions pause while AI agents run.");
            } else {
                let agents = procinfo::running_ai_agents();
                if agents.is_empty() {
                    println!("No AI agents running.");
                } else {
                    println!("Running: {}", procinfo::agent_names(&agents).join(", "));
                    for agent in &agents {
                        println!(
                            "  {:<14} pid {:<7} {}",
                            agent.name,
                            agent.pid,
                            agent.path.display()
                        );
                    }
                }
                // The setting needs the vault's key: read it only if this
                // shell's session has it, without prompting.
                let allowed = approval::session_vault(&path)
                    .map(|vault| trust::setting(&vault, SESSIONS_WITH_AGENTS).unwrap_or(false));
                println!(
                    "{}",
                    match allowed {
                        Some(true) =>
                            "Sessions stay open while AI agents run (`stash agents --pause-sessions` changes this).",
                        Some(false) =>
                            "Sessions pause while AI agents run, so each stash command asks for Touch ID (`stash agents --allow-sessions` changes this).",
                        None =>
                            "Unless you've run `stash agents --allow-sessions`, sessions pause while AI agents run, so each stash command asks for Touch ID.",
                    }
                );
            }
        }
        Command::Audit { limit, json } => {
            let vault = approval::open(&path, &Request::new("read the audit log"))?;
            let secret = vault.audit_secret()?;
            let log = audit::path_for(&path);
            let contents = audit::read(&log, &secret, limit)?;
            if contents.events.is_empty() {
                eprintln!("Nothing recorded yet.");
            }
            let mut out = io::stdout().lock();
            for event in &contents.events {
                if json {
                    writeln!(out, "{}", serde_json::to_string(event)?)?;
                } else {
                    writeln!(out, "{}", audit::describe(event))?;
                }
            }
            if contents.unreadable > 0 {
                eprintln!(
                    "stash: {} entries can't be read with this vault's key (written for a key \
                     since replaced, or not by stash)",
                    contents.unreadable
                );
            }
            // Entries from before the log was encrypted, or sealed before
            // it was post-quantum: seal them to the hybrid key now.
            if contents.plain + contents.classic > 0
                && let Err(e) = audit::rewrite(&log, None, &secret)
            {
                eprintln!("stash: warning: could not encrypt older audit entries ({e:#})");
            }
        }
        Command::Ssh { action } => {
            let socket = |s: Option<PathBuf>| s.map_or_else(ssh_agent::default_socket, Ok);
            match action {
                SshAction::Generate {
                    name,
                    comment,
                    force,
                } => {
                    stash_core::validate_name(&name)?;
                    let replace = Cell::new(Replace::Nothing);
                    let add = format!("add SSH key {name}");
                    let request = ssh_cmd::adding(add, &name, force, &replace);
                    let mut vault = approval::open(&path, &request)?;
                    ssh_cmd::generate(&mut vault, &name, comment.as_deref(), replace.get())?;
                }
                SshAction::Import { name, file, force } => {
                    stash_core::validate_name(&name)?;
                    let replace = Cell::new(Replace::Nothing);
                    let add = format!("import SSH key {name}");
                    let request = ssh_cmd::adding(add, &name, force, &replace);
                    let mut vault = approval::open(&path, &request)?;
                    ssh_cmd::import(&mut vault, &name, &file, replace.get())?;
                }
                SshAction::Public { name } => {
                    let vault =
                        approval::open(&path, &Request::new(format!("show {name}'s public key")))?;
                    ssh_cmd::public(&vault, &name)?;
                }
                SshAction::Ls => {
                    let vault = approval::open(&path, &Request::new("list SSH keys"))?;
                    ssh_cmd::list(&vault)?;
                }
                SshAction::Agent {
                    socket: s,
                    lock_after,
                    no_approval,
                } => {
                    let lock_after = ssh_cmd::parse_duration(&lock_after)?;
                    ssh_cmd::agent(&path, &socket(s)?, lock_after, no_approval)?;
                }
                SshAction::Install {
                    socket: s,
                    lock_after,
                } => {
                    let lock_after = ssh_cmd::parse_duration(&lock_after)?;
                    ssh_cmd::install(&path, &socket(s)?, lock_after)?;
                }
                SshAction::Uninstall => ssh_cmd::uninstall()?,
                SshAction::GitSetup {
                    name,
                    global,
                    socket: s,
                } => {
                    let vault = approval::open(
                        &path,
                        &Request::new(format!("set up git signing with {name}")),
                    )?;
                    ssh_cmd::git_setup(&vault, &name, &socket(s)?, global)?;
                }
            }
        }
        Command::NativeHost { args } => native_host::serve(&path, &args)?,
        Command::Browser { action } => match action {
            BrowserAction::Install => browser_cmd::install(&path)?,
            BrowserAction::Uninstall => browser_cmd::uninstall()?,
            BrowserAction::Status => browser_cmd::status()?,
        },
        Command::Upgrade => {
            let password = read_password(&path, "upgrade the vault")?;
            let mut vault = Vault::open(&path, password.as_bytes())?;
            key_change::opened(&path, &mut vault);
            if !vault.is_current() {
                return Err(vault.upgrade_error().into());
            }
            if vault.upgrade_backup().is_none() {
                eprintln!("Your vault is already in the current format.");
            }
        }
        Command::Passwd => {
            let password = read_password(&path, "change the master password")?;
            let mut vault = Vault::open(&path, password.as_bytes())?;
            key_change::opened(&path, &mut vault);
            let new = match std::env::var("STASH_NEW_PASSWORD") {
                Ok(p) => Zeroizing::new(p),
                Err(_) => {
                    let first =
                        Zeroizing::new(rpassword::prompt_password("New master password: ")?);
                    let second = Zeroizing::new(rpassword::prompt_password(
                        "Confirm new master password: ",
                    )?);
                    if first != second {
                        bail!("passwords do not match");
                    }
                    first
                }
            };
            stash_core::check_new_password(new.as_bytes())?;
            key_change::replace(&path, &mut vault, password.as_bytes(), Some(new.as_bytes()))?;
            eprintln!("Changed the master password and replaced the vault's keys.");
            eprintln!("Old backups of the vault still open with the password they were made with.");
        }
        Command::Rekey => {
            let password = read_password(&path, "replace the vault's keys")?;
            let mut vault = Vault::open(&path, password.as_bytes())?;
            key_change::opened(&path, &mut vault);
            key_change::replace(&path, &mut vault, password.as_bytes(), None)?;
            eprintln!("Replaced the vault's keys and re-encrypted every item.");
        }
        Command::Lock => {
            if agent::lock(&agent::default_socket()?) {
                eprintln!("Locked");
            } else {
                eprintln!("Already locked");
            }
        }
        Command::TouchId { action } => touch_id(action, &path)?,
        Command::AppServer => {
            let idle = approval::session_timeout()?.unwrap_or(approval::DEFAULT_SESSION_TIMEOUT);
            app_server::serve(path, idle)?;
        }
        Command::Agent { .. } | Command::ClipboardClear { .. } => unreachable!("handled above"),
    }
    Ok(ExitCode::SUCCESS)
}

/// Print a secret to stdout, with a newline only on a terminal so piped
/// output is the exact value.
fn print_secret(value: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(value)?;
    if out.is_terminal() {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

fn copy_to_clipboard(value: &[u8], what: &str) -> Result<()> {
    clipboard::copy(value)?;
    match clipboard::timeout()? {
        Some(after) => {
            clipboard::clear_later(value, after)?;
            ui::success(&format!("copied {what} · clears in {}s", after.as_secs()));
        }
        None => ui::success(&format!("copied {what}")),
    }
    Ok(())
}

fn touch_id(action: TouchIdAction, path: &Path) -> Result<()> {
    let helper = touchid::helper();
    match action {
        TouchIdAction::Enable => {
            let helper = helper.context(
                "the stash-touchid helper was not found; see the README for how to install it",
            )?;
            // Always require the master password to turn on a new way in.
            let vault = approval::open_with_password(path, "turn on Touch ID")?;
            touchid::enroll(&helper, path, &vault.keys())?;
            eprintln!("Touch ID unlock is on");
        }
        TouchIdAction::Disable => {
            if touchid::disable(path)? {
                agent::lock(&agent::default_socket()?);
                eprintln!("Touch ID unlock is off");
            } else {
                eprintln!("Touch ID unlock was not on");
            }
        }
        TouchIdAction::Status => {
            let available = match &helper {
                None => "no (stash-touchid helper not found)".to_owned(),
                Some(helper) => match touchid::availability(helper) {
                    Ok(()) => "yes".to_owned(),
                    Err(why) => format!("no ({why})"),
                },
            };
            println!("Touch ID available: {available}");
            let enabled = if touchid::is_enrolled(path) {
                "yes"
            } else {
                "no"
            };
            println!("Touch ID unlock on: {enabled}");
            if touchid::is_enrolled(path) {
                let protection = if touchid::is_post_quantum(path) {
                    "post-quantum (Secure Enclave P-256 + ML-KEM-768)"
                } else {
                    "P-256 only (moved to post-quantum at the next Touch ID unlock on macOS 26 or later)"
                };
                println!("Touch ID keys: {protection}");
            }
        }
    }
    Ok(())
}

fn default_vault_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("could not find your home directory; pass --vault")?;
    Ok(home.join(".stash").join("vault.db"))
}

/// The master password, from the environment or a prompt.
fn read_password(path: &Path, purpose: &str) -> Result<Zeroizing<String>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        return Ok(Zeroizing::new(password));
    }
    if !path.exists() {
        return Err(stash_core::Error::VaultMissing(path.to_owned()).into());
    }
    let mut terminal = Tty;
    terminal.tell(&approval::requested(&format!(
        "“{purpose}” needs your master password"
    )));
    terminal.password()
}

fn new_password() -> Result<Zeroizing<String>> {
    let password = match std::env::var(PASSWORD_ENV) {
        Ok(password) => Zeroizing::new(password),
        Err(_) => {
            let first = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
            let second = Zeroizing::new(rpassword::prompt_password("Confirm master password: ")?);
            if first != second {
                bail!("passwords do not match");
            }
            first
        }
    };
    stash_core::check_new_password(password.as_bytes())?;
    Ok(password)
}

/// Prompt without echo on a terminal; otherwise read all of stdin, dropping
/// one trailing newline so `echo token | stash add name` stores `token`.
fn read_value(name: &str) -> Result<Zeroizing<Vec<u8>>> {
    read_input(&format!("Value for {name}: "))
}

pub(crate) fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

/// A hidden prompt on a terminal; otherwise all of stdin, minus one trailing
/// newline.
pub(crate) fn read_input(prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
        if value.is_empty() {
            bail!("value is empty");
        }
        return Ok(Zeroizing::new(value.as_bytes().to_vec()));
    }
    let mut value = Zeroizing::new(Vec::new());
    stdin.lock().read_to_end(&mut value)?;
    if value.ends_with(b"\n") {
        value.pop();
        if value.ends_with(b"\r") {
            value.pop();
        }
    }
    if value.is_empty() {
        bail!("value is empty");
    }
    Ok(value)
}
