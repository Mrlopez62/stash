mod agent;
mod app_server;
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
mod mask;
mod mcp;
mod native_host;
mod procinfo;
mod run;
mod ssh_agent;
mod ssh_cmd;
mod text;
mod touchid;
mod trust;
mod ui;
mod unlock;

use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use stash_core::reference;
use stash_core::{KdfParams, Vault};
use zeroize::Zeroizing;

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
    #[command(
        after_help = "Examples:\n  stash edit github --generate               # new random password\n  stash edit github --otp                    # add or replace 2FA\n  stash edit github --set recovery-email=me@example.com --unset website"
    )]
    Edit {
        /// Item name
        name: String,
        #[command(flatten)]
        args: items::EditArgs,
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
    /// Delete a secret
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
        /// Delete the export file afterwards without asking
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
pub(crate) const MIN_PASSWORD_LEN: usize = 8;
/// Seconds an unlocked session lasts without use. `0` turns sessions off.
const SESSION_TIMEOUT_ENV: &str = "STASH_SESSION_TIMEOUT";
const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(10 * 60);

fn main() -> ExitCode {
    let cli = Cli::parse();
    harden::process(matches!(cli.command, Command::Agent { .. }));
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
            agent::serve(socket)?;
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
            let mut vault = unlock(&path, &format!("add {name}"))?;
            if card || bank {
                ensure_sensitive(&mut vault, &format!("add {name}"))?;
            }
            if login {
                items::add_login(&mut vault, &name, &fields, force)?;
            } else if card {
                items::add_card(&mut vault, &name, &payment, force)?;
            } else if bank {
                items::add_bank(&mut vault, &name, &payment, force)?;
            } else if note {
                items::add_note(&mut vault, &name, force)?;
            } else {
                if fields.username.is_some()
                    || fields.url.is_some()
                    || fields.otp
                    || fields.generate
                {
                    bail!("--username, --url, --otp, and --generate need --login");
                }
                if !force && vault.contains(&name)? {
                    bail!("{name} already exists (use --force to overwrite)");
                }
                let value = read_value(&name)?;
                vault.add(&name, &value, force)?;
                eprintln!("Saved {name}");
            }
        }
        Command::Edit { name, args } => {
            stash_core::validate_name(&name)?;
            let mut vault = unlock(&path, &format!("edit {name}"))?;
            if needs_sensitive(&vault, [name.as_str()])? {
                ensure_sensitive(&mut vault, &format!("edit {name}"))?;
            }
            items::edit(&mut vault, &name, &args)?;
        }
        Command::Show { name, reveal } => {
            let r = reference::parse_arg(&name)?;
            let mut vault = unlock(&path, &format!("show {}", r.name))?;
            if reveal && needs_sensitive(&vault, [r.name])? {
                ensure_sensitive(&mut vault, &format!("show {}", r.name))?;
            }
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
            let mut vault = unlock(&path, &format!("get {shown}"))?;
            if needs_sensitive(&vault, [r.name])? {
                ensure_sensitive(&mut vault, &format!("get {shown}"))?;
            }
            let value = vault.resolve(&r, unix_now())?;
            if copy {
                copy_to_clipboard(&value, &shown)?;
            } else {
                print_secret(&value)?;
            }
        }
        Command::Otp { name, copy } => {
            let name = reference::parse_arg(&name)?.name;
            let vault = unlock(&path, &format!("get a 2FA code for {name}"))?;
            let secret = items::otp_secret(&vault, name)?;
            let totp = stash_core::otp::Totp::parse(&secret)
                .with_context(|| format!("{name} isn't a 2FA secret"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let code = Zeroizing::new(totp.code_at(now));
            if copy {
                copy_to_clipboard(code.as_bytes(), &format!("the code for {name}"))?;
            } else {
                print_secret(code.as_bytes())?;
            }
            ui::success(&format!("valid for {}s", totp.remaining(now)));
        }
        Command::Ls { long } => {
            let vault = unlock(&path, "list secret names")?;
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
            let mut vault = unlock(&path, &format!("remove {name}"))?;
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
            return run::run(
                opts,
                |purpose| unlock_checked(&path, purpose),
                confirm_fresh,
            );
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
            inject::inject(
                opts,
                |purpose| unlock_checked(&path, purpose),
                confirm_fresh,
            )?;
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
                idle_timeout: session_timeout()?.unwrap_or(Duration::ZERO),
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
            export_cmd::export_phone(
                opts,
                |purpose| unlock_checked(&path, purpose),
                confirm_fresh,
            )?;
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
            import_cmd::import(
                opts,
                |purpose| unlock_checked(&path, purpose),
                confirm_fresh,
            )?;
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
                let vault = unlock(&path, "withdraw approvals")?;
                for request in &requests {
                    if trust::forget(&vault, request)? {
                        eprintln!("Withdrew {}", request.path.display());
                    }
                }
            } else {
                // The unlock prompt names every file and its secrets, so a
                // fresh unlock is itself the approval.
                let described: Vec<String> = requests.iter().map(|r| r.describe()).collect();
                let mut unlocked = unlock_checked(
                    &path,
                    &format!("allow {} to give secrets to commands", described.join("; ")),
                )?;
                trust::ensure(
                    &mut unlocked,
                    &requests,
                    "give secrets to commands",
                    confirm_fresh,
                )?;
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
                let mut unlocked = unlock_checked(&path, "keep sessions open while AI agents run")?;
                if !unlocked.fresh {
                    confirm_fresh(
                        &mut unlocked.vault,
                        "keep sessions open while AI agents run",
                    )?;
                }
                trust::set_setting(&unlocked.vault, SESSIONS_WITH_AGENTS, true)?;
                eprintln!(
                    "Sessions stay open while AI agents run. `stash agents --pause-sessions` undoes this."
                );
            } else if pause_sessions {
                let vault = unlock(&path, "pause sessions while AI agents run")?;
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
                let allowed = session_vault(&path)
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
            let vault = unlock(&path, "read the audit log")?;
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
                    let mut vault = unlock(&path, &format!("add SSH key {name}"))?;
                    ensure_sensitive(&mut vault, &format!("add SSH key {name}"))?;
                    ssh_cmd::generate(&mut vault, &name, comment.as_deref(), force)?;
                }
                SshAction::Import { name, file, force } => {
                    stash_core::validate_name(&name)?;
                    let mut vault = unlock(&path, &format!("import SSH key {name}"))?;
                    ensure_sensitive(&mut vault, &format!("import SSH key {name}"))?;
                    ssh_cmd::import(&mut vault, &name, &file, force)?;
                }
                SshAction::Public { name } => {
                    let vault = unlock(&path, &format!("show {name}'s public key"))?;
                    ssh_cmd::public(&vault, &name)?;
                }
                SshAction::Ls => {
                    let vault = unlock(&path, "list SSH keys")?;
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
                    let vault = unlock(&path, &format!("set up git signing with {name}"))?;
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
            let vault = Vault::open(&path, password.as_bytes())?;
            if vault.upgrade_backup().is_some() {
                after_password_unlock(&path, &vault);
            } else if !vault.is_current() {
                return Err(vault.upgrade_error().into());
            } else {
                eprintln!("Your vault is already in the current format.");
            }
        }
        Command::Passwd => {
            let password = read_password(&path, "change the master password")?;
            let mut vault = Vault::open(&path, password.as_bytes())?;
            after_password_unlock(&path, &vault);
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
            if new.chars().count() < MIN_PASSWORD_LEN {
                bail!("master password must be at least {MIN_PASSWORD_LEN} characters");
            }
            let old_audit = vault.audit_secret()?;
            let result = vault.rekey(password.as_bytes(), Some(new.as_bytes()));
            // The keys changed even if the final double-check didn't pass:
            // sessions and Touch ID must follow either way.
            if matches!(result, Ok(()) | Err(stash_core::Error::RekeyUnverified(..))) {
                refresh_unlock_methods(&path, &vault);
                after_new_keys(&path, &vault, &old_audit);
            }
            result?;
            eprintln!("Changed the master password and replaced the vault's keys.");
            eprintln!("Old backups of the vault still open with the password they were made with.");
        }
        Command::Rekey => {
            let password = read_password(&path, "replace the vault's keys")?;
            let mut vault = Vault::open(&path, password.as_bytes())?;
            after_password_unlock(&path, &vault);
            let old_audit = vault.audit_secret()?;
            let result = vault.rekey(password.as_bytes(), None);
            // The keys changed even if the final double-check didn't pass:
            // sessions and Touch ID must follow either way.
            if matches!(result, Ok(()) | Err(stash_core::Error::RekeyUnverified(..))) {
                refresh_unlock_methods(&path, &vault);
                after_new_keys(&path, &vault, &old_audit);
            }
            result?;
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
            let idle = session_timeout()?.unwrap_or(DEFAULT_SESSION_TIMEOUT);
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
            let vault = unlock_with_password(path, "turn on Touch ID")?;
            touchid::enroll(&helper, path, vault.key(), vault.sensitive_key())?;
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

/// Unlock in order of convenience: an existing session, then Touch ID, then
/// the master password. A fresh unlock starts a session.
///
/// Sessions belong to the process that ran `stash` (see `agent.rs`), so only
/// later commands from that same parent reuse one. `purpose` describes the
/// request in the Touch ID and password prompts, along with who is asking.
///
/// `STASH_PASSWORD` skips sessions and Touch ID entirely, so scripts never
/// start background processes or show prompts.
fn unlock(path: &Path, purpose: &str) -> Result<Vault> {
    Ok(unlock_checked(path, purpose)?.vault)
}

/// An unlocked vault, and whether unlocking it took a fresh Touch ID or the
/// master password (not a session). A fresh unlock whose prompt named what
/// it's for counts as approving that.
pub(crate) struct Unlocked {
    pub vault: Vault,
    pub fresh: bool,
}

/// [`unlock`], saying whether it was fresh.
fn unlock_checked(path: &Path, purpose: &str) -> Result<Unlocked> {
    if std::env::var_os(PASSWORD_ENV).is_some() {
        let vault = unlock_with_password(path, purpose)?;
        return Ok(Unlocked { vault, fresh: true });
    }
    if !path.exists() {
        return Err(stash_core::Error::VaultMissing(path.to_owned()).into());
    }
    let canonical = path.canonicalize()?;
    let session = session_timeout()?;
    let socket = agent::default_socket()?;

    let mut purpose = purpose.to_owned();
    if session.is_some()
        && let Some(key) = agent::get(&socket, &canonical)
        && let Ok(vault) = Vault::open_with_key(path, &key)
    {
        // An AI agent that can script your terminal could type into this
        // shell, so its session pauses while one runs (unless allowed).
        let agents = procinfo::agent_names(&procinfo::running_ai_agents());
        if agents.is_empty() || trust::setting(&vault, SESSIONS_WITH_AGENTS).unwrap_or(false) {
            return Ok(Unlocked {
                vault,
                fresh: false,
            });
        }
        purpose.push_str(&format!(
            " (sessions pause while {} runs)",
            agents.join(", ")
        ));
    }

    let vault = match unlock_with_touch_id(path, &purpose)? {
        Some(vault) => vault,
        None => unlock_with_password(path, &purpose)?,
    };
    if let Some(idle) = session
        && let Err(e) = agent::put(&socket, &canonical, vault.key(), idle)
    {
        eprintln!("stash: warning: could not start a session ({e:#}); you'll be asked again");
    }
    Ok(Unlocked { vault, fresh: true })
}

/// This shell's session, if it has one, without any prompt. Only for
/// reading settings.
fn session_vault(path: &Path) -> Option<Vault> {
    if std::env::var_os(PASSWORD_ENV).is_some() || session_timeout().ok()?.is_none() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    let key = agent::get(&agent::default_socket().ok()?, &canonical)?;
    Vault::open_with_key(path, &key).ok()
}

/// The setting (see `trust::setting`) that keeps sessions open while AI
/// agents run.
const SESSIONS_WITH_AGENTS: &str = "sessions-with-ai-agents";

/// A fresh approval: Touch ID or the master password, never a session.
/// `reason` is shown on the prompt. `STASH_PASSWORD` (scripts and CI)
/// counts as holding the password.
fn confirm_fresh(vault: &mut Vault, reason: &str) -> Result<()> {
    if std::env::var_os(PASSWORD_ENV).is_some() {
        return Ok(());
    }
    let path = vault.path().to_owned();
    let chain = procinfo::requester_chain(2);
    if touchid::is_enrolled(&path)
        && let Some(helper) = touchid::helper()
    {
        match touchid::unlock(&helper, &path, &format!("{reason}, requested by {chain}")) {
            Ok(keys) if stash_core::crypto::ct_eq(keys.main.as_ref(), vault.key()) => {
                return Ok(());
            }
            Ok(_) => eprintln!("stash: Touch ID data is out of date; run `stash touchid enable`"),
            Err(touchid::UnlockError::Cancelled) => bail!("Touch ID was cancelled"),
            Err(touchid::UnlockError::Unavailable(why)) => eprintln!("stash: {why}"),
            Err(touchid::UnlockError::Failed(why)) => eprintln!("stash: Touch ID failed: {why}"),
        }
    }
    eprintln!("stash: {reason}, requested by {chain}");
    let password = Zeroizing::new(rpassword::prompt_password("Master password: ")?);
    // Checking the password unwraps the sensitive key; keep it only if
    // this command already had it.
    let had = vault.has_sensitive();
    vault.unlock_sensitive(password.as_bytes())?;
    if !had {
        vault.lock_sensitive();
    }
    Ok(())
}

/// `Ok(None)` means "fall back to the master password".
fn unlock_with_touch_id(path: &Path, purpose: &str) -> Result<Option<Vault>> {
    if !touchid::is_enrolled(path) {
        return Ok(None);
    }
    let Some(helper) = touchid::helper() else {
        eprintln!("stash: Touch ID helper not found; using the master password");
        return Ok(None);
    };
    let reason = format!(
        "unlock your vault for “{purpose}”, requested by {}",
        procinfo::requester_chain(2)
    );
    let why = match touchid::unlock(&helper, path, &reason) {
        Ok(keys) => match Vault::open_with_key(path, &keys.main) {
            Ok(mut vault) => {
                // A fresh fingerprint: this command may read cards, bank
                // accounts, and SSH keys too. (Only the main key goes to the
                // session agent.)
                if let Some(sensitive) = &keys.sensitive
                    && vault.is_current()
                {
                    let _ = vault.unlock_sensitive_with_key(sensitive);
                }
                return Ok(Some(vault));
            }
            Err(stash_core::Error::WrongKey) => {
                "Touch ID data doesn't match this vault; run `stash touchid enable` again".into()
            }
            Err(e) => return Err(e.into()),
        },
        Err(touchid::UnlockError::Cancelled) => "Touch ID was cancelled".into(),
        Err(touchid::UnlockError::Unavailable(why)) => why,
        Err(touchid::UnlockError::Failed(why)) => format!("Touch ID failed: {why}"),
    };
    eprintln!("stash: {why}; using the master password");
    Ok(None)
}

fn unlock_with_password(path: &Path, purpose: &str) -> Result<Vault> {
    let password = match std::env::var(PASSWORD_ENV) {
        Ok(password) => Zeroizing::new(password),
        Err(_) => {
            if !path.exists() {
                return Err(stash_core::Error::VaultMissing(path.to_owned()).into());
            }
            eprintln!(
                "stash: unlocking for “{purpose}”, requested by {}",
                procinfo::requester_chain(2)
            );
            Zeroizing::new(rpassword::prompt_password("Master password: ")?)
        }
    };
    let vault = Vault::open(path, password.as_bytes())?;
    after_password_unlock(path, &vault);
    Ok(vault)
}

/// After an unlock that upgraded the vault (or replaced its keys): say so,
/// end sessions holding the old key, and re-enroll Touch ID with the new
/// keys.
pub(crate) fn after_password_unlock(path: &Path, vault: &Vault) {
    let Some(backup) = vault.upgrade_backup() else {
        return;
    };
    eprintln!(
        "stash: upgraded your vault to the current format: new keys, a separate key for cards, \
         bank accounts, and SSH keys, and tamper detection. The old file is at {} (delete it once \
         everything works).",
        backup.display()
    );
    refresh_unlock_methods(path, vault);
}

/// New keys: sessions with the old one end, and Touch ID gets the new ones.
fn refresh_unlock_methods(path: &Path, vault: &Vault) {
    if let Ok(socket) = agent::default_socket() {
        agent::lock(&socket);
    }
    if touchid::is_enrolled(path) {
        match touchid::helper() {
            Some(helper) => {
                if let Err(e) = touchid::enroll(&helper, path, vault.key(), vault.sensitive_key()) {
                    // Don't leave the old keys wrapped there.
                    let _ = touchid::disable(path);
                    eprintln!(
                        "stash: couldn't update Touch ID ({e:#}), so it's off; run `stash touchid enable`"
                    );
                }
            }
            None => {
                let _ = touchid::disable(path);
                eprintln!(
                    "stash: Touch ID is off until you run `stash touchid enable` (the helper wasn't found)"
                );
            }
        }
    }
}

/// The audit log and trusted files were tied to the old keys: reseal the
/// log's history to the new ones, and forget approvals (they're asked for
/// again).
fn after_new_keys(path: &Path, vault: &Vault, old_audit: &[u8; 32]) {
    let resealed = vault
        .audit_secret()
        .map_err(anyhow::Error::from)
        .and_then(|new| audit::rewrite(&audit::path_for(path), Some(old_audit), &new));
    if let Err(e) = resealed {
        eprintln!("stash: warning: could not move the audit log to the new keys ({e:#})");
    }
    trust::forget_all(path);
}

/// Do any of these items need the sensitive key (cards, bank accounts,
/// SSH keys)?
pub(crate) fn needs_sensitive<'a>(
    vault: &Vault,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<bool> {
    if !vault.is_current() || vault.has_sensitive() {
        return Ok(false);
    }
    let summaries = vault.summaries()?;
    Ok(names.into_iter().any(|name| {
        summaries
            .iter()
            .any(|s| s.name == name && s.kind.is_sensitive())
    }))
}

/// Unlock the sensitive key for one command: a fresh Touch ID (naming the
/// request), or the master password. Never from a session.
pub(crate) fn ensure_sensitive(vault: &mut Vault, purpose: &str) -> Result<()> {
    if vault.has_sensitive() || !vault.is_current() {
        return Ok(());
    }
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        let password = Zeroizing::new(password);
        return Ok(vault.unlock_sensitive(password.as_bytes())?);
    }
    let path = vault.path().to_owned();
    if touchid::is_enrolled(&path)
        && let Some(helper) = touchid::helper()
    {
        let reason = format!(
            "use a card, bank account, or SSH key for “{purpose}”, requested by {}",
            procinfo::requester_chain(2)
        );
        match touchid::unlock(&helper, &path, &reason) {
            Ok(keys) => match keys.sensitive {
                Some(sensitive) => {
                    if vault.unlock_sensitive_with_key(&sensitive).is_ok() {
                        return Ok(());
                    }
                    eprintln!("stash: Touch ID data is out of date; run `stash touchid enable`");
                }
                None => eprintln!(
                    "stash: Touch ID was set up before this vault format; run `stash touchid enable` to use it here"
                ),
            },
            Err(touchid::UnlockError::Cancelled) => bail!("Touch ID was cancelled"),
            Err(touchid::UnlockError::Unavailable(why)) => eprintln!("stash: {why}"),
            Err(touchid::UnlockError::Failed(why)) => eprintln!("stash: Touch ID failed: {why}"),
        }
    }
    eprintln!(
        "stash: “{purpose}” uses a card, bank account, or SSH key, requested by {}",
        procinfo::requester_chain(2)
    );
    let password = Zeroizing::new(rpassword::prompt_password("Master password: ")?);
    Ok(vault.unlock_sensitive(password.as_bytes())?)
}

/// The master password, from the environment or a prompt.
fn read_password(path: &Path, purpose: &str) -> Result<Zeroizing<String>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        return Ok(Zeroizing::new(password));
    }
    if !path.exists() {
        return Err(stash_core::Error::VaultMissing(path.to_owned()).into());
    }
    eprintln!(
        "stash: “{purpose}” needs your master password, requested by {}",
        procinfo::requester_chain(2)
    );
    Ok(Zeroizing::new(rpassword::prompt_password(
        "Master password: ",
    )?))
}

fn session_timeout() -> Result<Option<Duration>> {
    match std::env::var(SESSION_TIMEOUT_ENV) {
        Err(_) => Ok(Some(DEFAULT_SESSION_TIMEOUT)),
        Ok(value) => {
            let secs: u64 = value
                .trim()
                .parse()
                .with_context(|| format!("{SESSION_TIMEOUT_ENV} must be a number of seconds"))?;
            Ok((secs > 0).then(|| Duration::from_secs(secs)))
        }
    }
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
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!("master password must be at least {MIN_PASSWORD_LEN} characters");
    }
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

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
