//! `stash mcp`: an MCP server (JSON-RPC 2.0 over stdio) that lets AI agents
//! use secrets without seeing them.
//!
//! Trust model:
//! - **Touch ID is the authority, not the agent.** Every `run_with_secrets`
//!   and `request_secret` call needs a fingerprint, and the system dialog
//!   shows everything the agent chose: the program's full path and
//!   arguments, the directory, every variable, and where each secret goes.
//!   What it can't show in full is refused. The agent can't answer or fake it.
//! - **No shell sessions.** The server never reads or creates agent sessions.
//!   It holds the vault key in its own memory, forgets it after the idle
//!   timeout, and never hands it to anything.
//! - **`--allow` limits the blast radius.** Secrets outside the allowed
//!   patterns are refused before any prompt.
//! - **Everything is audited.** Each call is written to the audit log, with
//!   names only, never values.
//!
//! The protocol layer is deliberately small: `initialize`, `ping`,
//! `tools/list`, and `tools/call`, one JSON message per line.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, BufRead, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use stash_core::reference::{self, ReferenceBuf};
use stash_core::{Kind, Vault};
use zeroize::Zeroizing;

use crate::audit::{self, Outcome};
use crate::mask::Masker;
use crate::unlock::{self, Guard, Needs, Password, Policy, Prompt, TouchId};
use crate::{PASSWORD_ENV, procinfo, text};

/// Protocol revisions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TIMEOUT: Duration = Duration::from_secs(900);
/// Output kept per stream; beyond this only the tail is returned.
const MAX_OUTPUT: usize = 64 * 1024;
/// The longest prompt (in characters, including who asks and how) a
/// request may need. A longer one is refused, never shortened. Checked on a
/// real Mac: about 580 fit in the Touch ID dialog.
const MAX_SHOWN: usize = 500;
/// The most of a command the audit log keeps. Anything approved is shorter.
const MAX_LOGGED: usize = 4000;

pub struct Options {
    /// Glob patterns (`*` matches anything) of secrets agents may use.
    /// Empty means all.
    pub allow: Vec<String>,
    /// Offer `request_secret`, which returns raw values.
    pub allow_reveal: bool,
    /// Let agents use payment cards and bank accounts (off by default).
    pub allow_payments: bool,
    /// Skip the per-call Touch ID approval (for headless use only).
    pub no_approval: bool,
    pub idle_timeout: Duration,
}

pub fn serve(vault_path: PathBuf, opts: Options) -> Result<()> {
    let password = Password::from_env(opts.no_approval);
    let mut server = Server::new(vault_path, opts, password, TouchId);
    let stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    for line in stdin.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = server.handle_line(&line) {
            serde_json::to_writer(&mut stdout, &response)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

struct Server<P: Prompt> {
    guard: Guard<P>,
    opts: Options,
    client: String,
    /// The process chain that started this server (e.g. "claude ← zsh"),
    /// from the kernel. The client's name is whatever it says it is; this
    /// isn't.
    launcher: String,
}

/// A tool failure the agent should see (as `isError: true`), plus what to
/// record in the audit log.
struct Refusal {
    outcome: Outcome,
    message: String,
}

impl audit::Refusal for Refusal {
    fn outcome(&self) -> Outcome {
        self.outcome
    }
    fn reason(&self) -> String {
        self.message.clone()
    }
}

impl Refusal {
    fn new(outcome: Outcome, message: impl Into<String>) -> Self {
        Self {
            outcome,
            message: message.into(),
        }
    }
}

impl From<anyhow::Error> for Refusal {
    fn from(e: anyhow::Error) -> Self {
        Refusal::new(Outcome::Error, format!("{e:#}"))
    }
}

impl From<stash_core::Error> for Refusal {
    fn from(e: stash_core::Error) -> Self {
        Refusal::new(Outcome::Error, e.to_string())
    }
}

impl<P: Prompt> Server<P> {
    /// The server unlocks with Touch ID, or `STASH_PASSWORD` for headless
    /// use (which approves too with `--no-approval`). An agent can make it
    /// prompt, so a declined prompt pauses prompts.
    fn new(vault_path: PathBuf, opts: Options, password: Password, prompt: P) -> Self {
        let policy = Policy {
            idle: opts.idle_timeout,
            pause_after_decline: true,
            password,
        };
        Self {
            guard: Guard::new(vault_path, policy, prompt),
            opts,
            client: "unknown-client".into(),
            launcher: crate::procinfo::requester_chain(2),
        }
    }

    fn handle_line(&mut self, line: &str) -> Option<Value> {
        let message: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(error_response(
                    Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ));
            }
        };
        let id = message.get("id").cloned();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response to something we never sent, or malformed: ignore
            // responses, reject the rest.
            return id
                .filter(|_| message.get("result").is_none() && message.get("error").is_none())
                .map(|id| error_response(id, -32600, "invalid request"));
        };
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        // Notifications (no id) never get a response.
        let id = id?;
        let result = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tool_definitions() })),
            // No sensitive key outlives the request: the vault's `Open`
            // drops it whatever happened.
            "tools/call" => Ok(self.call_tool(&params)),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, msg)) => error_response(id, code, &msg),
        })
    }

    fn initialize(&mut self, params: &Value) -> Value {
        if let Some(name) = params.pointer("/clientInfo/name").and_then(Value::as_str) {
            self.client = sanitize(name, 40);
        }
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let version = requested
            .filter(|v| PROTOCOL_VERSIONS.contains(v))
            .unwrap_or(PROTOCOL_VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "stash", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "stash keeps the user's API keys and tokens. To use one, call \
                run_with_secrets with env values like \"stash://github/token\": the command \
                gets the real value, and its output comes back with secrets masked. You never \
                see secret values. Each call asks the user to approve it with Touch ID, so \
                batch work into one call where you can and explain why you need it.",
        })
    }

    fn tool_definitions(&self) -> Vec<Value> {
        let mut tools = vec![
            json!({
                "name": "list_secrets",
                "title": "List secret names",
                "description": "List the names of secrets you may use (never their values). \
                    Reference one as stash://<name> in run_with_secrets.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            }),
            json!({
                "name": "run_with_secrets",
                "title": "Run a command with secrets",
                "description": "Run a command with secrets in its environment. Set env values to \
                    \"stash://<name>\" to inject an item's main value (a login's password), or \
                    \"stash://<name>#<field>\" for one field, e.g. #username or #otp for the current \
                    2FA code; other values are passed as-is, and shown to the user. The user \
                    approves each call with Touch ID, on a prompt that shows the whole request, so \
                    keep it short: with secrets, long requests are refused, and so are variables \
                    that change which code runs or where it connects (PATH, NODE_OPTIONS, \
                    HTTPS_PROXY, HOME and the like). Returns the exit code and stdout/stderr, with \
                    any injected secret value replaced by <concealed by stash>. No shell is used: \
                    pass [\"sh\", \"-c\", \"...\"] if you need one.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "array", "items": { "type": "string" }, "minItems": 1,
                            "description": "Program and arguments, e.g. [\"npm\", \"test\"]",
                        },
                        "env": {
                            "type": "object", "additionalProperties": { "type": "string" },
                            "description": "Environment variables, e.g. {\"GITHUB_TOKEN\": \"stash://github/token\"}",
                        },
                        "cwd": { "type": "string", "description": "Working directory (default: the server's)" },
                        "timeout_seconds": {
                            "type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT.as_secs(),
                            "description": "Kill the command after this long (default 120)",
                        },
                    },
                    "required": ["command"],
                    "additionalProperties": false,
                },
                "annotations": { "destructiveHint": true, "openWorldHint": true },
            }),
        ];
        if self.opts.allow_reveal {
            tools.push(json!({
                "name": "request_secret",
                "title": "Reveal a secret's value",
                "description": "Return a secret's raw value. Prefer run_with_secrets, which never \
                    exposes values. The user must approve each reveal with Touch ID.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string", "description": "Secret name, e.g. github/token" } },
                    "required": ["name"],
                    "additionalProperties": false,
                },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            }));
        }
        tools
    }

    fn call_tool(&mut self, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments").cloned().unwrap_or(json!({}));
        let mut request = audit::Request::new(self.client.clone(), sanitize(name, 40));
        let outcome = match name {
            "list_secrets" => self.list_secrets(),
            "run_with_secrets" => self.run_with_secrets(&args, &mut request),
            "request_secret" if self.opts.allow_reveal => self.request_secret(&args, &mut request),
            "request_secret" => Err(Refusal::new(
                Outcome::Blocked,
                "request_secret is turned off. Use run_with_secrets, or ask the user to start \
                 the server with `stash mcp --allow-reveal`.",
            )),
            _ => Err(Refusal::new(
                Outcome::Error,
                format!("unknown tool: {name}"),
            )),
        };
        request.finish(self.guard.audit_log(), &outcome);
        match outcome {
            Ok(result) => result,
            Err(refusal) => {
                json!({ "content": [{ "type": "text", "text": refusal.message }], "isError": true })
            }
        }
    }

    fn allowed(&self, name: &str) -> bool {
        self.opts.allow.is_empty() || self.opts.allow.iter().any(|p| glob(p, name))
    }

    fn check_allowed(&self, names: &[&str]) -> Result<(), Refusal> {
        let blocked: Vec<&str> = names.iter().copied().filter(|n| !self.allowed(n)).collect();
        if blocked.is_empty() {
            return Ok(());
        }
        Err(Refusal::new(
            Outcome::Blocked,
            format!(
                "not allowed for AI agents: {} (allowed: {})",
                blocked.join(", "),
                self.opts.allow.join(", ")
            ),
        ))
    }

    /// Finishes the Touch ID dialog's sentence "stash-touchid is trying to …".
    fn reason(&self, purpose: &str) -> String {
        let mut risky = Vec::new();
        if self.opts.allow_reveal {
            risky.push("--allow-reveal on");
        }
        if self.opts.allow_payments {
            risky.push("--allow-payments on");
        }
        let mut via = format!("requested via {}", self.launcher);
        for flag in risky {
            via.push_str("; ");
            via.push_str(flag);
        }
        format!("let {} {purpose} ({via})", self.client)
    }

    fn list_secrets(&mut self) -> Result<Value, Refusal> {
        let allow_payments = self.opts.allow_payments;
        let reason = self.reason("list your secret names");
        let summaries = self
            .guard
            .open(&reason, Needs::default())
            .map_err(refusal)?
            .summaries()?;
        let names: Vec<String> = summaries
            .into_iter()
            .filter(|s| s.kind != Kind::Ssh && (allow_payments || !s.kind.is_payment()))
            .map(|s| s.name)
            .filter(|n| self.allowed(n))
            .collect();
        let text = if names.is_empty() {
            "No secrets available.".to_owned()
        } else {
            names.join("\n")
        };
        Ok(json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": { "names": names },
        }))
    }

    fn run_with_secrets(
        &mut self,
        args: &Value,
        entry: &mut audit::Request,
    ) -> Result<Value, Refusal> {
        let request =
            RunRequest::parse(args).map_err(|e| Refusal::new(Outcome::Error, format!("{e:#}")))?;
        let names: Vec<&str> = request
            .references
            .iter()
            .map(|(_, r)| r.name.as_str())
            .collect();
        let described: Vec<String> = request
            .references
            .iter()
            .map(|(_, r)| r.describe())
            .collect();
        entry.secrets = described;
        entry.command = Some(sanitize(&request.display, MAX_LOGGED));
        entry.cwd = Some(crate::text::exact(&request.cwd.to_string_lossy()));
        entry.env = request.variables();
        self.check_allowed(&names)?;

        let mut resolved: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        if !names.is_empty() {
            request.check_variables()?;
            // Measure the whole prompt: the client's name and the launcher
            // chain come on top of the request itself.
            let reason = self.reason(&request.describe());
            let length = reason.chars().count();
            if length > MAX_SHOWN && !self.opts.no_approval {
                return Err(Refusal::new(
                    Outcome::Blocked,
                    format!(
                        "this request is too long to show the user in full ({length} characters, \
                         at most {MAX_SHOWN}). Shorten it, or put the script in a file and run that."
                    ),
                ));
            }
            // Fail on missing items before bothering the user, but produce
            // values only after approval, so a 2FA code is fresh when the
            // command starts.
            let allow_payments = self.opts.allow_payments;
            // A locked vault unlocks on a prompt naming this request, which
            // approves it.
            let mut vault = self
                .guard
                .open(&reason, Needs::default())
                .map_err(refusal)?;
            for (_, r) in &request.references {
                check_exists(&vault, &r.as_ref(), allow_payments)?;
            }
            let sensitive =
                crate::approval::needs_sensitive(&vault, names.iter().copied()).unwrap_or(false);
            vault
                .require(Needs {
                    approval: true,
                    sensitive,
                })
                .map_err(refusal)?;
            let now = stash_core::unix_now();
            for (key, r) in &request.references {
                let value = vault.resolve(&r.as_ref(), now)?;
                if value.contains(&0) {
                    return Err(Refusal::new(
                        Outcome::Error,
                        format!("{} contains a NUL byte", r.describe()),
                    ));
                }
                resolved.push((key.clone(), value));
            }
        }

        let output = execute(&request, &resolved).map_err(Refusal::from)?;
        entry.exit_code = output.exit_code;
        if output.timed_out {
            entry.detail = Some("timed out".into());
        }
        let mut status = match (output.exit_code, output.timed_out) {
            (_, true) => format!(
                "timed out after {}s and was killed",
                request.timeout.as_secs()
            ),
            (Some(code), _) => format!("exit code {code}"),
            (None, _) => "killed by a signal".into(),
        };
        if output.stopped > 0 {
            status.push_str(&format!(
                "; stopped {} background process(es) it left running with the secrets",
                output.stopped
            ));
            entry.detail = Some(match entry.detail.take() {
                Some(d) => format!("{d}; stopped {} left running", output.stopped),
                None => format!("stopped {} left running", output.stopped),
            });
        }
        let text = format!(
            "{status}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.stdout, output.stderr
        );
        Ok(json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": {
                "exit_code": output.exit_code,
                "timed_out": output.timed_out,
                "stopped_background": output.stopped,
                "stdout": output.stdout,
                "stderr": output.stderr,
                "truncated": output.truncated,
            },
        }))
    }

    fn request_secret(
        &mut self,
        args: &Value,
        entry: &mut audit::Request,
    ) -> Result<Value, Refusal> {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Refusal::new(Outcome::Error, "missing `name`"))?;
        let r = reference::parse_arg(name)
            .map_err(|e| Refusal::new(Outcome::Error, e.to_string()))?
            .to_owned();
        let shown = r.describe();
        entry.secrets = vec![shown.clone()];
        self.check_allowed(&[&r.name])?;

        let purpose = format!("see the value of {shown}");
        let allow_payments = self.opts.allow_payments;
        let reason = self.reason(&purpose);
        let mut vault = self
            .guard
            .open(&reason, Needs::default())
            .map_err(refusal)?;
        check_exists(&vault, &r.as_ref(), allow_payments)?;
        let sensitive =
            crate::approval::needs_sensitive(&vault, [r.name.as_str()]).unwrap_or(false);
        vault
            .require(Needs {
                approval: true,
                sensitive,
            })
            .map_err(refusal)?;
        let value = vault.resolve(&r.as_ref(), stash_core::unix_now())?;
        drop(vault);
        let text = String::from_utf8(value.to_vec())
            .map_err(|_| Refusal::new(Outcome::Error, format!("{shown} isn't text")))?;
        Ok(json!({ "content": [{ "type": "text", "text": text }] }))
    }
}

/// Does this reference point at something, without producing its value?
/// Does this reference point at something an agent may use, without
/// producing its value? Cards and bank accounts are refused unless the
/// server was started with --allow-payments.
fn check_exists(
    vault: &Vault,
    r: &reference::Reference,
    allow_payments: bool,
) -> Result<(), Refusal> {
    let kind = vault.kind(r.name)?;
    if kind == Kind::Ssh {
        return Err(Refusal::new(
            Outcome::Blocked,
            format!(
                "{} is an SSH key. Its private key never goes to AI agents; commands that need it \
                 (ssh, git push, signed commits) get it through the stash SSH agent, which asks the user.",
                r.name
            ),
        ));
    }
    if !allow_payments && kind.is_payment() {
        return Err(Refusal::new(
            Outcome::Blocked,
            format!(
                "{} is a payment card or bank account, which AI agents can't use. \
                 Ask the user to start the server with `stash mcp --allow-payments` if this is intended.",
                r.name
            ),
        ));
    }
    if let Some(field) = r.field
        && vault.item_redacted(r.name)?.field(field).is_none()
    {
        return Err(stash_core::Error::NoSuchField(r.name.to_owned(), field.to_owned()).into());
    }
    Ok(())
}

/// What the agent is told, and what the audit log records, when the vault
/// wasn't made ready for its request.
fn refusal(why: unlock::Refusal) -> Refusal {
    let message = match &why {
        unlock::Refusal::Declined => {
            "The user declined this request in the Touch ID prompt.".to_owned()
        }
        unlock::Refusal::Paused => {
            "The user declined a request moments ago, so stash won't ask again for a few seconds. \
             Don't retry on your own: ask the user whether they want this."
                .to_owned()
        }
        unlock::Refusal::NotSetUp => {
            "stash mcp needs Touch ID unlock. Ask the user to run `stash touchid enable`."
                .to_owned()
        }
        unlock::Refusal::Unavailable(why) => {
            format!("Touch ID is unavailable ({why}), so the request can't be approved.")
        }
        unlock::Refusal::OutOfDate => {
            "Touch ID needs updating for this vault. Ask the user to run `stash touchid enable`."
                .to_owned()
        }
        unlock::Refusal::WrongPassword => stash_core::Error::WrongPassword.to_string(),
        unlock::Refusal::Failed(why) => why.clone(),
    };
    Refusal::new(why.outcome(), message)
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Keep agent-supplied text readable and short in prompts and logs.
fn sanitize(s: &str, max: usize) -> String {
    crate::text::clean(s, max)
}

/// `*` matches any run of characters, including `/`.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, rest)) => {
            let Some(tail) = name.strip_prefix(prefix) else {
                return false;
            };
            (0..=tail.len())
                .filter(|&i| tail.is_char_boundary(i))
                .any(|i| glob(rest, &tail[i..]))
        }
    }
}

/// Variables an agent can't set for a command that gets secrets: they
/// change which code runs, or where it connects, behind a command that
/// looks harmless. The prompt shows every other one, since no list could
/// name them all. Compared without case (`https_proxy` works too).
fn is_risky_variable(name: &str) -> bool {
    const NAMES: &[&str] = &[
        // Which programs and settings files are found.
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
        "CURL_HOME",
        // Shells.
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "PROMPT_COMMAND",
        "IFS",
        "CDPATH",
        // Interpreters.
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "PERL5LIB",
        "PERLLIB",
        "PERL5OPT",
        "PERL5DB",
        "RUBYOPT",
        "RUBYLIB",
        "GEM_HOME",
        "GEM_PATH",
        "BUNDLE_GEMFILE",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "LUA_INIT",
        "LUA_PATH",
        "LUA_CPATH",
        // Git, and programs that others start.
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_EXEC_PATH",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_TEMPLATE_DIR",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_SSL_NO_VERIFY",
        "GIT_SSL_CAINFO",
        "GIT_SSL_CAPATH",
        "PAGER",
        "EDITOR",
        "VISUAL",
        "BROWSER",
        // Where connections go, and who they trust.
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "FTP_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
    ];
    const PREFIXES: &[&str] = &[
        "LD_",
        "DYLD_",
        "BASH_FUNC_",
        "PYTHON",
        "GIT_CONFIG",
        "NPM_CONFIG_",
        "STASH_",
    ];
    /// Python settings that only change its output.
    const HARMLESS: &[&str] = &[
        "PYTHONUNBUFFERED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
    ];
    let name = name.to_ascii_uppercase();
    !HARMLESS.contains(&&*name)
        && (NAMES.contains(&&*name) || PREFIXES.iter().any(|p| name.starts_with(p)))
}

/// The program `name` means, as an absolute path: by its own path (from
/// `cwd`), or found on *this server's* `PATH`, never one the agent chose.
fn find_program(name: &str, cwd: &Path) -> Result<PathBuf> {
    if name.contains('/') {
        // Through `components`, so `./x` shows as `/dir/x`.
        return Ok(cwd.join(name).components().collect());
    }
    let runnable = |p: &PathBuf| {
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    std::env::split_paths(&path)
        // A relative entry would mean something in the agent's directory.
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(runnable)
        .ok_or_else(|| anyhow!("command not found: {name}"))
}

/// A command an agent asked for. The prompt, the audit log, and what runs
/// all come from this.
struct RunRequest {
    /// What runs: an absolute path (see [`find_program`]).
    program: PathBuf,
    args: Vec<String>,
    plain: BTreeMap<String, String>,
    references: Vec<(String, ReferenceBuf)>,
    /// Absolute, with symlinks resolved.
    cwd: PathBuf,
    timeout: Duration,
    /// The whole command, for prompts and the audit log.
    display: String,
}

impl RunRequest {
    fn parse(args: &Value) -> Result<Self> {
        let argv: Vec<String> = args
            .get("command")
            .and_then(Value::as_array)
            .context("`command` must be an array of strings")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .context("`command` must be an array of strings")?;
        if argv.is_empty() || argv[0].is_empty() {
            bail!("`command` must not be empty");
        }
        let mut plain = BTreeMap::new();
        let mut references = Vec::new();
        if let Some(env) = args.get("env") {
            let env = env.as_object().context("`env` must be an object")?;
            for (key, value) in env {
                let value = value
                    .as_str()
                    .with_context(|| format!("env `{key}` must be a string"))?;
                if key.is_empty() || key.contains('=') || key.contains('\0') {
                    bail!("invalid environment variable name `{key}`");
                }
                match reference::parse(value).with_context(|| format!("env `{key}`"))? {
                    Some(r) => references.push((key.clone(), r.to_owned())),
                    None => {
                        plain.insert(key.clone(), value.to_owned());
                    }
                }
            }
        }
        let timeout = match args.get("timeout_seconds") {
            None => DEFAULT_TIMEOUT,
            Some(v) => {
                let secs = v
                    .as_u64()
                    .filter(|&s| s > 0)
                    .context("`timeout_seconds` must be a positive integer")?;
                Duration::from_secs(secs).min(MAX_TIMEOUT)
            }
        };
        let cwd = match args.get("cwd") {
            None => PathBuf::from("."),
            Some(v) => PathBuf::from(v.as_str().context("`cwd` must be a string")?),
        };
        let cwd = cwd
            .canonicalize()
            .ok()
            .filter(|dir| dir.is_dir())
            .with_context(|| format!("no such directory: {}", cwd.display()))?;
        let program = find_program(&argv[0], &cwd)?;
        let args = argv[1..].to_vec();
        let display = std::iter::once(quoted_path(&program)?)
            .chain(args.iter().map(|a| text::quoted(a)))
            .collect::<Vec<_>>()
            .join(" ");
        quoted_path(&cwd)?;
        Ok(Self {
            program,
            args,
            plain,
            references,
            cwd,
            timeout,
            display,
        })
    }

    /// Everything the agent chose, for the prompt: "run `/usr/bin/gh api
    /// user` with github/token as GH_TOKEN, setting DEBUG=1, in /work, for
    /// up to 120s". Nothing is left out or shortened.
    fn describe(&self) -> String {
        let list = |items: Vec<String>| items.join(", ");
        let mut out = format!("run `{}`", self.display);
        if !self.references.is_empty() {
            let secrets = self
                .references
                .iter()
                .map(|(key, r)| format!("{} as {}", r.describe(), text::quoted(key)));
            out.push_str(&format!(" with {}", list(secrets.collect())));
        }
        if !self.plain.is_empty() {
            let plain = self
                .plain
                .iter()
                .map(|(key, value)| format!("{}={}", text::quoted(key), text::quoted(value)));
            out.push_str(&format!(", setting {}", list(plain.collect())));
        }
        out.push_str(&format!(
            ", in {}, for up to {}s",
            text::quoted(&self.cwd.to_string_lossy()),
            self.timeout.as_secs()
        ));
        out
    }

    /// For the audit log: see [`audit::Event::env`].
    fn variables(&self) -> Vec<String> {
        let plain = self.plain.keys().map(|key| text::quoted(key));
        let secrets = self
            .references
            .iter()
            .map(|(key, r)| format!("{}=stash://{}", text::quoted(key), r.describe()));
        plain.chain(secrets).collect()
    }

    fn check_variables(&self) -> Result<(), Refusal> {
        let risky: Vec<String> = self
            .plain
            .keys()
            .chain(self.references.iter().map(|(key, _)| key))
            .filter(|key| is_risky_variable(key))
            .map(|key| text::quoted(key))
            .collect();
        if risky.is_empty() {
            return Ok(());
        }
        Err(Refusal::new(
            Outcome::Blocked,
            format!(
                "can't set {} for a command that gets secrets: it could change which code runs \
                 or where it connects. Leave it out and try again.",
                risky.join(", ")
            ),
        ))
    }
}

/// A path as prompts show it. One that isn't text can't be shown exactly.
fn quoted_path(path: &Path) -> Result<String> {
    let path = path
        .to_str()
        .with_context(|| format!("{} isn't a text path", path.display()))?;
    Ok(text::quoted(path))
}

struct Output {
    exit_code: Option<i32>,
    timed_out: bool,
    /// Processes the command left running (in the background, or detached
    /// with `setsid`/`nohup`), which were then stopped.
    stopped: usize,
    stdout: String,
    stderr: String,
    truncated: bool,
}

/// Keeps the last `MAX_OUTPUT` bytes written to it.
#[derive(Default)]
struct Tail {
    buf: Vec<u8>,
    truncated: bool,
}

impl Write for Tail {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() > MAX_OUTPUT {
            let excess = self.buf.len() - MAX_OUTPUT;
            self.buf.drain(..excess);
            self.truncated = true;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes into a shared `Tail`, so the pump thread can be abandoned.
struct SharedTail(Arc<Mutex<Tail>>);

impl Write for SharedTail {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("tail lock").write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Marks every process a command starts (it's inherited), so the ones it
/// leaves behind can be found and stopped.
const RUN_MARKER: &str = "STASH_MCP_RUN";

fn execute(request: &RunRequest, resolved: &[(String, Zeroizing<Vec<u8>>)]) -> Result<Output> {
    let marker: String = stash_core::crypto::random_bytes::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut cmd = Command::new(&request.program);
    cmd.args(&request.args)
        .current_dir(&request.cwd)
        .env_remove(PASSWORD_ENV)
        .envs(&request.plain)
        .env(RUN_MARKER, &marker)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own process group, so a timeout can stop everything it started.
        .process_group(0);
    for (key, value) in resolved {
        cmd.env(key, OsStr::from_bytes(value));
    }
    let mut child = cmd.spawn().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => anyhow!("command not found: {}", request.program.display()),
        _ => anyhow!(e).context(format!("could not run {}", request.program.display())),
    })?;

    let masker = Arc::new(Masker::new(resolved.iter().map(|(_, v)| v.as_slice())));
    let (done, finished) = mpsc::channel();
    let pump = |reader: Box<dyn io::Read + Send>| {
        let tail = Arc::new(Mutex::new(Tail::default()));
        let (masker, done, sink) = (Arc::clone(&masker), done.clone(), Arc::clone(&tail));
        std::thread::spawn(move || {
            let _ = masker.pump(reader, SharedTail(sink));
            let _ = done.send(());
        });
        tail
    };
    let stdout = pump(Box::new(child.stdout.take().expect("piped")));
    let stderr = pump(Box::new(child.stderr.take().expect("piped")));

    // Anything it leaves behind starts after it did.
    let started = procinfo::info(child.id() as i32).map_or(0, |p| p.start);
    let deadline = Instant::now() + request.timeout;
    let mut timed_out = false;
    // Only notice that it exited here. It's reaped after everything it left
    // behind is stopped: until then its pid (and so its process group id)
    // can't be reused, so the group kill can't hit an unrelated process.
    loop {
        if exited(child.id())? {
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_group(child.id(), libc::SIGTERM);
            let grace = Instant::now() + Duration::from_secs(3);
            while Instant::now() < grace && !exited(child.id())? {
                std::thread::sleep(Duration::from_millis(50));
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Whatever it left running still holds the secrets: stop it, then
    // anything left in its process group (even if it cleared the marker).
    let stopped = stop_leftovers(&marker, started, child.id() as i32);
    kill_group(child.id(), libc::SIGKILL);
    let status = child.wait()?;
    for _ in 0..2 {
        if finished.recv_timeout(Duration::from_millis(500)).is_err() {
            break;
        }
    }

    let take = |tail: &Arc<Mutex<Tail>>| {
        let tail = tail.lock().expect("tail lock");
        (
            String::from_utf8_lossy(&tail.buf).into_owned(),
            tail.truncated,
        )
    };
    let (stdout, out_cut) = take(&stdout);
    let (stderr, err_cut) = take(&stderr);
    Ok(Output {
        exit_code: status.code(),
        timed_out,
        stopped,
        stdout,
        stderr,
        truncated: out_cut || err_cut,
    })
}

/// Whether `pid` (our child) has exited, without reaping it.
fn exited(pid: u32) -> io::Result<bool> {
    // SAFETY: `info` is plain data that waitid fills in; WNOWAIT leaves the
    // child to be reaped later by `Child::wait`.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // With WNOHANG, si_pid stays 0 while it's still running.
    Ok(unsafe { info.si_pid() } != 0)
}

/// Stop every process still carrying this run's marker (other than the
/// command itself, `command`): politely, then not. How many there were.
/// Only processes started since the command (`since`) are checked.
fn stop_leftovers(marker: &str, since: u64, command: i32) -> usize {
    let mut left = procinfo::with_env(RUN_MARKER, marker, since);
    left.retain(|id| id.pid != command);
    for &id in &left {
        procinfo::signal(id, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut alive = left.clone();
    while !alive.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        alive.retain(|&id| procinfo::signal(id, 0));
    }
    for id in alive {
        procinfo::signal(id, libc::SIGKILL);
    }
    left.len()
}

fn kill_group(pid: u32, signal: libc::c_int) {
    // SAFETY: signalling the process group we created for this child.
    unsafe { libc::kill(-(pid as i32), signal) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_match_names() {
        assert!(glob("github/*", "github/token"));
        assert!(glob("*", "anything/at/all"));
        assert!(glob("*/token", "github/token"));
        assert!(glob("exact", "exact"));
        assert!(!glob("github/*", "gitlab/token"));
        assert!(!glob("exact", "exactly"));
        assert!(glob("a*b*c", "a-x-b-y-c"));
    }

    #[test]
    fn parses_run_requests() {
        let r = RunRequest::parse(&json!({
            "command": ["sh", "run", "a b"],
            "cwd": "/",
            "env": { "TOKEN": "stash://github/token", "PORT": "3000" },
            "timeout_seconds": 5000,
        }))
        .unwrap();
        assert_eq!(r.references.len(), 1);
        assert_eq!(r.references[0].0, "TOKEN");
        assert_eq!(r.references[0].1.describe(), "github/token");
        assert_eq!(r.plain.get("PORT").unwrap(), "3000");
        assert_eq!(r.timeout, MAX_TIMEOUT);
        assert!(r.program.is_absolute() && r.program.ends_with("sh"));
        assert_eq!(r.cwd, Path::new("/"));
        assert_eq!(r.display, format!("{} run 'a b'", r.program.display()));
    }

    #[test]
    fn rejects_bad_run_requests() {
        for bad in [
            json!({}),
            json!({ "command": [] }),
            json!({ "command": "npm test" }),
            json!({ "command": ["sh"], "env": { "A": 1 } }),
            json!({ "command": ["sh"], "env": { "A=B": "v" } }),
            json!({ "command": ["sh"], "env": { "A": "stash://bad name" } }),
            json!({ "command": ["sh"], "timeout_seconds": 0 }),
            json!({ "command": ["sh"], "cwd": "/no/such/dir" }),
            json!({ "command": ["no-such-program-anywhere"] }),
        ] {
            assert!(RunRequest::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tail_keeps_the_end_of_long_output() {
        let mut tail = Tail::default();
        tail.write_all(&vec![b'a'; MAX_OUTPUT]).unwrap();
        tail.write_all(b"END").unwrap();
        assert!(tail.truncated);
        assert_eq!(tail.buf.len(), MAX_OUTPUT);
        assert!(tail.buf.ends_with(b"END"));
    }

    use crate::unlock::testing::TestPrompt;

    #[test]
    fn sanitizes_agent_text() {
        assert_eq!(sanitize("a\nb\x1b[31m", 40), "a b [31m");
        assert_eq!(sanitize("run \u{202E}hs.live", 40), "run hs.live");
        assert_eq!(sanitize("abcdef", 4), "abc…");
    }

    fn options() -> Options {
        Options {
            allow: vec!["github/*".into()],
            allow_reveal: false,
            allow_payments: false,
            no_approval: false,
            idle_timeout: Duration::from_secs(60),
        }
    }

    fn server() -> Server<TestPrompt> {
        let path = PathBuf::from("/nonexistent/vault.db");
        let mut s = Server::new(path, options(), Password::None, TestPrompt::default());
        s.client = "test".into();
        s.launcher = "test".into();
        s
    }

    #[test]
    fn speaks_the_protocol_basics() {
        let mut s = server();
        let init = s
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"claude-code"}}}"#)
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(s.client, "claude-code");
        assert!(
            s.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .is_none()
        );
        let tools = s
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .unwrap();
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["list_secrets", "run_with_secrets"]);
        let unknown = s
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#)
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
        let garbage = s.handle_line("{not json").unwrap();
        assert_eq!(garbage["error"]["code"], -32700);
        let future = s
            .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#)
            .unwrap();
        assert_eq!(future["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
    }

    #[test]
    fn blocks_secrets_outside_the_allowlist_before_unlocking() {
        let mut s = server();
        let call = s
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_with_secrets","arguments":{"command":["true"],"env":{"K":"stash://stripe/secret"}}}}"#)
            .unwrap();
        assert_eq!(call["result"]["isError"], true);
        let text = call["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("not allowed for AI agents: stripe/secret"),
            "{text}"
        );
    }

    #[test]
    fn a_declined_prompt_pauses_prompts() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let fast = stash_core::KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let mut vault = Vault::create(&path, b"password", fast).unwrap();
        vault
            .put("github/token", &stash_core::Item::secret("x"), false)
            .unwrap();
        let prompt = TestPrompt::default();
        let mut s = Server::new(path, options(), Password::None, prompt.clone());
        let list = json!({ "name": "list_secrets", "arguments": {} });

        prompt.decline(true);
        let r = s.call_tool(&list);
        assert_eq!(r["isError"], true, "{r}");
        prompt.decline(false);
        let r = s.call_tool(&list);
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("moments ago"),
            "{r}"
        );
        assert_eq!(prompt.reasons().len(), 1, "no prompt while paused");
    }
}
