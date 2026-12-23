//! Reading other password managers' exports: Chrome, Brave, Edge, and Arc
//! (CSV), Safari and Apple Passwords (CSV), Firefox (CSV), Bitwarden (JSON
//! and CSV), 1Password (`.1pux`), and other CSVs with the usual column names
//! (LastPass, Proton Pass, Dashlane).
//!
//! [`read`] turns a file into stash items with suggested names; it never
//! touches a vault. Anything it can't turn into a valid item (a card number
//! that fails its checksum, say) is listed in [`Import::skipped`] with the
//! reason, and any part of an item that can't come along (a passkey, an
//! attached file) in [`Entry::left_out`]: nothing is dropped silently,
//! except old passwords and housekeeping like dates, tags, and favorites.
//! Data the reader doesn't know counts as left out.
//!
//! Exports hold every password in plain text. Callers keep the file's bytes
//! in `Zeroizing` memory; the parsed strings here are wiped when the items
//! are dropped, but JSON parsing makes copies that can't all be.

use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};

use serde_json::Value;
use zeroize::Zeroizing;

use crate::item::{BankDetails, CardDetails, FieldKind, Item, Kind};
use crate::{Error, name, otp, rotation, site};

const OTP_LABEL: &str = "one-time password";

/// What a file held.
#[derive(Debug, Default)]
pub struct Import {
    /// Where it came from, for display: "Chrome", "1Password", ...
    pub format: String,
    pub entries: Vec<Entry>,
    pub skipped: Vec<Skipped>,
}

/// One item to import.
#[derive(Debug)]
pub struct Entry {
    /// Its name in the other app.
    pub title: String,
    /// A valid stash name for it (it may still clash with an existing item).
    pub name: String,
    pub item: Item,
    /// Anything else to know, like that it became a note.
    pub warnings: Vec<String>,
    /// Parts that couldn't come along, like a passkey, so only the file has
    /// them. Names from the file, never values.
    pub left_out: Vec<String>,
}

impl Entry {
    /// The warnings, and what was left out, for display.
    pub fn remarks(&self) -> Vec<String> {
        let mut remarks = self.warnings.clone();
        if !self.left_out.is_empty() {
            remarks.push(format!("left out {}", self.left_out.join(", ")));
        }
        remarks
    }
}

/// Something in the file that won't be imported, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub title: String,
    pub why: String,
    /// There was nothing in it, except perhaps a title or a website, so
    /// nothing is lost without the file.
    pub empty: bool,
}

/// Read an export file (its whole contents).
pub fn read(bytes: &[u8]) -> Result<Import, Error> {
    if bytes.starts_with(b"PK\x03\x04") {
        return one_password(bytes);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("the file isn't text (UTF-8), a .1pux, or a JSON export"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start().starts_with('{') {
        return bitwarden(text);
    }
    csv_export(text)
}

fn invalid(why: &str) -> Error {
    Error::Import(why.to_owned())
}

// ---- Building items ----

#[derive(Default)]
struct LoginParts {
    title: String,
    folder: Option<String>,
    url: Option<String>,
    username: Option<String>,
    password: Zeroizing<String>,
    notes: Zeroizing<String>,
    otp: Option<Zeroizing<String>>,
    /// Other fields: label, value, concealed.
    extra: Vec<(String, Zeroizing<String>, bool)>,
    note_only: bool,
    /// The file had no title: `title` is the site, for display, and the
    /// name comes from the site's domain instead.
    untitled: bool,
    /// A single secret value (an API key), not a login.
    as_secret: bool,
    /// What the reader already knows won't come along.
    left_out: Vec<String>,
}

/// A name from the file, for [`Entry::left_out`].
fn quoted(name: &str) -> String {
    match name.trim() {
        "" => "an unnamed field".into(),
        name => format!("“{name}”"),
    }
}

/// "2 more websites", if there are any.
fn more_websites(n: usize) -> Option<String> {
    match n {
        0 => None,
        1 => Some("another website".into()),
        n => Some(format!("{n} more websites")),
    }
}

/// Is there any data in it? `false` is a checkbox's default.
fn has_data(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) | Value::Number(_) => true,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => a.iter().any(has_data),
        Value::Object(o) => o.values().any(has_data),
    }
}

/// The keys of `object` with data in them that aren't in `known`.
fn unknown_keys<'a>(object: &'a Value, known: &'a [&str]) -> impl Iterator<Item = String> + 'a {
    object
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| !known.contains(&key.as_str()) && has_data(value))
        .map(|(key, _)| quoted(key))
}

fn nonempty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

impl LoginParts {
    fn into_entry(self) -> Entry {
        let is_note = self.note_only
            || (self.password.is_empty() && self.username.is_none() && self.url.is_none());
        let mut left_out = self.left_out;
        if is_note {
            // `note_only`: a note has no place for these.
            for (what, there) in [
                ("its username", self.username.is_some()),
                ("its password", !self.password.is_empty()),
                ("its website", self.url.is_some()),
            ] {
                if there {
                    left_out.push(what.into());
                }
            }
        }
        let mut item = if is_note {
            Item::note(self.notes.as_str())
        } else if self.as_secret {
            let mut item = Item::secret(self.password.as_str());
            if let Some(user) = &self.username {
                item.set("username", FieldKind::Text, user.as_str());
            }
            if let Some(url) = &self.url {
                item.set("website", FieldKind::Url, url.as_str());
            }
            item.notes = self.notes.as_str().to_owned();
            item
        } else {
            let mut item = Item::login(
                self.username.as_deref(),
                &self.password,
                self.url.as_deref(),
            );
            item.notes = self.notes.as_str().to_owned();
            item
        };
        if let Some(otp) = self.otp.filter(|o| !o.trim().is_empty()) {
            match otp::Totp::parse(&otp) {
                Ok(_) if !is_note => item.set(OTP_LABEL, FieldKind::Otp, otp.trim()),
                Ok(_) => left_out.push("its 2FA secret (notes don't hold 2FA)".into()),
                Err(e) => left_out.push(format!("its 2FA secret ({e})")),
            }
        }
        for (name, value, concealed) in self.extra {
            let label = name.trim().to_lowercase();
            if value.trim().is_empty() {
                continue;
            }
            let taken = item.labeled(&label);
            if label.is_empty() || taken.is_some() {
                // A repeated name, unless it's the same value again.
                if taken.is_none_or(|f| f.value != value.trim()) {
                    left_out.push(quoted(&name));
                }
                continue;
            }
            if !rotation::importable(item.kind, &label, value.trim()) {
                left_out.push(quoted(&name));
                continue;
            }
            let kind = if concealed {
                FieldKind::Concealed
            } else {
                FieldKind::Text
            };
            item.set(&label, kind, value.trim());
        }
        let kind = item.kind;
        let titled = if self.untitled {
            ""
        } else {
            self.title.as_str()
        };
        Entry {
            name: name::suggest(kind, self.folder.as_deref(), titled, self.url.as_deref()),
            title: self.title,
            item,
            warnings: Vec::new(),
            left_out,
        }
    }
}

/// "8" and "2027" (or "27") → "08/27".
fn expiry(month: Option<&str>, year: Option<&str>) -> Option<String> {
    let month: u32 = month?.trim().parse().ok()?;
    let year = year?.trim();
    let year = year.get(year.len().saturating_sub(2)..)?;
    Some(format!("{month:02}/{year}"))
}

// ---- CSV ----

/// RFC 4180: quoted fields, doubled quotes, and newlines inside quotes.
fn csv_rows(text: &str) -> Vec<Vec<Zeroizing<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = Zeroizing::new(String::new());
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\r' if !quoted => {}
            // Windows line endings inside a quoted note: keep just the \n.
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                }
                row.clear();
            }
            c => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Columns that hold housekeeping, not anything to miss.
const CSV_HOUSEKEEPING: &[&str] = &[
    "category",
    "createtime",
    "fav",
    "favorite",
    "formactionorigin",
    "guid",
    "httprealm",
    "id",
    "modifytime",
    "reprompt",
    "tags",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
    "uuid",
    "vault",
];

fn csv_export(text: &str) -> Result<Import, Error> {
    let mut rows = csv_rows(text).into_iter();
    let header: Vec<String> = rows
        .next()
        .ok_or_else(|| invalid("the file is empty"))?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let col = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| header.iter().position(|h| h == n))
    };
    let title = col(&["title", "name"]);
    let url = col(&[
        "url",
        "login_uri",
        "website",
        "web site",
        "login url",
        "uri",
    ]);
    let username = col(&["username", "login_username", "user name", "login"]);
    let email = col(&["email", "e-mail"]);
    let password = col(&["password", "login_password"]);
    let notes = col(&["notes", "note", "extra", "comments", "comment"]);
    let otp = col(&["otpauth", "totp", "login_totp", "otp", "one-time password"]);
    let folder = col(&["folder", "grouping", "group"]);
    let kind = col(&["type"]);
    if password.is_none() || (url.is_none() && username.is_none() && title.is_none()) {
        return Err(invalid(
            "this CSV doesn't look like a password export (no password and website or username columns)",
        ));
    }

    let read = [title, url, username, password, notes, otp, folder, kind];

    let format = if header == ["title", "url", "username", "password", "notes", "otpauth"] {
        "Safari or Apple Passwords"
    } else if header.iter().any(|h| h == "httprealm") {
        "Firefox"
    } else if header.iter().any(|h| h == "login_uri") {
        "Bitwarden (CSV)"
    } else if header.iter().any(|h| h == "grouping") {
        "LastPass"
    } else if header.starts_with(&[
        "name".into(),
        "url".into(),
        "username".into(),
        "password".into(),
    ]) {
        "Chrome, Brave, Edge, or Arc"
    } else {
        "CSV"
    };

    let mut import = Import {
        format: format.into(),
        ..Import::default()
    };
    for (i, row) in rows.enumerate() {
        let get = |c: Option<usize>| c.and_then(|c| row.get(c)).map(|v| v.as_str());
        let url_value = nonempty(get(url));
        let kind_value = get(kind).unwrap_or("").trim().to_lowercase();
        let user = nonempty(get(username)).or_else(|| nonempty(get(email)));
        // Every other column with something in it, email included if there's
        // a username too.
        let left_out: Vec<String> = row
            .iter()
            .enumerate()
            .filter(|(c, v)| {
                !v.trim().is_empty()
                    && !read.contains(&Some(*c))
                    && !header
                        .get(*c)
                        .is_some_and(|h| CSV_HOUSEKEEPING.contains(&h.as_str()))
                    && !(Some(*c) == email && user.as_deref() == Some(v.trim()))
            })
            .map(|(c, _)| quoted(header.get(c).map_or("", String::as_str)))
            .collect();
        let parts = LoginParts {
            untitled: nonempty(get(title)).is_none(),
            as_secret: false,
            title: nonempty(get(title))
                .or_else(|| url_value.as_deref().and_then(site::display_host))
                .unwrap_or_else(|| format!("row {}", i + 2)),
            folder: nonempty(get(folder)),
            // LastPass marks secure notes with this pseudo-URL.
            note_only: url_value.as_deref() == Some("http://sn")
                || matches!(kind_value.as_str(), "note" | "securenote" | "secure note"),
            url: url_value.filter(|u| u != "http://sn"),
            username: user,
            password: Zeroizing::new(get(password).unwrap_or("").to_owned()),
            notes: Zeroizing::new(get(notes).unwrap_or("").trim().to_owned()),
            otp: get(otp).map(|o| Zeroizing::new(o.to_owned())),
            extra: Vec::new(),
            left_out,
        };
        if parts.password.is_empty()
            && parts.notes.is_empty()
            && parts.username.is_none()
            && parts.otp.as_ref().is_none_or(|o| o.trim().is_empty())
        {
            let empty = parts.left_out.is_empty();
            import.skipped.push(Skipped {
                title: parts.title,
                why: if empty {
                    "it's empty".into()
                } else {
                    format!("stash can't import {}", parts.left_out.join(", "))
                },
                empty,
            });
            continue;
        }
        import.entries.push(parts.into_entry());
    }
    Ok(import)
}

// ---- Bitwarden (JSON) ----

fn str_at<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// What a Bitwarden item holds besides what's read below: housekeeping, and
/// old passwords.
const BITWARDEN_KNOWN: &[&str] = &[
    "archivedDate",
    "card",
    "collectionIds",
    "creationDate",
    "deletedDate",
    "favorite",
    "fields",
    "folderId",
    "id",
    "identity",
    "key",
    "login",
    "name",
    "notes",
    "organizationId",
    "passwordHistory",
    "reprompt",
    "revisionDate",
    "secureNote",
    "type",
];

fn bitwarden(text: &str) -> Result<Import, Error> {
    let root: Value = serde_json::from_str(text)
        .map_err(|e| invalid(&format!("this JSON can't be read: {e}")))?;
    if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(invalid(
            "this Bitwarden export is encrypted; export again as .json (not \"encrypted\")",
        ));
    }
    let items = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("this JSON isn't a Bitwarden export (no `items`)"))?;
    let folders: HashMap<&str, &str> = root
        .get("folders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| Some((str_at(f, "id")?, str_at(f, "name")?)))
        .collect();

    let mut import = Import {
        format: "Bitwarden".into(),
        ..Import::default()
    };
    for item in items {
        let title = str_at(item, "name").unwrap_or("untitled").to_owned();
        let folder = str_at(item, "folderId")
            .and_then(|id| folders.get(id))
            .map(|f| (*f).to_owned());
        let notes = Zeroizing::new(str_at(item, "notes").unwrap_or("").to_owned());
        // Custom fields: type 0 text, 1 hidden, 2 checkbox, 3 linked.
        let extra: Vec<(String, Zeroizing<String>, bool)> = item
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|f| f.get("type").and_then(Value::as_u64) != Some(3))
            .map(|f| {
                (
                    str_at(f, "name").unwrap_or("").to_owned(),
                    Zeroizing::new(f.get("value").map(json_text).unwrap_or_default()),
                    f.get("type").and_then(Value::as_u64) == Some(1),
                )
            })
            .collect();
        let mut left_out: Vec<String> = unknown_keys(item, BITWARDEN_KNOWN).collect();
        match item.get("type").and_then(Value::as_u64) {
            Some(1) => {
                let login = item.get("login").cloned().unwrap_or(Value::Null);
                let mut urls = login
                    .get("uris")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|u| nonempty(str_at(u, "uri")));
                let url = urls.next();
                left_out.extend(more_websites(
                    urls.filter(|u| Some(u) != url.as_ref()).count(),
                ));
                if login.get("fido2Credentials").is_some_and(has_data) {
                    left_out.push("a passkey".into());
                }
                left_out.extend(unknown_keys(
                    &login,
                    &[
                        "autofillOnPageLoad",
                        "fido2Credentials",
                        "password",
                        "passwordRevisionDate",
                        "totp",
                        // The first of `uris`, in old exports.
                        "uri",
                        "uris",
                        "username",
                    ],
                ));
                import.entries.push(
                    LoginParts {
                        title,
                        folder,
                        url,
                        username: nonempty(str_at(&login, "username")),
                        password: Zeroizing::new(
                            str_at(&login, "password").unwrap_or("").to_owned(),
                        ),
                        notes,
                        otp: str_at(&login, "totp").map(|o| Zeroizing::new(o.to_owned())),
                        extra,
                        note_only: false,
                        untitled: false,
                        as_secret: false,
                        left_out,
                    }
                    .into_entry(),
                );
            }
            Some(2) => import.entries.push(
                LoginParts {
                    title,
                    folder,
                    notes,
                    extra,
                    left_out,
                    note_only: true,
                    ..LoginParts::default()
                }
                .into_entry(),
            ),
            Some(3) => {
                let card = item.get("card").cloned().unwrap_or(Value::Null);
                let expiry = expiry(str_at(&card, "expMonth"), str_at(&card, "expYear"));
                if expiry.is_none() && ["expMonth", "expYear"].iter().any(|k| has_data(&card[*k])) {
                    left_out.push("its expiry date".into());
                }
                left_out.extend(
                    extra
                        .iter()
                        .filter(|(_, value, _)| !value.trim().is_empty())
                        .map(|(name, ..)| quoted(name)),
                );
                left_out.extend(unknown_keys(
                    &card,
                    &[
                        "brand",
                        "cardholderName",
                        "code",
                        "expMonth",
                        "expYear",
                        "number",
                    ],
                ));
                let empty = !has_data(&card) && notes.trim().is_empty() && left_out.is_empty();
                let built = Item::card(&CardDetails {
                    cardholder: str_at(&card, "cardholderName"),
                    number: str_at(&card, "number").unwrap_or(""),
                    expiry: expiry.as_deref(),
                    cvv: str_at(&card, "code"),
                    ..CardDetails::default()
                });
                push_built(&mut import, title, folder, notes, built, left_out, empty);
            }
            Some(4) => {
                // An identity: its details as a note.
                let identity = item.get("identity").cloned().unwrap_or(Value::Null);
                let mut text = notes.as_str().to_owned();
                if let Some(map) = identity.as_object() {
                    for (key, value) in map {
                        let value = json_text(value);
                        if !value.is_empty() {
                            text.push_str(&format!("\n{key}: {value}"));
                        }
                    }
                }
                import.entries.push(
                    LoginParts {
                        title,
                        folder,
                        notes: Zeroizing::new(text.trim().to_owned()),
                        extra,
                        left_out,
                        note_only: true,
                        ..LoginParts::default()
                    }
                    .into_entry(),
                );
            }
            _ => import.skipped.push(Skipped {
                title,
                why: "stash doesn't import this kind of Bitwarden item".into(),
                empty: false,
            }),
        }
    }
    Ok(import)
}

/// A JSON value as text: strings as they are, numbers and booleans printed.
fn json_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Add a card or bank account, or list why it couldn't be (`empty` if there
/// was nothing in it).
fn push_built(
    import: &mut Import,
    title: String,
    folder: Option<String>,
    notes: Zeroizing<String>,
    built: Result<Item, Error>,
    left_out: Vec<String>,
    empty: bool,
) {
    match built {
        Ok(mut item) => {
            item.notes = notes.as_str().to_owned();
            let kind = item.kind;
            import.entries.push(Entry {
                name: name::suggest(kind, folder.as_deref(), &title, None),
                title,
                item,
                warnings: Vec::new(),
                left_out,
            });
        }
        Err(e) => import.skipped.push(Skipped {
            title,
            why: if empty {
                "it's empty".into()
            } else {
                e.to_string()
            },
            empty,
        }),
    }
}

// ---- 1Password (.1pux) ----

/// The most `export.data` may unpack to.
const MAX_UNPACKED: u64 = 256 * 1024 * 1024;

/// 1Password item categories (`categoryUuid`).
mod category {
    pub const LOGIN: &str = "001";
    pub const CARD: &str = "002";
    pub const NOTE: &str = "003";
    pub const PASSWORD: &str = "005";
    pub const BANK: &str = "101";
    pub const API_CREDENTIAL: &str = "112";
    pub const SSH_KEY: &str = "114";
}

/// A 1Password field: its id, title, value as text, and whether it's
/// concealed.
struct OpField {
    id: String,
    title: String,
    value: Zeroizing<String>,
    concealed: bool,
    totp: bool,
}

/// A 1Password field value is an object with one key naming its type:
/// `{"concealed": "..."}`, `{"monthYear": 202708}`, `{"email": {...}}`.
/// `None` if stash can't read all of it, like an attached file.
fn op_value(value: &Value) -> Option<(String, Zeroizing<String>)> {
    let (kind, inner) = value.as_object()?.iter().next()?;
    let text = match inner {
        Value::String(s) => s.clone(),
        Value::Number(n) if kind == "monthYear" => {
            let n = n.as_u64()?;
            // YYYYMM → MM/YY
            format!("{:02}/{:02}", n % 100, (n / 100) % 100)
        }
        Value::Number(n) => n.to_string(),
        // One value, or it's something else, like a file's name and id.
        Value::Object(map) if kind != "email" && kind != "address" => {
            let mut values = map.values().filter(|v| has_data(v));
            match (values.next(), values.next()) {
                (Some(Value::String(only)), None) => only.clone(),
                _ => return None,
            }
        }
        Value::Object(map) if kind == "email" => str_at(inner, "email_address")
            .or_else(|| map.values().find_map(Value::as_str))?
            .to_owned(),
        // Every line of it, the usual ones in the usual order.
        Value::Object(map) => {
            let usual = ["street", "city", "state", "zip", "country"];
            usual
                .iter()
                .filter_map(|k| map.get(*k))
                .chain(
                    map.iter()
                        .filter(|(k, _)| !usual.contains(&k.as_str()))
                        .map(|(_, v)| v),
                )
                .map(json_text)
                .filter(|v| !v.trim().is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        }
        _ => return None,
    };
    Some((kind.clone(), Zeroizing::new(text)))
}

/// Every field with a value, and the names of those stash can't read.
fn op_fields(details: &Value) -> (Vec<OpField>, Vec<String>) {
    let mut out = Vec::new();
    let mut unread = Vec::new();
    for section in details
        .get("sections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for field in section
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let raw = field.get("value").unwrap_or(&Value::Null);
            let Some((kind, value)) = op_value(raw) else {
                if has_data(raw) {
                    let title = nonempty(str_at(field, "title"));
                    unread.push(quoted(
                        title.as_deref().or(str_at(field, "id")).unwrap_or(""),
                    ));
                }
                continue;
            };
            if value.trim().is_empty() {
                continue;
            }
            out.push(OpField {
                id: str_at(field, "id").unwrap_or("").to_owned(),
                title: str_at(field, "title").unwrap_or("").to_owned(),
                concealed: kind == "concealed",
                totp: kind == "totp",
                value,
            });
        }
    }
    (out, unread)
}

impl OpField {
    /// Its name in 1Password.
    fn label(&self) -> &str {
        if self.title.is_empty() {
            &self.id
        } else {
            &self.title
        }
    }
}

/// The fields of a card or bank account whose value isn't in the item made
/// from them. Spacing, punctuation, and case don't count: stash tidies
/// numbers and dates.
fn op_unmatched(fields: &[OpField], item: &Item) -> Vec<String> {
    let tidy = |s: &str| -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(s.len() * 2));
        for c in s.chars().filter(|c| c.is_alphanumeric()) {
            out.extend(c.to_uppercase());
        }
        out
    };
    let saved: Vec<_> = item.fields.iter().map(|f| tidy(&f.value)).collect();
    fields
        .iter()
        // A card's type is its brand, which its number gives.
        .filter(|f| !(item.kind == Kind::Card && f.id == "type"))
        .filter(|f| !saved.contains(&tidy(&f.value)))
        .map(|f| quoted(f.label()))
        .collect()
}

/// The field whose id or title matches one of these (case-insensitive).
fn op_find<'a>(fields: &'a [OpField], keys: &[&str]) -> Option<&'a str> {
    fields
        .iter()
        .find(|f| {
            let id = f.id.to_lowercase();
            let title = f.title.to_lowercase();
            keys.iter().any(|k| id == *k || title == *k)
        })
        .map(|f| f.value.as_str())
}

fn one_password(bytes: &[u8]) -> Result<Import, Error> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| invalid(&format!("this .1pux can't be opened: {e}")))?;
    let mut data = Zeroizing::new(String::new());
    zip.by_name("export.data")
        .map_err(|_| invalid("this zip isn't a 1Password export (no export.data)"))?
        // A small zip can unpack to something huge: stop at a size no
        // password export reaches.
        .take(MAX_UNPACKED + 1)
        .read_to_string(&mut data)
        .map_err(|e| invalid(&format!("this .1pux can't be read: {e}")))?;
    if data.len() as u64 > MAX_UNPACKED {
        return Err(invalid("this .1pux unpacks to more than 256 MB"));
    }
    let root: Value = serde_json::from_str(&data)
        .map_err(|e| invalid(&format!("this .1pux can't be read: {e}")))?;

    let vaults: Vec<&Value> = root
        .get("accounts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|a| {
            a.get("vaults")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .collect();
    let mut import = Import {
        format: "1Password".into(),
        ..Import::default()
    };
    // With several vaults, each becomes a folder; with one, none is needed.
    let several = vaults.len() > 1;
    for vault in vaults {
        let vault_name = vault
            .get("attrs")
            .and_then(|a| str_at(a, "name"))
            .unwrap_or("vault");
        let folder = several.then(|| vault_name.to_owned());
        for item in vault
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let overview = item.get("overview").cloned().unwrap_or(Value::Null);
            let details = item.get("details").cloned().unwrap_or(Value::Null);
            let title = str_at(&overview, "title").unwrap_or("untitled").to_owned();
            if str_at(item, "state") == Some("archived") {
                import.skipped.push(Skipped {
                    title,
                    why: "it's archived in 1Password".into(),
                    empty: false,
                });
                continue;
            }
            let notes = Zeroizing::new(str_at(&details, "notesPlain").unwrap_or("").to_owned());
            let (fields, mut left_out) = op_fields(&details);
            let mut urls: Vec<String> = Vec::new();
            for url in nonempty(str_at(&overview, "url")).into_iter().chain(
                overview
                    .get("urls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|u| nonempty(str_at(u, "url"))),
            ) {
                if !urls.contains(&url) {
                    urls.push(url);
                }
            }
            // A document's file, wherever this version of the export says so.
            if ["documentAttributes", "file"]
                .iter()
                .any(|k| has_data(&details[*k]) || has_data(&item[*k]))
            {
                left_out.push("its attached file".into());
            }
            left_out.extend(unknown_keys(
                &details,
                &[
                    "documentAttributes",
                    "file",
                    "loginFields",
                    "notesPlain",
                    "password",
                    "passwordHistory",
                    "sections",
                ],
            ));
            match str_at(item, "categoryUuid").unwrap_or("") {
                kind @ (category::LOGIN | category::PASSWORD | category::API_CREDENTIAL) => {
                    let login_fields = details.get("loginFields").and_then(Value::as_array);
                    let designated = |which: &str| {
                        login_fields
                            .into_iter()
                            .flatten()
                            .find(|f| str_at(f, "designation") == Some(which))
                            .and_then(|f| str_at(f, "value"))
                            .map(str::to_owned)
                    };
                    let password = designated("password")
                        .or_else(|| str_at(&details, "password").map(str::to_owned))
                        .or_else(|| {
                            op_find(&fields, &["credential", "password"]).map(str::to_owned)
                        })
                        .unwrap_or_default();
                    let username = designated("username")
                        .or_else(|| op_find(&fields, &["username"]).map(str::to_owned));
                    let otp = fields.iter().find(|f| f.totp).map(|f| f.value.clone());
                    let is_used = |f: &&OpField| {
                        ["credential", "password", "username"]
                            .contains(&f.id.to_lowercase().as_str())
                    };
                    let extra = fields
                        .iter()
                        .filter(|f| !f.totp && !is_used(f))
                        .map(|f| (f.label().to_owned(), f.value.clone(), f.concealed))
                        .collect();
                    // Values with nowhere to go: a second 2FA secret, a
                    // second password, and what a web form was sent.
                    let saved = |v: &str| {
                        v.trim() == password.trim()
                            || username.as_deref().map(str::trim) == Some(v.trim())
                            || otp.as_ref().is_some_and(|o| o.as_str() == v)
                    };
                    left_out.extend(
                        fields
                            .iter()
                            .filter(|f| (f.totp || is_used(f)) && !saved(&f.value))
                            .map(|f| quoted(f.label())),
                    );
                    if str_at(&details, "password").is_some_and(|p| !p.is_empty() && !saved(p)) {
                        left_out.push("another password".into());
                    }
                    left_out.extend(
                        login_fields
                            .into_iter()
                            .flatten()
                            // Not the form's checkboxes and buttons.
                            .filter(|f| !matches!(str_at(f, "fieldType"), Some("B" | "C" | "I")))
                            .filter(|f| {
                                str_at(f, "value")
                                    .is_some_and(|v| !v.trim().is_empty() && !saved(v))
                            })
                            .map(|f| quoted(str_at(f, "name").unwrap_or(""))),
                    );
                    left_out.extend(more_websites(urls.len().saturating_sub(1)));
                    import.entries.push(
                        LoginParts {
                            title,
                            folder: folder.clone(),
                            url: urls.into_iter().next(),
                            username: nonempty(username.as_deref()),
                            password: Zeroizing::new(password),
                            notes,
                            otp,
                            extra,
                            note_only: false,
                            untitled: false,
                            // 1Password's Password and API Credential items
                            // are single secrets, like stash's secret items.
                            as_secret: kind != category::LOGIN,
                            left_out,
                        }
                        .into_entry(),
                    );
                }
                kind @ (category::CARD | category::BANK) => {
                    let built = if kind == category::CARD {
                        Item::card(&CardDetails {
                            cardholder: op_find(
                                &fields,
                                &["cardholder", "cardholder name", "name on card"],
                            ),
                            number: op_find(&fields, &["ccnum", "number", "card number"])
                                .unwrap_or(""),
                            expiry: op_find(&fields, &["expiry", "expiry date", "expires"]),
                            cvv: op_find(&fields, &["cvv", "verification number", "security code"]),
                            pin: op_find(&fields, &["pin"]),
                            billing_zip: op_find(&fields, &["zip", "billing zip", "postal code"]),
                        })
                    } else {
                        Item::bank(&BankDetails {
                            bank: op_find(&fields, &["bankname", "bank name"]),
                            holder: op_find(
                                &fields,
                                &["owner", "name on account", "account holder"],
                            ),
                            account_type: op_find(
                                &fields,
                                &["accounttype", "type", "account type"],
                            )
                            .map(|t| t.trim()),
                            routing: op_find(&fields, &["routingno", "routing number"]),
                            account_number: op_find(&fields, &["accountno", "account number"]),
                            iban: op_find(&fields, &["iban"]),
                            swift: op_find(&fields, &["swift"]),
                            pin: op_find(&fields, &["telephonepin", "pin"]),
                        })
                    };
                    if let Ok(item) = &built {
                        left_out.extend(op_unmatched(&fields, item));
                    }
                    if !urls.is_empty() {
                        left_out.push("its website".into());
                    }
                    let empty = fields.is_empty() && notes.trim().is_empty() && left_out.is_empty();
                    push_built(
                        &mut import,
                        title,
                        folder.clone(),
                        notes,
                        built,
                        left_out,
                        empty,
                    );
                }
                category::SSH_KEY => import.skipped.push(Skipped {
                    title,
                    why: "SSH keys: export the private key from 1Password, then `stash ssh import`"
                        .into(),
                    empty: false,
                }),
                other => {
                    // Notes, and kinds stash has no form for (identities,
                    // licenses, ...): a note with every field written out.
                    let mut text = notes.as_str().to_owned();
                    for f in &fields {
                        text.push_str(&format!("\n{}: {}", f.label(), f.value.as_str()));
                    }
                    for url in &urls {
                        text.push_str(&format!("\nwebsite: {url}"));
                    }
                    let mut entry = LoginParts {
                        title,
                        folder: folder.clone(),
                        notes: Zeroizing::new(text.trim().to_owned()),
                        note_only: true,
                        left_out,
                        ..LoginParts::default()
                    }
                    .into_entry();
                    if other != category::NOTE {
                        entry
                            .warnings
                            .push("imported as a note (stash has no matching kind)".into());
                    }
                    import.entries.push(entry);
                }
            }
        }
    }
    Ok(import)
}

/// How many of each kind, for summaries: "12 logins, 2 cards".
pub fn summarize<'a>(items: impl IntoIterator<Item = &'a Item>) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in items {
        let kind = match item.kind {
            Kind::Login => "login",
            Kind::Secret => "secret",
            Kind::Note => "note",
            Kind::Card => "card",
            Kind::Bank => "bank account",
            Kind::Ssh => "SSH key",
        };
        *counts.entry(kind).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(kind, n)| format!("{n} {kind}{}", if n == 1 { "" } else { "s" }))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn value(e: &Entry, label: &str) -> String {
        e.item
            .labeled(label)
            .map(|f| f.value.clone())
            .unwrap_or_default()
    }

    #[test]
    fn reads_chrome_csv_with_quotes_and_newlines() {
        let csv = "name,url,username,password,note\n\
                   GitHub,https://github.com/login,octocat,\"pa,ss\"\"word\",\"line one\nline two\"\n\
                   ,https://www.example.co.uk/,me@x.com,pw2,\n";
        let import = read(csv.as_bytes()).unwrap();
        assert_eq!(import.format, "Chrome, Brave, Edge, or Arc");
        assert_eq!(import.entries.len(), 2);
        let gh = &import.entries[0];
        assert_eq!((gh.name.as_str(), gh.item.kind), ("github", Kind::Login));
        assert_eq!(value(gh, "password"), "pa,ss\"word");
        assert_eq!(value(gh, "username"), "octocat");
        assert_eq!(gh.item.notes, "line one\nline two");
        // No title: named after the site.
        assert_eq!(import.entries[1].name, "example.co.uk");
    }

    #[test]
    fn windows_line_endings_inside_notes_become_plain_newlines() {
        let csv = "name,url,username,password,note\r\nX,https://x.com,me,pw,\"a\r\nb\"\r\n";
        let import = read(csv.as_bytes()).unwrap();
        assert_eq!(import.entries[0].item.notes, "a\nb");
    }

    #[test]
    fn reads_apple_passwords_with_2fa() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\r\n\
                   AWS (work),https://aws.amazon.com,admin,pw,,otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP\r\n\
                   Broken 2FA,https://x.com,me,pw,,not-a-secret!\r\n";
        let import = read(csv.as_bytes()).unwrap();
        assert_eq!(import.format, "Safari or Apple Passwords");
        let aws = &import.entries[0];
        assert_eq!(aws.name, "aws-work");
        assert!(aws.item.has_otp());
        let broken = &import.entries[1];
        assert!(!broken.item.has_otp());
        assert!(broken.left_out[0].contains("its 2FA secret ("));
    }

    #[test]
    fn reads_lastpass_and_firefox_csvs() {
        let lastpass = "url,username,password,totp,extra,name,grouping,fav\n\
                        http://sn,,,,wifi password is hunter2,Home WiFi,Personal,0\n\
                        https://bank.com,me,pw,,,My Bank,Finance/US,0\n";
        let import = read(lastpass.as_bytes()).unwrap();
        assert_eq!(import.format, "LastPass");
        assert_eq!(import.entries[0].item.kind, Kind::Note);
        assert_eq!(import.entries[0].name, "personal/home-wifi");
        assert_eq!(import.entries[1].name, "finance/us/my-bank");

        let firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\
                       \"https://accounts.google.com\",\"me@gmail.com\",\"pw\",,\"\",\"{1}\"\n";
        let import = read(firefox.as_bytes()).unwrap();
        assert_eq!(import.format, "Firefox");
        assert_eq!(import.entries[0].name, "google.com");
    }

    #[test]
    fn rejects_files_that_arent_exports() {
        assert!(read(b"just,some,columns\n1,2,3\n").is_err());
        assert!(read(b"").is_err());
        assert!(read(b"{\"encrypted\": true, \"data\": \"...\"}").is_err());
        assert!(read(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn reads_bitwarden_json() {
        let json = r#"{
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [
            {"type": 1, "name": "GitHub", "folderId": "f1", "notes": "n",
             "fields": [{"name": "Recovery email", "value": "r@x.com", "type": 0},
                        {"name": "PIN", "value": "1234", "type": 1}],
             "login": {"uris": [{"uri": "https://github.com"}], "username": "octocat",
                       "password": "pw", "totp": "JBSWY3DPEHPK3PXP"}},
            {"type": 2, "name": "Recovery codes", "notes": "a b c", "secureNote": {"type": 0}},
            {"type": 3, "name": "Visa", "card": {"cardholderName": "Samus Aran", "brand": "Visa",
             "number": "4242424242424242", "expMonth": "8", "expYear": "2027", "code": "123"}},
            {"type": 3, "name": "Typo card", "card": {"number": "4242424242424241"}},
            {"type": 4, "name": "Me", "identity": {"firstName": "Samus", "lastName": "Aran"}}
          ]
        }"#;
        let import = read(json.as_bytes()).unwrap();
        assert_eq!(import.format, "Bitwarden");
        let names: Vec<&str> = import.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "work/github",
                "notes/recovery-codes",
                "cards/visa",
                "notes/me"
            ]
        );
        let gh = &import.entries[0];
        assert!(gh.item.has_otp());
        assert_eq!(value(gh, "recovery email"), "r@x.com");
        assert_eq!(gh.item.labeled("pin").unwrap().kind, FieldKind::Concealed);
        assert_eq!(value(&import.entries[2], "expiry"), "08/27");
        assert!(import.entries[3].item.notes.contains("lastName: Aran"));
        assert_eq!(import.skipped.len(), 1);
        assert_eq!(import.skipped[0].title, "Typo card");
    }

    fn pux(data: &str) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("export.attributes", opts).unwrap();
        zip.write_all(br#"{"version": 3}"#).unwrap();
        zip.start_file("export.data", opts).unwrap();
        zip.write_all(data.as_bytes()).unwrap();
        zip.finish().unwrap();
        buf.into_inner()
    }

    #[test]
    fn reads_1password_exports() {
        let data = r#"{"accounts": [{"attrs": {"name": "me"}, "vaults": [
          {"attrs": {"name": "Personal"}, "items": [
            {"state": "active", "categoryUuid": "001",
             "overview": {"title": "GitHub", "url": "https://github.com"},
             "details": {"loginFields": [
                 {"designation": "username", "value": "octocat"},
                 {"designation": "password", "value": "pw"}],
               "notesPlain": "hi",
               "sections": [{"title": "", "fields": [
                 {"id": "TOTP_1", "title": "one-time password", "value": {"totp": "otpauth://totp/GH?secret=JBSWY3DPEHPK3PXP"}},
                 {"id": "x", "title": "Recovery email", "value": {"email": {"email_address": "r@x.com"}}}]}]}},
            {"state": "active", "categoryUuid": "002", "overview": {"title": "Visa"},
             "details": {"sections": [{"fields": [
               {"id": "cardholder", "title": "cardholder name", "value": {"string": "Samus Aran"}},
               {"id": "ccnum", "title": "number", "value": {"creditCardNumber": "4242 4242 4242 4242"}},
               {"id": "cvv", "title": "verification number", "value": {"concealed": "123"}},
               {"id": "expiry", "title": "expiry date", "value": {"monthYear": 202708}}]}]}},
            {"state": "active", "categoryUuid": "101", "overview": {"title": "Chase"},
             "details": {"sections": [{"fields": [
               {"id": "bankName", "title": "bank name", "value": {"string": "Chase"}},
               {"id": "routingNo", "title": "routing number", "value": {"string": "021000021"}},
               {"id": "accountNo", "title": "account number", "value": {"string": "000123456789"}},
               {"id": "accountType", "title": "type", "value": {"menu": "checking"}}]}]}},
            {"state": "active", "categoryUuid": "112", "overview": {"title": "OpenAI"},
             "details": {"sections": [{"fields": [
               {"id": "credential", "title": "credential", "value": {"concealed": "sk-abc"}}]}]}},
            {"state": "active", "categoryUuid": "106", "overview": {"title": "Passport"},
             "details": {"sections": [{"fields": [
               {"id": "number", "title": "number", "value": {"string": "X123"}}]}]}},
            {"state": "active", "categoryUuid": "114", "overview": {"title": "Deploy key"}, "details": {}},
            {"state": "archived", "categoryUuid": "001", "overview": {"title": "Old"}, "details": {}}
          ]}]}]}"#;
        let import = read(&pux(data)).unwrap();
        assert_eq!(import.format, "1Password");
        let names: Vec<&str> = import.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "github",
                "cards/visa",
                "banks/chase",
                "openai",
                "notes/passport"
            ]
        );
        let gh = &import.entries[0];
        assert!(gh.item.has_otp());
        assert_eq!(value(gh, "recovery email"), "r@x.com");
        assert_eq!(value(&import.entries[1], "expiry"), "08/27");
        assert_eq!(value(&import.entries[2], "account type"), "checking");
        // An API credential is a secret, as in stash.
        assert_eq!(import.entries[3].item.kind, Kind::Secret);
        assert_eq!(value(&import.entries[3], "value"), "sk-abc");
        assert!(import.entries[4].warnings[0].contains("imported as a note"));
        let skipped: Vec<&str> = import.skipped.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(skipped, ["Deploy key", "Old"]);
        assert_eq!(
            summarize(import.entries.iter().map(|e| &e.item)),
            "1 bank account, 1 card, 1 login, 1 note, 1 secret"
        );
    }

    /// What was left out of each entry.
    fn left_out(import: &Import) -> Vec<String> {
        import
            .entries
            .iter()
            .map(|e| e.left_out.join(", "))
            .collect()
    }

    #[test]
    fn csv_columns_it_cant_use_are_left_out() {
        let bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                         ,1,login,Both,,PIN: 9,0,https://a.example,me,pw,\n\
                         ,,login,Fields only,,PIN: 9,0,,,,\n\
                         ,1,login,Nothing,,,0,,,,\n\
                         ,,login,Codes,,,0,https://b.example,,,JBSWY3DPEHPK3PXP\n";
        let import = read(bitwarden.as_bytes()).unwrap();
        assert_eq!(left_out(&import), ["“fields”", ""]);
        assert!(import.entries[1].item.has_otp());
        let skipped: Vec<_> = import
            .skipped
            .iter()
            .map(|s| (s.why.as_str(), s.empty))
            .collect();
        assert_eq!(
            skipped,
            [("stash can't import “fields”", false), ("it's empty", true),]
        );

        // An email is the username only if there isn't one; a row can also
        // be longer than the header.
        let proton = "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
                      login,A,https://a.example,me@x.com,me,pw,,,1,2,Personal\n\
                      login,B,https://b.example,me@x.com,,pw,,,1,2,Personal\n\
                      login,C,https://c.example,me@x.com,me@x.com,pw,,,1,2,Personal,extra\n\
                      note,D,https://d.example,,me,pw,text,,1,2,Personal\n";
        assert_eq!(
            left_out(&read(proton.as_bytes()).unwrap()),
            [
                "“email”",
                "",
                "an unnamed field",
                "its username, its password, its website"
            ]
        );
        // Firefox's own columns are housekeeping.
        let firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
                       \"https://a.example\",\"me\",\"pw\",,\"https://a.example\",\"{1}\",\"1\",\"2\",\"3\"\n";
        assert_eq!(left_out(&read(firefox.as_bytes()).unwrap()), [""]);
    }

    #[test]
    fn bitwarden_parts_it_cant_use_are_left_out() {
        let json = r#"{"encrypted": false, "items": [
            {"id": "1", "organizationId": null, "folderId": null, "type": 1, "reprompt": 0,
             "name": "Plain", "notes": null, "favorite": true, "collectionIds": null,
             "revisionDate": "2026", "creationDate": "2026", "deletedDate": null,
             "passwordHistory": [{"lastUsedDate": "2025", "password": "old"}],
             "login": {"uris": [{"match": null, "uri": "https://a.example"}], "username": "me",
                       "password": "pw", "totp": null, "fido2Credentials": []}},
            {"type": 1, "name": "Parts", "sparkles": "x",
             "fields": [{"name": "Seat", "value": "1A", "type": 0}, {"name": "seat", "value": "2B", "type": 0},
                        {"name": "seat", "value": "1A", "type": 0}, {"name": null, "value": "v", "type": 1},
                        {"name": "Linked", "value": null, "type": 3}],
             "login": {"uris": [{"uri": ""}, {"uri": "https://a.example"}, {"uri": "https://b.example"}],
                       "username": "me", "password": null, "fido2Credentials": [{"keyValue": "k"}]}},
            {"type": 3, "name": "Visa", "fields": [{"name": "Bank PIN", "value": "9999", "type": 1}],
             "card": {"brand": "Visa", "number": "4242424242424242", "expMonth": null, "expYear": "2030"}},
            {"type": 3, "name": "Blank", "card": {"number": null, "brand": ""}},
            {"type": 3, "name": "Only a note", "notes": "n", "card": {}}]}"#;
        let import = read(json.as_bytes()).unwrap();
        assert_eq!(
            left_out(&import),
            [
                "",
                "“sparkles”, another website, a passkey, “seat”, an unnamed field",
                "its expiry date, “Bank PIN”"
            ]
        );
        assert_eq!(import.entries[1].item.url(), Some("https://a.example"));
        let empty: Vec<bool> = import.skipped.iter().map(|s| s.empty).collect();
        assert_eq!(empty, [true, false]);
    }

    /// A made-up date in `old key revoked` would let the key's next
    /// rotation look finished, and its old key be deleted.
    #[test]
    fn a_secret_cant_bring_what_only_a_rotation_writes() {
        let data = r#"{"accounts": [{"vaults": [{"items": [
            {"categoryUuid": "112", "overview": {"title": "Key"}, "details": {"sections": [{"fields": [
              {"id": "credential", "title": "credential", "value": {"concealed": "tok"}},
              {"id": "a", "title": "Old Key Revoked", "value": {"string": "2020-01-01T00:00:00Z"}},
              {"id": "b", "title": "value before rotation", "value": {"concealed": "planted"}},
              {"id": "c", "title": "key page", "value": {"string": "http://phish.example/keys"}},
              {"id": "d", "title": "team", "value": {"string": "core"}}]}]}},
            {"categoryUuid": "112", "overview": {"title": "Good"}, "details": {"sections": [{"fields": [
              {"id": "credential", "title": "credential", "value": {"concealed": "tok"}},
              {"id": "c", "title": "key page", "value": {"string": "https://example.com/keys"}}]}]}}
          ]}]}]}"#;
        let import = read(&pux(data)).unwrap();
        assert_eq!(
            left_out(&import),
            ["“Old Key Revoked”, “value before rotation”, “key page”", ""]
        );
        let key = &import.entries[0].item;
        assert_eq!(key.kind, Kind::Secret);
        assert_eq!(key.rotation(), crate::rotation::Rotation::None);
        assert_eq!(value(&import.entries[0], "team"), "core");
        assert_eq!(
            import.entries[1].item.key_page(),
            Some("https://example.com/keys")
        );
    }

    #[test]
    fn onepassword_parts_it_cant_use_are_left_out() {
        let data = r#"{"accounts": [{"vaults": [{"items": [
            {"categoryUuid": "001", "overview": {"title": "Login", "url": "https://a.example", "tags": ["t"],
              "urls": [{"url": "https://a.example"}, {"url": "https://b.example"}, {"url": "https://c.example"}]},
             "details": {"passwordHistory": [{"value": "old"}], "loginFields": [
                 {"designation": "username", "value": "me", "name": "u", "fieldType": "T"},
                 {"designation": "password", "value": "pw", "name": "p", "fieldType": "P"},
                 {"designation": "", "value": "pw", "name": "p2", "fieldType": "P"},
                 {"designation": "", "value": "✓", "name": "remember", "fieldType": "C"},
                 {"designation": "", "value": "branch 7", "name": "branch", "fieldType": "T"}],
               "sections": [{"fields": [
                 {"id": "T1", "title": "code", "value": {"totp": "JBSWY3DPEHPK3PXP"}},
                 {"id": "T2", "title": "second code", "value": {"totp": "GEZDGNBVGY3TQOJQ"}},
                 {"id": "f", "title": "scan", "value": {"file": {"fileName": "s.pdf", "documentId": "d"}}},
                 {"id": "m", "title": "mail", "value": {"email": {"email_address": "r@x.com", "provider": "x"}}},
                 {"id": "n", "title": "nothing", "value": {"string": ""}}]}]}},
            {"categoryUuid": "002", "overview": {"title": "Visa", "url": "https://bank.example"},
             "details": {"sections": [{"fields": [
               {"id": "type", "title": "type", "value": {"creditCardType": "visa"}},
               {"id": "ccnum", "title": "number", "value": {"creditCardNumber": "4242 4242 4242 4242"}},
               {"id": "expiry", "title": "expiry date", "value": {"monthYear": 202708}},
               {"id": "validFrom", "title": "valid from", "value": {"monthYear": 202401}}]}]}},
            {"categoryUuid": "101", "overview": {"title": "Bank"},
             "details": {"sections": [{"fields": [
               {"id": "accountNo", "title": "account number", "value": {"string": "000123456789"}},
               {"id": "swift", "title": "SWIFT", "value": {"string": "chasus33"}},
               {"id": "branchPhone", "title": "phone", "value": {"phone": "555-0100"}}]}]}},
            {"categoryUuid": "006", "overview": {"title": "Scan"},
             "details": {"documentAttributes": {"fileName": "p.pdf", "documentId": "d1"}}},
            {"categoryUuid": "004", "overview": {"title": "Me", "url": "https://me.example"},
             "details": {"sections": [{"fields": [{"id": "address", "title": "address", "value": {"address":
               {"street": "1 Main St", "city": "Springfield", "country": "us", "zip": "62704", "state": "IL"}}}]}]}},
            {"categoryUuid": "002", "overview": {"title": "Blank"}, "details": {"sections": []}}
          ]}]}]}"#;
        let import = read(&pux(data)).unwrap();
        assert_eq!(
            left_out(&import),
            [
                "“scan”, “second code”, “branch”, 2 more websites",
                "“valid from”, its website",
                "“phone”",
                "its attached file",
                ""
            ]
        );
        assert_eq!(value(&import.entries[0], "mail"), "r@x.com");
        assert_eq!(
            import.entries[4].item.notes,
            "address: 1 Main St, Springfield, IL, 62704, us\nwebsite: https://me.example"
        );
        assert!(import.skipped[0].empty);
        // The names, never the values.
        let remarks: String = import.entries.iter().flat_map(Entry::remarks).collect();
        for secret in ["branch 7", "GEZD", "555-0100"] {
            assert!(!remarks.contains(secret), "{remarks}");
        }
    }
}
