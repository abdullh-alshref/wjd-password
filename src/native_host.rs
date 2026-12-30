//! Local browser native messaging host.
//!
//! The host speaks the browser native messaging protocol over stdin/stdout:
//! each message is a 4-byte little-endian length followed by a UTF-8 JSON body.
//! It never opens a network socket and never prints anything except framed
//! protocol messages to stdout. Every credential read/write requires an
//! active, unexpired `wjd` unlock session; the host never prompts for or stores
//! the master password itself.
//!
//! Caller validation is defence in depth on top of the browser-enforced native
//! host manifest allow-list:
//!
//! * Chromium passes `chrome-extension://<extension-id>/` as the first
//!   argument (plus `--parent-window=...` on Windows).
//! * Firefox passes the absolute path of the host manifest followed by the
//!   add-on ID declared in `browser_specific_settings.gecko.id`.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::LazyLock;

use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::clipboard;
use crate::crypto::{self, CryptoError};
use crate::error::Error;
use crate::extension_assets::{chromium_extension_id, FIREFOX_EXTENSION_ID, NATIVE_HOST_NAME};
use crate::storage::{self, ActiveSession, DataPaths, Entry, Vault};

pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_SERVICE_LEN: usize = 256;
pub const MAX_USERNAME_LEN: usize = 1024;
pub const MAX_PASSWORD_LEN: usize = 4096;
pub const MAX_URL_LEN: usize = 2048;
pub const MAX_CLIPBOARD_CLEAR_SECS: u64 = 120;

static CHROMIUM_ORIGIN: LazyLock<String> =
    LazyLock::new(|| format!("chrome-extension://{}", chromium_extension_id()));

#[derive(Debug)]
pub struct HostError {
    pub code: &'static str,
    pub message: String,
}

impl HostError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

type HostResult<T> = Result<T, HostError>;

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    Protocol(&'static str),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Protocol(message) => f.write_str(message),
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn read_full<R: Read>(reader: &mut R, mut buffer: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while !buffer.is_empty() {
        match reader.read(buffer) {
            Ok(0) => break,
            Ok(count) => {
                total += count;
                let (_, rest) = buffer.split_at_mut(count);
                buffer = rest;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// Read one length-prefixed frame. Returns `None` on a clean EOF at a frame
/// boundary and a protocol error for truncated or oversized frames.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0u8; 4];
    let header_count = read_full(reader, &mut header)?;
    if header_count == 0 {
        return Ok(None);
    }
    if header_count != header.len() {
        return Err(FrameError::Protocol("Truncated message header"));
    }
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_MESSAGE_BYTES {
        return Err(FrameError::Protocol("Invalid message length"));
    }
    let mut body = vec![0u8; length];
    let body_count = read_full(reader, &mut body)?;
    if body_count != length {
        return Err(FrameError::Protocol("Truncated message body"));
    }
    Ok(Some(body))
}

/// Write one length-prefixed JSON message and flush. The serialized body is
/// zeroized after writing because responses can contain decrypted passwords.
pub fn write_frame<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let body = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
    );
    let length = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Message too large"))?;
    if length as usize > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Message too large",
        ));
    }
    writer.write_all(&length.to_le_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

fn error_response(code: &str, message: &str) -> Value {
    json!({"ok": false, "code": code, "message": message})
}

fn wipe_secret_value(value: &mut Value) {
    match value {
        Value::String(secret) => secret.zeroize(),
        Value::Object(map) => {
            for item in map.values_mut() {
                wipe_secret_value(item);
            }
        }
        Value::Array(items) => {
            for item in items {
                wipe_secret_value(item);
            }
        }
        _ => {}
    }
}

fn wipe_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if key == "password" || key == "digest" {
                    wipe_secret_value(item);
                } else {
                    wipe_secrets(item);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                wipe_secrets(item);
            }
        }
        _ => {}
    }
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn string_field(
    payload: &Value,
    key: &str,
    default: &str,
    max_chars: usize,
    required: bool,
) -> HostResult<String> {
    let value = match payload.get(key) {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => {
            return Err(HostError::new(
                "invalid_request",
                format!("Field '{key}' must be a string."),
            ))
        }
    };
    if value.chars().count() > max_chars {
        return Err(HostError::new(
            "invalid_request",
            format!("Field '{key}' is too long."),
        ));
    }
    if required && value.trim().is_empty() {
        return Err(HostError::new(
            "invalid_request",
            format!("Field '{key}' is required."),
        ));
    }
    Ok(value)
}

fn clean_service(raw: &str) -> HostResult<String> {
    let service = raw.trim().to_string();
    if has_control_chars(&service) {
        return Err(HostError::new(
            "invalid_request",
            "Service name must not contain control characters.",
        ));
    }
    Ok(service)
}

fn validate_port_suffix(value: &str) -> HostResult<()> {
    let Some(port) = value.strip_prefix(':') else {
        return Err(HostError::new("invalid_request", "URL is not valid."));
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HostError::new("invalid_request", "URL is not valid."));
    }
    let number: u32 = port
        .parse()
        .map_err(|_| HostError::new("invalid_request", "URL is not valid."))?;
    if number == 0 || number > 65_535 {
        return Err(HostError::new("invalid_request", "URL is not valid."));
    }
    Ok(())
}

/// Validate an http(s) URL and return `(trimmed_url, lowercase_hostname)`.
fn parse_http_url(raw: &str) -> HostResult<(String, String)> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(HostError::new("invalid_request", "URL is required."));
    }
    if url.chars().any(char::is_whitespace) {
        return Err(HostError::new(
            "invalid_request",
            "URL must not contain whitespace.",
        ));
    }
    if url.chars().any(char::is_control) || url.contains('\\') {
        return Err(HostError::new("invalid_request", "URL is not valid."));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(HostError::new(
            "invalid_request",
            "URL must use http:// or https://.",
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(HostError::new(
            "invalid_request",
            "URL must use http:// or https://.",
        ));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(HostError::new("invalid_request", "URL is not valid."));
    }

    let hostname = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return Err(HostError::new("invalid_request", "URL is not valid."));
        };
        let inside = &after_open[..close];
        if inside.is_empty()
            || !inside
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.')
        {
            return Err(HostError::new("invalid_request", "URL is not valid."));
        }
        let trailing = &after_open[close + 1..];
        if !trailing.is_empty() {
            validate_port_suffix(trailing)?;
        }
        format!("[{}]", inside.to_ascii_lowercase())
    } else {
        let host = match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(HostError::new("invalid_request", "URL is not valid."));
                }
                validate_port_suffix(&format!(":{port}"))?;
                host
            }
            None => authority,
        };
        if host.is_empty()
            || host.chars().any(|ch| {
                ch.is_whitespace()
                    || ch.is_control()
                    || matches!(
                        ch,
                        '/' | '\\'
                            | '@'
                            | '?'
                            | '#'
                            | '['
                            | ']'
                            | ':'
                            | '<'
                            | '>'
                            | '^'
                            | '|'
                            | '%'
                    )
            })
        {
            return Err(HostError::new("invalid_request", "URL is not valid."));
        }
        host.to_ascii_lowercase()
    };
    Ok((url.to_string(), hostname))
}

fn clean_url(raw: &str) -> HostResult<String> {
    let (url, _host) = parse_http_url(raw)?;
    Ok(url)
}

fn service_from_url(url: &str) -> HostResult<String> {
    let (_url, hostname) = parse_http_url(url)?;
    let service = hostname.strip_prefix("www.").unwrap_or(&hostname);
    if service.is_empty() {
        return Err(HostError::new(
            "invalid_request",
            "Could not derive a service name from URL.",
        ));
    }
    Ok(service.to_string())
}

fn vault_error() -> HostError {
    HostError::new("vault_error", "Vault could not be read.")
}

fn status_response(paths: &DataPaths) -> Value {
    if !storage::vault_exists(paths) {
        return json!({
            "ok": true,
            "initialized": false,
            "locked": true,
            "remaining_seconds": 0,
        });
    }
    let session = match storage::get_active_session(paths) {
        Ok(Some(session)) => session,
        Ok(None) => {
            return json!({
                "ok": true,
                "initialized": true,
                "locked": true,
                "remaining_seconds": 0,
            })
        }
        Err(_) => {
            return json!({
                "ok": true,
                "initialized": true,
                "locked": true,
                "remaining_seconds": 0,
            })
        }
    };
    let blob = match storage::read_vault_blob(paths) {
        Ok(blob) => blob,
        Err(_) => {
            let _ = storage::clear_session(paths);
            return json!({
                "ok": true,
                "initialized": true,
                "locked": true,
                "remaining_seconds": 0,
            });
        }
    };
    let count = match crypto::open_with_keys(&blob, &session.keys)
        .ok()
        .and_then(|opened| storage::parse_vault_plaintext(&opened.plaintext).ok())
    {
        Some(vault) => vault.entries.len(),
        None => {
            let _ = storage::clear_session(paths);
            return json!({
                "ok": true,
                "initialized": true,
                "locked": true,
                "remaining_seconds": 0,
            });
        }
    };
    json!({
        "ok": true,
        "initialized": true,
        "locked": false,
        "remaining_seconds": session.remaining_seconds(),
        "count": count,
    })
}

struct UnlockedVault {
    session: ActiveSession,
    vault: Vault,
    salt: [u8; crypto::SALT_LEN],
    params: crypto::KdfParams,
}

fn require_unlocked(paths: &DataPaths) -> HostResult<UnlockedVault> {
    if !storage::vault_exists(paths) {
        return Err(HostError::new(
            "not_initialized",
            "Vault is not initialized. Run: wjd init",
        ));
    }
    let session = match storage::get_active_session(paths) {
        Ok(Some(session)) => session,
        Ok(None) => return Err(HostError::new("locked", "Vault is locked. Run: wjd unlock")),
        Err(_) => return Err(vault_error()),
    };
    let blob = match storage::read_vault_blob(paths) {
        Ok(blob) => blob,
        Err(_) => return Err(vault_error()),
    };
    let opened = match crypto::open_with_keys(&blob, &session.keys) {
        Ok(opened) => opened,
        Err(CryptoError::AuthenticationFailed) | Err(CryptoError::InvalidFormat(_)) => {
            let _ = storage::clear_session(paths);
            return Err(HostError::new(
                "locked",
                "Vault session is no longer valid. Run: wjd unlock",
            ));
        }
        Err(_) => return Err(vault_error()),
    };
    let vault = storage::parse_vault_plaintext(&opened.plaintext).map_err(|_| vault_error())?;
    Ok(UnlockedVault {
        session,
        vault,
        salt: opened.salt,
        params: opened.params,
    })
}

fn list_entries(paths: &DataPaths) -> HostResult<Value> {
    let unlocked = require_unlocked(paths)?;
    let entries = &unlocked.vault.entries;
    let mut names: Vec<&String> = entries.keys().collect();
    names.sort_by(|left, right| {
        left.to_lowercase()
            .cmp(&right.to_lowercase())
            .then_with(|| left.cmp(right))
    });
    let items: Vec<Value> = names
        .into_iter()
        .filter_map(|name| {
            entries.get(name).map(|entry| {
                json!({
                    "name": name,
                    "username": entry.username,
                    "url": entry.url,
                    "tags": entry.tags,
                    "updated_at": entry.updated_at,
                })
            })
        })
        .collect();
    Ok(json!({"ok": true, "items": items}))
}

fn get_entry(payload: &Value, paths: &DataPaths) -> HostResult<Value> {
    let unlocked = require_unlocked(paths)?;
    let service = clean_service(&string_field(
        payload,
        "service",
        "",
        MAX_SERVICE_LEN,
        true,
    )?)?;
    let Some(entry) = unlocked.vault.entries.get(&service) else {
        return Err(HostError::new(
            "not_found",
            format!("Entry '{service}' not found."),
        ));
    };
    Ok(json!({
        "ok": true,
        "entry": {
            "name": service,
            "username": entry.username,
            "password": entry.password,
            "url": entry.url,
        }
    }))
}

fn save_entry(payload: &Value, paths: &DataPaths) -> HostResult<Value> {
    let mut unlocked = require_unlocked(paths)?;
    let raw_service = string_field(payload, "service", "", MAX_SERVICE_LEN, false)?;
    let mut service = clean_service(&raw_service)?;
    let username = string_field(payload, "username", "", MAX_USERNAME_LEN, false)?;
    let password = Zeroizing::new(string_field(
        payload,
        "password",
        "",
        MAX_PASSWORD_LEN,
        true,
    )?);
    if has_control_chars(&username) {
        return Err(HostError::new(
            "invalid_request",
            "Username must not contain control characters.",
        ));
    }
    if has_control_chars(&password) {
        return Err(HostError::new(
            "invalid_request",
            "Password must not contain control characters.",
        ));
    }
    let url = clean_url(&string_field(payload, "url", "", MAX_URL_LEN, true)?)?;
    if service.is_empty() {
        service = service_from_url(&url)?;
    }
    if service.chars().count() > MAX_SERVICE_LEN {
        return Err(HostError::new(
            "invalid_request",
            "Service name is too long.",
        ));
    }
    if has_control_chars(&service) {
        return Err(HostError::new(
            "invalid_request",
            "Service name must not contain control characters.",
        ));
    }
    if service.trim().is_empty() {
        return Err(HostError::new(
            "invalid_request",
            "Service name is required.",
        ));
    }

    let now = storage::now_iso();
    let action = if let Some(existing) = unlocked.vault.entries.get_mut(&service) {
        if existing.username != username {
            return Err(HostError::new(
                "conflict",
                format!(
                    "Entry '{service}' already exists for another username. Choose a different service name."
                ),
            ));
        }
        if existing.password != *password {
            if !existing.password.is_empty() {
                let old_password = std::mem::take(&mut existing.password);
                existing.push_history(old_password, &now);
            }
            existing.password = (*password).clone();
            existing.password_updated_at = now.clone();
        }
        existing.username = username;
        existing.url = url;
        existing.updated_at = now;
        if existing.created_at.is_empty() {
            existing.created_at = existing.updated_at.clone();
        }
        if existing.password_updated_at.is_empty() {
            existing.password_updated_at = existing.updated_at.clone();
        }
        "updated"
    } else {
        unlocked.vault.entries.insert(
            service.clone(),
            Entry {
                username,
                password: (*password).clone(),
                url,
                notes: String::new(),
                tags: Vec::new(),
                created_at: now.clone(),
                updated_at: now.clone(),
                password_updated_at: now,
                history: Vec::new(),
            },
        );
        "saved"
    };

    storage::save_vault_with_keys(
        paths,
        &mut unlocked.vault,
        &unlocked.session.keys,
        unlocked.salt,
        unlocked.params,
    )
    .map_err(|_| HostError::new("vault_error", "Vault could not be saved."))?;

    Ok(json!({"ok": true, "action": action, "service": service}))
}

fn schedule_clipboard_clear_request(payload: &Value) -> HostResult<Value> {
    let raw_digest = Zeroizing::new(string_field(payload, "digest", "", 64, true)?);
    let digest = Zeroizing::new(
        clipboard::normalize_digest_hex(raw_digest.as_str()).ok_or_else(|| {
            HostError::new(
                "invalid_request",
                "Digest must be a 64-character SHA-256 hex string.",
            )
        })?,
    );
    let delay_secs = match payload.get("delay_secs") {
        Some(value) => value.as_u64().ok_or_else(|| {
            HostError::new(
                "invalid_request",
                "Field 'delay_secs' must be a non-negative integer.",
            )
        })?,
        None => {
            return Err(HostError::new(
                "invalid_request",
                "Field 'delay_secs' is required.",
            ))
        }
    };
    if delay_secs == 0 || delay_secs > MAX_CLIPBOARD_CLEAR_SECS {
        return Err(HostError::new(
            "invalid_request",
            format!("Field 'delay_secs' must be between 1 and {MAX_CLIPBOARD_CLEAR_SECS}."),
        ));
    }
    clipboard::schedule_clipboard_clear_digest(&digest, delay_secs)
        .map_err(|_| HostError::new("clipboard_error", "Could not schedule clipboard clear."))?;
    Ok(json!({
        "ok": true,
        "scheduled": true,
        "delay_secs": delay_secs,
    }))
}

fn validate_request_fields(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> HostResult<()> {
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(HostError::new(
            "invalid_request",
            "Request contains unexpected fields.",
        ));
    }
    Ok(())
}

/// Handle one decoded native messaging request. Never panics on malformed
/// input and never leaks secrets in error messages.
pub fn handle_request(request: &Value, paths: &DataPaths) -> Value {
    let Some(object) = request.as_object() else {
        return error_response("invalid_request", "Request must be a JSON object.");
    };
    let Some(command) = object.get("cmd").and_then(Value::as_str) else {
        return error_response("invalid_request", "Missing command.");
    };
    let allowed_fields: &[&str] = match command {
        "status" | "list" => &["cmd"],
        "get" => &["cmd", "service"],
        "save" => &["cmd", "service", "username", "password", "url"],
        "schedule_clipboard_clear" => &["cmd", "digest", "delay_secs"],
        _ => return error_response("invalid_request", "Unknown command."),
    };
    if let Err(err) = validate_request_fields(object, allowed_fields) {
        return error_response(err.code, &err.message);
    }
    let result = match command {
        "status" => Ok(status_response(paths)),
        "list" => list_entries(paths),
        "get" => get_entry(request, paths),
        "save" => save_entry(request, paths),
        "schedule_clipboard_clear" => schedule_clipboard_clear_request(request),
        _ => Err(HostError::new("invalid_request", "Unknown command.")),
    };
    match result {
        Ok(response) => response,
        Err(err) => error_response(err.code, &err.message),
    }
}

/// Process native messaging frames until clean EOF, a protocol failure, or a
/// broken output pipe.
pub fn serve<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    paths: &DataPaths,
) -> io::Result<()> {
    loop {
        let body = match read_frame(reader) {
            Ok(Some(body)) => body,
            Ok(None) => return Ok(()),
            Err(FrameError::Protocol(message)) => {
                let _ = write_frame(writer, &error_response("protocol_error", message));
                return Ok(());
            }
            Err(FrameError::Io(err)) => return Err(err),
        };
        let body = Zeroizing::new(body);
        let parsed: std::result::Result<Value, _> = serde_json::from_slice(&body);
        let mut request = match parsed {
            Ok(value) => value,
            Err(_) => {
                let _ = write_frame(
                    writer,
                    &error_response("protocol_error", "Invalid JSON message"),
                );
                return Ok(());
            }
        };
        let mut response = handle_request(&request, paths);
        let write_result = write_frame(writer, &response);
        wipe_secrets(&mut request);
        wipe_secrets(&mut response);
        if write_result.is_err() {
            return Ok(());
        }
    }
}

fn is_windows_absolute(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    value.starts_with("\\\\") || value.starts_with("//")
}

fn is_absolute_manifest_path(value: &str) -> bool {
    if value.is_empty() || value.starts_with('-') {
        return false;
    }
    if !(Path::new(value).is_absolute() || is_windows_absolute(value)) {
        return false;
    }
    let basename = value.rsplit(['/', '\\']).next().unwrap_or_default();
    basename == format!("{NATIVE_HOST_NAME}.json")
        || basename == format!("{NATIVE_HOST_NAME}.firefox.json")
}

/// Validate the browser-supplied caller arguments. Only the pinned Chromium
/// extension origin or the declared Firefox add-on ID (with an absolute
/// native host manifest path) is accepted.
pub fn validate_origin_args(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    if first.starts_with("chrome-extension://")
        || first.starts_with("moz-extension://")
        || first.starts_with("http://")
        || first.starts_with("https://")
    {
        let origin = CHROMIUM_ORIGIN.as_str();
        let with_slash = format!("{origin}/");
        if first != origin && first != &with_slash {
            return false;
        }
        return args[1..]
            .iter()
            .all(|arg| arg.starts_with("--parent-window="));
    }
    if args.len() != 2 {
        return false;
    }
    let (manifest_path, extension_id) = (&args[0], &args[1]);
    if extension_id != FIREFOX_EXTENSION_ID {
        return false;
    }
    is_absolute_manifest_path(manifest_path)
}

/// True for argument vectors that look like browser native-host launches
/// (Chromium origin URL or a Firefox host-manifest path). Used by `main` to
/// pre-dispatch before CLI parsing.
pub fn looks_like_browser_invocation(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    if first.starts_with("chrome-extension://")
        || first.starts_with("moz-extension://")
        || first.starts_with("http://")
        || first.starts_with("https://")
    {
        return true;
    }
    let basename = first.rsplit(['/', '\\']).next().unwrap_or_default();
    basename == format!("{NATIVE_HOST_NAME}.json")
        || basename == format!("{NATIVE_HOST_NAME}.firefox.json")
}

/// Entry point for the native host mode. Returns a process exit code; no human
/// readable output is ever written to stdout.
pub fn run_native_host(args: &[String]) -> i32 {
    if !validate_origin_args(args) {
        return 1;
    }
    let paths = DataPaths::from_env();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    match serve(&mut reader, &mut writer, &paths) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Parse a JSON frame body helper used by tests and callers that have raw
/// bytes already.
pub fn parse_request_bytes(bytes: &[u8], paths: &DataPaths) -> Result<Value, Error> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Error::msg("Message too large"));
    }
    let mut request: Value = serde_json::from_slice(bytes)?;
    let response = handle_request(&request, paths);
    wipe_secrets(&mut request);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::storage::{create_session, save_new_vault_with_password, DataPaths, Vault};

    const TEST_KDF: KdfParams = KdfParams::new(1024, 1, 1);
    const MASTER: &str = "Correct-Horse-Battery-Staple-42";

    fn paths_and_vault(with_session: bool) -> (tempfile::TempDir, DataPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = DataPaths::with_base(dir.path());
        let mut vault = Vault::new();
        let saved =
            save_new_vault_with_password(&paths, &mut vault, MASTER, TEST_KDF, false).unwrap();
        if with_session {
            create_session(&paths, &saved.keys, 120).unwrap();
        }
        (dir, paths)
    }

    fn frame_bytes(payload: &Value) -> Vec<u8> {
        let body = serde_json::to_vec(payload).unwrap();
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn origin_validation_is_strict() {
        let id = chromium_extension_id();
        let origin = format!("chrome-extension://{id}/");
        assert!(validate_origin_args(std::slice::from_ref(&origin)));
        assert!(validate_origin_args(&[
            origin.clone(),
            "--parent-window=123".to_string()
        ]));
        assert!(!validate_origin_args(&[
            origin.clone(),
            "--other".to_string()
        ]));
        assert!(!validate_origin_args(&[
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_string()
        ]));
        assert!(!validate_origin_args(&["moz-extension://1234".to_string()]));
        assert!(!validate_origin_args(&[]));
        assert!(!validate_origin_args(&[
            "relative/com.wjd.password.json".to_string(),
            FIREFOX_EXTENSION_ID.to_string()
        ]));
        assert!(validate_origin_args(&[
            "/home/user/.mozilla/native-messaging-hosts/com.wjd.password.json".to_string(),
            FIREFOX_EXTENSION_ID.to_string()
        ]));
        assert!(validate_origin_args(&[
            r"C:\Users\me\.wjd_pass\native_host\com.wjd.password.firefox.json".to_string(),
            FIREFOX_EXTENSION_ID.to_string()
        ]));
        assert!(!validate_origin_args(&[
            "/home/user/com.wjd.password.json".to_string(),
            "other@example.com".to_string()
        ]));
    }

    #[test]
    fn framing_roundtrip_and_limits() {
        let payload = json!({"cmd": "status"});
        let bytes = frame_bytes(&payload);
        let mut reader = &bytes[..];
        let frame = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap(), payload);

        let mut written = Vec::new();
        write_frame(&mut written, &payload).unwrap();
        assert_eq!(written, bytes);

        let mut empty: &[u8] = &[];
        assert!(read_frame(&mut empty).unwrap().is_none());

        let mut truncated = &bytes[..2];
        assert!(matches!(
            read_frame(&mut truncated),
            Err(FrameError::Protocol("Truncated message header"))
        ));

        let zero_length = 0u32.to_le_bytes();
        let mut reader = &zero_length[..];
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::Protocol("Invalid message length"))
        ));

        let oversized = ((MAX_MESSAGE_BYTES + 1) as u32).to_le_bytes();
        let mut reader = &oversized[..];
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::Protocol("Invalid message length"))
        ));

        let invalid_json = b"not-json";
        let mut bad = (invalid_json.len() as u32).to_le_bytes().to_vec();
        bad.extend_from_slice(invalid_json);
        let (_dir, paths) = paths_and_vault(false);
        assert!(parse_request_bytes(&vec![b' '; MAX_MESSAGE_BYTES + 1], &paths).is_err());
        let mut reader = &bad[..];
        let mut writer = Vec::new();
        serve(&mut reader, &mut writer, &paths).unwrap();
        let mut frame_reader = &writer[..];
        let frame = read_frame(&mut frame_reader).unwrap().unwrap();
        let response: Value = serde_json::from_slice(&frame).unwrap();
        assert_eq!(response["code"], "protocol_error");

        // Exactly MAX_MESSAGE_BYTES is accepted; one byte more is rejected.
        let mut max_body = vec![b' '; MAX_MESSAGE_BYTES];
        let status = br#"{"cmd":"status"}"#;
        max_body[..status.len()].copy_from_slice(status);
        let mut max_frame = (MAX_MESSAGE_BYTES as u32).to_le_bytes().to_vec();
        max_frame.extend_from_slice(&max_body);
        let mut reader = &max_frame[..];
        let body = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(body.len(), MAX_MESSAGE_BYTES);
        assert!(read_frame(&mut reader).unwrap().is_none());

        // Invalid UTF-8 and excessively nested JSON fail cleanly.
        let mut nested = String::new();
        for _ in 0..200 {
            nested.push('[');
        }
        nested.push_str("null");
        for _ in 0..200 {
            nested.push(']');
        }
        for body in [vec![0xff, 0xfe], nested.into_bytes()] {
            let mut frame = (body.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(&body);
            let mut reader = &frame[..];
            let mut writer = Vec::new();
            serve(&mut reader, &mut writer, &paths).unwrap();
            let mut frame_reader = &writer[..];
            let frame = read_frame(&mut frame_reader).unwrap().unwrap();
            let response: Value = serde_json::from_slice(&frame).unwrap();
            assert_eq!(response["code"], "protocol_error");
            assert_eq!(response["message"], "Invalid JSON message");
        }
    }

    #[test]
    fn request_protocol_status_locked_and_uninitialized() {
        let (_dir, paths) = paths_and_vault(false);
        let response = handle_request(&json!({"cmd": "status"}), &paths);
        assert_eq!(response["initialized"], true);
        assert_eq!(response["locked"], true);
        assert_eq!(response["remaining_seconds"], 0);
        assert!(response.get("count").is_none());

        for request in [
            json!({"cmd": "list"}),
            json!({"cmd": "get", "service": "github"}),
            json!({"cmd": "save", "service": "x", "username": "u", "password": "p", "url": "https://example.com"}),
        ] {
            let response = handle_request(&request, &paths);
            assert_eq!(response["ok"], false);
            assert_eq!(response["code"], "locked");
            assert!(!response.to_string().contains("\"password\""));
        }

        std::fs::remove_file(&paths.vault_path).unwrap();
        let response = handle_request(&json!({"cmd": "status"}), &paths);
        assert_eq!(
            response,
            json!({"ok": true, "initialized": false, "locked": true, "remaining_seconds": 0})
        );
        let response = handle_request(&json!({"cmd": "list"}), &paths);
        assert_eq!(response["code"], "not_initialized");
    }

    #[test]
    fn unlocked_status_list_get_save_and_conflict() {
        let (_dir, paths) = paths_and_vault(true);
        let status = handle_request(&json!({"cmd": "status"}), &paths);
        assert_eq!(status["locked"], false);
        assert_eq!(status["count"], 0);
        assert!(status["remaining_seconds"].as_u64().unwrap() > 0);

        let saved = handle_request(
            &json!({
                "cmd": "save",
                "service": "",
                "username": "alice",
                "password": "OldPass!234",
                "url": "https://www.example.com/login"
            }),
            &paths,
        );
        assert_eq!(saved["ok"], true);
        assert_eq!(saved["action"], "saved");
        assert_eq!(saved["service"], "example.com");
        assert!(!saved.to_string().contains("OldPass!234"));

        let conflict = handle_request(
            &json!({
                "cmd": "save",
                "service": "example.com",
                "username": "bob",
                "password": "NewPass!567",
                "url": "https://example.com/login"
            }),
            &paths,
        );
        assert_eq!(conflict["code"], "conflict");

        let updated = handle_request(
            &json!({
                "cmd": "save",
                "service": "example.com",
                "username": "alice",
                "password": "NewPass!567",
                "url": "https://example.com/signin"
            }),
            &paths,
        );
        assert_eq!(updated["action"], "updated");

        let listed = handle_request(&json!({"cmd": "list"}), &paths);
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        assert_eq!(listed["items"][0]["username"], "alice");
        assert!(listed["items"][0].get("password").is_none());

        let got = handle_request(&json!({"cmd": "get", "service": "example.com"}), &paths);
        assert_eq!(got["entry"]["password"], "NewPass!567");
        assert_eq!(got["entry"]["url"], "https://example.com/signin");

        let vault = storage::load_vault_with_password(&paths, MASTER).unwrap();
        let entry = vault.vault.entries.get("example.com").unwrap();
        assert_eq!(entry.history.len(), 1);
        assert_eq!(entry.history[0].password, "OldPass!234");
        assert_eq!(entry.history.len(), 1);
    }

    #[test]
    fn input_validation_rejects_bad_payloads() {
        let (_dir, paths) = paths_and_vault(true);
        let not_object = handle_request(&json!([]), &paths);
        assert_eq!(not_object["code"], "invalid_request");
        let missing = handle_request(&json!({}), &paths);
        assert_eq!(missing["code"], "invalid_request");
        let unknown_cmd = format!("bogus-{}", "x".repeat(1024));
        let unknown = handle_request(&json!({"cmd": unknown_cmd}), &paths);
        assert_eq!(unknown["code"], "invalid_request");
        assert_eq!(unknown["message"], "Unknown command.");
        assert!(!unknown.to_string().contains("bogus-"));
        let long = handle_request(
            &json!({"cmd": "get", "service": "a".repeat(MAX_SERVICE_LEN + 1)}),
            &paths,
        );
        assert_eq!(long["code"], "invalid_request");
        let wrong_type = handle_request(&json!({"cmd": "get", "service": 7}), &paths);
        assert_eq!(wrong_type["code"], "invalid_request");
        let control = handle_request(
            &json!({"cmd": "save", "service": "bad\u{0007}", "username": "u", "password": "p", "url": "https://example.com"}),
            &paths,
        );
        assert_eq!(control["code"], "invalid_request");
        for bad_url in [
            "",
            "ftp://example.com",
            "https://",
            "https://exa mple.com",
            "https://example.com:99999",
            "https://example.com\\@evil.com",
            "https://example.com\\path",
            "https://user:pass@example.com",
            "https://example.com:443:80",
            "https://exa%6dple.com",
            "https://exa<mple.com",
        ] {
            let response = handle_request(
                &json!({"cmd": "save", "username": "u", "password": "p", "url": bad_url}),
                &paths,
            );
            assert_eq!(response["code"], "invalid_request", "url {bad_url:?}");
        }
        let over_host = format!("{}.example", "a".repeat(MAX_SERVICE_LEN - 7));
        let over_derived = handle_request(
            &json!({
                "cmd": "save",
                "username": "u",
                "password": "p",
                "url": format!("https://{over_host}")
            }),
            &paths,
        );
        assert_eq!(over_derived["code"], "invalid_request");
        let max_host = format!("{}.example", "a".repeat(MAX_SERVICE_LEN - 8));
        assert_eq!(max_host.chars().count(), MAX_SERVICE_LEN);
        let max_derived = handle_request(
            &json!({
                "cmd": "save",
                "username": "u",
                "password": "p",
                "url": format!("https://{max_host}")
            }),
            &paths,
        );
        assert_eq!(max_derived["ok"], true);
        assert_eq!(max_derived["service"], max_host);
        let missing_entry = handle_request(&json!({"cmd": "get", "service": "absent"}), &paths);
        assert_eq!(missing_entry["code"], "not_found");

        let digest = clipboard::sha256_hex("secret");
        for bad_request in [
            json!({"cmd": "schedule_clipboard_clear"}),
            json!({"cmd": "schedule_clipboard_clear", "digest": "bad", "delay_secs": 20}),
            json!({"cmd": "schedule_clipboard_clear", "delay_secs": 20}),
            json!({"cmd": "schedule_clipboard_clear", "digest": digest.as_str(), "delay_secs": 0}),
            json!({"cmd": "schedule_clipboard_clear", "digest": digest.as_str(), "delay_secs": MAX_CLIPBOARD_CLEAR_SECS + 1}),
            json!({"cmd": "schedule_clipboard_clear", "digest": digest.as_str(), "delay_secs": "20"}),
            json!({"cmd": "schedule_clipboard_clear", "digest": digest.as_str()}),
        ] {
            let response = handle_request(&bad_request, &paths);
            assert_eq!(
                response["code"], "invalid_request",
                "request {bad_request:?}"
            );
        }
    }

    #[test]
    fn url_validator_accepts_strict_http_urls_and_rejects_ambiguous_forms() {
        let (url, host) = parse_http_url(" HTTPS://Example.COM:8443/a?b=c#d ").unwrap();
        assert_eq!(url, "HTTPS://Example.COM:8443/a?b=c#d");
        assert_eq!(host, "example.com");
        let (_, ipv6) = parse_http_url("http://[2001:db8::1]:8080/").unwrap();
        assert_eq!(ipv6, "[2001:db8::1]");
        for bad in [
            "https://example.com\\@evil.com",
            "https://user@example.com",
            "https://example.com:443:80",
            "https://exa%6dple.com",
            "https://[::1%25eth0]/",
            "https://example.com:0/",
            "http:/example.com",
        ] {
            assert!(parse_http_url(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn serve_processes_multiple_frames_and_truncation_errors() {
        let (_dir, paths) = paths_and_vault(true);
        let mut input = Vec::new();
        input.extend_from_slice(&frame_bytes(&json!({"cmd": "status"})));
        input.extend_from_slice(&frame_bytes(&json!({"cmd": "list"})));
        let mut reader = &input[..];
        let mut writer = Vec::new();
        serve(&mut reader, &mut writer, &paths).unwrap();
        let mut frames = &writer[..];
        let first = read_frame(&mut frames).unwrap().unwrap();
        let second = read_frame(&mut frames).unwrap().unwrap();
        assert!(read_frame(&mut frames).unwrap().is_none());
        let first: Value = serde_json::from_slice(&first).unwrap();
        let second: Value = serde_json::from_slice(&second).unwrap();
        assert_eq!(first["locked"], false);
        assert_eq!(second["ok"], true);

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&4u32.to_le_bytes());
        truncated.extend_from_slice(b"{}");
        let mut reader = &truncated[..];
        let mut writer = Vec::new();
        serve(&mut reader, &mut writer, &paths).unwrap();
        let mut frames = &writer[..];
        let frame = read_frame(&mut frames).unwrap().unwrap();
        let response: Value = serde_json::from_slice(&frame).unwrap();
        assert_eq!(response["code"], "protocol_error");
    }

    #[test]
    fn strict_schema_rejects_unexpected_fields_and_enforces_boundaries() {
        let (_dir, paths) = paths_and_vault(true);
        let digest = clipboard::sha256_hex("secret");
        for request in [
            json!({"cmd": "status", "unexpected": "x"}),
            json!({"cmd": "list", "unexpected": "x"}),
            json!({"cmd": "get", "service": "github", "unexpected": "x"}),
            json!({
                "cmd": "save",
                "service": "extra",
                "username": "u",
                "password": "Leak!Secret",
                "url": "https://example.com",
                "unexpected": "x"
            }),
            json!({
                "cmd": "schedule_clipboard_clear",
                "digest": digest.as_str(),
                "delay_secs": 20,
                "unexpected": "x"
            }),
        ] {
            let response = handle_request(&request, &paths);
            assert_eq!(response["code"], "invalid_request");
            let rendered = response.to_string();
            assert!(!rendered.contains("\"unexpected\""));
            assert!(!rendered.contains("\"x\""));
            assert!(!rendered.contains("Leak!Secret"));
        }

        let save = |service: &str, username: &str, password: &str, url: &str| {
            handle_request(
                &json!({
                    "cmd": "save",
                    "service": service,
                    "username": username,
                    "password": password,
                    "url": url
                }),
                &paths,
            )
        };
        let base_url = "https://example.com/";
        let max_url = format!("{base_url}{}", "a".repeat(MAX_URL_LEN - base_url.len()));
        let over_url = format!("{base_url}{}", "a".repeat(MAX_URL_LEN + 1 - base_url.len()));

        assert_eq!(
            save("max-username", &"u".repeat(MAX_USERNAME_LEN), "p", base_url)["ok"],
            true
        );
        assert_eq!(
            save(
                "over-username",
                &"u".repeat(MAX_USERNAME_LEN + 1),
                "p",
                base_url
            )["code"],
            "invalid_request"
        );
        assert_eq!(
            save("max-password", "u", &"p".repeat(MAX_PASSWORD_LEN), base_url)["ok"],
            true
        );
        assert_eq!(
            save(
                "over-password",
                "u",
                &"p".repeat(MAX_PASSWORD_LEN + 1),
                base_url
            )["code"],
            "invalid_request"
        );
        assert_eq!(save("max-url", "u", "p", &max_url)["ok"], true);
        assert_eq!(
            save("over-url", "u", "p", &over_url)["code"],
            "invalid_request"
        );
        assert_eq!(max_url.chars().count(), MAX_URL_LEN);
        assert_eq!(over_url.chars().count(), MAX_URL_LEN + 1);
    }

    #[test]
    fn save_entry_accepts_special_characters_and_rejects_control_characters() {
        let (dir, paths) = paths_and_vault(true);
        let special_username = "u%&!$`'\"\\ name";
        let special_password = "P%&!$`'\"\\ ; $(touch nope)";
        let saved = handle_request(
            &json!({
                "cmd": "save",
                "service": "special.test",
                "username": special_username,
                "password": special_password,
                "url": "https://special.test/login"
            }),
            &paths,
        );
        assert_eq!(saved["ok"], true);
        assert!(!saved.to_string().contains(special_password));
        let got = handle_request(&json!({"cmd": "get", "service": "special.test"}), &paths);
        assert_eq!(got["entry"]["username"], special_username);
        assert_eq!(got["entry"]["password"], special_password);
        assert!(!dir.path().join("nope").exists());

        for bad in [
            "\u{0000}",
            "line\nbreak",
            "carriage\rreturn",
            "tab\tchar",
            "\u{007f}",
        ] {
            let username_response = handle_request(
                &json!({
                    "cmd": "save",
                    "service": "bad-user.test",
                    "username": format!("user{bad}name"),
                    "password": "Valid-Pass-1!",
                    "url": "https://bad-user.test"
                }),
                &paths,
            );
            assert_eq!(
                username_response["code"], "invalid_request",
                "username {bad:?}"
            );
            assert!(!username_response.to_string().contains("Valid-Pass-1!"));

            let password_response = handle_request(
                &json!({
                    "cmd": "save",
                    "service": "bad-pass.test",
                    "username": "user",
                    "password": format!("Valid{bad}Pass"),
                    "url": "https://bad-pass.test"
                }),
                &paths,
            );
            assert_eq!(
                password_response["code"], "invalid_request",
                "password {bad:?}"
            );
            assert!(!password_response.to_string().contains("Valid"));
            assert_eq!(
                handle_request(&json!({"cmd": "get", "service": "bad-user.test"}), &paths)["code"],
                "not_found"
            );
            assert_eq!(
                handle_request(&json!({"cmd": "get", "service": "bad-pass.test"}), &paths)["code"],
                "not_found"
            );
        }
    }

    #[test]
    fn secrets_in_requests_and_responses_are_wiped() {
        let mut request = json!({
            "cmd": "save",
            "password": "very-secret-value",
            "digest": "f".repeat(64)
        });
        wipe_secrets(&mut request);
        assert_eq!(request["password"], "");
        assert_eq!(request["digest"], "");
        let mut response =
            json!({"ok": true, "entry": {"password": "secret-two", "username": "u"}});
        wipe_secrets(&mut response);
        assert_eq!(response["entry"]["password"], "");
        assert_eq!(response["entry"]["username"], "u");

        let mut nested = json!({"password": {"inner": "nested-secret"}, "digest": ["d"]});
        wipe_secrets(&mut nested);
        assert_eq!(nested["password"]["inner"], "");
        assert_eq!(nested["digest"][0], "");
    }
}
