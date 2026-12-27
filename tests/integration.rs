//! End-to-end integration tests driving the compiled `wjd` binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

use wjd_password::crypto::KdfParams;
use wjd_password::extension_assets::{chromium_extension_id, FIREFOX_EXTENSION_ID};
use wjd_password::storage::{self, DataPaths, Entry, Vault};

const BIN: &str = env!("CARGO_BIN_EXE_wjd");
const MASTER: &str = "Correct-Horse-Battery-Staple-42";
const NEW_MASTER: &str = "Jungle-Bronze-Cipher-Lantern-73";
const CHEAP_KDF: KdfParams = KdfParams {
    memory_kib: 1024,
    time_cost: 1,
    parallelism: 1,
};

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let sb = Self { dir };
        fs::create_dir_all(sb.home()).unwrap();
        sb
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn wjd_home(&self) -> PathBuf {
        self.dir.path().join("wjd-home")
    }

    fn vault_path(&self) -> PathBuf {
        self.wjd_home().join("vault.enc")
    }

    fn session_path(&self) -> PathBuf {
        self.wjd_home().join("session.json")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(self.dir.path())
            .env("WJD_HOME", self.wjd_home())
            .env("HOME", self.home())
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("COLUMNS", "100")
            .env_remove("WJD_VAULT_PATH")
            .env_remove("WJD_SESSION_PATH")
            .env_remove("WJD_BACKUP_DIR")
            .env_remove("WJD_CLIPBOARD_TTL")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn run(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut cmd = self.command(args);
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = input {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(data.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn run_ok(&self, args: &[&str], input: Option<&str>) -> String {
        let output = self.run(args, input);
        assert!(
            output.status.success(),
            "command {:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            args,
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn run_err(&self, args: &[&str], input: Option<&str>) -> String {
        let output = self.run(args, input);
        assert!(
            !output.status.success(),
            "command {:?} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// Create a vault with cheap KDF parameters and an active session without
    /// going through the binary (keeps unrelated tests fast).
    fn seed_vault(&self, entries: &[(&str, &str, &str, &str)]) {
        let paths = DataPaths::with_base(self.wjd_home());
        let mut vault = Vault::new();
        let now = storage::now_iso();
        for (name, username, password, url) in entries {
            let mut entry = Entry::default();
            entry.username = (*username).to_string();
            entry.password = (*password).to_string();
            entry.url = (*url).to_string();
            entry.created_at = now.clone();
            entry.updated_at = now.clone();
            entry.password_updated_at = now.clone();
            vault.entries.insert((*name).to_string(), entry);
        }
        let saved =
            storage::save_new_vault_with_password(&paths, &mut vault, MASTER, CHEAP_KDF, false)
                .unwrap();
        storage::create_session(&paths, &saved.keys, 300).unwrap();
    }
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn output_password(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Password:"))
        .expect("output should contain a Password: line")
        .trim()
        .to_string()
}

fn parse_json(stdout: &str) -> Value {
    serde_json::from_str(stdout.trim()).expect("stdout should be valid JSON")
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn assert_private_file(path: &Path) {
    assert!(path.is_file(), "expected file at {}", path.display());
    #[cfg(unix)]
    assert_eq!(mode(path), 0o600, "file {} should be 0600", path.display());
}

fn assert_private_dir(path: &Path) {
    assert!(path.is_dir(), "expected directory at {}", path.display());
    #[cfg(unix)]
    assert_eq!(mode(path), 0o700, "dir {} should be 0700", path.display());
}

#[test]
fn banner_shows_required_branding_and_respects_no_color_and_width() {
    let sb = Sandbox::new();
    let output = sb.run(&[], None);
    assert!(output.status.success());
    let text = stdout_text(&output);
    assert!(
        !text.contains('\u{1b}'),
        "NO_COLOR output must not contain ANSI escapes"
    );
    for needle in [
        "wjd password",
        "v0.5.0",
        "Abdullah Shaker",
        "https://github.com/abdullh-alshref",
        "Argon2id · HKDF-SHA256 · AES-256-GCM · Rust",
        "NOT INITIALIZED",
        "init",
        "unlock",
        "lock",
        "status",
        "doctor",
        "add <name>",
        "get <name>",
        "list [query]",
        "edit <name>",
        "rm <name>",
        "gen",
        "audit",
        "backup",
        "rekey",
        "browser install",
        "Quick start",
        "wjd --help",
    ] {
        assert!(text.contains(needle), "banner missing {needle:?}:\n{text}");
    }

    let first_line_widths: std::collections::HashSet<usize> =
        text.lines().map(|line| line.chars().count()).collect();
    assert_eq!(
        first_line_widths,
        std::collections::HashSet::from([76]),
        "normal banner rows must all align to the box width:\n{text}"
    );

    let mid = sb
        .command(&[])
        .env("COLUMNS", "60")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(mid.status.success());
    let mid_text = stdout_text(&mid);
    let mid_widths: std::collections::HashSet<usize> =
        mid_text.lines().map(|line| line.chars().count()).collect();
    assert_eq!(
        mid_widths,
        std::collections::HashSet::from([60]),
        "60-column banner must stay aligned and truncate safely:\n{mid_text}"
    );

    // Narrow terminal still carries the essential identity and status.
    let output = sb
        .command(&[])
        .env("COLUMNS", "38")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let narrow = stdout_text(&output);
    assert!(narrow.contains("wjd password"));
    assert!(narrow.contains("Abdullah Shaker"));
    assert!(narrow.contains("NOT INITIALIZED"));
    assert!(narrow.contains("Quick start"));
    assert!(narrow.contains("wjd --help"));
    assert!(!narrow.contains('\u{1b}'));

    let version = sb.run_ok(&["--version"], None);
    assert!(version.contains("wjd password v0.5.0"));
}

#[test]
fn full_cli_lifecycle_vault_session_backup_audit_rekey() {
    let sb = Sandbox::new();

    // --- init -----------------------------------------------------------
    let init = sb.run(&["init"], Some(&format!("{MASTER}\n{MASTER}\n")));
    assert!(init.status.success(), "init failed: {init:?}");
    let text = stdout_text(&init);
    assert!(text.contains("Vault initialized"));
    assert!(text.contains(&sb.vault_path().display().to_string()));
    assert_private_file(&sb.vault_path());
    assert_private_dir(&sb.wjd_home());

    // Refuse to overwrite an existing vault.
    let err = sb.run_err(&["init"], Some(&format!("{MASTER}\n{MASTER}\n")));
    assert!(err.contains("already exists"), "{err}");

    // Mismatched confirmation is rejected by init.
    let other = Sandbox::new();
    let out = other.run(&["init"], Some(&format!("{MASTER}\n{NEW_MASTER}\n")));
    assert!(!out.status.success());
    assert!(!other.vault_path().exists());

    // Weak master password is rejected.
    let weak = Sandbox::new();
    let out = weak.run(&["init"], Some("password1234\npassword1234\n"));
    assert!(!out.status.success());
    let message = stdout_text(&out) + &String::from_utf8_lossy(&out.stderr);
    assert!(message.contains("too weak"), "{message}");

    // --- status while locked -------------------------------------------
    let status = parse_json(&sb.run_ok(&["status", "--json"], None));
    assert_eq!(status["initialized"], true);
    assert_eq!(status["locked"], true);
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["remaining_seconds"], 0);
    assert_eq!(status["format"], "WJD2");
    assert_eq!(status["kdf"]["memory_kib"], 65536);
    assert_eq!(status["kdf"]["time_cost"], 3);
    assert_eq!(status["kdf"]["parallelism"], 2);

    // --- unlock ---------------------------------------------------------
    assert!(sb
        .run_err(&["unlock", "--ttl", "0"], None)
        .contains("at least 1 minute"));
    let wrong = sb.run(&["unlock"], Some("totally-wrong-master-password\n"));
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("Invalid master password"));
    assert!(!sb.session_path().exists());

    let unlock = sb.run(&["unlock", "--ttl", "5"], Some(&format!("{MASTER}\n")));
    assert!(unlock.status.success(), "unlock failed: {unlock:?}");
    let unlock_text = stdout_text(&unlock);
    assert!(unlock_text.contains("Vault unlocked"));
    assert_private_file(&sb.session_path());

    let status = parse_json(&sb.run_ok(&["status", "--json"], None));
    assert_eq!(status["locked"], false);
    assert_eq!(status["unlocked"], true);
    assert_eq!(status["entries"], 0);
    assert!(status["remaining_seconds"].as_u64().unwrap() > 0);
    assert!(status["remaining_seconds"].as_u64().unwrap() <= 300);

    // Banner reflects live unlocked status.
    let banner = sb.run_ok(&[], None);
    assert!(banner.contains("UNLOCKED ("));
    assert!(banner.contains("left)"));

    // --- add/generate by default ---------------------------------------
    let added = sb.run_ok(
        &[
            "add",
            "github",
            "-u",
            "alice",
            "--url",
            "https://github.com",
            "--notes",
            "work",
            "--tag",
            "dev",
            "--no-copy",
        ],
        None,
    );
    assert!(added.contains("Saved github"));
    let github_password = output_password(&added);
    assert_eq!(github_password.chars().count(), 24);
    assert_eq!(
        sb.run_ok(&["get", "github", "--field", "password"], None)
            .trim(),
        github_password
    );
    let blob = fs::read(sb.vault_path()).unwrap();
    assert!(
        !String::from_utf8_lossy(&blob).contains(&github_password),
        "vault file must not contain plaintext passwords"
    );

    // Entry details via --show.
    let shown = sb.run_ok(&["get", "github", "--show"], None);
    assert!(shown.contains("alice"));
    assert!(shown.contains("https://github.com"));
    assert!(shown.contains("work"));
    assert!(shown.contains(&github_password));
    assert!(shown.contains("Strength"));

    // Duplicate add needs --force in non-interactive mode.
    let err = sb.run_err(&["add", "github", "--no-copy"], None);
    assert!(err.contains("exists. Use --force"), "{err}");
    let updated = sb.run_ok(
        &[
            "add",
            "github",
            "--force",
            "-u",
            "alice",
            "--keep-password",
            "--notes",
            "team account",
            "--no-copy",
        ],
        None,
    );
    assert!(updated.contains("Updated github"));
    assert_eq!(
        sb.run_ok(&["get", "github", "--field", "password"], None)
            .trim(),
        github_password
    );

    // Manual password path reads from stdin when not a TTY.
    let manual = sb.run_ok(
        &["add", "gitlab", "--manual", "--no-copy"],
        Some("Manual-Pass-123!\n"),
    );
    assert!(manual.contains("Saved gitlab"));
    assert_eq!(output_password(&manual), "Manual-Pass-123!");
    assert_eq!(
        sb.run_ok(&["get", "gitlab", "--field", "password"], None)
            .trim(),
        "Manual-Pass-123!"
    );

    // --- list -----------------------------------------------------------
    let listed = parse_json(&sb.run_ok(&["list", "--json"], None));
    let items = listed.as_array().unwrap();
    assert_eq!(items.len(), 2);
    let github = items.iter().find(|item| item["name"] == "github").unwrap();
    assert_eq!(github["username"], "alice");
    assert_eq!(github["url"], "https://github.com");
    assert_eq!(github["notes"], "team account");
    assert_eq!(github["tags"], json!(["dev"]));
    assert!(github.get("password").is_none());
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(&github_password));
    assert!(!listed_text.contains("Manual-Pass-123!"));

    let filtered = sb.run_ok(&["list", "git"], None);
    assert!(filtered.contains("github"));
    assert!(filtered.contains("gitlab"));
    let none = sb.run_ok(&["list", "nothingmatches"], None);
    assert!(none.contains("No matches"));
    let verbose = sb.run_ok(&["list", "--verbose"], None);
    assert!(verbose.contains("https://github.com"));
    assert!(verbose.contains("PW AGE"));

    // --- edit -----------------------------------------------------------
    let edited = sb.run_ok(
        &["edit", "github", "-u", "bob", "--notes", "ops account"],
        None,
    );
    assert!(edited.contains("Updated github"));
    let listed = parse_json(&sb.run_ok(&["list", "--json"], None));
    let github = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "github")
        .unwrap();
    assert_eq!(github["username"], "bob");
    assert_eq!(github["notes"], "ops account");

    let rotated = sb.run_ok(
        &[
            "edit",
            "github",
            "--generate",
            "--length",
            "28",
            "--no-copy",
        ],
        None,
    );
    let rotated_password = output_password(&rotated);
    assert_eq!(rotated_password.chars().count(), 28);
    assert_ne!(rotated_password, github_password);

    let nothing = sb.run_err(&["edit", "github"], None);
    assert!(nothing.contains("Nothing to update"), "{nothing}");
    assert!(sb
        .run_err(&["get", "missing", "--show"], None)
        .contains("not found"));
    assert!(sb
        .run_err(&["rm", "missing", "-y"], None)
        .contains("not found"));

    // --- generator ------------------------------------------------------
    let generated = sb.run_ok(
        &["gen", "--length", "32", "--no-symbols", "--no-copy"],
        None,
    );
    let generated_password = generated.lines().next().unwrap().trim().to_string();
    assert_eq!(generated_password.chars().count(), 32);
    assert!(generated_password
        .chars()
        .all(|c| c.is_ascii_alphanumeric()));
    assert!(generated.contains("Strength:"));

    let phrase = sb.run_ok(&["gen", "--words", "5", "--no-copy"], None);
    let phrase_line = phrase.lines().next().unwrap().trim();
    assert_eq!(phrase_line.split('-').count(), 5);
    assert!(sb
        .run_err(&["gen", "--length", "3"], None)
        .contains("at least"));
    let many = sb.run_ok(&["gen", "--count", "3", "--no-symbols", "--no-copy"], None);
    assert_eq!(
        many.lines()
            .filter(
                |line| line.trim().starts_with(|c: char| c.is_ascii_digit()) && line.contains(". ")
            )
            .count(),
        3
    );

    // --- audit ----------------------------------------------------------
    let audit = parse_json(&sb.run_ok(&["audit", "--json"], None));
    assert_eq!(audit["entries"], 2);
    assert_eq!(audit["reused"], json!([]));
    assert!(audit["weak"].is_array());
    assert!(audit["stale"].is_array());
    let audit_text = sb.run_ok(&["audit"], None);
    assert!(audit_text.contains("Password audit"));

    // --- backup ---------------------------------------------------------
    let backup_dir = sb.dir.path().join("my-backups");
    let backup_out = sb.run_ok(&["backup", "--dir", backup_dir.to_str().unwrap()], None);
    assert!(backup_out.contains("Encrypted backup created"));
    assert_private_dir(&backup_dir);
    let backups: Vec<PathBuf> = fs::read_dir(&backup_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(backups.len(), 1);
    let backup_name = backups[0].file_name().unwrap().to_string_lossy();
    assert!(backup_name.starts_with("vault-") && backup_name.ends_with(".enc"));
    assert_private_file(&backups[0]);
    assert_eq!(
        fs::read(&backups[0]).unwrap(),
        fs::read(sb.vault_path()).unwrap()
    );

    // --- doctor ---------------------------------------------------------
    let doctor = sb.run(&["doctor"], None);
    assert!(
        doctor.status.success(),
        "doctor failed:\n{}\n{}",
        stdout_text(&doctor),
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_text = stdout_text(&doctor);
    assert!(doctor_text.contains("0700"));
    assert!(doctor_text.contains("0600"));
    assert!(doctor_text.contains("WJD2"));
    assert!(doctor_text.contains("2048 words"));
    assert!(
        doctor_text.contains("All critical checks passed")
            || doctor_text.contains("All checks passed")
    );

    // --- expired session is deleted immediately on access ---------------
    let mut session: Value = serde_json::from_slice(&fs::read(sb.session_path()).unwrap()).unwrap();
    session["expires_at"] = json!(storage::now_unix().saturating_sub(5));
    fs::write(sb.session_path(), serde_json::to_vec(&session).unwrap()).unwrap();
    let status = parse_json(&sb.run_ok(&["status", "--json"], None));
    assert_eq!(status["locked"], true);
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["remaining_seconds"], 0);
    assert!(
        !sb.session_path().exists(),
        "expired session must be deleted"
    );

    let locked_banner = sb.run_ok(&[], None);
    assert!(locked_banner.contains("LOCKED"));
    let locked_get = sb.run(&["get", "github", "--show"], None);
    assert!(!locked_get.status.success());
    assert!(!stdout_text(&locked_get).contains(&github_password));

    // --- unlock + lock --------------------------------------------------
    assert!(sb
        .run(&["unlock", "--ttl", "2"], Some(&format!("{MASTER}\n")))
        .status
        .success());
    let lock = sb.run_ok(&["lock"], None);
    assert!(lock.contains("locked"));
    assert!(!sb.session_path().exists());
    let status = parse_json(&sb.run_ok(&["status", "--json"], None));
    assert_eq!(status["locked"], true);

    // --- rekey ----------------------------------------------------------
    let rekey = sb.run(
        &["rekey"],
        Some(&format!("{MASTER}\n{NEW_MASTER}\n{NEW_MASTER}\n")),
    );
    assert!(
        rekey.status.success(),
        "rekey failed:\n{}\n{}",
        stdout_text(&rekey),
        String::from_utf8_lossy(&rekey.stderr)
    );
    assert!(stdout_text(&rekey).contains("Master password changed"));
    assert!(!sb.session_path().exists());

    let wrong_old = sb.run(&["unlock"], Some(&format!("{MASTER}\n")));
    assert!(!wrong_old.status.success());
    assert!(!sb.session_path().exists());

    let unlock_new = sb.run(&["unlock"], Some(&format!("{NEW_MASTER}\n")));
    assert!(unlock_new.status.success());
    assert_eq!(
        sb.run_ok(&["get", "github", "--field", "password"], None)
            .trim(),
        rotated_password
    );
    let rm = sb.run_ok(&["rm", "gitlab", "-y"], None);
    assert!(rm.contains("Removed gitlab"));
    assert!(sb
        .run_err(&["get", "gitlab", "--field", "password"], None)
        .contains("not found"));
    sb.run_ok(&["lock"], None);
}

fn frame_bytes(payload: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(payload).unwrap();
    let mut out = (body.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

fn parse_frames(bytes: &[u8]) -> Vec<Value> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        assert!(bytes.len() - offset >= 4, "truncated response header");
        let length = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        assert!(bytes.len() - offset >= length, "truncated response body");
        let body = &bytes[offset..offset + length];
        offset += length;
        frames.push(serde_json::from_slice(body).expect("response is JSON"));
    }
    frames
}

fn native_host_command(sb: &Sandbox, args: &[String]) -> Command {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = sb.command(&refs);
    cmd.stdin(Stdio::piped());
    cmd
}

fn run_host_raw(sb: &Sandbox, args: &[String], input: &[u8]) -> Output {
    let mut child = native_host_command(sb, args).spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(input);
    }
    child.wait_with_output().unwrap()
}

fn chrome_origin() -> String {
    format!("chrome-extension://{}/", chromium_extension_id())
}

fn run_host_requests(sb: &Sandbox, extra_args: &[String], requests: &[Value]) -> Vec<Value> {
    let mut args = vec![chrome_origin()];
    args.extend(extra_args.iter().cloned());
    let mut input = Vec::new();
    for request in requests {
        input.extend_from_slice(&frame_bytes(request));
    }
    let output = run_host_raw(sb, &args, &input);
    assert!(
        output.status.success(),
        "native host failed:\nstdout bytes: {:?}\nstderr: {}",
        output.stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "native host must not write to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames = parse_frames(&output.stdout);
    assert_eq!(frames.len(), requests.len(), "one response per request");
    frames
}

#[test]
fn native_host_protocol_and_origin_validation() {
    // --- uninitialized vault -------------------------------------------
    let empty = Sandbox::new();
    let responses = run_host_requests(
        &empty,
        &["--parent-window=7".to_string()],
        &[json!({"cmd": "status"})],
    );
    assert_eq!(
        responses[0],
        json!({"ok": true, "initialized": false, "locked": true, "remaining_seconds": 0})
    );
    let responses = run_host_requests(
        &empty,
        &[],
        &[
            json!({"cmd": "list"}),
            json!({"cmd": "get", "service": "example.com"}),
            json!({"cmd": "save", "username": "u", "password": "p", "url": "https://example.com"}),
        ],
    );
    for response in responses {
        assert_eq!(response["ok"], false);
        assert_eq!(response["code"], "not_initialized");
        assert!(response.get("password").is_none());
    }

    // --- unlocked vault with a live session ------------------------------
    let sb = Sandbox::new();
    sb.seed_vault(&[
        ("example.com", "alice", "Secret!234", "https://example.com"),
        ("github", "dev", "Other!234", "https://github.com"),
    ]);
    let requests = vec![
        json!({"cmd": "status"}),
        json!({"cmd": "list"}),
        json!({"cmd": "get", "service": "example.com"}),
        json!({
            "cmd": "save",
            "service": "",
            "username": "bob",
            "password": "Browser!Pass9",
            "url": "https://www.new-site.test/path"
        }),
        json!({
            "cmd": "save",
            "service": "new-site.test",
            "username": "someone-else",
            "password": "Whatever!123",
            "url": "https://new-site.test/"
        }),
        json!({
            "cmd": "save",
            "service": "new-site.test",
            "username": "bob",
            "password": "Rotated!Pass10",
            "url": "https://new-site.test/login"
        }),
        json!({"cmd": "list"}),
        json!({"cmd": "get", "service": "new-site.test"}),
        json!({"cmd": "get", "service": "missing"}),
        json!({"cmd": "get", "service": "x".repeat(257)}),
        json!({"cmd": "save", "username": "bob", "password": "p", "url": "ftp://example.com"}),
        json!({"cmd": "unknown"}),
        json!({
            "cmd": "save",
            "username": "bob",
            "password": "p",
            "url": format!("https://{}.example", "a".repeat(256))
        }),
        json!({
            "cmd": "schedule_clipboard_clear",
            "digest": "not-a-sha256-digest",
            "delay_secs": 20
        }),
        json!({
            "cmd": "schedule_clipboard_clear",
            "digest": "a".repeat(64),
            "delay_secs": 0
        }),
    ];
    let responses = run_host_requests(&sb, &["--parent-window=99".to_string()], &requests);
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[0]["locked"], false);
    assert_eq!(responses[0]["count"], 2);
    assert!(responses[0]["remaining_seconds"].as_u64().unwrap() > 0);

    let list = responses[1]["items"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|item| item.get("password").is_none()));

    assert_eq!(responses[2]["ok"], true);
    assert_eq!(responses[2]["entry"]["username"], "alice");
    assert_eq!(responses[2]["entry"]["password"], "Secret!234");
    assert_eq!(responses[2]["entry"]["url"], "https://example.com");

    assert_eq!(responses[3]["ok"], true);
    assert_eq!(responses[3]["action"], "saved");
    assert_eq!(responses[3]["service"], "new-site.test");
    assert!(!responses[3].to_string().contains("Browser!Pass9"));

    assert_eq!(responses[4]["ok"], false);
    assert_eq!(responses[4]["code"], "conflict");
    assert!(!responses[4].to_string().contains("Whatever!123"));

    assert_eq!(responses[5]["ok"], true);
    assert_eq!(responses[5]["action"], "updated");
    assert_eq!(responses[5]["service"], "new-site.test");

    assert_list_three(&responses[6]);
    assert_eq!(responses[7]["entry"]["password"], "Rotated!Pass10");
    assert_eq!(responses[7]["entry"]["url"], "https://new-site.test/login");
    assert_eq!(responses[8]["code"], "not_found");
    assert_eq!(responses[9]["code"], "invalid_request");
    assert_eq!(responses[10]["code"], "invalid_request");
    assert_eq!(responses[11]["code"], "invalid_request");
    assert_eq!(responses[12]["code"], "invalid_request");
    assert_eq!(responses[13]["code"], "invalid_request");
    assert_eq!(responses[14]["code"], "invalid_request");

    // History and vault update persisted through the encrypted store.
    let paths = DataPaths::with_base(sb.wjd_home());
    let loaded = storage::load_vault_with_password(&paths, MASTER).unwrap();
    let entry = loaded.vault.entries.get("new-site.test").unwrap();
    assert_eq!(entry.username, "bob");
    assert_eq!(entry.password, "Rotated!Pass10");
    assert_eq!(entry.history.len(), 1);
    assert_eq!(entry.history[0].password, "Browser!Pass9");

    // --- locked vault ---------------------------------------------------
    assert!(sb
        .command(&["lock"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .status
        .success());
    let responses = run_host_requests(
        &sb,
        &[],
        &[
            json!({"cmd": "status"}),
            json!({"cmd": "list"}),
            json!({"cmd": "get", "service": "example.com"}),
            json!({"cmd": "save", "username": "u", "password": "Leak!1234", "url": "https://example.com"}),
        ],
    );
    assert_eq!(responses[0]["initialized"], true);
    assert_eq!(responses[0]["locked"], true);
    assert_eq!(responses[0]["remaining_seconds"], 0);
    assert!(responses[0].get("count").is_none());
    for response in &responses[1..] {
        assert_eq!(response["ok"], false);
        assert_eq!(response["code"], "locked");
        assert!(!response.to_string().contains("Leak!1234"));
        assert!(!response.to_string().contains("Secret!234"));
    }

    // --- Firefox origin arguments ----------------------------------------
    let firefox_manifest = sb
        .dir
        .path()
        .join("native-messaging-hosts")
        .join("com.wjd.password.firefox.json");
    let firefox_args = vec![
        firefox_manifest.to_string_lossy().into_owned(),
        FIREFOX_EXTENSION_ID.to_string(),
    ];
    let output = run_host_raw(&sb, &firefox_args, &frame_bytes(&json!({"cmd": "status"})));
    assert!(output.status.success());
    let frame = parse_frames(&output.stdout);
    assert_eq!(frame.len(), 1);
    assert_eq!(frame[0]["initialized"], true);
    assert_eq!(frame[0]["locked"], true);

    // --- rejected callers -------------------------------------------------
    for bad_args in [
        vec!["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_string()],
        vec![
            "chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj/".to_string(),
            "--other".to_string(),
        ],
        vec!["moz-extension://1234".to_string()],
        vec!["http://example.com".to_string()],
        vec![
            "relative/com.wjd.password.json".to_string(),
            FIREFOX_EXTENSION_ID.to_string(),
        ],
        vec![
            firefox_manifest.to_string_lossy().into_owned(),
            "wrong@example.com".to_string(),
        ],
    ] {
        let output = run_host_raw(&sb, &bad_args, &frame_bytes(&json!({"cmd": "status"})));
        assert!(!output.status.success(), "should reject {bad_args:?}");
        assert!(
            output.stdout.is_empty(),
            "rejected caller must get no frames"
        );
    }
    let output = run_host_raw(&sb, &["native-host".to_string()], &[]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    // --- framing / JSON errors --------------------------------------------
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (0u32.to_le_bytes().to_vec(), "Invalid message length"),
        (
            ((1024 * 1024 + 1) as u32).to_le_bytes().to_vec(),
            "Invalid message length",
        ),
        (vec![0x01, 0x02], "Truncated message header"),
        (
            {
                let mut bytes = 6u32.to_le_bytes().to_vec();
                bytes.extend_from_slice(b"abc");
                bytes
            },
            "Truncated message body",
        ),
        (
            {
                let body = b"not-json";
                let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
                bytes.extend_from_slice(body);
                bytes
            },
            "Invalid JSON message",
        ),
    ];
    for (bytes, expected) in cases {
        let output = run_host_raw(&sb, &[chrome_origin()], &bytes);
        assert!(
            output.status.success(),
            "protocol error should exit cleanly"
        );
        let frames = parse_frames(&output.stdout);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["ok"], false);
        assert_eq!(frames[0]["code"], "protocol_error");
        assert_eq!(frames[0]["message"], expected);
    }
}

fn assert_list_three(response: &Value) {
    assert_eq!(response["ok"], true);
    let items = response["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let saved = items
        .iter()
        .find(|item| item["name"] == "new-site.test")
        .unwrap();
    assert_eq!(saved["username"], "bob");
    assert_eq!(saved["url"], "https://new-site.test/login");
    assert!(saved.get("password").is_none());
}

#[test]
fn browser_build_install_status_uninstall() {
    let sb = Sandbox::new();

    // --- build extension folders ---------------------------------------
    let dist = sb.dir.path().join("dist");
    let built = sb.run_ok(
        &["browser", "build", "--output", dist.to_str().unwrap()],
        None,
    );
    assert!(built.contains("Browser extensions built"));
    let chrome_dir = dist.join("chrome");
    let firefox_dir = dist.join("firefox");
    for dir in [&chrome_dir, &firefox_dir] {
        for file in [
            "manifest.json",
            "compat.js",
            "background.js",
            "content.js",
            "popup.html",
            "popup.css",
            "popup.js",
        ] {
            assert!(
                dir.join(file).is_file(),
                "missing {}",
                dir.join(file).display()
            );
        }
    }
    let chrome: Value =
        serde_json::from_slice(&fs::read(chrome_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(chrome["manifest_version"], 3);
    assert_eq!(chrome["background"]["service_worker"], "background.js");
    assert!(chrome["key"].is_string());
    assert!(chrome.get("browser_specific_settings").is_none());
    assert_eq!(chrome["nativeMessaging"], Value::Null);
    let permissions: Vec<&str> = chrome["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(
        permissions,
        [
            "nativeMessaging",
            "activeTab",
            "scripting",
            "clipboardWrite"
        ]
    );
    assert!(chrome.get("host_permissions").is_none());
    assert!(chrome.get("content_scripts").is_none());
    let csp = chrome["content_security_policy"]["extension_pages"]
        .as_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("connect-src 'none'"));

    let firefox: Value =
        serde_json::from_slice(&fs::read(firefox_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(firefox["manifest_version"], 3);
    assert!(firefox.get("key").is_none());
    assert_eq!(
        firefox["background"]["scripts"],
        json!(["compat.js", "background.js"])
    );
    assert_eq!(
        firefox["browser_specific_settings"]["gecko"]["id"],
        FIREFOX_EXTENSION_ID
    );
    assert!(firefox["browser_specific_settings"]["gecko"]["strict_min_version"].is_string());
    assert_eq!(firefox["permissions"], chrome["permissions"]);
    assert!(firefox.get("host_permissions").is_none());
    assert!(firefox.get("content_scripts").is_none());

    // Embedded source avoids storage/network APIs and inline HTML injection.
    for dir in [&chrome_dir, &firefox_dir] {
        let all = ["compat.js", "background.js", "content.js", "popup.js"]
            .iter()
            .map(|file| fs::read_to_string(dir.join(file)).unwrap())
            .collect::<String>();
        for forbidden in [
            "chrome.storage",
            "browser.storage",
            "XMLHttpRequest",
            "fetch(",
            "eval(",
            "innerHTML",
        ] {
            assert!(
                !all.contains(forbidden),
                "extension source must not use {forbidden}"
            );
        }
        let background = fs::read_to_string(dir.join("background.js")).unwrap();
        let content = fs::read_to_string(dir.join("content.js")).unwrap();
        let popup = fs::read_to_string(dir.join("popup.js")).unwrap();
        assert!(background.contains("cmd: \"schedule_clipboard_clear\""));
        assert!(!background.contains("setTimeout"));
        assert!(!background.contains("wjdClearClipboard"));
        assert!(popup.contains("crypto.subtle.digest(\"SHA-256\""));
        assert!(popup.contains("type: \"wjdScheduleClipboardClear\""));
        assert!(content.contains("result = autofill(username, password);"));
        assert!(content.contains("} finally {"));
        assert!(!content.contains("wjdClearClipboard"));
        assert!(!content.contains("navigator.clipboard"));
    }

    // --- install for all browsers ---------------------------------------
    let installed = sb.run_ok(&["browser", "install", "--all"], None);
    assert!(installed.contains("Native messaging host installed"));
    assert!(installed.contains("com.wjd.password"));
    assert!(installed.contains("ndnoafheckiaomaloghjfafjaaaefjjj"));
    assert!(installed.contains(FIREFOX_EXTENSION_ID));
    assert!(installed.contains("Load unpacked"));
    assert!(installed.contains("Load Temporary Add-on"));
    assert!(installed.contains("wjd unlock --ttl 5"));

    let home = sb.home();
    let expected_manifests = vec![
        (
            "chrome",
            home.join(".config/google-chrome/NativeMessagingHosts/com.wjd.password.json"),
        ),
        (
            "chromium",
            home.join(".config/chromium/NativeMessagingHosts/com.wjd.password.json"),
        ),
        (
            "edge",
            home.join(".config/microsoft-edge/NativeMessagingHosts/com.wjd.password.json"),
        ),
        (
            "brave",
            home.join(
                ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.wjd.password.json",
            ),
        ),
        (
            "firefox",
            home.join(".mozilla/native-messaging-hosts/com.wjd.password.json"),
        ),
    ];
    let expected_exe = fs::canonicalize(BIN).unwrap();
    for (browser, path) in &expected_manifests {
        assert_private_file(path);
        let payload: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(payload["name"], "com.wjd.password");
        assert_eq!(payload["type"], "stdio");
        assert_eq!(payload["path"], expected_exe.to_string_lossy().as_ref());
        if *browser == "firefox" {
            assert_eq!(payload["allowed_extensions"], json!([FIREFOX_EXTENSION_ID]));
            assert!(payload.get("allowed_origins").is_none());
        } else {
            assert_eq!(
                payload["allowed_origins"],
                json!([format!("chrome-extension://{}/", chromium_extension_id())])
            );
            assert!(payload.get("allowed_extensions").is_none());
        }
    }
    assert!(sb
        .wjd_home()
        .join("extension/chrome/manifest.json")
        .is_file());
    assert!(sb
        .wjd_home()
        .join("extension/firefox/manifest.json")
        .is_file());

    // --- status -----------------------------------------------------------
    let status = sb.run_ok(&["browser", "status", "--all"], None);
    assert!(status.contains("Browser bridge"));
    assert!(status.contains("ndnoafheckiaomaloghjfafjaaaefjjj"));
    assert!(status.contains("firefox"));
    assert!(status.contains("installed"));
    assert!(!status.contains("not installed"));
    let firefox_status = sb.run_ok(&["browser", "status", "--browser", "firefox"], None);
    assert!(firefox_status.contains("firefox"));
    assert!(firefox_status.contains("installed"));
    assert!(!firefox_status.contains("google-chrome"));

    // --- doctor sees the installed bridge ---------------------------------
    let doctor = sb.run(&["doctor"], None);
    assert!(doctor.status.success());
    let doctor_text = stdout_text(&doctor);
    assert!(doctor_text.contains("Browser bridge manifests installed for 5 browser(s)."));

    // --- uninstall --------------------------------------------------------
    let uninstalled = sb.run_ok(&["browser", "uninstall", "--all"], None);
    assert!(uninstalled.contains("Removed 5"));
    for (_, path) in &expected_manifests {
        assert!(
            !path.exists(),
            "manifest should be removed: {}",
            path.display()
        );
    }

    // Selective install and validation errors.
    let selected = sb.run_ok(
        &[
            "browser",
            "install",
            "--browser",
            "chrome",
            "--browser",
            "firefox",
        ],
        None,
    );
    assert!(selected.contains("Chrome build"));
    assert!(expected_manifests[0].1.is_file());
    assert!(expected_manifests[4].1.is_file());
    assert!(!expected_manifests[1].1.exists());
    assert!(!expected_manifests[3].1.exists());
    let err = sb.run_err(&["browser", "install", "--browser", "opera"], None);
    assert!(err.contains("Unsupported browser"), "{err}");
    let removed = sb.run_ok(
        &[
            "browser",
            "uninstall",
            "--browser",
            "chrome",
            "--browser",
            "firefox",
        ],
        None,
    );
    assert!(removed.contains("Removed 2"));
    assert!(!expected_manifests[0].1.exists());
    assert!(!expected_manifests[4].1.exists());
}
