//! Embedded browser extension source and cross-browser build helpers.
//!
//! The extension lives in `extension/` at the repository root and is compiled
//! into the `wjd` binary. `wjd browser install` (and `wjd browser build`)
//! materialises separate Chromium and Firefox builds:
//!
//! * Chromium (Chrome, Chromium, Edge, Brave): Manifest V3 with a background
//!   `service_worker` and the pinned public `key` that fixes the extension ID.
//! * Firefox: Manifest V3 with `background.scripts`, a stable Gecko add-on ID
//!   in `browser_specific_settings.gecko.id`, and no Chromium-only `key` field.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::platform;

pub const NATIVE_HOST_NAME: &str = "com.wjd.password";
pub const FIREFOX_EXTENSION_ID: &str = "wjd-password@abdullh-alshref.github.io";

/// Public key (DER SubjectPublicKeyInfo, base64) embedded in the Chromium
/// manifest. The matching private key is intentionally not stored here;
/// unpacked extensions only need the public key to derive a stable ID.
pub const CHROMIUM_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArjfV/MGCb5xHCHvrN3ldosV/gwtEshwfSbUoQ9LrmnRG/bwd8UqRl3LhDD2Kace0i1n/6G3y3XCI0crcNyqXB57sHFcbLdeq9abwGFjEpR7qVuIHGv8jZf8H2scuY14HV3alr87WkyNquffxI/5+H0xzaf2BRRddN3ePqZhfh+mbTpvNdPs21S8iiDPTfgyhtcTwRO1WzMaOOO93aQvuYkVGO42rVf/C9WCc2FtlruI9ASIvE+OmdxDs/MKs1uvkTiZ4OlcLWYBACsF8ONGefkvo/rR2g9gfQeStxilNgPbc4SAs71HFIXoWQwhv2g6zqKfqdo4A3837gIHA8z6E7QIDAQAB";

const EXTENSION_SOURCE_FILES: &[(&str, &str)] = &[
    ("compat.js", include_str!("../extension/compat.js")),
    ("background.js", include_str!("../extension/background.js")),
    ("content.js", include_str!("../extension/content.js")),
    ("popup.html", include_str!("../extension/popup.html")),
    ("popup.css", include_str!("../extension/popup.css")),
    ("popup.js", include_str!("../extension/popup.js")),
    ("guide.html", include_str!("../extension/guide.html")),
    ("guide.css", include_str!("../extension/guide.css")),
    ("guide.js", include_str!("../extension/guide.js")),
];

/// Onboarding guide files materialised for standalone CLI/installer use.
const GUIDE_FILES: &[(&str, &str)] = &[
    ("guide.html", include_str!("../extension/guide.html")),
    ("guide.css", include_str!("../extension/guide.css")),
    ("guide.js", include_str!("../extension/guide.js")),
];

const EXTENSION_ICON_FILES: &[(&str, &[u8])] = &[
    (
        "icons/icon.svg",
        include_bytes!("../extension/icons/icon.svg"),
    ),
    (
        "icons/icon16.png",
        include_bytes!("../extension/icons/icon16.png"),
    ),
    (
        "icons/icon32.png",
        include_bytes!("../extension/icons/icon32.png"),
    ),
    (
        "icons/icon48.png",
        include_bytes!("../extension/icons/icon48.png"),
    ),
    (
        "icons/icon128.png",
        include_bytes!("../extension/icons/icon128.png"),
    ),
];

const MANIFEST_SOURCE: &str = include_str!("../extension/manifest.json");

/// Derive a Chromium extension ID from a base64 DER public key.
pub fn extension_id_from_public_key(public_key_b64: &str) -> std::result::Result<String, Error> {
    let der = BASE64
        .decode(public_key_b64.trim())
        .map_err(|_| Error::msg("Embedded extension public key is invalid."))?;
    let digest = Sha256::digest(&der);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(hex[..32]
        .chars()
        .map(|digit| char::from(b'a' + digit.to_digit(16).unwrap_or(0) as u8))
        .collect())
}

pub fn chromium_extension_id() -> &'static str {
    static ID: LazyLock<String> =
        LazyLock::new(|| extension_id_from_public_key(CHROMIUM_PUBLIC_KEY).unwrap_or_default());
    &ID
}

pub fn base_manifest() -> Result<Value> {
    let value: Value = serde_json::from_str(MANIFEST_SOURCE)
        .map_err(|_| Error::msg("Embedded extension manifest is invalid JSON."))?;
    if !value.is_object() || value.get("manifest_version").and_then(Value::as_u64) != Some(3) {
        return Err(Error::msg(
            "Embedded extension manifest must be a Manifest V3 object.",
        ));
    }
    Ok(value)
}

fn chromium_manifest(base: &Value) -> Result<String> {
    let mut manifest = base.clone();
    let object = manifest
        .as_object_mut()
        .ok_or_else(|| Error::msg("Extension manifest must be an object."))?;
    object.insert(
        "background".to_string(),
        json!({"service_worker": "background.js"}),
    );
    object.remove("browser_specific_settings");
    serde_json::to_string_pretty(&manifest)
        .map(|text| format!("{text}\n"))
        .map_err(Error::from)
}

fn firefox_manifest(base: &Value) -> Result<String> {
    let mut manifest = base.clone();
    let object = manifest
        .as_object_mut()
        .ok_or_else(|| Error::msg("Extension manifest must be an object."))?;
    object.remove("key");
    object.insert(
        "background".to_string(),
        json!({"scripts": ["compat.js", "background.js"]}),
    );
    let mut settings = object
        .get("browser_specific_settings")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !settings.is_object() {
        settings = json!({});
    }
    let settings_object = settings
        .as_object_mut()
        .ok_or_else(|| Error::msg("Firefox browser_specific_settings must be an object."))?;
    let mut gecko = settings_object
        .get("gecko")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !gecko.is_object() {
        gecko = json!({});
    }
    let gecko_object = gecko
        .as_object_mut()
        .ok_or_else(|| Error::msg("Firefox gecko settings must be an object."))?;
    gecko_object.insert("id".to_string(), json!(FIREFOX_EXTENSION_ID));
    gecko_object
        .entry("strict_min_version".to_string())
        .or_insert_with(|| json!("109.0"));
    settings_object.insert("gecko".to_string(), gecko);
    object.insert("browser_specific_settings".to_string(), settings);
    serde_json::to_string_pretty(&manifest)
        .map(|text| format!("{text}\n"))
        .map_err(Error::from)
}

#[derive(Debug)]
pub struct ExtensionBuilds {
    pub chrome: PathBuf,
    pub firefox: PathBuf,
}

fn write_build(target: &Path, manifest: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(Error::msg(format!(
                "Refusing to write extension build through symbolic link: {}",
                target.display()
            )));
        }
        if meta.is_dir() {
            fs::remove_dir_all(target)?;
        } else {
            return Err(Error::msg(format!(
                "Extension build target is not a directory: {}",
                target.display()
            )));
        }
    }
    // `write_public_file` creates missing directories component-by-component
    // without following symlinked intermediate paths.
    for (name, content) in EXTENSION_SOURCE_FILES {
        platform::write_public_file(&target.join(name), content.as_bytes())?;
    }
    for (name, content) in EXTENSION_ICON_FILES {
        platform::write_public_file(&target.join(name), content)?;
    }
    platform::write_public_file(&target.join("manifest.json"), manifest.as_bytes())?;
    Ok(())
}

/// Build the Chromium and Firefox extension folders beneath `output_dir`.
pub fn build_extensions(output_dir: &Path) -> Result<ExtensionBuilds> {
    let base = base_manifest()?;
    let chrome_manifest = chromium_manifest(&base)?;
    let firefox_manifest = firefox_manifest(&base)?;
    let chrome = output_dir.join("chrome");
    let firefox = output_dir.join("firefox");
    write_build(&chrome, &chrome_manifest)?;
    write_build(&firefox, &firefox_manifest)?;
    Ok(ExtensionBuilds { chrome, firefox })
}

/// Write the standalone offline guide files into `target_dir` and return the
/// path to `guide.html`. The directory is created as a private directory and
/// symbolic-link targets are rejected by the underlying write helpers.
pub fn write_guide_files(target_dir: &Path) -> Result<PathBuf> {
    platform::secure_create_dir_all(target_dir)?;
    for (name, content) in GUIDE_FILES {
        platform::write_public_file(&target_dir.join(name), content.as_bytes())?;
    }
    Ok(target_dir.join("guide.html"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_stable_chromium_id() {
        assert_eq!(chromium_extension_id(), "ndnoafheckiaomaloghjfafjaaaefjjj");
        assert_eq!(chromium_extension_id().len(), 32);
        assert!(chromium_extension_id()
            .chars()
            .all(|ch| ('a'..='p').contains(&ch)));
    }

    #[test]
    fn builds_browser_specific_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let builds = build_extensions(dir.path()).unwrap();
        let chrome: Value =
            serde_json::from_slice(&fs::read(builds.chrome.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(chrome["background"]["service_worker"], "background.js");
        assert!(chrome.get("key").is_some());
        assert!(chrome.get("browser_specific_settings").is_none());

        let firefox: Value =
            serde_json::from_slice(&fs::read(builds.firefox.join("manifest.json")).unwrap())
                .unwrap();
        assert!(firefox.get("key").is_none());
        assert_eq!(
            firefox["browser_specific_settings"]["gecko"]["id"],
            FIREFOX_EXTENSION_ID
        );
        assert_eq!(
            firefox["background"]["scripts"],
            json!(["compat.js", "background.js"])
        );
        let expected_icons = json!({
            "16": "icons/icon16.png",
            "32": "icons/icon32.png",
            "48": "icons/icon48.png",
            "128": "icons/icon128.png"
        });
        for (manifest, browser) in [(&chrome, "chromium"), (&firefox, "firefox")] {
            let mut permissions: Vec<&str> = manifest["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect();
            permissions.sort_unstable();
            assert_eq!(
                permissions,
                [
                    "activeTab",
                    "clipboardWrite",
                    "nativeMessaging",
                    "scripting"
                ],
                "{browser} permissions"
            );
            assert!(manifest.get("host_permissions").is_none());
            assert!(manifest.get("optional_permissions").is_none());
            assert!(manifest.get("content_scripts").is_none());
            assert!(manifest.get("web_accessible_resources").is_none());
            assert!(manifest.get("externally_connectable").is_none());
            assert_eq!(manifest["icons"], expected_icons, "{browser} icons");
            assert_eq!(
                manifest["action"]["default_icon"], expected_icons,
                "{browser} action icons"
            );
            let csp = manifest["content_security_policy"]["extension_pages"]
                .as_str()
                .unwrap();
            assert!(csp.contains("default-src 'self'"));
            assert!(csp.contains("connect-src 'none'"));
            assert!(csp.contains("script-src 'self'"));
            assert!(csp.contains("img-src 'self'"));
            assert!(!csp.contains("data:"));
            assert!(!csp.contains("unsafe-inline"));
            assert!(!csp.contains("unsafe-eval"));
            assert!(!csp.contains("http:"));
            assert!(!csp.contains("https:"));
        }
        for build in [&builds.chrome, &builds.firefox] {
            for file in [
                "compat.js",
                "background.js",
                "content.js",
                "popup.html",
                "popup.css",
                "popup.js",
                "guide.html",
                "guide.css",
                "guide.js",
                "manifest.json",
                "icons/icon.svg",
                "icons/icon16.png",
                "icons/icon32.png",
                "icons/icon48.png",
                "icons/icon128.png",
            ] {
                assert!(build.join(file).is_file(), "missing {file}");
            }
            for (name, content) in EXTENSION_ICON_FILES {
                assert_eq!(
                    fs::read(build.join(name)).unwrap().as_slice(),
                    *content,
                    "built icon bytes must match embedded source: {name}"
                );
            }
        }
    }

    #[test]
    fn embedded_icon_assets_match_checksums_and_have_no_metadata() {
        let expected = [
            (
                "icons/icon.svg",
                "c5ce1acec6816fbd0d2acf8aa5107e495eca52d07689005f9833af7bb839c700",
            ),
            (
                "icons/icon16.png",
                "f5ea4278e18fa19b7ccf625ba6d975bab520d97821f79fc7a97420a928ec5a02",
            ),
            (
                "icons/icon32.png",
                "f2de2456dbe5a6423674d2a55fc258197c0dccdd48759cedaf82d72276f3cd61",
            ),
            (
                "icons/icon48.png",
                "074314fd17dacd851e582ff87bdd1af494a0154898b8be5dc8e5f894328490b3",
            ),
            (
                "icons/icon128.png",
                "222163214d37c0c0b26613129c12d5a9c0246e483c1c169a6158b5f55732f18b",
            ),
        ];
        assert_eq!(EXTENSION_ICON_FILES.len(), expected.len());
        for (name, expected_hash) in expected {
            let (_, bytes) = EXTENSION_ICON_FILES
                .iter()
                .find(|(file, _)| *file == name)
                .unwrap_or_else(|| panic!("missing embedded icon {name}"));
            let digest = Sha256::digest(bytes);
            let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hash, expected_hash, "checksum mismatch for {name}");
        }

        let svg = include_str!("../extension/icons/icon.svg");
        let svg_lower = svg.to_ascii_lowercase();
        for color in ["#0b0d0c", "#0f241b", "#5c3a21"] {
            assert!(svg.contains(color), "SVG missing brand color {color}");
        }
        assert_eq!(svg.matches("http://").count(), 1);
        assert!(svg.contains("xmlns=\"http://www.w3.org/2000/svg\""));
        for forbidden in [
            "https://",
            "<script",
            "<metadata",
            "<image",
            "<foreignobject",
            "<style",
            "<use",
            "href=",
            "url(",
            "@import",
            "data:",
            "onload",
            "onerror",
            "<!--",
        ] {
            assert!(
                !svg_lower.contains(forbidden),
                "SVG must not contain {forbidden}"
            );
        }

        for (name, bytes) in EXTENSION_ICON_FILES {
            if !name.ends_with(".png") {
                continue;
            }
            let expected_size: u32 = name
                .trim_start_matches("icons/icon")
                .trim_end_matches(".png")
                .parse()
                .unwrap();
            verify_png(name, bytes, expected_size);
        }

        let dir = tempfile::tempdir().unwrap();
        let builds = build_extensions(dir.path()).unwrap();
        for build in [&builds.chrome, &builds.firefox] {
            for (name, content) in EXTENSION_ICON_FILES {
                assert_eq!(
                    fs::read(build.join(name)).unwrap().as_slice(),
                    *content,
                    "built asset mismatch for {name}"
                );
            }
        }
    }

    #[test]
    fn popup_palette_is_accessible_and_fully_offline() {
        let css = include_str!("../extension/popup.css");
        let html = include_str!("../extension/popup.html");
        assert_eq!(css_color(css, "--obsidian"), "#0b0d0c");
        assert_eq!(css_color(css, "--forest"), "#0f241b");
        assert_eq!(css_color(css, "--brown"), "#5c3a21");
        assert_eq!(css_color(css, "--bg"), "#0b0d0c");
        assert_eq!(css_color(css, "--panel"), "#0f241b");

        for (fg, bg) in [
            ("--text", "--bg"),
            ("--text", "--panel"),
            ("--text", "--panel-2"),
            ("--muted", "--bg"),
            ("--muted", "--panel"),
            ("--muted", "--panel-2"),
            ("--accent", "--bg"),
            ("--accent", "--panel"),
            ("--green", "--panel"),
            ("--red", "--panel"),
            ("--amber", "--panel"),
        ] {
            let ratio = contrast_ratio(&css_color(css, fg), &css_color(css, bg));
            assert!(
                ratio >= 4.5,
                "{fg} on {bg} contrast {ratio:.2} is below WCAG AA 4.5:1"
            );
        }
        assert!(contrast_ratio("#0b0d0c", "#c79a63") >= 4.5);
        assert!(contrast_ratio("#ffb4ab", "#5c3a21") >= 4.5);
        assert!(contrast_ratio("#0b0d0c", "#e7c36a") >= 4.5);
        assert!(css.contains("color: #ffb4ab;"));
        assert!(css.contains("background: var(--brown);"));

        for forbidden in [
            "http://",
            "https://",
            "@import",
            "url(",
            "@font-face",
            "data:",
        ] {
            assert!(
                !css.contains(forbidden),
                "popup.css must not contain remote/embedded asset reference {forbidden}"
            );
        }
        for forbidden in ["http://", "https://", "data:", "//"] {
            assert!(
                !html.contains(forbidden),
                "popup.html must not contain remote/embedded reference {forbidden}"
            );
        }
        assert!(html.contains("src=\"icons/icon32.png\""));
        assert!(!html.contains("style="));
        assert!(!html.contains("onclick="));
    }

    #[test]
    fn icon_generator_script_is_path_safe_and_offline() {
        let script = include_str!("../scripts/generate_icons.py");
        for required in [
            "ROOT = Path(__file__).resolve().parent.parent",
            "ICON_DIR = ROOT / \"extension\" / \"icons\"",
            "if name not in ICON_NAMES:",
            "if ICON_DIR.is_symlink() or (ICON_DIR.exists() and not ICON_DIR.is_dir()):",
            "if path.is_symlink():",
            "if path.resolve().parent != icon_dir:",
            "os.O_NOFOLLOW",
            "os.open(path, flags, 0o644)",
            "safe_write(safe_output_path(",
        ] {
            assert!(
                script.contains(required),
                "generator missing safety check: {required}"
            );
        }
        // The only permitted URL-like string is the required SVG XML namespace.
        let script_without_svg_namespace =
            script.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
        for forbidden in [
            "sys.argv",
            "os.environ",
            "import urllib",
            "import requests",
            "import socket",
            "import subprocess",
            "shell=True",
            "eval(",
            "exec(",
            "http://",
            "https://",
            "write_bytes(",
            "write_text(",
        ] {
            assert!(
                !script_without_svg_namespace.contains(forbidden),
                "generator must not contain {forbidden}"
            );
        }
    }

    #[test]
    fn embedded_source_has_strict_csp_and_no_storage_apis() {
        let base = base_manifest().unwrap();
        let csp = base["content_security_policy"]["extension_pages"]
            .as_str()
            .unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("img-src 'self'"));
        assert!(!csp.contains("data:"));
        let combined = EXTENSION_SOURCE_FILES
            .iter()
            .map(|(_, content)| *content)
            .collect::<String>();
        for forbidden in [
            "chrome.storage",
            "browser.storage",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "document.cookie",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "postMessage",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "sendBeacon",
            "console.",
            "debugger",
        ] {
            assert!(
                !combined.contains(forbidden),
                "extension source must not contain {forbidden}"
            );
        }
    }

    #[test]
    fn embedded_source_enforces_origin_and_sender_checks() {
        let background = include_str!("../extension/background.js");
        let content = include_str!("../extension/content.js");
        let popup = include_str!("../extension/popup.js");
        let compat = include_str!("../extension/compat.js");
        assert!(background.contains("function isExtensionPageSender(sender)"));
        assert!(background.contains("sender.tab"));
        assert!(background.contains("sender.id !== runtimeId"));
        assert!(background.contains("sender.url.startsWith(baseUrl)"));
        assert!(background.contains("const MESSAGE_SCHEMAS"));
        assert!(background.contains("function hasOnlyFields"));
        assert!(background.contains("const NATIVE_SCHEMAS"));
        assert!(background.contains("frameId: 0"));
        assert!(background.contains("wipePassword(response)"));
        assert!(background.contains("wipePassword(value, seen)"));
        assert!(background.contains("siteOrigin(entry.url) !== origin"));
        assert!(background.contains("siteOrigin(await tabUrl(tabId)) !== origin"));
        assert!(background
            .contains("const payload = { type: \"wjdAutofill\", username, password, origin }"));
        assert!(content.contains("function isValidAutofillMessage"));
        assert!(content.contains("sender.id !== api.runtime.id"));
        assert!(content.contains("expectedOrigin !== actualOrigin"));
        assert!(content.contains("window.top !== window"));
        assert!(content.contains("siteOrigin(window.location.href)"));
        assert!(content.contains("result = autofill(username, password);"));
        assert!(content.contains("} finally {"));
        assert!(!content.contains("wjdClearClipboard"));
        assert!(!content.contains("navigator.clipboard"));
        assert!(
            compat.contains("options === undefined ? [tabId, message] : [tabId, message, options]")
        );
        assert!(background.contains("cmd: \"schedule_clipboard_clear\""));
        assert!(background.contains("scheduleClipboardClear(digest, delayMs)"));
        assert!(!background.contains("setTimeout"));
        assert!(!background.contains("wjdClearClipboard"));
        assert!(popup.contains("crypto.subtle.digest(\"SHA-256\""));
        assert!(popup.contains("type: \"wjdScheduleClipboardClear\""));
        assert!(popup.contains("value = \"\";"));
        assert!(popup.contains("clipboard auto-clear unavailable"));
        assert!(popup.contains("siteOrigin(item.url)"));
        for source in [background, content, popup, compat] {
            assert!(!source.contains("siteHost"));
            assert!(!source.contains("sameSite"));
        }
    }

    #[test]
    fn onboarding_guide_is_offline_csp_safe_and_embeddable() {
        let html = include_str!("../extension/guide.html");
        let css = include_str!("../extension/guide.css");
        let js = include_str!("../extension/guide.js");

        assert!(html.contains("<link rel=\"stylesheet\" href=\"guide.css\">"));
        assert!(html.contains("<script src=\"guide.js\" defer></script>"));
        assert!(html.contains("id=\"copy-status\""));
        assert!(html.contains("wjd init"));
        assert!(html.contains("wjd add github --gen"));
        assert!(html.contains("wjd get github"));
        assert!(html.contains("wjd unlock --ttl 5"));
        assert!(html.contains("wjd lock"));
        assert!(html.contains("wjd doctor"));
        assert!(html.contains("wjd browser install"));
        assert!(html.contains("Argon2id"));
        assert!(html.contains("AES-256-GCM"));
        assert!(html.contains("HKDF-SHA256"));
        assert!(html.contains("master password"));

        for source in [html, css, js] {
            for forbidden in [
                "http://",
                "https://",
                "@import",
                "@font-face",
                "url(",
                "data:",
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "new Function",
                "XMLHttpRequest",
                "fetch(",
                "WebSocket",
                "localStorage",
                "sessionStorage",
                "indexedDB",
                "chrome.storage",
                "browser.storage",
                "console.",
                "debugger",
            ] {
                assert!(
                    !source.contains(forbidden),
                    "guide asset must not contain {forbidden}"
                );
            }
        }
        assert!(!html.contains("style="));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<style"));
        assert!(js.contains("textContent"));
        assert!(js.contains("navigator.clipboard.writeText"));

        let dir = tempfile::tempdir().unwrap();
        let guide_dir = dir.path().join("guide");
        let path = write_guide_files(&guide_dir).unwrap();
        assert_eq!(path, guide_dir.join("guide.html"));
        for (name, content) in GUIDE_FILES {
            assert_eq!(
                fs::read(guide_dir.join(name)).unwrap(),
                content.as_bytes(),
                "materialized guide mismatch for {name}"
            );
        }
        let builds = build_extensions(&dir.path().join("ext")).unwrap();
        for build in [&builds.chrome, &builds.firefox] {
            for (name, content) in GUIDE_FILES {
                assert_eq!(
                    fs::read(build.join(name)).unwrap(),
                    content.as_bytes(),
                    "built guide mismatch for {name}"
                );
            }
        }
        // Guide materialization must reject a symlinked directory target.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.path().join("real-guide");
            fs::create_dir_all(&real).unwrap();
            let link = dir.path().join("guide-link");
            symlink(&real, &link).unwrap();
            assert!(write_guide_files(&link).is_err());

            // Symlinked parent components are rejected for both guide and
            // extension builds; nothing is written to the real target.
            let real_parent = dir.path().join("real-parent");
            fs::create_dir_all(&real_parent).unwrap();
            let parent_link = dir.path().join("parent-link");
            symlink(&real_parent, &parent_link).unwrap();
            assert!(write_guide_files(&parent_link.join("guide")).is_err());
            assert!(!real_parent.join("guide").exists());
            assert!(build_extensions(&parent_link.join("ext")).is_err());
            assert!(!real_parent.join("ext").exists());
        }
    }

    fn verify_png(name: &str, bytes: &[u8], expected_size: u32) {
        assert!(
            bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "{name} must have a PNG signature"
        );
        let mut offset = 8;
        let mut chunks = Vec::new();
        let mut saw_iend = false;
        while offset < bytes.len() {
            assert!(offset + 12 <= bytes.len(), "{name} has a truncated chunk");
            let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let kind = &bytes[offset + 4..offset + 8];
            let data_start = offset + 8;
            let data_end = data_start + length;
            assert!(
                data_end + 4 <= bytes.len(),
                "{name} chunk data extends past EOF"
            );
            let stored_crc = u32::from_be_bytes(bytes[data_end..data_end + 4].try_into().unwrap());
            let mut crc = 0xFFFF_FFFFu32;
            for byte in &bytes[offset + 4..data_end] {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            crc ^= 0xFFFF_FFFF;
            assert_eq!(crc, stored_crc, "{name} chunk CRC mismatch");
            let kind_text = std::str::from_utf8(kind).unwrap();
            chunks.push(kind_text);
            if kind == b"IHDR" {
                assert_eq!(length, 13, "{name} IHDR length");
                let width =
                    u32::from_be_bytes(bytes[data_start..data_start + 4].try_into().unwrap());
                let height =
                    u32::from_be_bytes(bytes[data_start + 4..data_start + 8].try_into().unwrap());
                assert_eq!(
                    (width, height),
                    (expected_size, expected_size),
                    "{name} size"
                );
                assert_eq!(bytes[data_start + 8], 8, "{name} bit depth");
                assert_eq!(bytes[data_start + 9], 6, "{name} RGBA color type");
                assert_eq!(bytes[data_start + 10], 0, "{name} compression");
                assert_eq!(bytes[data_start + 11], 0, "{name} filter");
                assert_eq!(bytes[data_start + 12], 0, "{name} interlace");
            }
            if kind == b"IEND" {
                assert_eq!(length, 0, "{name} IEND must be empty");
                saw_iend = true;
            }
            offset = data_end + 4;
        }
        assert_eq!(offset, bytes.len(), "{name} has trailing bytes");
        assert!(saw_iend, "{name} missing IEND");
        assert_eq!(
            chunks,
            vec!["IHDR", "IDAT", "IEND"],
            "{name} must not contain metadata/ancillary chunks"
        );
    }

    fn css_color(css: &str, variable: &str) -> String {
        let prefix = format!("{variable}:");
        let line = css
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("missing CSS variable {variable}"));
        let value = line[prefix.len()..].trim().trim_end_matches(';').trim();
        if let Some(inner) = value.strip_prefix("var(") {
            let nested = inner.trim_end_matches(')').trim();
            return css_color(css, nested);
        }
        value.to_string()
    }

    fn hex_rgb(hex: &str) -> (f64, f64, f64) {
        let hex = hex.trim_start_matches('#');
        assert_eq!(hex.len(), 6, "expected #rrggbb color, got {hex}");
        let parse = |range: std::ops::Range<usize>| {
            u8::from_str_radix(&hex[range], 16).unwrap() as f64 / 255.0
        };
        (parse(0..2), parse(2..4), parse(4..6))
    }

    fn relative_luminance(hex: &str) -> f64 {
        let (red, green, blue) = hex_rgb(hex);
        let channel = |value: f64| {
            if value <= 0.03928 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)
    }

    fn contrast_ratio(first: &str, second: &str) -> f64 {
        let first = relative_luminance(first);
        let second = relative_luminance(second);
        let (lighter, darker) = if first >= second {
            (first, second)
        } else {
            (second, first)
        };
        (lighter + 0.05) / (darker + 0.05)
    }
}
