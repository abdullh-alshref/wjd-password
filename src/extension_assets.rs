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
    let settings_object = settings.as_object_mut().expect("settings is an object");
    let mut gecko = settings_object
        .get("gecko")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !gecko.is_object() {
        gecko = json!({});
    }
    let gecko_object = gecko.as_object_mut().expect("gecko is an object");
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
    if target.exists() {
        fs::remove_dir_all(target)?;
    }
    fs::create_dir_all(target)?;
    for (name, content) in EXTENSION_SOURCE_FILES {
        platform::write_public_file(&target.join(name), content.as_bytes())?;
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
            assert!(manifest.get("content_scripts").is_none());
        }
        for build in [&builds.chrome, &builds.firefox] {
            for file in [
                "compat.js",
                "background.js",
                "content.js",
                "popup.html",
                "popup.css",
                "popup.js",
                "manifest.json",
            ] {
                assert!(build.join(file).is_file(), "missing {file}");
            }
        }
    }

    #[test]
    fn embedded_source_has_strict_csp_and_no_storage_apis() {
        let base = base_manifest().unwrap();
        let csp = base["content_security_policy"]["extension_pages"]
            .as_str()
            .unwrap();
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("script-src 'self'"));
        let combined = EXTENSION_SOURCE_FILES
            .iter()
            .map(|(_, content)| *content)
            .collect::<String>();
        assert!(!combined.contains("chrome.storage"));
        assert!(!combined.contains("browser.storage"));
        assert!(!combined.contains("innerHTML"));
        assert!(!combined.contains("fetch("));
        assert!(!combined.contains("XMLHttpRequest"));
        assert!(!combined.contains("eval("));
    }

    #[test]
    fn embedded_source_enforces_origin_and_sender_checks() {
        let background = include_str!("../extension/background.js");
        let content = include_str!("../extension/content.js");
        let popup = include_str!("../extension/popup.js");
        assert!(background.contains("function isExtensionPageSender(sender)"));
        assert!(background.contains("sender.tab"));
        assert!(background.contains("siteOrigin(entry.url) !== origin"));
        assert!(background.contains("siteOrigin(await tabUrl(tabId)) !== origin"));
        assert!(background
            .contains("const payload = { type: \"wjdAutofill\", username, password, origin }"));
        assert!(content.contains("expectedOrigin !== actualOrigin"));
        assert!(content.contains("siteOrigin(window.location.href)"));
        assert!(content.contains("result = autofill(username, password);"));
        assert!(content.contains("} finally {"));
        assert!(!content.contains("wjdClearClipboard"));
        assert!(!content.contains("navigator.clipboard"));
        assert!(background.contains("cmd: \"schedule_clipboard_clear\""));
        assert!(background.contains("scheduleClipboardClear(message.digest, message.delayMs)"));
        assert!(!background.contains("setTimeout"));
        assert!(!background.contains("wjdClearClipboard"));
        assert!(popup.contains("crypto.subtle.digest(\"SHA-256\""));
        assert!(popup.contains("type: \"wjdScheduleClipboardClear\""));
        assert!(popup.contains("value = \"\";"));
        assert!(popup.contains("siteOrigin(item.url)"));
        for source in [background, content, popup] {
            assert!(!source.contains("siteHost"));
            assert!(!source.contains("sameSite"));
        }
    }
}
