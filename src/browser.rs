//! Native messaging host installation and browser manifest management.
//!
//! Communication stays strictly local over stdin/stdout. Every browser
//! manifest allow-lists only the pinned Chromium extension origin or the
//! declared Firefox add-on ID, and the `wjd` binary independently validates
//! its caller arguments before serving frames.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::extension_assets::{
    build_extensions, chromium_extension_id, ExtensionBuilds, CHROMIUM_PUBLIC_KEY,
    FIREFOX_EXTENSION_ID, NATIVE_HOST_NAME,
};
use crate::platform;
use crate::storage::DataPaths;

pub const BROWSERS: [&str; 5] = ["chrome", "chromium", "edge", "brave", "firefox"];
const CHROMIUM_BROWSERS: [&str; 4] = ["chrome", "chromium", "edge", "brave"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
}

pub fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    }
}

/// Expand `all` and deduplicate browser names while preserving order.
pub fn normalize_browsers(selected: &[String]) -> Result<Vec<String>> {
    let mut result: Vec<String> = Vec::new();
    for raw in selected {
        let key = raw.trim().to_ascii_lowercase();
        if key == "all" {
            for browser in BROWSERS {
                if !result.iter().any(|item| item == browser) {
                    result.push(browser.to_string());
                }
            }
            continue;
        }
        if !BROWSERS.contains(&key.as_str()) {
            return Err(Error::msg(format!(
                "Unsupported browser: {raw}. Choose from: {}",
                BROWSERS.join(", ")
            )));
        }
        if !result.iter().any(|item| item == &key) {
            result.push(key);
        }
    }
    Ok(result)
}

pub fn manifest_filename(browser: &str, platform: Platform) -> String {
    if platform == Platform::Windows && browser == "firefox" {
        format!("{NATIVE_HOST_NAME}.firefox.json")
    } else {
        format!("{NATIVE_HOST_NAME}.json")
    }
}

fn browser_config_root(browser: &str, home: &Path, platform: Platform) -> PathBuf {
    match platform {
        Platform::Windows => home.join(".wjd_pass").join("native_host"),
        Platform::MacOs => {
            let relative: &[&str] = match browser {
                "chrome" => &["Library", "Application Support", "Google", "Chrome"],
                "chromium" => &["Library", "Application Support", "Chromium"],
                "edge" => &["Library", "Application Support", "Microsoft Edge"],
                "brave" => &[
                    "Library",
                    "Application Support",
                    "BraveSoftware",
                    "Brave-Browser",
                ],
                _ => &["Library", "Application Support", "Mozilla"],
            };
            relative
                .iter()
                .fold(home.to_path_buf(), |path, part| path.join(part))
        }
        Platform::Linux => {
            let relative: &[&str] = match browser {
                "chrome" => &[".config", "google-chrome"],
                "chromium" => &[".config", "chromium"],
                "edge" => &[".config", "microsoft-edge"],
                "brave" => &[".config", "BraveSoftware", "Brave-Browser"],
                _ => &[".mozilla"],
            };
            relative
                .iter()
                .fold(home.to_path_buf(), |path, part| path.join(part))
        }
    }
}

/// Where a browser reads its native messaging manifest.
pub fn manifest_path(browser: &str, home: &Path, platform: Platform) -> PathBuf {
    let root = browser_config_root(browser, home, platform);
    let filename = manifest_filename(browser, platform);
    if platform == Platform::Windows {
        return root.join(filename);
    }
    let subdir = if browser == "firefox" {
        if platform == Platform::MacOs {
            "NativeMessagingHosts"
        } else {
            "native-messaging-hosts"
        }
    } else {
        "NativeMessagingHosts"
    };
    root.join(subdir).join(filename)
}

pub fn manifest_payload(executable: &Path, browser: &str) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("name".to_string(), json!(NATIVE_HOST_NAME));
    object.insert(
        "description".to_string(),
        json!("wjd password local native messaging host"),
    );
    object.insert(
        "path".to_string(),
        json!(executable.to_string_lossy().into_owned()),
    );
    object.insert("type".to_string(), json!("stdio"));
    if browser == "firefox" {
        object.insert(
            "allowed_extensions".to_string(),
            json!([FIREFOX_EXTENSION_ID]),
        );
    } else {
        object.insert(
            "allowed_origins".to_string(),
            json!([format!("chrome-extension://{}/", chromium_extension_id())]),
        );
    }
    Value::Object(object)
}

fn current_executable() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

fn extension_build_root(paths: &DataPaths) -> PathBuf {
    paths.data_dir.join("extension")
}

fn write_manifest(path: &Path, payload: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(payload)?;
    bytes.push(b'\n');
    platform::atomic_write_private(path, &bytes, false)?;
    Ok(())
}

fn manifest_matches(path: &Path, executable: &Path, browser: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(payload) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let expected_path = executable.to_string_lossy();
    if payload.get("name").and_then(Value::as_str) != Some(NATIVE_HOST_NAME)
        || payload.get("type").and_then(Value::as_str) != Some("stdio")
        || payload.get("path").and_then(Value::as_str) != Some(expected_path.as_ref())
    {
        return false;
    }
    if browser == "firefox" {
        let allowed = payload
            .get("allowed_extensions")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<&str>>()
            })
            .unwrap_or_default();
        allowed == [FIREFOX_EXTENSION_ID] && payload.get("allowed_origins").is_none()
    } else {
        let expected = format!("chrome-extension://{}/", chromium_extension_id());
        let allowed = payload
            .get("allowed_origins")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<&str>>()
            })
            .unwrap_or_default();
        allowed == [expected.as_str()] && payload.get("allowed_extensions").is_none()
    }
}

#[derive(Debug)]
pub struct InstallReport {
    pub name: String,
    pub executable: PathBuf,
    pub extension_id: String,
    pub firefox_extension_id: String,
    pub extension_dirs: ExtensionBuilds,
    pub manifests: Vec<(String, PathBuf)>,
    pub selected: Vec<String>,
}

pub fn install_native_host(paths: &DataPaths) -> Result<InstallReport> {
    install_native_host_for_browsers(paths, None, platform::home_dir(), current_platform())
}

/// Install extension builds and native-host manifests for the selected
/// browsers (defaults to every supported browser).
pub fn install_native_host_for_browsers(
    paths: &DataPaths,
    selected: Option<Vec<String>>,
    home: PathBuf,
    platform: Platform,
) -> Result<InstallReport> {
    let selected = match selected {
        Some(items) if !items.is_empty() => normalize_browsers(&items)?,
        _ => BROWSERS.iter().map(ToString::to_string).collect(),
    };
    let executable = current_executable()?;
    paths.ensure_data_dir()?;
    let builds = build_extensions(&extension_build_root(paths))?;

    let mut manifests: Vec<(String, PathBuf)> = Vec::new();
    match platform {
        Platform::Windows => {
            let shared_root = home.join(".wjd_pass").join("native_host");
            platform::secure_create_dir_all(&shared_root)?;
            let chromium_selected: Vec<&String> = selected
                .iter()
                .filter(|browser| CHROMIUM_BROWSERS.contains(&browser.as_str()))
                .collect();
            if !chromium_selected.is_empty() {
                let path = manifest_path("chrome", &home, platform);
                write_manifest(&path, &manifest_payload(&executable, "chrome"))?;
                for browser in chromium_selected {
                    register_windows(browser, "chrome", &path)?;
                    manifests.push((browser.clone(), path.clone()));
                }
            }
            if selected.iter().any(|browser| browser == "firefox") {
                let path = manifest_path("firefox", &home, platform);
                write_manifest(&path, &manifest_payload(&executable, "firefox"))?;
                register_windows("firefox", "firefox", &path)?;
                manifests.push(("firefox".to_string(), path));
            }
        }
        _ => {
            for browser in &selected {
                let path = manifest_path(browser, &home, platform);
                write_manifest(&path, &manifest_payload(&executable, browser))?;
                manifests.push((browser.clone(), path));
            }
        }
    }

    Ok(InstallReport {
        name: NATIVE_HOST_NAME.to_string(),
        executable,
        extension_id: chromium_extension_id().to_string(),
        firefox_extension_id: FIREFOX_EXTENSION_ID.to_string(),
        extension_dirs: builds,
        manifests,
        selected,
    })
}

#[derive(Debug)]
pub struct BrowserStatus {
    pub browser: String,
    pub manifest: PathBuf,
    pub installed: bool,
}

#[derive(Debug)]
pub struct HostStatus {
    pub name: String,
    pub extension_id: String,
    pub firefox_extension_id: String,
    pub extension_dirs: ExtensionBuilds,
    pub executable: PathBuf,
    pub browsers: Vec<BrowserStatus>,
}

pub fn status_native_host(
    paths: &DataPaths,
    home: &Path,
    platform: Platform,
) -> Result<HostStatus> {
    let executable = current_executable()?;
    let root = extension_build_root(paths);
    let extension_dirs = ExtensionBuilds {
        chrome: root.join("chrome"),
        firefox: root.join("firefox"),
    };
    let mut browsers = Vec::new();
    for browser in BROWSERS {
        let manifest = manifest_path(browser, home, platform);
        let installed = match platform {
            Platform::Windows => {
                windows_registry_points_to(browser, &manifest)
                    && manifest_matches(&manifest, &executable, browser)
            }
            _ => manifest_matches(&manifest, &executable, browser),
        };
        browsers.push(BrowserStatus {
            browser: browser.to_string(),
            manifest,
            installed,
        });
    }
    Ok(HostStatus {
        name: NATIVE_HOST_NAME.to_string(),
        extension_id: chromium_extension_id().to_string(),
        firefox_extension_id: FIREFOX_EXTENSION_ID.to_string(),
        extension_dirs,
        executable,
        browsers,
    })
}

pub fn uninstall_native_host(
    selected: Option<Vec<String>>,
    home: &Path,
    platform: Platform,
) -> Result<Vec<String>> {
    let selected = match selected {
        Some(items) if !items.is_empty() => normalize_browsers(&items)?,
        _ => BROWSERS.iter().map(ToString::to_string).collect(),
    };
    let mut removed = Vec::new();
    match platform {
        Platform::Windows => {
            for browser in &selected {
                if unregister_windows(browser)? {
                    removed.push(format!("registry:{browser}"));
                }
            }
            // All Chromium browsers share one manifest file on Windows, so
            // remove it only when no remaining registry entry still points at
            // it (selective uninstall of one browser must not break others).
            let chromium_selected = selected
                .iter()
                .any(|browser| CHROMIUM_BROWSERS.contains(&browser.as_str()));
            if chromium_selected {
                let path = manifest_path("chrome", home, platform);
                let still_registered = CHROMIUM_BROWSERS
                    .iter()
                    .any(|browser| windows_registry_points_to(browser, &path));
                if !still_registered && path.exists() {
                    fs::remove_file(&path)?;
                    removed.push(path.to_string_lossy().into_owned());
                }
            }
            if selected.iter().any(|browser| browser == "firefox") {
                let path = manifest_path("firefox", home, platform);
                if path.exists() {
                    fs::remove_file(&path)?;
                    removed.push(path.to_string_lossy().into_owned());
                }
            }
        }
        _ => {
            for browser in &selected {
                let path = manifest_path(browser, home, platform);
                if path.exists() {
                    fs::remove_file(&path)?;
                    removed.push(path.to_string_lossy().into_owned());
                }
            }
        }
    }
    Ok(removed)
}

pub fn browser_build(output: &Path) -> Result<ExtensionBuilds> {
    build_extensions(output)
}

#[cfg(windows)]
fn registry_subkey(browser: &str) -> String {
    let base = match browser {
        "chrome" => r"Software\Google\Chrome",
        "chromium" => r"Software\Chromium",
        "edge" => r"Software\Microsoft\Edge",
        "brave" => r"Software\BraveSoftware\Brave-Browser",
        _ => r"Software\Mozilla",
    };
    format!("{base}\\NativeMessagingHosts\\{NATIVE_HOST_NAME}")
}

#[cfg(windows)]
fn register_windows(browser: &str, _family: &str, manifest: &Path) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(registry_subkey(browser))
        .map_err(|err| Error::msg(format!("Could not register native host: {err}")))?;
    let value = manifest.to_string_lossy();
    let value_str: &str = value.as_ref();
    key.set_value("", &value_str)
        .map_err(|err| Error::msg(format!("Could not register native host: {err}")))?;
    Ok(())
}

#[cfg(not(windows))]
fn register_windows(_browser: &str, _family: &str, _manifest: &Path) -> Result<()> {
    Err(Error::msg(
        "Windows registry registration is only available on Windows.",
    ))
}

#[cfg(windows)]
fn windows_registry_points_to(browser: &str, manifest: &Path) -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey(registry_subkey(browser)) else {
        return false;
    };
    let value: std::result::Result<String, _> = key.get_value("");
    value
        .map(|stored| stored.as_str() == manifest.to_string_lossy().as_ref())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn windows_registry_points_to(_browser: &str, _manifest: &Path) -> bool {
    false
}

#[cfg(windows)]
fn unregister_windows(browser: &str) -> Result<bool> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    match hkcu.delete_subkey_all(registry_subkey(browser)) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(Error::msg(format!(
            "Could not unregister native host: {err}"
        ))),
    }
}

#[cfg(not(windows))]
fn unregister_windows(_browser: &str) -> Result<bool> {
    Ok(false)
}

/// Validate that the embedded public key matches the manifest key field.
pub fn embedded_key_matches_manifest() -> bool {
    crate::extension_assets::base_manifest()
        .ok()
        .and_then(|manifest| {
            manifest
                .get("key")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .map(|key| key.trim() == CHROMIUM_PUBLIC_KEY)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_paths_follow_browser_conventions() {
        let home = Path::new("/home/tester");
        assert_eq!(
            manifest_path("chrome", home, Platform::Linux),
            PathBuf::from(
                "/home/tester/.config/google-chrome/NativeMessagingHosts/com.wjd.password.json"
            )
        );
        assert_eq!(
            manifest_path("brave", home, Platform::Linux),
            PathBuf::from(
                "/home/tester/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.wjd.password.json"
            )
        );
        assert_eq!(
            manifest_path("firefox", home, Platform::Linux),
            PathBuf::from("/home/tester/.mozilla/native-messaging-hosts/com.wjd.password.json")
        );
        assert_eq!(
            manifest_path("firefox", home, Platform::MacOs),
            PathBuf::from(
                "/home/tester/Library/Application Support/Mozilla/NativeMessagingHosts/com.wjd.password.json"
            )
        );
        assert_eq!(
            manifest_path("firefox", home, Platform::Windows),
            PathBuf::from("/home/tester/.wjd_pass/native_host/com.wjd.password.firefox.json")
        );
        assert_eq!(
            manifest_path("chrome", home, Platform::Windows),
            PathBuf::from("/home/tester/.wjd_pass/native_host/com.wjd.password.json")
        );
    }

    #[test]
    fn manifest_payload_restricts_only_pinned_extension() {
        let exe = Path::new("/usr/local/bin/wjd");
        let chrome = manifest_payload(exe, "chrome");
        assert_eq!(chrome["name"], NATIVE_HOST_NAME);
        assert_eq!(chrome["type"], "stdio");
        assert_eq!(chrome["path"], "/usr/local/bin/wjd");
        assert_eq!(
            chrome["allowed_origins"],
            json!([format!("chrome-extension://{}/", chromium_extension_id())])
        );
        assert!(chrome.get("allowed_extensions").is_none());

        let firefox = manifest_payload(exe, "firefox");
        assert_eq!(firefox["allowed_extensions"], json!([FIREFOX_EXTENSION_ID]));
        assert!(firefox.get("allowed_origins").is_none());
    }

    #[test]
    fn normalize_browsers_expands_and_validates() {
        let selected = normalize_browsers(&[
            "Firefox".to_string(),
            "all".to_string(),
            "chrome".to_string(),
        ])
        .unwrap();
        assert_eq!(selected.first().map(String::as_str), Some("firefox"));
        assert_eq!(selected.len(), 5);
        assert!(normalize_browsers(&["opera".to_string()]).is_err());
    }

    #[test]
    fn embedded_manifest_key_matches_constant() {
        assert!(embedded_key_matches_manifest());
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_uninstall_preserves_unrelated_shared_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let chrome_manifest = manifest_path("chrome", home, Platform::Windows);
        let firefox_manifest = manifest_path("firefox", home, Platform::Windows);
        for path in [&chrome_manifest, &firefox_manifest] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"{}").unwrap();
        }

        // Removing Firefox alone must not delete the shared Chromium manifest.
        let removed =
            uninstall_native_host(Some(vec!["firefox".to_string()]), home, Platform::Windows)
                .unwrap();
        assert_eq!(
            removed,
            vec![firefox_manifest.to_string_lossy().into_owned()]
        );
        assert!(chrome_manifest.exists());
        assert!(!firefox_manifest.exists());

        // Removing all Chromium browsers clears the shared manifest.
        let removed = uninstall_native_host(
            Some(vec![
                "chrome".to_string(),
                "chromium".to_string(),
                "edge".to_string(),
                "brave".to_string(),
            ]),
            home,
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(
            removed,
            vec![chrome_manifest.to_string_lossy().into_owned()]
        );
        assert!(!chrome_manifest.exists());
    }
}
