//! Static release/installer contracts for the two-download installer flow,
//! offline onboarding guide, and least-privilege release workflow.

const INSTALL_SH: &str = include_str!("../install.sh");
const INSTALL_PS1: &str = include_str!("../install.ps1");
const WORKFLOW: &str = include_str!("../.github/workflows/release.yml");
const GUIDE_HTML: &str = include_str!("../extension/guide.html");
const GUIDE_CSS: &str = include_str!("../extension/guide.css");
const GUIDE_JS: &str = include_str!("../extension/guide.js");
const BACKGROUND_JS: &str = include_str!("../extension/background.js");
const COMPAT_JS: &str = include_str!("../extension/compat.js");

#[test]
fn posix_installer_downloads_only_checksums_and_binary_then_builds_locally() {
    assert!(INSTALL_SH.contains("download_release_asset \"checksums.txt\""));
    assert!(INSTALL_SH.contains("download_release_asset \"$RELEASE_ASSET\""));
    assert!(INSTALL_SH.contains("RELEASE_ASSET=\"wjd-$TARGET.tar.gz\""));
    assert!(INSTALL_SH
        .contains("verify_checksum \"$binary_archive\" \"$RELEASE_ASSET\" \"$checksums\""));

    // No extension archives are downloaded or extracted by the installer.
    assert!(!INSTALL_SH.contains("wjd-extension-"));
    assert!(!INSTALL_SH.contains("unzip"));
    assert!(!INSTALL_SH.contains("Expand-Archive"));
    // Extensions are produced locally by the verified release/installed binary.
    assert!(INSTALL_SH.contains("\"$INSTALL_DIR/wjd\" browser build --output \"$EXT_ROOT\""));
}

#[test]
fn posix_installer_hardens_platform_detection_archives_and_path() {
    for needle in [
        "sysctl -in sysctl.proc_translated",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "tar -tzf",
        "tar -tvzf",
        "unexpected archive member",
        "non-regular archive member",
        "-f \"$TMP_DIR/bin/wjd\" ] && [ ! -L \"$TMP_DIR/bin/wjd\"",
        "shell_single_quote",
        "fish_single_quote",
        "shell_single_quote \"$INSTALL_DIR\"",
        "export PATH=",
        "WJD_NO_GUIDE",
        "--no-open",
        "id -u",
        "SSH_CONNECTION",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "xdg-open",
        ".guide_shown",
        "guide.html",
    ] {
        assert!(
            INSTALL_SH.contains(needle),
            "install.sh missing required contract token: {needle}"
        );
    }
    // Never evaluate or shell-interpolate untrusted paths.
    assert!(INSTALL_SH.contains("xdg-open \"$guide_file\""));
    assert!(INSTALL_SH.contains("open \"$guide_file\""));
    for forbidden in ["sh -c", "bash -c", "Invoke-Expression"] {
        assert!(
            !INSTALL_SH.contains(forbidden),
            "install.sh must not contain {forbidden}"
        );
    }
}

#[test]
fn powershell_installer_downloads_only_checksums_and_binary_then_builds_locally() {
    assert!(INSTALL_PS1.contains("Get-ReleaseAsset -Asset \"checksums.txt\""));
    assert!(INSTALL_PS1.contains("Get-ReleaseAsset -Asset $ReleaseAsset"));
    assert!(INSTALL_PS1.contains("$ReleaseAsset = \"wjd-$Target.zip\""));
    assert!(INSTALL_PS1.contains("Assert-Checksum -Path $BinaryArchive -Asset $ReleaseAsset"));

    assert!(!INSTALL_PS1.contains("wjd-extension-"));
    assert!(!INSTALL_PS1.contains("Expand-Archive"));
    assert!(INSTALL_PS1.contains("& $BinaryPath browser build --output $ExtensionDir"));
    assert!(INSTALL_PS1.contains("ZipFile]::OpenRead($ArchivePath)"));
    assert!(INSTALL_PS1.contains("(^|/)\\.\\.($|/)"));
    assert!(INSTALL_PS1.contains("$Normalized -ne \"wjd.exe\""));
    assert!(INSTALL_PS1.contains("$Entry.Open()"));
    assert!(INSTALL_PS1.contains("CreateNew"));
    assert!(INSTALL_PS1.contains("Update-UserPath -Directory $InstallDir"));
    assert!(INSTALL_PS1.contains("$env:Path = ($ProcessKept -join \";\")"));

    for needle in [
        "PROCESSOR_ARCHITEW6432",
        "WJD_NO_GUIDE",
        "--no-open",
        "UserInteractive",
        "SSH_CONNECTION",
        "Administrator",
        ".guide_shown",
        "guide.html",
        "UseShellExecute = $true",
        "ProcessStartInfo",
    ] {
        assert!(
            INSTALL_PS1.contains(needle),
            "install.ps1 missing required contract token: {needle}"
        );
    }
    for forbidden in ["Invoke-Expression", "cmd /c", "Start-Process"] {
        assert!(
            !INSTALL_PS1.contains(forbidden),
            "install.ps1 must not contain {forbidden}"
        );
    }
}

#[test]
fn extension_auto_opens_guide_only_on_fresh_install() {
    assert!(BACKGROUND_JS.contains("function openGuideTab()"));
    assert!(BACKGROUND_JS.contains("WJDBrowser.runtimeUrl(\"guide.html\")"));
    assert!(BACKGROUND_JS.contains("WJDBrowser.onInstalled((details) => {"));
    assert!(BACKGROUND_JS.contains("details.reason === \"install\""));
    assert!(BACKGROUND_JS.contains("WJDBrowser.createTab(url)"));
    assert!(BACKGROUND_JS.contains("chrome-extension://"));
    assert!(BACKGROUND_JS.contains("moz-extension://"));
    assert!(!BACKGROUND_JS.contains("onInstalled((details) => {\n    openGuideTab();"));
    assert!(COMPAT_JS.contains("runtimeUrl(path)"));
    assert!(COMPAT_JS.contains("createTab(url)"));
    assert!(COMPAT_JS.contains("onInstalled(listener)"));
    assert!(COMPAT_JS.contains("current.runtime.onInstalled.addListener(listener)"));
}

#[test]
fn offline_guide_is_strict_csp_compatible_and_self_contained() {
    assert!(GUIDE_HTML.contains("<link rel=\"stylesheet\" href=\"guide.css\">"));
    assert!(GUIDE_HTML.contains("<script src=\"guide.js\" defer></script>"));
    assert!(GUIDE_HTML.contains("<img src=\"icons/icon128.png\""));
    assert!(GUIDE_HTML.contains("Local zero-knowledge password manager"));
    assert!(GUIDE_HTML.contains("wjd init"));
    assert!(GUIDE_HTML.contains("wjd add github --gen"));
    assert!(GUIDE_HTML.contains("wjd get github"));
    assert!(GUIDE_HTML.contains("wjd unlock --ttl 5"));
    assert!(GUIDE_HTML.contains("wjd lock"));
    assert!(GUIDE_HTML.contains("wjd doctor"));
    assert!(GUIDE_HTML.contains("wjd browser install"));
    assert!(GUIDE_HTML.contains("Argon2id"));
    assert!(GUIDE_HTML.contains("HKDF-SHA256"));
    assert!(GUIDE_HTML.contains("AES-256-GCM"));

    for source in [GUIDE_HTML, GUIDE_CSS, GUIDE_JS] {
        for forbidden in [
            "http://",
            "https://",
            "//cdn",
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
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "chrome.storage",
            "browser.storage",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "sendBeacon",
            "console.",
            "debugger",
        ] {
            assert!(
                !source.contains(forbidden),
                "offline guide must not contain {forbidden}"
            );
        }
    }
    assert!(!GUIDE_HTML.contains(" style="));
    assert!(!GUIDE_HTML.contains("<style"));
    assert!(!GUIDE_HTML.contains("onclick="));
    assert!(!GUIDE_HTML.contains("<script>"));
    assert!(!GUIDE_HTML.contains("javascript:"));
    assert!(GUIDE_JS.contains("textContent"));
    assert!(GUIDE_JS.contains("navigator.clipboard.writeText"));
}

#[test]
fn release_workflow_is_fast_verified_and_least_privilege() {
    let jobs_offset = WORKFLOW.find("\njobs:\n").expect("workflow jobs section");
    let permissions_header = &WORKFLOW[..jobs_offset];
    assert!(permissions_header.contains("permissions:\n  contents: read"));
    assert!(!permissions_header.contains("contents: write"));

    assert!(WORKFLOW.contains("Swatinem/rust-cache@v2"));
    assert!(WORKFLOW.contains("tag:"));
    assert!(WORKFLOW.contains("v0.6.0"));

    // Extension packaging reuses the built Linux release artifact instead of
    // compiling Rust again.
    assert!(WORKFLOW.contains("name: Package browser extensions"));
    assert!(WORKFLOW.contains("needs: build"));
    assert!(WORKFLOW.contains("name: wjd-x86_64-unknown-linux-gnu"));
    assert!(WORKFLOW.contains("browser build --output dist/extensions/built"));
    assert!(!WORKFLOW.contains("cargo run --release"));
    assert!(WORKFLOW.contains("guide.html"));
    assert!(WORKFLOW.contains("guide.css"));
    assert!(WORKFLOW.contains("guide.js"));
    assert!(WORKFLOW.contains("icons/icon128.png"));

    assert!(WORKFLOW.contains("sha256sum -c checksums.txt"));
    assert!(WORKFLOW.contains("wjd-extension-chromium.zip"));
    assert!(WORKFLOW.contains("wjd-extension-firefox.zip"));
    assert!(WORKFLOW.contains("fail_on_unmatched_files: true"));

    // The write permission is scoped to the release job only.
    let release_offset = WORKFLOW
        .find("  release:\n")
        .expect("release job in workflow");
    let release_section = &WORKFLOW[release_offset..];
    assert!(release_section.contains("permissions:\n      contents: write"));
    let before_release = &WORKFLOW[..release_offset];
    assert!(!before_release.contains("contents: write"));
}

#[cfg(unix)]
#[test]
fn posix_installer_passes_shell_syntax_check() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh");
    let status = std::process::Command::new("sh")
        .arg("-n")
        .arg(script)
        .status()
        .expect("sh should be available on Unix");
    assert!(status.success(), "sh -n install.sh failed");
}
