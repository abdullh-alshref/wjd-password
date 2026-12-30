//! Static release/installer contracts for self-contained prebuilt archives,
//! zero-dependency installers, offline onboarding guide, and least-privilege
//! release workflow.

const INSTALL_SH: &str = include_str!("../install.sh");
const INSTALL_PS1: &str = include_str!("../install.ps1");
const UNINSTALL_SH: &str = include_str!("../uninstall.sh");
const UNINSTALL_PS1: &str = include_str!("../uninstall.ps1");
const WORKFLOW: &str = include_str!("../.github/workflows/release.yml");
const README: &str = include_str!("../README.md");
const LICENSE: &str = include_str!("../LICENSE");
const GUIDE_HTML: &str = include_str!("../extension/guide.html");
const GUIDE_CSS: &str = include_str!("../extension/guide.css");
const GUIDE_JS: &str = include_str!("../extension/guide.js");
const BACKGROUND_JS: &str = include_str!("../extension/background.js");
const COMPAT_JS: &str = include_str!("../extension/compat.js");

#[test]
fn release_workflow_builds_standalone_archives_for_all_targets() {
    for target in [
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "x86_64-pc-windows-msvc",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
    ] {
        assert!(
            WORKFLOW.contains(target),
            "release workflow missing target: {target}"
        );
    }
    assert!(WORKFLOW.contains("macos-15-intel"));
    assert!(WORKFLOW.contains("macos-15"));
    assert!(WORKFLOW.contains("cargo build --release --locked --target"));
    assert!(WORKFLOW.contains("musl-tools"));
    assert!(WORKFLOW.contains("readelf -l"));
    assert!(WORKFLOW.contains("INTERP"));

    // Standalone archives include binary, extensions, guide, README, LICENSE.
    assert!(WORKFLOW.contains("wjd-$target.tar.gz"));
    assert!(WORKFLOW.contains("wjd-$windows_target.zip"));
    assert!(WORKFLOW.contains("assemble_package()"));
    assert!(WORKFLOW.contains("cp README.md LICENSE"));
    assert!(WORKFLOW.contains("build/extensions/chrome/guide.html"));
    assert!(WORKFLOW.contains("cp -R build/extensions/chrome"));
    assert!(WORKFLOW.contains("cp -R build/extensions/firefox"));
    assert!(WORKFLOW.contains("extension/chrome"));
    assert!(WORKFLOW.contains("extension/firefox"));
    assert!(WORKFLOW.contains("wjd.exe"));
    assert!(WORKFLOW.contains("wjd-extension-chromium.zip"));
    assert!(WORKFLOW.contains("wjd-extension-firefox.zip"));
    assert!(WORKFLOW.contains("write_expected_files"));
    assert!(WORKFLOW.contains("zip -qX"));
    assert!(WORKFLOW.contains("tar -czf"));
    assert!(WORKFLOW.contains("sha256sum wjd-*.tar.gz wjd-*.zip > checksums.txt"));
    assert!(WORKFLOW.contains("sha256sum -c checksums.txt"));
    assert!(WORKFLOW.contains("fail_on_unmatched_files: true"));

    let jobs_offset = WORKFLOW.find("\njobs:\n").expect("workflow jobs section");
    let permissions_header = &WORKFLOW[..jobs_offset];
    assert!(permissions_header.contains("permissions:\n  contents: read"));
    assert!(!permissions_header.contains("contents: write"));
    let release_offset = WORKFLOW
        .find("  release:\n")
        .expect("release job in workflow");
    let release_section = &WORKFLOW[release_offset..];
    assert!(release_section.contains("permissions:\n      contents: write"));
    assert!(!WORKFLOW[..release_offset].contains("contents: write"));
    assert!(WORKFLOW.contains("Swatinem/rust-cache@v2"));
    assert!(WORKFLOW.contains("needs:\n      - package"));
    assert!(!WORKFLOW.contains("cargo run --release"));
}

#[test]
fn posix_installer_is_zero_dependency_and_verifies_standalone_archive() {
    assert!(INSTALL_SH.contains("download_release_asset \"checksums.txt\""));
    assert!(INSTALL_SH.contains("download_release_asset \"$asset\""));
    assert!(INSTALL_SH.contains("asset=\"wjd-$candidate.tar.gz\""));
    assert!(INSTALL_SH.contains("verify_checksum \"$archive\" \"$asset\" \"$checksums\""));
    assert!(INSTALL_SH.contains("MISSING"));
    assert!(INSTALL_SH.contains("DUPLICATE"));
    assert!(INSTALL_SH.contains("SHA-256 verification FAILED"));

    // Linux prefers static musl with gnu only as a missing-asset fallback.
    assert!(INSTALL_SH
        .contains("TARGET_CANDIDATES=\"x86_64-unknown-linux-musl x86_64-unknown-linux-gnu\""));
    assert!(INSTALL_SH.contains("aarch64-apple-darwin"));
    assert!(INSTALL_SH.contains("x86_64-apple-darwin"));
    assert!(INSTALL_SH.contains("sysctl -in sysctl.proc_translated"));

    // No source builds or local extension compilation are ever attempted.
    for forbidden in [
        "cargo",
        "Requires Rust",
        "browser build",
        "--from-source",
        "wjd-extension-",
        "unzip",
        "Expand-Archive",
    ] {
        assert!(
            !INSTALL_SH.contains(forbidden),
            "install.sh must not contain {forbidden}"
        );
    }

    // Strict member allowlist and required regular files before installation.
    assert!(INSTALL_SH.contains("unexpected archive member"));
    assert!(INSTALL_SH.contains("archive is missing required member"));
    assert!(INSTALL_SH.contains("non-regular archive member"));
    assert!(INSTALL_SH.contains("extension/chrome/manifest.json"));
    assert!(INSTALL_SH.contains("extension/firefox/manifest.json"));
    assert!(INSTALL_SH.contains("icons/icon128.png"));
    assert!(INSTALL_SH.contains("guide.css"));
    assert!(INSTALL_SH.contains("guide.js"));

    // Installs binary plus bundled extension/guide assets into per-user paths.
    assert!(INSTALL_SH.contains("$SHARE_DIR/guide.html"));
    assert!(INSTALL_SH.contains("install_assets"));
    assert!(INSTALL_SH.contains("replace_public_dir"));
    assert!(INSTALL_SH.contains("copy_public_file"));
    assert!(INSTALL_SH.contains("EXT_ROOT/chrome"));
    assert!(INSTALL_SH.contains("EXT_ROOT/firefox"));
    assert!(INSTALL_SH.contains("shell_single_quote"));
    assert!(INSTALL_SH.contains("fish_single_quote"));
    assert!(INSTALL_SH.contains("export PATH="));
    assert!(INSTALL_SH.contains("wjd ready:"));

    // Safe one-time guide opening with opt-out and headless fallbacks.
    for needle in [
        "--no-open",
        "WJD_NO_GUIDE",
        "id -u",
        "SSH_CONNECTION",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        ".guide_shown",
        "xdg-open \"$guide_file\"",
        "open \"$guide_file\"",
    ] {
        assert!(
            INSTALL_SH.contains(needle),
            "install.sh missing required contract token: {needle}"
        );
    }
    for forbidden in [
        "sh -c",
        "bash -c",
        "Invoke-Expression",
        "curl | sudo",
        "| sudo",
    ] {
        assert!(
            !INSTALL_SH.contains(forbidden),
            "install.sh must not contain {forbidden}"
        );
    }
}

#[test]
fn powershell_installer_is_zero_dependency_and_extracts_safely() {
    assert!(INSTALL_PS1.contains("Get-ReleaseAsset -Asset \"checksums.txt\""));
    assert!(INSTALL_PS1.contains("Get-ReleaseAsset -Asset $ReleaseAsset"));
    assert!(INSTALL_PS1.contains("$ReleaseAsset = \"wjd-$Target.zip\""));
    assert!(INSTALL_PS1.contains("Assert-Checksum -Path $Archive -Asset $ReleaseAsset"));
    assert!(INSTALL_PS1.contains("SHA-256 verification FAILED"));
    assert!(INSTALL_PS1.contains("Duplicate checksum entries"));

    // User-scoped install path and PATH update, no admin rights.
    assert!(INSTALL_PS1.contains("Join-Path $LocalAppData \"wjd\""));
    assert!(INSTALL_PS1.contains("$ExtensionDir = Join-Path $InstallDir \"extension\""));
    assert!(INSTALL_PS1.contains("Update-UserPath -Directory $InstallDir"));
    assert!(INSTALL_PS1.contains("$env:Path = ($ProcessKept -join \";\")"));
    assert!(INSTALL_PS1.contains("wjd ready:"));

    // Safe ZIP validation: strict allowlist, no traversal, no shell extraction.
    assert!(INSTALL_PS1.contains("AllowedEntryPattern"));
    assert!(INSTALL_PS1.contains("Refusing unexpected archive entry"));
    assert!(INSTALL_PS1.contains("Refusing to extract unsafe archive entry"));
    assert!(INSTALL_PS1.contains("Refusing duplicate archive entry"));
    assert!(INSTALL_PS1.contains("ZipFile]::OpenRead($ArchivePath)"));
    assert!(INSTALL_PS1.contains("CreateNew"));
    assert!(INSTALL_PS1.contains("extension/chrome/manifest.json"));
    assert!(INSTALL_PS1.contains("extension/firefox/manifest.json"));
    assert!(INSTALL_PS1.contains("guide.css"));
    assert!(INSTALL_PS1.contains("guide.js"));

    // No source toolchain, local extension build, or admin extraction path.
    for forbidden in [
        "Invoke-Expression",
        "cmd /c",
        "Start-Process",
        "Expand-Archive",
        "Compress-Archive",
        "FromSource",
        "from-source",
        "cargo",
        "browser build",
        "wjd-extension-",
        "RunAs",
    ] {
        assert!(
            !INSTALL_PS1.contains(forbidden),
            "install.ps1 must not contain {forbidden}"
        );
    }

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
}

#[test]
fn uninstallers_track_new_install_layout_and_keep_vault_by_default() {
    assert!(UNINSTALL_PS1.contains("Join-Path $LocalAppData \"wjd\""));
    assert!(UNINSTALL_PS1.contains("guide.html"));
    assert!(UNINSTALL_SH.contains("WJD_SHARE_DIR"));
    assert!(UNINSTALL_SH.contains("guide.html"));
    assert!(UNINSTALL_SH.contains("safe_remove_tree"));
    assert!(UNINSTALL_SH.contains("--purge-vault"));
    assert!(UNINSTALL_PS1.contains("PurgeVault"));
}

#[test]
fn readme_has_top_quick_install_one_liners_and_zero_dependency_paths() {
    let quick_offset = README
        .find("## Quick Install")
        .expect("README must have a Quick Install section");
    assert!(quick_offset < 3000, "Quick Install should be near the top");
    let quick_section = &README[quick_offset..];
    let quick_end = quick_section
        .find("\n## ")
        .map(|offset| &quick_section[..offset])
        .unwrap_or(quick_section);
    assert!(quick_end
        .contains("raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.ps1"));
    assert!(quick_end
        .contains("raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.sh"));
    assert!(quick_end.contains("Linux"));
    assert!(quick_end.contains("macOS"));
    assert!(quick_end.contains("Windows"));
    assert!(quick_end.contains("Rust"));
    assert!(quick_end.contains("Cargo"));
    assert!(README.contains("%LOCALAPPDATA%\\wjd"));
    assert!(README.contains("x86_64-unknown-linux-musl") || README.contains("static musl"));
    assert!(!README.contains("--from-source"));
    assert!(LICENSE.starts_with("MIT License"));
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

#[cfg(unix)]
#[test]
fn posix_installers_pass_shell_syntax_check() {
    for script in ["install.sh", "uninstall.sh"] {
        let path = format!("{}/{script}", env!("CARGO_MANIFEST_DIR"));
        let status = std::process::Command::new("sh")
            .arg("-n")
            .arg(&path)
            .status()
            .expect("sh should be available on Unix");
        assert!(status.success(), "sh -n {script} failed");
    }
}
