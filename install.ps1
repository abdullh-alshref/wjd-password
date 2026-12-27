# wjd password — one-command installer for Windows (PowerShell 5.1+).
#
# Downloads a prebuilt release binary and browser extension packages from
# GitHub, verifies their SHA-256 checksums, installs everything per-user
# (never needs Administrator rights), updates the user PATH idempotently, and
# registers the browser native messaging host.
#
# Prebuilt releases require no Rust/Cargo/Python/build tools. Inside a source
# checkout, --from-source (or a missing release binary) builds with Cargo.

$ErrorActionPreference = "Stop"

$Repo = "abdullh-alshref/wjd-password"
$ReleaseBase = "https://github.com/$Repo/releases/latest/download"

$LocalAppData = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $LocalAppData = Join-Path $env:USERPROFILE "AppData\Local"
}

$FromSource = $false
$InstallDir = Join-Path $LocalAppData "wjd-password\bin"
$ExtensionDir = Join-Path $LocalAppData "wjd-password\extension"

$script:TmpDir = $null
$script:SourceBinary = $null
$script:StagedBinary = $null
$script:ExtractedRoot = $null
$script:ExtensionReady = $false
$script:ResolvedBinary = $null
$script:PrepareResult = 0
$script:LastDownloadError = ""

function Show-Usage {
    @"
Usage: install.ps1 [-FromSource] [-InstallDir <dir>] [-ExtensionDir <dir>] [--help]

Installs the latest wjd release without Rust, Cargo, Python, build tools, or
Administrator rights:
  binary    -> %LOCALAPPDATA%\wjd-password\bin\wjd.exe
  extension -> %LOCALAPPDATA%\wjd-password\extension\{chrome,firefox}

Every downloaded asset is verified against the release's SHA-256 checksums.txt
before anything is extracted or installed.

Options:
  --from-source, -FromSource      Build from the local source checkout with
                                  Cargo instead of downloading a release
                                  (respects CARGO_TARGET_DIR).
  -InstallDir <dir>               Override the binary install directory.
  --install-dir <dir>
  -ExtensionDir <dir>             Override the extension install directory.
  --extension-dir <dir>
  -h, --help                      Show this help.
"@ | Write-Host
}

function Write-Say {
    param([string]$Message)
    Write-Host $Message
}

function Write-Die {
    param([string]$Message)
    [Console]::Error.WriteLine("error: $Message")
    exit 1
}

function Test-CommandAvailable {
    param([string]$Name)
    return ($null -ne (Get-Command $Name -ErrorAction SilentlyContinue))
}

function Add-CargoToPath {
    $Candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $Candidates += (Join-Path $env:CARGO_HOME "bin")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $Candidates += (Join-Path $env:USERPROFILE ".cargo\bin")
    }
    foreach ($Dir in $Candidates) {
        if (-not (Test-Path -LiteralPath (Join-Path $Dir "cargo.exe") -PathType Leaf)) {
            continue
        }
        $AlreadyInPath = $false
        foreach ($Entry in @($env:Path -split ";" | Where-Object { $_ -ne "" })) {
            if ($Entry.TrimEnd("\") -ieq $Dir.TrimEnd("\")) {
                $AlreadyInPath = $true
                break
            }
        }
        if (-not $AlreadyInPath) {
            $env:Path = "$Dir;$env:Path"
        }
    }
}

function Send-EnvironmentChanged {
    try {
        if (-not ("WjdInstall.NativeMethods" -as [type])) {
            Add-Type -Namespace WjdInstall -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd,
    uint Msg,
    System.UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out System.UIntPtr lpdwResult);
'@ | Out-Null
        }
        $Result = [System.UIntPtr]::Zero
        [void][WjdInstall.NativeMethods]::SendMessageTimeout(
            [System.IntPtr]0xffff,
            0x001A,
            [System.UIntPtr]::Zero,
            "Environment",
            0x0002,
            5000,
            [ref]$Result
        )
    } catch {
        # Broadcasting is a convenience; the PATH value is already saved.
    }
}

function Update-UserPath {
    param([string]$Directory)

    $Normalized = $Directory.TrimEnd("\")
    # Edit HKCU\Environment directly so the existing value kind (REG_SZ /
    # REG_EXPAND_SZ) and any %VAR% references in PATH are preserved.
    $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $EnvKey) {
        $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment")
    }
    if ($null -eq $EnvKey) {
        Write-Die "Could not open the current-user Environment registry key."
    }

    $Changed = $false
    try {
        $RawPath = $EnvKey.GetValue(
            "Path",
            "",
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        $CurrentPath = if ($null -eq $RawPath) { "" } else { [string]$RawPath }

        $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        try {
            $Kind = $EnvKey.GetValueKind("Path")
        } catch {
            $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        }
        if (($Kind -ne [Microsoft.Win32.RegistryValueKind]::String) -and ($Kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString)) {
            $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        }

        $Parts = @($CurrentPath -split ";" | Where-Object { $_.Trim() -ne "" })
        $Kept = New-Object System.Collections.Generic.List[string]
        $SeenTarget = $false
        $RemovedDuplicate = $false
        foreach ($Part in $Parts) {
            $Candidate = $Part.Trim()
            $Expanded = [Environment]::ExpandEnvironmentVariables($Candidate)
            $IsTarget = ($Candidate.TrimEnd("\") -ieq $Normalized) -or
                ($Expanded.TrimEnd("\") -ieq $Normalized)
            if ($IsTarget) {
                if ($SeenTarget) {
                    $RemovedDuplicate = $true
                    continue
                }
                $SeenTarget = $true
            }
            [void]$Kept.Add($Candidate)
        }

        if (-not $SeenTarget) {
            [void]$Kept.Add($Directory.Trim())
            $Changed = $true
            Write-Say "Added $Directory to the user PATH (open a new terminal to pick it up)."
        } elseif ($RemovedDuplicate) {
            $Changed = $true
            Write-Say "Removed duplicate entries for $Directory from the user PATH."
        } else {
            Write-Say "User PATH already contains $Directory."
        }

        if ($Changed) {
            $EnvKey.SetValue("Path", ($Kept -join ";"), $Kind)
            Send-EnvironmentChanged
        }
    } finally {
        $EnvKey.Close()
    }

    # Make the installed binary usable in the current PowerShell process too,
    # without duplicating the directory.
    $ProcessParts = @($env:Path -split ";" | Where-Object { $_ -ne "" })
    $ProcessKept = New-Object System.Collections.Generic.List[string]
    $SeenProcessTarget = $false
    foreach ($Part in $ProcessParts) {
        if ($Part.TrimEnd("\") -ieq $Normalized) {
            if ($SeenProcessTarget) {
                continue
            }
            $SeenProcessTarget = $true
        }
        [void]$ProcessKept.Add($Part)
    }
    if (-not $SeenProcessTarget) {
        [void]$ProcessKept.Add($Directory)
    }
    $env:Path = ($ProcessKept -join ";")
}

function Find-RepoRoot {
    $Candidates = @()
    $Candidates += (Get-Location).Path
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $Candidates += $PSScriptRoot
    }
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        $Candidates += (Split-Path -Parent $PSCommandPath)
    }
    foreach ($Candidate in $Candidates) {
        if (-not [string]::IsNullOrWhiteSpace($Candidate) -and
            (Test-Path -LiteralPath (Join-Path $Candidate "Cargo.toml") -PathType Leaf)) {
            return $Candidate
        }
    }
    return $null
}

function Build-FromSource {
    $RepoRoot = Find-RepoRoot
    if ($null -eq $RepoRoot) {
        Write-Die "Cannot build from source: Cargo.toml was not found. Run this script from the wjd-password repository."
    }
    Add-CargoToPath
    if (-not (Test-CommandAvailable "cargo")) {
        Write-Die "Rust/Cargo was not found. Re-run without --from-source to download a prebuilt release, or install Rust from https://rustup.rs."
    }
    Write-Say "Building wjd password from source (optimized release)..."
    $Manifest = Join-Path $RepoRoot "Cargo.toml"
    $CargoArgs = @("build", "--release")
    if (Test-Path -LiteralPath (Join-Path $RepoRoot "Cargo.lock") -PathType Leaf) {
        $CargoArgs += "--locked"
    }
    $CargoArgs += "--manifest-path"
    $CargoArgs += $Manifest
    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Die "cargo build failed (exit code $LASTEXITCODE)."
    }

    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        if ([System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
            $TargetRoot = $env:CARGO_TARGET_DIR
        } else {
            $TargetRoot = Join-Path (Get-Location).Path $env:CARGO_TARGET_DIR
        }
    } else {
        $TargetRoot = Join-Path $RepoRoot "target"
    }
    $Binary = Join-Path $TargetRoot "release\wjd.exe"
    if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
        Write-Die "Release binary not found at $Binary"
    }
    $script:SourceBinary = $Binary
}

function Try-SourceFallback {
    param([string]$Reason)
    if ($null -ne (Find-RepoRoot)) {
        Write-Say "$Reason; falling back to building from source."
        Build-FromSource
    } else {
        Write-Die "$Reason and no source checkout was found. Install Rust from https://rustup.rs, clone https://github.com/$Repo.git, and run .\install.ps1 --from-source."
    }
}

function Get-WindowsTarget {
    $Arch = $env:PROCESSOR_ARCHITECTURE
    if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        $Arch = $env:PROCESSOR_ARCHITEW6432
    }
    if ([string]::IsNullOrWhiteSpace($Arch)) {
        return $null
    }
    switch ($Arch.ToUpperInvariant()) {
        "AMD64" { return "x86_64-pc-windows-msvc" }
        default { return $null }
    }
}

# Returns 0 on success, 2 when the asset/release is missing (HTTP 404/410),
# and 1 for any other network/download failure.
function Get-ReleaseAsset {
    param([string]$Asset, [string]$Destination)
    $Url = "$ReleaseBase/$Asset"
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination -Headers @{
            "User-Agent" = "wjd-installer"
        }
        return 0
    } catch {
        $script:LastDownloadError = $_.Exception.Message
        $StatusCode = $null
        try {
            if ($null -ne $_.Exception.Response) {
                $StatusCode = [int]$_.Exception.Response.StatusCode
            }
        } catch {
            $StatusCode = $null
        }
        if ($null -eq $StatusCode -and $_.Exception.PSObject.Properties.Name -contains "StatusCode") {
            try {
                $StatusCode = [int]$_.Exception.StatusCode
            } catch {
                $StatusCode = $null
            }
        }
        if ($StatusCode -eq 404 -or $StatusCode -eq 410) {
            return 2
        }
        return 1
    }
}

function Assert-Checksum {
    param([string]$Path, [string]$Asset, [string]$ChecksumsFile)
    $Expected = $null
    foreach ($Line in @(Get-Content -LiteralPath $ChecksumsFile)) {
        $Trimmed = $Line.Trim()
        if ($Trimmed -eq "") {
            continue
        }
        if ($Trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $Name = $Matches[2].Trim()
            if ($Name -eq $Asset) {
                $Expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($Expected)) {
        Write-Die "No checksum entry for $Asset in checksums.txt. Aborting."
    }
    if ($Expected -notmatch '^[0-9a-f]{64}$') {
        Write-Die "Invalid checksum entry for $Asset in checksums.txt. Aborting."
    }
    $Actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        Write-Die "SHA-256 verification FAILED for $Asset (expected $Expected, got $Actual). Aborting without installing."
    }
    Write-Say "Verified SHA-256: $Asset"
}

function Prepare-Release {
    param([string]$Target)
    $script:PrepareResult = 0
    $ReleaseAsset = "wjd-$Target.zip"
    $Checksums = Join-Path $script:TmpDir "checksums.txt"
    $Rc = Get-ReleaseAsset -Asset "checksums.txt" -Destination $Checksums
    if ($Rc -eq 2) {
        $script:PrepareResult = 2
        return
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download checksums.txt from $ReleaseBase (network error). $($script:LastDownloadError)"
    }

    $BinaryArchive = Join-Path $script:TmpDir $ReleaseAsset
    $Rc = Get-ReleaseAsset -Asset $ReleaseAsset -Destination $BinaryArchive
    if ($Rc -eq 2) {
        $script:PrepareResult = 2
        return
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download $ReleaseAsset from $ReleaseBase (network error). $($script:LastDownloadError)"
    }

    $ChromeZip = Join-Path $script:TmpDir "wjd-extension-chromium.zip"
    $Rc = Get-ReleaseAsset -Asset "wjd-extension-chromium.zip" -Destination $ChromeZip
    if ($Rc -eq 2) {
        Write-Die "Release asset wjd-extension-chromium.zip is missing from the latest release."
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download wjd-extension-chromium.zip from $ReleaseBase (network error). $($script:LastDownloadError)"
    }

    $FirefoxZip = Join-Path $script:TmpDir "wjd-extension-firefox.zip"
    $Rc = Get-ReleaseAsset -Asset "wjd-extension-firefox.zip" -Destination $FirefoxZip
    if ($Rc -eq 2) {
        Write-Die "Release asset wjd-extension-firefox.zip is missing from the latest release."
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download wjd-extension-firefox.zip from $ReleaseBase (network error). $($script:LastDownloadError)"
    }

    # Mandatory integrity gate: verify every downloaded asset before any
    # extraction or installation happens.
    Assert-Checksum -Path $BinaryArchive -Asset $ReleaseAsset -ChecksumsFile $Checksums
    Assert-Checksum -Path $ChromeZip -Asset "wjd-extension-chromium.zip" -ChecksumsFile $Checksums
    Assert-Checksum -Path $FirefoxZip -Asset "wjd-extension-firefox.zip" -ChecksumsFile $Checksums

    $ExtractBinaryDir = Join-Path $script:TmpDir "bin"
    New-Item -ItemType Directory -Path $ExtractBinaryDir -Force | Out-Null
    Expand-Archive -LiteralPath $BinaryArchive -DestinationPath $ExtractBinaryDir -Force
    $StagedBinary = Join-Path $ExtractBinaryDir "wjd.exe"
    if (-not (Test-Path -LiteralPath $StagedBinary -PathType Leaf)) {
        Write-Die "Release archive $ReleaseAsset did not contain wjd.exe."
    }
    $script:StagedBinary = $StagedBinary

    if (Test-CommandAvailable "Expand-Archive") {
        $ExtractRoot = Join-Path $script:TmpDir "ext"
        foreach ($Variant in @("chrome", "firefox")) {
            New-Item -ItemType Directory -Path (Join-Path $ExtractRoot $Variant) -Force | Out-Null
        }
        Expand-Archive -LiteralPath $ChromeZip -DestinationPath (Join-Path $ExtractRoot "chrome") -Force
        Expand-Archive -LiteralPath $FirefoxZip -DestinationPath (Join-Path $ExtractRoot "firefox") -Force
        if (-not (Test-Path -LiteralPath (Join-Path $ExtractRoot "chrome\manifest.json") -PathType Leaf)) {
            Write-Die "Downloaded Chromium extension package is missing manifest.json."
        }
        if (-not (Test-Path -LiteralPath (Join-Path $ExtractRoot "firefox\manifest.json") -PathType Leaf)) {
            Write-Die "Downloaded Firefox extension package is missing manifest.json."
        }
        $script:ExtractedRoot = $ExtractRoot
        $script:ExtensionReady = $true
    } else {
        Write-Say "No Expand-Archive cmdlet found; the verified wjd binary will generate the extension builds."
    }
}

function Install-Binary {
    param([string]$SourceBinary, [string]$TargetDirectory)
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
    $Target = Join-Path $TargetDirectory "wjd.exe"
    $TempTarget = Join-Path $TargetDirectory ("wjd.exe.tmp." + $PID)
    $InstallError = $null
    try {
        Copy-Item -LiteralPath $SourceBinary -Destination $TempTarget -Force
        if (Test-Path -LiteralPath $Target -PathType Leaf) {
            # Atomic same-directory replace; fails cleanly if wjd.exe is in use.
            [System.IO.File]::Replace($TempTarget, $Target, $null)
        } else {
            [System.IO.File]::Move($TempTarget, $Target)
        }
    } catch {
        $InstallError = $_.Exception.Message
    } finally {
        if (Test-Path -LiteralPath $TempTarget) {
            Remove-Item -LiteralPath $TempTarget -Force -ErrorAction SilentlyContinue
        }
    }
    if ($null -ne $InstallError) {
        Write-Die "Could not install wjd.exe to $Target (close any running wjd.exe and retry): $InstallError"
    }
    Write-Say "Installed binary:   $Target"
}

function Install-Extension {
    param([string]$BinaryPath)
    New-Item -ItemType Directory -Path $ExtensionDir -Force | Out-Null
    foreach ($Variant in @("chrome", "firefox")) {
        $Destination = Join-Path $ExtensionDir $Variant
        if (Test-Path -LiteralPath $Destination) {
            Remove-Item -LiteralPath $Destination -Recurse -Force
        }
    }
    if ($script:ExtensionReady) {
        foreach ($Variant in @("chrome", "firefox")) {
            $Source = Join-Path $script:ExtractedRoot $Variant
            $Destination = Join-Path $ExtensionDir $Variant
            Move-Item -LiteralPath $Source -Destination $Destination
            Write-Say "Installed extension: $Destination"
        }
    } else {
        $null = & $BinaryPath browser build --output $ExtensionDir
        if ($LASTEXITCODE -ne 0) {
            Write-Die "Could not build browser extensions into $ExtensionDir"
        }
        Write-Say "Built extension:    $(Join-Path $ExtensionDir 'chrome')"
        Write-Say "Built extension:    $(Join-Path $ExtensionDir 'firefox')"
    }
}

function Register-BrowserHost {
    param([string]$BinaryPath)
    $OldNoColor = $env:NO_COLOR
    $env:NO_COLOR = "1"
    try {
        $null = & $BinaryPath browser install
        if ($LASTEXITCODE -eq 0) {
            Write-Say "Registered native messaging host for Chrome, Chromium, Edge, Brave, and Firefox."
        } else {
            Write-Say "Warning: automatic native host registration failed (exit code $LASTEXITCODE)."
            Write-Say "Run '$BinaryPath browser install' to finish browser setup."
        }
    } catch {
        Write-Say "Warning: automatic native host registration failed: $($_.Exception.Message)"
        Write-Say "Run '$BinaryPath browser install' to finish browser setup."
    } finally {
        if ($null -eq $OldNoColor) {
            Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
        } else {
            $env:NO_COLOR = $OldNoColor
        }
    }
}

# Parse arguments manually so both PowerShell-style (-FromSource) and
# POSIX-style (--from-source / --install-dir / --extension-dir) work.
$Index = 0
while ($Index -lt $args.Count) {
    $Raw = [string]$args[$Index]
    $Key = $Raw.ToLowerInvariant()
    if ($Key -eq "--from-source" -or $Key -eq "-fromsource") {
        $FromSource = $true
    } elseif ($Key -eq "-installdir" -or $Key -eq "--install-dir") {
        $Index++
        if ($Index -ge $args.Count) {
            Write-Die "Missing value for $Raw"
        }
        $InstallDir = [string]$args[$Index]
    } elseif ($Key.StartsWith("--install-dir=")) {
        $InstallDir = $Raw.Substring("--install-dir=".Length)
    } elseif ($Key -eq "-extensiondir" -or $Key -eq "--extension-dir") {
        $Index++
        if ($Index -ge $args.Count) {
            Write-Die "Missing value for $Raw"
        }
        $ExtensionDir = [string]$args[$Index]
    } elseif ($Key.StartsWith("--extension-dir=")) {
        $ExtensionDir = $Raw.Substring("--extension-dir=".Length)
    } elseif ($Key -eq "-h" -or $Key -eq "--help") {
        Show-Usage
        exit 0
    } else {
        Write-Die "Unknown option: $Raw (try --help)"
    }
    $Index++
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    Write-Die "InstallDir cannot be empty."
}
if ([string]::IsNullOrWhiteSpace($ExtensionDir)) {
    Write-Die "ExtensionDir cannot be empty."
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$ExtensionDir = [System.IO.Path]::GetFullPath($ExtensionDir)

try {
    try {
        $CurrentProtocols = [System.Net.ServicePointManager]::SecurityProtocol
        [System.Net.ServicePointManager]::SecurityProtocol = $CurrentProtocols -bor [System.Net.SecurityProtocolType]::Tls12
    } catch {
        # Newer runtimes negotiate TLS automatically.
    }

    $script:TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wjd-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $script:TmpDir -Force | Out-Null

    if ($FromSource) {
        Build-FromSource
        if ($null -eq $script:SourceBinary) {
            Write-Die "Source build did not produce a wjd.exe binary."
        }
        $script:ResolvedBinary = $script:SourceBinary
    } else {
        $Target = Get-WindowsTarget
        if ($null -eq $Target) {
            Try-SourceFallback "No prebuilt release binary exists for this Windows architecture"
            if ($null -eq $script:SourceBinary) {
                Write-Die "Source build did not produce a wjd.exe binary."
            }
            $script:ResolvedBinary = $script:SourceBinary
        } else {
            Prepare-Release -Target $Target
            if ($script:PrepareResult -eq 2) {
                Try-SourceFallback "No prebuilt release binary exists for $Target"
                if ($null -eq $script:SourceBinary) {
                    Write-Die "Source build did not produce a wjd.exe binary."
                }
                $script:ResolvedBinary = $script:SourceBinary
            } elseif ($script:PrepareResult -ne 0) {
                Write-Die "Could not prepare the release download."
            } else {
                $script:ResolvedBinary = $script:StagedBinary
            }
        }
    }

    Install-Binary -SourceBinary $script:ResolvedBinary -TargetDirectory $InstallDir
    $InstalledBinary = Join-Path $InstallDir "wjd.exe"
    Install-Extension -BinaryPath $InstalledBinary
    Update-UserPath -Directory $InstallDir
    Register-BrowserHost -BinaryPath $InstalledBinary

    $Version = $null
    $OldNoColor = $env:NO_COLOR
    $env:NO_COLOR = "1"
    try {
        $Version = & $InstalledBinary --version 2>$null
        if ($LASTEXITCODE -ne 0) {
            $Version = $null
        }
    } catch {
        $Version = $null
    } finally {
        if ($null -eq $OldNoColor) {
            Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
        } else {
            $env:NO_COLOR = $OldNoColor
        }
    }
    if ($null -ne $Version) {
        Write-Say "Version:            $($Version -join ' ')"
    }

    Write-Say ""
    Write-Say "Next steps:"
    Write-Say "  1. Open a new PowerShell window (or reload PATH in this one)."
    Write-Say "  2. Create your vault:        wjd init"
    Write-Say "  3. Add your first account:   wjd add github --gen"
    Write-Say "  4. Load the browser extension from:"
    Write-Say "       Chromium/Edge/Brave:     $(Join-Path $ExtensionDir 'chrome')"
    Write-Say "       Firefox:                 $(Join-Path $ExtensionDir 'firefox\manifest.json')"
    Write-Say "  5. Unlock for the browser bridge when needed: wjd unlock --ttl 5"
} finally {
    if ($null -ne $script:TmpDir -and (Test-Path -LiteralPath $script:TmpDir)) {
        Remove-Item -LiteralPath $script:TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
