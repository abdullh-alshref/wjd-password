# wjd password — one-command installer for Windows (PowerShell 5.1+).
#
# Downloads only checksums.txt and the prebuilt release binary archive from
# GitHub, verifies SHA-256 before safe extraction, installs per-user (never
# needs Administrator rights), builds both browser extensions locally from the
# verified binary, updates the user and current-session PATH idempotently,
# registers the browser native messaging host, and opens the offline
# onboarding guide once on a fresh install.

$ErrorActionPreference = "Stop"

$Repo = "abdullh-alshref/wjd-password"
$ReleaseBase = "https://github.com/$Repo/releases/latest/download"

$LocalAppData = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $LocalAppData = Join-Path $env:USERPROFILE "AppData\Local"
}

$FromSource = $false
$NoOpen = $false
$InstallDir = Join-Path $LocalAppData "wjd-password\bin"
$ExtensionDir = Join-Path $LocalAppData "wjd-password\extension"
$DataDir = if ([string]::IsNullOrWhiteSpace($env:WJD_HOME)) {
    Join-Path $env:USERPROFILE ".wjd_pass"
} else {
    $env:WJD_HOME
}

$script:TmpDir = $null
$script:SourceBinary = $null
$script:StagedBinary = $null
$script:ResolvedBinary = $null
$script:PrepareResult = 0
$script:LastDownloadError = ""

function Show-Usage {
    @"
Usage: install.ps1 [-FromSource] [-NoOpen] [-InstallDir <dir>] [-ExtensionDir <dir>] [--help]

Installs the latest wjd release without Rust, Cargo, Python, build tools, or
Administrator rights:
  binary    -> %LOCALAPPDATA%\wjd-password\bin\wjd.exe
  extension -> %LOCALAPPDATA%\wjd-password\extension\{chrome,firefox}

Only checksums.txt and the prebuilt binary archive are downloaded. Every
downloaded asset is verified against the release's SHA-256 checksums.txt
before safe extraction, and the verified binary builds both extensions
locally. The offline quick-start guide opens once on a fresh install.

Options:
  --from-source, -FromSource      Build from the local source checkout with
                                  Cargo instead of downloading a release
                                  (respects CARGO_TARGET_DIR).
  --no-open, -NoOpen              Do not open the offline guide.
  -InstallDir <dir>               Override the binary install directory.
  --install-dir <dir>
  -ExtensionDir <dir>             Override the extension install directory.
  --extension-dir <dir>
  -h, --help                      Show this help.

Environment overrides:
  WJD_HOME                        Override the vault data directory.
  WJD_NO_GUIDE=1                  Do not open the offline guide.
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
            Write-Say "  added $Directory to the user PATH (available in this PowerShell session now)."
        } elseif ($RemovedDuplicate) {
            $Changed = $true
            Write-Say "  removed duplicate entries for $Directory from the user PATH."
        } else {
            Write-Say "  user PATH already contains $Directory."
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
    Write-Say "  building wjd password from source (optimized release)..."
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
        "X64" { return "x86_64-pc-windows-msvc" }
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
    Write-Say "  verified SHA-256: $Asset"
}

function Expand-ReleaseBinary {
    param([string]$ArchivePath, [string]$DestinationDir)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    $Staged = Join-Path $DestinationDir "wjd.exe"
    if (Test-Path -LiteralPath $Staged) {
        Remove-Item -LiteralPath $Staged -Force
    }

    $Zip = $null
    try {
        $Zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        $Entries = @($Zip.Entries)
        if ($Entries.Count -ne 1) {
            Write-Die "Release archive must contain exactly one file (wjd.exe); found $($Entries.Count) entries."
        }
        $Entry = $Entries[0]
        $RawName = [string]$Entry.FullName
        $Normalized = $RawName.Replace("\", "/")
        if (
            [string]::IsNullOrWhiteSpace($RawName) -or
            $RawName.StartsWith("/") -or
            $RawName.StartsWith("\") -or
            $RawName -match '^[A-Za-z]:' -or
            $Normalized -match '(^|/)\.\.($|/)' -or
            $Normalized -ne "wjd.exe"
        ) {
            Write-Die "Refusing to extract unexpected or unsafe archive entry: $RawName"
        }
        $Input = $Entry.Open()
        $Output = $null
        try {
            $Output = [System.IO.File]::Open(
                $Staged,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None
            )
            $Input.CopyTo($Output)
        } finally {
            if ($null -ne $Output) {
                $Output.Dispose()
            }
            $Input.Dispose()
        }
    } catch {
        Write-Die "Could not safely extract $ArchivePath : $($_.Exception.Message)"
    } finally {
        if ($null -ne $Zip) {
            $Zip.Dispose()
        }
    }
    if (-not (Test-Path -LiteralPath $Staged -PathType Leaf)) {
        Write-Die "Release archive $ArchivePath did not contain wjd.exe."
    }
    return $Staged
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
    Write-Say "  downloaded checksums.txt and $ReleaseAsset"

    # Mandatory integrity gate: verify before any extraction or installation.
    Assert-Checksum -Path $BinaryArchive -Asset $ReleaseAsset -ChecksumsFile $Checksums

    $ExtractBinaryDir = Join-Path $script:TmpDir "bin"
    $script:StagedBinary = Expand-ReleaseBinary -ArchivePath $BinaryArchive -DestinationDir $ExtractBinaryDir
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
    Write-Say "  installed binary: $Target"
}

function Install-Extension {
    param([string]$BinaryPath)
    if (Test-Path -LiteralPath $ExtensionDir) {
        $Item = Get-Item -LiteralPath $ExtensionDir -Force
        if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Die "Extension directory must not be a symbolic link or reparse point: $ExtensionDir"
        }
    } else {
        New-Item -ItemType Directory -Path $ExtensionDir -Force | Out-Null
    }
    $null = & $BinaryPath browser build --output $ExtensionDir
    if ($LASTEXITCODE -ne 0) {
        Write-Die "Could not build browser extensions into $ExtensionDir"
    }
    foreach ($Variant in @("chrome", "firefox")) {
        $VariantDir = Join-Path $ExtensionDir $Variant
        if (-not (Test-Path -LiteralPath (Join-Path $VariantDir "manifest.json") -PathType Leaf)) {
            Write-Die "Browser extension build is missing manifest.json in $VariantDir"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $VariantDir "guide.html") -PathType Leaf)) {
            Write-Die "Browser extension build is missing guide.html in $VariantDir"
        }
        Write-Say "  built extension: $VariantDir"
    }
}

function Register-BrowserHost {
    param([string]$BinaryPath)
    $OldNoColor = $env:NO_COLOR
    $env:NO_COLOR = "1"
    try {
        $null = & $BinaryPath browser install
        if ($LASTEXITCODE -eq 0) {
            Write-Say "  registered native messaging host for Chrome, Chromium, Edge, Brave, and Firefox."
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

function Show-GuideOnce {
    param([string]$ExtensionRoot)
    $GuideRoot = Join-Path $ExtensionRoot "chrome"
    $GuidePath = Join-Path $GuideRoot "guide.html"
    if (-not (Test-Path -LiteralPath $GuidePath -PathType Leaf)) {
        return
    }
    $GuideItem = Get-Item -LiteralPath $GuidePath -Force
    if (($GuideItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Say "  offline guide: $GuidePath"
        return
    }
    $FullGuide = [System.IO.Path]::GetFullPath($GuidePath)
    if (
        [string]::IsNullOrWhiteSpace($FullGuide) -or
        -not [System.IO.Path]::IsPathRooted($FullGuide) -or
        ($FullGuide -match '[\x00-\x1f]')
    ) {
        Write-Say "  offline guide: $GuidePath"
        return
    }

    if ($NoOpen -or -not [string]::IsNullOrWhiteSpace($env:WJD_NO_GUIDE)) {
        Write-Say "  offline guide: $FullGuide (auto-open skipped)"
        return
    }

    $Marker = Join-Path $DataDir ".guide_shown"
    $MarkerItem = Get-Item -LiteralPath $Marker -Force -ErrorAction SilentlyContinue
    if ($null -ne $MarkerItem) {
        return
    }
    if (Test-Path -LiteralPath $DataDir) {
        $DataItem = Get-Item -LiteralPath $DataDir -Force
        if (($DataItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Say "  offline guide: $FullGuide"
            return
        }
    } else {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    try {
        [System.IO.File]::WriteAllText($Marker, "shown`n")
    } catch {
        Write-Say "  offline guide: $FullGuide"
        return
    }

    $CanOpen = [Environment]::UserInteractive
    if (
        -not [string]::IsNullOrWhiteSpace($env:SSH_CONNECTION) -or
        -not [string]::IsNullOrWhiteSpace($env:SSH_CLIENT) -or
        -not [string]::IsNullOrWhiteSpace($env:SSH_TTY) -or
        ($env:SESSIONNAME -ieq "Services")
    ) {
        $CanOpen = $false
    }
    if ($CanOpen) {
        try {
            $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $Principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $Identity
            if ($Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                $CanOpen = $false
            }
        } catch {
            $CanOpen = $false
        }
    }
    if ($CanOpen) {
        try {
            $StartInfo = New-Object System.Diagnostics.ProcessStartInfo
            $StartInfo.FileName = $FullGuide
            $StartInfo.UseShellExecute = $true
            $null = [System.Diagnostics.Process]::Start($StartInfo)
            Write-Say "  opened offline guide: $FullGuide"
            return
        } catch {
            # Fall through to printing the validated local path.
        }
    }
    Write-Say "  offline guide: $FullGuide"
    Write-Say "    Open this local file in any browser for setup and security tips."
}

# Parse arguments manually so both PowerShell-style (-FromSource / -NoOpen) and
# POSIX-style (--from-source / --no-open / --install-dir) work.
$Index = 0
while ($Index -lt $args.Count) {
    $Raw = [string]$args[$Index]
    $Key = $Raw.ToLowerInvariant()
    if ($Key -eq "--from-source" -or $Key -eq "-fromsource") {
        $FromSource = $true
    } elseif ($Key -eq "--no-open" -or $Key -eq "-noopen") {
        $NoOpen = $true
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
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    Write-Die "Data directory cannot be empty."
}
if (($InstallDir -match '[\x00-\x1f]') -or ($ExtensionDir -match '[\x00-\x1f]') -or ($DataDir -match '[\x00-\x1f]')) {
    Write-Die "Install paths must not contain control characters."
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$ExtensionDir = [System.IO.Path]::GetFullPath($ExtensionDir)
$DataDir = [System.IO.Path]::GetFullPath($DataDir)

try {
    try {
        $CurrentProtocols = [System.Net.ServicePointManager]::SecurityProtocol
        [System.Net.ServicePointManager]::SecurityProtocol = $CurrentProtocols -bor [System.Net.SecurityProtocolType]::Tls12
    } catch {
        # Newer runtimes negotiate TLS automatically.
    }

    $script:TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wjd-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $script:TmpDir -Force | Out-Null

    Write-Say "[1/6] Detecting Windows architecture"
    $Target = Get-WindowsTarget
    if ($null -ne $Target) {
        Write-Say "  $Target"
    } else {
        Write-Say "  no prebuilt release for this Windows architecture"
    }

    if ($FromSource) {
        Write-Say "[2/6] Building from source"
        Build-FromSource
        if ($null -eq $script:SourceBinary) {
            Write-Die "Source build did not produce a wjd.exe binary."
        }
        $script:ResolvedBinary = $script:SourceBinary
    } elseif ($null -ne $Target) {
        Write-Say "[2/6] Downloading and verifying release"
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
    } else {
        Write-Say "[2/6] Building from source"
        Try-SourceFallback "No prebuilt release binary exists for this Windows architecture"
        if ($null -eq $script:SourceBinary) {
            Write-Die "Source build did not produce a wjd.exe binary."
        }
        $script:ResolvedBinary = $script:SourceBinary
    }

    Write-Say "[3/6] Installing wjd binary"
    Install-Binary -SourceBinary $script:ResolvedBinary -TargetDirectory $InstallDir
    $InstalledBinary = Join-Path $InstallDir "wjd.exe"

    Write-Say "[4/6] Building browser extensions locally"
    Install-Extension -BinaryPath $InstalledBinary

    Write-Say "[5/6] Configuring PATH and browser bridge"
    Update-UserPath -Directory $InstallDir
    Register-BrowserHost -BinaryPath $InstalledBinary

    Write-Say "[6/6] Finishing setup"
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
        Write-Say "  version: $($Version -join ' ')"
    }
    Show-GuideOnce -ExtensionRoot $ExtensionDir

    Write-Say ""
    Write-Say "Next steps:"
    Write-Say "  1. Create your vault:        wjd init"
    Write-Say "  2. Add your first account:   wjd add github --gen"
    Write-Say "  3. Retrieve securely:        wjd get github"
    Write-Say "  4. Lock when finished:       wjd lock"
    Write-Say "  5. Load the browser extension from:"
    Write-Say "       Chromium/Edge/Brave:     $(Join-Path $ExtensionDir 'chrome')"
    Write-Say "       Firefox:                 $(Join-Path $ExtensionDir 'firefox\manifest.json')"
    Write-Say "  6. Unlock for browser use:   wjd unlock --ttl 5"
    Write-Say '  7. Optional Bash prompt:     add eval "$(wjd shell-init bash)" to ~/.bashrc'
    Write-Say "  Offline guide:               $(Join-Path $ExtensionDir 'chrome\guide.html')"
} finally {
    if ($null -ne $script:TmpDir -and (Test-Path -LiteralPath $script:TmpDir)) {
        Remove-Item -LiteralPath $script:TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
