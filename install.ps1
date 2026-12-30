# wjd password — zero-dependency one-command installer for Windows (PowerShell 5.1+).
#
# Downloads the prebuilt standalone release archive and checksums.txt from
# GitHub, verifies SHA-256 fail-closed, validates every ZIP entry against a
# strict allowlist before safe extraction into %LOCALAPPDATA%\wjd, updates the
# user and current-session PATH idempotently, registers the browser native
# messaging host, and opens the offline onboarding guide once. No Rust, Cargo,
# compilers, or Administrator rights are required.

$ErrorActionPreference = "Stop"

$Repo = "abdullh-alshref/wjd-password"
$ReleaseBase = "https://github.com/$Repo/releases/latest/download"

$LocalAppData = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $LocalAppData = Join-Path $env:USERPROFILE "AppData\Local"
}

$NoOpen = $false
if (-not [string]::IsNullOrWhiteSpace($env:WJD_INSTALL_DIR)) {
    $InstallDir = $env:WJD_INSTALL_DIR
} else {
    $InstallDir = Join-Path $LocalAppData "wjd"
}
$DataDir = if ([string]::IsNullOrWhiteSpace($env:WJD_HOME)) {
    Join-Path $env:USERPROFILE ".wjd_pass"
} else {
    $env:WJD_HOME
}

$script:TmpDir = $null
$script:LastDownloadError = ""
$script:AllowedEntryPattern = '^(wjd\.exe|README\.md|LICENSE|guide\.html|guide\.css|guide\.js|icons/icon(\.svg|(16|32|48|128)\.png)|extension/(chrome|firefox)/(manifest\.json|compat\.js|background\.js|content\.js|popup\.html|popup\.css|popup\.js|guide\.html|guide\.css|guide\.js)|extension/(chrome|firefox)/icons/icon(\.svg|(16|32|48|128)\.png))$'
$script:RequiredEntries = @(
    "wjd.exe",
    "README.md",
    "LICENSE",
    "guide.html",
    "guide.css",
    "guide.js",
    "icons/icon128.png",
    "extension/chrome/manifest.json",
    "extension/chrome/guide.html",
    "extension/chrome/guide.js",
    "extension/chrome/icons/icon128.png",
    "extension/firefox/manifest.json",
    "extension/firefox/guide.html",
    "extension/firefox/guide.js",
    "extension/firefox/icons/icon128.png"
)

function Show-Usage {
    @"
Usage: install.ps1 [-NoOpen] [-InstallDir <dir>] [--help]

Installs the latest prebuilt wjd release without Rust, Cargo, compilers,
Python, build tools, or Administrator rights:
  binary     -> %LOCALAPPDATA%\wjd\wjd.exe
  extensions -> %LOCALAPPDATA%\wjd\extension\{chrome,firefox}
  guide      -> %LOCALAPPDATA%\wjd\guide.html (+ guide assets)

Only checksums.txt and the matching standalone ZIP archive are downloaded.
The archive's SHA-256 is verified before extraction, every ZIP member is
validated against a strict allowlist, and extraction lands directly in the
per-user %LOCALAPPDATA%\wjd directory. No local compilation is performed. The
offline quick-start guide opens once on a fresh install.

Options:
  --no-open, -NoOpen        Do not open the offline guide.
  -InstallDir <dir>         Override the install directory (%LOCALAPPDATA%\wjd).
  --install-dir <dir>
  -h, --help                Show this help.

Environment overrides:
  WJD_INSTALL_DIR           Override the install directory.
  WJD_HOME                  Override the vault data directory.
  WJD_NO_GUIDE=1            Do not open the offline guide.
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
    $MatchesFound = 0
    foreach ($Line in @(Get-Content -LiteralPath $ChecksumsFile)) {
        $Trimmed = $Line.Trim()
        if ($Trimmed -eq "") {
            continue
        }
        if ($Trimmed -cmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $Name = $Matches[2].Trim()
            if ($Name -ceq $Asset) {
                $MatchesFound++
                $Expected = $Matches[1].ToLowerInvariant()
            }
        }
    }
    if ($MatchesFound -eq 0) {
        Write-Die "No checksum entry for $Asset in checksums.txt. Aborting."
    }
    if ($MatchesFound -gt 1) {
        Write-Die "Duplicate checksum entries for $Asset in checksums.txt. Aborting."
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

function Expand-ReleasePackage {
    param([string]$ArchivePath, [string]$DestinationDir)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Root = [System.IO.Path]::GetFullPath($DestinationDir)
    New-Item -ItemType Directory -Path $Root -Force | Out-Null
    $Prefix = $Root.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    $Seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    $Zip = $null
    try {
        $Zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        $Entries = @($Zip.Entries)
        if ($Entries.Count -eq 0) {
            Write-Die "Release archive $ArchivePath is empty."
        }
        foreach ($Entry in $Entries) {
            $Raw = [string]$Entry.FullName
            if ([string]::IsNullOrWhiteSpace($Raw)) {
                Write-Die "Release archive contains an entry with an empty name."
            }
            if ($Raw.Contains("\")) {
                Write-Die "Refusing archive entry with backslash separator: $Raw"
            }
            if (
                $Raw.StartsWith("/") -or
                $Raw -match '^[A-Za-z]:' -or
                $Raw -match '(^|/)\.\.($|/)' -or
                $Raw.EndsWith("/")
            ) {
                Write-Die "Refusing to extract unsafe archive entry: $Raw"
            }
            if (-not ($Raw -cmatch $script:AllowedEntryPattern)) {
                Write-Die "Refusing unexpected archive entry: $Raw"
            }
            if (-not $Seen.Add($Raw)) {
                Write-Die "Refusing duplicate archive entry: $Raw"
            }
        }
        foreach ($RequiredEntry in $script:RequiredEntries) {
            if (-not $Seen.Contains($RequiredEntry)) {
                Write-Die "Release archive is missing required entry: $RequiredEntry"
            }
        }

        foreach ($Entry in $Entries) {
            $Raw = [string]$Entry.FullName
            $Relative = $Raw.Replace("/", [System.IO.Path]::DirectorySeparatorChar)
            $TargetPath = [System.IO.Path]::GetFullPath((Join-Path $Root $Relative))
            if (-not $TargetPath.StartsWith($Prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                Write-Die "Refusing archive entry outside extraction root: $Raw"
            }
            $Parent = [System.IO.Path]::GetDirectoryName($TargetPath)
            if (-not [string]::IsNullOrWhiteSpace($Parent)) {
                New-Item -ItemType Directory -Path $Parent -Force | Out-Null
            }
            $InputStream = $Entry.Open()
            $OutputStream = $null
            try {
                $OutputStream = [System.IO.File]::Open(
                    $TargetPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                $InputStream.CopyTo($OutputStream)
            } catch {
                Write-Die "Could not safely extract $Raw : $($_.Exception.Message)"
            } finally {
                if ($null -ne $OutputStream) {
                    $OutputStream.Dispose()
                }
                $InputStream.Dispose()
            }
        }
    } catch {
        Write-Die "Could not safely extract $ArchivePath : $($_.Exception.Message)"
    } finally {
        if ($null -ne $Zip) {
            $Zip.Dispose()
        }
    }

    foreach ($RequiredEntry in $script:RequiredEntries) {
        $CheckPath = Join-Path $Root ($RequiredEntry.Replace("/", "\"))
        if (-not (Test-Path -LiteralPath $CheckPath -PathType Leaf)) {
            Write-Die "Extracted package is missing required file: $RequiredEntry"
        }
    }
    return $Root
}

function Prepare-Release {
    param([string]$Target)
    $ReleaseAsset = "wjd-$Target.zip"
    $Checksums = Join-Path $script:TmpDir "checksums.txt"
    $Rc = Get-ReleaseAsset -Asset "checksums.txt" -Destination $Checksums
    if ($Rc -eq 2) {
        Write-Die "No published release was found (checksums.txt missing at $ReleaseBase)."
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download checksums.txt from $ReleaseBase (network error). $($script:LastDownloadError)"
    }

    $Archive = Join-Path $script:TmpDir $ReleaseAsset
    $Rc = Get-ReleaseAsset -Asset $ReleaseAsset -Destination $Archive
    if ($Rc -eq 2) {
        Write-Die "No prebuilt release archive $ReleaseAsset exists for this release."
    }
    if ($Rc -ne 0) {
        Write-Die "Could not download $ReleaseAsset from $ReleaseBase (network error). $($script:LastDownloadError)"
    }
    Write-Say "  downloaded checksums.txt and $ReleaseAsset"

    # Mandatory integrity gate: verify before any extraction or installation.
    Assert-Checksum -Path $Archive -Asset $ReleaseAsset -ChecksumsFile $Checksums
    $ExtractDir = Join-Path $script:TmpDir "package"
    $Extracted = Expand-ReleasePackage -ArchivePath $Archive -DestinationDir $ExtractDir
    return $Extracted
}

function Install-Package {
    param([string]$SourceDir, [string]$TargetDir)
    $SourceRoot = [System.IO.Path]::GetFullPath($SourceDir)
    $TargetRoot = [System.IO.Path]::GetFullPath($TargetDir).TrimEnd([char[]]@('\', '/'))
    if ([string]::IsNullOrWhiteSpace($TargetRoot) -or $TargetRoot -eq [System.IO.Path]::GetPathRoot($TargetRoot).TrimEnd([char[]]@('\', '/'))) {
        Write-Die "Refusing unsafe install directory: $TargetDir"
    }
    if (Test-Path -LiteralPath $TargetRoot) {
        $Item = Get-Item -LiteralPath $TargetRoot -Force
        if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Die "Install directory must not be a symbolic link or reparse point: $TargetRoot"
        }
        if (-not $Item.PSIsContainer) {
            Write-Die "Install path is not a directory: $TargetRoot"
        }
    } else {
        New-Item -ItemType Directory -Path $TargetRoot -Force | Out-Null
    }
    $Prefix = $TargetRoot + [System.IO.Path]::DirectorySeparatorChar
    $Files = @(Get-ChildItem -LiteralPath $SourceRoot -Recurse -File -Force)
    if ($Files.Count -eq 0) {
        Write-Die "Extracted package contains no files to install."
    }
    foreach ($File in $Files) {
        $Relative = $File.FullName.Substring($SourceRoot.Length).TrimStart([char[]]@('\', '/'))
        $DestinationPath = [System.IO.Path]::GetFullPath((Join-Path $TargetRoot $Relative))
        if (-not $DestinationPath.StartsWith($Prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Die "Refusing to install file outside target directory: $Relative"
        }
        $Parent = [System.IO.Path]::GetDirectoryName($DestinationPath)
        if ([string]::IsNullOrWhiteSpace($Parent)) {
            Write-Die "Refusing to install file without a parent directory: $Relative"
        }
        $CheckDir = $Parent
        while (-not [string]::IsNullOrWhiteSpace($CheckDir) -and $CheckDir.Length -ge $TargetRoot.Length) {
            if (Test-Path -LiteralPath $CheckDir) {
                $DirItem = Get-Item -LiteralPath $CheckDir -Force
                if (($DirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    Write-Die "Refusing to install through a symbolic link or reparse point: $CheckDir"
                }
                if (-not $DirItem.PSIsContainer) {
                    Write-Die "Install path component is not a directory: $CheckDir"
                }
            }
            $NextDir = Split-Path -Parent $CheckDir
            if ([string]::IsNullOrWhiteSpace($NextDir) -or $NextDir -eq $CheckDir -or $NextDir.Length -lt $TargetRoot.Length) {
                break
            }
            $CheckDir = $NextDir
        }
        New-Item -ItemType Directory -Path $Parent -Force | Out-Null
        if (Test-Path -LiteralPath $DestinationPath) {
            $Existing = Get-Item -LiteralPath $DestinationPath -Force
            if (($Existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Write-Die "Refusing to replace a symbolic link or reparse point: $DestinationPath"
            }
            if ($Existing.PSIsContainer) {
                Write-Die "Refusing to overwrite a directory with a file: $DestinationPath"
            }
        }
        $TempTarget = Join-Path $Parent ("." + $File.Name + ".tmp." + $PID + "." + [Guid]::NewGuid().ToString("N"))
        $InstallError = $null
        try {
            Copy-Item -LiteralPath $File.FullName -Destination $TempTarget -Force
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                [System.IO.File]::Replace($TempTarget, $DestinationPath, $null)
            } else {
                [System.IO.File]::Move($TempTarget, $DestinationPath)
            }
        } catch {
            $InstallError = $_.Exception.Message
        } finally {
            if (Test-Path -LiteralPath $TempTarget) {
                Remove-Item -LiteralPath $TempTarget -Force -ErrorAction SilentlyContinue
            }
        }
        if ($null -ne $InstallError) {
            Write-Die "Could not install ${Relative} to ${DestinationPath} (close any running wjd.exe and retry): $InstallError"
        }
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
    param([string]$InstallRoot)
    $GuidePath = Join-Path $InstallRoot "guide.html"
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

# Parse arguments manually so both PowerShell-style (-NoOpen) and
# POSIX-style (--no-open / --install-dir) work.
$Index = 0
while ($Index -lt $args.Count) {
    $Raw = [string]$args[$Index]
    $Key = $Raw.ToLowerInvariant()
    if ($Key -eq "--no-open" -or $Key -eq "-noopen") {
        $NoOpen = $true
    } elseif ($Key -eq "-installdir" -or $Key -eq "--install-dir") {
        $Index++
        if ($Index -ge $args.Count) {
            Write-Die "Missing value for $Raw"
        }
        $InstallDir = [string]$args[$Index]
    } elseif ($Key.StartsWith("--install-dir=")) {
        $InstallDir = $Raw.Substring("--install-dir=".Length)
    } elseif ($Key -eq "-h" -or $Key -eq "--help") {
        Show-Usage
        exit 0
    } else {
        Write-Die "Unknown option: $Raw (try --help)"
    }
    $Index++
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    Write-Die "Install directory cannot be empty."
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    Write-Die "Data directory cannot be empty."
}
if (($InstallDir -match '[\x00-\x1f]') -or ($DataDir -match '[\x00-\x1f]')) {
    Write-Die "Install paths must not contain control characters."
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$ExtensionDir = Join-Path $InstallDir "extension"

try {
    try {
        $CurrentProtocols = [System.Net.ServicePointManager]::SecurityProtocol
        [System.Net.ServicePointManager]::SecurityProtocol = $CurrentProtocols -bor [System.Net.SecurityProtocolType]::Tls12
    } catch {
        # Newer runtimes negotiate TLS automatically.
    }

    $script:TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wjd-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $script:TmpDir -Force | Out-Null

    Write-Say "[1/5] Detecting Windows architecture"
    $Target = Get-WindowsTarget
    if ($null -eq $Target) {
        Write-Die "Unsupported Windows architecture for prebuilt releases (x86_64 required)."
    }
    Write-Say "  $Target"

    Write-Say "[2/5] Downloading, verifying, and extracting prebuilt release"
    $StagedPackage = Prepare-Release -Target $Target

    Write-Say "[3/5] Installing wjd and bundled extension/guide assets"
    Install-Package -SourceDir $StagedPackage -TargetDir $InstallDir
    $InstalledBinary = Join-Path $InstallDir "wjd.exe"
    if (-not (Test-Path -LiteralPath $InstalledBinary -PathType Leaf)) {
        Write-Die "Installed package is missing $InstalledBinary"
    }
    Write-Say "  installed binary: $InstalledBinary"
    Write-Say "  installed extension: $ExtensionDir\chrome"
    Write-Say "  installed extension: $ExtensionDir\firefox"
    Write-Say "  installed guide: $(Join-Path $InstallDir 'guide.html')"

    Write-Say "[4/5] Configuring PATH and browser bridge"
    Update-UserPath -Directory $InstallDir
    Register-BrowserHost -BinaryPath $InstalledBinary

    Write-Say "[5/5] Finishing setup"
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
    Show-GuideOnce -InstallRoot $InstallDir

    Write-Say ""
    Write-Say "wjd ready: $InstalledBinary"
    Write-Say "Next steps:"
    Write-Say "  1. Create your vault:        wjd init"
    Write-Say "  2. Add your first account:   wjd add github --gen"
    Write-Say "  3. Retrieve securely:        wjd get github"
    Write-Say "  4. Lock when finished:       wjd lock"
    Write-Say "  5. Load the browser extension from:"
    Write-Say "       Chromium/Edge/Brave:     $ExtensionDir\chrome"
    Write-Say "       Firefox:                 $ExtensionDir\firefox\manifest.json"
    Write-Say "  6. Unlock for browser use:   wjd unlock --ttl 5"
    Write-Say '  7. Optional Bash prompt:     add eval "$(wjd shell-init bash)" to ~/.bashrc'
    Write-Say "  Offline guide:               $(Join-Path $InstallDir 'guide.html')"
} finally {
    if ($null -ne $script:TmpDir -and (Test-Path -LiteralPath $script:TmpDir)) {
        Remove-Item -LiteralPath $script:TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
