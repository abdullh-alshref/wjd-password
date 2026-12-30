# wjd password — clean uninstaller for Windows (PowerShell 5.1+).
#
# Removes the installed binary, browser extension files, native messaging
# manifests/registry entries, and the user PATH entry. The encrypted vault,
# sessions, and backups are left untouched unless --purge-vault / -PurgeVault
# is explicitly passed.

$ErrorActionPreference = "Stop"

$LocalAppData = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $LocalAppData = Join-Path $env:USERPROFILE "AppData\Local"
}

$InstallDir = Join-Path $LocalAppData "wjd"
$ExtensionDir = Join-Path $InstallDir "extension"
$PurgeVault = $false
$DataHome = if ([string]::IsNullOrWhiteSpace($env:WJD_HOME)) {
    Join-Path $env:USERPROFILE ".wjd_pass"
} else {
    $env:WJD_HOME
}

function Show-Usage {
    @"
Usage: uninstall.ps1 [--purge-vault] [-InstallDir <dir>] [-ExtensionDir <dir>] [--help]

Removes wjd.exe, browser extension files, native messaging host registry
entries/manifests, and the user PATH entry without Administrator rights.
The encrypted vault, session, and backups in %USERPROFILE%\.wjd_pass are
KEPT unless --purge-vault (or -PurgeVault) is passed.

Options:
  --purge-vault, -PurgeVault   Also delete the vault data directory.
  -InstallDir <dir>            Override the binary install directory.
  --install-dir <dir>
  -ExtensionDir <dir>          Override the extension install directory.
  --extension-dir <dir>
  -h, --help                   Show this help.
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

function Send-EnvironmentChanged {
    try {
        if (-not ("WjdUninstall.NativeMethods" -as [type])) {
            Add-Type -Namespace WjdUninstall -Name NativeMethods -MemberDefinition @'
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
        [void][WjdUninstall.NativeMethods]::SendMessageTimeout(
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

function Remove-UserPath {
    param([string]$Directory)

    $Normalized = $Directory.TrimEnd("\")
    $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $EnvKey) {
        return
    }
    try {
        $RawPath = $EnvKey.GetValue(
            "Path",
            "",
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        if ($null -ne $RawPath) {
            $CurrentPath = [string]$RawPath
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
            $Removed = $false
            foreach ($Part in $Parts) {
                $Candidate = $Part.Trim()
                $Expanded = [Environment]::ExpandEnvironmentVariables($Candidate)
                if (($Candidate.TrimEnd("\") -ieq $Normalized) -or
                    ($Expanded.TrimEnd("\") -ieq $Normalized)) {
                    $Removed = $true
                    continue
                }
                [void]$Kept.Add($Candidate)
            }
            if ($Removed) {
                $EnvKey.SetValue("Path", ($Kept -join ";"), $Kind)
                Write-Say "Removed $Directory from the user PATH."
                Send-EnvironmentChanged
            } else {
                Write-Say "User PATH did not contain $Directory."
            }
        }
    } finally {
        $EnvKey.Close()
    }

    # Remove from the current process PATH too.
    $ProcessParts = @($env:Path -split ";" | Where-Object { $_ -ne "" })
    $ProcessKept = New-Object System.Collections.Generic.List[string]
    foreach ($Part in $ProcessParts) {
        if ($Part.TrimEnd("\") -ieq $Normalized) {
            continue
        }
        [void]$ProcessKept.Add($Part)
    }
    $env:Path = ($ProcessKept -join ";")
}

# Parse arguments manually so both PowerShell-style (-PurgeVault) and
# POSIX-style (--purge-vault / --install-dir / --extension-dir) work.
$Index = 0
while ($Index -lt $args.Count) {
    $Raw = [string]$args[$Index]
    $Key = $Raw.ToLowerInvariant()
    if ($Key -eq "--purge-vault" -or $Key -eq "-purgevault") {
        $PurgeVault = $true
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

$Binary = Join-Path $InstallDir "wjd.exe"
if (Test-Path -LiteralPath $Binary -PathType Leaf) {
    $OldNoColor = $env:NO_COLOR
    $env:NO_COLOR = "1"
    try {
        $null = & $Binary browser uninstall --all
        if ($LASTEXITCODE -eq 0) {
            Write-Say "Unregistered browser native messaging host."
        } else {
            Write-Say "Warning: browser native host unregistration returned exit code $LASTEXITCODE."
        }
    } catch {
        Write-Say "Warning: could not unregister browser native host: $($_.Exception.Message)"
    } finally {
        if ($null -eq $OldNoColor) {
            Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
        } else {
            $env:NO_COLOR = $OldNoColor
        }
    }

    Remove-Item -LiteralPath $Binary -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Binary) {
        Write-Die "Could not remove $Binary (close any running wjd.exe and retry)."
    }
    Write-Say "Removed binary: $Binary"
} else {
    Write-Say "Binary not found: $Binary"
}

# Remove extension folders generated by `wjd browser install` and the
# extension package installed by install.ps1, preserving vault/session/backups.
$GeneratedExtension = Join-Path $DataHome "extension"
if (Test-Path -LiteralPath $GeneratedExtension) {
    Remove-Item -LiteralPath $GeneratedExtension -Recurse -Force -ErrorAction SilentlyContinue
    Write-Say "Removed generated extension builds: $GeneratedExtension"
}
$NativeHostDir = Join-Path $DataHome "native_host"
if (Test-Path -LiteralPath $NativeHostDir) {
    $Remaining = @(Get-ChildItem -LiteralPath $NativeHostDir -Force -ErrorAction SilentlyContinue)
    if ($Remaining.Count -eq 0) {
        Remove-Item -LiteralPath $NativeHostDir -Force -ErrorAction SilentlyContinue
    }
}

if (Test-Path -LiteralPath $ExtensionDir) {
    Remove-Item -LiteralPath $ExtensionDir -Recurse -Force
    Write-Say "Removed extension: $ExtensionDir"
}

# Remove packaged guide/docs/icon assets installed alongside wjd.exe.
foreach ($AssetFile in @("README.md", "LICENSE", "guide.html", "guide.css", "guide.js")) {
    $AssetPath = Join-Path $InstallDir $AssetFile
    if (Test-Path -LiteralPath $AssetPath) {
        Remove-Item -LiteralPath $AssetPath -Force -ErrorAction SilentlyContinue
    }
}
$IconsDir = Join-Path $InstallDir "icons"
if (Test-Path -LiteralPath $IconsDir) {
    Remove-Item -LiteralPath $IconsDir -Recurse -Force -ErrorAction SilentlyContinue
}
$GuideDir = Join-Path $InstallDir "guide"
if (Test-Path -LiteralPath $GuideDir) {
    Remove-Item -LiteralPath $GuideDir -Recurse -Force -ErrorAction SilentlyContinue
}

if (Test-Path -LiteralPath $InstallDir) {
    $Remaining = @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)
    if ($Remaining.Count -eq 0) {
        Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
    }
}

Remove-UserPath -Directory $InstallDir

if ($PurgeVault) {
    $RootPath = [System.IO.Path]::GetPathRoot($DataHome)
    if ([string]::IsNullOrWhiteSpace($DataHome) -or $DataHome.TrimEnd("\") -eq $RootPath.TrimEnd("\")) {
        Write-Die "Refusing to purge unsafe vault path: '$DataHome'"
    }
    if (Test-Path -LiteralPath $DataHome) {
        Remove-Item -LiteralPath $DataHome -Recurse -Force
        Write-Say "Purged vault data: $DataHome"
    } else {
        Write-Say "No vault data found at $DataHome"
    }
} else {
    Write-Say "Vault data kept at $DataHome (pass --purge-vault or -PurgeVault to delete it)."
}

Write-Say "Uninstall complete."
