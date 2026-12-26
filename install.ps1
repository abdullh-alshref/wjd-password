# Build and install the `wjd` Rust binary for the current user (no admin).
# Default location: %LOCALAPPDATA%\wjd-password\bin\wjd.exe

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "wjd-password\bin")
)

$ErrorActionPreference = "Stop"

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
'@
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

function Add-UserPath {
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
        $Present = $false
        foreach ($Part in $Parts) {
            $Candidate = $Part.Trim()
            $Expanded = [Environment]::ExpandEnvironmentVariables($Candidate)
            if ($Candidate.TrimEnd("\") -ieq $Normalized -or
                $Expanded.TrimEnd("\") -ieq $Normalized) {
                $Present = $true
                break
            }
        }

        if (-not $Present) {
            $Parts += $Directory
            $EnvKey.SetValue("Path", ($Parts -join ";"), $Kind)
            $Changed = $true
            Write-Say "Added $Directory to the user PATH (open a new terminal to pick it up)."
            Send-EnvironmentChanged
        } else {
            Write-Say "User PATH already contains $Directory."
        }
    } finally {
        $EnvKey.Close()
    }

    # Make the installed binary usable in the current PowerShell process too.
    $ProcessParts = @($env:Path -split ";" | Where-Object { $_ -ne "" })
    $InProcess = $false
    foreach ($Part in $ProcessParts) {
        if ($Part.TrimEnd("\") -ieq $Normalized) {
            $InProcess = $true
            break
        }
    }
    if (-not $InProcess) {
        $env:Path = "$Directory;$env:Path"
    }

    return $Changed
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    Write-Die "InstallDir cannot be empty."
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)

# Locate Rust/Cargo, including rustup's default install location on Windows.
if (-not (Test-CommandAvailable "cargo") -or -not (Test-CommandAvailable "rustc")) {
    Add-CargoToPath
}
if (-not (Test-CommandAvailable "cargo")) {
    Write-Die "Rust/Cargo was not found. Install Rust from https://rustup.rs and re-run this script."
}
if (-not (Test-CommandAvailable "rustc")) {
    Write-Die "Rust (rustc) was not found. Install the Rust toolchain from https://rustup.rs and re-run this script."
}

$RepoRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Get-Location).Path
}
if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot "Cargo.toml") -PathType Leaf)) {
    Write-Die "Cargo.toml not found in $RepoRoot. Run this script from the repository root."
}

Write-Say "Building wjd password (release)..."
Push-Location -LiteralPath $RepoRoot
try {
    if (Test-Path -LiteralPath (Join-Path $RepoRoot "Cargo.lock") -PathType Leaf) {
        & cargo build --release --locked
    } else {
        & cargo build --release
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Die "cargo build failed (exit code $LASTEXITCODE)."
    }
} finally {
    Pop-Location
}

$Binary = Join-Path $RepoRoot "target\release\wjd.exe"
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    Write-Die "Release binary not found at $Binary"
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$Target = Join-Path $InstallDir "wjd.exe"
$TempTarget = Join-Path $InstallDir ("wjd.exe.tmp." + $PID)
$InstallError = $null
try {
    Copy-Item -LiteralPath $Binary -Destination $TempTarget -Force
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
Write-Say "Installed: $Target"

[void](Add-UserPath $InstallDir)

$Version = $null
try {
    $Version = & $Target --version 2>$null
    if ($LASTEXITCODE -ne 0) {
        $Version = $null
    }
} catch {
    $Version = $null
}
if ($null -ne $Version) {
    Write-Say "Version: $($Version -join ' ')"
}

Write-Say ""
Write-Say "Next steps:"
Write-Say "  1. Open a new PowerShell window (or refresh PATH in this one)."
Write-Say "  2. Initialize a vault:         wjd init"
Write-Say "  3. Add your first account:     wjd add github --gen"
Write-Say "  4. Install the browser bridge: wjd browser install"
Write-Say "  5. Load the printed extension folders in your browser(s)."
