Write-Host "Installing Kubescape..." -ForegroundColor Cyan

$BASE_DIR = "$env:USERPROFILE\.kubescape"
$KUBESCAPE_EXEC = "kubescape.exe"

# Determine architecture
$procArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = if ([Environment]::Is64BitOperatingSystem) {
    if ($procArch -eq "ARM64") { "arm64" } else { "amd64" }
} else {
    Write-Host "Error: 32-bit systems are not supported" -ForegroundColor Red
    exit 1
}

# Get latest release version from GitHub API
function Get-LatestVersion {
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/kubescape/kubescape/releases/latest" -UseBasicParsing
        return $release.tag_name
    } catch {
        Write-Host "Error: Failed to fetch latest release version" -ForegroundColor Red
        exit 1
    }
}

# Parse command line arguments
$version = $null
$autoConfirmPath = $false
$skipPathPrompt = $false

for ($i = 0; $i -lt $args.Count; $i++) {
    switch -Exact ($args[$i]) {
        "-v" {
            if ($i + 1 -lt $args.Count -and -not $args[$i + 1].StartsWith("-")) {
                $version = $args[++$i]
            } else {
                Write-Host "Error: -v requires a version argument" -ForegroundColor Red
                exit 1
            }
        }
        "--version" {
            if ($i + 1 -lt $args.Count -and -not $args[$i + 1].StartsWith("-")) {
                $version = $args[++$i]
            } else {
                Write-Host "Error: --version requires a version argument" -ForegroundColor Red
                exit 1
            }
        }
        "-y" { $autoConfirmPath = $true }
        "-Yes" { $autoConfirmPath = $true }
        "--yes" { $autoConfirmPath = $true }
        "-NonInteractive" { $autoConfirmPath = $true }
        "--non-interactive" { $autoConfirmPath = $true }
        "-n" { $skipPathPrompt = $true }
        "-No" { $skipPathPrompt = $true }
        "--no" { $skipPathPrompt = $true }
        default {
            Write-Host "Error: Unknown argument: $($args[$i])" -ForegroundColor Red
            exit 1
        }
    }
}

if ($autoConfirmPath -and $skipPathPrompt) {
    Write-Host "Error: Conflicting options provided. Cannot specify both affirmative (-y/-Yes/-NonInteractive) and negative (-n/-No) PATH flags." -ForegroundColor Red
    exit 1
}

# Get version (use provided or fetch latest)
if (-not $version) {
    $version = Get-LatestVersion
    Write-Host "Latest version: $version" -ForegroundColor Cyan
}

# Remove 'v' prefix if present for the filename
$versionNum = $version -replace '^v', ''
$version = "v$versionNum"

# Create installation directory if needed
New-Item -Path $BASE_DIR -ItemType "directory" -ErrorAction SilentlyContinue | Out-Null

# Build download URL with new naming pattern: kubescape_{version}_windows_{arch}.exe
$asset = "kubescape_${versionNum}_windows_${arch}.exe"
$releaseUrl = "https://github.com/kubescape/kubescape/releases/download/$version"
$downloadUrl = "$releaseUrl/$asset"

Write-Host "Downloading from: $downloadUrl" -ForegroundColor Cyan

$outputPath = Join-Path $BASE_DIR $KUBESCAPE_EXEC
$downloadPath = Join-Path $BASE_DIR "$KUBESCAPE_EXEC.$([guid]::NewGuid().ToString('N')).tmp"

# Download the binary
try {
    $useBitTransfer = $null -ne (Get-Module -Name BitsTransfer -ListAvailable) -and ($PSVersionTable.PSVersion.Major -le 5)
    if ($useBitTransfer) {
        Write-Host "Using BitsTransfer for download..." -ForegroundColor Gray
        Start-BitsTransfer -Source $downloadUrl -Destination $downloadPath
    } else {
        $ProgressPreference = 'SilentlyContinue'  # Speeds up Invoke-WebRequest
        Invoke-WebRequest -Uri $downloadUrl -OutFile $downloadPath -UseBasicParsing
    }
} catch {
    Write-Host "Error: Failed to download kubescape" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}

# Verify download was successful
if (-not (Test-Path $downloadPath) -or (Get-Item $downloadPath).Length -eq 0) {
    Write-Host "Error: Download failed or file is empty" -ForegroundColor Red
    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}

# Every release published under this asset naming also publishes a
# checksums.sha256 manifest covering each asset. Verify the download against it
# before the binary is added to PATH or executed below: a successful HTTP 200
# says nothing about the bytes it carried, so without this a tampered release
# asset, a poisoned CDN object, or an on-path attacker is installed and run
# unnoticed.
#
# This binds the binary to the manifest, not to the project's signing identity:
# both are fetched from the same release over the same channel, so it does not
# defend against a compromised release or GitHub account. It does close the case
# where only the binary object is substituted or corrupted in transit.
#
# Two stronger checks defend against a compromised release, and both are
# deliberately left manual: each needs a tool that is not present on a stock
# machine, so running them here would either hard-fail every install or degrade
# to a check that reports success without having verified anything.
#
#   1. Signing identity - cosign signature over the same manifest this script
#      uses, keyless, so the certificate names the workflow that produced it:
#
#        cosign verify-blob checksums.sha256 `
#          --signature checksums.sha256.sig `
#          --certificate checksums.sha256.pem `
#          --certificate-oidc-issuer https://token.actions.githubusercontent.com `
#          --certificate-identity-regexp '^https://github\.com/kubescape/kubescape/\.github/workflows/02-release\.yaml@refs/tags/'
#
#   2. Build provenance - SLSA attestation over the binary itself, stored in
#      GitHub's attestation index rather than as a release asset:
#
#        gh attestation verify kubescape.exe --repo kubescape/kubescape
#
# Fail closed. A missing manifest or a missing entry means something is wrong
# with the release, not that verification can be skipped.
Write-Host "Verifying checksum..." -ForegroundColor Cyan
try {
    $ProgressPreference = 'SilentlyContinue'
    $response = Invoke-WebRequest -Uri "$releaseUrl/checksums.sha256" -UseBasicParsing
    # GitHub serves release assets as application/octet-stream, for which
    # PowerShell 7 hands back a byte[] while Windows PowerShell 5.1 hands back a
    # string. Decode explicitly so the manifest parses on both instead of
    # silently becoming a per-byte array that matches no asset.
    $manifest = if ($response.Content -is [byte[]]) {
        [System.Text.Encoding]::UTF8.GetString($response.Content)
    } else {
        [string]$response.Content
    }
} catch {
    Write-Host "Error: Failed to download the checksum manifest from $releaseUrl/checksums.sha256" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}

# Manifest lines are "<digest>  <asset>"; match the asset exactly so a substring
# such as kubescape_X_windows_amd64.tar.gz cannot satisfy the check.
$expected = $null
foreach ($line in $manifest -split "`n") {
    $parts = $line.Trim() -split '\s+', 2
    if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $asset) {
        $expected = $parts[0].ToLowerInvariant()
        break
    }
}

if (-not $expected) {
    Write-Host "Error: $asset has no entry in the checksum manifest" -ForegroundColor Red
    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}

# Convert the SHA256 digest to lowercase to match the checksum manifest.

$sha256 = [System.Security.Cryptography.SHA256]::Create()
$fileStream = $null

try {
    $fileStream = [System.IO.File]::OpenRead($downloadPath)
    $hashBytes = $sha256.ComputeHash($fileStream)
    $actual = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
} finally {
    if ($null -ne $fileStream) {
        $fileStream.Dispose()
    }
    $sha256.Dispose()
}

if ($actual -ne $expected) {
    Write-Host "Error: checksum mismatch for $asset" -ForegroundColor Red
    Write-Host "  expected: $expected" -ForegroundColor Red
    Write-Host "  actual:   $actual" -ForegroundColor Red
    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}



Write-Host "Checksum verified." -ForegroundColor Green

$backupPath = $null

try {
    if (Test-Path -LiteralPath $outputPath) {
        $backupPath = Join-Path $BASE_DIR "$KUBESCAPE_EXEC.$([guid]::NewGuid().ToString('N')).bak"

        [System.IO.File]::Replace($downloadPath, $outputPath, $backupPath)

        Remove-Item $backupPath -ErrorAction SilentlyContinue
    } else {
        [System.IO.File]::Move($downloadPath, $outputPath)
    }
} catch {
    $installError = $_

    Write-Host "Error: Failed to install kubescape" -ForegroundColor Red
    Write-Host $installError.Exception.Message -ForegroundColor Red

    if ($backupPath -and
        (Test-Path -LiteralPath $backupPath) -and
        -not (Test-Path -LiteralPath $outputPath)) {

        try {
            [System.IO.File]::Move($backupPath, $outputPath)
            Write-Host "Restored the previous kubescape executable." -ForegroundColor Yellow
        } catch {
            Write-Host "Could not restore the previous executable. Backup remains at: $backupPath" -ForegroundColor Red
            Write-Host $_.Exception.Message -ForegroundColor Red
        }
    }

    Remove-Item $downloadPath -ErrorAction SilentlyContinue
    exit 1
}


# Update user PATH if needed.
# Read and write HKCU\Environment\Path directly. The user Path is usually
# REG_EXPAND_SZ with entries such as %USERPROFILE%\AppData\Local\Microsoft\WindowsApps.
# [Environment]::GetEnvironmentVariable expands those references and
# SetEnvironmentVariable always writes REG_SZ, so a round trip through them
# replaces every %VAR% entry with its current value for good.
$envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$currentPath = $envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$pathKind = if ($null -ne $envKey.GetValue('Path')) { $envKey.GetValueKind('Path') } else { [Microsoft.Win32.RegistryValueKind]::ExpandString }
$normalizedBaseDir = $BASE_DIR.TrimEnd('\')
# Windows expands %VAR% references only in a REG_EXPAND_SZ Path. Expand the
# whole value before splitting it, as Windows does, so a variable that holds
# several directories is compared entry by entry.
$expandedPath = if ($pathKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) {
    [Environment]::ExpandEnvironmentVariables($currentPath)
} else {
    $currentPath
}
$pathList = if ([string]::IsNullOrEmpty($expandedPath)) { @() } else {
    $expandedPath -split ';' | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('\') }
}

if ($normalizedBaseDir -notin $pathList) {
    $addToPath = $autoConfirmPath
    if (-not $addToPath -and -not $skipPathPrompt) {
        try {
            if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
                $confirmation = Read-Host "Add kubescape to user PATH? (y/n)"
                if ($confirmation -eq 'y' -or $confirmation -eq 'Y') {
                    $addToPath = $true
                }
            }
        } catch {
            # In non-interactive or redirected input environments, Read-Host can fail
            $addToPath = $false
        }
    }

    if ($addToPath) {
        # A REG_EXPAND_SZ value has no way to escape '%', so a profile directory
        # such as C:\Users\Ada%OS% would be expanded into a different directory.
        # In that case store the reference instead, which Windows expands to the
        # real profile directory without expanding the result again.
        $pathEntry = if ($pathKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString -and $BASE_DIR.Contains('%')) {
            '%USERPROFILE%\.kubescape'
        } else {
            $BASE_DIR
        }
        $newPath = if ([string]::IsNullOrEmpty($currentPath)) {
            $pathEntry
        } else {
            "$currentPath;$pathEntry"
        }
        $envKey.SetValue('Path', $newPath, $pathKind)
        # Writing the registry value does not notify running programs. Broadcast
        # WM_SETTINGCHANGE ("Environment") so new shells started from Explorer
        # pick up the new Path, without changing any other user setting.
        # SendMessageTimeout returns zero when it fails or times out.
        $notified = $false
        try {
            if (-not ('KubescapeInstaller.NativeMethods' -as [type])) {
                Add-Type -Namespace KubescapeInstaller -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
            }
            $broadcastResult = [UIntPtr]::Zero
            $sent = [KubescapeInstaller.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 0x2, 5000, [ref]$broadcastResult)
            $notified = $sent -ne [IntPtr]::Zero
        } catch {
            $notified = $false
        }
        if (-not $notified) {
            Write-Host "Could not notify running programs of the PATH change. If a new terminal does not find kubescape, sign out and back in." -ForegroundColor Yellow
        }
        $env:Path = if ([string]::IsNullOrEmpty($env:Path)) {
            $BASE_DIR
        } else {
            "$env:Path;$BASE_DIR"
        }
        Write-Host "Added $BASE_DIR to PATH" -ForegroundColor Green
    } else {
        Write-Host "Skipped adding $BASE_DIR to user PATH." -ForegroundColor Yellow
        Write-Host "Remember to add $BASE_DIR to your PATH manually or rerun with -y" -ForegroundColor Yellow
    }
}
$envKey.Dispose()

Write-Host "`nFinished Installation." -ForegroundColor Green

# Try to run version command
try {
    & $outputPath version
} catch {
    Write-Host "Installed to: $outputPath" -ForegroundColor Green
}

Write-Host "`nUsage: kubescape scan" -ForegroundColor Magenta
