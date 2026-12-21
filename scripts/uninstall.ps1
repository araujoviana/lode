<#
.SYNOPSIS
    Cleanly uninstalls Lode from Windows, including service, autostart, WSL2
    helpers, and local indexes.

.DESCRIPTION
    Stops lode-tray, removes the HKCU Run autostart entry, cleans up
    lode-wsl-helper inside running WSL2 distros (or all distros when
    -IncludeStoppedWsl is passed), uninstalls the Lode MSI product (which
    stops and deletes LodeNtfsSvc and C:\Program Files\Lode), and deletes
    %LOCALAPPDATA%\Lode unless -KeepData is passed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$KeepData,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeStoppedWsl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-LodeMsiProductCode {
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($root in $uninstallRoots) {
        $items = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            $nameProp = $item.PSObject.Properties['DisplayName']
            if ($null -ne $nameProp -and $nameProp.Value -eq 'Lode') {
                return $item.PSChildName
            }
        }
    }
    return $null
}

function Remove-WslHelpers {
    param(
        [Parameter(Mandatory = $true)]
        [bool]$IncludeStopped
    )

    $wslCmd = Get-Command 'wsl.exe' -ErrorAction SilentlyContinue
    if ($null -eq $wslCmd) {
        Write-Host 'wsl.exe not found; skipping WSL2 helper cleanup.'
        return
    }

    $listArgs = if ($IncludeStopped) {
        @('--list', '--quiet')
    }
    else {
        @('--list', '--running', '--quiet')
    }

    $rawOutput = & $wslCmd.Source @listArgs 2>$null
    if ($LASTEXITCODE -ne 0 -or $null -eq $rawOutput) {
        Write-Host 'No matching WSL2 distros found to clean.'
        return
    }

    $distros = @(
        $rawOutput |
            ForEach-Object { ($_ -replace "`0", '').Trim() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    )

    if ($distros.Count -eq 0) {
        Write-Host 'No matching WSL2 distros found to clean.'
        return
    }

    $cleanupScript = @'
set -eu
if [ -f /etc/systemd/system/lode-wsl-helper.service ] || [ -f /usr/local/bin/lode-wsl-helper ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now lode-wsl-helper.service >/dev/null 2>&1 || true
  fi
  rm -f /etc/systemd/system/lode-wsl-helper.service
  rm -f /usr/local/bin/lode-wsl-helper
  rm -rf /var/lib/lode-wsl-helper /etc/lode-wsl-helper
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  echo "REMOVED"
else
  echo "ABSENT"
fi
'@

    foreach ($distro in $distros) {
        Write-Host "Checking WSL2 distro '$distro' for lode-wsl-helper..."
        try {
            $result = & $wslCmd.Source -d $distro -u root -- sh -c $cleanupScript 2>&1
            if ($LASTEXITCODE -eq 0) {
                $status = ($result | Out-String).Trim()
                if ($status -match 'REMOVED') {
                    Write-Host "Removed lode-wsl-helper from '$distro'."
                }
                else {
                    Write-Host "lode-wsl-helper not installed in '$distro'."
                }
            }
            else {
                Write-Warning "Failed to clean WSL2 distro '$distro': $($result | Out-String)"
            }
        }
        catch {
            Write-Warning "Error cleaning WSL2 distro '$distro': $_"
        }
    }
}

# 1. Stop any running lode-tray process.
Write-Host 'Stopping lode-tray (if running)...'
Get-Process -Name 'lode-tray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 2. Remove HKCU Run autostart entry.
$runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path -LiteralPath $runKeyPath) {
    $existing = Get-ItemProperty -LiteralPath $runKeyPath -Name 'Lode' -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-Host 'Removing autostart registry entry HKCU\...\Run\Lode...'
        Remove-ItemProperty -LiteralPath $runKeyPath -Name 'Lode' -Force -ErrorAction Stop
    }
}

# 3. Clean up lode-wsl-helper from WSL2 distros.
Remove-WslHelpers -IncludeStopped:$IncludeStoppedWsl

# 4. Uninstall the MSI product (stops & deletes LodeNtfsSvc and Program Files\Lode).
$productCode = Find-LodeMsiProductCode
if ($null -ne $productCode) {
    Write-Host "Found installed Lode MSI product code: $productCode"
    if (Test-IsAdministrator) {
        $msiArgs = @('/x', $productCode, '/qn', '/norestart')
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            throw "msiexec uninstall failed with exit code $($proc.ExitCode)."
        }
    }
    else {
        $escapedCode = $productCode.Replace("'", "''")
        $elevatedCmd = @"
`$ErrorActionPreference = 'Stop'
`$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', '$escapedCode', '/qn', '/norestart') -Wait -PassThru
exit `$p.ExitCode
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($elevatedCmd))
        Write-Host 'Requesting elevation (single UAC prompt) to uninstall Lode...'
        $shellExe = (Get-Process -Id $PID).Path
        $proc = Start-Process -FilePath $shellExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) -Verb RunAs -Wait -PassThru
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            throw "Elevated MSI uninstall failed with exit code $($proc.ExitCode)."
        }
    }
    Write-Host 'Lode MSI uninstalled (LodeNtfsSvc and Program Files\Lode removed).'
}
else {
    Write-Host 'Lode MSI registration not found; skipping msiexec uninstall.'
}

# 5. Remove per-user indexes and settings unless -KeepData is set.
$userDataDir = Join-Path $env:LOCALAPPDATA 'Lode'
if ($KeepData) {
    Write-Host "Keeping user data and indexes under '$userDataDir' (-KeepData specified)."
}
elseif (Test-Path -LiteralPath $userDataDir) {
    Write-Host "Removing user data and indexes under '$userDataDir'..."
    Remove-Item -LiteralPath $userDataDir -Recurse -Force -ErrorAction Stop
}
else {
    Write-Host "No user data directory found at '$userDataDir'."
}

Write-Host 'Lode uninstall completed cleanly.'
