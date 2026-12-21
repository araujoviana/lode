<#
.SYNOPSIS
    Installs or upgrades Lode on Windows from a local artifact or GitHub Release.

.DESCRIPTION
    Supports full MSI installs/upgrades (single UAC prompt when needed, stops
    and restarts LodeNtfsSvc, preserves user indexes under
    $env:LOCALAPPDATA\Lode) and zero-admin portable ZIP installs.
    Verifies SHA-256 checksums against SHA256SUMS.txt and aborts on mismatch.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Repo = 'araujoviana/lode',

    [Parameter(Mandatory = $false)]
    [switch]$PreRelease,

    [Parameter(Mandatory = $false)]
    [string]$Version = '',

    [Parameter(Mandatory = $false)]
    [string]$LocalPath = '',

    [Parameter(Mandatory = $false)]
    [switch]$Portable,

    [Parameter(Mandatory = $false)]
    [string]$InstallDir = '',

    [Parameter(Mandatory = $false)]
    [switch]$SkipChecksum
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ensure TLS 1.2 on PowerShell 5.1
try {
    [System.Net.ServicePointManager]::SecurityProtocol = `
        [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
}
catch {
    # Ignore on runtimes where TLS defaults are already modern.
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ExpectedHashFromSums {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SumsPath,
        [Parameter(Mandatory = $true)]
        [string]$FileName
    )

    $lines = Get-Content -LiteralPath $SumsPath -ErrorAction Stop
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrEmpty($trimmed) -or $trimmed.StartsWith('#')) {
            continue
        }
        # Match standard sha256sum format: "<hex>  <filename>" or "<hex> *<filename>"
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLowerInvariant()
            $entryName = [System.IO.Path]::GetFileName($Matches[2].Trim())
            if ($entryName -ieq $FileName) {
                return $hash
            }
        }
    }
    return $null
}

function Assert-Sha256Checksum {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedHash
    )

    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $normalizedExpected = $ExpectedHash.Trim().ToLowerInvariant()
    if ($actualHash -ne $normalizedExpected) {
        throw "SHA-256 mismatch for '$FilePath'. Expected: $normalizedExpected, Actual: $actualHash"
    }
    Write-Host "SHA-256 verified for $([System.IO.Path]::GetFileName($FilePath)): $actualHash"
}

function Resolve-ReleaseAsset {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Repository,
        [Parameter(Mandatory = $false)]
        [switch]$IncludePreRelease,
        [Parameter(Mandatory = $false)]
        [string]$Tag,
        [Parameter(Mandatory = $true)]
        [string]$Extension
    )

    if ($Repository -notmatch '^[^/\s]+/[^/\s]+$') {
        throw "Invalid -Repo '$Repository'. Expected format 'owner/repo'."
    }

    $headers = @{
        'User-Agent' = 'lode-installer/1.0'
        'Accept'     = 'application/vnd.github+json'
    }

    $release = $null
    if (-not [string]::IsNullOrWhiteSpace($Tag)) {
        $uri = "https://api.github.com/repos/$Repository/releases/tags/$Tag"
        $release = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
    }
    elseif ($IncludePreRelease) {
        $uri = "https://api.github.com/repos/$Repository/releases"
        $releases = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
        foreach ($rel in $releases) {
            if (-not $rel.draft) {
                $release = $rel
                break
            }
        }
    }
    else {
        $uri = "https://api.github.com/repos/$Repository/releases/latest"
        $release = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
    }

    if ($null -eq $release) {
        throw "No matching GitHub release found for '$Repository'."
    }

    $assets = @($release.assets)
    $pkgAsset = $null
    $sumsAsset = $null
    foreach ($asset in $assets) {
        if ($asset.name -ieq 'SHA256SUMS.txt') {
            $sumsAsset = $asset
        }
        elseif ($asset.name.ToLowerInvariant().EndsWith($Extension) -and $null -eq $pkgAsset) {
            $pkgAsset = $asset
        }
    }

    if ($null -eq $pkgAsset) {
        throw "Release '$($release.tag_name)' does not contain a '$Extension' asset."
    }
    if ($null -eq $sumsAsset) {
        throw "Release '$($release.tag_name)' is missing required 'SHA256SUMS.txt'."
    }

    return [PSCustomObject]@{
        Tag       = $release.tag_name
        PkgName   = $pkgAsset.name
        PkgUrl    = $pkgAsset.browser_download_url
        SumsUrl   = $sumsAsset.browser_download_url
    }
}

function Install-PortableZip {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ZipPath,
        [Parameter(Mandatory = $true)]
        [string]$DestinationDir
    )

    New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null
    # Stage on the same volume as DestinationDir to avoid cross-volume Move-Item failures in PS 5.1.
    $stageDir = Join-Path $DestinationDir (".lode-stage-" + [System.Guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
        Expand-Archive -LiteralPath $ZipPath -DestinationPath $stageDir -Force

        # Handle archives with a single top-level directory cleanly.
        $entries = @(Get-ChildItem -LiteralPath $stageDir -Force)
        $sourceRoot = $stageDir
        if ($entries.Count -eq 1 -and $entries[0].PSIsContainer) {
            $sourceRoot = $entries[0].FullName
        }

        # Copy in place without recursively wiping pre-existing user data folders first.
        # Enumerate with -Force so dotfiles such as .lode-portable are always copied.
        Get-ChildItem -LiteralPath $sourceRoot -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $DestinationDir -Recurse -Force
        }

        Write-Host "Portable Lode extracted to '$DestinationDir' (no admin, no Registry/Service changes)."
    }
    finally {
        if (Test-Path -LiteralPath $stageDir) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Install-FullMsi {
    param(
        [Parameter(Mandatory = $true)]
        [string]$MsiPath
    )

    $serviceName = 'LodeNtfsSvc'
    $userIndexDir = Join-Path $env:LOCALAPPDATA 'Lode'
    if (Test-Path -LiteralPath $userIndexDir) {
        Write-Host "Preserving existing user data/indexes under '$userIndexDir'."
    }

    if (Test-IsAdministrator) {
        Get-Process -Name 'lode-tray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        $wasRunning = $false
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -ne 'Stopped') {
            $wasRunning = $true
            Write-Host "Stopping service '$serviceName' before upgrade..."
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }

        try {
            $msiArgs = @('/i', "`"$MsiPath`"", '/qn', '/norestart')
            Write-Host "Installing MSI '$MsiPath'..."
            $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru -NoNewWindow
            if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
                throw "msiexec failed with exit code $($proc.ExitCode)."
            }
        }
        finally {
            $svcAfter = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -ne $svcAfter -and ($wasRunning -or $svcAfter.Status -eq 'Stopped')) {
                Write-Host "Starting service '$serviceName'..."
                Start-Service -Name $serviceName -ErrorAction SilentlyContinue
            }
        }
    }
    else {
        # Single UAC prompt: elevate the entire stop -> msiexec -> start sequence.
        $escapedMsi = $MsiPath.Replace("'", "''")
        $elevatedCmd = @"
`$ErrorActionPreference = 'Stop'
`$svcName = '$serviceName'
Get-Process -Name 'lode-tray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
`$wasRunning = `$false
`$svc = Get-Service -Name `$svcName -ErrorAction SilentlyContinue
if (`$null -ne `$svc -and `$svc.Status -ne 'Stopped') {
    `$wasRunning = `$true
    Stop-Service -Name `$svcName -Force -ErrorAction Stop
    `$svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
`$exitCode = 0
try {
    `$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', ('"' + '$escapedMsi' + '"'), '/qn', '/norestart') -Wait -PassThru
    `$exitCode = `$p.ExitCode
}
finally {
    `$svcAfter = Get-Service -Name `$svcName -ErrorAction SilentlyContinue
    if (`$null -ne `$svcAfter -and (`$wasRunning -or `$svcAfter.Status -eq 'Stopped')) {
        Start-Service -Name `$svcName -ErrorAction SilentlyContinue
    }
}
exit `$exitCode
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($elevatedCmd))
        Write-Host "Requesting elevation (single UAC prompt) to upgrade Lode from '$MsiPath'..."
        $shellExe = (Get-Process -Id $PID).Path
        $proc = Start-Process -FilePath $shellExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) -Verb RunAs -Wait -PassThru
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            throw "Elevated MSI upgrade failed with exit code $($proc.ExitCode)."
        }
    }

    Write-Host "Lode MSI installation completed cleanly."
}

# Resolve default install directory
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ($Portable) {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'lode\portable'
    }
    else {
        $InstallDir = Join-Path $env:ProgramFiles 'Lode'
    }
}

$expectedExt = if ($Portable) { '.zip' } else { '.msi' }
$tempDownloadDir = $null

try {
    $artifactPath = $null

    if (-not [string]::IsNullOrWhiteSpace($LocalPath)) {
        if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
            throw "Local artifact not found: '$LocalPath'"
        }
        $resolvedLocal = (Resolve-Path -LiteralPath $LocalPath).Path
        $localExt = [System.IO.Path]::GetExtension($resolvedLocal).ToLowerInvariant()

        if ($Portable -and $localExt -ne '.zip') {
            throw "-Portable requires a '.zip' artifact, got '$localExt'."
        }
        if (-not $Portable -and $localExt -notin @('.msi', '.zip')) {
            throw "Unsupported local artifact extension '$localExt'. Expected '.msi' or '.zip'."
        }

        if ($SkipChecksum) {
            Write-Warning "Skipping SHA-256 checksum verification (-SkipChecksum was specified for local build '$resolvedLocal')."
        }
        else {
            $sidecarSums = Join-Path (Split-Path -Parent $resolvedLocal) 'SHA256SUMS.txt'
            if (-not (Test-Path -LiteralPath $sidecarSums -PathType Leaf)) {
                throw "No sidecar SHA256SUMS.txt found next to '$resolvedLocal'. Supply SHA256SUMS.txt or pass -SkipChecksum for explicit local dev builds."
            }
            $fileName = [System.IO.Path]::GetFileName($resolvedLocal)
            $expectedHash = Get-ExpectedHashFromSums -SumsPath $sidecarSums -FileName $fileName
            if ($null -eq $expectedHash) {
                throw "No SHA-256 entry for '$fileName' found in '$sidecarSums'."
            }
            Assert-Sha256Checksum -FilePath $resolvedLocal -ExpectedHash $expectedHash
        }

        $artifactPath = $resolvedLocal
        $expectedExt = $localExt
    }
    else {
        if ([string]::IsNullOrWhiteSpace($Repo)) {
            throw "Remote download requires -Repo 'owner/repo', or pass -LocalPath '<artifact>'."
        }
        if ($SkipChecksum) {
            throw "-SkipChecksum is only permitted for explicit local dev builds (-LocalPath)."
        }

        $asset = Resolve-ReleaseAsset `
            -Repository $Repo `
            -IncludePreRelease:$PreRelease `
            -Tag $Version `
            -Extension $expectedExt

        $tempDownloadDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lode-dl-" + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $tempDownloadDir | Out-Null

        $artifactPath = Join-Path $tempDownloadDir $asset.PkgName
        $sumsPath = Join-Path $tempDownloadDir 'SHA256SUMS.txt'

        Write-Host "Downloading $($asset.Tag): $($asset.PkgName)..."
        Invoke-WebRequest -Uri $asset.PkgUrl -OutFile $artifactPath -UseBasicParsing
        Invoke-WebRequest -Uri $asset.SumsUrl -OutFile $sumsPath -UseBasicParsing

        $expectedHash = Get-ExpectedHashFromSums -SumsPath $sumsPath -FileName $asset.PkgName
        if ($null -eq $expectedHash) {
            throw "No SHA-256 entry for '$($asset.PkgName)' found in downloaded SHA256SUMS.txt."
        }
        Assert-Sha256Checksum -FilePath $artifactPath -ExpectedHash $expectedHash
    }

    if ($Portable -or $expectedExt -eq '.zip') {
        Install-PortableZip -ZipPath $artifactPath -DestinationDir $InstallDir
    }
    else {
        Install-FullMsi -MsiPath $artifactPath
    }
}
finally {
    if ($null -ne $tempDownloadDir -and (Test-Path -LiteralPath $tempDownloadDir)) {
        Remove-Item -LiteralPath $tempDownloadDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
