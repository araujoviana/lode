<#
.SYNOPSIS
    Runs the Lode GUI toolkit shootout probes and aggregates JSON results.

.DESCRIPTION
    Executes gui-win32-d2d.exe, gui-egui.exe, and gui-iced.exe in both
    single-process and separate-gui modes with --auto-bench, writing combined
    results plus OS/timestamp metadata to -Out. Missing or failing binaries are
    recorded as error entries instead of aborting the run.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinDir = (Join-Path $PSScriptRoot "gui"),

    [Parameter(Mandatory = $false)]
    [string]$Out = (Join-Path $PSScriptRoot "results\probe3-gui.json"),

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 10000)]
    [int]$HotkeyTrials = 30,

    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 3600)]
    [int]$IdleSec = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$toolkits = @(
    @{ Name = 'win32-d2d'; Exe = 'gui-win32-d2d.exe' },
    @{ Name = 'egui';      Exe = 'gui-egui.exe' },
    @{ Name = 'iced';      Exe = 'gui-iced.exe' }
)
$modes = @('single-process', 'separate-gui')

$osInfo = 'unknown'
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $osInfo = "$($os.Caption) $($os.Version) (Build $($os.BuildNumber))"
}
catch {
    $osInfo = [System.Environment]::OSVersion.VersionString
}

$results = [System.Collections.Generic.List[object]]::new()

foreach ($tk in $toolkits) {
    $exePath = Join-Path $BinDir $tk.Exe
    foreach ($mode in $modes) {
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            Write-Warning "Skipping $($tk.Name) ($mode): binary not found at $exePath"
            $results.Add([ordered]@{
                toolkit               = $tk.Name
                mode                  = $mode
                supported             = $false
                rows_total            = 10000
                hotkey_trials         = $HotkeyTrials
                idle_sec              = $IdleSec
                idle_private_ws_mib   = $null
                idle_working_set_mib  = $null
                error                 = "binary not found: $exePath"
            })
            continue
        }

        Write-Host "Running $($tk.Name) ($mode)..."
        $argList = @(
            '--mode', $mode,
            '--hotkey-trials', "$HotkeyTrials",
            '--idle-sec', "$IdleSec",
            '--auto-bench'
        )

        $stdoutFile = [System.IO.Path]::GetTempFileName()
        $stderrFile = [System.IO.Path]::GetTempFileName()
        try {
            $proc = Start-Process -FilePath $exePath `
                -ArgumentList $argList `
                -NoNewWindow `
                -Wait `
                -PassThru `
                -RedirectStandardOutput $stdoutFile `
                -RedirectStandardError $stderrFile

            $stdout = ''
            if (Test-Path -LiteralPath $stdoutFile) {
                $stdout = (Get-Content -LiteralPath $stdoutFile -Raw -ErrorAction SilentlyContinue)
            }
            $stderr = ''
            if (Test-Path -LiteralPath $stderrFile) {
                $stderr = (Get-Content -LiteralPath $stderrFile -Raw -ErrorAction SilentlyContinue)
            }

            if ($proc.ExitCode -ne 0) {
                $errMsg = "exit code $($proc.ExitCode)"
                if (-not [string]::IsNullOrWhiteSpace($stderr)) {
                    $errMsg = "$errMsg; stderr: $($stderr.Trim())"
                }
                Write-Warning "Failed $($tk.Name) ($mode): $errMsg"
                $results.Add([ordered]@{
                    toolkit               = $tk.Name
                    mode                  = $mode
                    supported             = $false
                    rows_total            = 10000
                    hotkey_trials         = $HotkeyTrials
                    idle_sec              = $IdleSec
                    idle_private_ws_mib   = $null
                    idle_working_set_mib  = $null
                    error                 = $errMsg
                })
                continue
            }

            if ([string]::IsNullOrWhiteSpace($stdout)) {
                Write-Warning "Empty stdout from $($tk.Name) ($mode)"
                $results.Add([ordered]@{
                    toolkit               = $tk.Name
                    mode                  = $mode
                    supported             = $false
                    rows_total            = 10000
                    hotkey_trials         = $HotkeyTrials
                    idle_sec              = $IdleSec
                    idle_private_ws_mib   = $null
                    idle_working_set_mib  = $null
                    error                 = 'empty stdout'
                })
                continue
            }

            $parsed = $stdout | ConvertFrom-Json -ErrorAction Stop
            $results.Add($parsed)
        }
        catch {
            Write-Warning "Error running $($tk.Name) ($mode): $($_.Exception.Message)"
            $results.Add([ordered]@{
                toolkit               = $tk.Name
                mode                  = $mode
                supported             = $false
                rows_total            = 10000
                hotkey_trials         = $HotkeyTrials
                idle_sec              = $IdleSec
                idle_private_ws_mib   = $null
                idle_working_set_mib  = $null
                error                 = $_.Exception.Message
            })
        }
        finally {
            Remove-Item -LiteralPath $stdoutFile -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $stderrFile -Force -ErrorAction SilentlyContinue
        }
    }
}

$outDir = Split-Path -Parent $Out
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$payload = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    os            = $osInfo
    hostname      = [System.Environment]::MachineName
    bin_dir       = $BinDir
    hotkey_trials = $HotkeyTrials
    idle_sec      = $IdleSec
    results       = $results.ToArray()
}

$json = $payload | ConvertTo-Json -Depth 8
Set-Content -LiteralPath $Out -Value $json -Encoding UTF8
Write-Host "Wrote GUI shootout report to $Out"
