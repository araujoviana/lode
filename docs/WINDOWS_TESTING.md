# Windows Hardware Testing Guide

> **Rule:** Never trust Linux or Wine results for Windows behavior or performance. Run these checks on your real Windows PC once the M5 probe binaries are built on GitHub Actions (or downloaded from a pre-release).  
> **Order:** Riskiest prototypes first — **WSL2 `fanotify` → NTFS MFT/USN/ACL → GUI toolkit shootout**.

---

## 0. Prerequisites & Environment Snapshot

Requirements: Windows 10/11 x64, PowerShell 5.1 or 7+, and the probe archive extracted to `C:\lode-probes\`.

Run this first (read-only; does **not** start stopped WSL distros):

```powershell
$out = "C:\lode-probes\results"
New-Item -ItemType Directory -Force -Path $out | Out-Null

$os  = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
$disk = Get-PhysicalDisk | Select-Object FriendlyName, MediaType, BusType, @{N='SizeGB';E={[math]::Round($_.Size/1GB,0)}}

[PSCustomObject]@{
  OS        = "$($os.Caption) $($os.Version) (Build $($os.BuildNumber))"
  CPU       = $cpu.Name.Trim()
  Cores     = "$($cpu.NumberOfCores)C/$($cpu.NumberOfLogicalProcessors)T"
  RAM_GB    = $ram
  Disks     = $disk
  WslVersion = (wsl --version 2>&1) -join "`n"
  WslRunning = (wsl --list --running --verbose 2>&1) -join "`n"
} | ConvertTo-Json -Depth 4 | Tee-Object "$out\env.json"
```

---

## 1. Prototype 1 (Riskiest) — WSL2 `fanotify` & Transport

Checks whether stock WSL2 watches an entire ext4 distro via `FAN_MARK_FILESYSTEM` + `open_by_handle_at`, falls back cleanly to `inotify`, and measures loopback TCP vs `AF_VSOCK` round-trip latency.

> **Do not test on a stopped distro.** Pick a distro that already appears in `wsl --list --running`.

```powershell
$distro = "<YOUR_RUNNING_DISTRO>"  # e.g. Ubuntu
$probe  = "C:\lode-probes\wsl-fanotify-probe"
$winOut = "C:\lode-probes\results\probe1-wsl.json"

# 1. Start the tiny Windows TCP echo receiver + AF_HYPERV socket-support probe in background
$srv = Start-Process -FilePath "C:\lode-probes\win-transport-bench.exe" `
  -ArgumentList "--out `"$winOut`"" -PassThru

# 2. Copy and run Linux probe inside the already-running distro
# Note: win-transport-bench echoes TCP pings on 127.0.0.1:47391 and probes AF_HYPERV socket
# creation only; `--transport both` will record whether AF_VSOCK connects (expected fail until M7 listener).
$wslProbe = wsl -d $distro -- wslpath -u "$probe"
wsl -d $distro -- sh -c "cp '$wslProbe' /tmp/wsl-fanotify-probe && chmod +x /tmp/wsl-fanotify-probe && /tmp/wsl-fanotify-probe --mode unpriv"
wsl -d $distro -- sudo /tmp/wsl-fanotify-probe --mode fanotify --test-dir /tmp/lode-probe --transport both

# 3. Clean up temp file & stop receiver
wsl -d $distro -- rm -rf /tmp/wsl-fanotify-probe /tmp/lode-probe
Stop-Process -Id $srv.Id -ErrorAction SilentlyContinue
Get-Content $winOut
```

**Send back:**
- `results\probe1-wsl.json`
- Console output of both `--mode unpriv` and `--mode fanotify` (note any `EPERM`/`EINVAL`/firewall prompt)
- Your `%USERPROFILE%\.wslconfig` `networkingMode` (if set: `nat` or `mirrored`)

---

## 2. Prototype 2 — NTFS MFT Enumeration, USN Journal & ACL Cache

Strictly **read-only** against the MFT and USN journal. Only creates, renames, and deletes 3 temp files inside `$env:TEMP\lode-usn-test`, then removes that folder.

Requires an **Administrator PowerShell** window:

```powershell
$out = "C:\lode-probes\results\probe2-mft.json"
$tmp = "$env:TEMP\lode-usn-test"

C:\lode-probes\win-mft-probe.exe `
  --volume C `
  --live-test-dir "$tmp" `
  --acl-sample 50000 `
  --out "$out"

Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
Get-Content $out
```

Optional two-account check (if you have a standard non-admin account): create a folder accessible only to Admin, verify the standard-user token check reports `0` leaked names, and record the boolean result.

**Send back:**
- `results\probe2-mft.json` (total records, MFT enum ms & records/sec, USN journal ID/size, live event-to-probe latency ms, ACL cache hit rate & total filter ms)
- Any error code printed (e.g., `ERROR_JOURNAL_NOT_ACTIVE`, Defender alerts)

---

## 3. Prototype 3 — GUI Toolkit & Process-Model Shootout

Runs the same minimal search box + 10,000-row virtualized list in `win32-d2d`, `egui`, and `iced` across both `single-process` and `separate-gui` modes. Measures cold start, hotkey-to-usable p50/p95, keystroke-to-paint latency, and idle Private Working Set after 30 s hidden in tray.

Run in a **normal (non-admin) PowerShell** window:

```powershell
$out = "C:\lode-probes\results\probe3-gui.json"
C:\lode-probes\gui-shootout.ps1 -BinDir "C:\lode-probes\gui" -Out "$out" -HotkeyTrials 30
Get-Content $out
```

**Send back:**
- `results\probe3-gui.json`
- 2–3 lines of subjective notes: font sharpness at your DPI scaling, flicker on wake, dark/light feel, and any SmartScreen/GPU driver quirks.

---

## 4. What to Send Back (Summary Checklist)

Zip or paste `C:\lode-probes\results\`:
1. `env.json`
2. `probe1-wsl.json` + console output (and `.wslconfig` `networkingMode`)
3. `probe2-mft.json` + any error/Defender notes
4. `probe3-gui.json` + brief visual/DPI notes

---

## 5. Later Milestones: Fast Update, Benchmark & Uninstall Check

Once packaging (`scripts\install.ps1` and `lode-bench.exe`) ships in M10–M11:

```powershell
# Install or upgrade to latest pre-release (one UAC prompt for full installer)
.\scripts\install.ps1 -PreRelease

# Or install a local build artifact
.\scripts\install.ps1 -LocalPath ".\lode-x86_64-windows.msi"

# Portable (no admin, no service)
.\scripts\install.ps1 -Portable -PreRelease

# Reproducible 1M-name + 10 GB mixed-content benchmark (outputs results.json + REPORT.md)
lode-bench gen --dir "C:\lode-bench-corpus" --names 1000000 --content-gb 10
lode-bench run --corpus "C:\lode-bench-corpus" --compare everything,rg,tgrep --out "C:\lode-bench-results"

# Verify clean uninstall (after removing via Settings > Apps)
Get-Service lode-ntfs-svc -ErrorAction SilentlyContinue  # should return nothing
Test-Path "$env:LOCALAPPDATA\lode\indexes"               # should be False after purge/uninstall
```
