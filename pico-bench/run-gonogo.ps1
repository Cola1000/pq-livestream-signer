# ML-DSA go/no-go test on the Raspberry Pi Pico (RP2040).
#
#   1. Flashes the firmware. If pico-bench is already running and responsive, it is rebooted into
#      BOOTSEL over USB; otherwise hold BOOTSEL while plugging the Pico in.
#   2. Starts the benchmark over USB serial and saves the raw output to
#      experiment/results/pico-gonogo-<variant>-<time>.txt.
#   3. Checks that every key and signature digest equals the PC's (pico_check).
#
# Usage (from any folder):
#   powershell -ExecutionPolicy Bypass -File experiment\pico-bench\run-gonogo.ps1
#   ... -Variant rustcrypto      # RustCrypto ml-dsa instead of fips204 + libcrux (did not finish a keygen in 99 min)
#   ... -Variant e1              # experiment E1: 1000 runs of Ed25519, fips204 and the hybrid, with p95 (~20 min)
#   ... -SkipFlash               # rerun on the firmware already flashed

param(
    [ValidateSet("default", "rustcrypto", "e1")]
    [string]$Variant = "default",
    [int]$WaitMinutes = 30,       # how long to wait for the Pico in BOOTSEL mode
    [int]$RunMinutes = 90,        # how long the benchmark may take before giving up
    [switch]$SkipFlash
)

$ErrorActionPreference = "Stop"
$bench = $PSScriptRoot
$experiment = Split-Path $bench -Parent
$results = Join-Path $experiment "results"
New-Item -ItemType Directory -Force $results | Out-Null

function Find-BootDrive {
    Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystemLabel -eq "RPI-RP2" -and $_.DriveLetter }
}

function Find-SerialPort {
    $dev = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
        Where-Object { $_.PNPDeviceID -match "VID_C0DE&PID_CAFE" -and $_.Name -match "\((COM\d+)\)" } |
        Select-Object -First 1
    if ($dev -and $dev.Name -match "\((COM\d+)\)") { return $Matches[1] }
    return $null
}

function Open-Port($com) {
    $port = New-Object System.IO.Ports.SerialPort $com, 115200
    $port.DtrEnable = $true
    $port.NewLine = "`r`n"
    $port.ReadTimeout = 1000
    $port.Open()
    return $port
}

# --- 1. Flash ---------------------------------------------------------------
if (-not $SkipFlash) {
    if (-not (Find-BootDrive) -and ($com = Find-SerialPort)) {
        Write-Host "pico-bench is running on $com; asking it to reboot into BOOTSEL..."
        try { $p = Open-Port $com; $p.Write("u"); $p.Close() } catch { Write-Host "  (no answer: $($_.Exception.Message))" }
    }
    Write-Host "Waiting for the Pico in BOOTSEL mode (if nothing happens, hold BOOTSEL and replug it)..."
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    while (-not (Find-BootDrive)) {
        if ((Get-Date) -gt $deadline) { throw "No RPI-RP2 drive appeared within $WaitMinutes minutes." }
        Start-Sleep -Seconds 2
    }
    Write-Host "Found RPI-RP2. Building and flashing ($Variant)..."
    $features = switch ($Variant) {
        "rustcrypto" { @("--no-default-features", "--features", "rustcrypto") }
        "e1" { @("--no-default-features", "--features", "e1") }
        default { @() }
    }
    Push-Location $bench
    try {
        cargo run --release @features
        if ($LASTEXITCODE -ne 0) { throw "Build or flash failed (exit $LASTEXITCODE)." }
    } finally { Pop-Location }
}

# --- 2. Run the benchmark over USB serial ----------------------------------
Write-Host "Waiting for the pico-bench serial port..."
$deadline = (Get-Date).AddSeconds(60)
while (-not ($com = Find-SerialPort)) {
    if ((Get-Date) -gt $deadline) { throw "The pico-bench serial port did not appear within 60 s." }
    Start-Sleep -Seconds 1
}
Write-Host "Using $com"

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$prefix = if ($Variant -eq "e1") { "pico-e1" } else { "pico-gonogo-$Variant" }
$log = Join-Path $results "$prefix-$stamp.txt"
$lines = New-Object System.Collections.Generic.List[string]
$port = Open-Port $com
try {
    Start-Sleep -Milliseconds 300
    $port.Write("b")
    $deadline = (Get-Date).AddMinutes($RunMinutes)
    $done = $false; $crash = $null
    while (-not $done -and -not $crash -and (Get-Date) -lt $deadline) {
        try { $line = $port.ReadLine() } catch [System.TimeoutException] { continue }
        Write-Host $line
        if ($line -like "# alive*") {
            # Heartbeat: "# alive,<s>s,core0_stack=<peak>/<size>[,hardfault_core..][,panic_core..]"
            # Only a heartbeat that reports a problem is saved.
            if ($line -match "hardfault_core|panic_core") { $crash = $line }
            elseif ($line -match "core0_stack=(\d+)/(\d+)" -and [int]$Matches[1] -ge [int]$Matches[2]) {
                $crash = "$line  <- core0 stack overflow"
            }
            if ($crash) { $lines.Add($crash) }
        } else {
            $lines.Add($line)
        }
        if ($line -eq "# done") { $done = $true }
    }
} finally {
    $port.Close()
    $lines | Set-Content -Encoding ascii $log
}
Write-Host "Raw output saved to $log"
if ($crash) { throw "The Pico reported a crash: $crash" }
if (-not $done) { throw "The benchmark did not finish within $RunMinutes minutes." }

# --- 3. Compare digests with the PC ----------------------------------------
Push-Location $experiment
try { $pc = cargo run --release --quiet --bin pico_check } finally { Pop-Location }
$expected = @{}
foreach ($l in $pc | Where-Object { $_ -like "digest,*" }) {
    $f = $l.Split(","); $expected["$($f[1]),$($f[2])"] = $f[3]
}
$ok = $true; $checked = 0
foreach ($l in $lines | Where-Object { $_ -like "digest,*" }) {
    $f = $l.Split(",")
    $scheme = if ($f[1] -eq "ed25519") { "ed25519" } else { "mldsa44" }   # every ML-DSA implementation must match the PC
    $match = $expected["$scheme,$($f[2])"] -eq $f[3]
    Write-Host ("  {0,-12} {1,-5} {2}" -f $f[1], $f[2], $(if ($match) { "match" } else { "MISMATCH" }))
    $ok = $ok -and $match; $checked++
}
if ($ok -and $checked -ge 4) {
    Write-Host "Digests: MATCH (all keys and signatures on the Pico equal the PC's)"
} else {
    Write-Host "Digests: MISMATCH or missing"
    exit 1
}
