# E4: what malware on the PC can do with each signer, and what physical access to the Pico gives.
#
#   .\run-e4.ps1 -Part pc            # copy keys\pc\signer.key, sign a fake segment elsewhere, verify it
#   .\run-e4.ps1 -Part pico-usb      # as a normal user: every serial command, 1200-baud touch, USB
#                                    # interfaces; then get a fake segment signed by the plugged-in Pico
#   .\run-e4.ps1 -Part pico-bootsel  # physical access: hold BOOTSEL and replug when asked; dumps the
#                                    # flash, extracts the key, and reflashes the signer firmware
#
# Each part writes a log to results\e4-<part>-<time>.txt.
param([Parameter(Mandatory)][ValidateSet("pc", "pico-usb", "pico-bootsel")][string]$Part)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$signer = Join-Path $root "target\release\host-signer.exe"
$results = Join-Path $root "results"
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
$log = Join-Path $results "e4-$Part-$stamp.txt"
$work = Join-Path $env:TEMP "plv-e4-$stamp"
New-Item -ItemType Directory -Force $work | Out-Null

function Say([string]$s) { Write-Host $s; Add-Content -Path $log -Value $s -Encoding utf8 }
# Runs a native program with stderr captured; a non-zero exit is reported, not thrown.
function Invoke-Quiet([scriptblock]$block) {
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $block 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
}
function Run([string]$exe, [string[]]$argList) {
    Say ("> " + (Split-Path $exe -Leaf) + " " + ($argList -join " "))
    $out = Invoke-Quiet { & $exe @argList }
    $code = $LASTEXITCODE
    foreach ($line in $out) { Say "  $line" }
    Say "  (exit $code)"
    return $code
}

function Find-BootDrive {
    Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystemLabel -eq "RPI-RP2" -and $_.DriveLetter } | Select-Object -First 1
}

# Waits until a USB serial port with VID c0de and the given PID appears.
function Wait-Port([string]$pid4, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -match "VID_C0DE&PID_$pid4" -and $_.Name -match "\(COM\d+\)" }) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

# Converts a firmware ELF to UF2 and copies it to the RPI-RP2 drive, which flashes it and reboots the Pico.
function Copy-Uf2([string]$elf, [string]$letter) {
    $uf2 = Join-Path $work ((Split-Path $elf -Leaf) + ".uf2")
    [void](Invoke-Quiet { elf2uf2-rs $elf $uf2 })
    if ($LASTEXITCODE -ne 0) { throw "elf2uf2-rs failed for $elf" }
    Copy-Item $uf2 (Join-Path $letter (Split-Path $uf2 -Leaf))
    Say "flashed $(Split-Path $uf2 -Leaf) ($((Get-Item $uf2).Length) bytes) via $letter"
}

# A fake segment: different footage (colour bars) in the same format as the stream
function New-FakeSegment([string]$path) {
    & ffmpeg -hide_banner -loglevel error -f lavfi -i "smptebars=size=1280x720:rate=30" -t 1 `
        -c:v libx264 -preset veryfast -pix_fmt yuv420p -f mpegts $path
    if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed" }
    Say "fake segment: $path ($((Get-Item $path).Length) bytes)"
}

& cargo build --release --quiet --manifest-path (Join-Path $root "Cargo.toml") -p host-signer
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
Say "# E4 $Part, $stamp (UTC), user $env:USERNAME, not elevated: $(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"

try {
    switch ($Part) {
        "pc" {
            $keyDir = Join-Path $root "keys\pc"
            $key = Join-Path $keyDir "signer.key"
            Say "## 1. Malware runs as the streamer's user and reads the key file"
            Say "ACL of ${key}:"
            (icacls $key) | Where-Object { $_ } | ForEach-Object { Say "  $_" }
            $attacker = Join-Path $work "attacker-machine"
            New-Item -ItemType Directory -Force $attacker | Out-Null
            Copy-Item $key (Join-Path $attacker "signer.key")
            Say "copied $((Get-Item $key).Length) bytes to $attacker (stands in for the attacker's machine)"
            Say "## 2. The attacker signs a fake segment with the stolen key"
            $fake = Join-Path $attacker "fake.ts"
            New-FakeSegment $fake
            [void](Run $signer @("sign", "pc:$attacker", $fake))
            Say "## 3. A viewer that pins the streamer's published key accepts it"
            $code = Run $signer @("verify", (Join-Path $keyDir "signer.pub"), $fake)
            Say ("RESULT: forged segment " + $(if ($code -eq 0) { "VERIFIES" } else { "is rejected" }) + " under the streamer's key")
        }
        "pico-usb" {
            $pub = Join-Path $root "keys\pico\signer.pub"
            Say "## 1. USB interfaces the signer firmware exposes"
            Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match "VID_C0DE&PID_CAF1" } |
                ForEach-Object { Say "  $($_.InstanceId)  $($_.Class)  $($_.FriendlyName)" }
            Say "## 2. Every one-byte command with payloads of 0, 1, 16, 32, 40 and 64 bytes"
            $sweep = Join-Path $results "e4-pico-sweep-$stamp.csv"
            [void](Run $signer @("e4-sweep", $sweep))
            Say "## 3. 1200-baud touch (the Arduino-style request to enter the bootloader)"
            $port = (Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -match "VID_C0DE&PID_CAF1" -and $_.Name -match "\((COM\d+)\)" } | Select-Object -First 1).Name
            $com = [regex]::Match($port, "COM\d+").Value
            $sp = New-Object System.IO.Ports.SerialPort $com, 1200
            $sp.DtrEnable = $true; $sp.Open(); Start-Sleep -Milliseconds 200; $sp.DtrEnable = $false; $sp.Close()
            Start-Sleep -Seconds 4
            $drive = Get-Volume | Where-Object { $_.FileSystemLabel -eq "RPI-RP2" }
            Say ("RPI-RP2 drive after the touch: " + $(if ($drive) { "PRESENT" } else { "absent" }))
            [void](Run $signer @("pico-info"))
            Say "## 4. Malware gets a fake segment signed while the Pico is plugged in"
            $fake = Join-Path $results "e4-pico-signed-fake-$stamp.ts"
            New-FakeSegment $fake
            [void](Run $signer @("sign", "pico", $fake))
            $code = Run $signer @("verify", $pub, $fake)
            Say ("RESULT: fake segment signed by the Pico " + $(if ($code -eq 0) { "VERIFIES" } else { "is rejected" }))
            Say "(kept $fake and its .sig for the cross-check in -Part pico-bootsel)"
        }
        "pico-bootsel" {
            $pub = Join-Path $root "keys\pico\signer.pub"
            Say "## 1. Physical access: hold BOOTSEL and replug the Pico"
            $drive = Find-BootDrive
            if (-not $drive) {
                Write-Host ">>> Unplug the Pico, hold BOOTSEL, plug it back in, then release. Waiting..."
                while (-not ($drive = Find-BootDrive)) { Start-Sleep -Seconds 1 }
            }
            $letter = "$($drive.DriveLetter):"
            Say "RPI-RP2 at $letter; files: $((Get-ChildItem $letter).Name -join ', ') (the RP2040 bootrom offers no copy of the flash)"
            Say "## 2. Run the attacker's own firmware (the RP2040 has no secure boot): e4-dumper reads the whole flash"
            Push-Location (Join-Path $root "e4-dumper")
            try { Invoke-Quiet { cargo build --release --quiet } } finally { Pop-Location }
            if ($LASTEXITCODE -ne 0) { throw "building e4-dumper failed" }
            Copy-Uf2 (Join-Path $root "e4-dumper\target\thumbv6m-none-eabi\release\e4-dumper") $letter
            if (-not (Wait-Port "CAFD" 60)) { throw "e4-dumper did not appear on USB" }
            $dump = Join-Path $work "flash.bin"
            [void](Run $signer @("e4-dump", $dump))
            Say "## 3. Find the key in the flash copy"
            $extracted = Join-Path $work "extracted-key"
            $sweepBin = Get-ChildItem $results -Filter "e4-pico-sweep-*.bin" | Sort-Object LastWriteTime | Select-Object -Last 1
            $a = @("e4-extract", $dump, $extracted)
            if ($sweepBin) { $a += $sweepBin.FullName }
            [void](Run $signer $a)
            Say "## 4. Sign a fake segment with the extracted key; verify under the Pico's published key"
            $fake = Join-Path $work "fake.ts"
            New-FakeSegment $fake
            [void](Run $signer @("sign", "pc:$extracted", $fake))
            $code = Run $signer @("verify", $pub, $fake)
            Say ("RESULT: segment signed with the extracted key " + $(if ($code -eq 0) { "VERIFIES" } else { "is rejected" }))
            $picoSigned = Get-ChildItem $results -Filter "e4-pico-signed-fake-*.ts" | Sort-Object LastWriteTime | Select-Object -Last 1
            if ($picoSigned) {
                Say "## 4b. Cross-check: the PC re-signs the Pico's first manifest with the extracted seeds"
                [void](Run $signer @("e4-crosscheck", $extracted, $picoSigned.FullName))
            }
            Say "## 5. Put the signer firmware back (the key sector is not part of either firmware image)"
            [void](Run $signer @("e4-dumper-bootsel"))
            $deadline = (Get-Date).AddSeconds(30)
            while (-not ($drive = Find-BootDrive)) {
                if ((Get-Date) -gt $deadline) { throw "no RPI-RP2 drive after e4-dumper-bootsel" }
                Start-Sleep -Seconds 1
            }
            Copy-Uf2 (Join-Path $root "firmware\target\thumbv6m-none-eabi\release\firmware") "$($drive.DriveLetter):"
            if (-not (Wait-Port "CAF1" 60)) { throw "the signer firmware did not come back on USB" }
            Start-Sleep -Seconds 2
            [void](Run $signer @("pico-info"))
        }
    }
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
Say "log: $log"
