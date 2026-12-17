# Runs the live pipeline (ffmpeg -> host-signer watch -> mitm-proxy serve) for one experiment.
#
#   .\run-live.ps1 -Experiment e2   -Signer pc              # E2: added latency, 1/2/4 s segments
#   .\run-live.ps1 -Experiment e3   -Signer pc              # E3: all attack modes, 20 trials each
#   .\run-live.ps1 -Experiment e3   -Signer pico -Modes drop,insert-foreign,replay,downgrade,resign
#   .\run-live.ps1 -Experiment wasm -Signer pc              # E2: verification time in Edge (WASM)
#   .\run-live.ps1 -Experiment demo -Signer pc              # overlay in the browser, attack panel; Enter stops
#   .\run-live.ps1 -Experiment demo -Signer pico -Source obs  # same, with video streamed from OBS (see below)
#
# -Source obs: ffmpeg waits for OBS on rtmp://127.0.0.1:1935/live (stream key plv) and copies OBS's H.264 +
# AAC into the MPEG-TS segments without re-encoding. A segment can only start on a keyframe, so set OBS's
# keyframe interval to the segment length (2 s by default); with "auto" the segments can get long enough to
# approach the overlay's 30 s freshness limit. When OBS stops streaming, the stream ends; run the script again.
#
# Signer pc uses keys\pc (create it with: host-signer keygen keys\pc). Signer pico uses the provisioned
# Pico and pins keys\pico\signer.pub (written by: host-signer pico-provision keys\pico).
# Results go to results\. Segments are written to a temporary folder and deleted afterwards.
param(
    [Parameter(Mandatory)][ValidateSet("e2", "e3", "wasm", "demo")][string]$Experiment,
    [ValidateSet("pc", "pico")][string]$Signer = "pc",
    [int]$SegmentSeconds = 0,          # default: 1 for e3, 2 for wasm/demo (e2 runs 1, 2 and 4)
    [int]$Segments = 40,               # e2: segments signed per segment length
    [int]$Trials = 20,                 # e3
    [string]$Modes = "",               # e3: comma-separated, default all
    [int]$DurationSeconds = 0,         # demo: stop after this many seconds instead of waiting for Enter
    [switch]$NoBrowser,                # demo: don't open the overlay in the default browser
    [ValidateSet("test", "obs")][string]$Source = "test"   # demo: ffmpeg test pattern, or video from OBS over RTMP
)
$ErrorActionPreference = "Stop"
if ($Source -eq "obs" -and $Experiment -ne "demo") { throw "-Source obs only works with -Experiment demo" }
$ObsServer = "rtmp://127.0.0.1:1935/live"
$ObsKey = "plv"
$root = $PSScriptRoot
$bin = Join-Path $root "target\release"
$results = Join-Path $root "results"
New-Item -ItemType Directory -Force $results | Out-Null

Write-Host "Building host-signer and mitm-proxy (release)..."
& cargo build --release --quiet --manifest-path (Join-Path $root "Cargo.toml") -p host-signer -p mitm-proxy
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

if ($Signer -eq "pc") {
    $backend = "pc:" + (Join-Path $root "keys\pc")
    $pinned = Join-Path $root "keys\pc\signer.pub"
} else {
    $backend = "pico"
    $pinned = Join-Path $root "keys\pico\signer.pub"
}
if (-not (Test-Path $pinned)) { throw "missing $pinned (see the comment at the top of this script)" }

$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
$work = Join-Path $env:TEMP "plv-live-$stamp"
New-Item -ItemType Directory -Force $work | Out-Null
$procs = New-Object System.Collections.ArrayList

function Start-Logged([string]$name, [string]$exe, [string[]]$argList, [string]$dir) {
    $p = Start-Process -FilePath $exe -ArgumentList $argList -WorkingDirectory $dir -NoNewWindow -PassThru `
        -RedirectStandardOutput (Join-Path $work "$name.log") -RedirectStandardError (Join-Path $work "$name.err")
    [void]$procs.Add($p)
    return $p
}

function Quote([string]$s) { if ($s -match '\s') { return '"' + $s + '"' } else { return $s } }

# 720p30 test pattern with a tone, H.264 + AAC in MPEG-TS segments (self-contained: no unsigned init
# segment). One keyframe per second, so every segment length starts on a keyframe.
# With -Source obs the input is OBS's RTMP stream instead, copied as is (see the top of this script).
function Start-Ffmpeg([string]$dir, [int]$seconds) {
    if ($Source -eq "obs") {
        $in = @("-listen", "1", "-i", "$ObsServer/$ObsKey", "-c", "copy")
    } else {
        $in = @("-re",
            "-f", "lavfi", "-i", "testsrc2=size=1280x720:rate=30",
            "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
            "-c:v", "libx264", "-preset", "veryfast", "-tune", "zerolatency",
            "-b:v", "2500k", "-maxrate", "2500k", "-bufsize", "5000k",
            "-g", "30", "-keyint_min", "30", "-sc_threshold", "0", "-pix_fmt", "yuv420p",
            "-c:a", "aac", "-b:a", "128k")
    }
    $a = @("-hide_banner", "-loglevel", "error") + $in + @(
        "-f", "hls", "-hls_time", "$seconds", "-hls_list_size", "0",
        "-hls_flags", "temp_file+independent_segments", "-hls_segment_type", "mpegts",
        "-hls_segment_filename", "seg%05d.ts", "ffmpeg.m3u8")
    return Start-Logged "ffmpeg" "ffmpeg" $a $dir
}

function Start-Watch([string]$dir, [string]$csv, [int]$max) {
    $a = @("watch", (Quote $backend), (Quote $dir))
    if ($csv) { $a += (Quote $csv) }
    if ($max -gt 0) { $a += "$max" }
    return Start-Logged "watch" (Join-Path $bin "host-signer.exe") $a $root
}

function Wait-Published([string]$dir, [int]$count, [int]$timeoutSeconds, $ffmpeg = $null) {
    $playlist = Join-Path $dir "stream.m3u8"
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $playlist) {
            $n = @(Get-Content $playlist | Where-Object { $_ -and -not $_.StartsWith("#") }).Count
            if ($n -ge $count) { return }
        }
        if ($ffmpeg -and $ffmpeg.HasExited) {
            throw "ffmpeg stopped before $count segments were signed: $(Get-Content (Join-Path $work 'ffmpeg.err') -Raw)"
        }
        Start-Sleep -Milliseconds 250
    }
    throw "no signed segments published within $timeoutSeconds s; see $work"
}

function Stop-All {
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    $procs.Clear()
}

function Start-Pipeline([int]$seconds) {
    $dir = Join-Path $work "hls"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $w = Start-Watch $dir "" 0
    Start-Sleep -Seconds 2   # backend ready (the Pico backend opens the serial port and starts a stream)
    if ($w.HasExited) { throw "host-signer watch exited: $(Get-Content (Join-Path $work 'watch.err') -Raw)" }
    $f = Start-Ffmpeg $dir $seconds
    Start-Logged "origin" (Join-Path $bin "mitm-proxy.exe") @("serve", (Quote $dir), "--listen", "127.0.0.1:8081") $root | Out-Null
    if ($Source -eq "obs") {
        Write-Host "Waiting for OBS (up to 10 min). In OBS:"
        Write-Host "  Settings > Stream: Service 'Custom...', Server $ObsServer, Stream Key $ObsKey"
        Write-Host "  Settings > Output (Output Mode 'Advanced') > Streaming: Keyframe Interval $seconds s"
        Write-Host "  then Start Streaming. The overlay opens after the first $(4 * $seconds) s are signed."
        Wait-Published $dir 4 600 $f
    } else {
        Wait-Published $dir 4 ($seconds * 10 + 20)
    }
    return $dir
}

function Start-Proxy {
    $a = @("proxy", "http://127.0.0.1:8081/", "--listen", "127.0.0.1:8080",
        "--web", (Quote (Join-Path $root "web-overlay")), "--pub", (Quote $pinned), "--results", (Quote $results))
    Start-Logged "proxy" (Join-Path $bin "mitm-proxy.exe") $a $root | Out-Null
    Start-Sleep -Seconds 1
}

function Find-Edge {
    foreach ($p in @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")) {
        if (Test-Path $p) { return $p }
    }
    throw "Microsoft Edge not found"
}

try {
    switch ($Experiment) {
        "e2" {
            foreach ($len in 1, 2, 4) {
                $dir = Join-Path $work "hls-$len"
                New-Item -ItemType Directory -Force $dir | Out-Null
                $csv = Join-Path $results "e2-$Signer-${len}s-$stamp.csv"
                Write-Host "E2 $Signer, $len s segments: signing $Segments segments..."
                $w = Start-Watch $dir $csv $Segments
                Start-Sleep -Seconds 2
                if ($w.HasExited) { throw "host-signer watch exited: $(Get-Content (Join-Path $work 'watch.err') -Raw)" }
                $f = Start-Ffmpeg $dir $len
                if (-not $w.WaitForExit(($Segments * $len + 60) * 1000)) { throw "watcher did not finish; see $work" }
                Stop-All
                Get-Content (Join-Path $work "watch.log") | Select-Object -Last 2
                Write-Host "  -> $csv"
                Start-Sleep -Seconds 1
            }
        }
        "e3" {
            $seconds = if ($SegmentSeconds -gt 0) { $SegmentSeconds } else { 1 }
            Start-Pipeline $seconds | Out-Null
            Write-Host "Live stream up ($seconds s segments, signer $Signer). Running E3..."
            $a = @("http://127.0.0.1:8081/", $pinned, $Signer, "--trials", "$Trials")
            if ($Modes) { $a += @("--modes", $Modes) }
            & (Join-Path $bin "e3.exe") @a
            if ($LASTEXITCODE -ne 0) { throw "e3 failed" }
        }
        "wasm" {
            $seconds = if ($SegmentSeconds -gt 0) { $SegmentSeconds } else { 2 }
            Start-Pipeline $seconds | Out-Null
            Start-Proxy
            Wait-Published (Join-Path $work "hls") 6 60
            $edge = Find-Edge
            $label = "edge-$Signer"
            $before = @(Get-ChildItem $results -Filter "e2-*-$label-*.json" -ErrorAction SilentlyContinue).Count
            Write-Host "Running the WASM benchmark and the live overlay in headless Edge..."
            foreach ($page in @("bench.html?n=300&label=$label", "index.html?report=30&label=$label")) {
                $edgeProfile = Join-Path $work ("edge-" + [guid]::NewGuid().ToString("N"))
                Start-Logged ("edge-" + $page.Split(".")[0]) $edge @("--headless=new", "--disable-gpu", "--disable-extensions", "--no-first-run",
                    "--autoplay-policy=no-user-gesture-required", "--user-data-dir=$edgeProfile", "http://127.0.0.1:8080/$page") $root | Out-Null
            }
            $deadline = (Get-Date).AddSeconds(30 * $seconds + 120)
            while ((Get-Date) -lt $deadline) {
                if (@(Get-ChildItem $results -Filter "e2-*-$label-*.json" -ErrorAction SilentlyContinue).Count -ge $before + 2) { break }
                Start-Sleep -Seconds 1
            }
            Get-ChildItem $results -Filter "e2-*-$label-*.json" | Sort-Object LastWriteTime | Select-Object -Last 2 | ForEach-Object { Write-Host "  -> $($_.FullName)" }
        }
        "demo" {
            $seconds = if ($SegmentSeconds -gt 0) { $SegmentSeconds } else { 2 }
            Start-Pipeline $seconds | Out-Null
            Start-Proxy
            Write-Host "Overlay: http://127.0.0.1:8080/  (signer $Signer, $seconds s segments)"
            if (-not $NoBrowser) { Start-Process "http://127.0.0.1:8080/" }
            if ($DurationSeconds -gt 0) { Start-Sleep -Seconds $DurationSeconds } else { Read-Host "Press Enter to stop" | Out-Null }
        }
    }
} finally {
    Stop-All
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
