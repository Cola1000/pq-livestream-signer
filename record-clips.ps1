# Records the viewer overlay reacting to every attack mode (demo clips for the video).
#
#   .\record-clips.ps1 [-Signer pico|pc] [-Modes loss,drop]   # default: every attack mode
#
# Starts the live pipeline (run-live.ps1 -Experiment demo -NoBrowser), records the overlay in headless
# Edge through the DevTools protocol (the page only, not the desktop) while record-clips.mjs applies each
# attack from the overlay's proxy panel, then cuts one clip per attack with ffmpeg. Output goes to
# results\clips-<signer>-<time>\ (all-attacks.mp4, 00-normal.mp4, NN-<mode>.mp4, timeline.json).
param(
    [ValidateSet("pc", "pico")][string]$Signer = "pico",
    [int]$DurationSeconds = 420,   # how long the demo pipeline stays up (the full recording takes about 6 min)
    [string]$Modes = ""            # comma-separated subset of the attack modes
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
$out = Join-Path $root "results\clips-$Signer-$stamp"
$frames = Join-Path $env:TEMP "plv-clips-$stamp"
New-Item -ItemType Directory -Force $frames | Out-Null

$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw "Microsoft Edge not found" }

Write-Host "Starting the live pipeline (signer $Signer)..."
$demo = Start-Process powershell -PassThru -WindowStyle Hidden `
    -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$(Join-Path $root 'run-live.ps1')`"",
        "-Experiment", "demo", "-Signer", $Signer, "-NoBrowser", "-DurationSeconds", "$DurationSeconds" `
    -RedirectStandardOutput (Join-Path $frames "demo.log") -RedirectStandardError (Join-Path $frames "demo.err")
try {
    $deadline = (Get-Date).AddSeconds(180)
    do {
        Start-Sleep -Seconds 2
        try { $ready = (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:8080/live/stream.m3u8" -TimeoutSec 2).RawContent -match "\.ts" }
        catch { $ready = $false }
        if ($demo.HasExited) { throw "the demo pipeline stopped: $(Get-Content (Join-Path $frames 'demo.err') -Raw)" }
    } until ($ready -or (Get-Date) -gt $deadline)
    if (-not $ready) { throw "the stream did not come up within 180 s" }

    Write-Host "Recording..."
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & node (Join-Path $root "record-clips.mjs") $edge $frames $out $Signer $Modes 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "recording failed (exit $LASTEXITCODE)" }
} finally {
    # Headless Edge left behind by a failed recording
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -match [regex]::Escape($frames) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    # The pipeline stops itself after -DurationSeconds and cleans up its processes and folder
    Write-Host "Waiting for the demo pipeline to stop..."
    $demo.WaitForExit()
    Remove-Item -Recurse -Force $frames -ErrorAction SilentlyContinue
}
Get-ChildItem $out | ForEach-Object { Write-Host ("  {0,-24} {1,8:N0} KB" -f $_.Name, ($_.Length / 1KB)) }
