#Requires -Version 5.1
<#
.SYNOPSIS
  ARTEX Host Android AOSP AVD Launcher & Docker Bridge (Windows WHPX / Hyper-V)
#>
param(
  [string]$AvdName = "artex_aosp_api34",
  [string]$SnapshotName = "clean_rooted_base",
  [string]$Serial = "emulator-5554",
  [string]$AdbListenHost = "127.0.0.1",
  [int]$AdbPort = 5037,
  [string]$FridaBinName = "fsrv",
  [int]$FridaPort = 27042,
  [int]$ProxyPort = 8788,
  [string]$GpuMode = "auto",
  [switch]$Gui,
  [switch]$PersistSnapshot,
  [string]$AndroidSdkRoot = $(if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Android\Sdk" } else { "C:\Android\Sdk" })
)

$ErrorActionPreference = "Stop"
$env:ANDROID_SDK_ROOT = $AndroidSdkRoot
$env:ANDROID_HOME = $AndroidSdkRoot
$env:PATH = "$(Join-Path $AndroidSdkRoot 'platform-tools');$(Join-Path $AndroidSdkRoot 'emulator');$env:PATH"

Write-Host "[ARTEX AVD] Starting host ADB server on ${AdbListenHost}:$AdbPort for Docker bridge..."
& adb kill-server 2>$null | Out-Null
if ($AdbListenHost -eq "0.0.0.0") {
  Start-Process -FilePath "adb" -ArgumentList "-a", "-P", "$AdbPort", "nodaemon", "server", "start" -WindowStyle Hidden
} else {
  Start-Process -FilePath "adb" -ArgumentList "-P", "$AdbPort", "nodaemon", "server", "start" -WindowStyle Hidden
}
Start-Sleep -Seconds 2

$state = (& adb -s $Serial get-state 2>$null)
if ($LASTEXITCODE -ne 0 -or ($state -join "").Trim() -ne "device") {
  $emuArgs = @("-avd", $AvdName, "-gpu", $GpuMode, "-no-audio", "-no-boot-anim")
  if (-not $Gui) { $emuArgs += "-no-window" }
  if ($SnapshotName) {
    $emuArgs += @("-snapshot", $SnapshotName)
    if (-not $PersistSnapshot) { $emuArgs += "-no-snapshot-save" }
  }
  Write-Host "[ARTEX AVD] Launching emulator $AvdName ($($emuArgs -join ' '))..."
  Start-Process -FilePath "emulator" -ArgumentList $emuArgs -WindowStyle Hidden
}

Write-Host "[ARTEX AVD] Waiting for $Serial boot completion..."
& adb -s $Serial wait-for-device
for ($i = 0; $i -lt 90; $i++) {
  $boot = (& adb -s $Serial shell getprop sys.boot_completed 2>$null)
  if (($boot -join "").Trim() -eq "1") { break }
  Start-Sleep -Seconds 2
}

Write-Host "[ARTEX AVD] Starting frida-server ($FridaBinName :$FridaPort) if installed..."
& adb -s $Serial shell "su -c 'if [ -x /data/local/tmp/$FridaBinName ] && ! pidof $FridaBinName >/dev/null 2>&1; then nohup /data/local/tmp/$FridaBinName -l 127.0.0.1:$FridaPort >/dev/null 2>&1 & fi'" 2>$null | Out-Null

Write-Host "[ARTEX AVD] Forwarding Frida (tcp:$FridaPort) and reversing ARTEX MITM proxy (tcp:$ProxyPort)..."
& adb -s $Serial forward "tcp:$FridaPort" "tcp:$FridaPort" 2>$null | Out-Null
& adb -s $Serial reverse "tcp:$ProxyPort" "tcp:$ProxyPort" 2>$null | Out-Null

$abis = (& adb -s $Serial shell getprop ro.product.cpu.abilist 2>$null) -join ""
$api = (& adb -s $Serial shell getprop ro.build.version.sdk 2>$null) -join ""
Write-Host "[ARTEX AVD] Ready! serial=$Serial api=$($api.Trim()) abis=$($abis.Trim())"
Write-Host "[ARTEX AVD] In ARTEX Settings -> Android Lab Card set:"
Write-Host "  ADB Socket: tcp:host.docker.internal:$AdbPort"
Write-Host "  Serial:     $Serial"
Write-Host "  Frida Addr: host.docker.internal:$FridaPort"
