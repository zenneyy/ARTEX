#Requires -Version 5.1
<#
.SYNOPSIS
  ARTEX Host Android AOSP x86_64 AVD Provisioning Script (Windows WHPX / Hyper-V)
.DESCRIPTION
  Configures Android SDK platform-tools, emulator, and system-images;android-34;google_apis_playstore;x86_64
  (with built-in Google libndk_translation for arm64-v8a / armeabi-v7a JNI binaries), clones rootAVD for
  Magisk/Zygisk patching, and downloads matching frida-server (android-x86_64).
#>
param(
  [string]$AvdName = "artex_aosp_api34",
  [int]$ApiLevel = 34,
  [ValidateSet("google_apis_playstore", "google_apis")]
  [string]$Flavor = "google_apis_playstore",
  [string]$DeviceProfile = "pixel_7",
  [int]$RamMB = 4096,
  [int]$Cores = 4,
  [string]$DataPartition = "8192M",
  [string]$FridaVersion = "16.5.9",
  [string]$FridaBinName = "fsrv",
  [int]$FridaPort = 27042,
  [string]$SnapshotName = "clean_rooted_base",
  [string]$AndroidSdkRoot = $(if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Android\Sdk" } else { "C:\Android\Sdk" })
)

$ErrorActionPreference = "Stop"
$env:ANDROID_SDK_ROOT = $AndroidSdkRoot
$env:ANDROID_HOME = $AndroidSdkRoot

$cmdlineBin = Join-Path $AndroidSdkRoot "cmdline-tools\latest\bin"
$platformBin = Join-Path $AndroidSdkRoot "platform-tools"
$emulatorBin = Join-Path $AndroidSdkRoot "emulator"
$env:PATH = "$cmdlineBin;$platformBin;$emulatorBin;$env:PATH"

if (-not (Test-Path (Join-Path $cmdlineBin "sdkmanager.bat"))) {
  Write-Host "[ARTEX AVD] Downloading Android commandlinetools for Windows into $AndroidSdkRoot..."
  New-Item -ItemType Directory -Force -Path (Join-Path $AndroidSdkRoot "cmdline-tools") | Out-Null
  $zipPath = Join-Path $env:TEMP "cmdline-tools-win.zip"
  $unpackDir = Join-Path $env:TEMP "cmdline-tools-unpack"
  Invoke-WebRequest -Uri "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip" -OutFile $zipPath
  if (Test-Path $unpackDir) { Remove-Item -Recurse -Force $unpackDir }
  Expand-Archive -Path $zipPath -DestinationPath $unpackDir -Force
  $latestDir = Join-Path $AndroidSdkRoot "cmdline-tools\latest"
  if (Test-Path $latestDir) { Remove-Item -Recurse -Force $latestDir }
  Move-Item (Join-Path $unpackDir "cmdline-tools") $latestDir
  Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $unpackDir -ErrorAction SilentlyContinue
}

$sysImg = "system-images;android-$ApiLevel;$Flavor;x86_64"
Write-Host "[ARTEX AVD] Installing platform-tools, emulator, and $sysImg..."
"y`ny`ny`ny`ny`ny`ny`ny`n" | & (Join-Path $cmdlineBin "sdkmanager.bat") --licenses | Out-Null
& (Join-Path $cmdlineBin "sdkmanager.bat") "platform-tools" "emulator" "platforms;android-$ApiLevel" $sysImg

$existing = & (Join-Path $cmdlineBin "avdmanager.bat") list avd -c
if ($existing -contains $AvdName) {
  Write-Host "[ARTEX AVD] AVD '$AvdName' already exists; preserving userdata."
} else {
  Write-Host "[ARTEX AVD] Creating AVD '$AvdName'..."
  "no" | & (Join-Path $cmdlineBin "avdmanager.bat") create avd -n $AvdName -k $sysImg -d $DeviceProfile --force
}

$avdCfg = Join-Path $env:USERPROFILE ".android\avd\$AvdName.avd\config.ini"
if (Test-Path $avdCfg) {
  $lines = Get-Content $avdCfg
  $setKey = {
    param($key, $val)
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
      if ($lines[$i] -match "^$([regex]::Escape($key))=") {
        $lines[$i] = "$key=$val"
        $found = $true
      }
    }
    if (-not $found) { $script:lines += "$key=$val" }
  }
  & $setKey "hw.ramSize" "$RamMB"
  & $setKey "hw.cpu.ncore" "$Cores"
  & $setKey "disk.dataPartition.size" "$DataPartition"
  & $setKey "hw.keyboard" "yes"
  Set-Content -Path $avdCfg -Value $lines -Encoding ASCII
}

$rootAvdDir = Join-Path $env:USERPROFILE "Android\rootAVD"
if (-not (Test-Path (Join-Path $rootAvdDir ".git"))) {
  Write-Host "[ARTEX AVD] Cloning rootAVD into $rootAvdDir..."
  git clone --depth 1 https://gitlab.com/newbit/rootAVD.git $rootAvdDir
}

$fridaDir = Join-Path $env:USERPROFILE ".android\artex-frida"
New-Item -ItemType Directory -Force -Path $fridaDir | Out-Null
$fridaXz = Join-Path $fridaDir "frida-server-$FridaVersion-android-x86_64.xz"
if (-not (Test-Path $fridaXz)) {
  Write-Host "[ARTEX AVD] Downloading frida-server $FridaVersion (android-x86_64)..."
  Invoke-WebRequest -Uri "https://github.com/frida/frida/releases/download/$FridaVersion/frida-server-$FridaVersion-android-x86_64.xz" -OutFile $fridaXz
}

$ramdiskRel = "system-images\android-$ApiLevel\$Flavor\x86_64\ramdisk.img"
Write-Host ""
Write-Host "========================================================================"
Write-Host "[ARTEX AVD] Base AVD '$AvdName' ready ($sysImg)."
Write-Host "1. Cold-boot AVD once and patch Magisk ramdisk with rootAVD:"
Write-Host "   Start-Process emulator -ArgumentList '-avd $AvdName -no-snapshot-load'"
Write-Host "   adb wait-for-device"
Write-Host "   Set-Location '$rootAvdDir'; .\rootAVD.bat $ramdiskRel"
Write-Host "2. Extract $fridaXz (7z / WSL xz -d) and push to /data/local/tmp/$FridaBinName (chmod 755)."
Write-Host "3. Launch for ARTEX via: .\scripts\android-avd\start_artex_avd.ps1 -AvdName $AvdName -SnapshotName $SnapshotName"
Write-Host "4. In ARTEX (/function/android-lab), click 'Open Play Store' + 'Take Control', sign into your dedicated TEST Google account once, and click 'Save Snapshot ($SnapshotName)'."
Write-Host "========================================================================"
