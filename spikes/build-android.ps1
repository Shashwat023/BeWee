# Build the Rust crypto spikes for Android and generate UniFFI Kotlin bindings.
#
# Prereqs: VS Build Tools (C++), JDK 17, Android SDK + NDK, Rust targets
# aarch64-linux-android and x86_64-linux-android, cargo-ndk.
#   ANDROID_HOME / ANDROID_NDK_HOME must be set (see docs/android-crypto-test-results.md).
#
# Usage (from spikes/):  .\build-android.ps1 [-Abis x86_64,arm64-v8a]
param([string[]]$Abis = @('x86_64', 'arm64-v8a'))
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# --- MSVC host environment (build scripts and proc-macros run on Windows) ---
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'MSVC C++ build tools not found' }
$env:Path = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer;$env:Path"
cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($matches[1])" -Value $matches[2] }
}
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

$app = Join-Path $PSScriptRoot 'android-app\app\src\main'
$jni = Join-Path $app 'jniLibs'

# --- 1. Cross-compile the UniFFI wrappers for each Android ABI ---
$targets = $Abis | ForEach-Object { '-t'; $_ }
cargo ndk @targets --platform 26 -o $jni build --release -p mls-ffi -p olm-ffi
if ($LASTEXITCODE) { throw 'cargo ndk build failed' }

# --- 2. Generate Kotlin bindings (library mode reads metadata from the .so) ---
cargo build --release -p uniffi-bindgen
if ($LASTEXITCODE) { throw 'uniffi-bindgen build failed' }
$abi0 = $Abis[0]
foreach ($lib in 'mls_ffi', 'olm_ffi') {
    .\target\release\uniffi-bindgen.exe generate --library "$jni\$abi0\lib$lib.so" --language kotlin --out-dir "$app\java" --no-format
    if ($LASTEXITCODE) { throw "binding generation failed for $lib" }
}

# --- 3. Report sizes ---
Get-ChildItem $jni -Recurse -Filter *.so | ForEach-Object {
    '{0,-12} {1,-16} {2,8:N0} KB' -f $_.Directory.Name, $_.Name, ($_.Length / 1KB)
}
