<#
  Builds the WikPoint Android agent.

    .\build-apk.ps1            debug APK (installable for testing)
    .\build-apk.ps1 -Release   release APK (signed if WIKPOINT_KEYSTORE etc. are set)
    .\build-apk.ps1 -Install   build debug and install on a USB-connected phone (adb)

  Run setup-build-tools.ps1 once first.
#>
param([switch]$Release, [switch]$Install)
# Gradle writes warnings to stderr; PowerShell 5.1 would treat them as errors under "Stop".
# Success is judged by the exit code instead.
$ErrorActionPreference = "Continue"

$Root = Join-Path $env:LOCALAPPDATA "WikPointBuild"
$env:JAVA_HOME = Join-Path $Root "jdk21"
$env:ANDROID_HOME = Join-Path $Root "android-sdk"
$env:Path = "$env:JAVA_HOME\bin;$env:ANDROID_HOME\platform-tools;$env:Path"

# Use the Gradle that setup-build-tools.ps1 installed, so nothing has to be re-downloaded;
# fall back to the wrapper if it is missing.
$gradle = Join-Path $Root "gradle\bin\gradle.bat"
if (-not (Test-Path $gradle)) { $gradle = "$PSScriptRoot\gradlew.bat" }
if (-not (Test-Path "$env:JAVA_HOME\bin\java.exe") -or -not (Test-Path $gradle)) {
    throw "Build tools not set up. Run .\setup-build-tools.ps1 first."
}
if (-not (Test-Path "$PSScriptRoot\app\src\main\res\raw\wikpoint_ca.crt")) {
    throw "Missing your server's CA certificate. In the server folder run: python -m wikpoint_server make-certs"
}

$task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
Push-Location $PSScriptRoot
try {
    # Downloads that finished are cached, so a retry continues where the last attempt stopped.
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        & $gradle $task --console=plain 2>&1 | Tee-Object -Variable log | Write-Host
        if ($LASTEXITCODE -eq 0) { break }
        $network = ($log | Out-String) -match "Could not (GET|download|resolve)|No such host|Connection reset|timed out"
        if (-not $network -or $attempt -eq 3) { throw "Build failed (see errors above)." }
        Write-Host "`nNetwork problem while downloading dependencies; retrying ($($attempt + 1)/3) in 15s..."
        Start-Sleep -Seconds 15
    }
} finally { Pop-Location }

$kind = if ($Release) { "release" } else { "debug" }
$apk = Get-ChildItem "$PSScriptRoot\app\build\outputs\apk\$kind\*.apk" | Select-Object -First 1
Write-Host ""
Write-Host "APK: $($apk.FullName)"
Write-Host ("Size: {0:N1} MB" -f ($apk.Length / 1MB))

if ($Install) {
    & adb install -r $apk.FullName
}
