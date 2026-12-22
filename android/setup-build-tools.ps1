<#
  One-time setup to build the WikPoint Android app without Android Studio.

  Installs into %LOCALAPPDATA%\WikPointBuild (outside OneDrive, no admin rights needed):
    jdk21\        Eclipse Temurin JDK 21
    android-sdk\  Android command-line tools, platform-tools, platform 35, build-tools 35
    gradle\       Gradle 8.11.1 (used once to create the Gradle wrapper in this project)

  Running it again skips anything already installed.
  Android SDK licenses are accepted automatically: read them at
  https://developer.android.com/studio/terms before running this.
#>
# Native tools (java, sdkmanager, gradle) write normal output to stderr, which PowerShell 5.1
# treats as errors under "Stop". Cmdlets get -ErrorAction Stop; native tools are checked by exit code.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$Root      = Join-Path $env:LOCALAPPDATA "WikPointBuild"
$Downloads = Join-Path $Root "downloads"
$JdkDir    = Join-Path $Root "jdk21"
$SdkDir    = Join-Path $Root "android-sdk"
$GradleDir = Join-Path $Root "gradle"
$Project   = $PSScriptRoot

$CmdlineToolsUrl = "https://dl.google.com/android/repository/commandlinetools-win-13114758_latest.zip"
$JdkUrl          = "https://api.adoptium.net/v3/binary/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse"
$GradleVersion   = "8.11.1"
$GradleUrl       = "https://services.gradle.org/distributions/gradle-$GradleVersion-bin.zip"

New-Item -ItemType Directory -Force $Downloads | Out-Null

function Get-File($url, $name) {
    $out = Join-Path $Downloads $name
    if (-not (Test-Path $out)) {
        Write-Host "  downloading $name ..."
        # Resumes a partial download (-C -) and retries on dropped connections.
        & curl.exe -fsSL --retry 8 --retry-all-errors --retry-delay 3 -C - -o "$out.part" $url
        if ($LASTEXITCODE -ne 0) { throw "Download failed: $url" }
        Move-Item "$out.part" $out -ErrorAction Stop
    }
    return $out
}

function Expand-Single($zip, $dest) {
    # Extract a zip whose content is one top-level folder, and put that folder's content at $dest.
    $tmp = "$dest.extract"
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
    Expand-Archive -Path $zip -DestinationPath $tmp -ErrorAction Stop
    $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1
    New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
    Move-Item $inner.FullName $dest -ErrorAction Stop
    Remove-Item -Recurse -Force $tmp
}

Write-Host "[1/5] JDK 21"
if (-not (Test-Path "$JdkDir\bin\java.exe")) {
    Expand-Single (Get-File $JdkUrl "jdk21.zip") $JdkDir
}
$env:JAVA_HOME = $JdkDir
$env:Path = "$JdkDir\bin;$env:Path"
if (-not (Test-Path "$JdkDir\bin\java.exe")) { throw "JDK install failed" }
Write-Host "  JDK: $JdkDir"

Write-Host "[2/5] Android command-line tools"
$Sdkmanager = "$SdkDir\cmdline-tools\latest\bin\sdkmanager.bat"
if (-not (Test-Path $Sdkmanager)) {
    Expand-Single (Get-File $CmdlineToolsUrl "cmdline-tools.zip") "$SdkDir\cmdline-tools\latest"
}

Write-Host "[3/5] Android SDK packages (licenses accepted)"
$yes = 1..30 | ForEach-Object { "y" }
$yes | & $Sdkmanager --sdk_root="$SdkDir" --licenses 2>&1 | Out-Null
& $Sdkmanager --sdk_root="$SdkDir" "platform-tools" "platforms;android-35" "build-tools;35.0.0" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sdkmanager failed" }
Write-Host "  installed: platform-tools, platforms;android-35, build-tools;35.0.0"

Write-Host "[4/5] Gradle wrapper"
if (-not (Test-Path "$Project\gradlew.bat")) {
    if (-not (Test-Path "$GradleDir\bin\gradle.bat")) {
        Expand-Single (Get-File $GradleUrl "gradle.zip") $GradleDir
    }
    # Generate the wrapper in an empty folder: inside the project, Gradle would first
    # download the Android plugin just to configure it. Here no network is needed.
    $tmp = Join-Path $Root "wrapper-gen"
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
    New-Item -ItemType Directory -Force $tmp | Out-Null
    Set-Content -Path "$tmp\settings.gradle" -Value "rootProject.name = 'wrapper-gen'" -Encoding ascii
    Push-Location $tmp
    try {
        & "$GradleDir\bin\gradle.bat" wrapper --gradle-version $GradleVersion --distribution-type bin --no-daemon -q --offline 2>&1 | Write-Host
        if ($LASTEXITCODE -ne 0) { throw "gradle wrapper failed" }
    } finally { Pop-Location }
    Copy-Item "$tmp\gradlew", "$tmp\gradlew.bat" $Project -ErrorAction Stop
    New-Item -ItemType Directory -Force "$Project\gradle\wrapper" | Out-Null
    Copy-Item "$tmp\gradle\wrapper\*" "$Project\gradle\wrapper\" -ErrorAction Stop
    Remove-Item -Recurse -Force $tmp
}

Write-Host "[5/5] local.properties"
$sdkEscaped = $SdkDir.Replace("\", "\\").Replace(":", "\:")
Set-Content -Path "$Project\local.properties" -Value "sdk.dir=$sdkEscaped" -Encoding ascii

Write-Host ""
Write-Host "Done. Build the APK with:  .\build-apk.ps1"
