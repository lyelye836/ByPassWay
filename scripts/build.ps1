param(
    [ValidateSet('Portable', 'SingleFile', 'All')][string]$Target = 'All',
    [ValidateSet('native', 'custom')][string]$TitlebarMode = 'custom',
    [string]$ExeName = 'BypassWay'
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $RepoRoot

$initText = Get-Content -LiteralPath 'src/bypassway/__init__.py' -Raw -Encoding UTF8
if ($initText -match '__version__\s*=\s*"([^"]+)"') {
    $Version = $Matches[1]
} else {
    throw 'Could not determine version from src/bypassway/__init__.py'
}

$VenvPython = Join-Path $RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $VenvPython)) {
    py -3 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create virtual environment.' }
    & $VenvPython -m pip install --disable-pip-version-check -e '.[build]'
    if ($LASTEXITCODE -ne 0) { throw 'Could not install build dependencies.' }
} else {
    & $VenvPython -c 'import PyInstaller' 2>$null
    if ($LASTEXITCODE -ne 0) {
        & $VenvPython -m pip install --disable-pip-version-check 'pyinstaller>=6.0'
        if ($LASTEXITCODE -ne 0) { throw 'Could not install PyInstaller.' }
    }
}

$DistRoot = Join-Path $RepoRoot 'dist'
$WorkRoot = Join-Path $RepoRoot 'build'
New-Item -ItemType Directory -Path $DistRoot -Force | Out-Null

$NoticeFiles = @(
    'README.md',
    'CHANGELOG.md',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'LICENSE-LGPL-3.0.txt',
    'LICENSE-PSUTIL-BSD-3.txt'
)

$ModeAssetDir = Join-Path $WorkRoot "mode_$TitlebarMode"
New-Item -ItemType Directory -Path $ModeAssetDir -Force | Out-Null
$ModeMarker = Join-Path $ModeAssetDir 'titlebar_mode.txt'
[System.IO.File]::WriteAllText($ModeMarker, $TitlebarMode, [System.Text.UTF8Encoding]::new($false))

$CommonArgs = @(
    '-m', 'PyInstaller',
    '--noconfirm',
    '--clean',
    '--windowed',
    '--name', $ExeName,
    '--paths', (Join-Path $RepoRoot 'src'),
    '--icon', (Join-Path $RepoRoot 'assets\bypassway.ico'),
    '--add-data', "$(Join-Path $RepoRoot 'src\bypassway\ui');bypassway/ui",
    '--add-data', "$(Join-Path $RepoRoot 'assets\bypassway.ico');assets",
    '--add-data', "$(Join-Path $RepoRoot 'assets\bypassway.png');assets",
    '--add-data', "$ModeMarker;assets",
    '--collect-binaries', 'pydivert',
    '--collect-data', 'webview',
    '--specpath', $WorkRoot,
    (Join-Path $RepoRoot 'src\bypassway\main.py')
)

if ($Target -in @('Portable', 'All')) {
    $PortableDist = Join-Path $DistRoot 'portable'
    $PortableWork = Join-Path $WorkRoot 'portable'
    & $VenvPython @CommonArgs --onedir --distpath $PortableDist --workpath $PortableWork
    if ($LASTEXITCODE -ne 0) { throw 'Portable build failed.' }

    $AppDir = Join-Path $PortableDist 'BypassWay'
    foreach ($file in $NoticeFiles) {
        Copy-Item -LiteralPath $file -Destination $AppDir -Force
    }
    $PortableZip = Join-Path $DistRoot "BypassWay-v$Version-windows-portable.zip"
    Compress-Archive -LiteralPath $AppDir -DestinationPath $PortableZip -Force
    Write-Host "Portable executable: $AppDir\BypassWay.exe"
    Write-Host "Portable archive:    $PortableZip"
}

if ($Target -in @('SingleFile', 'All')) {
    $SingleDist = Join-Path $DistRoot 'single'
    $SingleWork = Join-Path $WorkRoot "single_$ExeName"
    & $VenvPython @CommonArgs --onefile --distpath $SingleDist --workpath $SingleWork
    if ($LASTEXITCODE -ne 0) { throw 'Single-file build failed.' }

    $PackageDir = Join-Path $SingleDist "package_$ExeName"
    New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $SingleDist "$ExeName.exe") -Destination $PackageDir -Force
    foreach ($file in $NoticeFiles) {
        Copy-Item -LiteralPath $file -Destination $PackageDir -Force
    }
    $SingleZip = Join-Path $DistRoot "$ExeName-v$Version-windows-single-file.zip"
    Compress-Archive -Path (Join-Path $PackageDir '*') -DestinationPath $SingleZip -Force
    Write-Host "Single-file executable: $SingleDist\$ExeName.exe"
    Write-Host "Single-file archive:    $SingleZip"
}
