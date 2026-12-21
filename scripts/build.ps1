param(
    [ValidateSet('Portable', 'SingleFile', 'Installer', 'All')][string]$Target = 'All',
    [ValidateSet('native', 'custom')][string]$TitlebarMode = 'custom',
    [string]$ExeName = 'BypassWay'
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $RepoRoot

function Invoke-NativeBuild {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FilePath @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) { throw $FailureMessage }
}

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

$VerParts = @($Version -split '\.' | ForEach-Object { [int]($_ -replace '[^\d]', '') })
while ($VerParts.Count -lt 4) { $VerParts += 0 }
$VerCsv = ($VerParts[0..3] -join ', ')
$VersionInfoPath = Join-Path $WorkRoot 'version_info.txt'
$VersionInfoContent = @"
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=($VerCsv),
    prodvers=($VerCsv),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
      StringTable(
        '040904B0',
        [StringStruct('CompanyName', 'lyelye836'),
        StringStruct('FileDescription', 'BypassWay - Windows Split-Tunneling Manager'),
        StringStruct('FileVersion', '$Version'),
        StringStruct('InternalName', '$ExeName'),
        StringStruct('LegalCopyright', 'MIT License'),
        StringStruct('OriginalFilename', '$ExeName.exe'),
        StringStruct('ProductName', 'BypassWay'),
        StringStruct('ProductVersion', '$Version')])
      ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@
[System.IO.File]::WriteAllText($VersionInfoPath, $VersionInfoContent, [System.Text.UTF8Encoding]::new($false))

$CommonArgs = @(
    '-m', 'PyInstaller',
    '--noconfirm',
    '--clean',
    '--windowed',
    '--name', $ExeName,
    '--paths', (Join-Path $RepoRoot 'src'),
    '--icon', (Join-Path $RepoRoot 'assets\bypassway.ico'),
    '--version-file', $VersionInfoPath,
    '--add-data', "$(Join-Path $RepoRoot 'src\bypassway\ui');bypassway/ui",
    '--add-data', "$(Join-Path $RepoRoot 'src\bypassway\data');bypassway/data",
    '--add-data', "$(Join-Path $RepoRoot 'assets\bypassway.ico');assets",
    '--add-data', "$(Join-Path $RepoRoot 'assets\bypassway.png');assets",
    '--add-data', "$ModeMarker;assets",
    '--collect-binaries', 'pydivert',
    '--collect-data', 'webview',
    '--specpath', $WorkRoot,
    (Join-Path $RepoRoot 'src\bypassway\main.py')
)

if ($Target -in @('Portable', 'Installer', 'All')) {
    $PortableDist = Join-Path $DistRoot 'portable'
    $PortableWork = Join-Path $WorkRoot 'portable'
    Invoke-NativeBuild -FilePath $VenvPython -FailureMessage 'Portable build failed.' -Arguments ($CommonArgs + @('--onedir', '--distpath', $PortableDist, '--workpath', $PortableWork))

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
    # Note: SingleFile (--onefile) unpacks WinDivert64.sys and WebView2 binaries into %TEMP%\_MEI*.
    # Prefer Portable (--onedir) for production use to avoid kernel/AV locks during _MEI* cleanup.
    $SingleDist = Join-Path $DistRoot 'single'
    $SingleWork = Join-Path $WorkRoot "single_$ExeName"
    Invoke-NativeBuild -FilePath $VenvPython -FailureMessage 'Single-file build failed.' -Arguments ($CommonArgs + @('--onefile', '--distpath', $SingleDist, '--workpath', $SingleWork))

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

if ($Target -in @('Installer', 'All')) {
    $IsccCmd = $null
    if ($env:BYPASSWAY_ISCC -and (Test-Path -LiteralPath $env:BYPASSWAY_ISCC)) {
        $IsccCmd = $env:BYPASSWAY_ISCC
    }
    if (-not $IsccCmd) {
        $IsccCmd = Get-Command iscc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
    }
    if (-not $IsccCmd) {
        $Candidates = @(
            (Join-Path $env:ProgramFiles 'Inno Setup 7\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 7\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
        )
        $IsccCmd = $Candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $IsccCmd) {
        if ($Target -eq 'Installer') {
            throw 'Inno Setup compiler (ISCC.exe) not found.'
        }
        Write-Warning 'Inno Setup compiler (ISCC.exe) not found; skipping Installer build.'
    } else {
        $IssPath = Join-Path $RepoRoot 'scripts\installer.iss'
        Invoke-NativeBuild -FilePath $IsccCmd -FailureMessage 'Installer build failed.' -Arguments @("/DMyAppVersion=$Version", "/DMyAppExeName=$ExeName", $IssPath)
        Write-Host "Installer executable:   $DistRoot\$ExeName-v$Version-windows-setup.exe"
    }
}

$ArtifactFiles = Get-ChildItem -LiteralPath $DistRoot -File | Where-Object { $_.Extension -in @('.zip', '.exe') } | Sort-Object Name
if ($ArtifactFiles) {
    $SumLines = foreach ($item in $ArtifactFiles) {
        $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($item.Name)"
    }
    $SumsPath = Join-Path $DistRoot 'SHA256SUMS.txt'
    [System.IO.File]::WriteAllLines($SumsPath, $SumLines, [System.Text.UTF8Encoding]::new($false))
    Write-Host "Checksums:              $SumsPath"
}
