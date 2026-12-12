#ifndef MyAppVersion
  #define MyAppVersion "0.1.5.2"
#endif
#ifndef MyAppExeName
  #define MyAppExeName "BypassWay"
#endif

[Setup]
AppId={{8F7C47A6-8C6C-4AB1-BAD8-9864FDE9D66B}
AppName=BypassWay
AppVersion={#MyAppVersion}
AppVerName=BypassWay {#MyAppVersion}
AppPublisher=lyelye836
AppPublisherURL=https://github.com/lyelye836/ByPassWay
AppSupportURL=https://github.com/lyelye836/ByPassWay/issues
DefaultDirName={autopf}\BypassWay
DefaultGroupName=BypassWay
UsePreviousAppDir=yes
DisableProgramGroupPage=yes
CloseApplications=force
RestartApplications=no
CloseApplicationsFilter=*.exe,*.dll,*.sys
SetupLogging=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename={#MyAppExeName}-v{#MyAppVersion}-windows-setup
SetupIconFile=..\assets\bypassway.ico
UninstallDisplayIcon={app}\{#MyAppExeName}.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\portable\BypassWay\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs restartreplace

[Icons]
Name: "{group}\BypassWay"; Filename: "{app}\{#MyAppExeName}.exe"
Name: "{group}\{cm:UninstallProgram,BypassWay}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\BypassWay"; Filename: "{app}\{#MyAppExeName}.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}.exe"; Description: "{cm:LaunchProgram,BypassWay}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}.exe"; Flags: nowait postinstall skipifnotsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM BypassWay.exe /F /T"; Flags: runhidden; RunOnceId: "StopBypassWay"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  { Close the running app first, then force it if it stayed in the tray. }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM BypassWay.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM BypassWay.exe /F /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  { Best-effort unload of the WinDivert kernel driver before replacing its .sys file. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert1.4', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
  Result := '';
end;
