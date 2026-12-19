; Inno Setup script for the Kestrel installer.
;
; Build the bundles first (installer/build.ps1), then compile with:
;   ISCC.exe installer\kestrel.iss

#define MyAppName "Kestrel"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Team Triple Threat"
#define MyAppExeName "kestrel-gui.exe"

[Setup]
AppId={{7B0E3D3A-4C5E-4F4B-9C3D-2A6F1E8B9C10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppComments=AI-assisted Windows EDR powered by Sysmon and sigmatch.
DefaultDirName={autopf}\Kestrel
DefaultGroupName=Kestrel
DisableProgramGroupPage=yes
DisableWelcomePage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=dist
OutputBaseFilename=KestrelSetup
SetupIconFile=..\kestrel-gui\kestrel_gui\assets\kestrel.ico
UninstallDisplayIcon={app}\kestrel-gui\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no
VersionInfoVersion=1.0.0.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Installer
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
UsePreviousAppDir=yes
UsePreviousTasks=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "kestrel-install.ps1"; Flags: dontcopy
Source: "uninstall-kestrel.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\sigmatch-service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "dist\kestrel-gui\*"; DestDir: "{app}\kestrel-gui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\sigmatch\sigma\rules\*"; DestDir: "{app}\sigma\rules"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\sigmatch\config\sysmon-sigmatch.xml"; DestDir: "{app}\sysmon"; Flags: ignoreversion
Source: "vendor\Sysmon64.exe"; DestDir: "{app}\sysmon"; Flags: ignoreversion

[Icons]
Name: "{group}\Kestrel"; Filename: "{app}\kestrel-gui\{#MyAppExeName}"; Comment: "Kestrel security monitor"
Name: "{group}\Uninstall Kestrel"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Kestrel"; Filename: "{app}\kestrel-gui\{#MyAppExeName}"; Comment: "Kestrel security monitor"; Tasks: desktopicon

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\kestrel-install.ps1"" -InstallDir ""{app}"""; StatusMsg: "Setting up Sysmon, Kestrel service and startup entry..."; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\uninstall-kestrel.ps1"" -InstallDir ""{app}"""; RunOnceId: "RemoveKestrel"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  ExtractTemporaryFile('kestrel-install.ps1');

  { Stop the previous GUI and service before replacing locked files. }
  Exec(
    ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -ExecutionPolicy Bypass -Command "Get-Process -Name kestrel-gui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; $s = Get-Service -Name sigmatch -ErrorAction SilentlyContinue; if ($s -and $s.Status -ne ''Stopped'') { Stop-Service -Name sigmatch -Force -ErrorAction SilentlyContinue }"',
    '',
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode
  );
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    { Defensive cleanup in case the PowerShell helper could not run. }
    DelTree(ExpandConstant('{app}'), True, True, True);
  end;
end;
