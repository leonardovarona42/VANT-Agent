; VANT-Agent enterprise Windows installer (Inno Setup 6.x)
; Build:  ISCC.exe /DMyAppVersion=1.1.0 installer\vant_agent.iss
; Requires dist\VANT-Agent.exe (PyInstaller, service-capable entry point:
; `VANT-Agent.exe --service --config <path>`) and packaging\update-public-key.txt
; (Ed25519 public key for signed updates; the seed never ships).
;
; Silent / enterprise deployment (Intune, SCCM, GPO):
;   VANT-Agent-Setup-1.1.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
;       /LOG=C:\Windows\Temp\vant-install.log /CONFIGSOURCE=\\share\vant\config.yaml
; Never pass enrollment secrets on the command line (visible in process
; lists/logs): pre-provision config.yaml via CONFIGSOURCE or enrol after
; install. /PURGE=1 on uninstall also deletes config/state/logs.
;
; Code signing (no certificate in repo -- see docs/RELEASE_SIGNING.md):
;   signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 ^
;       /a dist\VANT-Agent.exe
;   ISCC.exe /DSIGN /Svant="signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a $f" installer\vant_agent.iss
;   signtool verify /pa /v dist\installer\VANT-Agent-Setup-1.1.0.exe
; Without /DSIGN the installer is UNSIGNED and must be labelled as such;
; integrity then rests only on SHA256SUMS + the Ed25519 update manifest.

#ifndef MyAppVersion
  #define MyAppVersion "1.1.0"
#endif
#define MyAppName "VANT-Agent"
#define MyAppPublisher "VANT-SIEM"
#define MyServiceName "VANT-Agent"
#define MyAppExeName "VANT-Agent.exe"

[Setup]
; AppId is stable across versions: same Id = in-place upgrade, config kept.
AppId={{A7B3F2E1-9C4D-4E8F-B6A2-1D5C8E3F7A9B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DisableDirPage=auto
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir=..\dist\installer
OutputBaseFilename=VANT-Agent-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no
UninstallDisplayName={#MyAppName} {#MyAppVersion}
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} endpoint agent
#ifdef SIGN
SignTool=vant
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Dirs]
; State/config live outside Program Files so upgrades never clobber them and
; the service (LocalSystem) can write without weakening the install dir ACL.
Name: "{commonappdata}\{#MyAppName}"; Permissions: admins-full system-full
Name: "{commonappdata}\{#MyAppName}\state"; Permissions: admins-full system-full
Name: "{commonappdata}\{#MyAppName}\logs"; Permissions: admins-full system-full

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\packaging\update-public-key.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\config.example.yaml"; DestDir: "{commonappdata}\{#MyAppName}"; DestName: "config.example.yaml"; Flags: ignoreversion
; Existing config is preserved on upgrade; only created when absent.
Source: "..\config.example.yaml"; DestDir: "{commonappdata}\{#MyAppName}"; DestName: "config.yaml"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "..\docs\PACKAGING.md"; DestDir: "{app}\docs"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\LICENSE*"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName} logs"; Filename: "{commonappdata}\{#MyAppName}\logs"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"

[Run]
; (Re)create the service idempotently: delete first so upgrades pick up new
; binPath/recovery policy instead of silently keeping the old registration.
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden; StatusMsg: "Stopping previous service..."
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""{app}\{#MyAppExeName} --service --config ""{commonappdata}\{#MyAppName}\config.yaml"""" start= delayed-auto obj= LocalSystem DisplayName= ""VANT-SIEM Agent"""; Flags: runhidden; StatusMsg: "Registering service..."
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""VANT-SIEM endpoint agent (telemetry, inventory, DLP)"""; Flags: runhidden
; Watchdog/recovery: restart after 30s, 60s, then every 5 min; reset daily.
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/30000/restart/60000/restart/300000"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "failureflag {#MyServiceName} 1"; Flags: runhidden
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\{#MyAppName}\config.yaml"" /inheritance:r /grant:r Administrators:F SYSTEM:F"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; Flags: runhidden; StatusMsg: "Starting service..."

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden; RunOnceId: "StopVantService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden; RunOnceId: "DeleteVantService"
; Legacy scheduled task from pre-service installs.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN VANT-SIEM-Agent /F"; Flags: runhidden; RunOnceId: "DeleteLegacyTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\__pycache__"
Type: files; Name: "{app}\*.pyc"

[Code]
function CompareVersion(A, B: String): Integer;
var
  PA, PB: TArrayOfString;
  I, NA, NB: Integer;
begin
  PA := StringSplit(A, ['.'], stExcludeEmpty);
  PB := StringSplit(B, ['.'], stExcludeEmpty);
  Result := 0;
  for I := 0 to Max(GetArrayLength(PA), GetArrayLength(PB)) - 1 do
  begin
    if I < GetArrayLength(PA) then NA := StrToIntDef(PA[I], 0) else NA := 0;
    if I < GetArrayLength(PB) then NB := StrToIntDef(PB[I], 0) else NB := 0;
    if NA < NB then begin Result := -1; Exit; end;
    if NA > NB then begin Result := 1; Exit; end;
  end;
end;

function InstalledVersion(): String;
var
  V: String;
begin
  Result := '';
  if RegQueryStringValue(HKLM,
       'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\' +
       '{A7B3F2E1-9C4D-4E8F-B6A2-1D5C8E3F7A9B}_is1', 'DisplayVersion', V) then
    Result := V;
end;

function InitializeSetup(): Boolean;
var
  Current: String;
begin
  Result := True;
  Current := InstalledVersion();
  { Anti-downgrade: an older installer must never silently replace a newer
    agent (signed updates enforce the same rule via tools/release.py).
    /ALLOWDOWNGRADE=1 exists only for a documented, audited rollback. }
  if (Current <> '') and (CompareVersion('{#MyAppVersion}', Current) < 0) and
     (ExpandConstant('{param:ALLOWDOWNGRADE|0}') <> '1') then
  begin
    if not WizardSilent() then
      MsgBox('VANT-Agent ' + Current + ' is already installed. ' +
             'downgrade to {#MyAppVersion} is rejected; uninstall first or ' +
             'use /ALLOWDOWNGRADE=1 for an audited rollback.',
             mbError, MB_OK);
    Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  { Stop the running service so the exe is not locked during upgrade. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyServiceName}', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Source, Dest: String;
begin
  if CurStep = ssPostInstall then
  begin
    Source := ExpandConstant('{param:CONFIGSOURCE|}');
    Dest := ExpandConstant('{commonappdata}\{#MyAppName}\config.yaml');
    if Source <> '' then
      FileCopy(Source, Dest, False);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    { Default uninstall keeps config/state/logs for reinstall/audit;
      /PURGE=1 removes them. }
    if ExpandConstant('{param:PURGE|0}') = '1' then
      DelTree(ExpandConstant('{commonappdata}\{#MyAppName}'), True, True, True);
  end;
end;
