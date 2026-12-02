#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef PayloadDir
  #define PayloadDir "..\publish"
#endif
#ifndef SetupOutputDir
  #define SetupOutputDir "..\installer-output"
#endif

[Setup]
AppId={{851D5D3B-C9E5-4E6A-B79F-B8AA453B8D01}
AppName=Sentinel PC
AppVersion={#AppVersion}
AppPublisher=Sentinel PC
AppPublisherURL=https://github.com/Ganatra-Ruchir/ransomware-canary-detector
DefaultDirName={localappdata}\Programs\Sentinel PC
DefaultGroupName=Sentinel PC
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir={#SetupOutputDir}
OutputBaseFilename=SentinelPC-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=Sentinel PC
UninstallDisplayIcon={app}\Sentinel.Desktop.exe
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
#ifdef SignedBuild
SignTool=sentinel
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Sentinel PC"; Filename: "{app}\Sentinel.Desktop.exe"; WorkingDir: "{app}"
Name: "{userdesktop}\Sentinel PC"; Filename: "{app}\Sentinel.Desktop.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\Sentinel.Desktop.exe"; Description: "Open Sentinel PC"; Flags: nowait postinstall skipifsilent unchecked
