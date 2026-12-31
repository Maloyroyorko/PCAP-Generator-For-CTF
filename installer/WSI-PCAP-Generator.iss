#define AppName "WSI PCAP CTF Generator"
#define AppVersion "1.3.0"
#define Publisher "Maloy Roy Orko | Web Security Insights"
[Setup]
AppId={{4B976694-A108-4CEE-A42D-791B093FD13A}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#Publisher}
DefaultDirName={localappdata}\Programs\WSI PCAP CTF Generator
DefaultGroupName={#AppName}
DisableDirPage=no
PrivilegesRequired=lowest
OutputDir=..\release
OutputBaseFilename=WSI-PCAP-Generator-Setup-v1.3.0
SetupIconFile=..\wsi.ico
UninstallDisplayIcon={app}\WSI-PCAP-Generator.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
[Files]
Source: "..\dist\WSI-PCAP-Generator.exe"; DestDir: "{app}"; Flags: ignoreversion
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"
[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\WSI-PCAP-Generator.exe"
Name: "{userdesktop}\{#AppName}"; Filename: "{app}\WSI-PCAP-Generator.exe"; Tasks: desktopicon
[Run]
Filename: "{app}\WSI-PCAP-Generator.exe"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
