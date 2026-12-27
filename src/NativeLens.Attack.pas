// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Attack;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// MITRE ATT&CK techniques for the capability hints of a program (the rules of NativeLens.PeCapabilities and the hints of the AutoIt analysis).
// The table maps the NAME of a hint to one or more technique numbers. A hint is a hint, not a verdict: a technique listed here means "the file
// carries what this technique uses", not "the file does this". Hints without a clear technique (Windows crypto API, single-instance mutex,
// listening sockets, sending keys) are not mapped on purpose; the report lists them as such instead of stretching the table.
// The numbers, names and tactics are those of ATT&CK for Enterprise (Windows), version 20.1 (checked against the published STIX data of that version: every number exists and is not revoked).

interface

const
  // the version of the ATT&CK matrix that the numbers, names and tactics of this unit were checked against
  AttackMatrixVersion = '20.1';

type
  TAttackTechnique = record
    Id: string;       // 'T1055.012'
    Tactic: string;   // the tactic the hint belongs to most closely
    Name: string;
    Possible: Boolean; // the hint fits the technique only under a condition the hint itself does not show (see the comment of the row)
  end;
  TAttackTechniques = array of TAttackTechnique;

  // one hint of the file, as the capability step finds it
  TAttackHint = record
    Name: string;       // name of the capability rule
    Level: Integer;     // 0 information, 1 notable, 2 suspicious in combination
    Evidence: string;   // the imports and strings that satisfied the rule
    // what the code shows (NativeLens.CodeCorrelate): 0 not checked, 1 imported but not called, 2 called apart,
    // 3 one call chain, 4 one routine; CodeText says where
    CodeLevel: Integer;
    CodeText: string;
  end;
  TAttackHints = array of TAttackHint;

// the techniques of one hint name (case-insensitive); empty when the table has none
function AttackTechniquesFor(const AHintName: string): TAttackTechniques;

// number of hint names that have a mapping
function AttackMappedCount: Integer;

// markdown: techniques grouped by tactic, each with the hints (and their evidence) that point to it; hints without a mapping are listed at the end
function AttackReportMd(const AFileName: string; const AHints: TAttackHints): string;

// JSON in the layout of an ATT&CK Navigator layer, so that the result can be opened there; score 1..3 from the level of the hints
function AttackNavigatorJson(const AFileName: string; const AHints: TAttackHints): string;

implementation

uses
  {$IFDEF FPC}SysUtils, Classes, StrUtils{$ELSE}System.SysUtils, System.Classes, System.StrUtils{$ENDIF}, NativeLens.CodeCorrelate;

type
  TMapRow = record
    Hint: string;
    Ids: string;      // technique numbers separated by ' '; a '?' after a number: possible only (the report says so)
  end;

  TTechInfo = record
    Id, Tactic, Name: string;
  end;

const
  TechInfo: array[0..80] of TTechInfo = (
    (Id: 'T1055';     Tactic: 'Stealth / Privilege Escalation'; Name: 'Process Injection'),
    (Id: 'T1055.001'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Process Injection: Dynamic-link Library Injection'),
    (Id: 'T1055.003'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Process Injection: Thread Execution Hijacking'),
    (Id: 'T1055.012'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Process Injection: Process Hollowing'),
    (Id: 'T1106';     Tactic: 'Execution'; Name: 'Native API'),
    (Id: 'T1027.007'; Tactic: 'Stealth'; Name: 'Obfuscated Files or Information: Dynamic API Resolution'),
    (Id: 'T1059.003'; Tactic: 'Execution'; Name: 'Command and Scripting Interpreter: Windows Command Shell'),
    (Id: 'T1059.010'; Tactic: 'Execution'; Name: 'Command and Scripting Interpreter: AutoHotKey & AutoIT'),
    (Id: 'T1543.003'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Create or Modify System Process: Windows Service'),
    (Id: 'T1622';     Tactic: 'Stealth / Discovery'; Name: 'Debugger Evasion'),
    (Id: 'T1497.001'; Tactic: 'Stealth / Discovery'; Name: 'Virtualization/Sandbox Evasion: System Checks'),
    (Id: 'T1497.003'; Tactic: 'Stealth / Discovery'; Name: 'Virtualization/Sandbox Evasion: Time Based Checks'),
    (Id: 'T1057';     Tactic: 'Discovery'; Name: 'Process Discovery'),
    (Id: 'T1547.001'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder'),
    (Id: 'T1053.005'; Tactic: 'Execution / Persistence'; Name: 'Scheduled Task/Job: Scheduled Task'),
    (Id: 'T1546.003'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Windows Management Instrumentation Event Subscription'),
    (Id: 'T1095';     Tactic: 'Command and Control'; Name: 'Non-Application Layer Protocol'),
    (Id: 'T1071.001'; Tactic: 'Command and Control'; Name: 'Application Layer Protocol: Web Protocols'),
    (Id: 'T1105';     Tactic: 'Command and Control'; Name: 'Ingress Tool Transfer'),
    (Id: 'T1056.001'; Tactic: 'Collection / Credential Access'; Name: 'Input Capture: Keylogging'),
    (Id: 'T1113';     Tactic: 'Collection'; Name: 'Screen Capture'),
    (Id: 'T1115';     Tactic: 'Collection'; Name: 'Clipboard Data'),
    (Id: 'T1123';     Tactic: 'Collection'; Name: 'Audio Capture'),
    (Id: 'T1125';     Tactic: 'Collection'; Name: 'Video Capture'),
    (Id: 'T1555';     Tactic: 'Credential Access'; Name: 'Credentials from Password Stores'),
    (Id: 'T1003.001'; Tactic: 'Credential Access'; Name: 'OS Credential Dumping: LSASS Memory'),
    (Id: 'T1134';     Tactic: 'Stealth / Privilege Escalation'; Name: 'Access Token Manipulation'),
    (Id: 'T1134.001'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Access Token Manipulation: Token Impersonation/Theft'),
    (Id: 'T1486';     Tactic: 'Impact'; Name: 'Data Encrypted for Impact'),
    (Id: 'T1490';     Tactic: 'Impact'; Name: 'Inhibit System Recovery'),
    (Id: 'T1685';     Tactic: 'Defense Impairment'; Name: 'Disable or Modify Tools'),
    (Id: 'T1564.003'; Tactic: 'Stealth'; Name: 'Hide Artifacts: Hidden Window'),
    (Id: 'T1685.005'; Tactic: 'Defense Impairment'; Name: 'Disable or Modify Tools: Clear Windows Event Logs'),
    (Id: 'T1070.004'; Tactic: 'Stealth'; Name: 'Indicator Removal: File Deletion'),
    (Id: 'T1529';     Tactic: 'Impact'; Name: 'System Shutdown/Reboot'),
    (Id: 'T1489';     Tactic: 'Impact'; Name: 'Service Stop'),
    (Id: 'T1620';     Tactic: 'Stealth'; Name: 'Reflective Code Loading'),
    (Id: 'T1112';     Tactic: 'Defense Impairment'; Name: 'Modify Registry'),
    (Id: 'T1027.009'; Tactic: 'Stealth'; Name: 'Obfuscated Files or Information: Embedded Payloads'),
    // the places of persistence, one technique each
    (Id: 'T1547.004'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Winlogon Helper DLL'),
    (Id: 'T1546.012'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Image File Execution Options Injection'),
    (Id: 'T1546.010'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: AppInit DLLs'),
    (Id: 'T1546.015'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Component Object Model Hijacking'),
    (Id: 'T1546.008'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Accessibility Features'),
    (Id: 'T1546.007'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Netsh Helper DLL'),
    (Id: 'T1546.002'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Event Triggered Execution: Screensaver'),
    (Id: 'T1547.002'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Authentication Package'),
    (Id: 'T1547.005'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Security Support Provider'),
    (Id: 'T1547.010'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Port Monitors'),
    (Id: 'T1547.012'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Print Processors'),
    (Id: 'T1547.014'; Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution: Active Setup'),
    // credentials, by store
    (Id: 'T1555.003'; Tactic: 'Credential Access'; Name: 'Credentials from Password Stores: Credentials from Web Browsers'),
    (Id: 'T1555.004'; Tactic: 'Credential Access'; Name: 'Credentials from Password Stores: Windows Credential Manager'),
    (Id: 'T1003.002'; Tactic: 'Credential Access'; Name: 'OS Credential Dumping: Security Account Manager'),
    (Id: 'T1003.004'; Tactic: 'Credential Access'; Name: 'OS Credential Dumping: LSA Secrets'),
    // for the rules of the modern table
    (Id: 'T1539';     Tactic: 'Credential Access'; Name: 'Steal Web Session Cookie'),
    (Id: 'T1552.001'; Tactic: 'Credential Access'; Name: 'Unsecured Credentials: Credentials In Files'),
    (Id: 'T1555.005'; Tactic: 'Credential Access'; Name: 'Credentials from Password Stores: Password Managers'),
    (Id: 'T1005';     Tactic: 'Collection'; Name: 'Data from Local System'),
    (Id: 'T1003.003'; Tactic: 'Credential Access'; Name: 'OS Credential Dumping: NTDS'),
    (Id: 'T1056.002'; Tactic: 'Collection / Credential Access'; Name: 'Input Capture: GUI Input Capture'),
    (Id: 'T1059.001'; Tactic: 'Execution'; Name: 'Command and Scripting Interpreter: PowerShell'),
    (Id: 'T1027.010'; Tactic: 'Stealth'; Name: 'Obfuscated Files or Information: Command Obfuscation'),
    (Id: 'T1059.005'; Tactic: 'Execution'; Name: 'Command and Scripting Interpreter: Visual Basic'),
    (Id: 'T1059.007'; Tactic: 'Execution'; Name: 'Command and Scripting Interpreter: JavaScript'),
    (Id: 'T1027.004'; Tactic: 'Stealth'; Name: 'Obfuscated Files or Information: Compile After Delivery'),
    (Id: 'T1021';     Tactic: 'Lateral Movement'; Name: 'Remote Services'),
    (Id: 'T1134.002'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Access Token Manipulation: Create Process with Token'),
    (Id: 'T1136.001'; Tactic: 'Persistence'; Name: 'Create Account: Local Account'),
    (Id: 'T1098';     Tactic: 'Persistence / Privilege Escalation'; Name: 'Account Manipulation'),
    (Id: 'T1686';     Tactic: 'Defense Impairment'; Name: 'Disable or Modify System Firewall'),
    (Id: 'T1134.004'; Tactic: 'Stealth / Privilege Escalation'; Name: 'Access Token Manipulation: Parent PID Spoofing'),
    (Id: 'T1219';     Tactic: 'Command and Control'; Name: 'Remote Access Tools'),
    (Id: 'T1567';     Tactic: 'Exfiltration'; Name: 'Exfiltration Over Web Service'),
    (Id: 'T1572';     Tactic: 'Command and Control'; Name: 'Protocol Tunneling'),
    (Id: 'T1090.003'; Tactic: 'Command and Control'; Name: 'Proxy: Multi-hop Proxy'),
    (Id: 'T1496';     Tactic: 'Impact'; Name: 'Resource Hijacking'),
    (Id: 'T1016.001'; Tactic: 'Discovery'; Name: 'System Network Configuration Discovery: Internet Connection Discovery'),
    (Id: 'T1547';     Tactic: 'Persistence / Privilege Escalation'; Name: 'Boot or Logon Autostart Execution'),
    (Id: 'T1006';     Tactic: 'Stealth'; Name: 'Direct Volume Access'),
    (Id: 'T1561.001'; Tactic: 'Impact'; Name: 'Disk Wipe: Disk Content Wipe')
  );

  // names as in NativeLens.PeCapabilities (Rules, both tables) and NativeLens.AutoIt
  MapRows: array[0..89] of TMapRow = (
    (Hint: 'Writes into another process and starts code there'; Ids: 'T1055'),
    (Hint: 'Allocates memory in another process'; Ids: 'T1055'),
    (Hint: 'Process hollowing pattern'; Ids: 'T1055.012'),
    (Hint: 'Thread hijacking'; Ids: 'T1055.003'),
    (Hint: 'Injects a DLL by name'; Ids: 'T1055.001'),
    (Hint: 'Allocates and re-protects memory (shellcode loader shape)'; Ids: 'T1106'),
    (Hint: 'Resolves APIs at run time'; Ids: 'T1027.007'),
    (Hint: 'Starts other programs'; Ids: 'T1106'),
    (Hint: 'Runs a command line interpreter'; Ids: 'T1059.003'),
    // a driver is loaded through a service key; whether the file creates one, the hint itself does not show
    (Hint: 'Loads a kernel driver'; Ids: 'T1543.003?'),
    (Hint: 'Debugger detection'; Ids: 'T1622'),
    (Hint: 'Timing checks'; Ids: 'T1497.003'),
    (Hint: 'Looks for virtual machines or analysis tools'; Ids: 'T1497.001'),
    (Hint: 'Enumerates processes'; Ids: 'T1057'),
    (Hint: 'Registry autorun'; Ids: 'T1547.001'),
    (Hint: 'Installs a service'; Ids: 'T1543.003'),
    (Hint: 'Scheduled task'; Ids: 'T1053.005'),
    (Hint: 'Startup folder'; Ids: 'T1547.001'),
    (Hint: 'WMI event subscription'; Ids: 'T1546.003'),
    (Hint: 'Raw sockets'; Ids: 'T1095'),
    (Hint: 'HTTP client'; Ids: 'T1071.001'),
    (Hint: 'Downloads a file'; Ids: 'T1105'),
    // T1204 (User Execution) needs an action of the user; a program that runs what it downloaded is not that
    (Hint: 'Downloads and runs'; Ids: 'T1105'),
    (Hint: 'Keyboard capture'; Ids: 'T1056.001'),
    (Hint: 'Screen capture'; Ids: 'T1113'),
    (Hint: 'Clipboard access'; Ids: 'T1115'),
    (Hint: 'Audio or camera capture'; Ids: 'T1123 T1125'),
    (Hint: 'Reads stored credentials'; Ids: 'T1555'),
    (Hint: 'Touches the LSASS process'; Ids: 'T1003.001'),
    (Hint: 'Writes a process dump'; Ids: 'T1003.001'),
    // enabling a privilege of the own token is common in ordinary programs (no technique); the debug privilege is a step of
    // token manipulation at most
    (Hint: 'Debug privilege'; Ids: 'T1134?'),
    (Hint: 'Token duplication (impersonation)'; Ids: 'T1134.001'),
    (Hint: 'Encrypts files in bulk (ransomware shape)'; Ids: 'T1486'),
    (Hint: 'Deletes shadow copies'; Ids: 'T1490'),
    (Hint: 'Tampers with security settings'; Ids: 'T1685'),
    (Hint: 'Patches ntdll or amsi in memory'; Ids: 'T1685'),
    (Hint: 'Hides its window'; Ids: 'T1564.003'),
    (Hint: 'Clears event logs'; Ids: 'T1685.005'),
    (Hint: 'Shuts down or restarts the machine'; Ids: 'T1529'),
    (Hint: '.NET dynamic code'; Ids: 'T1620'),
    (Hint: 'Winlogon helper'; Ids: 'T1547.004'),
    (Hint: 'Image File Execution Options debugger'; Ids: 'T1546.012'),
    (Hint: 'AppInit DLLs'; Ids: 'T1546.010'),
    // installers register COM objects as well: only possible
    (Hint: 'COM object registered by the user'; Ids: 'T1546.015?'),
    (Hint: 'Replaces an accessibility program'; Ids: 'T1546.008'),
    (Hint: 'Netsh helper DLL'; Ids: 'T1546.007'),
    // which of the two the strings do not tell
    (Hint: 'LSA package'; Ids: 'T1547.002? T1547.005?'),
    (Hint: 'Port monitor or print processor'; Ids: 'T1547.010? T1547.012?'),
    (Hint: 'Active Setup'; Ids: 'T1547.014'),
    (Hint: 'Screensaver'; Ids: 'T1546.002'),
    (Hint: 'Reads the Windows Credential Manager'; Ids: 'T1555.004'),
    (Hint: 'Reads LSA secrets'; Ids: 'T1003.004'),
    (Hint: 'Dumps the LSASS process'; Ids: 'T1003.001'),
    // the modern table (NativeLens.PeCapabilities.Modern.inc); without a technique on purpose: the Windows 9x password
    // cache, Wi-Fi keys, simulated keys and mouse, blocking the input, ending windows of other programs
    (Hint: 'Reads browser password and cookie stores'; Ids: 'T1555.003 T1539?'),
    (Hint: 'Reads logins of mail, FTP, SSH and chat clients'; Ids: 'T1552.001'),
    (Hint: 'Looks for crypto wallets and password vaults'; Ids: 'T1005 T1555.005?'),
    (Hint: 'Reads the registry hives with the password hashes'; Ids: 'T1003.002 T1003.003?'),
    (Hint: 'Shows a fake password dialog'; Ids: 'T1056.002?'),
    (Hint: 'Starts PowerShell'; Ids: 'T1059.001'),
    (Hint: 'PowerShell with hidden, encoded or bypass options'; Ids: 'T1059.001 T1027.010'),
    (Hint: 'Runs scripts through the script host'; Ids: 'T1059.005? T1059.007?'),
    (Hint: 'Compiles and runs C# or other code while it runs'; Ids: 'T1027.004'),
    (Hint: 'Hosts the .NET runtime in a native program'; Ids: 'T1620?'),
    (Hint: 'Starts programs on other machines'; Ids: 'T1021?'),
    (Hint: 'Starts a process as another user'; Ids: 'T1134.002?'),
    (Hint: 'Adds users or changes groups'; Ids: 'T1136.001 T1098?'),
    (Hint: 'Stops security software'; Ids: 'T1685'),
    (Hint: 'Turns off Windows protections through the registry'; Ids: 'T1685'),
    (Hint: 'Opens or turns off the firewall'; Ids: 'T1686'),
    (Hint: 'Sets attributes of a new process (parent spoofing shape)'; Ids: 'T1134.004?'),
    (Hint: 'Works on a hidden desktop (hVNC shape)'; Ids: 'T1564.003?'),
    (Hint: 'Contains a remote access tool'; Ids: 'T1219'),
    (Hint: 'Sends data to chat and web services'; Ids: 'T1567'),
    (Hint: 'Tunnels or hidden services'; Ids: 'T1572? T1090.003?'),
    (Hint: 'Mines cryptocurrency'; Ids: 'T1496'),
    (Hint: 'Looks up its public address'; Ids: 'T1016.001'),
    (Hint: 'Registry persistence beyond the Run key'; Ids: 'T1547?'),
    (Hint: 'RunOnce key'; Ids: 'T1547.001'),
    (Hint: 'Creates a service with sc'; Ids: 'T1543.003'),
    (Hint: 'Turns off recovery and backups'; Ids: 'T1490'),
    (Hint: 'Writes to the raw disk'; Ids: 'T1006? T1561.001?'),
    // AutoIt
    (Hint: 'Network access (download, TCP, UDP)'; Ids: 'T1071.001'),
    (Hint: 'Calls Windows functions directly (DllCall)'; Ids: 'T1106'),
    (Hint: 'Runs code from a string (Execute)'; Ids: 'T1059.010'),
    (Hint: 'Writes or deletes registry values'; Ids: 'T1112'),
    (Hint: 'Deletes files or folders'; Ids: 'T1070.004'),
    (Hint: 'Carries files (FileInstall)'; Ids: 'T1027.009'),
    (Hint: 'Stops processes or shuts the machine down'; Ids: 'T1489 T1529'),
    (Hint: 'Reads the clipboard'; Ids: 'T1115'),
    (Hint: 'Hides windows'; Ids: 'T1564.003')
  );

type
  TNoteRow = record
    Hint, Note: string;
  end;

const
  // hints with no technique on purpose, but with a word on what they are (the report lists them as capabilities)
  NoteRows: array[0..1] of TNoteRow = (
    (Hint: 'Name resolution'; Note: 'capability DNS: the program resolves host names itself. Not every program does; but resolving names is not DNS as a command channel (T1071.004)'),
    (Hint: 'Enables a privilege'; Note: 'adjusts the privileges of its own token; common in ordinary programs, not token manipulation by itself (T1134)')
  );

function NoteFor(const AHintName: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := Low(NoteRows) to High(NoteRows) do
    if SameText(NoteRows[I].Hint, Trim(AHintName)) then
      Exit(NoteRows[I].Note);
end;

function FindInfo(const AId: string; out AInfo: TTechInfo): Boolean;
var
  I: Integer;
begin
  for I := Low(TechInfo) to High(TechInfo) do
    if TechInfo[I].Id = AId then
    begin
      AInfo := TechInfo[I];
      Exit(True);
    end;
  Result := False;
end;

function AttackTechniquesFor(const AHintName: string): TAttackTechniques;
var
  I, N: Integer;
  LIds: TStringList;
  LInfo: TTechInfo;
begin
  Result := nil;
  for I := Low(MapRows) to High(MapRows) do
    if SameText(MapRows[I].Hint, Trim(AHintName)) then
    begin
      LIds := TStringList.Create;
      try
        LIds.Delimiter := ' ';
        LIds.StrictDelimiter := True;
        LIds.DelimitedText := MapRows[I].Ids;
        for N := 0 to LIds.Count - 1 do
          if (LIds[N] <> '') and FindInfo(StringReplace(LIds[N], '?', '', []), LInfo) then
          begin
            SetLength(Result, Length(Result) + 1);
            Result[High(Result)].Id := LInfo.Id;
            Result[High(Result)].Tactic := LInfo.Tactic;
            Result[High(Result)].Name := LInfo.Name;
            Result[High(Result)].Possible := Pos('?', LIds[N]) > 0;
          end;
      finally
        LIds.Free;
      end;
      Exit;
    end;
end;

function AttackMappedCount: Integer;
begin
  Result := Length(MapRows);
end;

type
  // one technique with the hints that point to it
  TUsed = record
    Tech: TAttackTechnique;
    Hints: string;       // names, separated by '; '
    Evidence: string;
    TopLevel: Integer;
    Possible: Boolean;   // every hint that points here fits the technique only possibly
    CodeLevel: Integer;  // the best code level of the hints
    CodeText: string;
  end;
  TUsedList = array of TUsed;
  TNameList = array of string;

procedure Collect(const AHints: TAttackHints; out AUsed: TUsedList; out AUnmapped: TNameList);
var
  I, J, K: Integer;
  LTech: TAttackTechniques;
  LFound: Boolean;
  LTemp: TUsed;
begin
  AUsed := nil;
  AUnmapped := nil;
  for I := 0 to High(AHints) do
  begin
    LTech := AttackTechniquesFor(AHints[I].Name);
    if Length(LTech) = 0 then
    begin
      SetLength(AUnmapped, Length(AUnmapped) + 1);
      AUnmapped[High(AUnmapped)] := AHints[I].Name;
      Continue;
    end;
    for J := 0 to High(LTech) do
    begin
      LFound := False;
      for K := 0 to High(AUsed) do
        if AUsed[K].Tech.Id = LTech[J].Id then
        begin
          if Pos(AHints[I].Name, AUsed[K].Hints) = 0 then
          begin
            AUsed[K].Hints := AUsed[K].Hints + '; ' + AHints[I].Name;
            if AHints[I].Evidence <> '' then
              AUsed[K].Evidence := AUsed[K].Evidence + '; ' + AHints[I].Evidence;
          end;
          if AHints[I].Level > AUsed[K].TopLevel then
            AUsed[K].TopLevel := AHints[I].Level;
          AUsed[K].Possible := AUsed[K].Possible and LTech[J].Possible;
          if AHints[I].CodeLevel > AUsed[K].CodeLevel then
          begin
            AUsed[K].CodeLevel := AHints[I].CodeLevel;
            AUsed[K].CodeText := AHints[I].CodeText;
          end;
          LFound := True;
          Break;
        end;
      if not LFound then
      begin
        SetLength(AUsed, Length(AUsed) + 1);
        AUsed[High(AUsed)].Tech := LTech[J];
        AUsed[High(AUsed)].Hints := AHints[I].Name;
        AUsed[High(AUsed)].Evidence := AHints[I].Evidence;
        AUsed[High(AUsed)].TopLevel := AHints[I].Level;
        AUsed[High(AUsed)].Possible := LTech[J].Possible;
        AUsed[High(AUsed)].CodeLevel := AHints[I].CodeLevel;
        AUsed[High(AUsed)].CodeText := AHints[I].CodeText;
      end;
    end;
  end;
  // order by technique number (text order is enough: T1003 < T1055 < T1055.001)
  for I := 0 to High(AUsed) - 1 do
    for J := I + 1 to High(AUsed) do
      if CompareStr(AUsed[J].Tech.Id, AUsed[I].Tech.Id) < 0 then
      begin
        LTemp := AUsed[I];
        AUsed[I] := AUsed[J];
        AUsed[J] := LTemp;
      end;
end;

function JsonEsc(const S: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(S) do
    case S[I] of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #13: ;
    else
      if S[I] < ' ' then Result := Result + ' ' else Result := Result + S[I];
    end;
end;

function Cell(const S: string): string;
begin
  Result := StringReplace(S, '|', '/', [rfReplaceAll]);
end;

function AttackReportMd(const AFileName: string; const AHints: TAttackHints): string;
var
  LUsed: TUsedList;
  LUnmapped: TNameList;
  LTactics: TStringList;
  I, T: Integer;
  LLevel, LCode: string;
begin
  Collect(AHints, LUsed, LUnmapped);
  Result := '# ATT&CK techniques for ' + AFileName + sLineBreak + sLineBreak +
    'Derived from the capability hints of the file (imports and strings); nothing was run. A technique listed here means the file carries what the technique uses; it is not a statement that the file does this.' + sLineBreak + sLineBreak +
    'The column Code tells whether the code calls the functions of the hint together: one routine, one call chain (a routine and the routines it calls, two levels), called apart, or imported but no call found. ' +
    'It is read from the bytes (calls of the import slots and direct calls); calls through pointers set at run time are not seen. Together in the code is a stronger sign than the import list alone; it is still no proof that the code runs.' + sLineBreak + sLineBreak;
  if Length(LUsed) = 0 then
    Result := Result + 'No capability hint of this file maps to a technique.' + sLineBreak + sLineBreak
  else
  begin
    LTactics := TStringList.Create;
    try
      LTactics.Sorted := True;
      LTactics.Duplicates := dupIgnore;
      for I := 0 to High(LUsed) do
        LTactics.Add(LUsed[I].Tech.Tactic);
      for T := 0 to LTactics.Count - 1 do
      begin
        Result := Result + '## ' + LTactics[T] + sLineBreak + sLineBreak +
          '| Technique | Name | Level | Hints | Evidence | Code |' + sLineBreak + '| --- | --- | --- | --- | --- | --- |' + sLineBreak;
        for I := 0 to High(LUsed) do
          if LUsed[I].Tech.Tactic = LTactics[T] then
          begin
            case LUsed[I].TopLevel of
              0: LLevel := 'information';
              1: LLevel := 'notable';
            else
              LLevel := 'suspicious in combination';
            end;
            if LUsed[I].Possible then
              LLevel := LLevel + ', possible only';
            if LUsed[I].CodeLevel > 0 then
              LCode := CodeLevelName(LUsed[I].CodeLevel) + ': ' + LUsed[I].CodeText
            else
              LCode := '';
            Result := Result + '| ' + LUsed[I].Tech.Id + ' | ' + Cell(LUsed[I].Tech.Name) + ' | ' + LLevel + ' | ' +
              Cell(LUsed[I].Hints) + ' | ' + Cell(LUsed[I].Evidence) + ' | ' + Cell(LCode) + ' |' + sLineBreak;
          end;
        Result := Result + sLineBreak;
      end;
    finally
      LTactics.Free;
    end;
  end;
  if Length(LUnmapped) > 0 then
  begin
    Result := Result + '## Capabilities without a technique' + sLineBreak + sLineBreak +
      'These hints are capabilities of the file with no clear technique in ATT&CK; they are left out of the table on purpose:' + sLineBreak + sLineBreak;
    for I := 0 to High(LUnmapped) do
      if NoteFor(LUnmapped[I]) <> '' then
        Result := Result + '- ' + LUnmapped[I] + ': ' + NoteFor(LUnmapped[I]) + sLineBreak
      else
        Result := Result + '- ' + LUnmapped[I] + sLineBreak;
    Result := Result + sLineBreak;
  end;
end;

function AttackNavigatorJson(const AFileName: string; const AHints: TAttackHints): string;
var
  LUsed: TUsedList;
  LUnmapped: TNameList;
  I: Integer;
begin
  Collect(AHints, LUsed, LUnmapped);
  Result := '{' + sLineBreak +
    '  "name": "' + JsonEsc(AFileName) + '",' + sLineBreak +
    '  "versions": {"layer": "4.5", "navigator": "4.9"},' + sLineBreak +
    '  "domain": "enterprise-attack",' + sLineBreak +
    '  "description": "NativeLens: capability hints of the file mapped to techniques; a hint is not a verdict",' + sLineBreak +
    '  "techniques": [';
  for I := 0 to High(LUsed) do
  begin
    if I > 0 then Result := Result + ',';
    Result := Result + sLineBreak + '    {"techniqueID": "' + LUsed[I].Tech.Id + '", "score": ' + IntToStr(LUsed[I].TopLevel + 1) +
      ', "comment": "' + JsonEsc(LUsed[I].Hints) + IfThen(LUsed[I].Possible, ' (possible only)', '') +
      IfThen(LUsed[I].CodeLevel > 0, '; code: ' + JsonEsc(CodeLevelName(LUsed[I].CodeLevel)), '') + '"}';
  end;
  Result := Result + sLineBreak + '  ]' + sLineBreak + '}' + sLineBreak;
end;

end.
