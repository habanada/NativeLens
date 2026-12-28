// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeCapabilities;

// Behaviour hints from the imports and strings of a PE file ("capa-lite").
// A rule is a list of requirements; a requirement is a set of alternatives
// separated by '|'. The rule matches when every requirement has at least one
// alternative present. An alternative starting with "s:" is looked up in the
// strings of the file (case-insensitive substring), any other is an imported
// function name (case-insensitive, an A/W suffix is ignored).
// A hit is a hint, not a verdict: legitimate programs use the same APIs.

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, System.Generics.Defaults, NativeLens.PeTree;

type
  TCapabilityHit = record
    Category: string;
    Name: string;
    // 0 information, 1 notable, 2 suspicious in combination
    Level: Integer;
    // the imports and strings that satisfied the rule
    Evidence: string;
    Note: string;
    // whether the code calls the APIs of the rule together (NativeLens.CodeCorrelate): 0 not checked, 1 an API is
    // imported but not called in the code, 2 called apart, 3 one call chain, 4 one routine; CodeText says where
    CodeLevel: Integer;
    CodeText: string;
    // every requirement of the rule was met by the name of a routine: names are chosen by the author and prove less than a call or a text
    ByNamesOnly: Boolean;
    // at least one requirement was met by a function (imported, or looked up by name), not by a text alone
    ByFunction: Boolean;
    // only functions that every Go program imports for its run time: the hit says nothing about the program (Level is 0)
    GoRuntimeOnly: Boolean;
  end;

  TCapabilityHits = TArray<TCapabilityHit>;

// Imported function names (imports and delay imports) of the model.
function CollectImportNames(const AModel: TPeModel): TArray<string>;
// Capability rules matched by the import names, the (lower-case) strings and the (lower-case) names of the routines of the program.
function FindCapabilities(const AImports: TArray<string>; const AStringsLower: TArray<string>; const ANamesLower: TArray<string> = nil): TCapabilityHits;
// A rule in addition to the built-in ones (see NativeLens.CapabilityRules). ANeeds: requirements separated by ' + ', alternatives by '|'; "s:" is a text,
// "n:" a part of a routine name, anything else an imported function. A rule with the category and name of another one is a second way to meet it.
procedure AddCapabilityRule(const ACategory, AName: string; const ALevel: Integer; const ANeeds, ANote: string);

var
  // set by the unit that reads the rule files; called once, before the first matching
  ExtraRulesLoader: procedure = nil;
// Convenience: collects imports and strings from the model itself.
function FindModelCapabilities(const AModel: TPeModel): TCapabilityHits;

implementation

uses
  System.Math, NativeLens.PeExtras, NativeLens.PeKind, NativeLens.AutoIt, NativeLens.LoaderScan, NativeLens.CodeCorrelate, NativeLens.NameCrypt;

type
  TRule = record
    Category: string;
    Name: string;
    Level: Integer;
    // requirements separated by ' + '
    Needs: string;
    Note: string;
  end;

const
  Rules: array[0..57] of TRule = (
    (Category: 'Injection'; Name: 'Writes into another process and starts code there'; Level: 2;
      Needs: 'WriteProcessMemory|NtWriteVirtualMemory + CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|NtQueueApcThread|SetThreadContext';
      Note: 'Classic code injection. Debuggers, security tools and installers do this too.'),
    (Category: 'Injection'; Name: 'Allocates memory in another process'; Level: 1;
      Needs: 'VirtualAllocEx|NtAllocateVirtualMemory + OpenProcess|NtOpenProcess'; Note: ''),
    (Category: 'Injection'; Name: 'Process hollowing pattern'; Level: 2;
      Needs: 'NtUnmapViewOfSection|ZwUnmapViewOfSection + WriteProcessMemory|NtWriteVirtualMemory + SetThreadContext|NtSetContextThread|ResumeThread|NtResumeThread';
      Note: 'Replaces the image of a started process.'),
    (Category: 'Injection'; Name: 'Thread hijacking'; Level: 2;
      Needs: 'SuspendThread|NtSuspendThread + SetThreadContext|NtSetContextThread + ResumeThread|NtResumeThread'; Note: ''),
    (Category: 'Injection'; Name: 'Injects a DLL by name'; Level: 2;
      Needs: 'CreateRemoteThread + LoadLibraryA|LoadLibraryW + WriteProcessMemory'; Note: ''),
    (Category: 'Execution'; Name: 'Allocates and re-protects memory (shellcode loader shape)'; Level: 1;
      Needs: 'VirtualAlloc|NtAllocateVirtualMemory + VirtualProtect|NtProtectVirtualMemory'; Note: 'JIT engines and packers do the same.'),
    (Category: 'Execution'; Name: 'Resolves APIs at run time'; Level: 1;
      Needs: 'GetProcAddress|LdrGetProcedureAddress + LoadLibrary|LoadLibraryEx|LdrLoadDll'; Note: 'Hides the real import list.'),
    (Category: 'Execution'; Name: 'Starts other programs'; Level: 0;
      Needs: 'CreateProcess|ShellExecute|ShellExecuteEx|WinExec|NtCreateUserProcess'; Note: ''),
    (Category: 'Execution'; Name: 'Runs a command line interpreter'; Level: 1;
      Needs: 's:cmd.exe /c|s:powershell|s:cmd /c|s:wscript|s:mshta|s:rundll32'; Note: ''),
    (Category: 'Execution'; Name: 'Loads a kernel driver'; Level: 2;
      Needs: 'NtLoadDriver|ZwLoadDriver|CreateService + s:.sys'; Note: ''),
    (Category: 'Anti-analysis'; Name: 'Debugger detection'; Level: 1;
      Needs: 'IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString|NtSetInformationThread'; Note: ''),
    (Category: 'Anti-analysis'; Name: 'Timing checks'; Level: 0;
      Needs: 'QueryPerformanceCounter|GetTickCount|GetTickCount64|NtDelayExecution|Sleep + IsDebuggerPresent|CheckRemoteDebuggerPresent'; Note: ''),
    (Category: 'Anti-analysis'; Name: 'Looks for virtual machines or analysis tools'; Level: 1;
      Needs: 's:vmware|s:virtualbox|s:vboxservice|s:qemu|s:sbiedll|s:wireshark|s:procmon|s:x64dbg|s:ollydbg'; Note: ''),
    (Category: 'Anti-analysis'; Name: 'Enumerates processes'; Level: 0;
      Needs: 'CreateToolhelp32Snapshot|EnumProcesses|NtQuerySystemInformation + Process32First|Process32Next|EnumProcesses|NtQuerySystemInformation'; Note: ''),
    (Category: 'Persistence'; Name: 'Registry autorun'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\currentversion\run|s:\currentversion\policies\explorer\run'; Note: 'Run and RunOnce keys.'),
    // the places of the registry that start a program, one rule each (the technique differs by the place)
    (Category: 'Persistence'; Name: 'Winlogon helper'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\winlogon + s:userinit|s:shell|s:notify|s:taskman'; Note: 'Values of Winlogon that start programs at logon.'),
    (Category: 'Persistence'; Name: 'Image File Execution Options debugger'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:image file execution options + s:debugger|s:globalflag|s:silentprocessexit|s:monitorprocess'; Note: 'A debugger or exit monitor set for another program starts this one instead or after it.'),
    (Category: 'Persistence'; Name: 'AppInit DLLs'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:appinit_dlls'; Note: 'A DLL loaded into every program that uses user32.'),
    (Category: 'Persistence'; Name: 'COM object registered by the user'; Level: 1;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:software\classes\clsid + s:inprocserver32|s:localserver32'; Note: 'Installers register COM objects too; in HKCU it can hijack a COM object that other programs load.'),
    (Category: 'Persistence'; Name: 'Replaces an accessibility program'; Level: 2;
      Needs: 's:sethc.exe|s:utilman.exe|s:osk.exe|s:magnify.exe|s:narrator.exe|s:displayswitch.exe + CopyFile|MoveFile|MoveFileEx|s:image file execution options'; Note: 'Programs that run on the logon screen (sticky keys, ease of access).'),
    (Category: 'Persistence'; Name: 'Netsh helper DLL'; Level: 2;
      Needs: 's:\microsoft\netsh|s:add helper'; Note: ''),
    (Category: 'Persistence'; Name: 'LSA package'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\control\lsa + s:security packages|s:authentication packages|s:notification packages'; Note: 'A DLL that LSASS loads at start.'),
    (Category: 'Persistence'; Name: 'Port monitor or print processor'; Level: 2;
      Needs: 'AddMonitor|AddPrintProcessor|s:\control\print\monitors'; Note: 'A DLL that the print spooler loads.'),
    (Category: 'Persistence'; Name: 'Active Setup'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\active setup\installed components + s:stubpath'; Note: ''),
    (Category: 'Persistence'; Name: 'Screensaver'; Level: 1;
      Needs: 'RegSetValueEx|RegSetKeyValue + s:scrnsave.exe'; Note: ''),
    (Category: 'Persistence'; Name: 'Installs a service'; Level: 1;
      Needs: 'CreateService|StartServiceCtrlDispatcher|OpenSCManager'; Note: ''),
    (Category: 'Persistence'; Name: 'Scheduled task'; Level: 1;
      Needs: 's:schtasks|s:itaskservice|s:taskscheduler|s:\microsoft\windows\task'; Note: ''),
    (Category: 'Persistence'; Name: 'Startup folder'; Level: 1;
      Needs: 's:\start menu\programs\startup|s:\startup\'; Note: ''),
    (Category: 'Persistence'; Name: 'WMI event subscription'; Level: 1;
      Needs: 's:__eventfilter|s:commandlineeventconsumer|s:root\subscription'; Note: ''),
    (Category: 'Network'; Name: 'Raw sockets'; Level: 0;
      Needs: 'WSAStartup|WSASocket|socket + connect|send|recv|WSASend|WSARecv|bind|listen'; Note: ''),
    (Category: 'Network'; Name: 'HTTP client'; Level: 0;
      Needs: 'InternetOpen|InternetOpenUrl|InternetConnect|HttpSendRequest|WinHttpOpen|WinHttpConnect|WinHttpSendRequest'; Note: ''),
    (Category: 'Network'; Name: 'Downloads a file'; Level: 1;
      Needs: 'URLDownloadToFile|URLDownloadToCacheFile|BITSJobs|s:bitsadmin|s:certutil -urlcache'; Note: ''),
    (Category: 'Network'; Name: 'Downloads and runs'; Level: 2;
      Needs: 'URLDownloadToFile|InternetReadFile|WinHttpReadData + ShellExecute|WinExec|CreateProcess'; Note: ''),
    (Category: 'Network'; Name: 'Name resolution'; Level: 0;
      Needs: 'getaddrinfo|gethostbyname|DnsQuery_A|DnsQuery_W|DnsQuery_UTF8|GetAddrInfoW'; Note: ''),
    (Category: 'Network'; Name: 'Listens for connections'; Level: 1;
      Needs: 'listen + accept|WSAAccept'; Note: ''),
    (Category: 'Collection'; Name: 'Keyboard capture'; Level: 2;
      Needs: 'SetWindowsHookEx|GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices|GetRawInputData'; Note: 'Also used by hotkey tools and games.'),
    (Category: 'Collection'; Name: 'Screen capture'; Level: 1;
      Needs: 'BitBlt|PrintWindow|StretchBlt + GetDC|GetWindowDC|CreateCompatibleDC + GetDesktopWindow|GetForegroundWindow'; Note: ''),
    (Category: 'Collection'; Name: 'Clipboard access'; Level: 0;
      Needs: 'GetClipboardData|OpenClipboard|AddClipboardFormatListener'; Note: ''),
    (Category: 'Collection'; Name: 'Audio or camera capture'; Level: 1;
      Needs: 'waveInOpen|waveInStart|capCreateCaptureWindow|avicap32'; Note: ''),
    (Category: 'Credentials'; Name: 'Reads stored credentials'; Level: 2;
      Needs: 'CredEnumerate|CryptUnprotectData|LsaRetrievePrivateData|SamIConnect|s:logins.json|s:login data|s:\microsoft\credentials'; Note: ''),
    (Category: 'Credentials'; Name: 'Touches the LSASS process'; Level: 2;
      Needs: 's:lsass + OpenProcess|NtOpenProcess|MiniDumpWriteDump'; Note: ''),
    (Category: 'Credentials'; Name: 'Writes a process dump'; Level: 1;
      Needs: 'MiniDumpWriteDump'; Note: ''),
    // where the credentials come from, one rule each (browsers and the SAM files: the modern table)
    (Category: 'Credentials'; Name: 'Reads the Windows Credential Manager'; Level: 2;
      Needs: 'CredEnumerate|CredRead|VaultEnumerateItems|VaultGetItem|s:\microsoft\vault'; Note: 'Password managers and backup tools use it too.'),
    (Category: 'Credentials'; Name: 'Reads LSA secrets'; Level: 2;
      Needs: 'LsaRetrievePrivateData|s:policy\secrets|s:reg save hklm\security'; Note: ''),
    (Category: 'Credentials'; Name: 'Dumps the LSASS process'; Level: 2;
      Needs: 's:lsass + MiniDumpWriteDump|s:comsvcs.dll|s:minidump'; Note: 'Crash dump tools and debuggers write dumps too; of LSASS it gives the credentials of the logged-on users.'),
    (Category: 'Privilege'; Name: 'Enables a privilege'; Level: 1;
      Needs: 'AdjustTokenPrivileges + LookupPrivilegeValue'; Note: ''),
    (Category: 'Privilege'; Name: 'Debug privilege'; Level: 1;
      Needs: 'AdjustTokenPrivileges + s:sedebugprivilege'; Note: ''),
    (Category: 'Privilege'; Name: 'Token duplication (impersonation)'; Level: 2;
      Needs: 'OpenProcessToken|NtOpenProcessToken + DuplicateToken|DuplicateTokenEx|ImpersonateLoggedOnUser|SetThreadToken'; Note: ''),
    (Category: 'Crypto'; Name: 'Windows crypto API'; Level: 0;
      Needs: 'CryptAcquireContext|CryptEncrypt|CryptDecrypt|BCryptEncrypt|BCryptDecrypt|BCryptOpenAlgorithmProvider'; Note: ''),
    (Category: 'Crypto'; Name: 'Encrypts files in bulk (ransomware shape)'; Level: 2;
      Needs: 'CryptEncrypt|BCryptEncrypt + FindFirstFile + FindNextFile + MoveFile|MoveFileEx|DeleteFile'; Note: 'Backup and sync tools look similar.'),
    (Category: 'Crypto'; Name: 'Deletes shadow copies'; Level: 2;
      Needs: 's:vssadmin|s:shadowcopy|s:wbadmin|s:bcdedit'; Note: ''),
    (Category: 'Defense evasion'; Name: 'Tampers with security settings'; Level: 2;
      Needs: 's:disableantispyware|s:disablerealtimemonitoring|s:set-mppreference|s:add-mppreference|s:amsi.dll'; Note: ''),
    (Category: 'Defense evasion'; Name: 'Patches ntdll or amsi in memory'; Level: 2;
      Needs: 's:amsiscanbuffer|s:etweventwrite + VirtualProtect|NtProtectVirtualMemory'; Note: ''),
    (Category: 'Defense evasion'; Name: 'Hides its window'; Level: 0;
      Needs: 'ShowWindow + s:sw_hide|FreeConsole'; Note: ''),
    (Category: 'Defense evasion'; Name: 'Clears event logs'; Level: 2;
      Needs: 'ClearEventLog|EvtClear + s:wevtutil'; Note: ''),
    (Category: 'System'; Name: 'Single-instance mutex'; Level: 0;
      Needs: 'CreateMutex|NtCreateMutant + OpenMutex|GetLastError'; Note: ''),
    (Category: 'System'; Name: 'Shuts down or restarts the machine'; Level: 1;
      Needs: 'ExitWindowsEx|InitiateSystemShutdown|NtShutdownSystem'; Note: ''),
    (Category: 'Runtime'; Name: '.NET dynamic code'; Level: 1;
      Needs: 's:system.reflection.assembly|s:assembly.load|s:dynamicmethod|s:ilgenerator'; Note: '')
    );

var
  ExtraRules: TArray<TRule>;

procedure AddCapabilityRule(const ACategory, AName: string; const ALevel: Integer; const ANeeds, ANote: string);
var
  LRule: TRule;
begin
  LRule.Category := ACategory;
  LRule.Name := AName;
  LRule.Level := ALevel;
  LRule.Needs := ANeeds;
  LRule.Note := ANote;
  SetLength(ExtraRules, Length(ExtraRules) + 1);
  ExtraRules[High(ExtraRules)] := LRule;
end;

function NormalName(const AName: string): string;
begin
  Result := LowerCase(Trim(AName));
end;

// True when the import list (lower-case name -> name as imported) holds AName, also without a trailing A, W or Ex;
// AActual is the name as the file imports it (VirtualAllocEx for the rule name VirtualAlloc), so that the evidence shows what is there.
function HasImport(const AImports: TDictionary<string, string>; const AName: string; out AActual: string): Boolean;
const
  Suffixes: array[0..5] of string = ('', 'a', 'w', 'ex', 'exa', 'exw');
var
  LName: string;
  LLast: Char;
  I: Integer;
begin
  LName := NormalName(AName);
  for I := Low(Suffixes) to High(Suffixes) do
    if AImports.TryGetValue(LName + Suffixes[I], AActual) then
      Exit(True);
  Result := False;
  if Length(LName) > 2 then
  begin
    LLast := LName[Length(LName)];
    if (LLast = 'a') or (LLast = 'w') then
      Result := AImports.TryGetValue(Copy(LName, 1, Length(LName) - 1), AActual);
  end;
end;

function HasString(const AStrings: TArray<string>; const ANeedle: string): Boolean;
var
  LText: string;
begin
  for LText in AStrings do
    if Pos(ANeedle, LText) > 0 then
      Exit(True);
  Result := False;
end;

function FindWithRules(const ARules: array of TRule; const AImports: TArray<string>; const AStringsLower: TArray<string>;
  const ANamesLower: TArray<string> = nil): TCapabilityHits;
var
  LImports: TDictionary<string, string>;
  LName: string;
  LRule: TRule;
  LNeeds, LAlternatives: TArray<string>;
  LNeed, LAlt, LFound, LEvidence, LActual: string;
  LSatisfied, LAll, LNamesOnly, LByFunction: Boolean;
  LRoutine: string;
  LHit: TCapabilityHit;
  LList: TList<TCapabilityHit>;
begin
  LImports := TDictionary<string, string>.Create;
  LList := TList<TCapabilityHit>.Create;
  try
    for LName in AImports do
      LImports.AddOrSetValue(NormalName(LName), Trim(LName));
    for LRule in ARules do
    begin
      LNeeds := LRule.Needs.Split([' + ']);
      LAll := True;
      LNamesOnly := True;
      LByFunction := False;
      LEvidence := '';
      for LNeed in LNeeds do
      begin
        LSatisfied := False;
        LFound := '';
        LAlternatives := LNeed.Split(['|']);
        for LAlt in LAlternatives do
        begin
          if LAlt.StartsWith('n:') then
          begin
            for LRoutine in ANamesLower do
              if Pos(LowerCase(Copy(LAlt, 3, MaxInt)), LRoutine) > 0 then
              begin
                LSatisfied := True;
                LFound := 'routine ' + LRoutine;
                Break;
              end;
            if LSatisfied then Break;
          end
          else if LAlt.StartsWith('s:') then
          begin
            if HasString(AStringsLower, Copy(LAlt, 3, MaxInt)) then
            begin
              LSatisfied := True;
              LNamesOnly := False;
              LFound := '"' + Copy(LAlt, 3, MaxInt) + '"';
              Break;
            end;
          end
          else if HasImport(LImports, LAlt, LActual) then
          begin
            LSatisfied := True;
            LNamesOnly := False;
            LByFunction := True;
            LFound := LActual;
            Break;
          end;
        end;
        if not LSatisfied then
        begin
          LAll := False;
          Break;
        end;
        if LEvidence <> '' then
          LEvidence := LEvidence + ', ';
        LEvidence := LEvidence + LFound;
      end;
      if LAll then
      begin
        LHit := Default(TCapabilityHit);
        LHit.Category := LRule.Category;
        LHit.Name := LRule.Name;
        LHit.Level := LRule.Level;
        LHit.Evidence := LEvidence;
        LHit.Note := LRule.Note;
        LHit.ByNamesOnly := LNamesOnly;
        LHit.ByFunction := LByFunction;
        LList.Add(LHit);
      end;
    end;
    LList.Sort(TComparer<TCapabilityHit>.Construct(
      function(const ALeft, ARight: TCapabilityHit): Integer
      begin
        Result := ARight.Level - ALeft.Level;
        if Result = 0 then
          Result := CompareText(ALeft.Category, ARight.Category);
      end));
    Result := LList.ToArray;
  finally
    LList.Free;
    LImports.Free;
  end;
end;

{$I NativeLens.PeCapabilities.Modern.inc}

// the requirements of the rule with this name (both tables), '' when none
function NeedsOf(const AName: string): string;
var
  LRule: TRule;
begin
  for LRule in Rules do
    if LRule.Name = AName then
      Exit(LRule.Needs);
  for LRule in ModernRules do
    if LRule.Name = AName then
      Exit(LRule.Needs);
  Result := '';
end;

// Looks in the code whether the APIs of each hit are called together (one routine, one call chain) or apart; the result
// goes into CodeLevel/CodeText and, short, into the note. Rules with fewer than two imported requirements are skipped.
procedure CorrelateHits(const AModel: TPeModel; var AHits: TCapabilityHits);
var
  LCorrelator: TCorrelator;
  LResult: TCodeCorrelation;
  LNeeds: string;
  I: Integer;
begin
  if Length(AHits) = 0 then
    Exit;
  LCorrelator := TCorrelator.Create(AModel.Bytes, AModel.Mapped);
  try
    if not LCorrelator.Valid then
      Exit;
    for I := 0 to High(AHits) do
    begin
      LNeeds := NeedsOf(AHits[I].Name);
      if Pos(' + ', LNeeds) = 0 then
        Continue;
      LResult := LCorrelator.Correlate(LNeeds);
      if LResult.Level = 0 then
        Continue;
      AHits[I].CodeLevel := LResult.Level;
      AHits[I].CodeText := LResult.Text;
      AHits[I].Note := Trim(AHits[I].Note + ' Code: ' + CodeLevelName(LResult.Level) + ' - ' + LResult.Text + '.');
    end;
  finally
    LCorrelator.Free;
  end;
end;

function FindCapabilities(const AImports: TArray<string>; const AStringsLower: TArray<string>; const ANamesLower: TArray<string>): TCapabilityHits;
var
  LModern: TCapabilityHits;
  LList: TList<TCapabilityHit>;
  LHit: TCapabilityHit;
  LLoader: procedure;
  I: Integer;
  LFound: Boolean;
begin
  if Assigned(ExtraRulesLoader) then
  begin
    LLoader := ExtraRulesLoader;
    ExtraRulesLoader := nil;
    LLoader;
  end;
  LList := TList<TCapabilityHit>.Create;
  try
    for LHit in FindWithRules(Rules, AImports, AStringsLower) do
      LList.Add(LHit);
    LModern := FindWithRules(ModernRules, AImports, AStringsLower);
    for LHit in LModern do
      LList.Add(LHit);
    // a rule of a file is a further way to the same capability; a way through calls or texts wins over one through names alone
    for LHit in FindWithRules(ExtraRules, AImports, AStringsLower, ANamesLower) do
    begin
      LFound := False;
      for I := 0 to LList.Count - 1 do
        if SameText(LList[I].Category, LHit.Category) and SameText(LList[I].Name, LHit.Name) then
        begin
          LFound := True;
          if LList[I].ByNamesOnly and not LHit.ByNamesOnly then LList[I] := LHit;
          Break;
        end;
      if not LFound then LList.Add(LHit);
    end;
    LList.Sort(TComparer<TCapabilityHit>.Construct(
      function(const ALeft, ARight: TCapabilityHit): Integer
      begin
        Result := ARight.Level - ALeft.Level;
        if Result = 0 then
          Result := CompareText(ALeft.Category, ARight.Category);
      end));
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

const
  // what a script of AutoIt does, from the functions that it calls (names of AutoIt functions) and from texts in it (s:)
  AutoItRules: array[0..12] of TRule = (
    (Category: 'Network'; Name: 'Network access (download, TCP, UDP)'; Level: 1;
      Needs: 'InetGet|InetRead|InetGetSize|TCPConnect|TCPListen|TCPStartup|UDPOpen|UDPStartup|FtpSetProxy|HttpSetProxy'; Note: ''),
    (Category: 'Execution'; Name: 'Starts other programs'; Level: 0;
      Needs: 'Run|RunWait|RunAs|RunAsWait|ShellExecute|ShellExecuteWait'; Note: ''),
    (Category: 'Execution'; Name: 'Downloads and runs'; Level: 2;
      Needs: 'InetGet|InetRead + Run|RunWait|RunAs|RunAsWait|ShellExecute|ShellExecuteWait'; Note: 'Typical of a downloader; update tools do it too.'),
    (Category: 'Execution'; Name: 'Calls Windows functions directly (DllCall)'; Level: 1;
      Needs: 'DllCall|DllCallAddress|DllStructCreate'; Note: 'Also used for ordinary window tricks; see what the script calls.'),
    (Category: 'Execution'; Name: 'Runs code from a string (Execute)'; Level: 1;
      Needs: 'Execute'; Note: 'The code that runs is not in the script text.'),
    (Category: 'Persistence'; Name: 'Writes or deletes registry values'; Level: 1;
      Needs: 'RegWrite|RegDelete'; Note: 'Autostart entries are written like this; settings too.'),
    (Category: 'System'; Name: 'Deletes files or folders'; Level: 0;
      Needs: 'FileDelete|DirRemove|FileRecycle'; Note: ''),
    (Category: 'System'; Name: 'Carries files (FileInstall)'; Level: 1;
      Needs: 'FileInstall'; Note: 'The script holds other files that it writes out when it runs.'),
    (Category: 'System'; Name: 'Stops processes or shuts the machine down'; Level: 1;
      Needs: 'ProcessClose|Shutdown'; Note: ''),
    (Category: 'Collection'; Name: 'Sends keys and mouse clicks'; Level: 0;
      Needs: 'Send|ControlSend|MouseClick|MouseClickDrag|MouseMove'; Note: ''),
    (Category: 'Collection'; Name: 'Keyboard capture'; Level: 1;
      Needs: 's:getasynckeystate|s:setwindowshookex'; Note: 'A script reads keys like this with DllCall; hotkey tools and games do it too.'),
    (Category: 'Collection'; Name: 'Reads the clipboard'; Level: 0;
      Needs: 'ClipGet'; Note: ''),
    (Category: 'Execution'; Name: 'Hides windows'; Level: 0;
      Needs: 's:sw_hide'; Note: '')
  );

// the names of the functions that a deassembled script calls (a name followed by " (")
function CalledFunctions(const AText: string): TArray<string>;
var
  LSet: TDictionary<string, Boolean>;
  I, J, N: Integer;
  C: Char;
begin
  LSet := TDictionary<string, Boolean>.Create;
  try
    N := Length(AText);
    I := 1;
    while I <= N do
    begin
      C := AText[I];
      if CharInSet(C, ['A'..'Z', 'a'..'z', '_']) and ((I = 1) or not CharInSet(AText[I - 1], ['A'..'Z', 'a'..'z', '0'..'9', '_', '$', '@', '.'])) then
      begin
        J := I + 1;
        while (J <= N) and CharInSet(AText[J], ['A'..'Z', 'a'..'z', '0'..'9', '_']) do
          Inc(J);
        if (J + 1 <= N) and (AText[J] = ' ') and (AText[J + 1] = '(') then
          LSet.AddOrSetValue(LowerCase(Copy(AText, I, J - I)), True);
        I := J;
      end
      else
        Inc(I);
    end;
    Result := LSet.Keys.ToArray;
  finally
    LSet.Free;
  end;
end;

procedure CollectFrom(const AModel: TPeModel; const ATitle: string; const AResult: TList<string>);
var
  LNode, LDll, LFunctions: TPeNode;
  LField: TPeField;
begin
  LNode := nil;
  for LDll in AModel.Root.Children do
    if LDll.Title = ATitle then
    begin
      LNode := LDll;
      Break;
    end;
  if LNode = nil then
    Exit;
  for LDll in LNode.Children do
    for LFunctions in LDll.Children do
      if LFunctions.Title = 'Functions' then
        for LField in LFunctions.Fields do
          if (LField.Name <> '') and (LField.Name[1] <> '(') then
            AResult.Add(LField.Name);
end;

procedure CollectDllTitles(const AModel: TPeModel; const ATitle: string; const AResult: TList<string>);
var
  LNode, LDll: TPeNode;
begin
  for LNode in AModel.Root.Children do
    if LNode.Title = ATitle then
      for LDll in LNode.Children do
        AResult.Add(LDll.Title);
end;

function CollectImportNames(const AModel: TPeModel): TArray<string>;
var
  LList, LDlls: TList<string>;
  LSeen: TStringList;
  LAll: TArray<string>;
  LCipher: TNameCipher;
  LWhole: Boolean;
  I: Integer;
begin
  LList := TList<string>.Create;
  LDlls := TList<string>.Create;
  try
    if (AModel <> nil) and (AModel.Root <> nil) then
    begin
      CollectFrom(AModel, 'Imports', LList);
      CollectFrom(AModel, 'Delay Imports', LList);
      CollectDllTitles(AModel, 'Imports', LDlls);
      CollectDllTitles(AModel, 'Delay Imports', LDlls);
      // names that a loader keeps hidden are decoded when a method of NativeLens.NameCrypt turns most of them into names of the system libraries
      if (LList.Count >= 5) and ModulesLookHidden(LDlls.ToArray) then
      begin
        LSeen := TStringList.Create;
        try
          LSeen.Sorted := True;
          LSeen.Duplicates := dupIgnore;
          LSeen.CaseSensitive := True;
          for I := 0 to LDlls.Count - 1 do
            LSeen.Add(LDlls[I]);
          for I := 0 to LList.Count - 1 do
            LSeen.Add(LList[I]);
          LAll := LSeen.ToStringArray;
        finally
          LSeen.Free;
        end;
        if FindNameCipher(LAll, CachedSystemApiNames, LCipher) then
          for I := 0 to LList.Count - 1 do
            LList[I] := DecodeName(LCipher, LList[I], LWhole);
      end;
    end;
    Result := LList.ToArray;
  finally
    LDlls.Free;
    LList.Free;
  end;
end;

// The APIs that the stub of a packer uses to load the program: a rule that only these satisfy tells about the stub, not about the program.
function IsLoaderApi(const AName: string): Boolean;
const
  Names: array[0..13] of string = ('getprocaddress', 'loadlibrary', 'loadlibrarya', 'loadlibraryw', 'loadlibraryexa', 'getmodulehandle', 'getmodulehandlea',
    'virtualalloc', 'virtualprotect', 'virtualfree', 'virtualquery', 'exitprocess', 'heapalloc', 'getlasterror');
var
  LLower: string;
  I: Integer;
begin
  LLower := LowerCase(Trim(AName));
  for I := 0 to High(Names) do
    if LLower = Names[I] then
      Exit(True);
  Result := False;
end;

function EvidenceIsOnlyLoader(const AEvidence: string): Boolean;
var
  LParts: TArray<string>;
  I: Integer;
begin
  LParts := AEvidence.Split([',']);
  Result := Length(LParts) > 0;
  for I := 0 to High(LParts) do
    if not IsLoaderApi(LParts[I]) then
      Exit(False);
end;

// True when every piece of evidence is a function that a Go program imports even when it does nothing (an empty program built for x86 and x64)
function OnlyGoRuntimeImports(const AEvidence: string): Boolean;
const
  Runtime: array[0..45] of string = ('AddVectoredContinueHandler', 'AddVectoredExceptionHandler', 'CloseHandle', 'CreateEventA', 'CreateIoCompletionPort',
    'CreateThread', 'CreateWaitableTimerExW', 'DuplicateHandle', 'ExitProcess', 'FreeEnvironmentStringsW', 'GetConsoleMode', 'GetCurrentThreadId',
    'GetEnvironmentStringsW', 'GetErrorMode', 'GetProcAddress', 'GetProcessAffinityMask', 'GetQueuedCompletionStatusEx', 'GetStdHandle', 'GetSystemDirectoryA',
    'GetSystemInfo', 'GetThreadContext', 'LoadLibraryExW', 'LoadLibraryW', 'PostQueuedCompletionStatus', 'RaiseFailFastException', 'ResumeThread',
    'RtlLookupFunctionEntry', 'RtlVirtualUnwind', 'SetConsoleCtrlHandler', 'SetErrorMode', 'SetEvent', 'SetProcessPriorityBoost', 'SetThreadContext',
    'SetUnhandledExceptionFilter', 'SetWaitableTimer', 'SuspendThread', 'SwitchToThread', 'TlsAlloc', 'VirtualAlloc', 'VirtualFree', 'VirtualQuery',
    'WaitForMultipleObjects', 'WaitForSingleObject', 'WerGetFlags', 'WerSetFlags', 'WriteFile');
var
  LPart: string;
  LFound: Boolean;
  I: Integer;
begin
  Result := Trim(AEvidence) <> '';
  for LPart in AEvidence.Split([', ']) do
  begin
    LFound := SameText(LPart, 'WriteConsoleW');
    for I := Low(Runtime) to High(Runtime) do
      if SameText(LPart, Runtime[I]) then
        LFound := True;
    if not LFound then
      Exit(False);
  end;
end;

function FindModelCapabilities(const AModel: TPeModel): TCapabilityHits;
var
  LStrings: TArray<TFoundString>;
  LLower: TArray<string>;
  LKind: TPeKindInfo;
  I, LIndex: Integer;
  LItems: TAutoItItems;
  LExtractNote, LScript: string;
  LCalls, LTexts: TArray<string>;
  LScriptHits: TCapabilityHits;
  LLoader: TLoaderFindings;
  LHit: TCapabilityHit;
  LExplained: Boolean;
begin
  try
    LStrings := ExtractStrings(AModel.Bytes, 5, 60000);
  except
    on E: Exception do raise Exception.Create('strings: ' + E.Message);
  end;
  SetLength(LLower, Length(LStrings));
  for I := 0 to High(LStrings) do
    LLower[I] := LowerCase(LStrings[I].Text);
  try
    Result := FindCapabilities(CollectImportNames(AModel), LLower);
  except
    on E: Exception do raise Exception.Create('imports/rules: ' + E.Message);
  end;
  // a packed file imports little else than what its stub needs: the hits that these APIs alone make belong to the packer
  try
    LKind := ClassifyPe(AModel.Bytes);
  except
    on E: Exception do raise Exception.Create('classify: ' + E.Message);
  end;
  if LKind.Valid and (Length(LKind.Packers) > 0) then
    for I := 0 to High(Result) do
      if EvidenceIsOnlyLoader(Result[I].Evidence) then
      begin
        Result[I].Level := 0;
        Result[I].Note := Trim('Probably the stub of ' + LKind.Packers[0] + ', not the program (the file is packed). ' + Result[I].Note);
      end;
  // the run time of Go imports the same functions into every program (it suspends and resumes its own threads, looks functions up, reserves memory)
  if LKind.Valid and (LKind.Language = 'Go') then
    for I := 0 to High(Result) do
      if OnlyGoRuntimeImports(Result[I].Evidence) then
      begin
        Result[I].GoRuntimeOnly := True;
        Result[I].Level := 0;
        Result[I].Note := Trim('Every Go program imports these functions for its run time: this says nothing about the program. ' + Result[I].Note);
      end;
  // do the APIs of a hit belong together in the code? (not for AutoIt: its imports are those of the interpreter)
  if not (LKind.Valid and ((LKind.Language = 'AutoIt') or (Pos('AutoIt', LKind.Evidence) > 0))) then
    try
      CorrelateHits(AModel, Result);
    except
      on E: Exception do raise Exception.Create('correlate: ' + E.Message);
    end;
  // A compiled AutoIt program holds the whole interpreter: its imports and strings describe AutoIt, not the script. They are shown as information, and what the
  // script itself calls is added from its text (read from the file as bytes, nothing is run).
  if LKind.Valid and ((LKind.Language = 'AutoIt') or (Pos('AutoIt', LKind.Evidence) > 0)) then
  begin
    for I := 0 to High(Result) do
    begin
      Result[I].Level := 0;
      Result[I].Note := Trim('From the AutoIt interpreter that every compiled program contains, not from the script. ' + Result[I].Note);
    end;
    if AutoItExtract(AModel.Bytes, LItems, LExtractNote) then
    begin
      LIndex := AutoItScriptIndex(LItems);
      if (LIndex >= 0) and AutoItScriptText(LItems[LIndex], LScript, LExtractNote) then
      begin
        LCalls := CalledFunctions(LScript);
        SetLength(LTexts, 1);
        LTexts[0] := LowerCase(LScript);
        LScriptHits := FindWithRules(AutoItRules, LCalls, LTexts);
        for I := 0 to High(LScriptHits) do
          LScriptHits[I].Note := Trim('From the script. ' + LScriptHits[I].Note);
        Result := LScriptHits + Result;
      end;
    end;
  end;
  // signs of a loader (a payload that is carried and the means to start it): what a packer, an AutoIt program or MATLAB carries is its own
  LExplained := LKind.Valid and ((Length(LKind.Packers) > 0) or (LKind.Language = 'AutoIt') or (LKind.Language = 'MATLAB') or (Pos('AutoIt', LKind.Evidence) > 0));
  LLoader := ScanLoaderSigns(AModel.Bytes, LExplained);
  for I := 0 to High(LLoader) do
  begin
    LHit := Default(TCapabilityHit);
    LHit.Category := 'Loader';
    LHit.Name := LLoader[I].Name;
    LHit.Level := LLoader[I].Level;
    LHit.Evidence := LLoader[I].Evidence;
    LHit.Note := LLoader[I].Note;
    Result := Result + [LHit];
  end;
end;

end.
