// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Heuristics;

interface

uses
  Winapi.Windows, System.SysUtils, System.StrUtils, System.Math, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.Images,
  NativeLens.Modules, NativeLens.Memory;

type
  THeuristicSeverity = (hsInfo, hsLow, hsMedium, hsHigh);

  // process: needs only the process table and the image path.
  // deep: needs the module list, the memory map and the thread list of one process.
  THeuristicLevel = (hlProcess, hlDeep);

  THeuristicFinding = record
    RuleId: string;
    Severity: THeuristicSeverity;
    Score: Integer;
    Text: string;
    // files the finding is about (modules); saved as evidence when the finding fires
    Paths: TArray<string>;
  end;

  THeuristicResult = record
    Score: Integer;
    Findings: TArray<THeuristicFinding>;
  end;

  THeuristicContext = record
    Process: TNativeProcessInfo;
    ImagePath: string;
    Parent: TNativeProcessInfo;
    HasParent: Boolean;
    SameNameCount: Integer;
    Threads: TArray<TNativeThreadInfo>;
    Modules: TModuleList;
    HasModules: Boolean;
    Memory: TMemoryList;
    HasMemory: Boolean;
  end;

  THeuristicRuleProc = reference to procedure(const AContext: THeuristicContext;
    var AResult: THeuristicResult);

  // A small rule registry. Rules only read the context and append findings, so
  // new rules can be registered without touching the engine or the UI.
  THeuristicEngine = class
  private
    type
      TRuleEntry = record
        Id: string;
        Level: THeuristicLevel;
        Run: THeuristicRuleProc;
      end;
  private
    FRules: TList<TRuleEntry>;
    function MakeContext(const AProcesses: TArray<TNativeProcessInfo>; const AIndex: Integer;
      const AImagePath: string; const APidIndex: TDictionary<NativeUInt, Integer>;
      const ANameCount: TDictionary<string, Integer>): THeuristicContext;
    procedure RegisterDefaultRules;
  public
    constructor Create;
    destructor Destroy; override;
    procedure RegisterRule(const AId: string; const ALevel: THeuristicLevel;
      const ARule: THeuristicRuleProc);
    function Evaluate(const AContext: THeuristicContext;
      const ALevel: THeuristicLevel): THeuristicResult;
    // Process-level evaluation of every process; APathOf receives the index into
    // AProcesses and returns the image path ('' when unknown).
    function EvaluateProcesses(const AProcesses: TArray<TNativeProcessInfo>;
      const APathOf: TFunc<Integer, string>): TArray<THeuristicResult>;
    // Context of a single process; the caller fills Threads, Modules and Memory
    // for deep evaluation.
    function BuildContext(const AProcesses: TArray<TNativeProcessInfo>; const AIndex: Integer;
      const AImagePath: string): THeuristicContext;
  end;

function HeuristicSeverityText(const ASeverity: THeuristicSeverity): string;
function HeuristicScoreText(const AScore: Integer): string;
function HeuristicScoreSeverity(const AScore: Integer): THeuristicSeverity;
function CombineHeuristics(const AFirst, ASecond: THeuristicResult): THeuristicResult;
// True for temporary, download, public-profile and recycle-bin paths.
function IsUserWritablePath(const APath: string): Boolean;
// Browsers, Electron apps, Java, .NET and similar runtimes generate code at run time.
function IsJitHost(const AImageName: string): Boolean;
// IsJitHost, or the process has loaded the libraries of a runtime that generates code (Electron, CEF, .NET, Java).
function IsJitContext(const AContext: THeuristicContext): Boolean;

implementation

uses
  System.IOUtils, NativeProcesses.Signatures;

const
  MaxScore = 100;
  MemCommit = $1000;
  MemImage = $1000000;
  ExecuteProtect = PAGE_EXECUTE or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or
    PAGE_EXECUTE_WRITECOPY;

type
  TParentRule = record
    Child: string;
    Parents: string;
    OrphanOk: Boolean;
  end;

const
  // Child image name, allowed parent image names (comma separated), and whether a
  // parent that has already exited is normal.
  ParentRules: array[0..9] of TParentRule = (
    (Child: 'smss.exe'; Parents: 'system,smss.exe'; OrphanOk: True),
    (Child: 'csrss.exe'; Parents: 'smss.exe'; OrphanOk: True),
    (Child: 'wininit.exe'; Parents: 'smss.exe'; OrphanOk: True),
    (Child: 'winlogon.exe'; Parents: 'smss.exe'; OrphanOk: True),
    (Child: 'services.exe'; Parents: 'wininit.exe'; OrphanOk: False),
    (Child: 'lsass.exe'; Parents: 'wininit.exe'; OrphanOk: False),
    (Child: 'svchost.exe'; Parents: 'services.exe'; OrphanOk: False),
    (Child: 'spoolsv.exe'; Parents: 'services.exe'; OrphanOk: False),
    (Child: 'taskhostw.exe'; Parents: 'svchost.exe,services.exe'; OrphanOk: True),
    (Child: 'runtimebroker.exe'; Parents: 'svchost.exe'; OrphanOk: True));

  SingletonNames: array[0..2] of string = ('lsass.exe', 'services.exe', 'wininit.exe');

  ProtectedNames: array[0..11] of string = ('svchost.exe', 'lsass.exe', 'csrss.exe',
    'services.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe', 'spoolsv.exe', 'taskhostw.exe',
    'runtimebroker.exe', 'dwm.exe', 'explorer.exe');

  // Names whose edit distance to a protected name is one but that are genuine.
  LookalikeExceptions: array[0..2] of string = ('taskhost.exe', 'taskhostex.exe', 'csrs.exe');

  OfficeParents: array[0..9] of string = ('winword.exe', 'excel.exe', 'powerpnt.exe',
    'outlook.exe', 'onenote.exe', 'acrord32.exe', 'acrobat.exe', 'msaccess.exe', 'mspub.exe',
    'visio.exe');
  BrowserParents: array[0..4] of string = ('chrome.exe', 'msedge.exe', 'firefox.exe',
    'brave.exe', 'opera.exe');
  ScriptChildren: array[0..9] of string = ('cmd.exe', 'powershell.exe', 'pwsh.exe',
    'wscript.exe', 'cscript.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe',
    'certutil.exe', 'bitsadmin.exe');

function InList(const AValue: string; const AList: array of string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(AList) do
    if SameText(AValue, AList[I]) then
      Exit(True);
  Result := False;
end;

function InCsv(const AValue, ACsv: string): Boolean;
var
  LParts: TArray<string>;
begin
  LParts := ACsv.Split([',']);
  Result := InList(AValue, LParts);
end;

// A finding that names files (for example modules) so they can be saved as evidence.
procedure AddFindingPaths(var AResult: THeuristicResult; const ARuleId: string;
  const ASeverity: THeuristicSeverity; const AScore: Integer; const AText: string; const APaths: TArray<string>);
var
  LFinding: THeuristicFinding;
begin
  LFinding.RuleId := ARuleId;
  LFinding.Severity := ASeverity;
  LFinding.Score := AScore;
  LFinding.Text := AText;
  LFinding.Paths := APaths;
  SetLength(AResult.Findings, Length(AResult.Findings) + 1);
  AResult.Findings[High(AResult.Findings)] := LFinding;
  AResult.Score := Min(MaxScore, AResult.Score + AScore);
end;

procedure AddFinding(var AResult: THeuristicResult; const ARuleId: string;
  const ASeverity: THeuristicSeverity; const AScore: Integer; const AText: string);
begin
  AddFindingPaths(AResult, ARuleId, ASeverity, AScore, AText, nil);
end;

function WithinOneEdit(const A, B: string): Boolean;
var
  I, J, LEdits: Integer;
begin
  if Abs(Length(A) - Length(B)) > 1 then
    Exit(False);
  I := 1;
  J := 1;
  LEdits := 0;
  while (I <= Length(A)) and (J <= Length(B)) do
    if A[I] = B[J] then
    begin
      Inc(I);
      Inc(J);
    end
    else
    begin
      Inc(LEdits);
      if LEdits > 1 then
        Exit(False);
      if Length(A) > Length(B) then
        Inc(I)
      else if Length(A) < Length(B) then
        Inc(J)
      else
      begin
        Inc(I);
        Inc(J);
      end;
    end;
  Result := LEdits + (Length(A) - I + 1) + (Length(B) - J + 1) <= 1;
end;

// Folds the digit and letter swaps used in look-alike names (0 for o, 1 for l).
function FoldLookalike(const AName: string): string;
begin
  Result := LowerCase(AName);
  Result := StringReplace(Result, '0', 'o', [rfReplaceAll]);
  Result := StringReplace(Result, '1', 'l', [rfReplaceAll]);
  Result := StringReplace(Result, 'rn', 'm', [rfReplaceAll]);
end;

function SystemDirectoryPrefix: string;
begin
  Result := IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot'));
end;

function IsUnderSystemDirectory(const APath, AName: string): Boolean;
var
  LRoot: string;
begin
  LRoot := SystemDirectoryPrefix;
  if SameText(AName, 'explorer.exe') then
    Exit(SameText(APath, LRoot + 'explorer.exe'));
  Result := StartsText(LRoot + 'System32\', APath) or StartsText(LRoot + 'SysWOW64\', APath);
end;

function IsExecutableProtect(const AProtect: Cardinal): Boolean;
begin
  Result := (AProtect and ExecuteProtect) <> 0;
end;

// Memory rows come from an ascending address walk, so a binary search finds the
// region that contains an address.
function FindRegion(const AMemory: TMemoryList; const AAddress: UInt64;
  out ARegion: TMemoryRow): Boolean;
var
  LLow, LHigh, LMiddle: Integer;
begin
  Result := False;
  LLow := 0;
  LHigh := High(AMemory);
  while LLow <= LHigh do
  begin
    LMiddle := (LLow + LHigh) div 2;
    if AAddress < AMemory[LMiddle].BaseAddress then
      LHigh := LMiddle - 1
    else if AAddress >= AMemory[LMiddle].BaseAddress + AMemory[LMiddle].RegionSize then
      LLow := LMiddle + 1
    else
    begin
      ARegion := AMemory[LMiddle];
      Exit(True);
    end;
  end;
end;

function IsJitHost(const AImageName: string): Boolean;
const
  Hosts: array[0..27] of string = ('chrome.exe', 'msedge.exe', 'msedgewebview2.exe', 'firefox.exe',
    'brave.exe', 'opera.exe', 'vivaldi.exe', 'code.exe', 'teams.exe', 'ms-teams.exe', 'discord.exe',
    'slack.exe', 'whatsapp.exe', 'whatsapp.root.exe', 'java.exe', 'javaw.exe', 'node.exe', 'dotnet.exe',
    'powershell.exe', 'pwsh.exe', 'devenv.exe', 'bds.exe', 'rider64.exe', 'idea64.exe', 'steamwebhelper.exe',
    'spotify.exe', 'telegram.exe', 'obs64.exe');
begin
  Result := InList(AImageName, Hosts) or ContainsText(AImageName, 'webview');
end;

function IsJitContext(const AContext: THeuristicContext): Boolean;
const
  Runtimes: array[0..11] of string = ('chrome_elf.dll', 'libcef.dll', 'ffmpeg.dll', 'libegl.dll', 'coreclr.dll',
    'clrjit.dll', 'clr.dll', 'jvm.dll', 'node.dll', 'v8.dll', 'mono-2.0-bdwgc.dll', 'mscorjit.dll');
var
  LImage: TNativeImageInfo;
begin
  Result := IsJitHost(AContext.Process.ImageName);
  if Result or not AContext.HasModules then
    Exit;
  for LImage in AContext.Modules do
    if InList(LowerCase(ExtractFileName(LImage.ImageName)), Runtimes) then
      Exit(True);
end;

function IsUserWritablePath(const APath: string): Boolean;
var
  LPath: string;
begin
  LPath := LowerCase(APath);
  Result := ContainsText(LPath, '\temp\') or ContainsText(LPath, '\downloads\') or
    ContainsText(LPath, '\users\public\') or ContainsText(LPath, '$recycle.bin');
  // the package folder of the Delphi / RAD Studio IDE (Public\Documents\Embarcadero\Studio\<version>\Bpl) is where the IDE puts its libraries: no sign of a dropper (B-037)
  if Result and ContainsText(LPath, '\users\public\documents\embarcadero\') then
    Result := ContainsText(LPath, '\temp\') or ContainsText(LPath, '\downloads\') or ContainsText(LPath, '$recycle.bin');
end;

function HeuristicSeverityText(const ASeverity: THeuristicSeverity): string;
begin
  case ASeverity of
    hsInfo: Result := 'Info';
    hsLow: Result := 'Low';
    hsMedium: Result := 'Medium';
    hsHigh: Result := 'High';
  end;
end;

function HeuristicScoreSeverity(const AScore: Integer): THeuristicSeverity;
begin
  if AScore >= 40 then
    Result := hsHigh
  else if AScore >= 20 then
    Result := hsMedium
  else if AScore > 0 then
    Result := hsLow
  else
    Result := hsInfo;
end;

function HeuristicScoreText(const AScore: Integer): string;
begin
  if AScore <= 0 then
    Result := ''
  else
    Result := Format('%d %s', [AScore, HeuristicSeverityText(HeuristicScoreSeverity(AScore))]);
end;

function CombineHeuristics(const AFirst, ASecond: THeuristicResult): THeuristicResult;
var
  I: Integer;
begin
  Result.Score := Min(MaxScore, AFirst.Score + ASecond.Score);
  SetLength(Result.Findings, Length(AFirst.Findings) + Length(ASecond.Findings));
  for I := 0 to High(AFirst.Findings) do
    Result.Findings[I] := AFirst.Findings[I];
  for I := 0 to High(ASecond.Findings) do
    Result.Findings[Length(AFirst.Findings) + I] := ASecond.Findings[I];
end;

{ ---------------------------------------------------------------- rules }

procedure RuleParent(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  I: Integer;
  LName, LParentName: string;
begin
  LName := AContext.Process.ImageName;
  for I := 0 to High(ParentRules) do
    if SameText(LName, ParentRules[I].Child) then
    begin
      if AContext.HasParent then
      begin
        LParentName := AContext.Parent.ImageName;
        if not InCsv(LParentName, ParentRules[I].Parents) then
          AddFinding(AResult, 'parent', hsHigh, 45,
            Format('%s was started by %s (PID %d); expected parent: %s',
              [LName, LParentName, AContext.Parent.ProcessId, ParentRules[I].Parents]));
      end
      else if not ParentRules[I].OrphanOk then
        AddFinding(AResult, 'parent', hsMedium, 20,
          Format('%s has no living parent (PID %d); expected parent: %s',
            [LName, AContext.Process.ParentProcessId, ParentRules[I].Parents]));
      Exit;
    end;
end;

procedure RuleScriptParent(const AContext: THeuristicContext; var AResult: THeuristicResult);
begin
  if not AContext.HasParent then
    Exit;
  if not InList(AContext.Process.ImageName, ScriptChildren) then
    Exit;
  if InList(AContext.Parent.ImageName, OfficeParents) then
    AddFinding(AResult, 'script-parent', hsHigh, 40,
      Format('%s was started by the document application %s', [AContext.Process.ImageName,
        AContext.Parent.ImageName]))
  else if InList(AContext.Parent.ImageName, BrowserParents) then
    AddFinding(AResult, 'script-parent', hsMedium, 15,
      Format('%s was started by the browser %s', [AContext.Process.ImageName,
        AContext.Parent.ImageName]));
end;

procedure RuleMasquerade(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  I: Integer;
  LName, LStem, LProtectedStem: string;
begin
  LName := AContext.Process.ImageName;
  if (AContext.ImagePath <> '') and InList(LName, ProtectedNames) and
    not IsUnderSystemDirectory(AContext.ImagePath, LName) then
  begin
    AddFinding(AResult, 'masquerade-path', hsHigh, 45,
      Format('%s runs from %s instead of the Windows directory', [LName, AContext.ImagePath]));
    Exit;
  end;
  if InList(LName, ProtectedNames) or InList(LName, LookalikeExceptions) then
    Exit;
  LStem := LowerCase(ChangeFileExt(LName, ''));
  if Length(LStem) < 5 then
    Exit;
  for I := 0 to High(ProtectedNames) do
  begin
    LProtectedStem := ChangeFileExt(ProtectedNames[I], '');
    if (Length(LProtectedStem) >= 5) and
      (WithinOneEdit(LStem, LProtectedStem) or (FoldLookalike(LStem) = LProtectedStem)) then
    begin
      AddFinding(AResult, 'masquerade-name', hsHigh, 40,
        Format('%s looks like the system process %s', [LName, ProtectedNames[I]]));
      Exit;
    end;
  end;
end;

procedure RuleUserPath(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  LPath: string;
begin
  LPath := LowerCase(AContext.ImagePath);
  if LPath = '' then
    Exit;
  if ContainsText(LPath, '$recycle.bin') then
    AddFinding(AResult, 'user-path', hsHigh, 35, 'Image runs from the recycle bin: ' + AContext.ImagePath)
  else if ContainsText(LPath, '\users\public\') then
    AddFinding(AResult, 'user-path', hsMedium, 20, 'Image runs from the public profile: ' + AContext.ImagePath)
  else if ContainsText(LPath, '\temp\') or ContainsText(LPath, '\downloads\') then
    AddFinding(AResult, 'user-path', hsLow, 12,
      'Image runs from a temporary or download folder: ' + AContext.ImagePath);
end;

procedure RuleSingleton(const AContext: THeuristicContext; var AResult: THeuristicResult);
begin
  if InList(AContext.Process.ImageName, SingletonNames) and (AContext.SameNameCount > 1) then
    AddFinding(AResult, 'singleton', hsHigh, 40,
      Format('%d instances of %s are running; only one is expected', [AContext.SameNameCount,
        AContext.Process.ImageName]));
end;

procedure RuleThreadStart(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  LThread: TNativeThreadInfo;
  LRegion: TMemoryRow;
  LCount: Integer;
  LSample: string;
begin
  if not AContext.HasMemory then
    Exit;
  LCount := 0;
  LSample := '';
  for LThread in AContext.Threads do
  begin
    if LThread.StartAddress = 0 then
      Continue;
    if not FindRegion(AContext.Memory, UInt64(LThread.StartAddress), LRegion) then
      Continue;
    if (LRegion.State = MemCommit) and (LRegion.MemType <> MemImage) and
      IsExecutableProtect(LRegion.Protect) then
    begin
      Inc(LCount);
      if LCount <= 3 then
        LSample := LSample + Format('%sTID %d at 0x%s', [IfThen(LSample = '', '', ', '),
          LThread.ThreadId, IntToHex(UInt64(LThread.StartAddress), 16)]);
    end;
  end;
  if (LCount > 0) and IsJitContext(AContext) then
    AddFinding(AResult, 'thread-start', hsInfo, 0,
      Format('%d thread(s) start in executable memory without an image (%s); normal for a JIT runtime',
        [LCount, LSample]))
  else if LCount > 0 then
    AddFinding(AResult, 'thread-start', hsHigh, 35,
      Format('%d thread(s) start in executable memory that is not backed by an image (%s). ' +
        'JIT-compiled runtimes can do this legitimately.', [LCount, LSample]));
end;

procedure RuleRegions(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  LRow: TMemoryRow;
  LRwx, LUnnamed, LWritableImage, LVcl, LExec: Integer;
  LRwxBytes, LExecBytes: UInt64;
begin
  if not AContext.HasMemory then
    Exit;
  LRwx := 0;
  LUnnamed := 0;
  LWritableImage := 0;
  LRwxBytes := 0;
  LVcl := 0;
  LExec := 0;
  LExecBytes := 0;
  for LRow in AContext.Memory do
    case LRow.Flag of
      mfPrivateRwx:
        if LRow.VclThunks then
          Inc(LVcl)
        else
        begin
          Inc(LRwx);
          Inc(LRwxBytes, LRow.RegionSize);
        end;
      mfPrivateExecutable:
        begin
          Inc(LExec);
          Inc(LExecBytes, LRow.RegionSize);
        end;
      mfUnnamedMappedExecutable: Inc(LUnnamed);
      mfWritableImage: Inc(LWritableImage);
    end;
  if LVcl > 0 then
    AddFinding(AResult, 'rwx-vcl-thunks', hsInfo, 0,
      Format('%d private RWX page(s) are window thunks of the Delphi VCL (MakeObjectInstance: every slot calls the ' +
        'block code, which jumps into a loaded module); normal for a Delphi program', [LVcl]));
  if (LRwx > 0) and IsJitContext(AContext) then
    AddFinding(AResult, 'rwx-private', hsInfo, 0,
      Format('%d private region(s) are readable, writable and executable (%d KB); normal for a JIT runtime',
        [LRwx, LRwxBytes div 1024]))
  else if LRwx > 0 then
    AddFinding(AResult, 'rwx-private', hsMedium, IfThen(LRwx <= 2, 15, 25),
      Format('%d private region(s) are readable, writable and executable (%d KB)',
        [LRwx, LRwxBytes div 1024]));
  // code that was written and then protected against writing (a JIT that keeps W^X, a loader that unpacks into memory): only a low finding, but enough to save the bytes
  if (LExec > 0) and IsJitContext(AContext) then
    AddFinding(AResult, 'exec-private', hsInfo, 0,
      Format('%d private region(s) are executable (%d KB); normal for a JIT runtime', [LExec, LExecBytes div 1024]))
  else if LExec > 0 then
    AddFinding(AResult, 'exec-private', hsLow, 15,
      Format('%d private region(s) are executable and not backed by a file (%d KB)', [LExec, LExecBytes div 1024]));
  if (LUnnamed > 0) and IsJitContext(AContext) then
    AddFinding(AResult, 'mapped-exec', hsInfo, 0,
      Format('%d executable mapped region(s) without a backing file; normal for a JIT runtime', [LUnnamed]))
  else if LUnnamed > 0 then
    AddFinding(AResult, 'mapped-exec', hsLow, 10,
      Format('%d executable mapped region(s) without a backing file', [LUnnamed]));
  if LWritableImage > 0 then
    AddFinding(AResult, 'writable-image', hsLow, 10,
      Format('%d executable image region(s) are writable', [LWritableImage]));
end;

var
  GSystemDlls: TDictionary<string, Boolean>;

// File names of the DLLs in the system directories (read once).
procedure LoadSystemDlls;
var
  LRoot, LDir, LFile: string;
  LDirs: TArray<string>;
begin
  if GSystemDlls <> nil then
    Exit;
  GSystemDlls := TDictionary<string, Boolean>.Create;
  LRoot := ExcludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot'));
  if LRoot = '' then
    Exit;
  LDirs := [LRoot + '\System32', LRoot + '\SysWOW64'];
  for LDir in LDirs do
    if TDirectory.Exists(LDir) then
      try
        for LFile in TDirectory.GetFiles(LDir, '*.dll') do
          GSystemDlls.AddOrSetValue(LowerCase(ExtractFileName(LFile)), True);
      except
        // an unreadable directory only makes the rule quieter
      end;
end;

var
  GSignedFiles: TDictionary<string, Boolean>;

// True when the file has a valid Authenticode signature (embedded or catalog). The answer is kept per path,
// size and write time, so every file is checked once; WinVerifyTrust hashes the whole file.
function FileSignatureTrusted(const APath: string): Boolean;
var
  LKey: string;
  LInfo: TWin32FileAttributeData;
  LInspector: TNativeSignatureInspector;
begin
  Result := False;
  if (APath = '') or not GetFileAttributesEx(PChar(APath), GetFileExInfoStandard, @LInfo) then
    Exit;
  LKey := Format('%s|%d|%d|%d', [LowerCase(APath), LInfo.nFileSizeLow, LInfo.ftLastWriteTime.dwLowDateTime,
    LInfo.ftLastWriteTime.dwHighDateTime]);
  TMonitor.Enter(GSignedFiles);
  try
    if GSignedFiles.TryGetValue(LKey, Result) then
      Exit;
  finally
    TMonitor.Exit(GSignedFiles);
  end;
  try
    LInspector := TNativeSignatureInspector.Create;
    try
      Result := LInspector.InspectFile(APath).Verdict = TNativeSignatureVerdict.Trusted;
    finally
      LInspector.Free;
    end;
  except
    Result := False;
  end;
  TMonitor.Enter(GSignedFiles);
  try
    GSignedFiles.AddOrSetValue(LKey, Result);
  finally
    TMonitor.Exit(GSignedFiles);
  end;
end;

type
  TFileGenericMapping = array[0..3] of DWORD;

function NlAccessCheck(ASecurityDescriptor: Pointer; AClientToken: THandle; ADesiredAccess: DWORD;
  AGenericMapping: Pointer; APrivilegeSet: Pointer; var APrivilegeSetLength: DWORD; var AGrantedAccess: DWORD;
  var AAccessStatus: BOOL): BOOL; stdcall; external advapi32 name 'AccessCheck';
function NlGetFileSecurity(AFileName: PWideChar; ARequested: DWORD; ASecurityDescriptor: Pointer; ALength: DWORD;
  var ALengthNeeded: DWORD): BOOL; stdcall; external advapi32 name 'GetFileSecurityW';
function NlDuplicateToken(AExisting: THandle; AImpersonationLevel: Integer; var ADuplicate: THandle): BOOL; stdcall;
  external advapi32 name 'DuplicateToken';

// May the account of the process add a file to the folder? Asked with the token of the process itself
// (AccessCheck on the security descriptor of the folder), not with the token of NativeLens; nothing is written.
// 1 yes, 0 no, -1 unknown (the process or its token cannot be opened).
function ProcessCanAddFile(const APid: NativeUInt; const AFolder: string): Integer;
const
  ProcessQueryLimited = $1000;
  SecurityImpersonationLevel = 2;
  FileAddFile = $0002;
  SecurityInfo = OWNER_SECURITY_INFORMATION or GROUP_SECURITY_INFORMATION or DACL_SECURITY_INFORMATION;
var
  LProcess, LToken, LImpersonation: THandle;
  LDescriptor: TBytes;
  LNeeded, LGranted, LPrivilegeLength: DWORD;
  LStatus: BOOL;
  LMapping: TFileGenericMapping;
  LPrivileges: array[0..1023] of Byte;
begin
  Result := -1;
  if (APid = 0) or (AFolder = '') then
    Exit;
  LNeeded := 0;
  NlGetFileSecurity(PChar(ExcludeTrailingPathDelimiter(AFolder)), SecurityInfo, nil, 0, LNeeded);
  if (LNeeded = 0) or (LNeeded > 65536) then
    Exit;
  SetLength(LDescriptor, LNeeded);
  if not NlGetFileSecurity(PChar(ExcludeTrailingPathDelimiter(AFolder)), SecurityInfo, @LDescriptor[0], LNeeded,
    LNeeded) then
    Exit;
  LProcess := OpenProcess(ProcessQueryLimited, False, DWORD(APid));
  if LProcess = 0 then
    Exit;
  try
    if not OpenProcessToken(LProcess, TOKEN_QUERY or TOKEN_DUPLICATE, LToken) then
      Exit;
    try
      // AccessCheck takes an impersonation token, not the primary token of the process
      if not NlDuplicateToken(LToken, SecurityImpersonationLevel, LImpersonation) then
        Exit;
      try
        // the generic rights of files (FILE_GENERIC_READ/WRITE/EXECUTE, FILE_ALL_ACCESS)
        LMapping[0] := $00120089;
        LMapping[1] := $00120116;
        LMapping[2] := $001200A0;
        LMapping[3] := $001F01FF;
        LPrivilegeLength := SizeOf(LPrivileges);
        LGranted := 0;
        LStatus := False;
        if NlAccessCheck(@LDescriptor[0], LImpersonation, FileAddFile, @LMapping, @LPrivileges[0], LPrivilegeLength,
          LGranted, LStatus) then
          Result := IfThen(LStatus, 1, 0);
      finally
        CloseHandle(LImpersonation);
      end;
    finally
      CloseHandle(LToken);
    end;
  finally
    CloseHandle(LProcess);
  end;
end;

// A DLL that carries the name of a Windows DLL but is loaded from somewhere else is how DLL side-loading
// looks in a running process. Applications do ship their own copies of runtime libraries, so those names
// and installation folders are only informational. The signature decides the rest: a validly signed DLL
// counts as information; an unsigned one in the folder of a signed program is the classic side-loading
// pattern (a trusted program is made to load foreign code) and counts high.
procedure RuleSideload(const AContext: THeuristicContext; var AResult: THeuristicResult);
const
  Redistributable: array[0..11] of string = ('vcruntime', 'msvcp', 'msvcr', 'concrt', 'vccorlib', 'ucrtbase',
    'mfc', 'atl', 'api-ms-', 'd3dcompiler', 'libcrypto', 'libssl');
var
  LImage: TNativeImageInfo;
  LPath, LName, LDir, LExeDir, LRoot, LSample: string;
  LWritable, LBesideSigned, LBesideExe, LInstalledSigned, LSigned, LSignedWritable, LOther, I: Integer;
  LPaths: TList<string>;
  LSkip, LExeKnown, LExeSigned, LInstalled: Boolean;
  LFolderAccess: Integer;
  LFolderNote: string;

  function ExeSigned: Boolean;
  begin
    if not LExeKnown then
    begin
      LExeSigned := FileSignatureTrusted(AContext.ImagePath);
      LExeKnown := True;
    end;
    Result := LExeSigned;
  end;

  // asked once per process: may the account of the process add files to the folder of the program?
  function FolderAccess: Integer;
  begin
    if LFolderAccess = -2 then
      LFolderAccess := ProcessCanAddFile(AContext.Process.ProcessId, ExtractFilePath(AContext.ImagePath));
    Result := LFolderAccess;
  end;

  procedure Keep;
  begin
    LPaths.Add(LImage.ImageName);
    if LPaths.Count <= 3 then
      LSample := LSample + IfThen(LSample = '', '', '; ') + LImage.ImageName;
  end;

begin
  if not AContext.HasModules then
    Exit;
  LoadSystemDlls;
  if (GSystemDlls = nil) or (GSystemDlls.Count = 0) then
    Exit;
  LRoot := LowerCase(IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot')));
  LExeDir := LowerCase(ExtractFilePath(AContext.ImagePath));
  LWritable := 0;
  LBesideSigned := 0;
  LBesideExe := 0;
  LInstalledSigned := 0;
  LSigned := 0;
  LSignedWritable := 0;
  LOther := 0;
  LSample := '';
  LExeKnown := False;
  LExeSigned := False;
  LFolderAccess := -2;
  LPaths := TList<string>.Create;
  try
    for LImage in AContext.Modules do
    begin
      LPath := LowerCase(LImage.ImageName);
      if (LPath = '') or StartsStr(LRoot, LPath) then
        Continue;
      LName := ExtractFileName(LPath);
      if not GSystemDlls.ContainsKey(LName) then
        Continue;
      LSkip := False;
      for I := 0 to High(Redistributable) do
        if StartsStr(Redistributable[I], LName) then
          LSkip := True;
      if LSkip then
        Continue;
      if FileSignatureTrusted(LImage.ImageName) then
      begin
        // genuine code, but a Windows DLL has no business in a temporary or download folder
        if IsUserWritablePath(LPath) then
        begin
          Inc(LSignedWritable);
          Keep;
        end
        else
          Inc(LSigned);
        Continue;
      end;
      LDir := ExtractFilePath(LPath);
      LInstalled := ContainsText(LDir, '\program files') or ContainsText(LDir, '\windowsapps\') or
        ContainsText(LDir, '\programdata\');
      // the rights decide over the name of the folder when they can be asked: an installation folder is one the
      // account of the process cannot change
      if SameText(LDir, LExeDir) and (FolderAccess >= 0) then
        LInstalled := FolderAccess = 0;
      if IsUserWritablePath(LPath) then
      begin
        Inc(LWritable);
        Keep;
      end
      else if SameText(LDir, LExeDir) and not LInstalled then
      begin
        if ExeSigned then
          Inc(LBesideSigned)
        else
          Inc(LBesideExe);
        Keep;
      end
      else if SameText(LDir, LExeDir) and ExeSigned then
      begin
        Inc(LInstalledSigned);
        Keep;
      end
      else
        Inc(LOther);
    end;
    LFolderNote := '';
    if LFolderAccess = 1 then
      LFolderNote := ' (the account of the process may add files to that folder)'
    else if LFolderAccess = 0 then
      LFolderNote := ' (the account of the process may not add files to that folder)';
    if LWritable > 0 then
      AddFindingPaths(AResult, 'sideload', hsHigh, 30,
        Format('%d unsigned module(s) carry a Windows DLL name but load from temporary or download folders: %s',
          [LWritable, LSample]), LPaths.ToArray)
    else if LBesideSigned > 0 then
      AddFindingPaths(AResult, 'sideload', hsHigh, 30,
        Format('A signed program loads %d unsigned module(s) with a Windows DLL name from its own folder ' +
          '(the pattern of DLL side-loading): %s%s', [LBesideSigned, LSample, LFolderNote]), LPaths.ToArray)
    else if LBesideExe > 0 then
      AddFindingPaths(AResult, 'sideload', hsMedium, 15,
        Format('%d unsigned module(s) carry a Windows DLL name and load from the folder of the program: %s%s',
          [LBesideExe, LSample, LFolderNote]), LPaths.ToArray)
    else if LSignedWritable > 0 then
      AddFindingPaths(AResult, 'sideload', hsLow, 10,
        Format('%d signed module(s) with a Windows DLL name load from temporary or download folders: %s',
          [LSignedWritable, LSample]), LPaths.ToArray)
    else if LInstalledSigned > 0 then
      AddFindingPaths(AResult, 'sideload', hsLow, 10,
        Format('A signed program in an installation folder loads %d unsigned module(s) with a Windows DLL name ' +
          'from its own folder: %s%s', [LInstalledSigned, LSample, LFolderNote]), LPaths.ToArray)
    else if LOther + LSigned > 0 then
      AddFinding(AResult, 'sideload', hsInfo, 0,
        Format('%d module(s) carry a Windows DLL name and load from outside the system folder ' +
          '(%d with a valid signature, %d unsigned in an application folder)', [LOther + LSigned, LSigned, LOther]));
  finally
    LPaths.Free;
  end;
end;

// The same DLL name loaded twice from different folders. Windows itself does this with side-by-side copies (two
// comctl32 under WinSxS), so pairs inside the Windows folder are skipped. A second copy outside it is how a DLL that
// was put beside a program looks when the program also loads the real one (a proxy DLL that forwards to the
// original); an unsigned copy makes it worth a look.
procedure RuleDuplicateModules(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  LImage: TNativeImageInfo;
  LFirst: TDictionary<string, string>;
  LRoot, LName, LOther, LSample: string;
  LPaths: TList<string>;
  LUnsigned, LSignedPairs: Integer;
  LOtherInRoot, LThisInRoot: Boolean;
begin
  if not AContext.HasModules then
    Exit;
  LRoot := LowerCase(IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot')));
  LFirst := TDictionary<string, string>.Create;
  LPaths := TList<string>.Create;
  try
    LUnsigned := 0;
    LSignedPairs := 0;
    LSample := '';
    for LImage in AContext.Modules do
    begin
      if (LImage.ImageName = '') or not SameText(ExtractFileExt(LImage.ImageName), '.dll') then
        Continue;
      LName := LowerCase(ExtractFileName(LImage.ImageName));
      if not LFirst.TryGetValue(LName, LOther) then
      begin
        LFirst.Add(LName, LImage.ImageName);
        Continue;
      end;
      if SameText(ExtractFilePath(LOther), ExtractFilePath(LImage.ImageName)) then
        Continue;
      LOtherInRoot := StartsText(LRoot, LowerCase(LOther));
      LThisInRoot := StartsText(LRoot, LowerCase(LImage.ImageName));
      if LOtherInRoot and LThisInRoot then
        Continue;
      // the copies outside the Windows folder are the ones that matter
      if (not LThisInRoot and not FileSignatureTrusted(LImage.ImageName)) or
        (not LOtherInRoot and not FileSignatureTrusted(LOther)) then
      begin
        Inc(LUnsigned);
        LPaths.Add(LImage.ImageName);
        LPaths.Add(LOther);
        if LUnsigned <= 2 then
          LSample := LSample + IfThen(LSample = '', '', '; ') + LOther + ' and ' + LImage.ImageName;
      end
      else
        Inc(LSignedPairs);
    end;
    if LUnsigned > 0 then
      AddFindingPaths(AResult, 'dll-duplicate', hsLow, 10,
        Format('%d DLL name(s) are loaded twice from different folders and a copy is not signed ' +
          '(a proxy DLL that forwards to the original looks like this): %s', [LUnsigned, LSample]), LPaths.ToArray)
    else if LSignedPairs > 0 then
      AddFinding(AResult, 'dll-duplicate', hsInfo, 0,
        Format('%d DLL name(s) are loaded twice from different folders; every copy outside the Windows folder is signed',
          [LSignedPairs]));
  finally
    LPaths.Free;
    LFirst.Free;
  end;
end;

procedure RuleModulePath(const AContext: THeuristicContext; var AResult: THeuristicResult);
var
  LImage: TNativeImageInfo;
  LCount: Integer;
  LSample: string;
begin
  if not AContext.HasModules then
    Exit;
  LCount := 0;
  LSample := '';
  for LImage in AContext.Modules do
    if IsUserWritablePath(LImage.ImageName) and
      not SameText(LImage.ImageName, AContext.ImagePath) then
    begin
      Inc(LCount);
      if LCount <= 3 then
        LSample := LSample + IfThen(LSample = '', '', '; ') + LImage.ImageName;
    end;
  if LCount > 0 then
    AddFinding(AResult, 'module-path', hsMedium, 20,
      Format('%d module(s) loaded from temporary or download folders: %s', [LCount, LSample]));
end;

{ ---------------------------------------------------------------- engine }

constructor THeuristicEngine.Create;
begin
  inherited Create;
  FRules := TList<TRuleEntry>.Create;
  RegisterDefaultRules;
end;

destructor THeuristicEngine.Destroy;
begin
  FRules.Free;
  inherited;
end;

procedure THeuristicEngine.RegisterRule(const AId: string; const ALevel: THeuristicLevel;
  const ARule: THeuristicRuleProc);
var
  LEntry: TRuleEntry;
begin
  LEntry.Id := AId;
  LEntry.Level := ALevel;
  LEntry.Run := ARule;
  FRules.Add(LEntry);
end;

procedure THeuristicEngine.RegisterDefaultRules;
begin
  RegisterRule('parent', hlProcess, RuleParent);
  RegisterRule('script-parent', hlProcess, RuleScriptParent);
  RegisterRule('masquerade', hlProcess, RuleMasquerade);
  RegisterRule('user-path', hlProcess, RuleUserPath);
  RegisterRule('singleton', hlProcess, RuleSingleton);
  RegisterRule('thread-start', hlDeep, RuleThreadStart);
  RegisterRule('regions', hlDeep, RuleRegions);
  RegisterRule('module-path', hlDeep, RuleModulePath);
  RegisterRule('sideload', hlDeep, RuleSideload);
  RegisterRule('dll-duplicate', hlDeep, RuleDuplicateModules);
end;

function THeuristicEngine.Evaluate(const AContext: THeuristicContext;
  const ALevel: THeuristicLevel): THeuristicResult;
var
  LEntry: TRuleEntry;
begin
  Result := Default(THeuristicResult);
  for LEntry in FRules do
    if LEntry.Level = ALevel then
      try
        LEntry.Run(AContext, Result);
      except
        // A faulty rule must not hide the findings of the other rules.
      end;
end;

function THeuristicEngine.MakeContext(const AProcesses: TArray<TNativeProcessInfo>;
  const AIndex: Integer; const AImagePath: string;
  const APidIndex: TDictionary<NativeUInt, Integer>;
  const ANameCount: TDictionary<string, Integer>): THeuristicContext;
var
  LParentIndex, LCount: Integer;
begin
  Result := Default(THeuristicContext);
  Result.Process := AProcesses[AIndex];
  Result.ImagePath := AImagePath;
  // A parent id is only valid if that process existed before the child started.
  if APidIndex.TryGetValue(Result.Process.ParentProcessId, LParentIndex) and
    (LParentIndex <> AIndex) and
    (AProcesses[LParentIndex].CreateTime <= Result.Process.CreateTime) then
  begin
    Result.Parent := AProcesses[LParentIndex];
    Result.HasParent := True;
  end;
  if ANameCount.TryGetValue(LowerCase(Result.Process.ImageName), LCount) then
    Result.SameNameCount := LCount
  else
    Result.SameNameCount := 1;
end;

function THeuristicEngine.BuildContext(const AProcesses: TArray<TNativeProcessInfo>;
  const AIndex: Integer; const AImagePath: string): THeuristicContext;
var
  LPidIndex: TDictionary<NativeUInt, Integer>;
  LNameCount: TDictionary<string, Integer>;
  I, LCount: Integer;
  LKey: string;
begin
  LPidIndex := TDictionary<NativeUInt, Integer>.Create;
  LNameCount := TDictionary<string, Integer>.Create;
  try
    for I := 0 to High(AProcesses) do
    begin
      LPidIndex.AddOrSetValue(AProcesses[I].ProcessId, I);
      LKey := LowerCase(AProcesses[I].ImageName);
      LNameCount.TryGetValue(LKey, LCount);
      LNameCount.AddOrSetValue(LKey, LCount + 1);
    end;
    Result := MakeContext(AProcesses, AIndex, AImagePath, LPidIndex, LNameCount);
  finally
    LNameCount.Free;
    LPidIndex.Free;
  end;
end;

function THeuristicEngine.EvaluateProcesses(const AProcesses: TArray<TNativeProcessInfo>;
  const APathOf: TFunc<Integer, string>): TArray<THeuristicResult>;
var
  LPidIndex: TDictionary<NativeUInt, Integer>;
  LNameCount: TDictionary<string, Integer>;
  I, LCount: Integer;
  LKey: string;
begin
  SetLength(Result, Length(AProcesses));
  LPidIndex := TDictionary<NativeUInt, Integer>.Create;
  LNameCount := TDictionary<string, Integer>.Create;
  try
    for I := 0 to High(AProcesses) do
    begin
      LPidIndex.AddOrSetValue(AProcesses[I].ProcessId, I);
      LKey := LowerCase(AProcesses[I].ImageName);
      LNameCount.TryGetValue(LKey, LCount);
      LNameCount.AddOrSetValue(LKey, LCount + 1);
    end;
    for I := 0 to High(AProcesses) do
      Result[I] := Evaluate(MakeContext(AProcesses, I, APathOf(I), LPidIndex, LNameCount),
        hlProcess);
  finally
    LNameCount.Free;
    LPidIndex.Free;
  end;
end;

initialization
  GSignedFiles := TDictionary<string, Boolean>.Create;

finalization
  GSystemDlls.Free;
  GSignedFiles.Free;

end.
