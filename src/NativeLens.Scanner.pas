// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Scanner;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs, System.JSON,
  System.IOUtils, System.Generics.Collections,
  NativeProcesses.Processes,
  NativeMirror.Core.Types, NativeMirror.Core.Options, NativeMirror.Core.Engine,
  NativeMirror.Scanner.ProcessReport,
  NativeLens.Jobs;

type
  TScanTrigger = (stManual, stAuto);
  TScanVerdict = (svClean, svSuspicious, svError, svCancelled);

  TLensScanOptions = record
    ScanHooks: Boolean;
    ScanIat: Boolean;
    ScanShellcode: Boolean;
    ScanThreads: Boolean;
    ScanData: Boolean;
    SaveReports: Boolean;
    // Detail settings; the booleans above switch a stage on, these refine it.
    IatMode: Integer;
    ShellcodeMode: Integer;
    DataMode: Integer;
    ObfuscationMode: Integer;
    DotNetPolicy: Integer;
    UseReflection: Boolean;
    IgnoredModules: string;
    DumpSuspicious: Boolean;
    DumpMode: Integer;
    ImportRecovery: Integer;
    MiniDump: Boolean;
    class function Default: TLensScanOptions; static;
  end;

  TScanRequest = record
    Identity: TNativeProcessIdentity;
    ProcessName: string;
    Trigger: TScanTrigger;
    DelayMs: Cardinal;
    Options: TLensScanOptions;
  end;

  TFindingRange = record
    Rva: UInt64;
    Size: UInt64;
    Info: string;
  end;

  TScanFinding = record
    Category: string;
    Status: Integer;
    ModuleBase: string;
    ModuleSize: string;
    ModuleFile: string;
    Detail: string;
    Ranges: TArray<TFindingRange>;
  end;

  TScanResult = record
    Identity: TNativeProcessIdentity;
    ProcessName: string;
    Trigger: TScanTrigger;
    Started: TDateTime;
    DurationMs: Cardinal;
    Verdict: TScanVerdict;
    ErrorText: string;
    Is64Bit: Boolean;
    IsManaged: Boolean;
    MainImage: string;
    Scanned: Cardinal;
    Skipped: Cardinal;
    Suspicious: Cardinal;
    Patched: Cardinal;
    IatHooked: Cardinal;
    Replaced: Cardinal;
    HeaderModified: Cardinal;
    ImplantedPe: Cardinal;
    ImplantedShellcode: Cardinal;
    // of the implanted regions (PE and shellcode) of the findings: the ones in memory that is not executable (found by the data scan; nothing there runs as it is),
    // the PEs among them, and the private read-write-execute regions with code patterns and no PE (what a JIT runtime makes). Counted from the findings, not from the summary.
    ImplantedNonExec: Cardinal;
    ImplantedNonExecPe: Cardinal;
    ImplantedRwxCode: Cardinal;
    // changes that a signed component made: patched modules that are the .NET runtime of a managed process with a valid signature of the file (the runtime patches
    // its own stubs), and modules whose import hooks all lead into a module with a valid signature, the hooked module signed too. Only these are counted; the text names them.
    PatchedTrustedRuntime: Cardinal;
    PatchedTrustedText: string;
    IatHookedTrusted: Cardinal;
    IatTrustedText: string;
    UnreachableFile: Cardinal;
    Other: Cardinal;
    Errors: Cardinal;
    Findings: TArray<TScanFinding>;
    ReportJson: string;
    ReportFile: string;
    DumpDirectory: string;
  end;

  TScanResultEvent = reference to procedure(const AResult: TScanResult);
  TScanQueueEvent = reference to procedure(const AIdentity: TNativeProcessIdentity;
    const AProcessName: string);

  // Runs process scans through the NativeMirror engine. NativeMirror keeps
  // process-wide pattern state, so scans are executed one at a time on a single
  // dedicated worker; requests are queued, de-duplicated by PID plus CreateTime
  // and delivered to the UI thread in order.
  TScanEngine = class
  private
    FPool: TJobPool;
    FLock: TCriticalSection;
    FQueued: TDictionary<string, Boolean>;
    FCancelRunning: Boolean;
    FOnResult: TScanResultEvent;
    FOnStarted: TScanQueueEvent;
    class function KeyOf(const AIdentity: TNativeProcessIdentity): string; static;
    procedure Forget(const AKey: string);
    procedure RunRequest(const ARequest: TScanRequest);
    procedure Post(const AResult: TScanResult);
  public
    constructor Create(const AOnResult: TScanResultEvent; const AOnStarted: TScanQueueEvent);
    destructor Destroy; override;
    function Enqueue(const ARequest: TScanRequest): Boolean;
    procedure CancelPending;
    // Asks the running scan to stop; it ends at the next module or region boundary.
    procedure CancelRunning;
    procedure Shutdown;
    function PendingCount: Integer;
    function Busy: Boolean;
  end;

function ReportDirectory: string;
// Where NativeMirror writes dumped modules of suspicious scans.
function ScanDumpDirectory: string;
function VerdictText(const AVerdict: TScanVerdict): string;

implementation

uses
  System.StrUtils,
  NativeProcesses.Monitoring.Images, NativeProcesses.Monitoring.ImageSnapshots,
  NativeLens.ProcInfo, NativeLens.Config;

const
  ProcessQueryLimitedInformation = $1000;

function ReportDirectory: string;
begin
  Result := TPath.Combine(DataFolder,
    'reports');
end;

function ScanDumpDirectory: string;
begin
  Result := TPath.Combine(DataFolder,
    'scandumps');
end;

function EnumIndex(const AValue, AMax: Integer): Integer;
begin
  if AValue < 0 then
    Result := 0
  else if AValue > AMax then
    Result := AMax
  else
    Result := AValue;
end;

function VerdictText(const AVerdict: TScanVerdict): string;
begin
  case AVerdict of
    svClean: Result := 'Clean';
    svSuspicious: Result := 'Suspicious';
    svCancelled: Result := 'Cancelled';
  else
    Result := 'Error';
  end;
end;

class function TLensScanOptions.Default: TLensScanOptions;
begin
  Result.ScanHooks := True;
  Result.ScanIat := False;
  Result.ScanShellcode := True;
  Result.ScanThreads := False;
  Result.ScanData := False;
  Result.SaveReports := True;
  Result.IatMode := 1;
  Result.ShellcodeMode := 3;
  Result.DataMode := 3;
  Result.ObfuscationMode := 0;
  Result.DotNetPolicy := 0;
  Result.UseReflection := False;
  Result.IgnoredModules := '';
  Result.DumpSuspicious := False;
  Result.DumpMode := 0;
  Result.ImportRecovery := 0;
  Result.MiniDump := False;
end;

// Creation time of a live process, or 0 when it cannot be queried.
function LiveCreateTime(const APid: NativeUInt): Int64;
var
  LHandle: THandle;
  LCreate, LExit, LKernel, LUser: TFileTime;
begin
  Result := 0;
  LHandle := OpenProcess(ProcessQueryLimitedInformation, False, Cardinal(APid));
  if LHandle = 0 then
    Exit;
  try
    if GetProcessTimes(LHandle, LCreate, LExit, LKernel, LUser) then
      Result := Int64(LCreate.dwLowDateTime) or (Int64(LCreate.dwHighDateTime) shl 32);
  finally
    CloseHandle(LHandle);
  end;
end;

function SafeFileName(const AText: string): string;
var
  I: Integer;
begin
  Result := AText;
  for I := 1 to Length(Result) do
    if not CharInSet(Result[I], ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-']) then
      Result[I] := '_';
end;

// Lists such as patches_list carry an rva, a size and a description per entry.
procedure AddFindingRanges(const AList: TJSONArray; var AFinding: TScanFinding);
const
  MaxRanges = 500;
var
  I: Integer;
  LObject: TJSONObject;
  LRvaValue, LSizeValue, LInfoValue: TJSONValue;
  LRange: TFindingRange;
  LRva: UInt64;
  LSize: Int64;
begin
  for I := 0 to AList.Count - 1 do
  begin
    if Length(AFinding.Ranges) >= MaxRanges then
      Break;
    if not (AList.Items[I] is TJSONObject) then
      Continue;
    LObject := TJSONObject(AList.Items[I]);
    LRvaValue := LObject.GetValue('rva');
    if (LRvaValue = nil) or not TryStrToUInt64('$' + LRvaValue.Value, LRva) then
      Continue;
    LRange := Default(TFindingRange);
    LRange.Rva := LRva;
    LRange.Size := 1;
    LSizeValue := LObject.GetValue('size');
    if (LSizeValue <> nil) and TryStrToInt64(LSizeValue.Value, LSize) and (LSize > 0) then
      LRange.Size := UInt64(LSize);
    LInfoValue := LObject.GetValue('info');
    if LInfoValue <> nil then
      LRange.Info := LInfoValue.Value;
    SetLength(AFinding.Ranges, Length(AFinding.Ranges) + 1);
    AFinding.Ranges[High(AFinding.Ranges)] := LRange;
  end;
end;

procedure ParseFindings(const AJson: TJSONObject; var AResult: TScanResult);
var
  LScans: TJSONValue;
  LArray: TJSONArray;
  LItem: TJSONObject;
  LDetails: TJSONObject;
  LPair: TJSONPair;
  LFinding: TScanFinding;
  LText: string;
  LStatus: Integer;
  LProtection, LFlag: Integer;
  LHasPe: Boolean;
  I, J: Integer;
begin
  // the report of the engine wraps the scan: {"scan_report": {"scans": [...]}} (B-035: looked for at the top, it was never found, and the list of findings stayed empty)
  LScans := AJson.GetValue('scan_report');
  if LScans is TJSONObject then
    LScans := TJSONObject(LScans).GetValue('scans')
  else
    LScans := AJson.GetValue('scans');
  if not (LScans is TJSONArray) then
    Exit;
  LArray := TJSONArray(LScans);
  for I := 0 to LArray.Count - 1 do
  begin
    if not (LArray.Items[I] is TJSONObject) then
      Continue;
    LItem := TJSONObject(LArray.Items[I]);
    if LItem.Count = 0 then
      Continue;
    LPair := LItem.Pairs[0];
    if not (LPair.JsonValue is TJSONObject) then
      Continue;
    LDetails := TJSONObject(LPair.JsonValue);
    LFinding := Default(TScanFinding);
    LFinding.Category := LPair.JsonString.Value;
    if LDetails.TryGetValue<Integer>('status', LStatus) then
      LFinding.Status := LStatus;
    if LDetails.TryGetValue<string>('module', LText) then
      LFinding.ModuleBase := LText;
    if LDetails.TryGetValue<string>('module_size', LText) then
      LFinding.ModuleSize := LText;
    if LDetails.TryGetValue<string>('module_file', LText) then
      LFinding.ModuleFile := LText;
    LFinding.Detail := LDetails.ToJSON;
    // a suspicious region of the working set: sorted by its protection (a hex text: 04 read-write, 40 read-write-execute ...); the four execute flags are 10, 20, 40 and 80
    if (LFinding.Category = 'workingset_scan') and (LFinding.Status = 1) and LDetails.TryGetValue<string>('protection', LText) then
    begin
      LProtection := StrToIntDef('$' + LText, -1);
      LHasPe := LDetails.TryGetValue<Integer>('has_pe', LFlag) and (LFlag <> 0);
      if LProtection >= 0 then
      begin
        if (LProtection and $F0) = 0 then
        begin
          Inc(AResult.ImplantedNonExec);
          if LHasPe then
            Inc(AResult.ImplantedNonExecPe);
        end
        else if (LProtection = $40) and not LHasPe and LDetails.TryGetValue<string>('mapping_type', LText) and SameText(LText, 'MEM_PRIVATE') then
          Inc(AResult.ImplantedRwxCode);
      end;
    end;
    for J := 0 to LDetails.Count - 1 do
      if LDetails.Pairs[J].JsonValue is TJSONArray then
        AddFindingRanges(TJSONArray(LDetails.Pairs[J].JsonValue), LFinding);
    SetLength(AResult.Findings, Length(AResult.Findings) + 1);
    AResult.Findings[High(AResult.Findings)] := LFinding;
  end;
end;

// Which patched modules and import hooks come from a signed component. A valid signature of a file says who made the file, not who changed it in memory;
// so only two cases are taken: the .NET runtime of a managed process (it patches its own stubs while it runs) and an import hook whose target lies in a module
// with a valid signature, in a module with a valid signature. Everything else stays as the engine reported it. Runs on the scan worker (the signature checks take time).
procedure ClassifyTrustedChanges(const AIdentity: TNativeProcessIdentity; var AResult: TScanResult);
const
  Runtime: array[0..5] of string = ('clr.dll', 'coreclr.dll', 'clrjit.dll', 'mscorwks.dll', 'mscorjit.dll', 'mscoreei.dll');
var
  LTrust: TDictionary<string, Boolean>;
  LModules: TArray<TNativeImageInfo>;
  LTried: Boolean;
  LFinding: TScanFinding;
  LValue: TJSONValue;
  LDetails, LHook: TJSONObject;
  LHooks: TJSONArray;
  LFile, LName, LTarget, LTargetFile, LFunc, LNames: string;
  LAll: Boolean;
  I: Integer;

  function IsTrusted(const APath: string): Boolean;
  var
    LKey: string;
  begin
    LKey := LowerCase(APath);
    if (LKey = '') then
      Exit(False);
    if not LTrust.TryGetValue(LKey, Result) then
    begin
      Result := QueryFileTrust(APath).Verdict = 'Trusted';
      LTrust.Add(LKey, Result);
    end;
  end;

  function ModuleAt(const AAddress: UInt64): string;
  var
    LSource: INativeImageSnapshotSource;
    LModule: TNativeImageInfo;
  begin
    Result := '';
    if not LTried then
    begin
      LTried := True;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        if not LSource.TryCaptureProcess(AIdentity, LModules) then
          LModules := nil;
      except
        LModules := nil;
      end;
    end;
    for LModule in LModules do
      if (AAddress >= LModule.BaseAddress) and (AAddress < LModule.BaseAddress + LModule.ImageSize) then
        Exit(LModule.ImageName);
  end;

begin
  LTrust := TDictionary<string, Boolean>.Create;
  LTried := False;
  try
    for LFinding in AResult.Findings do
    begin
      if (LFinding.Status <> 1) or not ((LFinding.Category = 'code_scan') or (LFinding.Category = 'iat_scan')) then
        Continue;
      LValue := TJSONObject.ParseJSONValue(LFinding.Detail);
      try
        if not (LValue is TJSONObject) then
          Continue;
        LDetails := TJSONObject(LValue);
        LFile := LFinding.ModuleFile;
        LName := ExtractFileName(LFile);
        if LFinding.Category = 'code_scan' then
        begin
          if AResult.IsManaged and MatchText(LName, Runtime) and IsTrusted(LFile) then
          begin
            Inc(AResult.PatchedTrustedRuntime);
            AResult.PatchedTrustedText := AResult.PatchedTrustedText + IfThen(AResult.PatchedTrustedText = '', '', ', ') + LName;
          end;
        end
        else if IsTrusted(LFile) and LDetails.TryGetValue<TJSONArray>('hooks_list', LHooks) and (LHooks.Count > 0) then
        begin
          LAll := True;
          LNames := '';
          for I := 0 to LHooks.Count - 1 do
          begin
            LTargetFile := '';
            if (LHooks.Items[I] is TJSONObject) then
            begin
              LHook := TJSONObject(LHooks.Items[I]);
              if LHook.TryGetValue<string>('target_va', LTarget) then
                LTargetFile := ModuleAt(StrToUInt64Def('$' + LTarget, 0));
              if not LHook.TryGetValue<string>('func_name', LFunc) then
                LFunc := '?';
            end;
            if (LTargetFile = '') or not IsTrusted(LTargetFile) then
            begin
              LAll := False;
              Break;
            end;
            if I < 3 then
              LNames := LNames + IfThen(LNames = '', '', ', ') + LFunc + ' -> ' + ExtractFileName(LTargetFile);
          end;
          if LAll then
          begin
            Inc(AResult.IatHookedTrusted);
            AResult.IatTrustedText := AResult.IatTrustedText + IfThen(AResult.IatTrustedText = '', '', '; ') + LName + ': ' + LNames;
          end;
        end;
      finally
        LValue.Free;
      end;
    end;
  finally
    LTrust.Free;
  end;
end;

constructor TScanEngine.Create(const AOnResult: TScanResultEvent;
  const AOnStarted: TScanQueueEvent);
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FQueued := TDictionary<string, Boolean>.Create;
  FOnResult := AOnResult;
  FOnStarted := AOnStarted;
  FPool := TJobPool.Create(1);
end;

destructor TScanEngine.Destroy;
begin
  Shutdown;
  FPool.Free;
  FQueued.Free;
  FLock.Free;
  inherited;
end;

class function TScanEngine.KeyOf(const AIdentity: TNativeProcessIdentity): string;
begin
  Result := UIntToStr(AIdentity.ProcessId) + ':' + IntToStr(AIdentity.CreateTime);
end;

procedure TScanEngine.Forget(const AKey: string);
begin
  FLock.Enter;
  try
    FQueued.Remove(AKey);
  finally
    FLock.Leave;
  end;
end;

function TScanEngine.Enqueue(const ARequest: TScanRequest): Boolean;
var
  LKey: string;
  LRequest: TScanRequest;
begin
  LKey := KeyOf(ARequest.Identity);
  LRequest := ARequest;
  FLock.Enter;
  try
    Result := not FQueued.ContainsKey(LKey);
    if Result then
      FQueued.Add(LKey, False);
  finally
    FLock.Leave;
  end;
  if not Result then
    Exit;
  Result := FPool.Submit(
    procedure
    begin
      try
        RunRequest(LRequest);
      finally
        Forget(LKey);
      end;
    end);
  if not Result then
    Forget(LKey);
end;

procedure TScanEngine.CancelPending;
var
  LKey: string;
begin
  FPool.ClearPending;
  FLock.Enter;
  try
    // Requests that already started stay registered (value True) and remove
    // themselves when they finish; only never-started ones are forgotten here.
    for LKey in FQueued.Keys.ToArray do
      if not FQueued[LKey] then
        FQueued.Remove(LKey);
  finally
    FLock.Leave;
  end;
end;

procedure TScanEngine.CancelRunning;
begin
  FCancelRunning := True;
end;

function TScanEngine.PendingCount: Integer;
begin
  Result := FPool.Pending;
end;

function TScanEngine.Busy: Boolean;
begin
  Result := FPool.Running > 0;
end;

procedure TScanEngine.Shutdown;
begin
  FPool.Shutdown;
  FOnResult := nil;
  FOnStarted := nil;
end;

procedure TScanEngine.Post(const AResult: TScanResult);
var
  LOnResult: TScanResultEvent;
  LAlive: IAliveFlag;
begin
  LOnResult := FOnResult;
  LAlive := FPool.Alive;
  if Assigned(LOnResult) then
    TThread.Queue(nil,
      procedure
      begin
        if LAlive.IsAlive then
          LOnResult(AResult);
      end);
end;

procedure TScanEngine.RunRequest(const ARequest: TScanRequest);
var
  LResult: TScanResult;
  LOptions: TNativeMirrorOptions;
  LReport: TNativeMirrorReportEx;
  LSummary: TNativeMirrorProcessSummary;
  LJson: TJSONObject;
  LMessages: TStringList;
  LOnStarted: TScanQueueEvent;
  LAlive: IAliveFlag;
  LStartTick, LWaited: UInt64;
  LLive: Int64;
  LIdentity: TNativeProcessIdentity;
  LName: string;
  LFile: string;
begin
  FLock.Enter;
  try
    if FQueued.ContainsKey(KeyOf(ARequest.Identity)) then
      FQueued[KeyOf(ARequest.Identity)] := True;
  finally
    FLock.Leave;
  end;
  FCancelRunning := False;
  LResult := Default(TScanResult);
  LResult.Identity := ARequest.Identity;
  LResult.ProcessName := ARequest.ProcessName;
  LResult.Trigger := ARequest.Trigger;
  LResult.Started := Now;
  LAlive := FPool.Alive;
  // Auto scans wait a moment so a new process can finish loading its modules.
  LWaited := 0;
  while (LWaited < ARequest.DelayMs) and not FPool.Stopping and not FCancelRunning do
  begin
    Sleep(50);
    Inc(LWaited, 50);
  end;
  if FPool.Stopping then
    Exit;
  if FCancelRunning then
  begin
    LResult.Verdict := svCancelled;
    LResult.ErrorText := 'Cancelled before it started';
    Post(LResult);
    Exit;
  end;
  LLive := LiveCreateTime(ARequest.Identity.ProcessId);
  if (LLive <> 0) and (LLive <> ARequest.Identity.CreateTime) then
  begin
    LResult.Verdict := svError;
    LResult.ErrorText := 'Process identity changed (PID reused); scan skipped';
    Post(LResult);
    Exit;
  end;
  LOnStarted := FOnStarted;
  LIdentity := ARequest.Identity;
  LName := ARequest.ProcessName;
  if Assigned(LOnStarted) then
    TThread.Queue(nil,
      procedure
      begin
        if LAlive.IsAlive then
          LOnStarted(LIdentity, LName);
      end);
  LStartTick := GetTickCount64;
  LMessages := TStringList.Create;
  try
    LOptions := TNativeMirrorOptions.Default;
    LOptions.Pid := Cardinal(ARequest.Identity.ProcessId);
    LOptions.Quiet := True;
    LOptions.OutputFilter := nmOutNoDir;
    LOptions.NoHooks := not ARequest.Options.ScanHooks;
    if ARequest.Options.ScanIat then
      LOptions.IatScanMode := TNativeMirrorIatScanMode(EnumIndex(ARequest.Options.IatMode, 3));
    if ARequest.Options.ScanShellcode then
      LOptions.ShellcodeMode := TNativeMirrorShellcodeMode(EnumIndex(ARequest.Options.ShellcodeMode, 4));
    LOptions.ScanThreads := ARequest.Options.ScanThreads;
    if ARequest.Options.ScanData then
      LOptions.DataScanMode := TNativeMirrorDataScanMode(EnumIndex(ARequest.Options.DataMode, 5));
    LOptions.ObfuscationMode := TNativeMirrorObfuscationMode(EnumIndex(ARequest.Options.ObfuscationMode, 3));
    LOptions.DotNetPolicy := TNativeMirrorDotNetPolicy(EnumIndex(ARequest.Options.DotNetPolicy, 4));
    LOptions.MakeReflection := ARequest.Options.UseReflection;
    LOptions.IgnoredModules := ARequest.Options.IgnoredModules;
    if ARequest.Options.DumpSuspicious then
    begin
      ForceDirectories(ScanDumpDirectory);
      LOptions.OutputFilter := nmOutFull;
      LOptions.OutputDirectory := ScanDumpDirectory;
      LOptions.DumpMode := TNativeMirrorDumpMode(EnumIndex(ARequest.Options.DumpMode, 3));
      LOptions.ImportRecoveryMode :=
        TNativeMirrorImportRecoveryMode(EnumIndex(ARequest.Options.ImportRecovery, 5));
      LOptions.MakeMiniDump := ARequest.Options.MiniDump;
      LResult.DumpDirectory := ScanDumpDirectory;
    end;
    LOptions.CancelFlag := @FCancelRunning;
    LOptions.JsonOutput := True;
    LOptions.JsonLevel := nmJsonDetails;
    LOptions.ResultsFilter := NM_SHOW_SUSPICIOUS_AND_ERRORS;
    try
      LReport := ScanAndDump(LOptions,
        procedure(Kind: TNativeMirrorEngineMessageKind; const Text: string)
        begin
          if Kind <> nmEngineInfo then
            LMessages.Add(Text);
        end);
      try
        if (LReport.ErrorReport <> nil) and FCancelRunning then
        begin
          LResult.Verdict := svCancelled;
          LResult.ErrorText := 'Cancelled by the user';
        end
        else if LReport.ErrorReport <> nil then
        begin
          LResult.Verdict := svError;
          LResult.ErrorText := LReport.ErrorReport.Message;
        end
        else if LReport.ScanReport <> nil then
        begin
          LSummary := LReport.ScanReport.GenerateSummary;
          LResult.Is64Bit := LSummary.Is64Bit;
          LResult.IsManaged := LSummary.IsManaged;
          LResult.MainImage := LReport.ScanReport.MainImagePath;
          LResult.Scanned := LSummary.Scanned;
          LResult.Skipped := LSummary.Skipped;
          LResult.Suspicious := LSummary.Suspicious;
          LResult.Patched := LSummary.Patched;
          LResult.IatHooked := LSummary.IatHooked;
          LResult.Replaced := LSummary.Replaced;
          LResult.HeaderModified := LSummary.HeaderModified;
          LResult.ImplantedPe := LSummary.ImplantedPe;
          LResult.ImplantedShellcode := LSummary.ImplantedShellcode;
          LResult.UnreachableFile := LSummary.UnreachableFile;
          LResult.Other := LSummary.Other;
          LResult.Errors := LSummary.Errors;
          LJson := LReport.ToJson(NM_SHOW_SUSPICIOUS_AND_ERRORS, nmJsonDetails);
          try
            ParseFindings(LJson, LResult);
            ClassifyTrustedChanges(ARequest.Identity, LResult);
            LResult.ReportJson := LJson.Format(2);
          finally
            LJson.Free;
          end;
          if LResult.Suspicious > 0 then
            LResult.Verdict := svSuspicious
          else
            LResult.Verdict := svClean;
        end
        else
        begin
          LResult.Verdict := svError;
          LResult.ErrorText := 'The scanner returned no report';
        end;
      finally
        LReport.Free;
      end;
    except
      on E: Exception do
      begin
        LResult.Verdict := svError;
        LResult.ErrorText := E.Message;
      end;
    end;
    if (LResult.ErrorText = '') and (LResult.Verdict = svError) and (LMessages.Count > 0) then
      LResult.ErrorText := Trim(LMessages.Text);
    if (LResult.Verdict = svError) and (LResult.ErrorText = '') then
      LResult.ErrorText := 'Scan failed';
  finally
    LMessages.Free;
  end;
  LResult.DurationMs := Cardinal(GetTickCount64 - LStartTick);
  if ARequest.Options.SaveReports and (LResult.ReportJson <> '') and
    (LResult.Verdict = svSuspicious) then
  try
    ForceDirectories(ReportDirectory);
    LFile := TPath.Combine(ReportDirectory, Format('%s_%d_%s.json',
      [SafeFileName(ARequest.ProcessName), ARequest.Identity.ProcessId,
       FormatDateTime('yyyymmdd_hhnnss', LResult.Started)]));
    TFile.WriteAllText(LFile, LResult.ReportJson, TEncoding.UTF8);
    LResult.ReportFile := LFile;
  except
    LResult.ReportFile := '';
  end;
  Post(LResult);
end;

end.
