// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Log;

// The log file of the programs: NativeLens.log next to the program (or, if that folder cannot be written, in the data folder of NativeLens.Config). All programs write
// to the same file; every line has the time, the program, the process and thread number, the level. What goes in: start and end, the commands that are run,
// the windows that are opened, the analyses (start, end, error) and every exception that nobody handles. A crash that no exception handler sees (an access
// violation in a thread, a stack overflow) is written by a filter of the system: the code, the place and the call chain as module + address; with the
// map file of the program (tools\resolve_crash.py) the addresses become names and lines.
//
// The file is cut at 4 MB (the old part is kept as NativeLens.log.old). With /log (LogSetVerbose) the debug lines are written too.

interface

uses
  System.SysUtils;

type
  TLogLevel = (llDebug, llInfo, llWarning, llError);

// Opens the log and writes the header of this run; AProgram is the name of the program
procedure LogStart(const AProgram: string);
procedure LogSetVerbose(const AVerbose: Boolean);
procedure Log(const AText: string; const ALevel: TLogLevel = llInfo);
procedure LogDebug(const AText: string);
procedure LogError(const AText: string);
// the text of the exception with its class and the place where it was raised
procedure LogException(const AWhere: string; const AException: TObject);
// the full name of the log file
function LogFileName: string;
// writes the exceptions that nobody handles (the filter of the system)
procedure InstallCrashFilter;
procedure LogStop;

implementation

uses
  NativeLens.AppPath, NativeLens.Config,
  Winapi.Windows, System.Classes, System.SyncObjs, System.IOUtils, System.StrUtils;

type
  TCrashRecord = record
    Code: Cardinal;
    Flags: Cardinal;
    Chain: Pointer;
    Address: Pointer;
    ParameterCount: Cardinal;
    Parameters: array[0..14] of NativeUInt;
  end;
  PCrashRecord = ^TCrashRecord;

  TCrashPointers = record
    ExceptionRecord: PCrashRecord;
    ContextRecord: Pointer;
  end;
  PCrashPointers = ^TCrashPointers;

  TCrashFilter = function(Info: PCrashPointers): Longint; stdcall;

  // the call chain of an exception, taken when it is raised (E.StackTrace gives it as text)
  TStackInfo = record
    Count: Integer;
    Frames: array[0..31] of Pointer;
  end;
  PStackInfo = ^TStackInfo;

function KernelModuleFromAddress(Flags: Cardinal; Address: Pointer; var Module: HMODULE): LongBool; stdcall;
  external 'kernel32.dll' name 'GetModuleHandleExW';
function KernelCaptureBackTrace(FramesToSkip, FramesToCapture: Cardinal; BackTrace: Pointer; BackTraceHash: Pointer): Word; stdcall;
  external 'kernel32.dll' name 'RtlCaptureStackBackTrace';
function KernelSetFilter(Filter: TCrashFilter): Pointer; stdcall; external 'kernel32.dll' name 'SetUnhandledExceptionFilter';
function KernelLookupFunctionEntry(ControlPc: UInt64; var ImageBase: UInt64; HistoryTable: Pointer): Pointer; stdcall;
  external 'kernel32.dll' name 'RtlLookupFunctionEntry';
function KernelVirtualUnwind(HandlerType: Cardinal; ImageBase, ControlPc: UInt64; FunctionEntry: Pointer; var ContextRecord: TContext;
  var HandlerData: Pointer; var EstablisherFrame: UInt64; ContextPointers: Pointer): Pointer; stdcall;
  external 'kernel32.dll' name 'RtlVirtualUnwind';

var
  GLock: TCriticalSection;
  GFile: string;
  GProgram: string;
  GVerbose: Boolean;
  GStarted: Boolean;
  GInCrash: Integer;

const
  MaxLogSize = 4 * 1024 * 1024;
  LevelNames: array[TLogLevel] of string = ('DEBUG', 'INFO ', 'WARN ', 'ERROR');

function CanWrite(const AFile: string): Boolean;
var
  LStream: TFileStream;
begin
  Result := False;
  try
    ForceDirectories(ExtractFilePath(AFile));
    if FileExists(AFile) then
      LStream := TFileStream.Create(AFile, fmOpenReadWrite or fmShareDenyNone)
    else
      LStream := TFileStream.Create(AFile, fmCreate or fmShareDenyNone);
    LStream.Free;
    Result := True;
  except
    on Exception do
      Result := False;
  end;
end;

function LogFileName: string;
var
  LNext: string;
begin
  if GFile <> '' then
    Exit(GFile);
  LNext := ModuleDir + 'NativeLens.log';
  if not CanWrite(LNext) then
    LNext := IncludeTrailingPathDelimiter(DataFolder) + 'NativeLens.log';
  GFile := LNext;
  Result := GFile;
end;

procedure WriteLine(const ALine: string);
var
  LStream: TFileStream;
  LBytes: TBytes;
  LName: string;
begin
  try
    LName := LogFileName;
    if FileExists(LName) and (TFile.GetSize(LName) > MaxLogSize) then
    begin
      if FileExists(LName + '.old') then
        TFile.Delete(LName + '.old');
      TFile.Move(LName, LName + '.old');
    end;
    if FileExists(LName) then
      LStream := TFileStream.Create(LName, fmOpenReadWrite or fmShareDenyNone)
    else
      LStream := TFileStream.Create(LName, fmCreate or fmShareDenyNone);
    try
      LStream.Seek(0, soEnd);
      LBytes := TEncoding.UTF8.GetBytes(ALine + sLineBreak);
      LStream.WriteBuffer(LBytes[0], Length(LBytes));
    finally
      LStream.Free;
    end;
  except
    on Exception do
      ; // a log that cannot be written must not stop the program
  end;
end;

procedure Log(const AText: string; const ALevel: TLogLevel);
var
  LLine: string;
begin
  if (ALevel = llDebug) and not GVerbose then
    Exit;
  if GLock = nil then
    Exit;
  LLine := Format('%s [%s %d/%d] %s %s', [FormatDateTime('yyyy-mm-dd hh:nn:ss.zzz', Now), GProgram, GetCurrentProcessId, GetCurrentThreadId,
    LevelNames[ALevel], AText]);
  GLock.Enter;
  try
    WriteLine(LLine);
  finally
    GLock.Leave;
  end;
end;

procedure LogDebug(const AText: string);
begin
  Log(AText, llDebug);
end;

procedure LogError(const AText: string);
begin
  Log(AText, llError);
end;

procedure LogException(const AWhere: string; const AException: TObject);
var
  LText, LStack: string;
begin
  if AException is Exception then
  begin
    LText := Format('%s: %s: %s', [AWhere, AException.ClassName, Exception(AException).Message]);
    LStack := Exception(AException).StackTrace;
    if LStack <> '' then
      LText := LText + sLineBreak + LStack;
  end
  else if AException <> nil then
    LText := Format('%s: %s', [AWhere, AException.ClassName])
  else
    LText := AWhere;
  Log(LText, llError);
end;

procedure LogSetVerbose(const AVerbose: Boolean);
begin
  GVerbose := AVerbose;
  if AVerbose and GStarted then
    Log('verbose log on', llInfo);
end;

procedure LogStart(const AProgram: string);
begin
  GProgram := ChangeFileExt(AProgram, '');
  GStarted := True;
  Log('---- start ' + ParamStr(0), llInfo);
  Log(Format('command line: %s', [GetCommandLine]), llInfo);
  Log(Format('%s, %s, log %s', [TOSVersion.ToString, {$IFDEF WIN64}'64 bit'{$ELSE}'32 bit'{$ENDIF}, LogFileName]), llInfo);
end;

procedure LogStop;
begin
  if GStarted then
    Log('---- end', llInfo);
end;

function ModuleOf(const AAddress: Pointer; out ABase: UInt64): string;
var
  LHandle: HMODULE;
  LName: array[0..MAX_PATH] of Char;
begin
  Result := '?';
  ABase := 0;
  LHandle := 0;
  // flags: from an address in the module (4) and without counting a reference (2)
  if KernelModuleFromAddress(4 or 2, AAddress, LHandle) and (LHandle <> 0) then
  begin
    ABase := UInt64(LHandle);
    if GetModuleFileName(LHandle, LName, MAX_PATH) > 0 then
      Result := ExtractFileName(LName);
  end;
end;

function AddressText(const AAddress: UInt64): string;
var
  LBase: UInt64;
  LName: string;
begin
  LName := ModuleOf(Pointer(AAddress), LBase);
  if LBase = 0 then
    Result := Format('0x%s', [IntToHex(AAddress, 16)])
  else
    Result := Format('%s+0x%s (rva 0x%s)', [LName, IntToHex(AAddress - LBase, 1), IntToHex(AAddress - LBase, 1)]);
end;

function RaiseStackInfo(P: System.PExceptionRecord): Pointer;
var
  LInfo: PStackInfo;
begin
  New(LInfo);
  LInfo.Frames[0] := P.ExceptionAddress;
  LInfo.Count := 1 + KernelCaptureBackTrace(1, 31, @LInfo.Frames[1], nil);
  Result := LInfo;
end;

function StackInfoText(Info: Pointer): string;
var
  I: Integer;
begin
  Result := '';
  if Info = nil then
    Exit;
  for I := 0 to PStackInfo(Info).Count - 1 do
    Result := Result + Format('       #%d %s', [I, AddressText(UInt64(PStackInfo(Info).Frames[I]))]) + IfThen(I < PStackInfo(Info).Count - 1, sLineBreak, '');
end;

procedure CleanStackInfo(Info: Pointer);
begin
  if Info <> nil then
    Dispose(PStackInfo(Info));
end;

function CrashFilter(Info: PCrashPointers): Longint; stdcall;
var
  LContext: TContext;
  LPc, LImage, LFrame: UInt64;
  LEntry, LHandlerData: Pointer;
  LCode: Cardinal;
  I: Integer;
begin
  Result := 0;
  // a crash while writing the crash: the second one is not written
  if InterlockedIncrement(GInCrash) > 1 then
    Exit;
  try
    LCode := 0;
    if (Info <> nil) and (Info.ExceptionRecord <> nil) then
    begin
      LCode := Info.ExceptionRecord.Code;
      Log(Format('CRASH: exception 0x%s at %s', [IntToHex(LCode, 8), AddressText(UInt64(Info.ExceptionRecord.Address))]), llError);
      if (LCode = $C0000005) and (Info.ExceptionRecord.ParameterCount >= 2) then
        Log(Format('       access violation: %s address 0x%s', [IfThen(Info.ExceptionRecord.Parameters[0] = 1, 'write to', 'read of'),
          IntToHex(Info.ExceptionRecord.Parameters[1], 1)]), llError);
    end;
    {$IFDEF WIN64}
    if (Info <> nil) and (Info.ContextRecord <> nil) then
    begin
      LContext := PContext(Info.ContextRecord)^;
      for I := 0 to 29 do
      begin
        LPc := LContext.Rip;
        if LPc = 0 then
          Break;
        Log(Format('       #%d %s', [I, AddressText(LPc)]), llError);
        LImage := 0;
        LEntry := KernelLookupFunctionEntry(LPc, LImage, nil);
        if LEntry = nil then
        begin
          // a function without unwind data (a leaf): the return address is on top of the stack
          if LContext.Rsp = 0 then
            Break;
          LContext.Rip := PUInt64(LContext.Rsp)^;
          LContext.Rsp := LContext.Rsp + 8;
        end
        else
        begin
          LHandlerData := nil;
          LFrame := 0;
          KernelVirtualUnwind(0, LImage, LPc, LEntry, LContext, LHandlerData, LFrame, nil);
        end;
      end;
    end;
    {$ENDIF}
  except
    on Exception do
      ;
  end;
end;

procedure InstallCrashFilter;
begin
  // the call chain of every exception, for E.StackTrace
  Exception.GetExceptionStackInfoProc := RaiseStackInfo;
  Exception.GetStackInfoStringProc := StackInfoText;
  Exception.CleanUpStackInfoProc := CleanStackInfo;
  KernelSetFilter(CrashFilter);
end;

initialization
  GLock := TCriticalSection.Create;

finalization
  // the lock stays until the end of the process: a thread may still write
end.
