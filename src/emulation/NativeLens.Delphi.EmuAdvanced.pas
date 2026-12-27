// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EmuAdvanced;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The advanced interpreter (NativeLens.EmuAdv.X86 / X64 / Numeric: more instructions (SSE up to AVX/EVEX, AES/SHA/BMI, x87, MMX), local answers for more calls into Windows, a policy for
// calls that reach outside the made-up machine, limits, and an audit log of what the run did) behind the same result record as the basic interpreter (NativeLens.Emu.X86 / X64).
// Nothing of the file runs on the processor, exactly like the basic interpreter; use it inside the worker program (NativeLens.Delphi.EmuWorker) as well.
//
// How the two work together (NativeLens.Delphi.EmuUnpack): the basic interpreter first, the advanced one when the basic one did not unpack; and when both fail the audit log of the
// advanced run tells where and why it stopped (EmuAdvDiagnosis).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Emu.X86;

// 32 or 64 bit by the machine field of the PE header; True when the loader ended in a tail jump (Stop = esTailJump), like EmuUnpack / Emu64Unpack. AResult.Engine = 'advanced'.
function EmuAdvUnpack(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;

// The capture run of a 64 bit file (see Emu64Capture); True when at least one program was found
function EmuAdvCapture(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;

// A few lines that say where and why a run stopped: the stop, the note, the counts of the audit log by kind, the last events. Works for results of both engines (the basic one has
// no audit log: the text is then the stop and the note only).
function EmuAdvDiagnosis(const AResult: TEmuResult; AMaxEvents: Integer = 6): string;

implementation

uses
  NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;

const
  MaxKeptEvents = 1200;     // the first part and the last part of the log are kept (the end tells why the run stopped, the beginning how it was set up)

function Machine(const AFile: TBytes): Cardinal;
var
  LPE: Integer;
begin
  Result := 0;
  if Length(AFile) < $100 then Exit;
  LPE := Integer(AFile[$3C]) or (Integer(AFile[$3D]) shl 8) or (Integer(AFile[$3E]) shl 16);
  if (LPE > 0) and (LPE + 6 < Length(AFile)) then
    Result := Cardinal(AFile[LPE + 4]) or (Cardinal(AFile[LPE + 5]) shl 8);
end;

function ToAdvLimits(const ALimits: NativeLens.Emu.X86.TEmuLimits): NativeLens.EmuAdv.X86.TEmuLimits;
begin
  Result.MaxSteps := ALimits.MaxSteps;
  Result.MaxMilliseconds := ALimits.MaxMilliseconds;
  Result.MaxImageBytes := ALimits.MaxImageBytes;
  Result.MaxMemoryBytes := ALimits.MaxMemoryBytes;
end;

procedure FromAdv(const A: NativeLens.EmuAdv.X86.TEmuResult; out AResult: NativeLens.Emu.X86.TEmuResult);
var
  I, LFirst, LLast, N: Integer;
begin
  AResult := Default(NativeLens.Emu.X86.TEmuResult);
  // the stop values of the advanced interpreter are the ones of the basic one plus five more at the end (same order)
  AResult.Stop := NativeLens.Emu.X86.TEmuStop(Ord(A.Stop));
  AResult.Note := A.Note;
  AResult.Steps := A.Steps;
  AResult.ImageBase := A.ImageBase;
  AResult.ImageBase64 := A.ImageBase64;
  AResult.EntryRVA := A.EntryRVA;
  AResult.OepRVA := A.OepRVA;
  AResult.Image := A.Image;
  SetLength(AResult.Imports, Length(A.Imports));
  for I := 0 to High(A.Imports) do
  begin
    AResult.Imports[I].Module := A.Imports[I].Module;
    AResult.Imports[I].Name := A.Imports[I].Name;
    AResult.Imports[I].Ordinal := A.Imports[I].Ordinal;
    AResult.Imports[I].SlotRVA := A.Imports[I].SlotRVA;
  end;
  AResult.Written := A.Written;
  AResult.Trace := A.Trace;
  SetLength(AResult.Heap, Length(A.Heap));
  for I := 0 to High(A.Heap) do
  begin
    AResult.Heap[I].Base := A.Heap[I].Base;
    AResult.Heap[I].Data := A.Heap[I].Data;
  end;
  AResult.ApiCalls := A.ApiCalls;
  AResult.Rax := A.Rax;
  AResult.Regs := A.Regs;
  AResult.ReadLog := A.ReadLog;
  AResult.Captures := A.Captures;
  AResult.CaptureNotes := A.CaptureNotes;
  AResult.ImportsTruncated := A.ImportsTruncated;
  AResult.Engine := 'advanced';
  AResult.AuditDropped := A.ApiLogDropped;
  // the audit log: at most MaxKeptEvents lines, the first half and the last half
  N := Length(A.ApiLog);
  if N <= MaxKeptEvents then
    AResult.AuditLog := A.ApiLog
  else
  begin
    LFirst := MaxKeptEvents div 2;
    LLast := MaxKeptEvents - LFirst;
    SetLength(AResult.AuditLog, MaxKeptEvents);
    for I := 0 to LFirst - 1 do AResult.AuditLog[I] := A.ApiLog[I];
    for I := 0 to LLast - 1 do AResult.AuditLog[LFirst + I] := A.ApiLog[N - LLast + I];
    Inc(AResult.AuditDropped, UInt64(N - MaxKeptEvents));
  end;
  // where the run ended: the addresses of the last instructions (the newest last) as the final line of the log
  if Length(A.Trace) > 0 then
  begin
    N := Length(AResult.AuditLog);
    SetLength(AResult.AuditLog, N + 1);
    AResult.AuditLog[N] := 'last instructions at';
    LFirst := Length(A.Trace) - 6;
    if LFirst < 0 then LFirst := 0;
    for I := LFirst to High(A.Trace) do
      AResult.AuditLog[N] := AResult.AuditLog[N] + ' 0x' + IntToHex(A.Trace[I], 1);
  end;
  // the list of calls in order that the routine runs of the basic interpreter give: the first 400 lines
  N := Length(A.ApiLog);
  if N > 400 then N := 400;
  SetLength(AResult.ApiLog, N);
  for I := 0 to N - 1 do AResult.ApiLog[I] := A.ApiLog[I];
end;

function EmuAdvUnpack(const AFile: TBytes; const ALimits: NativeLens.Emu.X86.TEmuLimits; out AResult: NativeLens.Emu.X86.TEmuResult): Boolean;
var
  A: NativeLens.EmuAdv.X86.TEmuResult;
  LLimits: NativeLens.EmuAdv.X86.TEmuLimits;
begin
  LLimits := ToAdvLimits(ALimits);
  A := Default(NativeLens.EmuAdv.X86.TEmuResult);
  try
    if Machine(AFile) = $8664 then
      Result := NativeLens.EmuAdv.X64.Emu64Unpack(AFile, LLimits, A)
    else
      Result := NativeLens.EmuAdv.X86.EmuUnpack(AFile, LLimits, A);
  except
    on E: Exception do
    begin
      A.Stop := NativeLens.EmuAdv.X86.esInternalError;
      A.Note := 'advanced interpreter: ' + E.ClassName + ': ' + E.Message;
      Result := False;
    end;
  end;
  FromAdv(A, AResult);
end;

function EmuAdvCapture(const AFile: TBytes; const ALimits: NativeLens.Emu.X86.TEmuLimits; out AResult: NativeLens.Emu.X86.TEmuResult): Boolean;
var
  A: NativeLens.EmuAdv.X86.TEmuResult;
  LLimits: NativeLens.EmuAdv.X86.TEmuLimits;
begin
  LLimits := ToAdvLimits(ALimits);
  A := Default(NativeLens.EmuAdv.X86.TEmuResult);
  try
    Result := NativeLens.EmuAdv.X64.Emu64Capture(AFile, LLimits, A);
  except
    on E: Exception do
    begin
      A.Stop := NativeLens.EmuAdv.X86.esInternalError;
      A.Note := 'advanced interpreter: ' + E.ClassName + ': ' + E.Message;
      Result := False;
    end;
  end;
  FromAdv(A, AResult);
end;

function EmuAdvDiagnosis(const AResult: NativeLens.Emu.X86.TEmuResult; AMaxEvents: Integer): string;
var
  I, LFrom: Integer;
begin
  Result := NativeLens.Emu.X86.EmuStopText(AResult.Stop);
  if AResult.Note <> '' then Result := Result + ' (' + AResult.Note + ')';
  if AResult.Steps > 0 then Result := Result + '; ' + IntToStr(AResult.Steps) + ' steps';
  if AResult.OepRVA <> 0 then Result := Result + '; the unpacked code was entered at RVA 0x' + IntToHex(AResult.OepRVA, 1);
  if AResult.ImportsTruncated then Result := Result + '; the imports were read only in part';
  if Length(AResult.AuditLog) > 0 then
  begin
    LFrom := Length(AResult.AuditLog) - AMaxEvents;
    if LFrom < 0 then LFrom := 0;
    Result := Result + '; last events of the audit log:';
    for I := LFrom to High(AResult.AuditLog) do
      Result := Result + ' [' + AResult.AuditLog[I] + ']';
    if AResult.AuditDropped > 0 then Result := Result + ' (' + IntToStr(AResult.AuditDropped) + ' events not kept)';
  end;
end;

end.
