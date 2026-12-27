// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuDiagnosticsTests;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$R+}{$Q-}
uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;

var
  Checks: Integer;

procedure Check(AOk: Boolean; const AName: string);
begin
  if not AOk then
    raise Exception.Create('FAIL: ' + AName);
  Inc(Checks);
  WriteLn('PASS: ', AName);
end;

procedure Put(var B: TBytes; O, N: Integer; V: UInt64);
var I: Integer;
begin
  for I := 0 to N - 1 do B[O + I] := Byte(V shr (I * 8));
end;

procedure TextAt(var B: TBytes; O: Integer; const S: string);
var I: Integer;
begin
  for I := 1 to Length(S) do B[O + I - 1] := Byte(Ord(S[I]));
end;

function Fixture(X64: Boolean; const Code: array of Byte; const ModuleName, ApiName: string): TBytes;
const PE = $80; Opt = PE + 24;
var I, Sec, Dir, OptSize, Elem: Integer;
begin
  Result := nil;
  SetLength(Result, $800);
  Put(Result, 0, 2, $5A4D);
  Put(Result, $3C, 4, PE);
  Put(Result, PE, 4, $4550);
  Put(Result, PE + 6, 2, 1);
  Put(Result, PE + 22, 2, $2002); // DLL so both entry points have return sentinel
  if X64 then
  begin
    Put(Result, PE + 4, 2, $8664); OptSize := $F0; Elem := 8;
    Put(Result, Opt, 2, $20B); Put(Result, Opt + 24, 8, $140000000);
    Dir := Opt + 112; Put(Result, Opt + 108, 4, 16);
  end
  else
  begin
    Put(Result, PE + 4, 2, $14C); OptSize := $E0; Elem := 4;
    Put(Result, Opt, 2, $10B); Put(Result, Opt + 28, 4, $400000);
    Dir := Opt + 96; Put(Result, Opt + 92, 4, 16);
  end;
  Put(Result, PE + 20, 2, OptSize);
  Put(Result, Opt + 16, 4, $1000);
  Put(Result, Opt + 32, 4, $1000);
  Put(Result, Opt + 36, 4, $200);
  Put(Result, Opt + 56, 4, $2000);
  Put(Result, Opt + 60, 4, $200);
  Sec := Opt + OptSize;
  TextAt(Result, Sec, '.text');
  Put(Result, Sec + 8, 4, $600); Put(Result, Sec + 12, 4, $1000);
  Put(Result, Sec + 16, 4, $600); Put(Result, Sec + 20, 4, $200);
  Put(Result, Sec + 36, 4, $60000020);
  for I := 0 to High(Code) do Result[$200 + I] := Code[I];
  if ApiName <> '' then
  begin
    Put(Result, Dir + 8, 4, $1100); Put(Result, Dir + 12, 4, 40);
    Put(Result, $300, 4, $1180); Put(Result, $30C, 4, $1140); Put(Result, $310, 4, $1200);
    TextAt(Result, $340, ModuleName);
    Put(Result, $380, Elem, $1240); Put(Result, $400, Elem, $1240);
    TextAt(Result, $442, ApiName);
  end;
end;

procedure CheckConsistency(const R: TEmuResult; const AName: string);
var
  D: TEmuDiagnostics;
  K: TEmuAuditKind;
  I: Integer;
  Total, Prev: UInt64;
  Kept: array[TEmuAuditKind] of UInt64;
  Valid: Boolean;
begin
  D := R.Diagnostics;
  Check(D.Version = EmuDiagnosticsVersion, AName + ': schema version');
  Check((Length(D.Events) = Length(R.ApiLog)) and (Length(D.Events) <= EmuMaxAuditEvents), AName + ': paired logs');
  Check(D.EventsSeen = UInt64(Length(D.Events)) + R.ApiLogDropped, AName + ': exact event accounting');
  Total := 0;
  for K := Low(TEmuAuditKind) to High(TEmuAuditKind) do
  begin
    Inc(Total, D.EventCounts[K]);
    Kept[K] := 0;
  end;
  Check(Total = D.EventsSeen, AName + ': kind counts include dropped events');
  Valid := True;
  Prev := 0;
  for I := 0 to High(D.Events) do
  begin
    with D.Events[I] do
    begin
      Valid := Valid and (Sequence > Prev) and (Sequence <= D.EventsSeen) and
        (MessageText = R.ApiLog[I]) and (Length(MessageText) <= 1024) and
        (Step >= 0) and (Step <= D.StepsObserved) and
        ((Kind = eakTerminal) or (Stop = esNone));
      Prev := Sequence;
      Inc(Kept[Kind]);
    end;
  end;
  for K := Low(TEmuAuditKind) to High(TEmuAuditKind) do Valid := Valid and (Kept[K] <= D.EventCounts[K]);
  Check(Valid, AName + ': event ordering, content, status and counters');
end;

procedure CheckTerminal(const R: TEmuResult; const AName: string; Expected: TEmuStop);
var E: TEmuAuditEvent;
begin
  Check(Length(R.Diagnostics.Events) > 0, AName + ': terminal exists');
  E := R.Diagnostics.Events[High(R.Diagnostics.Events)];
  Check((E.Kind = eakTerminal) and (E.Stop = Expected) and (E.Phase = eapRun), AName + ': terminal kind, stop, phase');
end;

procedure TestDirectAudit;
var R: TEmuResult; I: Integer; K: TEmuAuditKind;
begin
  R := Default(TEmuResult);
  R.Diagnostics.Version := EmuDiagnosticsVersion;
  R.Diagnostics.LastPhase := eapPrepare;
  EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakSetup, 0, esNone, 'setup' + #$2028 + 'text');
  Check(R.Diagnostics.Events[0].MessageText = 'setup?text', 'typed text sanitization');
  Check(R.Diagnostics.Events[0].Phase = eapPrepare, 'typed setup phase');
  R.Diagnostics.LastPhase := eapRun;
  R.Diagnostics.StepsObserved := 100;
  for I := 2 to EmuMaxAuditEvents do
    EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakApiDispatch, 1, esNone, IntToStr(I));
  CheckConsistency(R, 'exact capacity');
  EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakApiArguments, 2, esNone, 'dropped');
  EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakTerminal, 3, esPolicyDenied, 'blocked' + #10 + 'text');
  EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakWatch, 4, esNone, 'dropped');
  CheckConsistency(R, 'capacity replacement');
  CheckTerminal(R, 'capacity replacement', esPolicyDenied);
  Check((R.ApiLogDropped = 3) and (R.Diagnostics.Events[High(R.ApiLog)].Sequence = EmuMaxAuditEvents + 2) and
    (R.ApiLog[High(R.ApiLog)] = 'blocked?text'), 'replacement sequence, drop count and sanitization');
  Check((R.Diagnostics.EventCounts[eakSetup] = 1) and (R.Diagnostics.EventCounts[eakApiDispatch] = EmuMaxAuditEvents-1) and
    (R.Diagnostics.EventCounts[eakApiArguments] = 1) and (R.Diagnostics.EventCounts[eakWatch] = 1) and
    (R.Diagnostics.EventCounts[eakTerminal] = 1), 'exact counts of retained and lost kinds');
  R.Diagnostics.EventsSeen := High(UInt64);
  R.ApiLogDropped := High(UInt64);
  for K := Low(TEmuAuditKind) to High(TEmuAuditKind) do R.Diagnostics.EventCounts[K] := High(UInt64);
  EmuRecordAudit(R.Diagnostics, R.ApiLog, R.ApiLogDropped, eakTerminal, 4, esResourceLimit, StringOfChar('x', 2000));
  Check((R.Diagnostics.EventsSeen = High(UInt64)) and (R.ApiLogDropped = High(UInt64)) and
    (R.Diagnostics.EventCounts[eakTerminal] = High(UInt64)), 'all uint64 counters saturate');
  Check((R.Diagnostics.Events[High(R.ApiLog)].Sequence = High(UInt64)) and
    (Length(R.Diagnostics.Events[High(R.ApiLog)].MessageText) = 1024), 'saturated sequence and text cap');
  WriteLn('JSON_SATURATED=', EmuDiagnosticSummaryJson(R));
end;

procedure TestArch(X64: Boolean);
var B: TBytes; L: TEmuLimits; R: TEmuResult; A: string; Ok: Boolean; Elem: Integer; Mode: TEmuAnalysisMode;
  procedure Run;
  begin
    if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
    Check(R.Diagnostics.Mode = Mode, A + 'mode');
    CheckConsistency(R, A + EmuStopText(R.Stop));
  end;
  function CallFixture(const ModuleName, ApiName: string): TBytes;
  begin
    if X64 then Result := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], ModuleName, ApiName)
    else Result := Fixture(False, [$FF,$15,$00,$12,$40,$00,$C3], ModuleName, ApiName);
  end;
begin
  if X64 then begin A := 'x64 '; Elem := 8; Mode := eamUnpack64; end
  else begin A := 'x86 '; Elem := 4; Mode := eamUnpack32; end;
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  B := nil; Run;
  Check((not Ok) and (R.Stop = esInvalidImage) and (R.Diagnostics.LastPhase = eapValidation) and
    (not R.Diagnostics.RunCompleted) and (R.Diagnostics.BudgetedMemoryBytes = 0), A + 'validation failure stage');
  B := CallFixture('kernel32.dll', 'GetTickCount'); B[$442] := 0; Run;
  Check((not Ok) and (R.Stop = esInvalidImage) and (R.Diagnostics.LastPhase = eapLoad) and
    (not R.Diagnostics.RunCompleted) and (R.Diagnostics.StepsObserved = 0), A + 'load failure stage');
  B := Fixture(X64, [$C3], '', ''); L.MaxMemoryBytes := $3000; Run;
  Check((not Ok) and (R.Stop = esResourceLimit) and (R.Diagnostics.LastPhase = eapLoad) and
    (not R.Diagnostics.RunCompleted) and (R.Diagnostics.EventCounts[eakTerminal] = 1) and
    (Length(R.Diagnostics.Events) = 1), A + 'load budget failure retains audit');
  Check((R.Diagnostics.Events[0].Stop = esResourceLimit) and (R.Diagnostics.Events[0].Phase = eapLoad) and
    (R.Diagnostics.Events[0].Step = 0), A + 'load terminal metadata');
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  B := Fixture(X64, [$C3], '', ''); Run;
  Check((not Ok) and (R.Stop = esExit) and R.Diagnostics.RunCompleted and (R.Diagnostics.RunStop = esExit) and
    (R.Diagnostics.LastPhase = eapCollect) and (R.Diagnostics.StepsObserved = R.Steps) and
    (R.Diagnostics.BudgetedMemoryBytes > 0) and (R.Diagnostics.BudgetedMemoryBytes <= L.MaxMemoryBytes), A + 'completed run statistics');
  Check((R.Diagnostics.EventCounts[eakTerminal] = 0) and (R.Diagnostics.AllocationRequests = 0), A + 'no false terminal or allocation count');
  B := Fixture(X64, [$EB,$FE], '', ''); L.MaxSteps := 5; Run;
  Check((R.Stop = esMaxSteps) and R.Diagnostics.RunCompleted and (R.Diagnostics.RunStop = esMaxSteps) and
    (R.Diagnostics.StepsObserved = 5), A + 'step stop in summary');
  L.MaxMilliseconds := 0; L.MaxSteps := 100; Run;
  Check((R.Stop = esTimeLimit) and R.Diagnostics.RunCompleted and (R.Diagnostics.RunStop = esTimeLimit) and
    (R.Diagnostics.StepsObserved = 0), A + 'time stop in summary');
  L.MaxMilliseconds := 10000;
  B := CallFixture('kernel32.dll', 'WriteFile'); Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and (R.Diagnostics.EventCounts[eakApiDispatch] = 1) and
    (R.Diagnostics.EventCounts[eakApiArguments] = 0) and (R.Diagnostics.EventCounts[eakTerminal] = 1), A + 'denied API typed before arguments');
  CheckTerminal(R, A + 'denied API', esPolicyDenied);
  B := CallFixture('kernel32.dll', 'GetTickCount'); Run;
  Check((R.Stop = esExit) and (R.Diagnostics.EventCounts[eakApiDispatch] = 1) and
    (R.Diagnostics.EventCounts[eakApiArguments] = 1) and (R.Diagnostics.EventCounts[eakTerminal] = 0) and
    (R.Diagnostics.ApiSymbols <= 1), A + 'ordinary API kinds and symbols (kernel32 names are made up at the start)');
  B := Fixture(X64, [$FF,$E4], '', ''); Run;
  Check((not Ok) and (R.Stop = esMemoryProtection) and (R.Diagnostics.EventCounts[eakTerminal] = 1), A + 'NX violation typed');
  CheckTerminal(R, A + 'NX violation', esMemoryProtection);
  if X64 then
    B := Fixture(True, [$48,$C7,$C1,$00,$F0,$FF,$1F,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$10,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], 'kernel32.dll', 'HeapAlloc')
  else
    B := Fixture(False, [$6A,$10,$6A,$00,$68,$00,$F0,$FF,$1F,$FF,$15,$00,$12,$40,$00,$C3], 'kernel32.dll', 'HeapAlloc');
  Run;
  Check((R.Stop = esExit) and (R.Diagnostics.AllocationRequests = 1) and
    (R.Diagnostics.BudgetedMemoryBytes > $100000), A + 'allocation charged in diagnostics');
  B := CallFixture('kernel32.dll', 'UnknownTestName'); Run;
  CheckTerminal(R, A + 'unknown API', esUnknownApi);
  if X64 then
    B := Fixture(True, [$B9,$04,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$C9,$75,$F6,$FF,$15,$F3,$01,$00,$00,$C3], 'kernel32.dll', 'GetTickCount')
  else
    B := Fixture(False, [$B9,$04,$10,$00,$00,$FF,$15,$00,$12,$40,$00,$49,$75,$F7,$FF,$15,$04,$12,$40,$00,$C3], 'kernel32.dll', 'GetTickCount');
  Put(B, $380 + Elem, Elem, $1270); Put(B, $400 + Elem, Elem, $1270); TextAt(B, $472, 'WriteFile');
  L.MaxSteps := 30000; Run;
  CheckTerminal(R, A + 'overflow', esPolicyDenied);
  Check((R.Diagnostics.EventsSeen = 8202) and (R.ApiLogDropped = 10) and (Length(R.Diagnostics.Events) = 8192) and
    (R.Diagnostics.Events[High(R.ApiLog)].Sequence = 8202) and (R.Diagnostics.EventCounts[eakApiDispatch] = 4101) and
    (R.Diagnostics.EventCounts[eakApiArguments] = 4100) and (R.Diagnostics.EventCounts[eakTerminal] = 1), A + 'real overflow exact typed counts');
  if X64 then WriteLn('JSON_X64=', EmuDiagnosticSummaryJson(R)) else WriteLn('JSON_X86=', EmuDiagnosticSummaryJson(R));
  B := nil; Run;
  Check((R.Diagnostics.EventsSeen = 0) and (Length(R.ApiLog) = 0) and (R.ApiLogDropped = 0) and
    (R.Diagnostics.EventCounts[eakApiDispatch] = 0), A + 'fresh analysis clears old diagnostics');
end;

procedure Test64Modes;
var B: TBytes; L: TEmuLimits; R: TEmuResult; Ok: Boolean;
begin
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  B := Fixture(True, [$C3], '', '');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  CheckConsistency(R, 'routine return');
  Check(Ok and (R.Stop = esDone) and (R.Diagnostics.Mode = eamRoutine64) and R.Diagnostics.RunCompleted and
    (R.Diagnostics.RunStop = esDone) and (R.Diagnostics.LastPhase = eapCollect), 'routine mode metadata');
  Ok := Emu64CallRoutine(B, $3000, [], [], L, R);
  CheckConsistency(R, 'routine invalid RVA');
  Check((not Ok) and (R.Diagnostics.Mode = eamRoutine64) and (R.Diagnostics.LastPhase = eapPrepare) and
    (not R.Diagnostics.RunCompleted), 'routine setup failure stage');
  B := Fixture(True, [$B8,$FF,$FF,$00,$00,$0F,$05,$C3], '', '');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  CheckConsistency(R, 'routine syscall');
  Check((not Ok) and (R.Stop = esUnknownApi) and (R.Diagnostics.EventCounts[eakSyscall] = 1) and
    (R.Diagnostics.EventCounts[eakApiArguments] = 0), 'unknown syscall typed');
  CheckTerminal(R, 'routine syscall', esUnknownApi);
  Ok := Emu64Capture(B, L, R);
  CheckConsistency(R, 'capture blocked');
  Check((not Ok) and (R.Stop = esUnknownApi) and (R.Diagnostics.Mode = eamCapture64) and
    R.Diagnostics.RunCompleted and (R.Diagnostics.RunStop = esUnknownApi), 'capture mode blocked unchanged');
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], 'kernel32.dll', 'TlsAlloc');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  CheckConsistency(R, 'routine slot');
  Check(Ok and (R.Diagnostics.LocalSlotsAllocated = 1) and (R.Diagnostics.ApiSymbols > 0), 'slot count and symbols');
  B := Fixture(True, [$BB,$01,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$CB,$75,$F6,$C3], 'kernel32.dll', 'TlsAlloc');
  L.MaxSteps := 30000;
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  CheckConsistency(R, 'routine slot limit');
  Check((not Ok) and (R.Stop = esResourceLimit) and (R.Diagnostics.LocalSlotsAllocated = EmuMaxLocalSlots) and
    (R.Diagnostics.EventCounts[eakTerminal] = 1), 'slot limit and exact resource counter');
  CheckTerminal(R, 'routine slot limit', esResourceLimit);
  B := nil;
  Ok := Emu64Capture(B, L, R);
  CheckConsistency(R, 'capture validation');
  Check((not Ok) and (R.Diagnostics.Mode = eamCapture64) and (R.Diagnostics.LastPhase = eapValidation), 'capture validation metadata');
end;

begin
  try
    Emu64ModuleDir := '';
    TestDirectAudit;
    TestArch(False);
    TestArch(True);
    Test64Modes;
    WriteLn('TOTAL: ', Checks, ' checks passed');
  except
    on E: Exception do
    begin
      WriteLn(E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
