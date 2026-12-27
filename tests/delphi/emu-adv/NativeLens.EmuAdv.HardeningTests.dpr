// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuHardeningTests;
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

function HasLog(const R: TEmuResult; const S: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(R.ApiLog) do if Pos(S, R.ApiLog[I]) > 0 then Exit(True);
  Result := False;
end;

procedure TestArch(X64: Boolean);
var B: TBytes; L: TEmuLimits; R: TEmuResult; A: string; Ok: Boolean;
  procedure Run;
  begin
    if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  end;
  function CallFixture(const ModuleName, ApiName: string): TBytes;
  begin
    if X64 then Result := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$EB,$F8], ModuleName, ApiName)
    else Result := Fixture(False, [$FF,$15,$00,$12,$40,$00,$EB,$F8], ModuleName, ApiName);
  end;
begin
  if X64 then A := 'x64 ' else A := 'x86 ';
  L := EmuDefaultLimits;
  L.MaxSteps := 7;
  L.MaxMilliseconds := 10000;
  B := Fixture(X64, [$EB,$FE], '', ''); Run;
  Check((not Ok) and (R.Stop = esMaxSteps) and (R.Steps = 7), A + 'instruction budget');
  B := CallFixture('kernel32.dll', 'GetTickCount'); Run;
  Check((R.Stop = esMaxSteps) and (R.Steps = 7) and HasLog(R, 'GetTickCount'), A + 'API loop budget and audit');
  B := CallFixture('kernel32.dll', 'CreateFileW'); Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and HasLog(R, 'blocked file/device'), A + 'file denied');
  B := CallFixture('ws2_32.dll', 'connect'); Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and HasLog(R, 'blocked network'), A + 'network denied');
  B := CallFixture('advapi32.dll', 'RegOpenKeyExW'); Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and HasLog(R, 'blocked registry'), A + 'registry denied');
  B := CallFixture('kernel32.dll', 'CreateRemoteThread'); Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and HasLog(R, 'blocked process/thread'), A + 'remote thread denied');
  B := CallFixture('kernel32.dll', 'NotImplementedForTest'); Run;
  Check((not Ok) and (R.Stop = esUnknownApi) and HasLog(R, 'unsupported'), A + 'unknown API fails closed');
  B := CallFixture('custom.dll', 'GetTickCount'); Run;
  Check((not Ok) and (R.Stop = esUnknownApi), A + 'custom module not treated as kernel32');
  B := Fixture(X64, [$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$66,$90], '', ''); Run;
  Check((not Ok) and (R.Stop = esResourceLimit), A + 'overlong instruction rejected');
  L.MaxSteps := 0;
  B := Fixture(X64, [$90,$EB,$FD], '', ''); Run;
  Check((R.Stop = esMaxSteps) and (R.Steps = 0), A + 'zero step budget');
  L.MaxSteps := 7; L.MaxMilliseconds := 0; Run;
  Check((R.Stop = esTimeLimit) and (R.Steps = 0), A + 'zero time budget');
  L.MaxMilliseconds := 10000;
  if X64 then
    B := Fixture(True, [$48,$BA,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$48,$31,$C9,$FF,$15,$ED,$01,$00,$00,$C3], 'kernel32.dll', 'VirtualAlloc')
  else
    B := Fixture(False, [$6A,$40,$68,$00,$30,$00,$00,$6A,$FF,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], 'kernel32.dll', 'VirtualAlloc');
  L.MaxSteps := 20; Run;
  Check((not Ok) and (R.Stop = esResourceLimit), A + 'oversized allocation rejected');
  B := CallFixture('kernel32.dll', 'GetTickCount');
  Put(B, $300, 4, $FFFFFFF0); Run;
  Check((not Ok) and (R.Stop = esBadMemory) and R.ImportsTruncated and
    (Length(R.Imports) = 0) and (Length(R.Image) > $1201) and
    (R.Image[$1200] = $40) and (R.Image[$1201] = $12) and
    HasLog(R, 'skipped; no IAT patch'), A + 'malformed thunk skipped without fabricated success');
end;

var B: TBytes; L: TEmuLimits; R: TEmuResult; Ok: Boolean;
    Log: TArray<string>; Dropped: UInt64; I: Integer;
begin
  try
    Emu64ModuleDir := '';
    TestArch(False);
    TestArch(True);
    L := EmuDefaultLimits;
    L.MaxSteps := 40;
    L.MaxMilliseconds := 10000;
    B := Fixture(True, [$B8,$2A,$00,$00,$00,$C3], '', '');
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check(Ok and (R.Stop = esDone) and (R.Rax = 42) and HasLog(R, 'built-in exports'), 'x64 routine returns and uses offline built-in environment');
    B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], 'kernel32.dll', 'NotImplementedForTest');
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check((not Ok) and (R.Stop = esUnknownApi), 'x64 routine does not invent success');
    B := Fixture(True, [$B8,$FF,$FF,$00,$00,$0F,$05,$C3], '', '');
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check((not Ok) and (R.Stop = esUnknownApi) and HasLog(R, 'unsupported syscall'), 'unknown syscall fails closed');
    B := Fixture(True, [$C3], '', '');
    Ok := Emu64CallRoutine(B, $FFFFFFF0, [], [], L, R);
    Check((not Ok) and (R.Stop = esResourceLimit), 'invalid routine RVA rejected');
    B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], 'kernel32.dll', 'IsDebuggerPresent');
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check(Ok and (R.Rax = 0) and HasLog(R, 'synthetic guest PEB'), 'x64 guest-only debug query');
    B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], 'kernel32.dll', 'CheckRemoteDebuggerPresent');
    Put(B, $500, 4, $FFFFFFFF);
    Ok := Emu64CallRoutine(B, $1000, [High(UInt64), UInt64($140001300)], [], L, R);
    Check(Ok and (R.Rax = 1) and (R.Image[$1300] = 0) and (R.Image[$1303] = 0), 'x64 guest debug BOOL output and return status');
    B := Fixture(False, [$68,$00,$13,$40,$00,$6A,$FF,$FF,$15,$00,$12,$40,$00,$C3], 'kernel32.dll', 'CheckRemoteDebuggerPresent');
    Put(B, $500, 4, $FFFFFFFF);
    Ok := EmuUnpack(B, L, R);
    Check((R.Stop = esExit) and (R.Rax = 1) and (R.Image[$1300] = 0) and (R.Image[$1303] = 0), 'x86 guest debug BOOL output and return status');
    Log := nil; Dropped := 0;
    for I := 1 to EmuMaxAuditEvents + 9 do EmuAppendAudit(Log, Dropped, 'test');
    Check((Length(Log) = EmuMaxAuditEvents) and (Dropped = 9), 'audit event cap and dropped counter');
    Check(EmuAuditSafe('x' + #10 + 'y') = 'x?y', 'audit control character sanitized');
    WriteLn('TOTAL: ', Checks, ' checks passed');
  except
    on E: Exception do
    begin
      WriteLn(E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
