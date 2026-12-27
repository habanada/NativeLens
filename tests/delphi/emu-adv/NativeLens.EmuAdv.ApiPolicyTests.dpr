// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuApiPolicyTests;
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

procedure TestPolicy;
var S: string; T: TEmuStop;
  procedure Expect(const M, N: string; AStop: TEmuStop; const AReason: string);
  begin
    T := EmuApiPolicyStop(M, N, -1, S);
    Check((T = AStop) and (Pos(AReason, S) > 0), M + '!' + N + ' [' + S + ']');
  end;
  procedure ImportExpect(const M, N: string; X64, Routine: Boolean; AStop: TEmuStop);
  begin
    T := EmuImportPolicyStop(M, N, -1, X64, Routine, S);
    Check(T = AStop, 'import ' + M + '!' + N + ' x64=' + BoolToStr(X64, True) + ' routine=' + BoolToStr(Routine, True));
    Check((S = '') = (T = esNone), 'policy reason consistent');
  end;
begin
  Expect('WS2_32.DLL', 'sendto', esPolicyDenied, 'blocked network');
  Expect('websocket.dll', 'WebSocketSend', esPolicyDenied, 'blocked network');
  Expect('kernel32.dll', 'CreateNamedPipeW', esPolicyDenied, 'blocked file/device');
  Expect('ntdll.dll', 'ZwQueryAttributesFile', esPolicyDenied, 'blocked file/device');
  Expect('NTDLL.DLL', 'ZWLOADKEY2', esPolicyDenied, 'blocked registry');
  Expect('ntdll.dll', 'NtCreateUserProcess', esPolicyDenied, 'blocked process/thread');
  Expect('ntdll.dll', 'ZwSuspendProcess', esPolicyDenied, 'blocked process/thread');
  Expect('advapi32.dll', 'ChangeServiceConfigW', esPolicyDenied, 'blocked service');
  Expect('advapi32.dll', 'OpenProcessToken', esPolicyDenied, 'blocked security/token');
  Expect('ntdll.dll', 'NtAdjustPrivilegesToken', esPolicyDenied, 'blocked security/token');
  Expect('ntdll.dll', 'ZwSetSystemTime', esPolicyDenied, 'blocked system');
  Expect('user32.dll', 'ExitWindowsEx', esPolicyDenied, 'blocked system');
  Expect('kernel32.dll', 'vIrTuAlPrOtEcTeX', esPolicyDenied, 'blocked process/thread');
  Expect('ntdll.dll', 'ZwFreeVirtualMemory', esPolicyDenied, 'NT virtual memory operations');
  Expect('ntdll.dll', 'NtAllocateVirtualMemoryEx', esPolicyDenied, 'NT virtual memory operations');
  Expect('custom.dll', 'GetTickCount', esUnknownApi, 'unsupported module');
  Expect('', 'GetTickCount', esUnknownApi, 'unsupported module');
  T := EmuApiPolicyStop('kernel32.dll', '', 42, S);
  Check((T = esUnknownApi) and (Pos('#42', S) > 0), 'unresolved ordinal is not callable');
  ImportExpect('KERNEL32.DLL', 'GetTickCount', False, False, esNone);
  ImportExpect('KERNEL32', 'GetTickCount', True, False, esNone);
  ImportExpect('kernel32.dll', 'gettickcount', True, True, esUnknownApi);
  ImportExpect('kernel32.dll', 'UnknownTestName', False, False, esUnknownApi);
  ImportExpect('kernel32.dll', 'UnknownTestName', True, True, esUnknownApi);
  ImportExpect('kernel32.dll', 'GetVersion', False, False, esNone);
  ImportExpect('kernel32.dll', 'GetVersion', True, False, esUnknownApi);
  ImportExpect('kernel32.dll', 'GetTickCount64', False, False, esUnknownApi);
  ImportExpect('kernel32.dll', 'EncodePointer', False, False, esNone);
  ImportExpect('kernel32.dll', 'DecodePointer', False, False, esNone);
  ImportExpect('kernel32.dll', 'FlsAlloc', False, False, esNone);
  ImportExpect('kernel32.dll', 'FlsSetValue', False, False, esNone);
  ImportExpect('kernel32.dll', 'InterlockedIncrement', False, False, esNone);
  ImportExpect('kernel32.dll', 'InterlockedCompareExchange', False, False, esNone);
  ImportExpect('kernel32.dll', 'GetTickCount64', True, False, esNone);
  ImportExpect('msvcrt.dll', 'malloc', False, False, esUnknownApi);
  ImportExpect('msvcrt.dll', 'malloc', True, False, esUnknownApi);
  ImportExpect('msvcrt.dll', 'malloc', True, True, esNone);
  ImportExpect('custom.dll', 'GetTickCount', False, False, esUnknownApi);
  ImportExpect('kernel32.dll', 'VirtualProtect', True, True, esNone);
  ImportExpect('kernel32.dll', 'VirtualProtect', False, False, esNone);
  ImportExpect('kernelbase.dll', 'VirtualProtect', True, False, esNone);
  ImportExpect('kernel32.dll', 'virtualprotect', True, False, esUnknownApi);
  ImportExpect('ntdll.dll', 'VirtualProtect', True, True, esUnknownApi);
  ImportExpect('api-ms-win-core-memory-l1-1-0.dll', 'VirtualAlloc', False, False, esNone);
  ImportExpect('kernel32.dll', 'VirtualProtectEx', False, False, esPolicyDenied);
end;

procedure TestAudit;
var Log: TArray<string>; Dropped: UInt64; I: Integer; S: string;
begin
  S := 'a' + #0 + #10 + #27 + #$7F + #$85 + #$9B + #$061C + #$200B + #$200F + #$2028 + #$2029 + #$202E + #$2066 + #$FEFF + #$D800 + 'z';
  Check(EmuAuditSafe(S) = 'a' + StringOfChar('?', 15) + 'z', 'audit control and format characters sanitized');
  Check(EmuAuditSafe('normal text 123') = 'normal text 123', 'audit plain text unchanged');
  Check(Length(EmuAuditSafe(StringOfChar('a', 2000))) = 1024, 'audit text length cap');
  Log := nil; Dropped := 0;
  EmuAppendTerminalAudit(Log, Dropped, 'first');
  Check((Length(Log) = 1) and (Log[0] = 'first') and (Dropped = 0), 'terminal audit on empty log');
  for I := 2 to EmuMaxAuditEvents do EmuAppendAudit(Log, Dropped, IntToStr(I));
  Check((Length(Log) = EmuMaxAuditEvents) and (Dropped = 0), 'exact audit capacity');
  EmuAppendAudit(Log, Dropped, 'discard');
  Check((Dropped = 1) and (Log[High(Log)] = IntToStr(EmuMaxAuditEvents)), 'ordinary overflow unchanged');
  EmuAppendTerminalAudit(Log, Dropped, 'blocked' + #$2028 + 'event');
  Check((Length(Log) = EmuMaxAuditEvents) and (Dropped = 2) and (Log[0] = 'first') and
    (Log[High(Log)] = 'blocked?event') and (Log[High(Log)-1] = IntToStr(EmuMaxAuditEvents-1)), 'terminal event retained in full log');
  EmuAppendAudit(Log, Dropped, 'later ordinary event');
  Check((Dropped = 3) and (Log[High(Log)] = 'blocked?event'), 'later ordinary event cannot overwrite terminal');
  Dropped := High(UInt64);
  EmuAppendAudit(Log, Dropped, 'ignored');
  EmuAppendTerminalAudit(Log, Dropped, 'last');
  Check((Dropped = High(UInt64)) and (Log[High(Log)] = 'last'), 'dropped counter saturates');
end;

procedure TestArch(X64: Boolean);
var B: TBytes; L: TEmuLimits; R: TEmuResult; A: string; Ok: Boolean; Elem: Integer; OrdinalThunk: UInt64;
  procedure Run;
  begin
    if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  end;
  function CallFixture(const ModuleName, ApiName: string; InvalidStack: Boolean): TBytes;
  begin
    if InvalidStack then
    begin
      if X64 then Result := Fixture(True, [$31,$E4,$FF,$25,$F8,$01,$00,$00], ModuleName, ApiName)
      else Result := Fixture(False, [$31,$E4,$FF,$25,$00,$12,$40,$00], ModuleName, ApiName);
    end
    else
    begin
      if X64 then Result := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], ModuleName, ApiName)
      else Result := Fixture(False, [$FF,$15,$00,$12,$40,$00,$C3], ModuleName, ApiName);
    end;
  end;
  procedure Deny(const M, N, Reason: string; Expected: TEmuStop);
  begin
    B := CallFixture(M, N, True); Run;
    Check((not Ok) and (R.Stop = Expected) and (Pos(Reason, R.Note) > 0) and HasLog(R, Reason), A + N + ' before invalid stack read [' + R.Note + ']');
    Check(not HasLog(R, 'call from '), A + N + ' no argument read audit');
  end;
begin
  if X64 then begin A := 'x64 '; Elem := 8; OrdinalThunk := (UInt64(1) shl 63) or 42; end
  else begin A := 'x86 '; Elem := 4; OrdinalThunk := $8000002A; end;
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  Deny('kernel32.dll', 'CreateNamedPipeW', 'blocked file/device', esPolicyDenied);
  Deny('ws2_32.dll', 'sendto', 'blocked network', esPolicyDenied);
  Deny('ntdll.dll', 'ZwLoadKey', 'blocked registry', esPolicyDenied);
  Deny('ntdll.dll', 'NtCreateUserProcess', 'blocked process/thread', esPolicyDenied);
  Deny('advapi32.dll', 'ChangeServiceConfigW', 'blocked service', esPolicyDenied);
  Deny('advapi32.dll', 'OpenProcessToken', 'blocked security/token', esPolicyDenied);
  Deny('ntdll.dll', 'NtSetSystemTime', 'blocked system', esPolicyDenied);
  Deny('kernel32.dll', 'VirtualFree', 'not supported', esPolicyDenied);
  Deny('ntdll.dll', 'ZwProtectVirtualMemory', 'NT virtual memory operations', esPolicyDenied);
  Deny('kernel32.dll', 'UnknownTestName', 'unsupported call', esUnknownApi);
  Deny('custom.dll', 'GetTickCount', 'unsupported module', esUnknownApi);
  if X64 then Deny('kernel32.dll', 'GetVersion', 'unsupported call', esUnknownApi)
  else Deny('kernel32.dll', 'GetTickCount64', 'unsupported call', esUnknownApi);
  B := CallFixture('kernel32.dll', 'unused', True);
  Put(B, $380, Elem, OrdinalThunk); Put(B, $400, Elem, OrdinalThunk); Run;
  Check((not Ok) and (R.Stop = esUnknownApi) and (Pos('#42', R.Note) > 0) and HasLog(R, '#42'), A + 'ordinal before invalid stack read');
  B := CallFixture('kernel32.dll', 'GetTickCount', False); Run;
  Check((R.Stop = esExit) and HasLog(R, 'call from '), A + 'existing permitted handler unchanged');
  if X64 then
    B := Fixture(True, [$B9,$04,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$C9,$75,$F6,$FF,$15,$F3,$01,$00,$00,$C3], 'kernel32.dll', 'GetTickCount')
  else
    B := Fixture(False, [$B9,$04,$10,$00,$00,$FF,$15,$00,$12,$40,$00,$49,$75,$F7,$FF,$15,$04,$12,$40,$00,$C3], 'kernel32.dll', 'GetTickCount');
  Put(B, $380 + Elem, Elem, $1270); Put(B, $400 + Elem, Elem, $1270);
  TextAt(B, $472, 'WriteFile');
  L.MaxSteps := 30000; Run;
  Check((not Ok) and (R.Stop = esPolicyDenied) and (Length(R.ApiLog) = EmuMaxAuditEvents) and
    (R.ApiLogDropped = 10) and (Pos('blocked file/device', R.ApiLog[High(R.ApiLog)]) > 0), A + 'terminal policy decision retained after 4100 benign calls, dropped=' + IntToStr(R.ApiLogDropped));
end;

procedure Test64Modes;
var B: TBytes; L: TEmuLimits; R: TEmuResult; Ok: Boolean;
begin
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  B := Fixture(True, [$31,$E4,$FF,$25,$F8,$01,$00,$00], 'kernel32.dll', 'UnknownTestName');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  Check((not Ok) and (R.Stop = esUnknownApi) and (Length(R.ApiCalls) = 1) and
    (Pos('UnknownTestName x 1', R.ApiCalls[0]) > 0), 'x64 routine unsupported summary without argument read');
  Ok := Emu64Capture(B, L, R);
  Check((not Ok) and (R.Stop = esUnknownApi) and HasLog(R, 'unsupported call'), 'x64 capture unsupported is failure');
  B := Fixture(True, [$B8,$FF,$FF,$00,$00,$0F,$05,$C3], '', '');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  Check((not Ok) and (R.Stop = esUnknownApi) and HasLog(R, 'unsupported syscall'), 'x64 unknown syscall still terminal');
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], 'kernel32.dll', 'Unknown' + #$85 + 'Test');
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  Check((not Ok) and (R.Stop = esUnknownApi) and (Pos(#$85, R.Note) = 0) and (Length(R.ApiCalls) = 1) and
    (Pos(#$85, R.ApiCalls[0]) = 0), 'x64 routine unsupported summary sanitizes control characters');
end;

begin
  try
    Emu64ModuleDir := '';
    TestPolicy;
    TestAudit;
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
