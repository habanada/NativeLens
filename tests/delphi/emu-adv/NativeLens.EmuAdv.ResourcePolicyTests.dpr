// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuResourcePolicyTests;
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

function Fixture(X64: Boolean; const Code: array of Byte; const ApiNames: array of string): TBytes;
const PE = $80; Opt = PE + 24;
var I, Sec, Dir, OptSize, Elem: Integer;
begin
  Result := nil;
  SetLength(Result, $8200);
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
  Put(Result, Opt + 56, 4, $9000);
  Put(Result, Opt + 60, 4, $200);
  Sec := Opt + OptSize;
  TextAt(Result, Sec, '.text');
  Put(Result, Sec + 8, 4, $8000); Put(Result, Sec + 12, 4, $1000);
  Put(Result, Sec + 16, 4, $8000); Put(Result, Sec + 20, 4, $200);
  Put(Result, Sec + 36, 4, $60000020);
  for I := 0 to High(Code) do Result[$200 + I] := Code[I];
  if Length(ApiNames) > 0 then
  begin
    Put(Result, Dir + 8, 4, $1100); Put(Result, Dir + 12, 4, 40);
    Put(Result, $300, 4, $1180); Put(Result, $30C, 4, $1140); Put(Result, $310, 4, $1200);
    TextAt(Result, $340, 'kernel32.dll');
    for I := 0 to High(ApiNames) do
    begin
      Put(Result, $380 + I * Elem, Elem, $1240 + I * $40);
      Put(Result, $400 + I * Elem, Elem, $1240 + I * $40);
      TextAt(Result, $442 + I * $40, ApiNames[I]);
    end;
  end;
end;

function HasLog(const R: TEmuResult; const S: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(R.ApiLog) do if Pos(S, R.ApiLog[I]) > 0 then Exit(True);
  Result := False;
end;

procedure FillModuleNames(var B: TBytes);
var I: Integer;
begin
  for I := 0 to 1499 do TextAt(B, $600 + I * 16, 'fix' + IntToStr(10000 + I) + '.dll');
  FillChar(B[$600], 16, 0);
  TextAt(B, $600, 'kernel32.dll');
  // The second name doubles as the harmless symbol for the single-module fixture.
  FillChar(B[$610], 16, 0);
  TextAt(B, $610, 'GetTickCount');
end;

procedure Run(X64: Boolean; const B: TBytes; const L: TEmuLimits; out R: TEmuResult;
  const AName: string; Expected: TEmuStop; const Reason: string);
var Ok: Boolean;
begin
  if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  Check((not Ok) and (R.Stop = Expected), AName + ': ' + EmuStopText(R.Stop) + ' [' + R.Note + ']');
  if Reason <> '' then
  begin
    Check(Pos(Reason, R.Note) > 0, AName + ': expected stop reason');
    Check(HasLog(R, Reason), AName + ': terminal audit');
    Check(Pos(Reason, R.ApiLog[High(R.ApiLog)]) > 0, AName + ': terminal event retained');
  end;
end;

procedure TestTokenIndex;
begin
  Check(EmuModuleTokenIndex(EmuModuleTokenBase, 0) = -1, 'empty token table');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase - 1, 1) = -1, 'below token range');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase, 1) = 0, 'first issued token');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase + 1, 1) = -1, 'misaligned token');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase + EmuModuleTokenStride, 1) = -1, 'unissued aligned token');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase + EmuModuleTokenStride, 2) = 1, 'second issued token');
  Check(EmuModuleTokenIndex(High(UInt64), 1) = -1, 'uint64 boundary');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase, -1) = -1, 'negative count');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase, EmuMaxModules + 1) = -1, 'oversized table');
  Check(EmuModuleTokenIndex(EmuModuleTokenBase + UInt64(EmuMaxModules - 1) * EmuModuleTokenStride, EmuMaxModules) = EmuMaxModules - 1, 'last possible token');
end;

procedure TestResources;
var B: TBytes; L: TEmuLimits; R: TEmuResult; Ok: Boolean;
begin
  L := EmuDefaultLimits;
  L.MaxSteps := 100000;
  L.MaxMilliseconds := 30000;
  L.MaxMemoryBytes := 64 * 1024 * 1024;
  B := Fixture(False, [$68,$00,$00,$FF,$7F,$68,$00,$00,$05,$10,$FF,$15,$00,$12,$40,$00,$C3], ['GetProcAddress']);
  Run(False, B, L, R, 'x86 unissued module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(False, [$6A,$01,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], ['GetProcAddress']);
  Run(False, B, L, R, 'x86 invalid module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(False, [$68,$00,$14,$40,$00,$FF,$15,$00,$12,$40,$00,$68,$10,$14,$40,$00,$50,$FF,$15,$04,$12,$40,$00,$C3], ['LoadLibraryA', 'GetProcAddress']);
  FillModuleNames(B);
  Run(False, B, L, R, 'x86 issued module', esExit, '');
  // NativeLens change: a module has an export table of made-up addresses, so the address of the function is not the first one any more
  Check((R.Rax >= $7F000020) and (R.Rax < $7F100000), 'x86 issued module: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(False, [$68,$00,$14,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$C0,$01,$6A,$01,$50,$FF,$15,$04,$12,$40,$00,$C3], ['LoadLibraryA', 'GetProcAddress']);
  FillModuleNames(B);
  Run(False, B, L, R, 'x86 misaligned module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(False, [$6A,$10,$6A,$00,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], ['HeapAlloc']);
  Run(False, B, L, R, 'x86 invalid heap', esPolicyDenied, 'invalid guest heap token');
  B := Fixture(False, [$6A,$10,$6A,$00,$68,$00,$F0,$FF,$1F,$FF,$15,$00,$12,$40,$00,$C3], ['HeapAlloc']);
  Run(False, B, L, R, 'x86 valid heap', esExit, '');
  Check(R.Rax = $20000000, 'x86 valid heap: expected return value, got ' + IntToHex(R.Rax, 1));
  // NativeLens change: HeapCreate in the 32 bit interpreter answers with the one heap of the made-up machine (no denial)
  B := Fixture(False, [$6A,$00,$6A,$00,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], ['GetModuleFileNameA']);
  Run(False, B, L, R, 'x86 module filename', esPolicyDenied, 'unsupported guest module token');
  B := Fixture(False, [$6A,$00,$6A,$00,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], ['FlushInstructionCache']);
  Run(False, B, L, R, 'x86 foreign process cache', esPolicyDenied, 'invalid guest process token');
  B := Fixture(False, [$BE,$01,$10,$00,$00,$6A,$01,$6A,$00,$FF,$15,$00,$12,$40,$00,$4E,$75,$F3,$C3], ['LocalAlloc']);
  Run(False, B, L, R, 'x86 allocation budget', esResourceLimit, 'guest allocation request limit');
  B := Fixture(False, [$BE,$00,$10,$00,$00,$6A,$01,$6A,$00,$FF,$15,$00,$12,$40,$00,$4E,$75,$F3,$C3], ['LocalAlloc']);
  Run(False, B, L, R, 'x86 allocation boundary', esExit, '');
  Check(R.Rax = $21FFE000, 'x86 allocation boundary: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(False, [$BE,$FF,$0F,$00,$00,$6A,$01,$6A,$00,$FF,$15,$00,$12,$40,$00,$4E,$75,$F3,$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$00,$00,$30,$FF,$15,$04,$12,$40,$00,$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$10,$00,$30,$FF,$15,$04,$12,$40,$00,$C3], ['LocalAlloc', 'VirtualAlloc']);
  Run(False, B, L, R, 'x86 mixed allocation budget', esResourceLimit, 'guest allocation request limit');
  B := Fixture(False, [$BE,$00,$14,$40,$00,$BB,$DC,$05,$00,$00,$56,$FF,$15,$00,$12,$40,$00,$83,$C6,$10,$4B,$75,$F3,$C3], ['LoadLibraryA']);
  FillModuleNames(B);
  Run(False, B, L, R, 'x86 module work', esResourceLimit, 'module lookup work limit');
  B := Fixture(True, [$48,$C7,$C1,$00,$00,$00,$10,$48,$C7,$C2,$00,$00,$FF,$7F,$FF,$15,$EC,$01,$00,$00,$C3], ['GetProcAddress']);
  Run(True, B, L, R, 'x64 unissued module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(True, [$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$01,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['GetProcAddress']);
  Run(True, B, L, R, 'x64 invalid module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(True, [$48,$B9,$00,$14,$00,$40,$01,$00,$00,$00,$FF,$15,$F0,$01,$00,$00,$48,$89,$C1,$48,$BA,$10,$14,$00,$40,$01,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], ['LoadLibraryA', 'GetProcAddress']);
  FillModuleNames(B);
  Run(True, B, L, R, 'x64 issued module', esExit, '');
  Check(R.Rax = $7FF800000020, 'x64 issued module: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$48,$B9,$00,$14,$00,$40,$01,$00,$00,$00,$FF,$15,$F0,$01,$00,$00,$48,$83,$C0,$01,$48,$89,$C1,$48,$C7,$C2,$01,$00,$00,$00,$FF,$15,$E4,$01,$00,$00,$C3], ['LoadLibraryA', 'GetProcAddress']);
  FillModuleNames(B);
  Run(True, B, L, R, 'x64 misaligned module', esPolicyDenied, 'invalid guest module token');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$10,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], ['HeapAlloc']);
  Run(True, B, L, R, 'x64 invalid heap', esPolicyDenied, 'invalid guest heap token');
  B := Fixture(True, [$48,$C7,$C1,$00,$F0,$FF,$1F,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$10,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], ['HeapAlloc']);
  Run(True, B, L, R, 'x64 valid heap', esExit, '');
  Check(R.Rax = $20000000, 'x64 valid heap: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], ['HeapCreate']);
  Run(True, B, L, R, 'x64 heap create', esPolicyDenied, 'independent resource semantics');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], ['GetModuleFileNameA']);
  Run(True, B, L, R, 'x64 module filename', esPolicyDenied, 'unsupported guest module token');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$FF,$15,$E5,$01,$00,$00,$C3], ['FlushInstructionCache']);
  Run(True, B, L, R, 'x64 foreign process cache', esPolicyDenied, 'invalid guest process token');
  B := Fixture(True, [$BB,$01,$10,$00,$00,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$01,$00,$00,$00,$FF,$15,$E7,$01,$00,$00,$FF,$CB,$75,$E8,$C3], ['LocalAlloc']);
  Run(True, B, L, R, 'x64 allocation budget', esResourceLimit, 'guest allocation request limit');
  B := Fixture(True, [$BB,$00,$10,$00,$00,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$01,$00,$00,$00,$FF,$15,$E7,$01,$00,$00,$FF,$CB,$75,$E8,$C3], ['LocalAlloc']);
  Run(True, B, L, R, 'x64 allocation boundary', esExit, '');
  Check(R.Rax = $21FFE000, 'x64 allocation boundary: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$BB,$FF,$0F,$00,$00,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$01,$00,$00,$00,$FF,$15,$E7,$01,$00,$00,$FF,$CB,$75,$E8,$48,$C7,$C1,$00,$00,$00,$30,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$15,$C9,$01,$00,$00,$48,$C7,$C1,$00,$10,$00,$30,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$15,$A7,$01,$00,$00,$C3], ['LocalAlloc', 'VirtualAlloc']);
  Run(True, B, L, R, 'x64 mixed allocation budget', esResourceLimit, 'guest allocation request limit');
  B := Fixture(True, [$48,$BE,$00,$14,$00,$40,$01,$00,$00,$00,$BB,$DC,$05,$00,$00,$48,$89,$F1,$FF,$15,$E8,$01,$00,$00,$48,$83,$C6,$10,$FF,$CB,$75,$EF,$C3], ['LoadLibraryA']);
  FillModuleNames(B);
  Run(True, B, L, R, 'x64 module work', esResourceLimit, 'module lookup work limit');
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$C3], ['GetModuleHandleExA']);
  Run(True, B, L, R, 'x64 module handle ex', esPolicyDenied, 'independent resource semantics');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$FF,$15,$F3,$01,$00,$00,$C3], ['GetStdHandle']);
  Run(True, B, L, R, 'x64 std invalid', esPolicyDenied, 'invalid standard stream selector');
  B := Fixture(True, [$48,$B9,$F5,$FF,$FF,$FF,$00,$00,$00,$00,$FF,$15,$F0,$01,$00,$00,$C3], ['GetStdHandle']);
  Run(True, B, L, R, 'x64 std valid', esExit, '');
  Check(R.Rax = 8, 'x64 std valid: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$FF,$15,$F3,$01,$00,$00,$C3], ['GetFileType']);
  Run(True, B, L, R, 'x64 file type invalid', esPolicyDenied, 'invalid guest stream token');
  B := Fixture(True, [$48,$C7,$C1,$08,$00,$00,$00,$FF,$15,$F3,$01,$00,$00,$C3], ['GetFileType']);
  Run(True, B, L, R, 'x64 file type valid', esExit, '');
  Check(R.Rax = 2, 'x64 file type valid: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['TlsGetValue']);
  Run(True, B, L, R, 'x64 unallocated TlsGetValue', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['TlsSetValue']);
  Run(True, B, L, R, 'x64 unallocated TlsSetValue', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['TlsFree']);
  Run(True, B, L, R, 'x64 unallocated TlsFree', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['FlsGetValue']);
  Run(True, B, L, R, 'x64 unallocated FlsGetValue', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['FlsSetValue']);
  Run(True, B, L, R, 'x64 unallocated FlsSetValue', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EC,$01,$00,$00,$C3], ['FlsFree']);
  Run(True, B, L, R, 'x64 unallocated FlsFree', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$48,$C7,$C1,$FF,$FF,$FF,$FF,$FF,$15,$F3,$01,$00,$00,$C3], ['TlsGetValue']);
  Run(True, B, L, R, 'x64 huge slot', esPolicyDenied, 'invalid guest TLS/FLS slot');
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C1,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$F2,$01,$00,$00,$C3], ['TlsAlloc', 'FlsSetValue']);
  Run(True, B, L, R, 'x64 wrong kind', esPolicyDenied, 'wrong-kind');
  B := Fixture(True, [$48,$C7,$C1,$01,$00,$00,$00,$FF,$15,$F3,$01,$00,$00,$C3], ['FlsAlloc']);
  // NativeLens change: the callback of FlsAlloc is accepted and never called
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C3,$48,$89,$C1,$48,$C7,$C2,$7B,$00,$00,$00,$FF,$15,$EF,$01,$00,$00,$48,$89,$D9,$FF,$15,$EE,$01,$00,$00,$C3], ['TlsAlloc', 'TlsSetValue', 'TlsGetValue']);
  Run(True, B, L, R, 'x64 tls lifecycle', esExit, '');
  Check(R.Rax = 123, 'x64 tls lifecycle: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$48,$C7,$C1,$00,$00,$00,$00,$FF,$15,$F3,$01,$00,$00,$48,$89,$C3,$48,$89,$C1,$48,$C7,$C2,$C8,$01,$00,$00,$FF,$15,$E8,$01,$00,$00,$48,$89,$D9,$FF,$15,$E7,$01,$00,$00,$C3], ['FlsAlloc', 'FlsSetValue', 'FlsGetValue']);
  Run(True, B, L, R, 'x64 fls lifecycle', esExit, '');
  Check(R.Rax = 456, 'x64 fls lifecycle: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C3,$48,$89,$C1,$FF,$15,$F6,$01,$00,$00,$48,$89,$D9,$FF,$15,$F5,$01,$00,$00,$C3], ['TlsAlloc', 'TlsFree', 'TlsGetValue']);
  Run(True, B, L, R, 'x64 after free TlsGetValue', esPolicyDenied, 'inactive');
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C3,$48,$89,$C1,$FF,$15,$F6,$01,$00,$00,$48,$89,$D9,$FF,$15,$ED,$01,$00,$00,$C3], ['TlsAlloc', 'TlsFree']);
  Run(True, B, L, R, 'x64 after free TlsFree', esPolicyDenied, 'inactive');
  B := Fixture(True, [$BB,$01,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$CB,$75,$F6,$C3], ['TlsAlloc']);
  Run(True, B, L, R, 'x64 slot budget', esResourceLimit, 'guest TLS/FLS slot limit');
  B := Fixture(True, [$BB,$00,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$CB,$75,$F6,$C3], ['TlsAlloc']);
  Run(True, B, L, R, 'x64 slot boundary', esExit, '');
  Check(R.Rax = 4096, 'x64 slot boundary: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C1,$FF,$15,$F9,$01,$00,$00,$FF,$15,$EB,$01,$00,$00,$C3], ['TlsAlloc', 'TlsFree']);
  Run(True, B, L, R, 'x64 slot no reuse', esExit, '');
  Check(R.Rax = 2, 'x64 slot no reuse: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$FF,$15,$FA,$01,$00,$00,$48,$89,$C1,$FF,$15,$F9,$01,$00,$00,$C3], ['TlsAlloc', 'TlsGetValue']);
  Run(True, B, L, R, 'x64 fresh slot', esExit, '');
  Check(R.Rax = 0, 'x64 fresh slot: expected return value, got ' + IntToHex(R.Rax, 1));
  B := Fixture(True, [$BB,$01,$10,$00,$00,$FF,$15,$F5,$01,$00,$00,$FF,$CB,$75,$F6,$C3], ['TlsAlloc']);
  Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
  Check((not Ok) and (R.Stop = esResourceLimit) and HasLog(R, 'guest TLS/FLS slot limit'), 'routine mode resource stop is failure');
  Ok := Emu64Capture(B, L, R);
  Check((not Ok) and (R.Stop = esResourceLimit) and HasLog(R, 'guest TLS/FLS slot limit'), 'capture mode resource stop is failure');
end;

begin
  try
    Emu64ModuleDir := '';
    TestTokenIndex;
    TestResources;
    WriteLn('TOTAL: ', Checks, ' checks passed');
  except
    on E: Exception do
    begin
      WriteLn(E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
