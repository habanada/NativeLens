// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuGuestMemoryTests;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$R+}{$Q-}
uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;

const
  PE = $80;
  Opt = PE + 24;
  ImageBase = $400000;
  TextFlags = $60000020;
  DataFlags = $C0000040;
  ROFlags = $40000040;
var
  Checks: Integer;

procedure Check(AOk: Boolean; const AName: string);
begin
  if not AOk then raise Exception.Create('FAIL: ' + AName);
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

function SectionAt(X64: Boolean): Integer;
begin
  if X64 then Result := Opt + $F0 else Result := Opt + $E0;
end;

function Fixture(X64: Boolean; const Code: array of Byte; const ApiName: string = ''): TBytes;
var S, Dir, Elem, I: Integer;
  procedure Section(At: Integer; const Name: string; RVA, Raw, Flags: Cardinal);
  begin
    TextAt(Result, At, Name);
    Put(Result, At + 8, 4, $1000); Put(Result, At + 12, 4, RVA);
    Put(Result, At + 16, 4, $1000); Put(Result, At + 20, 4, Raw);
    Put(Result, At + 36, 4, Flags);
  end;
begin
  Result := nil; SetLength(Result, $3400);
  Put(Result, 0, 2, $5A4D); Put(Result, $3C, 4, PE);
  Put(Result, PE, 4, $4550); Put(Result, PE + 6, 2, 3);
  Put(Result, PE + 22, 2, $2002);
  if X64 then
  begin
    Put(Result, PE + 4, 2, $8664); Put(Result, PE + 20, 2, $F0);
    Put(Result, Opt, 2, $20B); Put(Result, Opt + 24, 8, ImageBase);
    Dir := Opt + 112; Elem := 8;
  end
  else
  begin
    Put(Result, PE + 4, 2, $14C); Put(Result, PE + 20, 2, $E0);
    Put(Result, Opt, 2, $10B); Put(Result, Opt + 28, 4, ImageBase);
    Dir := Opt + 96; Elem := 4;
  end;
  Put(Result, Dir - 4, 4, 16);
  Put(Result, Opt + 16, 4, $1000); Put(Result, Opt + 32, 4, $1000);
  Put(Result, Opt + 36, 4, $200); Put(Result, Opt + 56, 4, $5000);
  Put(Result, Opt + 60, 4, $400);
  S := SectionAt(X64);
  Section(S, '.text', $1000, $400, TextFlags);
  Section(S + 40, '.data', $2000, $1400, DataFlags);
  Section(S + 80, '.rdata', $3000, $2400, ROFlags);
  Put(Result, $1400, 4, 42);
  Put(Result, $23FE, 2, $2211); Put(Result, $2400, 2, $4433);
  for I := 0 to High(Code) do Result[$400 + I] := Code[I];
  if ApiName <> '' then
  begin
    Put(Result, Dir + 8, 4, $1100); Put(Result, Dir + 12, 4, 40);
    Put(Result, $500, 4, $1180); Put(Result, $50C, 4, $1140); Put(Result, $510, 4, $1200);
    TextAt(Result, $540, 'kernel32.dll');
    Put(Result, $580, Elem, $1240); Put(Result, $600, Elem, $1240);
    TextAt(Result, $642, ApiName);
  end;
end;

function HasLog(const R: TEmuResult; const S: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(R.ApiLog) do if Pos(S, R.ApiLog[I]) <> 0 then Exit(True);
  Result := False;
end;

function ImageDword(const R: TEmuResult; ARva: Cardinal): Cardinal;
var I: Integer;
begin
  if UInt64(ARva) + 4 > UInt64(Length(R.Image)) then raise Exception.Create('missing image result');
  Result := 0;
  for I := 0 to 3 do Result := Result or (Cardinal(R.Image[ARva + Cardinal(I)]) shl (I * 8));
end;

procedure RunCase(X64: Boolean; const Title: string; const Code: array of Byte;
  const Api1, Api2: string; Expected: TEmuStop; ReturnValue: UInt64;
  OldValue, TestRva, TestValue: Cardinal; const Detail: string);
var B: TBytes; L: TEmuLimits; R: TEmuResult; A: string; Elem: Integer; Ok: Boolean;
begin
  if X64 then begin A := 'x64 '; Elem := 8; end else begin A := 'x86 '; Elem := 4; end;
  B := Fixture(X64, Code, Api1);
  if Api2 <> '' then
  begin
    Put(B, $580 + Elem, Elem, $1270); Put(B, $600 + Elem, Elem, $1270);
    TextAt(B, $672, Api2);
  end;
  Put(B, $1420, 4, $AABBCCDD);
  // Fixed, harmless return-42 routine for execute-permission tests.
  Put(B, $1480, 1, $B8); Put(B, $1481, 4, 42); Put(B, $1485, 1, $C3);
  L := EmuDefaultLimits; L.MaxSteps := 128; L.MaxMilliseconds := 10000;
  if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  Check((not Ok) and (R.Stop = Expected) and ((Expected <> esExit) or (R.Rax = ReturnValue)),
    A + Title + ' stop and result [' + R.Note + ']');
  Check(ImageDword(R, $2020) = OldValue, A + Title + ' old-protection output');
  Check((TestRva = 0) or (ImageDword(R, TestRva) = TestValue), A + Title + ' target data');
  Check(HasLog(R, Detail), A + Title + ' audit');
end;

procedure Test32;
begin
  RunCase(False, 'RX page to RWX and write',
    [$68,$20,$20,$40,$00,$6A,$40,$6A,$01,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C7,$05,$80,$10,$40,$00,$42,$00,$00,$00,$C3],
    'VirtualProtect', '', esExit, $1, $20, $1080, $42, 'guest VirtualProtect:');
  RunCase(False, 'RO page to RW and write',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$01,$68,$80,$30,$40,$00,$FF,$15,$00,$12,$40,$00,$C7,$05,$80,$30,$40,$00,$42,$00,$00,$00,$C3],
    'VirtualProtect', '', esExit, $1, $2, $3080, $42, 'guest VirtualProtect:');
  RunCase(False, 'unaligned span covers both pages',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$04,$68,$FE,$2F,$40,$00,$FF,$15,$00,$12,$40,$00,$C7,$05,$FE,$2F,$40,$00,$D4,$C3,$B2,$A1,$C3],
    'VirtualProtect', '', esExit, $1, $4, $2FFE, $A1B2C3D4, 'guest VirtualProtect:');
  RunCase(False, 'RW data page to RX',
    [$68,$20,$20,$40,$00,$6A,$20,$6A,$01,$68,$80,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$B8,$80,$20,$40,$00,$FF,$D0,$C3],
    'VirtualProtect', '', esExit, $2A, $4, $0, $0, 'guest VirtualProtect:');
  RunCase(False, 'NOACCESS read denied',
    [$68,$20,$20,$40,$00,$6A,$01,$6A,$01,$68,$00,$30,$40,$00,$FF,$15,$00,$12,$40,$00,$A1,$00,$30,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $2, $0, $0, 'denied read');
  RunCase(False, 'rights restore prevents further write',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$01,$68,$80,$30,$40,$00,$FF,$15,$00,$12,$40,$00,$C7,$05,$80,$30,$40,$00,$42,$00,$00,$00,$68,$20,$20,$40,$00,$6A,$02,$6A,$01,$68,$80,$30,$40,$00,$FF,$15,$00,$12,$40,$00,$C7,$05,$80,$30,$40,$00,$99,$00,$00,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $4, $3080, $42, 'denied write');
  RunCase(False, 'old output crosses into RO page',
    [$68,$FE,$2F,$40,$00,$6A,$40,$6A,$01,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $2FFE, $44332211, 'denied write');
  RunCase(False, 'null old output',
    [$6A,$00,$6A,$40,$6A,$01,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid local API buffer');
  RunCase(False, 'zero size',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$00,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid guest range');
  RunCase(False, 'range crosses image boundary',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$04,$68,$FE,$4F,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(False, 'stack not protectable',
    [$68,$20,$20,$40,$00,$6A,$40,$6A,$01,$68,$00,$E0,$13,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(False, 'unsupported guard modifier',
    [$68,$20,$20,$40,$00,$68,$04,$01,$00,$00,$6A,$01,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'unsupported guest page protection');
  RunCase(False, 'range wraps address space',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$40,$6A,$F0,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid guest range');
  RunCase(False, 'protection work bounded',
    [$68,$20,$20,$40,$00,$6A,$04,$68,$00,$00,$00,$40,$68,$00,$00,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtect', '', esResourceLimit, $1, $AABBCCDD, $0, $0, 'range exceeds memory budget');
  RunCase(False, 'read-only allocation zero initialized',
    [$6A,$02,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$8B,$00,$C3],
    'VirtualAlloc', '', esExit, $0, $AABBCCDD, $0, $0, 'guest VirtualAlloc:');
  RunCase(False, 'read-only allocation cannot be written',
    [$6A,$02,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C7,$00,$2A,$00,$00,$00,$C3],
    'VirtualAlloc', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'denied write');
  RunCase(False, 'noaccess allocation cannot be read',
    [$6A,$01,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$8B,$00,$C3],
    'VirtualAlloc', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'denied read');
  RunCase(False, 'unsupported reserve-only allocation',
    [$6A,$04,$68,$00,$20,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualAlloc', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'only combined reserve/commit');
  RunCase(False, 'unsupported allocation guard modifier',
    [$68,$04,$01,$00,$00,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualAlloc', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'supported guest page protections');
  RunCase(False, 'explicit allocation may change protection',
    [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$89,$C3,$68,$20,$20,$40,$00,$6A,$02,$68,$00,$10,$00,$00,$53,$FF,$15,$04,$12,$40,$00,$8B,$03,$C3],
    'VirtualAlloc', 'VirtualProtect', esExit, $0, $4, $0, $0, 'guest VirtualProtect:');
  RunCase(False, 'protection cannot cross separate reservations',
    [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$00,$00,$30,$FF,$15,$00,$12,$40,$00,$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$10,$00,$30,$FF,$15,$00,$12,$40,$00,$68,$20,$20,$40,$00,$6A,$02,$6A,$04,$68,$FE,$0F,$00,$30,$FF,$15,$04,$12,$40,$00,$C3],
    'VirtualAlloc', 'VirtualProtect', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(False, 'remote protection still blocked',
    [$68,$20,$20,$40,$00,$6A,$04,$6A,$01,$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3],
    'VirtualProtectEx', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'blocked process/thread');
end;

procedure Test64;
begin
  RunCase(True, 'RX page to RWX and write',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$40,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$04,$25,$80,$10,$40,$00,$42,$00,$00,$00,$C3],
    'VirtualProtect', '', esExit, $1, $20, $1080, $42, 'guest VirtualProtect:');
  RunCase(True, 'RO page to RW and write',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$30,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$04,$25,$80,$30,$40,$00,$42,$00,$00,$00,$C3],
    'VirtualProtect', '', esExit, $1, $2, $3080, $42, 'guest VirtualProtect:');
  RunCase(True, 'unaligned span covers both pages',
    [$48,$83,$EC,$28,$48,$C7,$C1,$FE,$2F,$40,$00,$48,$C7,$C2,$04,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$04,$25,$FE,$2F,$40,$00,$D4,$C3,$B2,$A1,$C3],
    'VirtualProtect', '', esExit, $1, $4, $2FFE, $A1B2C3D4, 'guest VirtualProtect:');
  RunCase(True, 'RW data page to RX',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$20,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$20,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$48,$C7,$C0,$80,$20,$40,$00,$FF,$D0,$C3],
    'VirtualProtect', '', esExit, $2A, $4, $0, $0, 'guest VirtualProtect:');
  RunCase(True, 'NOACCESS read denied',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$30,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$01,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$8B,$04,$25,$00,$30,$40,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $2, $0, $0, 'denied read');
  RunCase(True, 'rights restore prevents further write',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$30,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$04,$25,$80,$30,$40,$00,$42,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$80,$30,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$02,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$04,$25,$80,$30,$40,$00,$99,$00,$00,$00,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $4, $3080, $42, 'denied write');
  RunCase(True, 'old output crosses into RO page',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$40,$00,$00,$00,$49,$C7,$C1,$FE,$2F,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $2FFE, $44332211, 'denied write');
  RunCase(True, 'null old output',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$40,$00,$00,$00,$49,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid local API buffer');
  RunCase(True, 'zero size',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid guest range');
  RunCase(True, 'range crosses image boundary',
    [$48,$83,$EC,$28,$48,$C7,$C1,$FE,$4F,$40,$00,$48,$C7,$C2,$04,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(True, 'stack not protectable',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$E0,$13,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$40,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(True, 'unsupported guard modifier',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$04,$01,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'unsupported guest page protection');
  RunCase(True, 'range wraps address space',
    [$48,$83,$EC,$28,$48,$B9,$F0,$FF,$FF,$FF,$FF,$7F,$00,$00,$48,$C7,$C2,$40,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'invalid guest range');
  RunCase(True, 'protection work bounded',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$40,$00,$48,$C7,$C2,$00,$00,$00,$40,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esResourceLimit, $1, $AABBCCDD, $0, $0, 'range exceeds memory budget');
  RunCase(True, 'read-only allocation zero initialized',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$02,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$8B,$00,$C3],
    'VirtualAlloc', '', esExit, $0, $AABBCCDD, $0, $0, 'guest VirtualAlloc:');
  RunCase(True, 'read-only allocation cannot be written',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$02,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C7,$00,$2A,$00,$00,$00,$C3],
    'VirtualAlloc', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'denied write');
  RunCase(True, 'noaccess allocation cannot be read',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$01,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$8B,$00,$C3],
    'VirtualAlloc', '', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'denied read');
  RunCase(True, 'unsupported reserve-only allocation',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$20,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualAlloc', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'only combined reserve/commit');
  RunCase(True, 'unsupported allocation guard modifier',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$01,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualAlloc', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'supported guest page protections');
  RunCase(True, 'explicit allocation may change protection',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$48,$89,$C3,$48,$83,$EC,$28,$48,$89,$D9,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$02,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$08,$12,$40,$00,$48,$83,$C4,$28,$8B,$03,$C3],
    'VirtualAlloc', 'VirtualProtect', esExit, $0, $4, $0, $0, 'guest VirtualProtect:');
  RunCase(True, 'protection cannot cross separate reservations',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$30,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$48,$83,$EC,$28,$48,$C7,$C1,$00,$10,$00,$30,$48,$C7,$C2,$00,$10,$00,$00,$49,$C7,$C0,$00,$30,$00,$00,$49,$C7,$C1,$04,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$48,$83,$EC,$28,$48,$C7,$C1,$FE,$0F,$00,$30,$48,$C7,$C2,$04,$00,$00,$00,$49,$C7,$C0,$02,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$08,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualAlloc', 'VirtualProtect', esMemoryProtection, $1, $AABBCCDD, $0, $0, 'range outside one guest');
  RunCase(True, 'remote protection still blocked',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$C7,$C0,$04,$00,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtectEx', '', esPolicyDenied, $1, $AABBCCDD, $0, $0, 'blocked process/thread');
  RunCase(True, 'x64 protection DWORD ignores high register bits',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$30,$40,$00,$48,$C7,$C2,$01,$00,$00,$00,$49,$B8,$04,$00,$00,$00,$34,$12,$00,$00,$49,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3],
    'VirtualProtect', '', esExit, $1, $2, $0, $0, 'guest VirtualProtect:');
end;

begin
  Emu64ModuleDir := '';
  Test32; Test64;
  WriteLn('TOTAL: ', Checks, ' checks passed');
end.
