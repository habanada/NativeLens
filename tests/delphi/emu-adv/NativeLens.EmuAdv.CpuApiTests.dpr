// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuCpuApiTests;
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

function Fixture(X64: Boolean; const Code: array of Byte; const ApiName: string = ''; const ModuleName: string = 'kernel32.dll'): TBytes;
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
    TextAt(Result, $540, ModuleName);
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

procedure RunCase(X64: Boolean; const TestName: string; const Code: array of Byte;
  Expected: UInt64; ExpectedStop: TEmuStop = esExit; const ApiName: string = '';
  const ModuleName: string = 'kernel32.dll');
var B: TBytes; R: TEmuResult; L: TEmuLimits; A: string; Ok: Boolean;
begin
  if X64 then A := 'x64 ' else A := 'x86 ';
  L := EmuDefaultLimits;
  L.MaxSteps := 100;
  L.MaxMilliseconds := 10000;
  B := Fixture(X64, Code, ApiName, ModuleName);
  if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  if ExpectedStop = esExit then
    Check((R.Stop = ExpectedStop) and (R.Rax = Expected), A + TestName + ' result=' + IntToHex(R.Rax, 1) + ' stop=' + EmuStopText(R.Stop))
  else
    Check((not Ok) and (R.Stop = ExpectedStop), A + TestName + ' stop=' + EmuStopText(R.Stop));
  if ApiName <> '' then
    Check(HasLog(R, ModuleName + '!' + ApiName), A + TestName + ' audit dispatch');
end;

procedure Test32;
begin
  RunCase(False, 'SAR byte saturates negative',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$09,$C3], $1234ABFF);
  RunCase(False, 'SAR byte saturates positive',
    [$B8,$7F,$AB,$34,$12,$C0,$F8,$1F,$C3], $1234AB00);
  RunCase(False, 'SAR byte exact width',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$08,$C3], $1234ABFF);
  RunCase(False, 'SAR word saturates negative',
    [$B8,$00,$80,$34,$12,$66,$C1,$F8,$11,$C3], $1234FFFF);
  RunCase(False, 'SAR word saturates positive',
    [$B8,$FF,$7F,$34,$12,$66,$C1,$F8,$1F,$C3], $12340000);
  RunCase(False, 'SAR word exact width',
    [$B8,$00,$80,$34,$12,$66,$C1,$F8,$10,$C3], $1234FFFF);
  RunCase(False, 'SAR byte count masks to zero',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$20,$C3], $1234AB80);
  RunCase(False, 'SAR byte count masks to one',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$21,$C3], $1234ABC0);
  RunCase(False, 'SAR saturated negative defined flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$F8,$1F,$9C,$58,$25,$C5,$00,$00,$00,$C3], $85);
  RunCase(False, 'SAR saturated positive defined flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$FF,$7F,$00,$00,$66,$C1,$F8,$1F,$9C,$58,$25,$C5,$00,$00,$00,$C3], $44);
  RunCase(False, 'SAR zero count preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$F8,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCL byte effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$D0,$09,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCR byte effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$00,$00,$00,$C0,$D8,$09,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCL word effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$80,$00,$00,$66,$C1,$D0,$11,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCR word effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$00,$00,$00,$66,$C1,$D8,$11,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCL masked zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'RCL byte effective zero value unchanged',
    [$B8,$80,$56,$34,$12,$F9,$C0,$D0,$09,$C3], $12345680);
  RunCase(False, 'RCR word effective zero value unchanged',
    [$B8,$78,$56,$34,$12,$F9,$66,$C1,$D8,$11,$C3], $12345678);
  RunCase(False, 'RCL byte count one result',
    [$B8,$80,$56,$34,$12,$F9,$D0,$D0,$C3], $12345601);
  RunCase(False, 'RCR byte count one result',
    [$B8,$01,$56,$34,$12,$F9,$D0,$D8,$C3], $12345680);
  RunCase(False, 'NOP memory form consumes ModRM SIB displacement',
    [$B8,$2A,$00,$00,$00,$31,$C9,$0F,$1F,$84,$88,$78,$56,$34,$12,$C3], $2A);
  RunCase(False, 'NOP word prefix with displacement',
    [$B8,$2A,$00,$00,$00,$66,$0F,$1F,$40,$10,$C3], $2A);
  RunCase(False, 'NOP preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$2A,$00,$00,$00,$0F,$1F,$00,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'NOP reserved extension refused',
    [$0F,$1F,$C8,$C3], $0, esBadInstruction);
  RunCase(False, 'MulDiv positive exact',
    [$6A,$03,$6A,$07,$6A,$06,$FF,$15,$00,$12,$40,$00,$C3], $E, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv positive tie',
    [$6A,$02,$6A,$01,$6A,$05,$FF,$15,$00,$12,$40,$00,$C3], $3, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv negative tie',
    [$6A,$02,$6A,$01,$6A,$FB,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFD, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv negative divisor',
    [$6A,$FE,$6A,$01,$6A,$05,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFD, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv two negatives',
    [$6A,$02,$6A,$FF,$6A,$FB,$FF,$15,$00,$12,$40,$00,$C3], $3, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv negative rounding toward zero',
    [$6A,$03,$6A,$01,$6A,$FC,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv positive rounding',
    [$6A,$03,$6A,$01,$6A,$05,$FF,$15,$00,$12,$40,$00,$C3], $2, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv zero numerator',
    [$6A,$01,$6A,$00,$68,$FF,$FF,$FF,$7F,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv zero denominator',
    [$6A,$00,$6A,$01,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv positive overflow',
    [$6A,$01,$6A,$02,$68,$FF,$FF,$FF,$7F,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv negative overflow',
    [$6A,$01,$6A,$02,$68,$00,$00,$00,$80,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv wide intermediate',
    [$68,$FF,$FF,$FF,$7F,$68,$FF,$FF,$FF,$7F,$68,$FF,$FF,$FF,$7F,$FF,$15,$00,$12,$40,$00,$C3], $7FFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv signed maximum',
    [$6A,$01,$6A,$01,$68,$FF,$FF,$FF,$7F,$FF,$15,$00,$12,$40,$00,$C3], $7FFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv signed minimum model',
    [$6A,$01,$6A,$01,$68,$00,$00,$00,$80,$FF,$15,$00,$12,$40,$00,$C3], $80000000, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv minimum divisor model',
    [$68,$00,$00,$00,$80,$68,$00,$00,$00,$80,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv small magnitude rounds zero',
    [$6A,$03,$6A,$01,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(False, 'MulDiv kernelbase',
    [$6A,$03,$6A,$01,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'MulDiv', 'kernelbase.dll');
  RunCase(False, 'MulDiv wrong core module',
    [$6A,$03,$6A,$01,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'MulDiv', 'ntdll.dll');
  RunCase(False, 'MulDiv wrong external module',
    [$6A,$03,$6A,$01,$6A,$01,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'MulDiv', 'example.dll');
  RunCase(False, 'CreateFileA remains denied',
    [$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'CreateFileA', 'kernel32.dll');
  RunCase(False, 'connect remains denied',
    [$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'connect', 'ws2_32.dll');
  RunCase(False, 'VirtualProtectEx remains denied',
    [$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'VirtualProtectEx', 'kernel32.dll');
  RunCase(False, 'NtAllocateVirtualMemory remains denied',
    [$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'NtAllocateVirtualMemory', 'ntdll.dll');
end;

procedure Test64;
begin
  RunCase(True, 'SAR byte saturates negative',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$09,$C3], $1234ABFF);
  RunCase(True, 'SAR byte saturates positive',
    [$B8,$7F,$AB,$34,$12,$C0,$F8,$1F,$C3], $1234AB00);
  RunCase(True, 'SAR byte exact width',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$08,$C3], $1234ABFF);
  RunCase(True, 'SAR word saturates negative',
    [$B8,$00,$80,$34,$12,$66,$C1,$F8,$11,$C3], $1234FFFF);
  RunCase(True, 'SAR word saturates positive',
    [$B8,$FF,$7F,$34,$12,$66,$C1,$F8,$1F,$C3], $12340000);
  RunCase(True, 'SAR word exact width',
    [$B8,$00,$80,$34,$12,$66,$C1,$F8,$10,$C3], $1234FFFF);
  RunCase(True, 'SAR byte count masks to zero',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$20,$C3], $1234AB80);
  RunCase(True, 'SAR byte count masks to one',
    [$B8,$80,$AB,$34,$12,$C0,$F8,$21,$C3], $1234ABC0);
  RunCase(True, 'SAR saturated negative defined flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$F8,$1F,$9C,$58,$25,$C5,$00,$00,$00,$C3], $85);
  RunCase(True, 'SAR saturated positive defined flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$FF,$7F,$00,$00,$66,$C1,$F8,$1F,$9C,$58,$25,$C5,$00,$00,$00,$C3], $44);
  RunCase(True, 'SAR zero count preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$F8,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCL byte effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$D0,$09,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCR byte effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$00,$00,$00,$C0,$D8,$09,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCL word effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$80,$00,$00,$66,$C1,$D0,$11,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCR word effective zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$00,$00,$00,$66,$C1,$D8,$11,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCL masked zero preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$80,$00,$00,$00,$C0,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'RCL byte effective zero value unchanged',
    [$B8,$80,$56,$34,$12,$F9,$C0,$D0,$09,$C3], $12345680);
  RunCase(True, 'RCR word effective zero value unchanged',
    [$B8,$78,$56,$34,$12,$F9,$66,$C1,$D8,$11,$C3], $12345678);
  RunCase(True, 'RCL byte count one result',
    [$B8,$80,$56,$34,$12,$F9,$D0,$D0,$C3], $12345601);
  RunCase(True, 'RCR byte count one result',
    [$B8,$01,$56,$34,$12,$F9,$D0,$D8,$C3], $12345680);
  RunCase(True, 'NOP memory form consumes ModRM SIB displacement',
    [$B8,$2A,$00,$00,$00,$31,$C9,$0F,$1F,$84,$88,$78,$56,$34,$12,$C3], $2A);
  RunCase(True, 'NOP word prefix with displacement',
    [$B8,$2A,$00,$00,$00,$66,$0F,$1F,$40,$10,$C3], $2A);
  RunCase(True, 'NOP preserves flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$2A,$00,$00,$00,$0F,$1F,$00,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'NOP reserved extension refused',
    [$0F,$1F,$C8,$C3], $0, esBadInstruction);
  RunCase(True, 'SAR qword count masks to zero',
    [$48,$B8,$01,$00,$00,$00,$00,$00,$00,$80,$48,$C1,$F8,$40,$C3], UInt64($8000000000000001));
  RunCase(True, 'SAR qword count 63',
    [$48,$B8,$01,$00,$00,$00,$00,$00,$00,$80,$48,$C1,$F8,$3F,$C3], High(UInt64));
  RunCase(True, 'MulDiv positive exact',
    [$B9,$06,$00,$00,$00,$BA,$07,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $E, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv positive tie',
    [$B9,$05,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$02,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $3, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv negative tie',
    [$B9,$FB,$FF,$FF,$FF,$BA,$01,$00,$00,$00,$41,$B8,$02,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFD, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv negative divisor',
    [$B9,$05,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$FE,$FF,$FF,$FF,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFD, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv two negatives',
    [$B9,$FB,$FF,$FF,$FF,$BA,$FF,$FF,$FF,$FF,$41,$B8,$02,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $3, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv negative rounding toward zero',
    [$B9,$FC,$FF,$FF,$FF,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv positive rounding',
    [$B9,$05,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $2, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv zero numerator',
    [$B9,$FF,$FF,$FF,$7F,$BA,$00,$00,$00,$00,$41,$B8,$01,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv zero denominator',
    [$B9,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$00,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv positive overflow',
    [$B9,$FF,$FF,$FF,$7F,$BA,$02,$00,$00,$00,$41,$B8,$01,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv negative overflow',
    [$B9,$00,$00,$00,$80,$BA,$02,$00,$00,$00,$41,$B8,$01,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv wide intermediate',
    [$B9,$FF,$FF,$FF,$7F,$BA,$FF,$FF,$FF,$7F,$41,$B8,$FF,$FF,$FF,$7F,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $7FFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv signed maximum',
    [$B9,$FF,$FF,$FF,$7F,$BA,$01,$00,$00,$00,$41,$B8,$01,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $7FFFFFFF, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv signed minimum model',
    [$B9,$00,$00,$00,$80,$BA,$01,$00,$00,$00,$41,$B8,$01,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $80000000, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv minimum divisor model',
    [$B9,$01,$00,$00,$00,$BA,$00,$00,$00,$80,$41,$B8,$00,$00,$00,$80,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv small magnitude rounds zero',
    [$B9,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'MulDiv kernelbase',
    [$B9,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'MulDiv', 'kernelbase.dll');
  RunCase(True, 'MulDiv wrong core module',
    [$B9,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'MulDiv', 'ntdll.dll');
  RunCase(True, 'MulDiv wrong external module',
    [$B9,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$41,$B8,$03,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'MulDiv', 'example.dll');
  RunCase(True, 'MulDiv ignores high halves of arguments',
    [$48,$B9,$05,$00,$00,$00,$EF,$BE,$AD,$DE,$48,$BA,$01,$00,$00,$00,$78,$56,$34,$12,$49,$B8,$02,$00,$00,$00,$01,$EF,$CD,$AB,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $3, esExit, 'MulDiv', 'kernel32.dll');
  RunCase(True, 'CreateFileA remains denied',
    [$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'CreateFileA', 'kernel32.dll');
  RunCase(True, 'connect remains denied',
    [$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'connect', 'ws2_32.dll');
  RunCase(True, 'VirtualProtectEx remains denied',
    [$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'VirtualProtectEx', 'kernel32.dll');
  RunCase(True, 'NtAllocateVirtualMemory remains denied',
    [$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'NtAllocateVirtualMemory', 'ntdll.dll');
end;

begin
  Checks := 0;
  Test32;
  Test64;
  WriteLn('TOTAL: ', Checks, ' checks passed');
end.
