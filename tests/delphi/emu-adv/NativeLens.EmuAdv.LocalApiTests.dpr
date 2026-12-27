// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuLocalApiTests;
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
  const ModuleName: string = 'kernel32.dll'; CheckUnchanged: Boolean = False);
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
  if CheckUnchanged then
    Check((Length(R.Image) >= $3004) and (R.Image[$2FFE] = $11) and (R.Image[$2FFF] = $22) and
      (R.Image[$3000] = $33) and (R.Image[$3001] = $44) and (Length(R.Written) = 0),
      A + TestName + ' cross-page write leaves image unchanged');
end;

procedure Test32;
begin
  RunCase(False, 'shld word immediate 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$01,$C3], $76541357);
  RunCase(False, 'shld word CL 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$01,$66,$0F,$A5,$D0,$C3], $76541357);
  RunCase(False, 'shld word immediate 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$04,$C3], $76549ABC);
  RunCase(False, 'shld word CL 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$04,$66,$0F,$A5,$D0,$C3], $76549ABC);
  RunCase(False, 'shld word immediate 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$08,$C3], $7654ABCD);
  RunCase(False, 'shld word CL 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$08,$66,$0F,$A5,$D0,$C3], $7654ABCD);
  RunCase(False, 'shld word immediate 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$0F,$C3], $7654E6F7);
  RunCase(False, 'shld word CL 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$0F,$66,$0F,$A5,$D0,$C3], $7654E6F7);
  RunCase(False, 'shld word immediate 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$10,$C3], $7654CDEF);
  RunCase(False, 'shld word CL 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$10,$66,$0F,$A5,$D0,$C3], $7654CDEF);
  RunCase(False, 'shld masked zero retains flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  // NativeLens change: the 32 bit interpreter carries out a 16 bit double shift with a count above 16 (undefined in the manuals) instead of refusing it
  RunCase(False, 'shld word memory destination',
    [$C7,$05,$00,$20,$40,$00,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$15,$00,$20,$40,$00,$08,$A1,$00,$20,$40,$00,$C3], $7654ABCD);
  RunCase(False, 'shrd word immediate 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$01,$C3], $7654C4D5);
  RunCase(False, 'shrd word CL 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$01,$66,$0F,$AD,$D0,$C3], $7654C4D5);
  RunCase(False, 'shrd word immediate 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$04,$C3], $7654F89A);
  RunCase(False, 'shrd word CL 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$04,$66,$0F,$AD,$D0,$C3], $7654F89A);
  RunCase(False, 'shrd word immediate 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$08,$C3], $7654EF89);
  RunCase(False, 'shrd word CL 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$08,$66,$0F,$AD,$D0,$C3], $7654EF89);
  RunCase(False, 'shrd word immediate 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$0F,$C3], $76549BDF);
  RunCase(False, 'shrd word CL 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$0F,$66,$0F,$AD,$D0,$C3], $76549BDF);
  RunCase(False, 'shrd word immediate 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$10,$C3], $7654CDEF);
  RunCase(False, 'shrd word CL 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$10,$66,$0F,$AD,$D0,$C3], $7654CDEF);
  RunCase(False, 'shrd masked zero retains flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  // NativeLens change: see shld above
  RunCase(False, 'shrd word memory destination',
    [$C7,$05,$00,$20,$40,$00,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$15,$00,$20,$40,$00,$08,$A1,$00,$20,$40,$00,$C3], $7654EF89);
  RunCase(False, 'SHLD word count one defined flags',
    [$B8,$00,$80,$00,$00,$BA,$00,$80,$00,$00,$66,$0F,$A4,$D0,$01,$9C,$58,$25,$C5,$08,$00,$00,$C3], $801);
  RunCase(False, 'SHRD word count one defined flags',
    [$B8,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$66,$0F,$AC,$D0,$01,$9C,$58,$25,$C5,$08,$00,$00,$C3], $885);
  RunCase(False, 'LAHF reserved bits and preserved register',
    [$68,$D5,$08,$00,$00,$9D,$B8,$78,$56,$34,$12,$9F,$C3], $1234D778);
  RunCase(False, 'SAHF preserves overflow and sets arithmetic flags',
    [$68,$00,$08,$00,$00,$9D,$B8,$00,$D5,$00,$00,$9E,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(False, 'SAHF clears arithmetic flags but not overflow',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$2A,$00,$00,$9E,$9C,$58,$25,$D5,$08,$00,$00,$C3], $800);
  RunCase(False, 'BSWAP dword normal',
    [$B8,$EF,$CD,$AB,$89,$0F,$C8,$C3], $EFCDAB89);
  // NativeLens change: the 32 bit interpreter gives 0 in the low 16 bits for a 16 bit bswap (what the processors do)
  RunCase(False, 'SetRect five arguments signed',
    [$6A,$0A,$6A,$08,$6A,$FE,$6A,$FC,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$FC,$75,$21,$83,$3D,$64,$20,$40,$00,$FE,$75,$18,$83,$3D,$68,$20,$40,$00,$08,$75,$0F,$83,$3D,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'SetRect', 'user32.dll');
  RunCase(False, 'SetRectEmpty clears all coordinates',
    [$C7,$05,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$6C,$20,$40,$00,$0A,$00,$00,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$00,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$00,$75,$0F,$83,$3D,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'SetRectEmpty', 'user32.dll');
  RunCase(False, 'CopyRect copies signed values',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$FC,$75,$21,$83,$3D,$64,$20,$40,$00,$FE,$75,$18,$83,$3D,$68,$20,$40,$00,$08,$75,$0F,$83,$3D,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'CopyRect', 'user32.dll');
  RunCase(False, 'CopyRect source aliases destination',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$68,$20,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$20,$20,$40,$00,$FC,$75,$21,$83,$3D,$24,$20,$40,$00,$FE,$75,$18,$83,$3D,$28,$20,$40,$00,$08,$75,$0F,$83,$3D,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'CopyRect', 'user32.dll');
  RunCase(False, 'EqualRect same coords',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$44,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$48,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$0A,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'EqualRect', 'user32.dll');
  RunCase(False, 'EqualRect different coords',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'EqualRect', 'user32.dll');
  RunCase(False, 'EqualRect different empty coords',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'EqualRect', 'user32.dll');
  RunCase(False, 'IsRectEmpty positive dimensions',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(False, 'IsRectEmpty zero width',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(False, 'IsRectEmpty inverted height',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$FE,$FF,$FF,$FF,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(False, 'PtInRect inside',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$00,$6A,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'PtInRect left top',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$FE,$6A,$FC,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'PtInRect right edge',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$00,$6A,$08,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'PtInRect bottom edge',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$0A,$6A,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'PtInRect outside negative',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$FE,$6A,$FB,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'PtInRect empty rectangle',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$6A,$04,$6A,$04,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(False, 'OffsetRect signed delta',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$FC,$6A,$03,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$20,$20,$40,$00,$FF,$75,$21,$83,$3D,$24,$20,$40,$00,$FA,$75,$18,$83,$3D,$28,$20,$40,$00,$0B,$75,$0F,$83,$3D,$2C,$20,$40,$00,$06,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'OffsetRect', 'user32.dll');
  RunCase(False, 'OffsetRect overflow rejected unchanged',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$00,$68,$FF,$FF,$FF,$7F,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$00,$75,$2A,$83,$3D,$20,$20,$40,$00,$FC,$75,$21,$83,$3D,$24,$20,$40,$00,$FE,$75,$18,$83,$3D,$28,$20,$40,$00,$08,$75,$0F,$83,$3D,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'OffsetRect', 'user32.dll');
  RunCase(False, 'InflateRect expands and shrinks',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$FF,$6A,$02,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$20,$20,$40,$00,$FA,$75,$21,$83,$3D,$24,$20,$40,$00,$FF,$75,$18,$83,$3D,$28,$20,$40,$00,$0A,$75,$0F,$83,$3D,$2C,$20,$40,$00,$09,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'InflateRect', 'user32.dll');
  RunCase(False, 'InflateRect overflow rejected unchanged',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$6A,$00,$68,$FF,$FF,$FF,$7F,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$00,$75,$2A,$83,$3D,$20,$20,$40,$00,$FC,$75,$21,$83,$3D,$24,$20,$40,$00,$FE,$75,$18,$83,$3D,$28,$20,$40,$00,$08,$75,$0F,$83,$3D,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'InflateRect', 'user32.dll');
  RunCase(False, 'IntersectRect overlap',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$02,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$08,$75,$0F,$83,$3D,$6C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(False, 'IntersectRect source destination alias',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$20,$20,$40,$00,$02,$75,$21,$83,$3D,$24,$20,$40,$00,$00,$75,$18,$83,$3D,$28,$20,$40,$00,$08,$75,$0F,$83,$3D,$2C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(False, 'IntersectRect touching edges',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$6C,$20,$40,$00,$0A,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$00,$75,$2A,$83,$3D,$60,$20,$40,$00,$00,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$00,$75,$0F,$83,$3D,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(False, 'IntersectRect invalid input rectangle',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$6C,$20,$40,$00,$0A,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$00,$75,$2A,$83,$3D,$60,$20,$40,$00,$00,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$00,$75,$0F,$83,$3D,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(False, 'UnionRect overlap',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$FC,$75,$21,$83,$3D,$64,$20,$40,$00,$FE,$75,$18,$83,$3D,$68,$20,$40,$00,$0C,$75,$0F,$83,$3D,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(False, 'UnionRect first empty',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$04,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$02,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$0C,$75,$0F,$83,$3D,$6C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(False, 'UnionRect second empty',
    [$C7,$05,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$08,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$01,$75,$2A,$83,$3D,$60,$20,$40,$00,$FC,$75,$21,$83,$3D,$64,$20,$40,$00,$FE,$75,$18,$83,$3D,$68,$20,$40,$00,$08,$75,$0F,$83,$3D,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(False, 'UnionRect both empty',
    [$C7,$05,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$05,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$05,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$05,$6C,$20,$40,$00,$0A,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$83,$F8,$00,$75,$2A,$83,$3D,$60,$20,$40,$00,$00,$75,$21,$83,$3D,$64,$20,$40,$00,$00,$75,$18,$83,$3D,$68,$20,$40,$00,$00,$75,$0F,$83,$3D,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(False, 'CompareFileTime earlier',
    [$C7,$05,$20,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$05,$24,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$01,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(False, 'CompareFileTime equal',
    [$C7,$05,$20,$20,$40,$00,$7B,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$7B,$00,$00,$00,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(False, 'CompareFileTime later',
    [$C7,$05,$20,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$01,$00,$00,$00,$C7,$05,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$05,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(False, 'CompareFileTime unsigned high bit',
    [$C7,$05,$20,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$24,$20,$40,$00,$00,$00,$00,$80,$C7,$05,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$40,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$05,$44,$20,$40,$00,$FF,$FF,$FF,$7F,$C7,$05,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$05,$4C,$20,$40,$00,$00,$00,$00,$00,$68,$40,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(False, 'CompareFileTime kernelbase',
    [$68,$20,$20,$40,$00,$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esExit, 'CompareFileTime', 'kernelbase.dll');
  RunCase(False, 'CompareFileTime unmapped address',
    [$68,$20,$20,$40,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'CompareFileTime', 'kernel32.dll');
  RunCase(False, 'CompareFileTime wrong module',
    [$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'CompareFileTime', 'ntdll.dll');
  RunCase(False, 'Rect without dll suffix',
    [$68,$20,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'IsRectEmpty', 'user32');
  RunCase(False, 'Rect wrong core module before invalid pointer',
    [$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'IsRectEmpty', 'kernel32.dll');
  RunCase(False, 'Rect wrong external module before invalid pointer',
    [$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'IsRectEmpty', 'example.dll');
  RunCase(False, 'Other user32 API remains unknown',
    [$6A,$00,$6A,$00,$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esUnknownApi, 'MessageBoxA', 'user32.dll');
  RunCase(False, 'Null rect buffer',
    [$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'IsRectEmpty', 'user32.dll');
  RunCase(False, 'Unmapped rect buffer',
    [$68,$00,$50,$34,$12,$68,$60,$20,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'CopyRect', 'user32.dll');
  RunCase(False, 'Read rect crossing mapped readable pages',
    [$68,$FE,$2F,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(False, 'Write rect crossing RW RO leaves both pages unchanged',
    [$68,$FE,$2F,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll', True);
  RunCase(False, 'Write rect to RX',
    [$68,$80,$10,$40,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll');
  RunCase(False, 'Write rect span overflow',
    [$6A,$F8,$FF,$15,$00,$12,$40,$00,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll');
  RunCase(False, 'CreateFileA rejects null virtual path',
    [$6A,$00,$6A,$00,$6A,$00,$6A,$00,$6A,$00,$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $FFFFFFFF, esExit, 'CreateFileA', 'kernel32.dll');
  RunCase(False, 'connect remains denied',
    [$6A,$00,$6A,$00,$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'connect', 'ws2_32.dll');
  RunCase(False, 'VirtualProtectEx remains denied',
    [$6A,$00,$6A,$00,$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'VirtualProtectEx', 'kernel32.dll');
  RunCase(False, 'NtAllocateVirtualMemory remains denied',
    [$6A,$00,$6A,$00,$6A,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], $0, esPolicyDenied, 'NtAllocateVirtualMemory', 'ntdll.dll');
end;

procedure Test64;
begin
  RunCase(True, 'shld word immediate 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$01,$C3], $76541357);
  RunCase(True, 'shld word CL 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$01,$66,$0F,$A5,$D0,$C3], $76541357);
  RunCase(True, 'shld word immediate 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$04,$C3], $76549ABC);
  RunCase(True, 'shld word CL 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$04,$66,$0F,$A5,$D0,$C3], $76549ABC);
  RunCase(True, 'shld word immediate 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$08,$C3], $7654ABCD);
  RunCase(True, 'shld word CL 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$08,$66,$0F,$A5,$D0,$C3], $7654ABCD);
  RunCase(True, 'shld word immediate 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$0F,$C3], $7654E6F7);
  RunCase(True, 'shld word CL 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$0F,$66,$0F,$A5,$D0,$C3], $7654E6F7);
  RunCase(True, 'shld word immediate 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$10,$C3], $7654CDEF);
  RunCase(True, 'shld word CL 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$10,$66,$0F,$A5,$D0,$C3], $7654CDEF);
  RunCase(True, 'shld masked zero retains flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'shld word undefined 17 refused',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$D0,$11,$C3], $0, esBadInstruction);
  RunCase(True, 'shld word memory destination',
    [$C7,$04,$25,$00,$20,$40,$00,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$A4,$14,$25,$00,$20,$40,$00,$08,$8B,$04,$25,$00,$20,$40,$00,$C3], $7654ABCD);
  RunCase(True, 'shrd word immediate 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$01,$C3], $7654C4D5);
  RunCase(True, 'shrd word CL 1',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$01,$66,$0F,$AD,$D0,$C3], $7654C4D5);
  RunCase(True, 'shrd word immediate 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$04,$C3], $7654F89A);
  RunCase(True, 'shrd word CL 4',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$04,$66,$0F,$AD,$D0,$C3], $7654F89A);
  RunCase(True, 'shrd word immediate 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$08,$C3], $7654EF89);
  RunCase(True, 'shrd word CL 8',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$08,$66,$0F,$AD,$D0,$C3], $7654EF89);
  RunCase(True, 'shrd word immediate 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$0F,$C3], $76549BDF);
  RunCase(True, 'shrd word CL 15',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$0F,$66,$0F,$AD,$D0,$C3], $76549BDF);
  RunCase(True, 'shrd word immediate 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$10,$C3], $7654CDEF);
  RunCase(True, 'shrd word CL 16',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$B1,$10,$66,$0F,$AD,$D0,$C3], $7654CDEF);
  RunCase(True, 'shrd masked zero retains flags',
    [$68,$D5,$08,$00,$00,$9D,$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$20,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'shrd word undefined 17 refused',
    [$B8,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$D0,$11,$C3], $0, esBadInstruction);
  RunCase(True, 'shrd word memory destination',
    [$C7,$04,$25,$00,$20,$40,$00,$AB,$89,$54,$76,$BA,$EF,$CD,$00,$00,$66,$0F,$AC,$14,$25,$00,$20,$40,$00,$08,$8B,$04,$25,$00,$20,$40,$00,$C3], $7654EF89);
  RunCase(True, 'SHLD word count one defined flags',
    [$B8,$00,$80,$00,$00,$BA,$00,$80,$00,$00,$66,$0F,$A4,$D0,$01,$9C,$58,$25,$C5,$08,$00,$00,$C3], $801);
  RunCase(True, 'SHRD word count one defined flags',
    [$B8,$01,$00,$00,$00,$BA,$01,$00,$00,$00,$66,$0F,$AC,$D0,$01,$9C,$58,$25,$C5,$08,$00,$00,$C3], $885);
  RunCase(True, 'LAHF reserved bits and preserved register',
    [$68,$D5,$08,$00,$00,$9D,$B8,$78,$56,$34,$12,$9F,$C3], $1234D778);
  RunCase(True, 'SAHF preserves overflow and sets arithmetic flags',
    [$68,$00,$08,$00,$00,$9D,$B8,$00,$D5,$00,$00,$9E,$9C,$58,$25,$D5,$08,$00,$00,$C3], $8D5);
  RunCase(True, 'SAHF clears arithmetic flags but not overflow',
    [$68,$D5,$08,$00,$00,$9D,$B8,$00,$2A,$00,$00,$9E,$9C,$58,$25,$D5,$08,$00,$00,$C3], $800);
  RunCase(True, 'BSWAP dword normal',
    [$B8,$EF,$CD,$AB,$89,$0F,$C8,$C3], $EFCDAB89);
  RunCase(True, 'BSWAP word undefined refused',
    [$B8,$78,$56,$34,$12,$66,$0F,$C8,$C3], $0, esBadInstruction);
  RunCase(True, 'LAHF preserves upper 48 bits',
    [$68,$D5,$08,$00,$00,$9D,$48,$B8,$F0,$DE,$BC,$9A,$78,$56,$34,$12,$9F,$C3], $123456789ABCD7F0);
  RunCase(True, 'BSWAP dword zero extends',
    [$48,$B8,$EF,$CD,$AB,$89,$78,$56,$34,$12,$0F,$C8,$C3], $EFCDAB89);
  RunCase(True, 'BSWAP qword normal',
    [$48,$B8,$EF,$CD,$AB,$89,$78,$56,$34,$12,$48,$0F,$C8,$C3], UInt64($EFCDAB8978563412));
  RunCase(True, 'SHLD word extended register',
    [$49,$BA,$AB,$89,$66,$55,$44,$33,$22,$11,$49,$C7,$C3,$EF,$CD,$00,$00,$66,$45,$0F,$A4,$DA,$08,$4C,$89,$D0,$C3], $112233445566ABCD);
  RunCase(True, 'SetRect five arguments signed',
    [$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$FC,$FF,$FF,$FF,$49,$C7,$C0,$FE,$FF,$FF,$FF,$49,$C7,$C1,$08,$00,$00,$00,$C7,$44,$24,$20,$0A,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'SetRect', 'user32.dll');
  RunCase(True, 'SetRectEmpty clears all coordinates',
    [$C7,$04,$25,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$6C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$00,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$00,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'SetRectEmpty', 'user32.dll');
  RunCase(True, 'CopyRect copies signed values',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'CopyRect', 'user32.dll');
  RunCase(True, 'CopyRect source aliases destination',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'CopyRect', 'user32.dll');
  RunCase(True, 'EqualRect same coords',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$44,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$48,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'EqualRect', 'user32.dll');
  RunCase(True, 'EqualRect different coords',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'EqualRect', 'user32.dll');
  RunCase(True, 'EqualRect different empty coords',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'EqualRect', 'user32.dll');
  RunCase(True, 'IsRectEmpty positive dimensions',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(True, 'IsRectEmpty zero width',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(True, 'IsRectEmpty inverted height',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$FE,$FF,$FF,$FF,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(True, 'PtInRect inside',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'PtInRect left top',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$BA,$FC,$FF,$FF,$FF,$FE,$FF,$FF,$FF,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'PtInRect right edge',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$08,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'PtInRect bottom edge',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$BA,$00,$00,$00,$00,$0A,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'PtInRect outside negative',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$BA,$FB,$FF,$FF,$FF,$FE,$FF,$FF,$FF,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'PtInRect empty rectangle',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$BA,$04,$00,$00,$00,$04,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'PtInRect', 'user32.dll');
  RunCase(True, 'OffsetRect signed delta',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$03,$00,$00,$00,$49,$C7,$C0,$FC,$FF,$FF,$FF,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$FF,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$FA,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$0B,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$06,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'OffsetRect', 'user32.dll');
  RunCase(True, 'OffsetRect overflow rejected unchanged',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$FF,$FF,$FF,$7F,$49,$C7,$C0,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$00,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'OffsetRect', 'user32.dll');
  RunCase(True, 'InflateRect expands and shrinks',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$02,$00,$00,$00,$49,$C7,$C0,$FF,$FF,$FF,$FF,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$FA,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$FF,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$0A,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$09,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'InflateRect', 'user32.dll');
  RunCase(True, 'InflateRect overflow rejected unchanged',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$FF,$FF,$FF,$7F,$49,$C7,$C0,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$00,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'InflateRect', 'user32.dll');
  RunCase(True, 'IntersectRect overlap',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$02,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(True, 'IntersectRect source destination alias',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$20,$20,$40,$00,$02,$75,$24,$83,$3C,$25,$24,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$28,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$2C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(True, 'IntersectRect touching edges',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$6C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$00,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$00,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$00,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(True, 'IntersectRect invalid input rectangle',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$6C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$00,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$00,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$00,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'IntersectRect', 'user32.dll');
  RunCase(True, 'UnionRect overlap',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$0C,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(True, 'UnionRect first empty',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$02,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$0C,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$04,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$02,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$0C,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$04,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(True, 'UnionRect second empty',
    [$C7,$04,$25,$20,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$28,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$0A,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$08,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$01,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$FC,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$FE,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$08,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$0A,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(True, 'UnionRect both empty',
    [$C7,$04,$25,$20,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$04,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$60,$20,$40,$00,$FC,$FF,$FF,$FF,$C7,$04,$25,$64,$20,$40,$00,$FE,$FF,$FF,$FF,$C7,$04,$25,$68,$20,$40,$00,$08,$00,$00,$00,$C7,$04,$25,$6C,$20,$40,$00,$0A,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$49,$C7,$C0,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$83,$F8,$00,$75,$2E,$83,$3C,$25,$60,$20,$40,$00,$00,$75,$24,$83,$3C,$25,$64,$20,$40,$00,$00,$75,$1A,$83,$3C,$25,$68,$20,$40,$00,$00,$75,$10,$83,$3C,$25,$6C,$20,$40,$00,$00,$75,$06,$B8,$34,$12,$00,$00,$C3,$B8,$AD,$DE,$00,$00,$C3], $1234, esExit, 'UnionRect', 'user32.dll');
  RunCase(True, 'CompareFileTime earlier',
    [$C7,$04,$25,$20,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$04,$25,$24,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$01,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $FFFFFFFF, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(True, 'CompareFileTime equal',
    [$C7,$04,$25,$20,$20,$40,$00,$7B,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$7B,$00,$00,$00,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(True, 'CompareFileTime later',
    [$C7,$04,$25,$20,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$01,$00,$00,$00,$C7,$04,$25,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$04,$25,$44,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(True, 'CompareFileTime unsigned high bit',
    [$C7,$04,$25,$20,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$24,$20,$40,$00,$00,$00,$00,$80,$C7,$04,$25,$28,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$2C,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$40,$20,$40,$00,$FF,$FF,$FF,$FF,$C7,$04,$25,$44,$20,$40,$00,$FF,$FF,$FF,$7F,$C7,$04,$25,$48,$20,$40,$00,$00,$00,$00,$00,$C7,$04,$25,$4C,$20,$40,$00,$00,$00,$00,$00,$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$40,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'CompareFileTime', 'kernel32.dll');
  RunCase(True, 'CompareFileTime kernelbase',
    [$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$48,$C7,$C2,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esExit, 'CompareFileTime', 'kernelbase.dll');
  RunCase(True, 'CompareFileTime unmapped address',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'CompareFileTime', 'kernel32.dll');
  RunCase(True, 'CompareFileTime wrong module',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'CompareFileTime', 'ntdll.dll');
  RunCase(True, 'Rect without dll suffix',
    [$48,$83,$EC,$28,$48,$C7,$C1,$20,$20,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'IsRectEmpty', 'user32');
  RunCase(True, 'Rect wrong core module before invalid pointer',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'IsRectEmpty', 'kernel32.dll');
  RunCase(True, 'Rect wrong external module before invalid pointer',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'IsRectEmpty', 'example.dll');
  RunCase(True, 'Other user32 API remains unknown',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$49,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esUnknownApi, 'MessageBoxA', 'user32.dll');
  RunCase(True, 'Null rect buffer',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'IsRectEmpty', 'user32.dll');
  RunCase(True, 'Unmapped rect buffer',
    [$48,$83,$EC,$28,$48,$C7,$C1,$60,$20,$40,$00,$48,$C7,$C2,$00,$50,$34,$12,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'CopyRect', 'user32.dll');
  RunCase(True, 'Read rect crossing mapped readable pages',
    [$48,$83,$EC,$28,$48,$C7,$C1,$FE,$2F,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $1, esExit, 'IsRectEmpty', 'user32.dll');
  RunCase(True, 'Write rect crossing RW RO leaves both pages unchanged',
    [$48,$83,$EC,$28,$48,$C7,$C1,$FE,$2F,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll', True);
  RunCase(True, 'Write rect to RX',
    [$48,$83,$EC,$28,$48,$C7,$C1,$80,$10,$40,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll');
  RunCase(True, 'Write rect span overflow',
    [$48,$83,$EC,$28,$48,$B9,$F8,$FF,$FF,$FF,$FF,$7F,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esMemoryProtection, 'SetRectEmpty', 'user32.dll');
  RunCase(True, 'CreateFileA rejects null virtual path',
    [$48,$83,$EC,$38,$31,$C9,$31,$D2,$45,$31,$C0,$45,$31,$C9,$48,$C7,$44,$24,$20,$00,$00,$00,$00,$48,$C7,$44,$24,$28,$00,$00,$00,$00,$48,$C7,$44,$24,$30,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$38,$C3], High(UInt64), esExit, 'CreateFileA', 'kernel32.dll');
  RunCase(True, 'connect remains denied',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$49,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'connect', 'ws2_32.dll');
  RunCase(True, 'VirtualProtectEx remains denied',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$49,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'VirtualProtectEx', 'kernel32.dll');
  RunCase(True, 'NtAllocateVirtualMemory remains denied',
    [$48,$83,$EC,$28,$48,$C7,$C1,$00,$00,$00,$00,$48,$C7,$C2,$00,$00,$00,$00,$49,$C7,$C0,$00,$00,$00,$00,$49,$C7,$C1,$00,$00,$00,$00,$FF,$14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], $0, esPolicyDenied, 'NtAllocateVirtualMemory', 'ntdll.dll');
end;

begin
  Checks := 0;
  Test32;
  Test64;
  WriteLn('TOTAL: ', Checks, ' checks passed');
end.
