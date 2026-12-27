// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuLoaderValidationTests;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$R+}{$Q-}
uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;

const
  PE = $80;
  Opt = PE + 24;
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

function DirectoryAt(X64: Boolean): Integer;
begin
  if X64 then Result := Opt + 112 else Result := Opt + 96;
end;

function Fixture(X64, WithImport: Boolean): TBytes;
var Sec, Dir, Elem: Integer;
begin
  Result := nil;
  SetLength(Result, $800);
  Put(Result, 0, 2, $5A4D);
  Put(Result, $3C, 4, PE);
  Put(Result, PE, 4, $4550);
  Put(Result, PE + 6, 2, 1);
  Put(Result, PE + 22, 2, $2002);
  if X64 then
  begin
    Put(Result, PE + 4, 2, $8664);
    Put(Result, PE + 20, 2, $F0);
    Put(Result, Opt, 2, $20B);
    Put(Result, Opt + 24, 8, $140000000);
    Elem := 8;
  end
  else
  begin
    Put(Result, PE + 4, 2, $14C);
    Put(Result, PE + 20, 2, $E0);
    Put(Result, Opt, 2, $10B);
    Put(Result, Opt + 28, 4, $400000);
    Elem := 4;
  end;
  Sec := SectionAt(X64);
  Dir := DirectoryAt(X64);
  Put(Result, Dir - 4, 4, 16);
  Put(Result, Opt + 16, 4, $1000);
  Put(Result, Opt + 32, 4, $1000);
  Put(Result, Opt + 36, 4, $200);
  Put(Result, Opt + 56, 4, $2000);
  Put(Result, Opt + 60, 4, $200);
  TextAt(Result, Sec, '.text');
  Put(Result, Sec + 8, 4, $600);
  Put(Result, Sec + 12, 4, $1000);
  Put(Result, Sec + 16, 4, $600);
  Put(Result, Sec + 20, 4, $200);
  Put(Result, Sec + 36, 4, $60000020);
  Result[$200] := $C3; // return, no native execution
  if WithImport then
  begin
    Put(Result, Dir + 8, 4, $1100);
    Put(Result, Dir + 12, 4, 40);
    Put(Result, $300, 4, $1180);
    Put(Result, $30C, 4, $1140);
    Put(Result, $310, 4, $1200);
    TextAt(Result, $340, 'kernel32.dll');
    Put(Result, $380, Elem, $1240);
    Put(Result, $400, Elem, $1240);
    TextAt(Result, $442, 'GetTickCount');
  end;
end;

function TwoSections(X64: Boolean): TBytes;
var S: Integer;
begin
  Result := Fixture(X64, False);
  SetLength(Result, $A00);
  Put(Result, PE + 6, 2, 2);
  Put(Result, Opt + 56, 4, $3000);
  S := SectionAt(X64) + 40;
  TextAt(Result, S, '.data');
  Put(Result, S + 8, 4, $200);
  Put(Result, S + 12, 4, $2000);
  Put(Result, S + 16, 4, $200);
  Put(Result, S + 20, 4, $800);
  Put(Result, S + 36, 4, $C0000040);
  Result[$800] := 42;
end;

function BulkImports(X64: Boolean; Unique: Boolean): TBytes;
var D, S, Elem, I, J, Count, Src, Dst: Integer;
    OrdinalFlag, Value: UInt64;
begin
  Result := Fixture(X64, False);
  SetLength(Result, $40200);
  S := SectionAt(X64);
  D := DirectoryAt(X64);
  Put(Result, Opt + 56, 4, $41000);
  Put(Result, S + 8, 4, $40000);
  Put(Result, S + 16, 4, $40000);
  Put(Result, D + 8, 4, $1100);
  Put(Result, D + 12, 4, 80);
  TextAt(Result, $400, 'kernel32.dll');
  if X64 then begin Elem := 8; OrdinalFlag := UInt64($8000000000000000); end
  else begin Elem := 4; OrdinalFlag := $80000000; end;
  for I := 0 to 2 do
  begin
    Src := $3000 + I * $6000;
    Dst := $18000 + I * $6000;
    Put(Result, $300 + 20 * I, 4, Src);
    Put(Result, $30C + 20 * I, 4, $1200);
    Put(Result, $310 + 20 * I, 4, Dst);
    Count := 3000;
    for J := 0 to Count - 1 do
    begin
      if Unique then Value := OrdinalFlag or UInt64(1 + I * 3000 + J)
      else Value := OrdinalFlag or 1;
      Put(Result, Src - $E00 + J * Elem, Elem, Value);
    end;
  end;
end;

procedure TestArch(X64: Boolean);
var
  B, Base: TBytes;
  L: TEmuLimits;
  R: TEmuResult;
  A, Note: string;
  Stop: TEmuStop;
  Ok, Consistent: Boolean;
  S, D, I, J, O, Elem: Integer;
  Seed: Cardinal;
  procedure Run;
  begin
    if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  end;
  function HasLog(const Detail: string): Boolean;
  var K: Integer;
  begin
    for K := 0 to High(R.ApiLog) do if Pos(Detail, R.ApiLog[K]) <> 0 then Exit(True);
    Result := False;
  end;
  procedure Reject(const Title, Detail: string; Expected: TEmuStop = esInvalidImage);
  begin
    Run;
    Check((not Ok) and (R.Stop = Expected) and (R.Steps = 0) and
      (Length(R.Image) = 0) and (Length(R.Imports) = 0) and
      (Pos(Detail, R.Note) <> 0), A + Title + ' [' + R.Note + ']');
  end;
begin
  if X64 then begin A := 'x64 '; Elem := 8; end else begin A := 'x86 '; Elem := 4; end;
  L := EmuDefaultLimits;
  L.MaxSteps := 8;
  L.MaxMilliseconds := 1000;
  S := SectionAt(X64);
  D := DirectoryAt(X64);
  Base := Fixture(X64, False);
  B := Copy(Base); Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $2000) and (R.Image[$1000] = $C3), A + 'valid PE return');
  B := TwoSections(X64); Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $3000) and (R.Image[$2000] = 42), A + 'valid nonoverlapping sections');
  B := Fixture(X64, True); Run;
  Check((R.Stop = esExit) and (Length(R.Imports) = 1) and (R.Imports[0].Name = 'GetTickCount') and
    (R.Imports[0].SlotRVA = $1200), A + 'valid staged import');
  B := Fixture(X64, True); Put(B, $300, 4, 0); Run;
  Check((R.Stop = esExit) and (Length(R.Imports) = 1) and (R.Imports[0].SlotRVA = $1200), A + 'valid shared lookup/IAT');
  B := TwoSections(X64); Put(B, S + 40 + 16, 4, 0); Put(B, S + 40 + 20, 4, 0); Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $3000) and (R.Image[$2000] = 0), A + 'valid zero-filled data section');
  B := Copy(Base); Put(B, S + 16, 4, $5FF); B[$7FE] := $42; Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $2000) and (R.Image[$15FE] = $42) and
    (R.Image[$15FF] = 0) and HasLog('noncanonical raw alignment'), A + 'bounded nonaligned raw size');
  B := Copy(Base); Put(B, S + 20, 4, $201); Put(B, S + 16, 4, $5FF); B[$201] := $C3; Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $2000) and (R.Image[$1000] = $C3) and
    HasLog('noncanonical raw alignment'), A + 'bounded nonaligned raw offset');
  B := Copy(Base); Put(B, S + 8, 4, $401); SetLength(B, $601); B[$600] := $42; Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $2000) and (R.Image[$1400] = $42) and
    (R.Image[$1401] = 0) and HasLog('omitted raw alignment padding'), A + 'omitted physical padding only');
  B := Copy(Base); Put(B, S + 8, 4, $401); SetLength(B, $600); B[$5FF] := $7B; Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $2000) and (R.Image[$13FF] = $7B) and
    (R.Image[$1400] = 0) and HasLog('raw section clipped at EOF'), A + 'truncated logical byte zero-filled and logged');
  B := TwoSections(X64); SetLength(B, $800); Run;
  Check((R.Stop = esExit) and (Length(R.Image) = $3000) and (R.Image[$2000] = 0) and
    HasLog('raw section clipped at EOF'), A + 'non-entry section at EOF zero-filled');
  B := Copy(Base); Put(B, S + 20, 4, $801); Reject('raw section starts beyond EOF', 'raw section');
  B := Copy(Base); Put(B, S + 16, 4, $2000); SetLength(B, $600); Reject('truncation cannot bypass image bounds', 'virtual section');
  B := Copy(Base); Put(B, S + 8, 4, $401); SetLength(B, $601); Put(B, Opt + 16, 4, $1401);
  Reject('entry in absent physical padding', 'executable section');
  B := Fixture(X64, True); Put(B, D + 12, 4, $200); Run;
  Check((R.Stop = esExit) and (Length(R.Imports) = 1) and (R.Imports[0].SlotRVA = $1200) and
    HasLog('outside consumed descriptors'), A + 'IAT inside directory extent but outside actual descriptors');
  // NativeLens change: raw data below SizeOfHeaders is accepted (packers do that on purpose, the bytes are only read from the file); a warning is written instead
  B := Copy(Base); SetLength(B, 63); Reject('truncated DOS header', 'DOS');
  B := Copy(Base); Put(B, $3C, 4, $FFFFFFFF); Reject('overflowing PE pointer', 'PE header offset');
  B := Copy(Base); Put(B, PE + 4, 2, 0); Reject('wrong machine', 'machine');
  B := Copy(Base); Put(B, PE + 20, 2, $FFFF); Reject('truncated optional header', 'optional header');
  B := Copy(Base); Put(B, D - 4, 4, 17); Reject('directory count overflow', 'data directories');
  B := Copy(Base); Put(B, PE + 6, 2, 97); Reject('section count cap', 'section table');
  B := Copy(Base); Put(B, Opt + 60, 4, $100); Reject('headers do not cover section table', 'SizeOfHeaders');
  B := Copy(Base); Put(B, Opt + 60, 4, $1000); Reject('headers past EOF', 'SizeOfHeaders');
  B := Copy(Base); Put(B, Opt + 32, 4, $600); Reject('invalid alignment', 'alignment');
  B := Copy(Base); Put(B, S + 20, 4, $400); B[$400] := $C3; B[$7FF] := $6A; Run;
  Check((R.Stop = esExit) and (R.Image[$1000] = $C3) and (R.Image[$13FF] = $6A) and
    (R.Image[$1400] = 0) and HasLog('raw section clipped at EOF'), A + 'nonzero raw offset clipped and copied exactly');
  B := Copy(Base); Put(B, S + 20, 4, $FFFFFE00); Reject('raw section arithmetic overflow', 'raw section');
  B := Copy(Base); Put(B, S + 12, 4, 0); Reject('section overlays headers', 'virtual section');
  B := Copy(Base); Put(B, S + 8, 4, $FFFFFFFF); Reject('oversized virtual section', 'virtual section');
  B := Copy(Base); Put(B, S + 8, 4, 0); Reject('raw section cannot be silently discarded', 'supported virtual size');
  B := TwoSections(X64); Put(B, S + 40 + 12, 4, $1000); Reject('virtual section overlap', 'overlapping sections');
  B := TwoSections(X64); Put(B, S + 40 + 20, 4, $200); Reject('raw section overlap', 'overlapping sections');
  B := Copy(Base); Put(B, S + 36, 4, $40000040); Reject('nonexecutable entry section', 'executable section');
  B := Copy(Base); Put(B, Opt + 16, 4, $1700); Reject('entry in zero-fill gap', 'executable section');
  B := Copy(Base); Put(B, Opt + 56, 4, $20000000); Reject('image size budget', 'analysis limit', esResourceLimit);
  L.MaxMemoryBytes := $3000;
  B := Copy(Base); Reject('setup memory budget', 'memory budget', esResourceLimit);
  L := EmuDefaultLimits;
  L.MaxSteps := 8; L.MaxMilliseconds := 1000;
  B := Fixture(X64, True); Put(B, D + 12, 4, 0); Reject('half-present import directory', 'import directory span');
  B := Fixture(X64, True); Put(B, D + 8, 4, $1800); Reject('import directory in zero-fill gap', 'not file-backed');
  B := Fixture(X64, True); Put(B, D + 12, 4, 20); Reject('missing descriptor terminator', 'missing terminator');
  B := Fixture(X64, True); Put(B, $30C, 4, 0); Reject('malformed descriptor terminator', 'descriptor terminator');
  B := Fixture(X64, True); Put(B, $310, 4, $100); Run;
  Check((R.Stop = esExit) and R.ImportsTruncated and (Length(R.Imports) = 0) and
    (R.Image[$100] = B[$100]) and HasLog('skipped; no IAT patch'), A + 'header-targeting IAT descriptor skipped without write');
  B := Fixture(X64, True); Put(B, $300, 4, $FFFFFFFF); Run;
  Check((R.Stop = esExit) and R.ImportsTruncated and (Length(R.Imports) = 0) and
    (R.Image[$1200] = B[$400]) and HasLog('skipped; no IAT patch'), A + 'out-of-image lookup skipped');
  B := Fixture(X64, True); Put(B, $310, 4, $2000); Run;
  Check((R.Stop = esExit) and R.ImportsTruncated and (Length(R.Imports) = 0) and
    HasLog('skipped; no IAT patch'), A + 'out-of-image destination skipped');
  B := Fixture(X64, True); SetLength(B, $1200); Put(B, S + 8, 4, $1000); Put(B, S + 16, 4, $1000);
  Put(B, $300, 4, $2000 - Elem); Put(B, Length(B) - Elem, Elem, $1240); Run;
  Check((R.Stop = esExit) and R.ImportsTruncated and (Length(R.Imports) = 0) and
    (R.Diagnostics.ApiSymbols = 0) and (R.Image[$1200] = B[$400]) and
    HasLog('skipped; no IAT patch'), A + 'late thunk overflow rolls back whole descriptor');
  B := Fixture(X64, True); Put(B, D + 12, 4, 60); Put(B, $310, 4, $100);
  Put(B, $314, 4, $1180); Put(B, $320, 4, $1140); Put(B, $324, 4, $1200); Run;
  Check((R.Stop = esExit) and R.ImportsTruncated and (Length(R.Imports) = 1) and
    (R.Imports[0].Name = 'GetTickCount') and HasLog('skipped; no IAT patch'), A + 'valid descriptor following skipped one still resolved');
  B := Fixture(X64, True); Put(B, $310, 4, $100); Put(B, D + 12, 4, 20);
  Reject('skipped descriptor does not bypass terminator requirement', 'missing terminator');
  B := Fixture(X64, True); Put(B, $310, 4, $1114); Reject('IAT targets descriptor table', 'overlaps descriptor');
  B := Fixture(X64, True); B[$340] := 0; Reject('empty import module', 'empty import module');
  B := Fixture(X64, True); B[$442] := 0; Reject('empty import function', 'empty import function');
  B := Fixture(X64, True); Put(B, $30C, 4, $1300);
  for I := $500 to $5FF do B[I] := Ord('a');
  Reject('oversized unterminated import name', 'oversized import name');
  B := BulkImports(X64, False); Reject('aggregate import work cap', 'import slot limit', esResourceLimit);
  B := BulkImports(X64, True); Reject('API lookup or unique symbol cap', 'limit', esResourceLimit);
  if X64 then
  begin
    B := Copy(Base); Put(B, $3C, 4, $FFFFFFFF);
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check((not Ok) and (R.Stop = esInvalidImage) and (Length(R.Image) = 0), A + 'routine entry uses preflight');
    Ok := Emu64Capture(B, L, R);
    Check((not Ok) and (R.Stop = esInvalidImage) and (Length(R.Captures) = 0), A + 'capture entry uses preflight');
  end;
  // Deterministic header-only mutations; do not execute mutated input.
  Seed := $0BADF00D;
  Consistent := True;
  for I := 1 to 2048 do
  begin
    B := Copy(Base);
    for J := 1 to 3 do
    begin
      Seed := Cardinal((UInt64(Seed) * 1664525 + 1013904223) and UInt64($FFFFFFFF));
      O := Integer((Seed shr 8) and $1FF);
      Seed := Cardinal((UInt64(Seed) * 1664525 + 1013904223) and UInt64($FFFFFFFF));
      B[O] := B[O] xor Byte((Seed shr 24) or 1);
    end;
    Ok := EmuValidateImage(B, X64, L, Stop, Note);
    if Ok then Consistent := Consistent and (Stop = esNone) and (Note = '')
    else Consistent := Consistent and (Stop in [esInvalidImage, esResourceLimit]) and (Note <> '');
  end;
  Check(Consistent, A + '2048 deterministic header mutations, consistent validation result');
end;

begin
  try
    Emu64ModuleDir := '';
    TestArch(False);
    TestArch(True);
    WriteLn('TOTAL: ', Checks, ' checks passed (including 4096 header mutations)');
  except
    on E: Exception do
    begin
      WriteLn(E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
