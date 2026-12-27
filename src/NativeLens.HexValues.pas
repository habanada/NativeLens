// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexValues;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The data inspector of the hex editor: what the bytes at one place mean as numbers, floats (also 16 bit), bits, text (ASCII, UTF-8, UTF-16, UTF-32), a GUID, dates (Unix,
// FILETIME, DOS) and variable length numbers (ULEB128, SLEB128), little or big endian, and the way back: a text typed by the person becomes the bytes of a value, so that a row
// can be edited. No window code: the hex window, Auto and the DLL use the same functions.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  THexValueRow = record
    // the name in the list ("Int32", "GUID" ...)
    Name: string;
    // the value as text, '-' when the bytes are not enough
    Text: string;
    // the kind that ParseHexValue takes (i8, u8, i16 ... f16, f32, f64, bin8, bin16, bin32, oct8, oct32, char, guid, unix32, unix64, filetime, ptr)
    Kind: string;
    // the number of bytes that the value takes (0 for variable length values)
    Size: Integer;
    // a row that can be written back
    Editable: Boolean;
  end;
  THexValueRows = TArray<THexValueRow>;

// The rows for the bytes that start at the cursor (AData: up to 16 bytes, fewer at the end of the file). APointerSize: 4 or 8, the size of a pointer in the file.
function HexValueRows(const AData: TBytes; const ABigEndian: Boolean; const APointerSize: Integer): THexValueRows;

// The bytes of a value that the person typed: AKind is the Kind of a row. Numbers: decimal, 0x... hex, negative for signed kinds; floats with a point; bits and octal digits; a
// character (or its code as #65); GUID with or without braces; dates as seconds or as "2024-05-17 13:45:10" (UTC). False with a message when the text does not fit.
function ParseHexValue(const AKind, AText: string; const ABigEndian: Boolean; out ABytes: TBytes; out AError: string): Boolean;

// 16 bit floats (IEEE 754 binary16)
// (Infinity and NaN give 0 here: they cannot be handled as floating point numbers without an exception; HalfText shows them)
function HalfToSingle(const AHalf: Word): Single;
// the number of a half as text, "NaN", "+Inf", "-Inf" included
function HalfText(const AHalf: Word): string;
function SingleToHalf(const AValue: Single): Word;

// "2024-05-17 13:45:10" for seconds since 1970 (UTC); '' when outside the years 1601 to 9999
function UnixSecondsText(const ASeconds: Int64): string;
// the same for 100 ns ticks since 1601 (FILETIME)
function FileTimeText(const ATicks: UInt64): string;
// a FAT/ZIP date and time (date: bits 15-9 year since 1980, 8-5 month, 4-0 day; time: bits 15-11 hour, 10-5 minute, 4-0 second / 2); '' when not a date
function DosDateTimeText(const ADate, ATime: Word): string;
// seconds since 1970 for a text "YYYY-MM-DD hh:mm:ss" or "YYYY-MM-DD"
function ParseDateText(const AText: string; out ASeconds: Int64): Boolean;

// ULEB128 / SLEB128 at the start of AData; ALength: the bytes it takes (False when it is longer than 10 bytes or the data end)
function ReadUleb128(const AData: TBytes; out AValue: UInt64; out ALength: Integer): Boolean;
function ReadSleb128(const AData: TBytes; out AValue: Int64; out ALength: Integer): Boolean;

implementation

const
  MaxDigits = 20;

function Invariant: TFormatSettings;
begin
  {$IFDEF FPC}
  Result := DefaultFormatSettings;
  {$ELSE}
  Result := TFormatSettings.Invariant;
  {$ENDIF}
  Result.DecimalSeparator := '.';
  Result.ThousandSeparator := #0;
end;

function Rd(const AData: TBytes; const AOffset, ASize: Integer; const ABig: Boolean): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to ASize - 1 do
    if ABig then
      Result := (Result shl 8) or AData[AOffset + I]
    else
      Result := Result or (UInt64(AData[AOffset + I]) shl (8 * I));
end;

procedure Wr(var ABytes: TBytes; const AValue: UInt64; const ASize: Integer; const ABig: Boolean);
var
  I: Integer;
begin
  SetLength(ABytes, ASize);
  for I := 0 to ASize - 1 do
    if ABig then
      ABytes[ASize - 1 - I] := Byte(AValue shr (8 * I))
    else
      ABytes[I] := Byte(AValue shr (8 * I));
end;

function SignExtend(const AValue: UInt64; const ASize: Integer): Int64;
begin
  case ASize of
    1: Result := ShortInt(AValue);
    2: Result := SmallInt(AValue);
    4: Result := LongInt(AValue);
    3: if AValue and $800000 <> 0 then Result := Int64(AValue) - $1000000 else Result := Int64(AValue);
    6: if AValue and (UInt64(1) shl 47) <> 0 then Result := Int64(AValue) - (Int64(1) shl 48) else Result := Int64(AValue);
  else
    Result := Int64(AValue);
  end;
end;

function HalfToSingle(const AHalf: Word): Single;
var
  LSign, LExp, LMant: Integer;
  LValue: Double;
begin
  LSign := AHalf shr 15;
  LExp := (AHalf shr 10) and $1F;
  LMant := AHalf and $3FF;
  // Infinity and NaN are no numbers for the processor (a NaN raises an exception when it is loaded): they give 0, ask HalfText for them
  if LExp = 31 then
    Exit(0);
  if LExp = 0 then
    LValue := LMant / 1024.0 * (1.0 / 16384.0)
  else
  begin
    LValue := 1.0 + LMant / 1024.0;
    LExp := LExp - 15;
    while LExp > 0 do
    begin
      LValue := LValue * 2;
      Dec(LExp);
    end;
    while LExp < 0 do
    begin
      LValue := LValue / 2;
      Inc(LExp);
    end;
  end;
  if LSign = 1 then
    LValue := -LValue;
  Result := LValue;
end;

function FloatText(const AValue: Double; const ADigits: Integer): string; forward;

function HalfText(const AHalf: Word): string;
begin
  if (AHalf shr 10) and $1F = 31 then
  begin
    if AHalf and $3FF <> 0 then
      Exit('NaN');
    if AHalf and $8000 <> 0 then
      Exit('-Inf');
    Exit('+Inf');
  end;
  Result := FloatText(HalfToSingle(AHalf), 5);
end;

function SingleToHalf(const AValue: Single): Word;
var
  LSign: Word;
  LValue: Double;
  LExp: Integer;
  LMant: Double;
  LRounded: Integer;
begin
  LValue := AValue;
  if LValue <> LValue then
    Exit($7E00);
  LSign := 0;
  if (LValue < 0) or ((LValue = 0) and (1 / LValue < 0)) then
  begin
    LSign := $8000;
    LValue := -LValue;
  end;
  if LValue >= 65520.0 then
    Exit(LSign or $7C00);
  if LValue = 0 then
    Exit(LSign);
  // the smallest normal number is 2^-14; below it the numbers are subnormal (steps of 2^-24)
  if LValue < 6.103515625E-5 then
  begin
    LRounded := Round(LValue * 16777216.0);
    if LRounded >= 1024 then
      Exit(LSign or $0400);
    Exit(LSign or Word(LRounded));
  end;
  LExp := 0;
  LMant := LValue;
  while LMant >= 2 do
  begin
    LMant := LMant / 2;
    Inc(LExp);
  end;
  while LMant < 1 do
  begin
    LMant := LMant * 2;
    Dec(LExp);
  end;
  LRounded := Round((LMant - 1) * 1024);
  if LRounded >= 1024 then
  begin
    LRounded := 0;
    Inc(LExp);
  end;
  if LExp + 15 >= 31 then
    Exit(LSign or $7C00);
  Result := LSign or Word((LExp + 15) shl 10) or Word(LRounded);
end;

// days since 1970-01-01 to a calendar date (proleptic Gregorian)
procedure CivilFromDays(const ADays: Int64; out AYear, AMonth, ADay: Integer);
var
  Z, Era, DoE, YoE, Y, Doy, Mp: Int64;
begin
  Z := ADays + 719468;
  if Z >= 0 then
    Era := Z div 146097
  else
    Era := (Z - 146096) div 146097;
  DoE := Z - Era * 146097;
  YoE := (DoE - DoE div 1460 + DoE div 36524 - DoE div 146096) div 365;
  Y := YoE + Era * 400;
  Doy := DoE - (365 * YoE + YoE div 4 - YoE div 100);
  Mp := (5 * Doy + 2) div 153;
  ADay := Integer(Doy - (153 * Mp + 2) div 5 + 1);
  if Mp < 10 then
    AMonth := Integer(Mp + 3)
  else
    AMonth := Integer(Mp - 9);
  if AMonth <= 2 then
    Inc(Y);
  AYear := Integer(Y);
end;

function DaysFromCivil(AYear, AMonth, ADay: Integer): Int64;
var
  Y, Era, YoE, Doy, DoE: Int64;
begin
  Y := AYear;
  if AMonth <= 2 then
    Dec(Y);
  if Y >= 0 then
    Era := Y div 400
  else
    Era := (Y - 399) div 400;
  YoE := Y - Era * 400;
  if AMonth > 2 then
    Doy := (153 * (AMonth - 3) + 2) div 5 + ADay - 1
  else
    Doy := (153 * (AMonth + 9) + 2) div 5 + ADay - 1;
  DoE := YoE * 365 + YoE div 4 - YoE div 100 + Doy;
  Result := Era * 146097 + DoE - 719468;
end;

function UnixSecondsText(const ASeconds: Int64): string;
var
  LDays, LRest: Int64;
  Y, M, D: Integer;
begin
  // the years 1601 to 9999
  if (ASeconds < -11644473600) or (ASeconds > 253402300799) then
    Exit('');
  if ASeconds >= 0 then
    LDays := ASeconds div 86400
  else
    LDays := -((-ASeconds + 86399) div 86400);
  LRest := ASeconds - LDays * 86400;
  CivilFromDays(LDays, Y, M, D);
  Result := Format('%.4d-%.2d-%.2d %.2d:%.2d:%.2d', [Y, M, D, LRest div 3600, (LRest div 60) mod 60, LRest mod 60]);
end;

function FileTimeText(const ATicks: UInt64): string;
var
  LSeconds: Int64;
begin
  if ATicks > UInt64(2650467743990000000) then
    Exit('');
  LSeconds := Int64(ATicks div 10000000) - 11644473600;
  Result := UnixSecondsText(LSeconds);
end;

function DosDateTimeText(const ADate, ATime: Word): string;
var
  Y, M, D, H, N, S: Integer;
begin
  Y := 1980 + (ADate shr 9);
  M := (ADate shr 5) and $F;
  D := ADate and $1F;
  H := ATime shr 11;
  N := (ATime shr 5) and $3F;
  S := (ATime and $1F) * 2;
  if (M < 1) or (M > 12) or (D < 1) or (D > 31) or (H > 23) or (N > 59) or (S > 59) then
    Exit('');
  Result := Format('%.4d-%.2d-%.2d %.2d:%.2d:%.2d', [Y, M, D, H, N, S]);
end;

function ParseDateText(const AText: string; out ASeconds: Int64): Boolean;
var
  LText: string;
  Y, M, D, H, N, S: Integer;
begin
  Result := False;
  LText := Trim(AText);
  H := 0;
  N := 0;
  S := 0;
  if (Length(LText) < 10) or (LText[5] <> '-') or (LText[8] <> '-') then
    Exit;
  Y := StrToIntDef(Copy(LText, 1, 4), -1);
  M := StrToIntDef(Copy(LText, 6, 2), -1);
  D := StrToIntDef(Copy(LText, 9, 2), -1);
  if (Y < 1601) or (M < 1) or (M > 12) or (D < 1) or (D > 31) then
    Exit;
  if Length(LText) > 10 then
  begin
    if (Length(LText) < 19) or (LText[11] <> ' ') or (LText[14] <> ':') or (LText[17] <> ':') then
      Exit;
    H := StrToIntDef(Copy(LText, 12, 2), -1);
    N := StrToIntDef(Copy(LText, 15, 2), -1);
    S := StrToIntDef(Copy(LText, 18, 2), -1);
    if (H < 0) or (H > 23) or (N < 0) or (N > 59) or (S < 0) or (S > 59) then
      Exit;
  end;
  ASeconds := DaysFromCivil(Y, M, D) * 86400 + H * 3600 + N * 60 + S;
  Result := True;
end;

function ReadUleb128(const AData: TBytes; out AValue: UInt64; out ALength: Integer): Boolean;
var
  I, LShift: Integer;
begin
  AValue := 0;
  ALength := 0;
  LShift := 0;
  for I := 0 to High(AData) do
  begin
    if I >= 10 then
      Exit(False);
    AValue := AValue or (UInt64(AData[I] and $7F) shl LShift);
    Inc(LShift, 7);
    if AData[I] and $80 = 0 then
    begin
      ALength := I + 1;
      Exit(True);
    end;
  end;
  Result := False;
end;

function ReadSleb128(const AData: TBytes; out AValue: Int64; out ALength: Integer): Boolean;
var
  I, LShift: Integer;
  LValue: UInt64;
begin
  LValue := 0;
  ALength := 0;
  LShift := 0;
  AValue := 0;
  for I := 0 to High(AData) do
  begin
    if I >= 10 then
      Exit(False);
    LValue := LValue or (UInt64(AData[I] and $7F) shl LShift);
    Inc(LShift, 7);
    if AData[I] and $80 = 0 then
    begin
      // the sign bit of the last group extends to the left
      if (LShift < 64) and (AData[I] and $40 <> 0) then
        LValue := LValue or (UInt64(High(UInt64)) shl LShift);
      AValue := Int64(LValue);
      ALength := I + 1;
      Exit(True);
    end;
  end;
  Result := False;
end;

function BitsText(const AValue: UInt64; const ABits: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := ABits - 1 downto 0 do
  begin
    Result := Result + Chr(Ord('0') + Integer((AValue shr I) and 1));
    if (I mod 8 = 0) and (I > 0) then
      Result := Result + ' ';
  end;
end;

function OctalText(const AValue: UInt64): string;
var
  LValue: UInt64;
begin
  if AValue = 0 then
    Exit('0');
  Result := '';
  LValue := AValue;
  while LValue <> 0 do
  begin
    Result := Chr(Ord('0') + Integer(LValue and 7)) + Result;
    LValue := LValue shr 3;
  end;
  Result := '0' + Result;
end;

function CodePointText(const ACode: Cardinal): string;
begin
  if (ACode > $10FFFF) or ((ACode >= $D800) and (ACode <= $DFFF)) then
    Exit('-');
  if (ACode < 32) or (ACode = 127) then
    Exit(Format('U+%.4X', [ACode]));
  if ACode < $10000 then
    Result := Format('U+%.4X  %s', [ACode, string(WideChar(ACode))])
  else
    Result := Format('U+%.4X  %s', [ACode, string(WideChar($D7C0 + (ACode shr 10))) + string(WideChar($DC00 + (ACode and $3FF)))]);
end;

// a number that is no NaN and no infinity (those are told by their bits before: loading them into the processor can raise an exception)
function FloatText(const AValue: Double; const ADigits: Integer): string;
begin
  Result := FloatToStrF(AValue, ffGeneral, ADigits, 0, Invariant);
end;

function HexValueRows(const AData: TBytes; const ABigEndian: Boolean; const APointerSize: Integer): THexValueRows;
var
  N: Integer;

  procedure Add(const AName, AText, AKind: string; const ASize: Integer; const AEditable: Boolean);
  begin
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)].Name := AName;
    Result[High(Result)].Text := AText;
    Result[High(Result)].Kind := AKind;
    Result[High(Result)].Size := ASize;
    Result[High(Result)].Editable := AEditable;
  end;

  // a row for a fixed size value: the text comes from AText when there are enough bytes
  function Have(const ASize: Integer): Boolean;
  begin
    Result := N >= ASize;
  end;

var
  LU: UInt64;
  LS: Int64;
  LSingle: Single;
  LDouble: Double;
  LHalf: Word;
  LTail: TBytes;
  LLen, LCode, LFirst: Integer;
  LU32: Cardinal;
  LDate: string;
  LPtr: Integer;
  LUleb: UInt64;
  LSleb: Int64;
begin
  SetLength(Result, 0);
  N := Length(AData);
  if APointerSize = 4 then
    LPtr := 4
  else
    LPtr := 8;
  if N = 0 then
    Exit;

  // whole numbers
  Add('Int8', IntToStr(ShortInt(AData[0])), 'i8', 1, True);
  Add('UInt8', IntToStr(AData[0]), 'u8', 1, True);
  if Have(2) then
  begin
    LU := Rd(AData, 0, 2, ABigEndian);
    Add('Int16', IntToStr(SignExtend(LU, 2)), 'i16', 2, True);
    Add('UInt16', IntToStr(LU), 'u16', 2, True);
  end
  else
  begin
    Add('Int16', '-', 'i16', 2, False);
    Add('UInt16', '-', 'u16', 2, False);
  end;
  if Have(3) then
  begin
    LU := Rd(AData, 0, 3, ABigEndian);
    Add('Int24', IntToStr(SignExtend(LU, 3)), 'i24', 3, True);
    Add('UInt24', IntToStr(LU), 'u24', 3, True);
  end
  else
  begin
    Add('Int24', '-', 'i24', 3, False);
    Add('UInt24', '-', 'u24', 3, False);
  end;
  if Have(4) then
  begin
    LU := Rd(AData, 0, 4, ABigEndian);
    Add('Int32', IntToStr(SignExtend(LU, 4)), 'i32', 4, True);
    Add('UInt32', IntToStr(LU), 'u32', 4, True);
  end
  else
  begin
    Add('Int32', '-', 'i32', 4, False);
    Add('UInt32', '-', 'u32', 4, False);
  end;
  if Have(6) then
  begin
    LU := Rd(AData, 0, 6, ABigEndian);
    Add('Int48', IntToStr(SignExtend(LU, 6)), 'i48', 6, True);
    Add('UInt48', UIntToStr(LU), 'u48', 6, True);
  end
  else
  begin
    Add('Int48', '-', 'i48', 6, False);
    Add('UInt48', '-', 'u48', 6, False);
  end;
  if Have(8) then
  begin
    LU := Rd(AData, 0, 8, ABigEndian);
    Add('Int64', IntToStr(Int64(LU)), 'i64', 8, True);
    Add('UInt64', UIntToStr(LU), 'u64', 8, True);
  end
  else
  begin
    Add('Int64', '-', 'i64', 8, False);
    Add('UInt64', '-', 'u64', 8, False);
  end;

  // floats
  if Have(2) then
  begin
    LHalf := Word(Rd(AData, 0, 2, ABigEndian));
    Add('Float16', HalfText(LHalf), 'f16', 2, True);
  end
  else
    Add('Float16', '-', 'f16', 2, False);
  if Have(4) then
  begin
    LU := Rd(AData, 0, 4, ABigEndian);
    if (LU shr 23) and $FF = $FF then
    begin
      if LU and $7FFFFF <> 0 then
        Add('Float32', 'NaN', 'f32', 4, True)
      else if LU and $80000000 <> 0 then
        Add('Float32', '-Inf', 'f32', 4, True)
      else
        Add('Float32', '+Inf', 'f32', 4, True);
    end
    else
    begin
      LU32 := Cardinal(LU);
      Move(LU32, LSingle, 4);
      Add('Float32', FloatText(LSingle, 9), 'f32', 4, True);
    end;
  end
  else
    Add('Float32', '-', 'f32', 4, False);
  if Have(8) then
  begin
    LU := Rd(AData, 0, 8, ABigEndian);
    if (LU shr 52) and $7FF = $7FF then
    begin
      if LU and $FFFFFFFFFFFFF <> 0 then
        Add('Float64', 'NaN', 'f64', 8, True)
      else if LU and UInt64($8000000000000000) <> 0 then
        Add('Float64', '-Inf', 'f64', 8, True)
      else
        Add('Float64', '+Inf', 'f64', 8, True);
    end
    else
    begin
      Move(LU, LDouble, 8);
      Add('Float64', FloatText(LDouble, 17), 'f64', 8, True);
    end;
  end
  else
    Add('Float64', '-', 'f64', 8, False);

  // bits and octal
  Add('Binary 8', BitsText(AData[0], 8), 'bin8', 1, True);
  if Have(2) then
    Add('Binary 16', BitsText(Rd(AData, 0, 2, ABigEndian), 16), 'bin16', 2, True);
  if Have(4) then
    Add('Binary 32', BitsText(Rd(AData, 0, 4, ABigEndian), 32), 'bin32', 4, True);
  Add('Octal 8', OctalText(AData[0]), 'oct8', 1, True);
  if Have(4) then
    Add('Octal 32', OctalText(Rd(AData, 0, 4, ABigEndian)), 'oct32', 4, True);

  // text
  if (AData[0] >= 32) and (AData[0] < 127) then
    Add('ASCII', '"' + string(Char(AData[0])) + '"', 'char', 1, True)
  else
    Add('ASCII', Format('#%d', [AData[0]]), 'char', 1, True);
  // UTF-8: the code point that starts here
  LLen := 0;
  if AData[0] < $80 then
  begin
    LCode := AData[0];
    LLen := 1;
  end
  else if (AData[0] and $E0 = $C0) and Have(2) and (AData[1] and $C0 = $80) then
  begin
    LCode := ((AData[0] and $1F) shl 6) or (AData[1] and $3F);
    LLen := 2;
  end
  else if (AData[0] and $F0 = $E0) and Have(3) and (AData[1] and $C0 = $80) and (AData[2] and $C0 = $80) then
  begin
    LCode := ((AData[0] and $0F) shl 12) or ((AData[1] and $3F) shl 6) or (AData[2] and $3F);
    LLen := 3;
  end
  else if (AData[0] and $F8 = $F0) and Have(4) and (AData[1] and $C0 = $80) and (AData[2] and $C0 = $80) and (AData[3] and $C0 = $80) then
  begin
    LCode := ((AData[0] and $07) shl 18) or ((AData[1] and $3F) shl 12) or ((AData[2] and $3F) shl 6) or (AData[3] and $3F);
    LLen := 4;
  end
  else
    LCode := 0;
  if LLen > 0 then
    Add('UTF-8', CodePointText(LCode) + Format('  (%d bytes)', [LLen]), 'utf8', 0, False)
  else
    Add('UTF-8', '-', 'utf8', 0, False);
  // UTF-16 (in the byte order of the inspector)
  if Have(2) then
  begin
    LCode := Integer(Rd(AData, 0, 2, ABigEndian));
    if (LCode >= $D800) and (LCode < $DC00) and Have(4) then
    begin
      LFirst := Integer(Rd(AData, 2, 2, ABigEndian));
      if (LFirst >= $DC00) and (LFirst < $E000) then
        Add('UTF-16', CodePointText($10000 + ((Cardinal(LCode) - $D800) shl 10) + (Cardinal(LFirst) - $DC00)) + '  (4 bytes)', 'utf16', 0, False)
      else
        Add('UTF-16', '-', 'utf16', 0, False);
    end
    else
      Add('UTF-16', CodePointText(Cardinal(LCode)), 'utf16', 0, False);
  end
  else
    Add('UTF-16', '-', 'utf16', 0, False);
  if Have(4) then
  begin
    LU32 := Cardinal(Rd(AData, 0, 4, ABigEndian));
    Add('UTF-32', CodePointText(LU32), 'utf32', 0, False);
  end
  else
    Add('UTF-32', '-', 'utf32', 0, False);

  // GUID: the fields of the first three groups are little endian numbers, the rest are bytes
  if Have(16) then
    Add('GUID', Format('{%.8X-%.4X-%.4X-%.2X%.2X-%.2X%.2X%.2X%.2X%.2X%.2X}', [Rd(AData, 0, 4, False), Rd(AData, 4, 2, False), Rd(AData, 6, 2, False), AData[8], AData[9],
      AData[10], AData[11], AData[12], AData[13], AData[14], AData[15]]), 'guid', 16, True)
  else
    Add('GUID', '-', 'guid', 16, False);

  // dates
  if Have(4) then
  begin
    LS := SignExtend(Rd(AData, 0, 4, ABigEndian), 4);
    LDate := UnixSecondsText(LS);
    if LDate = '' then
      LDate := '-';
    Add('Unix time 32', LDate, 'unix32', 4, True);
  end
  else
    Add('Unix time 32', '-', 'unix32', 4, False);
  if Have(8) then
  begin
    LS := Int64(Rd(AData, 0, 8, ABigEndian));
    LDate := UnixSecondsText(LS);
    if LDate = '' then
      LDate := '-';
    Add('Unix time 64', LDate, 'unix64', 8, True);
    LDate := FileTimeText(Rd(AData, 0, 8, ABigEndian));
    if LDate = '' then
      LDate := '-';
    Add('FILETIME', LDate, 'filetime', 8, True);
  end
  else
  begin
    Add('Unix time 64', '-', 'unix64', 8, False);
    Add('FILETIME', '-', 'filetime', 8, False);
  end;
  if Have(4) then
  begin
    // a FAT / ZIP date and time: the time is the low word, the date the high word
    LDate := DosDateTimeText(Word(Rd(AData, 2, 2, ABigEndian)), Word(Rd(AData, 0, 2, ABigEndian)));
    if LDate = '' then
      LDate := '-';
    Add('DOS date/time', LDate, 'dos', 4, False);
  end
  else
    Add('DOS date/time', '-', 'dos', 4, False);

  // variable length numbers
  LTail := Copy(AData, 0, N);
  if ReadUleb128(LTail, LUleb, LLen) then
    Add('ULEB128', Format('%s  (%d bytes)', [UIntToStr(LUleb), LLen]), 'uleb', 0, False)
  else
    Add('ULEB128', '-', 'uleb', 0, False);
  if ReadSleb128(LTail, LSleb, LLen) then
    Add('SLEB128', Format('%d  (%d bytes)', [LSleb, LLen]), 'sleb', 0, False)
  else
    Add('SLEB128', '-', 'sleb', 0, False);

  // a pointer: the number in the size of a pointer; the window adds RVA / VA / section
  if Have(LPtr) then
  begin
    LU := Rd(AData, 0, LPtr, ABigEndian);
    if LPtr = 4 then
      Add('Pointer (32 bit)', '0x' + IntToHex(LU, 8), 'ptr4', 4, True)
    else
      Add('Pointer (64 bit)', '0x' + IntToHex(LU, 16), 'ptr8', 8, True);
  end
  else
    Add('Pointer', '-', 'ptr' + IntToStr(LPtr), LPtr, False);
end;

function ParseNumber(const AText: string; const ASigned: Boolean; const ABits: Integer; out AValue: UInt64; out AError: string): Boolean;
var
  LText: string;
  LNegative: Boolean;
  LNumber: UInt64;
  I, LDigit: Integer;
  LBase: Integer;
  LLimit: UInt64;
begin
  Result := False;
  AValue := 0;
  LText := Trim(AText);
  LNegative := False;
  if (LText <> '') and (LText[1] = '-') then
  begin
    LNegative := True;
    Delete(LText, 1, 1);
  end
  else if (LText <> '') and (LText[1] = '+') then
    Delete(LText, 1, 1);
  LBase := 10;
  if (Copy(LText, 1, 2) = '0x') or (Copy(LText, 1, 2) = '0X') then
  begin
    LBase := 16;
    Delete(LText, 1, 2);
  end
  else if (LText <> '') and (LText[1] = '$') then
  begin
    LBase := 16;
    Delete(LText, 1, 1);
  end;
  if (LText = '') or (Length(LText) > MaxDigits) then
  begin
    AError := '"' + AText + '" is not a number';
    Exit;
  end;
  LNumber := 0;
  for I := 1 to Length(LText) do
  begin
    case LText[I] of
      '0'..'9': LDigit := Ord(LText[I]) - Ord('0');
      'a'..'f': LDigit := Ord(LText[I]) - Ord('a') + 10;
      'A'..'F': LDigit := Ord(LText[I]) - Ord('A') + 10;
    else
      LDigit := 99;
    end;
    if LDigit >= LBase then
    begin
      AError := '"' + AText + '" is not a number';
      Exit;
    end;
    // overflow of 64 bits
    if LNumber > (High(UInt64) - UInt64(LDigit)) div UInt64(LBase) then
    begin
      AError := 'the number is too large';
      Exit;
    end;
    LNumber := LNumber * UInt64(LBase) + UInt64(LDigit);
  end;
  if ASigned then
  begin
    LLimit := UInt64(1) shl (ABits - 1);
    if (LNegative and (LNumber > LLimit)) or (not LNegative and (LNumber >= LLimit)) then
    begin
      AError := 'the number does not fit into ' + IntToStr(ABits) + ' bits (signed)';
      Exit;
    end;
    if LNegative then
      LNumber := UInt64(-Int64(LNumber));
    if ABits < 64 then
      LNumber := LNumber and ((UInt64(1) shl ABits) - 1);
  end
  else
  begin
    if LNegative then
    begin
      AError := 'a negative number does not fit an unsigned value';
      Exit;
    end;
    if (ABits < 64) and (LNumber >= (UInt64(1) shl ABits)) then
    begin
      AError := 'the number does not fit into ' + IntToStr(ABits) + ' bits';
      Exit;
    end;
  end;
  AValue := LNumber;
  Result := True;
end;

function ParseBase(const AText: string; const ABase, ABits: Integer; out AValue: UInt64; out AError: string): Boolean;
var
  LText: string;
  I, LDigit: Integer;
begin
  Result := False;
  AValue := 0;
  LText := StringReplace(Trim(AText), ' ', '', [rfReplaceAll]);
  if (LText = '') or (Length(LText) > 64) then
  begin
    AError := 'digits are needed';
    Exit;
  end;
  for I := 1 to Length(LText) do
  begin
    LDigit := Ord(LText[I]) - Ord('0');
    if (LDigit < 0) or (LDigit >= ABase) then
    begin
      AError := '"' + LText[I] + '" is not a digit of base ' + IntToStr(ABase);
      Exit;
    end;
    if AValue > (High(UInt64) - UInt64(LDigit)) div UInt64(ABase) then
    begin
      AError := 'the number is too large';
      Exit;
    end;
    AValue := AValue * UInt64(ABase) + UInt64(LDigit);
  end;
  if (ABits < 64) and (AValue >= (UInt64(1) shl ABits)) then
  begin
    AError := 'the value does not fit into ' + IntToStr(ABits) + ' bits';
    Exit;
  end;
  Result := True;
end;

function ParseHexValue(const AKind, AText: string; const ABigEndian: Boolean; out ABytes: TBytes; out AError: string): Boolean;
var
  LValue: UInt64;
  LSigned: Boolean;
  LBits: Integer;
  LDouble: Double;
  LSingle: Single;
  LText, LHex: string;
  LSeconds: Int64;
  I: Integer;
  LByte: Integer;
begin
  Result := False;
  AError := '';
  SetLength(ABytes, 0);
  LText := Trim(AText);
  if (Length(AKind) >= 2) and ((AKind[1] = 'i') or (AKind[1] = 'u')) and (AKind <> 'unix32') and (AKind <> 'unix64') and (AKind <> 'utf8') and (AKind <> 'utf16') and
    (AKind <> 'utf32') and (AKind <> 'uleb') then
  begin
    LSigned := AKind[1] = 'i';
    LBits := StrToIntDef(Copy(AKind, 2, 3), 0);
    if not (LBits in [8, 16, 24, 32, 48, 64]) then
    begin
      AError := 'unknown kind ' + AKind;
      Exit;
    end;
    if not ParseNumber(LText, LSigned, LBits, LValue, AError) then
      Exit;
    Wr(ABytes, LValue, LBits div 8, ABigEndian);
    Exit(True);
  end;
  if AKind = 'f16' then
  begin
    if not TryStrToFloat(LText, LDouble, Invariant) then
    begin
      AError := '"' + AText + '" is not a number (use a point: 1.5)';
      Exit;
    end;
    Wr(ABytes, SingleToHalf(LDouble), 2, ABigEndian);
    Exit(True);
  end;
  if AKind = 'f32' then
  begin
    if not TryStrToFloat(LText, LDouble, Invariant) then
    begin
      AError := '"' + AText + '" is not a number (use a point: 1.5)';
      Exit;
    end;
    LSingle := LDouble;
    LValue := 0;
    Move(LSingle, LValue, 4);
    Wr(ABytes, LValue, 4, ABigEndian);
    Exit(True);
  end;
  if AKind = 'f64' then
  begin
    if not TryStrToFloat(LText, LDouble, Invariant) then
    begin
      AError := '"' + AText + '" is not a number (use a point: 1.5)';
      Exit;
    end;
    Move(LDouble, LValue, 8);
    Wr(ABytes, LValue, 8, ABigEndian);
    Exit(True);
  end;
  if (AKind = 'bin8') or (AKind = 'bin16') or (AKind = 'bin32') then
  begin
    LBits := StrToInt(Copy(AKind, 4, 2));
    if not ParseBase(LText, 2, LBits, LValue, AError) then
      Exit;
    Wr(ABytes, LValue, LBits div 8, ABigEndian);
    Exit(True);
  end;
  if (AKind = 'oct8') or (AKind = 'oct32') then
  begin
    LBits := StrToInt(Copy(AKind, 4, 2));
    if not ParseBase(LText, 8, LBits, LValue, AError) then
      Exit;
    Wr(ABytes, LValue, LBits div 8, ABigEndian);
    Exit(True);
  end;
  if AKind = 'char' then
  begin
    if (Length(LText) >= 2) and (LText[1] = '#') then
    begin
      if not ParseNumber(Copy(LText, 2, MaxInt), False, 8, LValue, AError) then
        Exit;
      Wr(ABytes, LValue, 1, False);
      Exit(True);
    end;
    if (Length(LText) >= 2) and (LText[1] = '"') and (LText[Length(LText)] = '"') then
      LText := Copy(LText, 2, Length(LText) - 2);
    if (Length(LText) <> 1) or (Ord(LText[1]) > 255) then
    begin
      AError := 'one character is needed (or its code as #65)';
      Exit;
    end;
    Wr(ABytes, Ord(LText[1]), 1, False);
    Exit(True);
  end;
  if AKind = 'guid' then
  begin
    LHex := '';
    for I := 1 to Length(LText) do
      if CharInSet(LText[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
        LHex := LHex + LText[I]
      else if not CharInSet(LText[I], ['{', '}', '-', ' ']) then
      begin
        AError := '"' + LText[I] + '" is not part of a GUID';
        Exit;
      end;
    if Length(LHex) <> 32 then
    begin
      AError := 'a GUID has 32 hex digits (it has ' + IntToStr(Length(LHex)) + ')';
      Exit;
    end;
    SetLength(ABytes, 16);
    for I := 0 to 15 do
    begin
      LByte := StrToInt('$' + Copy(LHex, I * 2 + 1, 2));
      ABytes[I] := Byte(LByte);
    end;
    // text order to the order in memory: the first three groups are little endian
    LByte := ABytes[0];
    ABytes[0] := ABytes[3];
    ABytes[3] := Byte(LByte);
    LByte := ABytes[1];
    ABytes[1] := ABytes[2];
    ABytes[2] := Byte(LByte);
    LByte := ABytes[4];
    ABytes[4] := ABytes[5];
    ABytes[5] := Byte(LByte);
    LByte := ABytes[6];
    ABytes[6] := ABytes[7];
    ABytes[7] := Byte(LByte);
    Exit(True);
  end;
  if (AKind = 'unix32') or (AKind = 'unix64') or (AKind = 'filetime') then
  begin
    if ParseDateText(LText, LSeconds) then
      LValue := UInt64(LSeconds)
    else if not ParseNumber(LText, True, 64, LValue, AError) then
    begin
      AError := '"' + AText + '" is neither seconds nor a date like 2024-05-17 13:45:10';
      Exit;
    end
    else
      LSeconds := Int64(LValue);
    AError := '';
    if AKind = 'unix32' then
    begin
      if (LSeconds < -2147483648) or (LSeconds > 2147483647) then
      begin
        AError := 'the time does not fit into 32 bits (1901 to 2038)';
        Exit;
      end;
      Wr(ABytes, UInt64(LSeconds) and $FFFFFFFF, 4, ABigEndian);
    end
    else if AKind = 'unix64' then
      Wr(ABytes, UInt64(LSeconds), 8, ABigEndian)
    else
    begin
      if LSeconds < -11644473600 then
      begin
        AError := 'FILETIME starts in the year 1601';
        Exit;
      end;
      Wr(ABytes, UInt64(LSeconds + 11644473600) * 10000000, 8, ABigEndian);
    end;
    Exit(True);
  end;
  if (AKind = 'ptr4') or (AKind = 'ptr8') then
  begin
    LBits := StrToInt(Copy(AKind, 4, 1)) * 8;
    if not ParseNumber(LText, False, LBits, LValue, AError) then
      Exit;
    Wr(ABytes, LValue, LBits div 8, ABigEndian);
    Exit(True);
  end;
  AError := 'this value cannot be edited (' + AKind + ')';
end;

end.
