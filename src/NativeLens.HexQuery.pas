// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexQuery;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What a search text in the hex view means. One box for all kinds of search; the kind comes from the text:
//   48 8B ?? 05        bytes with wildcards (every word is two hex digits, a ?? or ?)  -> hqSignature
//   hello  or "hello"  a text, searched as ASCII and as UTF-16                         -> hqBoth
//   a:hello            ASCII only          w:hello   UTF-16 only
//   x:48 8B            bytes (like the first form, also for a text that looks like hex, e.g. x:dead)
//   p:...              a pattern of the hex editor (its own pattern language)          -> hqPattern
//   i:hello            ASCII text, upper and lower case are the same                    -> hqAsciiNoCase
//   r:he(l+)o          a regular expression over the bytes read as Latin-1 text        -> hqRegex
//   n:1234  n:0x1F40   a number in every width (1, 2, 4, 8 bytes), little and big endian; n:1.5 also as float and double -> hqNumber
//   u32:0x1F40  i16be:-5  f64:3.14   one type (u8 u16 u32 u64 i8 i16 i32 i64 f32 f64), little endian; the suffix be makes it big endian -> hqNumber

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THexQueryKind = (hqInvalid, hqSignature, hqAscii, hqUtf16, hqBoth, hqPattern, hqAsciiNoCase, hqRegex, hqNumber);

// The kind of the text, and what is left of it without the prefix and the quotes
function ClassifyHexQuery(const AText: string; out ABody: string): THexQueryKind;

function HexQueryKindName(const AKind: THexQueryKind): string;

// The byte patterns of a number query (the whole text, with the prefix: n:1234, u32be:0x1F40, f32:1.5) and a name for each ('u32 LE'). False with the reason in AError.
function NumberQueryPatterns(const AText: string; out APatterns: TArray<TBytes>; out ALabels: TArray<string>; out AError: string): Boolean;

implementation

function IsHexWord(const AWord: string): Boolean;
var
  I: Integer;
begin
  if (AWord = '?') or (AWord = '??') then
    Exit(True);
  if Length(AWord) <> 2 then
    Exit(False);
  for I := 1 to 2 do
    if not (AWord[I] in ['0'..'9', 'a'..'f', 'A'..'F', '?']) then
      Exit(False);
  Result := True;
end;

function AllHexWords(const AText: string): Boolean;
var
  I, LStart, LCount: Integer;
begin
  Result := False;
  LCount := 0;
  I := 1;
  while I <= Length(AText) do
  begin
    while (I <= Length(AText)) and (AText[I] = ' ') do
      Inc(I);
    if I > Length(AText) then
      Break;
    LStart := I;
    while (I <= Length(AText)) and (AText[I] <> ' ') do
      Inc(I);
    if not IsHexWord(Copy(AText, LStart, I - LStart)) then
      Exit(False);
    Inc(LCount);
  end;
  Result := LCount > 0;
end;

// n: or a type prefix such as u32: i16be: f64: (at most 6 characters before the colon)
function IsNumberPrefix(const APrefix: string): Boolean;
var
  LPrefix: string;
begin
  LPrefix := LowerCase(APrefix);
  if LPrefix = 'n' then
    Exit(True);
  if Copy(LPrefix, Length(LPrefix) - 1, 2) = 'be' then
    LPrefix := Copy(LPrefix, 1, Length(LPrefix) - 2)
  else if Copy(LPrefix, Length(LPrefix) - 1, 2) = 'le' then
    LPrefix := Copy(LPrefix, 1, Length(LPrefix) - 2);
  Result := (LPrefix = 'u8') or (LPrefix = 'u16') or (LPrefix = 'u32') or (LPrefix = 'u64') or (LPrefix = 'i8') or (LPrefix = 'i16') or (LPrefix = 'i32') or
    (LPrefix = 'i64') or (LPrefix = 'f32') or (LPrefix = 'f64');
end;

function ClassifyHexQuery(const AText: string; out ABody: string): THexQueryKind;
var
  LText, LPrefix: string;
  LColon: Integer;
begin
  ABody := '';
  Result := hqInvalid;
  LText := Trim(AText);
  if LText = '' then
    Exit;
  // a number query: the body is the whole text (NumberQueryPatterns reads the prefix)
  LColon := Pos(':', LText);
  if (LColon > 1) and (LColon <= 7) and IsNumberPrefix(Copy(LText, 1, LColon - 1)) then
  begin
    if Trim(Copy(LText, LColon + 1, MaxInt)) = '' then
      Exit;
    ABody := LText;
    Exit(hqNumber);
  end;
  if (Length(LText) >= 2) and (LText[2] = ':') then
  begin
    LPrefix := LowerCase(Copy(LText, 1, 1));
    ABody := Trim(Copy(LText, 3, MaxInt));
    if ABody = '' then
      Exit;
    if LPrefix = 'a' then Exit(hqAscii);
    if LPrefix = 'w' then Exit(hqUtf16);
    if LPrefix = 'x' then Exit(hqSignature);
    if LPrefix = 'p' then Exit(hqPattern);
    if LPrefix = 'i' then Exit(hqAsciiNoCase);
    if LPrefix = 'r' then Exit(hqRegex);
  end;
  if (Length(LText) >= 2) and (LText[1] = '"') and (LText[Length(LText)] = '"') then
  begin
    ABody := Copy(LText, 2, Length(LText) - 2);
    if ABody = '' then
      Exit(hqInvalid);
    Exit(hqBoth);
  end;
  ABody := LText;
  if AllHexWords(LText) and (Pos(' ', LText) > 0) then
    Exit(hqSignature);
  // a single word is a text unless it is a ?? or a pair of hex digits written with 0x
  if (Length(LText) > 2) and (LowerCase(Copy(LText, 1, 2)) = '0x') and AllHexWords(Copy(LText, 3, MaxInt)) then
  begin
    ABody := Copy(LText, 3, MaxInt);
    Exit(hqSignature);
  end;
  Result := hqBoth;
end;

function HexQueryKindName(const AKind: THexQueryKind): string;
begin
  case AKind of
    hqSignature: Result := 'bytes';
    hqAscii: Result := 'ASCII';
    hqUtf16: Result := 'UTF-16';
    hqBoth: Result := 'ASCII + UTF-16';
    hqPattern: Result := 'pattern';
    hqAsciiNoCase: Result := 'ASCII, any case';
    hqRegex: Result := 'regular expression';
    hqNumber: Result := 'number';
  else
    Result := '';
  end;
end;


function ParseNumber(const AText: string; out AValue: Int64; out AUnsigned: UInt64; out AIsFloat: Boolean; out AFloat: Double): Boolean;
var
  LText: string;
  LNegative: Boolean;
  I, V: Integer;
begin
  Result := False;
  AValue := 0;
  AUnsigned := 0;
  AIsFloat := False;
  AFloat := 0;
  LText := Trim(AText);
  if LText = '' then
    Exit;
  LNegative := LText[1] = '-';
  if LNegative or (LText[1] = '+') then
    Delete(LText, 1, 1);
  if LText = '' then
    Exit;
  if (Length(LText) > 2) and (LText[1] = '0') and CharInSet(LText[2], ['x', 'X']) then
  begin
    Delete(LText, 1, 2);
    if (LText = '') or (Length(LText) > 16) then
      Exit;
    for I := 1 to Length(LText) do
    begin
      if not CharInSet(LText[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
        Exit;
      if CharInSet(LText[I], ['0'..'9']) then
        V := Ord(LText[I]) - Ord('0')
      else
        V := (Ord(LText[I]) or 32) - Ord('a') + 10;
      AUnsigned := (AUnsigned shl 4) or UInt64(V);
    end;
    AValue := Int64(AUnsigned);
    if LNegative then
    begin
      AValue := -AValue;
      AUnsigned := UInt64(AValue);
    end;
    Exit(True);
  end;
  // decimal: a number with a point or an exponent is a float
  AIsFloat := (Pos('.', LText) > 0) or (Pos('e', LowerCase(LText)) > 0);
  if AIsFloat then
  begin
    Val(StringReplace(Trim(AText), ',', '.', [rfReplaceAll]), AFloat, V);
    Result := V = 0;
    Exit;
  end;
  if Length(LText) > 20 then
    Exit;
  for I := 1 to Length(LText) do
  begin
    if not CharInSet(LText[I], ['0'..'9']) then
      Exit;
    if AUnsigned > (High(UInt64) - UInt64(Ord(LText[I]) - Ord('0'))) div 10 then
      Exit;
    AUnsigned := AUnsigned * 10 + UInt64(Ord(LText[I]) - Ord('0'));
  end;
  AValue := Int64(AUnsigned);
  if LNegative then
  begin
    if AUnsigned > UInt64(High(Int64)) + 1 then
      Exit;
    AValue := -Int64(AUnsigned);
    AUnsigned := UInt64(AValue);
  end
  else if AUnsigned > UInt64(High(Int64)) then
    AValue := 0;
  Result := True;
end;

function NumberQueryPatterns(const AText: string; out APatterns: TArray<TBytes>; out ALabels: TArray<string>; out AError: string): Boolean;
var
  LText, LPrefix, LBody, LType: string;
  LColon, LWidth, LStep: Integer;
  LBig, LBothOrders, LIsFloat, LFloatType, LSigned, LAnyType: Boolean;
  LValue: Int64;
  LUnsigned: UInt64;
  LFloat: Double;
  LSingle: Single;
  LCount: Integer;

  function IfThenText(const ACond: Boolean; const AThen, AElse: string): string;
  begin
    if ACond then Result := AThen else Result := AElse;
  end;

  procedure Add(const AWidth: Integer; const AData: UInt64; const ABig: Boolean; const AName: string);
  var
    K: Integer;
    LBytes: TBytes;
  begin
    SetLength(LBytes, AWidth);
    for K := 0 to AWidth - 1 do
      if ABig then
        LBytes[AWidth - 1 - K] := Byte((AData shr (8 * K)) and $FF)
      else
        LBytes[K] := Byte((AData shr (8 * K)) and $FF);
    SetLength(APatterns, LCount + 1);
    SetLength(ALabels, LCount + 1);
    APatterns[LCount] := LBytes;
    ALabels[LCount] := AName + IfThenText(ABig, ' BE', ' LE');
    Inc(LCount);
  end;

  // does the value fit in AWidth bytes as an unsigned number (ASignedToo: or as a signed one)
  function FitsWidth(const AWidth: Integer; const ASignedToo: Boolean): Boolean;
  var
    LLimit: UInt64;
  begin
    if LValue < 0 then
    begin
      if AWidth = 8 then
        Exit(True);
      Exit((LValue >= -(Int64(1) shl (8 * AWidth - 1))));
    end;
    if AWidth = 8 then
      Exit(True);
    LLimit := (UInt64(1) shl (8 * AWidth)) - 1;
    Result := LUnsigned <= LLimit;
  end;

  procedure AddInteger(const AWidth: Integer; const ABig: Boolean; const AName: string);
  var
    LMask: UInt64;
  begin
    if AWidth = 8 then
      LMask := High(UInt64)
    else
      LMask := (UInt64(1) shl (8 * AWidth)) - 1;
    Add(AWidth, LUnsigned and LMask, ABig, AName);
  end;

begin
  SetLength(APatterns, 0);
  SetLength(ALabels, 0);
  AError := '';
  LCount := 0;
  LText := Trim(AText);
  LColon := Pos(':', LText);
  if LColon < 2 then
  begin
    AError := 'a number search starts with n: or a type (u32:, i16be:, f64:)';
    Exit(False);
  end;
  LPrefix := LowerCase(Copy(LText, 1, LColon - 1));
  LBody := Trim(Copy(LText, LColon + 1, MaxInt));
  LBig := False;
  LBothOrders := True;
  LAnyType := LPrefix = 'n';
  LType := LPrefix;
  if not LAnyType then
  begin
    LBothOrders := False;
    if Copy(LType, Length(LType) - 1, 2) = 'be' then
    begin
      LBig := True;
      LType := Copy(LType, 1, Length(LType) - 2);
    end
    else if Copy(LType, Length(LType) - 1, 2) = 'le' then
      LType := Copy(LType, 1, Length(LType) - 2);
  end;
  if not ParseNumber(LBody, LValue, LUnsigned, LIsFloat, LFloat) then
  begin
    AError := '"' + LBody + '" is not a number (decimal, 0x... or a fraction)';
    Exit(False);
  end;
  if LAnyType then
  begin
    if LIsFloat then
    begin
      LSingle := LFloat;
      Add(4, PCardinal(@LSingle)^, False, 'f32');
      Add(4, PCardinal(@LSingle)^, True, 'f32');
      Add(8, PUInt64(@LFloat)^, False, 'f64');
      Add(8, PUInt64(@LFloat)^, True, 'f64');
    end
    else
    begin
      // every width in which the value fits, in both byte orders
      for LStep := 0 to 3 do
      begin
        LWidth := 1 shl LStep;
        if FitsWidth(LWidth, True) then
        begin
          AddInteger(LWidth, False, 'int' + IntToStr(LWidth * 8));
          if LWidth > 1 then
            AddInteger(LWidth, True, 'int' + IntToStr(LWidth * 8));
        end;
      end;
    end;
  end
  else
  begin
    LFloatType := LType[1] = 'f';
    LSigned := LType[1] = 'i';
    LWidth := StrToIntDef(Copy(LType, 2, MaxInt), 0) div 8;
    if LFloatType then
    begin
      if not LIsFloat then
        LFloat := LValue;
      if LWidth = 4 then
      begin
        LSingle := LFloat;
        Add(4, PCardinal(@LSingle)^, LBig, 'f32');
      end
      else
        Add(8, PUInt64(@LFloat)^, LBig, 'f64');
    end
    else
    begin
      if LIsFloat then
      begin
        AError := LType + ' wants a whole number';
        Exit(False);
      end;
      if not FitsWidth(LWidth, LSigned) then
      begin
        AError := LBody + ' does not fit in ' + IntToStr(LWidth * 8) + ' bits';
        Exit(False);
      end;
      AddInteger(LWidth, LBig, LType);
    end;
  end;
  Result := LCount > 0;
  if not Result then
    AError := 'the number does not fit any width';
end;

end.
