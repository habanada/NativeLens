// SPDX-License-Identifier: MIT AND (Apache-2.0 OR BSD-3-Clause)
unit NativeLens.HexTlsh;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// TLSH, the locality sensitive hash of Trend Micro (version "T1": 128 buckets, 1 byte checksum, as the default build of the reference code), for the hex editor, Auto and the
// DLL. No window code.
//
// This unit is a port of the algorithm of the reference implementation (https://github.com/trendmicro/tlsh, files tlsh_impl.cpp and tlsh_util.cpp), tested against the hashes
// that the reference code made for its own example data (80 files, `Testing\exp\example_data.128.1.len.out_EXP`) and against its distance scores.
// TLSH is Copyright 2010-2014 Trend Micro and is provided under the Apache License 2.0 OR the BSD license; see THIRD-PARTY-NOTICES.md. The tables (Pearson permutation,
// the length ranges) come from that code; the table of the distance of bit pairs is made by the rule that the reference table follows (a pair that differs by 1 counts 1, by 2
// counts 2, by 3 counts 6).
//
// Jonathan Oliver, Chun Cheng and Yanggui Chen: "TLSH - A Locality Sensitive Hash", 4th Cybercrime and Trustworthy Computing Workshop, 2013.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

const
  TlshMinLength = 50;
  TlshStringLength = 72;

type
  // for bytes that come in pieces: Reset, Add for every piece, Hash at the end. The pieces can have any length.
  TTlshState = record
  private
    FBuckets: array[0..255] of Cardinal;
    FChecksum: Byte;
    // the four bytes before the next one (the nearest first)
    FPrevious: array[0..3] of Byte;
    FCount: Int64;
  public
    procedure Reset;
    procedure Add(const AData: TBytes; const AStart, ALength: Integer);
    // '' as TlshHash, and when there were more bytes than the length value can hold (about 4 GB)
    function Hash: string;
    property Count: Int64 read FCount;
  end;

// "T1" and 70 hex digits; '' if there are fewer than 50 bytes or the bytes do not vary enough (the reference code makes no hash then either)
function TlshHash(const AData: TBytes): string; overload;
function TlshHash(const AData: TBytes; const AStart, ALength: Integer): string; overload;

// the hash for a list of statistics: the hash, or a note why there is none
function TlshText(const AData: TBytes): string;

// True if the text is a TLSH of this unit ("T1" and 70 hex digits, or only the 70 digits)
function TlshIsValid(const AHash: string): Boolean;

// The distance of two hashes: 0 = same, larger = less similar (about 100 or less is already a close relative, above 300 unrelated). AWithLength False leaves out the part that
// compares the lengths of the data. -1 if one of the texts is not a TLSH.
function TlshDistance(const AHashA, AHashB: string; const AWithLength: Boolean = True): Integer;

// the distance as words for a person: 'identical', 'very close', 'close', 'similar', 'loosely related' or 'unrelated'
function TlshDistanceText(const ADistance: Integer): string;

implementation

const
  CBuckets = 128;
  CCodeSize = 32;

  // Pearson permutation of the reference code
  VTable: array[0..255] of Byte = (
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209
  );

  // upper limits of the lengths of the data for the length value
  TopVal: array[0..169] of Cardinal = (
    1, 2, 3, 5, 7, 11, 17, 25,
    38, 57, 86, 129, 194, 291, 437, 656,
    854, 1110, 1443, 1876, 2439, 3171, 3475, 3823,
    4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195,
    9014, 9916, 10907, 11998, 13198, 14518, 15970, 17567,
    19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656,
    41422, 45564, 50121, 55133, 60646, 66711, 73382, 80721,
    88793, 97672, 107439, 118183, 130002, 143002, 157302, 173032,
    190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911,
    408002, 448802, 493682, 543050, 597356, 657091, 722800, 795081,
    874589, 962048, 1058252, 1164078, 1280486, 1408534, 1549388, 1704327,
    1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252, 3653374,
    4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333,
    8614467, 9475909, 10423501, 11465851, 12612437, 13873681, 15261050, 16787154,
    18465870, 20312458, 22343706, 24578077, 27035886, 29739474, 32713425, 35984770,
    39583245, 43541573, 47895730, 52685306, 57953837, 63749221, 70124148, 77136564,
    84850228, 93335252, 102668779, 112935659, 124229227, 136652151, 150317384, 165349128,
    181884040, 200072456, 220079703, 242087671, 266296456, 292926096, 322218735, 354440623,
    389884688, 428873168, 471760495, 518936559, 570830240, 627913311, 690704607, 759775136,
    835752671, 919327967, 1011260767, 1112386880, 1223623232, 1345985727, 1480584256, 1628642751,
    1791507135, 1970657856, 2167723648, 2384496256, 2622945920, 2885240448, 3173764736, 3491141248,
    3840255616, 4224281216
  );

function FastMap(const ASalt, A, B, C: Byte): Byte; inline;
begin
  Result := VTable[VTable[VTable[ASalt xor A] xor B] xor C];
end;

function LengthValue(const ALength: Cardinal): Byte;
var
  LBottom, LTop: Integer;
  LIndex: Integer;
begin
  LBottom := 0;
  LTop := 170;
  LIndex := 85;
  while True do
  begin
    if LIndex = 0 then
      Exit(0);
    if (ALength <= TopVal[LIndex]) and (ALength > TopVal[LIndex - 1]) then
      Exit(Byte(LIndex));
    if ALength < TopVal[LIndex] then
      LTop := LIndex - 1
    else
      LBottom := LIndex + 1;
    LIndex := (LBottom + LTop) div 2;
    if LIndex > 169 then
      Exit(169);
  end;
end;

// the quartile values of the first 128 buckets, as the reference code finds them (the sorted values at the positions 31, 63 and 95)
procedure Quartiles(const ABuckets: array of Cardinal; out AQ1, AQ2, AQ3: Cardinal);
var
  LSorted: array[0..CBuckets - 1] of Cardinal;
  I, J: Integer;
  LValue: Cardinal;
begin
  for I := 0 to CBuckets - 1 do
    LSorted[I] := ABuckets[I];
  // insertion sort: 128 values
  for I := 1 to CBuckets - 1 do
  begin
    LValue := LSorted[I];
    J := I - 1;
    while (J >= 0) and (LSorted[J] > LValue) do
    begin
      LSorted[J + 1] := LSorted[J];
      Dec(J);
    end;
    LSorted[J + 1] := LValue;
  end;
  AQ1 := LSorted[CBuckets div 4 - 1];
  AQ2 := LSorted[CBuckets div 2 - 1];
  AQ3 := LSorted[CBuckets - CBuckets div 4 - 1];
end;

function HexByte(const AValue: Byte): string;
const
  Digits: string = '0123456789ABCDEF';
begin
  Result := Digits[(AValue shr 4) + 1] + Digits[(AValue and 15) + 1];
end;

function SwapNibbles(const AValue: Byte): Byte; inline;
begin
  Result := Byte((AValue shr 4) or (AValue shl 4));
end;

function TlshHash(const AData: TBytes): string;
begin
  Result := TlshHash(AData, 0, Length(AData));
end;

procedure TTlshState.Reset;
begin
  FillChar(FBuckets, SizeOf(FBuckets), 0);
  FillChar(FPrevious, SizeOf(FPrevious), 0);
  FChecksum := 0;
  FCount := 0;
end;

procedure TTlshState.Add(const AData: TBytes; const AStart, ALength: Integer);
var
  I: Integer;
  A, B, C, D, E: Byte;
begin
  B := FPrevious[0];
  C := FPrevious[1];
  D := FPrevious[2];
  E := FPrevious[3];
  for I := AStart to AStart + ALength - 1 do
  begin
    A := AData[I];
    // the window of 5 bytes ends at this byte; the first window is complete at the fifth byte
    if FCount >= 4 then
    begin
      FChecksum := FastMap(1, A, B, FChecksum);
      Inc(FBuckets[FastMap(49, A, B, C)]);
      Inc(FBuckets[FastMap(12, A, B, D)]);
      Inc(FBuckets[FastMap(178, A, C, D)]);
      Inc(FBuckets[FastMap(166, A, C, E)]);
      Inc(FBuckets[FastMap(84, A, B, E)]);
      Inc(FBuckets[FastMap(230, A, D, E)]);
    end;
    E := D;
    D := C;
    C := B;
    B := A;
    Inc(FCount);
  end;
  FPrevious[0] := B;
  FPrevious[1] := C;
  FPrevious[2] := D;
  FPrevious[3] := E;
end;

function TTlshState.Hash: string;
var
  LCode: array[0..CCodeSize - 1] of Byte;
  I, J, LNonZero: Integer;
  LQ1, LQ2, LQ3, LK: Cardinal;
  LH: Byte;
  LQ1Ratio, LQ2Ratio: Byte;
begin
  Result := '';
  if (FCount < TlshMinLength) or (FCount > Int64(TopVal[High(TopVal)])) then
    Exit;
  Quartiles(FBuckets, LQ1, LQ2, LQ3);
  if LQ3 = 0 then
    Exit;
  // more than half of the buckets must hold something
  LNonZero := 0;
  for I := 0 to CBuckets - 1 do
    if FBuckets[I] > 0 then
      Inc(LNonZero);
  if LNonZero <= CBuckets div 2 then
    Exit;
  for I := 0 to CCodeSize - 1 do
  begin
    LH := 0;
    for J := 0 to 3 do
    begin
      LK := FBuckets[4 * I + J];
      if LQ3 < LK then
        LH := Byte(LH + (3 shl (J * 2)))
      else if LQ2 < LK then
        LH := Byte(LH + (2 shl (J * 2)))
      else if LQ1 < LK then
        LH := Byte(LH + (1 shl (J * 2)));
    end;
    LCode[I] := LH;
  end;
  LQ1Ratio := Byte(((Int64(LQ1) * 100) div LQ3) mod 16);
  LQ2Ratio := Byte(((Int64(LQ2) * 100) div LQ3) mod 16);
  // the text: the checksum, the length value and the ratios with the nibbles swapped, then the code from its last byte to its first
  Result := 'T1' + HexByte(SwapNibbles(FChecksum)) + HexByte(SwapNibbles(LengthValue(Cardinal(FCount)))) +
    HexByte(SwapNibbles(Byte(LQ1Ratio or (LQ2Ratio shl 4))));
  for I := CCodeSize - 1 downto 0 do
    Result := Result + HexByte(LCode[I]);
end;

function TlshHash(const AData: TBytes; const AStart, ALength: Integer): string;
var
  LState: TTlshState;
begin
  Result := '';
  if (ALength < TlshMinLength) or (AStart < 0) or (AStart + ALength > Length(AData)) then
    Exit;
  LState.Reset;
  LState.Add(AData, AStart, ALength);
  Result := LState.Hash;
end;

function TlshText(const AData: TBytes): string;
begin
  Result := TlshHash(AData);
  if Result = '' then
  begin
    if Length(AData) < TlshMinLength then
      Result := '(fewer than 50 bytes)'
    else
      Result := '(the bytes vary too little for a hash)';
  end;
end;

function HexValue(const AChar: Char): Integer;
begin
  case AChar of
    '0'..'9': Result := Ord(AChar) - Ord('0');
    'A'..'F': Result := Ord(AChar) - Ord('A') + 10;
    'a'..'f': Result := Ord(AChar) - Ord('a') + 10;
  else
    Result := -1;
  end;
end;

// the bytes of a hash text: checksum, length value, ratios (as they are in the text: nibbles swapped) and the 32 code bytes in the order of the text
function ParseHash(const AHash: string; out ABytes: array of Byte): Boolean;
var
  LText: string;
  I: Integer;
  H, L: Integer;
begin
  Result := False;
  LText := Trim(AHash);
  if (Length(LText) = TlshStringLength) and (LText[1] = 'T') and (LText[2] = '1') then
    LText := Copy(LText, 3, MaxInt);
  if Length(LText) <> 70 then
    Exit;
  for I := 0 to 34 do
  begin
    H := HexValue(LText[2 * I + 1]);
    L := HexValue(LText[2 * I + 2]);
    if (H < 0) or (L < 0) then
      Exit;
    ABytes[I] := Byte(H * 16 + L);
  end;
  Result := True;
end;

function TlshIsValid(const AHash: string): Boolean;
var
  LBytes: array[0..34] of Byte;
begin
  Result := ParseHash(AHash, LBytes);
end;

function ModDiff(const X, Y, ARange: Integer): Integer;
var
  LLeft, LRight: Integer;
begin
  if Y > X then
  begin
    LLeft := Y - X;
    LRight := X + ARange - Y;
  end
  else
  begin
    LLeft := X - Y;
    LRight := Y + ARange - X;
  end;
  if LLeft > LRight then
    Result := LRight
  else
    Result := LLeft;
end;

function PairDistance(const X, Y: Byte): Integer;
var
  K, D: Integer;
begin
  Result := 0;
  for K := 0 to 3 do
  begin
    D := Abs(((X shr (2 * K)) and 3) - ((Y shr (2 * K)) and 3));
    case D of
      0: ;
      1: Inc(Result, 1);
      2: Inc(Result, 2);
    else
      Inc(Result, 6);
    end;
  end;
end;

function TlshDistance(const AHashA, AHashB: string; const AWithLength: Boolean): Integer;
var
  A, B: array[0..34] of Byte;
  LDiff, LD, I: Integer;
begin
  Result := -1;
  if not ParseHash(AHashA, A) or not ParseHash(AHashB, B) then
    Exit;
  LDiff := 0;
  if AWithLength then
  begin
    LD := ModDiff(SwapNibbles(A[1]), SwapNibbles(B[1]), 256);
    if LD = 0 then
      LDiff := 0
    else if LD = 1 then
      LDiff := 1
    else
      LDiff := LD * 12;
  end;
  // the ratios: Q1 is the low nibble of the byte after the swap, Q2 the high nibble
  LD := ModDiff(SwapNibbles(A[2]) and 15, SwapNibbles(B[2]) and 15, 16);
  if LD <= 1 then
    Inc(LDiff, LD)
  else
    Inc(LDiff, (LD - 1) * 12);
  LD := ModDiff(SwapNibbles(A[2]) shr 4, SwapNibbles(B[2]) shr 4, 16);
  if LD <= 1 then
    Inc(LDiff, LD)
  else
    Inc(LDiff, (LD - 1) * 12);
  if A[0] <> B[0] then
    Inc(LDiff);
  for I := 0 to CCodeSize - 1 do
    Inc(LDiff, PairDistance(A[3 + I], B[3 + I]));
  Result := LDiff;
end;

function TlshDistanceText(const ADistance: Integer): string;
begin
  if ADistance < 0 then
    Result := 'not comparable'
  else if ADistance = 0 then
    Result := 'identical'
  else if ADistance <= 30 then
    Result := 'very close'
  else if ADistance <= 90 then
    Result := 'close'
  else if ADistance <= 150 then
    Result := 'similar'
  else if ADistance <= 300 then
    Result := 'loosely related'
  else
    Result := 'unrelated';
end;

end.
