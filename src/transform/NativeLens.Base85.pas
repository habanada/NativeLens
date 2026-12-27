// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Base85;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// Base85 text to bytes, in the three forms that programs use: the alphabet of git and of Python's b85encode ('b85'), ZeroMQ's Z85 ('z85') and Ascii85 ('a85', the
// characters ! to u, z for four zero bytes, an optional <~ and ~>). Reading only; nothing is run.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  Base85Alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~';

// Base85 with the alphabet of git / Python b85encode (0-9 A-Z a-z and !#$%&()*+-;<=>?@^_`{|}~). AText[AStart .. AStart+ACount-1] is taken in groups of five; a group
// that does not fit in 32 bits is counted in ABad (its low 32 bits are kept). A rest of fewer than five characters is left out.
function DecodeBase85(const AText: TBytes; const AStart, ACount: Integer; out ABad: Integer): TBytes;

// Base85 text of a named variant ('b85' git/Python, 'z85' ZeroMQ, 'a85' Ascii85 with z for four zero bytes and optional <~ ~>) as bytes. White space is left out; a last group
// of fewer than five characters is padded with the highest letter as the standards do. ABad counts groups that do not fit in 32 bits and characters that are not of the
// alphabet (both are named in the note of the caller; the decoding goes on).
function DecodeBase85Variant(const AText: TBytes; const AVariant: string; out ABad: Integer): TBytes;

implementation

uses
  {$IFDEF FPC}Math{$ELSE}System.Math{$ENDIF};

var
  GB85: array[0..255] of Integer;
  GB85Ready: Boolean = False;

procedure PrepareTables;
var
  I: Integer;
begin
  if GB85Ready then
    Exit;
  for I := 0 to 255 do
    GB85[I] := -1;
  for I := 1 to Length(Base85Alphabet) do
    GB85[Ord(Base85Alphabet[I])] := I - 1;
  GB85Ready := True;
end;

function DecodeBase85(const AText: TBytes; const AStart, ACount: Integer; out ABad: Integer): TBytes;
var
  LGroups, G, K, N: Integer;
  V: UInt64;
  LValue: Cardinal;
begin
  PrepareTables;
  ABad := 0;
  SetLength(Result, 0);
  if (AStart < 0) or (ACount < 5) or (AStart + ACount > Length(AText)) then
    Exit;
  LGroups := ACount div 5;
  SetLength(Result, LGroups * 4);
  N := 0;
  for G := 0 to LGroups - 1 do
  begin
    V := 0;
    for K := 0 to 4 do
      V := V * 85 + UInt64(Max(0, GB85[AText[AStart + G * 5 + K]]));
    if V > $FFFFFFFF then
      Inc(ABad);
    LValue := Cardinal(V and $FFFFFFFF);
    Result[N] := Byte(LValue shr 24);
    Result[N + 1] := Byte(LValue shr 16);
    Result[N + 2] := Byte(LValue shr 8);
    Result[N + 3] := Byte(LValue);
    Inc(N, 4);
  end;
end;

function DecodeBase85Variant(const AText: TBytes; const AVariant: string; out ABad: Integer): TBytes;
const
  Z85Alphabet = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';
var
  LTable: array[0..255] of Integer;
  LIsA85: Boolean;
  I, LFill, N, K, LFrom, LTo: Integer;
  V: UInt64;
  LGroup: array[0..4] of Integer;
  LAlphabet: string;
  LOut: TBytes;

  procedure Emit(const AWord: Cardinal; const ACount: Integer);
  var
    J: Integer;
  begin
    for J := 0 to ACount - 1 do
    begin
      if N >= Length(LOut) then
        SetLength(LOut, Max(64, Length(LOut) * 2));
      LOut[N] := Byte(AWord shr (24 - 8 * J));
      Inc(N);
    end;
  end;

  procedure Flush;
  var
    J: Integer;
  begin
    if LFill = 0 then
      Exit;
    for J := LFill to 4 do
      LGroup[J] := 84;
    V := 0;
    for J := 0 to 4 do
      V := V * 85 + UInt64(LGroup[J]);
    if V > $FFFFFFFF then
      Inc(ABad);
    Emit(Cardinal(V and $FFFFFFFF), LFill - 1);
    LFill := 0;
  end;

begin
  ABad := 0;
  N := 0;
  LFill := 0;
  SetLength(LOut, 0);
  LIsA85 := SameText(AVariant, 'a85');
  for I := 0 to 255 do
    LTable[I] := -1;
  if LIsA85 then
  begin
    for I := 33 to 117 do
      LTable[I] := I - 33;
  end
  else
  begin
    if SameText(AVariant, 'z85') then
      LAlphabet := Z85Alphabet
    else
      LAlphabet := Base85Alphabet;
    for I := 1 to Length(LAlphabet) do
      LTable[Ord(LAlphabet[I])] := I - 1;
  end;
  LFrom := 0;
  LTo := High(AText);
  if LIsA85 then
  begin
    // the optional <~ and ~> around the text
    while (LFrom < LTo) and (AText[LFrom] in [9, 10, 13, 32]) do
      Inc(LFrom);
    if (LFrom + 1 <= LTo) and (AText[LFrom] = Ord('<')) and (AText[LFrom + 1] = Ord('~')) then
      Inc(LFrom, 2);
  end;
  I := LFrom;
  while I <= LTo do
  begin
    K := AText[I];
    Inc(I);
    if K in [9, 10, 13, 32] then
      Continue;
    if LIsA85 and (K = Ord('~')) then
      Break;
    if LIsA85 and (K = Ord('z')) and (LFill = 0) then
    begin
      Emit(0, 4);
      Continue;
    end;
    if LTable[K] < 0 then
    begin
      Inc(ABad);
      Continue;
    end;
    LGroup[LFill] := LTable[K];
    Inc(LFill);
    if LFill = 5 then
    begin
      V := 0;
      for K := 0 to 4 do
        V := V * 85 + UInt64(LGroup[K]);
      if V > $FFFFFFFF then
        Inc(ABad);
      Emit(Cardinal(V and $FFFFFFFF), 4);
      LFill := 0;
    end;
  end;
  Flush;
  SetLength(LOut, N);
  Result := LOut;
end;

end.
