// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.TransformCrypto;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// More steps for the transformation chain (NativeLens.Transform): the decoders that malware is made of beyond xor and RC4.
//
//   * arithmetic on words of 16, 32 or 64 bits (little endian): xor16 xor32 xor64, add16 ..., sub16 ..., mul mul16 ..., rol16 ..., ror16 ...
//   * xorstr: xor with a text as the key
//   * block ciphers (ECB or CBC): aes (128, 192, 256 bit), des, 3des, rc2, tea, xtea, blowfish (NativeLens.Blowfish); xxtea over the whole data
//   * stream ciphers: chacha20, salsa20, sosemanuk (NativeLens.Sosemanuk)
//   * xorprev: xor with the previous byte (chained decoders)
//   * subst: simple substitution of bytes (a 256 byte table, or a list of bytes and a list of their replacements)
//
// Written from the published descriptions (FIPS 197, FIPS 46-3, RFC 2268, RFC 8439, the papers of Bernstein, Wheeler and Needham); no code of another project. The same code runs
// under Delphi and Free Pascal. Untrusted data: the output has the size of the input (plus one block of padding), nothing reads outside the input.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// True for the names that this unit carries out
function IsCryptoStep(const AName: string): Boolean;

// One step of this unit; AError is '' when it worked. ANote: what the step did that the person should know (padding removed, a part of a block left out).
function ApplyCryptoStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;

implementation

uses
  NativeLens.Sosemanuk, NativeLens.Blowfish, NativeLens.TransformHash;

const
  Names: array[0..32] of string = ('xor16', 'xor32', 'xor64', 'add16', 'add32', 'add64', 'sub16', 'sub32', 'sub64', 'mul', 'mul16', 'mul32', 'mul64',
    'rol16', 'rol32', 'rol64', 'ror16', 'ror32', 'ror64', 'xorstr', 'aes', 'des', '3des', 'rc2', 'tea', 'xtea', 'chacha20', 'salsa20', 'sosemanuk', 'subst', 'blowfish', 'xxtea', 'xorprev');

function IsCryptoStep(const AName: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(Names) do
    if Names[I] = AName then
      Exit(True);
  Result := False;
end;

{ small helpers }

function HexValue(C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - Ord('0');
    'a'..'f': Result := Ord(C) - Ord('a') + 10;
    'A'..'F': Result := Ord(C) - Ord('A') + 10;
  else
    Result := -1;
  end;
end;

// '5a 7B', '0x5a,0x7b', '\x5a\x7b', '5A7B'
function HexBytes(const AText: string; out ABytes: TBytes): Boolean;
var
  I, V, LHigh, LCount: Integer;
  LText: string;
begin
  Result := False;
  SetLength(ABytes, 0);
  LText := StringReplace(AText, '0x', ' ', [rfReplaceAll, rfIgnoreCase]);
  LText := StringReplace(LText, '\x', ' ', [rfReplaceAll, rfIgnoreCase]);
  SetLength(ABytes, Length(LText) div 2 + 1);
  LCount := 0;
  LHigh := -1;
  for I := 1 to Length(LText) do
  begin
    V := HexValue(LText[I]);
    if V < 0 then
    begin
      // a separator must not stand inside a byte
      if LHigh >= 0 then
        Exit;
      Continue;
    end;
    if LHigh < 0 then
      LHigh := V
    else
    begin
      ABytes[LCount] := Byte(LHigh * 16 + V);
      Inc(LCount);
      LHigh := -1;
    end;
  end;
  if LHigh >= 0 then
    Exit;
  SetLength(ABytes, LCount);
  Result := LCount > 0;
end;

// decimal, 0x.. or $.. as hex, an h at the end as hex; up to 64 bits
function NumberValue(const AText: string; out AValue: UInt64): Boolean;
var
  I, V: Integer;
  S: string;
  LHex: Boolean;
begin
  Result := False;
  AValue := 0;
  S := Trim(AText);
  if S = '' then
    Exit;
  LHex := False;
  if (Length(S) > 2) and (S[1] = '0') and ((S[2] = 'x') or (S[2] = 'X')) then
  begin
    LHex := True;
    Delete(S, 1, 2);
  end
  else if S[1] = '$' then
  begin
    LHex := True;
    Delete(S, 1, 1);
  end
  else if (Length(S) > 1) and ((S[Length(S)] = 'h') or (S[Length(S)] = 'H')) then
  begin
    LHex := True;
    Delete(S, Length(S), 1);
  end;
  if (S = '') or (Length(S) > 20) then
    Exit;
  if LHex and (Length(S) > 16) then
    Exit;
  for I := 1 to Length(S) do
  begin
    V := HexValue(S[I]);
    if LHex then
    begin
      if V < 0 then
        Exit;
      AValue := (AValue shl 4) or UInt64(V);
    end
    else
    begin
      if (V < 0) or (V > 9) then
        Exit;
      if AValue > (High(UInt64) - UInt64(V)) div 10 then
        Exit;
      AValue := AValue * 10 + UInt64(V);
    end;
  end;
  Result := True;
end;

function Rol32(X: Cardinal; N: Integer): Cardinal;
begin
  N := N and 31;
  if N = 0 then
    Exit(X);
  Result := (X shl N) or (X shr (32 - N));
end;

function Ror32(X: Cardinal; N: Integer): Cardinal;
begin
  Result := Rol32(X, 32 - (N and 31));
end;

function Rol16(X: Word; N: Integer): Word;
begin
  N := N and 15;
  if N = 0 then
    Exit(X);
  Result := Word(((X shl N) or (X shr (16 - N))) and $FFFF);
end;

function Ror16(X: Word; N: Integer): Word;
begin
  Result := Rol16(X, 16 - (N and 15));
end;

function Rol64(X: UInt64; N: Integer): UInt64;
begin
  N := N and 63;
  if N = 0 then
    Exit(X);
  Result := (X shl N) or (X shr (64 - N));
end;

function Le32(const A: TBytes; AOffset: Integer): Cardinal;
begin
  Result := Cardinal(A[AOffset]) or (Cardinal(A[AOffset + 1]) shl 8) or (Cardinal(A[AOffset + 2]) shl 16) or (Cardinal(A[AOffset + 3]) shl 24);
end;

function Be32(const A: TBytes; AOffset: Integer): Cardinal;
begin
  Result := Cardinal(A[AOffset + 3]) or (Cardinal(A[AOffset + 2]) shl 8) or (Cardinal(A[AOffset + 1]) shl 16) or (Cardinal(A[AOffset]) shl 24);
end;

procedure PutLe32(var A: TBytes; AOffset: Integer; V: Cardinal);
begin
  A[AOffset] := Byte(V);
  A[AOffset + 1] := Byte(V shr 8);
  A[AOffset + 2] := Byte(V shr 16);
  A[AOffset + 3] := Byte(V shr 24);
end;

procedure PutBe32(var A: TBytes; AOffset: Integer; V: Cardinal);
begin
  A[AOffset + 3] := Byte(V);
  A[AOffset + 2] := Byte(V shr 8);
  A[AOffset + 1] := Byte(V shr 16);
  A[AOffset] := Byte(V shr 24);
end;

{ words of 16, 32, 64 bits }

function SizedOp(const AInput: TBytes; const ABase: string; ABits: Integer; AValue: UInt64; out ANote: string): TBytes;
var
  LBytes, I, K, N: Integer;
  X, LMask: UInt64;
begin
  LBytes := ABits div 8;
  N := Length(AInput) div LBytes;
  SetLength(Result, Length(AInput));
  if Length(AInput) > 0 then
    Move(AInput[0], Result[0], Length(AInput));
  if ABits = 64 then
    LMask := High(UInt64)
  else
    LMask := (UInt64(1) shl ABits) - 1;
  for I := 0 to N - 1 do
  begin
    X := 0;
    for K := LBytes - 1 downto 0 do
      X := (X shl 8) or AInput[I * LBytes + K];
    if ABase = 'xor' then
      X := X xor AValue
    else if ABase = 'add' then
      X := X + AValue
    else if ABase = 'sub' then
      X := X - AValue
    else if ABase = 'mul' then
      X := X * AValue
    else if ABase = 'rol' then
      X := ((X shl (AValue mod UInt64(ABits))) or (X shr ((UInt64(ABits) - AValue mod UInt64(ABits)) mod UInt64(ABits)))) and LMask
    else if ABase = 'ror' then
      X := ((X shr (AValue mod UInt64(ABits))) or (X shl ((UInt64(ABits) - AValue mod UInt64(ABits)) mod UInt64(ABits)))) and LMask;
    X := X and LMask;
    for K := 0 to LBytes - 1 do
    begin
      Result[I * LBytes + K] := Byte(X and $FF);
      X := X shr 8;
    end;
  end;
  ANote := '';
  if Length(AInput) mod LBytes <> 0 then
    ANote := IntToStr(Length(AInput) mod LBytes) + ' bytes at the end do not fill a word of ' + IntToStr(ABits) + ' bits and were left as they are';
end;

{ AES (FIPS 197) }

var
  GSBox, GInvSBox: array[0..255] of Byte;
  GAesReady: Boolean;

procedure InitAes;
var
  P, Q, X, I: Integer;
begin
  if GAesReady then
    Exit;
  P := 1;
  Q := 1;
  repeat
    // multiply P by 3 in GF(2^8)
    P := (P xor ((P shl 1) and $FF) xor (((P and $80) shr 7) * $1B)) and $FF;
    // divide Q by 3
    Q := Q xor ((Q shl 1) and $FF);
    Q := Q xor ((Q shl 2) and $FF);
    Q := Q xor ((Q shl 4) and $FF);
    if (Q and $80) <> 0 then
      Q := Q xor $09;
    X := Q xor (((Q shl 1) or (Q shr 7)) and $FF) xor (((Q shl 2) or (Q shr 6)) and $FF) xor (((Q shl 3) or (Q shr 5)) and $FF) xor (((Q shl 4) or (Q shr 4)) and $FF);
    GSBox[P] := Byte((X xor $63) and $FF);
  until P = 1;
  GSBox[0] := $63;
  for I := 0 to 255 do
    GInvSBox[GSBox[I]] := Byte(I);
  GAesReady := True;
end;

function XTime(B: Byte): Byte;
begin
  Result := Byte(((B shl 1) xor (((B shr 7) and 1) * $1B)) and $FF);
end;

function GMul(A, B: Byte): Byte;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to 7 do
  begin
    if (B and 1) <> 0 then
      Result := Result xor A;
    A := XTime(A);
    B := B shr 1;
  end;
end;

type
  TBlockKind = (bkAes, bkDes, bkRc2, bkTea, bkXtea, bkBlowfish);

  TBlockCtx = record
    Kind: TBlockKind;
    BlockSize: Integer;
    // AES: the expanded key (up to 15 round keys of 16 bytes)
    AesKey: array[0..239] of Byte;
    AesRounds: Integer;
    // DES: 16 subkeys of up to three keys
    DesKeys: array[0..2, 0..15] of UInt64;
    DesCount: Integer;
    Rc2Key: array[0..63] of Word;
    TeaKey: array[0..3] of Cardinal;
    TeaRounds: Integer;
    BigEndian: Boolean;
    Bf: TBlowfishCtx;
  end;

procedure AesExpandKey(var C: TBlockCtx; const AKey: TBytes);
var
  NK, NR, I, J, LTotal: Integer;
  T: array[0..3] of Byte;
  LRcon: Byte;
  LTmp: Byte;
begin
  InitAes;
  NK := Length(AKey) div 4;
  NR := NK + 6;
  C.AesRounds := NR;
  LTotal := 16 * (NR + 1);
  Move(AKey[0], C.AesKey[0], Length(AKey));
  LRcon := 1;
  I := NK;
  while I * 4 < LTotal do
  begin
    for J := 0 to 3 do
      T[J] := C.AesKey[(I - 1) * 4 + J];
    if I mod NK = 0 then
    begin
      LTmp := T[0];
      T[0] := GSBox[T[1]] xor LRcon;
      T[1] := GSBox[T[2]];
      T[2] := GSBox[T[3]];
      T[3] := GSBox[LTmp];
      LRcon := XTime(LRcon);
    end
    else if (NK > 6) and (I mod NK = 4) then
      for J := 0 to 3 do
        T[J] := GSBox[T[J]];
    for J := 0 to 3 do
      C.AesKey[I * 4 + J] := C.AesKey[(I - NK) * 4 + J] xor T[J];
    Inc(I);
  end;
end;

procedure AesAddKey(var S: array of Byte; const C: TBlockCtx; ARound: Integer);
var
  I: Integer;
begin
  for I := 0 to 15 do
    S[I] := S[I] xor C.AesKey[ARound * 16 + I];
end;

procedure AesEncryptBlock(const C: TBlockCtx; var AData: TBytes; AOffset: Integer);
var
  S, T: array[0..15] of Byte;
  R, I, K: Integer;
  A0, A1, A2, A3: Byte;
begin
  for I := 0 to 15 do
    S[I] := AData[AOffset + I];
  AesAddKey(S, C, 0);
  for R := 1 to C.AesRounds do
  begin
    for I := 0 to 15 do
      S[I] := GSBox[S[I]];
    // ShiftRows (the state is stored by columns: index = column * 4 + row)
    for I := 0 to 3 do
      for K := 0 to 3 do
        T[((I - K) and 3) * 4 + K] := S[I * 4 + K];
    S := T;
    if R < C.AesRounds then
      for I := 0 to 3 do
      begin
        A0 := S[I * 4]; A1 := S[I * 4 + 1]; A2 := S[I * 4 + 2]; A3 := S[I * 4 + 3];
        S[I * 4] := XTime(A0) xor (XTime(A1) xor A1) xor A2 xor A3;
        S[I * 4 + 1] := A0 xor XTime(A1) xor (XTime(A2) xor A2) xor A3;
        S[I * 4 + 2] := A0 xor A1 xor XTime(A2) xor (XTime(A3) xor A3);
        S[I * 4 + 3] := (XTime(A0) xor A0) xor A1 xor A2 xor XTime(A3);
      end;
    AesAddKey(S, C, R);
  end;
  for I := 0 to 15 do
    AData[AOffset + I] := S[I];
end;

procedure AesDecryptBlock(const C: TBlockCtx; var AData: TBytes; AOffset: Integer);
var
  S, T: array[0..15] of Byte;
  R, I, K: Integer;
  A0, A1, A2, A3: Byte;
begin
  for I := 0 to 15 do
    S[I] := AData[AOffset + I];
  AesAddKey(S, C, C.AesRounds);
  for R := C.AesRounds - 1 downto 0 do
  begin
    // InvShiftRows
    for I := 0 to 3 do
      for K := 0 to 3 do
        T[((I + K) and 3) * 4 + K] := S[I * 4 + K];
    S := T;
    for I := 0 to 15 do
      S[I] := GInvSBox[S[I]];
    AesAddKey(S, C, R);
    if R > 0 then
      for I := 0 to 3 do
      begin
        A0 := S[I * 4]; A1 := S[I * 4 + 1]; A2 := S[I * 4 + 2]; A3 := S[I * 4 + 3];
        S[I * 4] := GMul(A0, 14) xor GMul(A1, 11) xor GMul(A2, 13) xor GMul(A3, 9);
        S[I * 4 + 1] := GMul(A0, 9) xor GMul(A1, 14) xor GMul(A2, 11) xor GMul(A3, 13);
        S[I * 4 + 2] := GMul(A0, 13) xor GMul(A1, 9) xor GMul(A2, 14) xor GMul(A3, 11);
        S[I * 4 + 3] := GMul(A0, 11) xor GMul(A1, 13) xor GMul(A2, 9) xor GMul(A3, 14);
      end;
  end;
  for I := 0 to 15 do
    AData[AOffset + I] := S[I];
end;

{ DES (FIPS 46-3) }

const
  DesIP: array[0..63] of Byte = (58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7);
  DesFP: array[0..63] of Byte = (40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25);
  DesE: array[0..47] of Byte = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1);
  DesP: array[0..31] of Byte = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25);
  DesPC1: array[0..55] of Byte = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4);
  DesPC2: array[0..47] of Byte = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32);
  DesShifts: array[0..15] of Byte = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1);
  DesS: array[0..7, 0..63] of Byte = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11));

function DesPermute(const ATable: array of Byte; AInBits: Integer; AValue: UInt64): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(ATable) do
    Result := (Result shl 1) or ((AValue shr (AInBits - ATable[I])) and 1);
end;

procedure DesSchedule(var AKeys: array of UInt64; const AKey: TBytes; AOffset: Integer);
var
  K, CD, C, D: UInt64;
  I, R: Integer;
begin
  K := 0;
  for I := 0 to 7 do
    K := (K shl 8) or AKey[AOffset + I];
  CD := DesPermute(DesPC1, 64, K);
  C := (CD shr 28) and $0FFFFFFF;
  D := CD and $0FFFFFFF;
  for R := 0 to 15 do
  begin
    for I := 1 to DesShifts[R] do
    begin
      C := ((C shl 1) or (C shr 27)) and $0FFFFFFF;
      D := ((D shl 1) or (D shr 27)) and $0FFFFFFF;
    end;
    AKeys[R] := DesPermute(DesPC2, 56, (C shl 28) or D);
  end;
end;

function DesRound(AData: UInt64; const AKeys: array of UInt64; ADecrypt: Boolean): UInt64;
var
  X, E, F: UInt64;
  L, R, T: Cardinal;
  I, J, Idx: Integer;
  LRow, LCol: Integer;
  LSix: Integer;
begin
  X := DesPermute(DesIP, 64, AData);
  L := Cardinal(X shr 32);
  R := Cardinal(X and $FFFFFFFF);
  for I := 0 to 15 do
  begin
    if ADecrypt then
      Idx := 15 - I
    else
      Idx := I;
    E := DesPermute(DesE, 32, R) xor AKeys[Idx];
    F := 0;
    for J := 0 to 7 do
    begin
      LSix := Integer((E shr (42 - 6 * J)) and $3F);
      LRow := ((LSix shr 4) and 2) or (LSix and 1);
      LCol := (LSix shr 1) and 15;
      F := (F shl 4) or DesS[J, LRow * 16 + LCol];
    end;
    F := DesPermute(DesP, 32, F);
    T := R;
    R := L xor Cardinal(F);
    L := T;
  end;
  // the last exchange is undone: the halves go to the final permutation as R, L
  Result := DesPermute(DesFP, 64, (UInt64(R) shl 32) or UInt64(L));
end;

function DesBlockValue(const A: TBytes; AOffset: Integer): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to 7 do
    Result := (Result shl 8) or A[AOffset + I];
end;

procedure PutDesBlock(var A: TBytes; AOffset: Integer; V: UInt64);
var
  I: Integer;
begin
  for I := 7 downto 0 do
  begin
    A[AOffset + I] := Byte(V and $FF);
    V := V shr 8;
  end;
end;

procedure DesCryptBlock(const C: TBlockCtx; var AData: TBytes; AOffset: Integer; ADecrypt: Boolean);
var
  V: UInt64;
begin
  V := DesBlockValue(AData, AOffset);
  if C.DesCount = 1 then
    V := DesRound(V, C.DesKeys[0], ADecrypt)
  else if not ADecrypt then
    V := DesRound(DesRound(DesRound(V, C.DesKeys[0], False), C.DesKeys[1], True), C.DesKeys[2], False)
  else
    V := DesRound(DesRound(DesRound(V, C.DesKeys[2], True), C.DesKeys[1], False), C.DesKeys[0], True);
  PutDesBlock(AData, AOffset, V);
end;

{ RC2 (RFC 2268) }

const
  Rc2Pi: array[0..255] of Byte = (
    $D9, $78, $F9, $C4, $19, $DD, $B5, $ED, $28, $E9, $FD, $79, $4A, $A0, $D8, $9D,
    $C6, $7E, $37, $83, $2B, $76, $53, $8E, $62, $4C, $64, $88, $44, $8B, $FB, $A2,
    $17, $9A, $59, $F5, $87, $B3, $4F, $13, $61, $45, $6D, $8D, $09, $81, $7D, $32,
    $BD, $8F, $40, $EB, $86, $B7, $7B, $0B, $F0, $95, $21, $22, $5C, $6B, $4E, $82,
    $54, $D6, $65, $93, $CE, $60, $B2, $1C, $73, $56, $C0, $14, $A7, $8C, $F1, $DC,
    $12, $75, $CA, $1F, $3B, $BE, $E4, $D1, $42, $3D, $D4, $30, $A3, $3C, $B6, $26,
    $6F, $BF, $0E, $DA, $46, $69, $07, $57, $27, $F2, $1D, $9B, $BC, $94, $43, $03,
    $F8, $11, $C7, $F6, $90, $EF, $3E, $E7, $06, $C3, $D5, $2F, $C8, $66, $1E, $D7,
    $08, $E8, $EA, $DE, $80, $52, $EE, $F7, $84, $AA, $72, $AC, $35, $4D, $6A, $2A,
    $96, $1A, $D2, $71, $5A, $15, $49, $74, $4B, $9F, $D0, $5E, $04, $18, $A4, $EC,
    $C2, $E0, $41, $6E, $0F, $51, $CB, $CC, $24, $91, $AF, $50, $A1, $F4, $70, $39,
    $99, $7C, $3A, $85, $23, $B8, $B4, $7A, $FC, $02, $36, $5B, $25, $55, $97, $31,
    $2D, $5D, $FA, $98, $E3, $8A, $92, $AE, $05, $DF, $29, $10, $67, $6C, $BA, $C9,
    $D3, $00, $E6, $CF, $E1, $9E, $A8, $2C, $63, $16, $01, $3F, $58, $E2, $89, $A9,
    $0D, $38, $34, $1B, $AB, $33, $FF, $B0, $BB, $48, $0C, $5F, $B9, $B1, $CD, $2E,
    $C5, $F3, $DB, $47, $E5, $A5, $9C, $77, $0A, $A6, $20, $68, $FE, $7F, $C1, $AD);

procedure Rc2Expand(var C: TBlockCtx; const AKey: TBytes; ABits: Integer);
var
  L: array[0..127] of Byte;
  T, T8, TM, I: Integer;
begin
  T := Length(AKey);
  for I := 0 to T - 1 do
    L[I] := AKey[I];
  for I := T to 127 do
    L[I] := Rc2Pi[(L[I - 1] + L[I - T]) and $FF];
  T8 := (ABits + 7) div 8;
  TM := 255 mod (1 shl (8 + ABits - 8 * T8));
  L[128 - T8] := Rc2Pi[L[128 - T8] and TM];
  for I := 127 - T8 downto 0 do
    L[I] := Rc2Pi[L[I + 1] xor L[I + T8]];
  for I := 0 to 63 do
    C.Rc2Key[I] := Word(L[2 * I] or (L[2 * I + 1] shl 8));
end;

procedure Rc2Encrypt(const C: TBlockCtx; var AData: TBytes; AOffset: Integer);
var
  R: array[0..3] of Word;
  I, J: Integer;
begin
  for I := 0 to 3 do
    R[I] := Word(AData[AOffset + 2 * I] or (AData[AOffset + 2 * I + 1] shl 8));
  J := 0;
  for I := 0 to 15 do
  begin
    R[0] := Word(R[0] + C.Rc2Key[J] + (R[3] and R[2]) + ((not R[3]) and R[1]) and $FFFF); Inc(J); R[0] := Rol16(R[0], 1);
    R[1] := Word(R[1] + C.Rc2Key[J] + (R[0] and R[3]) + ((not R[0]) and R[2]) and $FFFF); Inc(J); R[1] := Rol16(R[1], 2);
    R[2] := Word(R[2] + C.Rc2Key[J] + (R[1] and R[0]) + ((not R[1]) and R[3]) and $FFFF); Inc(J); R[2] := Rol16(R[2], 3);
    R[3] := Word(R[3] + C.Rc2Key[J] + (R[2] and R[1]) + ((not R[2]) and R[0]) and $FFFF); Inc(J); R[3] := Rol16(R[3], 5);
    if (I = 4) or (I = 10) then
    begin
      R[0] := Word(R[0] + C.Rc2Key[R[3] and 63]);
      R[1] := Word(R[1] + C.Rc2Key[R[0] and 63]);
      R[2] := Word(R[2] + C.Rc2Key[R[1] and 63]);
      R[3] := Word(R[3] + C.Rc2Key[R[2] and 63]);
    end;
  end;
  for I := 0 to 3 do
  begin
    AData[AOffset + 2 * I] := Byte(R[I] and $FF);
    AData[AOffset + 2 * I + 1] := Byte(R[I] shr 8);
  end;
end;

procedure Rc2Decrypt(const C: TBlockCtx; var AData: TBytes; AOffset: Integer);
var
  R: array[0..3] of Word;
  I, J: Integer;
begin
  for I := 0 to 3 do
    R[I] := Word(AData[AOffset + 2 * I] or (AData[AOffset + 2 * I + 1] shl 8));
  J := 63;
  for I := 15 downto 0 do
  begin
    R[3] := Ror16(R[3], 5); R[3] := Word(R[3] - C.Rc2Key[J] - (R[2] and R[1]) - ((not R[2]) and R[0]) and $FFFF); Dec(J);
    R[2] := Ror16(R[2], 3); R[2] := Word(R[2] - C.Rc2Key[J] - (R[1] and R[0]) - ((not R[1]) and R[3]) and $FFFF); Dec(J);
    R[1] := Ror16(R[1], 2); R[1] := Word(R[1] - C.Rc2Key[J] - (R[0] and R[3]) - ((not R[0]) and R[2]) and $FFFF); Dec(J);
    R[0] := Ror16(R[0], 1); R[0] := Word(R[0] - C.Rc2Key[J] - (R[3] and R[2]) - ((not R[3]) and R[1]) and $FFFF); Dec(J);
    if (I = 5) or (I = 11) then
    begin
      R[3] := Word(R[3] - C.Rc2Key[R[2] and 63]);
      R[2] := Word(R[2] - C.Rc2Key[R[1] and 63]);
      R[1] := Word(R[1] - C.Rc2Key[R[0] and 63]);
      R[0] := Word(R[0] - C.Rc2Key[R[3] and 63]);
    end;
  end;
  for I := 0 to 3 do
  begin
    AData[AOffset + 2 * I] := Byte(R[I] and $FF);
    AData[AOffset + 2 * I + 1] := Byte(R[I] shr 8);
  end;
end;

{ TEA and XTEA }

const
  TeaDelta = Cardinal($9E3779B9);

procedure TeaCrypt(const C: TBlockCtx; var AData: TBytes; AOffset: Integer; ADecrypt: Boolean);
var
  V0, V1, LSum: Cardinal;
  I: Integer;
begin
  if C.BigEndian then
  begin
    V0 := Be32(AData, AOffset);
    V1 := Be32(AData, AOffset + 4);
  end
  else
  begin
    V0 := Le32(AData, AOffset);
    V1 := Le32(AData, AOffset + 4);
  end;
  if not ADecrypt then
  begin
    LSum := 0;
    for I := 1 to C.TeaRounds do
      if C.Kind = bkTea then
      begin
        LSum := LSum + TeaDelta;
        V0 := V0 + (((V1 shl 4) + C.TeaKey[0]) xor (V1 + LSum) xor ((V1 shr 5) + C.TeaKey[1]));
        V1 := V1 + (((V0 shl 4) + C.TeaKey[2]) xor (V0 + LSum) xor ((V0 shr 5) + C.TeaKey[3]));
      end
      else
      begin
        V0 := V0 + ((((V1 shl 4) xor (V1 shr 5)) + V1) xor (LSum + C.TeaKey[LSum and 3]));
        LSum := LSum + TeaDelta;
        V1 := V1 + ((((V0 shl 4) xor (V0 shr 5)) + V0) xor (LSum + C.TeaKey[(LSum shr 11) and 3]));
      end;
  end
  else
  begin
    LSum := TeaDelta * Cardinal(C.TeaRounds);
    for I := 1 to C.TeaRounds do
      if C.Kind = bkTea then
      begin
        V1 := V1 - (((V0 shl 4) + C.TeaKey[2]) xor (V0 + LSum) xor ((V0 shr 5) + C.TeaKey[3]));
        V0 := V0 - (((V1 shl 4) + C.TeaKey[0]) xor (V1 + LSum) xor ((V1 shr 5) + C.TeaKey[1]));
        LSum := LSum - TeaDelta;
      end
      else
      begin
        V1 := V1 - ((((V0 shl 4) xor (V0 shr 5)) + V0) xor (LSum + C.TeaKey[(LSum shr 11) and 3]));
        LSum := LSum - TeaDelta;
        V0 := V0 - ((((V1 shl 4) xor (V1 shr 5)) + V1) xor (LSum + C.TeaKey[LSum and 3]));
      end;
  end;
  if C.BigEndian then
  begin
    PutBe32(AData, AOffset, V0);
    PutBe32(AData, AOffset + 4, V1);
  end
  else
  begin
    PutLe32(AData, AOffset, V0);
    PutLe32(AData, AOffset + 4, V1);
  end;
end;

{ one block }

procedure BlowfishCrypt(const C: TBlockCtx; var AData: TBytes; AOffset: Integer; ADecrypt: Boolean);
var
  L, R: Cardinal;
begin
  if C.BigEndian then
  begin
    L := Be32(AData, AOffset);
    R := Be32(AData, AOffset + 4);
  end
  else
  begin
    L := Le32(AData, AOffset);
    R := Le32(AData, AOffset + 4);
  end;
  if ADecrypt then
    BlowfishDecryptWords(C.Bf, L, R)
  else
    BlowfishEncryptWords(C.Bf, L, R);
  if C.BigEndian then
  begin
    PutBe32(AData, AOffset, L);
    PutBe32(AData, AOffset + 4, R);
  end
  else
  begin
    PutLe32(AData, AOffset, L);
    PutLe32(AData, AOffset + 4, R);
  end;
end;

procedure CryptBlock(const C: TBlockCtx; var AData: TBytes; AOffset: Integer; ADecrypt: Boolean);
begin
  case C.Kind of
    bkAes: if ADecrypt then AesDecryptBlock(C, AData, AOffset) else AesEncryptBlock(C, AData, AOffset);
    bkDes: DesCryptBlock(C, AData, AOffset, ADecrypt);
    bkRc2: if ADecrypt then Rc2Decrypt(C, AData, AOffset) else Rc2Encrypt(C, AData, AOffset);
    bkTea, bkXtea: TeaCrypt(C, AData, AOffset, ADecrypt);
    bkBlowfish: BlowfishCrypt(C, AData, AOffset, ADecrypt);
  end;
end;

{ stream ciphers }

procedure ChaChaBlock(const AState: array of Cardinal; var AOut: array of Byte);
var
  X: array[0..15] of Cardinal;
  I: Integer;

  procedure QR(A, B, C, D: Integer);
  begin
    X[A] := X[A] + X[B]; X[D] := Rol32(X[D] xor X[A], 16);
    X[C] := X[C] + X[D]; X[B] := Rol32(X[B] xor X[C], 12);
    X[A] := X[A] + X[B]; X[D] := Rol32(X[D] xor X[A], 8);
    X[C] := X[C] + X[D]; X[B] := Rol32(X[B] xor X[C], 7);
  end;

begin
  for I := 0 to 15 do
    X[I] := AState[I];
  for I := 1 to 10 do
  begin
    QR(0, 4, 8, 12); QR(1, 5, 9, 13); QR(2, 6, 10, 14); QR(3, 7, 11, 15);
    QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7, 8, 13); QR(3, 4, 9, 14);
  end;
  for I := 0 to 15 do
  begin
    X[I] := X[I] + AState[I];
    AOut[I * 4] := Byte(X[I]);
    AOut[I * 4 + 1] := Byte(X[I] shr 8);
    AOut[I * 4 + 2] := Byte(X[I] shr 16);
    AOut[I * 4 + 3] := Byte(X[I] shr 24);
  end;
end;

procedure SalsaBlock(const AState: array of Cardinal; var AOut: array of Byte);
var
  X: array[0..15] of Cardinal;
  I: Integer;
begin
  for I := 0 to 15 do
    X[I] := AState[I];
  for I := 1 to 10 do
  begin
    X[4] := X[4] xor Rol32(X[0] + X[12], 7); X[8] := X[8] xor Rol32(X[4] + X[0], 9);
    X[12] := X[12] xor Rol32(X[8] + X[4], 13); X[0] := X[0] xor Rol32(X[12] + X[8], 18);
    X[9] := X[9] xor Rol32(X[5] + X[1], 7); X[13] := X[13] xor Rol32(X[9] + X[5], 9);
    X[1] := X[1] xor Rol32(X[13] + X[9], 13); X[5] := X[5] xor Rol32(X[1] + X[13], 18);
    X[14] := X[14] xor Rol32(X[10] + X[6], 7); X[2] := X[2] xor Rol32(X[14] + X[10], 9);
    X[6] := X[6] xor Rol32(X[2] + X[14], 13); X[10] := X[10] xor Rol32(X[6] + X[2], 18);
    X[3] := X[3] xor Rol32(X[15] + X[11], 7); X[7] := X[7] xor Rol32(X[3] + X[15], 9);
    X[11] := X[11] xor Rol32(X[7] + X[3], 13); X[15] := X[15] xor Rol32(X[11] + X[7], 18);
    X[1] := X[1] xor Rol32(X[0] + X[3], 7); X[2] := X[2] xor Rol32(X[1] + X[0], 9);
    X[3] := X[3] xor Rol32(X[2] + X[1], 13); X[0] := X[0] xor Rol32(X[3] + X[2], 18);
    X[6] := X[6] xor Rol32(X[5] + X[4], 7); X[7] := X[7] xor Rol32(X[6] + X[5], 9);
    X[4] := X[4] xor Rol32(X[7] + X[6], 13); X[5] := X[5] xor Rol32(X[4] + X[7], 18);
    X[11] := X[11] xor Rol32(X[10] + X[9], 7); X[8] := X[8] xor Rol32(X[11] + X[10], 9);
    X[9] := X[9] xor Rol32(X[8] + X[11], 13); X[10] := X[10] xor Rol32(X[9] + X[8], 18);
    X[12] := X[12] xor Rol32(X[15] + X[14], 7); X[13] := X[13] xor Rol32(X[12] + X[15], 9);
    X[14] := X[14] xor Rol32(X[13] + X[12], 13); X[15] := X[15] xor Rol32(X[14] + X[13], 18);
  end;
  for I := 0 to 15 do
  begin
    X[I] := X[I] + AState[I];
    AOut[I * 4] := Byte(X[I]);
    AOut[I * 4 + 1] := Byte(X[I] shr 8);
    AOut[I * 4 + 2] := Byte(X[I] shr 16);
    AOut[I * 4 + 3] := Byte(X[I] shr 24);
  end;
end;

// key 16 or 32 bytes, nonce 8 bytes (counter of 64 bits) or, for ChaCha20, 12 bytes (counter of 32 bits)
function StreamCrypt(const AInput, AKey, ANonce: TBytes; ACounter: UInt64; AChaCha: Boolean; out AError: string): TBytes;
var
  LState: array[0..15] of Cardinal;
  LBlock: array[0..63] of Byte;
  LConst: AnsiString;
  LKeyBytes: TBytes;
  I, N, LPos: Integer;
  LCount: UInt64;
  LBig: Boolean;
begin
  AError := '';
  SetLength(Result, 0);
  if (Length(AKey) <> 16) and (Length(AKey) <> 32) then
  begin
    AError := 'the key has ' + IntToStr(Length(AKey)) + ' bytes; 16 or 32 are needed';
    Exit;
  end;
  LBig := AChaCha and (Length(ANonce) = 12);
  if not ((Length(ANonce) = 8) or LBig) then
  begin
    if AChaCha then
      AError := 'the nonce has ' + IntToStr(Length(ANonce)) + ' bytes; 8 or 12 are needed'
    else
      AError := 'the nonce has ' + IntToStr(Length(ANonce)) + ' bytes; 8 are needed';
    Exit;
  end;
  if Length(AKey) = 32 then
    LConst := 'expand 32-byte k'
  else
    LConst := 'expand 16-byte k';
  // a 16 byte key is used twice
  LKeyBytes := Copy(AKey, 0, Length(AKey));
  if Length(LKeyBytes) = 16 then
  begin
    SetLength(LKeyBytes, 32);
    Move(AKey[0], LKeyBytes[16], 16);
  end;
  SetLength(Result, Length(AInput));
  LCount := ACounter;
  LPos := 0;
  N := Length(AInput);
  while LPos < N do
  begin
    FillChar(LState, SizeOf(LState), 0);
    if AChaCha then
    begin
      for I := 0 to 3 do
        LState[I] := Cardinal(Ord(LConst[I * 4 + 1])) or (Cardinal(Ord(LConst[I * 4 + 2])) shl 8) or (Cardinal(Ord(LConst[I * 4 + 3])) shl 16) or (Cardinal(Ord(LConst[I * 4 + 4])) shl 24);
      for I := 0 to 7 do
        LState[4 + I] := Le32(LKeyBytes, I * 4);
      if LBig then
      begin
        LState[12] := Cardinal(LCount and $FFFFFFFF);
        for I := 0 to 2 do
          LState[13 + I] := Le32(ANonce, I * 4);
      end
      else
      begin
        LState[12] := Cardinal(LCount and $FFFFFFFF);
        LState[13] := Cardinal(LCount shr 32);
        LState[14] := Le32(ANonce, 0);
        LState[15] := Le32(ANonce, 4);
      end;
      ChaChaBlock(LState, LBlock);
    end
    else
    begin
      LState[0] := Cardinal(Ord(LConst[1])) or (Cardinal(Ord(LConst[2])) shl 8) or (Cardinal(Ord(LConst[3])) shl 16) or (Cardinal(Ord(LConst[4])) shl 24);
      LState[5] := Cardinal(Ord(LConst[5])) or (Cardinal(Ord(LConst[6])) shl 8) or (Cardinal(Ord(LConst[7])) shl 16) or (Cardinal(Ord(LConst[8])) shl 24);
      LState[10] := Cardinal(Ord(LConst[9])) or (Cardinal(Ord(LConst[10])) shl 8) or (Cardinal(Ord(LConst[11])) shl 16) or (Cardinal(Ord(LConst[12])) shl 24);
      LState[15] := Cardinal(Ord(LConst[13])) or (Cardinal(Ord(LConst[14])) shl 8) or (Cardinal(Ord(LConst[15])) shl 16) or (Cardinal(Ord(LConst[16])) shl 24);
      for I := 0 to 3 do
        LState[1 + I] := Le32(LKeyBytes, I * 4);
      for I := 0 to 3 do
        LState[11 + I] := Le32(LKeyBytes, 16 + I * 4);
      LState[6] := Le32(ANonce, 0);
      LState[7] := Le32(ANonce, 4);
      LState[8] := Cardinal(LCount and $FFFFFFFF);
      LState[9] := Cardinal(LCount shr 32);
      SalsaBlock(LState, LBlock);
    end;
    for I := 0 to 63 do
    begin
      if LPos + I >= N then
        Break;
      Result[LPos + I] := AInput[LPos + I] xor LBlock[I];
    end;
    Inc(LPos, 64);
    Inc(LCount);
  end;
end;

{ the steps }

function StripPkcs7(var AData: TBytes; ABlock: Integer): Boolean;
var
  P, I, N: Integer;
begin
  Result := False;
  N := Length(AData);
  if (N = 0) or (N mod ABlock <> 0) then
    Exit;
  P := AData[N - 1];
  if (P < 1) or (P > ABlock) then
    Exit;
  for I := N - P to N - 1 do
    if AData[I] <> P then
      Exit;
  SetLength(AData, N - P);
  Result := True;
end;

function BlockStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;
var
  C: TBlockCtx;
  LKey, LIv, LWork, LPrev, LSave: TBytes;
  I, K, LBlock, LFull, LBits, LRounds: Integer;
  LWord: string;
  LEncrypt, LNoPad, LCbc, LEcb, LHaveIv, LBe, LLe, LCtr: Boolean;
  LSpecError: string;
  LNumber: UInt64;
  LPad: Integer;
begin
  Result := False;
  FillChar(C, SizeOf(C), 0);
  LEncrypt := False;
  LNoPad := False;
  LCbc := False;
  LEcb := False;
  LHaveIv := False;
  LBe := False;
  LLe := False;
  LCtr := False;
  LBits := 0;
  LRounds := 0;
  if Length(AArgs) = 0 then
  begin
    AError := AName + ' needs a key (hex)';
    Exit;
  end;
  if TryKeySpec(AArgs[0], LKey, LSpecError) then
    LSpecError := ''
  else if LSpecError <> '' then
  begin
    AError := AName + ': ' + LSpecError;
    Exit;
  end
  else if not HexBytes(AArgs[0], LKey) then
  begin
    AError := AName + ': "' + AArgs[0] + '" is not a hex key';
    Exit;
  end;
  for I := 1 to High(AArgs) do
  begin
    LWord := LowerCase(AArgs[I]);
    if LWord = 'enc' then LEncrypt := True
    else if LWord = 'ctr' then LCtr := True
    else if LWord = 'dec' then LEncrypt := False
    else if LWord = 'nopad' then LNoPad := True
    else if LWord = 'cbc' then LCbc := True
    else if LWord = 'ecb' then LEcb := True
    else if LWord = 'be' then LBe := True
    else if LWord = 'le' then LLe := True
    else if Copy(LWord, 1, 5) = 'bits=' then
    begin
      if not NumberValue(Copy(LWord, 6, 10), LNumber) or (LNumber < 1) or (LNumber > 1024) then
      begin
        AError := AName + ': "' + AArgs[I] + '" is not a number of bits';
        Exit;
      end;
      LBits := Integer(LNumber);
    end
    else if Copy(LWord, 1, 7) = 'rounds=' then
    begin
      if not NumberValue(Copy(LWord, 8, 10), LNumber) or (LNumber < 1) or (LNumber > 1000) then
      begin
        AError := AName + ': "' + AArgs[I] + '" is not a number of rounds';
        Exit;
      end;
      LRounds := Integer(LNumber);
    end
    else if not LHaveIv then
    begin
      if not HexBytes(AArgs[I], LIv) then
      begin
        AError := AName + ': "' + AArgs[I] + '" is not a hex IV and not one of enc dec ecb cbc nopad be le bits= rounds=';
        Exit;
      end;
      LHaveIv := True;
    end
    else
    begin
      AError := AName + ': "' + AArgs[I] + '" is not known';
      Exit;
    end;
  end;
  if (LEcb and LCbc) or (LCtr and (LEcb or LCbc)) then
  begin
    AError := AName + ': ecb, cbc and ctr are exclusive';
    Exit;
  end;
  if AName = 'aes' then
  begin
    if not ((Length(LKey) = 16) or (Length(LKey) = 24) or (Length(LKey) = 32)) then
    begin
      AError := 'aes: the key has ' + IntToStr(Length(LKey)) + ' bytes; 16, 24 or 32 are needed';
      Exit;
    end;
    C.Kind := bkAes;
    C.BlockSize := 16;
    AesExpandKey(C, LKey);
  end
  else if (AName = 'des') or (AName = '3des') then
  begin
    C.Kind := bkDes;
    C.BlockSize := 8;
    if AName = 'des' then
    begin
      if Length(LKey) <> 8 then
      begin
        AError := 'des: the key has ' + IntToStr(Length(LKey)) + ' bytes; 8 are needed';
        Exit;
      end;
      C.DesCount := 1;
      DesSchedule(C.DesKeys[0], LKey, 0);
    end
    else
    begin
      if (Length(LKey) <> 16) and (Length(LKey) <> 24) then
      begin
        AError := '3des: the key has ' + IntToStr(Length(LKey)) + ' bytes; 16 or 24 are needed';
        Exit;
      end;
      C.DesCount := 3;
      DesSchedule(C.DesKeys[0], LKey, 0);
      DesSchedule(C.DesKeys[1], LKey, 8);
      if Length(LKey) = 24 then
        DesSchedule(C.DesKeys[2], LKey, 16)
      else
        DesSchedule(C.DesKeys[2], LKey, 0);
    end;
  end
  else if AName = 'blowfish' then
  begin
    if not BlowfishInit(C.Bf, LKey) then
    begin
      AError := 'blowfish: the key has ' + IntToStr(Length(LKey)) + ' bytes; 1 to 56 are needed';
      Exit;
    end;
    C.Kind := bkBlowfish;
    C.BlockSize := 8;
    C.BigEndian := not LLe;
  end
  else if AName = 'rc2' then
  begin
    if (Length(LKey) < 1) or (Length(LKey) > 128) then
    begin
      AError := 'rc2: the key has ' + IntToStr(Length(LKey)) + ' bytes; 1 to 128 are needed';
      Exit;
    end;
    if LBits = 0 then
      LBits := Length(LKey) * 8;
    if LBits > 1024 then
      LBits := 1024;
    C.Kind := bkRc2;
    C.BlockSize := 8;
    Rc2Expand(C, LKey, LBits);
  end
  else
  begin
    if Length(LKey) <> 16 then
    begin
      AError := AName + ': the key has ' + IntToStr(Length(LKey)) + ' bytes; 16 are needed';
      Exit;
    end;
    if AName = 'tea' then
      C.Kind := bkTea
    else
      C.Kind := bkXtea;
    C.BlockSize := 8;
    C.BigEndian := LBe;
    if LRounds = 0 then
      LRounds := 32;
    C.TeaRounds := LRounds;
    for I := 0 to 3 do
      if LBe then
        C.TeaKey[I] := Be32(LKey, I * 4)
      else
        C.TeaKey[I] := Le32(LKey, I * 4);
  end;
  LBlock := C.BlockSize;
  if (not LHaveIv) and (not LCbc) and (not LCtr) then
    LEcb := True;
  if LHaveIv and (Length(LIv) <> LBlock) then
  begin
    AError := AName + ': the IV has ' + IntToStr(Length(LIv)) + ' bytes; ' + IntToStr(LBlock) + ' are needed';
    Exit;
  end;
  if not LHaveIv then
  begin
    SetLength(LIv, LBlock);
    FillChar(LIv[0], LBlock, 0);
  end;
  ANote := '';
  LWork := Copy(AInput, 0, Length(AInput));
  if LCtr then
  begin
    // counter mode: the counter block (the IV) is encrypted and counts up as one big endian number; its key stream is xor-ed to the data (no padding; the same step encrypts and decrypts)
    SetLength(LPrev, LBlock);
    Move(LIv[0], LPrev[0], LBlock);
    SetLength(LSave, LBlock);
    for I := 0 to (Length(LWork) + LBlock - 1) div LBlock - 1 do
    begin
      Move(LPrev[0], LSave[0], LBlock);
      CryptBlock(C, LSave, 0, False);
      for K := 0 to LBlock - 1 do
        if I * LBlock + K < Length(LWork) then
          LWork[I * LBlock + K] := LWork[I * LBlock + K] xor LSave[K];
      K := LBlock - 1;
      while K >= 0 do
      begin
        LPrev[K] := Byte(LPrev[K] + 1);
        if LPrev[K] <> 0 then
          Break;
        Dec(K);
      end;
    end;
    ANote := 'counter mode: the IV is the first counter block and counts up as a big endian number';
    AOutput := LWork;
    Exit(True);
  end;
  if LEncrypt then
  begin
    if not LNoPad then
    begin
      LPad := LBlock - Length(LWork) mod LBlock;
      K := Length(LWork);
      SetLength(LWork, K + LPad);
      for I := K to K + LPad - 1 do
        LWork[I] := Byte(LPad);
      ANote := 'padded with ' + IntToStr(LPad) + ' bytes (PKCS7)';
    end
    else if Length(LWork) mod LBlock <> 0 then
    begin
      AError := AName + ': the data is not a whole number of blocks (' + IntToStr(LBlock) + ' bytes); without nopad it would be padded';
      Exit;
    end;
  end;
  LFull := Length(LWork) div LBlock;
  SetLength(LPrev, LBlock);
  Move(LIv[0], LPrev[0], LBlock);
  SetLength(LSave, LBlock);
  for I := 0 to LFull - 1 do
  begin
    if LEncrypt then
    begin
      if not LEcb then
        for K := 0 to LBlock - 1 do
          LWork[I * LBlock + K] := LWork[I * LBlock + K] xor LPrev[K];
      CryptBlock(C, LWork, I * LBlock, False);
      if not LEcb then
        Move(LWork[I * LBlock], LPrev[0], LBlock);
    end
    else
    begin
      Move(LWork[I * LBlock], LSave[0], LBlock);
      CryptBlock(C, LWork, I * LBlock, True);
      if not LEcb then
      begin
        for K := 0 to LBlock - 1 do
          LWork[I * LBlock + K] := LWork[I * LBlock + K] xor LPrev[K];
        Move(LSave[0], LPrev[0], LBlock);
      end;
    end;
  end;
  if (not LEncrypt) and (Length(LWork) mod LBlock <> 0) then
    ANote := IntToStr(Length(LWork) mod LBlock) + ' bytes at the end do not fill a block and were left as they are';
  if (not LEncrypt) and (not LNoPad) and (Length(LWork) mod LBlock = 0) then
    if StripPkcs7(LWork, LBlock) then
      ANote := 'PKCS7 padding removed';
  AOutput := LWork;
  Result := True;
end;

// subst <table> [inv]: 256 bytes, input byte B becomes table[B]; subst <from> <to> [inv]: the bytes of the first list become those of the second, other bytes stay
function SubstStep(const AInput: TBytes; const AArgs: TArray<string>; out AOutput: TBytes; out AError: string): Boolean;
var
  LMap: array[0..255] of Byte;
  LSeen: array[0..255] of Boolean;
  LFrom, LTo: TBytes;
  LArgs: TArray<string>;
  LInv: Boolean;
  I: Integer;
begin
  Result := False;
  AError := '';
  SetLength(AOutput, 0);
  LInv := (Length(AArgs) > 0) and (AArgs[High(AArgs)] = 'inv');
  LArgs := AArgs;
  if LInv then
    SetLength(LArgs, Length(LArgs) - 1);
  if (Length(LArgs) < 1) or (Length(LArgs) > 2) then
  begin
    AError := 'subst needs a 256 byte table, or a list of bytes and a list of replacements (hex), then optional inv';
    Exit;
  end;
  if not HexBytes(LArgs[0], LFrom) then
  begin
    AError := 'subst: "' + LArgs[0] + '" is not hex';
    Exit;
  end;
  for I := 0 to 255 do
    LMap[I] := Byte(I);
  if Length(LArgs) = 1 then
  begin
    if Length(LFrom) <> 256 then
    begin
      AError := 'subst: a table has 256 bytes (' + IntToStr(Length(LFrom)) + ' given); for a short list give the bytes and their replacements';
      Exit;
    end;
    if LInv then
    begin
      FillChar(LSeen, SizeOf(LSeen), 0);
      for I := 0 to 255 do
      begin
        if LSeen[LFrom[I]] then
        begin
          AError := 'subst inv: the table is not a permutation (byte ' + IntToHex(LFrom[I], 2) + ' twice)';
          Exit;
        end;
        LSeen[LFrom[I]] := True;
        LMap[LFrom[I]] := Byte(I);
      end;
    end
    else
      for I := 0 to 255 do
        LMap[I] := LFrom[I];
  end
  else
  begin
    if not HexBytes(LArgs[1], LTo) then
    begin
      AError := 'subst: "' + LArgs[1] + '" is not hex';
      Exit;
    end;
    if Length(LFrom) <> Length(LTo) then
    begin
      AError := 'subst: the two lists differ in length (' + IntToStr(Length(LFrom)) + ' and ' + IntToStr(Length(LTo)) + ')';
      Exit;
    end;
    for I := 0 to High(LFrom) do
      if LInv then
        LMap[LTo[I]] := LFrom[I]
      else
        LMap[LFrom[I]] := LTo[I];
  end;
  SetLength(AOutput, Length(AInput));
  for I := 0 to High(AInput) do
    AOutput[I] := LMap[AInput[I]];
  Result := True;
end;

// xxtea <hex key, 16 bytes> [enc] [be]: Corrected Block TEA over the whole data (4 byte words, at least two, little endian unless be);
// xorprev [hex first byte] [chain]: out[i] = in[i] xor in[i-1] (chain: xor with the previous output byte, the reverse of the first form)
function WholeStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;
var
  LKey, LFirst: TBytes;
  K: array[0..3] of Cardinal;
  V: array of Cardinal;
  I, N, P: Integer;
  LEncrypt, LBe, LChain: Boolean;
  LWord: string;
  Y, Z, LSum, E: Cardinal;
  LRounds: Integer;
  LPrev: Byte;

  function Mx: Cardinal;
  begin
    Result := (((Z shr 5) xor (Y shl 2)) + ((Y shr 3) xor (Z shl 4))) xor ((LSum xor Y) + (K[(P and 3) xor E] xor Z));
  end;

begin
  Result := False;
  AError := '';
  ANote := '';
  SetLength(AOutput, 0);
  if AName = 'xorprev' then
  begin
    LChain := False;
    SetLength(LFirst, 1);
    LFirst[0] := 0;
    for I := 0 to High(AArgs) do
    begin
      LWord := LowerCase(AArgs[I]);
      if LWord = 'chain' then
        LChain := True
      else if (not HexBytes(AArgs[I], LFirst)) or (Length(LFirst) <> 1) then
      begin
        AError := 'xorprev: "' + AArgs[I] + '" is not one hex byte and not chain';
        Exit;
      end;
    end;
    SetLength(AOutput, Length(AInput));
    LPrev := LFirst[0];
    for I := 0 to High(AInput) do
    begin
      AOutput[I] := AInput[I] xor LPrev;
      if LChain then
        LPrev := AOutput[I]
      else
        LPrev := AInput[I];
    end;
    Exit(True);
  end;
  if Length(AArgs) = 0 then
  begin
    AError := 'xxtea needs a key (16 bytes, hex)';
    Exit;
  end;
  if (not HexBytes(AArgs[0], LKey)) or (Length(LKey) <> 16) then
  begin
    AError := 'xxtea: "' + AArgs[0] + '" is not a hex key of 16 bytes';
    Exit;
  end;
  LEncrypt := False;
  LBe := False;
  for I := 1 to High(AArgs) do
  begin
    LWord := LowerCase(AArgs[I]);
    if LWord = 'enc' then LEncrypt := True
    else if LWord = 'dec' then LEncrypt := False
    else if LWord = 'be' then LBe := True
    else
    begin
      AError := 'xxtea: "' + AArgs[I] + '" is not one of enc dec be';
      Exit;
    end;
  end;
  if (Length(AInput) < 8) or (Length(AInput) mod 4 <> 0) then
  begin
    AError := 'xxtea: the data needs a multiple of 4 bytes and at least 8 (' + IntToStr(Length(AInput)) + ' given)';
    Exit;
  end;
  for I := 0 to 3 do
    if LBe then K[I] := Be32(LKey, I * 4) else K[I] := Le32(LKey, I * 4);
  N := Length(AInput) div 4;
  SetLength(V, N);
  for I := 0 to N - 1 do
    if LBe then V[I] := Be32(AInput, I * 4) else V[I] := Le32(AInput, I * 4);
  LRounds := 6 + 52 div N;
  if LEncrypt then
  begin
    LSum := 0;
    Z := V[N - 1];
    while LRounds > 0 do
    begin
      LSum := LSum + $9E3779B9;
      E := (LSum shr 2) and 3;
      for P := 0 to N - 2 do
      begin
        Y := V[P + 1];
        V[P] := V[P] + Mx;
        Z := V[P];
      end;
      P := N - 1;
      Y := V[0];
      V[N - 1] := V[N - 1] + Mx;
      Z := V[N - 1];
      Dec(LRounds);
    end;
  end
  else
  begin
    LSum := Cardinal(LRounds) * $9E3779B9;
    Y := V[0];
    while LRounds > 0 do
    begin
      E := (LSum shr 2) and 3;
      for P := N - 1 downto 1 do
      begin
        Z := V[P - 1];
        V[P] := V[P] - Mx;
        Y := V[P];
      end;
      P := 0;
      Z := V[N - 1];
      V[0] := V[0] - Mx;
      Y := V[0];
      LSum := LSum - $9E3779B9;
      Dec(LRounds);
    end;
  end;
  SetLength(AOutput, Length(AInput));
  for I := 0 to N - 1 do
    if LBe then PutBe32(AOutput, I * 4, V[I]) else PutLe32(AOutput, I * 4, V[I]);
  Result := True;
end;

function ApplyCryptoStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;
var
  LBits, I: Integer;
  LBase, LText: string;
  LValue: UInt64;
  LKey, LNonce: TBytes;
  LKeyOnly: TBytes;
begin
  Result := False;
  AError := '';
  ANote := '';
  SetLength(AOutput, 0);
  if (AName = 'xxtea') or (AName = 'xorprev') then
    Exit(WholeStep(AInput, AName, AArgs, AOutput, AError, ANote));
  if (AName = 'aes') or (AName = 'des') or (AName = '3des') or (AName = 'rc2') or (AName = 'tea') or (AName = 'xtea') or (AName = 'blowfish') then
    Exit(BlockStep(AInput, AName, AArgs, AOutput, AError, ANote));
  if (AName = 'chacha20') or (AName = 'salsa20') then
  begin
    if Length(AArgs) < 2 then
    begin
      AError := AName + ' needs a key and a nonce (hex)';
      Exit;
    end;
    if not HexBytes(AArgs[0], LKey) then
    begin
      AError := AName + ': "' + AArgs[0] + '" is not a hex key';
      Exit;
    end;
    if not HexBytes(AArgs[1], LNonce) then
    begin
      AError := AName + ': "' + AArgs[1] + '" is not a hex nonce';
      Exit;
    end;
    LValue := 0;
    if Length(AArgs) > 2 then
      if not NumberValue(AArgs[2], LValue) then
      begin
        AError := AName + ': "' + AArgs[2] + '" is not a number (the first counter)';
        Exit;
      end;
    AOutput := StreamCrypt(AInput, LKey, LNonce, LValue, AName = 'chacha20', AError);
    Exit(AError = '');
  end;
  if AName = 'subst' then
    Exit(SubstStep(AInput, AArgs, AOutput, AError));
  if AName = 'sosemanuk' then
  begin
    if not HexBytes(AArgs[0], LKey) then
    begin
      AError := 'sosemanuk: "' + AArgs[0] + '" is not a hex key';
      Exit;
    end;
    SetLength(LNonce, 0);
    if Length(AArgs) > 1 then
      if not HexBytes(AArgs[1], LNonce) then
      begin
        AError := 'sosemanuk: "' + AArgs[1] + '" is not a hex IV';
        Exit;
      end;
    Exit(SosemanukCrypt(AInput, LKey, LNonce, AOutput, AError));
  end;
  if AName = 'xorstr' then
  begin
    LText := '';
    for I := 0 to High(AArgs) do
    begin
      if I > 0 then
        LText := LText + ' ';
      LText := LText + AArgs[I];
    end;
    if LText = '' then
    begin
      AError := 'xorstr needs a text';
      Exit;
    end;
    LKeyOnly := TEncoding.UTF8.GetBytes(LText);
    SetLength(AOutput, Length(AInput));
    for I := 0 to High(AInput) do
      AOutput[I] := AInput[I] xor LKeyOnly[I mod Length(LKeyOnly)];
    Exit(True);
  end;
  // arithmetic on words
  LBase := Copy(AName, 1, 3);
  LBits := 8;
  if Length(AName) > 3 then
    LBits := StrToIntDef(Copy(AName, 4, 2), 0);
  if (LBits <> 8) and (LBits <> 16) and (LBits <> 32) and (LBits <> 64) then
  begin
    AError := '"' + AName + '" is not a step';
    Exit;
  end;
  if Length(AArgs) = 0 then
  begin
    AError := AName + ' needs a value';
    Exit;
  end;
  if LBase = 'xor' then
  begin
    // the value of xor is hex (as in the xor step), the others take decimal or 0x
    if not NumberValue('0x' + AArgs[0], LValue) then
    begin
      AError := AName + ': "' + AArgs[0] + '" is not a hex value';
      Exit;
    end;
  end
  else if not NumberValue(AArgs[0], LValue) then
  begin
    AError := AName + ': "' + AArgs[0] + '" is not a number';
    Exit;
  end;
  AOutput := SizedOp(AInput, LBase, LBits, LValue, ANote);
  Result := True;
end;

end.
