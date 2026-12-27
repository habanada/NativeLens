// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexHash;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Checksums and fuzzy hashes of bytes for the hex editor, Auto and the DLL: CRC32, Adler32, CRC16 (CCITT), a fuzzy hash in the form of ssdeep (context triggered piecewise hash, "spamsum")
// with a comparison of two such hashes, and the length of a repeating pattern in data. No window code. MD5, SHA-1 and SHA-2 come from System.Hash in the window.
//
// The fuzzy hash follows the published spamsum algorithm (rolling window of 7 bytes, FNV style piece hash, base64 characters, block size from 3 doubling). It has been tested for its
// own properties (same bytes give the same hash, small changes keep the hash similar, unrelated bytes score low) and NOT against the ssdeep program, which is not available here.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

function Crc32Of(const AData: TBytes): Cardinal;
function Adler32Of(const AData: TBytes): Cardinal;
// CRC-16/CCITT-FALSE (polynomial 1021, start FFFF)
function Crc16Of(const AData: TBytes): Word;

// The same for bytes that come in pieces. Start values: CRC-32 0, Adler-32 1, CRC-16 $FFFF; give back the result of the piece before.
function Crc32Update(const ACrc: Cardinal; const AData: TBytes): Cardinal;
function Adler32Update(const AAdler: Cardinal; const AData: TBytes): Cardinal;
function Crc16Update(const ACrc: Word; const AData: TBytes): Word;

// "3072:abc...:def..." (block size, two signatures)
function FuzzyHash(const AData: TBytes): string;
// 0..100, how much two fuzzy hashes agree; 0 when the block sizes do not fit or the hashes have no common part of 7 characters
function FuzzyCompare(const AHashA, AHashB: string): Integer;

// The shortest length P (2 to AMaxPeriod) so that at least 95 percent of the bytes equal the byte P places before them, 0 when the data does not repeat. For strings of equal bytes the
// result is 1.
function RepeatPeriod(const AData: TBytes; const AMaxPeriod: Integer = 4096): Integer;

implementation

var
  GCrcTable: array[0..255] of Cardinal;
  GCrcReady: Boolean;

procedure MakeCrcTable;
var
  I, J: Integer;
  C: Cardinal;
begin
  for I := 0 to 255 do
  begin
    C := Cardinal(I);
    for J := 0 to 7 do
      if C and 1 <> 0 then
        C := (C shr 1) xor $EDB88320
      else
        C := C shr 1;
    GCrcTable[I] := C;
  end;
  GCrcReady := True;
end;

function Crc32Update(const ACrc: Cardinal; const AData: TBytes): Cardinal;
var
  I: Integer;
begin
  if not GCrcReady then
    MakeCrcTable;
  Result := not ACrc;
  for I := 0 to High(AData) do
    Result := GCrcTable[(Result xor AData[I]) and $FF] xor (Result shr 8);
  Result := not Result;
end;

function Crc32Of(const AData: TBytes): Cardinal;
begin
  Result := Crc32Update(0, AData);
end;

function Adler32Update(const AAdler: Cardinal; const AData: TBytes): Cardinal;
const
  Modulo = 65521;
  // the most bytes that can be added up before the sums have to be reduced
  Most = 5552;
var
  A, B: Cardinal;
  I, LStop: Integer;
begin
  A := AAdler and $FFFF;
  B := AAdler shr 16;
  I := 0;
  while I < Length(AData) do
  begin
    LStop := I + Most;
    if LStop > Length(AData) then
      LStop := Length(AData);
    while I < LStop do
    begin
      Inc(A, AData[I]);
      Inc(B, A);
      Inc(I);
    end;
    A := A mod Modulo;
    B := B mod Modulo;
  end;
  Result := (B shl 16) or A;
end;

function Adler32Of(const AData: TBytes): Cardinal;
begin
  Result := Adler32Update(1, AData);
end;

function Crc16Update(const ACrc: Word; const AData: TBytes): Word;
var
  I, J: Integer;
  C: Cardinal;
  LTable: array[0..255] of Word;
begin
  for I := 0 to 255 do
  begin
    C := Cardinal(I) shl 8;
    for J := 0 to 7 do
      if C and $8000 <> 0 then
        C := ((C shl 1) xor $1021) and $FFFF
      else
        C := (C shl 1) and $FFFF;
    LTable[I] := Word(C);
  end;
  Result := ACrc;
  for I := 0 to High(AData) do
    Result := Word((Cardinal(Result) shl 8) and $FFFF) xor LTable[((Result shr 8) xor AData[I]) and $FF];
end;

function Crc16Of(const AData: TBytes): Word;
begin
  Result := Crc16Update($FFFF, AData);
end;

const
  SpamLength = 64;
  MinBlock = 3;
  HashPrime = $01000193;
  HashInit = $28021967;
  RollWindow = 7;
  Base64Chars: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

type
  TRoll = record
    H1, H2, H3: Cardinal;
    N: Cardinal;
    Window: array[0..RollWindow - 1] of Byte;
  end;

function RollHash(var R: TRoll; const C: Byte): Cardinal;
begin
  R.H2 := R.H2 - R.H1;
  R.H2 := R.H2 + Cardinal(RollWindow) * C;
  R.H1 := R.H1 + C;
  R.H1 := R.H1 - R.Window[R.N mod RollWindow];
  R.Window[R.N mod RollWindow] := C;
  Inc(R.N);
  R.H3 := R.H3 shl 5;
  R.H3 := R.H3 xor C;
  Result := R.H1 + R.H2 + R.H3;
end;

function FuzzyHash(const AData: TBytes): string;
var
  LBlock: Cardinal;
  I, J, K: Integer;
  R: TRoll;
  LH, LH2, LRoll: Cardinal;
  LSig1, LSig2: string;
begin
  LBlock := MinBlock;
  while Int64(LBlock) * SpamLength < Length(AData) do
    LBlock := LBlock * 2;
  while True do
  begin
    FillChar(R, SizeOf(R), 0);
    LH := HashInit;
    LH2 := HashInit;
    LSig1 := '';
    LSig2 := '';
    J := 0;
    K := 0;
    LRoll := 0;
    for I := 0 to High(AData) do
    begin
      LH := (LH * HashPrime) xor AData[I];
      LH2 := (LH2 * HashPrime) xor AData[I];
      LRoll := RollHash(R, AData[I]);
      if LRoll mod LBlock = LBlock - 1 then
      begin
        if J < SpamLength - 1 then
        begin
          LSig1 := LSig1 + Base64Chars[(LH mod 64) + 1];
          Inc(J);
          LH := HashInit;
        end;
        if LRoll mod (LBlock * 2) = LBlock * 2 - 1 then
          if K < SpamLength div 2 - 1 then
          begin
            LSig2 := LSig2 + Base64Chars[(LH2 mod 64) + 1];
            Inc(K);
            LH2 := HashInit;
          end;
      end;
    end;
    if LRoll <> 0 then
    begin
      LSig1 := LSig1 + Base64Chars[(LH mod 64) + 1];
      LSig2 := LSig2 + Base64Chars[(LH2 mod 64) + 1];
    end;
    // a short first signature: try again with a block size half as long
    if (LBlock > MinBlock) and (J < SpamLength div 2) then
    begin
      LBlock := LBlock div 2;
      Continue;
    end;
    Result := IntToStr(LBlock) + ':' + LSig1 + ':' + LSig2;
    Exit;
  end;
end;

// the signature without runs of more than 3 equal characters
function Squeeze(const AText: string): string;
var
  I, LRun: Integer;
begin
  Result := '';
  LRun := 0;
  for I := 1 to Length(AText) do
  begin
    if (I > 1) and (AText[I] = AText[I - 1]) then
      Inc(LRun)
    else
      LRun := 1;
    if LRun <= 3 then
      Result := Result + AText[I];
  end;
end;

function EditDistance(const A, B: string): Integer;
var
  I, J, LCost: Integer;
  LPrev, LCur: array of Integer;
begin
  SetLength(LPrev, Length(B) + 1);
  SetLength(LCur, Length(B) + 1);
  for J := 0 to Length(B) do
    LPrev[J] := J;
  for I := 1 to Length(A) do
  begin
    LCur[0] := I;
    for J := 1 to Length(B) do
    begin
      if A[I] = B[J] then
        LCost := LPrev[J - 1]
      else
        LCost := LPrev[J - 1] + 2;
      if LPrev[J] + 1 < LCost then
        LCost := LPrev[J] + 1;
      if LCur[J - 1] + 1 < LCost then
        LCost := LCur[J - 1] + 1;
      LCur[J] := LCost;
    end;
    LPrev := Copy(LCur, 0, Length(LCur));
  end;
  Result := LPrev[Length(B)];
end;

// a common part of 7 characters
function HasCommonPart(const A, B: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if (Length(A) < 7) or (Length(B) < 7) then
    Exit;
  for I := 1 to Length(A) - 6 do
    if Pos(Copy(A, I, 7), B) > 0 then
      Exit(True);
end;

function ScoreStrings(const AA, AB: string; const ABlock: Cardinal): Integer;
var
  A, B: string;
  LScore: Integer;
  LCap: Int64;
begin
  A := Squeeze(AA);
  B := Squeeze(AB);
  if (Length(A) < 7) or (Length(B) < 7) or not HasCommonPart(A, B) then
    Exit(0);
  LScore := EditDistance(A, B);
  LScore := (LScore * SpamLength) div (Length(A) + Length(B));
  LScore := (100 * LScore) div SpamLength;
  if LScore > 100 then
    LScore := 100;
  LScore := 100 - LScore;
  // a small block size cannot show much agreement
  if ABlock < (99 + RollWindow) div RollWindow * MinBlock then
  begin
    if Length(A) < Length(B) then
      LCap := Int64(ABlock) div MinBlock * Length(A)
    else
      LCap := Int64(ABlock) div MinBlock * Length(B);
    if LScore > LCap then
      LScore := Integer(LCap);
  end;
  Result := LScore;
end;

function SplitHash(const AHash: string; out ABlock: Cardinal; out ASig1, ASig2: string): Boolean;
var
  P1, P2: Integer;
begin
  Result := False;
  P1 := Pos(':', AHash);
  if P1 < 2 then
    Exit;
  P2 := Pos(':', Copy(AHash, P1 + 1, MaxInt));
  if P2 < 1 then
    Exit;
  P2 := P1 + P2;
  ABlock := Cardinal(StrToIntDef(Copy(AHash, 1, P1 - 1), 0));
  ASig1 := Copy(AHash, P1 + 1, P2 - P1 - 1);
  ASig2 := Copy(AHash, P2 + 1, MaxInt);
  Result := ABlock >= MinBlock;
end;

function FuzzyCompare(const AHashA, AHashB: string): Integer;
var
  LBlockA, LBlockB: Cardinal;
  A1, A2, B1, B2: string;
  LBest, LScore: Integer;
begin
  Result := 0;
  if not SplitHash(AHashA, LBlockA, A1, A2) or not SplitHash(AHashB, LBlockB, B1, B2) then
    Exit;
  if (LBlockA <> LBlockB) and (LBlockA <> LBlockB * 2) and (LBlockB <> LBlockA * 2) then
    Exit;
  // identical hashes
  if (LBlockA = LBlockB) and (A1 = B1) and (A2 = B2) then
    Exit(100);
  LBest := 0;
  if LBlockA = LBlockB then
  begin
    LScore := ScoreStrings(A1, B1, LBlockA);
    if LScore > LBest then
      LBest := LScore;
    LScore := ScoreStrings(A2, B2, LBlockA * 2);
    if LScore > LBest then
      LBest := LScore;
  end
  else if LBlockA = LBlockB * 2 then
    LBest := ScoreStrings(A1, B2, LBlockA)
  else
    LBest := ScoreStrings(A2, B1, LBlockB);
  Result := LBest;
end;

function RepeatPeriod(const AData: TBytes; const AMaxPeriod: Integer): Integer;
var
  P, I, LSame, LTotal, LLimit: Integer;
  LAll: Boolean;
begin
  Result := 0;
  if Length(AData) < 8 then
    Exit;
  LAll := True;
  for I := 1 to High(AData) do
    if AData[I] <> AData[0] then
    begin
      LAll := False;
      Break;
    end;
  if LAll then
    Exit(1);
  LLimit := AMaxPeriod;
  if LLimit > Length(AData) div 2 then
    LLimit := Length(AData) div 2;
  for P := 2 to LLimit do
  begin
    LSame := 0;
    LTotal := Length(AData) - P;
    for I := P to High(AData) do
      if AData[I] = AData[I - P] then
        Inc(LSame);
    if LSame * 100 >= LTotal * 95 then
      Exit(P);
  end;
end;

end.
