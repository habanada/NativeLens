// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Sosemanuk;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// The stream cipher Sosemanuk (eSTREAM portfolio, software profile): key of 1 to 32 bytes, IV of up to 16 bytes. The key schedule and the IV set-up are Serpent24 (24 rounds),
// the key stream comes from a shift register of ten words over GF(2^32) and a two word finite state machine, whose words are mixed by one Serpent round.
// Written from the published description (Berbain et al., "Sosemanuk, a fast software-oriented stream cipher"); the S-box circuits are those of Osvik ("Speeding up Serpent"),
// the multiplication tables are computed from eight constants each. Test vectors: ECRYPT eSTREAM, checked against the reference implementation of the X-CRYPT project.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// Encrypts or decrypts (the same operation); an empty key or one over 32 bytes, or an IV over 16 bytes, gives False and AError
function SosemanukCrypt(const AInput, AKey, AIv: TBytes; out AOutput: TBytes; out AError: string): Boolean;

implementation

const
  // alpha * (1 shl K) and (1/alpha) * (1 shl K) for K = 0 to 7 (the maps are linear, the other 248 entries are sums of these)
  MulAUnit: array[0..7] of Cardinal = ($E19FCF13, $6B973726, $D6876E4C, $05A7DC98, $0AE71199, $1467229B, $28CE449F, $50358897);
  MulIaUnit: array[0..7] of Cardinal = ($180F40CD, $301E8033, $603CA966, $C078FBCC, $29F05F31, $5249BE62, $A492D5C4, $E18D0321);

type
  TWords = array of Cardinal;

var
  GMulA, GMulIa: array[0..255] of Cardinal;
  GReady: Boolean;

procedure BuildTables;
var
  X, K: Integer;
  A, B: Cardinal;
begin
  for X := 0 to 255 do
  begin
    A := 0;
    B := 0;
    for K := 0 to 7 do
      if (X shr K) and 1 <> 0 then
      begin
        A := A xor MulAUnit[K];
        B := B xor MulIaUnit[K];
      end;
    GMulA[X] := A;
    GMulIa[X] := B;
  end;
  GReady := True;
end;

function Rol(X: Cardinal; N: Integer): Cardinal; inline;
begin
  Result := (X shl N) or (X shr (32 - N));
end;

// Serpent S-box N (0 to 7) on four words; the outputs come back in the order of the Serpent specification
procedure SBox(N: Integer; var A, B, C, D: Cardinal);
var
  r0, r1, r2, r3, r4: Cardinal;
begin
  r0 := A; r1 := B; r2 := C; r3 := D; r4 := 0;
  case N of
    0:
      begin
        r3 := r3 xor r0;
        r4 := r1;
        r1 := r1 and r3;
        r4 := r4 xor r2;
        r1 := r1 xor r0;
        r0 := r0 or r3;
        r0 := r0 xor r4;
        r4 := r4 xor r3;
        r3 := r3 xor r2;
        r2 := r2 or r1;
        r2 := r2 xor r4;
        r4 := (not r4);
        r4 := r4 or r1;
        r1 := r1 xor r3;
        r1 := r1 xor r4;
        r3 := r3 or r0;
        r1 := r1 xor r3;
        r4 := r4 xor r3;
        A := r1; B := r4; C := r2; D := r0;
      end;
    1:
      begin
        r0 := (not r0);
        r2 := (not r2);
        r4 := r0;
        r0 := r0 and r1;
        r2 := r2 xor r0;
        r0 := r0 or r3;
        r3 := r3 xor r2;
        r1 := r1 xor r0;
        r0 := r0 xor r4;
        r4 := r4 or r1;
        r1 := r1 xor r3;
        r2 := r2 or r0;
        r2 := r2 and r4;
        r0 := r0 xor r1;
        r1 := r1 and r2;
        r1 := r1 xor r0;
        r0 := r0 and r2;
        r0 := r0 xor r4;
        A := r2; B := r0; C := r3; D := r1;
      end;
    2:
      begin
        r4 := r0;
        r0 := r0 and r2;
        r0 := r0 xor r3;
        r2 := r2 xor r1;
        r2 := r2 xor r0;
        r3 := r3 or r4;
        r3 := r3 xor r1;
        r4 := r4 xor r2;
        r1 := r3;
        r3 := r3 or r4;
        r3 := r3 xor r0;
        r0 := r0 and r1;
        r4 := r4 xor r0;
        r1 := r1 xor r3;
        r1 := r1 xor r4;
        r4 := (not r4);
        A := r2; B := r3; C := r1; D := r4;
      end;
    3:
      begin
        r4 := r0;
        r0 := r0 or r3;
        r3 := r3 xor r1;
        r1 := r1 and r4;
        r4 := r4 xor r2;
        r2 := r2 xor r3;
        r3 := r3 and r0;
        r4 := r4 or r1;
        r3 := r3 xor r4;
        r0 := r0 xor r1;
        r4 := r4 and r0;
        r1 := r1 xor r3;
        r4 := r4 xor r2;
        r1 := r1 or r0;
        r1 := r1 xor r2;
        r0 := r0 xor r3;
        r2 := r1;
        r1 := r1 or r3;
        r1 := r1 xor r0;
        A := r1; B := r2; C := r3; D := r4;
      end;
    4:
      begin
        r1 := r1 xor r3;
        r3 := (not r3);
        r2 := r2 xor r3;
        r3 := r3 xor r0;
        r4 := r1;
        r1 := r1 and r3;
        r1 := r1 xor r2;
        r4 := r4 xor r3;
        r0 := r0 xor r4;
        r2 := r2 and r4;
        r2 := r2 xor r0;
        r0 := r0 and r1;
        r3 := r3 xor r0;
        r4 := r4 or r1;
        r4 := r4 xor r0;
        r0 := r0 or r3;
        r0 := r0 xor r2;
        r2 := r2 and r3;
        r0 := (not r0);
        r4 := r4 xor r2;
        A := r1; B := r4; C := r0; D := r3;
      end;
    5:
      begin
        r0 := r0 xor r1;
        r1 := r1 xor r3;
        r3 := (not r3);
        r4 := r1;
        r1 := r1 and r0;
        r2 := r2 xor r3;
        r1 := r1 xor r2;
        r2 := r2 or r4;
        r4 := r4 xor r3;
        r3 := r3 and r1;
        r3 := r3 xor r0;
        r4 := r4 xor r1;
        r4 := r4 xor r2;
        r2 := r2 xor r0;
        r0 := r0 and r3;
        r2 := (not r2);
        r0 := r0 xor r4;
        r4 := r4 or r3;
        r2 := r2 xor r4;
        A := r1; B := r3; C := r0; D := r2;
      end;
    6:
      begin
        r2 := (not r2);
        r4 := r3;
        r3 := r3 and r0;
        r0 := r0 xor r4;
        r3 := r3 xor r2;
        r2 := r2 or r4;
        r1 := r1 xor r3;
        r2 := r2 xor r0;
        r0 := r0 or r1;
        r2 := r2 xor r1;
        r4 := r4 xor r0;
        r0 := r0 or r3;
        r0 := r0 xor r2;
        r4 := r4 xor r3;
        r4 := r4 xor r0;
        r3 := (not r3);
        r2 := r2 and r4;
        r2 := r2 xor r3;
        A := r0; B := r1; C := r4; D := r2;
      end;
    7:
      begin
        r4 := r1;
        r1 := r1 or r2;
        r1 := r1 xor r3;
        r4 := r4 xor r2;
        r2 := r2 xor r1;
        r3 := r3 or r4;
        r3 := r3 and r0;
        r4 := r4 xor r2;
        r3 := r3 xor r1;
        r1 := r1 or r4;
        r1 := r1 xor r0;
        r0 := r0 or r4;
        r0 := r0 xor r2;
        r1 := r1 xor r4;
        r2 := r2 xor r1;
        r1 := r1 and r0;
        r1 := r1 xor r4;
        r2 := (not r2);
        r2 := r2 or r0;
        r4 := r4 xor r2;
        A := r4; B := r3; C := r1; D := r0;
      end;
  end;
end;

// Serpent linear transform
procedure LinearTransform(var X0, X1, X2, X3: Cardinal);
begin
  X0 := Rol(X0, 13);
  X2 := Rol(X2, 3);
  X1 := X1 xor X0 xor X2;
  X3 := X3 xor X2 xor (X0 shl 3);
  X1 := Rol(X1, 1);
  X3 := Rol(X3, 7);
  X0 := X0 xor X1 xor X3;
  X2 := X2 xor X3 xor (X1 shl 7);
  X0 := Rol(X0, 5);
  X2 := Rol(X2, 22);
end;

function LoadLe(const ABytes: TBytes; AOffset: Integer): Cardinal;
begin
  Result := Cardinal(ABytes[AOffset]) or (Cardinal(ABytes[AOffset + 1]) shl 8) or (Cardinal(ABytes[AOffset + 2]) shl 16) or (Cardinal(ABytes[AOffset + 3]) shl 24);
end;

// the 25 round keys of the (shortened) Serpent key schedule: key padded to 32 bytes with a 1 bit and zeros
procedure Schedule(const AKey: TBytes; var ASk: array of Cardinal);
var
  LBuf: array[0..31] of Byte;
  W: array[0..7] of Cardinal;
  I, J, LRound, LBase: Integer;
  T, R0, R1, R2, R3: Cardinal;
  LBytes: TBytes;
begin
  FillChar(LBuf, SizeOf(LBuf), 0);
  for I := 0 to High(AKey) do
    LBuf[I] := AKey[I];
  if Length(AKey) < 32 then
    LBuf[Length(AKey)] := 1;
  SetLength(LBytes, 32);
  for I := 0 to 31 do
    LBytes[I] := LBuf[I];
  for I := 0 to 7 do
    W[I] := LoadLe(LBytes, I * 4);
  for LRound := 0 to 24 do
  begin
    // words 0..3 are renewed in even rounds, words 4..7 in odd ones; the S-box runs 3, 2, 1, 0, 7, 6, 5, 4, 3 ...
    LBase := (LRound and 1) * 4;
    for J := 0 to 3 do
    begin
      I := LBase + J;
      T := W[I] xor W[(I + 3) and 7] xor W[(I + 5) and 7] xor W[(I + 7) and 7] xor ($9E3779B9 xor Cardinal(LRound * 4 + J));
      W[I] := Rol(T, 11);
    end;
    R0 := W[LBase];
    R1 := W[LBase + 1];
    R2 := W[LBase + 2];
    R3 := W[LBase + 3];
    SBox((3 - LRound) and 7, R0, R1, R2, R3);
    ASk[LRound * 4] := R0;
    ASk[LRound * 4 + 1] := R1;
    ASk[LRound * 4 + 2] := R2;
    ASk[LRound * 4 + 3] := R3;
  end;
end;

function SosemanukCrypt(const AInput, AKey, AIv: TBytes; out AOutput: TBytes; out AError: string): Boolean;
var
  LSk: array[0..99] of Cardinal;
  LIv: TBytes;
  S: array[0..9] of Cardinal;
  X: array[0..3] of Cardinal;
  U, V: array[0..3] of Cardinal;
  R1, R2, LOldR1, LTmp: Cardinal;
  I, J, LRound, LStep, LPos, LBase: Integer;
  LBlock: array[0..15] of Byte;
  LWord: Cardinal;

  procedure KeyAdd(AIndex: Integer);
  begin
    X[0] := X[0] xor LSk[AIndex];
    X[1] := X[1] xor LSk[AIndex + 1];
    X[2] := X[2] xor LSk[AIndex + 2];
    X[3] := X[3] xor LSk[AIndex + 3];
  end;

begin
  Result := False;
  SetLength(AOutput, 0);
  AError := '';
  if (Length(AKey) = 0) or (Length(AKey) > 32) then
  begin
    AError := 'sosemanuk: the key has 1 to 32 bytes';
    Exit;
  end;
  if Length(AIv) > 16 then
  begin
    AError := 'sosemanuk: the IV has 0 to 16 bytes';
    Exit;
  end;
  if not GReady then
    BuildTables;
  Schedule(AKey, LSk);
  SetLength(LIv, 16);
  for I := 0 to High(AIv) do
    LIv[I] := AIv[I];
  for I := 0 to 3 do
    X[I] := LoadLe(LIv, I * 4);
  R1 := 0;
  R2 := 0;
  // Serpent24 on the IV; the words after rounds 12, 18 and 24 start the register and the machine
  for LRound := 0 to 23 do
  begin
    KeyAdd(LRound * 4);
    SBox(LRound and 7, X[0], X[1], X[2], X[3]);
    LinearTransform(X[0], X[1], X[2], X[3]);
    if LRound = 23 then
      KeyAdd(96);
    case LRound of
      11:
        begin
          S[9] := X[0];
          S[8] := X[1];
          S[7] := X[2];
          S[6] := X[3];
        end;
      17:
        begin
          R1 := X[0];
          S[4] := X[1];
          R2 := X[2];
          S[5] := X[3];
        end;
      23:
        begin
          S[3] := X[0];
          S[2] := X[1];
          S[1] := X[2];
          S[0] := X[3];
        end;
    end;
  end;
  SetLength(AOutput, Length(AInput));
  LPos := 0;
  LBase := 0;
  while LPos < Length(AInput) do
  begin
    // four steps of the register and the machine, then one Serpent round (S-box 2, no key) over the four intermediate words
    for LStep := 0 to 3 do
    begin
      // finite state machine
      if R1 and 1 <> 0 then
        LTmp := S[(LBase + 1) mod 10] xor S[(LBase + 8) mod 10]
      else
        LTmp := S[(LBase + 1) mod 10];
      LOldR1 := R1;
      R1 := R2 + LTmp;
      R2 := Rol(LOldR1 * $54655307, 7);
      // shift register: the dropped word is a mask word
      V[LStep] := S[LBase];
      S[LBase] := ((S[LBase] shl 8) xor GMulA[S[LBase] shr 24]) xor ((S[(LBase + 3) mod 10] shr 8) xor GMulIa[S[(LBase + 3) mod 10] and $FF]) xor S[(LBase + 9) mod 10];
      U[LStep] := (S[(LBase + 9) mod 10] + R1) xor R2;
      LBase := (LBase + 1) mod 10;
    end;
    SBox(2, U[0], U[1], U[2], U[3]);
    for J := 0 to 3 do
    begin
      LWord := U[J] xor V[J];
      LBlock[J * 4] := Byte(LWord);
      LBlock[J * 4 + 1] := Byte(LWord shr 8);
      LBlock[J * 4 + 2] := Byte(LWord shr 16);
      LBlock[J * 4 + 3] := Byte(LWord shr 24);
    end;
    for J := 0 to 15 do
    begin
      if LPos >= Length(AInput) then
        Break;
      AOutput[LPos] := AInput[LPos] xor LBlock[J];
      Inc(LPos);
    end;
  end;
  Result := True;
end;

end.
