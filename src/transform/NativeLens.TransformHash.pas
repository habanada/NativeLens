// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.TransformHash;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Hashes (MD5, SHA-1, SHA-256, SHA-512), HMAC and PBKDF2 for the transformation chain: the steps md5, sha1, sha256, sha512 and hmac, and keys that are made from a text or a password
// (`sha256:@password`, `pbkdf2:@password:<hex salt>:50000:32:sha1`) in the key argument of the cipher steps. Bytes only; nothing is run.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// True for the names of the data steps of this unit (md5 sha1 sha256 sha512 hmac)
function IsHashStep(const AName: string): Boolean;
function ApplyHashStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError: string): Boolean;

// md5, sha1, sha256 or sha512 of the bytes; False for another name
function HashBytes(const AName: string; const AData: TBytes; out ADigest: TBytes): Boolean;
function HmacBytes(const AName: string; const AKey, AData: TBytes; out ADigest: TBytes): Boolean;
function Pbkdf2Bytes(const AName: string; const APassword, ASalt: TBytes; AIterations, ALength: Integer; out AKey: TBytes): Boolean;

// A key argument that is made by a function: `md5:<value>`, `sha1:<value>`, `sha256:<value>`, `sha512:<value>` (the hash of the value) and
// `pbkdf2:<password>:<salt>:<iterations>:<length>[:sha1|sha256|sha512|md5]` (default sha1). A value is hex bytes, or a text behind `@` (`@MyPassword`; no `:` and no blank in
// it). Returns False and an empty AError when AText is no such argument (it is a plain hex key); False and a message when it is one and is wrong.
function TryKeySpec(const AText: string; out AKey: TBytes; out AError: string): Boolean;

implementation

uses
  {$IFDEF FPC}md5, sha1{$ELSE}System.Hash{$ENDIF};

const
  Sha256K: array[0..63] of Cardinal = (
    $428A2F98, $71374491, $B5C0FBCF, $E9B5DBA5, $3956C25B, $59F111F1,
    $923F82A4, $AB1C5ED5, $D807AA98, $12835B01, $243185BE, $550C7DC3,
    $72BE5D74, $80DEB1FE, $9BDC06A7, $C19BF174, $E49B69C1, $EFBE4786,
    $0FC19DC6, $240CA1CC, $2DE92C6F, $4A7484AA, $5CB0A9DC, $76F988DA,
    $983E5152, $A831C66D, $B00327C8, $BF597FC7, $C6E00BF3, $D5A79147,
    $06CA6351, $14292967, $27B70A85, $2E1B2138, $4D2C6DFC, $53380D13,
    $650A7354, $766A0ABB, $81C2C92E, $92722C85, $A2BFE8A1, $A81A664B,
    $C24B8B70, $C76C51A3, $D192E819, $D6990624, $F40E3585, $106AA070,
    $19A4C116, $1E376C08, $2748774C, $34B0BCB5, $391C0CB3, $4ED8AA4A,
    $5B9CCA4F, $682E6FF3, $748F82EE, $78A5636F, $84C87814, $8CC70208,
    $90BEFFFA, $A4506CEB, $BEF9A3F7, $C67178F2);
  Sha256H: array[0..7] of Cardinal = (
    $6A09E667, $BB67AE85, $3C6EF372, $A54FF53A, $510E527F, $9B05688C,
    $1F83D9AB, $5BE0CD19);
  Sha512K: array[0..79] of UInt64 = (
    $428A2F98D728AE22, $7137449123EF65CD, $B5C0FBCFEC4D3B2F,
    $E9B5DBA58189DBBC, $3956C25BF348B538, $59F111F1B605D019,
    $923F82A4AF194F9B, $AB1C5ED5DA6D8118, $D807AA98A3030242,
    $12835B0145706FBE, $243185BE4EE4B28C, $550C7DC3D5FFB4E2,
    $72BE5D74F27B896F, $80DEB1FE3B1696B1, $9BDC06A725C71235,
    $C19BF174CF692694, $E49B69C19EF14AD2, $EFBE4786384F25E3,
    $0FC19DC68B8CD5B5, $240CA1CC77AC9C65, $2DE92C6F592B0275,
    $4A7484AA6EA6E483, $5CB0A9DCBD41FBD4, $76F988DA831153B5,
    $983E5152EE66DFAB, $A831C66D2DB43210, $B00327C898FB213F,
    $BF597FC7BEEF0EE4, $C6E00BF33DA88FC2, $D5A79147930AA725,
    $06CA6351E003826F, $142929670A0E6E70, $27B70A8546D22FFC,
    $2E1B21385C26C926, $4D2C6DFC5AC42AED, $53380D139D95B3DF,
    $650A73548BAF63DE, $766A0ABB3C77B2A8, $81C2C92E47EDAEE6,
    $92722C851482353B, $A2BFE8A14CF10364, $A81A664BBC423001,
    $C24B8B70D0F89791, $C76C51A30654BE30, $D192E819D6EF5218,
    $D69906245565A910, $F40E35855771202A, $106AA07032BBD1B8,
    $19A4C116B8D2D0C8, $1E376C085141AB53, $2748774CDF8EEB99,
    $34B0BCB5E19B48A8, $391C0CB3C5C95A63, $4ED8AA4AE3418ACB,
    $5B9CCA4F7763E373, $682E6FF3D6B2B8A3, $748F82EE5DEFB2FC,
    $78A5636F43172F60, $84C87814A1F0AB72, $8CC702081A6439EC,
    $90BEFFFA23631E28, $A4506CEBDE82BDE9, $BEF9A3F7B2C67915,
    $C67178F2E372532B, $CA273ECEEA26619C, $D186B8C721C0C207,
    $EADA7DD6CDE0EB1E, $F57D4F7FEE6ED178, $06F067AA72176FBA,
    $0A637DC5A2C898A6, $113F9804BEF90DAE, $1B710B35131C471B,
    $28DB77F523047D84, $32CAAB7B40C72493, $3C9EBE0A15C9BEBC,
    $431D67C49C100D4C, $4CC5D4BECB3E42B6, $597F299CFC657E2A,
    $5FCB6FAB3AD6FAEC, $6C44198C4A475817);
  Sha512H: array[0..7] of UInt64 = (
    $6A09E667F3BCC908, $BB67AE8584CAA73B, $3C6EF372FE94F82B,
    $A54FF53A5F1D36F1, $510E527FADE682D1, $9B05688C2B3E6C1F,
    $1F83D9ABFB41BD6B, $5BE0CD19137E2179);

function Ror32(AValue: Cardinal; ABits: Integer): Cardinal; inline;
begin
  Result := (AValue shr ABits) or (AValue shl (32 - ABits));
end;

function Ror64(AValue: UInt64; ABits: Integer): UInt64; inline;
begin
  Result := (AValue shr ABits) or (AValue shl (64 - ABits));
end;

function Sha256Of(const AData: TBytes): TBytes;
var
  LH: array[0..7] of Cardinal;
  LW: array[0..63] of Cardinal;
  LPadded: TBytes;
  LLen: UInt64;
  LTotal, LBlock, I: Integer;
  A, B, C, D, E, F, G, H, T1, T2: Cardinal;
begin
  for I := 0 to 7 do
    LH[I] := Sha256H[I];
  LLen := UInt64(Length(AData)) * 8;
  LTotal := ((Length(AData) + 9 + 63) div 64) * 64;
  SetLength(LPadded, LTotal);
  if Length(AData) > 0 then
    Move(AData[0], LPadded[0], Length(AData));
  LPadded[Length(AData)] := $80;
  for I := 0 to 7 do
    LPadded[LTotal - 1 - I] := Byte(LLen shr (8 * I));
  for LBlock := 0 to LTotal div 64 - 1 do
  begin
    for I := 0 to 15 do
      LW[I] := (Cardinal(LPadded[LBlock * 64 + I * 4]) shl 24) or (Cardinal(LPadded[LBlock * 64 + I * 4 + 1]) shl 16) or
        (Cardinal(LPadded[LBlock * 64 + I * 4 + 2]) shl 8) or Cardinal(LPadded[LBlock * 64 + I * 4 + 3]);
    for I := 16 to 63 do
      LW[I] := (Ror32(LW[I - 2], 17) xor Ror32(LW[I - 2], 19) xor (LW[I - 2] shr 10)) + LW[I - 7] +
        (Ror32(LW[I - 15], 7) xor Ror32(LW[I - 15], 18) xor (LW[I - 15] shr 3)) + LW[I - 16];
    A := LH[0]; B := LH[1]; C := LH[2]; D := LH[3]; E := LH[4]; F := LH[5]; G := LH[6]; H := LH[7];
    for I := 0 to 63 do
    begin
      T1 := H + (Ror32(E, 6) xor Ror32(E, 11) xor Ror32(E, 25)) + ((E and F) xor ((not E) and G)) + Sha256K[I] + LW[I];
      T2 := (Ror32(A, 2) xor Ror32(A, 13) xor Ror32(A, 22)) + ((A and B) xor (A and C) xor (B and C));
      H := G; G := F; F := E; E := D + T1; D := C; C := B; B := A; A := T1 + T2;
    end;
    LH[0] := LH[0] + A; LH[1] := LH[1] + B; LH[2] := LH[2] + C; LH[3] := LH[3] + D;
    LH[4] := LH[4] + E; LH[5] := LH[5] + F; LH[6] := LH[6] + G; LH[7] := LH[7] + H;
  end;
  SetLength(Result, 32);
  for I := 0 to 7 do
  begin
    Result[I * 4] := Byte(LH[I] shr 24);
    Result[I * 4 + 1] := Byte(LH[I] shr 16);
    Result[I * 4 + 2] := Byte(LH[I] shr 8);
    Result[I * 4 + 3] := Byte(LH[I]);
  end;
end;

function Sha512Of(const AData: TBytes): TBytes;
var
  LH: array[0..7] of UInt64;
  LW: array[0..79] of UInt64;
  LPadded: TBytes;
  LLen: UInt64;
  LTotal, LBlock, I, J: Integer;
  A, B, C, D, E, F, G, H, T1, T2: UInt64;
begin
  for I := 0 to 7 do
    LH[I] := Sha512H[I];
  LLen := UInt64(Length(AData)) * 8;
  LTotal := ((Length(AData) + 17 + 127) div 128) * 128;
  SetLength(LPadded, LTotal);
  if Length(AData) > 0 then
    Move(AData[0], LPadded[0], Length(AData));
  LPadded[Length(AData)] := $80;
  for I := 0 to 7 do
    LPadded[LTotal - 1 - I] := Byte(LLen shr (8 * I));
  for LBlock := 0 to LTotal div 128 - 1 do
  begin
    for I := 0 to 15 do
    begin
      LW[I] := 0;
      for J := 0 to 7 do
        LW[I] := (LW[I] shl 8) or LPadded[LBlock * 128 + I * 8 + J];
    end;
    for I := 16 to 79 do
      LW[I] := (Ror64(LW[I - 2], 19) xor Ror64(LW[I - 2], 61) xor (LW[I - 2] shr 6)) + LW[I - 7] +
        (Ror64(LW[I - 15], 1) xor Ror64(LW[I - 15], 8) xor (LW[I - 15] shr 7)) + LW[I - 16];
    A := LH[0]; B := LH[1]; C := LH[2]; D := LH[3]; E := LH[4]; F := LH[5]; G := LH[6]; H := LH[7];
    for I := 0 to 79 do
    begin
      T1 := H + (Ror64(E, 14) xor Ror64(E, 18) xor Ror64(E, 41)) + ((E and F) xor ((not E) and G)) + Sha512K[I] + LW[I];
      T2 := (Ror64(A, 28) xor Ror64(A, 34) xor Ror64(A, 39)) + ((A and B) xor (A and C) xor (B and C));
      H := G; G := F; F := E; E := D + T1; D := C; C := B; B := A; A := T1 + T2;
    end;
    LH[0] := LH[0] + A; LH[1] := LH[1] + B; LH[2] := LH[2] + C; LH[3] := LH[3] + D;
    LH[4] := LH[4] + E; LH[5] := LH[5] + F; LH[6] := LH[6] + G; LH[7] := LH[7] + H;
  end;
  SetLength(Result, 64);
  for I := 0 to 7 do
    for J := 0 to 7 do
      Result[I * 8 + J] := Byte(LH[I] shr (56 - 8 * J));
end;

function Md5Bytes(const AData: TBytes): TBytes;
{$IFDEF FPC}
var
  LDigest: TMDDigest;
begin
  if Length(AData) = 0 then
    LDigest := MD5Buffer(Result, 0)
  else
    LDigest := MD5Buffer(AData[0], Length(AData));
  SetLength(Result, 16);
  Move(LDigest, Result[0], 16);
end;
{$ELSE}
var
  LHash: THashMD5;
begin
  LHash := THashMD5.Create;
  LHash.Update(AData);
  Result := LHash.HashAsBytes;
end;
{$ENDIF}

function Sha1Bytes(const AData: TBytes): TBytes;
{$IFDEF FPC}
var
  LDigest: TSHA1Digest;
begin
  if Length(AData) = 0 then
    LDigest := SHA1Buffer(Result, 0)
  else
    LDigest := SHA1Buffer(AData[0], Length(AData));
  SetLength(Result, 20);
  Move(LDigest, Result[0], 20);
end;
{$ELSE}
var
  LHash: THashSHA1;
begin
  LHash := THashSHA1.Create;
  LHash.Update(AData);
  Result := LHash.HashAsBytes;
end;
{$ENDIF}

function HashBytes(const AName: string; const AData: TBytes; out ADigest: TBytes): Boolean;
begin
  Result := True;
  if AName = 'md5' then
    ADigest := Md5Bytes(AData)
  else if AName = 'sha1' then
    ADigest := Sha1Bytes(AData)
  else if AName = 'sha256' then
    ADigest := Sha256Of(AData)
  else if AName = 'sha512' then
    ADigest := Sha512Of(AData)
  else
  begin
    SetLength(ADigest, 0);
    Result := False;
  end;
end;

function BlockSizeOf(const AName: string): Integer;
begin
  if AName = 'sha512' then
    Result := 128
  else
    Result := 64;
end;

function HmacBytes(const AName: string; const AKey, AData: TBytes; out ADigest: TBytes): Boolean;
var
  LKey, LInner, LOuter, LTemp: TBytes;
  LBlock, I, LKeyLen: Integer;
begin
  SetLength(ADigest, 0);
  Result := False;
  LBlock := BlockSizeOf(AName);
  LKey := Copy(AKey, 0, Length(AKey));
  if Length(LKey) > LBlock then
  begin
    if not HashBytes(AName, LKey, LTemp) then
      Exit;
    LKey := LTemp;
  end;
  LKeyLen := Length(LKey);
  SetLength(LKey, LBlock);
  for I := LKeyLen to LBlock - 1 do
    LKey[I] := 0;
  SetLength(LInner, LBlock + Length(AData));
  SetLength(LOuter, LBlock);
  for I := 0 to LBlock - 1 do
  begin
    LInner[I] := LKey[I] xor $36;
    LOuter[I] := LKey[I] xor $5C;
  end;
  if Length(AData) > 0 then
    Move(AData[0], LInner[LBlock], Length(AData));
  if not HashBytes(AName, LInner, LTemp) then
    Exit;
  SetLength(LOuter, LBlock + Length(LTemp));
  Move(LTemp[0], LOuter[LBlock], Length(LTemp));
  Result := HashBytes(AName, LOuter, ADigest);
end;

function Pbkdf2Bytes(const AName: string; const APassword, ASalt: TBytes; AIterations, ALength: Integer; out AKey: TBytes): Boolean;
var
  LBlocks, LHashLen, I, J, N: Integer;
  LSalt, LU, LT, LPrev: TBytes;
begin
  SetLength(AKey, 0);
  Result := False;
  if (AIterations < 1) or (AIterations > 10000000) or (ALength < 1) or (ALength > 1024) then
    Exit;
  if not HmacBytes(AName, APassword, nil, LU) then
    Exit;
  LHashLen := Length(LU);
  LBlocks := (ALength + LHashLen - 1) div LHashLen;
  SetLength(AKey, LBlocks * LHashLen);
  for I := 1 to LBlocks do
  begin
    SetLength(LSalt, Length(ASalt) + 4);
    if Length(ASalt) > 0 then
      Move(ASalt[0], LSalt[0], Length(ASalt));
    LSalt[Length(ASalt)] := Byte(I shr 24);
    LSalt[Length(ASalt) + 1] := Byte(I shr 16);
    LSalt[Length(ASalt) + 2] := Byte(I shr 8);
    LSalt[Length(ASalt) + 3] := Byte(I);
    if not HmacBytes(AName, APassword, LSalt, LU) then
      Exit;
    LT := Copy(LU, 0, Length(LU));
    for N := 2 to AIterations do
    begin
      LPrev := LU;
      if not HmacBytes(AName, APassword, LPrev, LU) then
        Exit;
      for J := 0 to LHashLen - 1 do
        LT[J] := LT[J] xor LU[J];
    end;
    Move(LT[0], AKey[(I - 1) * LHashLen], LHashLen);
  end;
  SetLength(AKey, ALength);
  Result := True;
end;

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

// a value of a key argument: `@text` (the characters as UTF-8 bytes), else hex bytes (blanks, 0x and \x are left out)
function ValueBytes(const AText: string; out ABytes: TBytes): Boolean;
var
  LClean: string;
  LUtf8: TBytes;
  I, H, L: Integer;
begin
  Result := False;
  SetLength(ABytes, 0);
  if (AText <> '') and (AText[1] = '@') then
  begin
    LUtf8 := TEncoding.UTF8.GetBytes(Copy(AText, 2, MaxInt));
    ABytes := LUtf8;
    Exit(True);
  end;
  LClean := StringReplace(StringReplace(StringReplace(AText, '0x', '', [rfReplaceAll, rfIgnoreCase]), '\x', '', [rfReplaceAll, rfIgnoreCase]), ' ', '', [rfReplaceAll]);
  if (LClean = '') or (Length(LClean) mod 2 <> 0) then
    Exit;
  SetLength(ABytes, Length(LClean) div 2);
  for I := 0 to High(ABytes) do
  begin
    H := HexValue(LClean[I * 2 + 1]);
    L := HexValue(LClean[I * 2 + 2]);
    if (H < 0) or (L < 0) then
      Exit;
    ABytes[I] := Byte(H * 16 + L);
  end;
  Result := True;
end;

function SplitColon(const AText: string): TArray<string>;
var
  LStart, I, N: Integer;
begin
  SetLength(Result, 0);
  LStart := 1;
  N := 0;
  for I := 1 to Length(AText) + 1 do
    if (I > Length(AText)) or (AText[I] = ':') then
    begin
      SetLength(Result, N + 1);
      Result[N] := Copy(AText, LStart, I - LStart);
      Inc(N);
      LStart := I + 1;
    end;
end;

function TryKeySpec(const AText: string; out AKey: TBytes; out AError: string): Boolean;
var
  LParts: TArray<string>;
  LName, LHash: string;
  LValue, LSalt: TBytes;
  LIterations, LLength: Integer;
begin
  Result := False;
  AError := '';
  SetLength(AKey, 0);
  LParts := SplitColon(AText);
  if Length(LParts) < 2 then
    Exit;
  LName := LowerCase(LParts[0]);
  if (LName = 'md5') or (LName = 'sha1') or (LName = 'sha256') or (LName = 'sha512') then
  begin
    if (Length(LParts) <> 2) or not ValueBytes(LParts[1], LValue) then
    begin
      AError := LName + ': the key argument is ' + LName + ':<hex bytes or @text>';
      Exit;
    end;
    Result := HashBytes(LName, LValue, AKey);
    Exit;
  end;
  if LName = 'pbkdf2' then
  begin
    if (Length(LParts) < 5) or (Length(LParts) > 6) or not ValueBytes(LParts[1], LValue) or not ValueBytes(LParts[2], LSalt) or
       not TryStrToInt(LParts[3], LIterations) or not TryStrToInt(LParts[4], LLength) then
    begin
      AError := 'pbkdf2: the key argument is pbkdf2:<password>:<salt>:<iterations>:<length>[:sha1|sha256|sha512|md5] (password and salt: hex bytes or @text)';
      Exit;
    end;
    LHash := 'sha1';
    if Length(LParts) = 6 then
      LHash := LowerCase(LParts[5]);
    if not Pbkdf2Bytes(LHash, LValue, LSalt, LIterations, LLength, AKey) then
    begin
      AError := 'pbkdf2: the hash must be md5, sha1, sha256 or sha512, iterations 1 to 10000000, length 1 to 1024';
      Exit;
    end;
    Result := True;
  end;
end;

function IsHashStep(const AName: string): Boolean;
begin
  Result := (AName = 'md5') or (AName = 'sha1') or (AName = 'sha256') or (AName = 'sha512') or (AName = 'hmac');
end;

function ApplyHashStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError: string): Boolean;
var
  LKey: TBytes;
  LSpecError: string;
begin
  Result := False;
  AError := '';
  SetLength(AOutput, 0);
  if AName = 'hmac' then
  begin
    if Length(AArgs) <> 2 then
    begin
      AError := 'hmac <md5|sha1|sha256|sha512> <key: hex bytes or @text>';
      Exit;
    end;
    if not ValueBytes(AArgs[1], LKey) then
    begin
      AError := 'hmac: "' + AArgs[1] + '" is not a key (hex bytes or @text)';
      Exit;
    end;
    if not HmacBytes(LowerCase(AArgs[0]), LKey, AInput, AOutput) then
      AError := 'hmac: "' + AArgs[0] + '" is not md5, sha1, sha256 or sha512';
    Exit(AError = '');
  end;
  Result := HashBytes(AName, AInput, AOutput);
  if LSpecError <> '' then
    AError := LSpecError;
end;

end.
