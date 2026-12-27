// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Payloads;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// The native payload chain: data that a program carries in a resource (RCDATA and other non-standard types) or behind its last
// section (the overlay), hidden under layers of Base64, hex, gzip, zlib, raw deflate or XOR, and that turns out to be a PE file.
// Everything happens on copies in memory; nothing is executed or loaded. A layer is only accepted when a known format check
// holds, and a result is only reported when the bytes at the end validate as a PE file independently of the way they were found.
// XOR keys come from known plaintext: "MZ" for a single byte, the DOS stub text (Microsoft and Borland) for a repeating key.
// Every finding names its input (resource or overlay) with its byte position in the file, the layers in order and the size after each.

interface

uses {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF},
  NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources;

type
  TPayloadInputKind = (pkResource, pkOverlay);
  TPayloadTransform = (ptXorKey, ptBase64, ptHex, ptGzip, ptZlib, ptDeflate);
  TPayloadFormat = (pfPE);

  TPayloadStep = record
    Transform: TPayloadTransform;
    Key: TBytes;                          // ptXorKey: the repeating key (one byte = a single byte XOR)
    InputSize, OutputSize: UInt64;
  end;

  TPayloadPE = record
    Machine, Characteristics: Word;
    SectionCount: Integer;
    Is64, IsDll, IsManaged: Boolean;
    EntryRva: Cardinal;
  end;

  TPayloadFinding = record
    Input: TPayloadInputKind;
    InputName: string;                    // resource: "RCDATA / STAGE1", overlay: "overlay"
    ResourceIndex: Integer;               // index in the resource catalog, -1 for the overlay
    InputSpan: TDelphiSpan;               // where the input bytes are in the file
    Steps: TArray<TPayloadStep>;          // in the order they were undone; empty = the input is a PE file itself
    Format: TPayloadFormat;
    PE: TPayloadPE;
    Size: UInt64;
    Sha256: string;
    Data: TBytes;
  end;

  TPayloadLimits = record
    MaxInputBytes: UInt64;                // an input larger than this is not examined
    MaxStepOutputBytes: UInt64;           // output of one layer
    MaxTotalOutputBytes: UInt64;          // all layers of all inputs together
    MaxDepth, MaxInputs, MaxFindings: Integer;
    MinInputBytes: Integer;
    class function Standard: TPayloadLimits; static;
  end;

  TPayloadReport = record
    Findings: TArray<TPayloadFinding>;
    InputsExamined: Integer;
    Overlay: TDelphiSpan;                 // the overlay that was found (Size 0 = none)
    Limited: Boolean;                     // a limit stopped the search
    Issues: TArray<TDelphiIssue>;
  end;

function FindDelphiPayloads(Image: TDelphiImage; const Resources: TDelphiResourceCatalog;
  const Limits: TPayloadLimits): TPayloadReport;
// "base64 > gzip > xor key 4E61746976654C656E73" (empty for a PE file that lies there unchanged)
function PayloadChainText(const Finding: TPayloadFinding): string;
function PayloadSummaryText(const Finding: TPayloadFinding): string;
// Writes the bytes as <first 16 hex of the SHA-256>.bin into Folder (created if needed) and returns the path. Never .exe or .dll.
function ExportPayload(const Finding: TPayloadFinding; const Folder: string): string;
function Sha256Hex(const Data: TBytes): string;
// Raw deflate data (no header) that starts at Start of Src; False when it is damaged or longer than MaxOut.
function InflateRaw(const Src: TBytes; Start: NativeInt; MaxOut: UInt64; out Output: TBytes): Boolean;
function ValidatePEBytes(const Data: TBytes; out Info: TPayloadPE): Boolean;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Forms;

class function TPayloadLimits.Standard: TPayloadLimits;
begin
  Result.MaxInputBytes := 64 * 1024 * 1024;
  Result.MaxStepOutputBytes := 64 * 1024 * 1024;
  Result.MaxTotalOutputBytes := 256 * 1024 * 1024;
  Result.MaxDepth := 4;
  Result.MaxInputs := 512;
  Result.MaxFindings := 64;
  Result.MinInputBytes := 256;
end;

{ ---------------------------------------------------------------- SHA-256 }

function Sha256Hex(const Data: TBytes): string;
const
  K: array[0..63] of Cardinal = (
    $428A2F98, $71374491, $B5C0FBCF, $E9B5DBA5, $3956C25B, $59F111F1, $923F82A4, $AB1C5ED5,
    $D807AA98, $12835B01, $243185BE, $550C7DC3, $72BE5D74, $80DEB1FE, $9BDC06A7, $C19BF174,
    $E49B69C1, $EFBE4786, $0FC19DC6, $240CA1CC, $2DE92C6F, $4A7484AA, $5CB0A9DC, $76F988DA,
    $983E5152, $A831C66D, $B00327C8, $BF597FC7, $C6E00BF3, $D5A79147, $06CA6351, $14292967,
    $27B70A85, $2E1B2138, $4D2C6DFC, $53380D13, $650A7354, $766A0ABB, $81C2C92E, $92722C85,
    $A2BFE8A1, $A81A664B, $C24B8B70, $C76C51A3, $D192E819, $D6990624, $F40E3585, $106AA070,
    $19A4C116, $1E376C08, $2748774C, $34B0BCB5, $391C0CB3, $4ED8AA4A, $5B9CCA4F, $682E6FF3,
    $748F82EE, $78A5636F, $84C87814, $8CC70208, $90BEFFFA, $A4506CEB, $BEF9A3F7, $C67178F2);
var
  H: array[0..7] of Cardinal;
  W: array[0..63] of Cardinal;
  Block: array[0..63] of Byte;
  Total: UInt64;
  Pos, I, J, N: NativeInt;
  A, B, C, D, E, F, G, HH, T1, T2: Cardinal;

  function Ror(X: Cardinal; N: Integer): Cardinal;
  begin
    Result := (X shr N) or (X shl (32 - N));
  end;

  procedure Compress;
  var
    R: Integer;
  begin
    for R := 0 to 15 do
      W[R] := (Cardinal(Block[R * 4]) shl 24) or (Cardinal(Block[R * 4 + 1]) shl 16) or
        (Cardinal(Block[R * 4 + 2]) shl 8) or Cardinal(Block[R * 4 + 3]);
    for R := 16 to 63 do
      W[R] := (Ror(W[R - 2], 17) xor Ror(W[R - 2], 19) xor (W[R - 2] shr 10)) + W[R - 7] +
        (Ror(W[R - 15], 7) xor Ror(W[R - 15], 18) xor (W[R - 15] shr 3)) + W[R - 16];
    A := H[0]; B := H[1]; C := H[2]; D := H[3]; E := H[4]; F := H[5]; G := H[6]; HH := H[7];
    for R := 0 to 63 do
    begin
      T1 := HH + (Ror(E, 6) xor Ror(E, 11) xor Ror(E, 25)) + ((E and F) xor ((not E) and G)) + K[R] + W[R];
      T2 := (Ror(A, 2) xor Ror(A, 13) xor Ror(A, 22)) + ((A and B) xor (A and C) xor (B and C));
      HH := G; G := F; F := E; E := D + T1; D := C; C := B; B := A; A := T1 + T2;
    end;
    Inc(H[0], A); Inc(H[1], B); Inc(H[2], C); Inc(H[3], D); Inc(H[4], E); Inc(H[5], F); Inc(H[6], G); Inc(H[7], HH);
  end;

begin
  H[0] := $6A09E667; H[1] := $BB67AE85; H[2] := $3C6EF372; H[3] := $A54FF53A;
  H[4] := $510E527F; H[5] := $9B05688C; H[6] := $1F83D9AB; H[7] := $5BE0CD19;
  Total := UInt64(Length(Data));
  Pos := 0;
  while Length(Data) - Pos >= 64 do
  begin
    Move(Data[Pos], Block[0], 64);
    Compress;
    Inc(Pos, 64);
  end;
  N := Length(Data) - Pos;
  FillChar(Block, SizeOf(Block), 0);
  if N > 0 then Move(Data[Pos], Block[0], N);
  Block[N] := $80;
  if N >= 56 then
  begin
    Compress;
    FillChar(Block, SizeOf(Block), 0);
  end;
  Total := Total * 8;
  for J := 0 to 7 do Block[63 - J] := Byte(Total shr (8 * J));
  Compress;
  Result := '';
  for I := 0 to 7 do Result := Result + LowerCase(IntToHex(H[I], 8));
end;

{ ---------------------------------------------------------------- inflate (RFC 1951; gzip and zlib wrappers) }

type
  TBuffer = record
    Data: TBytes;
    Count: NativeInt;
    Limit: UInt64;
    Overflow: Boolean;
  end;

  THuffman = record
    Count: array[0..15] of Word;
    Symbol: array[0..287] of Word;
  end;

  TBitReader = record
    Src: TBytes;
    Pos, Stop: NativeInt;
    BitBuf: Cardinal;
    BitCnt: Integer;
    Failed: Boolean;
  end;

const
  LenBase: array[0..28] of Word = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258);
  LenExtra: array[0..28] of Byte = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0);
  DistBase: array[0..29] of Word = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577);
  DistExtra: array[0..29] of Byte = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13);
  CodeOrder: array[0..18] of Byte = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15);

function GetBits(var R: TBitReader; Need: Integer): Cardinal;
var
  Value: Cardinal;
begin
  Value := R.BitBuf;
  while R.BitCnt < Need do
  begin
    if R.Pos >= R.Stop then
    begin
      R.Failed := True;
      Exit(0);
    end;
    Value := Value or (Cardinal(R.Src[R.Pos]) shl R.BitCnt);
    Inc(R.Pos);
    Inc(R.BitCnt, 8);
  end;
  R.BitBuf := Value shr Need;
  Dec(R.BitCnt, Need);
  Result := Value and ((Cardinal(1) shl Need) - 1);
end;

function Construct(var H: THuffman; const Lengths: array of Byte; N: Integer): Integer;
var
  Len, Symbol, Left: Integer;
  Offs: array[0..15] of Word;
begin
  for Len := 0 to 15 do H.Count[Len] := 0;
  for Symbol := 0 to N - 1 do Inc(H.Count[Lengths[Symbol]]);
  if H.Count[0] = N then Exit(0);
  Left := 1;
  for Len := 1 to 15 do
  begin
    Left := Left shl 1;
    Dec(Left, H.Count[Len]);
    if Left < 0 then Exit(Left);
  end;
  Offs[1] := 0;
  for Len := 1 to 14 do Offs[Len + 1] := Offs[Len] + H.Count[Len];
  for Symbol := 0 to N - 1 do
    if Lengths[Symbol] <> 0 then
    begin
      H.Symbol[Offs[Lengths[Symbol]]] := Symbol;
      Inc(Offs[Lengths[Symbol]]);
    end;
  Result := Left;
end;

function Decode(var R: TBitReader; const H: THuffman): Integer;
var
  Len, Code, First, Count, Index: Integer;
begin
  Code := 0;
  First := 0;
  Index := 0;
  for Len := 1 to 15 do
  begin
    Code := Code or Integer(GetBits(R, 1));
    if R.Failed then Exit(-1);
    Count := H.Count[Len];
    if Code - Count < First then Exit(H.Symbol[Index + (Code - First)]);
    Inc(Index, Count);
    Inc(First, Count);
    First := First shl 1;
    Code := Code shl 1;
  end;
  Result := -1;
end;

procedure Emit(var B: TBuffer; Value: Byte);
var
  Capacity: NativeInt;
begin
  if UInt64(B.Count) >= B.Limit then
  begin
    B.Overflow := True;
    Exit;
  end;
  Capacity := Length(B.Data);
  if B.Count >= Capacity then
  begin
    if Capacity < 4096 then Capacity := 4096 else Capacity := Capacity * 2;
    SetLength(B.Data, Capacity);
  end;
  B.Data[B.Count] := Value;
  Inc(B.Count);
end;

function InflateCodes(var R: TBitReader; var B: TBuffer; const LenCode, DistCode: THuffman): Boolean;
var
  Symbol, Len, Dist, K: Integer;
begin
  while True do
  begin
    Symbol := Decode(R, LenCode);
    if Symbol < 0 then Exit(False);
    if Symbol < 256 then
    begin
      Emit(B, Byte(Symbol));
      if B.Overflow then Exit(False);
    end
    else if Symbol = 256 then
      Exit(True)
    else
    begin
      Dec(Symbol, 257);
      if Symbol >= 29 then Exit(False);
      Len := LenBase[Symbol] + Integer(GetBits(R, LenExtra[Symbol]));
      Symbol := Decode(R, DistCode);
      if (Symbol < 0) or (Symbol >= 30) then Exit(False);
      Dist := DistBase[Symbol] + Integer(GetBits(R, DistExtra[Symbol]));
      if R.Failed or (Dist > B.Count) then Exit(False);
      for K := 1 to Len do
      begin
        Emit(B, B.Data[B.Count - Dist]);
        if B.Overflow then Exit(False);
      end;
    end;
  end;
end;

function InflateRaw(const Src: TBytes; Start: NativeInt; MaxOut: UInt64; out Output: TBytes): Boolean;
var
  R: TBitReader;
  B: TBuffer;
  Last, BlockType: Cardinal;
  LenCode, DistCode: THuffman;
  Lengths, DistLengths: array[0..319] of Byte;
  Stored, I, NLen, NDist, NCode, Symbol, Rep, Prev: Integer;
  Err: Integer;
  Fixed: Boolean;
begin
  Result := False;
  SetLength(Output, 0);
  R.Src := Src;
  R.Pos := Start;
  R.Stop := Length(Src);
  R.BitBuf := 0;
  R.BitCnt := 0;
  R.Failed := False;
  B.Data := nil;
  B.Count := 0;
  B.Limit := MaxOut;
  B.Overflow := False;
  repeat
    Last := GetBits(R, 1);
    BlockType := GetBits(R, 2);
    if R.Failed then Exit;
    case BlockType of
      0:
        begin
          R.BitBuf := 0;
          R.BitCnt := 0;
          if R.Pos + 4 > R.Stop then Exit;
          Stored := R.Src[R.Pos] or (Integer(R.Src[R.Pos + 1]) shl 8);
          if (R.Src[R.Pos + 2] or (Integer(R.Src[R.Pos + 3]) shl 8)) <> (Stored xor $FFFF) then Exit;
          Inc(R.Pos, 4);
          if R.Pos + Stored > R.Stop then Exit;
          for I := 0 to Stored - 1 do
          begin
            Emit(B, R.Src[R.Pos + I]);
            if B.Overflow then Exit;
          end;
          Inc(R.Pos, Stored);
        end;
      1, 2:
        begin
          Fixed := BlockType = 1;
          if Fixed then
          begin
            for I := 0 to 143 do Lengths[I] := 8;
            for I := 144 to 255 do Lengths[I] := 9;
            for I := 256 to 279 do Lengths[I] := 7;
            for I := 280 to 287 do Lengths[I] := 8;
            Construct(LenCode, Lengths, 288);
            for I := 0 to 29 do Lengths[I] := 5;
            Construct(DistCode, Lengths, 30);
          end
          else
          begin
            NLen := Integer(GetBits(R, 5)) + 257;
            NDist := Integer(GetBits(R, 5)) + 1;
            NCode := Integer(GetBits(R, 4)) + 4;
            if R.Failed or (NLen > 286) or (NDist > 30) then Exit;
            for I := 0 to 18 do Lengths[I] := 0;
            for I := 0 to NCode - 1 do Lengths[CodeOrder[I]] := Byte(GetBits(R, 3));
            if R.Failed then Exit;
            Err := Construct(LenCode, Lengths, 19);
            if Err <> 0 then Exit;
            I := 0;
            while I < NLen + NDist do
            begin
              Symbol := Decode(R, LenCode);
              if Symbol < 0 then Exit;
              if Symbol < 16 then
              begin
                Lengths[I] := Byte(Symbol);
                Inc(I);
              end
              else
              begin
                Prev := 0;
                if Symbol = 16 then
                begin
                  if I = 0 then Exit;
                  Prev := Lengths[I - 1];
                  Rep := 3 + Integer(GetBits(R, 2));
                end
                else if Symbol = 17 then Rep := 3 + Integer(GetBits(R, 3))
                else Rep := 11 + Integer(GetBits(R, 7));
                if R.Failed or (I + Rep > NLen + NDist) then Exit;
                while Rep > 0 do
                begin
                  Lengths[I] := Byte(Prev);
                  Inc(I);
                  Dec(Rep);
                end;
              end;
            end;
            if Lengths[256] = 0 then Exit;
            Err := Construct(LenCode, Lengths, NLen);
            if (Err < 0) or ((Err > 0) and (NLen - LenCode.Count[0] <> 1)) then Exit;
            for I := 0 to NDist - 1 do DistLengths[I] := Lengths[NLen + I];
            Err := Construct(DistCode, DistLengths, NDist);
            if (Err < 0) or ((Err > 0) and (NDist - DistCode.Count[0] <> 1)) then Exit;
          end;
          if not InflateCodes(R, B, LenCode, DistCode) then Exit;
        end;
    else
      Exit;
    end;
    if B.Overflow then Exit;
  until Last <> 0;
  SetLength(B.Data, B.Count);
  Output := B.Data;
  Result := True;
end;

// gzip: header with the optional fields, then raw deflate
function InflateGzip(const Src: TBytes; MaxOut: UInt64; out Output: TBytes): Boolean;
var
  P: NativeInt;
  Flags: Byte;
  Extra: Integer;
begin
  Result := False;
  if (Length(Src) < 18) or (Src[0] <> $1F) or (Src[1] <> $8B) or (Src[2] <> 8) then Exit;
  Flags := Src[3];
  P := 10;
  if (Flags and 4) <> 0 then
  begin
    if P + 2 > Length(Src) then Exit;
    Extra := Src[P] or (Integer(Src[P + 1]) shl 8);
    Inc(P, 2 + Extra);
  end;
  if (Flags and 8) <> 0 then
  begin
    while (P < Length(Src)) and (Src[P] <> 0) do Inc(P);
    Inc(P);
  end;
  if (Flags and 16) <> 0 then
  begin
    while (P < Length(Src)) and (Src[P] <> 0) do Inc(P);
    Inc(P);
  end;
  if (Flags and 2) <> 0 then Inc(P, 2);
  if P >= Length(Src) then Exit;
  Result := InflateRaw(Src, P, MaxOut, Output);
end;

// zlib: two header bytes (checked with the modulo 31 rule), then raw deflate
function InflateZlib(const Src: TBytes; MaxOut: UInt64; out Output: TBytes): Boolean;
begin
  Result := False;
  if (Length(Src) < 8) or ((Src[0] and $0F) <> 8) or ((Src[0] shr 4) > 7) or
    (((Integer(Src[0]) shl 8) or Src[1]) mod 31 <> 0) or ((Src[1] and $20) <> 0) then Exit;
  Result := InflateRaw(Src, 2, MaxOut, Output);
end;

{ ---------------------------------------------------------------- text layers }

function IsTextOf(const Data: TBytes; Base64: Boolean): Boolean;
var
  I, Good, Check: Integer;
  C: Byte;
begin
  Result := False;
  if Length(Data) < 64 then Exit;
  Check := Length(Data);
  if Check > 4096 then Check := 4096;
  Good := 0;
  for I := 0 to Check - 1 do
  begin
    C := Data[I];
    if (C = 13) or (C = 10) or (C = 32) or (C = 9) then
      Continue;
    if Base64 then
    begin
      if ((C >= Ord('A')) and (C <= Ord('Z'))) or ((C >= Ord('a')) and (C <= Ord('z'))) or ((C >= Ord('0')) and (C <= Ord('9'))) or
        (C = Ord('+')) or (C = Ord('/')) or (C = Ord('=')) then Inc(Good) else Exit;
    end
    else if ((C >= Ord('0')) and (C <= Ord('9'))) or ((C >= Ord('a')) and (C <= Ord('f'))) or ((C >= Ord('A')) and (C <= Ord('F'))) then
      Inc(Good)
    else
      Exit;
  end;
  Result := Good >= 48;
end;

function DecodeBase64(const Data: TBytes; MaxOut: UInt64; out Output: TBytes): Boolean;
var
  I, N: NativeInt;
  Acc, Bits: Cardinal;
  C: Byte;
  V: Integer;
  Pad: Integer;
begin
  Result := False;
  SetLength(Output, (Length(Data) div 4 + 1) * 3);
  N := 0;
  Acc := 0;
  Bits := 0;
  Pad := 0;
  for I := 0 to High(Data) do
  begin
    C := Data[I];
    if (C = 13) or (C = 10) or (C = 32) or (C = 9) then Continue;
    if C = Ord('=') then
    begin
      Inc(Pad);
      Continue;
    end;
    if Pad > 0 then Exit;
    if (C >= Ord('A')) and (C <= Ord('Z')) then V := C - Ord('A')
    else if (C >= Ord('a')) and (C <= Ord('z')) then V := C - Ord('a') + 26
    else if (C >= Ord('0')) and (C <= Ord('9')) then V := C - Ord('0') + 52
    else if C = Ord('+') then V := 62
    else if C = Ord('/') then V := 63
    else Exit;
    Acc := (Acc shl 6) or Cardinal(V);
    Inc(Bits, 6);
    if Bits >= 8 then
    begin
      Dec(Bits, 8);
      if UInt64(N) >= MaxOut then Exit;
      Output[N] := Byte(Acc shr Bits);
      Inc(N);
      Acc := Acc and ((Cardinal(1) shl Bits) - 1);
    end;
  end;
  if Pad > 2 then Exit;
  SetLength(Output, N);
  Result := N >= 16;
end;

function DecodeHex(const Data: TBytes; MaxOut: UInt64; out Output: TBytes): Boolean;
var
  I, N: NativeInt;
  Hi: Integer;
  C: Byte;
  V: Integer;
begin
  Result := False;
  SetLength(Output, Length(Data) div 2 + 1);
  N := 0;
  Hi := -1;
  for I := 0 to High(Data) do
  begin
    C := Data[I];
    if (C = 13) or (C = 10) or (C = 32) or (C = 9) then Continue;
    if (C >= Ord('0')) and (C <= Ord('9')) then V := C - Ord('0')
    else if (C >= Ord('a')) and (C <= Ord('f')) then V := C - Ord('a') + 10
    else if (C >= Ord('A')) and (C <= Ord('F')) then V := C - Ord('A') + 10
    else Exit;
    if Hi < 0 then Hi := V
    else
    begin
      if UInt64(N) >= MaxOut then Exit;
      Output[N] := Byte((Hi shl 4) or V);
      Inc(N);
      Hi := -1;
    end;
  end;
  if Hi >= 0 then Exit;
  SetLength(Output, N);
  Result := N >= 16;
end;

{ ---------------------------------------------------------------- PE validation (independent of how the bytes were found) }

function U16At(const D: TBytes; P: NativeInt): Word;
begin
  Result := Word(D[P]) or (Word(D[P + 1]) shl 8);
end;

function U32At(const D: TBytes; P: NativeInt): Cardinal;
begin
  Result := Cardinal(D[P]) or (Cardinal(D[P + 1]) shl 8) or (Cardinal(D[P + 2]) shl 16) or (Cardinal(D[P + 3]) shl 24);
end;

function ValidatePEBytes(const Data: TBytes; out Info: TPayloadPE): Boolean;
var
  Lfanew, Opt, Table, P: NativeInt;
  Machine, Magic, OptSize, Count, I: Integer;
  SizeOfImage: Cardinal;
  RawSize, RawPtr, Virt: Cardinal;
  WithData: Integer;
  Dirs: Cardinal;
begin
  Info := Default(TPayloadPE);
  Result := False;
  if (Length(Data) < $200) or (Data[0] <> $4D) or (Data[1] <> $5A) then Exit;
  Lfanew := U32At(Data, $3C);
  if (Lfanew < $40) or (Lfanew > Length(Data) - $100) then Exit;
  if U32At(Data, Lfanew) <> $4550 then Exit;
  Machine := U16At(Data, Lfanew + 4);
  if not ((Machine = $014C) or (Machine = $8664) or (Machine = $01C0) or (Machine = $01C4) or (Machine = $AA64)) then Exit;
  Count := U16At(Data, Lfanew + 6);
  if (Count < 1) or (Count > 96) then Exit;
  OptSize := U16At(Data, Lfanew + 20);
  Opt := Lfanew + 24;
  if (OptSize < $60) or (OptSize > $400) or (Opt + OptSize > Length(Data)) then Exit;
  Magic := U16At(Data, Opt);
  if not (((Magic = $10B) and (Machine <> $8664) and (Machine <> $AA64)) or ((Magic = $20B) and ((Machine = $8664) or (Machine = $AA64)))) then Exit;
  SizeOfImage := U32At(Data, Opt + 56);
  if (SizeOfImage < $200) or (SizeOfImage > $20000000) then Exit;
  Table := Opt + OptSize;
  if Table + Count * 40 > Length(Data) then Exit;
  WithData := 0;
  for I := 0 to Count - 1 do
  begin
    P := Table + I * 40;
    Virt := U32At(Data, P + 8);
    RawSize := U32At(Data, P + 16);
    RawPtr := U32At(Data, P + 20);
    if (U32At(Data, P + 12) >= SizeOfImage) and (Virt <> 0) then Exit;
    if RawSize > 0 then
    begin
      if UInt64(RawPtr) + RawSize <= UInt64(Length(Data)) then Inc(WithData);
    end;
  end;
  if WithData = 0 then Exit;
  Info.Machine := Word(Machine);
  Info.Characteristics := U16At(Data, Lfanew + 22);
  Info.SectionCount := Count;
  Info.Is64 := Magic = $20B;
  Info.IsDll := (Info.Characteristics and $2000) <> 0;
  Info.EntryRva := U32At(Data, Opt + 16);
  if Info.EntryRva >= SizeOfImage then Exit;
  if Magic = $10B then Dirs := Cardinal(Opt + 92) else Dirs := Cardinal(Opt + 108);
  if (Dirs + 4 <= Cardinal(Length(Data))) and (U32At(Data, Dirs) > 14) then
  begin
    if Magic = $10B then P := Opt + 96 + 14 * 8 else P := Opt + 112 + 14 * 8;
    if P + 8 <= Length(Data) then Info.IsManaged := U32At(Data, P) <> 0;
  end;
  Result := True;
end;

{ ---------------------------------------------------------------- the search }

const
  StubMicrosoft: AnsiString = 'This program cannot be run in DOS mode.';
  StubBorland: AnsiString = 'This program must be run under Win32';

type
  TSearch = class
  private
    FLimits: TPayloadLimits;
    FFindings: TList<TPayloadFinding>;
    FInput: TPayloadFinding;
    FSteps: TList<TPayloadStep>;
    FTotalOut: UInt64;
    FLimited: Boolean;
    FSeenPE: TDictionary<string, Boolean>;
    function TryPlainOrDeeper(const Data: TBytes; Depth: Integer): Boolean;
    procedure Push(Transform: TPayloadTransform; const Key: TBytes; InSize, OutSize: UInt64);
    function Accept(const Data: TBytes; const Output: TBytes): Boolean;
  public
    constructor Create(const Limits: TPayloadLimits);
    destructor Destroy; override;
    function Run(const Template: TPayloadFinding; const Data: TBytes): Boolean;
    procedure MarkLimited;
    property Findings: TList<TPayloadFinding> read FFindings;
    property Limited: Boolean read FLimited;
  end;

constructor TSearch.Create(const Limits: TPayloadLimits);
begin
  inherited Create;
  FLimits := Limits;
  FFindings := TList<TPayloadFinding>.Create;
  FSteps := TList<TPayloadStep>.Create;
  FSeenPE := TDictionary<string, Boolean>.Create;
end;

destructor TSearch.Destroy;
begin
  FSeenPE.Free;
  FSteps.Free;
  FFindings.Free;
  inherited Destroy;
end;

procedure TSearch.Push(Transform: TPayloadTransform; const Key: TBytes; InSize, OutSize: UInt64);
var
  S: TPayloadStep;
begin
  S.Transform := Transform;
  S.Key := Key;
  S.InputSize := InSize;
  S.OutputSize := OutSize;
  FSteps.Add(S);
end;

// the budget of all layers together
function TSearch.Accept(const Data: TBytes; const Output: TBytes): Boolean;
begin
  Result := False;
  if UInt64(Length(Output)) > FLimits.MaxStepOutputBytes then
  begin
    FLimited := True;
    Exit;
  end;
  if FTotalOut + UInt64(Length(Output)) > FLimits.MaxTotalOutputBytes then
  begin
    FLimited := True;
    Exit;
  end;
  Inc(FTotalOut, UInt64(Length(Output)));
  Result := True;
end;

// Known plaintext: the DOS stub text sits near the start of every PE file. XOR with the text gives the key stream; when that stream
// repeats with a short period it is the key. The result is only used if the decoded bytes validate as a PE file.
function DeriveKeys(const Data: TBytes; Keys: TList<TBytes>): Integer;
var
  Stubs: array[0..1] of AnsiString;
  S, Off, I, Period, Len: Integer;
  Stream: TBytes;
  Key: TBytes;
  Repeats, AllZero, Known: Boolean;
begin
  Result := 0;
  if Length(Data) < $80 then Exit;
  // a single byte from "MZ"
  if (Data[0] xor Ord('M')) = (Data[1] xor Ord('Z')) then
    if (Data[0] xor Ord('M')) <> 0 then
    begin
      SetLength(Key, 1);
      Key[0] := Data[0] xor Ord('M');
      Keys.Add(Key);
    end;
  if Length(Data) > 18 then
    if ((Data[0] xor $1F) = (Data[1] xor $8B)) and ((Data[0] xor $1F) = (Data[2] xor $08)) and ((Data[0] xor $1F) <> 0) then
    begin
      SetLength(Key, 1);
      Key[0] := Data[0] xor $1F;
      Keys.Add(Key);
    end;
  Stubs[0] := StubMicrosoft;
  Stubs[1] := StubBorland;
  for S := 0 to 1 do
  begin
    Len := Length(Stubs[S]);
    for Off := $40 to $60 do
    begin
      if Off + Len > Length(Data) then Continue;
      SetLength(Stream, Len);
      AllZero := True;
      for I := 0 to Len - 1 do
      begin
        Stream[I] := Data[Off + I] xor Byte(Stubs[S][I + 1]);
        if Stream[I] <> 0 then AllZero := False;
      end;
      if AllZero then Continue;
      for Period := 1 to 19 do
      begin
        Repeats := True;
        for I := 0 to Len - Period - 1 do
          if Stream[I] <> Stream[I + Period] then
          begin
            Repeats := False;
            Break;
          end;
        if not Repeats then Continue;
        SetLength(Key, Period);
        for I := 0 to Period - 1 do Key[I] := 0;
        Known := False;
        for I := 0 to Len - 1 do
        begin
          Key[(Off + I) mod Period] := Stream[I];
          Known := True;
        end;
        if Known then Keys.Add(Key);
        Break;
      end;
    end;
  end;
  Result := Keys.Count;
end;

function ApplyXor(const Data: TBytes; const Key: TBytes): TBytes;
var
  I, P, N: NativeInt;
begin
  N := Length(Data);
  SetLength(Result, N);
  P := 0;
  for I := 0 to N - 1 do
  begin
    Result[I] := Data[I] xor Key[P];
    Inc(P);
    if P >= Length(Key) then P := 0;
  end;
end;

function SameKey(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

function TSearch.TryPlainOrDeeper(const Data: TBytes; Depth: Integer): Boolean;
var
  Info: TPayloadPE;
  Found: TPayloadFinding;
  Output: TBytes;
  Keys: TList<TBytes>;
  I, J: Integer;
  Duplicate: Boolean;
  Key: TBytes;
begin
  Result := False;
  if FFindings.Count >= FLimits.MaxFindings then
  begin
    FLimited := True;
    Exit;
  end;
  if ValidatePEBytes(Data, Info) then
  begin
    Found := FInput;
    Found.Steps := FSteps.ToArray;
    Found.Format := pfPE;
    Found.PE := Info;
    Found.Size := Length(Data);
    Found.Sha256 := Sha256Hex(Data);
    Found.Data := Data;
    if not FSeenPE.ContainsKey(Found.Sha256) then
    begin
      FSeenPE.Add(Found.Sha256, True);
      FFindings.Add(Found);
    end;
    Exit(True);
  end;
  if Depth >= FLimits.MaxDepth then Exit;
  Key := nil;
  // compression layers
  if (Length(Data) > 18) and (Data[0] = $1F) and (Data[1] = $8B) then
    if InflateGzip(Data, FLimits.MaxStepOutputBytes, Output) and Accept(Data, Output) then
    begin
      Push(ptGzip, Key, Length(Data), Length(Output));
      Result := TryPlainOrDeeper(Output, Depth + 1);
      FSteps.Delete(FSteps.Count - 1);
      if Result then Exit;
    end;
  if InflateZlib(Data, FLimits.MaxStepOutputBytes, Output) and Accept(Data, Output) then
  begin
    Push(ptZlib, Key, Length(Data), Length(Output));
    Result := TryPlainOrDeeper(Output, Depth + 1);
    FSteps.Delete(FSteps.Count - 1);
    if Result then Exit;
  end;
  // text layers
  if IsTextOf(Data, True) and DecodeBase64(Data, FLimits.MaxStepOutputBytes, Output) and Accept(Data, Output) then
  begin
    Push(ptBase64, Key, Length(Data), Length(Output));
    Result := TryPlainOrDeeper(Output, Depth + 1);
    FSteps.Delete(FSteps.Count - 1);
    if Result then Exit;
  end;
  if IsTextOf(Data, False) and DecodeHex(Data, FLimits.MaxStepOutputBytes, Output) and Accept(Data, Output) then
  begin
    Push(ptHex, Key, Length(Data), Length(Output));
    Result := TryPlainOrDeeper(Output, Depth + 1);
    FSteps.Delete(FSteps.Count - 1);
    if Result then Exit;
  end;
  // XOR: only with a key from known plaintext, and only kept if what comes out is a PE file or another recognised layer
  Keys := TList<TBytes>.Create;
  try
    DeriveKeys(Data, Keys);
    for I := 0 to Keys.Count - 1 do
    begin
      Duplicate := False;
      for J := 0 to I - 1 do
        if SameKey(Keys[I], Keys[J]) then Duplicate := True;
      if Duplicate then Continue;
      Output := ApplyXor(Data, Keys[I]);
      if not Accept(Data, Output) then Continue;
      if ValidatePEBytes(Output, Info) or ((Length(Output) > 18) and (Output[0] = $1F) and (Output[1] = $8B) and (Output[2] = 8)) then
      begin
        Push(ptXorKey, Keys[I], Length(Data), Length(Output));
        Result := TryPlainOrDeeper(Output, Depth + 1);
        FSteps.Delete(FSteps.Count - 1);
        if Result then Exit;
      end;
    end;
  finally
    Keys.Free;
  end;
end;

procedure TSearch.MarkLimited;
begin
  FLimited := True;
end;

function TSearch.Run(const Template: TPayloadFinding; const Data: TBytes): Boolean;
begin
  FInput := Template;
  FSteps.Clear;
  FSeenPE.Clear;           // the same payload in two different inputs is reported twice: both places matter
  Result := TryPlainOrDeeper(Data, 0);
end;

{ ---------------------------------------------------------------- inputs: resources and overlay }

function ResourceTypeName(const T: TDelphiResourceKey): string;
begin
  if T.Named then Exit(T.Name);
  case T.ID of
    10: Result := 'RCDATA';
    23: Result := 'HTML';
  else
    Result := '#' + IntToStr(T.ID);
  end;
end;

function ResourceItemName(const N: TDelphiResourceKey): string;
begin
  if N.Named then Result := N.Name else Result := '#' + IntToStr(N.ID);
end;

// standard types that hold no payload: cursors, bitmaps, icons, menus, dialogs, strings, accelerators, group cursors / icons, version, manifest
function IsStandardNonPayloadType(ID: Cardinal): Boolean;
begin
  Result := ID in [1, 2, 3, 4, 5, 6, 9, 12, 14, 16, 24];
end;

// end of the last section's raw data, and the bytes behind it without the certificate table
function FindOverlay(Image: TDelphiImage): TDelphiSpan;
var
  Bytes: TBytes;
  E, Opt, Table, P: NativeInt;
  Count, OptSize, I: Integer;
  EndOfSections, SecOff, SecSize, Start, Stop: UInt64;
  Plus: Boolean;
  DirAt: NativeInt;
begin
  Result := TDelphiSpan.At(0, 0);
  Bytes := Image.Bytes;
  if (Length(Bytes) < $100) or (Bytes[0] <> $4D) then Exit;
  E := U32At(Bytes, $3C);
  if (E < $40) or (E + 24 > Length(Bytes)) or (U32At(Bytes, E) <> $4550) then Exit;
  Count := U16At(Bytes, E + 6);
  OptSize := U16At(Bytes, E + 20);
  Opt := E + 24;
  Table := Opt + OptSize;
  if (Count < 1) or (Count > 96) or (Table + Count * 40 > Length(Bytes)) or (Opt + 2 > Length(Bytes)) then Exit;
  Plus := U16At(Bytes, Opt) = $20B;
  EndOfSections := 0;
  for I := 0 to Count - 1 do
  begin
    P := Table + I * 40;
    SecSize := U32At(Bytes, P + 16);
    SecOff := U32At(Bytes, P + 20);
    if (SecSize > 0) and (SecOff + SecSize > EndOfSections) then EndOfSections := SecOff + SecSize;
  end;
  Start := EndOfSections;
  Stop := Length(Bytes);
  // the certificate table (security directory, a file offset) is not part of the overlay
  if Plus then DirAt := Opt + 112 + 4 * 8 else DirAt := Opt + 96 + 4 * 8;
  if DirAt + 8 <= Table then
  begin
    SecOff := U32At(Bytes, DirAt);
    SecSize := U32At(Bytes, DirAt + 4);
    if (SecOff <> 0) and (SecSize <> 0) and (SecOff >= Start) and (SecOff + SecSize <= Stop) then
    begin
      if SecOff + SecSize >= Stop - 8 then Stop := SecOff
      else if SecOff <= Start + 8 then Start := SecOff + ((SecSize + 7) and not UInt64(7));
    end;
  end;
  if (Start < Stop) and (Stop <= UInt64(Length(Bytes))) then
    Result := TDelphiSpan.At(NativeInt(Start), NativeInt(Stop - Start));
end;

function FindDelphiPayloads(Image: TDelphiImage; const Resources: TDelphiResourceCatalog;
  const Limits: TPayloadLimits): TPayloadReport;
var
  Search: TSearch;
  Bytes: TBytes;
  Template: TPayloadFinding;
  Data: TBytes;
  Issues: TList<TDelphiIssue>;
  R: TDelphiResource;
  I: Integer;
  Overlay: TDelphiSpan;

  procedure Examine(const Span: TDelphiSpan);
  begin
    if (Span.Size < Limits.MinInputBytes) or (UInt64(Span.Size) > Limits.MaxInputBytes) or
      not Fits(Span.Offset, Span.Size, Length(Bytes)) then
    begin
      if (Span.Size >= Limits.MinInputBytes) and (UInt64(Span.Size) > Limits.MaxInputBytes) then
        Search.MarkLimited;
      Exit;
    end;
    Data := Copy(Bytes, Span.Offset, Span.Size);
    Inc(Result.InputsExamined);
    Search.Run(Template, Data);
  end;

begin
  Result := Default(TPayloadReport);
  if (Limits.MaxInputs <= 0) or (Limits.MaxFindings <= 0) or (Limits.MaxDepth <= 0) then Exit;
  Bytes := Image.Bytes;
  Search := TSearch.Create(Limits);
  Issues := TList<TDelphiIssue>.Create;
  try
    for I := 0 to High(Resources.Entries) do
    begin
      if Result.InputsExamined >= Limits.MaxInputs then
      begin
        Result.Limited := True;
        Break;
      end;
      R := Resources.Entries[I];
      if (not R.ResourceType.Named) and IsStandardNonPayloadType(R.ResourceType.ID) then Continue;
      if R.Name.Named and (SameDelphiName(R.Name.Name, 'PACKAGEINFO') or SameDelphiName(R.Name.Name, 'DVCLAL')) then Continue;
      if (not R.ResourceType.Named) and (R.ResourceType.ID = 10) and IsBinaryForm(Bytes, R.Data) then Continue;
      Template := Default(TPayloadFinding);
      Template.Input := pkResource;
      Template.ResourceIndex := I;
      Template.InputName := ResourceTypeName(R.ResourceType) + ' / ' + ResourceItemName(R.Name);
      Template.InputSpan := R.Data;
      Examine(R.Data);
    end;
    if not Image.MappedLayout then
    begin
      Overlay := FindOverlay(Image);
      Result.Overlay := Overlay;
      if Overlay.Size > 0 then
      begin
        Template := Default(TPayloadFinding);
        Template.Input := pkOverlay;
        Template.ResourceIndex := -1;
        Template.InputName := 'overlay';
        Template.InputSpan := Overlay;
        Examine(Overlay);
      end;
    end;
    Result.Findings := Search.Findings.ToArray;
    if Search.Limited then Result.Limited := True;
    Result.Issues := Issues.ToArray;
  finally
    Issues.Free;
    Search.Free;
  end;
end;

{ ---------------------------------------------------------------- text and export }

function BytesToHex(const B: TBytes; Max: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Length(B) - 1 do
  begin
    if I >= Max then
    begin
      Result := Result + '...';
      Break;
    end;
    Result := Result + IntToHex(B[I], 2);
  end;
end;

function PayloadChainText(const Finding: TPayloadFinding): string;
var
  I: Integer;
  S: string;
begin
  Result := '';
  for I := 0 to High(Finding.Steps) do
  begin
    case Finding.Steps[I].Transform of
      ptBase64: S := 'base64';
      ptHex: S := 'hex';
      ptGzip: S := 'gzip';
      ptZlib: S := 'zlib';
      ptDeflate: S := 'deflate';
      ptXorKey:
        if Length(Finding.Steps[I].Key) = 1 then S := 'xor byte ' + IntToHex(Finding.Steps[I].Key[0], 2)
        else S := 'xor key ' + BytesToHex(Finding.Steps[I].Key, 24);
    end;
    if Result <> '' then Result := Result + ' > ';
    Result := Result + S;
  end;
end;

function PayloadSummaryText(const Finding: TPayloadFinding): string;
var
  Kind: string;
begin
  if Finding.PE.Is64 then Kind := 'PE32+' else Kind := 'PE32';
  if Finding.PE.IsDll then Kind := Kind + ' DLL' else Kind := Kind + ' EXE';
  if Finding.PE.IsManaged then Kind := Kind + ' managed (.NET)' else Kind := Kind + ' native';
  Result := Format('%s, %d sections, %d bytes', [Kind, Finding.PE.SectionCount, Finding.Size]);
end;

function ExportPayload(const Finding: TPayloadFinding; const Folder: string): string;
var
  Stream: TFileStream;
  Path: string;
begin
  if (Folder = '') or (Length(Finding.Data) = 0) or (Finding.Sha256 = '') then
    raise EArgumentException.Create('Nothing to export');
  if not ForceDirectories(Folder) then
    raise EInOutError.Create('Cannot create the folder ' + Folder);
  Path := IncludeTrailingPathDelimiter(Folder) + Copy(Finding.Sha256, 1, 16) + '.bin';
  Stream := TFileStream.Create(Path, fmCreate);
  try
    Stream.WriteBuffer(Finding.Data[0], Length(Finding.Data));
  finally
    Stream.Free;
  end;
  Result := Path;
end;

end.
