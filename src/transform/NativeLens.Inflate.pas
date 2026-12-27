// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Inflate;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Decompression of deflate data (RFC 1951), with the zlib (RFC 1950) and gzip (RFC 1952) wrappers, written out here so that the document and script
// analysis does not depend on a library of the compiler (the same code runs under Delphi and Free Pascal). Untrusted data: the output has a limit
// that the caller sets, a damaged stream ends the result with what was decoded so far, and nothing reads outside the input.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// raw deflate data from AStart; returns the bytes decoded (at most AMaxOut); AComplete tells whether the final block was reached
function InflateRaw(const AData: TBytes; AStart: Integer; AMaxOut: Integer; out AComplete: Boolean): TBytes;

// the zlib wrapper (two header bytes, no check of the Adler sum)
function InflateZlib(const AData: TBytes; AStart: Integer; AMaxOut: Integer; out AComplete: Boolean): TBytes;

// the gzip wrapper (10 byte header and the optional parts)
function InflateGzip(const AData: TBytes; AMaxOut: Integer; out AComplete: Boolean): TBytes;

implementation

type
  THuff = record
    Count: array[0..15] of Word;
    Symbol: array[0..287] of Word;
  end;

  TReader = record
    Data: TBytes;
    Pos: Integer;          // next byte
    BitBuf: Cardinal;
    BitCnt: Integer;
    Error: Boolean;
  end;

const
  LenBase: array[0..28] of Word = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258);
  LenExtra: array[0..28] of Byte = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0);
  DistBase: array[0..29] of Word = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577);
  DistExtra: array[0..29] of Byte = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13);
  ClOrder: array[0..18] of Byte = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15);

function GetBits(var R: TReader; N: Integer): Cardinal;
var
  LByte: Cardinal;
begin
  while R.BitCnt < N do
  begin
    if R.Pos >= Length(R.Data) then
    begin
      R.Error := True;
      Exit(0);
    end;
    LByte := R.Data[R.Pos];
    Inc(R.Pos);
    R.BitBuf := R.BitBuf or (LByte shl R.BitCnt);
    Inc(R.BitCnt, 8);
  end;
  Result := R.BitBuf and ((Cardinal(1) shl N) - 1);
  R.BitBuf := R.BitBuf shr N;
  Dec(R.BitCnt, N);
end;

// builds the table of a canonical code; returns False when the lengths over-subscribe the code
function Build(var H: THuff; const ALengths: array of Byte; AFirst, ACount: Integer): Boolean;
var
  I, LLeft, LLen: Integer;
  LOffs: array[0..15] of Word;
begin
  for I := 0 to 15 do H.Count[I] := 0;
  for I := 0 to ACount - 1 do
    Inc(H.Count[ALengths[AFirst + I]]);
  LLeft := 1;
  for LLen := 1 to 15 do
  begin
    LLeft := LLeft shl 1;
    LLeft := LLeft - H.Count[LLen];
    if LLeft < 0 then Exit(False);
  end;
  LOffs[1] := 0;
  for LLen := 1 to 14 do
    LOffs[LLen + 1] := LOffs[LLen] + H.Count[LLen];
  for I := 0 to ACount - 1 do
    if ALengths[AFirst + I] <> 0 then
    begin
      H.Symbol[LOffs[ALengths[AFirst + I]]] := I;
      Inc(LOffs[ALengths[AFirst + I]]);
    end;
  Result := True;
end;

function Decode(var R: TReader; const H: THuff): Integer;
var
  LCode, LFirst, LIndex, LLen, LCount: Integer;
begin
  LCode := 0;
  LFirst := 0;
  LIndex := 0;
  for LLen := 1 to 15 do
  begin
    LCode := LCode or Integer(GetBits(R, 1));
    if R.Error then Exit(-1);
    LCount := H.Count[LLen];
    if LCode - LCount < LFirst then
      Exit(H.Symbol[LIndex + (LCode - LFirst)]);
    LIndex := LIndex + LCount;
    LFirst := (LFirst + LCount) shl 1;
    LCode := LCode shl 1;
  end;
  Result := -1;
end;

function InflateRaw(const AData: TBytes; AStart: Integer; AMaxOut: Integer; out AComplete: Boolean): TBytes;
var
  R: TReader;
  LOut: TBytes;
  LLen, LCap: Integer;
  LFinal: Boolean;
  LType: Cardinal;
  LLit, LDist: THuff;
  LLengths: array[0..319] of Byte;
  I, LSym, LNLen, LNDist, LNCode, LRep, LPrev, LDistance, LLength, LExtra: Integer;
  LClLen: array[0..18] of Byte;
  LCl: THuff;
  LStoredLen, LInvLen: Cardinal;

  procedure Put(AByte: Byte);
  begin
    if LLen >= LCap then
    begin
      LCap := LCap * 2;
      if LCap < 4096 then LCap := 4096;
      SetLength(LOut, LCap);
    end;
    LOut[LLen] := AByte;
    Inc(LLen);
  end;

  procedure FixedTables;
  var
    K: Integer;
  begin
    for K := 0 to 143 do LLengths[K] := 8;
    for K := 144 to 255 do LLengths[K] := 9;
    for K := 256 to 279 do LLengths[K] := 7;
    for K := 280 to 287 do LLengths[K] := 8;
    Build(LLit, LLengths, 0, 288);
    for K := 0 to 29 do LLengths[K] := 5;
    Build(LDist, LLengths, 0, 30);
  end;

begin
  AComplete := False;
  R.Data := AData;
  R.Pos := AStart;
  R.BitBuf := 0;
  R.BitCnt := 0;
  R.Error := False;
  LLen := 0;
  LCap := 0;
  LOut := nil;
  if (AStart < 0) or (AStart >= Length(AData)) then Exit(nil);
  repeat
    LFinal := GetBits(R, 1) = 1;
    LType := GetBits(R, 2);
    if R.Error then Break;
    if LType = 0 then
    begin
      // stored block: the rest of the byte is dropped
      R.BitBuf := 0;
      R.BitCnt := 0;
      if R.Pos + 4 > Length(R.Data) then Break;
      LStoredLen := R.Data[R.Pos] or (Cardinal(R.Data[R.Pos + 1]) shl 8);
      LInvLen := R.Data[R.Pos + 2] or (Cardinal(R.Data[R.Pos + 3]) shl 8);
      Inc(R.Pos, 4);
      if (LStoredLen xor $FFFF) <> LInvLen then Break;
      if R.Pos + Integer(LStoredLen) > Length(R.Data) then Break;
      for I := 0 to Integer(LStoredLen) - 1 do
      begin
        if LLen >= AMaxOut then
        begin
          SetLength(LOut, LLen);
          Exit(LOut);
        end;
        Put(R.Data[R.Pos + I]);
      end;
      Inc(R.Pos, Integer(LStoredLen));
    end
    else if (LType = 1) or (LType = 2) then
    begin
      if LType = 1 then
        FixedTables
      else
      begin
        LNLen := Integer(GetBits(R, 5)) + 257;
        LNDist := Integer(GetBits(R, 5)) + 1;
        LNCode := Integer(GetBits(R, 4)) + 4;
        if R.Error or (LNLen > 286) or (LNDist > 30) then Break;
        for I := 0 to 18 do LClLen[I] := 0;
        for I := 0 to LNCode - 1 do
          LClLen[ClOrder[I]] := Byte(GetBits(R, 3));
        if R.Error then Break;
        if not Build(LCl, LClLen, 0, 19) then Break;
        I := 0;
        while I < LNLen + LNDist do
        begin
          LSym := Decode(R, LCl);
          if LSym < 0 then Break;
          if LSym < 16 then
          begin
            LLengths[I] := Byte(LSym);
            Inc(I);
          end
          else
          begin
            LPrev := 0;
            if LSym = 16 then
            begin
              if I = 0 then begin R.Error := True; Break; end;
              LPrev := LLengths[I - 1];
              LRep := 3 + Integer(GetBits(R, 2));
            end
            else if LSym = 17 then
              LRep := 3 + Integer(GetBits(R, 3))
            else
              LRep := 11 + Integer(GetBits(R, 7));
            if R.Error or (I + LRep > LNLen + LNDist) then begin R.Error := True; Break; end;
            while LRep > 0 do
            begin
              LLengths[I] := Byte(LPrev);
              Inc(I);
              Dec(LRep);
            end;
          end;
        end;
        if R.Error or (I < LNLen + LNDist) then Break;
        if LLengths[256] = 0 then Break;
        if not Build(LLit, LLengths, 0, LNLen) then Break;
        if not Build(LDist, LLengths, LNLen, LNDist) then Break;
      end;
      // the symbols of the block
      repeat
        LSym := Decode(R, LLit);
        if LSym < 0 then begin R.Error := True; Break; end;
        if LSym < 256 then
        begin
          if LLen >= AMaxOut then
          begin
            SetLength(LOut, LLen);
            Exit(LOut);
          end;
          Put(Byte(LSym));
        end
        else if LSym > 256 then
        begin
          LSym := LSym - 257;
          if LSym >= 29 then begin R.Error := True; Break; end;
          LLength := LenBase[LSym] + Integer(GetBits(R, LenExtra[LSym]));
          LSym := Decode(R, LDist);
          if (LSym < 0) or (LSym >= 30) then begin R.Error := True; Break; end;
          LExtra := Integer(GetBits(R, DistExtra[LSym]));
          LDistance := DistBase[LSym] + LExtra;
          if R.Error or (LDistance > LLen) then begin R.Error := True; Break; end;
          if LLen + LLength > AMaxOut then
          begin
            SetLength(LOut, LLen);
            Exit(LOut);
          end;
          while LLength > 0 do
          begin
            Put(LOut[LLen - LDistance]);
            Dec(LLength);
          end;
        end;
      until LSym = 256;
      if R.Error then Break;
    end
    else
      Break;
  until LFinal;
  AComplete := LFinal and not R.Error;
  SetLength(LOut, LLen);
  Result := LOut;
end;

function InflateZlib(const AData: TBytes; AStart: Integer; AMaxOut: Integer; out AComplete: Boolean): TBytes;
begin
  AComplete := False;
  if (AStart < 0) or (AStart + 2 > Length(AData)) then Exit(nil);
  // CMF: method 8; the check of the two header bytes
  if ((AData[AStart] and $0F) <> 8) or (((Integer(AData[AStart]) shl 8) or AData[AStart + 1]) mod 31 <> 0) then Exit(nil);
  if (AData[AStart + 1] and $20) <> 0 then Exit(nil);   // a preset dictionary is not supported
  Result := InflateRaw(AData, AStart + 2, AMaxOut, AComplete);
end;

function InflateGzip(const AData: TBytes; AMaxOut: Integer; out AComplete: Boolean): TBytes;
var
  LPos, LFlags, LExtra: Integer;
begin
  AComplete := False;
  if (Length(AData) < 18) or (AData[0] <> $1F) or (AData[1] <> $8B) or (AData[2] <> 8) then Exit(nil);
  LFlags := AData[3];
  LPos := 10;
  if (LFlags and 4) <> 0 then
  begin
    if LPos + 2 > Length(AData) then Exit(nil);
    LExtra := AData[LPos] or (AData[LPos + 1] shl 8);
    Inc(LPos, 2 + LExtra);
  end;
  if (LFlags and 8) <> 0 then
  begin
    while (LPos < Length(AData)) and (AData[LPos] <> 0) do Inc(LPos);
    Inc(LPos);
  end;
  if (LFlags and 16) <> 0 then
  begin
    while (LPos < Length(AData)) and (AData[LPos] <> 0) do Inc(LPos);
    Inc(LPos);
  end;
  if (LFlags and 2) <> 0 then Inc(LPos, 2);
  if LPos >= Length(AData) then Exit(nil);
  Result := InflateRaw(AData, LPos, AMaxOut, AComplete);
end;

end.
