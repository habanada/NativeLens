// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.TransformPack;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Decompression steps of the transformation chain (NativeLens.Transform) for the formats that loaders and droppers use besides deflate:
//
//   * aplib      aPLib (the compression library of Jorgen Ibsen)
//   * lznt1      LZNT1, the format of RtlDecompressBuffer (NTFS, many installers)
//   * xpress     Xpress, plain LZ77 variant of [MS-XCA]
//   * xpresshuff Xpress with Huffman coding of [MS-XCA] (chunks of 64 KB)
//
// Written from the published descriptions ([MS-XCA], the NTFS compression format, the aPLib format as documented by its decoders). The input is untrusted: every read and every copy
// is checked, an offset before the start of the output ends the step with an error, and the output has a limit. Data that ends early gives the bytes decoded so far and a note.
// Optional argument size=<n>: stop after n output bytes (the Huffman form has no end marker, the others use it only as a limit).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// True for the names that this unit carries out
function IsPackStep(const AName: string): Boolean;

function ApplyPackStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;

implementation

const
  MaxOutput = 256 * 1024 * 1024;
  Names: array[0..3] of string = ('aplib', 'lznt1', 'xpress', 'xpresshuff');

function IsPackStep(const AName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(Names) do
    if Names[I] = AName then
      Exit(True);
end;

type
  // an output that grows; Limit: the most bytes wanted
  TOut = record
    Data: TBytes;
    Count: Integer;
    Limit: Int64;
    Failed: string;
  end;

procedure OutInit(var O: TOut; ALimit: Int64; AGuess: Integer);
begin
  SetLength(O.Data, AGuess);
  O.Count := 0;
  O.Limit := ALimit;
  O.Failed := '';
end;

function OutFull(const O: TOut): Boolean; inline;
begin
  Result := O.Count >= O.Limit;
end;

procedure OutByte(var O: TOut; B: Byte);
begin
  if O.Count >= Length(O.Data) then
    SetLength(O.Data, Length(O.Data) * 2 + 4096);
  O.Data[O.Count] := B;
  Inc(O.Count);
end;

// copy of AOffset back, ALength bytes (overlapping allowed); False when the offset points before the start
function OutCopy(var O: TOut; AOffset: Int64; ALength: Int64): Boolean;
var
  I: Int64;
begin
  if (AOffset < 1) or (AOffset > O.Count) then
  begin
    O.Failed := 'a copy reaches back ' + IntToStr(AOffset) + ' bytes, but only ' + IntToStr(O.Count) + ' exist';
    Exit(False);
  end;
  for I := 1 to ALength do
  begin
    if OutFull(O) then
      Exit(True);
    OutByte(O, O.Data[O.Count - AOffset]);
  end;
  Result := True;
end;

{ aPLib }

function ApLibDecode(const AIn: TBytes; var O: TOut; out ANote: string): Boolean;
var
  Ip: Integer;
  Tag: Byte;
  Bits: Integer;
  Over: Boolean;
  Lwm: Boolean;
  R0, Offs, Len: Int64;
  B: Integer;

  function NextByte: Byte;
  begin
    if Ip >= Length(AIn) then
    begin
      Over := True;
      Exit(0);
    end;
    Result := AIn[Ip];
    Inc(Ip);
  end;

  function GetBit: Integer;
  begin
    if Bits = 0 then
    begin
      Tag := NextByte;
      Bits := 8;
    end;
    Result := Tag shr 7;
    Tag := Byte(Tag shl 1);
    Dec(Bits);
  end;

  function Gamma: Int64;
  begin
    Result := 1;
    repeat
      Result := (Result shl 1) + GetBit;
    until (GetBit = 0) or Over or (Result > $7FFFFFFF);
  end;

begin
  Result := False;
  ANote := '';
  Ip := 0;
  Bits := 0;
  Over := False;
  Lwm := False;
  R0 := 0;
  if Length(AIn) = 0 then
    Exit(True);
  OutByte(O, NextByte);
  while (not Over) and (not OutFull(O)) do
  begin
    if GetBit = 0 then
    begin
      B := NextByte;
      if Over then
        Break;
      OutByte(O, Byte(B));
      Lwm := False;
    end
    else if GetBit = 0 then
    begin
      Offs := Gamma;
      if (not Lwm) and (Offs = 2) then
      begin
        Len := Gamma;
        if Over then
          Break;
        if not OutCopy(O, R0, Len) then
          Exit;
        Lwm := True;
      end
      else
      begin
        if Lwm then
          Dec(Offs, 2)
        else
          Dec(Offs, 3);
        Offs := (Offs shl 8) + NextByte;
        Len := Gamma;
        if Over then
          Break;
        if Offs >= 32000 then
          Inc(Len);
        if Offs >= 1280 then
          Inc(Len);
        if Offs < 128 then
          Inc(Len, 2);
        if not OutCopy(O, Offs, Len) then
          Exit;
        R0 := Offs;
        Lwm := True;
      end;
    end
    else if GetBit = 0 then
    begin
      B := NextByte;
      if Over then
        Break;
      Len := 2 + (B and 1);
      Offs := B shr 1;
      if Offs = 0 then
        Exit(True);
      if not OutCopy(O, Offs, Len) then
        Exit;
      R0 := Offs;
      Lwm := True;
    end
    else
    begin
      Offs := GetBit shl 3;
      Offs := Offs or (GetBit shl 2);
      Offs := Offs or (GetBit shl 1);
      Offs := Offs or GetBit;
      if Over then
        Break;
      if Offs <> 0 then
      begin
        if not OutCopy(O, Offs, 1) then
          Exit;
      end
      else
        OutByte(O, 0);
      Lwm := False;
    end;
  end;
  if Over then
    ANote := 'the data ended before the end marker; the bytes decoded so far are given';
  Result := True;
end;

{ LZNT1 }

function Lznt1Decode(const AIn: TBytes; var O: TOut; out ANote: string): Boolean;
var
  Ip, ChunkEnd, ChunkStart, Head, Size: Integer;
  Flags, Bit: Integer;
  Token, LMask, OShift, Pos, Len, Offs: Integer;
begin
  Result := False;
  ANote := '';
  Ip := 0;
  while (Ip + 2 <= Length(AIn)) and (not OutFull(O)) do
  begin
    Head := AIn[Ip] or (AIn[Ip + 1] shl 8);
    if Head = 0 then
      Break;
    Inc(Ip, 2);
    Size := (Head and $FFF) + 1;
    ChunkEnd := Ip + Size;
    if ChunkEnd > Length(AIn) then
    begin
      ChunkEnd := Length(AIn);
      ANote := 'the last chunk is cut off';
    end;
    if (Head and $8000) = 0 then
    begin
      while (Ip < ChunkEnd) and (not OutFull(O)) do
      begin
        OutByte(O, AIn[Ip]);
        Inc(Ip);
      end;
      Continue;
    end;
    ChunkStart := O.Count;
    while (Ip < ChunkEnd) and (not OutFull(O)) do
    begin
      Flags := AIn[Ip];
      Inc(Ip);
      for Bit := 0 to 7 do
      begin
        if (Ip >= ChunkEnd) or OutFull(O) then
          Break;
        if (Flags and (1 shl Bit)) = 0 then
        begin
          OutByte(O, AIn[Ip]);
          Inc(Ip);
        end
        else
        begin
          if Ip + 2 > ChunkEnd then
          begin
            Ip := ChunkEnd;
            Break;
          end;
          Token := AIn[Ip] or (AIn[Ip + 1] shl 8);
          Inc(Ip, 2);
          LMask := $FFF;
          OShift := 12;
          Pos := O.Count - ChunkStart - 1;
          while Pos >= $10 do
          begin
            LMask := LMask shr 1;
            Dec(OShift);
            Pos := Pos shr 1;
          end;
          Len := (Token and LMask) + 3;
          Offs := (Token shr OShift) + 1;
          if Offs > O.Count - ChunkStart then
          begin
            O.Failed := 'a copy reaches back ' + IntToStr(Offs) + ' bytes, but only ' + IntToStr(O.Count - ChunkStart) + ' exist in the chunk';
            Exit;
          end;
          if not OutCopy(O, Offs, Len) then
            Exit;
        end;
      end;
    end;
  end;
  Result := True;
end;

{ Xpress (plain) }

function XpressDecode(const AIn: TBytes; var O: TOut; out ANote: string): Boolean;
var
  Ip, NibblePos, Count: Integer;
  Flags: Cardinal;
  M, Len, Offs: Integer;
  Over: Boolean;

  function Take16: Integer;
  begin
    if Ip + 2 > Length(AIn) then
    begin
      Over := True;
      Ip := Length(AIn);
      Exit(0);
    end;
    Result := AIn[Ip] or (AIn[Ip + 1] shl 8);
    Inc(Ip, 2);
  end;

  function Take8: Integer;
  begin
    if Ip >= Length(AIn) then
    begin
      Over := True;
      Exit(0);
    end;
    Result := AIn[Ip];
    Inc(Ip);
  end;

begin
  Result := False;
  ANote := '';
  Ip := 0;
  Count := 0;
  Flags := 0;
  NibblePos := -1;
  Over := False;
  Offs := 0;
  while (Ip < Length(AIn)) and (not OutFull(O)) do
  begin
    if Count = 0 then
    begin
      if Ip + 4 > Length(AIn) then
        Break;
      Flags := Cardinal(AIn[Ip]) or (Cardinal(AIn[Ip + 1]) shl 8) or (Cardinal(AIn[Ip + 2]) shl 16) or (Cardinal(AIn[Ip + 3]) shl 24);
      Inc(Ip, 4);
      Count := 32;
      Continue;
    end;
    Dec(Count);
    if (Flags and $80000000) = 0 then
    begin
      Flags := Flags shl 1;
      OutByte(O, Take8);
      if Over then
      begin
        Dec(O.Count);
        Break;
      end;
      Continue;
    end;
    Flags := Flags shl 1;
    if Ip >= Length(AIn) then
      Break;
    M := Take16;
    Len := M and 7;
    Offs := (M shr 3) + 1;
    if Len = 7 then
    begin
      if NibblePos < 0 then
      begin
        NibblePos := Ip;
        Len := Take8 and 15;
      end
      else
      begin
        Len := AIn[NibblePos] shr 4;
        NibblePos := -1;
      end;
      if Len = 15 then
      begin
        Len := Take8;
        if Len = 255 then
        begin
          Len := Take16;
          if Len = 0 then
            Len := Take16 or (Take16 shl 16);
          Dec(Len, 15 + 7);
        end;
        Inc(Len, 15);
      end;
      Inc(Len, 7);
    end;
    Inc(Len, 3);
    if Over then
      Break;
    if not OutCopy(O, Offs, Len) then
      Exit;
  end;
  if Over then
    ANote := 'the data ended inside an item; the bytes decoded so far are given';
  Result := True;
end;

{ Xpress with Huffman coding }

function XpressHuffDecode(const AIn: TBytes; var O: TOut; out ANote: string): Boolean;
type
  TSymbols = array[0..511] of Word;
var
  Ip: Integer;
  Mask: Cardinal;
  BitCount: Integer;
  Lens: array[0..511] of Byte;
  Sorted: TSymbols;
  Count: array[0..16] of Integer;
  First: array[0..16] of Integer;     // first code of each length
  Index: array[0..16] of Integer;     // index in Sorted of the first symbol of each length
  I, N, ChunkEnd, L, LCodeLen, Sym, Len, Ob, Offs, Code, Extra: Integer;
  Over: Boolean;
  Phantom: Integer;

  function Take16: Cardinal;
  begin
    if Ip + 2 > Length(AIn) then
    begin
      Over := True;
      Ip := Length(AIn) + 2;
      Inc(Phantom, 16);
      Exit(0);
    end;
    Result := Cardinal(AIn[Ip]) or (Cardinal(AIn[Ip + 1]) shl 8);
    Inc(Ip, 2);
  end;

  procedure Skip(ABits: Integer);
  begin
    if ABits = 0 then
      Exit;
    Mask := Mask shl ABits;
    Dec(BitCount, ABits);
    if BitCount < 16 then
    begin
      Mask := Mask or (Take16 shl (16 - BitCount));
      Inc(BitCount, 16);
    end;
  end;

begin
  Result := False;
  ANote := '';
  Ip := 0;
  Over := False;
  Phantom := 0;
  while (Ip + 256 <= Length(AIn)) and (not OutFull(O)) do
  begin
    for I := 0 to 255 do
    begin
      Lens[I * 2] := AIn[Ip + I] and 15;
      Lens[I * 2 + 1] := AIn[Ip + I] shr 4;
    end;
    Inc(Ip, 256);
    // canonical code: symbols ordered by length, then by value
    FillChar(Count, SizeOf(Count), 0);
    for I := 0 to 511 do
      Inc(Count[Lens[I]]);
    Count[0] := 0;
    Code := 0;
    N := 0;
    for L := 1 to 15 do
    begin
      First[L] := Code;
      Index[L] := N;
      Inc(N, Count[L]);
      Code := (Code + Count[L]) shl 1;
    end;
    N := 0;
    for L := 1 to 15 do
      for I := 0 to 511 do
        if Lens[I] = L then
        begin
          Sorted[N] := I;
          Inc(N);
        end;
    if N = 0 then
    begin
      O.Failed := 'the Huffman table of a chunk is empty';
      Exit;
    end;
    Mask := (Take16 shl 16);
    Mask := Mask or Take16;
    BitCount := 32;
    ChunkEnd := O.Count + 65536;
    while (O.Count < ChunkEnd) and (not OutFull(O)) do
    begin
      if BitCount - Phantom <= 0 then
        Break;
      // decode one symbol
      Code := 0;
      Sym := -1;
      LCodeLen := 0;
      for L := 1 to 15 do
      begin
        Code := Integer(Mask shr (32 - L));
        if (Count[L] > 0) and (Code - First[L] >= 0) and (Code - First[L] < Count[L]) then
        begin
          Sym := Sorted[Index[L] + Code - First[L]];
          LCodeLen := L;
          Break;
        end;
      end;
      if Sym < 0 then
      begin
        O.Failed := 'a Huffman code does not belong to a symbol';
        Exit;
      end;
      Skip(LCodeLen);
      if Sym < 256 then
        OutByte(O, Byte(Sym))
      else
      begin
        Dec(Sym, 256);
        Len := Sym and 15;
        Ob := Sym shr 4;
        if Len = 15 then
        begin
          if Ip + 1 > Length(AIn) then
          begin
            Over := True;
            Break;
          end;
          Len := AIn[Ip];
          Inc(Ip);
          if Len = 255 then
          begin
            Len := Integer(Take16);
            if Len = 0 then
            begin
              Len := Integer(Take16);
              Len := Len or (Integer(Take16) shl 16);
            end;
            Dec(Len, 15);
          end;
          Inc(Len, 15);
        end;
        Inc(Len, 3);
        Offs := 1 shl Ob;
        if Ob > 0 then
        begin
          Extra := Integer(Mask shr (32 - Ob));
          Skip(Ob);
          Offs := Offs or Extra;
        end;
        if not OutCopy(O, Offs, Len) then
          Exit;
      end;
      if BitCount - Phantom <= 0 then
        Break;
    end;
    if Over then
      Break;
  end;
  if Over then
    ANote := 'the end of the last chunk is exact only with size=n; the last bytes may be padding';
  Result := True;
end;

function ApplyPackStep(const AInput: TBytes; const AName: string; const AArgs: TArray<string>; out AOutput: TBytes; out AError, ANote: string): Boolean;
var
  O: TOut;
  LLimit: Int64;
  I, Code: Integer;
  LWord: string;
  LValue: Int64;
  LOk: Boolean;
begin
  Result := False;
  AError := '';
  ANote := '';
  SetLength(AOutput, 0);
  LLimit := MaxOutput;
  for I := 0 to High(AArgs) do
  begin
    LWord := LowerCase(AArgs[I]);
    if Copy(LWord, 1, 5) = 'size=' then
    begin
      Val(Copy(LWord, 6, 20), LValue, Code);
      if (Code <> 0) or (LValue < 0) then
      begin
        AError := AName + ': "' + AArgs[I] + '" is not a size';
        Exit;
      end;
      if LValue < LLimit then
        LLimit := LValue;
    end
    else
    begin
      AError := AName + ': "' + AArgs[I] + '" is not known (only size=<bytes>)';
      Exit;
    end;
  end;
  OutInit(O, LLimit, Length(AInput) * 3 + 64);
  if AName = 'aplib' then
    LOk := ApLibDecode(AInput, O, ANote)
  else if AName = 'lznt1' then
    LOk := Lznt1Decode(AInput, O, ANote)
  else if AName = 'xpress' then
    LOk := XpressDecode(AInput, O, ANote)
  else
    LOk := XpressHuffDecode(AInput, O, ANote);
  if not LOk then
  begin
    AError := AName + ': ' + O.Failed + ' (after ' + IntToStr(O.Count) + ' bytes)';
    Exit;
  end;
  SetLength(O.Data, O.Count);
  AOutput := O.Data;
  if O.Count >= LLimit then
    if LLimit >= MaxOutput then
      ANote := 'the output reached the limit of ' + IntToStr(MaxOutput) + ' bytes'
    else if ANote = '' then
      ANote := 'stopped at size=' + IntToStr(LLimit);
  Result := True;
end;

end.
