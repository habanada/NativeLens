// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.StaticUnpack;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Unpacking without running anything: the compressed data of a packed file is decoded by code of this project from the bytes of the file.
//   MPRESS (.MPRESS1 / .MPRESS2): the first section holds the whole image from RVA 0x1000 as one block. Header: 2 bytes page count (4 KB pages of the block),
//   4 bytes size of the compressed data, 2 bytes flags, then a raw LZMA stream (lc, lp, pb are tried). The stub undoes a call filter (E8 and E9 followed by an
//   absolute value below the block size become relative again: relative = absolute - offset of the operand in the block); this is done here the same way.
//   The result is a mapped image with the headers of the packed file and the block at RVA 0x1000: what a dump of the running program shows, without import
//   table, relocations and resources that the stub rebuilds. It can be analysed with AnalyzeMappedDelphi.
// Other packers are not decoded here: UPX has its own path (NativeLens.Delphi.Unpack: the official tool on a private copy), Petite and PECompact have not been looked at.

interface

uses {$IFDEF FPC}SysUtils, Generics.Collections{$ELSE}System.SysUtils, System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Binary;

type
  TStaticPackedSection = record
    Name: string;
    RVA, VSize, RawAt, RawSize, Flags: Cardinal;
  end;

  TMpressImport = record
    DllName: string;
    IatRVA: Cardinal;          // address of the IAT of this DLL in the image
    Functions: TArray<string>;
  end;

  TStaticUnpackResult = record
    Packer: string;            // 'MPRESS'
    Mapped: TBytes;            // the unpacked image, byte index = RVA
    ImageBase: UInt64;         // the preferred base of the packed file's header
    BlockRVA: Cardinal;
    BlockSize: Cardinal;       // bytes of the unpacked block
    CompressedSize: Cardinal;
    Lc, Lp, Pb: Integer;       // LZMA parameters that were found
    Method: string;            // 'LZMA' or 'LZMAT' (MPRESS -m)
    FilteredCalls: Integer;    // E8/E9 operands made relative again
    Note: string;
    Sections: TArray<TStaticPackedSection>;  // the sections of the packed file
    IsX64: Boolean;
    PackedEntryRVA: Cardinal;  // entry of the packed file (the stub)
    PageBytes: Cardinal;       // bytes of the image block (pages * 4 KB)
    EntryRVA: Cardinal;        // the original entry, 0 if not found
    ListRVA: Cardinal;         // the import list inside the block
    Imports: TArray<TMpressImport>;
    ImportNote: string;        // why the imports were not read
    StageRVA, DescRVA, ListEndRVA: Cardinal;  // the second stage, its description block and the end of the import list (what the packer put into the block)
  end;

// A raw LZMA stream (no header, the first byte of the range coder is 0). Decodes until the input is used up or OutLimit bytes are there.
// Returns the number of bytes decoded, -1 if the stream is not valid for these parameters. Consumed: bytes of the input that were used.
function LzmaDecodeRaw(const Src: TBytes; SrcOffset, SrcSize: Integer; Lc, Lp, Pb: Integer; OutLimit: Integer; out Output: TBytes; out Consumed: Integer): Integer;

// The LZMAT of MPRESS -m (the stream starts at the byte after the 6 byte header). Result: bytes written, -1 if the stream is not valid.
function LzmatDecode(const Src: TBytes; SrcOffset, SrcSize: Integer; OutLimit: Integer; out Output: TBytes): Integer;

// MPRESS packed file -> unpacked image. False with a Note why not (not MPRESS, not understood).
function StaticUnpackMPRESS(const FileBytes: TBytes; out Info: TStaticUnpackResult): Boolean;

// Petite 1.3a without running anything: the steps of the table behind the stub (move blocks, inflate with the Petite block types, zero fill) are carried out on
// the image that the loader would map; the result is that image (imports and entry of the original are not rebuilt yet). False with a Note if the file is not a
// Petite 1.3a file as read here.
function StaticUnpackPetite(const FileBytes: TBytes; out Info: TStaticUnpackResult): Boolean;

// A PE file made from the unpacked image: the block as one section, the resource directory of the packed file, the imports as a normal import directory, the
// original entry and a TLS directory if there is exactly one plausible structure. Written for reading and analysis, never run. Not restored: the original section
// names and borders, relocations (MPRESS drops them for programs with a fixed base), import hints, the checksum.
function BuildMpressExe(const FileBytes: TBytes; const Info: TStaticUnpackResult; out ExeBytes: TBytes; out Note: string): Boolean;

implementation

type
  TLzma = class
  private
    FSrc: TBytes;
    FPos, FEnd: Integer;
    FRange, FCode: Cardinal;
    FFail: Boolean;
    function NextByte: Cardinal;
    procedure Normalize;
    function Bit(var Prob: Word): Integer;
    function DirectBits(Count: Integer): Cardinal;
  public
    constructor Create(const ASrc: TBytes; AStart, AEnd: Integer);
    function Init: Boolean;
    property Pos: Integer read FPos;
    property Failed: Boolean read FFail;
  end;

constructor TLzma.Create(const ASrc: TBytes; AStart, AEnd: Integer);
begin
  inherited Create;
  FSrc := ASrc;
  FPos := AStart;
  FEnd := AEnd;
end;

function TLzma.NextByte: Cardinal;
begin
  if FPos >= FEnd then
  begin
    FFail := True;
    Exit(0);
  end;
  Result := FSrc[FPos];
  Inc(FPos);
end;

function TLzma.Init: Boolean;
var
  I: Integer;
begin
  FRange := $FFFFFFFF;
  FCode := 0;
  if NextByte <> 0 then Exit(False);
  for I := 1 to 4 do FCode := (FCode shl 8) or NextByte;
  Result := (not FFail) and (FCode <> FRange);
end;

procedure TLzma.Normalize;
begin
  if FRange < $1000000 then
  begin
    FRange := FRange shl 8;
    FCode := (FCode shl 8) or NextByte;
  end;
end;

function TLzma.Bit(var Prob: Word): Integer;
var
  Bound: Cardinal;
begin
  Bound := (FRange shr 11) * Prob;
  if FCode < Bound then
  begin
    FRange := Bound;
    Prob := Prob + ((2048 - Prob) shr 5);
    Result := 0;
  end
  else
  begin
    FRange := FRange - Bound;
    FCode := FCode - Bound;
    Prob := Prob - (Prob shr 5);
    Result := 1;
  end;
  Normalize;
end;

function TLzma.DirectBits(Count: Integer): Cardinal;
var
  T: Cardinal;
begin
  Result := 0;
  while Count > 0 do
  begin
    FRange := FRange shr 1;
    FCode := FCode - FRange;
    T := Cardinal(0) - (FCode shr 31);
    FCode := FCode + (FRange and T);
    if FCode = FRange then FFail := True;
    Normalize;
    Result := (Result shl 1) + (T + 1);
    Dec(Count);
  end;
end;

type
  TLenModel = record
    Choice, Choice2: Word;
    Low: array[0..15, 0..7] of Word;
    Mid: array[0..15, 0..7] of Word;
    High: array[0..255] of Word;
  end;

function LzmaDecodeRaw(const Src: TBytes; SrcOffset, SrcSize: Integer; Lc, Lp, Pb: Integer; OutLimit: Integer; out Output: TBytes; out Consumed: Integer): Integer;
var
  Dec: TLzma;
  Literal: array of Word;
  IsMatch: array[0..(12 shl 4) - 1] of Word;
  IsRep, IsRepG0, IsRepG1, IsRepG2: array[0..11] of Word;
  IsRep0Long: array[0..(12 shl 4) - 1] of Word;
  PosSlot: array[0..3, 0..63] of Word;
  PosDec: array[0..114] of Word;
  Align: array[0..15] of Word;
  LenModel, RepLenModel: TLenModel;
  State, Rep0, Rep1, Rep2, Rep3: Cardinal;
  OutPos, I, J, Len, PosState, LitState: Integer;
  Sym, MatchByte, MatchBit, B: Integer;
  PrevByte: Byte;
  Dist: Cardinal;
  PBMask, LPMask: Integer;

  function BitTree(var Probs: array of Word; Base, NumBits: Integer): Integer;
  var
    M, K: Integer;
  begin
    M := 1;
    for K := 1 to NumBits do M := (M shl 1) + Dec.Bit(Probs[Base + M]);
    Result := M - (1 shl NumBits);
  end;

  function ReverseTree(var Probs: array of Word; Base, NumBits: Integer): Integer;
  var
    M, K, BitV: Integer;
  begin
    M := 1;
    Result := 0;
    for K := 0 to NumBits - 1 do
    begin
      BitV := Dec.Bit(Probs[Base + M]);
      M := (M shl 1) + BitV;
      Result := Result or (BitV shl K);
    end;
  end;

  function DecodeLen(var Model: TLenModel; PS: Integer): Integer;
  var
    M, K: Integer;
  begin
    if Dec.Bit(Model.Choice) = 0 then
    begin
      M := 1;
      for K := 1 to 3 do M := (M shl 1) + Dec.Bit(Model.Low[PS, M]);
      Exit(M - 8);
    end;
    if Dec.Bit(Model.Choice2) = 0 then
    begin
      M := 1;
      for K := 1 to 3 do M := (M shl 1) + Dec.Bit(Model.Mid[PS, M]);
      Exit(8 + M - 8);
    end;
    M := 1;
    for K := 1 to 8 do M := (M shl 1) + Dec.Bit(Model.High[M]);
    Result := 16 + M - 256;
  end;

  procedure ResetLen(var Model: TLenModel);
  var
    A, C: Integer;
  begin
    Model.Choice := 1024;
    Model.Choice2 := 1024;
    for A := 0 to 15 do
      for C := 0 to 7 do
      begin
        Model.Low[A, C] := 1024;
        Model.Mid[A, C] := 1024;
      end;
    for A := 0 to 255 do Model.High[A] := 1024;
  end;

begin
  Result := -1;
  Consumed := 0;
  Output := nil;
  if (Lc < 0) or (Lc > 8) or (Lp < 0) or (Lp > 4) or (Pb < 0) or (Pb > 4) or (SrcOffset < 0) or (SrcSize < 5) or (SrcOffset + SrcSize > Length(Src)) or (OutLimit <= 0) then Exit;
  Dec := TLzma.Create(Src, SrcOffset, SrcOffset + SrcSize);
  try
    if not Dec.Init then Exit;
    SetLength(Literal, $300 shl (Lc + Lp));
    for I := 0 to High(Literal) do Literal[I] := 1024;
    for I := 0 to High(IsMatch) do IsMatch[I] := 1024;
    for I := 0 to High(IsRep0Long) do IsRep0Long[I] := 1024;
    for I := 0 to 11 do
    begin
      IsRep[I] := 1024;
      IsRepG0[I] := 1024;
      IsRepG1[I] := 1024;
      IsRepG2[I] := 1024;
    end;
    for I := 0 to 3 do
      for J := 0 to 63 do PosSlot[I, J] := 1024;
    for I := 0 to High(PosDec) do PosDec[I] := 1024;
    for I := 0 to 15 do Align[I] := 1024;
    ResetLen(LenModel);
    ResetLen(RepLenModel);
    SetLength(Output, OutLimit);
    State := 0;
    Rep0 := 0;
    Rep1 := 0;
    Rep2 := 0;
    Rep3 := 0;
    OutPos := 0;
    PBMask := (1 shl Pb) - 1;
    LPMask := (1 shl Lp) - 1;
    while (OutPos < OutLimit) and (not Dec.Failed) do
    begin
      // the input is used up: what follows would be read as zeros
      if Dec.Pos >= SrcOffset + SrcSize then Break;
      PosState := OutPos and PBMask;
      if Dec.Bit(IsMatch[(State shl 4) + PosState]) = 0 then
      begin
        if OutPos > 0 then PrevByte := Output[OutPos - 1] else PrevByte := 0;
        LitState := ((OutPos and LPMask) shl Lc) + (PrevByte shr (8 - Lc));
        Sym := 1;
        if State >= 7 then
        begin
          if Cardinal(OutPos) <= Rep0 then Exit(-1);
          MatchByte := Output[OutPos - Integer(Rep0) - 1];
          repeat
            MatchBit := (MatchByte shr 7) and 1;
            MatchByte := MatchByte shl 1;
            B := Dec.Bit(Literal[$300 * LitState + ((1 + MatchBit) shl 8) + Sym]);
            Sym := (Sym shl 1) or B;
            if MatchBit <> B then Break;
          until Sym >= $100;
        end;
        while Sym < $100 do Sym := (Sym shl 1) or Dec.Bit(Literal[$300 * LitState + Sym]);
        Output[OutPos] := Byte(Sym);
        Inc(OutPos);
        if State < 4 then State := 0 else if State < 10 then State := State - 3 else State := State - 6;
        Continue;
      end;
      if Dec.Bit(IsRep[State]) = 0 then
      begin
        Rep3 := Rep2;
        Rep2 := Rep1;
        Rep1 := Rep0;
        Len := DecodeLen(LenModel, PosState);
        if State < 7 then State := 7 else State := 10;
        // the distance
        I := Len;
        if I > 3 then I := 3;
        Sym := 1;
        for J := 1 to 6 do Sym := (Sym shl 1) + Dec.Bit(PosSlot[I, Sym]);
        Sym := Sym - 64;
        if Sym < 4 then Dist := Cardinal(Sym)
        else
        begin
          J := (Sym shr 1) - 1;
          Dist := Cardinal((2 or (Sym and 1)) shl J);
          if Sym < 14 then Dist := Dist + Cardinal(ReverseTree(PosDec, Integer(Dist) - Sym, J))
          else
          begin
            Dist := Dist + (Dec.DirectBits(J - 4) shl 4);
            Dist := Dist + Cardinal(ReverseTree(Align, 0, 4));
          end;
        end;
        Rep0 := Dist;
        if Rep0 = $FFFFFFFF then Break;
      end
      else
      begin
        if OutPos = 0 then Exit(-1);
        if Dec.Bit(IsRepG0[State]) = 0 then
        begin
          if Dec.Bit(IsRep0Long[(State shl 4) + PosState]) = 0 then
          begin
            if State < 7 then State := 9 else State := 11;
            if Cardinal(OutPos) <= Rep0 then Exit(-1);
            Output[OutPos] := Output[OutPos - Integer(Rep0) - 1];
            Inc(OutPos);
            Continue;
          end;
        end
        else
        begin
          if Dec.Bit(IsRepG1[State]) = 0 then Dist := Rep1
          else
          begin
            if Dec.Bit(IsRepG2[State]) = 0 then Dist := Rep2
            else
            begin
              Dist := Rep3;
              Rep3 := Rep2;
            end;
            Rep2 := Rep1;
          end;
          Rep1 := Rep0;
          Rep0 := Dist;
        end;
        Len := DecodeLen(RepLenModel, PosState);
        if State < 7 then State := 8 else State := 11;
      end;
      Len := Len + 2;
      if Cardinal(OutPos) <= Rep0 then Exit(-1);
      for I := 1 to Len do
      begin
        if OutPos >= OutLimit then Break;
        Output[OutPos] := Output[OutPos - Integer(Rep0) - 1];
        Inc(OutPos);
      end;
    end;
    if Dec.Failed and (Dec.Pos < SrcOffset + SrcSize) then Exit(-1);
    Consumed := Dec.Pos - SrcOffset;
    SetLength(Output, OutPos);
    Result := OutPos;
  finally
    Dec.Free;
  end;
end;

// LZMAT as the stub of MPRESS (option -m) decodes it, read from the machine code of the stub. The first byte is a literal; then groups of one flag byte (8 items,
// the high bit first; 0 = literal byte, 1 = match) follow. Everything after the first byte can sit on a half byte (the nibble flag Nib), the bytes are then assembled
// from two neighbouring nibbles. A match has a distance (the short forms below 0x881 bytes of output, the long forms with a 2 bit selector) and a length (4 bit, 12 bit
// or 16 bit); the length 0x10110 is a run of dwords copied from the input. Result: bytes written, -1 for a stream that is not valid.
function LzmatDecode(const Src: TBytes; SrcOffset, SrcSize: Integer; OutLimit: Integer; out Output: TBytes): Integer;
var
  Esi, Nib, OutPos, Bit, Flags, Dist, Len, Sel, Eax, Cnt, Origin, K: Integer;
  Ebx: Cardinal;
  Last: Integer;

  function InByte(P: Integer): Cardinal;
  begin
    if (P >= 0) and (P < SrcSize) then Result := Src[SrcOffset + P] else Result := 0;
  end;

  function In16(P: Integer): Cardinal;
  begin
    Result := InByte(P) or (InByte(P + 1) shl 8);
  end;

  function In32(P: Integer): Cardinal;
  begin
    Result := InByte(P) or (InByte(P + 1) shl 8) or (InByte(P + 2) shl 16) or (InByte(P + 3) shl 24);
  end;

  function Put(Value: Byte): Boolean;
  begin
    Result := OutPos < OutLimit;
    if Result then
    begin
      Output[OutPos] := Value;
      Inc(OutPos);
    end;
  end;

begin
  Result := -1;
  Output := nil;
  if (SrcSize < 2) or (SrcOffset < 0) or (SrcOffset + SrcSize > Length(Src)) or (OutLimit <= 0) then Exit;
  SetLength(Output, OutLimit);
  OutPos := 0;
  Put(Src[SrcOffset]);
  Esi := 1;
  Nib := 0;
  while (Esi < SrcSize - Nib) and (OutPos < OutLimit) do
  begin
    if Nib <> 0 then Flags := Integer(((InByte(Esi) shr 4) or (InByte(Esi + 1) shl 4)) and $FF) else Flags := Integer(InByte(Esi));
    Inc(Esi);
    Bit := 0;
    while Bit < 8 do
    begin
      if Esi >= SrcSize - Nib then Break;
      if (Flags and $80) = 0 then
      begin
        if Nib <> 0 then Ebx := ((InByte(Esi) shr 4) or (InByte(Esi + 1) shl 4)) and $FF else Ebx := InByte(Esi);
        if not Put(Byte(Ebx)) then Break;
        Inc(Esi);
      end
      else
      begin
        Ebx := In32(Esi);
        if Nib <> 0 then Ebx := Ebx shr 4;
        Ebx := Ebx and $FFFFF;
        Inc(Esi);
        Dist := Integer(Ebx);
        Origin := Nib;
        if OutPos < $881 then
        begin
          Dist := Dist shr 1;
          if (Ebx and 1) <> 0 then
          begin
            Dist := (Dist and $7FF) + $81;
            Inc(Esi, Origin);
            Nib := Nib xor 1;
          end
          else Dist := (Dist and $7F) + 1;
        end
        else
        begin
          Sel := Integer(Ebx and 3);
          Dist := Dist shr 2;
          case Sel of
            0: Dist := (Dist and $3F) + 1;
            1:
              begin
                Dist := (Dist and $3FF) + $41;
                Inc(Esi, Origin);
                Nib := Nib xor 1;
              end;
            2:
              begin
                Dist := (Dist and $3FFF) + $441;
                Inc(Esi);
              end;
          else
            Dist := (Dist and $3FFFF) + $4441;
            Esi := Esi + Origin + 1;
            Nib := Nib xor 1;
          end;
        end;
        // the length
        if Nib <> 0 then Ebx := (In16(Esi) shr 4) and $FFF else Ebx := In16(Esi) and $FFF;
        Origin := Nib;
        Nib := Nib xor 1;
        Inc(Esi, Origin);
        Eax := Integer(Ebx and $F);
        if Eax <> $F then Len := Eax + 3
        else
        begin
          Inc(Esi);
          if Ebx <> $FFF then Len := Integer(Ebx shr 4) + $12
          else
          begin
            if Nib <> 0 then Eax := Integer((In32(Esi) shr 4) and $FFFF) else Eax := Integer(In16(Esi));
            Inc(Esi, 2);
            Len := Eax + $111;
            if Len = $10110 then
            begin
              // a run of dwords from the input
              if Nib <> 0 then
              begin
                Eax := Integer((InByte(Esi - 4) and $FC) shl 5);
                Nib := 0;
                Inc(Esi);
              end
              else Eax := Integer((In16(Esi - 5) and $FC0) shl 1);
              Cnt := ((Flags and $7F) + Eax) * 2 + 8;
              for K := 1 to Cnt do
              begin
                Last := 0;
                while Last < 4 do
                begin
                  if not Put(Byte(InByte(Esi + Last))) then Exit(OutPos);
                  Inc(Last);
                end;
                Inc(Esi, 4);
              end;
              Break;
            end;
          end;
        end;
        if (Dist <= 0) or (Dist > OutPos) then Exit(-1);
        for K := 1 to Len do
          if not Put(Output[OutPos - Dist]) then Exit(OutPos);
      end;
      Inc(Bit);
      Flags := (Flags shl 1) and $FF;
    end;
  end;
  Result := OutPos;
end;

// DEFLATE as Petite 1.3a writes it (read from the decompressor of its stub): the same blocks, codes and tables as zlib, but the type of a block (2 bits behind the
// final flag) means 0 = stored, 1 = dynamic Huffman tables, 2 = fixed tables. Decodes from Src at SrcOffset (the input is never read beyond SrcEnd) until Want bytes
// are made or the last block ends. Result: bytes made (Want if all), -1 for a stream that is not valid.
function PetiteInflate(const Src: TBytes; SrcOffset, SrcEnd: NativeInt; Want: Integer; out Output: TBytes): Integer;
type
  THuff = record
    Count: array[0..15] of Word;
    Symbol: array[0..319] of Word;
  end;
const
  LBase: array[0..28] of Word = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258);
  LExt: array[0..28] of Byte = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0);
  DBase: array[0..29] of Word = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577);
  DExt: array[0..29] of Byte = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13);
  Order: array[0..18] of Byte = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15);
var
  Pos: NativeInt;
  BitBuf: Cardinal;
  BitCnt: Integer;
  OutPos: Integer;
  Failed: Boolean;
  LenCode, DistCode: THuff;

  function Bits(Need: Integer): Cardinal;
  begin
    while BitCnt < Need do
    begin
      if Pos < SrcEnd then BitBuf := BitBuf or (Cardinal(Src[Pos]) shl BitCnt) else Failed := True;
      Inc(Pos);
      Inc(BitCnt, 8);
    end;
    Result := BitBuf and ((Cardinal(1) shl Need) - 1);
    BitBuf := BitBuf shr Need;
    Dec(BitCnt, Need);
  end;

  // canonical code from the code lengths; the result is the number of unused codes (< 0: over-subscribed)
  function Construct(var H: THuff; const Lengths: array of Byte; N: Integer): Integer;
  var
    Len, I, Left: Integer;
    Offs: array[0..15] of Word;
  begin
    for Len := 0 to 15 do H.Count[Len] := 0;
    for I := 0 to N - 1 do Inc(H.Count[Lengths[I]]);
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
    for I := 0 to N - 1 do
      if Lengths[I] <> 0 then
      begin
        H.Symbol[Offs[Lengths[I]]] := I;
        Inc(Offs[Lengths[I]]);
      end;
    Result := Left;
  end;

  function Decode(const H: THuff): Integer;
  var
    Len, Code, First, Cnt, Index: Integer;
  begin
    Code := 0;
    First := 0;
    Index := 0;
    for Len := 1 to 15 do
    begin
      Code := Code or Integer(Bits(1));
      Cnt := H.Count[Len];
      if Code - Cnt < First then Exit(H.Symbol[Index + (Code - First)]);
      Inc(Index, Cnt);
      Inc(First, Cnt);
      First := First shl 1;
      Code := Code shl 1;
      if Failed then Exit(-1);
    end;
    Result := -1;
  end;

  function Codes: Boolean;
  var
    Sym, Len, Dist: Integer;
    K: Integer;
  begin
    Result := False;
    while True do
    begin
      Sym := Decode(LenCode);
      if (Sym < 0) or Failed then Exit;
      if Sym < 256 then
      begin
        if OutPos >= Want then Exit(True);
        Output[OutPos] := Byte(Sym);
        Inc(OutPos);
      end
      else if Sym = 256 then Exit(True)
      else
      begin
        Dec(Sym, 257);
        if Sym >= 29 then Exit;
        Len := LBase[Sym] + Integer(Bits(LExt[Sym]));
        Sym := Decode(DistCode);
        if (Sym < 0) or (Sym >= 30) then Exit;
        Dist := DBase[Sym] + Integer(Bits(DExt[Sym]));
        if (Dist > OutPos) or Failed then Exit;
        for K := 1 to Len do
        begin
          if OutPos >= Want then Exit(True);
          Output[OutPos] := Output[OutPos - Dist];
          Inc(OutPos);
        end;
      end;
    end;
  end;

  function Fixed: Boolean;
  var
    Lengths: array[0..319] of Byte;
    I: Integer;
  begin
    for I := 0 to 143 do Lengths[I] := 8;
    for I := 144 to 255 do Lengths[I] := 9;
    for I := 256 to 279 do Lengths[I] := 7;
    for I := 280 to 287 do Lengths[I] := 8;
    Construct(LenCode, Lengths, 288);
    for I := 0 to 29 do Lengths[I] := 5;
    Construct(DistCode, Lengths, 30);
    Result := Codes;
  end;

  function Dynamic: Boolean;
  var
    NLen, NDist, NCode, I, Sym, Rep, Prev: Integer;
    Lengths: array[0..319] of Byte;
    CodeLen: THuff;
  begin
    Result := False;
    NLen := Integer(Bits(5)) + 257;
    NDist := Integer(Bits(5)) + 1;
    NCode := Integer(Bits(4)) + 4;
    if (NLen > 286) or (NDist > 30) then Exit;
    FillChar(Lengths, SizeOf(Lengths), 0);
    for I := 0 to NCode - 1 do Lengths[Order[I]] := Byte(Bits(3));
    if Construct(CodeLen, Lengths, 19) < 0 then Exit;
    I := 0;
    while I < NLen + NDist do
    begin
      Sym := Decode(CodeLen);
      if (Sym < 0) or Failed then Exit;
      if Sym < 16 then
      begin
        Lengths[I] := Byte(Sym);
        Inc(I);
      end
      else
      begin
        Prev := 0;
        if Sym = 16 then
        begin
          if I = 0 then Exit;
          Prev := Lengths[I - 1];
          Rep := 3 + Integer(Bits(2));
        end
        else if Sym = 17 then Rep := 3 + Integer(Bits(3))
        else Rep := 11 + Integer(Bits(7));
        if I + Rep > NLen + NDist then Exit;
        while Rep > 0 do
        begin
          Lengths[I] := Byte(Prev);
          Inc(I);
          Dec(Rep);
        end;
      end;
    end;
    if Lengths[256] = 0 then Exit;
    Construct(LenCode, Lengths, NLen);
    Move(Lengths[NLen], Lengths[0], NDist);
    Construct(DistCode, Lengths, NDist);
    Result := Codes;
  end;

  function Stored: Boolean;
  var
    Len, NLen, K: Integer;
  begin
    Result := False;
    BitBuf := 0;
    BitCnt := 0;
    if Pos + 4 > SrcEnd then Exit;
    Len := Src[Pos] or (Src[Pos + 1] shl 8);
    NLen := Src[Pos + 2] or (Src[Pos + 3] shl 8);
    Inc(Pos, 4);
    if (Len xor NLen) <> $FFFF then Exit;
    if Pos + Len > SrcEnd then Exit;
    for K := 0 to Len - 1 do
    begin
      if OutPos >= Want then Exit(True);
      Output[OutPos] := Src[Pos + K];
      Inc(OutPos);
    end;
    Inc(Pos, Len);
    Result := True;
  end;

var
  Final, BType: Integer;
  Good: Boolean;
begin
  Result := -1;
  Output := nil;
  if (Want <= 0) or (SrcOffset < 0) or (SrcEnd > Length(Src)) or (SrcOffset >= SrcEnd) then Exit;
  SetLength(Output, Want);
  Pos := SrcOffset;
  BitBuf := 0;
  BitCnt := 0;
  OutPos := 0;
  Failed := False;
  repeat
    Final := Integer(Bits(1));
    BType := Integer(Bits(2));
    if Failed then Exit;
    case BType of
      0: Good := Stored;
      1: Good := Dynamic;
      2: Good := Fixed;
    else
      Good := False;
    end;
    if (not Good) or Failed then Exit;
  until (Final <> 0) or (OutPos >= Want);
  Result := OutPos;
end;

procedure PutLE(var B: TBytes; Offset: NativeInt; Width: Integer; Value: UInt64);
var
  K: Integer;
begin
  for K := 0 to Width - 1 do B[Offset + K] := Byte(Value shr (8 * K));
end;

function AsciiBetween(const D: TBytes; From, UpTo: NativeInt): string;
var
  K: NativeInt;
begin
  Result := '';
  for K := From to UpTo - 1 do Result := Result + Char(D[K]);
end;

function RVAToFile(const Secs: TArray<TStaticPackedSection>; RVA: Cardinal; out Offset: NativeInt): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(Secs) do
    if (RVA >= Secs[I].RVA) and (RVA < Secs[I].RVA + Secs[I].RawSize) then
    begin
      Offset := NativeInt(Secs[I].RawAt) + NativeInt(RVA - Secs[I].RVA);
      Exit(True);
    end;
end;

function YesNo(Condition: Boolean; const A, B: string): string;
begin
  if Condition then Result := A else Result := B;
end;

function AlignUp(Value, Alignment: Cardinal): Cardinal;
begin
  if Alignment = 0 then Exit(Value);
  Result := (Value + Alignment - 1) div Alignment * Alignment;
end;

// The import list the stub walks (the second stage in the block reads it): per DLL a distance (4 or 8 bytes) that leads from the end of the previous IAT, or for
// the first one from the field itself, to the IAT of this DLL, then the DLL name and the function names, each ending in 0, the list of a DLL ending in one more 0;
// a distance of -1 ends everything. Returns False with Why if the list does not parse (ordinals, cut off, names that are not names).
function ParseImportList(const D: TBytes; BlockRVA: Cardinal; ListIndex: NativeInt; Elem: Integer; out List: TArray<TMpressImport>; out EndIndex: NativeInt; out Why: string): Boolean;
var
  Pos, Start: NativeInt;
  Cursor: Int64;
  Delta: Int64;
  Item: TMpressImport;
  Names: TList<string>;
  Total: Integer;

  function NameEnd(From: NativeInt): NativeInt;
  begin
    Result := From;
    while (Result < Length(D)) and (D[Result] <> 0) do Inc(Result);
  end;

  function PlainName(const S: string): Boolean;
  var
    K: Integer;
  begin
    Result := (S <> '') and (Length(S) <= 255);
    if Result then
      for K := 1 to Length(S) do
        if (Ord(S[K]) <= $20) or (Ord(S[K]) >= $7F) then Exit(False);
  end;

var
  Items: TList<TMpressImport>;
  E: NativeInt;
  Entry: string;
begin
  Result := False;
  Why := '';
  List := nil;
  EndIndex := 0;
  Items := TList<TMpressImport>.Create;
  Names := TList<string>.Create;
  try
    Pos := ListIndex;
    Cursor := Int64(BlockRVA) + Pos;
    Total := 0;
    while True do
    begin
      if Pos + Elem > Length(D) then
      begin
        Why := 'the import list is cut off';
        Exit;
      end;
      if Cardinal(ReadLE(D, Pos, 4)) = $FFFFFFFF then Break;
      if Elem = 8 then Delta := Int64(ReadLE(D, Pos, 8)) else Delta := Int32(Cardinal(ReadLE(D, Pos, 4)));
      Inc(Pos, Elem);
      E := NameEnd(Pos);
      if E >= Length(D) then
      begin
        Why := 'a DLL name is not terminated';
        Exit;
      end;
      Item := Default(TMpressImport);
      Item.DllName := AsciiBetween(D, Pos, E);
      if not PlainName(Item.DllName) then
      begin
        Why := 'a DLL name is not readable';
        Exit;
      end;
      Pos := E + 1;
      Item.IatRVA := Cardinal(Cursor + Delta);
      Names.Clear;
      while True do
      begin
        if Pos >= Length(D) then
        begin
          Why := 'the function names are cut off';
          Exit;
        end;
        if D[Pos] = 0 then
        begin
          Inc(Pos);
          Break;
        end;
        if D[Pos] <= $20 then
        begin
          Why := 'an import by ordinal (not rebuilt)';
          Exit;
        end;
        E := NameEnd(Pos);
        Entry := AsciiBetween(D, Pos, E);
        if (E >= Length(D)) or not PlainName(Entry) then
        begin
          Why := 'a function name is not readable';
          Exit;
        end;
        Names.Add(Entry);
        Pos := E + 1;
        Inc(Total);
        if Total > 200000 then
        begin
          Why := 'too many imports';
          Exit;
        end;
      end;
      Item.Functions := Names.ToArray;
      Cursor := Int64(Item.IatRVA) + Int64(Length(Item.Functions)) * Elem;
      Items.Add(Item);
      if Items.Count > 4096 then
      begin
        Why := 'too many DLLs';
        Exit;
      end;
    end;
    if Items.Count = 0 then
    begin
      Why := 'the import list is empty';
      Exit;
    end;
    List := Items.ToArray;
    EndIndex := Pos + Elem;
    Result := True;
  finally
    Names.Free;
    Items.Free;
  end;
end;

// The second stage of the stub sits in the block. The entry of the packed file writes E9 <rel32> over itself (B0 E9 AA B8 imm32 AB); that jump leads to a stub
// jump (E9 rel32) to the second stage. The second stage ends with the pops and the jump to the original entry, and it holds the place of the import list.
procedure ReadStageTwo(const FileBytes: TBytes; var Info: TStaticUnpackResult; const Data: TBytes);
var
  Off, I: NativeInt;
  Window: NativeInt;
  StubJump, Stage: Cardinal;
  Rel: Int32;
  Last, Desc: Int64;
  ListRVA: Int64;
  ListAt: NativeInt;
  Found: Boolean;
  Elem: Integer;
  Why: string;
begin
  Info.EntryRVA := 0;
  if Info.IsX64 then Elem := 8 else Elem := 4;
  // 1. the packed entry
  if not RVAToFile(Info.Sections, Info.PackedEntryRVA, Off) then
  begin
    Info.ImportNote := 'the entry of the packed file is outside its sections';
    Exit;
  end;
  Window := Length(FileBytes) - Off;
  if Window > $300 then Window := $300;
  Found := False;
  I := 0;
  while I + 9 <= Window do
  begin
    if (FileBytes[Off + I] = $B0) and (FileBytes[Off + I + 1] = $E9) and (FileBytes[Off + I + 2] = $AA) and (FileBytes[Off + I + 3] = $B8) and (FileBytes[Off + I + 8] = $AB) then
    begin
      Found := True;
      Break;
    end;
    Inc(I);
  end;
  if not Found then
  begin
    Info.ImportNote := 'the stub entry has another shape';
    Exit;
  end;
  StubJump := Info.PackedEntryRVA + 5 + Cardinal(ReadLE(FileBytes, Off + I + 4, 4));
  if not RVAToFile(Info.Sections, StubJump, Off) or (Off + 5 > Length(FileBytes)) or (FileBytes[Off] <> $E9) then
  begin
    Info.ImportNote := 'the stub jump to the second stage was not found';
    Exit;
  end;
  Stage := StubJump + 5 + Cardinal(Int32(Cardinal(ReadLE(FileBytes, Off + 1, 4))));
  if (Stage < Info.BlockRVA) or (Stage - Info.BlockRVA + 64 > Cardinal(Length(Data))) then
  begin
    Info.ImportNote := 'the second stage is outside the block';
    Exit;
  end;
  ListAt := NativeInt(Stage - Info.BlockRVA);
  Window := Length(Data) - ListAt;
  if Window > $600 then Window := $600;
  // 2. the jump to the original entry: the register restore (popal / pop rdi) and E9
  Last := -1;
  I := 0;
  while I + 6 <= Window do
  begin
    if ((not Info.IsX64) and (Data[ListAt + I] = $61) and (Data[ListAt + I + 1] = $E9)) or
       (Info.IsX64 and (Data[ListAt + I] = $5F) and (Data[ListAt + I + 1] = $E9)) then
    begin
      Last := I + 1;
      Break;
    end;
    Inc(I);
  end;
  if Last >= 0 then
  begin
    Rel := Int32(Cardinal(ReadLE(Data, ListAt + Last + 1, 4)));
    Info.EntryRVA := Cardinal(Int64(Stage) + Last + 5 + Rel);
    if (Info.EntryRVA < Info.BlockRVA) or (Info.EntryRVA >= Info.BlockRVA + Info.PageBytes) then Info.EntryRVA := 0;
  end;
  // 3. the place of the import list: add eax, imm32 (x86: E8 +5, 58, 05 imm32, 8B 30, 03 F0) or lea rax, [rip+imm32] (x64: 48 8D 05 imm32, 48 8B 30, 48 03 F0)
  Desc := -1;
  I := 0;
  while I + 14 <= Window do
  begin
    if (not Info.IsX64) and (Data[ListAt + I] = $58) and (Data[ListAt + I + 1] = $05) and (Data[ListAt + I + 6] = $8B) and (Data[ListAt + I + 7] = $30) and
       (Data[ListAt + I + 8] = $03) and (Data[ListAt + I + 9] = $F0) then
    begin
      Desc := Int64(Stage) + I + Int32(Cardinal(ReadLE(Data, ListAt + I + 2, 4)));
      Break;
    end;
    if Info.IsX64 and (Data[ListAt + I] = $48) and (Data[ListAt + I + 1] = $8D) and (Data[ListAt + I + 2] = $05) and (Data[ListAt + I + 7] = $48) and (Data[ListAt + I + 8] = $8B) and
       (Data[ListAt + I + 9] = $30) and (Data[ListAt + I + 10] = $48) and (Data[ListAt + I + 11] = $03) and (Data[ListAt + I + 12] = $F0) then
    begin
      Desc := Int64(Stage) + I + 7 + Int32(Cardinal(ReadLE(Data, ListAt + I + 3, 4)));
      Break;
    end;
    Inc(I);
  end;
  if (Desc < Info.BlockRVA) or (Desc - Info.BlockRVA + Elem > Length(Data)) then
  begin
    Info.ImportNote := 'the place of the import list was not found';
    Exit;
  end;
  if Info.IsX64 then ListRVA := Desc + Int64(ReadLE(Data, Desc - Info.BlockRVA, 8))
  else ListRVA := Desc + Int32(Cardinal(ReadLE(Data, Desc - Info.BlockRVA, 4)));
  if (ListRVA < Info.BlockRVA) or (ListRVA - Info.BlockRVA >= Length(Data)) then
  begin
    Info.ImportNote := 'the import list lies outside the block';
    Exit;
  end;
  Info.ListRVA := Cardinal(ListRVA);
  Info.StageRVA := Stage;
  Info.DescRVA := Cardinal(Desc);
  if ParseImportList(Data, Info.BlockRVA, NativeInt(ListRVA - Info.BlockRVA), Elem, Info.Imports, ListAt, Why) then Info.ListEndRVA := Info.BlockRVA + Cardinal(ListAt)
  else
  begin
    Info.Imports := nil;
    Info.ImportNote := Why;
  end;
end;

function StaticUnpackMPRESS(const FileBytes: TBytes; out Info: TStaticUnpackResult): Boolean;
var
  PE, Opt, Table: NativeInt;
  Count, I, Lc, Lp, Pb, Best: Integer;
  Secs: TArray<TStaticPackedSection>;
  Magic: Integer;
  Pages, CompLen, BlockSize: Cardinal;
  Data, Mapped, Block, Raw: TBytes;
  Done, Consumed, At, K, X, Signed: Integer;
  Limit: Cardinal;
  Found, Take: Boolean;
  Sec1: TStaticPackedSection;
  SizeOfImage: Cardinal;
  Flags: Word;
  Pat: Byte;
  Imgs: Cardinal;
  Peek: Byte;
  Sec1Index, EntrySec: Integer;
  EntryOff: NativeInt;
begin
  Info := Default(TStaticUnpackResult);
  Info.Packer := 'MPRESS';
  Info.Note := 'not an MPRESS file';
  Found := False;
  Sec1Index := -1;
  Sec1 := Default(TStaticPackedSection);
  try
    if (Length(FileBytes) < $200) or (ReadLE(FileBytes, 0, 2) <> $5A4D) then Exit(False);
    PE := NativeInt(ReadLE(FileBytes, $3C, 4));
    if (PE < 0) or (PE + 24 > Length(FileBytes)) or (ReadLE(FileBytes, PE, 4) <> $4550) then Exit(False);
    Count := Integer(ReadLE(FileBytes, PE + 6, 2));
    Opt := PE + 24;
    Magic := Integer(ReadLE(FileBytes, Opt, 2));
    Info.IsX64 := Magic = $20B;
    if Magic = $10B then Info.ImageBase := ReadLE(FileBytes, Opt + 28, 4) else Info.ImageBase := ReadLE(FileBytes, Opt + 24, 8);
    Info.PackedEntryRVA := Cardinal(ReadLE(FileBytes, Opt + 16, 4));
    SizeOfImage := Cardinal(ReadLE(FileBytes, Opt + 56, 4));
    Table := Opt + Integer(ReadLE(FileBytes, PE + 20, 2));
    if (Count < 1) or (Count > 96) or (Table + Count * 40 > Length(FileBytes)) then Exit(False);
    SetLength(Secs, Count);
    for I := 0 to Count - 1 do
    begin
      Secs[I].Name := ByteText(FileBytes, TDelphiSpan.At(Table + I * 40, 8));
      if Pos(#0, Secs[I].Name) > 0 then SetLength(Secs[I].Name, Pos(#0, Secs[I].Name) - 1);
      Secs[I].VSize := Cardinal(ReadLE(FileBytes, Table + I * 40 + 8, 4));
      Secs[I].RVA := Cardinal(ReadLE(FileBytes, Table + I * 40 + 12, 4));
      Secs[I].RawSize := Cardinal(ReadLE(FileBytes, Table + I * 40 + 16, 4));
      Secs[I].RawAt := Cardinal(ReadLE(FileBytes, Table + I * 40 + 20, 4));
      Secs[I].Flags := Cardinal(ReadLE(FileBytes, Table + I * 40 + 36, 4));
      if SameText(Secs[I].Name, '.MPRESS1') then
      begin
        Sec1 := Secs[I];
        Sec1Index := I;
        Found := True;
      end;
    end;
    Info.Sections := Secs;
    // without the names (a packer or a person removed them): the loader at the entry point is the same. x86: pushad, call $+5, pop eax, add eax, imm32; x64: push rdi, rsi, rbx, rcx, rdx, r8, lea rax, [rip+imm32].
    // The block is then the first section that is not the section of the loader; what follows (the header of the block, the decoder) must be right as before, or nothing is unpacked.
    if not Found then
    begin
      EntrySec := -1;
      for I := 0 to Count - 1 do
        if (Info.PackedEntryRVA >= Secs[I].RVA) and (Info.PackedEntryRVA < Secs[I].RVA + Secs[I].VSize) then
          EntrySec := I;
      if (EntrySec >= 0) and RVAToFile(Secs, Info.PackedEntryRVA, EntryOff) and (EntryOff + 16 <= Length(FileBytes)) and
        (((not Info.IsX64) and (FileBytes[EntryOff] = $60) and (FileBytes[EntryOff + 1] = $E8) and (ReadLE(FileBytes, EntryOff + 2, 4) = 0) and (FileBytes[EntryOff + 6] = $58) and
          (FileBytes[EntryOff + 7] = $05)) or
         (Info.IsX64 and (ReadLE(FileBytes, EntryOff, 4) = $51535657) and (FileBytes[EntryOff + 4] = $52) and (FileBytes[EntryOff + 5] = $41) and (FileBytes[EntryOff + 6] = $50) and
          (FileBytes[EntryOff + 7] = $48) and (FileBytes[EntryOff + 8] = $8D) and (FileBytes[EntryOff + 9] = $05))) then
        for I := 0 to Count - 1 do
          if (I <> EntrySec) and (Secs[I].RawSize >= 16) then
          begin
            Sec1 := Secs[I];
            Sec1Index := I;
            Found := True;
            Break;
          end;
    end;
    if not Found then Exit(False);
    if (Sec1.RawAt + 8 > Cardinal(Length(FileBytes))) or (Sec1.RawSize < 16) then
    begin
      Info.Note := 'the .MPRESS1 section is outside the file';
      Exit(False);
    end;
    // header: pages (u16), compressed size (u32), flags (u16), then the LZMA stream
    Pages := Cardinal(ReadLE(FileBytes, Sec1.RawAt, 2));
    CompLen := Cardinal(ReadLE(FileBytes, Sec1.RawAt + 2, 4));
    Flags := Word(ReadLE(FileBytes, Sec1.RawAt + 6, 2));
    BlockSize := Pages * $1000;
    if (Pages = 0) or (BlockSize > 512 * 1024 * 1024) or (CompLen = 0) or (Sec1.RawAt + 8 + CompLen > Cardinal(Length(FileBytes))) then
    begin
      Info.Note := 'the MPRESS header is not plausible';
      Exit(False);
    end;
    Info.CompressedSize := CompLen;
    Best := -1;
    Limit := BlockSize + $20000;
    // the flags carry the parameters: high byte lc, low byte pb * 16 + lp (seen with the default and the -s mode); other values are searched
    Lc := Flags shr 8;
    Lp := Flags and $F;
    Pb := (Flags shr 4) and $F;
    if (Lc <= 8) and (Lp <= 4) and (Pb <= 4) then
    begin
      Done := LzmaDecodeRaw(FileBytes, Integer(Sec1.RawAt) + 8, Integer(CompLen), Lc, Lp, Pb, Integer(Limit), Block, Consumed);
      if (Done >= Integer(BlockSize) - $1000) and (Consumed >= Integer(CompLen) - 16) then
      begin
        Best := Done;
        Info.Lc := Lc;
        Info.Lp := Lp;
        Info.Pb := Pb;
        Data := Copy(Block, 0, Done);
      end;
    end;
    Info.Method := 'LZMA';
    if Best < 0 then
    begin
      // MPRESS -m: LZMAT; its stream starts right behind the 6 bytes of the header (the two bytes after them that LZMA reads as parameters are data here)
      Done := LzmatDecode(FileBytes, Integer(Sec1.RawAt) + 6, Integer(CompLen), Integer(Limit), Block);
      if Done >= Integer(BlockSize) then
      begin
        Best := Done;
        Info.Method := 'LZMAT';
        Data := Copy(Block, 0, Done);
      end;
    end;
    // other LZMA parameters: tried only when neither the header nor LZMAT fit
    if Best < 0 then
    for Lc := 0 to 8 do
      for Lp := 0 to 4 do
        for Pb := 0 to 4 do
        begin
          Done := LzmaDecodeRaw(FileBytes, Integer(Sec1.RawAt) + 8, Integer(CompLen), Lc, Lp, Pb, Integer(Limit), Block, Consumed);
          if (Done >= Integer(BlockSize) - $1000) and (Consumed >= Integer(CompLen) - 16) and ((Best < 0) or (Done > Best)) then
          begin
            Best := Done;
            Info.Lc := Lc;
            Info.Lp := Lp;
            Info.Pb := Pb;
            Data := Copy(Block, 0, Done);
          end;
        end;
    if Best < 0 then
    begin
      Info.Note := Format('the stream is neither LZMA (parameters tried) nor LZMAT (flags 0x%x)', [Flags]);
      Exit(False);
    end;
    // undo the call filter as the stub does it, from the start up to (block size - 4 KB). The operand X after E8 / E9 (32 bit and 64 bit) and, in the 64 bit stub, after
    // FF 15 / FF 17 and 8D with a RIP-relative modrm (the modrm byte is part of the instruction, X is behind it): always 4 bytes at X,
    //   V >= 0: converted when V < Limit (result V - X), otherwise left alone;  V < 0: when V + X >= 0 the result is V + Limit, otherwise left alone.
    // The 4 bytes of the operand are always skipped, converted or not.
    Limit := BlockSize - $1000;
    At := 0;
    Info.FilteredCalls := 0;
    while (Cardinal(At) < Limit) and (At + 5 <= Length(Data)) do
    begin
      Pat := Data[At];
      Inc(At);
      Take := False;
      if Info.IsX64 and (Pat = $FF) then
      begin
        Peek := Data[At];
        if (Peek and $FD) = $15 then
        begin
          Inc(At);
          Take := True;
        end;
      end
      else if Info.IsX64 and (Pat = $8D) then
      begin
        Peek := Data[At];
        if (Peek and $C7) = $05 then
        begin
          Inc(At);
          Take := True;
        end;
      end
      else if (Pat and $FE) = $E8 then Take := True;
      if not Take then Continue;
      X := At;
      if X + 4 > Length(Data) then Break;
      Signed := Integer(ReadLE(Data, X, 4));
      Inc(At, 4);
      if Signed >= 0 then
      begin
        if Cardinal(Signed) >= Limit then Continue;
        Signed := Signed - X;
      end
      else
      begin
        if Signed + X < 0 then Continue;
        Signed := Signed + Integer(Limit);
      end;
      for K := 0 to 3 do Data[X + K] := Byte(Cardinal(Signed) shr (8 * K));
      Inc(Info.FilteredCalls);
    end;
    // the image: the headers and the sections that are not the packer's, then the block at its address
    Info.BlockRVA := Sec1.RVA;
    Info.BlockSize := Cardinal(Length(Data));
    Info.PageBytes := BlockSize;
    Imgs := SizeOfImage;
    if Imgs < Sec1.RVA + BlockSize then Imgs := Sec1.RVA + BlockSize;
    SetLength(Mapped, Imgs);
    Move(FileBytes[0], Mapped[0], Integer(ReadLE(FileBytes, Opt + 60, 4)));
    for I := 0 to Count - 1 do
      if (Secs[I].RawSize > 0) and (I <> Sec1Index) and (Secs[I].RawAt + Secs[I].RawSize <= Cardinal(Length(FileBytes))) and
         (Secs[I].RVA + Secs[I].RawSize <= Imgs) then
        Move(FileBytes[Secs[I].RawAt], Mapped[Secs[I].RVA], Secs[I].RawSize);
    // only the pages of the image; what the stream has behind them is the packer's own data
    if Length(Data) < Integer(BlockSize) then Move(Data[0], Mapped[Sec1.RVA], Length(Data))
    else Move(Data[0], Mapped[Sec1.RVA], BlockSize);
    Info.Mapped := Mapped;
    ReadStageTwo(FileBytes, Info, Data);
    if Info.Method = 'LZMAT' then Info.Note := Format('MPRESS: %d bytes of LZMAT give %d bytes, %d operands made relative again', [CompLen, Length(Data), Info.FilteredCalls])
    else Info.Note := Format('MPRESS: %d bytes of LZMA (lc=%d lp=%d pb=%d) give %d bytes, %d operands made relative again', [CompLen, Info.Lc, Info.Lp, Info.Pb, Length(Data), Info.FilteredCalls]);
    if Info.EntryRVA <> 0 then Info.Note := Info.Note + Format(', original entry 0x%x', [Info.EntryRVA]);
    if Length(Info.Imports) > 0 then Info.Note := Info.Note + Format(', %d import DLLs', [Length(Info.Imports)])
    else if Info.ImportNote <> '' then Info.Note := Info.Note + ', imports not read: ' + Info.ImportNote;
    Exit(True);
  except
    on EDelphiRead do
    begin
      Info.Note := 'the file is cut off';
      Exit(False);
    end;
  end;
end;

// A PE file from the unpacked image, written for reading and analysis, never started. What is known: the block (code, data, resources data) as one section, the
// resource directory of the packed file (kept at its place), the imports (rebuilt as a normal import directory; the IAT slots in the block hold the hint/name
// RVAs as in a file; the hint is 0 because MPRESS keeps only the names), the original entry, a TLS directory if exactly one plausible structure is in the block.
// What is not: the original section table (names and borders), relocations (MPRESS drops them for programs with a fixed base), hints, the original checksum.
function BuildMpressExe(const FileBytes: TBytes; const Info: TStaticUnpackResult; out ExeBytes: TBytes; out Note: string): Boolean;
type
  TOut = record
    Name: string;
    RVA, VSize, Raw, RawAt, Flags: Cardinal;
  end;
var
  PE, Opt, Table, DirAt, Elem, I, J, N: Integer;
  FileAlign, SecAlign, HeadSize: Cardinal;
  Unp: TBytes;
  Idata: TBytes;
  Outs: array of TOut;
  ResSec: TStaticPackedSection;
  HasRes: Boolean;
  ResDirRVA, ResDirSize: Cardinal;
  IdataRVA, ImageEnd, FilePos: Cardinal;
  Pos, Off: NativeInt;
  DescAt, Cursor: Cardinal;
  IltRVA, NameRVA, IatRVA, ThunkRVA: Cardinal;
  Tls: Cardinal;
  TlsFound, Base: UInt64;
  TlsCount, AlignedCount: Integer;
  AlignedCand: Cardinal;
  ExpRVA, ExpSize, ExpStart: Cardinal;
  HasExp: Boolean;
  ExpAt: NativeInt;
  IdxRes, IdxExp, IdxIdata: Integer;
  DataStart, OldHead, NeedHead: Cardinal;
  PdBest, Q, Prev2: NativeInt;
  PdBestAt: NativeInt;
  PB, PEnd, PU, Prev: Cardinal;
  Size, P: NativeInt;
  S, E, Idx, Cb: UInt64;
  Plausible: Boolean;
  PageEnd: Cardinal;
  NameText: string;
  Hn: NativeInt;

  function InImage(V: UInt64): Boolean;
  begin
    Result := (V >= Info.ImageBase) and (V < Info.ImageBase + Cardinal(Length(Info.Mapped)) + $100000);
  end;

begin
  Result := False;
  ExeBytes := nil;
  if Length(Info.Imports) = 0 then
  begin
    Note := 'no import list: ' + Info.ImportNote;
    Exit;
  end;
  PE := NativeInt(ReadLE(FileBytes, $3C, 4));
  Opt := PE + 24;
  if Info.IsX64 then Elem := 8 else Elem := 4;
  if Info.IsX64 then DirAt := Opt + 112 else DirAt := Opt + 96;
  SecAlign := Cardinal(ReadLE(FileBytes, Opt + 32, 4));
  FileAlign := Cardinal(ReadLE(FileBytes, Opt + 36, 4));
  HeadSize := Cardinal(ReadLE(FileBytes, Opt + 60, 4));
  if (FileAlign = 0) or (SecAlign = 0) then
  begin
    Note := 'the alignments of the packed file are not usable';
    Exit;
  end;
  // the block
  PageEnd := Info.BlockRVA + Info.PageBytes;
  Unp := Copy(Info.Mapped, Info.BlockRVA, Info.PageBytes);
  // what the packer put into the block is not part of the program: the second stage with its description and the import list (the space was padding or the
  // original import section, which is zero in the block)
  if (Info.StageRVA >= Info.BlockRVA) and (Info.DescRVA >= Info.StageRVA) and (Info.DescRVA + $20 <= PageEnd) then
    FillChar(Unp[Info.StageRVA - Info.BlockRVA], Info.DescRVA + $20 - Info.StageRVA, 0);
  if (Info.ListRVA >= Info.BlockRVA) and (Info.ListEndRVA > Info.ListRVA) and (Info.ListEndRVA <= PageEnd) then
    FillChar(Unp[Info.ListRVA - Info.BlockRVA], Info.ListEndRVA - Info.ListRVA, 0);
  // the resource directory of the packed file: its section, if it is not one of the packer's
  HasRes := False;
  ResDirRVA := Cardinal(ReadLE(FileBytes, DirAt + 16, 4));
  ResDirSize := Cardinal(ReadLE(FileBytes, DirAt + 20, 4));
  for I := 0 to High(Info.Sections) do
    if (ResDirRVA >= Info.Sections[I].RVA) and (ResDirRVA < Info.Sections[I].RVA + Info.Sections[I].VSize) and (not SameText(Copy(Info.Sections[I].Name, 1, 7), '.MPRESS')) and
       not ((Info.PackedEntryRVA >= Info.Sections[I].RVA) and (Info.PackedEntryRVA < Info.Sections[I].RVA + Info.Sections[I].VSize)) and
       (Info.Sections[I].RVA >= PageEnd) and (Info.Sections[I].RawAt + Info.Sections[I].RawSize <= Cardinal(Length(FileBytes))) then
    begin
      ResSec := Info.Sections[I];
      HasRes := True;
    end;
  // the import directory: descriptors, then per DLL the lookup table, the name and the hint/name entries
  ImageEnd := PageEnd;
  if HasRes and (ResSec.RVA + ResSec.VSize > ImageEnd) then ImageEnd := ResSec.RVA + ResSec.VSize;
  IdataRVA := AlignUp(ImageEnd, SecAlign);
  N := Length(Info.Imports);
  SetLength(Idata, (N + 1) * 20);
  Pos := Length(Idata);
  DescAt := 0;
  for I := 0 to N - 1 do
  begin
    IatRVA := Info.Imports[I].IatRVA;
    if (IatRVA < Info.BlockRVA) or (UInt64(IatRVA) + UInt64(Length(Info.Imports[I].Functions) + 1) * Elem > PageEnd) then
    begin
      Note := Format('the IAT of %s lies outside the block', [Info.Imports[I].DllName]);
      Exit;
    end;
    IltRVA := IdataRVA + Cardinal(Pos);
    SetLength(Idata, Length(Idata) + (Length(Info.Imports[I].Functions) + 1) * Elem);
    Inc(Pos, (Length(Info.Imports[I].Functions) + 1) * Elem);
    NameRVA := IdataRVA + Cardinal(Pos);
    NameText := Info.Imports[I].DllName;
    SetLength(Idata, Length(Idata) + Length(NameText) + 1);
    for J := 1 to Length(NameText) do Idata[Pos + J - 1] := Byte(NameText[J]);
    Inc(Pos, Length(NameText) + 1);
    for J := 0 to High(Info.Imports[I].Functions) do
    begin
      if Odd(Pos) then
      begin
        SetLength(Idata, Length(Idata) + 1);
        Inc(Pos);
      end;
      ThunkRVA := IdataRVA + Cardinal(Pos);
      PutLE(Idata, NativeInt(IltRVA - IdataRVA) + J * Elem, Elem, ThunkRVA);
      PutLE(Unp, NativeInt(IatRVA - Info.BlockRVA) + J * Elem, Elem, ThunkRVA);
      NameText := Info.Imports[I].Functions[J];
      SetLength(Idata, Length(Idata) + 2 + Length(NameText) + 1);
      for Hn := 1 to Length(NameText) do Idata[Pos + 2 + Hn - 1] := Byte(NameText[Hn]);
      Inc(Pos, 2 + Length(NameText) + 1);
    end;
    PutLE(Idata, DescAt, 4, IltRVA);
    PutLE(Idata, DescAt + 12, 4, NameRVA);
    PutLE(Idata, DescAt + 16, 4, IatRVA);
    Inc(DescAt, 20);
  end;
  // a TLS directory: exactly one plausible structure in the block (start, end, index, callbacks as addresses of the image, zero fill and flags 0)
  Tls := 0;
  TlsCount := 0;
  AlignedCount := 0;
  AlignedCand := 0;
  TlsFound := 0;
  if Info.IsX64 then Size := 40 else Size := 24;
  P := 0;
  while P + Size <= Length(Unp) do
  begin
    if Info.IsX64 then
    begin
      S := ReadLE(Unp, P, 8);
      E := ReadLE(Unp, P + 8, 8);
      Idx := ReadLE(Unp, P + 16, 8);
      Cb := ReadLE(Unp, P + 24, 8);
      Plausible := (ReadLE(Unp, P + 32, 4) = 0) and (ReadLE(Unp, P + 36, 4) = 0);
    end
    else
    begin
      S := ReadLE(Unp, P, 4);
      E := ReadLE(Unp, P + 4, 4);
      Idx := ReadLE(Unp, P + 8, 4);
      Cb := ReadLE(Unp, P + 12, 4);
      Plausible := (ReadLE(Unp, P + 16, 4) = 0) and (ReadLE(Unp, P + 20, 4) = 0);
    end;
    if Plausible and InImage(S) and InImage(E) and InImage(Idx) and (E > S) and (E - S <= $100000) and ((Cb = 0) or InImage(Cb)) and (S < Info.ImageBase + PageEnd) then
    begin
      Inc(TlsCount);
      TlsFound := Info.BlockRVA + UInt64(P);
      // the directory of the original is the first thing of its section: at the start of a page
      if ((Info.BlockRVA + UInt64(P)) and $FFF) = 0 then
      begin
        Inc(AlignedCount);
        AlignedCand := Cardinal(Info.BlockRVA + UInt64(P));
      end;
    end;
    Inc(P, 4);
  end;
  if AlignedCount = 1 then Tls := AlignedCand
  else if (AlignedCount = 0) and (TlsCount = 1) then Tls := Cardinal(TlsFound);
  // the export directory: MPRESS moves it into its own section (the data directory of the packed file points there); it is kept as a section of its own
  ExpRVA := Cardinal(ReadLE(FileBytes, DirAt, 4));
  ExpSize := Cardinal(ReadLE(FileBytes, DirAt + 4, 4));
  HasExp := False;
  ExpStart := 0;
  ExpAt := 0;
  if (ExpSize > 0) and (ExpRVA >= PageEnd) then
  begin
    ExpStart := ExpRVA and not (SecAlign - 1);
    if RVAToFile(Info.Sections, ExpStart, ExpAt) and (ExpAt + (ExpRVA - ExpStart) + ExpSize <= Length(FileBytes)) then HasExp := True;
  end;
  // the section table, in the order of the addresses: the block, the export directory, the resources, the imports
  // the block is cut into code and data at the border that the packed file still has from the original: BaseOfData (32 bit), the size of the code (64 bit)
  DataStart := PageEnd;
  if Info.IsX64 then
  begin
    DataStart := AlignUp(Info.BlockRVA + Cardinal(ReadLE(FileBytes, Opt + 4, 4)), SecAlign);
  end
  else
  begin
    DataStart := Cardinal(ReadLE(FileBytes, Opt + 24, 4));
    if (DataStart and (SecAlign - 1)) <> 0 then DataStart := PageEnd;
  end;
  if (DataStart <= Info.BlockRVA) or (DataStart > PageEnd) then DataStart := PageEnd;
  SetLength(Outs, 1);
  Outs[0].Name := '.text';
  Outs[0].RVA := Info.BlockRVA;
  Outs[0].VSize := DataStart - Info.BlockRVA;
  Outs[0].Raw := Outs[0].VSize;
  Outs[0].Flags := $60000020;
  if DataStart < PageEnd then
  begin
    SetLength(Outs, 2);
    Outs[1].Name := '.data';
    Outs[1].RVA := DataStart;
    Outs[1].VSize := PageEnd - DataStart;
    Outs[1].Raw := Outs[1].VSize;
    Outs[1].Flags := $C0000040;
  end;
  IdxExp := -1;
  IdxRes := -1;
  if HasExp then
  begin
    SetLength(Outs, Length(Outs) + 1);
    IdxExp := High(Outs);
    Outs[IdxExp].Name := '.edata';
    Outs[IdxExp].RVA := ExpStart;
    Outs[IdxExp].VSize := (ExpRVA - ExpStart) + ExpSize;
    Outs[IdxExp].Raw := AlignUp(Outs[IdxExp].VSize, FileAlign);
    Outs[IdxExp].Flags := $40000040;
  end;
  if HasRes then
  begin
    SetLength(Outs, Length(Outs) + 1);
    IdxRes := High(Outs);
    Outs[IdxRes].Name := '.rsrc';
    Outs[IdxRes].RVA := ResSec.RVA;
    Outs[IdxRes].VSize := ResSec.VSize;
    Outs[IdxRes].Raw := ResSec.RawSize;
    Outs[IdxRes].Flags := ResSec.Flags;
  end;
  SetLength(Outs, Length(Outs) + 1);
  IdxIdata := High(Outs);
  Outs[IdxIdata].Name := '.idata';
  Outs[IdxIdata].RVA := IdataRVA;
  Outs[IdxIdata].VSize := Length(Idata);
  Outs[IdxIdata].Raw := AlignUp(Length(Idata), FileAlign);
  Outs[IdxIdata].Flags := $C0000040;
  N := Length(Outs);
  // the headers grow if the section table needs more room than the packed file's headers have
  OldHead := HeadSize;
  NeedHead := Cardinal(Opt + Integer(ReadLE(FileBytes, PE + 20, 2)) + N * 40);
  if HeadSize < NeedHead then HeadSize := AlignUp(NeedHead, FileAlign);
  if HeadSize > Outs[0].RVA then
  begin
    Note := 'the headers have no room for the sections';
    Exit;
  end;
  FilePos := HeadSize;
  for I := 0 to N - 1 do
  begin
    Outs[I].RawAt := FilePos;
    Inc(FilePos, Outs[I].Raw);
  end;
  SetLength(ExeBytes, FilePos);
  Move(FileBytes[0], ExeBytes[0], OldHead);
  PutLE(ExeBytes, Opt + 60, 4, HeadSize);
  // file header and optional header
  PutLE(ExeBytes, PE + 6, 2, N);
  PutLE(ExeBytes, PE + 22, 2, ReadLE(FileBytes, PE + 22, 2) or $0001);
  PutLE(ExeBytes, Opt + 4, 4, Outs[0].Raw);
  PutLE(ExeBytes, Opt + 8, 4, FilePos - HeadSize - Outs[0].Raw);
  PutLE(ExeBytes, Opt + 12, 4, 0);
  PutLE(ExeBytes, Opt + 16, 4, Info.EntryRVA);
  PutLE(ExeBytes, Opt + 20, 4, Info.BlockRVA);
  if not Info.IsX64 then PutLE(ExeBytes, Opt + 24, 4, DataStart);
  PutLE(ExeBytes, Opt + 56, 4, AlignUp(Outs[N - 1].RVA + Outs[N - 1].VSize, SecAlign));
  PutLE(ExeBytes, Opt + 64, 4, 0);
  // no relocations and no base change: the DLL characteristics lose "dynamic base"
  PutLE(ExeBytes, Opt + 70, 2, ReadLE(FileBytes, Opt + 70, 2) and not UInt64($0040));
  for I := 0 to 15 do PutLE(ExeBytes, DirAt + I * 8, 8, 0);
  PutLE(ExeBytes, DirAt + 8, 4, IdataRVA);
  PutLE(ExeBytes, DirAt + 12, 4, (Length(Info.Imports) + 1) * 20);
  if HasExp then
  begin
    PutLE(ExeBytes, DirAt, 4, ExpRVA);
    PutLE(ExeBytes, DirAt + 4, 4, ExpSize);
  end;
  if HasRes then
  begin
    PutLE(ExeBytes, DirAt + 16, 4, ResDirRVA);
    PutLE(ExeBytes, DirAt + 20, 4, ResDirSize);
  end;
  if Tls <> 0 then
  begin
    PutLE(ExeBytes, DirAt + 72, 4, Tls);
    PutLE(ExeBytes, DirAt + 76, 4, Size);
  end;
  // 64 bit: the exception table is a run of RUNTIME_FUNCTION entries (begin, end, unwind info) in ascending order, begin and end in the code
  if Info.IsX64 then
  begin
    P := 0;
    PdBest := 0;
    PdBestAt := 0;
    while P + 12 <= Length(Unp) do
    begin
      Q := P;
      Prev := 0;
      while Q + 12 <= Length(Unp) do
      begin
        PB := Cardinal(ReadLE(Unp, Q, 4));
        PEnd := Cardinal(ReadLE(Unp, Q + 4, 4));
        PU := Cardinal(ReadLE(Unp, Q + 8, 4));
        if (PB < Info.BlockRVA) or (PEnd <= PB) or (PEnd > DataStart) or (PEnd - PB > $100000) or (PB < Prev) or (PU < Info.BlockRVA) or (PU >= PageEnd) then Break;
        Prev := PEnd;
        Inc(Q, 12);
      end;
      if (Q - P) div 12 > PdBest then
      begin
        PdBest := (Q - P) div 12;
        PdBestAt := P;
      end;
      if Q > P then P := Q else Inc(P, 4);
    end;
    if PdBest >= 8 then
    begin
      PutLE(ExeBytes, DirAt + 24, 4, Info.BlockRVA + Cardinal(PdBestAt));
      PutLE(ExeBytes, DirAt + 28, 4, PdBest * 12);
    end;
  end;
  Table := Opt + Integer(ReadLE(FileBytes, PE + 20, 2));
  FillChar(ExeBytes[Table], 40 * Length(Info.Sections), 0);
  for I := 0 to N - 1 do
  begin
    for J := 1 to Length(Outs[I].Name) do ExeBytes[Table + I * 40 + J - 1] := Byte(Outs[I].Name[J]);
    PutLE(ExeBytes, Table + I * 40 + 8, 4, Outs[I].VSize);
    PutLE(ExeBytes, Table + I * 40 + 12, 4, Outs[I].RVA);
    PutLE(ExeBytes, Table + I * 40 + 16, 4, Outs[I].Raw);
    PutLE(ExeBytes, Table + I * 40 + 20, 4, Outs[I].RawAt);
    PutLE(ExeBytes, Table + I * 40 + 36, 4, Outs[I].Flags);
  end;
  // the data of the sections
  Move(Unp[0], ExeBytes[Outs[0].RawAt], Outs[0].Raw);
  if DataStart < PageEnd then Move(Unp[DataStart - Info.BlockRVA], ExeBytes[Outs[1].RawAt], Length(Unp) - Integer(DataStart - Info.BlockRVA));
  if HasExp then Move(FileBytes[ExpAt], ExeBytes[Outs[IdxExp].RawAt], Outs[IdxExp].VSize);
  if HasRes then Move(FileBytes[ResSec.RawAt], ExeBytes[Outs[IdxRes].RawAt], ResSec.RawSize);
  Move(Idata[0], ExeBytes[Outs[IdxIdata].RawAt], Length(Idata));
  Note := Format('rebuilt: %d sections, %d import DLLs, entry 0x%x%s%s', [N, Length(Info.Imports), Info.EntryRVA, YesNo(Tls <> 0, ', TLS directory found', ', no TLS directory'),
    YesNo(HasRes, ', resources kept', ', resources not kept') + YesNo(HasExp, ', export directory kept', '')]);
  Result := True;
end;

function StaticUnpackPetite(const FileBytes: TBytes; out Info: TStaticUnpackResult): Boolean;
const
  MaxSteps = 4096;
var
  PE, Opt, Table, I, Count, Streams, Steps, K: Integer;
  Magic: Integer;
  Secs: TArray<TStaticPackedSection>;
  SizeOfImage, HeaderSize, EntryAt: Cardinal;
  Img, Part: TBytes;
  Off, Scan: NativeInt;
  SecVA: Cardinal;
  TabRVA, At: Int64;
  F, Cnt, Src, Dst, Size, Zero: Cardinal;
  Made: Integer;
  Found: Boolean;
begin
  Info := Default(TStaticUnpackResult);
  Info.Packer := 'Petite';
  Info.Note := 'not a Petite 1.3a file';
  Result := False;
  try
    if (Length(FileBytes) < $200) or (ReadLE(FileBytes, 0, 2) <> $5A4D) then Exit;
    PE := NativeInt(ReadLE(FileBytes, $3C, 4));
    if (PE < 0) or (PE + 24 > Length(FileBytes)) or (ReadLE(FileBytes, PE, 4) <> $4550) then Exit;
    Count := Integer(ReadLE(FileBytes, PE + 6, 2));
    Opt := PE + 24;
    Magic := Integer(ReadLE(FileBytes, Opt, 2));
    if Magic <> $10B then
    begin
      Info.Note := 'only 32 bit Petite files are read';
      Exit;
    end;
    Info.ImageBase := ReadLE(FileBytes, Opt + 28, 4);
    Info.PackedEntryRVA := Cardinal(ReadLE(FileBytes, Opt + 16, 4));
    SizeOfImage := Cardinal(ReadLE(FileBytes, Opt + 56, 4));
    HeaderSize := Cardinal(ReadLE(FileBytes, Opt + 60, 4));
    Table := Opt + Integer(ReadLE(FileBytes, PE + 20, 2));
    if (Count < 1) or (Count > 96) or (Table + Count * 40 > Length(FileBytes)) or (SizeOfImage = 0) or (SizeOfImage > $20000000) then Exit;
    SetLength(Secs, Count);
    for I := 0 to Count - 1 do
    begin
      Secs[I].Name := ByteText(FileBytes, TDelphiSpan.At(Table + I * 40, 8));
      if Pos(#0, Secs[I].Name) > 0 then SetLength(Secs[I].Name, Pos(#0, Secs[I].Name) - 1);
      Secs[I].VSize := Cardinal(ReadLE(FileBytes, Table + I * 40 + 8, 4));
      Secs[I].RVA := Cardinal(ReadLE(FileBytes, Table + I * 40 + 12, 4));
      Secs[I].RawSize := Cardinal(ReadLE(FileBytes, Table + I * 40 + 16, 4));
      Secs[I].RawAt := Cardinal(ReadLE(FileBytes, Table + I * 40 + 20, 4));
      Secs[I].Flags := Cardinal(ReadLE(FileBytes, Table + I * 40 + 36, 4));
    end;
    Info.Sections := Secs;
    // the entry: mov eax, <address of the section>; pushf; pushad; push eax; lea ecx, [eax+x]; lea edx, [eax+<table>]
    if not RVAToFile(Secs, Info.PackedEntryRVA, Off) or (Off + $40 > Length(FileBytes)) then Exit;
    if (FileBytes[Off] <> $B8) or (FileBytes[Off + 5] <> $66) or (FileBytes[Off + 6] <> $9C) or (FileBytes[Off + 7] <> $60) then Exit;
    SecVA := Cardinal(ReadLE(FileBytes, Off + 1, 4));
    Found := False;
    for Scan := Off + 8 to Off + $30 do
      if (FileBytes[Scan] = $8D) and (FileBytes[Scan + 1] = $90) then
      begin
        TabRVA := Int64(SecVA) - Int64(Info.ImageBase) + Int32(Cardinal(ReadLE(FileBytes, Scan + 2, 4)));
        Found := True;
        Break;
      end;
    if not Found then
    begin
      Info.Note := 'the table behind the Petite stub was not found';
      Exit;
    end;
    // the image as the loader maps it
    SetLength(Img, SizeOfImage);
    if HeaderSize > Cardinal(Length(FileBytes)) then HeaderSize := Cardinal(Length(FileBytes));
    if HeaderSize > SizeOfImage then HeaderSize := SizeOfImage;
    Move(FileBytes[0], Img[0], HeaderSize);
    for I := 0 to Count - 1 do
    begin
      Size := Secs[I].RawSize;
      if (Secs[I].VSize <> 0) and (Secs[I].VSize < Size) then Size := Secs[I].VSize;
      if (Size > 0) and (Secs[I].RawAt + Size <= Cardinal(Length(FileBytes))) and (Secs[I].RVA + Size <= SizeOfImage) then
        Move(FileBytes[Secs[I].RawAt], Img[Secs[I].RVA], Size);
    end;
    // the steps
    At := TabRVA;
    Streams := 0;
    Steps := 0;
    while Steps < MaxSteps do
    begin
      Inc(Steps);
      if (At < 0) or (At + 16 > SizeOfImage) then
      begin
        Info.Note := 'the Petite table leaves the image';
        Exit;
      end;
      F := Cardinal(ReadLE(Img, At, 4));
      if F = 0 then Break;
      if (F and $80000000) <> 0 then
      begin
        // move backwards, dword by dword, from the end of the source to the end of the destination
        Cnt := F and $7FFFFFFF;
        Src := Cardinal(ReadLE(Img, At + 4, 4));
        Dst := Cardinal(ReadLE(Img, At + 8, 4));
        if (Cnt = 0) or (Src + 4 > SizeOfImage) or (Dst + 4 > SizeOfImage) or (Cnt * 4 > Src + 4) or (Cnt * 4 > Dst + 4) then
        begin
          Info.Note := 'a move step of the Petite table is outside the image';
          Exit;
        end;
        for K := 0 to Integer(Cnt) - 1 do Move(Img[Src - Cardinal(K) * 4], Img[Dst - Cardinal(K) * 4], 4);
        Inc(At, 12);
      end
      else
      begin
        Src := F;
        Size := Cardinal(ReadLE(Img, At + 4, 4));
        Dst := Cardinal(ReadLE(Img, At + 8, 4));
        Zero := Cardinal(ReadLE(Img, At + 12, 4));
        if (Dst > SizeOfImage) or (Size > SizeOfImage - Dst) or (Zero > SizeOfImage - Dst - Size) or (Src >= SizeOfImage) then
        begin
          Info.Note := 'a step of the Petite table is outside the image';
          Exit;
        end;
        if Size > 0 then
        begin
          Made := PetiteInflate(Img, Src, SizeOfImage, Integer(Size), Part);
          if Made <> Integer(Size) then
          begin
            Info.Note := Format('the data at 0x%x is not a Petite stream (%d of %d bytes)', [Src, Made, Size]);
            Exit;
          end;
          Move(Part[0], Img[Dst], Size);
          Inc(Streams);
        end;
        if Zero > 0 then FillChar(Img[Dst + Size], Zero, 0);
        Inc(At, 16);
      end;
    end;
    Info.Mapped := Img;
    Info.PageBytes := SizeOfImage;
    Info.Method := 'Petite inflate';
    Info.Note := Format('Petite: %d streams inflated in %d steps', [Streams, Steps - 1]);
    Result := True;
  except
    on EDelphiRead do
    begin
      Info.Note := 'the file is cut off';
      Result := False;
    end;
  end;
end;

end.
