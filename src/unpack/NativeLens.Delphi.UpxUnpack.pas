// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.UpxUnpack;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// UPX-packed PE files unpacked without running anything: the compressed data is decoded in memory (NRV2B, NRV2D, NRV2E or LZMA, as the header of UPX says).
// What UPX does to a PE file (from its source, src/packhead.cpp and src/pefile.cpp):
//   * the section 0 (UPX0) is empty in the file and holds the unpacked image in memory; the section 1 (UPX1) holds the compressed data and the loader;
//   * the header "UPX!" (32 bytes from UPX 1.20 on: version, format, method, level, two Adler-32 sums, u_len, c_len, size of the original file, filter, filter_cto,
//     checksum of the header) lies in the 1024 bytes that start 64 bytes before the raw data of UPX1; the compressed stream (c_len bytes) follows the header at once;
//   * the stream is ONE block of u_len bytes: the original sections one after the other from the RVA of UPX0 (no PE header), then the compressed import table and the
//     relocations; the decoded bytes of the code carry a call/jump filter (E8/E9 operands as absolute addresses). Filter 0x26 is undone for the
//     code (the size of the code is read from the original PE header at the end of the stream): E8/E9, the marker byte filter_cto (from the header), then 3 bytes big-endian = the position in
//     the code buffer, and the operand is that position minus (the position of the opcode + 1). Found by measuring on one file (not from the source of UPX): 537 of 723
//     targets of E8 are then the start of a routine against about 29 by chance. Without a header the marker byte is guessed from the code (see below). Other filters are not undone: the operands of calls stay as UPX stored them.
// The result is an image that starts at RVA 0 (zeros below the first section), ready for the analysis of a mapped image (AnalyzeMappedDelphi).
// The check that the decoder is right: the decoder reaches the end marker and produces exactly u_len bytes.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TUpxResult = record
    Ok: Boolean;
    Note: string;
    Version, Format, Method: Integer;
    Filter: Integer;
    ULen, CLen: Integer;
    RvaBase: Cardinal;          // RVA of UPX0: where the unpacked data start in memory
    ImageBase: UInt64;
    Is64: Boolean;
    Data: TBytes;               // the unpacked bytes (u_len)
    Image: TBytes;              // RvaBase zero bytes, then Data: the image as it is in memory, from RVA 0
  end;

function UpxUnpackStatic(const FileBytes: TBytes; out Info: TUpxResult): Boolean;

// the decoders alone (for tests): the output is as long as OutLen; the result is the length produced, or -1 if the stream is damaged
function UpxNrv2Decode(const Src: TBytes; SrcOffset, SrcSize: Integer; Variant: Integer; OutLen: Integer; out Output: TBytes): Integer;

implementation

uses
  NativeLens.Delphi.StaticUnpack;

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

// NRV2B (Variant 2), NRV2D (5), NRV2E (8): the bits are read from 32-bit words (little endian), the highest bit of a word first.
function UpxNrv2Decode(const Src: TBytes; SrcOffset, SrcSize: Integer; Variant: Integer; OutLen: Integer; out Output: TBytes): Integer;
var
  SI, SEnd, OI: Integer;
  Buf: Cardinal;
  Bits: Integer;
  Off, LastOff, Len, I: Cardinal;
  Failed: Boolean;

  function GetBit: Cardinal;
  begin
    if Bits = 0 then
    begin
      if SI + 4 > SEnd then
      begin
        Failed := True;
        Exit(0);
      end;
      Buf := LE32(Src, SI);
      Inc(SI, 4);
      Bits := 32;
    end;
    Dec(Bits);
    Result := (Buf shr Bits) and 1;
  end;

  function NextByte: Cardinal;
  begin
    if SI >= SEnd then
    begin
      Failed := True;
      Exit(0);
    end;
    Result := Src[SI];
    Inc(SI);
  end;

begin
  SetLength(Output, OutLen);
  Result := -1;
  SI := SrcOffset;
  SEnd := SrcOffset + SrcSize;
  OI := 0;
  Buf := 0;
  Bits := 0;
  LastOff := 1;
  Failed := False;
  while not Failed do
  begin
    // literals: a 1 bit and the byte
    while GetBit = 1 do
    begin
      if Failed or (OI >= OutLen) then Exit(-1);
      Output[OI] := Byte(NextByte);
      Inc(OI);
      if Failed then Exit(-1);
    end;
    if Failed then Exit(-1);
    // the offset
    Off := 1;
    if Variant = 2 then
    begin
      repeat
        Off := Off * 2 + GetBit;
      until (GetBit = 1) or Failed;
      if Failed then Exit(-1);
    end
    else
    begin
      // NRV2D and NRV2E: after the first bit a 1 ends the number, a 0 adds one more bit
      while True do
      begin
        Off := Off * 2 + GetBit;
        if GetBit = 1 then Break;
        Off := (Off - 1) * 2 + GetBit;
        if Failed then Exit(-1);
      end;
    end;
    Len := 0;
    if Off = 2 then
    begin
      Off := LastOff;
      if Variant <> 2 then Len := GetBit;
    end
    else
    begin
      Off := (Off - 3) * 256 + NextByte;
      if Off = $FFFFFFFF then Break;          // the end marker
      if Variant <> 2 then
      begin
        Len := (Off xor $FFFFFFFF) and 1;
        Off := Off shr 1;
      end;
      Inc(Off);
      LastOff := Off;
    end;
    // the length
    if Variant = 2 then
    begin
      Len := GetBit;
      Len := Len * 2 + GetBit;
      if Len = 0 then
      begin
        Inc(Len);
        repeat
          Len := Len * 2 + GetBit;
        until (GetBit = 1) or Failed;
        Inc(Len, 2);
      end;
      if Off > $D00 then Inc(Len);
    end
    else if Variant = 5 then
    begin
      Len := Len * 2 + GetBit;
      if Len = 0 then
      begin
        Inc(Len);
        repeat
          Len := Len * 2 + GetBit;
        until (GetBit = 1) or Failed;
        Inc(Len, 2);
      end;
      if Off > $500 then Inc(Len);
    end
    else
    begin
      // NRV2E
      if Len <> 0 then
        Len := 1 + GetBit
      else if GetBit = 1 then
        Len := 3 + GetBit
      else
      begin
        Inc(Len);
        repeat
          Len := Len * 2 + GetBit;
        until (GetBit = 1) or Failed;
        Inc(Len, 3);
      end;
      if Off > $500 then Inc(Len);
    end;
    if Failed then Exit(-1);
    // copy Len + 1 bytes from Off bytes back
    if (Off = 0) or (Off > Cardinal(OI)) or (OI + Integer(Len) + 1 > OutLen) then Exit(-1);
    for I := 0 to Len do
    begin
      Output[OI] := Output[OI - Integer(Off)];
      Inc(OI);
    end;
  end;
  if Failed then Exit(-1);
  Result := OI;
end;

procedure UpxUnfilterCalls(var Data: TBytes; Limit: Integer; Cto: Byte);
var
  Ic, A, Rel: Integer;
begin
  if Limit > Length(Data) then Limit := Length(Data);
  Ic := 0;
  while Ic < Limit - 5 do
  begin
    if ((Data[Ic] = $E8) or (Data[Ic] = $E9)) and (Data[Ic + 1] = Cto) then
    begin
      A := (Integer(Data[Ic + 2]) shl 16) or (Integer(Data[Ic + 3]) shl 8) or Data[Ic + 4];
      Rel := A - (Ic + 1);
      Data[Ic + 1] := Byte(Rel);
      Data[Ic + 2] := Byte(Rel shr 8);
      Data[Ic + 3] := Byte(Rel shr 16);
      Data[Ic + 4] := Byte(Rel shr 24);
      Inc(Ic, 5);
    end
    else
      Inc(Ic);
  end;
end;

// the size of the code in the original PE header that UPX keeps at the end of the stream, 0 if none is found
function UpxOriginalCodeSize(const Data: TBytes): Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := Length(Data) - 300 downto Length(Data) div 2 do
    if (I >= 0) and (Data[I] = Ord('P')) and (Data[I + 1] = Ord('E')) and (Data[I + 2] = 0) and (Data[I + 3] = 0) and (Data[I + 24] = $0B) and (Data[I + 25] = $01) then
    begin
      Result := Integer(LE32(Data, I + 28));
      if (Result < 0) or (Result > Length(Data)) then Result := 0;
      Exit;
    end;
end;

function UpxUnpackStatic(const FileBytes: TBytes; out Info: TUpxResult): Boolean;
type
  TSec = record
    Name: string;
    VA, VSize, Raw, RawSize: Cardinal;
  end;
var
  PE, Opt, SecAt, NSec, OptSize, I, J, B, HdrSize: Integer;
  Magic: Cardinal;
  Secs: array of TSec;
  Sum: Cardinal;
  Plain: TBytes;
  Starts: array of Integer;
  Produced, Consumed, Lc, Lp, Pb, Method, K, Avail, Guess: Integer;
  HaveHeader: Boolean;
  Count: array[0..255] of Integer;
  Total, Best: Integer;
  Entry, StubU, StubC, StubEsi, StubEdi: Cardinal;
  StubAt, StubDataOff, P: Integer;
  FromStub: Boolean;

  // the file offset of an RVA (inside the raw data of a section), -1 if there is none
  function OffsetOfRva(ARva: Cardinal): Integer;
  var
    X: Integer;
  begin
    Result := -1;
    for X := 0 to High(Secs) do
      if (ARva >= Secs[X].VA) and (ARva - Secs[X].VA < Secs[X].RawSize) then
        Exit(Integer(Secs[X].Raw + (ARva - Secs[X].VA)));
  end;

  // the start of one of the loaders of UPX (x86 or x64) at a file offset
  function IsLoaderAt(AAt: Integer): Boolean;
  begin
    Result := False;
    if (AAt <= 0) or (AAt + 16 > Length(FileBytes)) then Exit;
    if (not Info.Is64) and (FileBytes[AAt] = $60) and (FileBytes[AAt + 1] = $BE) and (FileBytes[AAt + 6] = $8D) and (FileBytes[AAt + 7] = $BE) then
      Exit(True);
    if Info.Is64 and (FileBytes[AAt] = $53) and (FileBytes[AAt + 1] = $56) and (FileBytes[AAt + 2] = $57) and (FileBytes[AAt + 3] = $55) and (FileBytes[AAt + 4] = $48) and
      (FileBytes[AAt + 5] = $8D) and (FileBytes[AAt + 6] = $35) and (FileBytes[AAt + 11] = $48) and (FileBytes[AAt + 12] = $8D) and (FileBytes[AAt + 13] = $BE) then
      Exit(True);
  end;

  procedure AddStart(AValue: Integer);
  var
    X: Integer;
  begin
    if (AValue <= 0) or (AValue >= Length(FileBytes)) then Exit;
    for X := 0 to High(Starts) do
      if Starts[X] = AValue then Exit;
    SetLength(Starts, Length(Starts) + 1);
    Starts[High(Starts)] := AValue;
  end;

begin
  Info := Default(TUpxResult);
  Info.Ok := False;
  if (Length(FileBytes) < $200) or (FileBytes[0] <> Ord('M')) or (FileBytes[1] <> Ord('Z')) then
  begin
    Info.Note := 'not a PE file';
    Exit(False);
  end;
  PE := Integer(LE32(FileBytes, $3C));
  if (PE < 0) or (PE + 24 > Length(FileBytes)) or (LE32(FileBytes, PE) <> $00004550) then
  begin
    Info.Note := 'no PE header';
    Exit(False);
  end;
  NSec := Integer(LE16(FileBytes, PE + 6));
  OptSize := Integer(LE16(FileBytes, PE + $14));
  Opt := PE + 24;
  Magic := LE16(FileBytes, Opt);
  Info.Is64 := Magic = $20B;
  if Info.Is64 then
    Info.ImageBase := UInt64(LE32(FileBytes, Opt + 24)) or (UInt64(LE32(FileBytes, Opt + 28)) shl 32)
  else
    Info.ImageBase := LE32(FileBytes, Opt + 28);
  if (NSec < 2) or (NSec > 96) then
  begin
    Info.Note := 'UPX: fewer than two sections';
    Exit(False);
  end;
  SecAt := Opt + OptSize;
  SetLength(Secs, NSec);
  for I := 0 to NSec - 1 do
  begin
    J := SecAt + I * 40;
    if J + 40 > Length(FileBytes) then
    begin
      Info.Note := 'UPX: the section table is cut off';
      Exit(False);
    end;
    Secs[I].Name := '';
    for B := 0 to 7 do
      if FileBytes[J + B] <> 0 then Secs[I].Name := Secs[I].Name + Chr(FileBytes[J + B]);
    Secs[I].VSize := LE32(FileBytes, J + 8);
    Secs[I].VA := LE32(FileBytes, J + 12);
    Secs[I].RawSize := LE32(FileBytes, J + 16);
    Secs[I].Raw := LE32(FileBytes, J + 20);
  end;
  // the section that holds the unpacked image in memory is UPX0 (the first section); the compressed data are at the start of the second one (UPX1)
  Info.RvaBase := Secs[0].VA;
  K := 0;
  for I := 0 to NSec - 1 do
    if Secs[I].Name = 'UPX0' then
    begin
      Info.RvaBase := Secs[I].VA;
      K := I;
      Break;
    end;
  // the header "UPX!": every "UPX!" in the file is looked at; the first one with a valid header (checksum, plausible lengths) is taken
  B := -1;
  for I := 0 to Length(FileBytes) - 32 do
    if (FileBytes[I] = $55) and (FileBytes[I + 1] = $50) and (FileBytes[I + 2] = $58) and (FileBytes[I + 3] = $21) and (FileBytes[I + 4] >= 10) then
    begin
      Sum := 0;
      for J := I + 4 to I + 30 do Sum := Sum + FileBytes[J];
      if (Sum mod 251) <> FileBytes[I + 31] then Continue;
      if (LE32(FileBytes, I + 16) = 0) or (LE32(FileBytes, I + 20) = 0) or (LE32(FileBytes, I + 16) < LE32(FileBytes, I + 20)) then Continue;
      if Int64(LE32(FileBytes, I + 20)) > Length(FileBytes) then Continue;
      B := I;
      Break;
    end;
  HaveHeader := B >= 0;
  Starts := nil;
  Produced := -1;
  Method := 0;
  // the loader of UPX at the entry point, found by its code and not by the names of the sections or the header "UPX!" (packers that change UPX remove both; the loader is the same):
  //   60              pushad
  //   BE imm32        mov esi, <start of the compressed data>
  //   8D BE imm32     lea edi, [esi + <distance>]          edi = where the unpacked data go (image base + the RVA of the first section)
  // and in the loader for LZMA   68 <u_len>  57 83 C3 04 53  68 <c_len>  56   (the sizes are pushed as numbers)
  FromStub := False;
  StubU := 0;
  StubC := 0;
  StubDataOff := -1;
  Entry := LE32(FileBytes, Opt + 16);
  StubAt := OffsetOfRva(Entry);
  StubEsi := 0;
  StubEdi := 0;
  if (not HaveHeader) and (StubAt > 0) and (StubAt + 256 <= Length(FileBytes)) then
  begin
    if (not Info.Is64) and (FileBytes[StubAt] = $60) and (FileBytes[StubAt + 1] = $BE) and (FileBytes[StubAt + 6] = $8D) and (FileBytes[StubAt + 7] = $BE) then
    begin
      StubEsi := LE32(FileBytes, StubAt + 2) - Cardinal(Info.ImageBase);
      StubEdi := StubEsi + LE32(FileBytes, StubAt + 8);
    end
    else if Info.Is64 and (FileBytes[StubAt] = $53) and (FileBytes[StubAt + 1] = $56) and (FileBytes[StubAt + 2] = $57) and (FileBytes[StubAt + 3] = $55) and
      (FileBytes[StubAt + 4] = $48) and (FileBytes[StubAt + 5] = $8D) and (FileBytes[StubAt + 6] = $35) and (FileBytes[StubAt + 11] = $48) and (FileBytes[StubAt + 12] = $8D) and
      (FileBytes[StubAt + 13] = $BE) then
    begin
      // the 64 bit loader: lea rsi, [rip + rel32] (rip is the end of the instruction, 11 bytes after the entry), lea rdi, [rsi + imm32]
      StubEsi := Entry + 11 + LE32(FileBytes, StubAt + 7);
      StubEdi := StubEsi + LE32(FileBytes, StubAt + 14);
    end;
  end;
  if StubEsi <> 0 then
  begin
    StubDataOff := OffsetOfRva(StubEsi);
    // the unpacked data start at the first section (UPX0 is the first section; its name is not needed)
    if (StubDataOff > 0) and (StubEdi = Secs[0].VA) then
    begin
      FromStub := True;
      Info.RvaBase := StubEdi;
      for P := StubAt + 12 to StubAt + 150 do
        if (FileBytes[P] = $57) and (FileBytes[P + 1] = $83) and (FileBytes[P + 2] = $C3) and (FileBytes[P + 3] = $04) and (FileBytes[P + 4] = $53) and (FileBytes[P + 5] = $68) and
          (FileBytes[P + 10] = $56) and (FileBytes[P - 5] = $68) then
        begin
          StubU := LE32(FileBytes, P - 4);
          StubC := LE32(FileBytes, P + 6);
          Break;
        end;
      AddStart(StubDataOff);
    end;
  end;
  // A header "UPX!" somewhere in the file is not enough: a program that only carries a UPX packed block (a resource, an appended file) has one too, and its block would be read in
  // place of the program. The file is packed with UPX when the entry point is a loader of UPX, or the first section is empty on disk (UPX0, the target of the unpacking), or a
  // section is named UPX0 or UPX1 (a dump that was made after the unpacking keeps the names; the block in it is the same).
  if HaveHeader and not (IsLoaderAt(StubAt) or ((Secs[0].RawSize = 0) and (Secs[0].VSize > $1000))) then
  begin
    P := -1;
    for I := 0 to NSec - 1 do
      if (Secs[I].Name = 'UPX0') or (Secs[I].Name = 'UPX1') then P := I;
    if P < 0 then
    begin
      Info.Note := 'UPX: the header "UPX!" is in the file, but the file is not packed (the entry point is not the loader of UPX, the first section has data, no section is named UPX0 or UPX1): the block belongs to something the program carries';
      Exit(False);
    end;
  end;
  if HaveHeader then
  begin
    HdrSize := 32;
    Info.Version := FileBytes[B + 4];
    Info.Format := FileBytes[B + 5];
    Info.Method := FileBytes[B + 6];
    Info.ULen := Integer(LE32(FileBytes, B + 16));
    Info.CLen := Integer(LE32(FileBytes, B + 20));
    Info.Filter := FileBytes[B + 28];
    if Info.ULen > 256 * 1024 * 1024 then
    begin
      Info.Note := 'UPX: the length of the unpacked data in the header is not plausible';
      Exit(False);
    end;
    // the compressed data follow the header, or (in files where the header was moved) start at the start of the second section
    AddStart(B + HdrSize);
  end;
  if (NSec > 1) and (Secs[1].Raw > 0) then AddStart(Integer(Secs[1].Raw));
  if Secs[K].Raw > 0 then AddStart(Integer(Secs[K].Raw));
  Plain := nil;
  if HaveHeader then
  begin
    Method := Info.Method and 255;
    case Method of
      2, 5, 8:
        for I := 0 to High(Starts) do
        begin
          Produced := UpxNrv2Decode(FileBytes, Starts[I], Length(FileBytes) - Starts[I], Method, Info.ULen, Plain);
          if Produced = Info.ULen then Break;
        end;
      14:
        for I := 0 to High(Starts) do
        begin
          if Starts[I] + 2 > Length(FileBytes) then Continue;
          // two bytes: ((lc + lp) shl 3) or pb, then (lp shl 4) or lc; the range coder data follow
          Pb := FileBytes[Starts[I]] and 7;
          Lp := FileBytes[Starts[I] + 1] shr 4;
          Lc := FileBytes[Starts[I] + 1] and 15;
          if (Pb >= 5) or (Lp >= 5) or (Lc >= 9) or ((FileBytes[Starts[I]] shr 3) <> Lc + Lp) then Continue;
          // the decoder stops when its input is used up; the range coder reads a little beyond the end of the data, so it gets some bytes more
          Avail := Info.CLen - 2 + 16;
          if Starts[I] + 2 + Avail > Length(FileBytes) then Avail := Length(FileBytes) - Starts[I] - 2;
          Produced := LzmaDecodeRaw(FileBytes, Starts[I] + 2, Avail, Lc, Lp, Pb, Info.ULen, Plain, Consumed);
          if Produced = Info.ULen then Break;
        end;
    else
      Info.Note := Format('UPX: the method %d is not supported (supported: NRV2B 2, NRV2D 5, NRV2E 8, LZMA 14)', [Method]);
      Exit(False);
    end;
    if (Plain = nil) or (Produced <> Info.ULen) then
    begin
      Info.Note := Format('UPX: the data of method %d could not be decoded to %d bytes (the compressed data were changed, or the file is not an ordinary UPX file)', [Method, Info.ULen]);
      Exit(False);
    end;
  end
  else
  begin
    // no valid header (a packed file whose "UPX!" header was removed or overwritten): the data start at the second section; the NRV streams end with a marker, which
    // tells the right variant and the length
    Guess := Integer(Secs[K].VSize) + 2 * 1024 * 1024;
    // with the loader found, the unpacked data cannot be longer than the image from where they start
    if FromStub and (LE32(FileBytes, Opt + 56) > Info.RvaBase) and (Integer(LE32(FileBytes, Opt + 56) - Info.RvaBase) > Guess) then
      Guess := Integer(LE32(FileBytes, Opt + 56) - Info.RvaBase);
    if Guess > 256 * 1024 * 1024 then Guess := 256 * 1024 * 1024;
    // LZMA: the loader names both sizes; the same two property bytes as with the header, then the range coder data. Right when exactly u_len bytes come out.
    if FromStub and (StubU >= 4096) and (StubU <= 256 * 1024 * 1024) and (StubC > 2) and (Int64(StubDataOff) + 2 < Length(FileBytes)) then
    begin
      Pb := FileBytes[StubDataOff] and 7;
      Lp := FileBytes[StubDataOff + 1] shr 4;
      Lc := FileBytes[StubDataOff + 1] and 15;
      if (Pb < 5) and (Lp < 5) and (Lc < 9) and ((FileBytes[StubDataOff] shr 3) = Lc + Lp) then
      begin
        Avail := Integer(StubC) - 2 + 16;
        if StubDataOff + 2 + Avail > Length(FileBytes) then Avail := Length(FileBytes) - StubDataOff - 2;
        Produced := LzmaDecodeRaw(FileBytes, StubDataOff + 2, Avail, Lc, Lp, Pb, Integer(StubU), Plain, Consumed);
        if Produced = Integer(StubU) then
          Method := 14
        else
          Plain := nil;
      end;
    end;
    for I := 0 to High(Starts) do
    begin
      if Method <> 0 then Break;
      for J in [2, 5, 8] do
      begin
        Produced := UpxNrv2Decode(FileBytes, Starts[I], Length(FileBytes) - Starts[I], J, Guess, Plain);
        if Produced >= 4096 then
        begin
          Method := J;
          Break;
        end;
      end;
      if Method <> 0 then Break;
    end;
    if Method = 0 then
    begin
      Info.Note := 'UPX: no valid header "UPX!" was found, and the data could not be decoded without it (the file may not be packed with UPX, or uses LZMA)';
      Exit(False);
    end;
    SetLength(Plain, Produced);
    Info.Method := Method;
    Info.ULen := Produced;
    Info.CLen := Integer(StubC);
  end;
  if HaveHeader and (Info.Filter = $26) and (Length(Plain) > 0) then
  begin
    I := UpxOriginalCodeSize(Plain);
    if I > 0 then UpxUnfilterCalls(Plain, I, FileBytes[B + 29]);
  end
  else if (not HaveHeader) and (Length(Plain) > 0) then
  begin
    // no header, so no filter number and no marker byte: the marker is the byte that follows most E8 in the code (filtered code: more than 60 percent of them, natural
    // code: the low byte of an offset, about 1 percent for the most common value)
    I := UpxOriginalCodeSize(Plain);
    if I > 0 then
    begin
      FillChar(Count, SizeOf(Count), 0);
      Total := 0;
      for J := 0 to I - 6 do
        if Plain[J] = $E8 then
        begin
          Inc(Count[Plain[J + 1]]);
          Inc(Total);
        end;
      Best := 0;
      for J := 1 to 255 do
        if Count[J] > Count[Best] then Best := J;
      if (Total >= 50) and (Count[Best] * 10 > Total * 6) then
      begin
        UpxUnfilterCalls(Plain, I, Byte(Best));
        Info.Filter := $26;
      end;
    end;
  end;
  Info.Data := Plain;
  SetLength(Info.Image, Integer(Info.RvaBase) + Length(Plain));
  if Length(Plain) > 0 then
    Move(Plain[0], Info.Image[Integer(Info.RvaBase)], Length(Plain));
  Info.Ok := True;
  if HaveHeader then
    Info.Note := Format('UPX %d (format %d, method %d, filter 0x%x): %d bytes of compressed data give %d bytes, image from RVA 0x%x',
      [Info.Version, Info.Format, Method, Info.Filter, Info.CLen, Info.ULen, Info.RvaBase])
  else if FromStub and (Method = 14) then
    Info.Note := Format('UPX without its header and without the names of the sections (found by the loader at the entry point; method 14, LZMA): %d bytes of compressed data give %d bytes, image from RVA 0x%x',
      [Info.CLen, Info.ULen, Info.RvaBase])
  else
    Info.Note := Format('UPX without its header (method %d found by the end marker): %d bytes unpacked, image from RVA 0x%x', [Method, Info.ULen, Info.RvaBase]);
  Exit(True);
end;

end.
