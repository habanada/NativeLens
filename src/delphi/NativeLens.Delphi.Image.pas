// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Image;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary;

type
  // the container the image came from; sections, addresses, code flags and the base mean the same for all of them
  TDelphiContainer = (dcPE, dcELF, dcMachO);

  TDelphiSection = record
    RVA, Flags: Cardinal;
    Raw: TDelphiSpan;
    VirtualEnd: UInt64;
  end;

  TDelphiImage = class
  private
    FBytes: TBytes;
    FSections: TArray<TDelphiSection>;
    FImageBase: UInt64;
    FExportRVA, FExportSize: Cardinal;
    FImportRVA, FImportSize: Cardinal;
    FResourceRVA, FResourceSize: Cardinal;
    FExceptionRVA, FExceptionSize: Cardinal;
    FWidth: Integer;
    FMappedLayout: Boolean;
    FOverlapOffset: NativeInt;
    FTimestamp: Cardinal;
    FTimestampOffset: NativeInt;
    FPackerMarker: string;
    FContainer: TDelphiContainer;
    FEntryRVA: Cardinal;
    FMachine: Cardinal;
    FRelocationsApplied: Integer;
    FBaseRelocRVA, FBaseRelocSize: Cardinal;
    FRelocRVAs: TArray<Cardinal>;
    procedure LoadBaseRelocations;
    procedure Parse(const Bytes: TBytes; MappedLayout: Boolean; LoadedBase: UInt64);
    procedure ParsePE(const Bytes: TBytes; MappedLayout: Boolean; LoadedBase: UInt64);
    procedure ParseELF(const Bytes: TBytes);
    procedure ParseMachO(const Bytes: TBytes);
    procedure AddSection(RVA, VirtualLen: UInt64; RawAt, RawLen: UInt64; Flags: Cardinal);
    procedure FinishSections(TableOffset: NativeInt);
    function FileOffsetOfVA(VA: UInt64; out Offset: NativeInt): Boolean;
    procedure NormalizeSections;
    function FindSection(RVA: Cardinal): Integer;
    function GetSection(Index: Integer): TDelphiSection;
    function GetSectionCount: Integer;
  public
    constructor Create(const Bytes: TBytes);
    // Complete contiguous mapped module. Byte index equals RVA; includes PE headers.
    constructor CreateMapped(const Bytes: TBytes; LoadedBase: UInt64);
    // A capture without a usable PE header (the header page was not readable, or it was never part of the capture): the whole capture is one section that
    // is taken as code and data, Width (4 or 8) is the size of a pointer. Section borders and the data directories are unknown then.
    constructor CreateHeaderless(const Bytes: TBytes; LoadedBase: UInt64; Width: Integer);
    property MappedLayout: Boolean read FMappedLayout;
    function Map(RVA: Cardinal; Count: NativeInt; out Span: TDelphiSpan): Boolean;
    function Tail(RVA: Cardinal; out Span: TDelphiSpan): Boolean;
    function VAToRVA(VA: UInt64; out RVA: Cardinal): Boolean;
    function IsCode(RVA: Cardinal): Boolean;
    // the index of the section that holds the address, -1 if none
    function SectionIndexOfRVA(RVA: Cardinal): Integer;
    property Bytes: TBytes read FBytes;
    property SectionCount: Integer read GetSectionCount;
    property Sections[Index: Integer]: TDelphiSection read GetSection;
    property ImageBase: UInt64 read FImageBase;
    property ExportRVA: Cardinal read FExportRVA;
    property ExportSize: Cardinal read FExportSize;
    property ImportRVA: Cardinal read FImportRVA;
    property ImportSize: Cardinal read FImportSize;
    property ResourceRVA: Cardinal read FResourceRVA;
    property ResourceSize: Cardinal read FResourceSize;
    // the exception directory of a 64 bit PE file: RUNTIME_FUNCTION entries (begin, end, unwind), one per routine with a frame
    property ExceptionRVA: Cardinal read FExceptionRVA;
    property ExceptionSize: Cardinal read FExceptionSize;
    // Sections enumerates uniquely mapped ranges after overlap recovery.
    property OverlapOffset: NativeInt read FOverlapOffset;
    property Timestamp: Cardinal read FTimestamp;
    property TimestampOffset: NativeInt read FTimestampOffset;
    property PackerSectionMarker: string read FPackerMarker;
    property Width: Integer read FWidth;
    property Container: TDelphiContainer read FContainer;
    // the machine of the container: PE machine, ELF e_machine, Mach-O cputype
    property Machine: Cardinal read FMachine;
    // the entry point of the program (RVA); 0 if there is none
    property EntryRVA: Cardinal read FEntryRVA;
    // ELF RELATIVE relocations and Mach-O chained fixups that were written into the copy of the bytes (so that pointers in data are addresses)
    property RelocationsApplied: Integer read FRelocationsApplied;
    // PE: the places that the linker marked as addresses (base relocation table, types HIGHLOW and DIR64), in ascending order. The bytes are not changed.
    property BaseRelocations: TArray<Cardinal> read FRelocRVAs;
    function IsRelocated(RVA: Cardinal): Boolean;
  end;

implementation

constructor TDelphiImage.CreateHeaderless(const Bytes: TBytes; LoadedBase: UInt64; Width: Integer);
begin
  inherited Create;
  if (LoadedBase = 0) or (Length(Bytes) = 0) or ((Width <> 4) and (Width <> 8)) or (LoadedBase > High(UInt64) - UInt64(Length(Bytes))) or
     ((Width = 4) and (LoadedBase + UInt64(Length(Bytes)) > UInt64($100000000))) then
    raise EDelphiRead.CreateAt(diMalformed, 0, 'A headerless capture needs a load address and a pointer width');
  FMappedLayout := True;
  FBytes := Bytes;
  FContainer := dcPE;
  FWidth := Width;
  FImageBase := LoadedBase;
  FOverlapOffset := -1;
  if Width = 4 then FMachine := $014C else FMachine := $8664;
  AddSection(0, Length(Bytes), 0, Length(Bytes), $E0000020);
end;

procedure TDelphiImage.Parse(const Bytes: TBytes; MappedLayout: Boolean; LoadedBase: UInt64);
begin
  if MappedLayout or (Length(Bytes) < 4) then
    ParsePE(Bytes, MappedLayout, LoadedBase)
  else if ReadLE(Bytes, 0, 4) = $464C457F then
    ParseELF(Bytes)
  else if (ReadLE(Bytes, 0, 4) = $FEEDFACF) or (ReadLE(Bytes, 0, 4) = $BEBAFECA) then
    ParseMachO(Bytes)
  else
    ParsePE(Bytes, False, 0);
end;

constructor TDelphiImage.Create(const Bytes: TBytes);
begin
  inherited Create;
  Parse(Bytes, False, 0);
end;

constructor TDelphiImage.CreateMapped(const Bytes: TBytes; LoadedBase: UInt64);
begin
  inherited Create;
  Parse(Bytes, True, LoadedBase);
end;

procedure TDelphiImage.ParsePE(const Bytes: TBytes; MappedLayout: Boolean; LoadedBase: UInt64);
var
  PE, Opt, TableAt, P: NativeInt;
  Machine, Count, OptSize, Magic, DirAt: Integer;
  L, R, InsertAt: Integer;
  S: TDelphiSection;
  Name: string;
  N, RawAt, RawLen, VirtualLen: UInt64;
begin
  FMappedLayout := MappedLayout;
  FBytes := Bytes;
  FContainer := dcPE;
  if (Length(Bytes) < 64) or (ReadLE(Bytes, 0, 2) <> $5A4D) then
    raise EDelphiRead.CreateAt(diMalformed, 0, 'Missing DOS header');
  N := ReadLE(Bytes, $3C, 4);
  if N > UInt64(Length(Bytes) - 24) then
    raise EDelphiRead.CreateAt(diTruncated, $3C, 'PE header outside input');
  PE := NativeInt(N);
  if ReadLE(Bytes, PE, 4) <> $4550 then
    raise EDelphiRead.CreateAt(diMalformed, PE, 'Missing PE signature');
  FTimestampOffset := PE + 8;
  FTimestamp := Cardinal(ReadLE(Bytes, FTimestampOffset, 4));
  FOverlapOffset := -1;
  Machine := Integer(ReadLE(Bytes, PE + 4, 2));
  FMachine := Cardinal(Machine);
  FEntryRVA := Cardinal(ReadLE(Bytes, PE + 24 + 16, 4));
  Count := Integer(ReadLE(Bytes, PE + 6, 2));
  OptSize := Integer(ReadLE(Bytes, PE + 20, 2));
  Opt := PE + 24;
  if (OptSize < 2) or not Fits(Opt, OptSize, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, Opt, 'Optional header outside input');
  Magic := Integer(ReadLE(Bytes, Opt, 2));
  if (Machine = $014C) and (Magic = $010B) then
  begin
    FWidth := 4;
    DirAt := 96;
  end
  else if (Machine = $8664) and (Magic = $020B) then
  begin
    FWidth := 8;
    DirAt := 112;
  end
  else
    raise EDelphiRead.CreateAt(diUnsupported, Opt, 'Expected Windows x86 PE32 or x64 PE32+');
  if OptSize < DirAt then
    raise EDelphiRead.CreateAt(diTruncated, Opt, 'Incomplete optional header');
  FImageBase := ReadLE(Bytes, Opt + 32 - FWidth, FWidth);
  if FMappedLayout then
  begin
    // a capture that is shorter than the image (pages that could not be read, a cut-off dump) is accepted; what is missing is not there
    if (ReadLE(Bytes, Opt + 56, 4) < UInt64(Length(Bytes))) or
      (LoadedBase = 0) or (LoadedBase > High(UInt64) - UInt64(Length(Bytes))) or
      ((FWidth = 4) and (LoadedBase + UInt64(Length(Bytes)) > UInt64($100000000))) then
      raise EDelphiRead.CreateAt(diMalformed, Opt + 56, 'Expected complete mapped module and valid loaded base');
    FImageBase := LoadedBase;
  end;
  if ReadLE(Bytes, Opt + DirAt - 4, 4) >= 1 then
  begin
    if OptSize < DirAt + 8 then
      raise EDelphiRead.CreateAt(diTruncated, Opt + DirAt, 'Incomplete export directory entry');
    FExportRVA := Cardinal(ReadLE(Bytes, Opt + DirAt, 4));
    FExportSize := Cardinal(ReadLE(Bytes, Opt + DirAt + 4, 4));
  end;
  if ReadLE(Bytes, Opt + DirAt - 4, 4) >= 2 then
  begin
    if OptSize < DirAt + 16 then
      raise EDelphiRead.CreateAt(diTruncated, Opt + DirAt, 'Incomplete import directory entry');
    FImportRVA := Cardinal(ReadLE(Bytes, Opt + DirAt + 8, 4));
    FImportSize := Cardinal(ReadLE(Bytes, Opt + DirAt + 12, 4));
  end;
  if ReadLE(Bytes, Opt + DirAt - 4, 4) > 2 then
  begin
    if OptSize < DirAt + 24 then
      raise EDelphiRead.CreateAt(diTruncated, Opt + DirAt, 'Incomplete resource directory entry');
    FResourceRVA := Cardinal(ReadLE(Bytes, Opt + DirAt + 16, 4));
    FResourceSize := Cardinal(ReadLE(Bytes, Opt + DirAt + 20, 4));
  end;
  if (ReadLE(Bytes, Opt + DirAt - 4, 4) > 3) and (OptSize >= DirAt + 32) then
  begin
    FExceptionRVA := Cardinal(ReadLE(Bytes, Opt + DirAt + 24, 4));
    FExceptionSize := Cardinal(ReadLE(Bytes, Opt + DirAt + 28, 4));
  end;
  if (ReadLE(Bytes, Opt + DirAt - 4, 4) > 5) and (OptSize >= DirAt + 48) then
  begin
    FBaseRelocRVA := Cardinal(ReadLE(Bytes, Opt + DirAt + 40, 4));
    FBaseRelocSize := Cardinal(ReadLE(Bytes, Opt + DirAt + 44, 4));
  end;
  TableAt := Opt + OptSize;
  if (Count = 0) or (Count > 96) then
    raise EDelphiRead.CreateAt(diMalformed, PE + 6, 'Invalid PE section count');
  if not Fits(TableAt, Count * 40, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, TableAt, 'Incomplete section table');
  SetLength(FSections, Count);
  R := 0;
  for L := 0 to Count - 1 do
  begin
    P := TableAt + L * 40;
    Name := LowerCase(TrimRight(ByteText(Bytes, TDelphiSpan.At(P, 8))));
    if Pos(#0, Name) > 0 then SetLength(Name, Pos(#0, Name) - 1);
    if (Name = 'upx0') or (Name = 'upx1') or (Name = '.petite') or (Name = 'petite') then
      FPackerMarker := Name;
    VirtualLen := ReadLE(Bytes, P + 8, 4);
    S.RVA := Cardinal(ReadLE(Bytes, P + 12, 4));
    RawLen := ReadLE(Bytes, P + 16, 4);
    RawAt := ReadLE(Bytes, P + 20, 4);
    S.Flags := Cardinal(ReadLE(Bytes, P + 36, 4));
    if VirtualLen = 0 then
      VirtualLen := RawLen;
    S.VirtualEnd := UInt64(S.RVA) + VirtualLen;
    if S.VirtualEnd > UInt64($100000000) then
      raise EDelphiRead.CreateAt(diMalformed, P, 'Section crosses RVA address space');
    if FMappedLayout then
    begin
      if S.VirtualEnd > UInt64(Length(Bytes)) then
      begin
        // the capture ends inside the section or in front of it: only what is there counts
        if UInt64(S.RVA) >= UInt64(Length(Bytes)) then Continue;
        VirtualLen := UInt64(Length(Bytes)) - UInt64(S.RVA);
        S.VirtualEnd := UInt64(S.RVA) + VirtualLen;
      end;
      RawAt := S.RVA;
      RawLen := VirtualLen;
    end;
    S.Raw := TDelphiSpan.At(0, 0);
    if (RawLen > 0) and (RawAt < UInt64(Length(Bytes))) then
    begin
      if RawLen > UInt64(Length(Bytes)) - RawAt then
        RawLen := UInt64(Length(Bytes)) - RawAt;
      if RawLen > VirtualLen then
        RawLen := VirtualLen;
      S.Raw := TDelphiSpan.At(NativeInt(RawAt), NativeInt(RawLen));
    end;
    if VirtualLen = 0 then
      Continue;
    InsertAt := R;
    while (InsertAt > 0) and (FSections[InsertAt - 1].RVA > S.RVA) do
    begin
      FSections[InsertAt] := FSections[InsertAt - 1];
      Dec(InsertAt);
    end;
    FSections[InsertAt] := S;
    Inc(R);
  end;
  SetLength(FSections, R);
  // a dump of a running program can carry no "executable" flag on any section (the dumper wrote the sections as data): the section with the entry point is code
  InsertAt := -1;
  for L := 0 to High(FSections) do
    if (FSections[L].Flags and $20000000) <> 0 then
      InsertAt := L;
  if InsertAt < 0 then
    for L := 0 to High(FSections) do
      if (FEntryRVA >= FSections[L].RVA) and (UInt64(FEntryRVA) < FSections[L].VirtualEnd) then
        FSections[L].Flags := FSections[L].Flags or $20000020;
  for L := 1 to High(FSections) do
    if FSections[L - 1].VirtualEnd > FSections[L].RVA then
    begin
      FOverlapOffset := TableAt;
      NormalizeSections;
      Break;
    end;
  LoadBaseRelocations;
end;

// the base relocation table of a PE file: blocks of a page address, a size and 16 bit entries (type in the top 4 bits, offset in the page in the low 12)
procedure TDelphiImage.LoadBaseRelocations;
var
  Span: TDelphiSpan;
  At, BlockEnd, Total: NativeInt;
  Page, BlockSize: Cardinal;
  Entry: Integer;
  Kind: Integer;
  Count: Integer;
begin
  FRelocRVAs := nil;
  if (FBaseRelocRVA = 0) or (FBaseRelocSize < 8) or (FBaseRelocSize > 64 * 1024 * 1024) or not Tail(FBaseRelocRVA, Span) then Exit;
  Total := Span.Size;
  if Total > NativeInt(FBaseRelocSize) then Total := NativeInt(FBaseRelocSize);
  At := 0;
  Count := 0;
  SetLength(FRelocRVAs, 4096);
  while At + 8 <= Total do
  begin
    Page := Cardinal(ReadLE(FBytes, Span.Offset + At, 4));
    BlockSize := Cardinal(ReadLE(FBytes, Span.Offset + At + 4, 4));
    // compare unsigned: NativeInt(BlockSize) is negative in 32 bit for a size of $80000000 and more
    if (BlockSize < 8) or (UInt64(BlockSize) > UInt64(Total - At)) then Break;
    BlockEnd := At + NativeInt(BlockSize);
    Inc(At, 8);
    while At + 2 <= BlockEnd do
    begin
      Entry := Integer(ReadLE(FBytes, Span.Offset + At, 2));
      Kind := Entry shr 12;
      if (Kind = 3) or (Kind = 10) then
      begin
        if Count = Length(FRelocRVAs) then SetLength(FRelocRVAs, Count * 2);
        FRelocRVAs[Count] := Page + Cardinal(Entry and $FFF);
        Inc(Count);
      end;
      Inc(At, 2);
    end;
    At := BlockEnd;
  end;
  SetLength(FRelocRVAs, Count);
end;

function TDelphiImage.IsRelocated(RVA: Cardinal): Boolean;
var
  Lo, Hi, Mid: Integer;
begin
  Result := False;
  Lo := 0;
  Hi := Length(FRelocRVAs) - 1;
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if FRelocRVAs[Mid] = RVA then Exit(True);
    if FRelocRVAs[Mid] < RVA then Lo := Mid + 1 else Hi := Mid - 1;
  end;
end;

procedure TDelphiImage.AddSection(RVA, VirtualLen: UInt64; RawAt, RawLen: UInt64; Flags: Cardinal);
var
  S: TDelphiSection;
  InsertAt: Integer;
begin
  if (VirtualLen = 0) or (RVA + VirtualLen > UInt64($100000000)) then Exit;
  S.RVA := Cardinal(RVA);
  S.Flags := Flags;
  S.VirtualEnd := RVA + VirtualLen;
  S.Raw := TDelphiSpan.At(0, 0);
  if (RawLen > 0) and (RawAt < UInt64(Length(FBytes))) then
  begin
    if RawLen > UInt64(Length(FBytes)) - RawAt then RawLen := UInt64(Length(FBytes)) - RawAt;
    if RawLen > VirtualLen then RawLen := VirtualLen;
    S.Raw := TDelphiSpan.At(NativeInt(RawAt), NativeInt(RawLen));
  end;
  SetLength(FSections, Length(FSections) + 1);
  InsertAt := High(FSections);
  while (InsertAt > 0) and (FSections[InsertAt - 1].RVA > S.RVA) do
  begin
    FSections[InsertAt] := FSections[InsertAt - 1];
    Dec(InsertAt);
  end;
  FSections[InsertAt] := S;
end;

procedure TDelphiImage.FinishSections(TableOffset: NativeInt);
var
  L: Integer;
begin
  for L := 1 to High(FSections) do
    if FSections[L - 1].VirtualEnd > FSections[L].RVA then
    begin
      FOverlapOffset := TableOffset;
      NormalizeSections;
      Break;
    end;
end;

// the file offset of an address, with the sections as they are now
function TDelphiImage.FileOffsetOfVA(VA: UInt64; out Offset: NativeInt): Boolean;
var
  Span: TDelphiSpan;
begin
  Offset := 0;
  Result := (VA >= FImageBase) and (VA - FImageBase <= High(Cardinal)) and Tail(Cardinal(VA - FImageBase), Span);
  if Result then Offset := Span.Offset;
end;

// ELF (Linux, Delphi 12 Linux64; 32 and 64 bit, little endian). The sections that are loaded give the sections of the image; without a section table
// the loadable segments do. Pointers in data are relocated by RELA entries of the RELATIVE kind: the addend is the address, written into a copy of the bytes.
procedure TDelphiImage.ParseELF(const Bytes: TBytes);
var
  Cls: Integer;
  PhOff, ShOff, At: UInt64;
  PhSize, PhNum, ShSize, ShNum, I, J: Integer;
  PType, PFlags, ShType, ShFlagsLo, RType, Flags: Cardinal;
  PVA, POff, PFile, PMem, SAddr, SOff, SSize, SFlags, Lowest: UInt64;
  Loads, EntrySize, Applied: Integer;
  RelaVA, RelaSize, DynOff, DynSize, Tag, Val: UInt64;
  RelOff, WriteAt: NativeInt;
  Work: TBytes;
  Alloc: Boolean;
  LoadVA, LoadOff, LoadSize: array of UInt64;

  // the file offset of an address through the loadable segments (the relocation table is not always inside a section)
  function LoadToFile(VA: UInt64; out Offset: NativeInt): Boolean;
  var
    N: Integer;
  begin
    Offset := 0;
    Result := False;
    for N := 0 to High(LoadVA) do
      if (VA >= LoadVA[N]) and (VA - LoadVA[N] < LoadSize[N]) then
      begin
        Offset := NativeInt(LoadOff[N] + (VA - LoadVA[N]));
        Exit(True);
      end;
  end;

begin
  FContainer := dcELF;
  FBytes := Bytes;
  FOverlapOffset := -1;
  if (Length(Bytes) < 64) or (Bytes[5] <> 1) or not (Bytes[4] in [1, 2]) then
    raise EDelphiRead.CreateAt(diUnsupported, 4, 'Only little endian ELF32 and ELF64 are supported');
  Cls := Bytes[4];
  if Cls = 2 then FWidth := 8 else FWidth := 4;
  FMachine := Cardinal(ReadLE(Bytes, 18, 2));
  if Cls = 2 then
  begin
    PhOff := ReadLE(Bytes, $20, 8);
    ShOff := ReadLE(Bytes, $28, 8);
    PhSize := Integer(ReadLE(Bytes, $36, 2));
    PhNum := Integer(ReadLE(Bytes, $38, 2));
    ShSize := Integer(ReadLE(Bytes, $3A, 2));
    ShNum := Integer(ReadLE(Bytes, $3C, 2));
  end
  else
  begin
    PhOff := ReadLE(Bytes, $1C, 4);
    ShOff := ReadLE(Bytes, $20, 4);
    PhSize := Integer(ReadLE(Bytes, $2A, 2));
    PhNum := Integer(ReadLE(Bytes, $2C, 2));
    ShSize := Integer(ReadLE(Bytes, $2E, 2));
    ShNum := Integer(ReadLE(Bytes, $30, 2));
  end;
  if (PhNum = 0) or (PhNum > 256) or (PhSize < 32) or (PhOff > UInt64(Length(Bytes))) or not Fits(NativeInt(PhOff), PhNum * PhSize, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diMalformed, 0, 'Invalid ELF program header table');
  // the base is the lowest address of a loadable segment, rounded down to a page
  Lowest := High(UInt64);
  Loads := 0;
  for I := 0 to PhNum - 1 do
  begin
    At := PhOff + UInt64(I * PhSize);
    if Cardinal(ReadLE(Bytes, NativeInt(At), 4)) <> 1 then Continue;
    if Cls = 2 then
    begin
      PVA := ReadLE(Bytes, NativeInt(At) + 16, 8);
      POff := ReadLE(Bytes, NativeInt(At) + 8, 8);
      PFile := ReadLE(Bytes, NativeInt(At) + 32, 8);
    end
    else
    begin
      PVA := ReadLE(Bytes, NativeInt(At) + 8, 4);
      POff := ReadLE(Bytes, NativeInt(At) + 4, 4);
      PFile := ReadLE(Bytes, NativeInt(At) + 16, 4);
    end;
    if PVA < Lowest then Lowest := PVA;
    SetLength(LoadVA, Loads + 1);
    SetLength(LoadOff, Loads + 1);
    SetLength(LoadSize, Loads + 1);
    LoadVA[Loads] := PVA;
    LoadOff[Loads] := POff;
    LoadSize[Loads] := PFile;
    Inc(Loads);
  end;
  if Loads = 0 then
    raise EDelphiRead.CreateAt(diMalformed, NativeInt(PhOff), 'ELF without loadable segment');
  FImageBase := Lowest and not UInt64($FFF);
  FEntryRVA := Cardinal(ReadLE(Bytes, $18, FWidth) - FImageBase);
  // the sections from the section table if it is there and plausible
  if (ShNum > 0) and (ShNum < 512) and (ShSize >= 40) and (ShOff < UInt64(Length(Bytes))) and Fits(NativeInt(ShOff), ShNum * ShSize, Length(Bytes)) then
    for I := 0 to ShNum - 1 do
    begin
      At := ShOff + UInt64(I * ShSize);
      ShType := Cardinal(ReadLE(Bytes, NativeInt(At) + 4, 4));
      if Cls = 2 then
      begin
        SFlags := ReadLE(Bytes, NativeInt(At) + 8, 8);
        SAddr := ReadLE(Bytes, NativeInt(At) + 16, 8);
        SOff := ReadLE(Bytes, NativeInt(At) + 24, 8);
        SSize := ReadLE(Bytes, NativeInt(At) + 32, 8);
      end
      else
      begin
        SFlags := ReadLE(Bytes, NativeInt(At) + 8, 4);
        SAddr := ReadLE(Bytes, NativeInt(At) + 12, 4);
        SOff := ReadLE(Bytes, NativeInt(At) + 16, 4);
        SSize := ReadLE(Bytes, NativeInt(At) + 20, 4);
      end;
      ShFlagsLo := Cardinal(SFlags and $FFFFFFFF);
      Alloc := (ShFlagsLo and 2) <> 0;
      // thread-local NOBITS sections overlap the others in the address space
      if (not Alloc) or (SSize = 0) or (SAddr < FImageBase) or (((ShFlagsLo and $400) <> 0) and (ShType = 8)) then Continue;
      Flags := 0;
      if (ShFlagsLo and 4) <> 0 then Flags := Flags or $20000000;
      if (ShFlagsLo and 1) <> 0 then Flags := Flags or $80000000;
      if ShType = 8 then AddSection(SAddr - FImageBase, SSize, 0, 0, Flags)
      else AddSection(SAddr - FImageBase, SSize, SOff, SSize, Flags);
    end;
  if Length(FSections) = 0 then
    for I := 0 to PhNum - 1 do
    begin
      At := PhOff + UInt64(I * PhSize);
      if Cardinal(ReadLE(Bytes, NativeInt(At), 4)) <> 1 then Continue;
      if Cls = 2 then
      begin
        PFlags := Cardinal(ReadLE(Bytes, NativeInt(At) + 4, 4));
        POff := ReadLE(Bytes, NativeInt(At) + 8, 8);
        PVA := ReadLE(Bytes, NativeInt(At) + 16, 8);
        PFile := ReadLE(Bytes, NativeInt(At) + 32, 8);
        PMem := ReadLE(Bytes, NativeInt(At) + 40, 8);
      end
      else
      begin
        POff := ReadLE(Bytes, NativeInt(At) + 4, 4);
        PVA := ReadLE(Bytes, NativeInt(At) + 8, 4);
        PFile := ReadLE(Bytes, NativeInt(At) + 16, 4);
        PMem := ReadLE(Bytes, NativeInt(At) + 20, 4);
        PFlags := Cardinal(ReadLE(Bytes, NativeInt(At) + 24, 4));
      end;
      Flags := 0;
      if (PFlags and 1) <> 0 then Flags := Flags or $20000000;
      AddSection(PVA - FImageBase, PMem, POff, PFile, Flags);
    end;
  if Length(FSections) = 0 then
    raise EDelphiRead.CreateAt(diMalformed, NativeInt(PhOff), 'ELF without loaded sections');
  FinishSections(NativeInt(PhOff));
  // RELATIVE relocations from the dynamic section (DT_RELA 7, DT_RELASZ 8, DT_RELAENT 9); the addend is the address
  RelaVA := 0;
  RelaSize := 0;
  EntrySize := 0;
  DynOff := 0;
  DynSize := 0;
  for I := 0 to PhNum - 1 do
  begin
    At := PhOff + UInt64(I * PhSize);
    if Cardinal(ReadLE(Bytes, NativeInt(At), 4)) <> 2 then Continue;
    if Cls = 2 then
    begin
      DynOff := ReadLE(Bytes, NativeInt(At) + 8, 8);
      DynSize := ReadLE(Bytes, NativeInt(At) + 32, 8);
    end
    else
    begin
      DynOff := ReadLE(Bytes, NativeInt(At) + 4, 4);
      DynSize := ReadLE(Bytes, NativeInt(At) + 16, 4);
    end;
  end;
  if (DynSize > 0) and (DynOff < UInt64(Length(Bytes))) and Fits(NativeInt(DynOff), NativeInt(DynSize), Length(Bytes)) then
  begin
    J := 0;
    while UInt64(J + 1) * UInt64(2 * FWidth) <= DynSize do
    begin
      Tag := ReadLE(Bytes, NativeInt(DynOff) + J * 2 * FWidth, FWidth);
      Val := ReadLE(Bytes, NativeInt(DynOff) + J * 2 * FWidth + FWidth, FWidth);
      if Tag = 0 then Break;
      if Tag = 7 then RelaVA := Val
      else if Tag = 8 then RelaSize := Val
      else if Tag = 9 then EntrySize := Integer(Val);
      Inc(J);
    end;
  end;
  Applied := 0;
  if (RelaVA <> 0) and (RelaSize > 0) then
  begin
    if EntrySize = 0 then EntrySize := 3 * FWidth;
    if LoadToFile(RelaVA, RelOff) and (EntrySize >= 3 * FWidth) and (RelaSize < UInt64(Length(Bytes))) and Fits(RelOff, NativeInt(RelaSize), Length(Bytes)) then
    begin
      Work := Copy(Bytes, 0, Length(Bytes));
      for J := 0 to Integer(RelaSize div UInt64(EntrySize)) - 1 do
      begin
        At := UInt64(RelOff) + UInt64(J * EntrySize);
        SAddr := ReadLE(Bytes, NativeInt(At), FWidth);
        SOff := ReadLE(Bytes, NativeInt(At) + FWidth, FWidth);
        SSize := ReadLE(Bytes, NativeInt(At) + 2 * FWidth, FWidth);
        if FWidth = 8 then RType := Cardinal(SOff and $FFFFFFFF) else RType := Cardinal(SOff and $FF);
        // R_X86_64_RELATIVE 8, R_AARCH64_RELATIVE 1027, R_386_RELATIVE 8, R_ARM_RELATIVE 23
        if ((FMachine = 62) and (RType = 8)) or ((FMachine = 183) and (RType = 1027)) or ((FMachine = 3) and (RType = 8)) or ((FMachine = 40) and (RType = 23)) then
          if LoadToFile(SAddr, WriteAt) and Fits(WriteAt, FWidth, Length(Work)) then
          begin
            for I := 0 to FWidth - 1 do Work[WriteAt + I] := Byte(SSize shr (8 * I));
            Inc(Applied);
          end;
      end;
      FBytes := Work;
      FRelocationsApplied := Applied;
    end;
  end;
end;

// Mach-O (macOS; Delphi 12 for macOS 64 bit, x86_64 and arm64). A universal file gives its arm64 slice, else its x86_64 slice (offsets are then those of the slice).
// Chained fixups (DYLD_CHAINED_PTR_64 and _64_OFFSET): the pointers are rewritten into addresses in a copy of the bytes. Classic rebase needs nothing.
procedure TDelphiImage.ParseMachO(const Bytes: TBytes);
type
  TSeg = record
    VM, VMSize, FileOff, FileSize: UInt64;
  end;
var
  Slice, Work: TBytes;
  Magic, Cmd, CmdSize, NSects, SecFlags, Flags: Cardinal;
  NArch, I, J, NCmds, SegCount, PageSize, PtrFormat, PageNo, PageCount, Applied: Integer;
  CpuType, FatOff, FatSize, Best, BestOff, BestSize: UInt64;
  At, CmdEnd, SecAt, FileAt: NativeInt;
  SegVM, SegVMSize, SegOff, SegFileSize, SecAddr, SecSize, SecOff, ChainOff, ChainSize, StartsAt, SegStart, PageStart, Raw, NewValue: UInt64;
  HaveBase: Boolean;
  Segs: array of TSeg;

  function BE32(Offset: NativeInt): Cardinal;
  begin
    Result := (Cardinal(Bytes[Offset]) shl 24) or (Cardinal(Bytes[Offset + 1]) shl 16) or (Cardinal(Bytes[Offset + 2]) shl 8) or Cardinal(Bytes[Offset + 3]);
  end;

  function VMToFile(VM: UInt64; out FileOffset: NativeInt): Boolean;
  var
    N: Integer;
  begin
    FileOffset := 0;
    Result := False;
    for N := 0 to SegCount - 1 do
      if (VM >= Segs[N].VM) and (VM - Segs[N].VM < Segs[N].FileSize) and (VM - Segs[N].VM < Segs[N].VMSize) then
      begin
        FileOffset := NativeInt(Segs[N].FileOff + (VM - Segs[N].VM));
        Exit(True);
      end;
  end;

begin
  FContainer := dcMachO;
  FOverlapOffset := -1;
  Slice := Bytes;
  Magic := Cardinal(ReadLE(Bytes, 0, 4));
  if Magic = $BEBAFECA then
  begin
    NArch := Integer(BE32(4));
    if (NArch < 1) or (NArch > 16) or not Fits(8, NArch * 20, Length(Bytes)) then
      raise EDelphiRead.CreateAt(diMalformed, 4, 'Invalid universal Mach-O header');
    Best := 0;
    BestOff := 0;
    BestSize := 0;
    for I := 0 to NArch - 1 do
    begin
      CpuType := BE32(8 + I * 20);
      FatOff := BE32(8 + I * 20 + 8);
      FatSize := BE32(8 + I * 20 + 12);
      // 64 bit slices only: arm64 is preferred over x86_64
      if (CpuType = $0100000C) or ((CpuType = $01000007) and (Best <> $0100000C)) then
      begin
        Best := CpuType;
        BestOff := FatOff;
        BestSize := FatSize;
      end;
    end;
    if (Best = 0) or (BestOff + BestSize > UInt64(Length(Bytes))) then
      raise EDelphiRead.CreateAt(diUnsupported, 8, 'No 64 bit slice in the universal Mach-O file');
    Slice := Copy(Bytes, NativeInt(BestOff), NativeInt(BestSize));
    Magic := Cardinal(ReadLE(Slice, 0, 4));
  end;
  if Magic <> $FEEDFACF then
    raise EDelphiRead.CreateAt(diUnsupported, 0, 'Only 64 bit Mach-O files are supported');
  FWidth := 8;
  FBytes := Slice;
  FMachine := Cardinal(ReadLE(Slice, 4, 4));
  NCmds := Integer(ReadLE(Slice, 16, 4));
  if (NCmds < 1) or (NCmds > 1024) then
    raise EDelphiRead.CreateAt(diMalformed, 16, 'Invalid Mach-O load command count');
  At := 32;
  HaveBase := False;
  ChainOff := 0;
  ChainSize := 0;
  SegCount := 0;
  SetLength(Segs, 0);
  // first pass: the segments and the base (the segment that starts at file offset 0 and has data, __TEXT)
  for I := 0 to NCmds - 1 do
  begin
    if At + 8 > Length(Slice) then Break;
    Cmd := Cardinal(ReadLE(Slice, At, 4));
    CmdSize := Cardinal(ReadLE(Slice, At + 4, 4));
    if (CmdSize < 8) or (UInt64(CmdSize) > UInt64(Length(Slice) - At)) then
      raise EDelphiRead.CreateAt(diMalformed, At, 'Invalid Mach-O load command size');
    if (Cmd = $19) and (CmdSize >= 72) then
    begin
      SegVM := ReadLE(Slice, At + 24, 8);
      SegVMSize := ReadLE(Slice, At + 32, 8);
      SegOff := ReadLE(Slice, At + 40, 8);
      SegFileSize := ReadLE(Slice, At + 48, 8);
      SetLength(Segs, SegCount + 1);
      Segs[SegCount].VM := SegVM;
      Segs[SegCount].VMSize := SegVMSize;
      Segs[SegCount].FileOff := SegOff;
      Segs[SegCount].FileSize := SegFileSize;
      Inc(SegCount);
      if (not HaveBase) and (SegOff = 0) and (SegFileSize > 0) then
      begin
        FImageBase := SegVM;
        HaveBase := True;
      end;
    end
    else if Cmd = $80000034 then
    begin
      ChainOff := ReadLE(Slice, At + 8, 4);
      ChainSize := ReadLE(Slice, At + 12, 4);
    end;
    Inc(At, CmdSize);
  end;
  if not HaveBase then
    raise EDelphiRead.CreateAt(diMalformed, 32, 'Mach-O without a __TEXT segment');
  // second pass: the sections and the entry point (LC_MAIN 0x80000028, the entry offset from the start of __TEXT)
  At := 32;
  for I := 0 to NCmds - 1 do
  begin
    Cmd := Cardinal(ReadLE(Slice, At, 4));
    CmdSize := Cardinal(ReadLE(Slice, At + 4, 4));
    if Cmd = $80000028 then FEntryRVA := Cardinal(ReadLE(Slice, At + 8, 8));
    if (Cmd = $19) and (CmdSize >= 72) then
    begin
      NSects := Cardinal(ReadLE(Slice, At + 64, 4));
      CmdEnd := At + NativeInt(CmdSize);
      SecAt := At + 72;
      for J := 0 to Integer(NSects) - 1 do
      begin
        if SecAt + 80 > CmdEnd then Break;
        SecAddr := ReadLE(Slice, SecAt + 32, 8);
        SecSize := ReadLE(Slice, SecAt + 40, 8);
        SecOff := ReadLE(Slice, SecAt + 48, 4);
        SecFlags := Cardinal(ReadLE(Slice, SecAt + 64, 4));
        Flags := 0;
        // S_ATTR_PURE_INSTRUCTIONS or S_ATTR_SOME_INSTRUCTIONS
        if (SecFlags and $80000400) <> 0 then Flags := Flags or $20000000;
        if (SecAddr >= FImageBase) and (SecSize > 0) then
        begin
          // zero fill sections (S_ZEROFILL 1, S_GB_ZEROFILL 12, S_THREAD_LOCAL_ZEROFILL 18) have no bytes
          if ((SecFlags and $FF) in [1, 12, 18]) or (SecOff = 0) then AddSection(SecAddr - FImageBase, SecSize, 0, 0, Flags)
          else AddSection(SecAddr - FImageBase, SecSize, SecOff, SecSize, Flags);
        end;
        Inc(SecAt, 80);
      end;
    end;
    Inc(At, CmdSize);
  end;
  if Length(FSections) = 0 then
    raise EDelphiRead.CreateAt(diMalformed, 32, 'Mach-O without sections');
  FinishSections(32);
  // chained fixups: header, start table of the segments, then the chain of every page
  Applied := 0;
  if (ChainSize >= 32) and (ChainOff < UInt64(Length(Slice))) and Fits(NativeInt(ChainOff), NativeInt(ChainSize), Length(Slice)) then
  begin
    Work := Copy(Slice, 0, Length(Slice));
    try
      StartsAt := ChainOff + ReadLE(Slice, NativeInt(ChainOff) + 4, 4);
      NArch := Integer(ReadLE(Slice, NativeInt(StartsAt), 4));
      if (NArch > 0) and (NArch < 64) then
        for I := 0 to NArch - 1 do
        begin
          FatSize := ReadLE(Slice, NativeInt(StartsAt) + 4 + I * 4, 4);
          if FatSize = 0 then Continue;
          At := NativeInt(StartsAt + FatSize);
          PageSize := Integer(ReadLE(Slice, At + 4, 2));
          PtrFormat := Integer(ReadLE(Slice, At + 6, 2));
          SegStart := ReadLE(Slice, At + 8, 8);
          PageCount := Integer(ReadLE(Slice, At + 20, 2));
          if not (PtrFormat in [2, 6]) or (PageSize = 0) then Continue;
          for PageNo := 0 to PageCount - 1 do
          begin
            PageStart := ReadLE(Slice, At + 22 + PageNo * 2, 2);
            if PageStart = $FFFF then Continue;
            SecAddr := FImageBase + SegStart + UInt64(PageNo) * UInt64(PageSize) + PageStart;
            repeat
              if not VMToFile(SecAddr, FileAt) or (FileAt + 8 > Length(Work)) then Break;
              Raw := ReadLE(Slice, FileAt, 8);
              if (Raw shr 63) = 0 then
              begin
                // rebase: 36 bit target, 8 bit high byte
                NewValue := Raw and UInt64($FFFFFFFFF);
                if PtrFormat = 6 then NewValue := NewValue + FImageBase;
                NewValue := NewValue or (((Raw shr 36) and $FF) shl 56);
                for J := 0 to 7 do Work[FileAt + J] := Byte(NewValue shr (8 * J));
                Inc(Applied);
              end;
              SecFlags := Cardinal((Raw shr 51) and $FFF);
              if SecFlags = 0 then Break;
              Inc(SecAddr, UInt64(SecFlags) * 4);
            until False;
          end;
        end;
    except
      on EDelphiRead do ;
    end;
    FBytes := Work;
    FRelocationsApplied := Applied;
  end;
end;

// At most 96 original sections and two boundary events per section.
procedure TDelphiImage.NormalizeSections;
var
  Parts: TArray<TDelphiSection>;
  AtRVA, NextRVA, Delta, Count: UInt64;
  I, Owner, Used: Integer;
  Part: TDelphiSection;
begin
  AtRVA := FSections[0].RVA;
  Used := 0;
  SetLength(Parts, Length(FSections) * 2);
  repeat
    NextRVA := High(UInt64);
    Owner := -1;
    for I := 0 to High(FSections) do
      if FSections[I].RVA > AtRVA then
      begin
        if FSections[I].RVA < NextRVA then NextRVA := FSections[I].RVA;
      end
      else if FSections[I].VirtualEnd > AtRVA then
      begin
        if Owner = -1 then Owner := I else Owner := -2;
        if FSections[I].VirtualEnd < NextRVA then NextRVA := FSections[I].VirtualEnd;
      end;
    if NextRVA = High(UInt64) then Break;
    if Owner >= 0 then
    begin
      Part := FSections[Owner];
      Delta := AtRVA - Part.RVA;
      Part.RVA := Cardinal(AtRVA);
      Part.VirtualEnd := NextRVA;
      if Delta >= UInt64(Part.Raw.Size) then Part.Raw := TDelphiSpan.At(0, 0)
      else
      begin
        Count := UInt64(Part.Raw.Size) - Delta;
        if Count > NextRVA - AtRVA then Count := NextRVA - AtRVA;
        Part.Raw := TDelphiSpan.At(Part.Raw.Offset + NativeInt(Delta), NativeInt(Count));
      end;
      Parts[Used] := Part;
      Inc(Used);
    end;
    AtRVA := NextRVA;
  until False;
  SetLength(Parts, Used);
  FSections := Parts;
end;

function TDelphiImage.FindSection(RVA: Cardinal): Integer;
var
  L, R, M: Integer;
begin
  L := 0;
  R := High(FSections);
  while L <= R do
  begin
    M := L + (R - L) div 2;
    if RVA < FSections[M].RVA then
      R := M - 1
    else if UInt64(RVA) >= FSections[M].VirtualEnd then
      L := M + 1
    else
      Exit(M);
  end;
  Result := -1;
end;

function TDelphiImage.SectionIndexOfRVA(RVA: Cardinal): Integer;
begin
  Result := FindSection(RVA);
end;

function TDelphiImage.GetSection(Index: Integer): TDelphiSection;
begin
  Result := FSections[Index];
end;

function TDelphiImage.GetSectionCount: Integer;
begin
  Result := Length(FSections);
end;

function TDelphiImage.Tail(RVA: Cardinal; out Span: TDelphiSpan): Boolean;
var
  I: Integer;
  Delta: Cardinal;
begin
  Span := TDelphiSpan.At(0, 0);
  I := FindSection(RVA);
  if I < 0 then
    Exit(False);
  Delta := RVA - FSections[I].RVA;
  if UInt64(Delta) >= UInt64(FSections[I].Raw.Size) then
    Exit(False);
  Span := TDelphiSpan.At(FSections[I].Raw.Offset + NativeInt(Delta),
    FSections[I].Raw.Size - NativeInt(Delta));
  Result := True;
end;

function TDelphiImage.Map(RVA: Cardinal; Count: NativeInt; out Span: TDelphiSpan): Boolean;
begin
  Result := Tail(RVA, Span) and (Count >= 0) and (Span.Size >= Count);
  if Result then
    Span.Size := Count
  else
    Span := TDelphiSpan.At(0, 0);
end;

function TDelphiImage.VAToRVA(VA: UInt64; out RVA: Cardinal): Boolean;
begin
  RVA := 0;
  Result := (VA >= FImageBase) and (VA - FImageBase <= High(Cardinal));
  if Result then
    RVA := Cardinal(VA - FImageBase);
end;

function TDelphiImage.IsCode(RVA: Cardinal): Boolean;
var
  I: Integer;
begin
  I := FindSection(RVA);
  Result := (I >= 0) and ((FSections[I].Flags and $20000000) <> 0) and
    (UInt64(RVA - FSections[I].RVA) < UInt64(FSections[I].Raw.Size));
end;

end.
