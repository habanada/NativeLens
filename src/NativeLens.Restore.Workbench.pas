// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Workbench;

{$B-}

interface

uses
  System.SysUtils, NativeLens.PeLayout;

const
  WorkbenchMaxImage = 64 * 1024 * 1024;
  WorkbenchMaxPayload = 4 * 1024 * 1024;
  WorkbenchMaxRows = 8192;

type
  ERestoreWorkbench = class(Exception);
  TWorkbenchField = record
    Group, Key, Name, Detail: string;
    Offset: Int64;
    Width: Integer;
    Value: UInt64;
    Editable: Boolean;
  end;
  TWorkbenchSection = record
    Index: Integer;
    Name: string;
    HeaderOffset: Int64;
    Rva, VirtualSize, RawOffset, RawSize, Characteristics: Cardinal;
    Entropy: Double;
  end;
  TWorkbenchDirectory = record
    Index: Integer;
    Name, Detail: string;
    Address, Size: Cardinal;
    Offset: Int64;
    FileAddress, Mapped: Boolean;
  end;
  TWorkbenchAddress = record
    Offset: Int64;
    Rva: Cardinal;
    Va: UInt64;
    Section: Integer;
    HasRva, HasVa: Boolean;
  end;
  TWorkbenchExport = record
    Name, Forwarder: string;
    Ordinal, Rva: Cardinal;
    Offset: Int64;
    Named: Boolean;
  end;
  TWorkbenchExportInfo = record
    DllName: string;
    BaseOrdinal, SlotCount, TimeDateStamp, Characteristics: Cardinal;
    MajorVersion, MinorVersion: Word;
  end;
  TWorkbenchDebug = record
    Index: Integer;
    EntryOffset, DataOffset, PathOffset: Int64;
    Kind, TimeDateStamp, Size, Rva, RawPointer, Age: Cardinal;
    Signature, PdbPath, Guid: string;
    PathCapacity: Integer;
  end;
  TWorkbenchRelocation = record
    Rva: Cardinal;
    Kind, Width: Integer;
    EntryOffset, TargetOffset: Int64;
  end;
  TWorkbenchHit = record
    Offset: Int64;
    Size: Integer;
    Encoding, Text: string;
  end;
  TWorkbenchDiffRange = record
    Offset, Size: Int64;
    Kind, BeforeHex, AfterHex: string;
  end;
  TWorkbenchDiff = record
    BeforeSize, AfterSize, ChangedBytes: Int64;
    Ranges: TArray<TWorkbenchDiffRange>;
    Truncated: Boolean;
  end;
  TWorkbenchEdit = record
    Kind, Target: string;
    Index: Integer;
    Value, AuxValue: UInt64;
    Offset: Int64;
    Data: TBytes;
  end;
  TWorkbenchPattern = record
    Bytes, Masks: TBytes;
  end;

  TWorkbenchImage = class
  private
    FBytes: TBytes;
    FLayout: TLayout;
    FPe, FOpt, FDirs, FTable: Int64;
    FDirCount: Integer;
    FIs64: Boolean;
    FImageBase: UInt64;
    function Number(AOffset: Int64; AWidth: Integer): UInt64;
    function MapSpan(ARva: UInt64; ASize: Int64): Int64;
    function AsciiAt(ARva: UInt64; AMax: Integer = 4096): string;
    procedure RequireWritable;
    procedure CheckSectionIndex(AIndex: Integer);
    procedure CheckOverlayUnreferenced;
    procedure CheckAuxiliaryPointers;
    function SectionName(AIndex: Integer): string;
    function DirectoryAt(AIndex: Integer): TWorkbenchDirectory;
    procedure RecountSizes(var ABytes: TBytes);
    procedure RecountImage(var ABytes: TBytes);
    function ShiftRaw(AStart, ARemove, AInsert: Int64; AChangedSection: Integer): TBytes;
    function TableStorage(AIndex: Integer; ASize: Cardinal; const APrefix: string;
      AFlags: Cardinal; out ARva: Cardinal; out AOffset: Int64; AMaxSize: Cardinal = WorkbenchMaxPayload): TBytes;
  public
    constructor Create(const ABytes: TBytes);
    function Fields: TArray<TWorkbenchField>;
    function Sections: TArray<TWorkbenchSection>;
    function Directories: TArray<TWorkbenchDirectory>;
    function ExportRows: TArray<TWorkbenchExport>;
    function ExportInfo: TWorkbenchExportInfo;
    function ExportDefinition: string;
    function DebugRows: TArray<TWorkbenchDebug>;
    function Relocations: TArray<TWorkbenchRelocation>;
    function RelocationDefinition: string;
    function Resolve(const AKind: string; AValue: UInt64): TWorkbenchAddress;
    function Slice(AOffset, ASize: Int64): TBytes;
    function HexView(AOffset: Int64; ACount: Integer = 512): string;
    function OverlayOffset: Int64;
    function Search(const APattern: TWorkbenchPattern; AStart: Int64;
      AMaxHits: Integer; out ATruncated: Boolean): TArray<TWorkbenchHit>;
    function Strings(AMinLength, AMaxHits: Integer; out ATruncated: Boolean): TArray<TWorkbenchHit>;
    // The transaction entry point validates the complete resulting layout before returning.
    procedure ValidateForWrite;
    function ApplyEdit(const AEdit: TWorkbenchEdit): TBytes;
    function InstallResources(const APayload: TBytes; const ADataEntries: TArray<Cardinal>): TBytes;
    function EditField(const AKey: string; AValue: UInt64): TBytes;
    function EditSection(AIndex: Integer; const AName: string; AFlags: Cardinal): TBytes;
    function EditDirectory(AIndex: Integer; AAddress, ASize: Cardinal): TBytes;
    function Patch(AOffset: Int64; const AData: TBytes): TBytes;
    function ReplaceSectionData(AIndex: Integer; const AData: TBytes): TBytes;
    function AddSection(const AName: string; AFlags, AVirtualSize: Cardinal; const AData: TBytes;
      AMaxVirtualSize: Cardinal = WorkbenchMaxPayload): TBytes;
    function ReplaceOverlay(const AData: TBytes): TBytes;
    function Rebase(ANewBase: UInt64): TBytes;
    function Realign(ANewAlignment: Cardinal): TBytes;
    function GrowHeaders(ACapacity: Integer): TBytes;
    function ResizeSection(AIndex: Integer; ARawSize, AVirtualSize: Cardinal): TBytes;
    function AddBss(const AName: string; AVirtualSize, AFlags: Cardinal): TBytes;
    function RemoveEmptySection(AIndex: Integer): TBytes;
    function SortSections: TBytes;
    function FillRange(AOffset, ASize: Int64; const APattern: TBytes): TBytes;
    function CopyRange(ASource, ADestination, ASize: Int64): TBytes;
    function ReplaceMatches(AOffset: Int64; AExpectedCount: Integer;
      const APattern: string; const AReplacement: TBytes): TBytes;
    function WriteText(AOffset, ACapacity: Int64; const AEncoding, AText: string): TBytes;
    function AppendOverlay(const AData: TBytes): TBytes;
    function RebuildExports(const AName: string; ABase, ATimeStamp: Cardinal; const AText: string): TBytes;
    function RebuildRelocations(const AText: string): TBytes;
    function EditDebug(AIndex: Integer; const AKind, AText: string;
      AValue: UInt64; const AData: TBytes): TBytes;
    property ImageBase: UInt64 read FImageBase;
    property Is64: Boolean read FIs64;
  end;

function WorkbenchUnsigned(const AText: string): UInt64;
function WorkbenchHex(const ABytes: TBytes; AOffset: Int64 = 0; ACount: Integer = -1): string;
function WorkbenchParseHex(const AText: string): TBytes;
function WorkbenchParsePattern(const AText: string): TWorkbenchPattern;
function WorkbenchCompare(const ABefore, AAfter: TBytes; AMaxRanges: Integer = WorkbenchMaxRows): TWorkbenchDiff;
function WorkbenchPermissions(AFlags: Cardinal): string;
function WorkbenchOperationKnown(const AKind: string): Boolean;
function WorkbenchGuidBytes(const AText: string): TBytes;
function WorkbenchUtf8Text(const AData: TBytes): string;

implementation

uses
  System.Math, System.Classes, System.Generics.Collections;

const
  DirectoryNames: array[0..15] of string = ('Export', 'Import', 'Resource', 'Exception', 'Certificate',
    'Base relocation', 'Debug', 'Architecture', 'Global pointer', 'TLS', 'Load config', 'Bound import',
    'IAT', 'Delay import', 'CLR', 'Reserved');

procedure Need(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then raise ERestoreWorkbench.Create(AMessage);
end;

procedure Span(const ABytes: TBytes; AOffset, ASize: Int64);
begin
  Need((AOffset >= 0) and (ASize >= 0) and (AOffset <= Length(ABytes)) and
    (ASize <= Int64(Length(ABytes)) - AOffset), 'Range outside file bytes');
end;

procedure Store(var ABytes: TBytes; AOffset: Int64; AWidth: Integer; AValue: UInt64);
begin
  Span(ABytes, AOffset, AWidth);
  Need((AWidth = 1) or (AWidth = 2) or (AWidth = 4) or (AWidth = 8), 'Invalid numeric width');
  if AWidth < 8 then Need(AValue < (UInt64(1) shl (AWidth * 8)), 'Value does not fit the PE field');
  Move(AValue, ABytes[AOffset], AWidth);
end;

function Aligned(AValue, AUnit: UInt64): UInt64;
begin
  Need((AUnit > 0) and (AValue <= High(UInt64) - (AUnit - 1)), 'Alignment overflow');
  Result := ((AValue + AUnit - 1) div AUnit) * AUnit;
end;

procedure CheckName(const AName: string);
var C: Char;
begin
  Need((Length(AName) > 0) and (Length(AName) <= 8), 'Section name needs 1 to 8 ASCII characters');
  for C in AName do Need((Ord(C) >= 33) and (Ord(C) <= 126) and (C <> '/'), 'Invalid section name');
end;

function WorkbenchUnsigned(const AText: string): UInt64;
var S: string; I, Digit, Base: Integer; C: Char;
begin
  S := Trim(AText);
  Need(S <> '', 'A numeric value is required');
  Base := 10;
  if S[1] = '$' then begin Delete(S, 1, 1); Base := 16; end
  else if (Length(S) >= 2) and (Copy(LowerCase(S), 1, 2) = '0x') then
  begin Delete(S, 1, 2); Base := 16; end;
  Need(S <> '', 'Missing digits');
  Result := 0;
  for I := 1 to Length(S) do
  begin
    C := UpCase(S[I]);
    if (C >= '0') and (C <= '9') then Digit := Ord(C) - Ord('0')
    else if (C >= 'A') and (C <= 'F') then Digit := Ord(C) - Ord('A') + 10
    else Digit := -1;
    Need((Digit >= 0) and (Digit < Base), 'Use decimal, $hex or 0xhex without a sign');
    Need(Result <= (High(UInt64) - UInt64(Digit)) div UInt64(Base), 'Unsigned integer overflow');
    Result := Result * UInt64(Base) + UInt64(Digit);
  end;
end;

function WorkbenchHex(const ABytes: TBytes; AOffset: Int64; ACount: Integer): string;
const Digits: string = '0123456789ABCDEF';
var I, P: Integer; B: Byte;
begin
  if ACount < 0 then
  begin
    Span(ABytes, AOffset, 0);
    ACount := Length(ABytes) - Integer(AOffset);
  end;
  Span(ABytes, AOffset, ACount);
  Need(ACount <= WorkbenchMaxPayload, 'Hex text exceeds the display budget');
  Result := '';
  if ACount = 0 then Exit;
  SetLength(Result, ACount * 3 - 1);
  for I := 0 to ACount - 1 do
  begin
    B := ABytes[AOffset + I]; P := I * 3 + 1;
    Result[P] := Digits[(B shr 4) + 1];
    Result[P + 1] := Digits[(B and 15) + 1];
    if I < ACount - 1 then Result[P + 2] := ' ';
  end;
end;

function WorkbenchParsePattern(const AText: string): TWorkbenchPattern;
var C: Char; N, Digit, Half: Integer; B, M: Byte; HaveMask: Boolean;
begin
  Result := Default(TWorkbenchPattern);
  Need(Length(AText) <= WorkbenchMaxPayload * 3, 'Hex input exceeds the payload budget');
  SetLength(Result.Bytes, Min(Length(AText) div 2, WorkbenchMaxPayload));
  SetLength(Result.Masks, Length(Result.Bytes));
  N := 0; Half := 0; B := 0; M := 0; HaveMask := False;
  for C in UpperCase(AText) do
  begin
    if CharInSet(C, [#9, #10, #13, ' ']) then
    begin
      Need(Half = 0, 'Hex bytes need two adjacent digits');
      Continue;
    end;
    Digit := -1;
    if CharInSet(C, ['0'..'9']) then Digit := Ord(C) - Ord('0')
    else if CharInSet(C, ['A'..'F']) then Digit := Ord(C) - Ord('A') + 10;
    Need((Digit >= 0) or (C = '?'), 'Expected hex digits or ? wildcards');
    B := B shl 4; M := M shl 4;
    if Digit >= 0 then begin B := B or Byte(Digit); M := M or $0F; end;
    Inc(Half);
    if Half = 2 then
    begin
      Need(N < Length(Result.Bytes), 'Hex input exceeds the payload budget');
      Result.Bytes[N] := B; Result.Masks[N] := M;
      HaveMask := HaveMask or (M <> 0);
      Inc(N); Half := 0; B := 0; M := 0;
    end;
  end;
  Need((N > 0) and (Half = 0), 'Enter complete hex bytes');
  Need(HaveMask, 'A pattern must contain at least one fixed hex digit');
  SetLength(Result.Bytes, N); SetLength(Result.Masks, N);
end;

function WorkbenchParseHex(const AText: string): TBytes;
var P: TWorkbenchPattern; M: Byte;
begin
  P := WorkbenchParsePattern(AText);
  for M in P.Masks do Need(M = $FF, 'Wildcards are only allowed for searching');
  Result := P.Bytes;
end;

function WorkbenchPermissions(AFlags: Cardinal): string;
begin
  Result := '---';
  if AFlags and $40000000 <> 0 then Result[1] := 'R';
  if AFlags and $80000000 <> 0 then Result[2] := 'W';
  if AFlags and $20000000 <> 0 then Result[3] := 'X';
end;

constructor TWorkbenchImage.Create(const ABytes: TBytes);
var OptSize, Count: Integer;
begin
  inherited Create;
  Need((Length(ABytes) >= 64) and (Length(ABytes) <= WorkbenchMaxImage), 'Unsupported image size');
  FBytes := Copy(ABytes);
  Need(Number(0, 2) = $5A4D, 'Missing MZ signature');
  FPe := Int64(Number($3C, 4));
  Need((FPe >= 64) and (Number(FPe, 4) = $4550), 'Missing PE signature');
  OptSize := Integer(Number(FPe + 20, 2));
  FOpt := FPe + 24;
  Span(FBytes, FOpt, OptSize);
  case Number(FOpt, 2) of
    $10B: begin FIs64 := False; FDirs := FOpt + 96; end;
    $20B: begin FIs64 := True; FDirs := FOpt + 112; end;
  else raise ERestoreWorkbench.Create('Unsupported optional header'); end;
  Need(FDirs <= FOpt + OptSize, 'Truncated optional header');
  Need(Number(FDirs - 4, 4) <= 16, 'Unsupported directory count');
  FDirCount := Integer(Number(FDirs - 4, 4));
  Need(FDirs + FDirCount * 8 <= FOpt + OptSize, 'Truncated directory table');
  Count := Integer(Number(FPe + 6, 2));
  Need((Count >= 1) and (Count <= 96), 'Unsupported section count');
  FTable := FOpt + OptSize;
  Span(FBytes, FTable, Count * 40);
  Need(LayoutFromImage(FBytes, FLayout), 'Cannot read PE layout');
  if FIs64 then FImageBase := Number(FOpt + 24, 8) else FImageBase := Number(FOpt + 28, 4);
end;

function TWorkbenchImage.Number(AOffset: Int64; AWidth: Integer): UInt64;
begin
  Span(FBytes, AOffset, AWidth);
  Result := 0;
  Move(FBytes[AOffset], Result, AWidth);
end;

procedure TWorkbenchImage.CheckSectionIndex(AIndex: Integer);
begin
  Need((AIndex >= 0) and (AIndex < Length(FLayout.Sections)), 'Select a valid section');
end;

function TWorkbenchImage.SectionName(AIndex: Integer): string;
var I: Integer; B: Byte;
begin
  CheckSectionIndex(AIndex);
  Result := '';
  for I := 0 to 7 do
  begin
    B := FBytes[FTable + Int64(AIndex) * 40 + I];
    if B = 0 then Break;
    if (B >= 32) and (B <= 126) then Result := Result + Char(B) else Result := Result + '?';
  end;
end;

procedure TWorkbenchImage.RequireWritable;
var I, J: Integer; S, T: TLayoutSection; E, TE: UInt64;
begin
  Need((FLayout.FileAlignment >= $200) and (FLayout.FileAlignment <= $10000) and
    (FLayout.FileAlignment and (FLayout.FileAlignment - 1) = 0), 'Unsupported file alignment');
  Need((FLayout.SectionAlignment >= FLayout.FileAlignment) and (FLayout.SectionAlignment <= $100000) and
    (FLayout.SectionAlignment and (FLayout.SectionAlignment - 1) = 0), 'Unsupported section alignment');
  Need((FLayout.SizeOfHeaders >= FTable + Int64(Length(FLayout.Sections)) * 40) and
    (FLayout.SizeOfHeaders <= Cardinal(Length(FBytes))), 'Invalid SizeOfHeaders');
  for I := 0 to High(FLayout.Sections) do
  begin
    S := FLayout.Sections[I];
    E := Max(UInt64(S.VirtualSize), UInt64(S.RawSize));
    Need((S.VirtualAddress >= FLayout.SizeOfHeaders) and
      (S.VirtualAddress mod FLayout.SectionAlignment = 0) and
      (UInt64(S.VirtualAddress) + E <= High(Cardinal)), 'Invalid virtual section extent');
    if S.RawSize > 0 then
    begin
      Need((S.RawPointer >= FLayout.SizeOfHeaders) and (S.RawPointer mod FLayout.FileAlignment = 0) and
        (S.RawSize mod FLayout.FileAlignment = 0), 'Invalid raw section alignment');
      Span(FBytes, S.RawPointer, S.RawSize);
    end;
    for J := 0 to I - 1 do
    begin
      T := FLayout.Sections[J];
      TE := Max(UInt64(T.VirtualSize), UInt64(T.RawSize));
      Need((E = 0) or (TE = 0) or (UInt64(S.VirtualAddress) + E <= T.VirtualAddress) or
        (UInt64(T.VirtualAddress) + TE <= S.VirtualAddress), 'Overlapping virtual sections');
      Need((S.RawSize = 0) or (T.RawSize = 0) or (UInt64(S.RawPointer) + S.RawSize <= T.RawPointer) or
        (UInt64(T.RawPointer) + T.RawSize <= S.RawPointer), 'Overlapping raw sections');
    end;
  end;
end;

function TWorkbenchImage.MapSpan(ARva: UInt64; ASize: Int64): Int64;
var I: Integer; S: TLayoutSection;
begin
  Need((ASize > 0) and (ARva <= High(Cardinal)) and
    (UInt64(ASize - 1) <= UInt64(High(Cardinal)) - ARva), 'Invalid RVA span');
  Result := LayoutRvaToOffset(FLayout, ARva);
  Span(FBytes, Result, ASize);
  I := LayoutSectionOfRva(FLayout, ARva);
  if I >= 0 then
  begin
    S := FLayout.Sections[I];
    Need((S.MappedRawPointer >= 0) and
      (ARva - S.VirtualAddress + UInt64(ASize) <= S.MappedRawSize) and
      (ARva - S.VirtualAddress + UInt64(ASize) <= S.MappedVirtualSize), 'RVA span crosses mapped section bytes');
  end
  else Need(ARva + UInt64(ASize) <= FLayout.SizeOfHeaders, 'RVA has no contiguous file bytes');
end;

function TWorkbenchImage.AsciiAt(ARva: UInt64; AMax: Integer): string;
var I: Integer; P: Int64; B: Byte;
begin
  Result := '';
  for I := 0 to AMax - 1 do
  begin
    P := MapSpan(ARva + UInt64(I), 1); B := FBytes[P];
    if B = 0 then Exit;
    Need((B >= 32) and (B <= 126), 'Non-ASCII PE export name');
    Result := Result + Char(B);
  end;
  raise ERestoreWorkbench.Create('Unterminated PE name');
end;

function TWorkbenchImage.Fields: TArray<TWorkbenchField>;
var Rows: TList<TWorkbenchField>;
  procedure Add(const AGroup, AKey, AName: string; AOffset: Int64; AWidth: Integer;
    AEditable: Boolean; const ADetail: string = '');
  var F: TWorkbenchField;
  begin
    F := Default(TWorkbenchField);
    F.Group := AGroup; F.Key := AKey; F.Name := AName; F.Offset := AOffset;
    F.Width := AWidth; F.Value := Number(AOffset, AWidth); F.Editable := AEditable; F.Detail := ADetail;
    Rows.Add(F);
  end;
begin
  Rows := TList<TWorkbenchField>.Create;
  try
    Add('DOS', 'dos.magic', 'e_magic', 0, 2, False);
    Add('DOS', 'dos.peOffset', 'e_lfanew', $3C, 4, False);
    Add('COFF', 'coff.machine', 'Machine', FPe + 4, 2, False);
    Add('COFF', 'coff.sections', 'NumberOfSections', FPe + 6, 2, False, 'Use Add section; layout is not edited as a number.');
    Add('COFF', 'coff.timestamp', 'TimeDateStamp', FPe + 8, 4, True, 'Raw value; not necessarily a wall-clock timestamp.');
    Add('COFF', 'coff.symbolTable', 'PointerToSymbolTable', FPe + 12, 4, False);
    Add('COFF', 'coff.symbolCount', 'NumberOfSymbols', FPe + 16, 4, False);
    Add('COFF', 'coff.optionalSize', 'SizeOfOptionalHeader', FPe + 20, 2, False);
    Add('COFF', 'coff.characteristics', 'Characteristics', FPe + 22, 2, True, 'DLL/executable/machine/relocation-presence bits remain unchanged.');
    Add('Optional', 'optional.magic', 'Magic', FOpt, 2, False);
    Add('Optional', 'optional.linkerMajor', 'MajorLinkerVersion', FOpt + 2, 1, True);
    Add('Optional', 'optional.linkerMinor', 'MinorLinkerVersion', FOpt + 3, 1, True);
    Add('Optional', 'optional.codeSize', 'SizeOfCode', FOpt + 4, 4, False);
    Add('Optional', 'optional.dataSize', 'SizeOfInitializedData', FOpt + 8, 4, False);
    Add('Optional', 'optional.bssSize', 'SizeOfUninitializedData', FOpt + 12, 4, False);
    Add('Optional', 'optional.entryPoint', 'AddressOfEntryPoint', FOpt + 16, 4, True, 'RVA; nonzero entries must address executable file-backed bytes.');
    Add('Optional', 'optional.baseOfCode', 'BaseOfCode', FOpt + 20, 4, False);
    if FIs64 then Add('Optional', 'optional.imageBase', 'ImageBase', FOpt + 24, 8, False, 'Use Rebase to update base relocations as well.')
    else
    begin
      Add('Optional', 'optional.baseOfData', 'BaseOfData', FOpt + 24, 4, False);
      Add('Optional', 'optional.imageBase', 'ImageBase', FOpt + 28, 4, False, 'Use Rebase to update base relocations as well.');
    end;
    Add('Windows', 'windows.sectionAlignment', 'SectionAlignment', FOpt + 32, 4, False);
    Add('Windows', 'windows.fileAlignment', 'FileAlignment', FOpt + 36, 4, False, 'Use Realign to repack the raw sections.');
    Add('Windows', 'windows.osMajor', 'MajorOperatingSystemVersion', FOpt + 40, 2, True);
    Add('Windows', 'windows.osMinor', 'MinorOperatingSystemVersion', FOpt + 42, 2, True);
    Add('Windows', 'windows.imageMajor', 'MajorImageVersion', FOpt + 44, 2, True);
    Add('Windows', 'windows.imageMinor', 'MinorImageVersion', FOpt + 46, 2, True);
    Add('Windows', 'windows.subsystemMajor', 'MajorSubsystemVersion', FOpt + 48, 2, True);
    Add('Windows', 'windows.subsystemMinor', 'MinorSubsystemVersion', FOpt + 50, 2, True);
    Add('Windows', 'windows.imageSize', 'SizeOfImage', FOpt + 56, 4, False);
    Add('Windows', 'windows.headersSize', 'SizeOfHeaders', FOpt + 60, 4, False);
    Add('Windows', 'windows.checksum', 'CheckSum', FOpt + 64, 4, False, 'Use Fix checksum.');
    Add('Windows', 'windows.subsystem', 'Subsystem', FOpt + 68, 2, True);
    Add('Windows', 'windows.dllCharacteristics', 'DllCharacteristics', FOpt + 70, 2, True, 'Bit flags are not proof that the corresponding runtime feature works.');
    if FIs64 then
    begin
      Add('Windows', 'windows.stackReserve', 'SizeOfStackReserve', FOpt + 72, 8, True);
      Add('Windows', 'windows.stackCommit', 'SizeOfStackCommit', FOpt + 80, 8, True);
      Add('Windows', 'windows.heapReserve', 'SizeOfHeapReserve', FOpt + 88, 8, True);
      Add('Windows', 'windows.heapCommit', 'SizeOfHeapCommit', FOpt + 96, 8, True);
    end
    else
    begin
      Add('Windows', 'windows.stackReserve', 'SizeOfStackReserve', FOpt + 72, 4, True);
      Add('Windows', 'windows.stackCommit', 'SizeOfStackCommit', FOpt + 76, 4, True);
      Add('Windows', 'windows.heapReserve', 'SizeOfHeapReserve', FOpt + 80, 4, True);
      Add('Windows', 'windows.heapCommit', 'SizeOfHeapCommit', FOpt + 84, 4, True);
    end;
    Add('Windows', 'windows.directoryCount', 'NumberOfRvaAndSizes', FDirs - 4, 4, False);
    Result := Rows.ToArray;
  finally Rows.Free; end;
end;

function TWorkbenchImage.Sections: TArray<TWorkbenchSection>;
var I, J: Integer; H: array[0..255] of Cardinal; S: TLayoutSection; P: Double;
begin
  SetLength(Result, Length(FLayout.Sections));
  for I := 0 to High(Result) do
  begin
    S := FLayout.Sections[I];
    Result[I] := Default(TWorkbenchSection);
    Result[I].Index := I; Result[I].Name := SectionName(I);
    Result[I].HeaderOffset := FTable + Int64(I) * 40;
    Result[I].Rva := S.VirtualAddress; Result[I].VirtualSize := S.VirtualSize;
    Result[I].RawOffset := S.RawPointer; Result[I].RawSize := S.RawSize;
    Result[I].Characteristics := Cardinal(Number(Result[I].HeaderOffset + 36, 4));
    Result[I].Entropy := -1;
    if (S.RawSize > 0) and (UInt64(S.RawPointer) + S.RawSize <= UInt64(Length(FBytes))) then
    begin
      FillChar(H, SizeOf(H), 0);
      for J := 0 to Integer(S.RawSize) - 1 do Inc(H[FBytes[Int64(S.RawPointer) + J]]);
      Result[I].Entropy := 0;
      for J := 0 to 255 do if H[J] > 0 then
      begin P := H[J] / S.RawSize; Result[I].Entropy := Result[I].Entropy - P * (Ln(P) / Ln(2)); end;
    end;
  end;
end;

function TWorkbenchImage.DirectoryAt(AIndex: Integer): TWorkbenchDirectory;
begin
  Need((AIndex >= 0) and (AIndex < FDirCount), 'Directory is not present in the optional header');
  Result := Default(TWorkbenchDirectory);
  Result.Index := AIndex; Result.Name := DirectoryNames[AIndex]; Result.Offset := -1;
  Result.Address := Cardinal(Number(FDirs + AIndex * 8, 4));
  Result.Size := Cardinal(Number(FDirs + AIndex * 8 + 4, 4));
  Result.FileAddress := AIndex = 4;
  if (Result.Address = 0) and (Result.Size = 0) then begin Result.Detail := 'Absent'; Exit; end;
  try
    Need(Result.Address <> 0, 'Size without address');
    if Result.FileAddress then
    begin
      Span(FBytes, Result.Address, Result.Size);
      Need((Result.Address mod 8 = 0) and (Result.Size > 0), 'Invalid certificate extent');
      Result.Offset := Result.Address;
    end
    else
    begin
      Need((Result.Size > 0) or (AIndex = 8), 'Directory address without size');
      Result.Offset := MapSpan(Result.Address, Max(Int64(Result.Size), Int64(1)));
    end;
    Result.Mapped := True; Result.Detail := 'File-backed';
  except on E: Exception do Result.Detail := E.Message; end;
end;

function TWorkbenchImage.Directories: TArray<TWorkbenchDirectory>;
var I: Integer;
begin
  SetLength(Result, FDirCount);
  for I := 0 to FDirCount - 1 do Result[I] := DirectoryAt(I);
end;

function TWorkbenchImage.ExportRows: TArray<TWorkbenchExport>;
var D: TWorkbenchDirectory; P, Funcs, Names, Ords: Int64; Count, NameCount, Base, I, Index, Rva: Cardinal;
  ByIndex: TDictionary<Cardinal, TArray<string>>; Aliases: TArray<string>; Rows: TList<TWorkbenchExport>;
  Row: TWorkbenchExport; Name: string;
begin
  Result := nil;
  if FDirCount = 0 then Exit;
  D := DirectoryAt(0);
  if D.Address = 0 then Exit;
  Need(D.Mapped and (D.Size >= 40), 'Invalid export directory');
  P := MapSpan(D.Address, 40);
  Base := Cardinal(Number(P + 16, 4)); Count := Cardinal(Number(P + 20, 4)); NameCount := Cardinal(Number(P + 24, 4));
  Need((Count <= WorkbenchMaxRows) and (NameCount <= WorkbenchMaxRows), 'Export inventory exceeds row budget');
  if Count = 0 then begin Need(NameCount = 0, 'Export names without address table'); Exit; end;
  Need(UInt64(Base) + Count - 1 <= High(Cardinal), 'Export ordinal overflow');
  Funcs := MapSpan(Number(P + 28, 4), Int64(Count) * 4); Names := 0; Ords := 0;
  if NameCount > 0 then
  begin Names := MapSpan(Number(P + 32, 4), Int64(NameCount) * 4); Ords := MapSpan(Number(P + 36, 4), Int64(NameCount) * 2); end;
  Rows := TList<TWorkbenchExport>.Create;
  ByIndex := nil;
  try
    ByIndex := TDictionary<Cardinal, TArray<string>>.Create;
    if NameCount > 0 then for I := 0 to NameCount - 1 do
    begin
      Index := Cardinal(Number(Ords + Int64(I) * 2, 2)); Need(Index < Count, 'Invalid export ordinal index');
      Name := AsciiAt(Number(Names + Int64(I) * 4, 4));
      if not ByIndex.TryGetValue(Index, Aliases) then Aliases := nil;
      Aliases := Aliases + [Name]; ByIndex.AddOrSetValue(Index, Aliases);
    end;
    for I := 0 to Count - 1 do
    begin
      Rva := Cardinal(Number(Funcs + Int64(I) * 4, 4));
      if Rva = 0 then
      begin Need(not ByIndex.ContainsKey(I), 'Named export has an empty address slot'); Continue; end;
      Row := Default(TWorkbenchExport); Row.Ordinal := Base + I; Row.Rva := Rva;
      Row.Offset := LayoutRvaToOffset(FLayout, Rva);
      if (Rva >= D.Address) and (UInt64(Rva) < UInt64(D.Address) + D.Size) then
        Row.Forwarder := AsciiAt(Rva, Min(4096, Integer(UInt64(D.Address) + D.Size - Rva)));
      if ByIndex.TryGetValue(I, Aliases) then
        for Name in Aliases do begin Row.Name := Name; Row.Named := True; Rows.Add(Row); end
      else begin Row.Name := '#' + UIntToStr(Row.Ordinal); Row.Named := False; Rows.Add(Row); end;
      Need(Rows.Count <= WorkbenchMaxRows, 'Export inventory exceeds row budget');
    end;
    Result := Rows.ToArray;
  finally ByIndex.Free; Rows.Free; end;
end;

function TWorkbenchImage.Resolve(const AKind: string; AValue: UInt64): TWorkbenchAddress;
var I, Matches: Integer; S: TLayoutSection; R: UInt64;
begin
  Result := Default(TWorkbenchAddress); Result.Offset := -1; Result.Section := -1;
  if SameText(AKind, 'va') then
  begin Need(AValue >= FImageBase, 'VA is below ImageBase'); R := AValue - FImageBase; end
  else R := AValue;
  if SameText(AKind, 'rva') or SameText(AKind, 'va') then
  begin
    Need(R <= High(Cardinal), 'RVA exceeds 32 bits');
    Need(R < FLayout.SizeOfImage, 'RVA is outside SizeOfImage');
    Result.Rva := Cardinal(R); Result.HasRva := True;
    Result.Offset := LayoutRvaToOffset(FLayout, R);
    Result.Section := LayoutSectionOfRva(FLayout, R);
  end
  else
  begin
    Need(SameText(AKind, 'offset'), 'Address kind must be offset, rva or va');
    Need(AValue < UInt64(Length(FBytes)), 'Offset is outside file bytes');
    Result.Offset := Int64(AValue); Matches := 0;
    if AValue < FLayout.SizeOfHeaders then
    begin Result.Rva := Cardinal(AValue); Inc(Matches); end;
    for I := 0 to High(FLayout.Sections) do
    begin
      S := FLayout.Sections[I];
      if (S.MappedRawPointer >= 0) and (AValue >= UInt64(S.MappedRawPointer)) and
        (AValue - UInt64(S.MappedRawPointer) < Min(S.MappedRawSize, S.MappedVirtualSize)) then
      begin
        R := UInt64(S.VirtualAddress) + AValue - UInt64(S.MappedRawPointer);
        Need(R <= High(Cardinal), 'RVA overflow');
        Result.Rva := Cardinal(R); Result.Section := I; Inc(Matches);
      end;
    end;
    Need(Matches <= 1, 'File offset has multiple virtual mappings');
    Result.HasRva := Matches = 1;
  end;
  if Result.HasRva and (FImageBase <= High(UInt64) - Result.Rva) then
  begin Result.Va := FImageBase + Result.Rva; Result.HasVa := True; end;
end;

function TWorkbenchImage.Slice(AOffset, ASize: Int64): TBytes;
begin
  Span(FBytes, AOffset, ASize);
  Result := Copy(FBytes, Integer(AOffset), Integer(ASize));
end;

function TWorkbenchImage.HexView(AOffset: Int64; ACount: Integer): string;
var P, Last: Int64; I, N: Integer; Line, Text: string; Builder: TStringBuilder; B: Byte;
begin
  Span(FBytes, AOffset, 0);
  Need((ACount >= 0) and (ACount <= 16384), 'Hex display is limited to 16384 bytes per page');
  Last := Min(Int64(Length(FBytes)), AOffset + ACount); P := AOffset;
  Builder := TStringBuilder.Create;
  try
    while P < Last do
    begin
      N := Integer(Min(Int64(16), Last - P));
      Line := WorkbenchHex(FBytes, P, N); Text := '';
      for I := 0 to N - 1 do
      begin B := FBytes[P + I]; if (B >= 32) and (B <= 126) then Text := Text + Char(B) else Text := Text + '.'; end;
      Builder.Append(IntToHex(P, 8) + '  ' + Line + StringOfChar(' ', 49 - Length(Line)) + Text + sLineBreak);
      Inc(P, N);
    end;
    Result := Builder.ToString;
  finally Builder.Free; end;
end;

function TWorkbenchImage.OverlayOffset: Int64;
var S: TLayoutSection;
begin
  Result := FLayout.SizeOfHeaders;
  for S in FLayout.Sections do if S.RawSize > 0 then
    Result := Max(Result, Int64(S.RawPointer) + S.RawSize);
  Need(Result <= Length(FBytes), 'Section data is truncated');
end;

function TWorkbenchImage.Search(const APattern: TWorkbenchPattern; AStart: Int64;
  AMaxHits: Integer; out ATruncated: Boolean): TArray<TWorkbenchHit>;
var Skip: array[0..255] of Integer; I, J, N, K: Integer; P, Last: Int64;
  Rows: TList<TWorkbenchHit>; H: TWorkbenchHit; HasFixed: Boolean;
begin
  Span(FBytes, AStart, 0); N := Length(APattern.Bytes);
  Need((N > 0) and (N <= 256) and (Length(APattern.Masks) = N), 'Search patterns need 1 to 256 bytes');
  Need((AMaxHits >= 1) and (AMaxHits <= WorkbenchMaxRows), 'Invalid result limit');
  HasFixed := False;
  for I := 0 to N - 1 do
  begin
    Need((APattern.Bytes[I] and not APattern.Masks[I]) = 0, 'Invalid masked pattern');
    HasFixed := HasFixed or (APattern.Masks[I] <> 0);
  end;
  Need(HasFixed, 'A pattern must contain fixed bits');
  for I := 0 to 255 do
  begin
    Skip[I] := N;
    for J := 0 to N - 2 do if (Byte(I) and APattern.Masks[J]) = APattern.Bytes[J] then Skip[I] := N - 1 - J;
  end;
  ATruncated := False; Rows := TList<TWorkbenchHit>.Create;
  try
    P := AStart; Last := Int64(Length(FBytes)) - N;
    while P <= Last do
    begin
      K := N - 1;
      while (K >= 0) and ((FBytes[P + K] and APattern.Masks[K]) = APattern.Bytes[K]) do Dec(K);
      if K < 0 then
      begin
        if Rows.Count = AMaxHits then begin ATruncated := True; Break; end;
        H := Default(TWorkbenchHit); H.Offset := P; H.Size := N; H.Encoding := 'hex';
        H.Text := WorkbenchHex(FBytes, P, Min(N, 32)); Rows.Add(H);
      end;
      Inc(P, Skip[FBytes[P + N - 1]]);
    end;
    Result := Rows.ToArray;
  finally Rows.Free; end;
end;

function TWorkbenchImage.Strings(AMinLength, AMaxHits: Integer; out ATruncated: Boolean): TArray<TWorkbenchHit>;
var Rows: TList<TWorkbenchHit>; H: TWorkbenchHit; P, Start: Integer; I, N, Pass, Step: Integer;
  function Printable(AAt: Integer): Boolean;
  begin
    Result := (AAt >= 0) and (AAt < Length(FBytes)) and (FBytes[AAt] >= 32) and (FBytes[AAt] <= 126);
    if Step = 2 then Result := Result and (AAt + 1 < Length(FBytes)) and (FBytes[AAt + 1] = 0);
  end;
begin
  Need((AMinLength >= 3) and (AMinLength <= 1024) and (AMaxHits > 0) and (AMaxHits <= WorkbenchMaxRows), 'Invalid string scan limits');
  ATruncated := False; Rows := TList<TWorkbenchHit>.Create;
  try
    for Pass := 0 to 2 do
    begin
      if Pass = 0 then begin Step := 1; P := 0; end else begin Step := 2; P := Pass - 1; end;
      while P < Length(FBytes) do
      begin
        if not Printable(P) then begin Inc(P, Step); Continue; end;
        Start := P;
        repeat Inc(P, Step); until not Printable(P);
        N := (P - Start) div Step;
        if N < AMinLength then Continue;
        if Rows.Count = AMaxHits then begin ATruncated := True; Break; end;
        H := Default(TWorkbenchHit); H.Offset := Start; H.Size := P - Start;
        if Step = 1 then H.Encoding := 'ASCII' else H.Encoding := 'UTF-16LE (ASCII range)';
        SetLength(H.Text, Min(N, 256));
        for I := 1 to Length(H.Text) do H.Text[I] := Char(FBytes[Start + (I - 1) * Step]);
        if N > 256 then H.Text := H.Text + '...';
        Rows.Add(H);
      end;
      if ATruncated then Break;
    end;
    Result := Rows.ToArray;
  finally Rows.Free; end;
end;

procedure TWorkbenchImage.ValidateForWrite;
var S: TLayoutSection; ImageEnd, Limit: UInt64; D: TWorkbenchDirectory;
begin
  RequireWritable;
  if FIs64 then
  begin Need(Number(FPe + 4, 2) = $8664, 'PE32+ machine must be AMD64'); Limit := High(UInt64); end
  else
  begin Need(Number(FPe + 4, 2) = $14C, 'PE32 machine must be I386'); Limit := High(Cardinal); end;
  Need(FLayout.SizeOfHeaders mod FLayout.FileAlignment = 0, 'SizeOfHeaders is not file-aligned');
  ImageEnd := FLayout.SizeOfHeaders;
  for S in FLayout.Sections do
    ImageEnd := Max(ImageEnd, UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize)));
  ImageEnd := Aligned(ImageEnd, FLayout.SectionAlignment);
  Need((FLayout.SizeOfImage >= ImageEnd) and (FLayout.SizeOfImage mod FLayout.SectionAlignment = 0),
    'SizeOfImage does not cover the aligned section extents');
  Need((FImageBase <= Limit) and (FLayout.SizeOfImage <= Limit - FImageBase), 'Image virtual address overflow');
  for D in Directories do if (D.Address <> 0) or (D.Size <> 0) then
    Need(D.Mapped, D.Name + ' directory: ' + D.Detail);
end;

function TWorkbenchImage.ApplyEdit(const AEdit: TWorkbenchEdit): TBytes;
var AfterImage: TWorkbenchImage;
begin
  Need(WorkbenchOperationKnown(AEdit.Kind), 'Unknown PE Workbench operation: ' + AEdit.Kind);
  Need((Length(AEdit.Data) <= WorkbenchMaxPayload) and (Length(AEdit.Target) <= 4096), 'Workbench edit exceeds payload or target budget');
  if (AEdit.Kind = 'section') or (AEdit.Kind = 'directory') or
    (AEdit.Kind = 'addsection') or (AEdit.Kind = 'realign') or
    (AEdit.Kind = 'resize-section') or (AEdit.Kind = 'bss-section') or (AEdit.Kind = 'exports') then
    Need((AEdit.Value <= High(Cardinal)) and (AEdit.AuxValue <= High(Cardinal)), 'PE value exceeds 32 bits');
  if AEdit.Kind = 'field' then Result := EditField(AEdit.Target, AEdit.Value)
  else if AEdit.Kind = 'section' then Result := EditSection(AEdit.Index, AEdit.Target, Cardinal(AEdit.Value))
  else if AEdit.Kind = 'directory' then Result := EditDirectory(AEdit.Index, Cardinal(AEdit.Value), Cardinal(AEdit.AuxValue))
  else if AEdit.Kind = 'patch' then Result := Patch(AEdit.Offset, AEdit.Data)
  else if AEdit.Kind = 'section-data' then Result := ReplaceSectionData(AEdit.Index, AEdit.Data)
  else if AEdit.Kind = 'addsection' then Result := AddSection(AEdit.Target, Cardinal(AEdit.Value), Cardinal(AEdit.AuxValue), AEdit.Data)
  else if AEdit.Kind = 'overlay' then Result := ReplaceOverlay(AEdit.Data)
  else if AEdit.Kind = 'rebase' then Result := Rebase(AEdit.Value)
  else if AEdit.Kind = 'realign' then Result := Realign(Cardinal(AEdit.Value))
  else if AEdit.Kind = 'header-space' then
  begin Need(AEdit.Value <= 96, 'Section capacity exceeds 96'); Result := GrowHeaders(Integer(AEdit.Value)); end
  else if AEdit.Kind = 'resize-section' then Result := ResizeSection(AEdit.Index, Cardinal(AEdit.Value), Cardinal(AEdit.AuxValue))
  else if AEdit.Kind = 'bss-section' then Result := AddBss(AEdit.Target, Cardinal(AEdit.AuxValue), Cardinal(AEdit.Value))
  else if AEdit.Kind = 'remove-empty-section' then Result := RemoveEmptySection(AEdit.Index)
  else if AEdit.Kind = 'sort-sections' then Result := SortSections
  else if AEdit.Kind = 'fill' then
  begin Need(AEdit.Value <= WorkbenchMaxImage, 'Fill range exceeds image budget'); Result := FillRange(AEdit.Offset, Int64(AEdit.Value), AEdit.Data); end
  else if AEdit.Kind = 'copy-range' then
  begin
    Need((AEdit.Value <= WorkbenchMaxImage) and (AEdit.AuxValue <= WorkbenchMaxImage), 'Copy range exceeds image budget');
    Result := CopyRange(Int64(AEdit.Value), AEdit.Offset, Int64(AEdit.AuxValue));
  end
  else if AEdit.Kind = 'replace-matches' then
  begin
    Need(AEdit.Value <= WorkbenchMaxRows, 'Replacement count exceeds row budget');
    Result := ReplaceMatches(AEdit.Offset, Integer(AEdit.Value), AEdit.Target, AEdit.Data);
  end
  else if AEdit.Kind = 'text' then
  begin
    Need(AEdit.Value <= WorkbenchMaxPayload, 'Text capacity exceeds payload budget');
    Result := WriteText(AEdit.Offset, Int64(AEdit.Value), AEdit.Target, WorkbenchUtf8Text(AEdit.Data));
  end
  else if AEdit.Kind = 'append-overlay' then Result := AppendOverlay(AEdit.Data)
  else if AEdit.Kind = 'exports' then Result := RebuildExports(AEdit.Target, Cardinal(AEdit.Value), Cardinal(AEdit.AuxValue), WorkbenchUtf8Text(AEdit.Data))
  else if AEdit.Kind = 'relocations' then Result := RebuildRelocations(WorkbenchUtf8Text(AEdit.Data))
  else if (AEdit.Kind = 'debug-path') or (AEdit.Kind = 'debug-age') or
    (AEdit.Kind = 'debug-guid') or (AEdit.Kind = 'debug-timestamp') then
    Result := EditDebug(AEdit.Index, AEdit.Kind, AEdit.Target, AEdit.Value, AEdit.Data)
  else raise ERestoreWorkbench.Create('Unknown PE Workbench operation: ' + AEdit.Kind);
  Need((Length(Result) <> Length(FBytes)) or
    not CompareMem(@Result[0], @FBytes[0], Length(FBytes)), 'The edit does not change any bytes');
  AfterImage := TWorkbenchImage.Create(Result);
  try AfterImage.ValidateForWrite; finally AfterImage.Free; end;
end;

function TWorkbenchImage.EditField(const AKey: string; AValue: UInt64): TBytes;
var F: TWorkbenchField; Found: Boolean; A: TWorkbenchAddress; Width: Integer; Reserve, Commit: UInt64;
begin
  RequireWritable;
  Found := False;
  for F in Fields do if F.Key = AKey then begin Found := True; Break; end;
  Need(Found and F.Editable, 'Field is read-only or unknown; use its structural operation');
  Need(AValue <> F.Value, 'The field value is unchanged');
  if AKey = 'coff.characteristics' then
    Need(((AValue xor F.Value) and $2103) = 0, 'Cannot change image kind, bitness or relocation presence as a flag');
  if AKey = 'optional.entryPoint' then
  begin
    if AValue = 0 then Need(Number(FPe + 22, 2) and $2000 <> 0, 'Only a DLL may have an empty entry point')
    else
    begin
      A := Resolve('rva', AValue);
      Need((A.Offset >= 0) and (A.Section >= 0), 'Entry point must be backed by section bytes');
      Need(Number(FTable + Int64(A.Section) * 40 + 36, 4) and $20000000 <> 0, 'Entry point section is not executable');
    end;
  end;
  if AKey = 'windows.subsystem' then
    Need((AValue <= 3) or ((AValue >= 5) and (AValue <= 14)) or (AValue = 16), 'Unknown subsystem value');
  Result := Copy(FBytes); Store(Result, F.Offset, F.Width, AValue);
  if FIs64 then Width := 8 else Width := 4;
  Reserve := 0; Commit := 0;
  Move(Result[FOpt + 72], Reserve, Width); Move(Result[FOpt + 72 + Width], Commit, Width);
  Need(Commit <= Reserve, 'Stack commit exceeds stack reserve');
  Reserve := 0; Commit := 0;
  Move(Result[FOpt + 72 + Width * 2], Reserve, Width); Move(Result[FOpt + 72 + Width * 3], Commit, Width);
  Need(Commit <= Reserve, 'Heap commit exceeds heap reserve');
end;

function TWorkbenchImage.EditSection(AIndex: Integer; const AName: string; AFlags: Cardinal): TBytes;
var I: Integer; P: Int64;
begin
  RequireWritable; CheckSectionIndex(AIndex); CheckName(AName);
  P := FTable + Int64(AIndex) * 40;
  Need((AName <> SectionName(AIndex)) or (AFlags <> Number(P + 36, 4)), 'Section metadata is unchanged');
  Result := Copy(FBytes); FillChar(Result[P], 8, 0);
  for I := 1 to Length(AName) do Result[P + I - 1] := Byte(Ord(AName[I]));
  Store(Result, P + 36, 4, AFlags); RecountSizes(Result);
end;

function TWorkbenchImage.EditDirectory(AIndex: Integer; AAddress, ASize: Cardinal): TBytes;
var D: TWorkbenchDirectory;
begin
  RequireWritable; D := DirectoryAt(AIndex);
  Need((D.Address <> AAddress) or (D.Size <> ASize), 'Directory is unchanged');
  if (AIndex = 7) or (AIndex = 15) then Need((AAddress = 0) and (ASize = 0), 'Reserved directories must be zero');
  if AIndex = 8 then Need(ASize = 0, 'Global pointer directory size must be zero');
  if AAddress = 0 then Need(ASize = 0, 'Directory size requires an address')
  else if AIndex = 4 then
  begin
    Need((AAddress mod 8 = 0) and (ASize >= 8), 'Certificate address must be aligned to 8 bytes');
    Span(FBytes, AAddress, ASize);
  end
  else
  begin
    Need((ASize > 0) or (AIndex = 8), 'Directory size must not be zero');
    MapSpan(AAddress, Max(Int64(ASize), Int64(1)));
  end;
  Result := Copy(FBytes);
  Store(Result, FDirs + AIndex * 8, 4, AAddress); Store(Result, FDirs + AIndex * 8 + 4, 4, ASize);
end;

function TWorkbenchImage.Patch(AOffset: Int64; const AData: TBytes): TBytes;
begin
  RequireWritable;
  Need((Length(AData) > 0) and (Length(AData) <= WorkbenchMaxPayload), 'Patch needs 1 to 4194304 bytes');
  Span(FBytes, AOffset, Length(AData));
  Need(not CompareMem(@FBytes[AOffset], @AData[0], Length(AData)), 'Patch does not change any bytes');
  Result := Copy(FBytes); Move(AData[0], Result[AOffset], Length(AData));
end;

function TWorkbenchImage.ReplaceSectionData(AIndex: Integer; const AData: TBytes): TBytes;
var S: TLayoutSection;
begin
  RequireWritable; CheckSectionIndex(AIndex); S := FLayout.Sections[AIndex];
  Need((S.RawSize > 0) and (Length(AData) <= WorkbenchMaxPayload) and (UInt64(Length(AData)) <= S.RawSize),
    'Replacement must fit existing raw section bytes; unused bytes are zero-filled');
  Result := Copy(FBytes); FillChar(Result[S.RawPointer], S.RawSize, 0);
  if Length(AData) > 0 then Move(AData[0], Result[S.RawPointer], Length(AData));
  Need(not CompareMem(@FBytes[0], @Result[0], Length(FBytes)), 'Section data is unchanged');
end;

procedure TWorkbenchImage.RecountSizes(var ABytes: TBytes);
var I, Count: Integer; P: Int64; Flags, Raw, VirtualSize: Cardinal; CodeSize, DataSize, BssSize: UInt64;
begin
  CodeSize := 0; DataSize := 0; BssSize := 0;
  Count := 0; Move(ABytes[FPe + 6], Count, 2);
  for I := 0 to Count - 1 do
  begin
    P := FTable + Int64(I) * 40; Span(ABytes, P, 40);
    Move(ABytes[P + 36], Flags, 4); Move(ABytes[P + 16], Raw, 4); Move(ABytes[P + 8], VirtualSize, 4);
    if Flags and $20 <> 0 then Inc(CodeSize, Raw);
    if Flags and $40 <> 0 then Inc(DataSize, Raw);
    if Flags and $80 <> 0 then Inc(BssSize, VirtualSize);
  end;
  Store(ABytes, FOpt + 4, 4, CodeSize); Store(ABytes, FOpt + 8, 4, DataSize); Store(ABytes, FOpt + 12, 4, BssSize);
end;

function TWorkbenchImage.AddSection(const AName: string; AFlags, AVirtualSize: Cardinal; const AData: TBytes;
  AMaxVirtualSize: Cardinal): TBytes;
var S: TLayoutSection; Slot: Int64; Raw, RawSize, Rva, EndRva, NewSize: UInt64; I: Integer;
begin
  RequireWritable; CheckName(AName);
  Need(Length(FLayout.Sections) < 96, 'PE section limit reached');
  Need((Length(AData) <= WorkbenchMaxPayload) and (AVirtualSize > 0) and (AVirtualSize <= AMaxVirtualSize) and
    (UInt64(Length(AData)) <= AVirtualSize), 'Section virtual size or payload exceeds allocation budget');
  for I := 0 to High(FLayout.Sections) do Need(SectionName(I) <> AName, 'Section name already exists');
  Slot := FTable + Int64(Length(FLayout.Sections)) * 40;
  Need(Slot + 40 <= FLayout.SizeOfHeaders, 'No spare section header; header relocation is not implicit');
  Span(FBytes, Slot, 40);
  for I := 0 to 39 do Need(FBytes[Slot + I] = 0, 'Spare section header is not empty');
  for I := 0 to FDirCount - 1 do
    if (I <> 4) and (Number(FDirs + I * 8, 4) <> 0) then
      Need((Number(FDirs + I * 8, 4) >= UInt64(Slot + 40)) or
        (Number(FDirs + I * 8, 4) + Max(Number(FDirs + I * 8 + 4, 4), UInt64(1)) <= UInt64(Slot)),
        'Spare section header is referenced by a directory');
  EndRva := FLayout.SizeOfHeaders;
  for S in FLayout.Sections do EndRva := Max(EndRva, UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize)));
  Rva := Aligned(EndRva, FLayout.SectionAlignment);
  Raw := Aligned(UInt64(Length(FBytes)), FLayout.FileAlignment);
  RawSize := Aligned(AVirtualSize, FLayout.FileAlignment);
  NewSize := Raw + RawSize; EndRva := Aligned(Rva + Max(UInt64(AVirtualSize), RawSize), FLayout.SectionAlignment);
  Need((NewSize <= WorkbenchMaxImage) and (EndRva <= High(Cardinal)), 'New section exceeds image limits');
  Result := Copy(FBytes); SetLength(Result, Integer(NewSize));
  FillChar(Result[Length(FBytes)], Integer(NewSize) - Length(FBytes), 0);
  for I := 1 to Length(AName) do Result[Slot + I - 1] := Byte(Ord(AName[I]));
  Store(Result, Slot + 8, 4, AVirtualSize); Store(Result, Slot + 12, 4, Rva);
  Store(Result, Slot + 16, 4, RawSize); Store(Result, Slot + 20, 4, Raw); Store(Result, Slot + 36, 4, AFlags);
  Store(Result, FPe + 6, 2, Length(FLayout.Sections) + 1); Store(Result, FOpt + 56, 4, EndRva);
  if Length(AData) > 0 then Move(AData[0], Result[Raw], Length(AData));
  RecountSizes(Result);
end;

procedure TWorkbenchImage.CheckOverlayUnreferenced;
var EndRaw, P: Int64; D: TWorkbenchDirectory; I, J: Integer; A, N: UInt64;
  procedure BeforeOverlay(AOffset, ASize: UInt64);
  begin
    if AOffset = 0 then Exit;
    Need((AOffset < UInt64(EndRaw)) and (ASize <= UInt64(EndRaw) - AOffset), 'Overlay contains referenced PE data; operation rejected');
  end;
begin
  EndRaw := OverlayOffset;
  BeforeOverlay(Number(FPe + 12, 4), Number(FPe + 16, 4) * 18 + 4);
  if Number(FPe + 12, 4) <> 0 then
  begin
    P := Int64(Number(FPe + 12, 4) + Number(FPe + 16, 4) * 18);
    N := Number(P, 4); Need(N >= 4, 'Invalid COFF string table'); BeforeOverlay(UInt64(P), N);
  end;
  for I := 0 to High(FLayout.Sections) do
  begin
    P := FTable + Int64(I) * 40;
    BeforeOverlay(Number(P + 24, 4), Number(P + 32, 2) * 10);
    BeforeOverlay(Number(P + 28, 4), Number(P + 34, 2) * 6);
  end;
  if FDirCount > 4 then
  begin D := DirectoryAt(4); BeforeOverlay(D.Address, D.Size); end;
  if FDirCount > 6 then
  begin
    D := DirectoryAt(6);
    if D.Address <> 0 then
    begin
      Need(D.Mapped and (D.Size mod 28 = 0) and (D.Size div 28 <= WorkbenchMaxRows), 'Invalid debug directory');
      for J := 0 to Integer(D.Size div 28) - 1 do
      begin
        P := D.Offset + Int64(J) * 28; A := Number(P + 24, 4); N := Number(P + 16, 4);
        BeforeOverlay(A, N);
      end;
    end;
  end;
end;

function TWorkbenchImage.ReplaceOverlay(const AData: TBytes): TBytes;
var P: Int64;
begin
  RequireWritable; CheckOverlayUnreferenced;
  P := OverlayOffset;
  Need((Length(AData) <= WorkbenchMaxPayload) and (P + Length(AData) <= WorkbenchMaxImage), 'Overlay exceeds image limits');
  Need((Length(FBytes) - P <> Length(AData)) or ((Length(AData) > 0) and
    not CompareMem(@FBytes[P], @AData[0], Length(AData))), 'Overlay is unchanged');
  Result := Copy(FBytes, 0, Integer(P)); SetLength(Result, Integer(P) + Length(AData));
  if Length(AData) > 0 then Move(AData[0], Result[P], Length(AData));
end;

function TWorkbenchImage.Rebase(ANewBase: UInt64): TBytes;
var D: TWorkbenchDirectory; P, Last, Target: Int64; Page, BlockSize, Entry, Kind: Cardinal;
  I, J, Width, FixedCount: Integer; V, Delta, Limit: UInt64; Seen: TDictionary<Int64, Boolean>;
begin
  RequireWritable;
  Need((ANewBase > 0) and (ANewBase and $FFFF = 0) and (ANewBase <> FImageBase), 'New ImageBase must differ and be aligned to 64 KiB');
  if FIs64 then Limit := High(UInt64) else Limit := High(Cardinal);
  Need((ANewBase <= Limit) and (FLayout.SizeOfImage <= Limit - ANewBase), 'Rebased image address overflow');
  Need(Number(FPe + 22, 2) and 1 = 0, 'Base relocations are marked stripped');
  Need(FDirCount > 5, 'Image has no relocation directory'); D := DirectoryAt(5);
  Need(D.Mapped and (D.Size >= 8), 'Image has no valid file-backed relocations');
  if FIs64 then Width := 8 else Width := 4;
  if ANewBase > FImageBase then Delta := ANewBase - FImageBase else Delta := FImageBase - ANewBase;
  Result := Copy(FBytes); Seen := TDictionary<Int64, Boolean>.Create;
  try
    P := D.Offset; Last := P + D.Size; FixedCount := 0;
    while P < Last do
    begin
      Need(Last - P >= 8, 'Truncated relocation block');
      Page := Cardinal(Number(P, 4)); BlockSize := Cardinal(Number(P + 4, 4));
      Need((Page mod $1000 = 0) and (BlockSize >= 8) and (BlockSize mod 2 = 0) and (BlockSize <= Last - P), 'Invalid relocation block');
      for I := 0 to Integer((BlockSize - 8) div 2) - 1 do
      begin
        Entry := Cardinal(Number(P + 8 + Int64(I) * 2, 2)); Kind := Entry shr 12;
        if Kind = 0 then Continue;
        Need((FIs64 and (Kind = 10)) or (not FIs64 and (Kind = 3)), 'Unsupported relocation type; no partial rebase');
        Need(FixedCount < 262144, 'Relocation budget exceeded');
        Target := MapSpan(UInt64(Page) + (Entry and $FFF), Width);
        Need((Target + Width <= D.Offset) or (Target >= Last), 'Relocation table modifies itself');
        for J := 0 to Width - 1 do Need(not Seen.ContainsKey(Target + J), 'Overlapping relocation targets');
        for J := 0 to Width - 1 do Seen.Add(Target + J, True);
        V := Number(Target, Width);
        if ANewBase > FImageBase then
        begin Need(V <= Limit - Delta, 'Relocation value overflow'); V := V + Delta; end
        else begin Need(V >= Delta, 'Relocation value underflow'); V := V - Delta; end;
        Store(Result, Target, Width, V); Inc(FixedCount);
      end;
      Inc(P, BlockSize);
    end;
    Need(FixedCount > 0, 'Relocation directory contains no relocatable values');
    if FIs64 then Store(Result, FOpt + 24, 8, ANewBase) else Store(Result, FOpt + 28, 4, ANewBase);
  finally Seen.Free; end;
end;

procedure TWorkbenchImage.CheckAuxiliaryPointers;
var I: Integer; P: Int64;
begin
  Need((Number(FPe + 12, 4) = 0) and (Number(FPe + 16, 4) = 0), 'Realign does not relocate COFF symbol/string tables');
  for I := 0 to High(FLayout.Sections) do
  begin
    P := FTable + Int64(I) * 40;
    Need((Number(P + 24, 4) = 0) and (Number(P + 28, 4) = 0) and
      (Number(P + 32, 2) = 0) and (Number(P + 34, 2) = 0), 'Realign does not relocate COFF section relocation/line tables');
  end;
end;

function TWorkbenchImage.Realign(ANewAlignment: Cardinal): TBytes;
var Order: TArray<Integer>; NewRaw: TArray<Int64>; I, J, K, Temp: Integer;
  Next, NewSize, OldEnd, GapStart, P, NewP: Int64; S: TLayoutSection; D: TWorkbenchDirectory;
  RvaEnd, N, OldPointer: UInt64;
  function Translate(AOld: UInt64; ASize: UInt64): UInt64;
  var Q: Integer; Sec: TLayoutSection;
  begin
    Need((AOld <= UInt64(Length(FBytes))) and (ASize <= UInt64(Length(FBytes)) - AOld), 'File pointer outside image');
    if (AOld < FLayout.SizeOfHeaders) and (ASize <= UInt64(FLayout.SizeOfHeaders) - AOld) then Exit(AOld);
    for Q := 0 to High(FLayout.Sections) do
    begin
      Sec := FLayout.Sections[Q];
      if (Sec.RawSize > 0) and (AOld >= Sec.RawPointer) and (AOld - Sec.RawPointer < Sec.RawSize) and
        (ASize <= UInt64(Sec.RawSize) - (AOld - Sec.RawPointer)) then
        Exit(UInt64(NewRaw[Q]) + AOld - Sec.RawPointer);
    end;
    if AOld >= UInt64(OldEnd) then Exit(UInt64(Next) + AOld - UInt64(OldEnd));
    raise ERestoreWorkbench.Create('Referenced file bytes lie in a gap; realignment rejected');
  end;
begin
  RequireWritable; CheckAuxiliaryPointers;
  Need((ANewAlignment >= $200) and (ANewAlignment <= $10000) and
    (ANewAlignment and (ANewAlignment - 1) = 0) and (ANewAlignment <= FLayout.SectionAlignment) and
    (ANewAlignment <> FLayout.FileAlignment), 'New FileAlignment must be a different supported power of two');
  SetLength(Order, Length(FLayout.Sections)); SetLength(NewRaw, Length(Order));
  for I := 0 to High(Order) do Order[I] := I;
  for I := 0 to High(Order) - 1 do for J := I + 1 to High(Order) do
    if FLayout.Sections[Order[J]].RawPointer < FLayout.Sections[Order[I]].RawPointer then
    begin Temp := Order[I]; Order[I] := Order[J]; Order[J] := Temp; end;
  GapStart := FLayout.SizeOfHeaders; OldEnd := OverlayOffset;
  Next := Int64(Aligned(FLayout.SizeOfHeaders, ANewAlignment));
  for I := 0 to High(Order) do
  begin
    K := Order[I]; S := FLayout.Sections[K]; if S.RawSize = 0 then Continue;
    for P := GapStart to Int64(S.RawPointer) - 1 do Need(FBytes[P] = 0, 'Realign would discard nonzero gap bytes');
    GapStart := Int64(S.RawPointer) + S.RawSize;
    NewRaw[K] := Next; Inc(Next, Int64(Aligned(S.RawSize, ANewAlignment)));
  end;
  NewSize := Next + Length(FBytes) - OldEnd; Need(NewSize <= WorkbenchMaxImage, 'Realigned image exceeds size budget');
  SetLength(Result, Integer(NewSize)); FillChar(Result[0], Length(Result), 0);
  Move(FBytes[0], Result[0], FLayout.SizeOfHeaders);
  RvaEnd := FLayout.SizeOfHeaders;
  for I := 0 to High(FLayout.Sections) do
  begin
    S := FLayout.Sections[I]; P := FTable + Int64(I) * 40; N := 0;
    if S.RawSize > 0 then
    begin
      N := Aligned(S.RawSize, ANewAlignment); Move(FBytes[S.RawPointer], Result[NewRaw[I]], S.RawSize);
      Store(Result, P + 16, 4, N); Store(Result, P + 20, 4, UInt64(NewRaw[I]));
    end;
    RvaEnd := Max(RvaEnd, UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), N));
  end;
  if OldEnd < Length(FBytes) then Move(FBytes[OldEnd], Result[Next], Length(FBytes) - OldEnd);
  if FDirCount > 4 then
  begin
    D := DirectoryAt(4);
    if D.Address <> 0 then
    begin Need(D.Mapped, 'Invalid certificate extent'); Store(Result, FDirs + 32, 4, Translate(D.Address, D.Size)); end;
  end;
  if FDirCount > 6 then
  begin
    D := DirectoryAt(6);
    if D.Address <> 0 then
    begin
      Need(D.Mapped and (D.Size mod 28 = 0) and (D.Size div 28 <= WorkbenchMaxRows), 'Invalid debug directory');
      NewP := Int64(Translate(UInt64(D.Offset), D.Size));
      for J := 0 to Integer(D.Size div 28) - 1 do
      begin
        P := D.Offset + Int64(J) * 28; OldPointer := Number(P + 24, 4);
        if OldPointer <> 0 then Store(Result, NewP + Int64(J) * 28 + 24, 4, Translate(OldPointer, Number(P + 16, 4)));
      end;
    end;
  end;
  Store(Result, FOpt + 36, 4, ANewAlignment); Store(Result, FOpt + 60, 4, Aligned(FLayout.SizeOfHeaders, ANewAlignment));
  Store(Result, FOpt + 56, 4, Aligned(RvaEnd, FLayout.SectionAlignment)); RecountSizes(Result);
end;

function WorkbenchOperationKnown(const AKind: string): Boolean;
const Kinds: array[0..26] of string = ('field', 'section', 'directory', 'patch',
  'section-data', 'addsection', 'overlay', 'rebase', 'realign', 'header-space',
  'resize-section', 'bss-section', 'remove-empty-section', 'sort-sections', 'fill',
  'copy-range', 'replace-matches', 'text', 'append-overlay', 'exports', 'relocations',
  'debug-path', 'debug-age', 'debug-guid', 'debug-timestamp', 'modernize', 'modern-icon');
var K: string;
begin
  Result := False;
  for K in Kinds do if K = AKind then Exit(True);
end;

function WorkbenchUtf8Text(const AData: TBytes): string;
var Start, P, I, Count: Integer; Lead, Second: Byte;
begin
  Need(Length(AData) <= WorkbenchMaxPayload, 'UTF-8 payload exceeds budget'); Start := 0;
  if (Length(AData) >= 3) and (AData[0] = $EF) and (AData[1] = $BB) and (AData[2] = $BF) then Start := 3;
  P := Start;
  while P < Length(AData) do
  begin
    Lead := AData[P]; Count := 0;
    if Lead < $80 then Count := 1
    else if (Lead >= $C2) and (Lead <= $DF) then Count := 2
    else if (Lead >= $E0) and (Lead <= $EF) then Count := 3
    else if (Lead >= $F0) and (Lead <= $F4) then Count := 4;
    Need((Count > 0) and (Count <= Length(AData) - P), 'Invalid or truncated UTF-8 sequence');
    for I := 1 to Count - 1 do Need((AData[P + I] >= $80) and (AData[P + I] <= $BF), 'Invalid UTF-8 continuation byte');
    if Count >= 3 then
    begin
      Second := AData[P + 1];
      Need(((Lead <> $E0) or (Second >= $A0)) and ((Lead <> $ED) or (Second <= $9F)) and
        ((Lead <> $F0) or (Second >= $90)) and ((Lead <> $F4) or (Second <= $8F)), 'Noncanonical UTF-8 scalar value');
    end;
    Inc(P, Count);
  end;
  Result := TEncoding.UTF8.GetString(AData, Start, Length(AData) - Start);
end;

function WorkbenchGuidBytes(const AText: string): TBytes;
var G: TGUID;
begin
  try G := StringToGUID(AText); except raise ERestoreWorkbench.Create('Use a GUID in {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} form'); end;
  SetLength(Result, SizeOf(G)); Move(G, Result[0], SizeOf(G));
end;

procedure TWorkbenchImage.RecountImage(var ABytes: TBytes);
var I, Count: Integer; P: Int64; RawSize, VirtualSize, Rva, HeaderSize: Cardinal; ImageEnd: UInt64;
begin
  Count := 0; Move(ABytes[FPe + 6], Count, 2);
  Move(ABytes[FOpt + 60], HeaderSize, 4); ImageEnd := HeaderSize;
  for I := 0 to Count - 1 do
  begin
    P := FTable + Int64(I) * 40;
    Move(ABytes[P + 8], VirtualSize, 4); Move(ABytes[P + 12], Rva, 4); Move(ABytes[P + 16], RawSize, 4);
    ImageEnd := Max(ImageEnd, UInt64(Rva) + Max(UInt64(VirtualSize), UInt64(RawSize)));
  end;
  Store(ABytes, FOpt + 56, 4, Aligned(ImageEnd, FLayout.SectionAlignment)); RecountSizes(ABytes);
end;

function TWorkbenchImage.ShiftRaw(AStart, ARemove, AInsert: Int64; AChangedSection: Integer): TBytes;
var I, J: Integer; P, NewP, Delta, NewSize: Int64; S: TLayoutSection; D: TWorkbenchDirectory; N, Ptr: UInt64;
  function Translate(AOld, ASize: UInt64): UInt64;
  begin
    Need((AOld <= UInt64(Length(FBytes))) and (ASize <= UInt64(Length(FBytes)) - AOld), 'File reference is outside the image');
    if AOld >= UInt64(AStart + ARemove) then Exit(UInt64(Int64(AOld) + Delta));
    Need((AOld < UInt64(AStart)) and (ASize <= UInt64(AStart) - AOld), 'A PE file reference intersects the resized area');
    Result := AOld;
  end;
  procedure FixPointer(AField: Int64; AExtent: UInt64);
  var V: UInt64;
  begin
    V := Number(AField, 4);
    if V <> 0 then Store(Result, AField, 4, Translate(V, AExtent))
    else Need(AExtent = 0, 'Nonempty COFF table has no file pointer');
  end;
begin
  RequireWritable;
  Need((AStart >= FLayout.SizeOfHeaders) and (AInsert >= 0), 'Raw shifts cannot rewrite PE headers');
  Span(FBytes, AStart, ARemove); Delta := AInsert - ARemove;
  NewSize := Length(FBytes) + Delta;
  Need((NewSize >= FLayout.SizeOfHeaders) and (NewSize <= WorkbenchMaxImage), 'Resized image exceeds its size budget');
  for P := AStart to AStart + ARemove - 1 do Need(FBytes[P] = 0, 'Resize would discard nonzero bytes');
  SetLength(Result, Integer(NewSize)); FillChar(Result[0], Length(Result), 0);
  if AStart > 0 then Move(FBytes[0], Result[0], AStart);
  N := UInt64(Length(FBytes) - AStart - ARemove);
  if N > 0 then Move(FBytes[AStart + ARemove], Result[AStart + AInsert], NativeInt(N));
  for I := 0 to High(FLayout.Sections) do
  begin
    S := FLayout.Sections[I]; P := FTable + Int64(I) * 40;
    if I = AChangedSection then
    begin
      if S.RawSize > 0 then Store(Result, P + 20, 4, S.RawPointer);
    end
    else if S.RawSize > 0 then Store(Result, P + 20, 4, Translate(S.RawPointer, S.RawSize))
    else if S.RawPointer <> 0 then Store(Result, P + 20, 4, Translate(S.RawPointer, 0));
    Need((Number(P + 36, 4) and $1000000 = 0) or (Number(P + 24, 4) = 0), 'Extended COFF relocation counts are not supported for raw shifts');
    FixPointer(P + 24, Number(P + 32, 2) * 10); FixPointer(P + 28, Number(P + 34, 2) * 6);
  end;
  Ptr := Number(FPe + 12, 4); N := Number(FPe + 16, 4) * 18;
  if Ptr <> 0 then
  begin
    Span(FBytes, Int64(Ptr), Int64(N) + 4);
    P := Int64(Ptr + N); Need(Number(P, 4) >= 4, 'Invalid COFF string table');
    Inc(N, Number(P, 4)); Store(Result, FPe + 12, 4, Translate(Ptr, N));
  end
  else Need(N = 0, 'COFF symbols have no file pointer');
  if FDirCount > 4 then
  begin
    D := DirectoryAt(4);
    if D.Address <> 0 then begin Need(D.Mapped, 'Invalid certificate extent'); Store(Result, FDirs + 32, 4, Translate(D.Address, D.Size)); end;
  end;
  if FDirCount > 6 then
  begin
    D := DirectoryAt(6);
    if D.Address <> 0 then
    begin
      Need(D.Mapped and (D.Size mod 28 = 0) and (D.Size div 28 <= WorkbenchMaxRows), 'Invalid debug directory');
      NewP := Int64(Translate(UInt64(D.Offset), D.Size));
      for J := 0 to Integer(D.Size div 28) - 1 do
      begin
        P := D.Offset + Int64(J) * 28; Ptr := Number(P + 24, 4);
        if Ptr <> 0 then Store(Result, NewP + Int64(J) * 28 + 24, 4, Translate(Ptr, Number(P + 16, 4)));
      end;
    end;
  end;
end;

function TWorkbenchImage.GrowHeaders(ACapacity: Integer): TBytes;
var NewSize, FirstRva: UInt64; S: TLayoutSection;
begin
  RequireWritable;
  Need((ACapacity >= Length(FLayout.Sections)) and (ACapacity <= 96), 'Header capacity must cover current sections and be at most 96');
  NewSize := Aligned(UInt64(FTable) + UInt64(ACapacity) * 40, FLayout.FileAlignment);
  if NewSize <= FLayout.SizeOfHeaders then Exit(Copy(FBytes));
  FirstRva := High(Cardinal);
  for S in FLayout.Sections do FirstRva := Min(FirstRva, UInt64(S.VirtualAddress));
  Need(NewSize <= FirstRva, 'Header growth would overlap the first virtual section; RVA movement is not implicit');
  Result := ShiftRaw(FLayout.SizeOfHeaders, 0, Int64(NewSize) - FLayout.SizeOfHeaders, -1);
  Store(Result, FOpt + 60, 4, NewSize); RecountImage(Result);
end;

function TWorkbenchImage.ResizeSection(AIndex: Integer; ARawSize, AVirtualSize: Cardinal): TBytes;
var S, T: TLayoutSection; NewExtent, OldExtent: UInt64; P, Raw: Int64; I: Integer; D: TWorkbenchDirectory;
  Exp: TWorkbenchExport; Rel: TWorkbenchRelocation; Debug: TWorkbenchDebug;
  procedure KeepReference(ARva, ASize: UInt64; AFileBacked: Boolean; const AWhat: string);
  var Last, Limit: UInt64;
  begin
    if (ARva = 0) or (ASize = 0) then Exit;
    Need(ARva <= High(UInt64) - ASize, 'Reference extent overflow'); Last := ARva + ASize;
    if (ARva >= UInt64(S.VirtualAddress) + OldExtent) or (Last <= S.VirtualAddress) then Exit;
    Limit := UInt64(S.VirtualAddress) + NewExtent;
    if AFileBacked then Limit := Min(Limit, UInt64(S.VirtualAddress) + ARawSize);
    Need(Last <= Limit, 'Resize removes a known ' + AWhat + ' reference');
  end;
begin
  RequireWritable; CheckSectionIndex(AIndex); S := FLayout.Sections[AIndex];
  Need((ARawSize mod FLayout.FileAlignment = 0) and (ARawSize <= WorkbenchMaxImage), 'Raw size must be file-aligned and fit the image budget');
  Need((AVirtualSize > 0) and (AVirtualSize <= WorkbenchMaxImage), 'Virtual size must be between 1 and the image budget');
  NewExtent := Max(UInt64(ARawSize), UInt64(AVirtualSize));
  OldExtent := Max(UInt64(S.RawSize), UInt64(S.VirtualSize));
  Need(UInt64(S.VirtualAddress) + NewExtent <= High(Cardinal), 'Section RVA overflow');
  for I := 0 to High(FLayout.Sections) do if I <> AIndex then
  begin
    T := FLayout.Sections[I];
    Need((UInt64(S.VirtualAddress) + NewExtent <= T.VirtualAddress) or
      (UInt64(T.VirtualAddress) + Max(UInt64(T.VirtualSize), UInt64(T.RawSize)) <= S.VirtualAddress), 'Resize would overlap a virtual section');
  end;
  for D in Directories do if (D.Index <> 4) and (D.Address >= S.VirtualAddress) and
    (UInt64(D.Address) < UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize))) then
      Need(UInt64(D.Address) - S.VirtualAddress + Max(UInt64(D.Size), UInt64(1)) <= NewExtent, 'Resize removes a data directory');
  P := Int64(Number(FOpt + 16, 4));
  if (P >= S.VirtualAddress) and (UInt64(P) < UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize))) then
    Need((UInt64(P) - S.VirtualAddress < ARawSize) and (UInt64(P) - S.VirtualAddress < NewExtent), 'Resize removes the entry point');
  if (NewExtent < OldExtent) or (ARawSize < S.RawSize) then
  begin
    for Exp in ExportRows do KeepReference(Exp.Rva, 1, False, 'export');
    for Rel in Relocations do KeepReference(Rel.Rva, Rel.Width, True, 'relocation target');
    for Debug in DebugRows do KeepReference(Debug.Rva, Debug.Size, True, 'debug payload');
  end;
  Raw := S.RawPointer;
  if ARawSize = S.RawSize then Result := Copy(FBytes)
  else if S.RawSize = 0 then
  begin
    if ARawSize > 0 then
    begin
      Raw := Int64(Aligned(UInt64(Length(FBytes)), FLayout.FileAlignment));
      Need(Raw + ARawSize <= WorkbenchMaxImage, 'Materialized section exceeds image budget');
      Result := Copy(FBytes); SetLength(Result, Integer(Raw + ARawSize));
      FillChar(Result[Length(FBytes)], Length(Result) - Length(FBytes), 0);
    end
    else Result := Copy(FBytes);
  end
  else if ARawSize > S.RawSize then
    Result := ShiftRaw(Int64(S.RawPointer) + S.RawSize, 0, Int64(ARawSize) - S.RawSize, AIndex)
  else Result := ShiftRaw(Int64(S.RawPointer) + ARawSize, Int64(S.RawSize) - ARawSize, 0, AIndex);
  P := FTable + Int64(AIndex) * 40;
  Store(Result, P + 8, 4, AVirtualSize); Store(Result, P + 16, 4, ARawSize);
  if ARawSize = 0 then Raw := 0;
  Store(Result, P + 20, 4, UInt64(Raw)); RecountImage(Result);
end;

function TWorkbenchImage.AddBss(const AName: string; AVirtualSize, AFlags: Cardinal): TBytes;
var B: TBytes; Image: TWorkbenchImage; S: TLayoutSection; Slot: Int64; Rva: UInt64; I: Integer;
begin
  RequireWritable; CheckName(AName);
  Need((AVirtualSize > 0) and (AVirtualSize <= WorkbenchMaxImage), 'BSS virtual size exceeds budget');
  Need((AFlags and $80 <> 0) and (AFlags and $60 = 0), 'BSS needs uninitialized-data flags, without code or initialized-data flags');
  Need(Length(FLayout.Sections) < 96, 'PE section limit reached');
  for I := 0 to High(FLayout.Sections) do Need(SectionName(I) <> AName, 'Section name already exists');
  B := GrowHeaders(Length(FLayout.Sections) + 1); Image := TWorkbenchImage.Create(B);
  try
    Slot := Image.FTable + Int64(Length(Image.FLayout.Sections)) * 40;
    Span(B, Slot, 40); for I := 0 to 39 do Need(B[Slot + I] = 0, 'New section header would overwrite existing bytes');
    for I := 0 to Image.FDirCount - 1 do if I <> 4 then
      if Image.Number(Image.FDirs + I * 8, 4) <> 0 then
        Need((Image.Number(Image.FDirs + I * 8, 4) >= UInt64(Slot + 40)) or
          (Image.Number(Image.FDirs + I * 8, 4) + Max(Image.Number(Image.FDirs + I * 8 + 4, 4), UInt64(1)) <= UInt64(Slot)),
          'Section header overlaps a directory');
    Rva := Image.FLayout.SizeOfHeaders;
    for S in Image.FLayout.Sections do Rva := Max(Rva, UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize)));
    Rva := Aligned(Rva, Image.FLayout.SectionAlignment);
    Need(Rva + AVirtualSize <= High(Cardinal), 'BSS RVA overflow');
    for I := 1 to Length(AName) do B[Slot + I - 1] := Byte(Ord(AName[I]));
    Store(B, Slot + 8, 4, AVirtualSize); Store(B, Slot + 12, 4, Rva); Store(B, Slot + 36, 4, AFlags);
    Store(B, FPe + 6, 2, Length(FLayout.Sections) + 1); Image.RecountImage(B); Result := B;
  finally Image.Free; end;
end;

function TWorkbenchImage.SortSections: TBytes;
var Order: TArray<Integer>; I, J, Temp: Integer;
begin
  RequireWritable; SetLength(Order, Length(FLayout.Sections));
  for I := 0 to High(Order) do Order[I] := I;
  for I := 1 to High(Order) do
  begin
    Temp := Order[I]; J := I - 1;
    while (J >= 0) and (FLayout.Sections[Order[J]].VirtualAddress > FLayout.Sections[Temp].VirtualAddress) do
    begin Order[J + 1] := Order[J]; Dec(J); end;
    Order[J + 1] := Temp;
  end;
  Need(Number(FPe + 12, 4) = 0, 'COFF symbol section indices prevent section-table reordering');
  Result := Copy(FBytes);
  for I := 0 to High(Order) do Move(FBytes[FTable + Int64(Order[I]) * 40], Result[FTable + Int64(I) * 40], 40);
end;

function TWorkbenchImage.RemoveEmptySection(AIndex: Integer): TBytes;
var S: TLayoutSection; D: TWorkbenchDirectory; R: TWorkbenchExport; Rel: TWorkbenchRelocation;
  P, H: Int64; I: Integer; V: UInt64;
  function Contains(ARva: UInt64): Boolean;
  begin Result := (ARva >= S.VirtualAddress) and (ARva < UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize))); end;
begin
  RequireWritable; CheckSectionIndex(AIndex); CheckAuxiliaryPointers; S := FLayout.Sections[AIndex];
  Need(Length(FLayout.Sections) > 1, 'Cannot remove the last section');
  Need(not Contains(Number(FOpt + 16, 4)), 'Section contains the entry point');
  for D in Directories do if (D.Index <> 4) and (D.Address <> 0) then
    Need(not Contains(D.Address) and ((UInt64(D.Address) + D.Size <= S.VirtualAddress) or
      (D.Address >= UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize)))), 'Section is referenced by a directory');
  for R in ExportRows do Need(not Contains(R.Rva), 'Section is referenced by an export');
  for Rel in Relocations do Need(not Contains(Rel.Rva), 'Section is referenced by a base relocation');
  if FDirCount > 9 then
  begin
    D := DirectoryAt(9);
    if D.Address <> 0 then
    begin
      if FIs64 then I := 8 else I := 4;
      P := MapSpan(D.Address, I * 4 + 8);
      for H := 0 to 3 do
      begin
        V := Number(P + H * I, I);
        Need((V < FImageBase) or not Contains(V - FImageBase), 'TLS points into the section');
      end;
    end;
  end;
  for P := S.RawPointer to Int64(S.RawPointer) + S.RawSize - 1 do Need(FBytes[P] = 0, 'Only completely zero-filled raw sections may be removed');
  if S.RawSize > 0 then Result := ShiftRaw(S.RawPointer, S.RawSize, 0, AIndex) else Result := Copy(FBytes);
  P := FTable + Int64(AIndex) * 40;
  if AIndex < High(FLayout.Sections) then Move(Result[P + 40], Result[P], (Length(FLayout.Sections) - AIndex - 1) * 40);
  FillChar(Result[FTable + Int64(High(FLayout.Sections)) * 40], 40, 0);
  Store(Result, FPe + 6, 2, Length(FLayout.Sections) - 1); RecountImage(Result);
end;

function TWorkbenchImage.FillRange(AOffset, ASize: Int64; const APattern: TBytes): TBytes;
var P, N: Int64;
begin
  RequireWritable; Span(FBytes, AOffset, ASize);
  Need((ASize > 0) and (Length(APattern) > 0) and (Length(APattern) <= 256), 'Fill needs a nonempty range and a 1..256 byte pattern');
  Result := Copy(FBytes); P := 0;
  while P < ASize do
  begin
    N := Min(Int64(Length(APattern)), ASize - P); Move(APattern[0], Result[AOffset + P], N); Inc(P, N);
  end;
end;

function TWorkbenchImage.CopyRange(ASource, ADestination, ASize: Int64): TBytes;
begin
  RequireWritable; Need(ASize > 0, 'Copy needs a nonempty range');
  Span(FBytes, ASource, ASize); Span(FBytes, ADestination, ASize);
  Result := Copy(FBytes); Move(FBytes[ASource], Result[ADestination], ASize);
end;

function TWorkbenchImage.ReplaceMatches(AOffset: Int64; AExpectedCount: Integer;
  const APattern: string; const AReplacement: TBytes): TBytes;
var Pattern: TWorkbenchPattern; Hits: TArray<TWorkbenchHit>; H: TWorkbenchHit; Last: Int64; Truncated: Boolean;
begin
  RequireWritable; Pattern := WorkbenchParsePattern(APattern);
  Need(Length(Pattern.Bytes) = Length(AReplacement), 'Replacement must have exactly the search-pattern length');
  Need((AExpectedCount >= 1) and (AExpectedCount <= WorkbenchMaxRows), 'Enter the exact expected match count (1..8192)');
  Hits := Search(Pattern, AOffset, WorkbenchMaxRows, Truncated);
  Need(not Truncated and (Length(Hits) = AExpectedCount), 'Match count differs from the explicit expectation; no replacements applied');
  Last := -1; Result := Copy(FBytes);
  for H in Hits do
  begin
    Need(H.Offset >= Last, 'Overlapping matches are ambiguous; use a more specific pattern');
    Move(AReplacement[0], Result[H.Offset], Length(AReplacement)); Last := H.Offset + H.Size;
  end;
end;

function TWorkbenchImage.WriteText(AOffset, ACapacity: Int64; const AEncoding, AText: string): TBytes;
var B: TBytes; C: Char; Width: Integer;
begin
  RequireWritable; Span(FBytes, AOffset, ACapacity);
  Need((ACapacity > 0) and (ACapacity <= WorkbenchMaxPayload) and (Pos(#0, AText) = 0), 'Invalid text span or embedded null');
  if AEncoding = 'ascii' then
  begin
    for C in AText do Need(Ord(C) <= 127, 'Text contains non-ASCII characters');
    B := TEncoding.ASCII.GetBytes(AText); Width := 1;
  end
  else if AEncoding = 'utf16le' then begin B := TEncoding.Unicode.GetBytes(AText); Width := 2; end
  else if AEncoding = 'utf8' then begin B := TEncoding.UTF8.GetBytes(AText); Width := 1; end
  else raise ERestoreWorkbench.Create('Text encoding must be ascii, utf8 or utf16le');
  Need((ACapacity mod Width = 0) and (Length(B) + Width <= ACapacity), 'Text plus null terminator must fit the exact byte capacity');
  Result := Copy(FBytes); FillChar(Result[AOffset], ACapacity, 0);
  if Length(B) > 0 then Move(B[0], Result[AOffset], Length(B));
end;

function TWorkbenchImage.AppendOverlay(const AData: TBytes): TBytes;
begin
  RequireWritable;
  Need((Length(AData) > 0) and (Length(AData) <= WorkbenchMaxPayload) and
    (Int64(Length(FBytes)) + Length(AData) <= WorkbenchMaxImage), 'Append payload exceeds image budget');
  Result := Copy(FBytes); SetLength(Result, Length(FBytes) + Length(AData)); Move(AData[0], Result[Length(FBytes)], Length(AData));
end;

function WorkbenchColumns(const ALine: string; ACount: Integer): TArray<string>;
var I, Start, N: Integer;
begin
  SetLength(Result, ACount); Start := 1; N := 0;
  for I := 1 to Length(ALine) do if ALine[I] = #9 then
  begin
    Need(N < ACount - 1, 'Too many tab-separated columns');
    Result[N] := Copy(ALine, Start, I - Start); Inc(N); Start := I + 1;
  end;
  Need(N = ACount - 1, 'Use exactly ' + IntToStr(ACount) + ' tab-separated columns');
  Result[N] := Copy(ALine, Start, MaxInt);
end;

procedure CheckAsciiName(const AName: string; AAllowEmpty: Boolean);
var C: Char;
begin
  Need((AAllowEmpty or (AName <> '')) and (Length(AName) <= 4096), 'PE name must contain 1..4096 printable ASCII characters');
  for C in AName do Need((Ord(C) >= 32) and (Ord(C) <= 126), 'PE name contains control or non-ASCII characters');
end;

function OrdinalCompare(const A, B: string): Integer;
var I, N: Integer;
begin
  N := Min(Length(A), Length(B));
  for I := 1 to N do if A[I] <> B[I] then Exit(Ord(A[I]) - Ord(B[I]));
  Result := Length(A) - Length(B);
end;

function TWorkbenchImage.ExportInfo: TWorkbenchExportInfo;
var D: TWorkbenchDirectory; P: Int64;
begin
  Result := Default(TWorkbenchExportInfo); Result.BaseOrdinal := 1; Result.DllName := 'edited.dll';
  if FDirCount = 0 then Exit;
  D := DirectoryAt(0); if D.Address = 0 then Exit;
  Need(D.Mapped and (D.Size >= 40), 'Invalid export directory'); P := MapSpan(D.Address, 40);
  Result.Characteristics := Cardinal(Number(P, 4)); Result.TimeDateStamp := Cardinal(Number(P + 4, 4));
  Result.MajorVersion := Word(Number(P + 8, 2)); Result.MinorVersion := Word(Number(P + 10, 2));
  Result.DllName := AsciiAt(Number(P + 12, 4)); Result.BaseOrdinal := Cardinal(Number(P + 16, 4));
  Result.SlotCount := Cardinal(Number(P + 20, 4));
  Need((Result.SlotCount <= WorkbenchMaxRows) and (UInt64(Result.BaseOrdinal) + Result.SlotCount <= UInt64(High(Cardinal)) + 1), 'Export ordinal span exceeds budget');
end;

function TWorkbenchImage.ExportDefinition: string;
var Info: TWorkbenchExportInfo; Rows: TArray<TWorkbenchExport>; BySlot: TArray<TArray<Integer>>;
  I, J: Integer; B: TStringBuilder; R: TWorkbenchExport;
begin
  Info := ExportInfo; Rows := ExportRows; SetLength(BySlot, Info.SlotCount);
  for I := 0 to High(Rows) do
  begin
    Need((Rows[I].Ordinal >= Info.BaseOrdinal) and (Rows[I].Ordinal - Info.BaseOrdinal < Info.SlotCount), 'Export ordinal is outside its table');
    J := Integer(Rows[I].Ordinal - Info.BaseOrdinal); BySlot[J] := BySlot[J] + [I];
  end;
  B := TStringBuilder.Create;
  try
    B.Append('# ordinal<TAB>RVA<TAB>name (empty = ordinal only)<TAB>forwarder (RVA must be 0)').Append(sLineBreak);
    for I := 0 to High(BySlot) do
      if Length(BySlot[I]) = 0 then
        B.Append(UIntToStr(UInt64(Info.BaseOrdinal) + UInt64(I))).Append(#9'0'#9#9).Append(sLineBreak)
      else for J in BySlot[I] do
      begin
        R := Rows[J]; B.Append(UIntToStr(R.Ordinal)).Append(#9);
        if R.Forwarder <> '' then B.Append('0') else B.Append('0x' + IntToHex(R.Rva, 8));
        B.Append(#9); if R.Named then B.Append(R.Name);
        B.Append(#9).Append(R.Forwarder).Append(sLineBreak);
      end;
    Result := B.ToString; Need(Length(Result) <= WorkbenchMaxPayload, 'Export definition exceeds text budget');
  finally B.Free; end;
end;

function TWorkbenchImage.TableStorage(AIndex: Integer; ASize: Cardinal; const APrefix: string;
  AFlags: Cardinal; out ARva: Cardinal; out AOffset: Int64; AMaxSize: Cardinal): TBytes;
var B: TBytes; Image, Next: TWorkbenchImage; D, Other: TWorkbenchDirectory; S: TLayoutSection;
  I, J, Index: Integer; P: Int64; Name: string; CanReuse, Exists: Boolean;
begin
  RequireWritable;
  Need((AIndex >= 0) and (AIndex < 16) and (ASize > 0) and (ASize <= AMaxSize), 'Invalid table allocation');
  Need(FDirs + (AIndex + 1) * 8 <= FTable, 'Optional header has no space for this directory');
  B := Copy(FBytes);
  if FDirCount <= AIndex then
  begin
    for I := FDirCount to AIndex do Need((Number(FDirs + I * 8, 4) = 0) and
      (Number(FDirs + I * 8 + 4, 4) = 0), 'Inactive directory slots contain data');
    Store(B, FDirs - 4, 4, AIndex + 1);
  end;
  Image := TWorkbenchImage.Create(B);
  try
    D := Image.DirectoryAt(AIndex); Index := -1;
    if D.Address <> 0 then Index := LayoutSectionOfRva(Image.FLayout, D.Address);
    CanReuse := False;
    if Index >= 0 then
    begin
      S := Image.FLayout.Sections[Index]; Name := Image.SectionName(Index);
      CanReuse := (Copy(Name, 1, Length(APrefix)) = APrefix) and (D.Address = S.VirtualAddress) and
        (D.Size <= S.RawSize) and (ASize <= S.RawSize) and (Number(FTable + Int64(Index) * 40 + 36, 4) = AFlags);
      if CanReuse then
      begin
        for Other in Image.Directories do if (Other.Index <> AIndex) and (Other.Index <> 4) and (Other.Address <> 0) then
          if (UInt64(Other.Address) < UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize))) and
            (UInt64(Other.Address) + Max(UInt64(Other.Size), UInt64(1)) > S.VirtualAddress) then CanReuse := False;
        if (Image.Number(FOpt + 16, 4) >= S.VirtualAddress) and
          (Image.Number(FOpt + 16, 4) < UInt64(S.VirtualAddress) + Max(UInt64(S.VirtualSize), UInt64(S.RawSize))) then CanReuse := False;
        for P := Int64(S.RawPointer) + D.Size to Int64(S.RawPointer) + S.RawSize - 1 do
          if B[P] <> 0 then begin CanReuse := False; Break; end;
      end;
    end;
    if CanReuse then
    begin
      Result := B; ARva := S.VirtualAddress; AOffset := S.RawPointer;
      FillChar(Result[AOffset], S.RawSize, 0);
      Store(Result, FTable + Int64(Index) * 40 + 8, 4, Max(UInt64(S.VirtualSize), UInt64(ASize))); RecountImage(Result);
    end
    else
    begin
      Name := '';
      for I := 0 to 95 do
      begin
        if I = 0 then Name := APrefix else Name := APrefix + IntToHex(I, 2);
        Exists := False;
        for J := 0 to High(Image.FLayout.Sections) do if Image.SectionName(J) = Name then begin Exists := True; Break; end;
        if not Exists then Break;
      end;
      Need(not Exists, 'No free table section name');
      B := Image.GrowHeaders(Length(Image.FLayout.Sections) + 1); Next := TWorkbenchImage.Create(B);
      try Result := Next.AddSection(Name, AFlags, ASize, nil, AMaxSize); finally Next.Free; end;
      Next := TWorkbenchImage.Create(Result);
      try S := Next.FLayout.Sections[High(Next.FLayout.Sections)]; ARva := S.VirtualAddress; AOffset := S.RawPointer;
      finally Next.Free; end;
    end;
    Store(Result, FDirs + AIndex * 8, 4, ARva); Store(Result, FDirs + AIndex * 8 + 4, 4, ASize);
  finally Image.Free; end;
end;

function TWorkbenchImage.InstallResources(const APayload: TBytes; const ADataEntries: TArray<Cardinal>): TBytes;
var Rva, Entry: Cardinal; Dest, Slot, P: Int64; B: TBytes; V, Extent, RawSize: UInt64;
  I, Index: Integer; After: TWorkbenchImage; Occupied: Boolean; D: TWorkbenchDirectory; S, Other: TLayoutSection;
begin
  RequireWritable;
  Need((Length(APayload) >= 16) and (Length(APayload) <= 16 * 1024 * 1024), 'Resource tree exceeds budget');
  B := Copy(APayload); Slot := FTable + Int64(Length(FLayout.Sections)) * 40; Occupied := False;
  for P := Slot to Min(Slot + 39, Int64(FLayout.SizeOfHeaders) - 1) do
    if FBytes[P] <> 0 then begin Occupied := True; Break; end;
  if Occupied then
  begin
    // Preserve legacy linker bytes after the section table; never zero them to make a slot.
    D := DirectoryAt(2); Index := LayoutSectionOfRva(FLayout, D.Address);
    Need(Index >= 0, 'Occupied header slack and no existing resource section to extend'); S := FLayout.Sections[Index];
    Need((Number(FTable + Int64(Index) * 40 + 36, 4) and $20000000 = 0) and (S.RawSize > 0), 'Resource-tail growth requires a non-executable resource section');
    Extent := Max(UInt64(S.VirtualSize), UInt64(S.RawSize));
    for I := 0 to High(FLayout.Sections) do if I <> Index then
    begin Other := FLayout.Sections[I]; Need(Other.VirtualAddress < S.VirtualAddress, 'Occupied header slack: resource section is not the final virtual section'); end;
    Need(UInt64(S.RawPointer) + S.RawSize = UInt64(Length(FBytes)), 'Legacy resource-tail growth refuses overlays and non-final raw sections');
    V := Aligned(Extent, 4); RawSize := Aligned(V + UInt64(Length(B)), FLayout.FileAlignment);
    Need((RawSize <= WorkbenchMaxImage) and (UInt64(S.VirtualAddress) + V + UInt64(Length(B)) <= High(Cardinal)), 'Resource-tail growth exceeds image budget');
    Result := ResizeSection(Index, Cardinal(RawSize), Cardinal(V + UInt64(Length(B))));
    Rva := Cardinal(UInt64(S.VirtualAddress) + V); Dest := Int64(UInt64(S.RawPointer) + V);
    Store(Result, FDirs + 16, 4, Rva); Store(Result, FDirs + 20, 4, Length(B));
  end
  else Result := TableStorage(2, Length(B), '.nlmrs', $40000040, Rva, Dest, 16 * 1024 * 1024);
  for I := 0 to High(ADataEntries) do
  begin
    Entry := ADataEntries[I]; Span(B, Entry, 16); V := 0; Move(B[Entry], V, 4);
    Need(V < UInt64(Length(B)), 'Resource data fixup exceeds tree');
    Store(B, Entry, 4, UInt64(Rva) + V);
  end;
  Move(B[0], Result[Dest], Length(B));
  After := TWorkbenchImage.Create(Result);
  try After.ValidateForWrite; finally After.Free; end;
end;

function TWorkbenchImage.RebuildExports(const AName: string; ABase, ATimeStamp: Cardinal; const AText: string): TBytes;
type
  TSlot = record Used, Named: Boolean; Rva: Cardinal; Forwarder: string; end;
var Lines: TStringList; Parts: TArray<string>; Slots: TArray<TSlot>; Rows: TList<TWorkbenchExport>;
  Names: TDictionary<string, Boolean>; NameOrder: TArray<Integer>; Info: TWorkbenchExportInfo;
  Row: TWorkbenchExport; I, J, K, Count, Index, Tmp, Dot: Integer; V, Size: UInt64;
  Rva: Cardinal; Dest: Int64; Blob: TBytes; Cursor, NameTable, OrdTable: Integer; Line: string;
  function AddString(const S: string): Cardinal;
  var X: Integer;
  begin
    Result := Rva + Cardinal(Cursor);
    for X := 1 to Length(S) do Blob[Cursor + X - 1] := Byte(Ord(S[X]));
    Inc(Cursor, Length(S) + 1);
  end;
  procedure CheckForwarder(const S: string);
  var ModuleName, SymbolName: string; C: Char; N: UInt64;
  begin
    CheckAsciiName(S, False); Dot := LastDelimiter('.', S);
    Need((Dot > 1) and (Dot < Length(S)), 'Forwarder must be module.symbol or module.#ordinal');
    ModuleName := Copy(S, 1, Dot - 1); SymbolName := Copy(S, Dot + 1, MaxInt);
    for C in ModuleName do Need(CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_', '-', '.']), 'Invalid forwarder module name');
    if SymbolName[1] = '#' then
    begin N := WorkbenchUnsigned(Copy(SymbolName, 2, MaxInt)); Need((N > 0) and (N <= High(Word)), 'Forwarder ordinal must be 1..65535'); end;
  end;
begin
  RequireWritable; CheckAsciiName(AName, False); Need(Length(AText) <= WorkbenchMaxPayload, 'Export definition exceeds budget');
  Info := ExportInfo; Slots := nil; Lines := TStringList.Create; Rows := nil; Names := nil;
  try
    Rows := TList<TWorkbenchExport>.Create; Names := TDictionary<string, Boolean>.Create;
    Lines.Text := AText; Count := 0;
    Need(Lines.Count <= WorkbenchMaxRows * 2 + 32, 'Export definition has too many lines');
    for I := 0 to Lines.Count - 1 do
    begin
      Line := Lines[I]; if (Trim(Line) = '') or (Copy(Trim(Line), 1, 1) = '#') then Continue;
      Parts := WorkbenchColumns(Line, 4); Row := Default(TWorkbenchExport);
      V := WorkbenchUnsigned(Parts[0]); Need((V >= ABase) and (V <= High(Cardinal)) and (V - ABase < WorkbenchMaxRows), 'Export ordinal span exceeds 8192 slots');
      Row.Ordinal := Cardinal(V); Index := Integer(V - ABase);
      V := WorkbenchUnsigned(Parts[1]); Need(V <= High(Cardinal), 'Export RVA exceeds 32 bits'); Row.Rva := Cardinal(V);
      Row.Name := Parts[2]; Row.Named := Row.Name <> ''; Row.Forwarder := Parts[3];
      CheckAsciiName(Row.Name, True);
      if Row.Forwarder <> '' then begin Need(Row.Rva = 0, 'Forwarded exports require RVA 0'); CheckForwarder(Row.Forwarder); end
      else if Row.Rva <> 0 then
        Need((Row.Rva < FLayout.SizeOfHeaders) or (LayoutSectionOfRva(FLayout, Row.Rva) >= 0), 'Export target is outside the virtual image');
      Need(not Row.Named or (Row.Rva <> 0) or (Row.Forwarder <> ''), 'A named export needs a target');
      if Index >= Length(Slots) then SetLength(Slots, Index + 1);
      if Slots[Index].Used then Need((Slots[Index].Rva = Row.Rva) and (Slots[Index].Forwarder = Row.Forwarder), 'Aliases of one ordinal must have the same target')
      else begin Slots[Index].Used := True; Slots[Index].Rva := Row.Rva; Slots[Index].Forwarder := Row.Forwarder; end;
      if Row.Named then
      begin
        Need(not Names.ContainsKey(Row.Name), 'Duplicate export name: ' + Row.Name); Names.Add(Row.Name, True); Rows.Add(Row); Slots[Index].Named := True;
      end;
      Inc(Count); Need(Count <= WorkbenchMaxRows * 2, 'Export rows exceed budget');
    end;
    Need(Length(Slots) > 0, 'Provide at least one export slot; removing the whole directory is a separate explicit edit');
    Count := Rows.Count;
    for I := 0 to High(Slots) do if not Slots[I].Named and ((Slots[I].Rva <> 0) or (Slots[I].Forwarder <> '')) then Inc(Count);
    Need(Count <= WorkbenchMaxRows, 'Export inventory would exceed row budget');
    SetLength(NameOrder, Rows.Count); for I := 0 to High(NameOrder) do NameOrder[I] := I;
    for I := 1 to High(NameOrder) do
    begin
      Tmp := NameOrder[I]; J := I - 1;
      while (J >= 0) and (OrdinalCompare(Rows[NameOrder[J]].Name, Rows[Tmp].Name) > 0) do
      begin NameOrder[J + 1] := NameOrder[J]; Dec(J); end; NameOrder[J + 1] := Tmp;
    end;
    Size := 40 + UInt64(Length(Slots)) * 4 + UInt64(Rows.Count) * 6 + UInt64(Length(AName)) + 1;
    for I := 0 to High(Slots) do if Slots[I].Forwarder <> '' then Inc(Size, Length(Slots[I].Forwarder) + 1);
    for Row in Rows do Inc(Size, Length(Row.Name) + 1);
    Need(Size <= WorkbenchMaxPayload, 'Rebuilt export table exceeds payload budget');
    Result := TableStorage(0, Cardinal(Size), '.nlexp', $40000040, Rva, Dest);
    SetLength(Blob, Integer(Size)); FillChar(Blob[0], Length(Blob), 0);
    NameTable := 40 + Length(Slots) * 4; OrdTable := NameTable + Rows.Count * 4;
    Cursor := OrdTable + Rows.Count * 2;
    Store(Blob, 0, 4, Info.Characteristics); Store(Blob, 4, 4, ATimeStamp);
    Store(Blob, 8, 2, Info.MajorVersion); Store(Blob, 10, 2, Info.MinorVersion);
    Store(Blob, 12, 4, AddString(AName)); Store(Blob, 16, 4, ABase);
    Store(Blob, 20, 4, Length(Slots)); Store(Blob, 24, 4, Rows.Count); Store(Blob, 28, 4, UInt64(Rva) + 40);
    if Rows.Count > 0 then
    begin Store(Blob, 32, 4, UInt64(Rva) + UInt64(NameTable)); Store(Blob, 36, 4, UInt64(Rva) + UInt64(OrdTable)); end;
    for I := 0 to High(Slots) do
    begin
      if Slots[I].Forwarder <> '' then V := AddString(Slots[I].Forwarder)
      else begin
        V := Slots[I].Rva;
        Need((V = 0) or (V < Rva) or (V >= UInt64(Rva) + Size), 'Direct export target falls inside the new forwarder range');
      end;
      Store(Blob, 40 + Int64(I) * 4, 4, V);
    end;
    for K := 0 to High(NameOrder) do
    begin
      Row := Rows[NameOrder[K]]; Store(Blob, NameTable + Int64(K) * 4, 4, AddString(Row.Name));
      Store(Blob, OrdTable + Int64(K) * 2, 2, Row.Ordinal - ABase);
    end;
    Need(Cursor = Length(Blob), 'Export table serialization length mismatch'); Move(Blob[0], Result[Dest], Length(Blob));
  finally Names.Free; Rows.Free; Lines.Free; end;
end;

function TWorkbenchImage.Relocations: TArray<TWorkbenchRelocation>;
var D: TWorkbenchDirectory; Posn, P, BlockSize, Count, I, Visits: Int64; Page, PackedValue, Target: UInt64;
  R: TWorkbenchRelocation; Rows: TList<TWorkbenchRelocation>;
begin
  Result := nil; if FDirCount <= 5 then Exit;
  D := DirectoryAt(5); if D.Address = 0 then Exit;
  Need(D.Mapped, 'Relocation directory is not file-backed');
  Rows := TList<TWorkbenchRelocation>.Create;
  try
    Posn := 0; Visits := 0;
    while Posn < D.Size do
    begin
      Need(Int64(D.Size) - Posn >= 8, 'Truncated relocation block');
      P := D.Offset + Posn; Page := Number(P, 4); BlockSize := Int64(Number(P + 4, 4));
      Need((Page mod $1000 = 0) and (BlockSize >= 8) and (BlockSize mod 4 = 0) and
        (BlockSize <= Int64(D.Size) - Posn), 'Invalid relocation block'); Count := (BlockSize - 8) div 2;
      Inc(Visits, Count + 1); Need(Visits <= WorkbenchMaxRows * 4, 'Relocation table exceeds decode budget');
      for I := 0 to Count - 1 do
      begin
        PackedValue := Number(P + 8 + I * 2, 2); R := Default(TWorkbenchRelocation); R.Kind := Integer(PackedValue shr 12);
        if R.Kind = 0 then Continue;
        Need(((R.Kind = 3) and not FIs64) or ((R.Kind = 10) and FIs64), 'Relocation editor supports x86 HIGHLOW and x64 DIR64 only');
        if FIs64 then R.Width := 8 else R.Width := 4;
        Target := Page + (PackedValue and $FFF); Need(Target <= High(Cardinal), 'Relocation target overflow');
        R.Rva := Cardinal(Target); R.EntryOffset := P + 8 + I * 2; R.TargetOffset := MapSpan(Target, R.Width);
        Rows.Add(R); Need(Rows.Count <= WorkbenchMaxRows, 'Relocation inventory exceeds row budget');
      end;
      Inc(Posn, BlockSize);
    end;
    Result := Rows.ToArray;
  finally Rows.Free; end;
end;

function TWorkbenchImage.RelocationDefinition: string;
var R: TWorkbenchRelocation; B: TStringBuilder;
begin
  B := TStringBuilder.Create;
  try
    B.Append('# RVA<TAB>type (3 = HIGHLOW, 10 = DIR64)').Append(sLineBreak);
    for R in Relocations do B.Append('0x' + IntToHex(R.Rva, 8)).Append(#9).Append(IntToStr(R.Kind)).Append(sLineBreak);
    Result := B.ToString;
  finally B.Free; end;
end;

function TWorkbenchImage.RebuildRelocations(const AText: string): TBytes;
var Lines: TStringList; Parts: TArray<string>; Targets: TList<Cardinal>; Line: string;
  I, J, First, Count, W, Kind: Integer; V, N, Size: UInt64; Blob: TBytes;
  P, BlockSize: Integer; Rva, Page: Cardinal; Dest: Int64; Existing: TArray<TWorkbenchRelocation>; D: TWorkbenchDirectory;
begin
  RequireWritable; Need(Length(AText) <= WorkbenchMaxPayload, 'Relocation definition exceeds budget');
  Existing := Relocations;
  Need(Length(Existing) <= WorkbenchMaxRows, 'Original relocation inventory exceeds budget');
  Lines := TStringList.Create; Targets := nil;
  try
    Targets := TList<Cardinal>.Create; Lines.Text := AText;
    Need(Lines.Count <= WorkbenchMaxRows + 32, 'Relocation definition has too many lines');
    if FIs64 then begin W := 8; Kind := 10; end else begin W := 4; Kind := 3; end;
    for I := 0 to Lines.Count - 1 do
    begin
      Line := Lines[I]; if (Trim(Line) = '') or (Copy(Trim(Line), 1, 1) = '#') then Continue;
      Parts := WorkbenchColumns(Line, 2); V := WorkbenchUnsigned(Parts[0]); N := WorkbenchUnsigned(Parts[1]);
      Need((V <= High(Cardinal)) and (N = UInt64(Kind)), 'Relocation type must match image bitness');
      MapSpan(V, W); Targets.Add(Cardinal(V)); Need(Targets.Count <= WorkbenchMaxRows, 'Relocation count exceeds budget');
    end;
    Need(Targets.Count > 0, 'An empty relocation rebuild is not permitted; ASLR flags are not silently disabled');
    Targets.Sort;
    for I := 1 to Targets.Count - 1 do Need(UInt64(Targets[I]) >= UInt64(Targets[I - 1]) + UInt64(W), 'Duplicate or overlapping relocation targets');
    Size := 0; I := 0;
    while I < Targets.Count do
    begin
      Page := Targets[I] and $FFFFF000; First := I;
      while (I < Targets.Count) and (Targets[I] and $FFFFF000 = Page) do Inc(I);
      Count := I - First; Inc(Size, 8 + UInt64((Count + 1) and not 1) * 2);
    end;
    Need(Size <= WorkbenchMaxPayload, 'Relocation table exceeds payload budget');
    Result := TableStorage(5, Cardinal(Size), '.nlrel', $42000040, Rva, Dest);
    if FDirCount > 5 then D := DirectoryAt(5) else D := Default(TWorkbenchDirectory);
    for I := 0 to Targets.Count - 1 do
    begin
      V := Targets[I]; Need((V + UInt64(W) <= Rva) or (V >= UInt64(Rva) + Size), 'A relocation cannot target its rebuilt table');
      if D.Address <> 0 then Need((V + UInt64(W) <= D.Address) or (V >= UInt64(D.Address) + D.Size), 'Relocation target lies inside the old relocation table');
    end;
    SetLength(Blob, Integer(Size)); FillChar(Blob[0], Length(Blob), 0); I := 0; P := 0;
    while I < Targets.Count do
    begin
      Page := Targets[I] and $FFFFF000; First := I;
      while (I < Targets.Count) and (Targets[I] and $FFFFF000 = Page) do Inc(I);
      Count := I - First; BlockSize := 8 + ((Count + 1) and not 1) * 2;
      Store(Blob, P, 4, Page); Store(Blob, P + 4, 4, BlockSize);
      for J := 0 to Count - 1 do Store(Blob, P + 8 + J * 2, 2, (Cardinal(Kind) shl 12) or (Targets[First + J] and $FFF));
      Inc(P, BlockSize);
    end;
    Move(Blob[0], Result[Dest], Length(Blob)); Store(Result, FPe + 22, 2, Number(FPe + 22, 2) and $FFFE);
  finally Targets.Free; Lines.Free; end;
end;

function TWorkbenchImage.DebugRows: TArray<TWorkbenchDebug>;
var D: TWorkbenchDirectory; I, HeadSize, N: Integer; P: Int64; Row: TWorkbenchDebug; G: TGUID;
begin
  Result := nil; if FDirCount <= 6 then Exit;
  D := DirectoryAt(6); if D.Address = 0 then Exit;
  Need(D.Mapped and (D.Size mod 28 = 0) and (D.Size div 28 <= WorkbenchMaxRows), 'Invalid debug directory');
  SetLength(Result, D.Size div 28);
  for I := 0 to High(Result) do
  begin
    P := D.Offset + Int64(I) * 28; Row := Default(TWorkbenchDebug); Row.Index := I; Row.EntryOffset := P;
    Row.Kind := Cardinal(Number(P + 12, 4)); Row.TimeDateStamp := Cardinal(Number(P + 4, 4));
    Row.Size := Cardinal(Number(P + 16, 4)); Row.Rva := Cardinal(Number(P + 20, 4)); Row.RawPointer := Cardinal(Number(P + 24, 4));
    Row.DataOffset := -1; Row.PathOffset := -1;
    if Row.Size > 0 then
    begin
      if Row.RawPointer <> 0 then begin Row.DataOffset := Row.RawPointer; Span(FBytes, Row.DataOffset, Row.Size); end;
      if Row.Rva <> 0 then
      begin
        P := MapSpan(Row.Rva, Row.Size);
        Need((Row.DataOffset < 0) or (Row.DataOffset = P), 'Debug RVA and file pointer disagree'); Row.DataOffset := P;
      end;
      Need(Row.DataOffset >= 0, 'Debug payload has no address');
    end;
    if (Row.Kind = 2) and (Row.Size >= 4) then
    begin
      P := Row.DataOffset; HeadSize := 0;
      case Number(P, 4) of
        $53445352: begin Row.Signature := 'RSDS'; HeadSize := 24; end;
        $3031424E: begin Row.Signature := 'NB10'; HeadSize := 16; end;
      else Row.Signature := '0x' + IntToHex(Number(P, 4), 8); end;
      if HeadSize > 0 then
      begin
        Need(Row.Size > Cardinal(HeadSize), 'Truncated CodeView record');
        Row.Age := Cardinal(Number(P + HeadSize - 4, 4));
        if HeadSize = 24 then begin Move(FBytes[P + 4], G, SizeOf(G)); Row.Guid := GUIDToString(G); end;
        Row.PathOffset := P + HeadSize; Row.PathCapacity := Integer(Row.Size) - HeadSize;
        Need(Row.PathCapacity <= WorkbenchMaxPayload, 'PDB path allocation exceeds budget');
        N := 0; while (N < Row.PathCapacity) and (FBytes[Row.PathOffset + N] <> 0) do Inc(N);
        Need(N < Row.PathCapacity, 'PDB path has no null terminator');
        Row.PdbPath := TEncoding.UTF8.GetString(FBytes, Integer(Row.PathOffset), N);
      end;
    end;
    Result[I] := Row;
  end;
end;

function TWorkbenchImage.EditDebug(AIndex: Integer; const AKind, AText: string;
  AValue: UInt64; const AData: TBytes): TBytes;
var Rows: TArray<TWorkbenchDebug>; Row: TWorkbenchDebug; B: TBytes;
begin
  RequireWritable; Rows := DebugRows;
  Need(Length(Rows) > 0, 'No debug records');
  if (AKind = 'debug-timestamp') and (AIndex = -1) then
  begin
    Need(AValue <= High(Cardinal), 'Timestamp exceeds 32 bits'); Result := Copy(FBytes);
    for Row in Rows do Store(Result, Row.EntryOffset + 4, 4, AValue); Exit;
  end;
  Need((AIndex >= 0) and (AIndex < Length(Rows)), 'Select a debug record'); Row := Rows[AIndex]; Result := Copy(FBytes);
  if AKind = 'debug-timestamp' then Store(Result, Row.EntryOffset + 4, 4, AValue)
  else
  begin
    Need((Row.Signature = 'RSDS') or (Row.Signature = 'NB10'), 'This action requires an RSDS or NB10 CodeView record');
    if AKind = 'debug-path' then
    begin
      Need(Pos(#0, AText) = 0, 'PDB path cannot contain a null'); B := TEncoding.UTF8.GetBytes(AText);
      Need(Length(B) + 1 <= Row.PathCapacity, 'PDB path must fit the existing CodeView capacity');
      FillChar(Result[Row.PathOffset], Row.PathCapacity, 0);
      if Length(B) > 0 then Move(B[0], Result[Row.PathOffset], Length(B));
    end
    else if AKind = 'debug-age' then Store(Result, Row.PathOffset - 4, 4, AValue)
    else if AKind = 'debug-guid' then
    begin
      Need((Row.Signature = 'RSDS') and (Length(AData) = 16), 'GUID editing requires RSDS and exactly 16 GUID bytes');
      Move(AData[0], Result[Row.DataOffset + 4], 16);
    end
    else raise ERestoreWorkbench.Create('Unsupported debug edit');
  end;
end;

function WorkbenchCompare(const ABefore, AAfter: TBytes; AMaxRanges: Integer): TWorkbenchDiff;
var I, Start, Last, Common: Integer; Rows: TList<TWorkbenchDiffRange>; R: TWorkbenchDiffRange;
  function Different(AAt: Integer): Boolean;
  begin Result := (AAt >= Common) or (ABefore[AAt] <> AAfter[AAt]); end;
begin
  Need((AMaxRanges > 0) and (AMaxRanges <= WorkbenchMaxRows), 'Invalid diff row limit');
  Need((Length(ABefore) <= WorkbenchMaxImage) and (Length(AAfter) <= WorkbenchMaxImage), 'Diff exceeds image budget');
  Result := Default(TWorkbenchDiff); Result.BeforeSize := Length(ABefore); Result.AfterSize := Length(AAfter);
  Common := Min(Length(ABefore), Length(AAfter)); Last := Max(Length(ABefore), Length(AAfter)); I := 0;
  Rows := TList<TWorkbenchDiffRange>.Create;
  try
    while I < Last do
    begin
      if not Different(I) then begin Inc(I); Continue; end;
      Start := I;
      repeat Inc(I); Inc(Result.ChangedBytes); until (I >= Last) or not Different(I) or (I = Common);
      if Rows.Count = AMaxRanges then begin Result.Truncated := True; Continue; end;
      R := Default(TWorkbenchDiffRange); R.Offset := Start; R.Size := I - Start; R.Kind := 'changed';
      if Start >= Length(ABefore) then R.Kind := 'added' else if Start >= Length(AAfter) then R.Kind := 'removed';
      if Start < Length(ABefore) then R.BeforeHex := WorkbenchHex(ABefore, Start, Min(32, Min(I - Start, Length(ABefore) - Start)));
      if Start < Length(AAfter) then R.AfterHex := WorkbenchHex(AAfter, Start, Min(32, Min(I - Start, Length(AAfter) - Start)));
      Rows.Add(R);
    end;
    Result.Ranges := Rows.ToArray;
  finally Rows.Free; end;
end;

end.
