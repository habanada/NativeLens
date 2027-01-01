// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeBuilder;

// Builds a new PE32 or PE32+ file (program or library) from sections, imports, exports and relocations.
//
// Layout: headers, then the import section (when there are imports), the sections in the order they were added,
// the export section and the relocation section. Section alignment is 4096 bytes, file alignment 512 bytes.
// Because the import section comes first, every import has to be added before the first address is asked for or
// the first section is added.

interface

uses
  System.SysUtils;

const
  PeSectionCode = $60000020;      // read, execute
  PeSectionData = $C0000040;      // read, write
  PeSectionReadOnly = $40000040;  // read

type
  EPeBuild = class(Exception);

  TPeBuilder = class
  private type
    TSection = record
      Name: string;
      Flags, VirtualSize: Cardinal;
      Data: TBytes;
    end;
    TImport = record
      Dll: string;
      Functions: TArray<string>;
    end;
    TSymbol = record
      Name: string;
      Section: Integer;
      Offset: Cardinal;
    end;
  private
    FIs64, FIsDll, FConsole, FImportsClosed, FHasEntry: Boolean;
    FImageBase: UInt64;
    FDllName: string;
    FEntry: TSymbol;
    FSections: TArray<TSection>;
    FImports: TArray<TImport>;
    FExports: TArray<TSymbol>;
    FRelocations: TArray<TSymbol>;
    function PointerSize: Integer;
    function FindImport(const ADll: string): Integer;
    function ImportBlob(ARva: Cardinal; out AIatOffset, AIatSize: Cardinal): TBytes;
    function ImportSectionSize: Cardinal;
    function ExportBlob(ARva: Cardinal): TBytes;
    function RelocationBlob: TBytes;
    procedure CheckSection(AIndex: Integer; AOffset, ASize: Cardinal);
  public
    constructor Create(AIs64, AIsDll: Boolean);
    // AFunction is a name or '#123' for an import by ordinal.
    procedure AddImport(const ADll, AFunction: string);
    // RVA of the address table slot the loader fills with the address of an added import.
    function IatRva(const ADll, AFunction: string): Cardinal;
    // Appends a section and returns its index. AVirtualSize 0 means the size of the data.
    function AddSection(const AName: string; AFlags: Cardinal; const AData: TBytes;
      AVirtualSize: Cardinal = 0): Integer;
    // Replaces the content of a section; the new data has to fit into its virtual size.
    procedure SetSectionData(AIndex: Integer; const AData: TBytes);
    function SectionRva(AIndex: Integer): Cardinal;
    // RVA the next added section gets.
    function NextSectionRva: Cardinal;
    procedure SetEntryPoint(ASection: Integer; AOffset: Cardinal);
    procedure AddExport(const AName: string; ASection: Integer; AOffset: Cardinal);
    // Marks a pointer-sized absolute address (image base + RVA) inside a section.
    procedure AddRelocation(ASection: Integer; AOffset: Cardinal);
    function Build: TBytes;
    property Is64: Boolean read FIs64;
    property IsDll: Boolean read FIsDll;
    // True: console program, False: window program.
    property Console: Boolean read FConsole write FConsole;
    property ImageBase: UInt64 read FImageBase write FImageBase;
    // Module name stored in the export directory.
    property DllName: string read FDllName write FDllName;
  end;

implementation

uses
  System.Math;

const
  SectionAlign = $1000;
  FileAlign = $200;
  MaxSections = 64;
  MaxImageSize = $10000000;
  PeOffset = $40;

function AlignUp(AValue, AUnit: Cardinal): Cardinal;
begin
  Result := (AValue + AUnit - 1) and not (AUnit - 1);
end;

procedure Need(ACondition: Boolean; const AText: string);
begin
  if not ACondition then
    raise EPeBuild.Create(AText);
end;

procedure Put(var ABytes: TBytes; AOffset: Integer; ASize: Integer; AValue: UInt64);
begin
  Need((AOffset >= 0) and (AOffset + ASize <= Length(ABytes)), 'Write outside the buffer');
  Move(AValue, ABytes[AOffset], ASize);
end;

procedure PutText(var ABytes: TBytes; AOffset: Integer; const AText: string);
var
  I: Integer;
begin
  Need((AOffset >= 0) and (AOffset + Length(AText) <= Length(ABytes)), 'Write outside the buffer');
  for I := 1 to Length(AText) do
    ABytes[AOffset + I - 1] := Byte(Ord(AText[I]));
end;

procedure CheckSymbolName(const AName: string; AMax: Integer);
var
  C: Char;
begin
  Need((AName <> '') and (Length(AName) <= AMax), 'A name is empty or too long');
  for C in AName do
    Need((Ord(C) > 32) and (Ord(C) < 127), 'A name has to be printable ASCII without spaces: ' + AName);
end;

// Ordinal comparison: the loader searches the export names with it.
function NameBefore(const A, B: string): Boolean;
var
  I: Integer;
begin
  for I := 1 to Min(Length(A), Length(B)) do
    if A[I] <> B[I] then
      Exit(Ord(A[I]) < Ord(B[I]));
  Result := Length(A) < Length(B);
end;

constructor TPeBuilder.Create(AIs64, AIsDll: Boolean);
begin
  inherited Create;
  FIs64 := AIs64;
  FIsDll := AIsDll;
  FConsole := True;
  if AIs64 then
    FImageBase := UInt64($140000000)
  else
    FImageBase := $400000;
  if AIsDll then
  begin
    if AIs64 then
      FImageBase := UInt64($180000000)
    else
      FImageBase := $10000000;
    FDllName := 'library.dll';
  end;
end;

function TPeBuilder.PointerSize: Integer;
begin
  if FIs64 then
    Result := 8
  else
    Result := 4;
end;

function TPeBuilder.FindImport(const ADll: string): Integer;
var
  I: Integer;
begin
  for I := 0 to High(FImports) do
    if SameText(FImports[I].Dll, ADll) then
      Exit(I);
  Result := -1;
end;

procedure TPeBuilder.AddImport(const ADll, AFunction: string);
var
  LIndex, LOrdinal: Integer;
  LName: string;
begin
  Need(not FImportsClosed, 'Imports have to be added before sections and addresses');
  CheckSymbolName(ADll, 255);
  CheckSymbolName(AFunction, 2048);
  if AFunction[1] = '#' then
  begin
    LOrdinal := StrToIntDef(Copy(AFunction, 2, MaxInt), -1);
    Need((LOrdinal >= 0) and (LOrdinal <= $FFFF), 'An import ordinal has to be 0 to 65535');
  end;
  LIndex := FindImport(ADll);
  if LIndex < 0 then
  begin
    Need(Length(FImports) < 1024, 'Too many imported libraries');
    LIndex := Length(FImports);
    SetLength(FImports, LIndex + 1);
    FImports[LIndex].Dll := ADll;
  end;
  for LName in FImports[LIndex].Functions do
    if LName = AFunction then
      Exit;
  Need(Length(FImports[LIndex].Functions) < 8192, 'Too many functions of one library');
  FImports[LIndex].Functions := FImports[LIndex].Functions + [AFunction];
end;

// descriptors, all address tables (one block), all lookup tables, hint/name entries, library names
function TPeBuilder.ImportBlob(ARva: Cardinal; out AIatOffset, AIatSize: Cardinal): TBytes;
var
  I, J, LStep: Integer;
  LTables, LLookup, LIat, LText, LSize: Cardinal;
  LValue: UInt64;
  LFunction: string;
begin
  LStep := PointerSize;
  LTables := 0;
  LSize := 0;
  for I := 0 to High(FImports) do
  begin
    Inc(LTables, Cardinal(Length(FImports[I].Functions) + 1) * Cardinal(LStep));
    Inc(LSize, AlignUp(Length(FImports[I].Dll) + 1, 2));
    for LFunction in FImports[I].Functions do
      if LFunction[1] <> '#' then
        Inc(LSize, AlignUp(2 + Length(LFunction) + 1, 2));
  end;
  AIatOffset := AlignUp(Cardinal(Length(FImports) + 1) * 20, 8);
  AIatSize := LTables;
  LIat := AIatOffset;
  LLookup := AIatOffset + LTables;
  LText := LLookup + LTables;
  Need(LText + LSize <= MaxImageSize, 'The import section is too large');
  SetLength(Result, LText + LSize);
  for I := 0 to High(FImports) do
  begin
    Put(Result, I * 20, 4, ARva + LLookup);
    Put(Result, I * 20 + 16, 4, ARva + LIat);
    for J := 0 to High(FImports[I].Functions) do
    begin
      LFunction := FImports[I].Functions[J];
      if LFunction[1] = '#' then
      begin
        LValue := UInt64(StrToInt(Copy(LFunction, 2, MaxInt)));
        if FIs64 then
          LValue := LValue or (UInt64(1) shl 63)
        else
          LValue := LValue or $80000000;
      end
      else
      begin
        LValue := ARva + LText;
        PutText(Result, LText + 2, LFunction);
        Inc(LText, AlignUp(2 + Length(LFunction) + 1, 2));
      end;
      Put(Result, LLookup, LStep, LValue);
      Put(Result, LIat, LStep, LValue);
      Inc(LLookup, LStep);
      Inc(LIat, LStep);
    end;
    // the terminating zero entry of both tables
    Inc(LLookup, LStep);
    Inc(LIat, LStep);
    Put(Result, I * 20 + 12, 4, ARva + LText);
    PutText(Result, LText, FImports[I].Dll);
    Inc(LText, AlignUp(Length(FImports[I].Dll) + 1, 2));
  end;
end;

function TPeBuilder.ImportSectionSize: Cardinal;
var
  LOffset, LSize: Cardinal;
begin
  if Length(FImports) = 0 then
    Exit(0);
  Result := AlignUp(Length(ImportBlob(SectionAlign, LOffset, LSize)), SectionAlign);
end;

function TPeBuilder.IatRva(const ADll, AFunction: string): Cardinal;
var
  I, J: Integer;
  LOffset, LSize: Cardinal;
begin
  FImportsClosed := True;
  ImportBlob(SectionAlign, LOffset, LSize);
  Result := SectionAlign + LOffset;
  for I := 0 to High(FImports) do
  begin
    for J := 0 to High(FImports[I].Functions) do
      if SameText(FImports[I].Dll, ADll) and (FImports[I].Functions[J] = AFunction) then
        Exit(Result + Cardinal(J * PointerSize));
    Inc(Result, Cardinal(Length(FImports[I].Functions) + 1) * Cardinal(PointerSize));
  end;
  raise EPeBuild.Create('This function is not imported: ' + ADll + '!' + AFunction);
end;

function TPeBuilder.NextSectionRva: Cardinal;
var
  LSection: TSection;
begin
  FImportsClosed := True;
  Result := SectionAlign + ImportSectionSize;
  for LSection in FSections do
    Inc(Result, AlignUp(LSection.VirtualSize, SectionAlign));
end;

function TPeBuilder.SectionRva(AIndex: Integer): Cardinal;
var
  I: Integer;
begin
  Need((AIndex >= 0) and (AIndex < Length(FSections)), 'No section with this index');
  Result := SectionAlign + ImportSectionSize;
  for I := 0 to AIndex - 1 do
    Inc(Result, AlignUp(FSections[I].VirtualSize, SectionAlign));
end;

function TPeBuilder.AddSection(const AName: string; AFlags: Cardinal; const AData: TBytes;
  AVirtualSize: Cardinal): Integer;
var
  LSize: Cardinal;
  LEnd: UInt64;
begin
  CheckSymbolName(AName, 8);
  LSize := AVirtualSize;
  if LSize = 0 then
    LSize := Length(AData);
  Need((LSize > 0) and (LSize <= MaxImageSize) and (Cardinal(Length(AData)) <= LSize),
    'A section needs a size, and its data has to fit into it');
  Need(Length(FSections) < MaxSections - 3, 'Too many sections');
  LEnd := UInt64(NextSectionRva) + LSize;
  Need(LEnd <= MaxImageSize, 'The image is too large');
  Result := Length(FSections);
  SetLength(FSections, Result + 1);
  FSections[Result].Name := AName;
  FSections[Result].Flags := AFlags;
  FSections[Result].VirtualSize := LSize;
  FSections[Result].Data := Copy(AData);
end;

procedure TPeBuilder.SetSectionData(AIndex: Integer; const AData: TBytes);
begin
  Need((AIndex >= 0) and (AIndex < Length(FSections)), 'No section with this index');
  Need(Cardinal(Length(AData)) <= FSections[AIndex].VirtualSize, 'The data does not fit into the section');
  FSections[AIndex].Data := Copy(AData);
end;

procedure TPeBuilder.CheckSection(AIndex: Integer; AOffset, ASize: Cardinal);
begin
  Need((AIndex >= 0) and (AIndex < Length(FSections)), 'No section with this index');
  Need(UInt64(AOffset) + ASize <= FSections[AIndex].VirtualSize, 'The offset lies outside the section');
end;

procedure TPeBuilder.SetEntryPoint(ASection: Integer; AOffset: Cardinal);
begin
  CheckSection(ASection, AOffset, 1);
  FEntry.Section := ASection;
  FEntry.Offset := AOffset;
  FHasEntry := True;
end;

procedure TPeBuilder.AddExport(const AName: string; ASection: Integer; AOffset: Cardinal);
var
  LSymbol: TSymbol;
begin
  CheckSymbolName(AName, 2048);
  CheckSection(ASection, AOffset, 1);
  Need(Length(FExports) < $FFFF, 'Too many exports');
  for LSymbol in FExports do
    Need(LSymbol.Name <> AName, 'This name is already exported: ' + AName);
  LSymbol.Name := AName;
  LSymbol.Section := ASection;
  LSymbol.Offset := AOffset;
  FExports := FExports + [LSymbol];
end;

procedure TPeBuilder.AddRelocation(ASection: Integer; AOffset: Cardinal);
var
  LSymbol: TSymbol;
begin
  CheckSection(ASection, AOffset, PointerSize);
  LSymbol := Default(TSymbol);
  LSymbol.Section := ASection;
  LSymbol.Offset := AOffset;
  FRelocations := FRelocations + [LSymbol];
end;

// directory, address table, name pointers, ordinals, module name, names
function TPeBuilder.ExportBlob(ARva: Cardinal): TBytes;
var
  I, J, LCount, LTemp: Integer;
  LOrder: TArray<Integer>;
  LFunctions, LNames, LOrdinals, LText, LSize: Cardinal;
begin
  LCount := Length(FExports);
  SetLength(LOrder, LCount);
  for I := 0 to LCount - 1 do
    LOrder[I] := I;
  for I := 1 to LCount - 1 do
  begin
    LTemp := LOrder[I];
    J := I - 1;
    while (J >= 0) and NameBefore(FExports[LTemp].Name, FExports[LOrder[J]].Name) do
    begin
      LOrder[J + 1] := LOrder[J];
      Dec(J);
    end;
    LOrder[J + 1] := LTemp;
  end;
  LFunctions := 40;
  LNames := LFunctions + Cardinal(LCount) * 4;
  LOrdinals := LNames + Cardinal(LCount) * 4;
  LText := LOrdinals + Cardinal(LCount) * 2;
  LSize := LText + Cardinal(Length(FDllName)) + 1;
  for I := 0 to LCount - 1 do
    Inc(LSize, Length(FExports[I].Name) + 1);
  SetLength(Result, LSize);
  Put(Result, 12, 4, ARva + LText);
  Put(Result, 16, 4, 1);
  Put(Result, 20, 4, LCount);
  Put(Result, 24, 4, LCount);
  Put(Result, 28, 4, ARva + LFunctions);
  Put(Result, 32, 4, ARva + LNames);
  Put(Result, 36, 4, ARva + LOrdinals);
  PutText(Result, LText, FDllName);
  Inc(LText, Length(FDllName) + 1);
  for I := 0 to LCount - 1 do
    Put(Result, LFunctions + Cardinal(I) * 4, 4, SectionRva(FExports[I].Section) + FExports[I].Offset);
  for I := 0 to LCount - 1 do
  begin
    Put(Result, LNames + Cardinal(I) * 4, 4, ARva + LText);
    Put(Result, LOrdinals + Cardinal(I) * 2, 2, LOrder[I]);
    PutText(Result, LText, FExports[LOrder[I]].Name);
    Inc(LText, Length(FExports[LOrder[I]].Name) + 1);
  end;
end;

function TPeBuilder.RelocationBlob: TBytes;
var
  I, J, LFirst, LCount, LSize, LAt: Integer;
  LTargets: TArray<Cardinal>;
  LTemp, LPage: Cardinal;
  LKind: Integer;
begin
  LCount := Length(FRelocations);
  SetLength(LTargets, LCount);
  for I := 0 to LCount - 1 do
  begin
    LTemp := SectionRva(FRelocations[I].Section) + FRelocations[I].Offset;
    J := I - 1;
    while (J >= 0) and (LTargets[J] > LTemp) do
    begin
      LTargets[J + 1] := LTargets[J];
      Dec(J);
    end;
    LTargets[J + 1] := LTemp;
  end;
  for I := 1 to LCount - 1 do
    Need(LTargets[I] >= LTargets[I - 1] + Cardinal(PointerSize), 'Two relocations overlap');
  if FIs64 then
    LKind := 10
  else
    LKind := 3;
  Result := nil;
  LFirst := 0;
  while LFirst < LCount do
  begin
    LPage := LTargets[LFirst] and not Cardinal($FFF);
    I := LFirst;
    while (I < LCount) and (LTargets[I] and not Cardinal($FFF) = LPage) do
      Inc(I);
    // block header and one word per entry, padded to four bytes with a zero (absolute) entry
    LSize := AlignUp(8 + (I - LFirst) * 2, 4);
    LAt := Length(Result);
    SetLength(Result, LAt + LSize);
    Put(Result, LAt, 4, LPage);
    Put(Result, LAt + 4, 4, LSize);
    for J := LFirst to I - 1 do
      Put(Result, LAt + 8 + (J - LFirst) * 2, 2, (LKind shl 12) or Integer(LTargets[J] - LPage));
    LFirst := I;
  end;
end;

function TPeBuilder.Build: TBytes;
var
  LAll: TArray<TSection>;
  LSection: TSection;
  I, LOpt, LOptSize, LDirs, LTable, LAt, LRaw, LImportIndex, LExportIndex, LRelocIndex: Integer;
  LRva, LHeaders, LIatOffset, LIatSize, LImportSize, LExportSize, LRelocSize, LCode, LData, LBss,
    LBaseOfCode, LBaseOfData, LEntry: Cardinal;
  LRvas: TArray<Cardinal>;
  LRawPointers: TArray<Cardinal>;
  LCharacteristics, LDllFlags: Integer;

  procedure Append(const AName: string; AFlags: Cardinal; const AData: TBytes);
  var
    LNew: TSection;
  begin
    LNew.Name := AName;
    LNew.Flags := AFlags;
    LNew.VirtualSize := Length(AData);
    LNew.Data := AData;
    LAll := LAll + [LNew];
  end;

  function RvaAfter: Cardinal;
  var
    LItem: TSection;
  begin
    Result := SectionAlign;
    for LItem in LAll do
      Inc(Result, AlignUp(LItem.VirtualSize, SectionAlign));
  end;

  procedure Directory(AIndex: Integer; ARva, ASize: Cardinal);
  begin
    Put(Result, LDirs + AIndex * 8, 4, ARva);
    Put(Result, LDirs + AIndex * 8 + 4, 4, ASize);
  end;

begin
  Need(Length(FSections) > 0, 'The image needs at least one section');
  Need(FHasEntry or FIsDll, 'A program needs an entry point');
  Need((FImageBase and $FFFF = 0) and (FImageBase > 0) and
    (FIs64 or (FImageBase < $80000000)), 'The image base has to be a multiple of 64 KB');
  CheckSymbolName(FDllName + '.', 256);
  FImportsClosed := True;
  LAll := nil;
  LImportIndex := -1;
  LExportIndex := -1;
  LRelocIndex := -1;
  LIatOffset := 0;
  LIatSize := 0;
  LImportSize := 0;
  LExportSize := 0;
  LRelocSize := 0;
  if Length(FImports) > 0 then
  begin
    LImportIndex := 0;
    Append('.idata', PeSectionData, ImportBlob(SectionAlign, LIatOffset, LIatSize));
    LImportSize := Cardinal(Length(FImports) + 1) * 20;
  end;
  for LSection in FSections do
    LAll := LAll + [LSection];
  if Length(FExports) > 0 then
  begin
    LExportIndex := Length(LAll);
    Append('.edata', PeSectionReadOnly, ExportBlob(RvaAfter));
    LExportSize := LAll[LExportIndex].VirtualSize;
  end;
  if Length(FRelocations) > 0 then
  begin
    LRelocIndex := Length(LAll);
    Append('.reloc', $42000040, RelocationBlob);
    LRelocSize := LAll[LRelocIndex].VirtualSize;
  end;

  if FIs64 then
    LOptSize := 240
  else
    LOptSize := 224;
  LOpt := PeOffset + 24;
  LTable := LOpt + LOptSize;
  // room for eight more section headers, so that sections can be added to the built file
  LHeaders := AlignUp(LTable + (Length(LAll) + 8) * 40, FileAlign);

  SetLength(LRvas, Length(LAll));
  SetLength(LRawPointers, Length(LAll));
  LRva := SectionAlign;
  LRaw := LHeaders;
  LCode := 0;
  LData := 0;
  LBss := 0;
  LBaseOfCode := 0;
  LBaseOfData := 0;
  for I := 0 to High(LAll) do
  begin
    LRvas[I] := LRva;
    Inc(LRva, AlignUp(LAll[I].VirtualSize, SectionAlign));
    if Length(LAll[I].Data) > 0 then
    begin
      LRawPointers[I] := LRaw;
      Inc(LRaw, AlignUp(Length(LAll[I].Data), FileAlign));
    end;
    if LAll[I].Flags and $20 <> 0 then
    begin
      Inc(LCode, AlignUp(Length(LAll[I].Data), FileAlign));
      if LBaseOfCode = 0 then
        LBaseOfCode := LRvas[I];
    end
    else if LBaseOfData = 0 then
      LBaseOfData := LRvas[I];
    if LAll[I].Flags and $40 <> 0 then
      Inc(LData, AlignUp(Length(LAll[I].Data), FileAlign));
    if LAll[I].Flags and $80 <> 0 then
      Inc(LBss, AlignUp(LAll[I].VirtualSize, FileAlign));
  end;
  Need(FIs64 or (UInt64(FImageBase) + LRva <= $80000000), 'The image does not fit above this base');

  Result := nil;
  SetLength(Result, LRaw);
  PutText(Result, 0, 'MZ');
  Put(Result, $3C, 4, PeOffset);
  PutText(Result, PeOffset, 'PE');
  if FIs64 then
    Put(Result, PeOffset + 4, 2, $8664)
  else
    Put(Result, PeOffset + 4, 2, $14C);
  Put(Result, PeOffset + 6, 2, Length(LAll));
  Put(Result, PeOffset + 20, 2, LOptSize);
  LCharacteristics := $0002;
  if FIs64 then
    LCharacteristics := LCharacteristics or $0020
  else
    LCharacteristics := LCharacteristics or $0100;
  if FIsDll then
    LCharacteristics := LCharacteristics or $2000
  else if LRelocIndex < 0 then
    LCharacteristics := LCharacteristics or $0001;
  Put(Result, PeOffset + 22, 2, LCharacteristics);

  LEntry := 0;
  if FHasEntry then
    LEntry := SectionRva(FEntry.Section) + FEntry.Offset;
  if FIs64 then
    Put(Result, LOpt, 2, $20B)
  else
    Put(Result, LOpt, 2, $10B);
  Put(Result, LOpt + 2, 1, 14);
  Put(Result, LOpt + 4, 4, LCode);
  Put(Result, LOpt + 8, 4, LData);
  Put(Result, LOpt + 12, 4, LBss);
  Put(Result, LOpt + 16, 4, LEntry);
  Put(Result, LOpt + 20, 4, LBaseOfCode);
  if FIs64 then
    Put(Result, LOpt + 24, 8, FImageBase)
  else
  begin
    Put(Result, LOpt + 24, 4, LBaseOfData);
    Put(Result, LOpt + 28, 4, FImageBase);
  end;
  Put(Result, LOpt + 32, 4, SectionAlign);
  Put(Result, LOpt + 36, 4, FileAlign);
  Put(Result, LOpt + 40, 2, 6);
  Put(Result, LOpt + 48, 2, 6);
  Put(Result, LOpt + 56, 4, LRva);
  Put(Result, LOpt + 60, 4, LHeaders);
  if FConsole then
    Put(Result, LOpt + 68, 2, 3)
  else
    Put(Result, LOpt + 68, 2, 2);
  // NX compatible, terminal server aware; address randomisation only with relocations
  LDllFlags := $8100;
  if LRelocIndex >= 0 then
  begin
    LDllFlags := LDllFlags or $0040;
    if FIs64 then
      LDllFlags := LDllFlags or $0020;
  end;
  Put(Result, LOpt + 70, 2, LDllFlags);
  // stack and heap: 1 MB reserved, 4 KB committed
  if FIs64 then
  begin
    Put(Result, LOpt + 72, 8, $100000);
    Put(Result, LOpt + 80, 8, $1000);
    Put(Result, LOpt + 88, 8, $100000);
    Put(Result, LOpt + 96, 8, $1000);
    Put(Result, LOpt + 108, 4, 16);
    LDirs := LOpt + 112;
  end
  else
  begin
    Put(Result, LOpt + 72, 4, $100000);
    Put(Result, LOpt + 76, 4, $1000);
    Put(Result, LOpt + 80, 4, $100000);
    Put(Result, LOpt + 84, 4, $1000);
    Put(Result, LOpt + 92, 4, 16);
    LDirs := LOpt + 96;
  end;
  if LExportIndex >= 0 then
    Directory(0, LRvas[LExportIndex], LExportSize);
  if LImportIndex >= 0 then
  begin
    Directory(1, LRvas[LImportIndex], LImportSize);
    Directory(12, LRvas[LImportIndex] + LIatOffset, LIatSize);
  end;
  if LRelocIndex >= 0 then
    Directory(5, LRvas[LRelocIndex], LRelocSize);

  for I := 0 to High(LAll) do
  begin
    LAt := LTable + I * 40;
    PutText(Result, LAt, LAll[I].Name);
    Put(Result, LAt + 8, 4, LAll[I].VirtualSize);
    Put(Result, LAt + 12, 4, LRvas[I]);
    Put(Result, LAt + 16, 4, AlignUp(Length(LAll[I].Data), FileAlign));
    Put(Result, LAt + 20, 4, LRawPointers[I]);
    Put(Result, LAt + 36, 4, LAll[I].Flags);
    if Length(LAll[I].Data) > 0 then
      Move(LAll[I].Data[0], Result[LRawPointers[I]], Length(LAll[I].Data));
  end;
end;

end.
