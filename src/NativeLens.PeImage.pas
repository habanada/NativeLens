// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeImage;

// One object for a PE file image in memory: load or build it, read and write by RVA, change sections, imports,
// exports, relocations, resources, overlay and header values, and save it.
//
// The class holds the file bytes and hands every operation to the unit that implements it, so the limits of those
// units apply (the table and header operations of NativeLens.Restore.Workbench accept images up to 64 MB).
// A failed change raises an exception and leaves the image as it was. A changed signed file has no valid
// signature any more.

interface

uses
  System.SysUtils, NativeLens.PeImportEdit, NativeLens.PeRepair, NativeLens.Restore.Workbench,
  NativeLens.Restore.ResourceTree;

type
  EPeImage = class(Exception);

  TPeImage = class
  private
    FBytes: TBytes;
    procedure Take(AOk: Boolean; const AResult: TBytes; const AMessage: string);
    function OffsetOfRva(ARva: Cardinal; ACount: Integer): Int64;
    procedure SetField(const AKey: string; AValue: UInt64);
    function FieldValue(const AKey: string): UInt64;
    function GetBytes: TBytes;
    function GetEntryPoint: Cardinal;
    procedure SetEntryPoint(AValue: Cardinal);
    function GetSubsystem: Word;
    procedure SetSubsystem(AValue: Word);
  public
    // Takes a copy of the bytes; raises when they are not a PE file.
    constructor Create(const AImage: TBytes);
    constructor CreateFromFile(const APath: string);
    procedure SaveToFile(const APath: string);

    function Is64: Boolean;
    function ImageBase: UInt64;
    function Sections: TArray<TWorkbenchSection>;
    function Directories: TArray<TWorkbenchDirectory>;

    // File offset of an RVA, -1 when no file data is mapped there.
    function RvaToOffset(ARva: Cardinal): Int64;
    // The range has to be backed by file data of one section or of the headers.
    function ReadRva(ARva: Cardinal; ACount: Integer): TBytes;
    procedure WriteRva(ARva: Cardinal; const AData: TBytes);
    function ReadUInt16(ARva: Cardinal): Word;
    function ReadUInt32(ARva: Cardinal): Cardinal;
    function ReadUInt64(ARva: Cardinal): UInt64;
    // Zero-terminated text of single-byte characters.
    function ReadString(ARva: Cardinal; AMaxLength: Integer = 4096): string;

    procedure AddSection(const AName: string; AFlags, AVirtualSize: Cardinal; const AData: TBytes);
    procedure DeleteSection(AIndex: Integer);
    procedure ExtendLastSection(AAdded: Cardinal);
    procedure SetSectionHeader(AIndex: Integer; const AName: string; AFlags: Cardinal);
    procedure Rebase(ANewBase: UInt64);
    procedure Realign(AFileAlignment: Cardinal);

    function Imports: TArray<TImportEntry>;
    function DelayImports: TArray<TDelayImportEntry>;
    // Appends a library with the given functions (names or '#ordinal') in a new section.
    procedure AddImport(const ADll: string; const AFunctions: TArray<string>);
    // AThunk -1 renames the library, otherwise the function with this index.
    procedure RenameImport(ADescriptor, AThunk: Integer; const ANewText: string);
    // Moves one imported function to another library and rewrites the calls found by a byte scan.
    procedure RedirectImport(ADescriptor, AThunk: Integer; const ADll, AFunction: string);

    function ExportRows: TArray<TWorkbenchExport>;
    // Text form of the export table, the input format of SetExports.
    function ExportDefinition: string;
    procedure SetExports(const ADllName: string; AOrdinalBase: Cardinal; const ADefinition: string);
    function Relocations: TArray<TWorkbenchRelocation>;
    function RelocationDefinition: string;
    procedure SetRelocations(const ADefinition: string);

    // Resource keys have the form '#3' for an id and 'name:TEXT' for a name.
    function Resources: TModernResourceList;
    procedure SetResource(const AType, AName: string; ALanguage: Word; const AData: TBytes;
      ACodePage: Cardinal = 0);
    procedure DeleteResource(const AType, AName: string; ALanguage: Word);

    function Overlay: TBytes;
    // Replaces the data behind the last section.
    procedure SetOverlay(const AData: TBytes);

    // Header values the loader rejects or that cannot be right.
    function Problems: TArray<TRepairFinding>;
    // Applies every fixable finding and returns their number.
    function Repair: Integer;

    // A copy of the file bytes.
    property Bytes: TBytes read GetBytes;
    property EntryPoint: Cardinal read GetEntryPoint write SetEntryPoint;
    property Subsystem: Word read GetSubsystem write SetSubsystem;
  end;

implementation

uses
  System.IOUtils, NativeLens.PeLayout, NativeLens.PeSections, NativeLens.PeImports, NativeLens.PeImportRedirect,
  NativeLens.PeRepairExtra, NativeLens.Restore.ResourceDelete;

constructor TPeImage.Create(const AImage: TBytes);
var
  LLayout: TLayout;
begin
  inherited Create;
  if not LayoutFromImage(AImage, LLayout) then
    raise EPeImage.Create('This is not a PE file');
  FBytes := Copy(AImage);
end;

constructor TPeImage.CreateFromFile(const APath: string);
begin
  Create(TFile.ReadAllBytes(APath));
end;

procedure TPeImage.SaveToFile(const APath: string);
begin
  TFile.WriteAllBytes(APath, FBytes);
end;

function TPeImage.GetBytes: TBytes;
begin
  Result := Copy(FBytes);
end;

procedure TPeImage.Take(AOk: Boolean; const AResult: TBytes; const AMessage: string);
begin
  if not AOk then
    raise EPeImage.Create(AMessage);
  FBytes := AResult;
end;

function TPeImage.Is64: Boolean;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.Is64;
  finally
    LImage.Free;
  end;
end;

function TPeImage.ImageBase: UInt64;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.ImageBase;
  finally
    LImage.Free;
  end;
end;

function TPeImage.Sections: TArray<TWorkbenchSection>;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.Sections;
  finally
    LImage.Free;
  end;
end;

function TPeImage.Directories: TArray<TWorkbenchDirectory>;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.Directories;
  finally
    LImage.Free;
  end;
end;

function TPeImage.FieldValue(const AKey: string): UInt64;
var
  LImage: TWorkbenchImage;
  LField: TWorkbenchField;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    for LField in LImage.Fields do
      if LField.Key = AKey then
        Exit(LField.Value);
  finally
    LImage.Free;
  end;
  raise EPeImage.Create('Unknown header field: ' + AKey);
end;

procedure TPeImage.SetField(const AKey: string; AValue: UInt64);
var
  LImage: TWorkbenchImage;
begin
  if FieldValue(AKey) = AValue then
    Exit;
  LImage := TWorkbenchImage.Create(FBytes);
  try
    FBytes := LImage.EditField(AKey, AValue);
  finally
    LImage.Free;
  end;
end;

function TPeImage.GetEntryPoint: Cardinal;
begin
  Result := Cardinal(FieldValue('optional.entryPoint'));
end;

procedure TPeImage.SetEntryPoint(AValue: Cardinal);
begin
  SetField('optional.entryPoint', AValue);
end;

function TPeImage.GetSubsystem: Word;
begin
  Result := Word(FieldValue('windows.subsystem'));
end;

procedure TPeImage.SetSubsystem(AValue: Word);
begin
  SetField('windows.subsystem', AValue);
end;

function TPeImage.RvaToOffset(ARva: Cardinal): Int64;
var
  LLayout: TLayout;
begin
  if not LayoutFromImage(FBytes, LLayout) then
    raise EPeImage.Create('The headers cannot be read');
  Result := LayoutRvaToOffset(LLayout, ARva);
end;

function TPeImage.OffsetOfRva(ARva: Cardinal; ACount: Integer): Int64;
var
  LLayout: TLayout;
  LLast: UInt64;
begin
  if not LayoutFromImage(FBytes, LLayout) then
    raise EPeImage.Create('The headers cannot be read');
  LLast := UInt64(ARva) + Cardinal(ACount) - 1;
  Result := LayoutRvaToOffset(LLayout, ARva);
  if (ACount <= 0) or (Result < 0) or (Result + ACount > Length(FBytes)) or
    (LayoutSectionOfRva(LLayout, ARva) <> LayoutSectionOfRva(LLayout, LLast)) or
    (LayoutRvaToOffset(LLayout, LLast) <> Result + ACount - 1) then
    raise EPeImage.CreateFmt('No file data for %d bytes at RVA %x', [ACount, ARva]);
end;

function TPeImage.ReadRva(ARva: Cardinal; ACount: Integer): TBytes;
var
  LOffset: Int64;
begin
  LOffset := OffsetOfRva(ARva, ACount);
  SetLength(Result, ACount);
  Move(FBytes[LOffset], Result[0], ACount);
end;

procedure TPeImage.WriteRva(ARva: Cardinal; const AData: TBytes);
var
  LOffset: Int64;
  LNew: TBytes;
begin
  LOffset := OffsetOfRva(ARva, Length(AData));
  LNew := Copy(FBytes);
  Move(AData[0], LNew[LOffset], Length(AData));
  FBytes := LNew;
end;

function TPeImage.ReadUInt16(ARva: Cardinal): Word;
begin
  Move(ReadRva(ARva, 2)[0], Result, 2);
end;

function TPeImage.ReadUInt32(ARva: Cardinal): Cardinal;
begin
  Move(ReadRva(ARva, 4)[0], Result, 4);
end;

function TPeImage.ReadUInt64(ARva: Cardinal): UInt64;
begin
  Move(ReadRva(ARva, 8)[0], Result, 8);
end;

function TPeImage.ReadString(ARva: Cardinal; AMaxLength: Integer): string;
var
  LValue: Byte;
begin
  Result := '';
  while Length(Result) < AMaxLength do
  begin
    LValue := ReadRva(ARva + Cardinal(Length(Result)), 1)[0];
    if LValue = 0 then
      Exit;
    Result := Result + Char(LValue);
  end;
end;

procedure TPeImage.AddSection(const AName: string; AFlags, AVirtualSize: Cardinal; const AData: TBytes);
var
  LRequest: TSectionRequest;
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LRequest.Name := AName;
  LRequest.VirtualSize := AVirtualSize;
  LRequest.Characteristics := AFlags;
  LRequest.Data := AData;
  LOk := AddSectionToImage(FBytes, LRequest, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.DeleteSection(AIndex: Integer);
var
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LOk := DeleteSectionFromImage(FBytes, AIndex, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.ExtendLastSection(AAdded: Cardinal);
var
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LOk := ExtendLastSectionInImage(FBytes, AAdded, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.SetSectionHeader(AIndex: Integer; const AName: string; AFlags: Cardinal);
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    FBytes := LImage.EditSection(AIndex, AName, AFlags);
  finally
    LImage.Free;
  end;
end;

procedure TPeImage.Rebase(ANewBase: UInt64);
var
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LOk := RebaseImage(FBytes, ANewBase, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.Realign(AFileAlignment: Cardinal);
var
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LOk := RealignImage(FBytes, AFileAlignment, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

function TPeImage.Imports: TArray<TImportEntry>;
begin
  Result := ReadImports(FBytes);
end;

function TPeImage.DelayImports: TArray<TDelayImportEntry>;
begin
  Result := ReadDelayImports(FBytes);
end;

procedure TPeImage.AddImport(const ADll: string; const AFunctions: TArray<string>);
var
  LRequest: TImportRequest;
  LOptions: TImportAddOptions;
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LRequest.Dll := ADll;
  LRequest.Functions := AFunctions;
  LOptions.NewSection := True;
  LOptions.SeparateOft := True;
  LOk := AddImports(FBytes, [LRequest], LOptions, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.RenameImport(ADescriptor, AThunk: Integer; const ANewText: string);
var
  LEdit: TImportEdit;
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LEdit.Descriptor := ADescriptor;
  LEdit.Thunk := AThunk;
  LEdit.NewText := ANewText;
  LOk := EditImports(FBytes, [LEdit], LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

procedure TPeImage.RedirectImport(ADescriptor, AThunk: Integer; const ADll, AFunction: string);
var
  LResult: TBytes;
  LMessage: string;
  LOk: Boolean;
begin
  LOk := NativeLens.PeImportRedirect.RedirectImport(FBytes, ADescriptor, AThunk, ADll, AFunction, LResult, LMessage);
  Take(LOk, LResult, LMessage);
end;

function TPeImage.ExportRows: TArray<TWorkbenchExport>;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.ExportRows;
  finally
    LImage.Free;
  end;
end;

function TPeImage.ExportDefinition: string;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.ExportDefinition;
  finally
    LImage.Free;
  end;
end;

procedure TPeImage.SetExports(const ADllName: string; AOrdinalBase: Cardinal; const ADefinition: string);
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    FBytes := LImage.RebuildExports(ADllName, AOrdinalBase, 0, ADefinition);
  finally
    LImage.Free;
  end;
end;

function TPeImage.Relocations: TArray<TWorkbenchRelocation>;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.Relocations;
  finally
    LImage.Free;
  end;
end;

function TPeImage.RelocationDefinition: string;
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    Result := LImage.RelocationDefinition;
  finally
    LImage.Free;
  end;
end;

procedure TPeImage.SetRelocations(const ADefinition: string);
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    FBytes := LImage.RebuildRelocations(ADefinition);
  finally
    LImage.Free;
  end;
end;

function TPeImage.Resources: TModernResourceList;
begin
  Result := ModernResources(FBytes);
end;

procedure TPeImage.SetResource(const AType, AName: string; ALanguage: Word; const AData: TBytes;
  ACodePage: Cardinal);
var
  LRows: TModernResourceList;
begin
  LRows := ModernResources(FBytes);
  ModernPutResource(LRows, AType, AName, ALanguage, ACodePage, AData);
  FBytes := ModernWriteResources(FBytes, LRows);
end;

procedure TPeImage.DeleteResource(const AType, AName: string; ALanguage: Word);
begin
  FBytes := NativeLens.Restore.ResourceDelete.DeleteResource(FBytes, AType, AName, ALanguage);
end;

function TPeImage.Overlay: TBytes;
var
  LImage: TWorkbenchImage;
  LStart: Int64;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    LStart := LImage.OverlayOffset;
  finally
    LImage.Free;
  end;
  if (LStart < 0) or (LStart >= Length(FBytes)) then
    Exit(nil);
  Result := Copy(FBytes, Integer(LStart), Length(FBytes) - Integer(LStart));
end;

procedure TPeImage.SetOverlay(const AData: TBytes);
var
  LImage: TWorkbenchImage;
begin
  LImage := TWorkbenchImage.Create(FBytes);
  try
    FBytes := LImage.ReplaceOverlay(AData);
  finally
    LImage.Free;
  end;
end;

function TPeImage.Problems: TArray<TRepairFinding>;
begin
  Result := FindHeaderProblems(FBytes) + FindExtraProblems(FBytes);
end;

function TPeImage.Repair: Integer;
var
  LFindings: TArray<TRepairFinding>;
  LFinding: TRepairFinding;
  LNew: TBytes;
begin
  LFindings := Problems;
  Result := 0;
  for LFinding in LFindings do
    if LFinding.Fixable then
      Inc(Result);
  if Result = 0 then
    Exit;
  LNew := Copy(FBytes);
  ApplyHeaderRepairs(LNew, LFindings);
  FBytes := LNew;
end;

end.
