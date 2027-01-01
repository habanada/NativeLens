// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeTree;

// Field-level PE model: every header, directory and table becomes a node with
// rows (name, file offset, size, value, meaning) so a viewer can show the
// structure and jump to the exact bytes. Works on a file image or on a mapped
// (in-memory) image, where RVA and offset are the same.

interface

uses
  System.SysUtils, System.Classes, System.Math, System.DateUtils, System.StrUtils, System.Hash, System.Diagnostics,
  System.Generics.Collections, System.Generics.Defaults, NativeLens.PeLayout, NativeLens.PeCaves, NativeLens.PeOrdinals, NativeLens.HeaderDisguise, NativeLens.NameCrypt;

type
  TPeSeverity = (psNormal, psInfo, psWarning, psSuspicious);

  TPeField = record
    Name: string;
    Offset: Int64;
    Size: Integer;
    Value: string;
    Meaning: string;
    // RVA of code this row points at (-1 when it points at no code).
    TargetRva: Int64;
    // Where the value leads: 0 nowhere, 1 RVA, 2 file offset, 3 virtual address.
    FollowKind: Integer;
    FollowValue: UInt64;
  end;

  TPeNode = class
  private
    FFields: TList<TPeField>;
    FChildren: TObjectList<TPeNode>;
  public
    Title: string;
    // what the title stands for when the file hides it (a decoded import name); '' otherwise. The title itself is never changed: other code reads it.
    Alias: string;
    // Byte range highlighted when the node is selected (-1 when it has none).
    RangeOffset: Int64;
    RangeSize: Int64;
    Severity: TPeSeverity;
    // Resource type id of a resource leaf (0 for everything else).
    Kind: Integer;
    // Resource id of a resource leaf (-1 for named resources and everything else).
    ResId: Integer;
    // RVA of code this node stands for (-1 when it has none).
    TargetRva: Int64;
    constructor Create(const ATitle: string; const AOffset: Int64 = -1; const ASize: Int64 = 0);
    destructor Destroy; override;
    function AddChild(const ATitle: string; const AOffset: Int64 = -1;
      const ASize: Int64 = 0): TPeNode;
    procedure AddField(const AName: string; const AOffset: Int64; const ASize: Integer;
      const AValue: string; const AMeaning: string = ''; const ATargetRva: Int64 = -1;
      const AFollowKind: Integer = 0; const AFollowValue: UInt64 = 0);
    property Fields: TList<TPeField> read FFields;
    property Children: TObjectList<TPeNode> read FChildren;
  end;

  TPeSection = record
    Name: string;
    VirtualSize: Cardinal;
    VirtualAddress: Cardinal;
    RawSize: Cardinal;
    RawPointer: Cardinal;
    Characteristics: Cardinal;
    HeaderOffset: Int64;
    Entropy: Double;
  end;

  // What the parsers read at most. Every limit protects against files that were made to cost time and memory; a limit that is
  // reached is written to TPeModel.ParserNotes (and so to the JSON and the report), never silently.
  // Set them with SetPeTreeLimit, the entry scan.peLimits of settings.json ("resource-entries=1024,import-functions=20000")
  // or the option --pe-limit of NativeLens.Auto.
  TPeTreeLimits = record
    ResourceDepth: Integer;
    ResourceEntries: Integer;
    ResourceNodes: Integer;
    ImportDlls: Integer;
    DelayDlls: Integer;
    ImportFunctions: Integer;
    // the limit for the functions of one library follows the size of the file (a table cannot be longer than the file)
    ImportDynamic: Boolean;
    ExportNames: Integer;
    Rows: Integer;
    SectionHeaders: Integer;
    DebugEntries: Integer;
    GuardEntries: Integer;
    // a PE signature is searched in the first 4 KB when e_lfanew points nowhere (damaged DOS header); off by default, Windows refuses such files
    RecoverDamagedHeader: Boolean;
  end;

  TPeModel = class
  private
    function SectionIndexOfRva(const ARva: UInt64): Integer;
  public
    Bytes: TBytes;
    FileName: string;
    Mapped: Boolean;
    Valid: Boolean;
    Is64: Boolean;
    // IMAGE_FILE_MACHINE_* of the file header (0 when it could not be read)
    Machine: Word;
    ImageBase: UInt64;
    EntryPointRva: Cardinal;
    EntryPointOffset: Int64;
    PeOffset: Int64;
    SizeOfHeaders: Cardinal;
    // what the loader maps of every section (filled once the section table is read, not for memory images)
    Layout: TLayout;
    Sections: TArray<TPeSection>;
    Root: TPeNode;
    Warnings: TStringList;
    // what the parsers could not do or cut (a limit that was reached, fields outside the file): not findings about the file
    ParserNotes: TStringList;
    Packers: TStringList;
    DirRva: array[0..15] of Cardinal;
    DirSize: array[0..15] of Cardinal;
    DirCount: Integer;
    ImpHash: string;
    // .NET only: SHA-256 over the sorted type references, the module version id and the COM type library id
    NetTypeRefHash: string;
    NetMvid: string;
    NetTypeLibId: string;
    constructor Create;
    destructor Destroy; override;
    function RvaToOffset(const ARva: UInt64): Int64;
    function SectionNameOfRva(const ARva: UInt64): string;
    // Bytes of a resource leaf (type and id as in the resource directory).
    function FindResource(const AKind, AId: Integer; out AData: TBytes): Boolean;
    // Resolves a followable value (see TPeField.FollowKind) to a file offset (-1 when it has none).
    function FollowToOffset(const AKind: Integer; const AValue: UInt64; out AOffset: Int64): Boolean;
    function FollowText(const AKind: Integer; const AValue: UInt64): string;
  end;

function ParsePeModel(const ABytes: TBytes; const AMapped: Boolean; const ALabel: string): TPeModel;
var
  PeTreeLimits: TPeTreeLimits;

// back to the defaults, then scan.peLimits of settings.json (the window does this before it applies the limits of its options)
procedure ResetPeTreeLimits;
// name=value (names: see PeTreeLimitNames); False for an unknown name or a value that is no number >= 1 (ImportDynamic: 0 or 1)
function SetPeTreeLimit(const AName: string; const AValue: Integer): Boolean;
function PeTreeLimitNames: string;
// "name=value,name=value"; returns the names that were not understood ('' when all were)
function SetPeTreeLimits(const AText: string): string;
// the largest number of functions of one library that the analysis keeps (PeInfo)
function PeTreeImportFunctionCap: Integer;

var
  // development only (the robustness test): told the name and the milliseconds of every parse step
  PeTreeStepHook: TProc<string, Int64> = nil;

function LoadPeModel(const AFileName: string): TPeModel;
function ShannonEntropy(const ABytes: TBytes; const AOffset, ALength: Int64): Double;
// PE checksum of a whole file image (the checksum field itself counts as zero).
function ComputePeChecksum(const ABytes: TBytes; const APeOffset: Int64): Cardinal;

implementation

uses
  NativeLens.Config, NativeLens.PeSectionNames;

type
  TFlagName = record
    Mask: Cardinal;
    Name: string;
  end;

const
  MaxFileSize = 512 * 1024 * 1024;
  // longest function or export name that is read (mangled C++ names reach 300 characters and more; a cut name
  // would also change the import hash)
  MaxSymbolName = 4096;
  MaxRows = 20000;
  LimitNames: array[0..12] of string = ('resource-depth', 'resource-entries', 'resource-nodes', 'import-dlls',
    'delay-dlls', 'import-functions', 'import-dynamic', 'export-names', 'rows', 'section-headers', 'debug-entries',
    'guard-entries', 'recover-damaged-header');
  // Windows refuses a file with more sections (NativeLens.PeLayout); the table itself is still shown
  WindowsSectionLimit = 96;

  FileFlags: array[0..14] of TFlagName = (
    (Mask: $0001; Name: 'RELOCS_STRIPPED'), (Mask: $0002; Name: 'EXECUTABLE_IMAGE'),
    (Mask: $0004; Name: 'LINE_NUMS_STRIPPED'), (Mask: $0008; Name: 'LOCAL_SYMS_STRIPPED'),
    (Mask: $0010; Name: 'AGGRESSIVE_WS_TRIM'), (Mask: $0020; Name: 'LARGE_ADDRESS_AWARE'),
    (Mask: $0080; Name: 'BYTES_REVERSED_LO'), (Mask: $0100; Name: '32BIT_MACHINE'),
    (Mask: $0200; Name: 'DEBUG_STRIPPED'), (Mask: $0400; Name: 'REMOVABLE_RUN_FROM_SWAP'),
    (Mask: $0800; Name: 'NET_RUN_FROM_SWAP'), (Mask: $1000; Name: 'SYSTEM'),
    (Mask: $2000; Name: 'DLL'), (Mask: $4000; Name: 'UP_SYSTEM_ONLY'),
    (Mask: $8000; Name: 'BYTES_REVERSED_HI'));

  DllFlags: array[0..10] of TFlagName = (
    (Mask: $0020; Name: 'HIGH_ENTROPY_VA'), (Mask: $0040; Name: 'DYNAMIC_BASE'),
    (Mask: $0080; Name: 'FORCE_INTEGRITY'), (Mask: $0100; Name: 'NX_COMPAT'),
    (Mask: $0200; Name: 'NO_ISOLATION'), (Mask: $0400; Name: 'NO_SEH'),
    (Mask: $0800; Name: 'NO_BIND'), (Mask: $1000; Name: 'APPCONTAINER'),
    (Mask: $2000; Name: 'WDM_DRIVER'), (Mask: $4000; Name: 'GUARD_CF'),
    (Mask: $8000; Name: 'TERMINAL_SERVER_AWARE'));

  SectionFlags: array[0..13] of TFlagName = (
    (Mask: $00000020; Name: 'CODE'), (Mask: $00000040; Name: 'INITIALIZED_DATA'),
    (Mask: $00000080; Name: 'UNINITIALIZED_DATA'), (Mask: $00000200; Name: 'LNK_INFO'),
    (Mask: $00000800; Name: 'LNK_REMOVE'), (Mask: $00001000; Name: 'LNK_COMDAT'),
    (Mask: $00008000; Name: 'GPREL'), (Mask: $02000000; Name: 'DISCARDABLE'),
    (Mask: $04000000; Name: 'NOT_CACHED'), (Mask: $08000000; Name: 'NOT_PAGED'),
    (Mask: $10000000; Name: 'SHARED'), (Mask: $20000000; Name: 'EXECUTE'),
    (Mask: $40000000; Name: 'READ'), (Mask: $80000000; Name: 'WRITE'));

  ClrFlags: array[0..5] of TFlagName = (
    (Mask: $00000001; Name: 'ILONLY'), (Mask: $00000002; Name: '32BITREQUIRED'),
    (Mask: $00000004; Name: 'IL_LIBRARY'), (Mask: $00000008; Name: 'STRONGNAMESIGNED'),
    (Mask: $00000010; Name: 'NATIVE_ENTRYPOINT'), (Mask: $00020000; Name: '32BITPREFERRED'));

  DirectoryNames: array[0..15] of string = ('Export', 'Import', 'Resource', 'Exception',
    'Security', 'Base Relocation', 'Debug', 'Architecture', 'Global Pointer', 'TLS',
    'Load Config', 'Bound Import', 'IAT', 'Delay Import', 'CLR Runtime', 'Reserved');

  ResourceTypeNames: array[1..24] of string = ('CURSOR', 'BITMAP', 'ICON', 'MENU', 'DIALOG',
    'STRING', 'FONTDIR', 'FONT', 'ACCELERATOR', 'RCDATA', 'MESSAGETABLE', 'GROUP_CURSOR',
    '(13)', 'GROUP_ICON', '(15)', 'VERSION', 'DLGINCLUDE', '(18)', 'PLUGPLAY', 'VXD',
    'ANICURSOR', 'ANIICON', 'HTML', 'MANIFEST');

  DebugTypeNames: array[0..16] of string = ('UNKNOWN', 'COFF', 'CODEVIEW', 'FPO', 'MISC',
    'EXCEPTION', 'FIXUP', 'OMAP_TO_SRC', 'OMAP_FROM_SRC', 'BORLAND', 'RESERVED10', 'CLSID',
    'VC_FEATURE', 'POGO', 'ILTCG', 'MPX', 'REPRO');

type
  TLoadConfigField = record
    Name: string;
    Offset: Integer;
    Size: Integer;
  end;

const
  LoadConfig64: array[0..47] of TLoadConfigField = (
    (Name: 'TimeDateStamp'; Offset: 4; Size: 4), (Name: 'MajorVersion'; Offset: 8; Size: 2),
    (Name: 'MinorVersion'; Offset: 10; Size: 2), (Name: 'GlobalFlagsClear'; Offset: 12; Size: 4),
    (Name: 'GlobalFlagsSet'; Offset: 16; Size: 4), (Name: 'CriticalSectionDefaultTimeout'; Offset: 20; Size: 4),
    (Name: 'DeCommitFreeBlockThreshold'; Offset: 24; Size: 8), (Name: 'DeCommitTotalFreeThreshold'; Offset: 32; Size: 8),
    (Name: 'LockPrefixTable'; Offset: 40; Size: 8), (Name: 'MaximumAllocationSize'; Offset: 48; Size: 8),
    (Name: 'VirtualMemoryThreshold'; Offset: 56; Size: 8), (Name: 'ProcessAffinityMask'; Offset: 64; Size: 8),
    (Name: 'ProcessHeapFlags'; Offset: 72; Size: 4), (Name: 'CSDVersion'; Offset: 76; Size: 2),
    (Name: 'DependentLoadFlags'; Offset: 78; Size: 2), (Name: 'EditList'; Offset: 80; Size: 8),
    (Name: 'SecurityCookie'; Offset: 88; Size: 8), (Name: 'SEHandlerTable'; Offset: 96; Size: 8),
    (Name: 'SEHandlerCount'; Offset: 104; Size: 8), (Name: 'GuardCFCheckFunctionPointer'; Offset: 112; Size: 8),
    (Name: 'GuardCFDispatchFunctionPointer'; Offset: 120; Size: 8), (Name: 'GuardCFFunctionTable'; Offset: 128; Size: 8),
    (Name: 'GuardCFFunctionCount'; Offset: 136; Size: 8), (Name: 'GuardFlags'; Offset: 144; Size: 4),
    (Name: 'CodeIntegrity.Flags'; Offset: 148; Size: 2), (Name: 'CodeIntegrity.Catalog'; Offset: 150; Size: 2),
    (Name: 'CodeIntegrity.CatalogOffset'; Offset: 152; Size: 4), (Name: 'GuardAddressTakenIatEntryTable'; Offset: 160; Size: 8),
    (Name: 'GuardAddressTakenIatEntryCount'; Offset: 168; Size: 8), (Name: 'GuardLongJumpTargetTable'; Offset: 176; Size: 8),
    (Name: 'GuardLongJumpTargetCount'; Offset: 184; Size: 8),
    (Name: 'DynamicValueRelocTable'; Offset: 192; Size: 8), (Name: 'CHPEMetadataPointer'; Offset: 200; Size: 8),
    (Name: 'GuardRFFailureRoutine'; Offset: 208; Size: 8), (Name: 'GuardRFFailureRoutineFunctionPointer'; Offset: 216; Size: 8),
    (Name: 'DynamicValueRelocTableOffset'; Offset: 224; Size: 4), (Name: 'DynamicValueRelocTableSection'; Offset: 228; Size: 2),
    (Name: 'GuardRFVerifyStackPointerFunctionPointer'; Offset: 232; Size: 8), (Name: 'HotPatchTableOffset'; Offset: 240; Size: 4),
    (Name: 'EnclaveConfigurationPointer'; Offset: 248; Size: 8), (Name: 'VolatileMetadataPointer'; Offset: 256; Size: 8),
    (Name: 'GuardEHContinuationTable'; Offset: 264; Size: 8), (Name: 'GuardEHContinuationCount'; Offset: 272; Size: 8),
    (Name: 'GuardXFGCheckFunctionPointer'; Offset: 280; Size: 8), (Name: 'GuardXFGDispatchFunctionPointer'; Offset: 288; Size: 8),
    (Name: 'GuardXFGTableDispatchFunctionPointer'; Offset: 296; Size: 8), (Name: 'CastGuardOsDeterminedFailureMode'; Offset: 304; Size: 8),
    (Name: 'GuardMemcpyFunctionPointer'; Offset: 312; Size: 8));

  LoadConfig32: array[0..47] of TLoadConfigField = (
    (Name: 'TimeDateStamp'; Offset: 4; Size: 4), (Name: 'MajorVersion'; Offset: 8; Size: 2),
    (Name: 'MinorVersion'; Offset: 10; Size: 2), (Name: 'GlobalFlagsClear'; Offset: 12; Size: 4),
    (Name: 'GlobalFlagsSet'; Offset: 16; Size: 4), (Name: 'CriticalSectionDefaultTimeout'; Offset: 20; Size: 4),
    (Name: 'DeCommitFreeBlockThreshold'; Offset: 24; Size: 4), (Name: 'DeCommitTotalFreeThreshold'; Offset: 28; Size: 4),
    (Name: 'LockPrefixTable'; Offset: 32; Size: 4), (Name: 'MaximumAllocationSize'; Offset: 36; Size: 4),
    (Name: 'VirtualMemoryThreshold'; Offset: 40; Size: 4), (Name: 'ProcessHeapFlags'; Offset: 44; Size: 4),
    (Name: 'ProcessAffinityMask'; Offset: 48; Size: 4), (Name: 'CSDVersion'; Offset: 52; Size: 2),
    (Name: 'DependentLoadFlags'; Offset: 54; Size: 2), (Name: 'EditList'; Offset: 56; Size: 4),
    (Name: 'SecurityCookie'; Offset: 60; Size: 4), (Name: 'SEHandlerTable'; Offset: 64; Size: 4),
    (Name: 'SEHandlerCount'; Offset: 68; Size: 4), (Name: 'GuardCFCheckFunctionPointer'; Offset: 72; Size: 4),
    (Name: 'GuardCFDispatchFunctionPointer'; Offset: 76; Size: 4), (Name: 'GuardCFFunctionTable'; Offset: 80; Size: 4),
    (Name: 'GuardCFFunctionCount'; Offset: 84; Size: 4), (Name: 'GuardFlags'; Offset: 88; Size: 4),
    (Name: 'CodeIntegrity.Flags'; Offset: 92; Size: 2), (Name: 'CodeIntegrity.Catalog'; Offset: 94; Size: 2),
    (Name: 'CodeIntegrity.CatalogOffset'; Offset: 96; Size: 4),
    (Name: 'GuardAddressTakenIatEntryTable'; Offset: 104; Size: 4), (Name: 'GuardAddressTakenIatEntryCount'; Offset: 108; Size: 4),
    (Name: 'GuardLongJumpTargetTable'; Offset: 112; Size: 4), (Name: 'GuardLongJumpTargetCount'; Offset: 116; Size: 4),
    (Name: 'DynamicValueRelocTable'; Offset: 120; Size: 4), (Name: 'CHPEMetadataPointer'; Offset: 124; Size: 4),
    (Name: 'GuardRFFailureRoutine'; Offset: 128; Size: 4), (Name: 'GuardRFFailureRoutineFunctionPointer'; Offset: 132; Size: 4),
    (Name: 'DynamicValueRelocTableOffset'; Offset: 136; Size: 4), (Name: 'DynamicValueRelocTableSection'; Offset: 140; Size: 2),
    (Name: 'GuardRFVerifyStackPointerFunctionPointer'; Offset: 144; Size: 4), (Name: 'HotPatchTableOffset'; Offset: 148; Size: 4),
    (Name: 'EnclaveConfigurationPointer'; Offset: 156; Size: 4), (Name: 'VolatileMetadataPointer'; Offset: 160; Size: 4),
    (Name: 'GuardEHContinuationTable'; Offset: 164; Size: 4), (Name: 'GuardEHContinuationCount'; Offset: 168; Size: 4),
    (Name: 'GuardXFGCheckFunctionPointer'; Offset: 172; Size: 4), (Name: 'GuardXFGDispatchFunctionPointer'; Offset: 176; Size: 4),
    (Name: 'GuardXFGTableDispatchFunctionPointer'; Offset: 180; Size: 4), (Name: 'CastGuardOsDeterminedFailureMode'; Offset: 184; Size: 4),
    (Name: 'GuardMemcpyFunctionPointer'; Offset: 188; Size: 4));

{ ---------------------------------------------------------------- limits }

procedure InitPeTreeLimits;
begin
  PeTreeLimits.ResourceDepth := 3;
  // checked on 1512 files: resource directories reach 76000 entries; 4096 / 20000 keep nearly all of them whole
  PeTreeLimits.ResourceEntries := 4096;
  PeTreeLimits.ResourceNodes := 20000;
  PeTreeLimits.ImportDlls := 512;
  PeTreeLimits.DelayDlls := 256;
  PeTreeLimits.ImportFunctions := 4096;
  PeTreeLimits.ImportDynamic := True;
  PeTreeLimits.ExportNames := 200000;
  PeTreeLimits.Rows := MaxRows;
  PeTreeLimits.SectionHeaders := 1024;
  PeTreeLimits.DebugEntries := 64;
  PeTreeLimits.GuardEntries := 10000;
  PeTreeLimits.RecoverDamagedHeader := False;
end;

procedure ResetPeTreeLimits;
begin
  InitPeTreeLimits;
  SetPeTreeLimits(ConfigText('scan.peLimits'));
end;

function PeTreeLimitNames: string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(LimitNames) do
    Result := Result + IfThen(Result = '', '', ', ') + LimitNames[I];
end;

function SetPeTreeLimit(const AName: string; const AValue: Integer): Boolean;
begin
  Result := (AValue >= 0) and (AValue <= 100000000);
  if not Result then
    Exit;
  if SameText(AName, 'import-dynamic') then
    PeTreeLimits.ImportDynamic := AValue <> 0
  else if SameText(AName, 'recover-damaged-header') then
    PeTreeLimits.RecoverDamagedHeader := AValue <> 0
  else if AValue < 1 then
    Result := False
  else if SameText(AName, 'resource-depth') then PeTreeLimits.ResourceDepth := AValue
  else if SameText(AName, 'resource-entries') then PeTreeLimits.ResourceEntries := AValue
  else if SameText(AName, 'resource-nodes') then PeTreeLimits.ResourceNodes := AValue
  else if SameText(AName, 'import-dlls') then PeTreeLimits.ImportDlls := AValue
  else if SameText(AName, 'delay-dlls') then PeTreeLimits.DelayDlls := AValue
  else if SameText(AName, 'import-functions') then PeTreeLimits.ImportFunctions := AValue
  else if SameText(AName, 'export-names') then PeTreeLimits.ExportNames := AValue
  else if SameText(AName, 'rows') then PeTreeLimits.Rows := AValue
  else if SameText(AName, 'section-headers') then PeTreeLimits.SectionHeaders := AValue
  else if SameText(AName, 'debug-entries') then PeTreeLimits.DebugEntries := AValue
  else if SameText(AName, 'guard-entries') then PeTreeLimits.GuardEntries := AValue
  else
    Result := False;
end;

function SetPeTreeLimits(const AText: string): string;
var
  LParts: TArray<string>;
  LPart: string;
  LEq, LValue: Integer;
begin
  Result := '';
  LParts := AText.Split([',', ';', ' ']);
  for LPart in LParts do
  begin
    if Trim(LPart) = '' then
      Continue;
    LEq := Pos('=', LPart);
    if (LEq < 2) or not TryStrToInt(Trim(Copy(LPart, LEq + 1, MaxInt)), LValue)
      or not SetPeTreeLimit(Trim(Copy(LPart, 1, LEq - 1)), LValue) then
      Result := Result + IfThen(Result = '', '', ', ') + LPart;
  end;
end;

function PeTreeImportFunctionCap: Integer;
begin
  if PeTreeLimits.ImportDynamic then
    Result := Max(PeTreeLimits.ImportFunctions, 262144)
  else
    Result := PeTreeLimits.ImportFunctions;
end;

{ ---------------------------------------------------------------- nodes }

constructor TPeNode.Create(const ATitle: string; const AOffset: Int64; const ASize: Int64);
begin
  inherited Create;
  Title := ATitle;
  RangeOffset := AOffset;
  RangeSize := ASize;
  TargetRva := -1;
  ResId := -1;
  FFields := TList<TPeField>.Create;
  FChildren := TObjectList<TPeNode>.Create(True);
end;

destructor TPeNode.Destroy;
begin
  FChildren.Free;
  FFields.Free;
  inherited;
end;

function TPeNode.AddChild(const ATitle: string; const AOffset: Int64; const ASize: Int64): TPeNode;
begin
  Result := TPeNode.Create(ATitle, AOffset, ASize);
  FChildren.Add(Result);
end;

procedure TPeNode.AddField(const AName: string; const AOffset: Int64; const ASize: Integer;
  const AValue: string; const AMeaning: string; const ATargetRva: Int64; const AFollowKind: Integer;
  const AFollowValue: UInt64);
var
  LField: TPeField;
begin
  LField.Name := AName;
  LField.Offset := AOffset;
  LField.Size := ASize;
  LField.Value := AValue;
  LField.Meaning := AMeaning;
  LField.TargetRva := ATargetRva;
  LField.FollowKind := AFollowKind;
  LField.FollowValue := AFollowValue;
  FFields.Add(LField);
end;

{ ---------------------------------------------------------------- model }

constructor TPeModel.Create;
begin
  inherited Create;
  Warnings := TStringList.Create;
  ParserNotes := TStringList.Create;
  Packers := TStringList.Create;
  EntryPointOffset := -1;
  PeOffset := -1;
end;

destructor TPeModel.Destroy;
begin
  Packers.Free;
  ParserNotes.Free;
  Warnings.Free;
  Root.Free;
  inherited;
end;

function TPeModel.SectionIndexOfRva(const ARva: UInt64): Integer;
var
  I: Integer;
begin
  if not Mapped then
    Exit(LayoutSectionOfRva(Layout, ARva));
  for I := 0 to High(Sections) do
    if (ARva >= Sections[I].VirtualAddress) and
      (ARva < UInt64(Sections[I].VirtualAddress) + Max(Sections[I].VirtualSize, Sections[I].RawSize)) then
      Exit(I);
  Result := -1;
end;

// As the loader sees it (NativeLens.PeLayout): an RVA behind the image, in a cave between sections or in the virtual
// part of a section (behind its mapped raw data) has no file offset.
function TPeModel.RvaToOffset(const ARva: UInt64): Int64;
begin
  if Mapped then
  begin
    if ARva < UInt64(Length(Bytes)) then
      Exit(Int64(ARva));
    Exit(-1);
  end;
  Result := LayoutRvaToOffset(Layout, ARva);
end;

function TPeModel.SectionNameOfRva(const ARva: UInt64): string;
var
  LIndex: Integer;
begin
  LIndex := SectionIndexOfRva(ARva);
  if LIndex >= 0 then
    Result := Sections[LIndex].Name
  else if ARva < SizeOfHeaders then
    Result := '(headers)'
  else
    Result := '';
end;

function TPeModel.FindResource(const AKind, AId: Integer; out AData: TBytes): Boolean;

  function Walk(const ANode: TPeNode): Boolean;
  var
    LChild: TPeNode;
  begin
    Result := False;
    if (ANode.Kind = AKind) and (ANode.ResId = AId) and (ANode.RangeOffset >= 0) and (ANode.RangeSize > 0) and
      (ANode.RangeOffset + ANode.RangeSize <= Length(Bytes)) then
    begin
      SetLength(AData, ANode.RangeSize);
      Move(Bytes[ANode.RangeOffset], AData[0], ANode.RangeSize);
      Exit(True);
    end;
    for LChild in ANode.Children do
      if Walk(LChild) then
        Exit(True);
  end;

begin
  AData := nil;
  Result := (Root <> nil) and Walk(Root);
end;

function TPeModel.FollowToOffset(const AKind: Integer; const AValue: UInt64; out AOffset: Int64): Boolean;
begin
  AOffset := -1;
  case AKind of
    1: AOffset := RvaToOffset(AValue);
    2: if AValue < UInt64(Length(Bytes)) then AOffset := Int64(AValue);
    3: if AValue >= ImageBase then AOffset := RvaToOffset(AValue - ImageBase);
  end;
  Result := AOffset >= 0;
end;

function TPeModel.FollowText(const AKind: Integer; const AValue: UInt64): string;
var
  LRva: UInt64;
  LOffset: Int64;
  I: Integer;
begin
  Result := '';
  if not FollowToOffset(AKind, AValue, LOffset) then
    Exit('not backed by file data');
  case AKind of
    1: LRva := AValue;
    3: LRva := AValue - ImageBase;
  else
    begin
      LRva := UInt64(LOffset);
      for I := 0 to High(Sections) do
        if (LOffset >= Sections[I].RawPointer) and (LOffset < Int64(Sections[I].RawPointer) + Sections[I].RawSize) then
          LRva := Sections[I].VirtualAddress + UInt64(LOffset - Sections[I].RawPointer);
    end;
  end;
  Result := Format('%s, file offset 0x%x', [SectionNameOfRva(LRva), LOffset]);
end;

function ComputePeChecksum(const ABytes: TBytes; const APeOffset: Int64): Cardinal;
var
  LSum: UInt64;
  I, LChecksumOffset, LSize: Int64;
  LWord: Word;
begin
  LSize := Length(ABytes);
  LChecksumOffset := APeOffset + 24 + 64;
  LSum := 0;
  I := 0;
  while I + 1 < LSize do
  begin
    if (I <> LChecksumOffset) and (I <> LChecksumOffset + 2) then
    begin
      LWord := PWord(@ABytes[I])^;
      Inc(LSum, LWord);
      LSum := (LSum and $FFFFFFFF) + (LSum shr 32);
    end;
    Inc(I, 2);
  end;
  if (LSize and 1) <> 0 then
    Inc(LSum, ABytes[LSize - 1]);
  LSum := (LSum and $FFFF) + (LSum shr 16);
  LSum := LSum + (LSum shr 16);
  Result := Cardinal((LSum and $FFFF) + UInt64(LSize));
end;

function ShannonEntropy(const ABytes: TBytes; const AOffset, ALength: Int64): Double;
var
  LCounts: array[0..255] of Cardinal;
  I: Int64;
  LProbability: Double;
  LEnd: Int64;
  LIndex: Integer;
begin
  Result := 0;
  if (ALength <= 0) or (AOffset < 0) or (AOffset >= Length(ABytes)) then
    Exit;
  LEnd := Min(AOffset + ALength, Int64(Length(ABytes)));
  if LEnd <= AOffset then
    Exit;
  FillChar(LCounts, SizeOf(LCounts), 0);
  I := AOffset;
  while I < LEnd do
  begin
    Inc(LCounts[ABytes[I]]);
    Inc(I);
  end;
  for LIndex := 0 to 255 do
    if LCounts[LIndex] > 0 then
    begin
      LProbability := LCounts[LIndex] / (LEnd - AOffset);
      Result := Result - LProbability * Log2(LProbability);
    end;
end;

{ ---------------------------------------------------------------- builder }

type
  TBuilder = class
  private
    FModel: TPeModel;
    FData: TBytes;
    FSize: Int64;
    FRows: Integer;
    // fields that lie outside the file (shown as 0 with a note, not as a real zero)
    FUnreadable: Integer;
    // thunks beyond the fixed limit per library that the whole file may still read (-1 = not set yet)
    FImportPool: Int64;
    // resource directories by offset: 1 = being shown, 2 = shown (see ParseResourceDirectory)
    FResVisited: TDictionary<Int64, Integer>;
    FImportLines: TStringList;
    FCurrentDll: string;
    FDirRva: array[0..15] of Cardinal;
    FDirSize: array[0..15] of Cardinal;
    FDirCount: Integer;
    function U8(const AOffset: Int64): Byte;
    function U16(const AOffset: Int64): Word;
    function U32(const AOffset: Int64): Cardinal;
    function U64(const AOffset: Int64): UInt64;
    function InRange(const AOffset: Int64; const ALength: Int64): Boolean;
    function AnsiAt(const AOffset: Int64; const AMax: Integer = 260): string;
    function WideAt(const AOffset: Int64; const AChars: Integer): string;
    function Hex(const AValue: UInt64; const ADigits: Integer = 0): string;
    function FlagsText(const AValue: Cardinal; const AFlags: array of TFlagName): string;
    function DateText(const AStamp: Cardinal): string;
    function SectionHint(const ARva: UInt64): string;
    procedure Field(const ANode: TPeNode; const AName: string; const AOffset: Int64;
      const ASize: Integer; const AMeaning: string = '');
    procedure FieldFollow(const ANode: TPeNode; const AName: string; const AOffset: Int64;
      const ASize: Integer; const AMeaning: string; const AKind: Integer);
    procedure Note(const AText: string);
    procedure NoteLimit(const AWhat, AOption: string; const AShown, ATotal: Int64);
    procedure ParseExceptionArm(const AMachine: Word);
    procedure AddUnwindRow(const ANode: TPeNode; const ABegin, AUnwindRva: Cardinal);
    procedure AddVaTable(const AParent: TPeNode; const ATitle: string; const AVa, ACount: UInt64;
      const AStride: Integer);
    procedure ParseClrMetadata(const AParent: TPeNode; const AClrOffset: Int64);
    procedure ParseClrIdentity(const AParent: TPeNode; const ATableData, AStrings, ABlobs, AGuids: Int64;
      const AHeapSizes: Byte; const ARows: TArray<Cardinal>);
    procedure ParseClrNames(const AParent: TPeNode; const ATableData, AStrings, ABlobs: Int64;
      const AHeapSizes: Byte; const ARows: TArray<Cardinal>);
    procedure ParseHeaders;
    function FindDamagedPeOffset: Int64;
    function SectionNameLooksValid(const AOffset: Int64): Boolean;
    procedure ParseDosHeader;
    procedure ParseRichHeader;
    procedure ParseSections(const ASectionTable: Int64; const ACount: Integer);
    procedure ComputeSectionMapping;
    procedure ParseDirectories;
    procedure ParseImports;
    procedure ParseImportFunctions(const ANode: TPeNode; const AThunkRva: Cardinal);
    procedure ParseDelayImports;
    procedure DecodeHiddenImportNames;
    procedure ParseBoundImports;
    procedure ParseExports;
    procedure ParseRelocations;
    procedure ParseResources;
    procedure ParseResourceDirectory(const ANode: TPeNode; const ARoot, ADirOffset: Int64;
      const ALevel: Integer; const AType: Cardinal; const AId: Integer; var ACount: Integer);
    procedure ParseVersionInfo(const ANode: TPeNode; const AOffset, ASize: Int64);
    procedure ParseVersionBlock(const ANode: TPeNode; const ABase, AOffset, AEnd: Int64;
      const ADepth: Integer);
    procedure ParseTls;
    procedure ParseLoadConfig;
    procedure ParseDebug;
    procedure ParseException;
    procedure ParseSecurity;
    procedure ParseClr;
    procedure ParseOverlay;
    procedure ParseCaves;
    procedure Guard(const AStep: string; const AProc: TProc);
    procedure Analyze;
    function ComputeChecksum: Cardinal;
  public
    constructor Create(const AModel: TPeModel);
    destructor Destroy; override;
    procedure Run;
  end;

constructor TBuilder.Create(const AModel: TPeModel);
begin
  inherited Create;
  FModel := AModel;
  FData := AModel.Bytes;
  FSize := Length(FData);
  FImportLines := TStringList.Create;
  FResVisited := TDictionary<Int64, Integer>.Create;
  FImportPool := -1;
end;

destructor TBuilder.Destroy;
begin
  FResVisited.Free;
  FImportLines.Free;
  inherited;
end;

procedure TBuilder.Note(const AText: string);
begin
  if FModel.ParserNotes.IndexOf(AText) >= 0 then
    Exit;
  if FModel.ParserNotes.Count < 60 then
    FModel.ParserNotes.Add(AText)
  else if FModel.ParserNotes.Count = 60 then
    FModel.ParserNotes.Add('(more notes of the parsers are not listed)');
end;

procedure TBuilder.NoteLimit(const AWhat, AOption: string; const AShown, ATotal: Int64);
begin
  if ATotal > 0 then
    Note(Format('Limit reached: %s, %d of %d shown (option %s)', [AWhat, AShown, ATotal, AOption]))
  else
    Note(Format('Limit reached: %s, %d shown and more follow (option %s)', [AWhat, AShown, AOption]));
end;

function Md5Hex(const AData: TBytes): string;
var
  LHash: THashMD5;
begin
  LHash := THashMD5.Create;
  LHash.Update(AData);
  Result := LowerCase(LHash.HashAsString);
end;

function Sha1Hex(const AData: TBytes): string;
var
  LHash: THashSHA1;
begin
  LHash := THashSHA1.Create;
  LHash.Update(AData);
  Result := LowerCase(LHash.HashAsString);
end;

function Sha256Hex(const AData: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create;
  LHash.Update(AData);
  Result := LowerCase(LHash.HashAsString);
end;

function CapCount(const AValue: Cardinal; const ALimit: Integer): Integer;
begin
  if AValue > Cardinal(ALimit) then
    Result := ALimit
  else
    Result := Integer(AValue);
end;

function TBuilder.InRange(const AOffset: Int64; const ALength: Int64): Boolean;
begin
  Result := (AOffset >= 0) and (ALength >= 0) and (AOffset + ALength <= FSize);
end;

function TBuilder.U8(const AOffset: Int64): Byte;
begin
  if InRange(AOffset, 1) then Result := FData[AOffset] else Result := 0;
end;

function TBuilder.U16(const AOffset: Int64): Word;
begin
  if InRange(AOffset, 2) then Result := PWord(@FData[AOffset])^ else Result := 0;
end;

function TBuilder.U32(const AOffset: Int64): Cardinal;
begin
  if InRange(AOffset, 4) then Result := PCardinal(@FData[AOffset])^ else Result := 0;
end;

function TBuilder.U64(const AOffset: Int64): UInt64;
begin
  if InRange(AOffset, 8) then Result := PUInt64(@FData[AOffset])^ else Result := 0;
end;

function TBuilder.AnsiAt(const AOffset: Int64; const AMax: Integer): string;
var
  LLength: Integer;
  LBytes: TBytes;
begin
  Result := '';
  if not InRange(AOffset, 1) then
    Exit;
  LLength := 0;
  while (LLength < AMax) and InRange(AOffset + LLength, 1) and (FData[AOffset + LLength] <> 0) do
    Inc(LLength);
  SetLength(LBytes, LLength);
  if LLength > 0 then
    Move(FData[AOffset], LBytes[0], LLength);
  Result := TEncoding.ANSI.GetString(LBytes);
end;

function TBuilder.WideAt(const AOffset: Int64; const AChars: Integer): string;
begin
  Result := '';
  if (AChars <= 0) or not InRange(AOffset, Int64(AChars) * 2) then
    Exit;
  SetString(Result, PWideChar(@FData[AOffset]), AChars);
end;

function TBuilder.Hex(const AValue: UInt64; const ADigits: Integer): string;
begin
  if ADigits > 0 then
    Result := '0x' + IntToHex(AValue, ADigits)
  else
    Result := '0x' + IntToHex(AValue, 1);
end;

function TBuilder.FlagsText(const AValue: Cardinal; const AFlags: array of TFlagName): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(AFlags) do
    if (AValue and AFlags[I].Mask) <> 0 then
      Result := Result + IfThen(Result = '', '', ' | ') + AFlags[I].Name;
end;

function TBuilder.DateText(const AStamp: Cardinal): string;
begin
  if AStamp = 0 then
    Exit('(not set)');
  try
    Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', UnixToDateTime(AStamp, False)) + ' UTC';
  except
    Result := '(invalid)';
  end;
end;

function TBuilder.SectionHint(const ARva: UInt64): string;
begin
  Result := FModel.SectionNameOfRva(ARva);
end;

// Adds one numeric field read from the file at AOffset with the given size.
// Which kind of address a field of this name holds; names follow the PE specification.
function FollowKindOf(const AName: string): Integer;
const
  RvaNames: array[0..9] of string = ('AddressOfEntryPoint', 'BaseOfCode', 'BaseOfData', 'VirtualAddress',
    'AddressOfFunctions', 'AddressOfNames', 'AddressOfNameOrdinals', 'AddressOfRawData',
    'OriginalFirstThunk', 'FirstThunk');
  OffsetNames: array[0..4] of string = ('e_lfanew', 'PointerToRawData', 'PointerToRelocations',
    'PointerToLinenumbers', 'PointerToSymbolTable');
  VaNames: array[0..22] of string = ('StartAddressOfRawData', 'EndAddressOfRawData', 'AddressOfIndex',
    'AddressOfCallBacks', 'SecurityCookie', 'SEHandlerTable', 'GuardCFCheckFunctionPointer',
    'GuardCFDispatchFunctionPointer', 'GuardCFFunctionTable', 'LockPrefixTable', 'EditList',
    'GuardAddressTakenIatEntryTable', 'GuardLongJumpTargetTable', 'DynamicValueRelocTable',
    'CHPEMetadataPointer', 'GuardRFFailureRoutine', 'GuardRFFailureRoutineFunctionPointer',
    'GuardRFVerifyStackPointerFunctionPointer', 'EnclaveConfigurationPointer', 'VolatileMetadataPointer',
    'GuardEHContinuationTable', 'GuardXFGCheckFunctionPointer', 'GuardXFGDispatchFunctionPointer');
var
  I: Integer;
begin
  Result := 0;
  if EndsStr('RVA', AName) then
    Exit(1);
  for I := 0 to High(RvaNames) do
    if AName = RvaNames[I] then
      Exit(1);
  for I := 0 to High(OffsetNames) do
    if AName = OffsetNames[I] then
      Exit(2);
  for I := 0 to High(VaNames) do
    if AName = VaNames[I] then
      Exit(3);
end;

procedure TBuilder.FieldFollow(const ANode: TPeNode; const AName: string; const AOffset: Int64;
  const ASize: Integer; const AMeaning: string; const AKind: Integer);
var
  LValue: UInt64;
  LMeaning: string;
begin
  LMeaning := AMeaning;
  if (ASize > 0) and not InRange(AOffset, ASize) then
  begin
    Inc(FUnreadable);
    LMeaning := 'not readable (outside the file)';
  end;
  case ASize of
    4: LValue := U32(AOffset);
    8: LValue := U64(AOffset);
  else
    LValue := 0;
  end;
  ANode.AddField(AName, AOffset, ASize, Hex(LValue, ASize * 2), LMeaning, -1, IfThen(LValue <> 0, AKind, 0),
    LValue);
  Inc(FRows);
end;

procedure TBuilder.Field(const ANode: TPeNode; const AName: string; const AOffset: Int64;
  const ASize: Integer; const AMeaning: string);
var
  LValue: UInt64;
  LText, LMeaning: string;
begin
  // a field that lies behind the end of the file reads as 0; it must not look like a real zero
  LMeaning := AMeaning;
  if (ASize in [1, 2, 4, 8]) and not InRange(AOffset, ASize) then
  begin
    Inc(FUnreadable);
    LMeaning := 'not readable (outside the file)';
  end;
  case ASize of
    1: LValue := U8(AOffset);
    2: LValue := U16(AOffset);
    4: LValue := U32(AOffset);
    8: LValue := U64(AOffset);
  else
    LValue := 0;
  end;
  LText := Hex(LValue, ASize * 2);
  if (ASize >= 4) and (LValue <> 0) then
    ANode.AddField(AName, AOffset, ASize, LText, LMeaning, -1, FollowKindOf(AName), LValue)
  else
    ANode.AddField(AName, AOffset, ASize, LText, LMeaning, -1);
  Inc(FRows);
end;

{ ---------------------------------------------------------------- headers }

procedure TBuilder.Run;
var
  LNotes: TPeNode;
  LText: string;
begin
  FModel.Root := TPeNode.Create(ExtractFileName(FModel.FileName));
  FModel.Root.RangeOffset := -1;
  FModel.Root.RangeSize := 0;
  ParseHeaders;
  if FModel.Valid then
  begin
    ParseDirectories;
    Guard('overlay', procedure begin ParseOverlay end);
    Guard('code caves', procedure begin ParseCaves end);
    Guard('analysis', procedure begin Analyze end);
  end;
  if FUnreadable > 0 then
    Note(Format('%d fields lie outside the file: their value is shown as 0 and marked "not readable" in the meaning', [FUnreadable]));
  // the notes are also a node of the tree, so that they are seen in the window (and in the JSON tree)
  if FModel.ParserNotes.Count > 0 then
  begin
    LNotes := FModel.Root.AddChild(Format('Parser notes (%d)', [FModel.ParserNotes.Count]));
    LNotes.Severity := psInfo;
    for LText in FModel.ParserNotes do
      LNotes.AddChild(LText).Severity := psInfo;
  end;
end;

// A broken part of a damaged file must not hide the other parts: the step is reported as a node and parsing goes on.
procedure TBuilder.Guard(const AStep: string; const AProc: TProc);
var
  LWatch: TStopwatch;
begin
  LWatch := TStopwatch.StartNew;
  try
    AProc();
  except
    on E: Exception do
      FModel.Root.AddChild('Parsing stopped in ' + AStep + ': ' + E.Message).Severity := psSuspicious;
  end;
  if Assigned(PeTreeStepHook) then
    PeTreeStepHook(AStep, LWatch.ElapsedMilliseconds);
end;

procedure TBuilder.ParseDosHeader;
var
  LNode: TPeNode;
  I: Integer;
begin
  LNode := FModel.Root.AddChild('DOS Header', 0, 64);
  Field(LNode, 'e_magic', 0, 2, 'MZ');
  Field(LNode, 'e_cblp', 2, 2);
  Field(LNode, 'e_cp', 4, 2);
  Field(LNode, 'e_crlc', 6, 2);
  Field(LNode, 'e_cparhdr', 8, 2);
  Field(LNode, 'e_minalloc', 10, 2);
  Field(LNode, 'e_maxalloc', 12, 2);
  Field(LNode, 'e_ss', 14, 2);
  Field(LNode, 'e_sp', 16, 2);
  Field(LNode, 'e_csum', 18, 2);
  Field(LNode, 'e_ip', 20, 2);
  Field(LNode, 'e_cs', 22, 2);
  Field(LNode, 'e_lfarlc', 24, 2);
  Field(LNode, 'e_ovno', 26, 2);
  for I := 0 to 3 do
    Field(LNode, Format('e_res[%d]', [I]), 28 + I * 2, 2);
  Field(LNode, 'e_oemid', 36, 2);
  Field(LNode, 'e_oeminfo', 38, 2);
  for I := 0 to 9 do
    Field(LNode, Format('e_res2[%d]', [I]), 40 + I * 2, 2);
  Field(LNode, 'e_lfanew', 60, 4, 'file offset of the NT headers');
end;

procedure TBuilder.ParseRichHeader;
var
  LDecoded: TBytes;
  LRich, LStart, LOffset: Int64;
  LKey: Cardinal;
  LNode: TPeNode;
  LCount, I: Integer;
  LCompId, LUses: Cardinal;
begin
  LRich := -1;
  I := 128;
  while (I + 8 <= FModel.PeOffset) and (I + 8 <= FSize) do
  begin
    if U32(I) = $68636952 then // 'Rich'
    begin
      LRich := I;
      Break;
    end;
    Inc(I, 4);
  end;
  if LRich < 0 then
    Exit;
  LKey := U32(LRich + 4);
  LStart := -1;
  I := Integer(LRich) - 4;
  while I >= 64 do
  begin
    if (U32(I) xor LKey) = $536E6144 then // 'DanS'
    begin
      LStart := I;
      Break;
    end;
    Dec(I, 4);
  end;
  if LStart < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Rich Header', LStart, LRich + 8 - LStart);
  LNode.AddField('XOR key', LRich + 4, 4, Hex(LKey, 8), 'checksum of the DOS header and the entries');
  SetLength(LDecoded, LRich - LStart);
  for I := 0 to Length(LDecoded) div 4 - 1 do
  begin
    LCompId := U32(LStart + I * 4) xor LKey;
    Move(LCompId, LDecoded[I * 4], 4);
  end;
  LNode.AddField('Rich header hash (MD5)', LStart, 0, Md5Hex(LDecoded), 'of the decoded entries, as PE-bear shows it');
  LCount := 0;
  LOffset := LStart + 16;
  while (LOffset + 8 <= LRich) and (LCount < 256) do
  begin
    LCompId := U32(LOffset) xor LKey;
    LUses := U32(LOffset + 4) xor LKey;
    LNode.AddField(Format('Product %d', [LCompId shr 16]), LOffset, 8,
      Format('build %d', [LCompId and $FFFF]), Format('used %d times', [LUses]));
    Inc(LOffset, 8);
    Inc(LCount);
  end;
end;

function TBuilder.SectionNameLooksValid(const AOffset: Int64): Boolean;
var
  I: Integer;
  B: Byte;
begin
  Result := InRange(AOffset, 40) and (U8(AOffset) in [Ord('.'), Ord('A')..Ord('Z'), Ord('a')..Ord('z'), Ord('_'), Ord('/')]);
  if Result then
    for I := 1 to 7 do
    begin
      B := U8(AOffset + I);
      if (B <> 0) and ((B < 32) or (B > 126)) then
        Exit(False);
    end;
end;

function TBuilder.FindDamagedPeOffset: Int64;
var
  LPos: Int64;
  LMagic: Word;
begin
  Result := -1;
  LPos := 4;
  while LPos + 26 <= Min(FSize, Int64(4096)) do
  begin
    if (U32(LPos) = $00004550) then
    begin
      LMagic := U16(LPos + 24);
      if (LMagic = $10B) or (LMagic = $20B) then
        Exit(LPos);
    end;
    Inc(LPos);
  end;
end;

procedure TBuilder.ParseHeaders;
var
  LNt, LOpt, LSectionTable: Int64;
  LNode, LDirNode: TPeNode;
  LMagic: Word;
  LOptSize, LSectionCount: Word;
  LMachine, LSubsystem: Word;
  I, LEntryFieldIndex: Integer;
  LEntryField: TPeField;
  LDirOffset: Int64;
  LMachineName, LSubName: string;
  LEntry: Cardinal;
  LDamaged: Int64;
begin
  if (FSize < 64) or (U16(0) <> $5A4D) then
  begin
    FModel.Root.AddChild('Not a PE file: missing the MZ signature').Severity := psSuspicious;
    Exit;
  end;
  ParseDosHeader;
  LNt := U32(60);
  FModel.PeOffset := LNt;
  // the NT headers may lie inside the DOS header (e_lfanew 4, the 'tiny PE' files); Windows accepts that
  if (LNt < 4) or not InRange(LNt, 24) or (U32(LNt) <> $00004550) then
  begin
    if PeTreeLimits.RecoverDamagedHeader then
    begin
      LDamaged := FindDamagedPeOffset;
      if LDamaged >= 0 then
        Note(Format('The DOS header is damaged (e_lfanew %s points nowhere); the PE signature was found at %s (option recover-damaged-header). Windows would refuse this file.',
          [Hex(LNt, 8), Hex(LDamaged)]));
    end
    else
      LDamaged := -1;
    if LDamaged >= 0 then
      LNt := LDamaged
    else
    begin
    FModel.Root.AddChild('Missing or invalid PE signature at e_lfanew').Severity := psSuspicious;
    Exit;
    end;
  end;
  FModel.PeOffset := LNt;
  ParseRichHeader;
  LNode := FModel.Root.AddChild('NT Headers', LNt, 4);
  Field(LNode, 'Signature', LNt, 4, 'PE');
  // File header
  LNode := FModel.Root.AddChild('File Header', LNt + 4, 20);
  LMachine := U16(LNt + 4);
  FModel.Machine := LMachine;
  case LMachine of
    $014C: LMachineName := 'x86';
    $8664: LMachineName := 'x64';
    $01C0: LMachineName := 'ARM';
    $01C2: LMachineName := 'ARM Thumb';
    $01C4: LMachineName := 'ARM Thumb-2';
    $AA64: LMachineName := 'ARM64';
    $0200: LMachineName := 'Itanium';
    $0EBC: LMachineName := 'EFI byte code';
  else
    LMachineName := 'unknown';
  end;
  Field(LNode, 'Machine', LNt + 4, 2, LMachineName);
  LSectionCount := U16(LNt + 6);
  Field(LNode, 'NumberOfSections', LNt + 6, 2, IntToStr(LSectionCount));
  Field(LNode, 'TimeDateStamp', LNt + 8, 4, DateText(U32(LNt + 8)));
  Field(LNode, 'PointerToSymbolTable', LNt + 12, 4);
  Field(LNode, 'NumberOfSymbols', LNt + 16, 4);
  LOptSize := U16(LNt + 20);
  Field(LNode, 'SizeOfOptionalHeader', LNt + 20, 2);
  Field(LNode, 'Characteristics', LNt + 22, 2, FlagsText(U16(LNt + 22), FileFlags));
  // Optional header
  LOpt := LNt + 24;
  LMagic := U16(LOpt);
  if (LMagic <> $10B) and (LMagic <> $20B) then
  begin
    FModel.Root.AddChild('Unknown optional header magic ' + Hex(LMagic, 4)).Severity := psSuspicious;
    Exit;
  end;
  FModel.Is64 := LMagic = $20B;
  LNode := FModel.Root.AddChild('Optional Header', LOpt, LOptSize);
  Field(LNode, 'Magic', LOpt, 2, IfThen(FModel.Is64, 'PE32+ (64-bit)', 'PE32 (32-bit)'));
  Field(LNode, 'MajorLinkerVersion', LOpt + 2, 1);
  Field(LNode, 'MinorLinkerVersion', LOpt + 3, 1);
  Field(LNode, 'SizeOfCode', LOpt + 4, 4);
  Field(LNode, 'SizeOfInitializedData', LOpt + 8, 4);
  Field(LNode, 'SizeOfUninitializedData', LOpt + 12, 4);
  LEntry := U32(LOpt + 16);
  FModel.EntryPointRva := LEntry;
  LEntryFieldIndex := LNode.Fields.Count;
  Field(LNode, 'AddressOfEntryPoint', LOpt + 16, 4, '');
  Field(LNode, 'BaseOfCode', LOpt + 20, 4);
  if FModel.Is64 then
  begin
    FModel.ImageBase := U64(LOpt + 24);
    Field(LNode, 'ImageBase', LOpt + 24, 8);
    LDirOffset := LOpt + 112;
  end
  else
  begin
    FModel.ImageBase := U32(LOpt + 28);
    Field(LNode, 'BaseOfData', LOpt + 24, 4);
    Field(LNode, 'ImageBase', LOpt + 28, 4);
    LDirOffset := LOpt + 96;
  end;
  FModel.Layout.SectionAlignment := U32(LOpt + 32);
  FModel.Layout.FileAlignment := U32(LOpt + 36);
  FModel.Layout.SizeOfImage := U32(LOpt + 56);
  Field(LNode, 'SectionAlignment', LOpt + 32, 4);
  Field(LNode, 'FileAlignment', LOpt + 36, 4);
  Field(LNode, 'MajorOperatingSystemVersion', LOpt + 40, 2);
  Field(LNode, 'MinorOperatingSystemVersion', LOpt + 42, 2);
  Field(LNode, 'MajorImageVersion', LOpt + 44, 2);
  Field(LNode, 'MinorImageVersion', LOpt + 46, 2);
  Field(LNode, 'MajorSubsystemVersion', LOpt + 48, 2);
  Field(LNode, 'MinorSubsystemVersion', LOpt + 50, 2);
  Field(LNode, 'Win32VersionValue', LOpt + 52, 4);
  Field(LNode, 'SizeOfImage', LOpt + 56, 4);
  FModel.SizeOfHeaders := U32(LOpt + 60);
  Field(LNode, 'SizeOfHeaders', LOpt + 60, 4);
  Field(LNode, 'CheckSum', LOpt + 64, 4);
  LSubsystem := U16(LOpt + 68);
  case LSubsystem of
    1: LSubName := 'Native';
    2: LSubName := 'Windows GUI';
    3: LSubName := 'Windows console';
    5: LSubName := 'OS/2 console';
    7: LSubName := 'POSIX console';
    9: LSubName := 'Windows CE GUI';
    10: LSubName := 'EFI application';
    11: LSubName := 'EFI boot service driver';
    12: LSubName := 'EFI runtime driver';
    14: LSubName := 'Xbox';
    16: LSubName := 'Windows boot application';
  else
    LSubName := 'unknown';
  end;
  Field(LNode, 'Subsystem', LOpt + 68, 2, LSubName);
  Field(LNode, 'DllCharacteristics', LOpt + 70, 2, FlagsText(U16(LOpt + 70), DllFlags));
  if FModel.Is64 then
  begin
    Field(LNode, 'SizeOfStackReserve', LOpt + 72, 8);
    Field(LNode, 'SizeOfStackCommit', LOpt + 80, 8);
    Field(LNode, 'SizeOfHeapReserve', LOpt + 88, 8);
    Field(LNode, 'SizeOfHeapCommit', LOpt + 96, 8);
    Field(LNode, 'LoaderFlags', LOpt + 104, 4);
    Field(LNode, 'NumberOfRvaAndSizes', LOpt + 108, 4);
  end
  else
  begin
    Field(LNode, 'SizeOfStackReserve', LOpt + 72, 4);
    Field(LNode, 'SizeOfStackCommit', LOpt + 76, 4);
    Field(LNode, 'SizeOfHeapReserve', LOpt + 80, 4);
    Field(LNode, 'SizeOfHeapCommit', LOpt + 84, 4);
    Field(LNode, 'LoaderFlags', LOpt + 88, 4);
    Field(LNode, 'NumberOfRvaAndSizes', LOpt + 92, 4);
  end;
  FDirCount := CapCount(U32(LDirOffset - 4), 16);
  FModel.DirCount := FDirCount;
  LDirNode := LNode.AddChild('Data Directories', LDirOffset, FDirCount * 8);
  for I := 0 to FDirCount - 1 do
  begin
    FDirRva[I] := U32(LDirOffset + I * 8);
    FDirSize[I] := U32(LDirOffset + I * 8 + 4);
    FModel.DirRva[I] := FDirRva[I];
    FModel.DirSize[I] := FDirSize[I];
    LDirNode.AddField(DirectoryNames[I] + ' RVA', LDirOffset + I * 8, 4, Hex(FDirRva[I], 8),
      IfThen(FDirRva[I] = 0, '', IfThen(I = 4, 'file offset', SectionHint(FDirRva[I]))), -1,
      IfThen(FDirRva[I] = 0, 0, IfThen(I = 4, 2, 1)), FDirRva[I]);
    LDirNode.AddField(DirectoryNames[I] + ' Size', LDirOffset + I * 8 + 4, 4, Hex(FDirSize[I], 8));
  end;
  LSectionTable := LOpt + LOptSize;
  if PeTreeLimits.RecoverDamagedHeader and (LDamaged >= 0) and (LSectionCount > 0) and not SectionNameLooksValid(LSectionTable) then
  begin
    LSectionTable := LDirOffset + Int64(FDirCount) * 8;
    Note(Format('SizeOfOptionalHeader %s does not lead to section headers; %s assumed (option recover-damaged-header).',
      [Hex(LOptSize, 4), Hex(LSectionTable - LOpt, 4)]));
  end;
  FModel.Valid := True;
  ParseSections(LSectionTable, LSectionCount);
  // The entry point meaning needs the sections.
  if FModel.Valid then
  begin
    FModel.EntryPointOffset := FModel.RvaToOffset(LEntry);
    LEntryField := LNode.Fields[LEntryFieldIndex];
    if FModel.EntryPointOffset >= 0 then
      LEntryField.TargetRva := LEntry;
    if LEntry = 0 then
      LEntryField.Meaning := 'no entry point'
    else if FModel.EntryPointOffset >= 0 then
      LEntryField.Meaning := Format('section %s, file offset %s', [SectionHint(LEntry),
        Hex(FModel.EntryPointOffset)])
    else
      LEntryField.Meaning := 'outside every section';
    LNode.Fields[LEntryFieldIndex] := LEntryField;
  end;
end;

procedure TBuilder.ParseSections(const ASectionTable: Int64; const ACount: Integer);
var
  LNode, LSection: TPeNode;
  I: Integer;
  LOffset: Int64;
  LInfo: TPeSection;
  LName: string;
begin
  SetLength(FModel.Sections, 0);
  LNode := FModel.Root.AddChild('Section Headers', ASectionTable, ACount * 40);
  if ACount > WindowsSectionLimit then
    Note(Format('NumberOfSections is %d: the Windows loader refuses a file with more than %d sections (the table is shown as it lies in the file)',
      [ACount, WindowsSectionLimit]));
  if ACount > PeTreeLimits.SectionHeaders then
    NoteLimit('section headers', 'section-headers', PeTreeLimits.SectionHeaders, ACount);
  for I := 0 to Min(ACount, PeTreeLimits.SectionHeaders) - 1 do
  begin
    LOffset := ASectionTable + I * 40;
    if not InRange(LOffset, 40) then
      Break;
    LInfo.HeaderOffset := LOffset;
    LName := AnsiAt(LOffset, 8);
    if Length(LName) > 8 then
      LName := Copy(LName, 1, 8);
    LInfo.Name := LName;
    LInfo.VirtualSize := U32(LOffset + 8);
    LInfo.VirtualAddress := U32(LOffset + 12);
    LInfo.RawSize := U32(LOffset + 16);
    LInfo.RawPointer := U32(LOffset + 20);
    LInfo.Characteristics := U32(LOffset + 36);
    if FModel.Mapped then
      LInfo.Entropy := ShannonEntropy(FData, LInfo.VirtualAddress, Max(LInfo.VirtualSize, LInfo.RawSize))
    else
      LInfo.Entropy := ShannonEntropy(FData, LInfo.RawPointer, LInfo.RawSize);
    SetLength(FModel.Sections, Length(FModel.Sections) + 1);
    FModel.Sections[High(FModel.Sections)] := LInfo;
    if FModel.Mapped then
      LSection := LNode.AddChild(Format('%s', [IfThen(LName = '', '(unnamed)', LName)]),
        LInfo.VirtualAddress, Max(LInfo.VirtualSize, LInfo.RawSize))
    else
      LSection := LNode.AddChild(Format('%s', [IfThen(LName = '', '(unnamed)', LName)]),
        LInfo.RawPointer, LInfo.RawSize);
    // a GNU long name ('/4'), shown next to the title; the name itself stays as the header has it
    if not FModel.Mapped then
      LSection.Alias := LongSectionName(FData, LName);
    if (LInfo.Characteristics and $20000020) <> 0 then
      LSection.TargetRva := LInfo.VirtualAddress;
    Field(LSection, 'Name', LOffset, 8, LName);
    Field(LSection, 'VirtualSize', LOffset + 8, 4);
    Field(LSection, 'VirtualAddress', LOffset + 12, 4);
    Field(LSection, 'SizeOfRawData', LOffset + 16, 4);
    Field(LSection, 'PointerToRawData', LOffset + 20, 4);
    Field(LSection, 'PointerToRelocations', LOffset + 24, 4);
    Field(LSection, 'PointerToLinenumbers', LOffset + 28, 4);
    Field(LSection, 'NumberOfRelocations', LOffset + 32, 2);
    Field(LSection, 'NumberOfLinenumbers', LOffset + 34, 2);
    Field(LSection, 'Characteristics', LOffset + 36, 4, FlagsText(LInfo.Characteristics, SectionFlags));
    LSection.AddField('Entropy', -1, 0, FormatFloat('0.00', LInfo.Entropy),
      IfThen(LInfo.Entropy > 7.2, 'high: packed or encrypted data', ''));
    if LInfo.Entropy > 7.2 then
      LSection.Severity := psWarning;
    if ((LInfo.Characteristics and $20000000) <> 0) and ((LInfo.Characteristics and $80000000) <> 0) then
      LSection.Severity := psSuspicious;
  end;
  if not FModel.Mapped then
    ComputeSectionMapping;
end;

// The loader's view of the sections (see NativeLens.PeLayout) is computed once after the section table is read.
procedure TBuilder.ComputeSectionMapping;
var
  I: Integer;
begin
  FModel.Layout.FileSize := FSize;
  FModel.Layout.SizeOfHeaders := FModel.SizeOfHeaders;
  // the loader of Windows maps no more than 96 sections (the section table of the file may be longer)
  SetLength(FModel.Layout.Sections, Min(Length(FModel.Sections), WindowsSectionLimit));
  for I := 0 to High(FModel.Layout.Sections) do
  begin
    FModel.Layout.Sections[I].VirtualAddress := FModel.Sections[I].VirtualAddress;
    FModel.Layout.Sections[I].VirtualSize := FModel.Sections[I].VirtualSize;
    FModel.Layout.Sections[I].RawPointer := FModel.Sections[I].RawPointer;
    FModel.Layout.Sections[I].RawSize := FModel.Sections[I].RawSize;
  end;
  LayoutCompute(FModel.Layout);
end;

{ ---------------------------------------------------------------- directories }

procedure TBuilder.ParseDirectories;
begin
  if (FDirCount > 0) and (FDirRva[0] <> 0) then Guard('exports', procedure begin ParseExports end);
  if (FDirCount > 1) and (FDirRva[1] <> 0) then Guard('imports', procedure begin ParseImports end);
  if (FDirCount > 2) and (FDirRva[2] <> 0) then Guard('resources', procedure begin ParseResources end);
  if (FDirCount > 3) and (FDirRva[3] <> 0) then Guard('exception table', procedure begin ParseException end);
  if (FDirCount > 4) and (FDirRva[4] <> 0) and not FModel.Mapped then
    Guard('security', procedure begin ParseSecurity end);
  if (FDirCount > 5) and (FDirRva[5] <> 0) then Guard('relocations', procedure begin ParseRelocations end);
  if (FDirCount > 6) and (FDirRva[6] <> 0) then Guard('debug', procedure begin ParseDebug end);
  if (FDirCount > 9) and (FDirRva[9] <> 0) then Guard('TLS', procedure begin ParseTls end);
  if (FDirCount > 10) and (FDirRva[10] <> 0) then Guard('load config', procedure begin ParseLoadConfig end);
  if (FDirCount > 11) and (FDirRva[11] <> 0) then Guard('bound imports', procedure begin ParseBoundImports end);
  if (FDirCount > 13) and (FDirRva[13] <> 0) then Guard('delay imports', procedure begin ParseDelayImports end);
  if (FDirCount > 14) and (FDirRva[14] <> 0) then Guard('CLR header', procedure begin ParseClr end);
  Guard('hidden import names', procedure begin DecodeHiddenImportNames end);
end;

// When the library names of the import tables are not of the form name.dll, the methods of NativeLens.NameCrypt are tried against the names of the system libraries
// (the names of the import table and of the delay import table together: one loader hides both the same way); when one decodes most of the names, every library node gets
// the decoded name as Alias and every function row gets it as its meaning. Export names get the same decoding only where they are not plain identifiers and the decoding is.
// The bytes and the titles stay as they are.
procedure TBuilder.DecodeHiddenImportNames;

  function IdentifierLike(const AText: string): Boolean;
  var
    K: Integer;
  begin
    Result := AText <> '';
    for K := 1 to Length(AText) do
      if not CharInSet(AText[K], ['A'..'Z', 'a'..'z', '0'..'9', '_', '@', '?', '$', '.', '-']) then
        Exit(False);
  end;

  function ModuleName(const ATitle: string): string;
  var
    P: Integer;
  begin
    Result := ATitle;
    P := LastDelimiter('(', Result);
    if (P > 1) and (Result[Length(Result)] = ')') then
      Result := Trim(Copy(Result, 1, P - 1));
  end;

var
  LTables: array of TPeNode;
  LTable, LDll, LFunctions, LExports, LNode: TPeNode;
  LModules: TArray<string>;
  LSeen: TStringList;
  LCipher: TNameCipher;
  LAll: TArray<string>;
  LField: TPeField;
  LDecoded: string;
  LWhole: Boolean;
  I, P: Integer;
begin
  LTables := nil;
  LExports := nil;
  for LNode in FModel.Root.Children do
    if (LNode.Title = 'Imports') or (LNode.Title = 'Delay Imports') then
    begin
      SetLength(LTables, Length(LTables) + 1);
      LTables[High(LTables)] := LNode;
    end
    else if LNode.Title = 'Exports' then
      LExports := LNode;
  if Length(LTables) = 0 then
    Exit;
  LModules := nil;
  for LTable in LTables do
    for LDll in LTable.Children do
    begin
      SetLength(LModules, Length(LModules) + 1);
      LModules[High(LModules)] := ModuleName(LDll.Title);
    end;
  if not ModulesLookHidden(LModules) then
    Exit;
  LSeen := TStringList.Create;
  try
    LSeen.Sorted := True;
    LSeen.Duplicates := dupIgnore;
    LSeen.CaseSensitive := True;
    for I := 0 to High(LModules) do
      LSeen.Add(LModules[I]);
    for LTable in LTables do
      for LDll in LTable.Children do
        for LFunctions in LDll.Children do
          for LField in LFunctions.Fields do
            if LField.Name <> '(ordinal)' then
              LSeen.Add(LField.Name);
    LAll := LSeen.ToStringArray;
  finally
    LSeen.Free;
  end;
  if not FindNameCipher(LAll, CachedSystemApiNames, LCipher) then
    Exit;
  for LTable in LTables do
  begin
    for LDll in LTable.Children do
    begin
      LDll.Alias := DecodeName(LCipher, ModuleName(LDll.Title), LWhole);
      for LFunctions in LDll.Children do
        if LFunctions.Title = 'Functions' then
          for P := 0 to LFunctions.Fields.Count - 1 do
          begin
            LField := LFunctions.Fields[P];
            if LField.Name = '(ordinal)' then
              Continue;
            LDecoded := DecodeName(LCipher, LField.Name, LWhole);
            if LDecoded <> LField.Name then
            begin
              LField.Meaning := 'decoded: ' + LDecoded + IfThen(LField.Meaning <> '', '  (' + LField.Meaning + ')', '');
              LFunctions.Fields[P] := LField;
            end;
          end;
    end;
    LTable.AddField('Hidden names', -1, 0, 'decoded', LCipher.Describe);
  end;
  // the names that the file exports: only where the written name is no identifier and the decoded one is
  if LExports <> nil then
    for LFunctions in LExports.Children do
      if LFunctions.Title = 'Functions' then
        for P := 0 to LFunctions.Fields.Count - 1 do
        begin
          LField := LFunctions.Fields[P];
          if (LField.Name = '(ordinal only)') or IdentifierLike(LField.Name) then
            Continue;
          LDecoded := DecodeName(LCipher, LField.Name, LWhole);
          if LWhole and IdentifierLike(LDecoded) then
          begin
            LField.Meaning := 'decoded: ' + LDecoded + IfThen(LField.Meaning <> '', '  (' + LField.Meaning + ')', '');
            LFunctions.Fields[P] := LField;
          end;
        end;
end;

procedure TBuilder.ParseImportFunctions(const ANode: TPeNode; const AThunkRva: Cardinal);
var
  LOffset, LEntry: Int64;
  LStep, LCount: Integer;
  LNameOffset: Int64;
  LRaw: UInt64;
  LOrdinalName: string;
  LOrdinalFlag: UInt64;
  LCap, LBase, LGrant: Integer;
begin
  if AThunkRva = 0 then
    Exit;
  LOffset := FModel.RvaToOffset(AThunkRva);
  if LOffset < 0 then
    Exit;
  if FModel.Is64 then
  begin
    LStep := 8;
    LOrdinalFlag := UInt64($8000000000000000);
  end
  else
  begin
    LStep := 4;
    LOrdinalFlag := $80000000;
  end;
  LCount := 0;
  // Every library gets the fixed number of functions. Beyond it a table may go on as far as the file can hold thunks, but that
  // allowance is shared by all libraries of the file (many libraries can point to one long table: each of them would else
  // cost the whole table again).
  LCap := PeTreeLimits.ImportFunctions;
  LBase := LCap;
  if FImportPool < 0 then
    FImportPool := FSize div LStep;
  while LCount < LCap do
  begin
    LEntry := LOffset + Int64(LCount) * LStep;
    if not InRange(LEntry, LStep) then
      Break;
    if FModel.Is64 then LRaw := U64(LEntry) else LRaw := U32(LEntry);
    if LRaw = 0 then
      Break;
    if (LRaw and LOrdinalFlag) <> 0 then
      begin
        // the name of the function where the table of the DLL is known (wsock32, ws2_32, oleaut32): "#23" alone says nothing
        LOrdinalName := '';
        if FCurrentDll <> '' then
          LOrdinalName := ImportOrdinalName(FCurrentDll, LRaw and $FFFF);
        if (LOrdinalName <> '') and not SameText(Copy(LOrdinalName, 1, 3), 'ord') then
          ANode.AddField('(ordinal)', LEntry, LStep, '#' + IntToStr(LRaw and $FFFF), 'import by ordinal: ' + LOrdinalName)
        else
          ANode.AddField('(ordinal)', LEntry, LStep, '#' + IntToStr(LRaw and $FFFF), 'import by ordinal');
        if FCurrentDll <> '' then
          FImportLines.Add(FCurrentDll + '.' + ImportOrdinalName(FCurrentDll, LRaw and $FFFF));
      end
    else
    begin
      LNameOffset := FModel.RvaToOffset(LRaw and $7FFFFFFF);
      if LNameOffset >= 0 then
      begin
        ANode.AddField(AnsiAt(LNameOffset + 2, MaxSymbolName), LEntry, LStep, 'hint ' + IntToStr(U16(LNameOffset)),
          'thunk ' + Hex(LRaw));
        if FCurrentDll <> '' then
          FImportLines.Add(FCurrentDll + '.' + LowerCase(AnsiAt(LNameOffset + 2, MaxSymbolName)));
      end
      else
        ANode.AddField('(bad name RVA)', LEntry, LStep, Hex(LRaw), 'name RVA is outside the file');
    end;
    Inc(LCount);
    if (LCount >= LCap) and PeTreeLimits.ImportDynamic and (LCap < PeTreeImportFunctionCap) and (FImportPool > 0) then
    begin
      LGrant := Integer(Min(Int64(FImportPool), Int64(Min(PeTreeImportFunctionCap - LCap, 4096))));
      Inc(LCap, LGrant);
      Dec(FImportPool, LGrant);
    end;
  end;
  // what was granted but not needed goes back to the pool
  if LCount < LCap then
    Inc(FImportPool, LCap - Max(LCount, LBase));
  if (LCount >= LCap) and InRange(LOffset + Int64(LCount) * LStep, LStep) then
  begin
    if FModel.Is64 then LRaw := U64(LOffset + Int64(LCount) * LStep) else LRaw := U32(LOffset + Int64(LCount) * LStep);
    if LRaw <> 0 then
      NoteLimit('functions of the library ' + IfThen(FCurrentDll = '', '(delay import)', FCurrentDll),
        'import-functions', LCount, 0);
  end;
end;

procedure TBuilder.ParseImports;
var
  LNode, LDll, LFunctions: TPeNode;
  LOffset, LDesc: Int64;
  I: Integer;
  LNameRva, LOriginal, LFirst: Cardinal;
  LName: string;
  LEnded: Boolean;
begin
  LOffset := FModel.RvaToOffset(FDirRva[1]);
  if LOffset < 0 then
  begin
    FModel.Root.AddChild('Imports: directory RVA ' + Hex(FDirRva[1]) + ' is outside the file').Severity := psWarning;
    Exit;
  end;
  LNode := FModel.Root.AddChild('Imports', LOffset, FDirSize[1]);
  LEnded := False;
  for I := 0 to PeTreeLimits.ImportDlls - 1 do
  begin
    LDesc := LOffset + Int64(I) * 20;
    if not InRange(LDesc, 20) then
    begin
      LEnded := True;
      Break;
    end;
    LOriginal := U32(LDesc);
    LNameRva := U32(LDesc + 12);
    LFirst := U32(LDesc + 16);
    // the table ends at a descriptor without a library name (the loader and pefile stop there, also when the other fields are not
    // zero: a terminator that is only partly zero)
    if LNameRva = 0 then
    begin
      if (LFirst <> 0) or (LOriginal <> 0) then
        Note('Imports: the table ends at a descriptor without a library name whose other fields are not zero (at ' + Hex(LDesc) + ')');
      LEnded := True;
      Break;
    end;
    LName := AnsiAt(FModel.RvaToOffset(LNameRva), 256);
    LDll := LNode.AddChild(IfThen(LName = '', '(unreadable name)', LName), LDesc, 20);
    Field(LDll, 'OriginalFirstThunk', LDesc, 4, 'import name table');
    Field(LDll, 'TimeDateStamp', LDesc + 4, 4, IfThen(U32(LDesc + 4) = $FFFFFFFF, 'bound', ''));
    Field(LDll, 'ForwarderChain', LDesc + 8, 4);
    FieldFollow(LDll, 'Name', LDesc + 12, 4, LName, 1);
    Field(LDll, 'FirstThunk', LDesc + 16, 4, 'import address table');
    LFunctions := LDll.AddChild('Functions');
    // As pefile: only .dll, .ocx and .sys are removed from the module name.
    FCurrentDll := LowerCase(LName);
    if MatchText(ExtractFileExt(FCurrentDll), ['.dll', '.ocx', '.sys']) then
      FCurrentDll := ChangeFileExt(FCurrentDll, '');
    // the name table (OriginalFirstThunk) is used when it points into the file; else the import address table is read as the list
    // of names (as PE-bear and LIEF do, and as it is for a file linked without a separate name table)
    if (LOriginal <> 0) and (FModel.RvaToOffset(LOriginal) >= 0) then
      ParseImportFunctions(LFunctions, LOriginal)
    else if (LOriginal <> 0) and (LName = '') then
      // a descriptor whose library name cannot be read is damaged: its address table is not taken as a name list either
      ParseImportFunctions(LFunctions, LOriginal)
    else
    begin
      if LOriginal <> 0 then
        Note('Import ' + LName + ': OriginalFirstThunk ' + Hex(LOriginal) + ' is outside the file, the address table (FirstThunk) is read as the name list');
      ParseImportFunctions(LFunctions, LFirst);
    end;
    FCurrentDll := '';
    LDll.Title := Format('%s (%d)', [LDll.Title, LFunctions.Fields.Count]);
  end;
  if not LEnded then
    NoteLimit('import libraries', 'import-dlls', PeTreeLimits.ImportDlls, 0);
  if FImportLines.Count > 0 then
  begin
    FImportLines.Delimiter := ',';
    FImportLines.StrictDelimiter := True;
    FModel.ImpHash := Md5Hex(TEncoding.UTF8.GetBytes(FImportLines.DelimitedText));
    LNode.AddField('Import hash (imphash)', -1, 0, FModel.ImpHash, Format('%d imported functions', [FImportLines.Count]));
  end;
end;

procedure TBuilder.ParseDelayImports;
var
  LNode, LDll, LFunctions: TPeNode;
  LOffset, LDesc: Int64;
  I: Integer;
  LNameRva, LInt: Cardinal;
  LName: string;
  LEnded: Boolean;
begin
  LOffset := FModel.RvaToOffset(FDirRva[13]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Delay Imports', LOffset, FDirSize[13]);
  LEnded := False;
  for I := 0 to PeTreeLimits.DelayDlls - 1 do
  begin
    LDesc := LOffset + Int64(I) * 32;
    if not InRange(LDesc, 32) then
    begin
      LEnded := True;
      Break;
    end;
    LNameRva := U32(LDesc + 4);
    if (U32(LDesc) = 0) and (LNameRva = 0) then
    begin
      LEnded := True;
      Break;
    end;
    LName := AnsiAt(FModel.RvaToOffset(LNameRva), 256);
    LDll := LNode.AddChild(IfThen(LName = '', '(unreadable name)', LName), LDesc, 32);
    Field(LDll, 'Attributes', LDesc, 4);
    Field(LDll, 'DllNameRVA', LDesc + 4, 4, LName);
    Field(LDll, 'ModuleHandleRVA', LDesc + 8, 4);
    Field(LDll, 'ImportAddressTableRVA', LDesc + 12, 4);
    Field(LDll, 'ImportNameTableRVA', LDesc + 16, 4);
    Field(LDll, 'BoundImportAddressTableRVA', LDesc + 20, 4);
    Field(LDll, 'UnloadInformationTableRVA', LDesc + 24, 4);
    Field(LDll, 'TimeDateStamp', LDesc + 28, 4);
    LInt := U32(LDesc + 16);
    LFunctions := LDll.AddChild('Functions');
    ParseImportFunctions(LFunctions, LInt);
    LDll.Title := Format('%s (%d)', [LDll.Title, LFunctions.Fields.Count]);
  end;
  if not LEnded then
    NoteLimit('delay import libraries', 'delay-dlls', PeTreeLimits.DelayDlls, 0);
end;

procedure TBuilder.ParseBoundImports;
var
  LNode, LEntry: TPeNode;
  LOffset, LCur: Int64;
  I: Integer;
  LNameOffset: Cardinal;
  LName: string;
begin
  LOffset := FModel.RvaToOffset(FDirRva[11]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Bound Imports', LOffset, FDirSize[11]);
  LCur := LOffset;
  for I := 0 to 255 do
  begin
    if not InRange(LCur, 8) or ((U32(LCur) = 0) and (U32(LCur + 4) = 0)) then
      Break;
    LNameOffset := U16(LCur + 4);
    LName := AnsiAt(LOffset + LNameOffset, 256);
    LEntry := LNode.AddChild(IfThen(LName = '', '(unreadable name)', LName), LCur, 8);
    Field(LEntry, 'TimeDateStamp', LCur, 4, DateText(U32(LCur)));
    Field(LEntry, 'OffsetModuleName', LCur + 4, 2, LName);
    Field(LEntry, 'NumberOfModuleForwarderRefs', LCur + 6, 2);
    Inc(LCur, 8 + Int64(U16(LCur + 6)) * 8);
  end;
end;

procedure TBuilder.ParseExports;
var
  LNode, LFuncs: TPeNode;
  LOffset, LFuncTable, LNameTable, LOrdTable, LNameOffset: Int64;
  LFuncCount, LNameCount, LBase: Cardinal;
  LNames: TDictionary<Cardinal, string>;
  I: Integer;
  LOrdinalIndex: Word;
  LRva: Cardinal;
  LName, LMeaning: string;
  LDirEnd: UInt64;
  LAliases: Integer;
begin
  LAliases := 0;
  LOffset := FModel.RvaToOffset(FDirRva[0]);
  if (LOffset < 0) or not InRange(LOffset, 40) then
    Exit;
  LNode := FModel.Root.AddChild('Exports', LOffset, FDirSize[0]);
  Field(LNode, 'Characteristics', LOffset, 4);
  Field(LNode, 'TimeDateStamp', LOffset + 4, 4, DateText(U32(LOffset + 4)));
  Field(LNode, 'MajorVersion', LOffset + 8, 2);
  Field(LNode, 'MinorVersion', LOffset + 10, 2);
  FieldFollow(LNode, 'Name', LOffset + 12, 4, AnsiAt(FModel.RvaToOffset(U32(LOffset + 12)), 256), 1);
  LBase := U32(LOffset + 16);
  Field(LNode, 'Base', LOffset + 16, 4);
  LFuncCount := U32(LOffset + 20);
  LNameCount := U32(LOffset + 24);
  Field(LNode, 'NumberOfFunctions', LOffset + 20, 4);
  Field(LNode, 'NumberOfNames', LOffset + 24, 4);
  Field(LNode, 'AddressOfFunctions', LOffset + 28, 4);
  Field(LNode, 'AddressOfNames', LOffset + 32, 4);
  Field(LNode, 'AddressOfNameOrdinals', LOffset + 36, 4);
  LFuncTable := FModel.RvaToOffset(U32(LOffset + 28));
  LNameTable := FModel.RvaToOffset(U32(LOffset + 32));
  LOrdTable := FModel.RvaToOffset(U32(LOffset + 36));
  if LFuncTable < 0 then
    Exit;
  if LFuncCount > Cardinal(PeTreeLimits.Rows) then
    NoteLimit('exported functions', 'rows', PeTreeLimits.Rows, LFuncCount);
  if LNameCount > Cardinal(PeTreeLimits.ExportNames) then
    NoteLimit('exported names', 'export-names', PeTreeLimits.ExportNames, LNameCount);
  LNames := TDictionary<Cardinal, string>.Create;
  try
    if (LNameTable >= 0) and (LOrdTable >= 0) then
      for I := 0 to CapCount(LNameCount, PeTreeLimits.ExportNames) - 1 do
      begin
        LOrdinalIndex := U16(LOrdTable + Int64(I) * 2);
        LNameOffset := FModel.RvaToOffset(U32(LNameTable + Int64(I) * 4));
        if LNameOffset >= 0 then
        begin
          // several names can lead to one function (aliases): all of them are kept
          if LNames.TryGetValue(LOrdinalIndex, LName) then
          begin
            LNames[LOrdinalIndex] := LName + ', ' + AnsiAt(LNameOffset, MaxSymbolName);
            Inc(LAliases);
          end
          else
            LNames.Add(LOrdinalIndex, AnsiAt(LNameOffset, MaxSymbolName));
        end;
      end;
    if LAliases > 0 then
      Note(Format('Exports: %d names lead to a function that has another name too (all names are shown, separated by commas)', [LAliases]));
    LFuncs := LNode.AddChild('Functions', LFuncTable, Int64(LFuncCount) * 4);
    LDirEnd := UInt64(FDirRva[0]) + FDirSize[0];
    for I := 0 to CapCount(LFuncCount, PeTreeLimits.Rows) - 1 do
    begin
      LRva := U32(LFuncTable + Int64(I) * 4);
      if LRva = 0 then
        Continue;
      if not LNames.TryGetValue(Cardinal(I), LName) then
        LName := '(ordinal only)';
      if (LRva >= FDirRva[0]) and (LRva < LDirEnd) then
        LMeaning := 'forwarded to ' + AnsiAt(FModel.RvaToOffset(LRva), MaxSymbolName)
      else
        LMeaning := 'RVA ' + Hex(LRva, 8) + '  ' + SectionHint(LRva);
      if (LRva >= FDirRva[0]) and (LRva < LDirEnd) then
        LFuncs.AddField(LName, LFuncTable + Int64(I) * 4, 4, 'ordinal ' + IntToStr(LBase + Cardinal(I)), LMeaning)
      else
        LFuncs.AddField(LName, LFuncTable + Int64(I) * 4, 4, 'ordinal ' + IntToStr(LBase + Cardinal(I)), LMeaning, LRva);
    end;
  finally
    LNames.Free;
  end;
end;

procedure TBuilder.ParseRelocations;
var
  LNode, LBlock: TPeNode;
  LOffset, LCur, LEnd, LEntry: Int64;
  LPage, LSize: Cardinal;
  LCount, LBlocks, LTotal, I: Integer;
  LWord: Word;
  LType: Integer;
  LTypeName: string;
begin
  LOffset := FModel.RvaToOffset(FDirRva[5]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Base Relocations', LOffset, FDirSize[5]);
  LCur := LOffset;
  LEnd := LOffset + FDirSize[5];
  LBlocks := 0;
  LTotal := 0;
  while (LCur + 8 <= LEnd) and InRange(LCur, 8) and (LBlocks < 4000) do
  begin
    LPage := U32(LCur);
    LSize := U32(LCur + 4);
    if (LSize < 8) or (LCur + LSize > LEnd) then
      Break;
    LCount := (LSize - 8) div 2;
    Inc(LBlocks);
    Inc(LTotal, LCount);
    LBlock := LNode.AddChild(Format('Page %s (%d entries)', [Hex(LPage, 8), LCount]), LCur, LSize);
    if FRows < PeTreeLimits.Rows * 4 then
      for I := 0 to Min(LCount, 1024) - 1 do
      begin
        LEntry := LCur + 8 + Int64(I) * 2;
        LWord := U16(LEntry);
        LType := LWord shr 12;
        case LType of
          0: LTypeName := 'ABSOLUTE';
          1: LTypeName := 'HIGH';
          2: LTypeName := 'LOW';
          3: LTypeName := 'HIGHLOW';
          10: LTypeName := 'DIR64';
        else
          LTypeName := 'type ' + IntToStr(LType);
        end;
        LBlock.AddField(LTypeName, LEntry, 2, Hex(LPage + (LWord and $FFF), 8), '');
        Inc(FRows);
      end;
    Inc(LCur, LSize);
  end;
  LNode.Title := Format('Base Relocations (%d blocks, %d entries)', [LBlocks, LTotal]);
end;

{ ---------------------------------------------------------------- resources }

procedure TBuilder.ParseVersionBlock(const ANode: TPeNode; const ABase, AOffset, AEnd: Int64;
  const ADepth: Integer);

  // Blocks are aligned to four bytes relative to the start of the resource.
  function Aligned(const AValue: Int64): Int64;
  begin
    Result := ABase + (((AValue - ABase) + 3) and not Int64(3));
  end;

var
  LCur, LNext, LKeyEnd, LValueOffset: Int64;
  LLength, LValueLength, LType: Word;
  LKey: string;
  LChars: Integer;
begin
  LCur := AOffset;
  while (LCur + 6 <= AEnd) and (ADepth < 6) do
  begin
    LLength := U16(LCur);
    LValueLength := U16(LCur + 2);
    LType := U16(LCur + 4);
    if (LLength < 6) or (LCur + LLength > AEnd + 3) then
      Break;
    LKeyEnd := LCur + 6;
    while InRange(LKeyEnd, 2) and (U16(LKeyEnd) <> 0) and (LKeyEnd < LCur + LLength) do
      Inc(LKeyEnd, 2);
    LKey := WideAt(LCur + 6, Integer((LKeyEnd - (LCur + 6)) div 2));
    LValueOffset := Aligned(LKeyEnd + 2);
    if (LType = 1) and (LValueLength > 0) then
    begin
      LChars := Max(0, Integer(LValueLength) - 1);
      ANode.AddField(LKey, LValueOffset, LChars * 2, WideAt(LValueOffset, LChars), '');
    end
    else if (LKey = 'VS_VERSION_INFO') and (LValueLength >= 52) then
    begin
      ANode.AddField('FileVersion', LValueOffset + 8, 8,
        Format('%d.%d.%d.%d', [U16(LValueOffset + 10), U16(LValueOffset + 8), U16(LValueOffset + 14),
          U16(LValueOffset + 12)]), '');
      ANode.AddField('ProductVersion', LValueOffset + 16, 8,
        Format('%d.%d.%d.%d', [U16(LValueOffset + 18), U16(LValueOffset + 16), U16(LValueOffset + 22),
          U16(LValueOffset + 20)]), '');
    end;
    // Children follow the value.
    LNext := LValueOffset;
    if LType = 1 then
      Inc(LNext, Int64(LValueLength) * 2)
    else
      Inc(LNext, LValueLength);
    LNext := Aligned(LNext);
    if LNext < LCur + LLength then
      ParseVersionBlock(ANode, ABase, LNext, LCur + LLength, ADepth + 1);
    LCur := Aligned(LCur + LLength);
  end;
end;

procedure TBuilder.ParseVersionInfo(const ANode: TPeNode; const AOffset, ASize: Int64);
begin
  if InRange(AOffset, Min(ASize, Int64(6))) then
    ParseVersionBlock(ANode.AddChild('Version info', AOffset, ASize), AOffset, AOffset,
      AOffset + ASize, 0);
end;

procedure TBuilder.ParseResourceDirectory(const ANode: TPeNode; const ARoot, ADirOffset: Int64;
  const ALevel: Integer; const AType: Cardinal; const AId: Integer; var ACount: Integer);
var
  LNamed, LIds, I: Integer;
  LEntry: Int64;
  LNameField, LOffsetField: Cardinal;
  LTitle: string;
  LChild: TPeNode;
  LDataEntry: Int64;
  LRva, LSize: Cardinal;
  LDataOffset: Int64;
  LNameOffset: Int64;
  LTypeValue: Cardinal;
  LIdValue: Integer;
  LState: Integer;
begin
  if not InRange(ADirOffset, 16) then
    Exit;
  if ALevel >= PeTreeLimits.ResourceDepth then
  begin
    ANode.AddField('(not followed)', ADirOffset, 0, '', 'a directory below the level limit');
    NoteLimit('resource directories below the level ' + IntToStr(PeTreeLimits.ResourceDepth), 'resource-depth',
      PeTreeLimits.ResourceDepth, 0);
    Exit;
  end;
  if ACount > PeTreeLimits.ResourceNodes then
  begin
    NoteLimit('resource entries', 'resource-nodes', PeTreeLimits.ResourceNodes, 0);
    Exit;
  end;
  // state 1 = being shown (an entry that leads back to it is a cycle), 2 = shown before (two entries share one directory:
  // it is shown again under each, a viewer that looks up a type or an id still finds it)
  if FResVisited.TryGetValue(ADirOffset, LState) then
  begin
    if LState = 1 then
    begin
      ANode.AddField('(cycle)', ADirOffset, 0, '', 'this directory leads back to itself, not followed');
      Note('Resources: a directory leads back to itself at ' + Hex(ADirOffset) + ' (cycle, not followed)');
      Exit;
    end;
    Note('Resources: a directory is referenced more than once at ' + Hex(ADirOffset) + ' (shown under each entry)');
  end;
  FResVisited.AddOrSetValue(ADirOffset, 1);
  LNamed := U16(ADirOffset + 12);
  LIds := U16(ADirOffset + 14);
  if LNamed + LIds > PeTreeLimits.ResourceEntries then
    NoteLimit('entries of one resource directory', 'resource-entries', PeTreeLimits.ResourceEntries, LNamed + LIds);
  for I := 0 to Min(LNamed + LIds, PeTreeLimits.ResourceEntries) - 1 do
  begin
    Inc(ACount);
    LEntry := ADirOffset + 16 + Int64(I) * 8;
    LNameField := U32(LEntry);
    LOffsetField := U32(LEntry + 4);
    if (LNameField and $80000000) <> 0 then
    begin
      LNameOffset := ARoot + (LNameField and $7FFFFFFF);
      LTitle := '"' + WideAt(LNameOffset + 2, U16(LNameOffset)) + '"';
      LTypeValue := AType;
      LIdValue := -1;
    end
    else
    begin
      LTitle := '#' + IntToStr(LNameField);
      if ALevel = 0 then
        LTypeValue := LNameField
      else
        LTypeValue := AType;
      if ALevel = 1 then
        LIdValue := Integer(LNameField)
      else
        LIdValue := AId;
      if (ALevel = 0) and (LNameField >= 1) and (LNameField <= 24) then
        LTitle := ResourceTypeNames[Integer(LNameField)] + ' (' + IntToStr(LNameField) + ')'
      else if ALevel = 2 then
        LTitle := 'language ' + IntToStr(LNameField);
    end;
    LChild := ANode.AddChild(LTitle, LEntry, 8);
    if (LOffsetField and $80000000) <> 0 then
      ParseResourceDirectory(LChild, ARoot, ARoot + (LOffsetField and $7FFFFFFF), ALevel + 1,
        LTypeValue, LIdValue, ACount)
    else
    begin
      LDataEntry := ARoot + LOffsetField;
      LRva := U32(LDataEntry);
      LSize := U32(LDataEntry + 4);
      LDataOffset := FModel.RvaToOffset(LRva);
      LChild.RangeOffset := LDataOffset;
      LChild.RangeSize := LSize;
      LChild.Kind := Integer(AType);
      LChild.ResId := AId;
      // both IfThen arguments are evaluated, a negative offset must not reach Hex
      if LDataOffset >= 0 then
        Field(LChild, 'OffsetToData', LDataEntry, 4, 'file offset ' + Hex(LDataOffset))
      else
        Field(LChild, 'OffsetToData', LDataEntry, 4, 'outside the file');
      Field(LChild, 'Size', LDataEntry + 4, 4);
      Field(LChild, 'CodePage', LDataEntry + 8, 4);
      if (AType = 16) and (LDataOffset >= 0) then
        ParseVersionInfo(LChild, LDataOffset, LSize);
    end;
  end;
  ANode.Title := ANode.Title + Format(' (%d)', [LNamed + LIds]);
  FResVisited.AddOrSetValue(ADirOffset, 2);
end;

procedure TBuilder.ParseResources;
var
  LNode: TPeNode;
  LOffset: Int64;
  LCount: Integer;
begin
  LOffset := FModel.RvaToOffset(FDirRva[2]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Resources', LOffset, FDirSize[2]);
  LCount := 0;
  ParseResourceDirectory(LNode, LOffset, LOffset, 0, 0, -1, LCount);
end;

{ ---------------------------------------------------------------- other directories }

procedure TBuilder.ParseTls;
var
  LNode, LCallbacks: TPeNode;
  LOffset, LCallbackTable, LEntry: Int64;
  LStep, I: Integer;
  LVa: UInt64;
begin
  LOffset := FModel.RvaToOffset(FDirRva[9]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('TLS', LOffset, FDirSize[9]);
  if FModel.Is64 then
  begin
    LStep := 8;
    Field(LNode, 'StartAddressOfRawData', LOffset, 8);
    Field(LNode, 'EndAddressOfRawData', LOffset + 8, 8);
    Field(LNode, 'AddressOfIndex', LOffset + 16, 8);
    Field(LNode, 'AddressOfCallBacks', LOffset + 24, 8);
    Field(LNode, 'SizeOfZeroFill', LOffset + 32, 4);
    Field(LNode, 'Characteristics', LOffset + 36, 4);
    LVa := U64(LOffset + 24);
  end
  else
  begin
    LStep := 4;
    Field(LNode, 'StartAddressOfRawData', LOffset, 4);
    Field(LNode, 'EndAddressOfRawData', LOffset + 4, 4);
    Field(LNode, 'AddressOfIndex', LOffset + 8, 4);
    Field(LNode, 'AddressOfCallBacks', LOffset + 12, 4);
    Field(LNode, 'SizeOfZeroFill', LOffset + 16, 4);
    Field(LNode, 'Characteristics', LOffset + 20, 4);
    LVa := U32(LOffset + 12);
  end;
  if (LVa = 0) or (LVa < FModel.ImageBase) then
    Exit;
  LCallbackTable := FModel.RvaToOffset(LVa - FModel.ImageBase);
  if LCallbackTable < 0 then
    Exit;
  LCallbacks := LNode.AddChild('Callbacks', LCallbackTable, 0);
  for I := 0 to 63 do
  begin
    LEntry := LCallbackTable + Int64(I) * LStep;
    if FModel.Is64 then LVa := U64(LEntry) else LVa := U32(LEntry);
    if (LVa = 0) or not InRange(LEntry, LStep) then
      Break;
    if LVa >= FModel.ImageBase then
      LCallbacks.AddField('Callback ' + IntToStr(I), LEntry, LStep, Hex(LVa),
        'RVA ' + Hex(LVa - FModel.ImageBase) + '  ' + SectionHint(LVa - FModel.ImageBase),
        Int64(LVa - FModel.ImageBase))
    else
      LCallbacks.AddField('Callback ' + IntToStr(I), LEntry, LStep, Hex(LVa), 'below the image base');
  end;
  if LCallbacks.Fields.Count > 0 then
    LNode.Severity := psInfo;
end;

procedure TBuilder.ParseLoadConfig;
var
  LNode: TPeNode;
  LOffset: Int64;
  LSize: Cardinal;
  I, LGuardStride: Integer;
begin
  LOffset := FModel.RvaToOffset(FDirRva[10]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Load Config', LOffset, FDirSize[10]);
  LSize := U32(LOffset);
  Field(LNode, 'Size', LOffset, 4);
  if FModel.Is64 then
  begin
    for I := 0 to High(LoadConfig64) do
      if LoadConfig64[I].Offset + LoadConfig64[I].Size <= Integer(LSize) then
        Field(LNode, LoadConfig64[I].Name, LOffset + LoadConfig64[I].Offset, LoadConfig64[I].Size);
  end
  else
    for I := 0 to High(LoadConfig32) do
      if LoadConfig32[I].Offset + LoadConfig32[I].Size <= Integer(LSize) then
        Field(LNode, LoadConfig32[I].Name, LOffset + LoadConfig32[I].Offset, LoadConfig32[I].Size);
  // The tables the pointers lead to: control flow guard and safe exception handlers.
  // Every guard table has entries of 4 bytes (the RVA) plus the number of extra bytes that
  // the top 4 bits of GuardFlags give (checked on system files: all guard tables share it).
  LGuardStride := 4;
  if FModel.Is64 and (LSize >= 148) then
    LGuardStride := 4 + Integer((U32(LOffset + 144) shr 28) and $F)
  else if (not FModel.Is64) and (LSize >= 92) then
    LGuardStride := 4 + Integer((U32(LOffset + 88) shr 28) and $F);
  if FModel.Is64 then
  begin
    if LSize >= 148 then
    begin
      AddVaTable(LNode, 'CFG function table', U64(LOffset + 128), U64(LOffset + 136),
        LGuardStride);
      if LSize >= 192 then
      begin
        AddVaTable(LNode, 'Address-taken IAT entries', U64(LOffset + 160), U64(LOffset + 168), LGuardStride);
        AddVaTable(LNode, 'Long jump targets', U64(LOffset + 176), U64(LOffset + 184), LGuardStride);
      end;
      if LSize >= 280 then
        AddVaTable(LNode, 'Guard EH continuation targets', U64(LOffset + 264), U64(LOffset + 272), LGuardStride);
    end;
  end
  else
  begin
    if LSize >= 72 then
      AddVaTable(LNode, 'Safe exception handlers', U32(LOffset + 64), U32(LOffset + 68), 4);
    if LSize >= 92 then
      AddVaTable(LNode, 'CFG function table', U32(LOffset + 80), U32(LOffset + 84),
        LGuardStride);
    if LSize >= 120 then
    begin
      AddVaTable(LNode, 'Address-taken IAT entries', U32(LOffset + 104), U32(LOffset + 108), LGuardStride);
      AddVaTable(LNode, 'Long jump targets', U32(LOffset + 112), U32(LOffset + 116), LGuardStride);
    end;
    if LSize >= 176 then
      AddVaTable(LNode, 'Guard EH continuation targets', U32(LOffset + 164), U32(LOffset + 168), LGuardStride);
  end;
end;

procedure TBuilder.AddVaTable(const AParent: TPeNode; const ATitle: string; const AVa, ACount: UInt64;
  const AStride: Integer);
var
  LOffset: Int64;
  LNode: TPeNode;
  I: Integer;
  LRva: Cardinal;
  LMeaning: string;
  LExtra: Cardinal;
begin
  if (AVa = 0) or (AVa < FModel.ImageBase) or (ACount = 0) or (ACount > 10000000) then
    Exit;
  LOffset := FModel.RvaToOffset(AVa - FModel.ImageBase);
  if LOffset < 0 then
    Exit;
  LNode := AParent.AddChild(Format('%s (%d)', [ATitle, ACount]), LOffset, Int64(ACount) * AStride);
  for I := 0 to Integer(Min(Int64(ACount), Int64(PeTreeLimits.GuardEntries))) - 1 do
  begin
    LRva := U32(LOffset + Int64(I) * AStride);
    LMeaning := SectionHint(LRva);
    if AStride > 4 then
    begin
      LExtra := U8(LOffset + Int64(I) * AStride + 4);
      if LExtra and 1 <> 0 then
        LMeaning := LMeaning + '  FID_SUPPRESSED';
      if LExtra and 2 <> 0 then
        LMeaning := LMeaning + '  EXPORT_SUPPRESSED';
      if LExtra and not 3 <> 0 then
        LMeaning := LMeaning + Format('  flags %s', [Hex(LExtra and not 3, 2)]);
    end;
    LNode.AddField(Hex(LRva, 8), LOffset + Int64(I) * AStride, 4, LMeaning, '', LRva, 1, LRva);
  end;
  if ACount > Cardinal(PeTreeLimits.GuardEntries) then
  begin
    LNode.AddField('...', LOffset + Int64(PeTreeLimits.GuardEntries) * AStride, 0,
      Format('%d more entries not shown', [ACount - Cardinal(PeTreeLimits.GuardEntries)]));
    NoteLimit(ATitle, 'guard-entries', PeTreeLimits.GuardEntries, ACount);
  end;
end;

procedure TBuilder.ParseDebug;
var
  LNode, LEntry: TPeNode;
  LOffset, LCur, LRaw: Int64;
  I, LCount: Integer;
  LType: Cardinal;
  LTypeName: string;
begin
  LOffset := FModel.RvaToOffset(FDirRva[6]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('Debug', LOffset, FDirSize[6]);
  LCount := CapCount(FDirSize[6] div 28, PeTreeLimits.DebugEntries);
  if FDirSize[6] div 28 > Cardinal(PeTreeLimits.DebugEntries) then
    NoteLimit('debug directory entries', 'debug-entries', PeTreeLimits.DebugEntries, FDirSize[6] div 28);
  for I := 0 to LCount - 1 do
  begin
    LCur := LOffset + Int64(I) * 28;
    LType := U32(LCur + 12);
    if LType <= High(DebugTypeNames) then
      LTypeName := DebugTypeNames[LType]
    else
      LTypeName := 'type ' + IntToStr(LType);
    LEntry := LNode.AddChild(LTypeName, LCur, 28);
    Field(LEntry, 'Characteristics', LCur, 4);
    Field(LEntry, 'TimeDateStamp', LCur + 4, 4, DateText(U32(LCur + 4)));
    Field(LEntry, 'MajorVersion', LCur + 8, 2);
    Field(LEntry, 'MinorVersion', LCur + 10, 2);
    Field(LEntry, 'Type', LCur + 12, 4, LTypeName);
    Field(LEntry, 'SizeOfData', LCur + 16, 4);
    Field(LEntry, 'AddressOfRawData', LCur + 20, 4);
    Field(LEntry, 'PointerToRawData', LCur + 24, 4);
    LRaw := U32(LCur + 24);
    if (LType = 2) and InRange(LRaw, 24) and (U32(LRaw) = $53445352) then
    begin
      LEntry.AddField('CodeView GUID', LRaw + 4, 16,
        Format('%.8x-%.4x-%.4x-%.2x%.2x-%.2x%.2x%.2x%.2x%.2x%.2x', [U32(LRaw + 4), U16(LRaw + 8),
          U16(LRaw + 10), U8(LRaw + 12), U8(LRaw + 13), U8(LRaw + 14), U8(LRaw + 15), U8(LRaw + 16),
          U8(LRaw + 17), U8(LRaw + 18), U8(LRaw + 19)]), '');
      LEntry.AddField('CodeView Age', LRaw + 20, 4, IntToStr(U32(LRaw + 20)), '');
      LEntry.AddField('PDB path', LRaw + 24, 0, AnsiAt(LRaw + 24, 260), '');
    end
    // the older form (Visual C++ 6 and before, Borland): 'NB10', file position, time stamp, age, PDB path
    else if (LType = 2) and InRange(LRaw, 16) and (U32(LRaw) = $3031424E) then
    begin
      LEntry.AddField('CodeView signature', LRaw, 4, 'NB10', 'PDB 2.0');
      LEntry.AddField('CodeView TimeDateStamp', LRaw + 8, 4, Hex(U32(LRaw + 8), 8), DateText(U32(LRaw + 8)));
      LEntry.AddField('CodeView Age', LRaw + 12, 4, IntToStr(U32(LRaw + 12)), '');
      LEntry.AddField('PDB path', LRaw + 16, 0, AnsiAt(LRaw + 16, 260), '');
    end;
  end;
end;

procedure TBuilder.ParseException;
var
  LNode, LUnwind: TPeNode;
  LOffset, LCur: Int64;
  I, LCount: Integer;
begin
  // ARM and ARM64 keep 8 bytes per function (begin, packed unwind data), not the 12 bytes of x64
  if (FModel.Machine = $01C0) or (FModel.Machine = $01C2) or (FModel.Machine = $01C4) or (FModel.Machine = $AA64) or
    (FModel.Machine = $A641) or (FModel.Machine = $A64E) then
  begin
    ParseExceptionArm(FModel.Machine);
    Exit;
  end;
  if not FModel.Is64 then
    Exit;
  LOffset := FModel.RvaToOffset(FDirRva[3]);
  if LOffset < 0 then
    Exit;
  LCount := CapCount(FDirSize[3] div 12, MaxInt);
  LNode := FModel.Root.AddChild(Format('Exception table (%d functions)', [LCount]), LOffset, FDirSize[3]);
  if LCount > PeTreeLimits.Rows then
    NoteLimit('functions of the exception table', 'rows', PeTreeLimits.Rows, LCount);
  for I := 0 to Min(LCount, PeTreeLimits.Rows) - 1 do
  begin
    LCur := LOffset + Int64(I) * 12;
    LNode.AddField('Function ' + Hex(U32(LCur), 8), LCur, 12,
      'end ' + Hex(U32(LCur + 4), 8), 'unwind info ' + Hex(U32(LCur + 8), 8), U32(LCur), 1,
      U32(LCur + 8));
  end;
  // What the unwind data of the first functions says: prolog, frame and handlers.
  LUnwind := LNode.AddChild('Unwind info (first 400 functions)');
  for I := 0 to Min(LCount, 400) - 1 do
  begin
    LCur := LOffset + Int64(I) * 12;
    AddUnwindRow(LUnwind, U32(LCur), U32(LCur + 8));
  end;
end;

// .pdata of ARM64 (ARM64, ARM64EC, ARM64X) and ARM (Thumb-2): {BeginAddress, UnwindData}. The low two bits of UnwindData are the flag:
// 0 = the rest is the RVA of the .xdata record; 1 and 2 = the unwind data is packed into the word itself.
procedure TBuilder.ParseExceptionArm(const AMachine: Word);
var
  LNode: TPeNode;
  LOffset, LCur: Int64;
  I, LCount: Integer;
  LBegin, LData: Cardinal;
  LFlag: Integer;
  LText: string;
  LIs64: Boolean;
begin
  LOffset := FModel.RvaToOffset(FDirRva[3]);
  if LOffset < 0 then
    Exit;
  LIs64 := (AMachine = $AA64) or (AMachine = $A641) or (AMachine = $A64E);
  LCount := CapCount(FDirSize[3] div 8, MaxInt);
  LNode := FModel.Root.AddChild(Format('Exception table (%d functions, %s)', [LCount, IfThen(LIs64, 'ARM64', 'ARM')]),
    LOffset, FDirSize[3]);
  if LCount > PeTreeLimits.Rows then
    NoteLimit('functions of the exception table', 'rows', PeTreeLimits.Rows, LCount);
  for I := 0 to Min(LCount, PeTreeLimits.Rows) - 1 do
  begin
    LCur := LOffset + Int64(I) * 8;
    LBegin := U32(LCur);
    LData := U32(LCur + 4);
    LFlag := Integer(LData and 3);
    if LFlag = 0 then
      LText := 'unwind record at RVA ' + Hex(LData and not Cardinal(3), 8)
    else if LFlag = 3 then
      LText := 'reserved flag 3'
    else if LIs64 then
      LText := Format('packed unwind: length %d bytes, FP regs %d, int regs %d, H %d, CR %d, frame %d bytes',
        [((LData shr 2) and $7FF) * 4, (LData shr 13) and 7, (LData shr 16) and $F, (LData shr 20) and 1,
         (LData shr 21) and 3, ((LData shr 23) and $1FF) * 16])
    else
      LText := Format('packed unwind: length %d bytes, Ret %d, H %d, Reg %d, R %d, L %d, C %d, stack adjust %d',
        [((LData shr 2) and $7FF) * 2, (LData shr 13) and 3, (LData shr 15) and 1, (LData shr 16) and 7,
         (LData shr 19) and 1, (LData shr 20) and 1, (LData shr 21) and 1, (LData shr 22) and $3FF]);
    LNode.AddField('Function ' + Hex(LBegin, 8), LCur, 8, 'unwind ' + Hex(LData, 8), LText, LBegin,
      IfThen(LFlag = 0, 1, 0), LData and not Cardinal(3));
  end;
end;

procedure TBuilder.AddUnwindRow(const ANode: TPeNode; const ABegin, AUnwindRva: Cardinal);
const
  Registers: array[0..15] of string = ('RAX', 'RCX', 'RDX', 'RBX', 'RSP', 'RBP', 'RSI', 'RDI', 'R8', 'R9',
    'R10', 'R11', 'R12', 'R13', 'R14', 'R15');
var
  LOffset: Int64;
  LFlags, LProlog, LCodes, LFrame, LOp, LInfo: Byte;
  LSlot, LCount, LExtra: Integer;
  LOps, LName, LMeaning: string;
begin
  LOffset := FModel.RvaToOffset(AUnwindRva and not Cardinal(1));
  if LOffset < 0 then
    Exit;
  LFlags := U8(LOffset) shr 3;
  LProlog := U8(LOffset + 1);
  LCodes := U8(LOffset + 2);
  LFrame := U8(LOffset + 3);
  LOps := '';
  LSlot := 0;
  LCount := 0;
  while LSlot < LCodes do
  begin
    LOp := U8(LOffset + 4 + Int64(LSlot) * 2 + 1) and $F;
    LInfo := U8(LOffset + 4 + Int64(LSlot) * 2 + 1) shr 4;
    LExtra := 0;
    case LOp of
      0: LName := 'PUSH ' + Registers[LInfo];
      1:
        begin
          LName := 'ALLOC_LARGE';
          if LInfo = 0 then LExtra := 1 else LExtra := 2;
        end;
      2: LName := 'ALLOC ' + IntToStr(LInfo * 8 + 8);
      3: LName := 'SET_FPREG ' + Registers[U8(LOffset + 3) and $F];
      4:
        begin
          LName := 'SAVE ' + Registers[LInfo];
          LExtra := 1;
        end;
      5:
        begin
          LName := 'SAVE_FAR ' + Registers[LInfo];
          LExtra := 2;
        end;
      8:
        begin
          LName := 'SAVE_XMM128';
          LExtra := 1;
        end;
      9:
        begin
          LName := 'SAVE_XMM128_FAR';
          LExtra := 2;
        end;
      10: LName := 'PUSH_MACHFRAME';
    else
      LName := 'op ' + IntToStr(LOp);
    end;
    Inc(LSlot, 1 + LExtra);
    Inc(LCount);
    if LCount <= 6 then
      LOps := LOps + IfThen(LOps = '', '', '; ') + LName;
  end;
  if LCount > 6 then
    LOps := LOps + '; ...';
  LMeaning := Format('prolog %d, %d codes', [LProlog, LCount]);
  if (LFrame and $F) <> 0 then
    LMeaning := LMeaning + Format(', frame %s+%d', [Registers[LFrame and $F], (LFrame shr 4) * 16]);
  if (LFlags and 1) <> 0 then
    LMeaning := LMeaning + ', exception handler';
  if (LFlags and 2) <> 0 then
    LMeaning := LMeaning + ', termination handler';
  if (LFlags and 4) <> 0 then
    LMeaning := LMeaning + ', chained';
  ANode.AddField('Function ' + Hex(ABegin, 8), LOffset, 4 + LCodes * 2, LOps, LMeaning, ABegin);
end;

procedure TBuilder.ParseSecurity;
var
  LNode, LEntry: TPeNode;
  LOffset, LCur: Int64;
  LLength: Cardinal;
  LType: Word;
  I: Integer;
  LTypeName: string;
begin
  LOffset := FDirRva[4];
  if not InRange(LOffset, 8) then
  begin
    FModel.Root.AddChild('Security: certificate table points outside the file').Severity := psWarning;
    Exit;
  end;
  LNode := FModel.Root.AddChild('Security (certificates)', LOffset, FDirSize[4]);
  LCur := LOffset;
  for I := 0 to 15 do
  begin
    if not InRange(LCur, 8) then
      Break;
    LLength := U32(LCur);
    if LLength < 8 then
      Break;
    LType := U16(LCur + 6);
    case LType of
      1: LTypeName := 'X.509';
      2: LTypeName := 'PKCS#7 signed data';
      4: LTypeName := 'TS stack signed';
    else
      LTypeName := 'type ' + IntToStr(LType);
    end;
    LEntry := LNode.AddChild(LTypeName, LCur, LLength);
    Field(LEntry, 'dwLength', LCur, 4);
    Field(LEntry, 'wRevision', LCur + 4, 2);
    Field(LEntry, 'wCertificateType', LCur + 6, 2, LTypeName);
    Inc(LCur, (Int64(LLength) + 7) and not Int64(7));
  end;
end;

procedure TBuilder.ParseClr;
var
  LNode: TPeNode;
  LOffset: Int64;
begin
  LOffset := FModel.RvaToOffset(FDirRva[14]);
  if LOffset < 0 then
    Exit;
  LNode := FModel.Root.AddChild('CLR (.NET) header', LOffset, FDirSize[14]);
  Field(LNode, 'cb', LOffset, 4);
  Field(LNode, 'MajorRuntimeVersion', LOffset + 4, 2);
  Field(LNode, 'MinorRuntimeVersion', LOffset + 6, 2);
  Field(LNode, 'MetaData.RVA', LOffset + 8, 4);
  Field(LNode, 'MetaData.Size', LOffset + 12, 4);
  Field(LNode, 'Flags', LOffset + 16, 4, FlagsText(U32(LOffset + 16), ClrFlags));
  Field(LNode, 'EntryPointToken', LOffset + 20, 4);
  Field(LNode, 'Resources.RVA', LOffset + 24, 4);
  Field(LNode, 'Resources.Size', LOffset + 28, 4);
  Field(LNode, 'StrongNameSignature.RVA', LOffset + 32, 4);
  Field(LNode, 'StrongNameSignature.Size', LOffset + 36, 4);
  Field(LNode, 'VTableFixups.RVA', LOffset + 48, 4);
  Field(LNode, 'VTableFixups.Size', LOffset + 52, 4);
  Field(LNode, 'ManagedNativeHeader.RVA', LOffset + 64, 4);
  Field(LNode, 'ManagedNativeHeader.Size', LOffset + 68, 4);
  LNode.Severity := psInfo;
  ParseClrMetadata(LNode, LOffset);
end;

// Metadata root, its streams and the row count of every table.
procedure TBuilder.ParseClrNames(const AParent: TPeNode; const ATableData, AStrings, ABlobs: Int64;
  const AHeapSizes: Byte; const ARows: TArray<Cardinal>);
const
  MaxTypes = 4000;
  MaxMethods = 8000;
var
  LStr, LGuid, LBlob, LCodedScope, LCodedType, LIdxField, LIdxMethod, LIdxParam: Integer;
  LSizeModule, LSizeTypeRef, LSizeTypeDef, LSizeField, LSizeMethod: Integer;
  LTypeDef, LMethodDef, LRow: Int64;
  LTypes, LMethods: TPeNode;
  I, J, LFirst, LNext, LCount, LMethodTotal: Integer;
  LName, LNamespace, LFull, LMethodName: string;
  LRva: Cardinal;
  LFieldTable, LParamTable, LPropMap, LPropTable, LMapRow, LTypeRefTable: Int64;
  LFields, LProps: TPeNode;
  LFieldTotal, LPropTotal, LMapNext: Integer;
  LSizeParam, LSizeIface, LSizeMemberRef, LSizeConstant, LSizeAttr, LSizeMarshal, LSizeDeclSec: Integer;
  LSizeClassLayout, LSizeFieldLayout, LSizeEventMap, LSizeEvent, LSizePropMap, LSizeProperty: Integer;
  LIdxProp, LIdxEvent, LIdxTypeDef: Integer;
  LFlags: Word;
  LAccess: string;
  // obfuscated signatures nest generic arguments in every level; a budget per type keeps the work linear
  LSigBudget: Integer;
  LLap: TStopwatch;

  // development timing (see PeTreeStepHook)
  procedure Lap(const AName: string);
  begin
    if Assigned(PeTreeStepHook) then
      PeTreeStepHook(AName, LLap.ElapsedMilliseconds);
    LLap := TStopwatch.StartNew;
  end;

  function Idx(const ARowCount: Cardinal): Integer;
  begin
    if ARowCount < 65536 then
      Result := 2
    else
      Result := 4;
  end;

  function Coded(const ABits: Integer; const ATables: array of Integer): Integer;
  var
    K: Integer;
    LMax: Cardinal;
  begin
    LMax := 0;
    for K := 0 to High(ATables) do
      if ARows[ATables[K]] > LMax then
        LMax := ARows[ATables[K]];
    if LMax < (Cardinal(1) shl (16 - ABits)) then
      Result := 2
    else
      Result := 4;
  end;

  function Rd(const AOffset: Int64; const ASize: Integer): Cardinal;
  begin
    if ASize = 2 then
      Result := U16(AOffset)
    else
      Result := U32(AOffset);
  end;

  function StrAt(const AIndex: Cardinal): string;
  begin
    Result := AnsiAt(AStrings + AIndex, 200);
  end;

  // namespace.name of a TypeDef row (1 based)
  function TypeFull(const ARow: Integer): string;
  var
    LAt: Int64;
    LNs, LNm: string;
  begin
    if (ARow < 1) or (ARow > Integer(ARows[2])) then
      Exit('?');
    LAt := LTypeDef + Int64(ARow - 1) * LSizeTypeDef;
    LNm := StrAt(Rd(LAt + 4, LStr));
    LNs := StrAt(Rd(LAt + 4 + LStr, LStr));
    Result := IfThen(LNs <> '', LNs + '.', '') + LNm;
  end;

  // compressed unsigned integer of a signature blob
  function CompU(var P: Int64): Cardinal;
  var
    B: Byte;
  begin
    B := U8(P);
    if B < $80 then
    begin
      Result := B;
      Inc(P);
    end
    else if B < $C0 then
    begin
      Result := (Cardinal(B and $3F) shl 8) or U8(P + 1);
      Inc(P, 2);
    end
    else
    begin
      Result := (Cardinal(B and $1F) shl 24) or (Cardinal(U8(P + 1)) shl 16) or (Cardinal(U8(P + 2)) shl 8) or U8(P + 3);
      Inc(P, 4);
    end;
  end;

  // TypeDefOrRef token (tag in the low 2 bits) as a readable name
  function TokenName(const AToken: Cardinal): string;
  var
    LAt: Int64;
    LNs, LNm: string;
    LRowNo: Integer;
  begin
    LRowNo := Integer(AToken shr 2);
    case AToken and 3 of
      0: Result := TypeFull(LRowNo);
      1:
        if (LRowNo >= 1) and (LRowNo <= Integer(ARows[1])) then
        begin
          LAt := LTypeRefTable + Int64(LRowNo - 1) * LSizeTypeRef;
          LNm := StrAt(Rd(LAt + LCodedScope, LStr));
          LNs := StrAt(Rd(LAt + LCodedScope + LStr, LStr));
          Result := IfThen(LNs <> '', LNs + '.', '') + LNm;
        end
        else
          Result := '?';
    else
      Result := 'typespec';
    end;
  end;

  function SigType(var P: Int64; const ADepth: Integer): string;
  var
    LType: Byte;
    LCount, LRank, LSizes: Cardinal;
    K: Integer;
    LArgs: string;
  begin
    if ADepth = 0 then
      LSigBudget := 200;
    Dec(LSigBudget);
    if (ADepth > 6) or (LSigBudget < 0) then
      Exit('...');
    LType := U8(P);
    Inc(P);
    case LType of
      1: Result := 'void';
      2: Result := 'bool';
      3: Result := 'char';
      4: Result := 'sbyte';
      5: Result := 'byte';
      6: Result := 'short';
      7: Result := 'ushort';
      8: Result := 'int';
      9: Result := 'uint';
      $A: Result := 'long';
      $B: Result := 'ulong';
      $C: Result := 'float';
      $D: Result := 'double';
      $E: Result := 'string';
      $18: Result := 'IntPtr';
      $19: Result := 'UIntPtr';
      $1C: Result := 'object';
      $F: Result := SigType(P, ADepth + 1) + '*';
      $10: Result := SigType(P, ADepth + 1) + '&';
      $1D: Result := SigType(P, ADepth + 1) + '[]';
      $11, $12: Result := TokenName(CompU(P));
      $13: Result := 'T' + IntToStr(CompU(P));
      $1E: Result := '!!' + IntToStr(CompU(P));
      $1F, $20:
        begin
          CompU(P);
          Result := SigType(P, ADepth + 1);
        end;
      $45, $41: Result := SigType(P, ADepth + 1);
      $14:
        begin
          Result := SigType(P, ADepth + 1);
          LRank := CompU(P);
          LSizes := CompU(P);
          for K := 1 to Min(Integer(LSizes), 8) do
            CompU(P);
          LSizes := CompU(P);
          for K := 1 to Min(Integer(LSizes), 8) do
            CompU(P);
          // a garbage rank must not allocate a string of that length
          Result := Result + '[' + StringOfChar(',', Max(0, Integer(Min(LRank, Cardinal(33))) - 1)) + ']';
        end;
      $15:
        begin
          Inc(P);
          Result := TokenName(CompU(P));
          LCount := CompU(P);
          LArgs := '';
          for K := 1 to Min(Integer(LCount), 8) do
            LArgs := LArgs + IfThen(K > 1, ', ', '') + SigType(P, ADepth + 1);
          Result := Result + '<' + LArgs + '>';
        end;
    else
      Result := '?';
    end;
  end;

  // 'ret (p1, p2)' of a MethodDef signature
  function MethodSig(const ABlobIndex: Cardinal): string;
  var
    P: Int64;
    LConv: Byte;
    LParams: Cardinal;
    K: Integer;
    LRet, LList: string;
  begin
    Result := '';
    if ABlobs < 0 then
      Exit;
    try
      P := ABlobs + ABlobIndex;
      CompU(P);
      LConv := U8(P);
      Inc(P);
      if (LConv and $10) <> 0 then
        CompU(P);
      LParams := CompU(P);
      if LParams > 32 then
        Exit;
      LRet := SigType(P, 0);
      LList := '';
      for K := 1 to Integer(LParams) do
        LList := LList + IfThen(K > 1, ', ', '') + SigType(P, 0);
      Result := LRet + ' (' + LList + ')';
    except
      Result := '';
    end;
  end;

  // type of a Field or Property signature
  function ValueSig(const ABlobIndex: Cardinal; const AProperty: Boolean): string;
  var
    P: Int64;
  begin
    Result := '';
    if ABlobs < 0 then
      Exit;
    try
      P := ABlobs + ABlobIndex;
      CompU(P);
      Inc(P);
      if AProperty then
        CompU(P);
      Result := SigType(P, 0);
    except
      Result := '';
    end;
  end;

  function AccessText(const AFlags: Word): string;
  begin
    case AFlags and 7 of
      1: Result := 'private';
      2: Result := 'family and assembly';
      3: Result := 'assembly';
      4: Result := 'family';
      5: Result := 'family or assembly';
      6: Result := 'public';
    else
      Result := 'compiler controlled';
    end;
  end;

begin
  if Length(ARows) < 64 then
    Exit;
  LStr := IfThen((AHeapSizes and 1) <> 0, 4, 2);
  LGuid := IfThen((AHeapSizes and 2) <> 0, 4, 2);
  LBlob := IfThen((AHeapSizes and 4) <> 0, 4, 2);
  LCodedScope := Coded(2, [0, 26, 35, 1]);
  LCodedType := Coded(2, [2, 1, 27]);
  LIdxField := Idx(ARows[4]);
  LIdxMethod := Idx(ARows[6]);
  LIdxParam := Idx(ARows[8]);
  LSizeModule := 2 + LStr + 3 * LGuid;
  LSizeTypeRef := LCodedScope + 2 * LStr;
  LSizeTypeDef := 4 + 2 * LStr + LCodedType + LIdxField + LIdxMethod;
  LSizeField := 2 + LStr + LBlob;
  LSizeMethod := 8 + LStr + LBlob + LIdxParam;
  LTypeRefTable := ATableData + Int64(ARows[0]) * LSizeModule;
  LTypeDef := ATableData + Int64(ARows[0]) * LSizeModule + Int64(ARows[1]) * LSizeTypeRef;
  LMethodDef := LTypeDef + Int64(ARows[2]) * LSizeTypeDef + Int64(ARows[3]) * LIdxField +
    Int64(ARows[4]) * LSizeField + Int64(ARows[5]) * LIdxMethod;
  if (ARows[2] = 0) or (LMethodDef + Int64(ARows[6]) * LSizeMethod > FSize) then
    Exit;
  LTypes := AParent.AddChild(Format('Types (%d)', [ARows[2]]), LTypeDef, Int64(ARows[2]) * LSizeTypeDef);
  LMethods := AParent.AddChild(Format('Methods (%d)', [ARows[6]]), LMethodDef, Int64(ARows[6]) * LSizeMethod);
  LLap := TStopwatch.StartNew;
  LMethodTotal := 0;
  for I := 0 to Min(Integer(ARows[2]), MaxTypes) - 1 do
  begin
    LRow := LTypeDef + Int64(I) * LSizeTypeDef;
    LName := StrAt(Rd(LRow + 4, LStr));
    LNamespace := StrAt(Rd(LRow + 4 + LStr, LStr));
    LFull := IfThen(LNamespace <> '', LNamespace + '.', '') + LName;
    LFirst := Rd(LRow + 4 + 2 * LStr + LCodedType + LIdxField, LIdxMethod);
    if I + 1 < Integer(ARows[2]) then
      LNext := Rd(LRow + LSizeTypeDef + 4 + 2 * LStr + LCodedType + LIdxField, LIdxMethod)
    else
      LNext := Integer(ARows[6]) + 1;
    LCount := Max(0, Min(LNext, Integer(ARows[6]) + 1) - LFirst);
    LTypes.AddField(LFull, LRow, LSizeTypeDef, Format('%d method(s)', [LCount]),
      Format('flags 0x%x', [U32(LRow)]));
    for J := LFirst to LFirst + LCount - 1 do
    begin
      if (J < 1) or (LMethodTotal >= MaxMethods) then
        Break;
      LRow := LMethodDef + Int64(J - 1) * LSizeMethod;
      LRva := U32(LRow);
      LMethodName := StrAt(Rd(LRow + 8, LStr));
      if LRva <> 0 then
        LMethods.AddField(LFull + '::' + LMethodName, LRow, LSizeMethod, '0x' + IntToHex(LRva, 8),
          MethodSig(Rd(LRow + 8 + LStr, LBlob)) + ', IL body (RVA)', -1, 1, LRva)
      else
        LMethods.AddField(LFull + '::' + LMethodName, LRow, LSizeMethod, 'no body',
          MethodSig(Rd(LRow + 8 + LStr, LBlob)) + ', abstract, extern or runtime-provided');
      Inc(LMethodTotal);
    end;
  end;
  Lap('CLR methods');
  // Fields, grouped by their type through the FieldList column of TypeDef
  LFieldTable := LTypeDef + Int64(ARows[2]) * LSizeTypeDef + Int64(ARows[3]) * LIdxField;
  if (ARows[4] > 0) and (LFieldTable + Int64(ARows[4]) * LSizeField <= FSize) then
  begin
    LFields := AParent.AddChild(Format('Fields (%d)', [ARows[4]]), LFieldTable, Int64(ARows[4]) * LSizeField);
    LFieldTotal := 0;
    for I := 0 to Min(Integer(ARows[2]), MaxTypes) - 1 do
    begin
      LRow := LTypeDef + Int64(I) * LSizeTypeDef;
      LFirst := Rd(LRow + 4 + 2 * LStr + LCodedType, LIdxField);
      if I + 1 < Integer(ARows[2]) then
        LNext := Rd(LRow + LSizeTypeDef + 4 + 2 * LStr + LCodedType, LIdxField)
      else
        LNext := Integer(ARows[4]) + 1;
      LCount := Max(0, Min(LNext, Integer(ARows[4]) + 1) - LFirst);
      LFull := TypeFull(I + 1);
      for J := LFirst to LFirst + LCount - 1 do
      begin
        if (J < 1) or (LFieldTotal >= MaxMethods) then
          Break;
        LRow := LFieldTable + Int64(J - 1) * LSizeField;
        LFlags := U16(LRow);
        LAccess := AccessText(LFlags);
        if (LFlags and $10) <> 0 then
          LAccess := LAccess + ', static';
        if (LFlags and $40) <> 0 then
          LAccess := LAccess + ', literal';
        if (LFlags and $20) <> 0 then
          LAccess := LAccess + ', initonly';
        LFields.AddField(LFull + '::' + StrAt(Rd(LRow + 2, LStr)), LRow, LSizeField,
          Format('flags 0x%x', [LFlags]), ValueSig(Rd(LRow + 2 + LStr, LBlob), False) + ', ' + LAccess);
        Inc(LFieldTotal);
      end;
    end;
  end;
  Lap('CLR fields');
  // Properties: PropertyMap links a type to its first property
  LIdxProp := Idx(ARows[23]);
  LIdxEvent := Idx(ARows[20]);
  LIdxTypeDef := Idx(ARows[2]);
  LSizeParam := 4 + LStr;
  LSizeIface := LIdxTypeDef + LCodedType;
  LSizeMemberRef := Coded(3, [2, 1, 26, 6, 27]) + LStr + LBlob;
  LSizeConstant := 2 + Coded(2, [4, 8, 23]) + LBlob;
  LSizeAttr := Coded(5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]) +
    Coded(3, [6, 10]) + LBlob;
  LSizeMarshal := Coded(1, [4, 8]) + LBlob;
  LSizeDeclSec := 2 + Coded(2, [2, 6, 32]) + LBlob;
  LSizeClassLayout := 6 + LIdxTypeDef;
  LSizeFieldLayout := 4 + LIdxField;
  LSizeEventMap := LIdxTypeDef + LIdxEvent;
  LSizeEvent := 2 + LStr + LCodedType;
  LSizePropMap := LIdxTypeDef + LIdxProp;
  LSizeProperty := 2 + LStr + LBlob;
  LParamTable := LMethodDef + Int64(ARows[6]) * LSizeMethod + Int64(ARows[7]) * LIdxParam;
  LPropMap := LParamTable + Int64(ARows[8]) * LSizeParam + Int64(ARows[9]) * LSizeIface +
    Int64(ARows[10]) * LSizeMemberRef + Int64(ARows[11]) * LSizeConstant + Int64(ARows[12]) * LSizeAttr +
    Int64(ARows[13]) * LSizeMarshal + Int64(ARows[14]) * LSizeDeclSec + Int64(ARows[15]) * LSizeClassLayout +
    Int64(ARows[16]) * LSizeFieldLayout + Int64(ARows[17]) * LBlob + Int64(ARows[18]) * LSizeEventMap +
    Int64(ARows[19]) * LIdxEvent + Int64(ARows[20]) * LSizeEvent;
  LPropTable := LPropMap + Int64(ARows[21]) * LSizePropMap + Int64(ARows[22]) * LIdxProp;
  if (ARows[23] > 0) and (ARows[21] > 0) and (LPropTable + Int64(ARows[23]) * LSizeProperty <= FSize) then
  begin
    LProps := AParent.AddChild(Format('Properties (%d)', [ARows[23]]), LPropTable,
      Int64(ARows[23]) * LSizeProperty);
    LPropTotal := 0;
    for I := 0 to Min(Integer(ARows[21]), MaxTypes) - 1 do
    begin
      LMapRow := LPropMap + Int64(I) * LSizePropMap;
      LFirst := Rd(LMapRow + LIdxTypeDef, LIdxProp);
      if I + 1 < Integer(ARows[21]) then
        LMapNext := Rd(LMapRow + LSizePropMap + LIdxTypeDef, LIdxProp)
      else
        LMapNext := Integer(ARows[23]) + 1;
      LCount := Max(0, Min(LMapNext, Integer(ARows[23]) + 1) - LFirst);
      LFull := TypeFull(Rd(LMapRow, LIdxTypeDef));
      for J := LFirst to LFirst + LCount - 1 do
      begin
        if (J < 1) or (LPropTotal >= MaxMethods) then
          Break;
        LRow := LPropTable + Int64(J - 1) * LSizeProperty;
        LProps.AddField(LFull + '::' + StrAt(Rd(LRow + 2, LStr)), LRow, LSizeProperty,
          Format('flags 0x%x', [U16(LRow)]), ValueSig(Rd(LRow + 2 + LStr, LBlob), True));
        Inc(LPropTotal);
      end;
    end;
  end;
  Lap('CLR properties');
end;

procedure TBuilder.ParseClrMetadata(const AParent: TPeNode; const AClrOffset: Int64);
const
  TableNames: array[0..44] of string = ('Module', 'TypeRef', 'TypeDef', 'FieldPtr', 'Field', 'MethodPtr',
    'MethodDef', 'ParamPtr', 'Param', 'InterfaceImpl', 'MemberRef', 'Constant', 'CustomAttribute',
    'FieldMarshal', 'DeclSecurity', 'ClassLayout', 'FieldLayout', 'StandAloneSig', 'EventMap', 'EventPtr',
    'Event', 'PropertyMap', 'PropertyPtr', 'Property', 'MethodSemantics', 'MethodImpl', 'ModuleRef',
    'TypeSpec', 'ImplMap', 'FieldRVA', 'EncLog', 'EncMap', 'Assembly', 'AssemblyProcessor', 'AssemblyOS',
    'AssemblyRef', 'AssemblyRefProcessor', 'AssemblyRefOS', 'File', 'ExportedType', 'ManifestResource',
    'NestedClass', 'GenericParam', 'MethodSpec', 'GenericParamConstraint');
var
  LMetadata, LPos, LTables, LStreamOffset, LStrings, LBlobs, LGuids: Int64;
  LRowCounts: TArray<Cardinal>;
  LNode, LStreams, LTableNode: TPeNode;
  LVersionLength, LStreamCount, LSize: Cardinal;
  LName: string;
  I, LBit: Integer;
  LValid: UInt64;
  LRows: Cardinal;
begin
  LMetadata := FModel.RvaToOffset(U32(AClrOffset + 8));
  if (LMetadata < 0) or (U32(LMetadata) <> $424A5342) then
    Exit;
  LNode := AParent.AddChild('Metadata', LMetadata, U32(AClrOffset + 12));
  Field(LNode, 'Signature', LMetadata, 4, 'BSJB');
  Field(LNode, 'MajorVersion', LMetadata + 4, 2);
  Field(LNode, 'MinorVersion', LMetadata + 6, 2);
  LVersionLength := U32(LMetadata + 12);
  Field(LNode, 'VersionLength', LMetadata + 12, 4);
  if LVersionLength > 256 then
    Exit;
  LNode.AddField('Version', LMetadata + 16, Integer(LVersionLength), AnsiAt(LMetadata + 16, Integer(LVersionLength)), 'target runtime');
  LPos := LMetadata + 16 + LVersionLength;
  LStreamCount := U16(LPos + 2);
  LStreams := LNode.AddChild('Streams');
  LPos := LPos + 4;
  LTables := -1;
  LStrings := -1;
  LBlobs := -1;
  LGuids := -1;
  for I := 0 to CapCount(LStreamCount, 16) - 1 do
  begin
    LStreamOffset := U32(LPos);
    LSize := U32(LPos + 4);
    LName := AnsiAt(LPos + 8, 32);
    LStreams.AddField(LName, LMetadata + LStreamOffset, Integer(Min(LSize, Cardinal(MaxInt))),
      Format('offset 0x%x, %d bytes', [LStreamOffset, LSize]), '');
    if (LName = '#~') or (LName = '#-') then
      LTables := LMetadata + LStreamOffset
    else if LName = '#Strings' then
      LStrings := LMetadata + LStreamOffset
    else if LName = '#Blob' then
      LBlobs := LMetadata + LStreamOffset
    else if LName = '#GUID' then
      LGuids := LMetadata + LStreamOffset;
    Inc(LPos, 8 + ((Length(LName) + 1 + 3) and not 3));
  end;
  if LTables < 0 then
    Exit;
  LTableNode := LNode.AddChild('Tables (row counts)', LTables, 0);
  LTableNode.AddField('HeapSizes', LTables + 6, 1, Hex(U8(LTables + 6), 2),
    'bit 0 strings, bit 1 GUID, bit 2 blob: set means 4 byte indexes');
  LValid := U64(LTables + 8);
  LPos := LTables + 24;
  SetLength(LRowCounts, 64);
  for LBit := 0 to 63 do
    if (LValid and (UInt64(1) shl LBit)) <> 0 then
    begin
      LRows := U32(LPos);
      LRowCounts[LBit] := LRows;
      if LBit <= High(TableNames) then
        LTableNode.AddField(TableNames[LBit], LPos, 4, IntToStr(LRows), Format('table 0x%x', [LBit]))
      else
        LTableNode.AddField('Table 0x' + IntToHex(LBit, 2), LPos, 4, IntToStr(LRows), '');
      Inc(LPos, 4);
    end;
  if LStrings >= 0 then
  begin
    ParseClrNames(LNode, LPos, LStrings, LBlobs, U8(LTables + 6), LRowCounts);
    Guard('CLR identity', procedure begin
      ParseClrIdentity(LNode, LPos, LStrings, LBlobs, LGuids, U8(LTables + 6), LRowCounts);
    end);
  end;
end;

// Order of the type reference hash: ignoring case first, then lower case before upper case (as the culture
// sensitive sort of .NET does for ASCII names).
function SortTypeRefName(AList: TStringList; A, B: Integer): Integer;
begin
  Result := CompareText(AList[A], AList[B]);
  if Result = 0 then
    Result := -CompareStr(AList[A], AList[B]);
end;

// Hashes that tie .NET files of one project together (see Virus Bulletin 2015, "Using .NET GUIDs"): the
// module version id (changes with every build), the COM type library id (the project, from GuidAttribute)
// and a SHA-256 over the sorted type references (the same libraries and types used).
procedure TBuilder.ParseClrIdentity(const AParent: TPeNode; const ATableData, AStrings, ABlobs, AGuids: Int64;
  const AHeapSizes: Byte; const ARows: TArray<Cardinal>);
var
  LStr, LGuid, LBlob, LScope, LCodedType, LRefParent, LAttrParent, LAttrType: Integer;
  LSizeModule, LSizeTypeRef, LSizeTypeDef, LSizeMethod, LSizeIface, LSizeMemberRef, LSizeConstant, LSizeAttr: Integer;
  LPosTypeRef, LPosTypeDef, LPosField, LPosMethod, LPosParam, LPosMemberRef, LPosConstant, LPosAttr: Int64;
  LPosModule: Int64;
  LNames: TStringList;
  LText, LGuidText: string;
  LRow, LAt, P: Int64;
  LMemberRow, LTypeRefRow, I: Integer;
  LValue, LLength: Cardinal;
  LTypeLib: TBytes;

  function Idx(const ARowCount: Cardinal): Integer;
  begin
    if ARowCount < 65536 then
      Result := 2
    else
      Result := 4;
  end;

  function Coded(const ABits: Integer; const ATables: array of Integer): Integer;
  var
    K: Integer;
    LMax: Cardinal;
  begin
    LMax := 0;
    for K := 0 to High(ATables) do
      if ARows[ATables[K]] > LMax then
        LMax := ARows[ATables[K]];
    if LMax < (Cardinal(1) shl (16 - ABits)) then
      Result := 2
    else
      Result := 4;
  end;

  function Rd(const AOffset: Int64; const ASize: Integer): Cardinal;
  begin
    if ASize = 2 then
      Result := U16(AOffset)
    else
      Result := U32(AOffset);
  end;

  function StrAt(const AIndex: Cardinal): string;
  begin
    Result := AnsiAt(AStrings + AIndex, 200);
  end;

  function TypeRefName(const ARow: Integer; out ANamespace, AName: string): Boolean;
  var
    LRefAt: Int64;
  begin
    Result := (ARow >= 1) and (ARow <= Integer(ARows[1]));
    if not Result then
      Exit;
    LRefAt := LPosTypeRef + Int64(ARow - 1) * LSizeTypeRef;
    AName := StrAt(Rd(LRefAt + LScope, LStr));
    ANamespace := StrAt(Rd(LRefAt + LScope + LStr, LStr));
  end;

begin
  if Length(ARows) < 64 then
    Exit;
  LStr := IfThen((AHeapSizes and 1) <> 0, 4, 2);
  LGuid := IfThen((AHeapSizes and 2) <> 0, 4, 2);
  LBlob := IfThen((AHeapSizes and 4) <> 0, 4, 2);
  LScope := Coded(2, [0, 26, 35, 1]);
  LCodedType := Coded(2, [2, 1, 27]);
  LRefParent := Coded(3, [2, 1, 26, 6, 27]);
  LAttrParent := Coded(5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]);
  LAttrType := Coded(3, [6, 10]);
  LSizeModule := 2 + LStr + 3 * LGuid;
  LSizeTypeRef := LScope + 2 * LStr;
  LSizeTypeDef := 4 + 2 * LStr + LCodedType + Idx(ARows[4]) + Idx(ARows[6]);
  LSizeMethod := 8 + LStr + LBlob + Idx(ARows[8]);
  LSizeIface := Idx(ARows[2]) + LCodedType;
  LSizeMemberRef := LRefParent + LStr + LBlob;
  LSizeConstant := 2 + Coded(2, [4, 8, 23]) + LBlob;
  LSizeAttr := LAttrParent + LAttrType + LBlob;
  LPosModule := ATableData;
  LPosTypeRef := LPosModule + Int64(ARows[0]) * LSizeModule;
  LPosTypeDef := LPosTypeRef + Int64(ARows[1]) * LSizeTypeRef;
  LPosField := LPosTypeDef + Int64(ARows[2]) * LSizeTypeDef + Int64(ARows[3]) * Idx(ARows[4]);
  LPosMethod := LPosField + Int64(ARows[4]) * (2 + LStr + LBlob) + Int64(ARows[5]) * Idx(ARows[6]);
  LPosParam := LPosMethod + Int64(ARows[6]) * LSizeMethod + Int64(ARows[7]) * Idx(ARows[8]);
  LPosMemberRef := LPosParam + Int64(ARows[8]) * (4 + LStr) + Int64(ARows[9]) * LSizeIface;
  LPosConstant := LPosMemberRef + Int64(ARows[10]) * LSizeMemberRef;
  LPosAttr := LPosConstant + Int64(ARows[11]) * LSizeConstant;
  if LPosAttr + Int64(ARows[12]) * LSizeAttr > FSize then
    Exit;

  // module version id: the GUID heap is 1 based, 16 bytes per entry
  if (ARows[0] > 0) and (AGuids >= 0) then
  begin
    LValue := Rd(LPosModule + 2 + LStr, LGuid);
    LAt := AGuids + Int64(LValue - 1) * 16;
    if (LValue > 0) and InRange(LAt, 16) then
    begin
      LGuidText := LowerCase(Copy(GUIDToString(PGUID(@FData[LAt])^), 2, 36));
      if LGuidText <> '00000000-0000-0000-0000-000000000000' then
      begin
        FModel.NetMvid := LGuidText;
        AParent.AddField('Module version id (MVID)', LPosModule + 2 + LStr, LGuid, LGuidText,
          'changes with every build of the module');
      end;
    end;
  end;

  // type library id: the argument of [assembly: Guid("...")]
  LMemberRow := 0;
  LTypeRefRow := 0;
  for I := 1 to Integer(Min(ARows[1], Cardinal(100000))) do
    if TypeRefName(I, LText, LGuidText) and (LGuidText = 'GuidAttribute') and (LText = 'System.Runtime.InteropServices') then
    begin
      LTypeRefRow := I;
      Break;
    end;
  if LTypeRefRow > 0 then
    for I := 1 to Integer(Min(ARows[10], Cardinal(500000))) do
    begin
      LValue := Rd(LPosMemberRef + Int64(I - 1) * LSizeMemberRef, LRefParent);
      if ((LValue and 7) = 1) and (Integer(LValue shr 3) = LTypeRefRow) then
      begin
        LMemberRow := I;
        Break;
      end;
    end;
  if (LMemberRow > 0) and (ABlobs >= 0) then
    for I := 1 to Integer(Min(ARows[12], Cardinal(500000))) do
    begin
      LRow := LPosAttr + Int64(I - 1) * LSizeAttr;
      // only the attribute of the assembly itself (HasCustomAttribute tag 14); interfaces carry their own GUIDs
      if (Rd(LRow, LAttrParent) and $1F) <> 14 then
        Continue;
      LValue := Rd(LRow + LAttrParent, LAttrType);
      if ((LValue and 7) <> 3) or (Integer(LValue shr 3) <> LMemberRow) then
        Continue;
      // blob: length, prolog 0001, then the string argument (length and characters)
      P := ABlobs + Rd(LRow + LAttrParent + LAttrType, LBlob);
      if not InRange(P, 4) then
        Continue;
      LLength := U8(P);
      if LLength >= $80 then
        Continue;
      Inc(P);
      if U16(P) <> 1 then
        Continue;
      Inc(P, 2);
      LLength := U8(P);
      Inc(P);
      if (LLength <> 36) or not InRange(P, 36) then
        Continue;
      SetLength(LTypeLib, 36);
      Move(FData[P], LTypeLib[0], 36);
      LGuidText := LowerCase(TEncoding.ASCII.GetString(LTypeLib));
      FModel.NetTypeLibId := LGuidText;
      AParent.AddField('Type library id (GuidAttribute)', P, 36, LGuidText, 'the same in every build of the project');
      Break;
    end;

  // type reference hash: namespace-name of every TypeRef, sorted, joined by ',' (as PeNet)
  if ARows[1] > 0 then
  begin
    LNames := TStringList.Create;
    try
      for I := 1 to Integer(Min(ARows[1], Cardinal(100000))) do
        if TypeRefName(I, LText, LGuidText) then
          LNames.Add(LText + #1 + LGuidText);
      LNames.CustomSort(SortTypeRefName);
      for I := 0 to LNames.Count - 1 do
        LNames[I] := StringReplace(LNames[I], #1, '-', []);
      LNames.Delimiter := ',';
      LNames.StrictDelimiter := True;
      LNames.QuoteChar := #0;
      FModel.NetTypeRefHash := Sha256Hex(TEncoding.UTF8.GetBytes(LNames.DelimitedText));
      AParent.AddField('Type reference hash', LPosTypeRef, Integer(Min(Int64(ARows[1]) * LSizeTypeRef, Int64(MaxInt))),
        FModel.NetTypeRefHash, Format('SHA-256 over %d sorted type references', [LNames.Count]));
    finally
      LNames.Free;
    end;
  end;
end;

procedure TBuilder.ParseOverlay;
var
  LEnd: Int64;
  I: Integer;
  LNode: TPeNode;
begin
  if FModel.Mapped then
    Exit;
  LEnd := FModel.SizeOfHeaders;
  for I := 0 to High(FModel.Sections) do
    LEnd := Max(LEnd, Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize);
  if LEnd < FSize then
  begin
    LNode := FModel.Root.AddChild(Format('Overlay (%d bytes)', [FSize - LEnd]), LEnd, FSize - LEnd);
    LNode.AddField('Offset', LEnd, 0, Hex(LEnd), '');
    LNode.AddField('Size', LEnd, 0, Hex(FSize - LEnd), '');
    LNode.AddField('Entropy', -1, 0, FormatFloat('0.00', ShannonEntropy(FData, LEnd, FSize - LEnd)), '');
    LNode.Severity := psInfo;
  end;
end;

// Places where something can be put without growing the file (see NativeLens.PeCaves).
procedure TBuilder.ParseCaves;
const
  KindText: array[TCaveKind] of string = ('Padding', 'Header slack', 'Memory only');
var
  LChars: TArray<Cardinal>;
  LCaves: TArray<TCave>;
  LNode: TPeNode;
  LName, LRights, LFill: string;
  I: Integer;
begin
  if FModel.Mapped or (Length(FModel.Sections) = 0) then
    Exit;
  SetLength(LChars, Length(FModel.Sections));
  for I := 0 to High(FModel.Sections) do
    LChars[I] := FModel.Sections[I].Characteristics;
  LCaves := FindCaves(FData, FModel.Layout, LChars, FModel.Sections[High(FModel.Sections)].HeaderOffset + 40, 32, 300);
  if Length(LCaves) = 0 then
    Exit;
  LNode := FModel.Root.AddChild(Format('Code caves (%d)', [Length(LCaves)]));
  for I := 0 to High(LCaves) do
  begin
    if LCaves[I].Section >= 0 then
    begin
      LName := FModel.Sections[LCaves[I].Section].Name;
      LRights := '';
      if (LChars[LCaves[I].Section] and $20000000) <> 0 then
        LRights := 'executable';
      if (LChars[LCaves[I].Section] and $80000000) <> 0 then
        LRights := LRights + IfThen(LRights <> '', ', ', '') + 'writable';
    end
    else
    begin
      LName := 'Headers';
      LRights := '';
    end;
    if LCaves[I].Kind = cvMemoryOnly then
      LFill := 'zero filled in memory, not in the file'
    else
      LFill := 'fill ' + Hex(LCaves[I].Fill, 2);
    LNode.AddField(KindText[LCaves[I].Kind] + ' ' + LName, LCaves[I].Offset,
      Integer(Min(LCaves[I].Size, UInt64(MaxInt))),
      Format('%d bytes at RVA %s', [LCaves[I].Size, Hex(LCaves[I].Rva, 8)]),
      LFill + IfThen(LRights <> '', ', ' + LRights, ''));
  end;
  LNode.Severity := psInfo;
end;

{ ---------------------------------------------------------------- analysis }

function TBuilder.ComputeChecksum: Cardinal;
var
  LSum: UInt64;
  I, LChecksumOffset: Int64;
begin
  LChecksumOffset := FModel.PeOffset + 24 + 64;
  LSum := 0;
  I := 0;
  while I + 1 < FSize do
  begin
    if (I <> LChecksumOffset) and (I <> LChecksumOffset + 2) then
    begin
      Inc(LSum, U16(I));
      LSum := (LSum and $FFFFFFFF) + (LSum shr 32);
    end;
    Inc(I, 2);
  end;
  if (FSize and 1) <> 0 then
    Inc(LSum, FData[FSize - 1]);
  LSum := (LSum and $FFFF) + (LSum shr 16);
  LSum := LSum + (LSum shr 16);
  Result := Cardinal((LSum and $FFFF) + UInt64(FSize));
end;

procedure TBuilder.Analyze;
var
  LNode: TPeNode;
  LIndex, I: Integer;
  LStamp, LStored: Cardinal;
  LDisguise: THeaderDisguiseFinding;
  LAny: Boolean;
  LBuckets: array[TPeSeverity] of TStringList;
  LSeverity: TPeSeverity;
  LFileOverlap, LMemOverlap, LWritableExec, LHighEntropy, LStubTarget, LNoName, LBeyond: TStringList;
  LFileOverlapN, LMemOverlapN, LWritableExecN, LHighEntropyN, LStubTargetN, LNoNameN, LBeyondN: Integer;

  // Findings are collected first and written sorted by severity (most serious first).
  procedure Add(const ASeverity: TPeSeverity; const AText: string);
  begin
    LBuckets[ASeverity].Add(AText);
  end;

  // Keeps the first three examples of a group of similar findings and counts the rest.
  procedure Collect(const AList: TStringList; var ACount: Integer; const AItem: string);
  begin
    Inc(ACount);
    if AList.Count < 3 then
      AList.Add(AItem);
  end;

  // One finding for a whole group (a malformed file can have thousands of identical ones).
  procedure Flush(const ASeverity: TPeSeverity; const AList: TStringList; const ACount: Integer;
    const ASingle, AMany: string);
  var
    LExamples: string;
    J: Integer;
  begin
    if ACount = 0 then
      Exit;
    if ACount = 1 then
    begin
      Add(ASeverity, Format(ASingle, [AList[0]]));
      Exit;
    end;
    LExamples := '';
    for J := 0 to AList.Count - 1 do
    begin
      if J > 0 then
        LExamples := LExamples + ', ';
      LExamples := LExamples + AList[J];
    end;
    if ACount > AList.Count then
      LExamples := LExamples + ', ...';
    Add(ASeverity, Format(AMany, [ACount, LExamples]));
  end;

  procedure WriteFindings;
  const
    Labels: array[TPeSeverity] of string = ('', 'Info', 'Warning', 'Suspicious');
  var
    LSev: TPeSeverity;
    K: Integer;
  begin
    for LSev := High(TPeSeverity) downto Low(TPeSeverity) do
      for K := 0 to LBuckets[LSev].Count - 1 do
      begin
        LNode.AddField(Labels[LSev], -1, 0, LBuckets[LSev][K], '');
        FModel.Warnings.Add(LBuckets[LSev][K]);
        if Ord(LSev) > Ord(LNode.Severity) then
          LNode.Severity := LSev;
        LAny := True;
      end;
  end;

begin
  LNode := FModel.Root.AddChild('Analysis');
  LAny := False;
  for LSeverity := Low(TPeSeverity) to High(TPeSeverity) do
    LBuckets[LSeverity] := TStringList.Create;
  LFileOverlap := TStringList.Create;
  LMemOverlap := TStringList.Create;
  LWritableExec := TStringList.Create;
  LHighEntropy := TStringList.Create;
  LStubTarget := TStringList.Create;
  LNoName := TStringList.Create;
  LBeyond := TStringList.Create;
  LFileOverlapN := 0;
  LMemOverlapN := 0;
  LWritableExecN := 0;
  LHighEntropyN := 0;
  LStubTargetN := 0;
  LNoNameN := 0;
  LBeyondN := 0;
  try
  // The first bytes made to look like another kind of file or to run as code (NativeLens.HeaderDisguise)
  for LDisguise in FindHeaderDisguise(FData, FSize) do
    Add(TPeSeverity(Min(LDisguise.Level, Ord(psSuspicious))), LDisguise.Text);
  // Overlapping sections (in the file or in memory): the loader lets the later one win, tools disagree
  for I := 0 to High(FModel.Sections) do
    for LIndex := I + 1 to High(FModel.Sections) do
    begin
      if not FModel.Mapped and (FModel.Sections[I].RawSize > 0) and (FModel.Sections[LIndex].RawSize > 0) and
        (FModel.Sections[I].RawPointer < UInt64(FModel.Sections[LIndex].RawPointer) + FModel.Sections[LIndex].RawSize) and
        (FModel.Sections[LIndex].RawPointer < UInt64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize) then
        Collect(LFileOverlap, LFileOverlapN, Format('%s and %s (0x%x and 0x%x)', [FModel.Sections[I].Name,
          FModel.Sections[LIndex].Name, FModel.Sections[I].RawPointer, FModel.Sections[LIndex].RawPointer]));
      if (FModel.Sections[I].VirtualAddress < UInt64(FModel.Sections[LIndex].VirtualAddress) +
          Max(UInt64(FModel.Sections[LIndex].VirtualSize), UInt64(1))) and
        (FModel.Sections[LIndex].VirtualAddress < UInt64(FModel.Sections[I].VirtualAddress) +
          Max(UInt64(FModel.Sections[I].VirtualSize), UInt64(1))) then
        Collect(LMemOverlap, LMemOverlapN, Format('%s and %s (RVA 0x%x and 0x%x)', [FModel.Sections[I].Name,
          FModel.Sections[LIndex].Name, FModel.Sections[I].VirtualAddress, FModel.Sections[LIndex].VirtualAddress]));
    end;
  Flush(psWarning, LFileOverlap, LFileOverlapN, 'Sections %s overlap in the file',
    '%d pairs of sections overlap in the file, e.g. %s');
  Flush(psWarning, LMemOverlap, LMemOverlapN, 'Sections %s overlap in memory',
    '%d pairs of sections overlap in memory, e.g. %s');
  // Entry point
  if FModel.EntryPointRva <> 0 then
  begin
    LIndex := FModel.SectionIndexOfRva(FModel.EntryPointRva);
    if LIndex < 0 then
      Add(psSuspicious, 'The entry point is outside every section')
    else
    begin
      if (FModel.Sections[LIndex].Characteristics and $20000000) = 0 then
        Add(psWarning, 'The entry point is in a section that is not executable: ' + FModel.Sections[LIndex].Name);
      if (LIndex = High(FModel.Sections)) and (Length(FModel.Sections) > 1) then
        Add(psWarning, 'The entry point is in the last section (' + FModel.Sections[LIndex].Name + '), typical for packers and infectors');
    end;
  end;
  for I := 0 to High(FModel.Sections) do
  begin
    if ((FModel.Sections[I].Characteristics and $20000000) <> 0) and
      ((FModel.Sections[I].Characteristics and $80000000) <> 0) then
      Collect(LWritableExec, LWritableExecN, FModel.Sections[I].Name);
    if FModel.Sections[I].Entropy > 7.2 then
      Collect(LHighEntropy, LHighEntropyN, Format('%s (%.2f)', [FModel.Sections[I].Name, FModel.Sections[I].Entropy]));
    if (not FModel.Mapped) and (FModel.Sections[I].RawSize = 0) and (FModel.Sections[I].VirtualSize > $100000) and
      ((FModel.Sections[I].Characteristics and $20) <> 0) then
      Collect(LStubTarget, LStubTargetN, FModel.Sections[I].Name);
    if FModel.Sections[I].Name = '' then
      Collect(LNoName, LNoNameN, '#' + IntToStr(I));
    // raw data that reaches past the end of the file: a truncated file, or sizes that were made up
    if (not FModel.Mapped) and (FModel.Sections[I].RawSize > 0) and
      (UInt64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize > UInt64(FSize)) then
      Collect(LBeyond, LBeyondN, Format('%s (0x%x + 0x%x)', [FModel.Sections[I].Name, FModel.Sections[I].RawPointer,
        FModel.Sections[I].RawSize]));
  end;
  Flush(psSuspicious, LWritableExec, LWritableExecN, 'Section %s is writable and executable',
    '%d sections are writable and executable: %s');
  Flush(psWarning, LHighEntropy, LHighEntropyN, 'Section %s has high entropy: packed or encrypted',
    '%d sections have high entropy (packed or encrypted): %s');
  Flush(psWarning, LStubTarget, LStubTargetN,
    'Section %s is executable, empty on disk and large in memory (unpacking stub target)',
    '%d sections are executable, empty on disk and large in memory (unpacking stub targets): %s');
  Flush(psInfo, LNoName, LNoNameN, 'The section %s has no name', '%d sections have no name: %s');
  Flush(psWarning, LBeyond, LBeyondN, 'The raw data of section %s reaches beyond the end of the file (the file may be truncated)',
    '%d sections reach beyond the end of the file (the file may be truncated), e.g. %s');
  LStamp := U32(FModel.PeOffset + 8);
  if (LStamp <> 0) and (LStamp > Cardinal(DateTimeToUnix(Now, False)) + 86400) then
    Add(psWarning, 'The compile timestamp lies in the future');
  if (not FModel.Mapped) and (FSize <= 64 * 1024 * 1024) then
  begin
    LStored := U32(FModel.PeOffset + 24 + 64);
    if (LStored <> 0) and (LStored <> ComputeChecksum) then
      Add(psInfo, Format('The stored checksum %s does not match the computed one %s',
        [Hex(LStored, 8), Hex(ComputeChecksum, 8)]));
  end;
  WriteFindings;
  finally
    for LSeverity := Low(TPeSeverity) to High(TPeSeverity) do
      LBuckets[LSeverity].Free;
    LFileOverlap.Free;
    LMemOverlap.Free;
    LWritableExec.Free;
    LHighEntropy.Free;
    LStubTarget.Free;
    LNoName.Free;
    LBeyond.Free;
  end;
  if not LAny then
    LNode.AddField('No structural anomalies found by the built-in checks', -1, 0, '', '');
  if not FModel.Mapped then
  begin
    LNode := FModel.Root.AddChild('Hashes');
    LNode.AddField('MD5', -1, 0, Md5Hex(FData), '');
    LNode.AddField('SHA-1', -1, 0, Sha1Hex(FData), '');
    LNode.AddField('SHA-256', -1, 0, Sha256Hex(FData), '');
    if FModel.ImpHash <> '' then
      LNode.AddField('Import hash', -1, 0, FModel.ImpHash, '');
    if FModel.NetTypeRefHash <> '' then
      LNode.AddField('.NET type reference hash', -1, 0, FModel.NetTypeRefHash, '');
    if FModel.NetMvid <> '' then
      LNode.AddField('.NET module version id', -1, 0, FModel.NetMvid, '');
    if FModel.NetTypeLibId <> '' then
      LNode.AddField('.NET type library id', -1, 0, FModel.NetTypeLibId, '');
  end;
end;

{ ---------------------------------------------------------------- api }

function ParsePeModel(const ABytes: TBytes; const AMapped: Boolean; const ALabel: string): TPeModel;
var
  LBuilder: TBuilder;
begin
  Result := TPeModel.Create;
  Result.Bytes := ABytes;
  Result.FileName := ALabel;
  Result.Mapped := AMapped;
  LBuilder := TBuilder.Create(Result);
  try
    try
      LBuilder.Run;
    except
      on E: Exception do
        Result.Root.AddChild('Parsing stopped: ' + E.Message).Severity := psSuspicious;
    end;
  finally
    LBuilder.Free;
  end;
end;

function LoadPeModel(const AFileName: string): TPeModel;
var
  LStream: TFileStream;
  LBytes: TBytes;
begin
  LStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
  try
    if LStream.Size > MaxFileSize then
      raise Exception.Create('The file is larger than 512 MB');
    SetLength(LBytes, LStream.Size);
    if LStream.Size > 0 then
      LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  Result := ParsePeModel(LBytes, False, AFileName);
end;

initialization
  ResetPeTreeLimits;

end.
