// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeInfo;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Math, System.StrUtils, System.Hash,
  System.TypInfo, System.Generics.Collections,
  System.IOUtils, NativeProcesses.Signatures, NativeLens.PeLayout, NativeLens.PeTree, NativeLens.PeSideload, NativeLens.NameCrypt;

type
  TPeSectionInfo = record
    Name: string;
    VirtualAddress: Cardinal;
    VirtualSize: Cardinal;
    RawOffset: Cardinal;
    RawSize: Cardinal;
    Characteristics: Cardinal;
    Entropy: Double;
  end;

  TPeImportModule = record
    DllName: string;
    Functions: TArray<string>;
    FunctionCount: Integer;
  end;

  TPeAnalysis = record
    Path: string;
    Parsed: Boolean;
    ErrorText: string;
    FileSize: UInt64;
    Sha256: string;
    Is64Bit: Boolean;
    IsDll: Boolean;
    Machine: Word;
    Subsystem: Word;
    TimeDateStamp: Cardinal;
    ImageBase: UInt64;
    EntryPointRva: Cardinal;
    SizeOfImage: Cardinal;
    HeaderChecksum: Cardinal;
    DllCharacteristics: Word;
    Sections: TArray<TPeSectionInfo>;
    // how the loader maps the sections (NativeLens.PeLayout)
    Layout: TLayout;
    Imports: TArray<TPeImportModule>;
    // names of the delay-loaded DLLs (their functions are in the tree of the PE window)
    DelayImportDlls: TArray<string>;
    // how the hidden names of the imports were decoded (NativeLens.NameCrypt); '' when the names are plain
    HiddenImportNote: string;
    // requestedExecutionLevel of the embedded manifest: asInvoker, highestAvailable, requireAdministrator;
    // '' without a manifest or without the element
    ExecutionLevel: string;
    // DLL side-loading seen from the file and its folder (NativeLens.PeSideload)
    Sideload: TSideloadCheck;
    ExportCount: Integer;
    ExportNames: TArray<string>;
    HasTls: Boolean;
    HasDotNet: Boolean;
    HasResources: Boolean;
    HasDebugDirectory: Boolean;
    HasEmbeddedSignature: Boolean;
    OverlaySize: UInt64;
    SignatureVerdict: string;
    SignatureSigner: string;
    Warnings: TArray<string>;
  end;

// Parses the PE file on disk (headers, sections, imports, exports, entropy,
// hashes, signature state) and derives plain-language warnings. Safe to call
// from any thread; it never touches the target process.
function AnalyzePeFile(const APath: string; const AVerifySignature: Boolean = True): TPeAnalysis;

function FormatPeAnalysis(const AAnalysis: TPeAnalysis): string;
function MachineName(const AMachine: Word): string;

implementation

const
  MaxFileBytes = 256 * 1024 * 1024;
  MaxExportNames = 256;

  SectionExecute = Cardinal($20000000);
  SectionWrite = Cardinal($80000000);
  SectionCode = Cardinal($00000020);

  // Imports that are common building blocks of injection and hollowing tools.
  SuspiciousImports: array[0..21] of string = (
    'VirtualAllocEx', 'WriteProcessMemory', 'ReadProcessMemory', 'CreateRemoteThread',
    'CreateRemoteThreadEx', 'NtUnmapViewOfSection', 'ZwUnmapViewOfSection',
    'NtWriteVirtualMemory', 'NtCreateThreadEx', 'NtMapViewOfSection', 'QueueUserAPC',
    'NtQueueApcThread', 'SetThreadContext', 'NtSetContextThread', 'SetWindowsHookExA',
    'SetWindowsHookExW', 'RtlCreateUserThread', 'NtResumeThread', 'ResumeThread',
    'IsDebuggerPresent', 'AdjustTokenPrivileges', 'MiniDumpWriteDump');

  StandardSections: array[0..24] of string = (
    '.text', '.data', '.rdata', '.rsrc', '.reloc', '.pdata', '.idata', '.edata', '.bss',
    '.tls', '.CRT', '.didat', 'CODE', 'DATA', 'BSS', '.gfids', '.00cfg', '.xdata', '.orpc',
    '.detourc', '.detourd', 'INIT', 'PAGE', '.sdata', '.crt');

type
  EPeFormat = class(Exception);

  TPeReader = record
    Data: TBytes;
    function U8(const AOffset: UInt64): Byte;
    function U16(const AOffset: UInt64): Word;
    function U32(const AOffset: UInt64): Cardinal;
    function U64(const AOffset: UInt64): UInt64;
    function AnsiAt(const AOffset: UInt64; const AMaxLen: Integer = 256): string;
  end;

function TPeReader.U8(const AOffset: UInt64): Byte;
begin
  if AOffset >= UInt64(Length(Data)) then
    raise EPeFormat.CreateFmt('Read beyond file end at 0x%x', [AOffset]);
  Result := Data[AOffset];
end;

function TPeReader.U16(const AOffset: UInt64): Word;
begin
  if AOffset + 2 > UInt64(Length(Data)) then
    raise EPeFormat.CreateFmt('Read beyond file end at 0x%x', [AOffset]);
  Result := PWord(@Data[AOffset])^;
end;

function TPeReader.U32(const AOffset: UInt64): Cardinal;
begin
  if AOffset + 4 > UInt64(Length(Data)) then
    raise EPeFormat.CreateFmt('Read beyond file end at 0x%x', [AOffset]);
  Result := PCardinal(@Data[AOffset])^;
end;

function TPeReader.U64(const AOffset: UInt64): UInt64;
begin
  if AOffset + 8 > UInt64(Length(Data)) then
    raise EPeFormat.CreateFmt('Read beyond file end at 0x%x', [AOffset]);
  Result := PUInt64(@Data[AOffset])^;
end;

function TPeReader.AnsiAt(const AOffset: UInt64; const AMaxLen: Integer): string;
var
  I: Integer;
  LByte: Byte;
begin
  Result := '';
  for I := 0 to AMaxLen - 1 do
  begin
    if AOffset + UInt64(I) >= UInt64(Length(Data)) then
      Break;
    LByte := Data[AOffset + UInt64(I)];
    if LByte = 0 then
      Break;
    Result := Result + Char(LByte);
  end;
end;

function MachineName(const AMachine: Word): string;
begin
  case AMachine of
    $014C: Result := 'x86';
    $8664: Result := 'x64';
    $01C4: Result := 'ARM';
    $AA64: Result := 'ARM64';
    $0200: Result := 'IA64';
  else
    Result := Format('0x%.4x', [AMachine]);
  end;
end;

function SubsystemName(const ASubsystem: Word): string;
begin
  case ASubsystem of
    1: Result := 'Native';
    2: Result := 'Windows GUI';
    3: Result := 'Windows console';
    5: Result := 'OS/2 console';
    7: Result := 'POSIX console';
    9: Result := 'Windows CE';
    10: Result := 'EFI application';
    14: Result := 'Xbox';
  else
    Result := IntToStr(ASubsystem);
  end;
end;

procedure AddWarning(var AAnalysis: TPeAnalysis; const AText: string);
begin
  SetLength(AAnalysis.Warnings, Length(AAnalysis.Warnings) + 1);
  AAnalysis.Warnings[High(AAnalysis.Warnings)] := AText;
end;

// The tree label of a library is 'name (count)': the name alone.
function LibraryName(const ATitle: string): string;
var
  LPos: Integer;
begin
  Result := ATitle;
  LPos := LastDelimiter('(', Result);
  if (LPos > 1) and (Result[Length(Result)] = ')') then
    Result := Trim(Copy(Result, 1, LPos - 1));
end;

function ChildNamed(const AParent: TPeNode; const ATitle: string): TPeNode;
var
  LChild: TPeNode;
begin
  Result := nil;
  if AParent = nil then
    Exit;
  for LChild in AParent.Children do
    if LChild.Title = ATitle then
      Exit(LChild);
end;

// Names that a loader keeps hidden (see NativeLens.NameCrypt): when most library names are not of the form name.dll, the methods are tried against the names of the system
// libraries; when one turns most names into known names, the names of the analysis are the decoded ones (the file itself is not changed).
procedure DecodeHiddenImports(var AAnalysis: TPeAnalysis);
var
  LModules, LAll: TArray<string>;
  LSeen: TStringList;
  LCipher: TNameCipher;
  LWhole: Boolean;
  I, J: Integer;
begin
  SetLength(LModules, Length(AAnalysis.Imports) + Length(AAnalysis.DelayImportDlls));
  for I := 0 to High(AAnalysis.Imports) do
    LModules[I] := AAnalysis.Imports[I].DllName;
  for I := 0 to High(AAnalysis.DelayImportDlls) do
    LModules[Length(AAnalysis.Imports) + I] := AAnalysis.DelayImportDlls[I];
  if not ModulesLookHidden(LModules) then
    Exit;
  LSeen := TStringList.Create;
  try
    LSeen.Sorted := True;
    LSeen.Duplicates := dupIgnore;
    LSeen.CaseSensitive := True;
    for I := 0 to High(LModules) do
      LSeen.Add(LModules[I]);
    for I := 0 to High(AAnalysis.Imports) do
      for J := 0 to High(AAnalysis.Imports[I].Functions) do
        LSeen.Add(AAnalysis.Imports[I].Functions[J]);
    LAll := LSeen.ToStringArray;
  finally
    LSeen.Free;
  end;
  if not FindNameCipher(LAll, CachedSystemApiNames, LCipher) then
    Exit;
  AAnalysis.HiddenImportNote := LCipher.Describe;
  for I := 0 to High(AAnalysis.Imports) do
  begin
    AAnalysis.Imports[I].DllName := DecodeName(LCipher, AAnalysis.Imports[I].DllName, LWhole);
    for J := 0 to High(AAnalysis.Imports[I].Functions) do
      if Copy(AAnalysis.Imports[I].Functions[J], 1, 8) <> 'ordinal ' then
        AAnalysis.Imports[I].Functions[J] := DecodeName(LCipher, AAnalysis.Imports[I].Functions[J], LWhole);
  end;
  for I := 0 to High(AAnalysis.DelayImportDlls) do
    AAnalysis.DelayImportDlls[I] := DecodeName(LCipher, AAnalysis.DelayImportDlls[I], LWhole);
end;

// Imports and exports come from the tree of NativeLens.PeTree (one parser for the whole program).
procedure FillImports(const AModel: TPeModel; var AAnalysis: TPeAnalysis);
var
  LImports, LDll, LFunctions: TPeNode;
  I, J: Integer;
  LText: string;
begin
  LImports := ChildNamed(AModel.Root, 'Delay Imports');
  if LImports <> nil then
    for LDll in LImports.Children do
      AAnalysis.DelayImportDlls := AAnalysis.DelayImportDlls + [LibraryName(LDll.Title)];
  LImports := ChildNamed(AModel.Root, 'Imports');
  if LImports = nil then
    Exit;
  for LDll in LImports.Children do
  begin
    if Length(AAnalysis.Imports) >= PeTreeLimits.ImportDlls then
      Break;
    I := Length(AAnalysis.Imports);
    SetLength(AAnalysis.Imports, I + 1);
    AAnalysis.Imports[I].DllName := LibraryName(LDll.Title);
    LFunctions := ChildNamed(LDll, 'Functions');
    if LFunctions = nil then
      Continue;
    AAnalysis.Imports[I].FunctionCount := LFunctions.Fields.Count;
    SetLength(AAnalysis.Imports[I].Functions, Min(LFunctions.Fields.Count, PeTreeImportFunctionCap));
    for J := 0 to High(AAnalysis.Imports[I].Functions) do
    begin
      LText := LFunctions.Fields[J].Name;
      if LText = '(ordinal)' then
        LText := 'ordinal ' + LFunctions.Fields[J].Value;
      AAnalysis.Imports[I].Functions[J] := LText;
    end;
  end;
  DecodeHiddenImports(AAnalysis);
end;

// The requested execution level of the manifest (resource type 24), read from the bytes of the file; nothing is loaded.
function ReadExecutionLevel(const AModel: TPeModel): string;

  function FindManifest(const ANode: TPeNode; out AOffset, ASize: Int64): Boolean;
  var
    LChild: TPeNode;
  begin
    Result := False;
    for LChild in ANode.Children do
    begin
      if (LChild.Kind = 24) and (LChild.RangeOffset >= 0) and (LChild.RangeSize > 0) and (LChild.Children.Count = 0) then
      begin
        AOffset := LChild.RangeOffset;
        ASize := LChild.RangeSize;
        Exit(True);
      end;
      if FindManifest(LChild, AOffset, ASize) then
        Exit(True);
    end;
  end;

var
  LResources, LChild: TPeNode;
  LOffset, LSize: Int64;
  LXml, LLower: string;
  LPos, LEnd: Integer;
  LQuote: Char;
begin
  Result := '';
  // the parser appends the count to the title: "Resources (3)"
  LResources := nil;
  for LChild in AModel.Root.Children do
    if LibraryName(LChild.Title) = 'Resources' then
      LResources := LChild;
  if (LResources = nil) or not FindManifest(LResources, LOffset, LSize) then
    Exit;
  if (LSize > 1024 * 1024) or (LOffset + LSize > Length(AModel.Bytes)) then
    Exit;
  if (LSize >= 2) and (AModel.Bytes[LOffset] = $FF) and (AModel.Bytes[LOffset + 1] = $FE) then
    LXml := TEncoding.Unicode.GetString(AModel.Bytes, Integer(LOffset) + 2, Integer(LSize) - 2)
  else if (LSize >= 2) and (AModel.Bytes[LOffset] = $FE) and (AModel.Bytes[LOffset + 1] = $FF) then
    LXml := TEncoding.BigEndianUnicode.GetString(AModel.Bytes, Integer(LOffset) + 2, Integer(LSize) - 2)
  else
    LXml := TEncoding.UTF8.GetString(AModel.Bytes, Integer(LOffset), Integer(LSize));
  LLower := LowerCase(LXml);
  LPos := Pos('requestedexecutionlevel', LLower);
  if LPos = 0 then
    Exit;
  LPos := PosEx('level', LLower, LPos + Length('requestedexecutionlevel'));
  while (LPos > 0) and (LPos + 5 <= Length(LLower)) do
  begin
    // "level" followed by optional blanks and '=' (not "uiAccess")
    LEnd := LPos + 5;
    while (LEnd <= Length(LLower)) and (LLower[LEnd] = ' ') do
      Inc(LEnd);
    if (LEnd <= Length(LLower)) and (LLower[LEnd] = '=') then
    begin
      Inc(LEnd);
      while (LEnd <= Length(LLower)) and (LLower[LEnd] = ' ') do
        Inc(LEnd);
      if (LEnd <= Length(LLower)) and CharInSet(LLower[LEnd], ['"', '''']) then
      begin
        LQuote := LLower[LEnd];
        LPos := LEnd + 1;
        LEnd := PosEx(LQuote, LLower, LPos);
        if LEnd > LPos then
          Result := Copy(LXml, LPos, LEnd - LPos);
      end;
      Exit;
    end;
    LPos := PosEx('level', LLower, LPos + 5);
  end;
end;

procedure FillExports(const AModel: TPeModel; var AAnalysis: TPeAnalysis);
var
  LExports, LFunctions: TPeNode;
  I, LCount: Integer;
begin
  LExports := ChildNamed(AModel.Root, 'Exports');
  LFunctions := ChildNamed(LExports, 'Functions');
  if LFunctions = nil then
    Exit;
  AAnalysis.ExportCount := LFunctions.Fields.Count;
  LCount := 0;
  SetLength(AAnalysis.ExportNames, Min(LFunctions.Fields.Count, MaxExportNames));
  for I := 0 to LFunctions.Fields.Count - 1 do
  begin
    if LCount >= MaxExportNames then
      Break;
    if LFunctions.Fields[I].Name <> '(ordinal only)' then
    begin
      AAnalysis.ExportNames[LCount] := LFunctions.Fields[I].Name;
      Inc(LCount);
    end;
  end;
  SetLength(AAnalysis.ExportNames, LCount);
end;

// The findings of the shared parser come first; this adds what only the report needs.
procedure DeriveWarnings(var AAnalysis: TPeAnalysis; const AModelFindings: TStrings);
var
  I, J, K: Integer;
  LSection: TPeSectionInfo;
  LFlagged: string;
  LStandard: Boolean;
  LDynamic: Boolean;
begin
  for I := 0 to AModelFindings.Count - 1 do
    AddWarning(AAnalysis, AModelFindings[I]);
  for I := 0 to High(AAnalysis.Sections) do
  begin
    LSection := AAnalysis.Sections[I];
    LStandard := False;
    for K := Low(StandardSections) to High(StandardSections) do
      if SameText(StandardSections[K], LSection.Name) then
        LStandard := True;
    if not LStandard then
      AddWarning(AAnalysis, Format('Non-standard section name "%s"', [LSection.Name]));
  end;
  if AAnalysis.OverlaySize > 0 then
    AddWarning(AAnalysis, Format('File has %d bytes of overlay data after the last section',
      [AAnalysis.OverlaySize]));
  if (AAnalysis.DllCharacteristics and $0040) = 0 then
    AddWarning(AAnalysis, 'ASLR (dynamic base) is not enabled');
  if (AAnalysis.DllCharacteristics and $0100) = 0 then
    AddWarning(AAnalysis, 'DEP (NX compatible) is not enabled');
  if AAnalysis.TimeDateStamp = 0 then
    AddWarning(AAnalysis, 'Link timestamp is zero (stripped or reproducible build)');
  LDynamic := False;
  for I := 0 to High(AAnalysis.Imports) do
    for J := 0 to High(AAnalysis.Imports[I].Functions) do
      if SameText(AAnalysis.Imports[I].Functions[J], 'GetProcAddress') or
        SameText(AAnalysis.Imports[I].Functions[J], 'LoadLibraryA') or
        SameText(AAnalysis.Imports[I].Functions[J], 'LoadLibraryW') then
        LDynamic := True;
  if LDynamic and (Length(AAnalysis.Imports) > 0) then
  begin
    K := 0;
    for I := 0 to High(AAnalysis.Imports) do
      Inc(K, AAnalysis.Imports[I].FunctionCount);
    if K <= 6 then
      AddWarning(AAnalysis, Format('Only %d imports including GetProcAddress/LoadLibrary (dynamic API resolving)', [K]));
  end;
  LFlagged := '';
  for I := 0 to High(AAnalysis.Imports) do
    for J := 0 to High(AAnalysis.Imports[I].Functions) do
      for K := Low(SuspiciousImports) to High(SuspiciousImports) do
        if SameText(AAnalysis.Imports[I].Functions[J], SuspiciousImports[K]) then
        begin
          if LFlagged <> '' then
            LFlagged := LFlagged + ', ';
          LFlagged := LFlagged + SuspiciousImports[K];
        end;
  if LFlagged <> '' then
    AddWarning(AAnalysis, 'Imports commonly used by injectors: ' + LFlagged);
  if AAnalysis.SignatureVerdict <> '' then
    if SameText(AAnalysis.SignatureVerdict, 'Unsigned') then
      AddWarning(AAnalysis, 'File is not signed')
    else if not SameText(AAnalysis.SignatureVerdict, 'Trusted') then
      AddWarning(AAnalysis, 'Signature verdict: ' + AAnalysis.SignatureVerdict);
  for LFlagged in SideloadWarnings(AAnalysis.Sideload) do
    AddWarning(AAnalysis, LFlagged);
end;

procedure FillFromModel(const AModel: TPeModel; var AAnalysis: TPeAnalysis);
var
  LReader: TPeReader;
  LPe, LOptional: UInt64;
  LLastRawEnd: UInt64;
  I: Integer;
  LSection: TPeSectionInfo;

  function HasDir(const AIndex: Integer): Boolean;
  begin
    Result := (AIndex < AModel.DirCount) and (AModel.DirRva[AIndex] <> 0);
  end;

begin
  if not AModel.Valid then
    raise EPeFormat.Create('Not a valid PE file (see the structure view of the PE window)');
  LReader.Data := AModel.Bytes;
  LPe := UInt64(AModel.PeOffset);
  LOptional := LPe + 24;
  AAnalysis.Machine := LReader.U16(LPe + 4);
  AAnalysis.TimeDateStamp := LReader.U32(LPe + 8);
  AAnalysis.IsDll := (LReader.U16(LPe + 22) and $2000) <> 0;
  AAnalysis.Is64Bit := AModel.Is64;
  AAnalysis.EntryPointRva := AModel.EntryPointRva;
  AAnalysis.ImageBase := AModel.ImageBase;
  AAnalysis.SizeOfImage := LReader.U32(LOptional + 56);
  AAnalysis.HeaderChecksum := LReader.U32(LOptional + 64);
  AAnalysis.Subsystem := LReader.U16(LOptional + 68);
  AAnalysis.DllCharacteristics := LReader.U16(LOptional + 70);
  LLastRawEnd := 0;
  SetLength(AAnalysis.Sections, Length(AModel.Sections));
  for I := 0 to High(AModel.Sections) do
  begin
    LSection := Default(TPeSectionInfo);
    LSection.Name := AModel.Sections[I].Name;
    LSection.VirtualSize := AModel.Sections[I].VirtualSize;
    LSection.VirtualAddress := AModel.Sections[I].VirtualAddress;
    LSection.RawSize := AModel.Sections[I].RawSize;
    LSection.RawOffset := AModel.Sections[I].RawPointer;
    LSection.Characteristics := AModel.Sections[I].Characteristics;
    LSection.Entropy := AModel.Sections[I].Entropy;
    if UInt64(LSection.RawOffset) + LSection.RawSize > LLastRawEnd then
      LLastRawEnd := UInt64(LSection.RawOffset) + LSection.RawSize;
    AAnalysis.Sections[I] := LSection;
  end;
  AAnalysis.Layout := AModel.Layout;
  if (LLastRawEnd > 0) and (UInt64(Length(AModel.Bytes)) > LLastRawEnd) then
    AAnalysis.OverlaySize := UInt64(Length(AModel.Bytes)) - LLastRawEnd;
  AAnalysis.HasResources := HasDir(2);
  AAnalysis.HasEmbeddedSignature := HasDir(4) and (AModel.DirSize[4] <> 0);
  AAnalysis.HasDebugDirectory := HasDir(6);
  AAnalysis.HasTls := HasDir(9);
  AAnalysis.HasDotNet := HasDir(14);
  FillExports(AModel, AAnalysis);
  FillImports(AModel, AAnalysis);
  try
    AAnalysis.ExecutionLevel := ReadExecutionLevel(AModel);
  except
    // a damaged manifest has no level
    AAnalysis.ExecutionLevel := '';
  end;
end;

function AnalyzePeFile(const APath: string; const AVerifySignature: Boolean): TPeAnalysis;
var
  LModel: TPeModel;
  LHash: THashSHA2;
  LInspector: TNativeSignatureInspector;
  LReport: TNativeSignatureReport;
  LNames: TArray<string>;
  I: Integer;
begin
  Result := Default(TPeAnalysis);
  Result.Path := APath;
  LModel := nil;
  try
    try
      if TFile.GetSize(APath) > MaxFileBytes then
        raise EPeFormat.Create('File is larger than the analysis limit');
      LModel := LoadPeModel(APath);
      Result.FileSize := UInt64(Length(LModel.Bytes));
      if Length(LModel.Bytes) > 0 then
      begin
        LHash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
        LHash.Update(LModel.Bytes, Length(LModel.Bytes));
        Result.Sha256 := LHash.HashAsString;
      end;
      FillFromModel(LModel, Result);
      Result.Parsed := True;
    except
      on E: Exception do
        Result.ErrorText := E.Message;
    end;
    if AVerifySignature and Result.Parsed then
    try
      LInspector := TNativeSignatureInspector.Create;
      try
        LReport := LInspector.InspectFile(APath);
        Result.SignatureVerdict := GetEnumName(TypeInfo(TNativeSignatureVerdict), Ord(LReport.Verdict));
        for I := 0 to High(LReport.Attempts) do
          if LReport.Attempts[I].Signer.Available then
          begin
            Result.SignatureSigner := LReport.Attempts[I].Signer.Subject;
            Break;
          end;
      finally
        LInspector.Free;
      end;
    except
      on E: Exception do
        Result.SignatureVerdict := 'Unavailable';
    end;
    if Result.Parsed and not LModel.Mapped then
    try
      LNames := Result.DelayImportDlls;
      for I := 0 to High(Result.Imports) do
        LNames := LNames + [Result.Imports[I].DllName];
      Result.Sideload := CheckSideloading(APath, LNames, Result.IsDll, Result.SignatureVerdict, AVerifySignature,
        Result.ExecutionLevel);
    except
      // the folder or the registry could not be read: no side-loading view
      Result.Sideload := Default(TSideloadCheck);
    end;
    if Result.Parsed then
      DeriveWarnings(Result, LModel.Warnings);
  finally
    LModel.Free;
  end;
end;


function FormatPeAnalysis(const AAnalysis: TPeAnalysis): string;
var
  LLines: TStringList;
  LSection: TPeSectionInfo;
  LImport: TPeImportModule;
  LFlags: string;
  I, J: Integer;
  LLine: string;
begin
  LLines := TStringList.Create;
  try
    LLines.Add('File:        ' + AAnalysis.Path);
    LLines.Add(Format('Size:        %d bytes', [AAnalysis.FileSize]));
    if AAnalysis.Sha256 <> '' then
      LLines.Add('SHA-256:     ' + AAnalysis.Sha256);
    if not AAnalysis.Parsed then
    begin
      LLines.Add('Error:       ' + AAnalysis.ErrorText);
      Exit(LLines.Text);
    end;
    LLines.Add(Format('Type:        %s %s, %s', [MachineName(AAnalysis.Machine),
      IfThen(AAnalysis.IsDll, 'DLL', 'EXE'), SubsystemName(AAnalysis.Subsystem)]));
    LLines.Add(Format('Image base:  0x%s   Size of image: 0x%x   Entry RVA: 0x%x',
      [IntToHex(AAnalysis.ImageBase, 16), AAnalysis.SizeOfImage, AAnalysis.EntryPointRva]));
    if AAnalysis.TimeDateStamp <> 0 then
      LLines.Add('Linked:      ' + FormatDateTime('yyyy-mm-dd hh:nn:ss',
        25569.0 + AAnalysis.TimeDateStamp / 86400.0) + ' UTC');
    LFlags := '';
    if AAnalysis.HasTls then LFlags := LFlags + 'TLS ';
    if AAnalysis.HasDotNet then LFlags := LFlags + '.NET ';
    if AAnalysis.HasResources then LFlags := LFlags + 'Resources ';
    if AAnalysis.HasDebugDirectory then LFlags := LFlags + 'Debug ';
    if AAnalysis.HasEmbeddedSignature then LFlags := LFlags + 'EmbeddedSignature ';
    if (AAnalysis.DllCharacteristics and $0040) <> 0 then LFlags := LFlags + 'ASLR ';
    if (AAnalysis.DllCharacteristics and $0100) <> 0 then LFlags := LFlags + 'DEP ';
    if (AAnalysis.DllCharacteristics and $4000) <> 0 then LFlags := LFlags + 'CFG ';
    LLines.Add('Features:    ' + Trim(LFlags));
    if AAnalysis.ExecutionLevel <> '' then
      LLines.Add('Manifest:    requestedExecutionLevel ' + AAnalysis.ExecutionLevel);
    if AAnalysis.SignatureVerdict <> '' then
      LLines.Add('Signature:   ' + AAnalysis.SignatureVerdict +
        IfThen(AAnalysis.SignatureSigner <> '', '  (' + AAnalysis.SignatureSigner + ')', ''));
    LLines.Add('');
    if Length(AAnalysis.Warnings) > 0 then
    begin
      LLines.Add('Findings');
      for I := 0 to High(AAnalysis.Warnings) do
        LLines.Add('  ! ' + AAnalysis.Warnings[I]);
      LLines.Add('');
    end;
    LLines.Add('Sections');
    LLines.Add('  NAME      VADDR     VSIZE     RAW OFF   RAW SIZE  ENTROPY  FLAGS');
    for LSection in AAnalysis.Sections do
    begin
      LFlags := '';
      if (LSection.Characteristics and SectionCode) <> 0 then LFlags := LFlags + 'code ';
      if (LSection.Characteristics and $40000000) <> 0 then LFlags := LFlags + 'R';
      if (LSection.Characteristics and SectionWrite) <> 0 then LFlags := LFlags + 'W';
      if (LSection.Characteristics and SectionExecute) <> 0 then LFlags := LFlags + 'X';
      LLines.Add(Format('  %-8s  %.8x  %.8x  %.8x  %.8x  %6.2f   %s',
        [LSection.Name, LSection.VirtualAddress, LSection.VirtualSize, LSection.RawOffset,
         LSection.RawSize, LSection.Entropy, LFlags]));
    end;
    LLines.Add('');
    LLines.Add(Format('Imports (%d modules)', [Length(AAnalysis.Imports)]));
    for LImport in AAnalysis.Imports do
    begin
      LLines.Add(Format('  %s  (%d)', [LImport.DllName, LImport.FunctionCount]));
      LLine := '';
      for J := 0 to Min(High(LImport.Functions), 11) do
        LLine := LLine + LImport.Functions[J] + ' ';
      if LLine <> '' then
        LLines.Add('      ' + Trim(LLine) + IfThen(LImport.FunctionCount > 12, ' ...', ''));
    end;
    if AAnalysis.ExportCount > 0 then
    begin
      LLines.Add('');
      LLines.Add(Format('Exports (%d)', [AAnalysis.ExportCount]));
      LLine := '';
      for J := 0 to Min(High(AAnalysis.ExportNames), 39) do
        LLine := LLine + AAnalysis.ExportNames[J] + ' ';
      LLines.Add('  ' + Trim(LLine) + IfThen(Length(AAnalysis.ExportNames) > 40, ' ...', ''));
    end;
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

end.
