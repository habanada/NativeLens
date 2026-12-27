// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeJson;

// Headless export of the PE model as JSON: summary (hashes, headers, sections,
// directories, packers, findings) plus the complete field tree. Used by the
// command line tool and usable as a regression baseline (one file in, one
// JSON out, same field names as the PE window shows).

interface

uses
  System.SysUtils, System.Classes, System.JSON, NativeLens.PeTree;

const
  JsonSchemaName = 'nativelens-pe/1';

type
  TPeJsonOptions = record
    // the complete node/field tree (large for big files)
    IncludeTree: Boolean;
    // Authenticode verdict (reads the certificate store, slower)
    VerifySignature: Boolean;
    // classified strings incl. XOR and stack strings (several seconds on big files)
    IncludeStrings: Boolean;
    // function list and reference counts (disassembles the code)
    IncludeFunctions: Boolean;
  end;

function DefaultPeJsonOptions: TPeJsonOptions;

// Result is owned by the caller. A file that is not a valid PE still gives an object ("valid": false).
function PeModelToJson(const AModel: TPeModel; const AOptions: TPeJsonOptions): TJSONObject;
// Loads the file and exports it; load errors end up in "error".
function PeFileToJson(const AFileName: string; const AOptions: TPeJsonOptions): TJSONObject;
// The indented JSON text. Control characters inside strings (section names of damaged files hold them) are
// written as a unicode escape (backslash u and four hex digits): the JSON classes of Delphi leave them as they are, which is not valid JSON.
function PeJsonText(const AJson: TJSONObject): string;

implementation

uses
  System.Hash, System.Diagnostics, System.Math, System.TypInfo, System.IOUtils, System.Generics.Collections,
  NativeLens.PeSignatures, NativeLens.PeSecurity, NativeLens.PeInfo, NativeLens.PeCapabilities, NativeLens.PeStringIntel,
  NativeLens.PeFuzzy, NativeLens.PeTimeline, NativeLens.PeXrefs, NativeLens.PeCarve, NativeLens.PeInstallers, NativeLens.PeAuthenticode, NativeLens.WinImageCheck, NativeLens.PeSideload;

function DefaultPeJsonOptions: TPeJsonOptions;
begin
  Result.IncludeTree := True;
  Result.VerifySignature := False;
  Result.IncludeStrings := False;
  Result.IncludeFunctions := False;
end;

function SeverityName(const ASeverity: TPeSeverity): string;
begin
  Result := GetEnumName(TypeInfo(TPeSeverity), Ord(ASeverity));
  // psWarning -> warning
  Result := LowerCase(Copy(Result, 3, MaxInt));
end;

function Hex(const AValue: UInt64): string;
begin
  Result := '0x' + IntToHex(AValue, 1);
end;

function NodeToJson(const ANode: TPeNode): TJSONObject;
var
  LFields, LChildren: TJSONArray;
  LField: TPeField;
  LItem: TJSONObject;
  LChild: TPeNode;
begin
  Result := TJSONObject.Create;
  Result.AddPair('title', ANode.Title);
  if ANode.Severity <> psNormal then
    Result.AddPair('severity', SeverityName(ANode.Severity));
  if ANode.RangeOffset >= 0 then
  begin
    Result.AddPair('offset', TJSONNumber.Create(ANode.RangeOffset));
    Result.AddPair('size', TJSONNumber.Create(ANode.RangeSize));
  end;
  if ANode.Fields.Count > 0 then
  begin
    LFields := TJSONArray.Create;
    for LField in ANode.Fields do
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('name', LField.Name);
      LItem.AddPair('offset', TJSONNumber.Create(LField.Offset));
      LItem.AddPair('size', TJSONNumber.Create(LField.Size));
      LItem.AddPair('value', LField.Value);
      if LField.Meaning <> '' then
        LItem.AddPair('meaning', LField.Meaning);
      if LField.FollowKind <> 0 then
      begin
        LItem.AddPair('followKind', TJSONNumber.Create(LField.FollowKind));
        LItem.AddPair('followValue', Hex(LField.FollowValue));
      end;
      LFields.AddElement(LItem);
    end;
    Result.AddPair('fields', LFields);
  end;
  if ANode.Children.Count > 0 then
  begin
    LChildren := TJSONArray.Create;
    for LChild in ANode.Children do
      LChildren.AddElement(NodeToJson(LChild));
    Result.AddPair('children', LChildren);
  end;
end;

procedure AddHashes(const AResult: TJSONObject; const ABytes: TBytes);
var
  LSha256: THashSHA2;
  LSha1: THashSHA1;
  LMd5: THashMD5;
  LHashes: TJSONObject;
begin
  if Length(ABytes) = 0 then
    Exit;
  LSha256 := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  LSha256.Update(ABytes, Length(ABytes));
  LSha1 := THashSHA1.Create;
  LSha1.Update(ABytes, Length(ABytes));
  LMd5 := THashMD5.Create;
  LMd5.Update(ABytes, Length(ABytes));
  LHashes := TJSONObject.Create;
  LHashes.AddPair('sha256', LSha256.HashAsString);
  LHashes.AddPair('sha1', LSha1.HashAsString);
  LHashes.AddPair('md5', LMd5.HashAsString);
  AResult.AddPair('hashes', LHashes);
end;

procedure AddSections(const AResult: TJSONObject; const AModel: TPeModel);
var
  LArray: TJSONArray;
  LItem: TJSONObject;
  LSection: TPeSection;
begin
  LArray := TJSONArray.Create;
  for LSection in AModel.Sections do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('name', LSection.Name);
    LItem.AddPair('virtualAddress', Hex(LSection.VirtualAddress));
    LItem.AddPair('virtualSize', Hex(LSection.VirtualSize));
    LItem.AddPair('rawPointer', Hex(LSection.RawPointer));
    LItem.AddPair('rawSize', Hex(LSection.RawSize));
    LItem.AddPair('characteristics', Hex(LSection.Characteristics));
    LItem.AddPair('entropy', TJSONNumber.Create(RoundTo(LSection.Entropy, -3)));
    LArray.AddElement(LItem);
  end;
  AResult.AddPair('sections', LArray);
end;

procedure AddDirectories(const AResult: TJSONObject; const AModel: TPeModel);
const
  DirectoryNames: array[0..15] of string = ('export', 'import', 'resource', 'exception',
    'security', 'basereloc', 'debug', 'architecture', 'globalptr', 'tls', 'loadconfig',
    'boundimport', 'iat', 'delayimport', 'clr', 'reserved');
var
  LObject, LItem: TJSONObject;
  I: Integer;
begin
  LObject := TJSONObject.Create;
  for I := 0 to AModel.DirCount - 1 do
    if (I <= High(DirectoryNames)) and ((AModel.DirRva[I] <> 0) or (AModel.DirSize[I] <> 0)) then
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('rva', Hex(AModel.DirRva[I]));
      LItem.AddPair('size', Hex(AModel.DirSize[I]));
      LObject.AddPair(DirectoryNames[I], LItem);
    end;
  AResult.AddPair('directories', LObject);
end;

procedure AddPackers(const AResult: TJSONObject; const AModel: TPeModel);
var
  LNames: TArray<string>;
  LFound: TStringList;
  LArray: TJSONArray;
  LSignatures: TPackerSignatures;
  LName: string;
  I: Integer;
begin
  LFound := TStringList.Create;
  try
    LFound.CaseSensitive := False;
    SetLength(LNames, Length(AModel.Sections));
    for I := 0 to High(AModel.Sections) do
      LNames[I] := AModel.Sections[I].Name;
    for LName in DetectPackersByStructure(LNames, AModel.Bytes) do
      if LFound.IndexOf(LName) < 0 then
        LFound.Add(LName);
    LSignatures := LoadAllPackerSignatures;
    if AModel.EntryPointOffset >= 0 then
      MatchPackers(LSignatures, AModel.Bytes, AModel.EntryPointOffset, LFound);
    LArray := TJSONArray.Create;
    for LName in LFound do
      LArray.Add(LName);
    AResult.AddPair('packers', LArray);
  finally
    LFound.Free;
  end;
end;

procedure AddCapabilities(const AResult: TJSONObject; const AModel: TPeModel);
var
  LArray: TJSONArray;
  LItem: TJSONObject;
  LHit: TCapabilityHit;
begin
  LArray := TJSONArray.Create;
  for LHit in FindModelCapabilities(AModel) do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('category', LHit.Category);
    LItem.AddPair('name', LHit.Name);
    LItem.AddPair('level', TJSONNumber.Create(LHit.Level));
    LItem.AddPair('evidence', LHit.Evidence);
    if LHit.Note <> '' then
      LItem.AddPair('note', LHit.Note);
    // whether the code calls the APIs together: 1 imported but not called, 2 apart, 3 one call chain, 4 one routine
    if LHit.CodeLevel > 0 then
    begin
      LItem.AddPair('codeLevel', TJSONNumber.Create(LHit.CodeLevel));
      LItem.AddPair('code', LHit.CodeText);
    end;
    LArray.AddElement(LItem);
  end;
  AResult.AddPair('capabilities', LArray);
end;

procedure AddStringIntel(const AResult: TJSONObject; const AModel: TPeModel);
const
  MaxItems = 300;
var
  LArray: TJSONArray;
  LItem: TJSONObject;
  LStrings: TStringIntel;
  I: Integer;
begin
  LStrings := AnalyzeStrings(AModel.Bytes);
  LArray := TJSONArray.Create;
  // sorted by score; plain strings without any class are left out
  for I := 0 to High(LStrings) do
  begin
    if LArray.Count >= MaxItems then
      Break;
    if (LStrings[I].Kind = skPlain) and (LStrings[I].Source in [ssPlain, ssUtf16]) then
      Continue;
    LItem := TJSONObject.Create;
    LItem.AddPair('offset', TJSONNumber.Create(LStrings[I].Offset));
    LItem.AddPair('kind', KindName(LStrings[I].Kind));
    LItem.AddPair('source', SourceName(LStrings[I].Source));
    if LStrings[I].Source = ssXor then
      LItem.AddPair('xorKey', Hex(LStrings[I].Key));
    LItem.AddPair('score', TJSONNumber.Create(LStrings[I].Score));
    LItem.AddPair('text', LStrings[I].Text);
    if LStrings[I].Note <> '' then
      LItem.AddPair('note', LStrings[I].Note);
    LArray.AddElement(LItem);
  end;
  AResult.AddPair('strings', LArray);
end;

procedure AddFuzzy(const AResult: TJSONObject; const AModel: TPeModel);
var
  LObject, LSection: TJSONObject;
  LArray: TJSONArray;
  LExportHash: string;
  LHash: string;
  I: Integer;
begin
  LObject := TJSONObject.Create;
  LObject.AddPair('file', FuzzyHash(AModel.Bytes));
  LExportHash := ExportHash(AModel);
  if LExportHash <> '' then
    LObject.AddPair('exportHash', LExportHash);
  LArray := TJSONArray.Create;
  for I := 0 to High(AModel.Sections) do
  begin
    if AModel.Mapped then
      LHash := FuzzyHash(AModel.Bytes, AModel.Sections[I].VirtualAddress, AModel.Sections[I].VirtualSize)
    else
      LHash := FuzzyHash(AModel.Bytes, AModel.Sections[I].RawPointer, AModel.Sections[I].RawSize);
    LSection := TJSONObject.Create;
    LSection.AddPair('name', AModel.Sections[I].Name);
    LSection.AddPair('fuzzy', LHash);
    LArray.AddElement(LSection);
  end;
  LObject.AddPair('sections', LArray);
  AResult.AddPair('similarity', LObject);
end;

// How the file is packaged (installer, script bundle, Go/Rust build) and which files are embedded in it.
procedure AddPackaging(const AResult: TJSONObject; const AModel: TPeModel);
var
  LObject, LItem: TJSONObject;
  LInstallers, LEmbedded: TJSONArray;
  LHit: TInstallerHit;
  LCarved: TCarveItem;
begin
  LObject := TJSONObject.Create;
  LInstallers := TJSONArray.Create;
  for LHit in FindInstallers(AModel) do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('name', LHit.Name);
    if LHit.Version <> '' then
      LItem.AddPair('version', LHit.Version);
    LItem.AddPair('evidence', LHit.Evidence);
    LItem.AddPair('offset', TJSONNumber.Create(LHit.Offset));
    LItem.AddPair('weak', TJSONBool.Create(LHit.Weak));
    LInstallers.AddElement(LItem);
  end;
  LObject.AddPair('installers', LInstallers);
  LEmbedded := TJSONArray.Create;
  for LCarved in FindEmbedded(AModel.Bytes, 1) do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('kind', CarveKindName(LCarved.Kind));
    LItem.AddPair('offset', TJSONNumber.Create(LCarved.Offset));
    LItem.AddPair('size', TJSONNumber.Create(LCarved.Size));
    LItem.AddPair('info', LCarved.Info);
    if LCarved.Truncated then
      LItem.AddPair('truncated', TJSONBool.Create(True));
    if LCarved.Masked then
      LItem.AddPair('xorKey', TJSONNumber.Create(LCarved.XorKey));
    LEmbedded.AddElement(LItem);
  end;
  LObject.AddPair('embedded', LEmbedded);
  AResult.AddPair('packaging', LObject);
end;

// What the signature of the file contains, read from the file (the Windows verdict is in "signature").
procedure AddAuthenticode(const AResult: TJSONObject; const AModel: TPeModel; const ACertificates: TArray<TSignatureCert>);
var
  LAuth: TAuthenticode;
  LObject, LItem: TJSONObject;
  LSignatures, LCerts, LNotes: TJSONArray;
  LInfo: TSignatureInfo;
  LCert: TSignatureCert;
  LNote: string;
begin
  LAuth := AnalyzeAuthenticode(AModel, ACertificates);
  if not LAuth.HasTable then
    Exit;
  LObject := TJSONObject.Create;
  LObject.AddPair('tableOffset', TJSONNumber.Create(LAuth.TableOffset));
  LObject.AddPair('tableSize', TJSONNumber.Create(LAuth.TableSize));
  LObject.AddPair('trailingBytes', TJSONNumber.Create(LAuth.TrailingBytes));
  LSignatures := TJSONArray.Create;
  for LInfo in LAuth.Signatures do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('offset', TJSONNumber.Create(LInfo.Offset));
    LItem.AddPair('length', TJSONNumber.Create(LInfo.Length));
    LItem.AddPair('revision', Hex(LInfo.Revision));
    LItem.AddPair('type', Hex(LInfo.CertType));
    LItem.AddPair('digestAlgorithm', LInfo.DigestAlgorithm);
    LItem.AddPair('signedDigest', LInfo.SignedDigest);
    LItem.AddPair('fileDigest', LInfo.FileDigest);
    case LInfo.DigestState of
      1: LItem.AddPair('digestCheck', 'equal');
      2: LItem.AddPair('digestCheck', 'different');
    else
      LItem.AddPair('digestCheck', 'unknown');
    end;
    LItem.AddPair('signingTime', LInfo.SigningTime);
    LItem.AddPair('timestampKind', LInfo.TimestampKind);
    LItem.AddPair('timestampTime', LInfo.TimestampTime);
    LItem.AddPair('nested', TJSONBool.Create(LInfo.HasNested));
    LSignatures.AddElement(LItem);
  end;
  LObject.AddPair('signatures', LSignatures);
  LNotes := TJSONArray.Create;
  for LNote in LAuth.Notes do
    LNotes.Add(LNote);
  LObject.AddPair('notes', LNotes);
  if Length(LAuth.Certificates) > 0 then
  begin
    LCerts := TJSONArray.Create;
    for LCert in LAuth.Certificates do
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('subject', LCert.Subject);
      LItem.AddPair('issuer', LCert.Issuer);
      LItem.AddPair('notBefore', LCert.NotBefore);
      LItem.AddPair('notAfter', LCert.NotAfter);
      LItem.AddPair('serial', LCert.Serial);
      LItem.AddPair('sha1', LCert.Thumbprint);
      LItem.AddPair('signer', TJSONBool.Create(LCert.IsSigner));
      LItem.AddPair('selfSigned', TJSONBool.Create(LCert.SelfSigned));
      LCerts.AddElement(LItem);
    end;
    LObject.AddPair('certificates', LCerts);
  end;
  AResult.AddPair('authenticode', LObject);
end;

// What Windows itself says about the file as an image (mapped as a section, nothing is run).
procedure AddWindowsImage(const AResult: TJSONObject; const AModel: TPeModel);
var
  LCheck: TWinImageCheck;
  LObject: TJSONObject;
begin
  if AModel.Mapped or (AModel.FileName = '') then
    Exit;
  LCheck := CheckWindowsImage(AModel.FileName);
  if not LCheck.Done then
    Exit;
  LObject := TJSONObject.Create;
  LObject.AddPair('mapped', TJSONBool.Create(LCheck.Mapped));
  LObject.AddPair('error', TJSONNumber.Create(LCheck.Error));
  LObject.AddPair('text', LCheck.Text);
  AResult.AddPair('windowsImage', LObject);
end;

procedure AddTimeline(const AResult: TJSONObject; const AModel: TPeModel);
var
  LObject, LItem: TJSONObject;
  LEntries, LFindings: TJSONArray;
  LTimeline: TTimeline;
  LEntry: TTimeEntry;
  LFinding: TTimeFinding;
begin
  LTimeline := BuildTimeline(AModel);
  LEntries := TJSONArray.Create;
  for LEntry in LTimeline.Entries do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('source', LEntry.Source);
    if not LEntry.Source.StartsWith('File ') then
      LItem.AddPair('raw', Hex(LEntry.Raw));
    if LEntry.Known then
      LItem.AddPair('utc', FormatDateTime('yyyy-mm-dd"T"hh:nn:ss"Z"', LEntry.Utc));
    if LEntry.Note <> '' then
      LItem.AddPair('note', LEntry.Note);
    LEntries.AddElement(LItem);
  end;
  LFindings := TJSONArray.Create;
  for LFinding in LTimeline.Findings do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('level', TJSONNumber.Create(LFinding.Level));
    LItem.AddPair('text', LFinding.Text);
    LFindings.AddElement(LItem);
  end;
  LObject := TJSONObject.Create;
  LObject.AddPair('entries', LEntries);
  LObject.AddPair('findings', LFindings);
  AResult.AddPair('timeline', LObject);
end;

procedure AddFunctions(const AResult: TJSONObject; const AModel: TPeModel);
const
  MaxItems = 5000;
var
  LXrefs: TPeXrefs;
  LObject, LItem: TJSONObject;
  LArray: TJSONArray;
  LMessage: string;
  LFunction: TPeFunction;
begin
  LXrefs := TPeXrefs.Create;
  try
    LObject := TJSONObject.Create;
    if LXrefs.Build(AModel, nil, LMessage) then
    begin
      LObject.AddPair('references', TJSONNumber.Create(Length(LXrefs.References)));
      LObject.AddPair('count', TJSONNumber.Create(Length(LXrefs.Functions)));
      LArray := TJSONArray.Create;
      for LFunction in LXrefs.Functions do
      begin
        if LArray.Count >= MaxItems then
          Break;
        LItem := TJSONObject.Create;
        LItem.AddPair('rva', Hex(LFunction.Rva));
        if LFunction.EndRva <> 0 then
          LItem.AddPair('endRva', Hex(LFunction.EndRva));
        if LFunction.Name <> '' then
          LItem.AddPair('name', LFunction.Name);
        LItem.AddPair('source', LFunction.Source);
        LItem.AddPair('callers', TJSONNumber.Create(LFunction.CallerCount));
        LArray.AddElement(LItem);
      end;
      LObject.AddPair('list', LArray);
    end;
    if LMessage <> '' then
      LObject.AddPair('message', LMessage);
    AResult.AddPair('functions', LObject);
  finally
    LXrefs.Free;
  end;
end;

// The file against its folder (NativeLens.PeSideload); only with the signature option, because the verdicts of the copies decide.
procedure AddSideloading(const AResult: TJSONObject; const ACheck: TSideloadCheck);
var
  LObject, LItem: TJSONObject;
  LHits, LNames, LFindings: TJSONArray;
  LHit: TSideloadHit;
  LName, LLine: string;
begin
  if not ACheck.Done then
    Exit;
  LObject := TJSONObject.Create;
  LObject.AddPair('programSigned', TJSONBool.Create(ACheck.ProgramSigned));
  LObject.AddPair('signaturesChecked', TJSONBool.Create(ACheck.SignaturesChecked));
  LObject.AddPair('folderWritable', TJSONBool.Create(ACheck.FolderWritable));
  LObject.AddPair('executionLevel', ACheck.ExecutionLevel);
  LObject.AddPair('elevated', TJSONBool.Create(ACheck.Elevated));
  LNames := TJSONArray.Create;
  for LName in ACheck.OpenNames do
    LNames.Add(LName);
  LObject.AddPair('openWindowsNames', LNames);
  LHits := TJSONArray.Create;
  for LHit in ACheck.Hits do
  begin
    LItem := TJSONObject.Create;
    LItem.AddPair('tag', LHit.Tag);
    LItem.AddPair('level', TJSONNumber.Create(LHit.Level));
    LItem.AddPair('dll', LHit.DllName);
    LItem.AddPair('path', LHit.Path);
    LItem.AddPair('text', LHit.Text);
    LHits.AddElement(LItem);
  end;
  LObject.AddPair('hits', LHits);
  LFindings := TJSONArray.Create;
  for LLine in SideloadWarnings(ACheck) do
    LFindings.Add(LLine);
  LObject.AddPair('findings', LFindings);
  AResult.AddPair('sideloading', LObject);
end;

procedure AddSignature(const AResult: TJSONObject; const AFileName: string);
var
  LAnalysis: TPeAnalysis;
  LObject: TJSONObject;
  LCrl, LAuthority: TStringList;

  function ToArray(const AList: TStrings): TJSONArray;
  var
    LLine: string;
  begin
    Result := TJSONArray.Create;
    for LLine in AList do
      Result.Add(LLine);
  end;

begin
  LAnalysis := AnalyzePeFile(AFileName, True);
  LObject := TJSONObject.Create;
  LObject.AddPair('verdict', LAnalysis.SignatureVerdict);
  LObject.AddPair('signer', LAnalysis.SignatureSigner);
  LCrl := TStringList.Create;
  LAuthority := TStringList.Create;
  try
    try
      SignerUrls(AFileName, LCrl, LAuthority);
    except
      // an unreadable signature has no addresses
    end;
    LObject.AddPair('crlUrls', ToArray(LCrl));
    LObject.AddPair('authorityUrls', ToArray(LAuthority));
  finally
    LCrl.Free;
    LAuthority.Free;
  end;
  AResult.AddPair('signature', LObject);
  AddSideloading(AResult, LAnalysis.Sideload);
end;

// One stage of the summary that raises an exception must not take the whole file down: the stage is named in "stage_errors"
procedure RunStage(const AResult: TJSONObject; const AStage: string; const AProc: TProc);
var
  LErrors: TJSONArray;
  LItem, LTimes: TJSONObject;
  LWatch: TStopwatch;
begin
  LWatch := TStopwatch.StartNew;
  try
    try
      AProc();
    finally
      // the milliseconds of every stage (to see where the time of one file goes)
      if AResult.GetValue('stage_ms') = nil then
        AResult.AddPair('stage_ms', TJSONObject.Create);
      LTimes := AResult.GetValue('stage_ms') as TJSONObject;
      LTimes.AddPair(AStage, TJSONNumber.Create(LWatch.ElapsedMilliseconds));
    end;
  except
    on E: Exception do
    begin
      if AResult.GetValue('stage_errors') = nil then
        AResult.AddPair('stage_errors', TJSONArray.Create);
      LErrors := AResult.GetValue('stage_errors') as TJSONArray;
      LItem := TJSONObject.Create;
      LItem.AddPair('stage', AStage);
      LItem.AddPair('error', E.ClassName + ': ' + E.Message);
      LErrors.AddElement(LItem);
    end;
  end;
end;

function PeModelToJson(const AModel: TPeModel; const AOptions: TPeJsonOptions): TJSONObject;
var
  LWarnings, LNotes: TJSONArray;
  LDotNet: TJSONObject;
  LRoot: TJSONObject;
  LModel: TPeModel;
  LLine: string;
begin
  Result := TJSONObject.Create;
  LRoot := Result;
  LModel := AModel;
  Result.AddPair('schema', JsonSchemaName);
  Result.AddPair('file', AModel.FileName);
  Result.AddPair('size', TJSONNumber.Create(Length(AModel.Bytes)));
  Result.AddPair('valid', TJSONBool.Create(AModel.Valid));
  AddHashes(Result, AModel.Bytes);
  if not AModel.Valid then
  begin
    if AOptions.IncludeTree and (AModel.Root <> nil) then
      Result.AddPair('tree', NodeToJson(AModel.Root));
    Exit;
  end;
  if AModel.Is64 then
    Result.AddPair('bits', TJSONNumber.Create(64))
  else
    Result.AddPair('bits', TJSONNumber.Create(32));
  Result.AddPair('imageBase', Hex(AModel.ImageBase));
  Result.AddPair('entryPointRva', Hex(AModel.EntryPointRva));
  Result.AddPair('entryPointOffset', TJSONNumber.Create(AModel.EntryPointOffset));
  Result.AddPair('peOffset', TJSONNumber.Create(AModel.PeOffset));
  Result.AddPair('sizeOfHeaders', Hex(AModel.SizeOfHeaders));
  Result.AddPair('imphash', AModel.ImpHash);
  if (AModel.NetMvid <> '') or (AModel.NetTypeLibId <> '') or (AModel.NetTypeRefHash <> '') then
  begin
    LDotNet := TJSONObject.Create;
    LDotNet.AddPair('mvid', AModel.NetMvid);
    LDotNet.AddPair('typeLibId', AModel.NetTypeLibId);
    LDotNet.AddPair('typeRefHash', AModel.NetTypeRefHash);
    Result.AddPair('dotnet', LDotNet);
  end;
  RunStage(LRoot, 'sections', procedure begin AddSections(LRoot, LModel); end);
  RunStage(LRoot, 'directories', procedure begin AddDirectories(LRoot, LModel); end);
  RunStage(LRoot, 'packers', procedure begin AddPackers(LRoot, LModel); end);
  LWarnings := TJSONArray.Create;
  for LLine in AModel.Warnings do
    LWarnings.Add(LLine);
  Result.AddPair('findings', LWarnings);
  if AModel.ParserNotes.Count > 0 then
  begin
    LNotes := TJSONArray.Create;
    for LLine in AModel.ParserNotes do
      LNotes.Add(LLine);
    Result.AddPair('parser_notes', LNotes);
  end;
  RunStage(LRoot, 'capabilities', procedure begin AddCapabilities(LRoot, LModel); end);
  RunStage(LRoot, 'fuzzy', procedure begin AddFuzzy(LRoot, LModel); end);
  RunStage(LRoot, 'timeline', procedure begin AddTimeline(LRoot, LModel); end);
  RunStage(LRoot, 'packaging', procedure begin AddPackaging(LRoot, LModel); end);
  RunStage(LRoot, 'windowsImage', procedure begin AddWindowsImage(LRoot, LModel); end);
  // the certificates need the file on disk and the CryptoAPI: only with the signature option
  if AOptions.VerifySignature and (AModel.FileName <> '') and FileExists(AModel.FileName) then
    AddAuthenticode(Result, AModel, SignatureCertificates(AModel.FileName))
  else
    AddAuthenticode(Result, AModel, nil);
  if AOptions.IncludeStrings then
    AddStringIntel(Result, AModel);
  if AOptions.IncludeFunctions then
    AddFunctions(Result, AModel);
  if AOptions.VerifySignature and (AModel.FileName <> '') then
    AddSignature(Result, AModel.FileName);
  if AOptions.IncludeTree and (AModel.Root <> nil) then
    Result.AddPair('tree', NodeToJson(AModel.Root));
end;

function PeJsonText(const AJson: TJSONObject): string;
var
  LBuilder: TStringBuilder;
  LChar: Char;
begin
  LBuilder := TStringBuilder.Create;
  try
    for LChar in AJson.Format(2) do
      // the line breaks of the indentation are CR LF; inside a string the class has escaped them already
      if (LChar < ' ') and (LChar <> #13) and (LChar <> #10) then
        LBuilder.Append('\u').Append(IntToHex(Ord(LChar), 4))
      else
        LBuilder.Append(LChar);
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

function PeFileToJson(const AFileName: string; const AOptions: TPeJsonOptions): TJSONObject;
var
  LModel: TPeModel;
begin
  LModel := nil;
  try
    try
      LModel := LoadPeModel(AFileName);
      Result := PeModelToJson(LModel, AOptions);
    except
      on E: Exception do
      begin
        Result := TJSONObject.Create;
        Result.AddPair('schema', JsonSchemaName);
        Result.AddPair('file', AFileName);
        Result.AddPair('valid', TJSONBool.Create(False));
        Result.AddPair('error', E.Message);
      end;
    end;
  finally
    LModel.Free;
  end;
end;

end.
