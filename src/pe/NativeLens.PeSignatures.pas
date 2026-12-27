// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSignatures;

// Packer signatures. Three file formats are read: packers.json of NativeLens (data\packers.json, see tools\packer_sigs), the one
// shipped with PE-bear as SIG.txt (a name line, a byte count and the bytes, where ?? is a wildcard; blocks are separated by empty
// lines) and the PEiD user database userdb.txt ([Name], signature = 60 E8 ?? ??, ep_only = true|false). SIG.txt and userdb.txt are
// optional and not part of NativeLens. Signatures with ep_only = false are searched in the code around the entry point, the others
// at the entry point.

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections;

type
  TPackerSignature = record
    Name: string;
    Pattern: TBytes;
    Wildcard: TArray<Boolean>;
    // False: the pattern may start anywhere in the code around the entry point.
    EpOnly: Boolean;
  end;

  TPackerSignatures = TArray<TPackerSignature>;

function FindSignatureFile: string;
function LoadPackerSignatures(const AFileName: string): TPackerSignatures;
// SIG.txt and userdb.txt from the usual folders (next to the program, data, the data folder of NativeLens.Config).
function LoadAllPackerSignatures: TPackerSignatures;
// Packers and protectors known by their section names (and the UPX header), independent of the byte signatures.
function DetectPackersByStructure(const ASectionNames: TArray<string>; const ABytes: TBytes): TArray<string>;
// True when a signature name describes a compiler or runtime (Visual C++, Delphi, ...) and not a packer or protector.
function IsCompilerName(const AName: string): Boolean;
// Names of every signature that matches at the entry point.
procedure MatchPackers(const ASignatures: TPackerSignatures; const ABytes: TBytes;
  const AEntryOffset: Int64; const AResult: TStrings);

implementation

uses
  NativeLens.AppPath, NativeLens.Config,
  System.IOUtils, System.Math, System.JSON;

var
  // names of the compilers and linkers of the JSON file (kind "compiler" or "linker"): IsCompilerName says yes for them
  GCompilerNames: TStringList;

function FindSignatureFile: string;
var
  LDir: string;
  LCandidates: TArray<string>;
  LCandidate: string;
begin
  LDir := ModuleDir;
  LCandidates := [
    TPath.Combine(LDir, 'SIG.txt'),
    TPath.Combine(LDir, 'data\SIG.txt'),
    TPath.GetFullPath(TPath.Combine(LDir, '..\..\..\data\SIG.txt')),
    TPath.Combine(DataFolder, 'SIG.txt')];
  for LCandidate in LCandidates do
    if FileExists(LCandidate) then
      Exit(LCandidate);
  Result := '';
end;

procedure AddBlock(const ALines: TStringList; var AList: TList<TPackerSignature>);
var
  LSignature: TPackerSignature;
  LTokens: TArray<string>;
  LCount, I, LValue: Integer;
  LLine: string;
  LAll: string;
begin
  if ALines.Count < 3 then
    Exit;
  LSignature.Name := Trim(ALines[0]);
  LSignature.EpOnly := True;
  LCount := StrToIntDef(Trim(ALines[1]), 0);
  if LCount <= 0 then
    Exit;
  LAll := '';
  for I := 2 to ALines.Count - 1 do
    LAll := LAll + ' ' + ALines[I];
  LTokens := Trim(LAll).Split([' '], TStringSplitOptions.ExcludeEmpty);
  if Length(LTokens) < LCount then
    LCount := Length(LTokens);
  SetLength(LSignature.Pattern, LCount);
  SetLength(LSignature.Wildcard, LCount);
  for I := 0 to LCount - 1 do
  begin
    LLine := LTokens[I];
    if LLine = '??' then
      LSignature.Wildcard[I] := True
    else if TryStrToInt('$' + LLine, LValue) then
      LSignature.Pattern[I] := Byte(LValue)
    else
      Exit;
  end;
  AList.Add(LSignature);
end;

const
  MinFixedBytes = 5;

// One PEiD block: the name and the signature line.
procedure AddPeidBlock(const AName: string; const ASignature: string; const AEpOnly: Boolean;
  var AList: TList<TPackerSignature>);
var
  LSignature: TPackerSignature;
  LTokens: TArray<string>;
  I, LValue, LFixed: Integer;
begin
  if (AName = '') or (Trim(ASignature) = '') then
    Exit;
  LTokens := Trim(ASignature).Split([' '], TStringSplitOptions.ExcludeEmpty);
  if Length(LTokens) = 0 then
    Exit;
  LSignature.Name := AName;
  LSignature.EpOnly := AEpOnly;
  SetLength(LSignature.Pattern, Length(LTokens));
  SetLength(LSignature.Wildcard, Length(LTokens));
  for I := 0 to High(LTokens) do
    if Pos('?', LTokens[I]) > 0 then
      LSignature.Wildcard[I] := True
    else if (Length(LTokens[I]) = 2) and TryStrToInt('$' + LTokens[I], LValue) then
      LSignature.Pattern[I] := Byte(LValue)
    else
      Exit;
  // A pattern with only a few fixed bytes (like E8 ?? 00 00 00, a call at the entry point) matches many ordinary
  // programs and names a packer for them; such entries are left out.
  LFixed := 0;
  for I := 0 to High(LSignature.Wildcard) do
    if not LSignature.Wildcard[I] then
      Inc(LFixed);
  if LFixed < MinFixedBytes then
    Exit;
  AList.Add(LSignature);
end;

// packers.json (schema nativelens-packers/1): {"entries": [{"name", "kind", "epOnly", "pattern": "60 E8 ?? ??"}, ...]}
procedure LoadJsonSignatures(const AText: string; var AList: TList<TPackerSignature>);
var
  LRoot, LEntries, LItem: TJSONValue;
  LObject: TJSONObject;
  LName, LKind, LPattern: string;
  LEpOnly: Boolean;
begin
  LRoot := TJSONObject.ParseJSONValue(AText);
  if LRoot = nil then
    Exit;
  try
    if not (LRoot is TJSONObject) then
      Exit;
    LEntries := TJSONObject(LRoot).GetValue('entries');
    if not (LEntries is TJSONArray) then
      Exit;
    for LItem in TJSONArray(LEntries) do
    begin
      if not (LItem is TJSONObject) then
        Continue;
      LObject := TJSONObject(LItem);
      LName := '';
      LKind := '';
      LPattern := '';
      LEpOnly := True;
      LObject.TryGetValue<string>('name', LName);
      LObject.TryGetValue<string>('kind', LKind);
      LObject.TryGetValue<string>('pattern', LPattern);
      LObject.TryGetValue<Boolean>('epOnly', LEpOnly);
      AddPeidBlock(LName, LPattern, LEpOnly, AList);
      if ((LKind = 'compiler') or (LKind = 'linker')) and (LName <> '') and (GCompilerNames.IndexOf(LName) < 0) then
        GCompilerNames.Add(LName);
    end;
  finally
    LRoot.Free;
  end;
end;

procedure LoadPeidLines(const ALines: TStringList; var AList: TList<TPackerSignature>);
var
  I, LEq: Integer;
  LLine, LName, LSignature, LKey, LValue: string;
  LEpOnly: Boolean;
begin
  LName := '';
  LSignature := '';
  LEpOnly := True;
  for I := 0 to ALines.Count - 1 do
  begin
    LLine := Trim(ALines[I]);
    if (LLine = '') or (LLine[1] = ';') then
      Continue;
    if (LLine[1] = '[') and (LLine[Length(LLine)] = ']') then
    begin
      AddPeidBlock(LName, LSignature, LEpOnly, AList);
      LName := Copy(LLine, 2, Length(LLine) - 2);
      LSignature := '';
      LEpOnly := True;
      Continue;
    end;
    LEq := Pos('=', LLine);
    if LEq = 0 then
      Continue;
    LKey := LowerCase(Trim(Copy(LLine, 1, LEq - 1)));
    LValue := Trim(Copy(LLine, LEq + 1, MaxInt));
    if LKey = 'signature' then
      LSignature := LValue
    else if LKey = 'ep_only' then
      LEpOnly := SameText(LValue, 'true');
  end;
  AddPeidBlock(LName, LSignature, LEpOnly, AList);
end;

function IsPeidFormat(const ALines: TStringList): Boolean;
var
  I: Integer;
  LLine: string;
begin
  for I := 0 to ALines.Count - 1 do
  begin
    LLine := Trim(ALines[I]);
    if (LLine = '') or (LLine[1] = ';') then
      Continue;
    Exit(LLine[1] = '[');
  end;
  Result := False;
end;

function LoadPackerSignatures(const AFileName: string): TPackerSignatures;
var
  LFile, LBlock: TStringList;
  LList: TList<TPackerSignature>;
  I: Integer;
begin
  SetLength(Result, 0);
  if (AFileName = '') or not FileExists(AFileName) then
    Exit;
  if SameText(ExtractFileExt(AFileName), '.json') then
  begin
    LList := TList<TPackerSignature>.Create;
    try
      LoadJsonSignatures(TFile.ReadAllText(AFileName, TEncoding.UTF8), LList);
      Result := LList.ToArray;
    finally
      LList.Free;
    end;
    Exit;
  end;
  LFile := TStringList.Create;
  LBlock := TStringList.Create;
  LList := TList<TPackerSignature>.Create;
  try
    LFile.LoadFromFile(AFileName);
    if IsPeidFormat(LFile) then
    begin
      LoadPeidLines(LFile, LList);
      Result := LList.ToArray;
      Exit;
    end;
    for I := 0 to LFile.Count - 1 do
      if Trim(LFile[I]) = '' then
      begin
        AddBlock(LBlock, LList);
        LBlock.Clear;
      end
      else
        LBlock.Add(LFile[I]);
    AddBlock(LBlock, LList);
    Result := LList.ToArray;
  finally
    LList.Free;
    LBlock.Free;
    LFile.Free;
  end;
end;

type
  TSectionMark = record
    Name: string;
    Packer: string;
  end;

const
  // Section names the packers and protectors create; the old byte signatures know few current versions.
  SectionMarks: array[0..30] of TSectionMark = (
    (Name: 'UPX0'; Packer: 'UPX'), (Name: 'UPX1'; Packer: 'UPX'), (Name: 'UPX2'; Packer: 'UPX'),
    (Name: '.aspack'; Packer: 'ASPack'), (Name: '.adata'; Packer: 'ASPack'),
    (Name: '.MPRESS1'; Packer: 'MPRESS'), (Name: '.MPRESS2'; Packer: 'MPRESS'),
    (Name: '.petite'; Packer: 'Petite'), (Name: '.themida'; Packer: 'Themida / WinLicense'),
    (Name: '.winlice'; Packer: 'Themida / WinLicense'), (Name: '.vmp0'; Packer: 'VMProtect'),
    (Name: '.vmp1'; Packer: 'VMProtect'), (Name: '.vmp2'; Packer: 'VMProtect'),
    (Name: '.enigma1'; Packer: 'Enigma Protector'), (Name: '.enigma2'; Packer: 'Enigma Protector'),
    (Name: '.nsp0'; Packer: 'NsPack'), (Name: '.nsp1'; Packer: 'NsPack'), (Name: '.nsp2'; Packer: 'NsPack'),
    (Name: 'pec1'; Packer: 'PECompact'), (Name: 'pec2'; Packer: 'PECompact'), (Name: 'PEC2TO'; Packer: 'PECompact'),
    (Name: '.yP'; Packer: 'Y0da Protector'), (Name: '.y0da'; Packer: 'Y0da Protector'),
    (Name: '.RLPack'; Packer: 'RLPack'), (Name: '.svkp'; Packer: 'SVKP'), (Name: '.perplex'; Packer: 'Perplex'),
    (Name: 'MEW'; Packer: 'MEW'), (Name: 'FSG!'; Packer: 'FSG'), (Name: '.neolite'; Packer: 'NeoLite'),
    (Name: '.pklstb'; Packer: 'PKLite'), (Name: '.packed'; Packer: 'unknown packer (section .packed)'));

function DetectPackersByStructure(const ASectionNames: TArray<string>; const ABytes: TBytes): TArray<string>;
var
  LList: TStringList;
  LName: string;
  I, J: Integer;
begin
  LList := TStringList.Create;
  try
    for LName in ASectionNames do
      for I := 0 to High(SectionMarks) do
        if SameText(LName, SectionMarks[I].Name) and (LList.IndexOf(SectionMarks[I].Packer) < 0) then
          LList.Add(SectionMarks[I].Packer);
    // the header UPX writes into the packed file
    if LList.IndexOf('UPX') < 0 then
      for I := 0 to Min(Length(ABytes), 1024 * 1024) - 4 do
        if (ABytes[I] = Ord('U')) and (ABytes[I + 1] = Ord('P')) and (ABytes[I + 2] = Ord('X')) and
          (ABytes[I + 3] = Ord('!')) then
        begin
          LList.Add('UPX');
          Break;
        end;
    SetLength(Result, LList.Count);
    for J := 0 to LList.Count - 1 do
      Result[J] := LList[J];
  finally
    LList.Free;
  end;
end;

function IsCompilerName(const AName: string): Boolean;
const
  Marks: array[0..27] of string = ('Visual C++', 'Visual Basic', 'Visual Studio', 'Microsoft Linker', 'Delphi',
    'Borland', 'Free Pascal', 'MinGW', 'GCC', 'Watcom', 'Dev-C++', 'LCC', 'Turbo', 'Masm', 'MASM', 'Cygwin',
    'Pelles', 'PureBasic', 'FASM', 'NASM', 'Lazarus', 'Digital Mars', 'Intel C++', 'Metrowerks', 'Qt ', 'Clang',
    'Rust', 'Go ');
var
  I: Integer;
begin
  for I := 0 to High(Marks) do
    if Pos(Marks[I], AName) > 0 then
      Exit(True);
  Result := GCompilerNames.IndexOf(AName) >= 0;
end;

function LoadAllPackerSignatures: TPackerSignatures;
const
  Names: array[0..2] of string = ('packers.json', 'SIG.txt', 'userdb.txt');
var
  LDir, LName, LFolder, LPath: string;
  LDirs: TArray<string>;
  LLoaded: TStringList;
  LAll: TList<TPackerSignature>;
  LPart: TPackerSignatures;
begin
  LDir := ModuleDir;
  LDirs := [LDir, TPath.Combine(LDir, 'data'), TPath.GetFullPath(TPath.Combine(LDir, '..\..\..\data')),
    DataFolder];
  LLoaded := TStringList.Create;
  LAll := TList<TPackerSignature>.Create;
  try
    LLoaded.CaseSensitive := False;
    for LName in Names do
      for LFolder in LDirs do
      begin
        LPath := TPath.Combine(LFolder, LName);
        if FileExists(LPath) and (LLoaded.IndexOf(LPath) < 0) then
        begin
          LLoaded.Add(LPath);
          LPart := LoadPackerSignatures(LPath);
          LAll.AddRange(LPart);
        end;
      end;
    Result := LAll.ToArray;
  finally
    LAll.Free;
    LLoaded.Free;
  end;
end;


procedure AddOnce(const AResult: TStrings; const AName: string);
begin
  if AResult.IndexOf(AName) < 0 then
    AResult.Add(AName);
end;

// A signature with few fixed bytes matches many unrelated programs: its name carries a note.
function ConfidentName(const ASignature: TPackerSignature): string;
const
  StrongFixedBytes = 10;
var
  I, LFixed: Integer;
begin
  LFixed := 0;
  for I := 0 to High(ASignature.Pattern) do
    if not ASignature.Wildcard[I] then
      Inc(LFixed);
  if LFixed >= StrongFixedBytes then
    Result := ASignature.Name
  else
    Result := ASignature.Name + ' (weak match, ' + IntToStr(LFixed) + ' fixed bytes)';
end;

procedure MatchPackers(const ASignatures: TPackerSignatures; const ABytes: TBytes;
  const AEntryOffset: Int64; const AResult: TStrings);
const
  ScanBefore = 4096;
  ScanAfter = 256 * 1024;
var
  LSignature: TPackerSignature;
  I, LFirst: Integer;
  LMatch: Boolean;
  LPos, LFrom, LTo: Int64;
begin
  if (AEntryOffset < 0) or (AEntryOffset >= Length(ABytes)) then
    Exit;
  LFrom := Max(Int64(0), AEntryOffset - ScanBefore);
  LTo := Min(Int64(Length(ABytes)), AEntryOffset + ScanAfter);
  for LSignature in ASignatures do
  begin
    if Length(LSignature.Pattern) = 0 then
      Continue;
    if LSignature.EpOnly then
    begin
      if AEntryOffset + Length(LSignature.Pattern) > Length(ABytes) then
        Continue;
      LMatch := True;
      for I := 0 to High(LSignature.Pattern) do
        if (not LSignature.Wildcard[I]) and (ABytes[AEntryOffset + I] <> LSignature.Pattern[I]) then
        begin
          LMatch := False;
          Break;
        end;
      if LMatch then
        AddOnce(AResult, ConfidentName(LSignature));
      Continue;
    end;
    // anywhere near the entry point; short patterns and patterns without a fixed byte would match everywhere
    LFirst := -1;
    for I := 0 to High(LSignature.Pattern) do
      if not LSignature.Wildcard[I] then
      begin
        LFirst := I;
        Break;
      end;
    if (LFirst < 0) or (Length(LSignature.Pattern) < 8) then
      Continue;
    LPos := LFrom;
    while LPos + Length(LSignature.Pattern) <= LTo do
    begin
      if ABytes[LPos + LFirst] = LSignature.Pattern[LFirst] then
      begin
        LMatch := True;
        for I := 0 to High(LSignature.Pattern) do
          if (not LSignature.Wildcard[I]) and (ABytes[LPos + I] <> LSignature.Pattern[I]) then
          begin
            LMatch := False;
            Break;
          end;
        if LMatch then
        begin
          AddOnce(AResult, ConfidentName(LSignature));
          Break;
        end;
      end;
      Inc(LPos);
    end;
  end;
end;

initialization
  GCompilerNames := TStringList.Create;
  GCompilerNames.CaseSensitive := False;

finalization
  GCompilerNames.Free;

end.
