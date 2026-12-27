// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Pe;

{$B-}

interface

uses
  System.SysUtils, System.Generics.Collections, NativeLens.PeImportEdit;

const
  RestoreMaxImage = 64 * 1024 * 1024;
  RestoreMaxImports = 16384;
  RestoreMaxModules = 128;

type
  ERestore = class(Exception);
  TExportKind = (ekMissing, ekPresent, ekForwarded);
  TRestorePe = class
  private
    FNames: TDictionary<string, TExportKind>;
    FOrdinals: TDictionary<Cardinal, TExportKind>;
    FForwardNames: TDictionary<string, string>;
    FForwardOrdinals: TDictionary<Cardinal, string>;
    FIatBases: TArray<Cardinal>;
  public
    Machine: Word;
    Is64, IsDll, HasDelay, HasResources, HasSignature, HasBound: Boolean;
    PeOffset: Cardinal;
    Imports: TArray<TImportEntry>;
    // delay-load imports by name (empty when there are none)
    DelayImports: TArray<TDelayImportEntry>;
    constructor Create(const AImage: TBytes);
    destructor Destroy; override;
    function ExportKind(const AName: string): TExportKind;
    function ForwarderTarget(const AName: string): string;
    function IatRva(ADescriptor, AThunk: Integer): Cardinal;
  end;

function ReadRestoreFile(const APath: string; AMax: Int64 = RestoreMaxImage): TBytes;
function ValidDllName(const AName: string): Boolean;
function RestoreMachineName(AMachine: Word): string;
function RestoreHash(const AImage: TBytes): string;
procedure WriteRestoreNew(const APath: string; const ABytes: TBytes);
procedure ValidateRestoreJson(const AText: string);

implementation

uses
  Winapi.Windows, System.Classes, System.Hash, NativeLens.PeLayout;

// Only ordinary drive-letter paths are accepted. Do not open device names,
// alternate data streams, UNC paths or extended namespace paths via the tool.
function OrdinaryPath(const APath: string): string;
var
  LPart, LBase: string;
  LParts: TArray<string>;
  I: Integer;
begin
  if (Trim(APath) = '') or (Pos(#0, APath) <> 0) then raise ERestore.Create('File path is required');
  Result := ExpandFileName(APath);
  if (Length(Result) < 4) or not CharInSet(Result[1], ['A'..'Z', 'a'..'z']) or
    (Copy(Result, 2, 2) <> ':\') or (Pos(':', Copy(Result, 3, MaxInt)) <> 0) then
    raise ERestore.Create('Use an ordinary drive-letter file path');
  LParts := Copy(Result, 4, MaxInt).Split(['\']);
  for LPart in LParts do
  begin
    LBase := UpperCase(LPart);
    I := Pos('.', LBase);
    if I > 0 then LBase := Trim(Copy(LBase, 1, I - 1));
    if (LPart = '') or (LPart <> Trim(LPart)) or LPart.EndsWith('.') or
      (LBase = 'CON') or (LBase = 'PRN') or (LBase = 'AUX') or (LBase = 'NUL') or
      ((Length(LBase) = 4) and ((Copy(LBase, 1, 3) = 'COM') or (Copy(LBase, 1, 3) = 'LPT'))) then
      raise ERestore.Create('Unsupported path component');
  end;
end;

function ReadRestoreFile(const APath: string; AMax: Int64): TBytes;
var
  LStream: TFileStream;
  LSize: Int64;
begin
  LStream := TFileStream.Create(OrdinaryPath(APath), fmOpenRead or fmShareDenyWrite);
  try
    LSize := LStream.Size;
    if (LSize < 0) or (LSize > AMax) then
      raise ERestore.CreateFmt('File exceeds the %d byte limit: %s', [AMax, APath]);
    SetLength(Result, Integer(LSize));
    if LSize > 0 then LStream.ReadBuffer(Result[0], Integer(LSize));
  finally
    LStream.Free;
  end;
end;

function ValidDllName(const AName: string): Boolean;
var
  C: Char;
  LBase: string;
begin
  Result := False;
  if (Length(AName) < 5) or (Length(AName) > 255) then Exit;
  if not (SameText(ExtractFileExt(AName), '.dll') or SameText(ExtractFileExt(AName), '.bpl') or
    SameText(ExtractFileExt(AName), '.ocx') or SameText(ExtractFileExt(AName), '.drv')) then Exit;
  for C in AName do
    if not CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_', '-', '.']) then Exit;
  LBase := UpperCase(Copy(AName, 1, Pos('.', AName) - 1));
  if (LBase = '') or (LBase = 'CON') or (LBase = 'PRN') or (LBase = 'AUX') or (LBase = 'NUL') or
    ((Length(LBase) = 4) and ((Copy(LBase, 1, 3) = 'COM') or (Copy(LBase, 1, 3) = 'LPT')) and CharInSet(LBase[4], ['0'..'9'])) then Exit;
  Result := True;
end;

function RestoreMachineName(AMachine: Word): string;
begin
  case AMachine of
    $014C: Result := 'x86';
    $8664: Result := 'x64';
    $AA64: Result := 'ARM64';
  else
    Result := Format('0x%.4x', [AMachine]);
  end;
end;

function RestoreHash(const AImage: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  if Length(AImage) > 0 then LHash.Update(AImage, Length(AImage));
  Result := LowerCase(LHash.HashAsString);
end;

procedure WriteRestoreNew(const APath: string; const ABytes: TBytes);
var
  LPath, LTemp: string;
  LGuid: TGUID;
  LHandle: THandle;
  LWritten: DWORD;
begin
  if Trim(APath) = '' then raise ERestore.Create('Output path is required');
  LPath := OrdinaryPath(APath);
  if FileExists(LPath) or DirectoryExists(LPath) then raise ERestore.Create('Output already exists; choose a new file');
  if CreateGUID(LGuid) <> 0 then raise ERestore.Create('Cannot create a temporary name');
  LTemp := LPath + '.' + GUIDToString(LGuid) + '.tmp';
  LHandle := CreateFile(PChar(LTemp), GENERIC_WRITE, 0, nil, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
  if LHandle = INVALID_HANDLE_VALUE then RaiseLastOSError;
  try
    try
      if Length(ABytes) > 0 then
      begin
        if not WriteFile(LHandle, ABytes[0], DWORD(Length(ABytes)), LWritten, nil) then RaiseLastOSError;
        if LWritten <> DWORD(Length(ABytes)) then raise ERestore.Create('Short write');
      end;
      if not FlushFileBuffers(LHandle) then RaiseLastOSError;
    finally
      CloseHandle(LHandle);
    end;
    // No MOVEFILE_REPLACE_EXISTING: a concurrent creator wins, including aliases of the source.
    if not MoveFileEx(PChar(LTemp), PChar(LPath), MOVEFILE_WRITE_THROUGH) then RaiseLastOSError;
    LTemp := '';
  finally
    if LTemp <> '' then DeleteFile(PChar(LTemp));
  end;
end;

procedure ValidateRestoreJson(const AText: string);
var
  C: Char;
  LDepth: Integer;
  LQuoted, LEscaped: Boolean;
begin
  LDepth := 0;
  LQuoted := False;
  LEscaped := False;
  for C in AText do
    if LQuoted then
    begin
      if LEscaped then LEscaped := False
      else if C = '\' then LEscaped := True
      else if C = '"' then LQuoted := False;
    end
    else if C = '"' then LQuoted := True
    else if CharInSet(C, ['{', '[']) then
    begin
      Inc(LDepth);
      if LDepth > 8 then raise ERestore.Create('JSON nesting limit reached');
    end
    else if CharInSet(C, ['}', ']']) then
    begin
      Dec(LDepth);
      if LDepth < 0 then raise ERestore.Create('Unbalanced JSON');
    end;
  if LQuoted or (LDepth <> 0) then raise ERestore.Create('Unterminated JSON');
end;

constructor TRestorePe.Create(const AImage: TBytes);
var
  LLayout: TLayout;
  LOpt, LDir, LOptEnd, LDesc, LSlot, LExp: Int64;
  LDirCount, LImpRva, LImpSize, LExpRva, LExpSize, LNameRva, LOft, LFirst, LCount, LNameCount, LBase,
    LFunctions, LNames, LIndexes, LRva, LIndex: Cardinal;
  LStep, I, J, LTotal, LNameBudget: Integer;
  LFlag, LValue, LPos: UInt64;
  LImport: TImportEntry;
  LEntries: TList<TImportEntry>;
  LSymbols: TList<string>;
  LName: string;
  LKind: TExportKind;
  LTerminated: Boolean;

  procedure Require(ACondition: Boolean; const AMessage: string);
  begin
    if not ACondition then raise ERestore.Create(AMessage);
  end;

  procedure Span(AOffset, ASize: Int64);
  begin
    Require((AOffset >= 0) and (ASize >= 0) and (AOffset <= Length(AImage)) and
      (ASize <= Int64(Length(AImage)) - AOffset), 'Truncated PE structure');
  end;

  function U16(AOffset: Int64): Word;
  begin
    Span(AOffset, 2);
    Move(AImage[AOffset], Result, 2);
  end;

  function U32(AOffset: Int64): Cardinal;
  begin
    Span(AOffset, 4);
    Move(AImage[AOffset], Result, 4);
  end;

  function Mapped(ARva: UInt64; ASize: Integer): Int64;
  begin
    Require((ARva > 0) and (ARva <= High(Cardinal)) and (ASize > 0) and
      (ARva + UInt64(ASize - 1) <= High(Cardinal)), 'Invalid RVA');
    Result := LayoutRvaToOffset(LLayout, ARva);
    Span(Result, ASize);
    Require(LayoutRvaToOffset(LLayout, ARva + UInt64(ASize - 1)) = Result + ASize - 1, 'Non-contiguous PE structure');
  end;

  function NameAt(ARva: UInt64): string;
  var
    K: Integer;
    LStart, LAt, LLimit: Int64;
    LSection: Integer;
  begin
    LStart := Mapped(ARva, 1);
    LSection := LayoutSectionOfRva(LLayout, ARva);
    if LSection >= 0 then
      LLimit := LLayout.Sections[LSection].MappedRawPointer + Int64(LLayout.Sections[LSection].MappedRawSize)
    else
      LLimit := LLayout.SizeOfHeaders;
    for K := 0 to 4095 do
    begin
      LAt := LStart + K;
      Require((LAt < LLimit) and (LAt < Length(AImage)), 'Unterminated PE name');
      Dec(LNameBudget);
      Require(LNameBudget >= 0, 'PE name budget reached');
      if AImage[LAt] = 0 then
      begin
        Require((K > 0) and (Mapped(ARva + UInt64(K), 1) = LAt) and
          (LayoutSectionOfRva(LLayout, ARva + UInt64(K)) = LSection), 'Empty or non-contiguous PE name');
        Exit(TEncoding.ASCII.GetString(AImage, Integer(LStart), K));
      end;
      Require((AImage[LAt] >= 33) and (AImage[LAt] <= 126), 'Non-ASCII PE name');
    end;
    raise ERestore.Create('Unterminated PE name');
  end;

  function DirectoryRva(AIndex: Integer): Cardinal;
  begin
    Result := 0;
    if Cardinal(AIndex) < LDirCount then Result := U32(LDir + AIndex * 8);
  end;

  function DirectorySize(AIndex: Integer): Cardinal;
  begin
    Result := 0;
    if Cardinal(AIndex) < LDirCount then Result := U32(LDir + AIndex * 8 + 4);
  end;

begin
  inherited Create;
  FNames := TDictionary<string, TExportKind>.Create;
  FOrdinals := TDictionary<Cardinal, TExportKind>.Create;
  FForwardNames := TDictionary<string, string>.Create;
  FForwardOrdinals := TDictionary<Cardinal, string>.Create;
  LNameBudget := 2 * 1024 * 1024;
  Require((Length(AImage) >= 64) and (Length(AImage) <= RestoreMaxImage), 'Unsupported image size');
  Require(U16(0) = $5A4D, 'Not an MZ image');
  PeOffset := U32($3C);
  Require((PeOffset >= 64) and (U32(PeOffset) = $4550), 'Not a PE image');
  Require((U16(Int64(PeOffset) + 6) > 0) and (U16(Int64(PeOffset) + 6) <= 96), 'Unsupported section count');
  Machine := U16(Int64(PeOffset) + 4);
  IsDll := (U16(Int64(PeOffset) + 22) and $2000) <> 0;
  LOpt := Int64(PeOffset) + 24;
  LOptEnd := LOpt + U16(Int64(PeOffset) + 20);
  Span(LOpt, LOptEnd - LOpt);
  case U16(LOpt) of
    $10B: begin Is64 := False; LDir := LOpt + 96; LStep := 4; LFlag := $80000000; end;
    $20B: begin Is64 := True; LDir := LOpt + 112; LStep := 8; LFlag := UInt64($8000000000000000); end;
  else
    raise ERestore.Create('Unsupported optional header');
  end;
  // Keep the shared section writer away from pathological alignments and sizes.
  Require((U32(LOpt + 36) >= $200) and (U32(LOpt + 36) <= $10000) and
    ((U32(LOpt + 36) and (U32(LOpt + 36) - 1)) = 0), 'Unsupported file alignment');
  Require((U32(LOpt + 32) >= U32(LOpt + 36)) and (U32(LOpt + 32) <= $100000) and
    ((U32(LOpt + 32) and (U32(LOpt + 32) - 1)) = 0), 'Unsupported section alignment');
  Require(LDir <= LOptEnd, 'Truncated optional header');
  Require(((Machine = $014C) and not Is64) or ((Machine = $8664) and Is64), 'Only x86 and x64 PE images are supported');
  LDirCount := U32(LDir - 4);
  Require(UInt64(LDirCount) * 8 <= UInt64(LOptEnd - LDir), 'Truncated directory table');
  Require(LayoutFromImage(AImage, LLayout), 'Cannot read PE layout');
  HasDelay := DirectoryRva(13) <> 0;
  DelayImports := ReadDelayImports(AImage);
  HasSignature := DirectoryRva(4) <> 0;
  HasBound := DirectoryRva(11) <> 0;
  HasResources := DirectoryRva(2) <> 0; // resource directory present; not proof of an RT_MANIFEST
  LImpRva := DirectoryRva(1);
  LImpSize := DirectorySize(1);
  if LImpRva <> 0 then
  begin
    SetLength(FIatBases, 1024);
    LEntries := TList<TImportEntry>.Create;
    try
      LSymbols := TList<string>.Create;
      try
        LTerminated := False;
        LTotal := 0;
        for I := 0 to 1023 do
        begin
          LPos := UInt64(I) * 20;
          Require(LPos + 20 <= LImpSize, 'Import directory has no terminator within its declared size');
          LDesc := Mapped(UInt64(LImpRva) + LPos, 20);
          LOft := U32(LDesc);
          LNameRva := U32(LDesc + 12);
          LFirst := U32(LDesc + 16);
          if (LOft = 0) and (LNameRva = 0) and (LFirst = 0) and (U32(LDesc + 4) = 0) and (U32(LDesc + 8) = 0) then
          begin
            LTerminated := True;
            Break;
          end;
          if U32(LDesc + 4) <> 0 then HasBound := True;
          LImport := Default(TImportEntry);
          LImport.Dll := NameAt(LNameRva);
          if LOft = 0 then LOft := LFirst;
          LSymbols.Clear;
          LIndex := 0;
          while True do
          begin
            LSlot := Mapped(UInt64(LOft) + UInt64(LIndex) * Cardinal(LStep), LStep);
            LValue := 0;
            Move(AImage[LSlot], LValue, LStep);
            if LValue = 0 then Break;
            Require((LTotal < RestoreMaxImports) and (LIndex < 8192), 'Import symbol limit reached');
            // Validate that the matching IAT slot exists, without interpreting a bound address.
            Mapped(UInt64(LFirst) + UInt64(LIndex) * Cardinal(LStep), LStep);
            if (LValue and LFlag) <> 0 then
            begin
              Require((LValue and not (LFlag or UInt64($FFFF))) = 0, 'Invalid ordinal thunk');
              LSymbols.Add('#' + IntToStr(LValue and $FFFF));
            end
            else
            begin
              Require(LValue <= High(Cardinal) - 2, 'Invalid name thunk (possibly bound)');
              Mapped(LValue, 2);
              LSymbols.Add(NameAt(LValue + 2));
            end;
            Inc(LIndex);
            Inc(LTotal);
          end;
          FIatBases[LEntries.Count] := LFirst;
          LImport.Functions := LSymbols.ToArray;
          LEntries.Add(LImport);
        end;
        Require(LTerminated, 'Import descriptor limit reached');
        Imports := LEntries.ToArray;
        SetLength(FIatBases, Length(Imports));
      finally
        LSymbols.Free;
      end;
    finally
      LEntries.Free;
    end;
  end;
  LExpRva := DirectoryRva(0);
  LExpSize := DirectorySize(0);
  if LExpRva = 0 then Exit;
  Require(LExpSize >= 40, 'Truncated export directory');
  LExp := Mapped(LExpRva, 40);
  LBase := U32(LExp + 16);
  LCount := U32(LExp + 20);
  LNameCount := U32(LExp + 24);
  LFunctions := U32(LExp + 28);
  LNames := U32(LExp + 32);
  LIndexes := U32(LExp + 36);
  Require((LCount <= 65536) and (LNameCount <= 65536) and (UInt64(LBase) + LCount <= UInt64(High(Cardinal)) + 1), 'Export limit reached');
  for I := 0 to Integer(LCount) - 1 do
  begin
    LRva := U32(Mapped(UInt64(LFunctions) + UInt64(I) * 4, 4));
    if LRva = 0 then Continue; // holes are not exports
    if (LRva >= LExpRva) and (UInt64(LRva) < UInt64(LExpRva) + LExpSize) then
    begin
      LKind := ekForwarded;
      LName := NameAt(LRva);
      Require(UInt64(LRva) + UInt64(Length(LName)) < UInt64(LExpRva) + LExpSize, 'Forwarder outside export directory');
      FForwardOrdinals.Add(LBase + Cardinal(I), LName);
    end
    else
    begin
      Require((LLayout.SizeOfImage <> 0) and (LRva < LLayout.SizeOfImage), 'Export RVA outside image');
      LKind := ekPresent;
    end;
    FOrdinals.Add(LBase + Cardinal(I), LKind);
  end;
  for J := 0 to Integer(LNameCount) - 1 do
  begin
    LName := NameAt(U32(Mapped(UInt64(LNames) + UInt64(J) * 4, 4)));
    LIndex := U16(Mapped(UInt64(LIndexes) + UInt64(J) * 2, 2));
    Require(LIndex < LCount, 'Export name has invalid ordinal index');
    Require(FOrdinals.TryGetValue(LBase + LIndex, LKind), 'Export name refers to an empty slot');
    Require(not FNames.ContainsKey(LName), 'Duplicate export name');
    FNames.Add(LName, LKind);
    if LKind = ekForwarded then FForwardNames.Add(LName, FForwardOrdinals[LBase + LIndex]);
  end;
end;

destructor TRestorePe.Destroy;
begin
  FForwardNames.Free;
  FForwardOrdinals.Free;
  FOrdinals.Free;
  FNames.Free;
  inherited;
end;

function TRestorePe.ExportKind(const AName: string): TExportKind;
var
  LOrdinal: UInt64;
begin
  Result := ekMissing;
  if AName.StartsWith('#') then
  begin
    if TryStrToUInt64(Copy(AName, 2, MaxInt), LOrdinal) and (LOrdinal <= High(Cardinal)) then
      FOrdinals.TryGetValue(Cardinal(LOrdinal), Result);
  end
  else FNames.TryGetValue(AName, Result);
end;

function TRestorePe.ForwarderTarget(const AName: string): string;
var N: UInt64;
begin
  Result := '';
  if AName.StartsWith('#') then
  begin
    if TryStrToUInt64(Copy(AName, 2, MaxInt), N) and (N <= High(Cardinal)) then
      FForwardOrdinals.TryGetValue(Cardinal(N), Result);
  end
  else FForwardNames.TryGetValue(AName, Result);
end;

function TRestorePe.IatRva(ADescriptor, AThunk: Integer): Cardinal;
var N: UInt64; W: Integer;
begin
  Result := 0;
  if HasBound or (ADescriptor < 0) or (ADescriptor >= Length(Imports)) or (AThunk < 0) or
    (AThunk >= Length(Imports[ADescriptor].Functions)) then Exit;
  if Is64 then W := 8 else W := 4;
  N := UInt64(FIatBases[ADescriptor]) + UInt64(AThunk) * Cardinal(W);
  if N <= High(Cardinal) then Result := Cardinal(N);
end;

end.
