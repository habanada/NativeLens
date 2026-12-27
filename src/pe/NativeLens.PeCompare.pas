// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeCompare;

// Compares the PE file on disk with its image in memory. Bytes the loader
// legitimately changes (relocations, import address tables, the security
// cookie, the image base field) are masked out, so what remains is code or
// data that was patched, replaced or hollowed out.

interface

uses
  System.SysUtils, System.Math, System.Generics.Collections,
  NativeLens.PeTree;

type
  TPeDiffClass = (pdHeader, pdCode, pdReadOnlyData, pdWritableData);

  TPeDiff = record
    Rva: Cardinal;
    Size: Cardinal;
    Section: string;
    DiffClass: TPeDiffClass;
    Severity: TPeSeverity;
    Text: string;
  end;

  TPeCompareResult = record
    Diffs: TArray<TPeDiff>;
    HeaderBytes: Int64;
    CodeBytes: Int64;
    ReadOnlyBytes: Int64;
    WritableBytes: Int64;
    Truncated: Boolean;
    Verdict: string;
    VerdictSeverity: TPeSeverity;
  end;

function ComparePeImages(const ADisk, AMemory: TPeModel): TPeCompareResult;
// Two files: differing header and directory fields, and the raw bytes of sections with the same name.
// Offsets in the result are file offsets of the first file.
function ComparePeFiles(const AFirst, ASecond: TPeModel): TPeCompareResult;

implementation

const
  MaxDiffs = 2000;
  MergeGap = 16;
  CodeFlag = $20000000;
  WriteFlag = $80000000;

function ReadU16(const ABytes: TBytes; const AOffset: Int64): Word;
begin
  if (AOffset >= 0) and (AOffset + 2 <= Length(ABytes)) then
    Result := PWord(@ABytes[AOffset])^
  else
    Result := 0;
end;

function ReadU32(const ABytes: TBytes; const AOffset: Int64): Cardinal;
begin
  if (AOffset >= 0) and (AOffset + 4 <= Length(ABytes)) then
    Result := PCardinal(@ABytes[AOffset])^
  else
    Result := 0;
end;

function ReadU64(const ABytes: TBytes; const AOffset: Int64): UInt64;
begin
  if (AOffset >= 0) and (AOffset + 8 <= Length(ABytes)) then
    Result := PUInt64(@ABytes[AOffset])^
  else
    Result := 0;
end;

procedure MaskRange(var AMask: TBytes; const ARva: UInt64; const ALength: UInt64);
var
  I: UInt64;
begin
  if (ALength = 0) or (ARva >= UInt64(Length(AMask))) then
    Exit;
  for I := 0 to ALength - 1 do
    if ARva + I < UInt64(Length(AMask)) then
      AMask[ARva + I] := 1;
end;

// The address table a thunk array describes: entries up to the terminating zero.
procedure MaskThunks(const ADisk: TPeModel; var AMask: TBytes; const ARva: Cardinal);
var
  LOffset: Int64;
  LStep, LCount: Integer;
  LEntry: UInt64;
begin
  if ARva = 0 then
    Exit;
  LOffset := ADisk.RvaToOffset(ARva);
  if LOffset < 0 then
    Exit;
  if ADisk.Is64 then LStep := 8 else LStep := 4;
  LCount := 0;
  while LCount < 65536 do
  begin
    if ADisk.Is64 then LEntry := ReadU64(ADisk.Bytes, LOffset + Int64(LCount) * LStep)
    else LEntry := ReadU32(ADisk.Bytes, LOffset + Int64(LCount) * LStep);
    if LEntry = 0 then
      Break;
    Inc(LCount);
  end;
  MaskRange(AMask, ARva, UInt64(LCount + 1) * UInt64(LStep));
end;

procedure BuildMask(const ADisk: TPeModel; var AMask: TBytes);
var
  LOffset, LBlock, LEnd, LEntry: Int64;
  LPage, LSize: Cardinal;
  I, LCount: Integer;
  LWord: Word;
  LType: Integer;
  LRva, LConfig: Int64;
  LCookie: UInt64;
  LOpt: Int64;
begin
  // The loader rewrites the ImageBase field of the optional header.
  LOpt := ADisk.PeOffset + 24;
  if ADisk.Is64 then
    MaskRange(AMask, LOpt + 24, 8)
  else
    MaskRange(AMask, LOpt + 28, 4);
  // Relocations
  if (ADisk.DirCount > 5) and (ADisk.DirRva[5] <> 0) then
  begin
    LOffset := ADisk.RvaToOffset(ADisk.DirRva[5]);
    if LOffset >= 0 then
    begin
      LBlock := LOffset;
      LEnd := LOffset + ADisk.DirSize[5];
      while (LBlock + 8 <= LEnd) and (LBlock + 8 <= Length(ADisk.Bytes)) do
      begin
        LPage := ReadU32(ADisk.Bytes, LBlock);
        LSize := ReadU32(ADisk.Bytes, LBlock + 4);
        if (LSize < 8) or (LBlock + LSize > LEnd) then
          Break;
        LCount := (LSize - 8) div 2;
        for I := 0 to LCount - 1 do
        begin
          LEntry := LBlock + 8 + Int64(I) * 2;
          LWord := ReadU16(ADisk.Bytes, LEntry);
          LType := LWord shr 12;
          LRva := Int64(LPage) + (LWord and $FFF);
          case LType of
            1, 2: MaskRange(AMask, LRva, 2);
            3: MaskRange(AMask, LRva, 4);
            10: MaskRange(AMask, LRva, 8);
          end;
        end;
        Inc(LBlock, LSize);
      end;
    end;
  end;
  // IAT directory and the first-thunk arrays of every import descriptor
  if (ADisk.DirCount > 12) and (ADisk.DirRva[12] <> 0) then
    MaskRange(AMask, ADisk.DirRva[12], ADisk.DirSize[12]);
  if (ADisk.DirCount > 1) and (ADisk.DirRva[1] <> 0) then
  begin
    LOffset := ADisk.RvaToOffset(ADisk.DirRva[1]);
    if LOffset >= 0 then
      for I := 0 to 511 do
      begin
        LBlock := LOffset + Int64(I) * 20;
        if (LBlock + 20 > Length(ADisk.Bytes)) or (ReadU32(ADisk.Bytes, LBlock + 12) = 0) then
          Break;
        MaskThunks(ADisk, AMask, ReadU32(ADisk.Bytes, LBlock + 16));
      end;
  end;
  if (ADisk.DirCount > 13) and (ADisk.DirRva[13] <> 0) then
  begin
    LOffset := ADisk.RvaToOffset(ADisk.DirRva[13]);
    if LOffset >= 0 then
      for I := 0 to 255 do
      begin
        LBlock := LOffset + Int64(I) * 32;
        if (LBlock + 32 > Length(ADisk.Bytes)) or (ReadU32(ADisk.Bytes, LBlock + 4) = 0) then
          Break;
        MaskThunks(ADisk, AMask, ReadU32(ADisk.Bytes, LBlock + 12));
      end;
  end;
  // The security cookie gets a random value at load time.
  if (ADisk.DirCount > 10) and (ADisk.DirRva[10] <> 0) then
  begin
    LConfig := ADisk.RvaToOffset(ADisk.DirRva[10]);
    if LConfig >= 0 then
    begin
      if ADisk.Is64 then
        LCookie := ReadU64(ADisk.Bytes, LConfig + 88)
      else
        LCookie := ReadU32(ADisk.Bytes, LConfig + 60);
      if (LCookie > ADisk.ImageBase) and (LCookie - ADisk.ImageBase < Length(AMask)) then
        MaskRange(AMask, LCookie - ADisk.ImageBase, IfThen(ADisk.Is64, 8, 4));
    end;
  end;
end;

function IsZero(const ABytes: TBytes; const AOffset: Int64; const ALength: Int64): Boolean;
var
  I: Int64;
begin
  for I := 0 to ALength - 1 do
    if ABytes[AOffset + I] <> 0 then
      Exit(False);
  Result := True;
end;

// Compares AMemory[ARvaStart ..] with ADisk[AFileStart ..] and appends merged runs.
procedure CompareRange(const ADisk, AMemory: TPeModel; const AMask: TBytes; const ARvaStart: Cardinal;
  const AFileStart: Int64; const ALength: Cardinal; const ASection: string;
  const AClass: TPeDiffClass; const ASeverity: TPeSeverity; var AResult: TPeCompareResult;
  var ADiffTotal: Int64);
var
  I: Cardinal;
  LRunStart, LRunEnd: Int64;
  LMemoryPos: Int64;

  procedure Flush;
  var
    LDiff: TPeDiff;
    LLength: Int64;
  begin
    if LRunStart < 0 then
      Exit;
    LLength := LRunEnd - LRunStart + 1;
    if Length(AResult.Diffs) >= MaxDiffs then
    begin
      AResult.Truncated := True;
      LRunStart := -1;
      Exit;
    end;
    LDiff.Rva := Cardinal(LRunStart);
    LDiff.Size := Cardinal(LLength);
    LDiff.Section := ASection;
    LDiff.DiffClass := AClass;
    LDiff.Severity := ASeverity;
    if not AMemory.Mapped then
      LDiff.Text := 'bytes differ between the two files'
    else if IsZero(AMemory.Bytes, LRunStart, LLength) then
      LDiff.Text := 'zeroed in memory (or the pages are not readable)'
    else
      case AClass of
        pdHeader: LDiff.Text := 'header bytes differ from the file';
        pdCode: LDiff.Text := 'executable bytes differ from the file (patch, hook or replaced code)';
        pdReadOnlyData: LDiff.Text := 'read-only data differs from the file';
        pdWritableData: LDiff.Text := 'writable data changed at run time';
      end;
    SetLength(AResult.Diffs, Length(AResult.Diffs) + 1);
    AResult.Diffs[High(AResult.Diffs)] := LDiff;
    LRunStart := -1;
  end;

begin
  if ALength = 0 then
    Exit;
  LRunStart := -1;
  LRunEnd := -1;
  for I := 0 to ALength - 1 do
  begin
    LMemoryPos := Int64(ARvaStart) + I;
    if (LMemoryPos >= Length(AMemory.Bytes)) or (AFileStart + I >= Length(ADisk.Bytes)) then
      Break;
    if (AMask[LMemoryPos] = 0) and (AMemory.Bytes[LMemoryPos] <> ADisk.Bytes[AFileStart + I]) then
    begin
      Inc(ADiffTotal);
      if (LRunStart >= 0) and (LMemoryPos - LRunEnd <= MergeGap) then
        LRunEnd := LMemoryPos
      else
      begin
        Flush;
        LRunStart := LMemoryPos;
        LRunEnd := LMemoryPos;
      end;
    end;
  end;
  Flush;
end;

procedure DiffNodes(const AFirst, ASecond: TPeNode; const APath: string; const AList: TList<TPeDiff>);
var
  LUsedFields: TDictionary<string, Integer>;
  LUsedChildren: TList<Integer>;
  LSecondByName: TDictionary<string, TList<Integer>>;
  LField, LOther: TPeField;
  LDiff: TPeDiff;
  I, J, LCount: Integer;
  LKey: string;
  LNames: TList<Integer>;
  LChild: TPeNode;
  LFound: Boolean;

  function MakeDiff(const AText: string; const AOffset: Int64; const ASize: Integer): TPeDiff;
  begin
    Result := Default(TPeDiff);
    if AOffset >= 0 then
      Result.Rva := Cardinal(AOffset);
    Result.Size := Cardinal(Max(0, ASize));
    Result.Section := APath;
    Result.DiffClass := pdHeader;
    Result.Severity := psInfo;
    Result.Text := AText;
  end;

begin
  if AList.Count >= MaxDiffs then
    Exit;
  LUsedFields := TDictionary<string, Integer>.Create;
  LUsedChildren := TList<Integer>.Create;
  LSecondByName := TDictionary<string, TList<Integer>>.Create;
  try
    // Fields are paired by name and occurrence.
    for I := 0 to AFirst.Fields.Count - 1 do
    begin
      LField := AFirst.Fields[I];
      if LField.Offset < 0 then
        Continue;
      LCount := 0;
      LUsedFields.TryGetValue(LField.Name, LCount);
      LUsedFields.AddOrSetValue(LField.Name, LCount + 1);
      LFound := False;
      for J := 0 to ASecond.Fields.Count - 1 do
      begin
        LOther := ASecond.Fields[J];
        if LOther.Name <> LField.Name then
          Continue;
        if LCount > 0 then
        begin
          Dec(LCount);
          Continue;
        end;
        LFound := True;
        if LOther.Value <> LField.Value then
          AList.Add(MakeDiff(Format('%s: %s in the first file, %s in the second', [LField.Name, LField.Value,
            LOther.Value]), LField.Offset, LField.Size));
        Break;
      end;
      if (not LFound) and (AList.Count < MaxDiffs) then
        AList.Add(MakeDiff(Format('%s exists only in the first file', [LField.Name]), LField.Offset, LField.Size));
    end;
    // Children are paired by title and occurrence.
    for I := 0 to ASecond.Children.Count - 1 do
    begin
      LKey := ASecond.Children[I].Title;
      if not LSecondByName.TryGetValue(LKey, LNames) then
      begin
        LNames := TList<Integer>.Create;
        LSecondByName.Add(LKey, LNames);
      end;
      LNames.Add(I);
    end;
    LUsedFields.Clear;
    for I := 0 to AFirst.Children.Count - 1 do
    begin
      LChild := AFirst.Children[I];
      LCount := 0;
      LUsedFields.TryGetValue(LChild.Title, LCount);
      LUsedFields.AddOrSetValue(LChild.Title, LCount + 1);
      if LSecondByName.TryGetValue(LChild.Title, LNames) and (LCount < LNames.Count) then
        DiffNodes(LChild, ASecond.Children[LNames[LCount]], APath + ' / ' + LChild.Title, AList)
      else if AList.Count < MaxDiffs then
      begin
        LDiff := MakeDiff(Format('%s exists only in the first file', [LChild.Title]), LChild.RangeOffset,
          Integer(Min(LChild.RangeSize, Int64(MaxInt))));
        LDiff.Section := APath;
        AList.Add(LDiff);
      end;
    end;
  finally
    for LNames in LSecondByName.Values do
      LNames.Free;
    LSecondByName.Free;
    LUsedChildren.Free;
    LUsedFields.Free;
  end;
end;

function ComparePeFiles(const AFirst, ASecond: TPeModel): TPeCompareResult;
var
  LList: TList<TPeDiff>;
  LMask: TBytes;
  I, J: Integer;
  LSection, LOther: TPeSection;
  LLength: Cardinal;
  LDiffBytes: Int64;
  LClass: TPeDiffClass;
  LSeverity: TPeSeverity;
begin
  Result := Default(TPeCompareResult);
  if (not AFirst.Valid) or (not ASecond.Valid) then
  begin
    Result.Verdict := 'One of the two files is not a valid PE file';
    Result.VerdictSeverity := psWarning;
    Exit;
  end;
  LList := TList<TPeDiff>.Create;
  try
    DiffNodes(AFirst.Root, ASecond.Root, ExtractFileName(AFirst.FileName), LList);
    Result.Diffs := LList.ToArray;
    Result.HeaderBytes := Length(Result.Diffs);
  finally
    LList.Free;
  end;
  SetLength(LMask, Length(AFirst.Bytes));
  for I := 0 to High(AFirst.Sections) do
  begin
    LSection := AFirst.Sections[I];
    LOther.Name := '';
    for J := 0 to High(ASecond.Sections) do
      if ASecond.Sections[J].Name = LSection.Name then
      begin
        LOther := ASecond.Sections[J];
        Break;
      end;
    if (LOther.Name = '') and (LSection.Name <> '') then
      Continue;
    LLength := Min(LSection.RawSize, LOther.RawSize);
    if LLength = 0 then
      Continue;
    if (LSection.Characteristics and (CodeFlag or $20)) <> 0 then
    begin
      LClass := pdCode;
      LSeverity := psWarning;
    end
    else
    begin
      LClass := pdReadOnlyData;
      LSeverity := psInfo;
    end;
    LDiffBytes := 0;
    // The second file plays the "disk" role so that offsets are reported for the first file.
    CompareRange(ASecond, AFirst, LMask, LSection.RawPointer, LOther.RawPointer, LLength, LSection.Name,
      LClass, LSeverity, Result, LDiffBytes);
    if LClass = pdCode then
      Inc(Result.CodeBytes, LDiffBytes)
    else
      Inc(Result.ReadOnlyBytes, LDiffBytes);
  end;
  if Length(Result.Diffs) = 0 then
  begin
    Result.Verdict := 'The headers, directories and section bytes of both files are identical';
    Result.VerdictSeverity := psNormal;
  end
  else
  begin
    Result.Verdict := Format('%d difference(s): %d structure field(s), %d code byte(s), %d data byte(s)',
      [Length(Result.Diffs), Result.HeaderBytes, Result.CodeBytes, Result.ReadOnlyBytes]);
    Result.VerdictSeverity := psInfo;
  end;
  if Result.Truncated then
    Result.Verdict := Result.Verdict + ' (list truncated)';
end;

function ComparePeImages(const ADisk, AMemory: TPeModel): TPeCompareResult;
var
  LMask: TBytes;
  I: Integer;
  LSection: TPeSection;
  LLength: Cardinal;
  LClass: TPeDiffClass;
  LSeverity: TPeSeverity;
  LDiffBytes: Int64;
  LPercent: Double;
  LReplaced: string;
begin
  Result := Default(TPeCompareResult);
  Result.VerdictSeverity := psNormal;
  if (not ADisk.Valid) or (not AMemory.Valid) then
  begin
    Result.Verdict := 'One of the two images is not a valid PE file';
    Result.VerdictSeverity := psWarning;
    Exit;
  end;
  SetLength(LMask, Length(AMemory.Bytes));
  BuildMask(ADisk, LMask);
  // Headers
  LDiffBytes := 0;
  CompareRange(ADisk, AMemory, LMask, 0, 0, Min(ADisk.SizeOfHeaders, Cardinal(Length(AMemory.Bytes))),
    '(headers)', pdHeader, psSuspicious, Result, LDiffBytes);
  Result.HeaderBytes := LDiffBytes;
  LReplaced := '';
  for I := 0 to High(ADisk.Sections) do
  begin
    LSection := ADisk.Sections[I];
    if LSection.RawSize = 0 then
      Continue;
    if LSection.VirtualSize > 0 then
      LLength := Min(LSection.VirtualSize, LSection.RawSize)
    else
      LLength := LSection.RawSize;
    if (LSection.Characteristics and (CodeFlag or $20)) <> 0 then
    begin
      LClass := pdCode;
      LSeverity := psSuspicious;
    end
    else if (LSection.Characteristics and WriteFlag) <> 0 then
    begin
      LClass := pdWritableData;
      LSeverity := psInfo;
    end
    else
    begin
      LClass := pdReadOnlyData;
      LSeverity := psWarning;
    end;
    LDiffBytes := 0;
    CompareRange(ADisk, AMemory, LMask, LSection.VirtualAddress, LSection.RawPointer, LLength,
      LSection.Name, LClass, LSeverity, Result, LDiffBytes);
    case LClass of
      pdCode: Inc(Result.CodeBytes, LDiffBytes);
      pdReadOnlyData: Inc(Result.ReadOnlyBytes, LDiffBytes);
      pdWritableData: Inc(Result.WritableBytes, LDiffBytes);
    end;
    if (LClass = pdCode) and (LLength > 0) then
    begin
      LPercent := LDiffBytes * 100.0 / LLength;
      if LPercent >= 50 then
        LReplaced := LReplaced + Format('%s (%.0f%% differs) ', [LSection.Name, LPercent]);
    end;
  end;
  if LReplaced <> '' then
  begin
    Result.Verdict := 'Code replaced, typical for process hollowing or unpacking: ' + Trim(LReplaced);
    Result.VerdictSeverity := psSuspicious;
  end
  else if (Result.CodeBytes > 0) or (Result.HeaderBytes > 0) then
  begin
    Result.Verdict := Format('Memory differs from the file: %d code bytes, %d header bytes (patches or hooks)',
      [Result.CodeBytes, Result.HeaderBytes]);
    Result.VerdictSeverity := psSuspicious;
  end
  else if Result.ReadOnlyBytes > 0 then
  begin
    Result.Verdict := Format('Executable code matches the file; %d read-only data bytes differ',
      [Result.ReadOnlyBytes]);
    Result.VerdictSeverity := psWarning;
  end
  else
  begin
    Result.Verdict := 'Executable code and headers match the file on disk';
    Result.VerdictSeverity := psNormal;
  end;
  if Result.Truncated then
    Result.Verdict := Result.Verdict + ' (list truncated)';
end;

end.
