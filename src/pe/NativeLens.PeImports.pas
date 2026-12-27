// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeImports;

// Adds imports to a PE file image the way PE-bear's "Imports Autoadder" does: the new
// descriptors, DLL names, thunk arrays and hint/name entries go into a new section or into
// space appended to the last section. When the existing import table has no free room the
// table is copied next to the new records and the data directory is moved.

interface

uses
  System.SysUtils;

type
  TImportRequest = record
    Dll: string;
    Functions: TArray<string>; // names, or '#123' for an import by ordinal
  end;

  TImportAddOptions = record
    NewSection: Boolean;   // False appends the data to the last section
    SeparateOft: Boolean;  // separate OriginalFirstThunk and FirstThunk arrays
  end;

// One "dll!Function" (or "dll!#ordinal") per line or separated by ';'. A line with only a DLL name (or
// "dll!") adds the library without a function: the loader loads it at start.
function ParseImportRequests(const AText: string; out ARequests: TArray<TImportRequest>;
  out AError: string): Boolean;

// Reports DLLs that cannot be found and functions or ordinals they do not export (looked up next to
// the file and in the system directory of the bitness); an empty result means no problem.
function CheckImports(const ARequests: TArray<TImportRequest>; const AFileDir: string;
  const AIs64: Boolean): TArray<string>;

// AImage is a PE file (not a memory image); AResult is the patched file.
function AddImports(const AImage: TBytes; const ARequests: TArray<TImportRequest>;
  const AOptions: TImportAddOptions; out AResult: TBytes; out AMessage: string): Boolean;

implementation

uses
  System.Classes, System.Math, System.StrUtils, System.IOUtils, System.Generics.Collections, NativeLens.PeLayout;

const
  DescriptorSize = 20;
  SectionHeaderSize = 40;
  ScnInitializedData = $00000040;
  ScnMemRead = $40000000;
  ScnMemWrite = $80000000;

function AlignUp(const AValue, AAlignment: UInt64): UInt64;
begin
  if AAlignment = 0 then
    Exit(AValue);
  Result := ((AValue + AAlignment - 1) div AAlignment) * AAlignment;
end;

function ValidName(const AName: string; const AMax: Integer): Boolean;
var
  C: Char;
begin
  Result := (AName <> '') and (Length(AName) <= AMax);
  if Result then
    for C in AName do
      if (Ord(C) < 33) or (Ord(C) > 126) then
        Exit(False);
end;

function ParseImportRequests(const AText: string; out ARequests: TArray<TImportRequest>;
  out AError: string): Boolean;
var
  LParts: TArray<string>;
  LPart, LDll, LFunc: string;
  LBang, I, LIndex: Integer;
  LOrdinal: Integer;
begin
  Result := False;
  AError := '';
  ARequests := nil;
  LParts := AText.Replace(#13, #10).Replace(';', #10).Split([#10]);
  for LPart in LParts do
  begin
    if Trim(LPart) = '' then
      Continue;
    LBang := Pos('!', LPart);
    if LBang = 1 then
    begin
      AError := 'Use the form dll!Function (or dll!#ordinal, or just dll): ' + Trim(LPart);
      Exit;
    end;
    if LBang = 0 then
    begin
      LDll := Trim(LPart);
      LFunc := '';
    end
    else
    begin
      LDll := Trim(Copy(LPart, 1, LBang - 1));
      LFunc := Trim(Copy(LPart, LBang + 1, MaxInt));
    end;
    if not ValidName(LDll, 255) then
    begin
      AError := 'Invalid DLL name: ' + LDll;
      Exit;
    end;
    if LFunc = '' then
    begin
      // library only: no function to check
    end
    else if (Length(LFunc) > 1) and (LFunc[1] = '#') then
    begin
      if not TryStrToInt(Copy(LFunc, 2, MaxInt), LOrdinal) or (LOrdinal < 1) or (LOrdinal > 65535) then
      begin
        AError := 'Invalid ordinal: ' + LFunc;
        Exit;
      end;
    end
    else if not ValidName(LFunc, 255) then
    begin
      AError := 'Invalid function name: ' + LFunc;
      Exit;
    end;
    LIndex := -1;
    for I := 0 to High(ARequests) do
      if SameText(ARequests[I].Dll, LDll) then
        LIndex := I;
    if LIndex < 0 then
    begin
      LIndex := Length(ARequests);
      SetLength(ARequests, LIndex + 1);
      ARequests[LIndex].Dll := LDll;
    end;
    for I := 0 to High(ARequests[LIndex].Functions) do
      if SameText(ARequests[LIndex].Functions[I], LFunc) then
        LIndex := -2;
    if (LIndex >= 0) and (LFunc <> '') then
    begin
      SetLength(ARequests[LIndex].Functions, Length(ARequests[LIndex].Functions) + 1);
      ARequests[LIndex].Functions[High(ARequests[LIndex].Functions)] := LFunc;
    end;
  end;
  if Length(ARequests) = 0 then
  begin
    AError := 'Nothing to add';
    Exit;
  end;
  Result := True;
end;

type
  TSec = record
    Va, VSize, RawSize, RawPtr, Chars: Cardinal;
  end;

// Where the loader would look for a DLL: next to the file, then the system directories.
function FindImportDll(const ADll, AFileDir: string; const AIs64: Boolean): string;
var
  LDirs: TArray<string>;
  LDir, LName, LRoot: string;
begin
  Result := '';
  LName := ADll;
  if ExtractFileExt(LName) = '' then
    LName := LName + '.dll';
  LRoot := GetEnvironmentVariable('SystemRoot');
  LDirs := [AFileDir, LRoot + IfThen(AIs64, '\System32', '\SysWOW64'), LRoot];
  for LDir in LDirs do
    if (LDir <> '') and FileExists(IncludeTrailingPathDelimiter(LDir) + LName) then
      Exit(IncludeTrailingPathDelimiter(LDir) + LName);
end;

// Export names and the ordinal range of a DLL file.
function ReadExports(const APath: string; out ANames: TStringList; out AFirstOrdinal,
  AOrdinalCount: Cardinal): Boolean;
var
  LBytes: TBytes;
  LPe, LOpt, LSecTable, LExpRva, LExpOff, LNames: Int64;
  LNumSec, LOptSize, I: Integer;
  LNameCount: Cardinal;
  LSecs: TArray<TArray<Cardinal>>;
  LLayout: TLayout;

  function U16(const AOffset: Int64): Word;
  begin
    if (AOffset < 0) or (AOffset + 2 > Length(LBytes)) then
      raise Exception.Create('truncated');
    Move(LBytes[AOffset], Result, 2);
  end;

  function U32(const AOffset: Int64): Cardinal;
  begin
    if (AOffset < 0) or (AOffset + 4 > Length(LBytes)) then
      raise Exception.Create('truncated');
    Move(LBytes[AOffset], Result, 4);
  end;

  // the loader's view of the DLL (NativeLens.PeLayout)
  function ToOffset(const ARva: Cardinal): Int64;
  begin
    Result := LayoutRvaToOffset(LLayout, ARva);
  end;

  function AnsiAtOffset(const AOffset: Int64): string;
  var
    LEnd: Int64;
  begin
    Result := '';
    if AOffset < 0 then
      Exit;
    LEnd := AOffset;
    while (LEnd < Length(LBytes)) and (LBytes[LEnd] <> 0) and (LEnd - AOffset < 300) do
      Inc(LEnd);
    Result := TEncoding.ANSI.GetString(LBytes, AOffset, LEnd - AOffset);
  end;

begin
  Result := False;
  ANames := TStringList.Create;
  ANames.CaseSensitive := True;
  AFirstOrdinal := 0;
  AOrdinalCount := 0;
  try
    LBytes := TFile.ReadAllBytes(APath);
    LayoutFromImage(LBytes, LLayout);
    LPe := U32($3C);
    if U32(LPe) <> $00004550 then
      Exit;
    LNumSec := U16(LPe + 6);
    LOptSize := U16(LPe + 20);
    LOpt := LPe + 24;
    LSecTable := LOpt + LOptSize;
    SetLength(LSecs, LNumSec);
    for I := 0 to LNumSec - 1 do
      LSecs[I] := [U32(LSecTable + I * 40 + 12), U32(LSecTable + I * 40 + 8), U32(LSecTable + I * 40 + 16),
        U32(LSecTable + I * 40 + 20)];
    LExpRva := U32(LOpt + IfThen(U16(LOpt) = $20B, 112, 96));
    if LExpRva = 0 then
      Exit;
    LExpOff := ToOffset(Cardinal(LExpRva));
    if LExpOff < 0 then
      Exit;
    AFirstOrdinal := U32(LExpOff + 16);
    AOrdinalCount := U32(LExpOff + 20);
    LNameCount := U32(LExpOff + 24);
    LNames := ToOffset(U32(LExpOff + 32));
    if (LNames >= 0) and (LNameCount < 100000) then
      for I := 0 to Integer(LNameCount) - 1 do
        ANames.Add(AnsiAtOffset(ToOffset(U32(LNames + I * 4))));
    Result := True;
  except
    Result := False;
  end;
end;

function CheckImports(const ARequests: TArray<TImportRequest>; const AFileDir: string;
  const AIs64: Boolean): TArray<string>;
var
  LProblems: TList<string>;
  LRequest: TImportRequest;
  LPath, LFunc: string;
  LNames: TStringList;
  LFirst, LCount: Cardinal;
  LOrdinal: Integer;
begin
  LProblems := TList<string>.Create;
  try
    for LRequest in ARequests do
    begin
      if StartsText('api-ms-win-', LRequest.Dll) or StartsText('ext-ms-', LRequest.Dll) then
        Continue; // API sets are resolved by the loader and have no file
      LPath := FindImportDll(LRequest.Dll, AFileDir, AIs64);
      if LPath = '' then
      begin
        LProblems.Add(LRequest.Dll + ' was not found next to the file or in the system directories');
        Continue;
      end;
      if not ReadExports(LPath, LNames, LFirst, LCount) then
      begin
        LNames.Free;
        LProblems.Add(LRequest.Dll + ' has no readable export table (' + LPath + ')');
        Continue;
      end;
      try
        for LFunc in LRequest.Functions do
          if (Length(LFunc) > 1) and (LFunc[1] = '#') then
          begin
            LOrdinal := StrToIntDef(Copy(LFunc, 2, MaxInt), -1);
            if (LOrdinal < Integer(LFirst)) or (LOrdinal >= Integer(LFirst + LCount)) then
              LProblems.Add(Format('%s has no ordinal %d (valid %d to %d)', [LRequest.Dll, LOrdinal, LFirst,
                Integer(LFirst + LCount) - 1]));
          end
          else if LNames.IndexOf(LFunc) < 0 then
            LProblems.Add(Format('%s does not export %s', [LRequest.Dll, LFunc]));
      finally
        LNames.Free;
      end;
    end;
    Result := LProblems.ToArray;
  finally
    LProblems.Free;
  end;
end;

function AddImports(const AImage: TBytes; const ARequests: TArray<TImportRequest>;
  const AOptions: TImportAddOptions; out AResult: TBytes; out AMessage: string): Boolean;
var
  LImage, LOut: TBytes;
  LSize: Int64;
  LPe, LOpt, LDirBase, LSecTable: Int64;
  LIs64: Boolean;
  LNumSec, LOptSize: Integer;
  LSecAlign, LFileAlign: Cardinal;
  LSecs: TArray<TSec>;
  LLayout: TLayout;
  LImpRva, LImpSize: Cardinal;
  LOldCount, LNewCount: Integer;
  LOldDescs: TBytes;
  LThunk: Integer;
  I, J: Integer;

  function U16(const AOffset: Int64): Word;
  begin
    if (AOffset < 0) or (AOffset + 2 > LSize) then
      raise Exception.Create('The file is truncated');
    Move(LImage[AOffset], Result, 2);
  end;

  function U32(const AOffset: Int64): Cardinal;
  begin
    if (AOffset < 0) or (AOffset + 4 > LSize) then
      raise Exception.Create('The file is truncated');
    Move(LImage[AOffset], Result, 4);
  end;

  // the loader's view of the original image (NativeLens.PeLayout)
  function RvaToOffset(const ARva: UInt64): Int64;
  begin
    Result := LayoutRvaToOffset(LLayout, ARva);
  end;

begin
  Result := False;
  AMessage := '';
  AResult := nil;
  LImage := AImage;
  LSize := Length(LImage);
  LayoutFromImage(LImage, LLayout);
  try
    if (LSize < $200) or (LImage[0] <> Ord('M')) or (LImage[1] <> Ord('Z')) then
      raise Exception.Create('This is not a PE file');
    LPe := U32($3C);
    if U32(LPe) <> $00004550 then
      raise Exception.Create('The PE signature is missing');
    LNumSec := U16(LPe + 6);
    LOptSize := U16(LPe + 20);
    LOpt := LPe + 24;
    case U16(LOpt) of
      $10B: LIs64 := False;
      $20B: LIs64 := True;
    else
      raise Exception.Create('Unknown optional header magic');
    end;
    LThunk := IfThen(LIs64, 8, 4);
    LSecAlign := U32(LOpt + 32);
    LFileAlign := U32(LOpt + 36);
    if (LSecAlign = 0) or (LFileAlign = 0) or (LSecAlign and (LSecAlign - 1) <> 0) or
      (LFileAlign and (LFileAlign - 1) <> 0) then
      raise Exception.Create('Section or file alignment is not a power of two');
    LDirBase := LOpt + IfThen(LIs64, 112, 96);
    if U32(LDirBase - 4) < 2 then
      raise Exception.Create('The file has no import data directory slot');
    LSecTable := LOpt + LOptSize;
    if (LNumSec < 1) or (LNumSec > 95) then
      raise Exception.Create('The section count is not plausible');
    SetLength(LSecs, LNumSec);
    for I := 0 to LNumSec - 1 do
    begin
      LSecs[I].VSize := U32(LSecTable + I * SectionHeaderSize + 8);
      LSecs[I].Va := U32(LSecTable + I * SectionHeaderSize + 12);
      LSecs[I].RawSize := U32(LSecTable + I * SectionHeaderSize + 16);
      LSecs[I].RawPtr := U32(LSecTable + I * SectionHeaderSize + 20);
      LSecs[I].Chars := U32(LSecTable + I * SectionHeaderSize + 36);
    end;
    LImpRva := U32(LDirBase + 8);
    LImpSize := U32(LDirBase + 12);

    // ---- the existing descriptors
    LOldCount := 0;
    if LImpRva <> 0 then
    begin
      I := 0;
      J := Integer(RvaToOffset(LImpRva));
      if J < 0 then
        raise Exception.Create('The import table lies outside the file data');
      while LOldCount < 8192 do
      begin
        if J + (LOldCount + 1) * DescriptorSize > LSize then
          raise Exception.Create('The import table is not terminated');
        I := 0;
        while (I < DescriptorSize) and (LImage[J + LOldCount * DescriptorSize + I] = 0) do
          Inc(I);
        if I = DescriptorSize then
          Break;
        Inc(LOldCount);
      end;
      SetLength(LOldDescs, LOldCount * DescriptorSize);
      if LOldCount > 0 then
        Move(LImage[J], LOldDescs[0], Length(LOldDescs));
    end;
    LNewCount := Length(ARequests);
    if LNewCount = 0 then
      raise Exception.Create('Nothing to add');

    // ---- can the new descriptors go behind the old ones?
    var LInPlace := False;
    if LImpRva <> 0 then
    begin
      var LTableOff := RvaToOffset(LImpRva);
      var LNeed := Int64(LOldCount + LNewCount + 1) * DescriptorSize;
      for I := 0 to High(LSecs) do
        if (LImpRva >= LSecs[I].Va) and (LImpRva < UInt64(LSecs[I].Va) + LSecs[I].RawSize) and
          (LTableOff + LNeed <= Int64(LSecs[I].RawPtr) + LSecs[I].RawSize) and
          (UInt64(LImpRva) + LNeed <= UInt64(LSecs[I].Va) + Max(LSecs[I].VSize, LSecs[I].RawSize)) then
        begin
          LInPlace := True;
          for J := Integer(LTableOff) + LOldCount * DescriptorSize to Integer(LTableOff + LNeed) - 1 do
            if LImage[J] <> 0 then
              LInPlace := False;
        end;
    end;

    // ---- layout of the new data, relative to its start
    var LTableLen := IfThen(LInPlace, 0, (LOldCount + LNewCount + 1) * DescriptorSize);
    var LPos: Int64 := LTableLen;
    var LNameAt := TArray<Int64>.Create();
    var LFtAt := TArray<Int64>.Create();
    var LOftAt := TArray<Int64>.Create();
    SetLength(LNameAt, LNewCount);
    SetLength(LFtAt, LNewCount);
    SetLength(LOftAt, LNewCount);
    for I := 0 to LNewCount - 1 do
    begin
      LNameAt[I] := LPos;
      Inc(LPos, Length(ARequests[I].Dll) + 1);
      LPos := Int64(AlignUp(LPos, 8));
      LFtAt[I] := LPos;
      Inc(LPos, Int64(Length(ARequests[I].Functions) + 1) * LThunk);
      if AOptions.SeparateOft then
      begin
        LOftAt[I] := LPos;
        Inc(LPos, Int64(Length(ARequests[I].Functions) + 1) * LThunk);
      end
      else
        LOftAt[I] := -1;
    end;
    var LHintAt: TArray<TArray<Int64>>;
    SetLength(LHintAt, LNewCount);
    for I := 0 to LNewCount - 1 do
    begin
      SetLength(LHintAt[I], Length(ARequests[I].Functions));
      for J := 0 to High(ARequests[I].Functions) do
        if (Length(ARequests[I].Functions[J]) > 1) and (ARequests[I].Functions[J][1] = '#') then
          LHintAt[I][J] := -1
        else
        begin
          LPos := Int64(AlignUp(LPos, 2));
          LHintAt[I][J] := LPos;
          Inc(LPos, 2 + Length(ARequests[I].Functions[J]) + 1);
        end;
    end;
    var LTotal := LPos;

    // ---- where the data goes
    var LRawEnd: UInt64 := 0;
    var LMaxVaEnd: UInt64 := 0;
    var LLast := 0;
    for I := 0 to High(LSecs) do
    begin
      if LSecs[I].RawSize > 0 then
        LRawEnd := Max(LRawEnd, UInt64(LSecs[I].RawPtr) + LSecs[I].RawSize);
      LMaxVaEnd := Max(LMaxVaEnd, UInt64(LSecs[I].Va) + Max(LSecs[I].VSize, LSecs[I].RawSize));
      if LSecs[I].Va > LSecs[LLast].Va then
        LLast := I;
    end;
    if LRawEnd = 0 then
      LRawEnd := AlignUp(U32(LOpt + 60), LFileAlign);
    if LRawEnd > UInt64(LSize) then
      raise Exception.Create('A section reaches beyond the end of the file');
    var LDataRva, LDataRaw, LNewFileEnd: UInt64;
    var LNewSectionIndex := -1;
    var LNewVSize, LNewRawSize: UInt64;
    if AOptions.NewSection then
    begin
      var LSlot := LSecTable + LNumSec * SectionHeaderSize;
      var LFirstRaw: UInt64 := High(UInt64);
      for I := 0 to High(LSecs) do
        if (LSecs[I].RawSize > 0) and (LSecs[I].RawPtr < LFirstRaw) then
          LFirstRaw := LSecs[I].RawPtr;
      if LSlot + SectionHeaderSize > Int64(Min(LFirstRaw, UInt64(U32(LOpt + 60)))) then
        raise Exception.Create('There is no room in the headers for another section header');
      for I := 0 to SectionHeaderSize - 1 do
        if LImage[LSlot + I] <> 0 then
          raise Exception.Create('The space behind the section table is not empty');
      LDataRva := AlignUp(LMaxVaEnd, LSecAlign);
      LDataRaw := AlignUp(LRawEnd, LFileAlign);
      LNewVSize := LTotal;
      LNewRawSize := AlignUp(LTotal, LFileAlign);
      LNewFileEnd := LDataRaw + LNewRawSize;
      LNewSectionIndex := LNumSec;
    end
    else
    begin
      if LSecs[LLast].RawSize = 0 then
        raise Exception.Create('The last section has no data in the file');
      if UInt64(LSecs[LLast].RawPtr) + LSecs[LLast].RawSize <> LRawEnd then
        raise Exception.Create('The section with the highest address is not the last one in the file');
      LDataRva := AlignUp(UInt64(LSecs[LLast].Va) + Max(LSecs[LLast].VSize, LSecs[LLast].RawSize), 16);
      LDataRaw := UInt64(LSecs[LLast].RawPtr) + (LDataRva - LSecs[LLast].Va);
      LNewVSize := Max(UInt64(LSecs[LLast].VSize), (LDataRva - LSecs[LLast].Va) + UInt64(LTotal));
      LNewRawSize := AlignUp((LDataRva - LSecs[LLast].Va) + UInt64(LTotal), LFileAlign);
      LNewFileEnd := UInt64(LSecs[LLast].RawPtr) + LNewRawSize;
    end;

    // ---- assemble the new file
    var LOverlay := Int64(LSize) - Int64(LRawEnd);
    var LShift := Int64(LNewFileEnd) - Int64(LRawEnd);
    SetLength(LOut, LNewFileEnd + Max(0, LOverlay));
    FillChar(LOut[0], Length(LOut), 0);
    Move(LImage[0], LOut[0], LRawEnd);
    if LOverlay > 0 then
      Move(LImage[LRawEnd], LOut[LNewFileEnd], LOverlay);

    var LTableRva: Cardinal;
    var LDescAt: Int64;
    if LInPlace then
    begin
      LTableRva := LImpRva;
      LDescAt := RvaToOffset(LImpRva);
    end
    else
    begin
      LTableRva := Cardinal(LDataRva);
      LDescAt := Int64(LDataRaw);
      if LOldCount > 0 then
        Move(LOldDescs[0], LOut[LDescAt], Length(LOldDescs));
    end;

    var LPut32 := procedure(const AOffset: Int64; const AValue: Cardinal)
      begin
        Move(AValue, LOut[AOffset], 4);
      end;
    var LPut16 := procedure(const AOffset: Int64; const AValue: Word)
      begin
        Move(AValue, LOut[AOffset], 2);
      end;
    var LPutAnsi := procedure(const AOffset: Int64; const AText: string)
      var
        LBytes: TBytes;
      begin
        LBytes := TEncoding.ASCII.GetBytes(AText);
        if Length(LBytes) > 0 then
          Move(LBytes[0], LOut[AOffset], Length(LBytes));
      end;

    for I := 0 to LNewCount - 1 do
    begin
      var LDesc := LDescAt + Int64(LOldCount + I) * DescriptorSize;
      if AOptions.SeparateOft then
        LPut32(LDesc, Cardinal(LDataRva + UInt64(LOftAt[I])))
      else
        LPut32(LDesc, 0);
      LPut32(LDesc + 12, Cardinal(LDataRva + UInt64(LNameAt[I])));
      LPut32(LDesc + 16, Cardinal(LDataRva + UInt64(LFtAt[I])));
      LPutAnsi(Int64(LDataRaw) + LNameAt[I], ARequests[I].Dll);
      for J := 0 to High(ARequests[I].Functions) do
      begin
        var LValue: UInt64;
        if LHintAt[I][J] < 0 then
        begin
          LValue := StrToInt(Copy(ARequests[I].Functions[J], 2, MaxInt));
          if LIs64 then
            LValue := LValue or UInt64($8000000000000000)
          else
            LValue := LValue or $80000000;
        end
        else
        begin
          LValue := LDataRva + UInt64(LHintAt[I][J]);
          LPut16(Int64(LDataRaw) + LHintAt[I][J], 0);
          LPutAnsi(Int64(LDataRaw) + LHintAt[I][J] + 2, ARequests[I].Functions[J]);
        end;
        Move(LValue, LOut[Int64(LDataRaw) + LFtAt[I] + Int64(J) * LThunk], LThunk);
        if AOptions.SeparateOft then
          Move(LValue, LOut[Int64(LDataRaw) + LOftAt[I] + Int64(J) * LThunk], LThunk);
      end;
    end;

    // ---- headers
    var LVaEnd: UInt64;
    if LNewSectionIndex >= 0 then
    begin
      var LHdr := LSecTable + Int64(LNewSectionIndex) * SectionHeaderSize;
      LPutAnsi(LHdr, '.newimp');
      LPut32(LHdr + 8, Cardinal(LNewVSize));
      LPut32(LHdr + 12, Cardinal(LDataRva));
      LPut32(LHdr + 16, Cardinal(LNewRawSize));
      LPut32(LHdr + 20, Cardinal(LDataRaw));
      LPut32(LHdr + 36, ScnInitializedData or ScnMemRead or ScnMemWrite);
      LPut16(LPe + 6, Word(LNumSec + 1));
      LPut32(LOpt + 8, U32(LOpt + 8) + Cardinal(LNewRawSize));
      LVaEnd := LDataRva + LNewVSize;
    end
    else
    begin
      var LHdr := LSecTable + Int64(LLast) * SectionHeaderSize;
      LPut32(LHdr + 8, Cardinal(LNewVSize));
      LPut32(LHdr + 16, Cardinal(LNewRawSize));
      LPut32(LHdr + 36, LSecs[LLast].Chars or ScnMemRead or ScnMemWrite);
      LVaEnd := UInt64(LSecs[LLast].Va) + LNewVSize;
    end;
    LPut32(LOpt + 56, Cardinal(AlignUp(Max(LVaEnd, LMaxVaEnd), LSecAlign)));
    LPut32(LDirBase + 8, LTableRva);
    LPut32(LDirBase + 12, Cardinal((LOldCount + LNewCount + 1) * DescriptorSize));
    if (U32(LDirBase - 4) > 4) and (U32(LDirBase + 32) <> 0) and (UInt64(U32(LDirBase + 32)) >= LRawEnd) then
      LPut32(LDirBase + 32, Cardinal(Int64(U32(LDirBase + 32)) + LShift));

    var LFunctions := 0;
    for I := 0 to LNewCount - 1 do
      Inc(LFunctions, Length(ARequests[I].Functions));
    AMessage := Format('%d DLL(s), %d function(s) added in %s at RVA 0x%x; the import table %s. ' +
      'The signature and checksum are no longer valid.',
      [LNewCount, LFunctions, IfThen(LNewSectionIndex >= 0, 'a new section', 'the last section'),
       LDataRva, IfThen(LInPlace, 'grew in place', 'was moved')]);
    if LNewSectionIndex < 0 then
      AMessage := AMessage + ' The last section is now writable.';
    AResult := LOut;
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Exit(False);
    end;
  end;
end;

end.
