// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeImportEdit;

// Changes existing imports of a PE file image: another library name or another function (or ordinal) for an
// import. For a legacy program without source this redirects a call to a library that no longer exists, to a
// function that moved, or to a compatibility DLL of your own. A new name that is not longer than the old one is
// written over it; longer names go into a new section and the pointers are moved there. The result is a new file
// image; the caller decides what to do with it.

interface

uses
  System.SysUtils;

type
  TImportEntry = record
    Dll: string;
    // function names, or '#123' for an import by ordinal
    Functions: TArray<string>;
  end;

  // a delay-load library: the names come from the delay import name table, the slots are in the delay address table
  TDelayImportEntry = record
    Dll: string;
    Functions: TArray<string>;
    // RVA of the address table slot of every function (imports by ordinal have the name '#n')
    IatRvas: TArray<Cardinal>;
  end;

  TImportEdit = record
    // index of the library in the import directory
    Descriptor: Integer;
    // -1: the library name; otherwise the index of the function inside the library
    Thunk: Integer;
    // the library name, the function name, or '#ordinal'
    NewText: string;
  end;

// The imports of a file image as the loader reads them (empty when there are none).
function ReadImports(const AImage: TBytes): TArray<TImportEntry>;

// The delay-load imports of a file image (empty when there are none or they use the old address form).
function ReadDelayImports(const AImage: TBytes): TArray<TDelayImportEntry>;

// True when the imports are bound (the import address table holds addresses, not names): unbind them first.
function ImportsAreBound(const AImage: TBytes): Boolean;

function EditImports(const AImage: TBytes; const AEdits: TArray<TImportEdit>; out AResult: TBytes;
  out AMessage: string): Boolean;

// Redirects single imports to another library without touching the library they come from: for every target one
// import descriptor of ALibrary is appended whose address table pointer is the slot of that function inside the
// original table. The loader fills the original descriptors first and the appended ones later, so the new library's
// function of the same name replaces only the selected slots. The import directory is copied into a new section.
type
  TImportOverlayTarget = record
    // an import of the import table; with IatRva <> 0 (delay-load imports) Name and IatRva are used instead
    Descriptor, Thunk: Integer;
    IatRva: Cardinal;
    Name: string;
  end;

function AddImportOverlay(const AImage: TBytes; const ALibrary: string; const ATargets: TArray<TImportOverlayTarget>;
  out AResult: TBytes; out AMessage: string): Boolean;

// The RVA of the import address table slot of one function (0 when there is none: the imports may be bound,
// or the descriptor or function index is out of range).
function ImportThunkIatRva(const AImage: TBytes; const ADescriptor, AThunk: Integer): Cardinal;

implementation

uses
  System.Math, System.Generics.Collections, NativeLens.PeLayout, NativeLens.PeSections;

const
  DescriptorSize = 20;
  MaxDescriptors = 8192;
  MaxThunks = 8192;
  MaxName = 4096;

type
  TThunkSlot = record
    // file offsets of the entry in the import name table and in the import address table (-1 when not there)
    IntOffset: Int64;
    IatOffset: Int64;
    // RVA of the import address table entry (0 when there is none: a bound file without a separate table)
    IatRva: Cardinal;
    Value: UInt64;
    IsOrdinal: Boolean;
    // file offset of the hint/name entry (-1 for an ordinal) and the length of the name stored there
    HintOffset: Int64;
    NameLength: Integer;
    Name: string;
  end;

  TDescriptor = record
    Offset: Int64;
    NameRva: Cardinal;
    NameOffset: Int64;
    NameLength: Integer;
    Name: string;
    TimeStamp: Cardinal;
    Thunks: TArray<TThunkSlot>;
  end;

  TContext = record
    Image: TBytes;
    Layout: TLayout;
    Is64: Boolean;
    Step: Integer;
    Descriptors: TArray<TDescriptor>;
    DirBase: Int64;
  end;

  // a pointer that has to be set once the position of the new data is known
  TPatch = record
    // file offset of a 4 byte (descriptor name) or thunk size slot
    Offset: Int64;
    // the slot is a thunk (Step bytes) and a second slot of the address table follows (-1 when none)
    Offset2: Int64;
    Thunk: Boolean;
    BufferOffset: Integer;
  end;

function U16(const AImage: TBytes; const AOffset: Int64): Word;
begin
  if (AOffset < 0) or (AOffset + 2 > Length(AImage)) then
    raise Exception.Create('The file is truncated');
  Move(AImage[AOffset], Result, 2);
end;

function U32(const AImage: TBytes; const AOffset: Int64): Cardinal;
begin
  if (AOffset < 0) or (AOffset + 4 > Length(AImage)) then
    raise Exception.Create('The file is truncated');
  Move(AImage[AOffset], Result, 4);
end;

function U64(const AImage: TBytes; const AOffset: Int64): UInt64;
begin
  if (AOffset < 0) or (AOffset + 8 > Length(AImage)) then
    raise Exception.Create('The file is truncated');
  Move(AImage[AOffset], Result, 8);
end;

procedure Put32(var AImage: TBytes; const AOffset: Int64; const AValue: Cardinal);
begin
  if (AOffset < 0) or (AOffset > Int64(Length(AImage)) - 4) then
    raise Exception.Create('Import patch exceeds the file');
  Move(AValue, AImage[AOffset], 4);
end;

procedure PutThunk(var AImage: TBytes; const AOffset: Int64; const AValue: UInt64; const AIs64: Boolean);
var
  LValue32: Cardinal;
begin
  if (AOffset < 0) or (AOffset > Int64(Length(AImage)) - IfThen(AIs64, 8, 4)) then
    raise Exception.Create('Import thunk patch exceeds the file');
  if AIs64 then
    Move(AValue, AImage[AOffset], 8)
  else
  begin
    LValue32 := Cardinal(AValue);
    Move(LValue32, AImage[AOffset], 4);
  end;
end;

function AnsiAt(const AImage: TBytes; const AOffset: Int64; out ALength: Integer): string;
var
  LEnd: Int64;
  LBytes: TBytes;
begin
  ALength := 0;
  Result := '';
  if (AOffset < 0) or (AOffset >= Length(AImage)) then
    Exit;
  LEnd := AOffset;
  while (LEnd < Length(AImage)) and (AImage[LEnd] <> 0) and (LEnd - AOffset < MaxName) do
    Inc(LEnd);
  ALength := Integer(LEnd - AOffset);
  SetLength(LBytes, ALength);
  if ALength > 0 then
    Move(AImage[AOffset], LBytes[0], ALength);
  Result := TEncoding.ANSI.GetString(LBytes);
end;

procedure Parse(const AImage: TBytes; out AContext: TContext);
var
  LPe, LOpt: Int64;
  LImpRva: Cardinal;
  LDesc, LInt, LIat, LEntry: Int64;
  LList: TList<TDescriptor>;
  LThunks: TList<TThunkSlot>;
  LDescriptor: TDescriptor;
  LSlot: TThunkSlot;
  LOft, LFirst: Cardinal;
  LFlag: UInt64;
  LName: Integer;
  I: Integer;
  LZero: Boolean;
begin
  AContext := Default(TContext);
  AContext.Image := AImage;
  if (Length(AImage) < $200) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
    raise Exception.Create('This is not a PE file');
  LPe := U32(AImage, $3C);
  if U32(AImage, LPe) <> $00004550 then
    raise Exception.Create('The PE signature is missing');
  LOpt := LPe + 24;
  case U16(AImage, LOpt) of
    $10B: AContext.Is64 := False;
    $20B: AContext.Is64 := True;
  else
    raise Exception.Create('Unknown optional header magic');
  end;
  if AContext.Is64 then
    AContext.Step := 8
  else
    AContext.Step := 4;
  AContext.DirBase := LOpt + IfThen(AContext.Is64, 112, 96);
  if not LayoutFromImage(AImage, AContext.Layout) then
    raise Exception.Create('The section table cannot be read');
  if U32(AImage, AContext.DirBase - 4) < 2 then
    Exit;
  LImpRva := U32(AImage, AContext.DirBase + 8);
  if LImpRva = 0 then
    Exit;
  LDesc := LayoutRvaToOffset(AContext.Layout, LImpRva);
  if LDesc < 0 then
    raise Exception.Create('The import table lies outside the file data');
  if AContext.Is64 then
    LFlag := UInt64($8000000000000000)
  else
    LFlag := $80000000;
  LList := TList<TDescriptor>.Create;
  LThunks := TList<TThunkSlot>.Create;
  try
    while LList.Count < MaxDescriptors do
    begin
      if LDesc + DescriptorSize > Length(AImage) then
        Break;
      LZero := True;
      for I := 0 to DescriptorSize - 1 do
        if AImage[LDesc + I] <> 0 then
        begin
          LZero := False;
          Break;
        end;
      if LZero then
        Break;
      LDescriptor := Default(TDescriptor);
      LDescriptor.Offset := LDesc;
      LOft := U32(AImage, LDesc);
      LDescriptor.TimeStamp := U32(AImage, LDesc + 4);
      LDescriptor.NameRva := U32(AImage, LDesc + 12);
      LFirst := U32(AImage, LDesc + 16);
      LDescriptor.NameOffset := LayoutRvaToOffset(AContext.Layout, LDescriptor.NameRva);
      LDescriptor.Name := AnsiAt(AImage, LDescriptor.NameOffset, LDescriptor.NameLength);
      // the loader reads the names from the import name table, or from the address table when there is none
      LInt := -1;
      LIat := -1;
      if LOft <> 0 then
        LInt := LayoutRvaToOffset(AContext.Layout, LOft);
      if LFirst <> 0 then
        LIat := LayoutRvaToOffset(AContext.Layout, LFirst);
      if LInt < 0 then
        LInt := LIat;
      LThunks.Clear;
      if LInt >= 0 then
        while LThunks.Count < MaxThunks do
        begin
          LEntry := LInt + Int64(LThunks.Count) * AContext.Step;
          if LEntry + AContext.Step > Length(AImage) then
            Break;
          LSlot := Default(TThunkSlot);
          if AContext.Is64 then
            LSlot.Value := U64(AImage, LEntry)
          else
            LSlot.Value := U32(AImage, LEntry);
          if LSlot.Value = 0 then
            Break;
          LSlot.IntOffset := LEntry;
          LSlot.IatOffset := -1;
          LSlot.IatRva := 0;
          if LFirst <> 0 then
            LSlot.IatRva := LFirst + Cardinal(LThunks.Count) * AContext.Step;
          if LOft <> 0 then
          begin
            if LIat < 0 then raise Exception.Create('Import address table is missing');
            LSlot.IatOffset := LIat + Int64(LThunks.Count) * AContext.Step;
            if LSlot.IatOffset > Int64(Length(AImage)) - AContext.Step then
              raise Exception.Create('Import address table is truncated');
          end;
          LSlot.IsOrdinal := (LSlot.Value and LFlag) <> 0;
          LSlot.HintOffset := -1;
          if LSlot.IsOrdinal then
            LSlot.Name := '#' + IntToStr(LSlot.Value and $FFFF)
          else
          begin
            LSlot.HintOffset := LayoutRvaToOffset(AContext.Layout, LSlot.Value and $7FFFFFFF);
            if LSlot.HintOffset >= 0 then
            begin
              LSlot.Name := AnsiAt(AImage, LSlot.HintOffset + 2, LName);
              LSlot.NameLength := LName;
            end;
          end;
          LThunks.Add(LSlot);
        end;
      if (LOft <> 0) and (LIat >= 0) then
      begin
        LEntry := LIat + Int64(LThunks.Count) * AContext.Step;
        if LEntry > Int64(Length(AImage)) - AContext.Step then
          raise Exception.Create('Import address table terminator is missing');
      end;
      LDescriptor.Thunks := LThunks.ToArray;
      LList.Add(LDescriptor);
      Inc(LDesc, DescriptorSize);
    end;
    AContext.Descriptors := LList.ToArray;
  finally
    LThunks.Free;
    LList.Free;
  end;
end;

function ReadImports(const AImage: TBytes): TArray<TImportEntry>;
var
  LContext: TContext;
  I, J: Integer;
begin
  Result := nil;
  try
    Parse(AImage, LContext);
  except
    Exit;
  end;
  SetLength(Result, Length(LContext.Descriptors));
  for I := 0 to High(Result) do
  begin
    Result[I].Dll := LContext.Descriptors[I].Name;
    SetLength(Result[I].Functions, Length(LContext.Descriptors[I].Thunks));
    for J := 0 to High(Result[I].Functions) do
      Result[I].Functions[J] := LContext.Descriptors[I].Thunks[J].Name;
  end;
end;

function ReadDelayImports(const AImage: TBytes): TArray<TDelayImportEntry>;
const
  DelayDescriptorSize = 32;
var
  LContext: TContext;
  LDesc, LNameOff, LInt: Int64;
  LRva, LIntRva, LIatRva: Cardinal;
  LEntry: TDelayImportEntry;
  LList: TList<TDelayImportEntry>;
  LNames: TList<string>;
  LIats: TList<Cardinal>;
  LValue, LFlag: UInt64;
  LCount, LLen: Integer;
begin
  Result := nil;
  try
    Parse(AImage, LContext);
  except
    Exit;
  end;
  try
    if U32(AImage, LContext.DirBase - 4) < 14 then Exit;
    LRva := U32(AImage, LContext.DirBase + 13 * 8);
    if LRva = 0 then Exit;
    LDesc := LayoutRvaToOffset(LContext.Layout, LRva);
    if LDesc < 0 then Exit;
    if LContext.Is64 then LFlag := UInt64($8000000000000000) else LFlag := $80000000;
    LList := TList<TDelayImportEntry>.Create;
    LNames := TList<string>.Create;
    LIats := TList<Cardinal>.Create;
    try
      while (LList.Count < 256) and (LDesc + DelayDescriptorSize <= Length(AImage)) do
      begin
        if (U32(AImage, LDesc) = 0) and (U32(AImage, LDesc + 4) = 0) then Break;
        if (U32(AImage, LDesc) and 1) = 0 then Exit(nil);   // virtual addresses instead of RVAs: not handled
        LEntry := Default(TDelayImportEntry);
        LNameOff := LayoutRvaToOffset(LContext.Layout, U32(AImage, LDesc + 4));
        LEntry.Dll := AnsiAt(AImage, LNameOff, LLen);
        LIatRva := U32(AImage, LDesc + 12);
        LIntRva := U32(AImage, LDesc + 16);
        LNames.Clear;
        LIats.Clear;
        if (LIntRva <> 0) and (LIatRva <> 0) then
        begin
          LInt := LayoutRvaToOffset(LContext.Layout, LIntRva);
          LCount := 0;
          while (LInt >= 0) and (LCount < MaxThunks) and (LInt + (LCount + 1) * LContext.Step <= Length(AImage)) do
          begin
            if LContext.Is64 then LValue := U64(AImage, LInt + Int64(LCount) * LContext.Step)
            else LValue := U32(AImage, LInt + Int64(LCount) * LContext.Step);
            if LValue = 0 then Break;
            if (LValue and LFlag) <> 0 then LNames.Add('#' + IntToStr(LValue and $FFFF))
            else
              LNames.Add(AnsiAt(AImage, LayoutRvaToOffset(LContext.Layout, LValue and $7FFFFFFF) + 2, LLen));
            LIats.Add(LIatRva + Cardinal(LCount) * Cardinal(LContext.Step));
            Inc(LCount);
          end;
        end;
        LEntry.Functions := LNames.ToArray;
        LEntry.IatRvas := LIats.ToArray;
        LList.Add(LEntry);
        Inc(LDesc, DelayDescriptorSize);
      end;
      Result := LList.ToArray;
    finally
      LIats.Free;
      LNames.Free;
      LList.Free;
    end;
  except
    Result := nil;
  end;
end;

function ImportsAreBound(const AImage: TBytes): Boolean;
var
  LContext: TContext;
  LDescriptor: TDescriptor;
  LSlot: TThunkSlot;
begin
  Result := False;
  try
    Parse(AImage, LContext);
  except
    Exit;
  end;
  for LDescriptor in LContext.Descriptors do
    // without an import name table the address table must hold names; an entry that leads nowhere is an address
    if (Length(LDescriptor.Thunks) > 0) and (LDescriptor.Thunks[0].IatOffset < 0) then
      for LSlot in LDescriptor.Thunks do
        if not LSlot.IsOrdinal and (LSlot.HintOffset < 0) then
          Exit(True);
end;

function IsOrdinalText(const AText: string; out AOrdinal: Integer): Boolean;
begin
  Result := (Length(AText) > 1) and (AText[1] = '#') and TryStrToInt(Copy(AText, 2, MaxInt), AOrdinal) and
    (AOrdinal >= 1) and (AOrdinal <= 65535);
end;

function ValidText(const AText: string): Boolean;
var
  C: Char;
begin
  Result := (AText <> '') and (Length(AText) <= 255);
  if Result then
    for C in AText do
      if (Ord(C) < 33) or (Ord(C) > 126) then
        Exit(False);
end;

function EditImports(const AImage: TBytes; const AEdits: TArray<TImportEdit>; out AResult: TBytes;
  out AMessage: string): Boolean;
var
  LContext: TContext;
  LImage: TBytes;
  LBuffer: TBytes;
  LPatches: TList<TPatch>;
  LEdit: TImportEdit;
  LDescriptor: TDescriptor;
  LSlot: TThunkSlot;
  LPatch: TPatch;
  LOrdinal, LInPlace, LMoved: Integer;
  LAnsi, LName: TBytes;
  LRequest: TSectionRequest;
  LSectionRva: Cardinal;
  LPe, LSecTable: Int64;
  LValue: UInt64;
  LText: string;

  // appends bytes to the buffer for the new section and returns where they start
  function Queue(const ABytes: TBytes; const AAlign: Integer): Integer;
  var
    LPad: Integer;
  begin
    LPad := (AAlign - (Length(LBuffer) mod AAlign)) mod AAlign;
    Result := Length(LBuffer) + LPad;
    SetLength(LBuffer, Result + Length(ABytes));
    if Length(ABytes) > 0 then
      Move(ABytes[0], LBuffer[Result], Length(ABytes));
  end;

begin
  Result := False;
  AMessage := '';
  AResult := nil;
  LPatches := TList<TPatch>.Create;
  try
    try
      if Length(AEdits) = 0 then
        raise Exception.Create('Nothing to change');
      Parse(AImage, LContext);
      if Length(LContext.Descriptors) = 0 then
        raise Exception.Create('The file has no imports');
      if ImportsAreBound(AImage) then
        raise Exception.Create('The imports are bound (the import address table holds addresses); use "Unbind the imports" first');
      LImage := Copy(AImage);
      LInPlace := 0;
      LMoved := 0;
      LBuffer := nil;
      for LEdit in AEdits do
      begin
        if (LEdit.Descriptor < 0) or (LEdit.Descriptor >= Length(LContext.Descriptors)) then
          raise Exception.Create('That library is not in the import table');
        LDescriptor := LContext.Descriptors[LEdit.Descriptor];
        LText := Trim(LEdit.NewText);
        if LEdit.Thunk < 0 then
        begin
          // ---- the library name
          if not ValidText(LText) then
            raise Exception.Create('The library name must have 1 to 255 characters without blanks');
          LAnsi := TEncoding.ANSI.GetBytes(LText);
          if (LDescriptor.NameOffset >= 0) and (Length(LAnsi) <= LDescriptor.NameLength) then
          begin
            FillChar(LImage[LDescriptor.NameOffset], LDescriptor.NameLength, 0);
            Move(LAnsi[0], LImage[LDescriptor.NameOffset], Length(LAnsi));
            Inc(LInPlace);
          end
          else
          begin
            SetLength(LAnsi, Length(LAnsi) + 1);
            LPatch := Default(TPatch);
            LPatch.Offset := LDescriptor.Offset + 12;
            LPatch.Offset2 := -1;
            LPatch.Thunk := False;
            LPatch.BufferOffset := Queue(LAnsi, 1);
            LPatches.Add(LPatch);
            Inc(LMoved);
          end;
          // an edited library is not bound any more: the loader must look at the names
          Put32(LImage, LDescriptor.Offset + 4, 0);
          Put32(LImage, LDescriptor.Offset + 8, 0);
        end
        else
        begin
          // ---- one function
          if LEdit.Thunk >= Length(LDescriptor.Thunks) then
            raise Exception.Create('That function is not in the import table');
          LSlot := LDescriptor.Thunks[LEdit.Thunk];
          if IsOrdinalText(LText, LOrdinal) then
          begin
            LValue := UInt64(LOrdinal);
            if LContext.Is64 then
              LValue := LValue or UInt64($8000000000000000)
            else
              LValue := LValue or $80000000;
            PutThunk(LImage, LSlot.IntOffset, LValue, LContext.Is64);
            if LSlot.IatOffset >= 0 then
              PutThunk(LImage, LSlot.IatOffset, LValue, LContext.Is64);
            Inc(LInPlace);
          end
          else
          begin
            if not ValidText(LText) then
              raise Exception.Create('The function name must have 1 to 255 characters without blanks (or #ordinal)');
            LAnsi := TEncoding.ANSI.GetBytes(LText);
            if not LSlot.IsOrdinal and (LSlot.HintOffset >= 0) and (Length(LAnsi) <= LSlot.NameLength) then
            begin
              // over the old name: the hint is cleared (the loader then searches by name)
              FillChar(LImage[LSlot.HintOffset], 2 + LSlot.NameLength, 0);
              Move(LAnsi[0], LImage[LSlot.HintOffset + 2], Length(LAnsi));
              Inc(LInPlace);
            end
            else
            begin
              // hint (0), name, terminator
              LName := LAnsi;
              SetLength(LAnsi, 2 + Length(LName) + 1);
              FillChar(LAnsi[0], Length(LAnsi), 0);
              Move(LName[0], LAnsi[2], Length(LName));
              LPatch := Default(TPatch);
              LPatch.Offset := LSlot.IntOffset;
              LPatch.Offset2 := LSlot.IatOffset;
              LPatch.Thunk := True;
              LPatch.BufferOffset := Queue(LAnsi, 2);
              LPatches.Add(LPatch);
              Inc(LMoved);
            end;
          end;
          Put32(LImage, LDescriptor.Offset + 4, 0);
        end;
      end;
      if Length(LBuffer) > 0 then
      begin
        // the longer names go into a section of their own
        LRequest := Default(TSectionRequest);
        LRequest.Name := '.impnew';
        LRequest.VirtualSize := Length(LBuffer);
        LRequest.Characteristics := $40000040;
        LRequest.Data := LBuffer;
        if not AddSectionToImage(LImage, LRequest, AResult, AMessage) then
          raise Exception.Create('The longer names need a new section: ' + AMessage);
        LPe := U32(AResult, $3C);
        LSecTable := LPe + 24 + U16(AResult, LPe + 20);
        LSectionRva := U32(AResult, LSecTable + Int64(U16(AResult, LPe + 6) - 1) * 40 + 12);
        for LPatch in LPatches do
          if LPatch.Thunk then
          begin
            LValue := UInt64(LSectionRva) + UInt64(LPatch.BufferOffset);
            PutThunk(AResult, LPatch.Offset, LValue, LContext.Is64);
            if LPatch.Offset2 >= 0 then
              PutThunk(AResult, LPatch.Offset2, LValue, LContext.Is64);
          end
          else
            Put32(AResult, LPatch.Offset, LSectionRva + Cardinal(LPatch.BufferOffset));
        AMessage := Format('%d change(s): %d written over the old names, %d moved to a new section at RVA 0x%x. ' +
          'The signature and checksum are no longer valid.', [Length(AEdits), LInPlace, LMoved, LSectionRva]);
      end
      else
      begin
        AResult := LImage;
        AMessage := Format('%d change(s) written over the old names. The signature and checksum are no longer valid.',
          [Length(AEdits)]);
      end;
      Result := True;
    except
      on E: Exception do
      begin
        AMessage := E.Message;
        AResult := nil;
        Result := False;
      end;
    end;
  finally
    LPatches.Free;
  end;
end;

function AddImportOverlay(const AImage: TBytes; const ALibrary: string; const ATargets: TArray<TImportOverlayTarget>;
  out AResult: TBytes; out AMessage: string): Boolean;
var
  LContext: TContext;
  LOld: TArray<TBytes>;
  LNames: TArray<string>;
  LSlots: TArray<Cardinal>;
  LRequest: TSectionRequest;
  LBlob: TBytes;
  LTemp: TBytes;
  LPe, LSecTable, LRaw: Int64;
  LRva, LRawSize, LChars: Cardinal;
  LCount: Integer;
  LLast: Integer;
  LBest: Int64;
  LNoSection: string;

  // builds the section content for a section at LBase
  function Build(ABase: Cardinal): TBytes;
  var
    LDllAnsi, LAnsi: TBytes;
    LPos, I, LNameBase, LDllPos: Integer;
    LHint: TArray<Integer>;
    LInt: TArray<Integer>;
    LT: TImportOverlayTarget;
  begin
    LDllAnsi := TEncoding.ANSI.GetBytes(ALibrary);
    LCount := Length(LContext.Descriptors);
    LPos := (LCount + Length(ATargets) + 1) * DescriptorSize;
    SetLength(Result, LPos);
    for I := 0 to LCount - 1 do
      Move(LOld[I][0], Result[I * DescriptorSize], DescriptorSize);
    LDllPos := LPos;
    SetLength(Result, LPos + Length(LDllAnsi) + 1);
    Move(LDllAnsi[0], Result[LPos], Length(LDllAnsi));
    LPos := Length(Result);
    SetLength(LHint, Length(ATargets));
    for I := 0 to High(ATargets) do
    begin
      LPos := (LPos + 1) and not 1;
      SetLength(Result, LPos + 2 + Length(LNames[I]) + 1);
      LAnsi := TEncoding.ANSI.GetBytes(LNames[I]);
      Move(LAnsi[0], Result[LPos + 2], Length(LAnsi));
      LHint[I] := LPos;
      LPos := Length(Result);
    end;
    LPos := (LPos + 7) and not 7;
    SetLength(Result, LPos);
    SetLength(LInt, Length(ATargets));
    LNameBase := LPos;
    for I := 0 to High(ATargets) do
    begin
      SetLength(Result, Length(Result) + 2 * LContext.Step);
      LInt[I] := Length(Result) - 2 * LContext.Step;
      if LContext.Is64 then
        PutThunk(Result, LInt[I], UInt64(ABase) + UInt64(LHint[I]), True)
      else
        PutThunk(Result, LInt[I], UInt64(ABase) + UInt64(LHint[I]), False);
    end;
    if LNameBase < 0 then Exit;
    for I := 0 to High(ATargets) do
    begin
      LT := ATargets[I];
      Put32(Result, (LCount + I) * DescriptorSize, ABase + Cardinal(LInt[I]));
      Put32(Result, (LCount + I) * DescriptorSize + 12, ABase + Cardinal(LDllPos));
      Put32(Result, (LCount + I) * DescriptorSize + 16, LSlots[I]);
    end;
  end;

var
  LT: TImportOverlayTarget;
  I: Integer;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    if (Length(ATargets) = 0) or not ValidText(ALibrary) then
      raise Exception.Create('Nothing to redirect');
    Parse(AImage, LContext);
    if Length(LContext.Descriptors) = 0 then
      raise Exception.Create('The file has no imports');
    if ImportsAreBound(AImage) then
      raise Exception.Create('The imports are bound (the import address table holds addresses); use "Unbind the imports" first');
    SetLength(LNames, Length(ATargets));
    SetLength(LSlots, Length(ATargets));
    for I := 0 to High(ATargets) do
    begin
      LT := ATargets[I];
      if LT.IatRva <> 0 then
      begin
        if (LT.Name = '') or (LT.Name[1] = '#') or not ValidText(LT.Name) then
          raise Exception.Create('Only imports by name can be redirected');
        LNames[I] := LT.Name;
        LSlots[I] := LT.IatRva;
        Continue;
      end;
      if (LT.Descriptor < 0) or (LT.Descriptor >= Length(LContext.Descriptors)) or (LT.Thunk < 0) or
         (LT.Thunk >= Length(LContext.Descriptors[LT.Descriptor].Thunks)) then
        raise Exception.Create('That import is not in the import table');
      with LContext.Descriptors[LT.Descriptor].Thunks[LT.Thunk] do
      begin
        if IsOrdinal or (Name = '') or not ValidText(Name) then
          raise Exception.Create('Only imports by name can be redirected');
        if IatRva = 0 then
          raise Exception.Create('The import has no address table slot');
        LNames[I] := Name;
        LSlots[I] := IatRva;
      end;
    end;
    SetLength(LOld, Length(LContext.Descriptors));
    for I := 0 to High(LOld) do
    begin
      SetLength(LOld[I], DescriptorSize);
      Move(AImage[LContext.Descriptors[I].Offset], LOld[I][0], DescriptorSize);
    end;
    LBlob := Build(0);
    LRequest := Default(TSectionRequest);
    LRequest.Name := '.shimimp';
    LRequest.VirtualSize := Length(LBlob);
    LRequest.Characteristics := $40000040;
    SetLength(LTemp, Length(LBlob));
    LRequest.Data := LTemp;
    LPe := U32(AImage, $3C);
    if AddSectionToImage(AImage, LRequest, AResult, AMessage) then
    begin
      LSecTable := LPe + 24 + U16(AResult, LPe + 20);
      I := U16(AResult, LPe + 6) - 1;
      LRva := U32(AResult, LSecTable + Int64(I) * 40 + 12);
      LRawSize := U32(AResult, LSecTable + Int64(I) * 40 + 16);
      LRaw := U32(AResult, LSecTable + Int64(I) * 40 + 20);
      if (LRawSize < Cardinal(Length(LBlob))) or (LRaw + Length(LBlob) > Length(AResult)) then
        raise Exception.Create('The new section is too small');
    end
    else
    begin
      // no room for another section header: the table goes to the end of the last section instead
      LNoSection := AMessage;
      LSecTable := LPe + 24 + U16(AImage, LPe + 20);
      LLast := -1;
      LBest := 0;
      for I := 0 to U16(AImage, LPe + 6) - 1 do
      begin
        LRawSize := U32(AImage, LSecTable + Int64(I) * 40 + 16);
        LRaw := U32(AImage, LSecTable + Int64(I) * 40 + 20);
        if (LRawSize > 0) and (Int64(LRaw) + LRawSize >= LBest) then
        begin
          LBest := Int64(LRaw) + LRawSize;
          LLast := I;
        end;
      end;
      if LLast < 0 then
        raise Exception.Create('The new import table needs a section: ' + LNoSection);
      LChars := U32(AImage, LSecTable + Int64(LLast) * 40 + 36);
      if ((LChars and $40000000) = 0) or ((LChars and $02000000) <> 0) then
        raise Exception.Create('The new import table needs a section: ' + LNoSection +
          '; the last section is not readable or is discarded after loading');
      LRawSize := U32(AImage, LSecTable + Int64(LLast) * 40 + 16);
      LRaw := U32(AImage, LSecTable + Int64(LLast) * 40 + 20);
      LRva := U32(AImage, LSecTable + Int64(LLast) * 40 + 12) + LRawSize;
      LRaw := LRaw + LRawSize;
      if not ExtendLastSectionInImage(AImage, Length(LBlob), AResult, AMessage) then
        raise Exception.Create('The new import table needs room: ' + LNoSection + '; ' + AMessage);
    end;
    LBlob := Build(LRva);
    Move(LBlob[0], AResult[LRaw], Length(LBlob));
    // the import directory now lives in the new section; the old table stays as dead data
    Put32(AResult, LContext.DirBase + 8, LRva);
    Put32(AResult, LContext.DirBase + 12, Cardinal(Length(LContext.Descriptors) + Length(ATargets) + 1) * DescriptorSize);
    AMessage := Format('%d import(s) redirected to %s through a new import table at RVA 0x%x. ' +
      'The signature and checksum are no longer valid.', [Length(ATargets), ALibrary, LRva]);
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

function ImportThunkIatRva(const AImage: TBytes; const ADescriptor, AThunk: Integer): Cardinal;
var
  LContext: TContext;
begin
  Result := 0;
  try
    Parse(AImage, LContext);
  except
    Exit;
  end;
  if (ADescriptor < 0) or (ADescriptor >= Length(LContext.Descriptors)) then
    Exit;
  if (AThunk < 0) or (AThunk >= Length(LContext.Descriptors[ADescriptor].Thunks)) then
    Exit;
  Result := LContext.Descriptors[ADescriptor].Thunks[AThunk].IatRva;
end;

end.
