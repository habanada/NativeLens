// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.DumpPe;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// A PE file made from the memory image of an unpacked program (what an interpreted loader left behind), written for reading and analysis, never started.
// The file has the layout of the memory: every section lies at the file offset that equals its address (file alignment = section alignment), so the bytes of
// the image are the bytes of the file. What is made new: the entry point (the original one), an import directory in a section of its own (the slots of the
// address table get the hint/name entries, as in a file on disk) and the data directory of the address table. The checksum and the bound imports are cleared.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Imports;

// AImage: the memory image, byte index = RVA (the first bytes are the header). AEntryRVA = 0 keeps the entry point of the header. False: the image is no PE image
// or the header has no room for one more section (ANote says why).
function BuildDumpPe(const AImage: TBytes; AEntryRVA: Cardinal; const AImports: TArray<TDelphiImportEntry>; out AExe: TBytes; out ANote: string): Boolean;

implementation

function GetLE(const B: TBytes; O, N: Integer): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := N - 1 downto 0 do
    if O + I < Length(B) then Result := (Result shl 8) or B[O + I];
end;

procedure PutLE(var B: TBytes; O, N: Integer; V: UInt64);
var
  I: Integer;
begin
  for I := 0 to N - 1 do
  begin
    B[O + I] := Byte(V and $FF);
    V := V shr 8;
  end;
end;

function AlignUp(V, A: UInt64): UInt64;
begin
  Result := (V + A - 1) and not (A - 1);
end;

type
  TGroup = record
    Module: string;
    First, Count: Integer;
  end;

function BuildDumpPe(const AImage: TBytes; AEntryRVA: Cardinal; const AImports: TArray<TDelphiImportEntry>; out AExe: TBytes; out ANote: string): Boolean;
var
  LPE, LOpt, LTable, LNum, LElem, LDir, I, J, K, LN: Integer;
  LIs64: Boolean;
  LSecAlign, LSizeOfImage, LFirstVA, LNewVA, LDataSize, LRawNew, LCursor, LDescAt, LIltAt, LNameAt: UInt64;
  LSorted: TArray<TDelphiImportEntry>;
  LGroups: TArray<TGroup>;
  LData: TBytes;
  LVA, LVSize: UInt64;
  LMinSlot, LMaxSlot, LValue, LHintAt: UInt64;
  LText: string;
  LGap, LLast, NumOff: Integer;
  LOwn, LHasIat: Boolean;
  LTmp: TDelphiImportEntry;
begin
  Result := False;
  AExe := nil;
  ANote := '';
  if (Length(AImage) < $400) or (GetLE(AImage, 0, 2) <> $5A4D) then
  begin
    ANote := 'the image has no DOS header';
    Exit;
  end;
  LPE := Integer(GetLE(AImage, $3C, 4));
  if (LPE < $40) or (LPE + $108 > Length(AImage)) or (GetLE(AImage, LPE, 4) <> $4550) then
  begin
    ANote := 'the image has no PE header';
    Exit;
  end;
  LOpt := LPE + 24;
  LIs64 := GetLE(AImage, LOpt, 2) = $20B;
  if (not LIs64) and (GetLE(AImage, LOpt, 2) <> $10B) then
  begin
    ANote := 'the optional header is neither PE32 nor PE32+';
    Exit;
  end;
  if LIs64 then LElem := 8 else LElem := 4;
  if LIs64 then NumOff := 108 else NumOff := 92;
  if LIs64 then LDir := LOpt + 112 else LDir := LOpt + 96;
  LNum := Integer(GetLE(AImage, LPE + 6, 2));
  LTable := LOpt + Integer(GetLE(AImage, LPE + 20, 2));
  LSecAlign := GetLE(AImage, LOpt + 32, 4);
  LSizeOfImage := GetLE(AImage, LOpt + 56, 4);
  if (LNum < 1) or (LNum > 90) or (LSecAlign < $1000) or ((LSecAlign and (LSecAlign - 1)) <> 0) or (LSizeOfImage < $1000) or (LSizeOfImage > UInt64(Length(AImage))) then
  begin
    ANote := 'the sections or the alignment of the image are not usable (section alignment 0x' + IntToHex(LSecAlign, 1) + ', ' + IntToStr(LNum) + ' sections)';
    Exit;
  end;
  if (LTable + LNum * 40 > Length(AImage)) or (GetLE(AImage, LOpt + NumOff, 4) < 2) then
  begin
    ANote := 'the header has no room for the import directory';
    Exit;
  end;
  LHasIat := GetLE(AImage, LOpt + NumOff, 4) >= 13;
  LFirstVA := High(UInt64);
  for I := 0 to LNum - 1 do
  begin
    LVA := GetLE(AImage, LTable + I * 40 + 12, 4);
    if (LVA < LFirstVA) and (GetLE(AImage, LTable + I * 40 + 8, 4) + GetLE(AImage, LTable + I * 40 + 16, 4) > 0) then LFirstVA := LVA;
  end;
  if LFirstVA = High(UInt64) then
  begin
    ANote := 'the image has no section with data';
    Exit;
  end;
  // one more section header when the table has room for it; else the last section grows
  LOwn := (LTable + (LNum + 1) * 40 <= Length(AImage)) and (UInt64(LTable + (LNum + 1) * 40) <= LFirstVA) and (LNum < 96);
  if LOwn then
    for I := LTable + LNum * 40 to LTable + (LNum + 1) * 40 - 1 do
      if AImage[I] <> 0 then LOwn := False;
  LLast := 0;
  for I := 1 to LNum - 1 do
    if GetLE(AImage, LTable + I * 40 + 12, 4) > GetLE(AImage, LTable + LLast * 40 + 12, 4) then LLast := I;
  // the slots, sorted; only entries with a slot inside the image
  SetLength(LSorted, 0);
  for I := 0 to High(AImports) do
    if (AImports[I].SlotRVA >= $100) and (UInt64(AImports[I].SlotRVA) + LElem <= LSizeOfImage) and ((AImports[I].Name <> '') or (AImports[I].Ordinal >= 0)) then
    begin
      SetLength(LSorted, Length(LSorted) + 1);
      LSorted[High(LSorted)] := AImports[I];
    end;
  LGap := Length(LSorted) div 2;
  while LGap > 0 do
  begin
    for I := LGap to High(LSorted) do
    begin
      LTmp := LSorted[I];
      J := I;
      while (J >= LGap) and (LSorted[J - LGap].SlotRVA > LTmp.SlotRVA) do
      begin
        LSorted[J] := LSorted[J - LGap];
        Dec(J, LGap);
      end;
      LSorted[J] := LTmp;
    end;
    LGap := LGap div 2;
  end;
  // one entry per slot
  K := 0;
  for I := 0 to High(LSorted) do
    if (I = 0) or (LSorted[I].SlotRVA <> LSorted[K - 1].SlotRVA) then
    begin
      LSorted[K] := LSorted[I];
      Inc(K);
    end;
  SetLength(LSorted, K);
  // groups: the same library and the slots one after the other
  SetLength(LGroups, 0);
  for I := 0 to High(LSorted) do
    if (Length(LGroups) > 0) and SameText(LGroups[High(LGroups)].Module, LSorted[I].Module) and
      (LSorted[I].SlotRVA = LSorted[LGroups[High(LGroups)].First + LGroups[High(LGroups)].Count - 1].SlotRVA + Cardinal(LElem)) then
      Inc(LGroups[High(LGroups)].Count)
    else
    begin
      SetLength(LGroups, Length(LGroups) + 1);
      LGroups[High(LGroups)].Module := LSorted[I].Module;
      LGroups[High(LGroups)].First := I;
      LGroups[High(LGroups)].Count := 1;
    end;
  LDataSize := UInt64(Length(LGroups) + 1) * 20;
  for I := 0 to High(LGroups) do
    Inc(LDataSize, UInt64(LGroups[I].Count + 1) * LElem);
  LCursor := LDataSize;
  for I := 0 to High(LGroups) do
    Inc(LCursor, Length(LGroups[I].Module) + 1);
  for I := 0 to High(LSorted) do
    if LSorted[I].Name <> '' then Inc(LCursor, 2 + Length(LSorted[I].Name) + 1 + 1);
  LDataSize := LCursor;
  LNewVA := AlignUp(LSizeOfImage, LSecAlign);
  LRawNew := AlignUp(LDataSize, LSecAlign);
  SetLength(AExe, Integer(LNewVA + LRawNew));
  FillChar(AExe[0], Length(AExe), 0);
  Move(AImage[0], AExe[0], Integer(LSizeOfImage));
  SetLength(LData, Integer(LDataSize));
  FillChar(LData[0], Length(LData), 0);
  // layout inside the new section: descriptors, then the lookup tables, then the texts
  LDescAt := 0;
  LIltAt := UInt64(Length(LGroups) + 1) * 20;
  LNameAt := LIltAt;
  for I := 0 to High(LGroups) do
    Inc(LNameAt, UInt64(LGroups[I].Count + 1) * LElem);
  LMinSlot := High(UInt64);
  LMaxSlot := 0;
  for I := 0 to High(LGroups) do
  begin
    // the name of the library
    LText := LGroups[I].Module;
    LHintAt := LNameAt;
    for K := 1 to Length(LText) do LData[Integer(LNameAt) + K - 1] := Byte(Ord(LText[K]) and $FF);
    Inc(LNameAt, Length(LText) + 1);
    // the descriptor: original first thunk, time stamp, forwarder chain, name, first thunk
    PutLE(LData, Integer(LDescAt), 4, LNewVA + LIltAt);
    PutLE(LData, Integer(LDescAt) + 12, 4, LNewVA + LHintAt);
    PutLE(LData, Integer(LDescAt) + 16, 4, LSorted[LGroups[I].First].SlotRVA);
    // the entries of the group
    for K := 0 to LGroups[I].Count - 1 do
    begin
      J := LGroups[I].First + K;
      if LSorted[J].Name <> '' then
      begin
        if (LNameAt and 1) <> 0 then Inc(LNameAt);
        LValue := LNewVA + LNameAt;
        PutLE(LData, Integer(LNameAt), 2, 0);
        for LN := 1 to Length(LSorted[J].Name) do LData[Integer(LNameAt) + 2 + LN - 1] := Byte(Ord(LSorted[J].Name[LN]) and $FF);
        Inc(LNameAt, 2 + Length(LSorted[J].Name) + 1);
      end
      else if LIs64 then LValue := UInt64($8000000000000000) or UInt64(LSorted[J].Ordinal and $FFFF)
      else LValue := UInt64($80000000) or UInt64(LSorted[J].Ordinal and $FFFF);
      PutLE(LData, Integer(LIltAt) + K * LElem, LElem, LValue);
      PutLE(AExe, Integer(LSorted[J].SlotRVA), LElem, LValue);
      if LSorted[J].SlotRVA < LMinSlot then LMinSlot := LSorted[J].SlotRVA;
      if UInt64(LSorted[J].SlotRVA) + LElem > LMaxSlot then LMaxSlot := UInt64(LSorted[J].SlotRVA) + LElem;
    end;
    Inc(LIltAt, UInt64(LGroups[I].Count + 1) * LElem);
    Inc(LDescAt, 20);
  end;
  if LNameAt > UInt64(Length(LData)) then
  begin
    ANote := 'internal: the import section is larger than planned';
    AExe := nil;
    Exit;
  end;
  Move(LData[0], AExe[Integer(LNewVA)], Length(LData));
  // the old sections: the file offset is the address
  for I := 0 to LNum - 1 do
  begin
    LVA := GetLE(AImage, LTable + I * 40 + 12, 4);
    LVSize := GetLE(AImage, LTable + I * 40 + 8, 4);
    if LVSize = 0 then LVSize := GetLE(AImage, LTable + I * 40 + 16, 4);
    LVSize := AlignUp(LVSize, LSecAlign);
    if LVA + LVSize > LSizeOfImage then
      if LVA < LSizeOfImage then LVSize := LSizeOfImage - LVA else LVSize := 0;
    PutLE(AExe, LTable + I * 40 + 16, 4, LVSize);
    if LVSize = 0 then PutLE(AExe, LTable + I * 40 + 20, 4, 0) else PutLE(AExe, LTable + I * 40 + 20, 4, LVA);
  end;
  if LOwn then
  begin
    LText := '.nlimp';
    for K := 1 to Length(LText) do AExe[LTable + LNum * 40 + K - 1] := Byte(Ord(LText[K]));
    PutLE(AExe, LTable + LNum * 40 + 8, 4, LDataSize);
    PutLE(AExe, LTable + LNum * 40 + 12, 4, LNewVA);
    PutLE(AExe, LTable + LNum * 40 + 16, 4, LRawNew);
    PutLE(AExe, LTable + LNum * 40 + 20, 4, LNewVA);
    PutLE(AExe, LTable + LNum * 40 + 36, 4, $C0000040);
    PutLE(AExe, LPE + 6, 2, LNum + 1);
  end
  else
  begin
    LVA := GetLE(AImage, LTable + LLast * 40 + 12, 4);
    PutLE(AExe, LTable + LLast * 40 + 8, 4, LNewVA + LDataSize - LVA);
    PutLE(AExe, LTable + LLast * 40 + 16, 4, LNewVA + LRawNew - LVA);
    PutLE(AExe, LTable + LLast * 40 + 20, 4, LVA);
    PutLE(AExe, LTable + LLast * 40 + 36, 4, GetLE(AImage, LTable + LLast * 40 + 36, 4) or $C0000040);
  end;
  PutLE(AExe, LOpt + 36, 4, LSecAlign);
  PutLE(AExe, LOpt + 56, 4, LNewVA + AlignUp(LDataSize, LSecAlign));
  PutLE(AExe, LOpt + 60, 4, LFirstVA);
  PutLE(AExe, LOpt + 64, 4, 0);
  if AEntryRVA <> 0 then PutLE(AExe, LOpt + 16, 4, AEntryRVA);
  // import directory and address table (without imports found the stale directory of the packed file is dropped)
  if Length(LGroups) = 0 then
  begin
    PutLE(AExe, LDir + 8, 4, 0);
    PutLE(AExe, LDir + 12, 4, 0);
  end
  else
  begin
    PutLE(AExe, LDir + 8, 4, LNewVA);
    PutLE(AExe, LDir + 12, 4, UInt64(Length(LGroups) + 1) * 20);
    if LHasIat and (LMaxSlot - LMinSlot <= $20000) then
    begin
      PutLE(AExe, LDir + 12 * 8, 4, LMinSlot);
      PutLE(AExe, LDir + 12 * 8 + 4, 4, LMaxSlot - LMinSlot);
    end
    else if LHasIat then
    begin
      PutLE(AExe, LDir + 12 * 8, 4, 0);
      PutLE(AExe, LDir + 12 * 8 + 4, 4, 0);
    end;
  end;
  if LHasIat then
  begin
    PutLE(AExe, LDir + 11 * 8, 4, 0);
    PutLE(AExe, LDir + 11 * 8 + 4, 4, 0);
  end;
  if LOwn then LText := ' + .nlimp' else LText := ', imports in the last section';
  ANote := Format('PE file from the memory image: %d sections%s, %d import DLLs, %d imports', [LNum, LText, Length(LGroups), Length(LSorted)]);
  Result := True;
end;

end.
