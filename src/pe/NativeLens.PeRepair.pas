// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeRepair;

// Finds header values of a damaged or hand-made PE file that make the Windows loader reject it (or that cannot be right)
// and says what each could be set to. Nothing is changed here: every fixable finding carries the bytes to write, so the
// caller can show them first and apply them as ordinary, undoable edits.

interface

uses
  System.SysUtils;

type
  TRepairFinding = record
    Text: string;
    // False: reported only (a guess would do more harm than good)
    Fixable: Boolean;
    // file offset and new bytes of a fixable finding
    Offset: Int64;
    Bytes: TBytes;
  end;

// An empty list means the headers look fine (or the file is not a PE file).
function FindHeaderProblems(const AImage: TBytes): TArray<TRepairFinding>;

// Writes the bytes of all fixable findings into AImage.
procedure ApplyHeaderRepairs(var AImage: TBytes; const AFindings: TArray<TRepairFinding>);

implementation

uses
  System.Math;

const
  SectionHeaderSize = 40;

type
  TFinder = class
  private
    FData: TBytes;
    FList: TArray<TRepairFinding>;
    function U16(const AOffset: Int64): Word;
    function U32(const AOffset: Int64): Cardinal;
    procedure Report(const AText: string);
    procedure Fix(const AText: string; const AOffset: Int64; const AValue: Cardinal);
  public
    function Run(const AImage: TBytes): TArray<TRepairFinding>;
  end;

function RoundUp(const AValue, AUnit: UInt64): UInt64;
begin
  if AUnit = 0 then
    Exit(AValue);
  Result := ((AValue + AUnit - 1) div AUnit) * AUnit;
end;

function IsPowerOfTwo(const AValue: Cardinal): Boolean;
begin
  Result := (AValue <> 0) and ((AValue and (AValue - 1)) = 0);
end;

function TFinder.U16(const AOffset: Int64): Word;
begin
  if (AOffset >= 0) and (AOffset + 2 <= Length(FData)) then
    Move(FData[AOffset], Result, 2)
  else
    Result := 0;
end;

function TFinder.U32(const AOffset: Int64): Cardinal;
begin
  if (AOffset >= 0) and (AOffset + 4 <= Length(FData)) then
    Move(FData[AOffset], Result, 4)
  else
    Result := 0;
end;

procedure TFinder.Report(const AText: string);
begin
  SetLength(FList, Length(FList) + 1);
  FList[High(FList)].Text := AText;
  FList[High(FList)].Fixable := False;
  FList[High(FList)].Offset := -1;
  FList[High(FList)].Bytes := nil;
end;

procedure TFinder.Fix(const AText: string; const AOffset: Int64; const AValue: Cardinal);
begin
  SetLength(FList, Length(FList) + 1);
  FList[High(FList)].Text := AText;
  FList[High(FList)].Fixable := True;
  FList[High(FList)].Offset := AOffset;
  SetLength(FList[High(FList)].Bytes, 4);
  Move(AValue, FList[High(FList)].Bytes[0], 4);
end;

function TFinder.Run(const AImage: TBytes): TArray<TRepairFinding>;
var
  LPe, LOpt, LTable, LTableEnd, LDirCount: Int64;
  LMagic: Word;
  LCount, LOptSize, LMachine: Integer;
  LPlus: Boolean;
  LSectionAlign, LFileAlign, LSizeOfImage, LSizeOfHeaders, LEntry: Cardinal;
  LImageBase: UInt64;
  I: Integer;
  LVa, LVs, LRs, LRp: Cardinal;
  LNeeded, LEnd, LMinRaw, LMinVa, LPrevEnd, LNewHeaders, LUnit: UInt64;
  LCovered: Boolean;
  LExpected: Integer;
  LDirOffset: Int64;
  LV, LNewSize: UInt64;
  LKind: string;
  LWide: Boolean;
begin
  FData := AImage;
  FList := nil;
  Result := nil;
  if (Length(FData) < $40) or (FData[0] <> Ord('M')) or (FData[1] <> Ord('Z')) then
    Exit;
  LPe := U32($3C);
  if (LPe < 4) or (LPe + 24 > Length(FData)) or (U32(LPe) <> $00004550) then
    Exit;
  LMachine := U16(LPe + 4);
  LCount := U16(LPe + 6);
  LOptSize := U16(LPe + 20);
  LOpt := LPe + 24;
  LMagic := U16(LOpt);
  if (LMagic <> $10B) and (LMagic <> $20B) then
  begin
    Report(Format('The optional header magic is 0x%x; it must be 0x10B (PE32) or 0x20B (PE32+)', [LMagic]));
    Exit(FList);
  end;
  LPlus := LMagic = $20B;
  LWide := (LMachine = $8664) or (LMachine = $AA64) or (LMachine = $0200);
  if LPlus then
    LKind := 'PE32+'
  else
    LKind := 'PE32';
  if LPlus <> LWide then
    Report(Format('The machine 0x%x does not fit the %s optional header', [LMachine, LKind]));
  LSectionAlign := U32(LOpt + 32);
  LFileAlign := U32(LOpt + 36);
  LSizeOfImage := U32(LOpt + 56);
  LSizeOfHeaders := U32(LOpt + 60);
  LEntry := U32(LOpt + 16);
  if LPlus then
  begin
    LImageBase := UInt64(U32(LOpt + 24)) or (UInt64(U32(LOpt + 28)) shl 32);
    LDirCount := U32(LOpt + 108);
    LDirOffset := LOpt + 108;
    LExpected := 112;
  end
  else
  begin
    LImageBase := U32(LOpt + 28);
    LDirCount := U32(LOpt + 92);
    LDirOffset := LOpt + 92;
    LExpected := 96;
  end;
  // data directories
  if LDirCount > 16 then
    Fix(Format('NumberOfRvaAndSizes is %d; there are 16 data directories', [LDirCount]), LDirOffset, 16);
  if (LDirCount <= 16) and (LOptSize <> LExpected + LDirCount * 8) then
    Report(Format('SizeOfOptionalHeader is 0x%x, but %d data directories need 0x%x', [LOptSize, LDirCount,
      LExpected + LDirCount * 8]));
  // alignments
  if not IsPowerOfTwo(LSectionAlign) then
    Report(Format('SectionAlignment 0x%x is not a power of two', [LSectionAlign]));
  if not IsPowerOfTwo(LFileAlign) then
    Report(Format('FileAlignment 0x%x is not a power of two', [LFileAlign]))
  else if (LSectionAlign >= $1000) and (LFileAlign > LSectionAlign) then
    Report(Format('FileAlignment 0x%x is bigger than SectionAlignment 0x%x', [LFileAlign, LSectionAlign]));
  if (LImageBase and $FFFF) <> 0 then
    Report(Format('ImageBase 0x%s is not a multiple of 0x10000', [IntToHex(LImageBase, 1)]));
  // sections
  LTable := LOpt + LOptSize;
  if LCount = 0 then
    Report('The file has no sections')
  else if LTable + Int64(LCount) * SectionHeaderSize > Length(FData) then
    Report(Format('The section table (%d sections) reaches beyond the end of the file', [LCount]));
  LCount := Min(LCount, 96);
  LNeeded := 0;
  LMinRaw := 0;
  LMinVa := 0;
  LPrevEnd := 0;
  LCovered := False;
  LUnit := $1000;
  if LSectionAlign <> 0 then
    LUnit := LSectionAlign;
  for I := 0 to LCount - 1 do
  begin
    if LTable + (I + 1) * SectionHeaderSize > Length(FData) then
      Break;
    LVs := U32(LTable + I * SectionHeaderSize + 8);
    LVa := U32(LTable + I * SectionHeaderSize + 12);
    LRs := U32(LTable + I * SectionHeaderSize + 16);
    LRp := U32(LTable + I * SectionHeaderSize + 20);
    LV := LRs;
    if LVs <> 0 then
      LV := LVs;
    LEnd := UInt64(LVa) + RoundUp(LV, LUnit);
    if LEnd > LNeeded then
      LNeeded := LEnd;
    if (LEntry <> 0) and (LEntry >= LVa) and (LEntry < LEnd) then
      LCovered := True;
    if (LSectionAlign >= $1000) and (LVa mod LSectionAlign <> 0) then
      Report(Format('Section %d: VirtualAddress 0x%x is not a multiple of SectionAlignment', [I + 1, LVa]));
    if (I > 0) and (LVa < LPrevEnd) then
      Report(Format('Section %d starts at 0x%x, before the end of the previous one (0x%s)', [I + 1, LVa,
        IntToHex(LPrevEnd, 1)]));
    LPrevEnd := LEnd;
    if (LVa <> 0) and ((LMinVa = 0) or (LVa < LMinVa)) then
      LMinVa := LVa;
    if (LRp <> 0) and (LRs <> 0) then
    begin
      if (LMinRaw = 0) or (LRp < LMinRaw) then
        LMinRaw := LRp;
      if (UInt64(LRp) + LRs > UInt64(Length(FData))) and (LRp >= Length(FData)) then
        // the pointer itself is outside the file: Windows still maps such a file, a guess would break it
        Report(Format('Section %d: its raw data pointer 0x%x lies beyond the end of the file (0x%x)', [I + 1, LRp,
          Length(FData)]))
      else if UInt64(LRp) + LRs > UInt64(Length(FData)) then
      begin
        LNewSize := Length(FData) - LRp;
        Fix(Format('Section %d: its raw data (0x%x + 0x%x) reaches beyond the end of the file (0x%x); the size becomes 0x%s',
          [I + 1, LRp, LRs, Length(FData), IntToHex(LNewSize, 1)]), LTable + I * SectionHeaderSize + 16,
          Cardinal(LNewSize));
      end;
    end;
  end;
  LNeeded := RoundUp(Max(LNeeded, LSizeOfHeaders), LUnit);
  if (LCount > 0) and (UInt64(LSizeOfImage) < LNeeded) and (LNeeded < $80000000) then
    Fix(Format('SizeOfImage 0x%x is smaller than the end of the last section; it becomes 0x%s', [LSizeOfImage,
      IntToHex(LNeeded, 1)]), LOpt + 56, Cardinal(LNeeded))
  else if (LSectionAlign >= $1000) and (LSizeOfImage mod LSectionAlign <> 0) then
    Report(Format('SizeOfImage 0x%x is not a multiple of SectionAlignment', [LSizeOfImage]));
  // headers
  LTableEnd := LTable + Int64(LCount) * SectionHeaderSize;
  if (LCount > 0) and (UInt64(LSizeOfHeaders) < UInt64(LTableEnd)) then
  begin
    LUnit := $200;
    if IsPowerOfTwo(LFileAlign) and (LFileAlign >= $200) then
      LUnit := LFileAlign;
    LNewHeaders := RoundUp(LTableEnd, LUnit);
    if (LMinRaw <> 0) and (LNewHeaders > LMinRaw) then
      LNewHeaders := RoundUp(LTableEnd, $200);
    // the headers are mapped at RVA 0, so they must also end before the first section's virtual address
    if ((LMinRaw <> 0) and (LNewHeaders > LMinRaw)) or ((LMinVa <> 0) and (LNewHeaders > LMinVa)) or
      (LNewHeaders > UInt64(Length(FData))) then
      Report(Format('SizeOfHeaders 0x%x does not cover the section table (0x%x) and the first section starts too ' +
        'early to move it', [LSizeOfHeaders, LTableEnd]))
    else
      Fix(Format('SizeOfHeaders 0x%x does not cover the section table (ends at 0x%x); it becomes 0x%s', [LSizeOfHeaders,
        LTableEnd, IntToHex(LNewHeaders, 1)]), LOpt + 60, Cardinal(LNewHeaders));
  end
  else if (LMinRaw <> 0) and (UInt64(LSizeOfHeaders) > LMinRaw) then
    Report(Format('SizeOfHeaders 0x%x reaches into the first section data (0x%x)', [LSizeOfHeaders, LMinRaw]));
  if (LEntry <> 0) and not LCovered and (LCount > 0) then
    Report(Format('The entry point 0x%x lies outside every section', [LEntry]));
  Result := FList;
end;

function FindHeaderProblems(const AImage: TBytes): TArray<TRepairFinding>;
var
  LFinder: TFinder;
begin
  LFinder := TFinder.Create;
  try
    Result := LFinder.Run(AImage);
  finally
    LFinder.Free;
  end;
end;

procedure ApplyHeaderRepairs(var AImage: TBytes; const AFindings: TArray<TRepairFinding>);
var
  LFinding: TRepairFinding;
begin
  for LFinding in AFindings do
    if LFinding.Fixable and (LFinding.Offset >= 0) and (LFinding.Offset + Length(LFinding.Bytes) <= Length(AImage)) then
      Move(LFinding.Bytes[0], AImage[LFinding.Offset], Length(LFinding.Bytes));
end;

end.
