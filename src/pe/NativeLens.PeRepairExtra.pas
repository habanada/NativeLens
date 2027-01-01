// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeRepairExtra;

// Repairs that go beyond the header values of NativeLens.PeRepair: header fields left at zero, alignments, an image size
// that is not aligned and data directories that point outside the image or the file. The findings have the same form as
// those of PeRepair, so both lists can be shown and applied together. A value is only offered when the rest of the file
// allows one reading; everything else is left alone.
//
// Filling in zeroed fields follows PE.Image.Defaults of pe-image-for-delphi (public domain).

interface

uses
  System.SysUtils, NativeLens.PeRepair;

// An empty list when there is nothing to add (or the file is not a PE file).
function FindExtraProblems(const AImage: TBytes): TArray<TRepairFinding>;

implementation

const
  PageSize = $1000;
  SectorSize = $200;
  SectionHeaderSize = 40;
  CertificateDirectory = 4;
  DirectoryNames: array[0..15] of string = ('export', 'import', 'resource', 'exception', 'certificate', 'relocation',
    'debug', 'architecture', 'global pointer', 'TLS', 'load configuration', 'bound import', 'import address table',
    'delay import', '.NET header', 'reserved');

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

function FindExtraProblems(const AImage: TBytes): TArray<TRepairFinding>;
var
  LList: TArray<TRepairFinding>;

  function U16(const AOffset: Int64): Word;
  begin
    Result := 0;
    if (AOffset >= 0) and (AOffset + 2 <= Length(AImage)) then
      Move(AImage[AOffset], Result, 2);
  end;

  function U32(const AOffset: Int64): Cardinal;
  begin
    Result := 0;
    if (AOffset >= 0) and (AOffset + 4 <= Length(AImage)) then
      Move(AImage[AOffset], Result, 4);
  end;

  // writes the lowest ASize bytes of AValue
  procedure Fix(const AText: string; const AOffset: Int64; const AValue: UInt64; const ASize: Integer);
  var
    LNew: Integer;
  begin
    if (AOffset < 0) or (AOffset + ASize > Length(AImage)) then
      Exit;
    LNew := Length(LList);
    SetLength(LList, LNew + 1);
    LList[LNew].Text := AText;
    LList[LNew].Fixable := True;
    LList[LNew].Offset := AOffset;
    SetLength(LList[LNew].Bytes, ASize);
    Move(AValue, LList[LNew].Bytes[0], ASize);
  end;

var
  LPe, LOpt, LTable, LDirs, LEntry: Int64;
  LCount, LOptSize, LDirCount, I: Integer;
  LPlus, LPagesFit, LSectorsFit: Boolean;
  LSectionAlign, LFileAlign, LSizeOfImage, LAddress, LSize, LVa, LVs, LRs, LRp: Cardinal;
  LSectionsEnd, LImageEnd, LUnit: UInt64;
begin
  LList := nil;
  Result := nil;
  if (Length(AImage) < $40) or (U16(0) <> $5A4D) then
    Exit;
  LPe := U32($3C);
  if (LPe < 4) or (LPe + 24 > Length(AImage)) or (U32(LPe) <> $00004550) then
    Exit;
  LCount := U16(LPe + 6);
  LOptSize := U16(LPe + 20);
  LOpt := LPe + 24;
  if (U16(LOpt) <> $10B) and (U16(LOpt) <> $20B) then
    Exit;
  LPlus := U16(LOpt) = $20B;
  LTable := LOpt + LOptSize;
  // without a complete section table nothing below can be judged
  if (LCount = 0) or (LCount > 96) or (LTable + Int64(LCount) * SectionHeaderSize > Length(AImage)) then
    Exit;
  LSectionAlign := U32(LOpt + 32);
  LFileAlign := U32(LOpt + 36);
  LSizeOfImage := U32(LOpt + 56);

  LPagesFit := True;
  LSectorsFit := True;
  LSectionsEnd := 0;
  LUnit := PageSize;
  if IsPowerOfTwo(LSectionAlign) then
    LUnit := LSectionAlign;
  for I := 0 to LCount - 1 do
  begin
    LVs := U32(LTable + I * SectionHeaderSize + 8);
    LVa := U32(LTable + I * SectionHeaderSize + 12);
    LRs := U32(LTable + I * SectionHeaderSize + 16);
    LRp := U32(LTable + I * SectionHeaderSize + 20);
    if (LVa < PageSize) or (LVa mod PageSize <> 0) then
      LPagesFit := False;
    if (LRp mod SectorSize <> 0) or (LRs mod SectorSize <> 0) then
      LSectorsFit := False;
    if LVs = 0 then
      LVs := LRs;
    if UInt64(LVa) + RoundUp(LVs, LUnit) > LSectionsEnd then
      LSectionsEnd := UInt64(LVa) + RoundUp(LVs, LUnit);
  end;

  // alignments: only when the section table already follows the usual value
  if (not IsPowerOfTwo(LSectionAlign)) and LPagesFit then
    Fix(Format('SectionAlignment 0x%x is unusable; the sections lie on pages, so it becomes 0x1000', [LSectionAlign]),
      LOpt + 32, PageSize, 4);
  if (not IsPowerOfTwo(LFileAlign)) and LSectorsFit then
    Fix(Format('FileAlignment 0x%x is unusable; the raw data lies on sectors, so it becomes 0x200', [LFileAlign]),
      LOpt + 36, SectorSize, 4);

  // fields the loader needs and a hand-made or damaged file leaves at zero
  if U16(LOpt + 48) = 0 then
  begin
    if LPlus then
      Fix('MajorSubsystemVersion is 0; it becomes 5', LOpt + 48, 5, 2)
    else
      Fix('MajorSubsystemVersion is 0; it becomes 4', LOpt + 48, 4, 2);
  end;
  if (U16(LOpt + 68) = 0) and (U16(LPe + 22) and $2000 = 0) then
    Fix('Subsystem is 0; it becomes 2 (Windows GUI; use 3 for a console program)', LOpt + 68, 2, 2);

  // SizeOfImage that covers the sections but is not aligned (a too small one is handled by PeRepair)
  if IsPowerOfTwo(LSectionAlign) and (LSectionAlign >= PageSize) and (LSizeOfImage >= LSectionsEnd) and
    (LSizeOfImage mod LSectionAlign <> 0) and (RoundUp(LSizeOfImage, LSectionAlign) <= High(Cardinal)) then
    Fix(Format('SizeOfImage 0x%x is not aligned; it becomes 0x%s', [LSizeOfImage,
      IntToHex(RoundUp(LSizeOfImage, LSectionAlign), 1)]), LOpt + 56, RoundUp(LSizeOfImage, LSectionAlign), 4);

  // data directories
  if LPlus then
  begin
    LDirCount := Integer(U32(LOpt + 108) and $FF);
    LDirs := LOpt + 112;
  end
  else
  begin
    LDirCount := Integer(U32(LOpt + 92) and $FF);
    LDirs := LOpt + 96;
  end;
  if LDirCount > 16 then
    LDirCount := 16;
  // a SizeOfImage that is too small must not make valid directories look wrong
  LImageEnd := LSizeOfImage;
  if LSectionsEnd > LImageEnd then
    LImageEnd := LSectionsEnd;
  for I := 0 to LDirCount - 1 do
  begin
    LEntry := LDirs + I * 8;
    if LEntry + 8 > LTable then
      Break;
    LAddress := U32(LEntry);
    LSize := U32(LEntry + 4);
    if LAddress = 0 then
      Continue;
    // the certificate table is the one directory that holds a file offset
    if I = CertificateDirectory then
    begin
      if UInt64(LAddress) + LSize > UInt64(Length(AImage)) then
        Fix(Format('The certificate directory (0x%x + 0x%x) reaches beyond the end of the file; it is cleared',
          [LAddress, LSize]), LEntry, 0, 8);
    end
    else if UInt64(LAddress) + LSize > LImageEnd then
      Fix(Format('The %s directory (0x%x + 0x%x) points outside the image; it is cleared', [DirectoryNames[I], LAddress,
        LSize]), LEntry, 0, 8);
  end;
  Result := LList;
end;

end.
