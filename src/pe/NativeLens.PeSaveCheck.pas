// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSaveCheck;

// A last look at the bytes of a PE file before they are written to disk. Nothing is changed here: the findings say what
// would be wrong with the file (header values the loader rejects, overlapping sections, data directories that point
// outside the image, a checksum that no longer matches, a signature that the edit breaks).

interface

uses
  System.SysUtils;

type
  TSaveSeverity = (ssInfo, ssWarning, ssError);

  TSaveFinding = record
    Severity: TSaveSeverity;
    Text: string;
  end;

// AChanged: the bytes differ from the file on disk (a signature does not survive that).
function CheckImageBeforeSave(const AImage: TBytes; const AChanged: Boolean): TArray<TSaveFinding>;

// The worst severity of the list (ssInfo for an empty list).
function WorstSeverity(const AFindings: TArray<TSaveFinding>): TSaveSeverity;

function SaveFindingsText(const AFindings: TArray<TSaveFinding>): string;

implementation

uses
  System.Math, System.Generics.Collections, System.Generics.Defaults,
  NativeLens.PeRepair, NativeLens.PeTree;

const
  SectionSize = 40;
  DirectoryNames: array [0..15] of string = ('Export', 'Import', 'Resource', 'Exception', 'Security',
    'Base relocation', 'Debug', 'Architecture', 'Global pointer', 'TLS', 'Load config', 'Bound import', 'IAT',
    'Delay import', 'CLR', 'Reserved');

type
  TSpan = record
    First: UInt64;
    Size: UInt64;
    Index: Integer;
  end;

function U16(const A: TBytes; const AOffset: Int64): Word;
begin
  Result := 0;
  if (AOffset >= 0) and (AOffset + 2 <= Length(A)) then
    Move(A[AOffset], Result, 2);
end;

function U32(const A: TBytes; const AOffset: Int64): Cardinal;
begin
  Result := 0;
  if (AOffset >= 0) and (AOffset + 4 <= Length(A)) then
    Move(A[AOffset], Result, 4);
end;

procedure Add(var AList: TArray<TSaveFinding>; const ASeverity: TSaveSeverity; const AText: string);
var
  LFinding: TSaveFinding;
begin
  LFinding.Severity := ASeverity;
  LFinding.Text := AText;
  AList := AList + [LFinding];
end;

function RoundUp(const AValue, AUnit: UInt64): UInt64;
begin
  if AUnit = 0 then
    Result := AValue
  else
    Result := (AValue + AUnit - 1) div AUnit * AUnit;
end;

function CheckImageBeforeSave(const AImage: TBytes; const AChanged: Boolean): TArray<TSaveFinding>;
var
  LPe, LOpt, LTable, LDirs: Int64;
  LCount, LOptSize, LDirCount, I, J: Integer;
  LPlus: Boolean;
  LSizeOfImage, LSizeOfHeaders, LSectionAlign: Cardinal;
  LRva, LSize, LStored, LCalculated: Cardinal;
  LHeaders: TArray<TRepairFinding>;
  LHeader: TRepairFinding;
  LRaw, LVirtual: TArray<TSpan>;
  LSpan: TSpan;
  LVs, LRs, LVa, LRp: Cardinal;
  LInside: Boolean;
  LName: string;
begin
  Result := nil;
  if (Length(AImage) < $40) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
  begin
    Add(Result, ssError, 'The bytes do not start with MZ: this is no PE file any more.');
    Exit;
  end;
  LPe := U32(AImage, $3C);
  if (LPe < 4) or (LPe + 24 > Length(AImage)) or (U32(AImage, LPe) <> $00004550) then
  begin
    Add(Result, ssError, 'The PE signature is missing or lies outside the file.');
    Exit;
  end;

  LHeaders := FindHeaderProblems(AImage);
  for LHeader in LHeaders do
    if LHeader.Fixable then
      Add(Result, ssWarning, LHeader.Text + ' (fixable with Repair headers)')
    else
      Add(Result, ssWarning, LHeader.Text);

  LCount := U16(AImage, LPe + 6);
  LOptSize := U16(AImage, LPe + 20);
  LOpt := LPe + 24;
  LPlus := U16(AImage, LOpt) = $20B;
  if (U16(AImage, LOpt) <> $10B) and not LPlus then
    Exit;
  LSectionAlign := U32(AImage, LOpt + 32);
  LSizeOfImage := U32(AImage, LOpt + 56);
  LSizeOfHeaders := U32(AImage, LOpt + 60);
  if LPlus then
  begin
    LDirs := LOpt + 112;
    LDirCount := Min(U32(AImage, LOpt + 108), 16);
  end
  else
  begin
    LDirs := LOpt + 96;
    LDirCount := Min(U32(AImage, LOpt + 92), 16);
  end;

  // raw data and virtual ranges of the sections
  LTable := LOpt + LOptSize;
  LCount := Min(LCount, 96);
  for I := 0 to LCount - 1 do
  begin
    if LTable + (I + 1) * SectionSize > Length(AImage) then
      Break;
    LVs := U32(AImage, LTable + I * SectionSize + 8);
    LVa := U32(AImage, LTable + I * SectionSize + 12);
    LRs := U32(AImage, LTable + I * SectionSize + 16);
    LRp := U32(AImage, LTable + I * SectionSize + 20);
    LSpan.Index := I + 1;
    if (LRp <> 0) and (LRs <> 0) then
    begin
      LSpan.First := LRp;
      LSpan.Size := LRs;
      LRaw := LRaw + [LSpan];
    end;
    LSpan.First := LVa;
    LSpan.Size := RoundUp(Max(LVs, LRs), Max(LSectionAlign, 1));
    LVirtual := LVirtual + [LSpan];
  end;

  // sections whose raw data overlaps (the virtual overlap is reported by the header check)
  TArray.Sort<TSpan>(LRaw, TComparer<TSpan>.Construct(
    function(const A, B: TSpan): Integer
    begin
      if A.First < B.First then
        Result := -1
      else if A.First > B.First then
        Result := 1
      else
        Result := 0;
    end));
  for I := 1 to High(LRaw) do
    if LRaw[I].First < LRaw[I - 1].First + LRaw[I - 1].Size then
      Add(Result, ssError, Format('The raw data of section %d (0x%x) starts inside the raw data of section %d (ends at 0x%x).',
        [LRaw[I].Index, LRaw[I].First, LRaw[I - 1].Index, LRaw[I - 1].First + LRaw[I - 1].Size]));

  // data directories
  for I := 0 to LDirCount - 1 do
  begin
    LRva := U32(AImage, LDirs + I * 8);
    LSize := U32(AImage, LDirs + I * 8 + 4);
    if (LRva = 0) and (LSize = 0) then
      Continue;
    LName := DirectoryNames[I];
    if I = 4 then
    begin
      // the certificate table is addressed by file offset, not by RVA
      if UInt64(LRva) + LSize > UInt64(Length(AImage)) then
        Add(Result, ssError, Format('The certificate table (0x%x + 0x%x) reaches beyond the end of the file (0x%x).',
          [LRva, LSize, Length(AImage)]));
      Continue;
    end;
    if LRva = 0 then
    begin
      Add(Result, ssWarning, Format('The %s directory has a size (0x%x) but no address.', [LName, LSize]));
      Continue;
    end;
    if UInt64(LRva) + LSize > LSizeOfImage then
    begin
      Add(Result, ssError, Format('The %s directory (RVA 0x%x, size 0x%x) reaches beyond SizeOfImage (0x%x).',
        [LName, LRva, LSize, LSizeOfImage]));
      Continue;
    end;
    LInside := LRva < LSizeOfHeaders;
    for J := 0 to High(LVirtual) do
      if (LRva >= LVirtual[J].First) and (UInt64(LRva) < LVirtual[J].First + LVirtual[J].Size) then
      begin
        LInside := True;
        Break;
      end;
    if not LInside then
      Add(Result, ssError, Format('The %s directory (RVA 0x%x) lies in no section and not in the headers.',
        [LName, LRva]));
  end;

  // checksum
  LStored := U32(AImage, LOpt + 64);
  LCalculated := ComputePeChecksum(AImage, LPe);
  if LStored = 0 then
    Add(Result, ssInfo, 'The checksum is 0 (not set). That is fine for most programs; drivers and some system DLLs need it.')
  else if LStored <> LCalculated then
    Add(Result, ssWarning, Format('The stored checksum 0x%s does not match the bytes (calculated 0x%s); the Checksum command sets it.',
      [IntToHex(LStored, 8), IntToHex(LCalculated, 8)]));

  // signature
  if (LDirCount > 4) and (U32(AImage, LDirs + 4 * 8) <> 0) and (U32(AImage, LDirs + 4 * 8 + 4) <> 0) then
    if AChanged then
      Add(Result, ssWarning, 'The file carries a digital signature. This edit invalidates it (the signature covers the bytes of the file).')
    else
      Add(Result, ssInfo, 'The file carries a digital signature (not verified here).');
end;

function WorstSeverity(const AFindings: TArray<TSaveFinding>): TSaveSeverity;
var
  LFinding: TSaveFinding;
begin
  Result := ssInfo;
  for LFinding in AFindings do
    if LFinding.Severity > Result then
      Result := LFinding.Severity;
end;

function SaveFindingsText(const AFindings: TArray<TSaveFinding>): string;
const
  Tag: array [TSaveSeverity] of string = ('info', 'warning', 'ERROR');
  MaxLines = 14;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Min(Length(AFindings), MaxLines) - 1 do
    Result := Result + Format('[%s] %s', [Tag[AFindings[I].Severity], AFindings[I].Text]) + sLineBreak;
  if Length(AFindings) > MaxLines then
    Result := Result + Format('... and %d more', [Length(AFindings) - MaxLines]) + sLineBreak;
  Result := TrimRight(Result);
end;

end.
