// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeProvenance;

// Where do the bytes at an RVA come from? NativeLens.PeLayout says which file offset the loader maps there (or none).
// This unit adds the reason: header bytes, raw data of a section, the zero filled tail of a section, a gap between
// sections or the area behind the image. When the declared ranges of several sections cover the RVA (damaged or
// hand-made files) every candidate is listed and the answer is marked ambiguous; the loader's choice is named.

interface

uses
  System.SysUtils;

type
  TByteSource = (bsOutside, bsHeaders, bsRawData, bsZeroFill, bsGap);

  TProvenanceCandidate = record
    // 1-based number and name of the section
    Number: Integer;
    Name: string;
    Source: TByteSource;
    // -1 when the bytes are not from the file
    FileOffset: Int64;
    // True for the section the Windows loader maps at this RVA
    LoaderChoice: Boolean;
  end;

  TProvenance = record
    Rva: UInt64;
    Source: TByteSource;
    FileOffset: Int64;
    Candidates: TArray<TProvenanceCandidate>;
    // more than one section covers the RVA
    Ambiguous: Boolean;
    Text: string;
  end;

function SourceText(const ASource: TByteSource): string;

// False when AImage is not a PE file.
function ExplainRva(const AImage: TBytes; const ARva: UInt64; out AResult: TProvenance): Boolean;

implementation

uses
  System.Math, NativeLens.PeLayout;

const
  PageSize = $1000;

function RoundUp(const AValue, AUnit: UInt64): UInt64;
begin
  if AUnit = 0 then
    Exit(AValue);
  Result := ((AValue + AUnit - 1) div AUnit) * AUnit;
end;

function SourceText(const ASource: TByteSource): string;
begin
  case ASource of
    bsOutside: Result := 'behind the image (not mapped)';
    bsHeaders: Result := 'header bytes of the file';
    bsRawData: Result := 'raw data of a section';
    bsZeroFill: Result := 'zero filled (no file data)';
  else
    Result := 'gap between sections (not mapped)';
  end;
end;

// Names of the sections as written in the section table (empty strings when the table cannot be read).
function SectionNames(const AImage: TBytes; const ACount: Integer): TArray<string>;
var
  LPe, LTable: Int64;
  LOptSize, I, J: Integer;
  LName: string;
begin
  SetLength(Result, ACount);
  if Length(AImage) < $40 then
    Exit;
  LPe := 0;
  Move(AImage[$3C], LPe, 4);
  if (LPe < 4) or (LPe + 24 > Length(AImage)) then
    Exit;
  LOptSize := 0;
  Move(AImage[LPe + 20], LOptSize, 2);
  LTable := LPe + 24 + LOptSize;
  for I := 0 to ACount - 1 do
  begin
    if LTable + (I + 1) * 40 > Length(AImage) then
      Break;
    LName := '';
    for J := 0 to 7 do
    begin
      if AImage[LTable + I * 40 + J] = 0 then
        Break;
      LName := LName + Char(AImage[LTable + I * 40 + J]);
    end;
    Result[I] := LName;
  end;
end;

function ExplainRva(const AImage: TBytes; const ARva: UInt64; out AResult: TProvenance): Boolean;
var
  LLayout: TLayout;
  LNames: TArray<string>;
  I, LChosen: Integer;
  LSpan: UInt64;
  LCandidate: TProvenanceCandidate;
  LDelta: UInt64;
  LLine: string;
begin
  AResult := Default(TProvenance);
  AResult.Rva := ARva;
  AResult.FileOffset := -1;
  Result := LayoutFromImage(AImage, LLayout);
  if not Result then
    Exit;
  LNames := SectionNames(AImage, Length(LLayout.Sections));
  LChosen := LayoutSectionOfRva(LLayout, ARva);

  if (LLayout.SizeOfImage <> 0) and (ARva >= Max(RoundUp(LLayout.SizeOfImage, PageSize), UInt64(PageSize))) then
  begin
    AResult.Source := bsOutside;
    AResult.Text := Format('RVA 0x%s lies behind the image (SizeOfImage 0x%x): %s.',
      [IntToHex(ARva, 1), LLayout.SizeOfImage, SourceText(bsOutside)]);
    Exit;
  end;

  // every section whose declared range covers the RVA (the loader cuts overlaps; the declaration shows them)
  for I := 0 to High(LLayout.Sections) do
  begin
    LSpan := LLayout.Sections[I].VirtualSize;
    if LSpan = 0 then
      LSpan := LLayout.Sections[I].RawSize;
    LSpan := RoundUp(Max(LSpan, LLayout.Sections[I].MappedRawSize), LLayout.SectionAlignment);
    if (ARva < LLayout.Sections[I].VirtualAddress) or (ARva >= UInt64(LLayout.Sections[I].VirtualAddress) + LSpan) then
      Continue;
    LCandidate := Default(TProvenanceCandidate);
    LCandidate.Number := I + 1;
    LCandidate.Name := LNames[I];
    LCandidate.FileOffset := -1;
    LCandidate.LoaderChoice := I = LChosen;
    LDelta := ARva - LLayout.Sections[I].VirtualAddress;
    if (LLayout.Sections[I].MappedRawPointer >= 0) and (LDelta < LLayout.Sections[I].MappedRawSize) and
      (LLayout.Sections[I].MappedRawPointer + Int64(LDelta) < LLayout.FileSize) then
    begin
      LCandidate.Source := bsRawData;
      LCandidate.FileOffset := LLayout.Sections[I].MappedRawPointer + Int64(LDelta);
    end
    else
      LCandidate.Source := bsZeroFill;
    AResult.Candidates := AResult.Candidates + [LCandidate];
  end;
  AResult.Ambiguous := Length(AResult.Candidates) > 1;

  if LChosen >= 0 then
  begin
    for LCandidate in AResult.Candidates do
      if LCandidate.LoaderChoice then
      begin
        AResult.Source := LCandidate.Source;
        AResult.FileOffset := LCandidate.FileOffset;
      end;
  end
  else if (ARva < LLayout.SizeOfHeaders) or (Length(LLayout.Sections) = 0) then
  begin
    if ARva < UInt64(LLayout.FileSize) then
    begin
      AResult.Source := bsHeaders;
      AResult.FileOffset := Int64(ARva);
    end
    else
      AResult.Source := bsGap;
  end
  else
    AResult.Source := bsGap;

  AResult.Text := Format('RVA 0x%s: %s', [IntToHex(ARva, 1), SourceText(AResult.Source)]);
  if AResult.FileOffset >= 0 then
    AResult.Text := AResult.Text + Format(', file offset 0x%x', [AResult.FileOffset]);
  AResult.Text := AResult.Text + '.';
  if (AResult.Source = bsGap) and (Length(AResult.Candidates) > 0) then
    AResult.Text := AResult.Text + ' (the loader maps no section here although a section header declares it)';
  if AResult.Ambiguous then
  begin
    AResult.Text := AResult.Text + sLineBreak + 'AMBIGUOUS: the declared ranges of several sections cover this RVA:';
    for LCandidate in AResult.Candidates do
    begin
      LLine := Format('  section %d %s: %s', [LCandidate.Number, LCandidate.Name, SourceText(LCandidate.Source)]);
      if LCandidate.FileOffset >= 0 then
        LLine := LLine + Format(' at file offset 0x%x', [LCandidate.FileOffset]);
      if LCandidate.LoaderChoice then
        LLine := LLine + '  <-- what the loader maps';
      AResult.Text := AResult.Text + sLineBreak + LLine;
    end;
  end
  else if Length(AResult.Candidates) = 1 then
    AResult.Text := AResult.Text + Format(' Section %d %s.', [AResult.Candidates[0].Number, AResult.Candidates[0].Name]);
end;

end.
