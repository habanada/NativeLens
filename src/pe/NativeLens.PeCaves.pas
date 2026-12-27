// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeCaves;

// Places in a PE file where code or data can be put without making the file bigger: runs of padding inside the mapped data
// of a section, the slack behind the section table, and the part of a section that is zero filled in memory only.

interface

uses
  System.SysUtils, System.Generics.Collections, System.Generics.Defaults, NativeLens.PeLayout;

type
  TCaveKind = (cvPadding, cvHeaderSlack, cvMemoryOnly);

  TCave = record
    Kind: TCaveKind;
    // file offset (-1 for a cave that exists in memory only)
    Offset: Int64;
    Rva: UInt64;
    Size: UInt64;
    Fill: Byte;
    Section: Integer;
  end;

// ACharacteristics holds the section characteristics in the order of ALayout.Sections; AHeadersEnd is the file offset right
// behind the section table. At most AMax caves are returned (the biggest ones), sorted by RVA.
function FindCaves(const AImage: TBytes; const ALayout: TLayout; const ACharacteristics: TArray<Cardinal>;
  const AHeadersEnd: Int64; const AMinSize, AMax: Integer): TArray<TCave>;

implementation

const
  ScnExecute = $20000000;

procedure Collect(const AList: TList<TCave>; const AImage: TBytes; const AStart, AEnd: Int64; const ARvaBase: UInt64;
  const ASection: Integer; const AExecutable: Boolean; const AMinSize: Integer);
var
  LPos, LRunStart: Int64;
  LFill: Byte;
  LCave: TCave;
begin
  LPos := AStart;
  while LPos < AEnd do
  begin
    LFill := AImage[LPos];
    if (LFill = 0) or ((LFill = $CC) and AExecutable) then
    begin
      LRunStart := LPos;
      while (LPos < AEnd) and (AImage[LPos] = LFill) do
        Inc(LPos);
      if LPos - LRunStart >= AMinSize then
      begin
        LCave.Kind := cvPadding;
        LCave.Offset := LRunStart;
        LCave.Rva := ARvaBase + UInt64(LRunStart - AStart);
        LCave.Size := UInt64(LPos - LRunStart);
        LCave.Fill := LFill;
        LCave.Section := ASection;
        AList.Add(LCave);
      end;
    end
    else
      Inc(LPos);
  end;
end;

function FindCaves(const AImage: TBytes; const ALayout: TLayout; const ACharacteristics: TArray<Cardinal>;
  const AHeadersEnd: Int64; const AMinSize, AMax: Integer): TArray<TCave>;
var
  LList: TList<TCave>;
  LCave: TCave;
  I: Integer;
  LStart, LEnd, LFirst: Int64;
  LExecutable: Boolean;
begin
  LList := TList<TCave>.Create;
  try
    // behind the section table, up to the first section's data (or SizeOfHeaders)
    LFirst := ALayout.SizeOfHeaders;
    for I := 0 to High(ALayout.Sections) do
      if (ALayout.Sections[I].MappedRawPointer > 0) and (ALayout.Sections[I].MappedRawSize > 0) and
        (ALayout.Sections[I].MappedRawPointer < LFirst) then
        LFirst := ALayout.Sections[I].MappedRawPointer;
    if LFirst > Length(AImage) then
      LFirst := Length(AImage);
    if (AHeadersEnd > 0) and (LFirst - AHeadersEnd >= 16) then
    begin
      LStart := AHeadersEnd;
      while (LStart < LFirst) and (AImage[LStart] = 0) do
        Inc(LStart);
      if LStart - AHeadersEnd >= 16 then
      begin
        LCave.Kind := cvHeaderSlack;
        LCave.Offset := AHeadersEnd;
        LCave.Rva := UInt64(AHeadersEnd);
        LCave.Size := UInt64(LStart - AHeadersEnd);
        LCave.Fill := 0;
        LCave.Section := -1;
        LList.Add(LCave);
      end;
    end;
    for I := 0 to High(ALayout.Sections) do
    begin
      LExecutable := (I <= High(ACharacteristics)) and ((ACharacteristics[I] and ScnExecute) <> 0);
      if (ALayout.Sections[I].MappedRawPointer >= 0) and (ALayout.Sections[I].MappedRawSize > 0) then
      begin
        LStart := ALayout.Sections[I].MappedRawPointer;
        LEnd := LStart + Int64(ALayout.Sections[I].MappedRawSize);
        if LEnd > Length(AImage) then
          LEnd := Length(AImage);
        if LStart < LEnd then
          Collect(LList, AImage, LStart, LEnd, ALayout.Sections[I].VirtualAddress, I, LExecutable, AMinSize);
      end;
      // zero filled in memory, nothing of it in the file
      if ALayout.Sections[I].MappedVirtualSize > ALayout.Sections[I].MappedRawSize then
      begin
        LCave.Kind := cvMemoryOnly;
        LCave.Offset := -1;
        LCave.Rva := UInt64(ALayout.Sections[I].VirtualAddress) + ALayout.Sections[I].MappedRawSize;
        LCave.Size := ALayout.Sections[I].MappedVirtualSize - ALayout.Sections[I].MappedRawSize;
        LCave.Fill := 0;
        LCave.Section := I;
        if LCave.Size >= UInt64(AMinSize) then
          LList.Add(LCave);
      end;
    end;
    // keep the biggest ones
    LList.Sort(TComparer<TCave>.Construct(
      function(const L, R: TCave): Integer
      begin
        if L.Size > R.Size then
          Exit(-1);
        if L.Size < R.Size then
          Exit(1);
        if L.Rva < R.Rva then
          Exit(-1);
        if L.Rva > R.Rva then
          Exit(1);
        Result := 0;
      end));
    if LList.Count > AMax then
      LList.DeleteRange(AMax, LList.Count - AMax);
    LList.Sort(TComparer<TCave>.Construct(
      function(const L, R: TCave): Integer
      begin
        if L.Rva < R.Rva then
          Exit(-1);
        if L.Rva > R.Rva then
          Exit(1);
        Result := 0;
      end));
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

end.
