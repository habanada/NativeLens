// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeLayout;

// How the loader maps the sections of a PE file, in one place: which part of a section comes from the file and where it
// ends up in memory. Every unit that turns an RVA into a file offset uses this, so a damaged, packed or deliberately odd
// file is read the same way everywhere. Written to behave like the Windows loader (and like PE-bear does):
//  - a section without a raw pointer (0) has no file data, whatever its raw size says,
//  - the raw pointer is rounded down to a sector (0x200) when the file alignment is at least that, else it is used as is,
//  - what comes from the file is min(raw size rounded up to the file alignment, virtual size rounded up to the section
//    alignment), cut at the end of the file,
//  - the virtual size is rounded up to the section alignment and cut where the next section starts and at SizeOfImage
//    (rounded up to a page, as the loader does),
//  - an RVA behind the image, in a gap between sections or behind the mapped raw data of a section has no file offset,
//  - below the first section (inside SizeOfHeaders) RVA and file offset are the same.
// Checked against Windows' own image mapping (see _dev	ests\CompareNativePe).

interface

uses
  System.SysUtils, System.Math;

type
  TLayoutSection = record
    // as declared in the section header
    VirtualAddress, VirtualSize, RawPointer, RawSize: Cardinal;
    // as mapped (filled by LayoutCompute); MappedRawPointer is -1 when the section starts behind the file
    MappedRawPointer: Int64;
    MappedRawSize, MappedVirtualSize: UInt64;
  end;

  TLayout = record
    FileAlignment, SectionAlignment, SizeOfImage, SizeOfHeaders: Cardinal;
    FileSize: Int64;
    Sections: TArray<TLayoutSection>;
  end;

// Fills the mapped values of every section from the declared ones.
procedure LayoutCompute(var ALayout: TLayout);
// Section that holds the RVA in memory (-1 when none).
function LayoutSectionOfRva(const ALayout: TLayout; const ARva: UInt64): Integer;
// File offset of an RVA (-1 when the loader maps no file data there).
function LayoutRvaToOffset(const ALayout: TLayout; const ARva: UInt64): Int64;
// Reads the headers of a file image and computes its layout; False when it is not a PE file.
function LayoutFromImage(const AImage: TBytes; out ALayout: TLayout): Boolean;

implementation

const
  SectorSize = $200;
  PageSize = $1000;

function RoundUp(const AValue, AUnit: UInt64): UInt64;
begin
  if AUnit = 0 then
    Exit(AValue);
  Result := ((AValue + AUnit - 1) div AUnit) * AUnit;
end;

procedure LayoutCompute(var ALayout: TLayout);
var
  I, J: Integer;
  LPtr, LRaw, LVirt, LRoundedVirtual, LEnd: UInt64;
  LImage: UInt64;
begin
  LImage := RoundUp(ALayout.SizeOfImage, PageSize);
  for I := 0 to High(ALayout.Sections) do
  begin
    LPtr := ALayout.Sections[I].RawPointer;
    ALayout.Sections[I].MappedRawSize := 0;
    if LPtr = 0 then
    begin
      // no raw pointer: the section is zero filled, not the start of the file
      ALayout.Sections[I].MappedRawPointer := -1;
      Continue;
    end;
    if ALayout.FileAlignment >= SectorSize then
      LPtr := (LPtr div SectorSize) * SectorSize;
    if LPtr > UInt64(ALayout.FileSize) then
    begin
      ALayout.Sections[I].MappedRawPointer := -1;
      Continue;
    end;
    ALayout.Sections[I].MappedRawPointer := Int64(LPtr);
    LRaw := ALayout.Sections[I].RawSize;
    if LRaw = 0 then
      Continue;
    LVirt := ALayout.Sections[I].VirtualSize;
    if LVirt = 0 then
      LVirt := ALayout.Sections[I].RawSize;
    // Windows does not round the raw size to more than a page (seen with FileAlignment $4000)
    if ALayout.FileAlignment > PageSize then
      LRaw := RoundUp(LRaw, PageSize)
    else
      LRaw := RoundUp(LRaw, ALayout.FileAlignment);
    LRoundedVirtual := RoundUp(LVirt, ALayout.SectionAlignment);
    if (LRoundedVirtual <> 0) and (LRoundedVirtual < LRaw) then
      LRaw := LRoundedVirtual;
    if LPtr + LRaw > UInt64(ALayout.FileSize) then
      LRaw := UInt64(ALayout.FileSize) - LPtr;
    ALayout.Sections[I].MappedRawSize := LRaw;
  end;
  for I := 0 to High(ALayout.Sections) do
  begin
    LVirt := ALayout.Sections[I].VirtualSize;
    if LVirt = 0 then
      LVirt := ALayout.Sections[I].RawSize;
    LVirt := RoundUp(Max(LVirt, ALayout.Sections[I].MappedRawSize), ALayout.SectionAlignment);
    LEnd := UInt64(ALayout.Sections[I].VirtualAddress) + LVirt;
    if (LImage <> 0) and (LImage < ALayout.Sections[I].VirtualAddress) then
    begin
      ALayout.Sections[I].MappedVirtualSize := 0;
      Continue;
    end;
    for J := 0 to High(ALayout.Sections) do
      if (ALayout.Sections[J].VirtualAddress > ALayout.Sections[I].VirtualAddress) and
        (ALayout.Sections[J].VirtualAddress < LEnd) then
        LEnd := ALayout.Sections[J].VirtualAddress;
    if (LImage <> 0) and (LEnd > LImage) then
      LEnd := LImage;
    ALayout.Sections[I].MappedVirtualSize := LEnd - ALayout.Sections[I].VirtualAddress;
  end;
end;

function LayoutSectionOfRva(const ALayout: TLayout; const ARva: UInt64): Integer;
var
  I: Integer;
begin
  for I := 0 to High(ALayout.Sections) do
    if (ARva >= ALayout.Sections[I].VirtualAddress) and
      (ARva < UInt64(ALayout.Sections[I].VirtualAddress) + ALayout.Sections[I].MappedVirtualSize) then
      Exit(I);
  Result := -1;
end;

function LayoutRvaToOffset(const ALayout: TLayout; const ARva: UInt64): Int64;
var
  LIndex: Integer;
  LDelta: UInt64;
begin
  Result := -1;
  if (ALayout.SizeOfImage <> 0) and (ARva >= Max(RoundUp(ALayout.SizeOfImage, PageSize), UInt64(PageSize))) then
    Exit;
  LIndex := LayoutSectionOfRva(ALayout, ARva);
  if LIndex >= 0 then
  begin
    LDelta := ARva - ALayout.Sections[LIndex].VirtualAddress;
    if (ALayout.Sections[LIndex].MappedRawPointer >= 0) and (LDelta < ALayout.Sections[LIndex].MappedRawSize) then
      Result := ALayout.Sections[LIndex].MappedRawPointer + Int64(LDelta);
    if Result >= ALayout.FileSize then
      Result := -1;
    Exit;
  end;
  // headers: only when there is no section at all or the address lies inside SizeOfHeaders
  if (ARva < UInt64(ALayout.FileSize)) and ((Length(ALayout.Sections) = 0) or (ARva < ALayout.SizeOfHeaders)) then
    Result := Int64(ARva);
end;

function LayoutFromImage(const AImage: TBytes; out ALayout: TLayout): Boolean;
var
  LSize: Int64;

  function U16(const AOffset: Int64): Word;
  begin
    if (AOffset < 0) or (AOffset + 2 > LSize) then
      raise Exception.Create('truncated');
    Move(AImage[AOffset], Result, 2);
  end;

  function U32(const AOffset: Int64): Cardinal;
  begin
    if (AOffset < 0) or (AOffset + 4 > LSize) then
      raise Exception.Create('truncated');
    Move(AImage[AOffset], Result, 4);
  end;

var
  LPe, LOpt, LTable: Int64;
  LCount, LOptSize, I: Integer;
begin
  Result := False;
  ALayout := Default(TLayout);
  LSize := Length(AImage);
  ALayout.FileSize := LSize;
  try
    if (LSize < $40) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
      Exit;
    LPe := U32($3C);
    if U32(LPe) <> $00004550 then
      Exit;
    LCount := U16(LPe + 6);
    LOptSize := U16(LPe + 20);
    LOpt := LPe + 24;
    if (U16(LOpt) <> $10B) and (U16(LOpt) <> $20B) then
      Exit;
    if LCount > 96 then
      Exit;
    ALayout.SectionAlignment := U32(LOpt + 32);
    ALayout.FileAlignment := U32(LOpt + 36);
    ALayout.SizeOfImage := U32(LOpt + 56);
    ALayout.SizeOfHeaders := U32(LOpt + 60);
    LTable := LOpt + LOptSize;
    SetLength(ALayout.Sections, LCount);
    for I := 0 to LCount - 1 do
    begin
      ALayout.Sections[I].VirtualSize := U32(LTable + I * 40 + 8);
      ALayout.Sections[I].VirtualAddress := U32(LTable + I * 40 + 12);
      ALayout.Sections[I].RawSize := U32(LTable + I * 40 + 16);
      ALayout.Sections[I].RawPointer := U32(LTable + I * 40 + 20);
    end;
    LayoutCompute(ALayout);
    Result := True;
  except
    SetLength(ALayout.Sections, 0);
    Result := False;
  end;
end;

end.
