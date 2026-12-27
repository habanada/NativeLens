// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Layout;

// Checked file/RVA access shared by the restoration writers. No mapped execution.
{$B-}

interface

uses
  System.SysUtils, NativeLens.PeLayout;

type
  TRestoreLayout = record
    Layout: TLayout;
    Pe, Opt, DirBase, SectionTable: Int64;
    DirCount: Integer;
    Is64: Boolean;
    ImageBase: UInt64;
    class function Read(const AImage: TBytes): TRestoreLayout; static;
    function Offset(ARva: UInt64; ASize: Int64): Int64;
    function SectionFlags(const AImage: TBytes; AIndex: Integer): Cardinal;
    function Directory(const AImage: TBytes; AIndex: Integer; out ARva, ASize: Cardinal): Boolean;
  end;

procedure RestoreRequire(ACondition: Boolean; const AMessage: string);
procedure CheckSpan(const AImage: TBytes; AOffset, ASize: Int64);
function Read16(const AImage: TBytes; AOffset: Int64): Word;
function Read32(const AImage: TBytes; AOffset: Int64): Cardinal;
function Read64(const AImage: TBytes; AOffset: Int64): UInt64;
procedure Put16(var AImage: TBytes; AOffset: Int64; AValue: Word);
procedure Put32(var AImage: TBytes; AOffset: Int64; AValue: Cardinal);
function BytesEqual(const A, B: TBytes): Boolean;

implementation

uses NativeLens.Restore.Pe;

procedure RestoreRequire(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then raise ERestore.Create(AMessage);
end;

procedure CheckSpan(const AImage: TBytes; AOffset, ASize: Int64);
begin
  RestoreRequire((AOffset >= 0) and (ASize >= 0) and (AOffset <= Length(AImage)) and
    (ASize <= Int64(Length(AImage)) - AOffset), 'Range outside PE image');
end;

function Read16(const AImage: TBytes; AOffset: Int64): Word;
begin
  CheckSpan(AImage, AOffset, 2);
  Move(AImage[AOffset], Result, 2);
end;

function Read32(const AImage: TBytes; AOffset: Int64): Cardinal;
begin
  CheckSpan(AImage, AOffset, 4);
  Move(AImage[AOffset], Result, 4);
end;

function Read64(const AImage: TBytes; AOffset: Int64): UInt64;
begin
  CheckSpan(AImage, AOffset, 8);
  Move(AImage[AOffset], Result, 8);
end;

procedure Put16(var AImage: TBytes; AOffset: Int64; AValue: Word);
begin
  CheckSpan(AImage, AOffset, 2);
  Move(AValue, AImage[AOffset], 2);
end;

procedure Put32(var AImage: TBytes; AOffset: Int64; AValue: Cardinal);
begin
  CheckSpan(AImage, AOffset, 4);
  Move(AValue, AImage[AOffset], 4);
end;

function BytesEqual(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

class function TRestoreLayout.Read(const AImage: TBytes): TRestoreLayout;
var
  LPe: TRestorePe;
  I, J: Integer;
  S, T: TLayoutSection;

  function Extent(const ASection: TLayoutSection): UInt64;
  begin
    Result := ASection.VirtualSize;
    if ASection.RawSize > Result then Result := ASection.RawSize;
  end;

begin
  LPe := TRestorePe.Create(AImage);
  try
    Result.Pe := LPe.PeOffset;
    Result.Opt := Result.Pe + 24;
    Result.Is64 := LPe.Is64;
    if Result.Is64 then
    begin
      Result.DirBase := Result.Opt + 112;
      Result.ImageBase := Read64(AImage, Result.Opt + 24);
    end
    else
    begin
      Result.DirBase := Result.Opt + 96;
      Result.ImageBase := Read32(AImage, Result.Opt + 28);
    end;
    Result.DirCount := Integer(Read32(AImage, Result.DirBase - 4));
    RestoreRequire((Result.DirCount >= 0) and (Result.DirCount <= 16), 'Unsupported directory count');
    Result.SectionTable := Result.Opt + Read16(AImage, Result.Pe + 20);
    RestoreRequire(LayoutFromImage(AImage, Result.Layout), 'Invalid PE layout');
    RestoreRequire((Result.Layout.FileAlignment > 0) and (Result.Layout.SectionAlignment > 0), 'Invalid PE alignment');
    // Writers reject aliased, truncated or unaligned raw ranges instead of guessing.
    for I := 0 to High(Result.Layout.Sections) do
    begin
      S := Result.Layout.Sections[I];
      RestoreRequire((UInt64(S.VirtualAddress) + S.VirtualSize <= UInt64(High(Cardinal)) - Result.Layout.SectionAlignment) and
        (UInt64(S.VirtualAddress) + S.RawSize <= UInt64(High(Cardinal)) - Result.Layout.SectionAlignment), 'Section RVA overflow');
      for J := 0 to I - 1 do
      begin
        T := Result.Layout.Sections[J];
        RestoreRequire((Extent(S) = 0) or (Extent(T) = 0) or
          (UInt64(S.VirtualAddress) + Extent(S) <= T.VirtualAddress) or
          (UInt64(T.VirtualAddress) + Extent(T) <= S.VirtualAddress), 'Ambiguous virtual sections');
      end;
      if S.RawSize <> 0 then
      begin
        RestoreRequire((S.RawPointer >= Result.Layout.SizeOfHeaders) and
          (S.RawPointer mod Result.Layout.FileAlignment = 0) and
          (UInt64(S.RawPointer) + S.RawSize <= UInt64(Length(AImage))), 'Ambiguous section raw range');
        for J := 0 to I - 1 do
        begin
          T := Result.Layout.Sections[J];
          RestoreRequire((T.RawSize = 0) or (UInt64(S.RawPointer) + S.RawSize <= T.RawPointer) or
            (UInt64(T.RawPointer) + T.RawSize <= S.RawPointer), 'Overlapping raw sections');
        end;
      end;
    end;
  finally
    LPe.Free;
  end;
end;

function TRestoreLayout.Offset(ARva: UInt64; ASize: Int64): Int64;
var
  I: Integer;
  S: TLayoutSection;
begin
  RestoreRequire((ASize > 0) and (ARva <= High(Cardinal)) and
    (UInt64(ASize - 1) <= UInt64(High(Cardinal)) - ARva), 'Invalid RVA span');
  I := LayoutSectionOfRva(Layout, ARva);
  RestoreRequire(I >= 0, 'RVA is not in a section');
  S := Layout.Sections[I];
  RestoreRequire((S.MappedRawPointer >= 0) and
    (ARva - S.VirtualAddress + UInt64(ASize) <= S.MappedRawSize) and
    (ARva - S.VirtualAddress + UInt64(ASize) <= S.MappedVirtualSize), 'RVA has no contiguous file bytes');
  Result := LayoutRvaToOffset(Layout, ARva);
  RestoreRequire((Result >= 0) and (Result + ASize <= Layout.FileSize), 'Unmapped RVA');
end;

function TRestoreLayout.SectionFlags(const AImage: TBytes; AIndex: Integer): Cardinal;
begin
  RestoreRequire((AIndex >= 0) and (AIndex < Length(Layout.Sections)), 'Invalid section');
  Result := Read32(AImage, SectionTable + Int64(AIndex) * 40 + 36);
end;

function TRestoreLayout.Directory(const AImage: TBytes; AIndex: Integer; out ARva, ASize: Cardinal): Boolean;
begin
  ARva := 0;
  ASize := 0;
  if (AIndex >= 0) and (AIndex < DirCount) then
  begin
    ARva := Read32(AImage, DirBase + AIndex * 8);
    ASize := Read32(AImage, DirBase + AIndex * 8 + 4);
  end;
  Result := ARva <> 0;
end;

end.
