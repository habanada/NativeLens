// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.ResourceDelete;

// Removes one resource (type, name, language) from a PE file image. The resource tree is rebuilt by
// NativeLens.Restore.ResourceTree; when the last resource goes, the resource directory entry is cleared.

interface

uses
  System.SysUtils, NativeLens.Restore.ResourceTree;

// The resource whose data starts at the file offset AOffset and is ASize bytes long. False when no resource, or more
// than one, matches.
function FindResourceAt(const AImage: TBytes; const AOffset, ASize: Int64; out AResource: TModernResource): Boolean;

// The image without the resource. Raises an exception when it does not exist or the image cannot be rewritten.
function DeleteResource(const AImage: TBytes; const AType, AName: string; const ALanguage: Word): TBytes;

// A resource key ('#3', 'name:TEXT') as shown to the user.
function ResourceKeyText(const AKey: string): string;

implementation

uses
  NativeLens.PeLayout, NativeLens.Restore.Workbench;

const
  ResourceDirectory = 2;

function FindResourceAt(const AImage: TBytes; const AOffset, ASize: Int64; out AResource: TModernResource): Boolean;
var
  LLayout: TLayout;
  LRow: TModernResource;
  LFound: Integer;
begin
  Result := False;
  AResource := Default(TModernResource);
  if (AOffset < 0) or not LayoutFromImage(AImage, LLayout) then
    Exit;
  LFound := 0;
  for LRow in ModernResources(AImage) do
    if (Length(LRow.Data) = ASize) and (LayoutRvaToOffset(LLayout, LRow.Rva) = AOffset) then
    begin
      AResource := LRow;
      Inc(LFound);
    end;
  Result := LFound = 1;
end;

function DeleteResource(const AImage: TBytes; const AType, AName: string; const ALanguage: Word): TBytes;
var
  LRows: TModernResourceList;
  LImage: TWorkbenchImage;
  LIndex, I: Integer;
begin
  LRows := ModernResources(AImage);
  LIndex := ModernResourceIndex(LRows, AType, AName, ALanguage);
  ModernNeed(LIndex >= 0, 'The resource does not exist');
  if Length(LRows) = 1 then
  begin
    LImage := TWorkbenchImage.Create(AImage);
    try
      Exit(LImage.EditDirectory(ResourceDirectory, 0, 0));
    finally
      LImage.Free;
    end;
  end;
  for I := LIndex to High(LRows) - 1 do
    LRows[I] := LRows[I + 1];
  SetLength(LRows, Length(LRows) - 1);
  Result := ModernWriteResources(AImage, LRows);
end;

function ResourceKeyText(const AKey: string): string;
begin
  if Copy(AKey, 1, 5) = 'name:' then
    Result := '"' + Copy(AKey, 6, MaxInt) + '"'
  else
    Result := AKey;
end;

end.
