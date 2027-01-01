// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSectionNames;

// A section header holds 8 characters. A longer name (MinGW and other GNU tools) is written as '/' followed by the
// decimal offset of the name in the COFF string table, which lies behind the symbol table.

interface

uses
  System.SysUtils;

// The long name behind AName ('/4' -> '.debug_info'), or '' when AName is no such reference or it leads nowhere.
function LongSectionName(const AImage: TBytes; const AName: string): string;

implementation

const
  SymbolSize = 18;
  MaxNameLength = 256;

function LongSectionName(const AImage: TBytes; const AName: string): string;

  function U32(const AOffset: Int64): Cardinal;
  begin
    Result := 0;
    if (AOffset >= 0) and (AOffset + 4 <= Length(AImage)) then
      Move(AImage[AOffset], Result, 4);
  end;

var
  LPe, LStrings, LPos, LEnd: Int64;
  LOffset, LSize: Cardinal;
  I: Integer;
begin
  Result := '';
  if (Length(AName) < 2) or (AName[1] <> '/') then
    Exit;
  LOffset := 0;
  for I := 2 to Length(AName) do
  begin
    if (AName[I] < '0') or (AName[I] > '9') or (LOffset > 99999999) then
      Exit;
    LOffset := LOffset * 10 + Cardinal(Ord(AName[I]) - Ord('0'));
  end;
  if Length(AImage) < $40 then
    Exit;
  LPe := U32($3C);
  if (U32(LPe) <> $00004550) or (U32(LPe + 12) = 0) then
    Exit;
  LStrings := Int64(U32(LPe + 12)) + Int64(U32(LPe + 16)) * SymbolSize;
  LSize := U32(LStrings);
  // the first four bytes of the table are its size
  if (LOffset < 4) or (LOffset >= LSize) then
    Exit;
  LPos := LStrings + LOffset;
  LEnd := LStrings + LSize;
  if LEnd > Length(AImage) then
    LEnd := Length(AImage);
  while (LPos < LEnd) and (AImage[LPos] <> 0) do
  begin
    if (AImage[LPos] < 32) or (AImage[LPos] > 126) or (Length(Result) >= MaxNameLength) then
      Exit('');
    Result := Result + Char(AImage[LPos]);
    Inc(LPos);
  end;
end;

end.
