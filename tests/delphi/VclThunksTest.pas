// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program VclThunksTest;

// Checks NativeLens.VclThunks on page files (a capture region_<address>.bin): prints whether the page is a VCL
// instance block and where its code jumps. Then the same page with one slot changed must not be recognised.

uses
  SysUtils, Classes, NativeLens.VclThunks;

function LoadBytes(const APath: string): TBytes;
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, LStream.Size);
    if Length(Result) > 0 then
      LStream.ReadBuffer(Result[0], Length(Result));
  finally
    LStream.Free;
  end;
end;

var
  I: Integer;
  LBytes: TBytes;
  LTarget: UInt64;
  LBase: UInt64;
  LName: string;
begin
  for I := 1 to ParamCount do
  begin
    LBytes := LoadBytes(ParamStr(I));
    LName := ExtractFileName(ParamStr(I));
    LBase := StrToUInt64Def('$' + Copy(ChangeFileExt(LName, ''), Pos('_', LName) + 1, 16), 0);
    Write(LName, ': ', IsVclInstanceBlock(LBytes, LBase, LTarget), ' target $', IntToHex(LTarget, 16));
    if Length(LBytes) > 200 then
    begin
      LBytes[$18 + 21 * 5] := $90; // one slot no longer calls back
      Write('  changed: ', IsVclInstanceBlock(LBytes, LBase, LTarget));
    end;
    WriteLn;
  end;
end.
