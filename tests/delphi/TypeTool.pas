// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TypeTool;
{$MODE DELPHIUNICODE}
// Prints the RTTI types of a file: per kind a count, then the types (limit by the second argument). Only reads the file as bytes.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources, NativeLens.Delphi.Classes,
  NativeLens.Delphi.InitTable, NativeLens.Delphi.TypeInfo, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; A: TDelphiAnalysis; Img: TDelphiImage; C: TDelphiTypeCatalog; I, Show: Integer;
  Counts: array[0..31] of Integer; Filter: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  Show := 30; if ParamCount >= 2 then Show := StrToInt(ParamStr(2));
  Filter := ''; if ParamCount >= 3 then Filter := LowerCase(ParamStr(3));
  A := AnalyzeDelphi(B);
  Img := TDelphiImage.Create(B);
  C := ReadDelphiTypes(Img, A.Types, A.InitTable);
  FillChar(Counts, SizeOf(Counts), 0);
  for I := 0 to High(C.Types) do Inc(Counts[C.Types[I].Kind]);
  WriteLn('types=', Length(C.Types), ' fromTable=', C.FromTypeTable, ' removed=', C.Removed, ' units=', Length(C.UnitNames), ' issues=', Length(C.Issues), ' limited=', C.Limited);
  for I := 0 to 22 do if Counts[I] > 0 then WriteLn('  ', DelphiTypeKindName(I), ': ', Counts[I]);
  for I := 0 to High(C.Types) do
    if (Show > 0) and ((Filter = '') or (Pos(Filter, LowerCase(C.Types[I].KindName)) > 0)) then
    begin
      WriteLn(C.Types[I].KindName, #9, C.Types[I].Name, #9, C.Types[I].UnitName, #9, C.Types[I].Detail, #9, C.Types[I].Guid);
      Dec(Show);
    end;
  for I := 0 to High(C.Issues) do if I < 5 then WriteLn('issue: ', C.Issues[I].Detail);
end.
