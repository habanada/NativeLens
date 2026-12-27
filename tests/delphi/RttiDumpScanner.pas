// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RttiDumpScanner;
{$MODE DELPHIUNICODE}
// RttiDumpScanner <program file> <output.tsv>: the same lines as RttiDump.dpr writes with System.Rtti, from what the scanner reads of the file bytes.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti, NativeLens.Delphi;

var
  F: TFileStream;
  B: TBytes;
  A: TDelphiAnalysis;
  I, J, K, Skip: Integer;
  L: TStringList;
  Q, Parent: string;
  C: TDelphiClass;
  X: TDelphiClassRtti;
  M: TDelphiMethodSignature;
  It: TDelphiLayoutItem;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  F.ReadBuffer(B[0], F.Size);
  F.Free;
  A := AnalyzeDelphi(B);
  L := TStringList.Create;
  try
    for I := 0 to High(A.Types.Classes) do
    begin
      C := A.Types.Classes[I];
      if I > High(A.Rtti.Classes) then Continue;
      X := A.Rtti.Classes[I];
      if C.UnitName <> '' then Q := C.UnitName + '.' + C.Name else Q := C.Name;
      Parent := '';
      if C.ParentIndex >= 0 then
      begin
        if A.Types.Classes[C.ParentIndex].UnitName <> '' then Parent := A.Types.Classes[C.ParentIndex].UnitName + '.' + A.Types.Classes[C.ParentIndex].Name
        else Parent := A.Types.Classes[C.ParentIndex].Name;
      end;
      L.Add('class'#9 + Q + #9 + Parent + #9 + IntToStr(C.InstanceSize));
      for J := 0 to High(X.Methods) do
      begin
        M := X.Methods[J];
        Skip := 0;
        if (Length(M.Params) > 0) and SameDelphiName(M.Params[0].Name, 'Self') then Skip := 1;
        L.Add('method'#9 + Q + #9 + M.Name + #9 + M.Visibility + #9 + M.Dispatch + #9 + IntToStr(Length(M.Params) - Skip) + #9 + M.ResultType + #9 + IntToHex(M.CodeRVA, 8));
      end;
      for J := 0 to High(X.Layout) do
      begin
        It := X.Layout[J];
        if It.Kind = lkExtendedField then
          L.Add('field'#9 + Q + #9 + It.Name + #9 + IntToStr(It.Offset) + #9 + It.TypeName + #9 + Copy(It.Note, 1, Pos(',', It.Note + ',') - 1));
      end;
      for J := 0 to High(X.Properties) do
        L.Add('property'#9 + Q + #9 + X.Properties[J].Name + #9 + X.Properties[J].TypeName + #9 + X.Properties[J].Visibility);
      for J := 0 to High(X.Attributes) do
        L.Add('attribute'#9 + Q + #9 + X.Attributes[J].TypeName);
      for K := 0 to High(X.Properties) do
        for J := 0 to High(X.Properties[K].Attributes) do
          L.Add('attribute'#9 + Q + '.' + X.Properties[K].Name + #9 + X.Properties[K].Attributes[J].TypeName);
    end;
    L.SaveToFile(ParamStr(2), TEncoding.UTF8);
    WriteLn(L.Count, ' lines');
  finally
    L.Free;
  end;
end.
