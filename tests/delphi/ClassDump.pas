// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ClassDump;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; I: Integer; P: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  for I := 0 to High(A.Types.Classes) do
  begin
    P := ''; if A.Types.Classes[I].ParentIndex >= 0 then P := A.Types.Classes[A.Types.Classes[I].ParentIndex].Name;
    WriteLn(A.Types.Classes[I].UnitName, #9, A.Types.Classes[I].Name, #9, P);
  end;
end.
