// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ThreadTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Threads, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; I, J: Integer;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  WriteLn('found=', A.Threads.Found, ' slot=', A.Threads.ExecuteSlot, ' classes=', Length(A.Threads.Classes));
  for I := 0 to High(A.Threads.Classes) do
    with A.Threads.Classes[I] do
    begin
      Write('thread'#9, ClassName, #9, IntToHex(ExecuteRVA, 8), #9, ExecuteInherited);
      for J := 0 to High(Creations) do Write(#9, IntToHex(Creations[J].SiteRVA, 8), '/', IntToHex(Creations[J].FunctionRVA, 8), '/', Creations[J].FunctionName);
      WriteLn;
    end;
end.
