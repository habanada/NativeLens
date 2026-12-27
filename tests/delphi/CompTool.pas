// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program CompTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Compiler, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; P: TDelphiCompilerProfile;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  P := BuildDelphiCompilerProfile(B, A);
  WriteLn(P.Known, #9, P.Exact, #9, P.Conflict, #9, P.Product, #9, P.MinVersion:0:1, #9, P.MaxVersion:0:1, #9, Length(P.Features));
end.
