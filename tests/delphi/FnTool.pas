// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program FnTool;
{$MODE DELPHIUNICODE}
// FnTool <file> [-v]: the per-function facts and rule findings of a file (read as bytes only).
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Imports, NativeLens.Delphi.CodeScan, NativeLens.Delphi.FindingsJson, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; A: TDelphiAnalysis; Img: TDelphiImage; Imp: TDelphiImportReport; Known: TArray<TDelphiNamedStart>; R: TDelphiFunctionReport;
  I, J, N: Integer; Verbose: Boolean; S: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  Verbose := (ParamCount >= 2) and (ParamStr(2) = '-v');
  A := AnalyzeDelphi(B);
  Img := TDelphiImage.Create(B);
  Imp := ReadDelphiImports(Img);
  SetLength(Known, Length(A.Symbols));
  for I := 0 to High(A.Symbols) do begin Known[I].RVA := A.Symbols[I].RVA; Known[I].Name := A.Symbols[I].Name; end;
  R := A.Functions;
  Imp := A.Imports;
  WriteLn('imports=', Length(Imp.Entries), ' functions=', R.FunctionCount, ' withFacts=', Length(R.Functions), ' apiSites=', R.ApiSites, ' stringSites=', R.StringSites, ' findings=', Length(R.Findings));
  for I := 0 to High(R.Findings) do
  begin
    S := '';
    for J := 0 to High(R.Findings[I].Evidence) do S := S + ' [' + R.Findings[I].Evidence[J].Text + ']';
    WriteLn('finding'#9, R.Findings[I].Rule, #9, IntToHex(R.Findings[I].StartRVA, 8), #9, R.Findings[I].FunctionName, #9, S, #9, R.Findings[I].UnitName);
  end;
  WriteLn('libraryfindings'#9, Length(R.LibraryFindings));
  if (ParamCount >= 2) and (ParamStr(2) = '-json') then WriteLn('json'#9, DelphiFunctionFindingsJson(A, 'test'));
  if (ParamCount >= 2) and (ParamStr(2) = '-s') then
    for I := 0 to High(R.Starts) do WriteLn('start'#9, IntToHex(R.Starts[I], 8));
  if Verbose then
    for I := 0 to High(R.Functions) do
    begin
      S := '';
      for J := 0 to High(R.Functions[I].Evidence) do S := S + ' [' + R.Functions[I].Evidence[J].Text + ']';
      WriteLn('fn'#9, IntToHex(R.Functions[I].StartRVA, 8), #9, R.Functions[I].Name, #9, S);
    end;
end.
