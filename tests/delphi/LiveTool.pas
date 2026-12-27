// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program LiveTool;
{$MODE DELPHIUNICODE}
// LiveTool <pid> <program file> : the forms of a running program, from a read-only copy of its memory (two copies, 300 ms apart).
// The program file is the file the process was started from (read as bytes).
uses Windows, SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Forms, NativeLens.Delphi.Snapshot, NativeLens.Delphi.LiveProcess, NativeLens.Delphi.LiveForms, NativeLens.Delphi.FormValues, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; A: TDelphiAnalysis; R1, R2: TArray<TDelphiMemoryRegion>; I1, I2: TLiveProcessInfo; Rep: TLiveFormReport;
  I, J, N, K2: Integer; Indent, Txt: string; Sc: TDelphiScalar; Ev: TEffectiveValue;

  procedure Show(Index, Depth: Integer);
  var K, V: Integer; S: string;
  begin
    S := StringOfChar(' ', Depth * 2);
    WriteLn('obj'#9, Depth, #9, Rep.Objects[Index].ClassName, #9, Rep.Objects[Index].Name, #9, Rep.Objects[Index].Live, #9, Rep.Objects[Index].Stable, #9, Rep.Objects[Index].OwnerFromField, #9, Rep.Objects[Index].OwnerFieldAgrees);
    for V := 0 to High(Rep.Objects[Index].Values) do
      with Rep.Objects[Index].Values[V] do
        if Read then WriteLn('val'#9, Name, #9, TypeName, #9, Text)
        else if Volatile then WriteLn('vol'#9, Name, #9, Why);
    for K := 0 to High(Rep.Objects) do
      if (Rep.Objects[K].OwnerIndex = Index) and (K <> Index) then Show(K, Depth + 1);
  end;

begin
  F := TFileStream.Create(ParamStr(2), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  if not ReadProcessRegions(StrToInt(ParamStr(1)), DefaultLiveBytes, R1, I1) then begin WriteLn('error'#9, I1.ErrorText); Halt(1); end;
  Sleep(300);
  if not ReadProcessRegions(StrToInt(ParamStr(1)), DefaultLiveBytes, R2, I2) then begin WriteLn('error'#9, I2.ErrorText); Halt(1); end;
  WriteLn('process'#9, I1.ModulePath, #9, IntToHex(I1.ModuleBase, 8), #9, 'wow=', I1.Is32Bit, #9, 'regions=', I1.RegionsRead, #9, 'bytes=', I1.BytesRead, #9, 'missing=', Length(I1.Missing));
  Rep := BuildLiveForms(A, R1, R2, I1.Missing, I1.ModuleBase);
  WriteLn('report'#9, 'candidates=', Rep.ObjectCandidates, #9, 'components=', Length(Rep.Objects), #9, 'forms=', Length(Rep.Forms), #9, 'dangling=', Length(Rep.Dangling), #9, 'unreferenced=', Rep.Unreferenced, #9, 'missingpages=', Rep.MissingPages);
  for I := 0 to High(Rep.Notes) do WriteLn('note'#9, Rep.Notes[I]);
  for I := 0 to High(Rep.Forms) do Show(Rep.Forms[I], 0);
  // what the form files say (the design time values) for comparison
  for I := 0 to High(A.Forms) do
    for J := 0 to High(A.Forms[I].Form.Nodes) do
      if A.Forms[I].Form.Nodes[J].Kind = fnProperty then
      begin
        N := A.Forms[I].Form.Nodes[J].Parent;
        if (N >= 0) and (A.Forms[I].Form.Nodes[N].Kind = fnObject) then
        begin
          Txt := '';
          for K2 := 0 to High(A.Forms[I].Form.Nodes) do
            if (A.Forms[I].Form.Nodes[K2].Parent = J) and (A.Forms[I].Form.Nodes[K2].Kind = fnValue) then
              if TryReadFormScalar(B, A.Forms[I].Form.Nodes[K2], Sc) then
              begin
                if Sc.Kind = fsBoolean then begin if Sc.SignedValue <> 0 then Txt := 'True' else Txt := 'False'; end
                else Txt := IntToStr(Sc.SignedValue);
                Break;
              end
              else try Txt := ReadFormText(B, A.Forms[I].Form.Nodes[K2]); except on EArgumentException do Txt := ''; end;
          WriteLn('dfm'#9, DelphiName(B, A.Forms[I].Form.Nodes[N].Name), #9, DelphiName(B, A.Forms[I].Form.Nodes[J].Name), #9, Txt);
        end;
      end;
  // the effective value of every property read live, from the form files alone (stored / inherited / default)
  for I := 0 to High(Rep.Objects) do
    if Rep.Objects[I].Live and (Rep.Objects[I].Name <> '') then
      for N := 0 to High(A.Forms) do
        for J := 0 to High(A.Forms[N].Form.Nodes) do
          if (A.Forms[N].Form.Nodes[J].Kind = fnObject) and SameText(DelphiName(B, A.Forms[N].Form.Nodes[J].Name), Rep.Objects[I].Name) then
            for K2 := 0 to High(Rep.Objects[I].Values) do
              if Rep.Objects[I].Values[K2].Read then
              begin
                Ev := EffectiveFormValue(B, A, N, J, Rep.Objects[I].Values[K2].Name);
                if Ev.Known then WriteLn('eff'#9, Rep.Objects[I].Name, #9, Rep.Objects[I].Values[K2].Name, #9, Ord(Ev.Source), #9, Ev.Text, #9, Rep.Objects[I].Values[K2].Text)
                else WriteLn('eff'#9, Rep.Objects[I].Name, #9, Rep.Objects[I].Values[K2].Name, #9, 3, #9, '', #9, Rep.Objects[I].Values[K2].Text);
              end;
  for I := 0 to High(Rep.Dangling) do WriteLn('dangling'#9, Rep.Objects[Rep.Dangling[I].ObjectIndex].ClassName, #9, Rep.Dangling[I].FieldName, #9, Rep.Dangling[I].Reason);
end.
