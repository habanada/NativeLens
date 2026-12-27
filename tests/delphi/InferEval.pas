// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program InferEval;
{$MODE DELPHIUNICODE}
// InferEval <file>: checks the code analysis of NativeLens.Delphi.CodeInfer against what RTTI tells.
//  1. calling convention and parameter count of the methods that have a signature in the extended RTTI
//  2. the fields of classes: the offsets that the methods use against the fields that RTTI names (known fields should be found in the code; the rest are new)
uses SysUtils, Classes, Generics.Collections, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti,
  NativeLens.Delphi.CodeInfer, NativeLens.Delphi;

function NextStart(const Starts: TArray<Cardinal>; RVA: Cardinal): Cardinal;
var
  Lo, Hi, Mid: Integer;
begin
  Result := 0;
  Lo := 0;
  Hi := High(Starts);
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if Starts[Mid] <= RVA then Lo := Mid + 1
    else
    begin
      Result := Starts[Mid];
      Hi := Mid - 1;
    end;
  end;
end;

var
  F: TFileStream;
  B: TBytes;
  A: TDelphiAnalysis;
  Img: TDelphiImage;
  I, J, K, Expected, Hidden: Integer;
  M: TDelphiMethodSignature;
  Info: TCallInfo;
  Total, ConvOK, RegExact, RegLE, Valid: Integer;
  Counts: TDictionary<string, Integer>;
  Key: string;
  N: Integer;
  Pair: TPair<string, Integer>;
  Fields: TArray<TInferredField>;
  C: TDelphiClassRtti;
  L: TDelphiLayoutItem;
  KnownTotal, KnownSeen, Inferred, InGap, ClassesWithGaps, ClassesDone, Mismatch: Integer;
  Found: Boolean;
  Lines: Integer;
  Kind: string;
  CntInherited, CntNamed, CntGap, CntFree: Integer;
begin
  CntInherited := 0; CntNamed := 0; CntGap := 0; CntFree := 0;
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  F.ReadBuffer(B[0], F.Size);
  F.Free;
  A := AnalyzeDelphi(B);
  Img := TDelphiImage.Create(B);
  Counts := TDictionary<string, Integer>.Create;
  Total := 0; ConvOK := 0; RegExact := 0; RegLE := 0; Valid := 0;
  for I := 0 to High(A.Rtti.Classes) do
    for J := 0 to High(A.Rtti.Classes[I].Methods) do
    begin
      M := A.Rtti.Classes[I].Methods[J];
      if (not M.HasSignature) or (M.CodeRVA = 0) or M.Abstract then Continue;
      Info := InferCallInfo(Img, M.CodeRVA, NextStart(A.Functions.Starts, M.CodeRVA));
      if not Info.Valid then Continue;
      Inc(Total);
      // Self comes first for a method; a result of a managed type is a hidden parameter behind the others (not counted here)
      Expected := Length(M.Params) + 1;
      Key := M.CallConv + ' -> ' + Info.Convention;
      if Counts.TryGetValue(Key, N) then Counts[Key] := N + 1 else Counts.Add(Key, 1);
      if SameText(M.CallConv, 'register') and (Info.Convention = 'register') then Inc(ConvOK)
      else if (SameText(M.CallConv, 'stdcall') or SameText(M.CallConv, 'pascal') or SameText(M.CallConv, 'safecall')) and (Info.Convention = 'stdcall/pascal/safecall') then Inc(ConvOK)
      else if SameText(M.CallConv, 'cdecl') and (Info.Convention = 'cdecl') then Inc(ConvOK)
      else if (Img.Width = 8) and (Info.Convention = 'x64') then Inc(ConvOK);
      if SameText(M.CallConv, 'register') and (Img.Width = 4) then
      begin
        Inc(Valid);
        if Expected > 3 then Expected := 3;
        if Info.RegParams = Expected then Inc(RegExact);
        if Info.RegParams <= Expected then Inc(RegLE);
      end;
    end;
  WriteLn('methods with a signature and code: ', Total, '; the convention agrees: ', ConvOK);
  if Valid > 0 then
    WriteLn('register methods: ', Valid, '; parameters in registers exactly as declared (Self + parameters, at most 3): ', RegExact, '; not more than declared: ', RegLE);
  for Pair in Counts do WriteLn('   ', Pair.Key, ': ', Pair.Value);
  if ParamCount >= 2 then
    for I := 0 to High(A.Rtti.Classes) do
      if SameText(A.Types.Classes[I].Name, ParamStr(2)) then
      begin
        WriteLn('class ', A.Types.Classes[I].Name, ' instance size ', A.Types.Classes[I].InstanceSize, ' layout items ', Length(A.Rtti.Classes[I].Layout), ' slots ', Length(A.Rtti.Classes[I].Slots));
        for K := 0 to High(A.Rtti.Classes[I].Layout) do
          WriteLn('  layout +', IntToHex(A.Rtti.Classes[I].Layout[K].Offset, 2), ' size ', A.Rtti.Classes[I].Layout[K].Size, ' ', DelphiLayoutKindText(A.Rtti.Classes[I].Layout[K].Kind), ' ', A.Rtti.Classes[I].Layout[K].Name);
        Fields := nil;
        for J := 0 to High(A.Rtti.Classes[I].Slots) do
          if A.Rtti.Classes[I].Slots[J].CodeRVA <> 0 then
          begin
            N := Length(Fields);
            CollectSelfFields(Img, A.Rtti.Classes[I].Slots[J].CodeRVA, NextStart(A.Functions.Starts, A.Rtti.Classes[I].Slots[J].CodeRVA), 4, A.Types.Classes[I].InstanceSize, Fields);
            WriteLn('  slot ', J, ' origin ', Ord(A.Rtti.Classes[I].Slots[J].Origin), ' code ', IntToHex(A.Rtti.Classes[I].Slots[J].CodeRVA, 8), ' fields now ', Length(Fields));
          end;
      end;
  Lines := 0;
  for I := 0 to High(A.Rtti.Classes) do
    for K := 0 to High(A.Rtti.Classes[I].Layout) do
      if (A.Rtti.Classes[I].Layout[K].Kind = lkUnknown) and (Lines < 25) then
      begin
        Inc(Lines);
        WriteLn('gap in ', A.Types.Classes[I].Name, ' +', IntToHex(A.Rtti.Classes[I].Layout[K].Offset, 2), ' size ', A.Rtti.Classes[I].Layout[K].Size, ' instance ', A.Types.Classes[I].InstanceSize, ' slots with code ',
          Length(A.Rtti.Classes[I].Slots), ' methods ', Length(A.Rtti.Classes[I].Methods), ' - ', A.Rtti.Classes[I].Layout[K].Note);
      end;
  WriteLn('RefineLayoutFromCode direct: ', RefineLayoutFromCode(Img, A.Types, A.Rtti, A.Functions.Starts), ' (starts ', Length(A.Functions.Starts), ', classes ', Length(A.Types.Classes), ', rtti classes ', Length(A.Rtti.Classes), ')');
  // 2. the fields that the analysis found in the code (the layout of the classes, after RefineLayoutFromCode)
  KnownTotal := 0; Inferred := 0; ClassesWithGaps := 0; Lines := 0; InGap := 0;
  for I := 0 to High(A.Rtti.Classes) do
  begin
    C := A.Rtti.Classes[I];
    Found := False;
    for K := 0 to High(C.Layout) do
    begin
      L := C.Layout[K];
      if L.Kind = lkInferredField then
      begin
        Inc(Inferred);
        Found := True;
        if (Lines < 40) and ((ParamCount < 2) or SameText(ParamStr(2), A.Types.Classes[I].Name) or (ParamStr(2) = '*')) then
        begin
          WriteLn(A.Types.Classes[I].Name, ' +', IntToHex(L.Offset, 2), ' size ', L.Size, ' ', L.TypeName, ' - ', L.Note);
          Inc(Lines);
        end;
      end
      else if L.Kind = lkUnknown then Inc(InGap);
      if L.Kind in [lkPublishedField, lkExtendedField, lkManagedField] then Inc(KnownTotal);
    end;
    if Found then Inc(ClassesWithGaps);
  end;
  WriteLn('classes: ', Length(A.Rtti.Classes), '; fields named by RTTI: ', KnownTotal, '; fields found in the code: ', Inferred, ' in ', ClassesWithGaps, ' classes; gaps still open: ', InGap);
end.
