// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RttiTool;
{$MODE DELPHIUNICODE}
// RttiTool <file> [class name]: statistics of the class RTTI and, for one class, its slots, layout, properties and methods. Only reads the file as bytes.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; A: TDelphiAnalysis; Img: TDelphiImage; R: TDelphiRttiReport; I, J, SlotsOk, SlotsBad, WithProps, WithSigs, Sigs, Managed, Named, Total: Integer;
  C: TDelphiClass; X: TDelphiClassRtti; Want: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  Want := ''; if ParamCount >= 2 then Want := LowerCase(ParamStr(2));
  A := AnalyzeDelphi(B);
  Img := TDelphiImage.Create(B);
  R := ReadDelphiRtti(Img, A.Types, A.InitTable);
  SlotsOk := 0; SlotsBad := 0; WithProps := 0; WithSigs := 0; Sigs := 0; Managed := 0; Named := 0; Total := 0;
  for I := 0 to High(R.Classes) do
  begin
    C := A.Types.Classes[I]; X := R.Classes[I];
    if (C.ParentIndex >= 0) then
      if Length(X.Slots) >= Length(R.Classes[C.ParentIndex].Slots) then Inc(SlotsOk) else Inc(SlotsBad);
    if Length(X.Properties) > 0 then Inc(WithProps);
    if Length(X.Methods) > 0 then Inc(WithSigs);
    for J := 0 to High(X.Methods) do if X.Methods[J].HasSignature then Inc(Sigs);
    if Length(X.Managed) > 0 then Inc(Managed);
    for J := 0 to High(X.Slots) do begin Inc(Total); if X.Slots[J].Name <> '' then Inc(Named); end;
    if Want = '-slots' then
      for J := 0 to High(X.Slots) do
        if X.Slots[J].Name <> '' then WriteLn('slot'#9, C.Name, #9, X.Slots[J].Name, #9, IntToHex(X.Slots[J].CodeRVA, 8), #9, X.Slots[J].NameSource);
    if (Want <> '') and (LowerCase(C.Name) = Want) then
    begin
      WriteLn('class ', C.Name, ' unit ', C.UnitName, ' size ', C.InstanceSize, ' parent ', C.ParentIndex);
      for J := 0 to High(X.Slots) do
        WriteLn('  slot ', J, ' ', DelphiSlotOriginText(X.Slots[J].Origin), ' ', X.Slots[J].DeclaredIn, ' ', X.Slots[J].Name, ' ', IntToHex(X.Slots[J].CodeRVA, 8));
      for J := 0 to High(X.Layout) do
        WriteLn('  layout +', X.Layout[J].Offset, ' (', X.Layout[J].Size, ') ', DelphiLayoutKindText(X.Layout[J].Kind), ' ', X.Layout[J].Name, ' : ', X.Layout[J].TypeName, ' ', X.Layout[J].Note);
      for J := 0 to High(X.Properties) do
        WriteLn('  prop ', X.Properties[J].Visibility, ' ', X.Properties[J].Name, ': ', X.Properties[J].TypeName, ' read ', X.Properties[J].Getter, ' write ', X.Properties[J].Setter, ' attrs ', Length(X.Properties[J].Attributes));
      for J := 0 to High(X.Methods) do
        WriteLn('  method ', X.Methods[J].Visibility, ' ', X.Methods[J].Text, ' idx ', X.Methods[J].VmtIndex);
    end;
  end;
  WriteLn('types=', Length(R.Types.Types), ' classes=', Length(R.Classes), ' slotsOk=', SlotsOk, ' slotsShorterThanParent=', SlotsBad, ' classesWithExtProps=', WithProps,
    ' classesWithExtMethods=', WithSigs, ' signatures=', Sigs, ' withManaged=', Managed, ' slots=', Total, ' named=', Named);
end.
