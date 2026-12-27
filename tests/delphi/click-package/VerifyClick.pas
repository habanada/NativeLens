// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program VerifyClick;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.Binary, NativeLens.Delphi.Image,
  NativeLens.Delphi.Packages, NativeLens.Delphi.PackageSymbols, NativeLens.Delphi.Evidence, NativeLens.Delphi.EventJson;

function LoadImage(const Path: string): TDelphiImage;
var
  F: TFileStream;
  B: TBytes;
begin
  F := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(B, F.Size);
    if Length(B) > 0 then F.ReadBuffer(B[0], Length(B));
    Result := TDelphiImage.Create(B);
  finally
    F.Free;
  end;
end;

procedure Require(V: Boolean; const Msg: string);
begin
  if not V then raise Exception.Create(Msg);
end;

procedure Verify(Host, Pkg: TDelphiImage);
var
  A: TDelphiAnalysis;
  I, FormIndex, Found: Integer;
  Event: TDelphiEffectiveEvent;
  FileID, NoObservation: TBplFileIdentity;
  Resolution: TBplResolution;
  Links: TArray<TBplSymbolLink>;
  Clues: TArray<TDelphiClue>;
  R: TDelphiCodeReference;
  B: TDelphiBinding;
  Limited: Boolean;
begin
  A := AnalyzeDelphi(Host.Bytes);
  FormIndex := -1;
  for I := 0 to High(A.Forms) do
    if (A.Forms[I].RootClassIndex >= 0) and
      SameDelphiName(A.Types.Classes[A.Forms[I].RootClassIndex].Name, 'TProbeForm') then
    begin
      Require(FormIndex < 0, 'More than one TProbeForm resource');
      FormIndex := I;
    end;
  Require(FormIndex >= 0, 'Form resource missing');
  Event := LookupDelphiFormEvent(Host.Bytes, A, FormIndex, ['ProbeFrame', 'ProbeButton'], 'OnClick');
  Require((Length(Event.FrameInstances) = 1) and (Event.HistoryState = elAbsent) and
    (Event.State = elAssigned), 'Incomplete inline frame lookup');
  R := Default(TDelphiCodeReference);
  R.FunctionStart := StrToInt64(ParamStr(4));
  R.InstructionRVA := StrToInt64(ParamStr(5));
  R.FunctionEnd := StrToInt64(ParamStr(6));
  R.TargetRVA := StrToInt64(ParamStr(7));
  if ParamStr(8) = 'direct' then R.Kind := drDirectCall
  else begin
    Require(ParamStr(8) = 'indirect', 'Unknown oracle call kind');
    R.Kind := drIndirectCall;
  end;
  FileID.Path := ParamStr(2);
  FileID.PointerSize := Pkg.Width;
  FileID.SHA256 := ParamStr(3);
  Found := 0;
  for I := 0 to High(A.BplImports.Items) do
    if SameDelphiName(A.BplImports.Items[I].Name, 'ClickPackage.bpl') then
    begin
      // The fixture explicitly supplies its expected local BPL, with no runtime capture.
      NoObservation := Default(TBplFileIdentity);
      Resolution := ResolveBplImport(A.BplImports.Items[I], Host.Width, [FileID], NoObservation);
      Require((Length(Resolution.Alternatives) = 1) and Resolution.Alternatives[0].Compatible,
        'Explicit fixture package incompatible with import');
      Resolution.MatchedFileIndex := Resolution.Alternatives[0].FileIndex;
      Links := LinkBplSymbols(Host, A.BplImports.Items[I], Resolution, [Pkg]);
      Clues := DelphiEffectiveEventClues(Host, A, [Event], [R], 4, 4, Links, nil, Limited);
      Require(not Limited and (Length(Clues) = 1), 'Expected one package call');
      Require((Clues[0].Origin = csPackageCall) and Clues[0].HasHandler and
        (Clues[0].PackageSymbol.State = psFileTarget), 'Incomplete package path');
      Require((Pos('readfixturevalue', LowerCase(Clues[0].Name)) > 0) and
        (Clues[0].PackageSymbol.TargetRVA = StrToInt64(ParamStr(9))), 'Wrong export name or RVA');
      Require((Length(Clues[0].BindingIndices) = 1) and (Clues[0].BindingIndices[0] = 0),
        'Package call must correspond to the effective event');
      B := Event.EffectiveBinding;
      Require(SameDelphiName(B.HandlerName, 'ProbeButtonClick') and (B.EventKind = deClick) and
        (B.State = bsResolved) and (B.CodeRVA = R.FunctionStart), 'Wrong effective handler');
      WriteLn(DelphiEventJson(A, ParamStr(10), [FileID.SHA256], ['ProbeFrame', 'ProbeButton'],
        'OnClick', Event, 0, Clues, Limited));
      Inc(Found);
    end;
  Require(Found = 1, 'Expected exactly one ProbeButton.OnClick to package export path');
end;

var
  Host, Pkg: TDelphiImage;
begin
  if ParamCount <> 10 then Halt(2);
  Host := LoadImage(ParamStr(1));
  try
    Pkg := LoadImage(ParamStr(2));
    try
      Verify(Host, Pkg);
      WriteLn('PASS ProbeButton.OnClick -> ProbeButtonClick -> ClickPackage.ReadFixtureValue');
    finally
      Pkg.Free;
    end;
  finally
    Host.Free;
  end;
end.
