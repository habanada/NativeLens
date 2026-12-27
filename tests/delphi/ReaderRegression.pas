// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program Regression;
{$MODE DELPHIUNICODE}
{$B-}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.Binary, NativeLens.Delphi.Forms,
  NativeLens.Delphi.Resources, NativeLens.Delphi.Image, NativeLens.Delphi.Artifacts,
  NativeLens.Delphi.Classes, NativeLens.Delphi.Snapshot, NativeLens.Delphi.Evidence, NativeLens.Delphi.Packages, NativeLens.Delphi.PackageSymbols, NativeLens.Delphi.EventJson, NativeLens.Delphi.FormFacts, NativeLens.Delphi.Signatures;

var
  Checks: Integer;
  Seed: Cardinal = $25CA33B1;

procedure Check(Condition: Boolean; const Name: string);
begin
  Inc(Checks);
  if not Condition then raise Exception.Create(Name);
end;

function Load(const Path: string): TBytes;
var
  Stream: TFileStream;
begin
  Result := nil;
  Stream := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, Stream.Size);
    if Length(Result) > 0 then Stream.ReadBuffer(Result[0], Length(Result));
  finally
    Stream.Free;
  end;
end;

procedure Put(var Data: TBytes; Offset, Width: Integer; Value: UInt64);
var
  I: Integer;
begin
  for I := 0 to Width - 1 do
  begin
    Data[Offset + I] := Byte(Value and $FF);
    Value := Value shr 8;
  end;
end;

function Next: Cardinal;
begin
  Seed := Seed xor (Seed shl 13);
  Seed := Seed xor (Seed shr 17);
  Seed := Seed xor (Seed shl 5);
  Result := Seed;
end;

procedure VerifyCorpus(const Root: string; const Rel: string; WinSize: Integer);
var
  Data, MapData: TBytes;
  A: TDelphiAnalysis;
  B: TDelphiBinding;
  Img: TDelphiImage;
  Map, SymbolName, Needle, Line: string;
  RowStart, Hit, I, Resolved, GoodFields, GoodMethods, FormsWithClass: Integer;
  MapRVA: UInt64;
  Scalar: TDelphiScalar;
  Form: TDelphiFormResource;
  P, N: TDelphiFormNode;
  SeenValue, SeenImage: Boolean;
  R: TDelphiCodeReference;
  Clues: TArray<TDelphiClue>;
  Limited: Boolean;
begin
  Data := Load(Root + '/' + Rel + '/gtforms.exe');
  MapData := Load(Root + '/' + Rel + '/gtforms.map');
  Map := ByteText(MapData, TDelphiSpan.At(0, Length(MapData)));
  A := AnalyzeDelphi(Data);
  Check(Length(A.Issues) + Length(A.Resources.Issues) + Length(A.Types.Issues) = 0, Rel + ' clean diagnostics');
  Check(A.PointerSize = WinSize, Rel + ' pointer width');
  Check(Length(A.Packages) = 1, Rel + ' PACKAGEINFO');
  Check(Length(A.Forms) = 3, Rel + ' form count');
  FormsWithClass := 0;
  SeenValue := False;
  SeenImage := False;
  for Form in A.Forms do
  begin
    if Form.RootClassIndex >= 0 then Inc(FormsWithClass);
    for N in Form.Form.Nodes do
      if (N.Kind = fnValue) and (N.Parent >= 0) and (Form.Form.Nodes[N.Parent].Kind = fnProperty) then
      begin
        P := Form.Form.Nodes[N.Parent];
        if ByteText(Data, P.Name) = 'Negative' then
        begin
          Check(TryReadFormScalar(Data, N, Scalar) and (Scalar.SignedValue = -200), Rel + ' signed scalar');
          SeenValue := True;
        end;
      end;
  end;
  Check(SeenValue and (FormsWithClass = 3), Rel + ' typed value and class link');
  for I := 0 to High(A.Graphics) do
    if A.Graphics[I].Graphic.Kind = dgBMP then SeenImage := True;
  Check(SeenImage, Rel + ' BMP from wrapped Picture.Data');
  Resolved := 0;
  GoodFields := 0;
  GoodMethods := 0;
  for I := 0 to High(A.Types.Classes) do
  begin
    Inc(GoodFields, Length(A.Types.Classes[I].ExtendedFields));
    Inc(GoodMethods, Length(A.Types.Classes[I].ExtendedMethods));
  end;
  if Rel <> 'bcb6' then
    Check((GoodFields > 0) and (GoodMethods > 0), Rel + ' extended member tables');
  Img := TDelphiImage.Create(Data);
  try
    for B in A.Bindings do
    begin
      Check(B.State = bsResolved, Rel + ' unresolved handler');
      Inc(Resolved);
      SymbolName := A.Types.Classes[B.DeclaringClassIndex].Name + '.' + B.HandlerName;
      Needle := SymbolName + #13;
      Hit := Pos(Needle, Map);
      if Hit = 0 then Hit := Pos(SymbolName + #10, Map);
      Check(Hit > 0, Rel + ' MAP name ' + SymbolName);
      RowStart := Hit - 1;
      while (RowStart > 0) and (Map[RowStart] <> #10) do Dec(RowStart);
      Line := Trim(Copy(Map, RowStart + 1, Hit - RowStart - 1));
      Check(Copy(Line, 1, 5) = '0001:', Rel + ' MAP segment ' + SymbolName);
      MapRVA := StrToInt64('$' + Copy(Line, 6, 8)) + Img.Sections[0].RVA;
      Check(B.CodeRVA = MapRVA, Rel + ' MAP RVA ' + SymbolName);
      if SameDelphiName(B.PropertyName, 'OnCreate') then
        Check(B.EventKind = deCreate, 'stored creation event');
      if SameDelphiName(B.PropertyName, 'OnClick') then
        Check(B.EventKind = deClick, 'stored click event');
      R := Default(TDelphiCodeReference);
      R.Kind := drIndirectCall;
      R.InstructionRVA := B.CodeRVA;
      R.FunctionStart := B.CodeRVA;
      R.ImportModule := 'shell32.dll';
      R.ImportName := 'ShellExecuteW';
      Clues := DelphiReferenceClues(Img, A, [R], 32, 32, nil, Limited);
      Check((Length(Clues) = 1) and Clues[0].HasHandler and (Clues[0].Kind = dcProcessLaunch) and
        not Limited, Rel + ' direct per-handler evidence attribution');
      Check((Length(Clues[0].BindingIndices) > 0) and
        (A.Bindings[Clues[0].BindingIndices[0]].CodeRVA = B.CodeRVA), 'reference to DFM binding');
    end;
  finally
    Img.Free;
  end;
  Check(Resolved = 3, Rel + ' ground truth binding count');
  WriteLn(Rel, ': 3 mapped handlers, ', GoodFields, ' extended fields, ', GoodMethods, ' extended methods');
end;

procedure VerifyFormsAndLimits;
const
  Prefix: array[0..15] of Byte = ($54,$50,$46,$31,$06,$55,$31,$2E,$54,$46,$31,$01,$46,$01,$58,$15);
var
  Data, Cut: TBytes;
  A: TDelphiForm;
  V: TDelphiScalar;
  I: Integer;
  Failed: Boolean;
begin
  SetLength(Data, 26);
  Move(Prefix[0], Data[0], SizeOf(Prefix));
  Put(Data, 16, 8, $400A000000000000);
  A := ReadBinaryForm(Data, TDelphiSpan.At(0, Length(Data)), 100, 20);
  Check((A.FormatVersion = 1) and (Length(A.Nodes) = 3) and
    TryReadFormScalar(Data, A.Nodes[2], V) and (V.Kind = fsDoubleBits) and
    (V.Bits = $400A000000000000), 'Delphi TValueType 21 as vaDouble');
  SetLength(Cut, 24);
  Move(Prefix[0], Cut[0], SizeOf(Prefix));
  Put(Cut, 16, 4, 1);
  Put(Cut, 20, 2, $3BB);
  A := ReadBinaryForm(Cut, TDelphiSpan.At(0, Length(Cut)), 100, 20, fpFreePascal);
  Check(ReadFormText(Cut, A.Nodes[2]) = Char($3BB), 'FPC profile maps 21 to UTF-16');
  for I := 4 to High(Data) do
  begin
    Failed := False;
    try
      A := ReadBinaryForm(Data, TDelphiSpan.At(0, I), 100, 20);
    except
      on E: EDelphiRead do Failed := E.Kind = diTruncated;
    end;
    Check(Failed, 'DFM truncation at ' + IntToStr(I));
  end;
  Failed := False;
  try
    A := ReadBinaryForm(Data, TDelphiSpan.At(0, Length(Data)), 2, 20);
  except
    on E: EDelphiRead do Failed := E.Kind = diLimit;
  end;
  Check(Failed, 'DFM node budget');
end;

procedure VerifyPixels;
var
  Data: TBytes;
  G: TDelphiGraphic;
  H: TArray<TDelphiPixelFinding>;
  I: Integer;
  Found: Boolean;
begin
  SetLength(Data, 54 + 240 + 5);
  Put(Data, 0, 2, $4D42);
  Put(Data, 2, 4, Length(Data) - 5);
  Put(Data, 10, 4, 54);
  Put(Data, 14, 4, 40);
  Put(Data, 18, 4, 80);
  Put(Data, 22, 4, 1);
  Put(Data, 26, 2, 1);
  Put(Data, 28, 2, 24);
  Data[54 + 2] := $50;
  Data[54 + 2 + 3] := $4B;
  Data[54 + 2 + 6] := $03;
  Data[54 + 2 + 9] := $04;
  Data[54 + 2 + 3 * 26] := 1;
  Check(ProbeDelphiGraphic(Data, TDelphiSpan.At(0, Length(Data)), 0, 100, False, G), 'BMP container');
  Check((G.Width = 80) and G.HasBytePixels and (G.Trailing.Size = 5), 'BMP bounds and overlay');
  H := InspectBitmapPixels(Data, G);
  Found := False;
  for I := 0 to High(H) do
    if (H[I].Order = dpRed) and (H[I].Kind = 'ZIP local header') and (H[I].Skip = 0) then Found := True;
  Check(Found, 'channel header recognition');
  G.Stride := 0;
  Check(Length(InspectBitmapPixels(Data, G)) = 0, 'invalid pixel geometry');
end;

procedure VerifySnapshot;
var
  Regions: TArray<TDelphiMemoryRegion>;
  Catalog: TDelphiClassCatalog;
  S: TDelphiSnapshot;
  F: TDelphiFieldRead;
begin
  Catalog := Default(TDelphiClassCatalog);
  SetLength(Catalog.Classes, 2);
  Catalog.Classes[0].ClassRVA := $1200;
  Catalog.Classes[0].ParentIndex := -1;
  Catalog.Classes[0].InstanceSize := 16;
  Catalog.Classes[1].ClassRVA := $1260;
  Catalog.Classes[1].ParentIndex := -1;
  Catalog.Classes[1].InstanceSize := 16;
  SetLength(Catalog.Classes[0].Fields, 1);
  Catalog.Classes[0].Fields[0].InstanceOffset := 8;
  Catalog.Classes[0].Fields[0].TypeClassVA := $401260;
  SetLength(Regions, 1);
  Regions[0].VA := $10000000;
  SetLength(Regions[0].Bytes, 32);
  Put(Regions[0].Bytes, 0, 8, $501200);
  Put(Regions[0].Bytes, 8, 8, $10000010);
  Put(Regions[0].Bytes, 16, 8, $501260);
  S := AnalyzeDelphiSnapshot(Regions, Catalog, $400000, $500000, 8, 32, 10, 10);
  Check((Length(S.Objects) = 2) and (Length(S.Links) = 1) and (S.Links[0].TargetIndex = 1) and
    not S.ScanLimited and not S.LinkLimited, 'relocated class and typed field link');
  Check(not TryReadDelphiSnapshotField(Regions, S.Objects[0], 15, 8, F), 'object bounds');
  S := AnalyzeDelphiSnapshot(Regions, Catalog, $400000, $500000, 8, 8, 10, 10);
  Check((Length(S.Objects) = 1) and S.ScanLimited, 'snapshot scan budget');
end;

procedure VerifyDamagedTables(const Root: string);
var
  B, Data: TBytes;
  A, Original: TDelphiAnalysis;
  I, RootIndex, OtherIndex, Bound: Integer;
  Handler: TDelphiBinding;
  Target: TDelphiClass;
  NameVA: UInt64;
  Offset: NativeInt;
  ExpectAmbiguous, Found: Boolean;
begin
  B := Load(Root + '/d13/win64/gtforms.exe');
  Original := AnalyzeDelphi(B);
  RootIndex := -1;
  for I := 0 to High(Original.Types.Classes) do
    if Original.Types.Classes[I].Name = 'TGTMainForm' then RootIndex := I;
  Check(RootIndex >= 0, 'locate main class for mutations');
  Target := Original.Types.Classes[RootIndex];
  Check(Length(Target.Methods) > 0, 'main published table');
  Data := Copy(B);
  Put(Data, Target.Methods[0].Entry.Offset, 2, 0);
  A := AnalyzeDelphi(Data);
  Bound := 0;
  Found := False;
  for Handler in A.Bindings do
  begin
    if Handler.State = bsResolved then Inc(Bound);
    if Handler.State = bsIncompleteAncestry then Found := True;
  end;
  Check(Found and (Bound < 3) and (Length(A.Types.Issues) > 0), 'malformed method table retains event evidence');

  OtherIndex := 0;
  while (OtherIndex = RootIndex) or (Original.Types.Classes[OtherIndex].Name = 'TGTChildForm') or
    (Original.Types.Classes[OtherIndex].Name = 'TGTFrame') do Inc(OtherIndex);
  Data := Copy(B);
  Offset := Target.Header.Offset + 8 * 8;
  NameVA := ReadLE(Data, Offset, 8);
  Put(Data, Original.Types.Classes[OtherIndex].Header.Offset + 8 * 8, 8, NameVA);
  A := AnalyzeDelphi(Data);
  ExpectAmbiguous := False;
  for Handler in A.Bindings do
    if Handler.State = bsAmbiguousClass then ExpectAmbiguous := True;
  Check(ExpectAmbiguous, 'duplicate names remain ambiguous');
end;

procedure ResourceScheduling(const Root: string);
var
  B: TBytes;
  Img: TDelphiImage;
  R, Work: TDelphiResourceCatalog;
  A: TDelphiAnalysis;
  L: TDelphiLimits;
  D, P, G: TDelphiResource;
  I, Order, Excess: Integer;
begin
  B := Load(Root + '/d13/win32/gtforms.exe');
  Img := TDelphiImage.Create(B);
  try
    R := ReadDelphiResources(Img, 32768, 32);
    for I := 0 to High(R.Entries) do
      if R.Entries[I].ResourceType.ID = 10 then
      begin
        if SameDelphiName(R.Entries[I].Name.Name, 'PACKAGEINFO') then P := R.Entries[I]
        else if IsBinaryForm(B, R.Entries[I].Data) then D := R.Entries[I];
      end;
    Check((P.Data.Size > 0) and (D.Data.Size > 0), 'budget fixture metadata');
    L := TDelphiLimits.Standard;
    L.MaxResourcePayloadBytes := P.Data.Size + D.Data.Size;
    G := Default(TDelphiResource);
    G.ResourceType.ID := 2;
    G.EntryOffset := 7;
    SetLength(Work.Entries, 3);
    for Excess := 0 to 1 do
      for Order := 0 to 1 do
      begin
        G.Data := TDelphiSpan.At(0, NativeInt(L.MaxResourcePayloadBytes) + Excess);
        Work.Entries[Order * 2] := G;
        Work.Entries[1] := D;
        Work.Entries[(1 - Order) * 2] := P;
        A := AnalyzeDelphiImage(Img, Work, L);
        Check((Length(A.Packages) = 1) and (Length(A.Forms) = 1), 'metadata survives competing graphic');
        Check((A.Forms[0].ResourceIndex = 1) and (A.Packages[0].ResourceIndex = (1-Order)*2),
          'original resource indices preserved');
        Check((Length(A.Issues) = 1) and (A.Issues[0].Kind = diLimit) and
          (A.Issues[0].Offset = G.EntryOffset), 'skipped entry identified');
      end;
  finally
    Img.Free;
  end;
end;

procedure VerifySharedTrigger(const Root: string);
var
  Img: TDelphiImage;
  A: TDelphiAnalysis;
  Ref: TDelphiCodeReference;
  Clues: TArray<TDelphiClue>;
  Limited, Seen: Boolean;
  Data: TBytes;
  Binding: TDelphiBinding;
  Span: TDelphiSpan;
  J: Integer;
const
  TimerName = 'OnTimer';
begin
  Img := TDelphiImage.Create(Load(Root + '/d13/win32/gtforms.exe'));
  try
    A := AnalyzeDelphi(Img.Bytes);
    Ref := Default(TDelphiCodeReference);
    Ref.FunctionStart := A.Bindings[0].CodeRVA;
    Ref.InstructionRVA := Ref.FunctionStart;
    Ref.ImportModule := 'user32.dll';
    Ref.ImportName := 'SetTimer';
    SetLength(A.Bindings, 3);
    A.Bindings[1] := A.Bindings[0];
    A.Bindings[1].State := bsAmbiguousMethod;
    A.Bindings[2] := A.Bindings[0];
    A.Bindings[2].EventKind := deTimer;
    Clues := DelphiReferenceClues(Img, A, [Ref], 20, 20, nil, Limited);
    Check((Length(Clues) = 1) and (Length(Clues[0].BindingIndices) = 2) and
      (Clues[0].BindingIndices[0] = 0) and (Clues[0].BindingIndices[1] = 2), 'shared handler and ambiguous binding');
    Inc(Ref.InstructionRVA);
    Clues := DelphiReferenceClues(Img, A, [Ref], 20, 20, nil, Limited);
    Check((Length(Clues) = 1) and not Clues[0].HasHandler and
      (Length(Clues[0].BindingIndices) = 0), 'unknown function extent');
    Data := Copy(Img.Bytes);
    A := AnalyzeDelphi(Data);
    for Binding in A.Bindings do
      if SameDelphiName(Binding.PropertyName, 'OnClick') then
      begin
        Span := A.Forms[Binding.FormIndex].Form.Nodes[Binding.PropertyNode].Name;
        for J := 1 to Length(TimerName) do Data[Span.Offset + J - 1] := Ord(TimerName[J]);
        Break;
      end;
    A := AnalyzeDelphi(Data);
    Seen := False;
    for Binding in A.Bindings do
      if (Binding.EventKind = deTimer) and (Binding.PropertyName = TimerName) then Seen := True;
    Check(Seen, 'stored timer property decoded by public entry point');
  finally
    Img.Free;
  end;
end;

procedure VerifyPackageIdentity(const Root, Platform: string; Width: Integer);
var
  A: TDelphiAnalysis;
  Data: TBytes;
  Req: TBplImport;
  FileIDs: array[0..2] of TBplFileIdentity;
  Obs: TBplFileIdentity;
  Match: TBplResolution;
  I: Integer;
begin
  Data := Load(Root + '/d13/' + Platform + '/usepkg.exe');
  A := AnalyzeDelphi(Data);
  Check(A.BplImports.Complete and (Length(A.BplImports.Items) >= 2), 'BPL inventory ' + Platform);
  Req := Default(TBplImport);
  for I := 0 to High(A.BplImports.Items) do
    if SameDelphiName(A.BplImports.Items[I].Name, 'gtpkg.bpl') then Req := A.BplImports.Items[I];
  Check(ByteText(Data, Req.NameBytes) = 'gtpkg.bpl', 'import source bytes');
  FileIDs[0].Path := 'A/gtpkg.bpl';
  FileIDs[0].SHA256 := StringOfChar('a', 64);
  FileIDs[0].PointerSize := Width;
  FileIDs[1] := FileIDs[0];
  FileIDs[1].Path := 'B/GTPKG.BPL';
  FileIDs[1].SHA256 := StringOfChar('b', 64);
  FileIDs[2] := FileIDs[1];
  FileIDs[2].PointerSize := 12 - Width;
  Obs := FileIDs[1];
  Match := ResolveBplImport(Req, Width, FileIDs, Obs);
  Check((Match.MatchedFileIndex = 1) and (Length(Match.Alternatives) = 3) and
    not Match.Alternatives[2].Compatible, 'capture digest and architecture');
  FileIDs[0].SHA256 := Obs.SHA256;
  Match := ResolveBplImport(Req, Width, FileIDs, Obs);
  Check(Match.MatchedFileIndex = -1, 'identical content in two files');
  Obs.SHA256 := '';
  Match := ResolveBplImport(Req, Width, FileIDs, Obs);
  Check((Match.MatchedFileIndex = -1) and Match.Alternatives[1].ObservedPath, 'path-only observation');
  Put(Data, Req.Descriptor.Offset + 12, 4, $FFFFFFFF);
  A := AnalyzeDelphi(Data);
  Check(not A.BplImports.Complete and (Length(A.BplImports.Issues) > 0) and
    (Length(A.BplImports.Items) >= 1), 'damaged import retains sibling');
end;

procedure VerifySymbolLinks(const Root, Platform: string; Width: Integer; ExpectedSlot, ExpectedTarget: Cardinal);
var
  B, PackageData: TBytes;
  Host, Pkg: TDelphiImage;
  Imports: TBplImports;
  Req: TBplImport;
  Identity: TBplResolution;
  Links: TArray<TBplSymbolLink>;
  M: TBplSymbolLink;
  A: TDelphiAnalysis;
  Ref: TDelphiCodeReference;
  Clues: TArray<TDelphiClue>;
  Limited: Boolean;
  Event: TDelphiEffectiveEvent;
  Json: string;
  Span: TDelphiSpan;
  I, Index: Integer;
begin
  B := Load(Root + '/d13/' + Platform + '/usepkg.exe');
  PackageData := Load(Root + '/d13/' + Platform + '/gtpkg.bpl');
  Host := TDelphiImage.Create(B);
  try
    Pkg := TDelphiImage.Create(PackageData);
    try
      Imports := ReadBplImports(Host);
      Req := Default(TBplImport);
      for I := 0 to High(Imports.Items) do
        if SameDelphiName(Imports.Items[I].Name, 'gtpkg.bpl') then Req := Imports.Items[I];
      Identity := Default(TBplResolution);
      Identity.MatchedFileIndex := -1;
      Links := LinkBplSymbols(Host, Req, Identity, [Pkg]);
      Check((Length(Links) > 0) and (Links[0].State = psPackageUnavailable), 'no selected package');
      Identity.MatchedFileIndex := 0;
      Links := LinkBplSymbols(Host, Req, Identity, [Pkg]);
      Index := -1;
      for I := 0 to High(Links) do
      begin
        Check(Links[I].State = psFileTarget, 'fixture import resolves');
        if Pos('MakeShared', Links[I].Name) > 0 then Index := I;
      end;
      Check(Index >= 0, 'decorated MakeShared import');
      M := Links[Index];
      Check((M.IatRVA = ExpectedSlot) and (M.TargetRVA = ExpectedTarget) and
        (M.ExportOrdinal = 5), 'objdump slot and target agree');
      A := AnalyzeDelphi(B);
      Ref := Default(TDelphiCodeReference);
      Ref.Kind := drDirectCall;
      if Width = 4 then
      begin
        Ref.InstructionRVA := $3135;
        Ref.TargetRVA := $1DCC;
      end
      else
      begin
        Ref.InstructionRVA := $30C6;
        Ref.TargetRVA := $2EC0;
      end;
      Clues := DelphiReferenceClues(Host, A, [Ref], 8, 8, Links, nil, Limited);
      Check((Length(Clues) = 1) and (Clues[0].Origin = csPackageCall) and
        (Clues[0].ThunkRVA = Ref.TargetRVA) and (Clues[0].Thunk.Size = 6) and
        (Clues[0].Instruction.Size = 5) and (Clues[0].PackageSymbol.TargetRVA = ExpectedTarget),
        'fixture call to MakeShared through import thunk');
      Inc(Ref.TargetRVA);
      Check(Length(DelphiReferenceClues(Host, A, [Ref], 8, 8, Links, nil, Limited)) = 0,
        'inconsistent disassembler target rejected');
      Ref.InstructionRVA := Ref.TargetRVA - 1;
      Ref.TargetRVA := ExpectedSlot;
      Ref.Kind := drIndirectCall;
      Check(Host.Map(Ref.InstructionRVA, 6, Span), 'file-backed synthetic indirect call test');
      B[Span.Offset + 1] := $15;
      Ref.FunctionStart := Ref.InstructionRVA;
      SetLength(A.Bindings, 1);
      A.Bindings[0].State := bsResolved;
      A.Bindings[0].CodeRVA := Ref.FunctionStart;
      Clues := DelphiReferenceClues(Host, A, [Ref], 8, 8, Links, nil, Limited);
      Check((Length(Clues) = 1) and (Length(Clues[0].BindingIndices) = 1) and
        (Clues[0].BindingIndices[0] = 0) and (Clues[0].Thunk.Size = 0) and
        (Clues[0].PackageSymbol.IatRVA = ExpectedSlot), 'synthetic bound handler to IAT call');
      Event := Default(TDelphiEffectiveEvent);
      Event.State := elAssigned;
      Event.EffectiveBinding := A.Bindings[0];
      Event.EffectiveBinding.DeclaringClassIndex := -1;
      Clues := DelphiEffectiveEventClues(Host, A, [Default(TDelphiEffectiveEvent), Event],
        [Ref], 8, 8, Links, nil, Limited);
      Check((Length(Clues) = 1) and (Length(Clues[0].BindingIndices) = 1) and
        (Clues[0].BindingIndices[0] = 1), 'effective event index at package call');
      Json := DelphiEventJson(A, 'usepkg' + #10 + '"', ['gtpkg.bpl'], ['M'#$00FC'nchen'], 'OnClick',
        Event, 1, Clues, Limited);
      Check((Pos('"origin":"packageCall"', Json) > 0) and
        (Pos('"exportRva":' + IntToStr(ExpectedTarget), Json) > 0) and
        (Pos('"package":"gtpkg.bpl"', Json) > 0), 'package JSON evidence');
      Check(Pos('"references":[]', DelphiEventJson(A, '', [], [], 'OnClick',
        Event, 0, Clues, Limited)) > 0, 'export rejects another event index');
      if ParamCount > 1 then
        if Platform = 'win64' then WriteLn(Json);
      B[Span.Offset] := $8B;
      Check(Length(DelphiReferenceClues(Host, A, [Ref], 8, 8, Links, nil, Limited)) = 0,
        'memory load cannot establish package call');
      Put(B, M.LookupSlot.Offset, Width, (UInt64(1) shl (Width * 8 - 1)) or 5);
      Links := LinkBplSymbols(Host, Req, Identity, [Pkg]);
      Check(Links[Index].ByOrdinal and (Links[Index].TargetRVA = ExpectedTarget), 'ordinal import');
      Put(PackageData, M.ExportSlot.Offset, 4, 0);
      Links := LinkBplSymbols(Host, Req, Identity, [Pkg]);
      Check(Links[Index].State = psMissingExport, 'empty export address slot');
      Check(Pkg.Map(Pkg.ExportRVA, 4, Span), 'export directory range');
      Put(PackageData, Span.Offset, 4, $00462E58);
      Put(PackageData, M.ExportSlot.Offset, 4, Pkg.ExportRVA);
      Links := LinkBplSymbols(Host, Req, Identity, [Pkg]);
      Check((Links[Index].State = psForwarded) and (Links[Index].Forwarder = 'X.F'), 'forwarder retained');
    finally
      Pkg.Free;
    end;
  finally
    Host.Free;
  end;
end;

procedure VerifyInheritedEvents(const Root, Rel: string);
var
  Bytes, Changed: TBytes;
  A: TDelphiAnalysis;
  E: TDelphiEffectiveEvent;
  I, Child, Base: Integer;
  Span: TDelphiSpan;
  Stream: RawByteString;

  function Field(const S: RawByteString): RawByteString;
  begin
    Result := AnsiChar(Length(S)) + S;
  end;

  procedure ReplaceEvent(const Value: RawByteString);
  begin
    Stream := 'TPF0' + AnsiChar($F1) + Field('TGTChildForm') + Field('GTChildForm') +
      Field('OnCreate') + Value + #0#0;
    Check(Length(Stream) <= Span.Size, 'test DFM size');
    Changed := Copy(Bytes);
    Move(Stream[1], Changed[Span.Offset], Length(Stream));
    A := AnalyzeDelphi(Changed);
    E := LookupDelphiFormEvent(Changed, A, Child, [], 'OnCreate');
  end;

begin
  Bytes := Load(Root + '/' + Rel + '/gtforms.exe');
  A := AnalyzeDelphi(Bytes);
  Child := -1;
  Base := -1;
  for I := 0 to High(A.Forms) do
    if A.Forms[I].RootClassIndex >= 0 then
    begin
      if A.Types.Classes[A.Forms[I].RootClassIndex].Name = 'TGTChildForm' then Child := I;
      if A.Types.Classes[A.Forms[I].RootClassIndex].Name = 'TGTMainForm' then Base := I;
    end;
  Check((Child >= 0) and (Base >= 0), Rel + ' form pair');
  Span := A.Resources.Entries[A.Forms[Child].ResourceIndex].Data;
  E := LookupDelphiFormEvent(Bytes, A, Child, ['button1'], 'OnClick');
  Check((E.State = elAssigned) and (Length(E.Assignments) = 1) and
    (E.Assignments[0].FormIndex = Base) and (E.Assignments[0].HandlerName = 'Button1Click') and
    (E.EffectiveBinding.State = bsResolved), Rel + ' inherited click');
  E := LookupDelphiFormEvent(Bytes, A, Child, ['CheckBox1'], 'OnClick');
  Check(E.State = elAbsent, Rel + ' new object');
  E := LookupDelphiFormEvent(Bytes, A, Child, [], 'OnCreate', 1);
  Check(E.State = elLimited, Rel + ' bounded lookup');
  A.Types.Classes[A.Forms[Child].RootClassIndex].ParentIndex := A.Forms[Child].RootClassIndex;
  E := LookupDelphiFormEvent(Bytes, A, Child, [], 'OnCreate');
  Check(E.State = elCycle, Rel + ' form cycle');
  ReplaceEvent(#7 + Field('Button1Click'));
  Check((Length(E.Assignments) = 2) and (E.Assignments[0].FormIndex = Child) and
    (E.Assignments[1].FormIndex = Base) and (E.Assignments[1].HandlerName = 'FormCreate') and
    (E.EffectiveBinding.HandlerName = 'Button1Click') and (E.EffectiveBinding.State = bsResolved),
    Rel + ' override and provenance');
  ReplaceEvent(#13);
  Check((E.State = elCleared) and (Length(E.Assignments) = 2) and
    (E.EffectiveBinding.CodeRVA = 0), Rel + ' explicit clear shadows base');
  A.Types.Classes[A.Forms[Child].RootClassIndex].ParentIndex := -1;
  E := LookupDelphiFormEvent(Changed, A, Child, [], 'OnCreate');
  Check((E.State = elCleared) and (E.HistoryState = elMissingBase), Rel + ' partial history');
end;

procedure VerifyInlineEvents(const Root, Rel: string);
var
  Bytes, Changed: TBytes;
  A: TDelphiAnalysis;
  E, FirstEvent, SecondEvent: TDelphiEffectiveEvent;
  Ref: TDelphiCodeReference;
  Clues: TArray<TDelphiClue>;
  Image: TDelphiImage;
  Limited: Boolean;
  I, Host, Template, Child, FrameMethod: Integer;
  Span, ChildSpan: TDelphiSpan;
  Stream: RawByteString;
  FrameRVA, HostRVA: Cardinal;

  function Field(const S: RawByteString): RawByteString;
  begin
    Result := AnsiChar(Length(S)) + S;
  end;

  function Instance(const Name, Value: RawByteString): RawByteString;
  begin
    Result := AnsiChar($F4) + Field('TGTFrame') + Field(Name) + #0 +
      AnsiChar($F1) + Field('TEdit') + Field('Edit1') + Field('OnChange') +
      Value + #0#0#0;
  end;

  procedure ReadHost(const Children: RawByteString);
  begin
    Stream := 'TPF0' + Field('TGTMainForm') + Field('GTMainForm') + #0 + Children + #0;
    Check(Length(Stream) <= Span.Size, Rel + ' inline fixture fits resource');
    Changed := Copy(Bytes);
    Move(Stream[1], Changed[Span.Offset], Length(Stream));
    A := AnalyzeDelphi(Changed);
  end;

begin
  Bytes := Load(Root + '/' + Rel + '/gtforms.exe');
  A := AnalyzeDelphi(Bytes);
  Host := -1;
  Template := -1;
  Child := -1;
  FrameMethod := -1;
  HostRVA := 0;
  FrameRVA := 0;
  for I := 0 to High(A.Forms) do
    if A.Forms[I].RootClassIndex >= 0 then
    begin
      if A.Types.Classes[A.Forms[I].RootClassIndex].Name = 'TGTMainForm' then Host := I;
      if A.Types.Classes[A.Forms[I].RootClassIndex].Name = 'TGTChildForm' then Child := I;
      if A.Types.Classes[A.Forms[I].RootClassIndex].Name = 'TGTFrame' then Template := I;
    end;
  Check((Host >= 0) and (Template >= 0) and (Child >= 0), Rel + ' inline resources');
  for I := 0 to High(A.Bindings) do
  begin
    if (A.Bindings[I].FormIndex = Template) and (A.Bindings[I].HandlerName = 'Edit1Change') then
    begin
      FrameRVA := A.Bindings[I].CodeRVA;
      FrameMethod := A.Bindings[I].MethodIndex;
    end;
    if (A.Bindings[I].FormIndex = Host) and (A.Bindings[I].HandlerName = 'FormCreate') then
      HostRVA := A.Bindings[I].CodeRVA;
  end;
  Check((HostRVA <> 0) and (FrameRVA <> 0) and (FrameMethod >= 0), Rel + ' inline reference RVAs');
  E := LookupDelphiFormEvent(Bytes, A, Child, ['Frame1', 'Edit1'], 'OnChange');
  Check((E.State = elAssigned) and (E.EffectiveBinding.CodeRVA = FrameRVA) and
    (Length(E.Assignments) = 1) and (E.Assignments[0].ScopeFormIndex = Template) and
    (Length(E.FrameInstances) = 1) and (E.FrameInstances[0].FormIndex = Host) and
    (E.FrameInstances[0].TemplateFormIndex = Template), Rel + ' inherited inline instance');
  Span := A.Resources.Entries[A.Forms[Host].ResourceIndex].Data;
  ReadHost(Instance('FirstFrame', #7 + Field('FormCreate')) +
    Instance('SecondFrame', #7 + Field('Button1Click')) + Instance('QuietFrame', #13));
  E := LookupDelphiFormEvent(Changed, A, Host, ['FirstFrame', 'Edit1'], 'OnChange');
  Check((Length(E.Assignments) = 2) and (E.EffectiveBinding.CodeRVA = HostRVA) and
    (E.Assignments[0].ScopeFormIndex = Host) and (E.Assignments[1].ScopeFormIndex = Template),
    Rel + ' host override scopes');
  FirstEvent := E;
  E := LookupDelphiFormEvent(Changed, A, Host, ['SecondFrame', 'Edit1'], 'OnChange');
  Check((E.EffectiveBinding.State = bsResolved) and (E.EffectiveBinding.CodeRVA <> HostRVA) and
    (E.EffectiveBinding.HandlerName = 'Button1Click'), Rel + ' independent second instance');
  SecondEvent := E;
  E := LookupDelphiFormEvent(Changed, A, Host, ['QuietFrame', 'Edit1'], 'OnChange');
  Check((E.State = elCleared) and (Length(E.Assignments) = 2) and
    (E.Assignments[1].HandlerName = 'Edit1Change'), Rel + ' instance clears event');
  Image := TDelphiImage.Create(Changed);
  try
    Ref := Default(TDelphiCodeReference);
    Ref.Kind := drIndirectCall;
    Ref.InstructionRVA := HostRVA;
    Ref.FunctionStart := HostRVA;
    Ref.ImportModule := 'shell32.dll';
    Ref.ImportName := 'ShellExecuteW';
    Clues := DelphiEffectiveEventClues(Image, A, [E, FirstEvent, SecondEvent],
      [Ref], 8, 8, nil, nil, Limited);
    Check((Length(Clues) = 1) and Clues[0].HasHandler and not Limited and
      (Length(Clues[0].BindingIndices) = 1) and (Clues[0].BindingIndices[0] = 1),
      Rel + ' only matching effective event backs code reference');
  finally
    Image.Free;
  end;
  A.Forms[Template].RootClassIndex := -1;
  E := LookupDelphiFormEvent(Changed, A, Host, ['FirstFrame', 'Edit1'], 'OnChange');
  Check((E.State = elAssigned) and (E.HistoryState = elMissingBase) and
    (E.EffectiveBinding.CodeRVA = HostRVA), Rel + ' missing template retains local override');
  ReadHost(AnsiChar($F4) + Field('TGTChildForm') + Field('OuterFrame') + #0#0);
  ChildSpan := A.Resources.Entries[A.Forms[Child].ResourceIndex].Data;
  Stream := 'TPF0' + Field('TGTChildForm') + Field('GTChildForm') + #0 +
    Instance('InnerFrame', #7 + Field('FormCreate')) + #0;
  Check(Length(Stream) <= ChildSpan.Size, Rel + ' nested template size');
  Move(Stream[1], Changed[ChildSpan.Offset], Length(Stream));
  A := AnalyzeDelphi(Changed);
  E := LookupDelphiFormEvent(Changed, A, Host, ['OuterFrame', 'InnerFrame', 'Edit1'], 'OnChange');
  Check((Length(E.Assignments) = 2) and (E.Assignments[0].ScopeFormIndex = Child) and
    (E.Assignments[1].ScopeFormIndex = Template) and (E.EffectiveBinding.CodeRVA = HostRVA),
    Rel + ' nested inline override and template method');
  Check((Length(E.FrameInstances) = 2) and (E.FrameInstances[0].PathIndex = 0) and
    (E.FrameInstances[1].PathIndex = 1) and (E.FrameInstances[1].TemplateFormIndex = Template),
    Rel + ' nested frame provenance');
  if (ParamCount > 1) and (Rel = 'd13/win64') then
    WriteLn(DelphiEventJson(A, 'gtforms-fixture', [], ['OuterFrame', 'InnerFrame', 'Edit1'],
      'OnChange', E, 0, nil, False));
  ReadHost(Instance('Duplicate', #13) + Instance('Duplicate', #13));
  E := LookupDelphiFormEvent(Changed, A, Host, ['Duplicate', 'Edit1'], 'OnChange');
  Check(E.State = elAmbiguous, Rel + ' duplicate frame instance names');
end;

procedure VerifyIntegration(const Root: string);
var
  B, Dfm: TBytes;
  Img: TDelphiImage;
  Span: TDelphiSpan;
  A: TDelphiAnalysis;
  Limits: TDelphiLimits;
  Facts: TArray<TFormFact>;
  Clues: TArray<TDelphiClue>;
  Ref: TDelphiCodeReference;
  Sig, Other: TDelphiRoutineSignature;
  MatchIndex: Integer;
  Block: TDelphiStringBlock;
  Resource: TDelphiResource;
  Raw: RawByteString;
  PE, TableAt, Start: Integer;
  Limited: Boolean;
  procedure ExpectKind(const ModuleName, Name: string; Kind: TDelphiClueKind);
  begin
    Ref.ImportModule := ModuleName;
    Ref.ImportName := Name;
    Clues := DelphiReferenceClues(Img, A, [Ref], 2, 2, nil, Limited);
    Check((Length(Clues) = 1) and (Clues[0].Kind = Kind), Name);
  end;
begin
  B := Load(Root + '/d13/win32/gtforms.exe');
  PE := ReadLE(B, $3C, 4);
  TableAt := PE + 24 + Integer(ReadLE(B, PE + 20, 2));
  Start := ReadLE(B, TableAt + 12, 4);
  // A nested, file-backed section aliases bytes strictly inside the code section.
  Put(B, TableAt + 40 + 12, 4, Start + 64);
  Put(B, TableAt + 40 + 8, 4, 32);
  Put(B, PE + 8, 4, $2A425E19);
  B[TableAt] := Ord('U'); B[TableAt+1] := Ord('P'); B[TableAt+2] := Ord('X');
  B[TableAt+3] := Ord('0'); B[TableAt+4] := 0;
  Img := TDelphiImage.Create(B);
  try
    Check((Img.OverlapOffset = TableAt) and Img.Map(Start + 63, 1, Span), 'overlap prefix');
    Check(not Img.Map(Start + 63, 2, Span) and not Img.IsCode(Start + 64), 'ambiguous interval');
    Check(Img.IsCode(Start + 96) and Img.Map(Start + 96, 2, Span) and
      (Span.Offset = Integer(ReadLE(B, TableAt + 20, 4)) + 96), 'overlap suffix file offset');
    Sig := MakeRoutineSignature(Img, Start, 24, 'fixture', 'test');
    Check((MatchRoutineSignature(Img, Start, 'test', [Sig], 1, MatchIndex) = smCandidate)
      and (MatchIndex = 0), 'exact signature candidate');
    Other := Sig;
    Other.Symbol := 'different';
    Check((MatchRoutineSignature(Img, Start, 'test', [Sig, Other], 2, MatchIndex) = smAmbiguous)
      and (MatchIndex < 0), 'signature collision');
    Check(MatchRoutineSignature(Img, Start, 'test', [Sig, Other], 1, MatchIndex) = smLimited,
      'partial database cannot establish unique name');
    Check(MatchRoutineSignature(Img, Start, 'another compiler', [Sig], 1, MatchIndex) = smAbsent,
      'signature profile mismatch');
    Limits := TDelphiLimits.Standard;
    Limits.MaxScanBytes := 1;
    A := AnalyzeDelphi(B, Limits);
    Check((Length(A.Forms) > 0) and (Length(A.Types.Classes) = 0) and
      (Pos('Possible packing', A.ClassRecoveryNote) > 0) and
      (Pos('limit', A.ClassRecoveryNote) > 0), 'partial Delphi detection');
    Check(A.HasClassicBorlandTimestamp and (A.TimestampSource.Offset = PE + 8), 'timestamp source');
    Ref := Default(TDelphiCodeReference);
    Ref.InstructionRVA := Start;
    ExpectKind('USER32.dll', 'SetWindowsHookExW', dcInputHook);
    ExpectKind('user32', 'GetAsyncKeyState', dcKeyState);
    ExpectKind('user32', 'GetClipboardData', dcClipboardRead);
    ExpectKind('user32', 'SetClipboardData', dcClipboardWrite);
    ExpectKind('user32', 'AddClipboardFormatListener', dcClipboardMonitor);
    ExpectKind('user32', 'PrintWindow', dcWindowCapture);
    ExpectKind('gdi32', 'BitBlt', dcRasterCopy);
    ExpectKind('other.dll', 'BitBlt', dcNone);
  finally
    Img.Free;
  end;
  Raw := 'TPF0' + #5'TForm'#1'F'#7'Visible'#8#0 +
    #7'TIdSMTP'#4'Mail'#4'Host'#6#11'example.org'#8'Password'#6#3'foo'#0#0#0;
  SetLength(Dfm, Length(Raw));
  Move(Raw[1], Dfm[0], Length(Raw));
  SetLength(A.Forms, 1);
  A.Forms[0].Form := ReadBinaryForm(Dfm, TDelphiSpan.At(0, Length(Dfm)), 128, 8);
  Facts := StoredFormFacts(Dfm, A, 3, Limited);
  Check(not Limited and (Length(Facts) = 3) and (Facts[0].Kind = ffVisibility) and
    (Facts[1].ObjectName = 'Mail') and (Facts[1].Kind = ffEndpoint) and
    (ReadFormText(Dfm, Facts[1].ValueNode) = 'example.org') and
    (Facts[2].Kind = ffSecret), 'DFM configuration provenance');
  Facts := StoredFormFacts(Dfm, A, 1, Limited);
  Check(Limited and (Length(Facts) = 1), 'form fact budget');
  Resource := Default(TDelphiResource);
  Resource.ResourceType.ID := 6;
  Resource.Name.ID := 2;
  SetLength(B, 34);
  FillChar(B[0], Length(B), 0);
  B[2] := 1;
  B[4] := 65;
  Resource.Data := TDelphiSpan.At(0, Length(B));
  Block := ReadDelphiStringBlock(B, Resource);
  Check((Block.FirstID = 16) and (Utf16Text(B, Block.Values[1]) = 'A') and
    (Block.Values[1].Offset = 4), 'RT_STRING block ID and span');
  Dec(Resource.Data.Size);
  try
    Block := ReadDelphiStringBlock(B, Resource);
    Check(False, 'accepted truncated RT_STRING');
  except
    on E: EDelphiRead do Check(E.Kind = diTruncated, 'truncated RT_STRING slot');
  end;
end;

procedure Mutations(const Root: string);
var
  B, Data: TBytes;
  A: TDelphiAnalysis;
  First: TDelphiAnalysis;
  Limits: TDelphiLimits;
  I, J, P, Target: Integer;
  Span: TDelphiSpan;
begin
  B := Load(Root + '/d13/win32/gtforms.exe');
  First := AnalyzeDelphi(B);
  Limits := TDelphiLimits.Standard;
  Limits.MaxScanBytes := 24000;
  Limits.MaxClasses := 64;
  Limits.MaxResourceEntries := 600;
  Limits.MaxFormNodes := 2000;
  for I := 1 to 1500 do
  begin
    Data := Copy(B);
    case I mod 5 of
      0: SetLength(Data, Next mod Cardinal(Length(Data)));
      1: for J := 0 to 12 do Data[Next mod 1024] := Byte(Next and $FF);
      2, 3:
        begin
          Target := Integer(Next mod Cardinal(Length(First.Resources.Entries)));
          Span := First.Resources.Entries[Target].Data;
          if Span.Size > 0 then
            for J := 0 to 4 do Data[Span.Offset + Next mod Cardinal(Span.Size)] := Byte(Next and $FF);
          P := First.Resources.Entries[Target].EntryOffset;
          Data[P + (I mod 16)] := Byte(Next and $FF);
        end;
      4:
        begin
          P := First.Types.Classes[Next mod Cardinal(Length(First.Types.Classes))].Header.Offset;
          for J := 0 to 3 do Data[P + (Next mod 40)] := Byte(Next and $FF);
        end;
    end;
    try
      A := AnalyzeDelphi(Data, Limits);
      Check(Length(A.Types.Classes) <= Limits.MaxClasses, 'class budget');
    except
      on E: EDelphiRead do Check(E.Offset >= -1, 'typed malformed-source exception');
    end;
  end;
end;

begin
  VerifyFormsAndLimits;
  VerifyPixels;
  VerifySnapshot;
  VerifyCorpus(ParamStr(1), 'bcb6', 4);
  VerifyCorpus(ParamStr(1), 'd13/win32', 4);
  VerifyCorpus(ParamStr(1), 'd13/win64', 8);
  VerifyDamagedTables(ParamStr(1));
  ResourceScheduling(ParamStr(1));
  VerifyPackageIdentity(ParamStr(1), 'win32', 4);
  VerifyPackageIdentity(ParamStr(1), 'win64', 8);
  VerifySymbolLinks(ParamStr(1), 'win32', 4, $63A0, $1FC8);
  VerifySymbolLinks(ParamStr(1), 'win64', 8, $6888, $31C0);
  VerifySharedTrigger(ParamStr(1));
  VerifyInheritedEvents(ParamStr(1), 'bcb6');
  VerifyInheritedEvents(ParamStr(1), 'd13/win32');
  VerifyInheritedEvents(ParamStr(1), 'd13/win64');
  VerifyInlineEvents(ParamStr(1), 'bcb6');
  VerifyInlineEvents(ParamStr(1), 'd13/win32');
  VerifyInlineEvents(ParamStr(1), 'd13/win64');
  VerifyIntegration(ParamStr(1));
  Mutations(ParamStr(1));
  WriteLn(Checks, ' checks passed');
end.
