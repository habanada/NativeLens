// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.View;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The result of the Delphi analysis as tables for a window (no user interface in here, so it can be tested without one):
// tabs of rows with cells, an optional address to jump to (RVA / file offset) and a detail text per row.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Resources, NativeLens.Delphi.Forms, NativeLens.Delphi.LiveForms, NativeLens.Delphi;

type
  TDelphiViewRow = record
    Cells: TArray<string>;
    RVA: Int64;          // -1 = no code address
    Offset: Int64;       // -1 = no file offset
    Detail: string;
    PayloadIndex: Integer;   // index in Analysis.Payloads.Findings, -1 otherwise
  end;

  TDelphiViewTab = record
    Title: string;
    Columns: TArray<string>;
    Widths: TArray<Integer>;
    Rows: TArray<TDelphiViewRow>;
  end;

  TDelphiView = record
    Summary: string;          // overview text
    Identity: string;         // fingerprint and YARA suggestion
    Tabs: TArray<TDelphiViewTab>;
  end;

function BuildDelphiView(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiView;
// The live forms of a running program (see NativeLens.Delphi.LiveForms) as a table: object, class, owner, how the owner is known, and the values read.
function BuildLiveFormsTab(const Report: TLiveFormReport): TDelphiViewTab;

implementation

uses {$IFDEF FPC}Classes, Generics.Collections{$ELSE}System.Classes, System.Generics.Collections{$ENDIF}, NativeLens.Config, NativeLens.Delphi.Classes, NativeLens.Delphi.Evidence, NativeLens.Delphi.Interfaces,
  NativeLens.Delphi.InitTable, NativeLens.Delphi.Libraries, NativeLens.Delphi.Payloads, NativeLens.Delphi.Fingerprint, NativeLens.Delphi.Yara,
  NativeLens.Delphi.Packers, NativeLens.Delphi.Image, NativeLens.Delphi.CodeScan, NativeLens.Delphi.CodeInfer, NativeLens.Delphi.Threads, NativeLens.Delphi.ResStrings, NativeLens.Delphi.FormValues, NativeLens.Delphi.Compiler, NativeLens.Delphi.Rtti, NativeLens.Delphi.TypeInfo;

type
  TTabBuilder = class
  private
    FTab: TDelphiViewTab;
    FRows: TList<TDelphiViewRow>;
    FRanks: TList<Integer>;
    FKeys: TList<string>;
    FRanked: Boolean;
  public
    constructor Create(const ATitle: string; const AColumns: array of string; const AWidths: array of Integer);
    destructor Destroy; override;
    procedure Add(const ACells: array of string; ARVA: Int64 = -1; AOffset: Int64 = -1; const ADetail: string = ''; APayload: Integer = -1);
    // a row with a rank (see RankTitle) and a sort key: Finish orders the rows by rank, then by key, and puts a section row in front of every rank
    procedure AddRanked(ARank: Integer; const AKey: string; const ACells: array of string; ARVA: Int64 = -1; AOffset: Int64 = -1; const ADetail: string = ''; APayload: Integer = -1);
    function Finish: TDelphiViewTab;
  end;

const
  RankFindings = -1;
  RankProgram = 0;
  RankNoUnit = 1;
  RankThirdParty = 2;
  RankNoUnitLibrary = 3;
  RankLibrary = 4;
  RankNamed = 5;
  RankUnnamed = 6;

// short title of a section row (the first column can be narrow), RankNote says more in the second column
function RankTitle(ARank: Integer): string;
begin
  case ARank of
    RankFindings: Result := 'Rule findings';
    RankProgram: Result := 'Program';
    RankThirdParty: Result := 'Third-party';
    RankLibrary: Result := 'Library';
    RankNoUnit: Result := 'No unit, late';
    RankNoUnitLibrary: Result := 'No unit, early';
    RankNamed: Result := 'Named';
  else
    Result := 'Unnamed';
  end;
end;

function RankNote(ARank: Integer): string;
begin
  case ARank of
    RankFindings: Result := 'routines and classes with a finding of the rules';
    RankProgram: Result := 'code of the program itself (units of the program)';
    RankThirdParty: Result := 'known third-party units';
    RankLibrary: Result := 'Delphi library (RTL, VCL and other units that ship with Delphi)';
    RankNoUnit: Result := 'after the library classes (probably the program)';
    RankNoUnitLibrary: Result := 'among the library classes (probably library)';
    RankNamed: Result := 'other named routines';
  else
    Result := 'routines without a name (sub_...)';
  end;
end;

// the rank of a unit: what the analyst wants to read first is the code of the program, the libraries come last
function UnitRank(const AUnitName: string): Integer;
var
  LGroup: string;
begin
  if AUnitName = '' then Exit(RankNoUnit);
  case DelphiUnitOrigin(AUnitName, LGroup) of
    uoLibrary: Result := RankLibrary;
    uoThirdParty: Result := RankThirdParty;
  else
    Result := RankProgram;
  end;
end;

constructor TTabBuilder.Create(const ATitle: string; const AColumns: array of string; const AWidths: array of Integer);
var
  I: Integer;
begin
  inherited Create;
  FRows := TList<TDelphiViewRow>.Create;
  FRanks := TList<Integer>.Create;
  FKeys := TList<string>.Create;
  FTab.Title := ATitle;
  SetLength(FTab.Columns, Length(AColumns));
  SetLength(FTab.Widths, Length(AColumns));
  for I := 0 to High(AColumns) do
  begin
    FTab.Columns[I] := AColumns[I];
    FTab.Widths[I] := AWidths[I];
  end;
end;

destructor TTabBuilder.Destroy;
begin
  FKeys.Free;
  FRanks.Free;
  FRows.Free;
  inherited;
end;

procedure TTabBuilder.Add(const ACells: array of string; ARVA, AOffset: Int64; const ADetail: string; APayload: Integer);
var
  R: TDelphiViewRow;
  I: Integer;
begin
  R := Default(TDelphiViewRow);
  SetLength(R.Cells, Length(FTab.Columns));
  for I := 0 to High(R.Cells) do
    if I <= High(ACells) then R.Cells[I] := ACells[I];
  R.RVA := ARVA;
  R.Offset := AOffset;
  R.Detail := ADetail;
  R.PayloadIndex := APayload;
  FRows.Add(R);
  FRanks.Add(MaxInt);
  FKeys.Add('');
end;

procedure TTabBuilder.AddRanked(ARank: Integer; const AKey: string; const ACells: array of string; ARVA, AOffset: Int64; const ADetail: string; APayload: Integer);
begin
  Add(ACells, ARVA, AOffset, ADetail, APayload);
  FRanks[FRanks.Count - 1] := ARank;
  FKeys[FKeys.Count - 1] := AKey;
  FRanked := True;
end;

function TTabBuilder.Finish: TDelphiViewTab;
var
  LRank, I, LCount: Integer;
  LList: TStringList;
  LOut: TList<TDelphiViewRow>;
  LSection: TDelphiViewRow;
begin
  LCount := FRows.Count;
  if not FRanked then
    FTab.Rows := FRows.ToArray
  else
  begin
    LOut := TList<TDelphiViewRow>.Create;
    LList := TStringList.Create;
    try
      LList.CaseSensitive := False;
      for LRank := RankFindings to RankUnnamed do
      begin
        LList.Clear;
        for I := 0 to FRows.Count - 1 do
          if FRanks[I] = LRank then LList.AddObject(FKeys[I] + #1 + Format('%.9d', [I]), TObject(NativeInt(I)));
        if LList.Count = 0 then Continue;
        LList.Sort;
        LSection := Default(TDelphiViewRow);
        SetLength(LSection.Cells, Length(FTab.Columns));
        LSection.Cells[0] := '== ' + RankTitle(LRank) + ' (' + IntToStr(LList.Count) + ') ==';
        if Length(LSection.Cells) > 1 then LSection.Cells[1] := RankNote(LRank);
        LSection.RVA := -1;
        LSection.Offset := -1;
        LSection.PayloadIndex := -1;
        LOut.Add(LSection);
        for I := 0 to LList.Count - 1 do LOut.Add(FRows[Integer(NativeInt(LList.Objects[I]))]);
      end;
      // rows that were added without a rank stay at the end in the order they were made
      for I := 0 to FRows.Count - 1 do
        if FRanks[I] = MaxInt then LOut.Add(FRows[I]);
      FTab.Rows := LOut.ToArray;
    finally
      LList.Free;
      LOut.Free;
    end;
  end;
  if LCount > 0 then FTab.Title := FTab.Title + ' (' + IntToStr(LCount) + ')';
  Result := FTab;
end;

function Hex8(V: UInt64): string;
begin
  Result := '0x' + IntToHex(V, 8);
end;

function KindText(Kind: TDelphiClueKind): string;
begin
  case Kind of
    dcNetwork: Result := 'network';
    dcTimer: Result := 'timer';
    dcProcessLaunch: Result := 'process launch';
    dcRegistry: Result := 'registry';
    dcCryptography: Result := 'cryptography';
    dcInputHook: Result := 'input hook';
    dcKeyState: Result := 'key state';
    dcClipboardRead: Result := 'clipboard read';
    dcClipboardWrite: Result := 'clipboard write';
    dcClipboardMonitor: Result := 'clipboard monitor';
    dcWindowCapture: Result := 'window capture';
    dcRasterCopy: Result := 'raster copy';
  else
    Result := '';
  end;
end;

function OriginText(Origin: TDelphiClueSource): string;
begin
  case Origin of
    csComponent: Result := 'component';
    csLinkedUnit: Result := 'linked unit';
    csRequiredPackage: Result := 'required package';
    csImportReference: Result := 'import';
    csStringReference: Result := 'string';
  else
    Result := 'package call';
  end;
end;

function StateText(State: TDelphiBindingState): string;
begin
  case State of
    bsResolved: Result := 'resolved';
    bsClassUnavailable: Result := 'class unavailable';
    bsAmbiguousClass: Result := 'ambiguous class';
    bsMethodUnavailable: Result := 'method not found';
    bsAmbiguousMethod: Result := 'ambiguous method';
    bsExternalCode: Result := 'code outside the file';
    bsIncompleteAncestry: Result := 'incomplete ancestry';
    bsInlineScope: Result := 'inline scope';
  else
    Result := 'limit reached';
  end;
end;

function BoolText(B: Boolean; const T, F: string): string;
begin
  if B then Result := T else Result := F;
end;

function BuildLiveFormsTab(const Report: TLiveFormReport): TDelphiViewTab;
var
  B: TTabBuilder;
  I, J: Integer;
  OwnerText, ValueText: string;
begin
  B := TTabBuilder.Create('Live objects', ['OBJECT', 'CLASS', 'OWNER', 'LIVE', 'OWNER FROM', 'VALUES'], [200, 220, 200, 60, 200, 700]);
  try
    for I := 0 to High(Report.Objects) do
      with Report.Objects[I] do
      begin
        if (OwnerIndex >= 0) then OwnerText := Report.Objects[OwnerIndex].Name else OwnerText := '';
        ValueText := '';
        for J := 0 to High(Report.Objects[I].Values) do
          if Report.Objects[I].Values[J].Read and (Report.Objects[I].Values[J].Name <> '') then
            ValueText := ValueText + Report.Objects[I].Values[J].Name + '=' + Report.Objects[I].Values[J].Text + '  '
          else if Report.Objects[I].Values[J].Volatile then
            ValueText := ValueText + Report.Objects[I].Values[J].Name + '=(changing)  ';
        B.Add([Name, ClassName, OwnerText, BoolText(Live, 'yes', 'no (nothing points to it)'), OwnerSource, ValueText], -1, -1, '0x' + IntToHex(VA, 8));
      end;
    Result := B.Finish;
  finally
    B.Free;
  end;
end;

function BuildDelphiView(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiView;
var
  Tabs: TList<TDelphiViewTab>;
  B: TTabBuilder;
  I, J, K, Depth, P: Integer;
  Node: TDelphiFormNode;
  Cls: TDelphiClass;
  Group, Parent, Root, Text, Indent: string;
  Clues: TArray<TDelphiClue>;
  Limited: Boolean;
  Bind: TDelphiBinding;
  E: TDelphiInterfaceEntry;
  Fp: TDelphiFingerprint;
  Yara: TYaraSuggestion;
  CodeImage: TDelphiImage;
  CallInfo: TCallInfo;
  ImageError: string;
  Meaning: string;
  F: TPayloadFinding;
  Target: Int64;
  Where: string;
  Conns: TArray<TFormConnection>;
  Links: TArray<TFormLink>;
  Places: TArray<TFormPlacement>;
  ClsRank: TArray<Integer>;
  RankByName: TDictionary<string, Integer>;
  Rk: Integer;
  DotPos: Integer;
  LastLibrary: Int64;
  Why: TDictionary<string, string>;
  Weight: TDictionary<string, Integer>;
  ClassWhy, RelKey: string;
  ClassWeight: Integer;

  // a class is relevant when the rules, a thread or a form point at it: the reason and a weight are kept per class name
  procedure Note(const AClass, AReason: string; AWeight: Integer);
  var
    LText: string;
    LWeight: Integer;
  begin
    if AClass = '' then Exit;
    if Why.TryGetValue(AClass, LText) then
    begin
      if Pos(AReason, LText) > 0 then Exit;
      Why[AClass] := LText + ', ' + AReason;
    end
    else
      Why.Add(AClass, AReason);
    if not Weight.TryGetValue(AClass, LWeight) then LWeight := 0;
    Weight.AddOrSetValue(AClass, LWeight + AWeight);
  end;

  // the sort key of a class: the more reasons, the earlier (9 - weight, at least 0)
  function RelevanceKey(const AClass: string): string;
  var
    LWeight: Integer;
  begin
    if not Weight.TryGetValue(AClass, LWeight) then LWeight := 0;
    if LWeight > 9 then LWeight := 9;
    Result := Chr(Ord('0') + 9 - LWeight);
  end;

  function ClassOfRoutine(const AName: string): string;
  var
    LDot: Integer;
  begin
    LDot := Pos('.', AName);
    if LDot > 1 then Result := Copy(AName, 1, LDot - 1) else Result := '';
  end;
begin
  Result := Default(TDelphiView);
  // the rank of every class (its unit decides): the tables list the program's own code first
  SetLength(ClsRank, Length(Analysis.Types.Classes));
  RankByName := TDictionary<string, Integer>.Create;
  // the linker puts the units of the library before those of the program: a class without a unit name that lies before the last class of a known library unit is most likely a library class
  LastLibrary := 0;
  for I := 0 to High(ClsRank) do
    if (UnitRank(Analysis.Types.Classes[I].UnitName) = RankLibrary) and (Analysis.Types.Classes[I].ClassRVA > LastLibrary) then
      LastLibrary := Analysis.Types.Classes[I].ClassRVA;
  for I := 0 to High(ClsRank) do
  begin
    ClsRank[I] := UnitRank(Analysis.Types.Classes[I].UnitName);
    if (ClsRank[I] = RankNoUnit) and (Analysis.Types.Classes[I].ClassRVA < LastLibrary) then ClsRank[I] := RankNoUnitLibrary;
    RankByName.AddOrSetValue(Analysis.Types.Classes[I].Name, ClsRank[I]);
  end;
  Why := TDictionary<string, string>.Create;
  Weight := TDictionary<string, Integer>.Create;
  for I := 0 to High(Analysis.Functions.Findings) do
    Note(ClassOfRoutine(Analysis.Functions.Findings[I].FunctionName), 'rule ' + Analysis.Functions.Findings[I].Rule, 4);
  for I := 0 to High(Analysis.Threads.Classes) do
    Note(Analysis.Threads.Classes[I].ClassName, 'thread', 3);
  for I := 0 to High(Analysis.Forms) do
    if Length(Analysis.Forms[I].Form.Nodes) > 0 then Note(DelphiName(Bytes, Analysis.Forms[I].Form.Nodes[0].Data), 'form', 2);
  for I := 0 to High(Analysis.Bindings) do
    if (Analysis.Bindings[I].State = bsResolved) and (Analysis.Bindings[I].FormIndex >= 0) and (Analysis.Bindings[I].FormIndex <= High(Analysis.Forms)) and
      (Length(Analysis.Forms[Analysis.Bindings[I].FormIndex].Form.Nodes) > 0) then
      Note(DelphiName(Bytes, Analysis.Forms[Analysis.Bindings[I].FormIndex].Form.Nodes[0].Data), 'event handler', 1);
  Conns := FormConnections(Bytes, Analysis);
  Links := FormLinks(Bytes, Analysis);
  Places := FormPlacements(Bytes, Analysis, nil);
  Tabs := TList<TDelphiViewTab>.Create;
  try
    // forms: the object tree of every form resource
    B := TTabBuilder.Create('Forms', ['OBJECT', 'CLASS', 'NODE'], [360, 260, 80]);
    try
      for I := 0 to High(Analysis.Forms) do
      begin
        Root := '';
        for J := 0 to High(Analysis.Forms[I].Form.Nodes) do
        begin
          Node := Analysis.Forms[I].Form.Nodes[J];
          if Node.Kind <> fnObject then Continue;
          Depth := 0;
          P := Node.Parent;
          while (P >= 0) and (Depth < 64) do
          begin
            if Analysis.Forms[I].Form.Nodes[P].Kind = fnObject then Inc(Depth);
            P := Analysis.Forms[I].Form.Nodes[P].Parent;
          end;
          Indent := StringOfChar(' ', Depth * 3);
          B.Add([Indent + DelphiName(Bytes, Node.Name), DelphiName(Bytes, Node.Data), IntToStr(J)], -1, Node.Source.Offset,
            'Form resource ' + IntToStr(Analysis.Forms[I].ResourceIndex) + ', node ' + IntToStr(J));
        end;
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // event handlers bound from the forms to the code
    B := TTabBuilder.Create('Handlers', ['FORM', 'COMPONENT', 'EVENT', 'HANDLER', 'CODE', 'STATE'], [150, 170, 140, 260, 90, 150]);
    try
      for I := 0 to High(Analysis.Bindings) do
      begin
        Bind := Analysis.Bindings[I];
        Root := '';
        Text := '';
        if (Bind.FormIndex >= 0) and (Bind.FormIndex <= High(Analysis.Forms)) then
        begin
          with Analysis.Forms[Bind.FormIndex].Form do
          begin
            if Length(Nodes) > 0 then Root := DelphiName(Bytes, Nodes[0].Data);
            if (Bind.ObjectNode >= 0) and (Bind.ObjectNode <= High(Nodes)) then Text := DelphiName(Bytes, Nodes[Bind.ObjectNode].Name);
          end;
        end;
        if Bind.State = bsResolved then
          B.Add([Root, Text, Bind.PropertyName, Bind.HandlerName, Hex8(Bind.CodeRVA), StateText(Bind.State)], Bind.CodeRVA, Bind.Source.Offset)
        else
          B.Add([Root, Text, Bind.PropertyName, Bind.HandlerName, '', StateText(Bind.State)], -1, Bind.Source.Offset);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // classes
    B := TTabBuilder.Create('Classes', ['UNIT', 'CLASS', 'PARENT', 'ORIGIN', 'CLASS RVA', 'SIZE', 'METHODS', 'FIELDS', 'PROPS', 'WHY IT MATTERS'], [170, 220, 180, 130, 90, 60, 70, 60, 60, 300]);
    try
      for I := 0 to High(Analysis.Types.Classes) do
      begin
        Cls := Analysis.Types.Classes[I];
        Parent := '';
        if (Cls.ParentIndex >= 0) and (Cls.ParentIndex <= High(Analysis.Types.Classes)) then Parent := Analysis.Types.Classes[Cls.ParentIndex].Name;
        Group := '';
        if Cls.UnitName = '' then Text := '' else Text := DelphiUnitOriginText(DelphiUnitOrigin(Cls.UnitName, Group));
        if not Why.TryGetValue(Cls.Name, ClassWhy) then ClassWhy := '';
        B.AddRanked(ClsRank[I], RelevanceKey(Cls.Name) + Cls.UnitName + #1 + Cls.Name, [Cls.UnitName, Cls.Name, Parent, Text, Hex8(Cls.ClassRVA), IntToStr(Cls.InstanceSize), IntToStr(Length(Cls.Methods)),
          IntToStr(Length(Cls.Fields)), IntToStr(Length(Cls.Properties)), ClassWhy], -1, Cls.Header.Offset);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // published methods that have code in the file
    B := TTabBuilder.Create('Methods', ['CLASS', 'METHOD', 'CODE'], [260, 300, 100]);
    try
      for I := 0 to High(Analysis.Types.Classes) do
        for J := 0 to High(Analysis.Types.Classes[I].Methods) do
          if Analysis.Types.Classes[I].Methods[J].HasLocalCode then
            B.AddRanked(ClsRank[I], RelevanceKey(Analysis.Types.Classes[I].Name) + Analysis.Types.Classes[I].UnitName + #1 + Analysis.Types.Classes[I].Name,
              [Analysis.Types.Classes[I].Name, Analysis.Types.Classes[I].Methods[J].Name, Hex8(Analysis.Types.Classes[I].Methods[J].CodeRVA)],
              Analysis.Types.Classes[I].Methods[J].CodeRVA, Analysis.Types.Classes[I].Methods[J].Entry.Offset);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // interfaces
    B := TTabBuilder.Create('Interfaces', ['CLASS', 'INTERFACE', 'GUID', 'VTABLE', 'SLOTS', 'OFFSET', 'GETTER'], [200, 200, 290, 90, 50, 60, 70]);
    try
      for I := 0 to High(Analysis.Interfaces.Tables) do
        for J := 0 to High(Analysis.Interfaces.Tables[I].Entries) do
        begin
          E := Analysis.Interfaces.Tables[I].Entries[J];
          Text := E.KnownName;
          if (Text = '') and (E.Guid = '') then Text := '(no GUID)';
          if not RankByName.TryGetValue(Analysis.Interfaces.Tables[I].ClassName, Rk) then Rk := RankNoUnit;
          B.AddRanked(Rk, Analysis.Interfaces.Tables[I].ClassName, [Analysis.Interfaces.Tables[I].ClassName, Text, E.Guid, Hex8(E.VTableRVA), IntToStr(Length(E.Slots)), IntToStr(E.InstanceOffset),
            BoolText(E.ImplGetter <> 0, 'yes', '')], -1, E.GuidSource.Offset);
        end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // what the form files say: connections, links, placement of the forms (monitor layout unknown: no verdict on "outside")
    B := TTabBuilder.Create('Form facts', ['KIND', 'OBJECT', 'WHAT', 'DETAIL'], [120, 220, 520, 420]);
    try
      for I := 0 to High(Conns) do
        B.Add(['connection', Conns[I].ObjectName + ' (' + Conns[I].ClassName + ')', Conns[I].Summary, 'a password value is not copied here'], -1,
          Analysis.Forms[Conns[I].FormIndex].Form.Nodes[Conns[I].ObjectNode].Source.Offset);
      for I := 0 to High(Links) do
        B.Add([Links[I].Kind, Links[I].ObjectName + '.' + Links[I].PropertyName, Links[I].Url, ''], -1, Links[I].Offset);
      for I := 0 to High(Places) do
        B.Add(['form', Places[I].FormName, Format('left %d, top %d, size %d x %d, visible %s (%s)', [Places[I].Left, Places[I].Top, Places[I].Width, Places[I].Height,
          Places[I].Visible.Text, BoolText(Places[I].Visible.Known, 'design time value', 'unknown')]), Places[I].Verdict]);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // what functions can do: the findings of the rules first, then every function with facts
    B := TTabBuilder.Create('Functions', ['RULE / FUNCTION', 'AT', 'EVIDENCE', 'WHAT IT MEANS'], [260, 90, 560, 380]);
    CodeImage := nil;
    try
      CodeImage := TDelphiImage.Create(Bytes);
    except
      on E: Exception do
      begin
        CodeImage := nil;
        ImageError := E.ClassName + ': ' + E.Message;
        if E is EDelphiRead then ImageError := ImageError + ' at offset ' + IntToStr(EDelphiRead(E).Offset);
      end;
    end;
    try
      for I := 0 to High(Analysis.Functions.Findings) do
        with Analysis.Functions.Findings[I] do
        begin
          Text := '';
          for J := 0 to High(Evidence) do
          begin
            if J > 0 then Text := Text + '  |  ';
            Text := Text + Evidence[J].Text;
          end;
          if FunctionName <> '' then Group := FunctionName else Group := 'sub_' + IntToHex(StartRVA, 8);
          B.AddRanked(RankFindings, Rule + #1 + Group, ['FINDING ' + Rule + ' in ' + Group, Hex8(StartRVA), Text, Description + ' (a function can do this; that the program does it is not shown)'], StartRVA);
        end;
      for I := 0 to High(Analysis.Functions.Functions) do
        with Analysis.Functions.Functions[I] do
        begin
          Text := '';
          for J := 0 to High(Evidence) do
          begin
            if J > 0 then Text := Text + '  |  ';
            Text := Text + Evidence[J].Text;
          end;
          if Name <> '' then Group := Name else Group := 'sub_' + IntToHex(StartRVA, 8);
          // the parameters as the first instructions use them (calling convention, registers, stack)
          Meaning := '';
          if (CodeImage = nil) and ConfigFlag('debug.diag') then
            Meaning := 'DIAG: no code image: ' + ImageError + ' (' + IntToStr(Length(Bytes)) + ' bytes)';
          if (CodeImage <> nil) and (I < 6000) then
          begin
            CallInfo := InferCallInfo(CodeImage, StartRVA, NextRoutineStart(Analysis.Functions.Starts, StartRVA));
            if CallInfo.Valid and (CallInfo.Convention <> '') then Meaning := 'calling convention: ' + CallInfo.Convention + ' - ' + CallInfo.Note
            else if ConfigFlag('debug.diag') then Meaning := 'DIAG: valid=' + BoolToStr(CallInfo.Valid, True) + ' conv=[' + CallInfo.Convention + '] why=[' + CallInfo.Why + ']';
          end;
          // a method of a class is ranked by the unit of its class; a routine with a name but no class comes next; routines without a name last
          Rk := RankUnnamed;
          if Name <> '' then
          begin
            DotPos := Pos('.', Name);
            if (DotPos <= 1) or not RankByName.TryGetValue(Copy(Name, 1, DotPos - 1), Rk) then Rk := RankNamed;
          end;
          B.AddRanked(Rk, RelevanceKey(ClassOfRoutine(Name)) + ClassOfRoutine(Name) + #1 + Group + #1 + Hex8(StartRVA), [Group, Hex8(StartRVA), Text, Meaning], StartRVA);
        end;
      Tabs.Add(B.Finish);
    finally
      CodeImage.Free;
      B.Free;
    end;

    // resource strings: text, descriptor, users
    B := TTabBuilder.Create('Resource strings', ['ID', 'TEXT', 'DESCRIPTOR', 'UNIT', 'USED IN / TABLE'], [70, 460, 100, 200, 320]);
    try
      for I := 0 to High(Analysis.ResourceStrings.Strings) do
      begin
        Where := '';
        for J := 0 to High(Analysis.ResourceStrings.Strings[I].Usages) do
        begin
          if J > 0 then Where := Where + '; ';
          if Analysis.ResourceStrings.Strings[I].Usages[J].FunctionName <> '' then Where := Where + Analysis.ResourceStrings.Strings[I].Usages[J].FunctionName
          else Where := Where + 'sub_' + IntToHex(Analysis.ResourceStrings.Strings[I].Usages[J].FunctionRVA, 8);
        end;
        if (Where = '') and (Length(Analysis.ResourceStrings.Strings[I].TableRefs) > 0) then
        begin
          Where := 'table at ' + Hex8(Analysis.ResourceStrings.Strings[I].TableRefs[0]);
          if Analysis.ResourceStrings.Strings[I].TableUnit <> '' then Where := Where + ' in ' + Analysis.ResourceStrings.Strings[I].TableUnit + ' (a user of the string)';
        end;
        B.Add([IntToStr(Analysis.ResourceStrings.Strings[I].ID),
          StringReplace(StringReplace(Analysis.ResourceStrings.Strings[I].Text, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]),
          Hex8(Analysis.ResourceStrings.Strings[I].RVA), Analysis.ResourceStrings.Strings[I].UnitName, Where]);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // thread classes: Execute and the places that create them
    B := TTabBuilder.Create('Threads', ['CLASS', 'UNIT', 'EXECUTE', 'CREATED IN'], [260, 220, 130, 420]);
    try
      for I := 0 to High(Analysis.Threads.Classes) do
        with Analysis.Threads.Classes[I] do
        begin
          if ExecuteRVA <> 0 then Target := ExecuteRVA else Target := -1;
          if ExecuteInherited then Group := Hex8(ExecuteRVA) + ' (inherited)' else if ExecuteRVA <> 0 then Group := Hex8(ExecuteRVA) else Group := '';
          Text := '';
          for J := 0 to High(Creations) do
          begin
            if J > 0 then Text := Text + '; ';
            if Creations[J].FunctionName <> '' then Text := Text + Creations[J].FunctionName else Text := Text + 'sub_' + IntToHex(Creations[J].FunctionRVA, 8);
            Text := Text + ' at ' + Hex8(Creations[J].SiteRVA);
          end;
          if not RankByName.TryGetValue(ClassName, Rk) then Rk := UnitRank(UnitName);
          B.AddRanked(Rk, RelevanceKey(ClassName) + UnitName + #1 + ClassName, [ClassName, UnitName, Group, Text], Target);
        end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // the RTTI types (enumerations with their names, records, interfaces with GUID, method and procedure types ...)
    B := TTabBuilder.Create('Types', ['KIND', 'NAME', 'UNIT', 'DETAIL'], [110, 230, 200, 560]);
    try
      for I := 0 to High(Analysis.Rtti.Types.Types) do
        with Analysis.Rtti.Types.Types[I] do
          B.AddRanked(UnitRank(UnitName), UnitName + #1 + KindName + #1 + Name, [KindName, Name, UnitName, Detail + BoolText(Guid <> '', ' ' + Guid, '')], -1, Source.Offset);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // the virtual method tables: every slot of every class, standard virtuals of TObject first (negative index)
    B := TTabBuilder.Create('Virtual methods', ['CLASS', 'SLOT', 'ORIGIN', 'DECLARED IN', 'NAME', 'CODE'], [220, 60, 90, 200, 260, 90]);
    try
      for I := 0 to High(Analysis.Rtti.Classes) do
        for J := 0 to High(Analysis.Rtti.Classes[I].Slots) do
          with Analysis.Rtti.Classes[I].Slots[J] do
          begin
            if CodeRVA <> 0 then Target := CodeRVA else Target := -1;
            B.AddRanked(ClsRank[I], Analysis.Types.Classes[I].UnitName + #1 + Analysis.Types.Classes[I].Name + #1 + Format('%.5d', [I]),
              [Analysis.Types.Classes[I].Name, IntToStr(Index), DelphiSlotOriginText(Origin), DeclaredIn, Name, Hex8(CodeRVA)], Target);
          end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // the instance layout of the classes
    B := TTabBuilder.Create('Layout', ['CLASS', 'OFFSET', 'SIZE', 'KIND', 'NAME', 'TYPE', 'NOTE'], [200, 60, 60, 140, 220, 200, 240]);
    try
      for I := 0 to High(Analysis.Rtti.Classes) do
        for J := 0 to High(Analysis.Rtti.Classes[I].Layout) do
          with Analysis.Rtti.Classes[I].Layout[J] do
            B.AddRanked(ClsRank[I], Analysis.Types.Classes[I].UnitName + #1 + Analysis.Types.Classes[I].Name + #1 + Format('%.5d', [I]),
              [Analysis.Types.Classes[I].Name, IntToStr(Offset), IntToStr(Size), DelphiLayoutKindText(Kind), Name, TypeName, Note]);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // attributes with their arguments, decoded with the constructor of the attribute class
    B := TTabBuilder.Create('Attributes', ['ON', 'ATTRIBUTE', 'ARGUMENTS'], [380, 260, 700]);
    try
      for I := 0 to High(Analysis.Rtti.Classes) do
      begin
        for J := 0 to High(Analysis.Rtti.Classes[I].Attributes) do
          B.Add([Analysis.Types.Classes[I].Name, Analysis.Rtti.Classes[I].Attributes[J].TypeName,
            DecodeDelphiAttributeArguments(Bytes, Analysis.Rtti, Analysis.Types, Analysis.Rtti.Classes[I].Attributes[J])]);
        for K := 0 to High(Analysis.Rtti.Classes[I].Properties) do
          for J := 0 to High(Analysis.Rtti.Classes[I].Properties[K].Attributes) do
            B.Add([Analysis.Types.Classes[I].Name + '.' + Analysis.Rtti.Classes[I].Properties[K].Name, Analysis.Rtti.Classes[I].Properties[K].Attributes[J].TypeName,
              DecodeDelphiAttributeArguments(Bytes, Analysis.Rtti, Analysis.Types, Analysis.Rtti.Classes[I].Properties[K].Attributes[J])]);
        for K := 0 to High(Analysis.Rtti.Classes[I].Methods) do
          for J := 0 to High(Analysis.Rtti.Classes[I].Methods[K].Attributes) do
            B.Add([Analysis.Types.Classes[I].Name + '.' + Analysis.Rtti.Classes[I].Methods[K].Name, Analysis.Rtti.Classes[I].Methods[K].Attributes[J].TypeName,
              DecodeDelphiAttributeArguments(Bytes, Analysis.Rtti, Analysis.Types, Analysis.Rtti.Classes[I].Methods[K].Attributes[J])]);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // methods with their signatures (extended RTTI)
    B := TTabBuilder.Create('Signatures', ['CLASS', 'VISIBILITY', 'DECLARATION', 'CODE'], [200, 90, 700, 90]);
    try
      for I := 0 to High(Analysis.Rtti.Classes) do
        for J := 0 to High(Analysis.Rtti.Classes[I].Methods) do
          with Analysis.Rtti.Classes[I].Methods[J] do
            if CodeRVA <> 0 then
              B.AddRanked(ClsRank[I], Analysis.Types.Classes[I].UnitName + #1 + Analysis.Types.Classes[I].Name + #1 + Format('%.5d', [I]),
                [Analysis.Types.Classes[I].Name, Visibility, BoolText(HasSignature, Text, Name), Hex8(CodeRVA)], CodeRVA)
            else
              B.AddRanked(ClsRank[I], Analysis.Types.Classes[I].UnitName + #1 + Analysis.Types.Classes[I].Name + #1 + Format('%.5d', [I]),
                [Analysis.Types.Classes[I].Name, Visibility, BoolText(HasSignature, Text, Name), '']);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // init table
    B := TTabBuilder.Create('Init table', ['#', 'INIT', 'FINI', 'UNIT (candidate)'], [50, 100, 100, 260]);
    try
      for I := 0 to High(Analysis.InitTable.Entries) do
        with Analysis.InitTable.Entries[I] do
          if HasInit and InitInCode then
            B.Add([IntToStr(Index), Hex8(InitRVA), BoolText(HasFini, Hex8(FiniRVA), ''), UnitName], InitRVA, Source.Offset)
          else if HasFini and FiniInCode then
            B.Add([IntToStr(Index), '', Hex8(FiniRVA), UnitName], FiniRVA, Source.Offset)
          else if HasInit or HasFini then
            B.Add([IntToStr(Index), BoolText(HasInit, Hex8(InitRVA), ''), BoolText(HasFini, Hex8(FiniRVA), ''), UnitName], -1, Source.Offset);
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // clues (from the metadata: components, linked units, packages, strings)
    B := TTabBuilder.Create('Clues', ['KIND', 'FROM', 'NAME', 'MODULE', 'HANDLER'], [140, 130, 300, 170, 100]);
    try
      Clues := DelphiMetadataClues(Bytes, Analysis, 2000, Limited);
      for I := 0 to High(Clues) do
      begin
        if Clues[I].HasHandler then Target := Clues[I].HandlerRVA else Target := -1;
        B.Add([KindText(Clues[I].Kind), OriginText(Clues[I].Origin), Clues[I].Name, Clues[I].ModuleName,
          BoolText(Clues[I].HasHandler, Hex8(Clues[I].HandlerRVA), '')], Target, Clues[I].Source.Offset);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    // payloads
    B := TTabBuilder.Create('Payloads', ['FOUND IN', 'LAYERS', 'SIZE', 'SHA-256', 'WHAT IT IS'], [220, 260, 90, 150, 300]);
    try
      for I := 0 to High(Analysis.Payloads.Findings) do
      begin
        F := Analysis.Payloads.Findings[I];
        B.Add([F.InputName, PayloadChainText(F), IntToStr(F.Size), Copy(F.Sha256, 1, 16), PayloadSummaryText(F)], -1, F.InputSpan.Offset, '', I);
      end;
      Tabs.Add(B.Finish);
    finally
      B.Free;
    end;

    Result.Tabs := Tabs.ToArray;
  finally
    Weight.Free;
    Why.Free;
    RankByName.Free;
    Tabs.Free;
  end;

  // overview
  // a program of another language is said so first (B-032): the numbers below are then only what was looked for, not what the program is
  if (not Analysis.FreePascal) and (Length(Analysis.Forms) = 0) and (Length(Analysis.Types.Classes) = 0) and (Length(Analysis.CompilerEvidence) = 0) and
    (Length(Analysis.InitTable.Entries) = 0) and (Length(Analysis.Rtti.Types.Types) = 0) then
    Text := 'NOT A DELPHI PROGRAM: no Delphi compiler string, no classes, no forms, no unit table and no RTTI were found. Nothing below is Delphi information; use the PE window for this file.' + #13#10 + #13#10
  else
    Text := '';
  case Analysis.Container of
    dcELF: Text := Text + 'Container: ELF, machine ' + IntToStr(Analysis.Machine) + #13#10;
    dcMachO: Text := Text + 'Container: Mach-O, cputype 0x' + IntToHex(Analysis.Machine, 8) + #13#10;
  else
    Text := Text + 'Container: PE, machine 0x' + IntToHex(Analysis.Machine, 4) + #13#10;
  end;
  if Analysis.FreePascal then
    Text := Text + 'Compiler: Free Pascal (the classes have the layout of Free Pascal: instance size, parent, name, method and type tables)' + #13#10
  else
    Text := Text + 'Compiler: ' + CompilerProfileText(BuildDelphiCompilerProfile(Bytes, Analysis)) + #13#10;
  Text := Text + 'Pointer size: ' + IntToStr(Analysis.PointerSize * 8) + ' bit' + #13#10 + 'Image base: ' + Hex8(Analysis.ImageBase) + #13#10;
  if Analysis.EditionHash <> '' then Text := Text + 'Edition hash (DVCLAL, per IDE installation): ' + Analysis.EditionHash + #13#10;
  if Analysis.PackerSectionMarker <> '' then Text := Text + 'Packer section marker: ' + Analysis.PackerSectionMarker + #13#10;
  Text := Text + 'Packer markers: ' + IntToStr(Length(Analysis.Packing.Markers)) + #13#10;
  for I := 0 to High(Analysis.CompilerEvidence) do
    Text := Text + 'Compiler string: ' + Analysis.CompilerEvidence[I].Vendor + ' ' + Analysis.CompilerEvidence[I].Target + ' ' + Analysis.CompilerEvidence[I].VersionToken + #13#10;
  Text := Text + 'Forms: ' + IntToStr(Length(Analysis.Forms)) + ', classes: ' + IntToStr(Length(Analysis.Types.Classes)) + ', handlers bound: ' +
    IntToStr(Length(Analysis.Bindings)) + #13#10;
  Text := Text + 'Interface tables: ' + IntToStr(Length(Analysis.Interfaces.Tables)) + ', init entries: ' + IntToStr(Length(Analysis.InitTable.Entries)) + #13#10;
  Text := Text + 'Hidden payload files: ' + IntToStr(Length(Analysis.Payloads.Findings)) + #13#10;
  // how far every stage came: what it found and whether it stopped at a limit or met problems
  Text := Text + #13#10 + 'Stages:' + #13#10;
  Text := Text + Format('  resources: %d entries, issues %d' + #13#10, [Length(Analysis.Resources.Entries), Length(Analysis.Resources.Issues)]);
  Text := Text + Format('  classes: %d, scan %s, issues %d' + #13#10, [Length(Analysis.Types.Classes), BoolText(Analysis.Types.ScanComplete, 'complete', 'stopped at a limit'), Length(Analysis.Types.Issues)]);
  Text := Text + Format('  interface tables: %d, issues %d' + #13#10, [Length(Analysis.Interfaces.Tables), Length(Analysis.Interfaces.Issues)]);
  Text := Text + Format('  unit table: %s, %d entries, %d named, issues %d' + #13#10, [BoolText(Analysis.InitTable.Found, 'found', 'not found'), Length(Analysis.InitTable.Entries), Analysis.InitTable.Attributed, Length(Analysis.InitTable.Issues)]);
  Text := Text + Format('  RTTI: %d types (%d removed by the linker), %d classes, issues %d' + #13#10, [Length(Analysis.Rtti.Types.Types), Analysis.Rtti.Types.Removed, Length(Analysis.Rtti.Classes), Length(Analysis.Rtti.Issues) + Length(Analysis.Rtti.Types.Issues)]);
  Text := Text + Format('  functions: %d found, %d with facts, %d rule findings, %s, issues %d' + #13#10, [Analysis.Functions.FunctionCount, Length(Analysis.Functions.Functions), Length(Analysis.Functions.Findings), BoolText(Analysis.Functions.Limited, 'all functions read, but some have more facts than are kept (the extra facts of those are cut)', 'complete'), Length(Analysis.Functions.Issues)]);
  Text := Text + Format('  payload search: %d inputs examined, %s' + #13#10, [Analysis.Payloads.InputsExamined, BoolText(Analysis.Payloads.Limited, 'stopped at a limit', 'complete')]);
  if Analysis.CoffTimestamp <> 0 then Text := Text + Format('  sections: %d, overlapping sections: %s' + #13#10, [Length(Analysis.Packing.Markers), BoolText(Analysis.Packing.FirstExecutableVirtualOnly.Size > 0, 'first executable section has no bytes in the file', 'no')]);
  Text := Text + 'Issues while reading: ' + IntToStr(Length(Analysis.Issues)) + #13#10;
  for I := 0 to High(Analysis.Issues) do
    if I < 40 then Text := Text + '  - ' + Analysis.Issues[I].Context + ': ' + Analysis.Issues[I].Detail + #13#10;
  // the toolchain, when the program is not plain Delphi: the VCL part of a C++ Builder program is read like a Delphi program
  if FindAscii(Bytes, 'Dinkumware') >= 0 then
    Text := Text + 'Toolchain: C++ Builder (the C++ library of Dinkumware is linked): C++ code that uses the VCL; forms, components and handlers are read here, the C++ code itself is not analysed.' + #13#10
  else if FindAscii(Bytes, 'Borland C++ - Copyright') >= 0 then
    Text := Text + 'Toolchain: Borland / CodeGear C++ Builder (compiler text in the file): C++ code that uses the VCL; the C++ code itself is not analysed.' + #13#10
  else if Analysis.FreePascal then
    Text := Text + 'Toolchain: Free Pascal / Lazarus: class names, parents, published methods and properties are read from the tables of Free Pascal; forms (.lfm text in the resources) and the RTTI of Delphi do not apply.' + #13#10;
  Result.Summary := Text;

  // identity: fingerprint and YARA suggestion
  Fp := BuildDelphiFingerprint(Bytes, Analysis);
  Text := 'Fingerprint (version ' + IntToStr(Fp.Version) + '): ' + #13#10 + FingerprintToText(Fp) + #13#10#13#10 +
    'The parts are compared exactly (digest) and by similarity separately. A fingerprint says what a program is made of, not who made it.' + #13#10#13#10;
  Yara := SuggestYaraRule(Bytes, Analysis, 'delphi_candidate', nil);
  if Yara.Available then
    Text := Text + 'YARA suggestion (check it before use; names that clean programs also carry are not removed here):' + #13#10 + Yara.RuleText
  else
    Text := Text + 'No YARA suggestion: ' + Yara.Reason;
  Result.Identity := Text;
end;

end.
