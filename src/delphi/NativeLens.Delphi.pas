// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources,
  NativeLens.Delphi.Packers, NativeLens.Delphi.Payloads, NativeLens.Delphi.Forms, NativeLens.Delphi.Classes, NativeLens.Delphi.Interfaces, NativeLens.Delphi.InitTable, NativeLens.Delphi.Rtti, NativeLens.Delphi.Imports, NativeLens.Delphi.CodeInfer, NativeLens.Delphi.CodeScan, NativeLens.Delphi.Threads, NativeLens.Delphi.ResStrings, NativeLens.Delphi.Libraries, NativeLens.Delphi.Artifacts, NativeLens.Delphi.Packages, NativeLens.Delphi.FpcClasses;

type
  TDelphiLimits = record
    MaxScanBytes, MaxResourcePayloadBytes: UInt64;
    MaxResourceEntries, MaxIssues, MaxClasses, MaxMembers, MaxPackageEntries,
      MaxFormNodes, MaxFormDepth, MaxGraphics, MaxCompilerHits, MaxBindingChecks: Integer;
    Payload: TPayloadLimits;
    class function Standard: TDelphiLimits; static;
  end;

  TDelphiPackageResource = record
    ResourceIndex: Integer;
    Info: TDelphiPackageInfo;
  end;

  TDelphiFormResource = record
    ResourceIndex: Integer;
    RootClassIndex: Integer;
    Form: TDelphiForm;
  end;

  TDelphiBindingState = (bsResolved, bsClassUnavailable, bsAmbiguousClass, bsMethodUnavailable,
    bsAmbiguousMethod, bsExternalCode, bsIncompleteAncestry, bsInlineScope, bsLimit);
  // Classification by stored property name; EventTypeFromRTTI independently records type evidence.
  TDelphiEventKind = (deOther, deTimer, deCreate, deDestroy, deShow, deHide, deActivate,
    deDeactivate, deClick, deDoubleClick, deExecute);
  TDelphiBinding = record
    FormIndex, ObjectNode, PropertyNode, DeclaringClassIndex, MethodIndex: Integer;
    Source: TDelphiSpan;
    State: TDelphiBindingState;
    CodeRVA: Cardinal;
    PropertyName, HandlerName: string;
    EventTypeFromRTTI: Boolean;
    EventKind: TDelphiEventKind;
  end;

  TDelphiEventLookupState = (elAbsent, elAssigned, elCleared, elUnknownValue,
    elAmbiguous, elMissingBase, elInlineScope, elLimited, elCycle);
  TDelphiEventAssignment = record
    // ScopeFormIndex selects the class used for handler lookup.
    FormIndex, ObjectNode, PropertyNode, ScopeFormIndex: Integer;
    Source: TDelphiSpan;
    HandlerName: string;
    State: TDelphiEventLookupState;
  end;
  TDelphiFrameInstance = record
    FormIndex, ObjectNode, TemplateFormIndex, PathIndex: Integer;
    Source: TDelphiSpan;
  end;
  TDelphiEffectiveEvent = record
    State: TDelphiEventLookupState;
    HistoryState: TDelphiEventLookupState; // elAbsent means no further assignment.
    // Most-derived assignment first. HistoryState describes the ancestry walk.
    Assignments: TArray<TDelphiEventAssignment>;
    EffectiveBinding: TDelphiBinding;
    // Template transitions in lookup order. TemplateFormIndex is negative on failure.
    FrameInstances: TArray<TDelphiFrameInstance>;
  end;

  TDelphiGraphicEvidence = record
    ResourceIndex, FormIndex, NodeIndex: Integer;
    Graphic: TDelphiGraphic;
    PixelFindings: TArray<TDelphiPixelFinding>;
  end;

  TDelphiCompilerEvidence = record
    Source: TDelphiSpan;
    Vendor, Target, VersionToken: string;
    Utf16: Boolean;
  end;

  TDelphiCodeSymbol = record
    RVA: Cardinal;
    ClassIndex, MethodIndex: Integer;
    Name: string;
    Source: TDelphiSpan;
  end;

  TDelphiAnalysis = record
    // PE, ELF or Mach-O, and the machine of the container (PE machine, ELF e_machine, Mach-O cputype)
    Container: TDelphiContainer;
    Machine: Cardinal;
    ImageBase: UInt64;
    PointerSize: Integer;
    MappedLayout: Boolean; // Source span offsets are capture offsets (= RVA) in mapped layout.
    CoffTimestamp: Cardinal;
    TimestampSource: TDelphiSpan;
    HasClassicBorlandTimestamp: Boolean;
    // the classes were read with the layout of Free Pascal (Lazarus), not that of Delphi
    FreePascal: Boolean;
    PackerSectionMarker, ClassRecoveryNote: string;
    Packing: TPackerReport;
    // PE files hidden in resources or the overlay under Base64/hex/gzip/zlib/XOR layers (see NativeLens.Delphi.Payloads)
    Payloads: TPayloadReport;
    Resources: TDelphiResourceCatalog;
    Types: TDelphiClassCatalog;
    // the interface tables of the classes (GUID, known name, vtable, instance offset)
    Interfaces: TDelphiInterfaceReport;
    // initialization/finalization table of the unit startup (see NativeLens.Delphi.InitTable)
    InitTable: TDelphiInitTable;
    // RTTI types, virtual method tables, instance layouts, extended properties and method signatures (see NativeLens.Delphi.Rtti)
    Rtti: TDelphiRttiReport;
    // the import table and the facts and rule findings per function (see NativeLens.Delphi.CodeScan)
    Imports: TDelphiImportReport;
    Functions: TDelphiFunctionReport;
    // classes derived from TThread with their Execute code and the places that create them
    Threads: TDelphiThreadReport;
    // resource strings: descriptors, text, the unit where it can be told, and the places that use them
    ResourceStrings: TDelphiResStringReport;
    BplImports: TBplImports;
    Packages: TArray<TDelphiPackageResource>;
    // the 16 bytes of the RCDATA resource DVCLAL as 32 hex digits ('' if the file has none). It is the same in every program built by one IDE installation
    // (own builds: all D12 files one value, all D6 files another); it names no edition: a value is a group, nothing more is claimed
    EditionHash: string;
    Forms: TArray<TDelphiFormResource>;
    Bindings: TArray<TDelphiBinding>;
    Graphics: TArray<TDelphiGraphicEvidence>;
    CompilerEvidence: TArray<TDelphiCompilerEvidence>;
    Symbols: TArray<TDelphiCodeSymbol>;
    // the methods of the classes (and the code of their virtual slots) with the unit of the class, sorted by address: the unit of an address between two of the same unit (DelphiUnitBetweenAnchors)
    UnitAnchors: TArray<TDelphiInitAnchor>;
    Issues: TArray<TDelphiIssue>;
  end;

function LookupDelphiFormEvent(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  FormIndex: Integer; const ComponentPath: array of string; const PropertyName: string;
  MaxChecks: Integer = 100000): TDelphiEffectiveEvent;
function AnalyzeMappedDelphi(const ModuleBytes: TBytes; LoadedBase: UInt64; const Limits: TDelphiLimits): TDelphiAnalysis;
function AnalyzeDelphi(const FileBytes: TBytes): TDelphiAnalysis; overload;
function AnalyzeDelphi(const FileBytes: TBytes; const Limits: TDelphiLimits): TDelphiAnalysis; overload;
function AnalyzeDelphiImage(Image: TDelphiImage; const Resources: TDelphiResourceCatalog;
  const Limits: TDelphiLimits): TDelphiAnalysis;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

procedure BindDelphiMethod(var B: TDelphiBinding; ClassIndex: Integer;
  const ClassData: TArray<TDelphiClass>; var Work: Integer);
  var
    Depth, M, Selected: Integer;
    C: TDelphiClass;
  begin
    case ClassIndex of
      -1: B.State := bsClassUnavailable;
      -2: B.State := bsAmbiguousClass;
      -3: B.State := bsLimit;
    end;
    if ClassIndex < 0 then Exit;
    for Depth := 0 to 127 do
    begin
      C := ClassData[ClassIndex];
      if not C.MethodsComplete then
      begin
        B.State := bsIncompleteAncestry;
        Exit;
      end;
      Selected := -1;
      for M := 0 to High(C.Methods) do
      begin
        if Work <= 0 then
        begin
          B.State := bsLimit;
          Exit;
        end;
        Dec(Work);
        if SameDelphiName(C.Methods[M].Name, B.HandlerName) then
        begin
          if Selected >= 0 then
          begin
            B.State := bsAmbiguousMethod;
            Exit;
          end;
          Selected := M;
        end;
      end;
      if Selected >= 0 then
      begin
        B.DeclaringClassIndex := ClassIndex;
        B.MethodIndex := Selected;
        if C.Methods[Selected].HasLocalCode then
        begin
          B.CodeRVA := C.Methods[Selected].CodeRVA;
          B.State := bsResolved;
        end
        else
          B.State := bsExternalCode;
        Exit;
      end;
      if C.ParentRefVA = 0 then
      begin
        B.State := bsMethodUnavailable;
        Exit;
      end;
      ClassIndex := C.ParentIndex;
      if ClassIndex < 0 then Break;
    end;
    B.State := bsIncompleteAncestry;
  end;

function LookupDelphiFormEvent(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  FormIndex: Integer; const ComponentPath: array of string; const PropertyName: string;
  MaxChecks: Integer): TDelphiEffectiveEvent;
var
  Original, Current, Owner, I, J, Match, Prop, Depth, ParentClass, BindingIndex: Integer;
  ParentForm, ScopeForm, PathStart, InlineNode, InlinePath, FrameClass: Integer;
  Visited: array[0..127] of record
    FormIndex, PathStart: Integer;
  end;
  Nodes: TArray<TDelphiFormNode>;
  Assignment: TDelphiEventAssignment;
  History: TList<TDelphiEventAssignment>;
  Frames: TList<TDelphiFrameInstance>;
  Frame: TDelphiFrameInstance;
  ClassName: string;
  LocalObject: Boolean;
  EndState: TDelphiEventLookupState;

  procedure Spend;
  begin
    if MaxChecks <= 0 then raise EDelphiRead.CreateAt(diLimit, -1, 'Event ancestry work limit');
    Dec(MaxChecks);
  end;

  function FindNode(Parent: Integer; Kind: TDelphiFormNodeKind; const Name: string): Integer;
  var
    K: Integer;
  begin
    Result := -1;
    for K := Parent + 1 to High(Nodes) do
    begin
      Spend;
      if (Nodes[K].Parent = Parent) and (Nodes[K].Kind = Kind) and
        SameDelphiName(DelphiName(Bytes, Nodes[K].Name), Name) then
      begin
        if Result >= 0 then Exit(-2);
        Result := K;
      end;
    end;
  end;

  function FindForm(ClassIndex: Integer): Integer;
  var
    K: Integer;
  begin
    Result := -1;
    if ClassIndex < 0 then Exit;
    for K := 0 to High(Analysis.Forms) do
    begin
      Spend;
      if Analysis.Forms[K].RootClassIndex <> ClassIndex then Continue;
      if Result >= 0 then Exit(-2);
      Result := K;
    end;
  end;

begin
  if (FormIndex < 0) or (FormIndex >= Length(Analysis.Forms)) or (PropertyName = '') or
    (MaxChecks < 1) then raise EArgumentException.Create('Invalid form event lookup');
  Result := Default(TDelphiEffectiveEvent);
  Result.EffectiveBinding.State := bsMethodUnavailable;
  Result.EffectiveBinding.DeclaringClassIndex := -1;
  Result.EffectiveBinding.MethodIndex := -1;
  Original := FormIndex;
  ScopeForm := Original;
  PathStart := 0;
  Current := FormIndex;
  EndState := elAbsent;
  History := TList<TDelphiEventAssignment>.Create;
  Frames := nil;
  try
    Frames := TList<TDelphiFrameInstance>.Create;
    try
      for Depth := 0 to 127 do
      begin
        for I := 0 to Depth - 1 do
          if (Visited[I].FormIndex = Current) and (Visited[I].PathStart = PathStart) then begin EndState := elCycle; Break; end;
        if EndState = elCycle then Break;
        Visited[Depth].FormIndex := Current;
        Visited[Depth].PathStart := PathStart;
        Nodes := Analysis.Forms[Current].Form.Nodes;
        if Length(Nodes) = 0 then begin EndState := elMissingBase; Break; end;
        if (Nodes[0].Flags and 4) <> 0 then begin EndState := elInlineScope; Break; end;
        Owner := 0;
        LocalObject := False;
        InlineNode := -1;
        InlinePath := -1;
        for J := PathStart to High(ComponentPath) do
        begin
          Match := FindNode(Owner, fnObject, ComponentPath[J]);
          Owner := Match;
          if Owner < 0 then Break;
          if (Nodes[Owner].Flags and 4) <> 0 then
          begin
            if (Nodes[Owner].Flags and 1) <> 0 then
            begin
              EndState := elInlineScope;
              Break;
            end;
            InlineNode := Owner;
            InlinePath := J;
            LocalObject := False;
          end
          else if (Nodes[Owner].Flags and 1) = 0 then
            LocalObject := True;
        end;
        if EndState = elInlineScope then Break;
        if Owner = -2 then begin EndState := elAmbiguous; Break; end;
        if Owner >= 0 then
        begin
          Prop := FindNode(Owner, fnProperty, PropertyName);
          if Prop = -2 then begin EndState := elAmbiguous; Break; end;
          if Prop >= 0 then
          begin
            Assignment := Default(TDelphiEventAssignment);
            Assignment.FormIndex := Current;
            Assignment.ScopeFormIndex := ScopeForm;
            Assignment.ObjectNode := Owner;
            Assignment.PropertyNode := Prop;
            Assignment.Source := Nodes[Prop].Source;
            Assignment.State := elUnknownValue;
            I := Prop + 1;
            if (I <= High(Nodes)) and (Nodes[I].Parent = Prop) and (Nodes[I].Kind = fnValue) then
              if Nodes[I].Tag in [0, 13] then Assignment.State := elCleared
              else if Nodes[I].Tag = 7 then
              begin
                BindingIndex := -1;
                for J := 0 to High(Analysis.Bindings) do
                begin
                  Spend;
                  if (Analysis.Bindings[J].FormIndex = Current) and (Analysis.Bindings[J].PropertyNode = Prop) then
                  begin
                    BindingIndex := J;
                    Break;
                  end;
                end;
                if BindingIndex >= 0 then
                begin
                  Assignment.HandlerName := Analysis.Bindings[BindingIndex].HandlerName;
                  Assignment.State := elAssigned;
                  if History.Count = 0 then
                  begin
                    Result.EffectiveBinding := Analysis.Bindings[BindingIndex];
                    if (ScopeForm <> Current) or (Result.EffectiveBinding.State = bsInlineScope) then
                    begin
                      Result.EffectiveBinding.CodeRVA := 0;
                      Result.EffectiveBinding.DeclaringClassIndex := -1;
                      Result.EffectiveBinding.MethodIndex := -1;
                      BindDelphiMethod(Result.EffectiveBinding, Analysis.Forms[ScopeForm].RootClassIndex,
                        Analysis.Types.Classes, MaxChecks);
                    end;
                  end;
                end;
              end;
            History.Add(Assignment);
          end;
        end;
        if LocalObject then Break;
        if InlineNode >= 0 then
        begin
          FrameClass := -1;
          ClassName := DelphiName(Bytes, Nodes[InlineNode].Data);
          for J := 0 to High(Analysis.Types.Classes) do
          begin
            Spend;
            if not SameDelphiName(Analysis.Types.Classes[J].Name, ClassName) then Continue;
            if FrameClass >= 0 then
            begin
              FrameClass := -2;
              Break;
            end;
            FrameClass := J;
          end;
          if FrameClass = -2 then begin EndState := elAmbiguous; Break; end;
          ParentForm := FindForm(FrameClass);
          Frame.FormIndex := Current;
          Frame.ObjectNode := InlineNode;
          Frame.PathIndex := InlinePath;
          Frame.TemplateFormIndex := ParentForm;
          Frame.Source := Nodes[InlineNode].Source;
          Frames.Add(Frame);
          if ParentForm >= 0 then
          begin
            PathStart := InlinePath + 1;
            ScopeForm := ParentForm;
          end;
        end
        else
        begin
          if (Nodes[0].Flags and 1) = 0 then Break;
          I := Analysis.Forms[Current].RootClassIndex;
          if (I < 0) or (I >= Length(Analysis.Types.Classes)) then begin EndState := elMissingBase; Break; end;
          ParentClass := Analysis.Types.Classes[I].ParentIndex;
          ParentForm := FindForm(ParentClass);
        end;
        if ParentForm = -2 then begin EndState := elAmbiguous; Break; end;
        if ParentForm < 0 then begin EndState := elMissingBase; Break; end;
        Current := ParentForm;
        if Depth = 127 then EndState := elLimited;
      end;
    except
      on E: EDelphiRead do
        if E.Kind = diLimit then EndState := elLimited else raise;
    end;
    Result.Assignments := History.ToArray;
    Result.FrameInstances := Frames.ToArray;
    Result.HistoryState := EndState;
    Result.State := EndState;
    if History.Count > 0 then Result.State := History[0].State;
  finally
    Frames.Free;
    History.Free;
  end;
end;

function StoredEventKind(const PropertyName: string): TDelphiEventKind;
const
  Names: array[deTimer..deExecute] of string = ('OnTimer', 'OnCreate', 'OnDestroy',
    'OnShow', 'OnHide', 'OnActivate', 'OnDeactivate', 'OnClick', 'OnDblClick', 'OnExecute');
var
  K: TDelphiEventKind;
begin
  for K := Low(Names) to High(Names) do
    if SameDelphiName(Names[K], PropertyName) then Exit(K);
  Result := deOther;
end;

class function TDelphiLimits.Standard: TDelphiLimits;
begin
  Result.MaxScanBytes := 256 * 1024 * 1024;
  Result.MaxResourcePayloadBytes := 256 * 1024 * 1024;
  Result.MaxResourceEntries := 32768;
  Result.MaxIssues := 1024;
  Result.MaxClasses := 32768;
  Result.MaxMembers := 250000;
  Result.MaxPackageEntries := 20000;
  Result.MaxFormNodes := 300000;
  Result.MaxFormDepth := 96;
  Result.MaxGraphics := 512;
  Result.MaxCompilerHits := 128;
  Result.MaxBindingChecks := 4000000;
  Result.Payload := TPayloadLimits.Standard;
end;

function CompilerEvidence(Image: TDelphiImage; ScanBytes: UInt64;
  MaxHits: Integer; out Limited: Boolean): TArray<TDelphiCompilerEvidence>;
const
  VendorA = 'Embarcadero Delphi for ';
  VendorB = 'Borland Delphi for ';
  VendorC = 'CodeGear Delphi for ';
  Marker = ' compiler version ';
var
  Bytes: TBytes;
  S: TDelphiSection;
  Left: UInt64;
  Count: Integer;
  I, Width: Integer;
  P, Last, N: NativeInt;
  Evidence: TDelphiCompilerEvidence;
  Found: TList<TDelphiCompilerEvidence>;

  function CharAt(Off: NativeInt): Char;
  begin
    if (Off > Last - Width) or ((Width = 2) and (Bytes[Off + 1] <> 0)) then
      Exit(#0);
    Result := Char(Bytes[Off]);
  end;

  function Match(Off: NativeInt; const Token: string): Boolean;
  var
    J: Integer;
  begin
    if Length(Token) > (Last - Off) div Width then Exit(False);
    for J := 1 to Length(Token) do
    begin
      if CharAt(Off) <> Token[J] then Exit(False);
      Inc(Off, Width);
    end;
    Result := True;
  end;

  function ReadCandidate(const Vendor: string): Boolean;
  var
    Off, VersionStart: NativeInt;
    J: Integer;
  begin
    Result := False;
    if not Match(P, Vendor) then Exit;
    Off := P + Length(Vendor) * Width;
    if Match(Off, 'Win32') then Evidence.Target := 'Win32'
    else if Match(Off, 'Win64') then Evidence.Target := 'Win64'
    else Exit;
    Inc(Off, 5 * Width);
    if not Match(Off, Marker) then Exit;
    Inc(Off, Length(Marker) * Width);
    VersionStart := Off;
    for J := 1 to 2 do
    begin
      Count := 0;
      while (CharAt(Off) >= '0') and (CharAt(Off) <= '9') and (Count < 3) do
      begin
        Inc(Count);
        Inc(Off, Width);
      end;
      if Count = 0 then Exit;
      if J = 1 then
      begin
        if CharAt(Off) <> '.' then Exit;
        Inc(Off, Width);
      end;
    end;
    if (CharAt(Off) <> #0) and (CharAt(Off) <> ' ') then Exit;
    if (Evidence.Target = 'Win32') <> (Image.Width = 4) then Exit;
    Evidence.Source := TDelphiSpan.At(P, Off - P);
    Evidence.Utf16 := Width = 2;
    if Evidence.Utf16 then
      Evidence.VersionToken := Utf16Text(Bytes, TDelphiSpan.At(VersionStart, Off - VersionStart))
    else
      Evidence.VersionToken := ByteText(Bytes, TDelphiSpan.At(VersionStart, Off - VersionStart));
    Evidence.Vendor := Copy(Vendor, 1, Pos(' ', Vendor) - 1);
    Result := True;
  end;

begin
  Limited := False;
  Left := ScanBytes;
  Bytes := Image.Bytes;
  Found := TList<TDelphiCompilerEvidence>.Create;
  try
    for I := 0 to Image.SectionCount - 1 do
    begin
      S := Image.Sections[I];
      N := S.Raw.Size;
      if UInt64(N) > Left then
      begin
        Limited := True;
        N := NativeInt(Left);
      end;
      Last := S.Raw.Offset + N;
      Dec(Left, UInt64(N));
      for P := S.Raw.Offset to Last - 1 do
      begin
        if not (Bytes[P] in [Ord('B'), Ord('C'), Ord('E')]) then Continue;
        for Width := 1 to 2 do
          if ReadCandidate(VendorA) or ReadCandidate(VendorB) or ReadCandidate(VendorC) then
          begin
            if Found.Count >= MaxHits then
            begin
              Limited := True;
              Exit(Found.ToArray);
            end;
            Found.Add(Evidence);
          end;
      end;
      if Limited then Break;
    end;
    Result := Found.ToArray;
  finally
    Found.Free;
  end;
end;

// The virtual methods a class declares or overrides are code of the unit of that class: more anchors for naming the units of the init table.
// The routines of which the start is known: the code symbols, the virtual methods with a name, the init and finalization procedures, the entry point.
procedure ScanFunctionsOfAnalysis(Image: TDelphiImage; var Analysis: TDelphiAnalysis);
var
  Known: TArray<TDelphiNamedStart>;
  Anchors, SortedAnchors: TArray<TDelphiInitAnchor>;
  Kept: TArray<TDelphiRuleFinding>;
  KeptCount: Integer;
  GroupName, SlotName: string;
  SlotKeys, SlotNames: TArray<string>;
  Count, I, J, K: Integer;

  procedure Add(RVA: Cardinal; const Name: string);
  begin
    if RVA = 0 then Exit;
    if Count = Length(Known) then SetLength(Known, Count * 2 + 256);
    Known[Count].RVA := RVA;
    Known[Count].Name := Name;
    Inc(Count);
  end;

  function U32At(RVA: Cardinal; out Value: Cardinal): Boolean;
  var
    Span: TDelphiSpan;
  begin
    Result := Image.Map(RVA, 4, Span);
    if Result then Value := Cardinal(ReadLE(Image.Bytes, Span.Offset, 4));
  end;

  // the routines that a DLL exports are starts (an exported routine is called from outside, so no call in the file names it); forwarders are left out
  procedure AddExports;
  var
    Dir, NameCount, FuncCount, Funcs, Names, Ords, Base, NameRVA, Func: Cardinal;
    N: Integer;
    Ord16: Cardinal;
    Span: TDelphiSpan;
    Text: string;
    C: Integer;
    Named: array of Boolean;
  begin
    Dir := Image.ExportRVA;
    if (Dir = 0) or (Image.ExportSize < 40) then Exit;
    if not (U32At(Dir + 16, Base) and U32At(Dir + 20, FuncCount) and U32At(Dir + 24, NameCount) and U32At(Dir + 28, Funcs) and U32At(Dir + 32, Names) and U32At(Dir + 36, Ords)) then Exit;
    if (FuncCount = 0) or (FuncCount > 65536) or (NameCount > 65536) then Exit;
    SetLength(Named, FuncCount);
    for N := 0 to Integer(NameCount) - 1 do
    begin
      if not (U32At(Names + Cardinal(N) * 4, NameRVA) and Image.Map(Ords + Cardinal(N) * 2, 2, Span)) then Break;
      Ord16 := Cardinal(ReadLE(Image.Bytes, Span.Offset, 2));
      if (Ord16 >= FuncCount) or not U32At(Funcs + Ord16 * 4, Func) then Continue;
      if (Func = 0) or ((Func >= Dir) and (Func < Dir + Image.ExportSize)) or not Image.IsCode(Func) then Continue;
      Text := '';
      for C := 0 to 127 do
      begin
        if not Image.Map(NameRVA + Cardinal(C), 1, Span) then Break;
        if Image.Bytes[Span.Offset] = 0 then Break;
        Text := Text + Char(Image.Bytes[Span.Offset]);
      end;
      Named[Ord16] := True;
      if Text = '' then Text := 'export_' + IntToStr(Base + Ord16);
      Add(Func, Text);
    end;
    // exported by number only
    for N := 0 to Integer(FuncCount) - 1 do
      if not Named[N] and U32At(Funcs + Cardinal(N) * 4, Func) and (Func <> 0) and not ((Func >= Dir) and (Func < Dir + Image.ExportSize)) and Image.IsCode(Func) then
        Add(Func, 'export_' + IntToStr(Base + Cardinal(N)));
  end;

begin
  Count := 0;
  for I := 0 to High(Analysis.Symbols) do Add(Analysis.Symbols[I].RVA, Analysis.Symbols[I].Name);
  // the name of a slot that a class of the file names (published or extended RTTI) is the name of the same slot (same declaring class, same index) in every other class that overrides it
  SlotKeys := nil;
  SlotNames := nil;
  for I := 0 to High(Analysis.Rtti.Classes) do
    for J := 0 to High(Analysis.Rtti.Classes[I].Slots) do
      if (Analysis.Rtti.Classes[I].Slots[J].Name <> '') and (Analysis.Rtti.Classes[I].Slots[J].DeclaredIn <> '') then
      begin
        SetLength(SlotKeys, Length(SlotKeys) + 1);
        SetLength(SlotNames, Length(SlotNames) + 1);
        SlotKeys[High(SlotKeys)] := Analysis.Rtti.Classes[I].Slots[J].DeclaredIn + '#' + IntToStr(Analysis.Rtti.Classes[I].Slots[J].Index);
        SlotNames[High(SlotNames)] := Analysis.Rtti.Classes[I].Slots[J].Name;
      end;
  for I := 0 to High(Analysis.Rtti.Classes) do
    for J := 0 to High(Analysis.Rtti.Classes[I].Slots) do
      if Analysis.Rtti.Classes[I].Slots[J].Origin <> soInherited then
      begin
        SlotName := Analysis.Rtti.Classes[I].Slots[J].Name;
        if (SlotName = '') and (Analysis.Rtti.Classes[I].Slots[J].DeclaredIn <> '') then
          for K := 0 to High(SlotKeys) do
            if SlotKeys[K] = Analysis.Rtti.Classes[I].Slots[J].DeclaredIn + '#' + IntToStr(Analysis.Rtti.Classes[I].Slots[J].Index) then
            begin
              SlotName := SlotNames[K];
              Break;
            end;
        // a slot without a name (the method is not published and the RTTI does not name it): the index of the slot, not a name that ends in a dot
        if SlotName = '' then
          Add(Analysis.Rtti.Classes[I].Slots[J].CodeRVA, Analysis.Types.Classes[I].Name + '.vmt_' + IntToStr(Analysis.Rtti.Classes[I].Slots[J].Index))
        else
          Add(Analysis.Rtti.Classes[I].Slots[J].CodeRVA, Analysis.Types.Classes[I].Name + '.' + SlotName);
      end;
  // the published methods (the handlers of the forms among them) are routines of the class: without them the handlers of a program were no starts of routines
  for I := 0 to High(Analysis.Types.Classes) do
  begin
    for J := 0 to High(Analysis.Types.Classes[I].Methods) do
      if Analysis.Types.Classes[I].Methods[J].HasLocalCode then
        Add(Analysis.Types.Classes[I].Methods[J].CodeRVA, Analysis.Types.Classes[I].Name + '.' + Analysis.Types.Classes[I].Methods[J].Name);
    for J := 0 to High(Analysis.Types.Classes[I].ExtendedMethods) do
      if Analysis.Types.Classes[I].ExtendedMethods[J].Method.HasLocalCode then
        Add(Analysis.Types.Classes[I].ExtendedMethods[J].Method.CodeRVA, Analysis.Types.Classes[I].Name + '.' + Analysis.Types.Classes[I].ExtendedMethods[J].Method.Name);
  end;
  for I := 0 to High(Analysis.InitTable.Entries) do
  begin
    // with the unit when the table names it: Unit.initialization
    GroupName := '';
    if Analysis.InitTable.Entries[I].UnitName <> '' then GroupName := Analysis.InitTable.Entries[I].UnitName + '.';
    if Analysis.InitTable.Entries[I].InitInCode then Add(Analysis.InitTable.Entries[I].InitRVA, GroupName + 'initialization');
    if Analysis.InitTable.Entries[I].FiniInCode then Add(Analysis.InitTable.Entries[I].FiniRVA, GroupName + 'finalization');
  end;
  Add(Image.EntryRVA, 'entry point');
  try
    AddExports;
  except
    on EDelphiRead do;
  end;
  SetLength(Known, Count);
  Analysis.Imports := ReadDelphiImports(Image);
  Analysis.Functions := ScanDelphiFunctions(Image, Analysis.Imports, Known);
  Analysis.Threads := FindDelphiThreads(Image, Analysis.Types, Analysis.Rtti, Analysis.Functions);
  Anchors := nil;
  Count := 0;
  for I := 0 to High(Analysis.Types.Classes) do
  begin
    if (Analysis.Types.Classes[I].UnitName = '') or (Pos('<', Analysis.Types.Classes[I].Name) > 0) then Continue;
    // the class (its data) and the code of its methods
    SetLength(Anchors, Count + 2 + Length(Analysis.Types.Classes[I].Methods) + Length(Analysis.Types.Classes[I].ExtendedMethods));
    Anchors[Count].RVA := Analysis.Types.Classes[I].ClassRVA;
    Anchors[Count].UnitName := Analysis.Types.Classes[I].UnitName;
    Inc(Count);
    Anchors[Count].RVA := Analysis.Types.Classes[I].HeaderRVA;
    Anchors[Count].UnitName := Analysis.Types.Classes[I].UnitName;
    Inc(Count);
    for J := 0 to High(Analysis.Types.Classes[I].Methods) do
      if Analysis.Types.Classes[I].Methods[J].HasLocalCode then
      begin
        Anchors[Count].RVA := Analysis.Types.Classes[I].Methods[J].CodeRVA;
        Anchors[Count].UnitName := Analysis.Types.Classes[I].UnitName;
        Inc(Count);
      end;
    for J := 0 to High(Analysis.Types.Classes[I].ExtendedMethods) do
      if Analysis.Types.Classes[I].ExtendedMethods[J].Method.HasLocalCode then
      begin
        Anchors[Count].RVA := Analysis.Types.Classes[I].ExtendedMethods[J].Method.CodeRVA;
        Anchors[Count].UnitName := Analysis.Types.Classes[I].UnitName;
        Inc(Count);
      end;
  end;
  // the types of the type table are grouped by unit: their records lie in the data of that unit
  for I := 0 to High(Analysis.Rtti.Types.Types) do
    if (Analysis.Rtti.Types.Types[I].UnitIndex >= 0) and (Analysis.Rtti.Types.Types[I].UnitName <> '') then
    begin
      SetLength(Anchors, Count + 1);
      Anchors[Count].RVA := Analysis.Rtti.Types.Types[I].RVA;
      Anchors[Count].UnitName := Analysis.Rtti.Types.Types[I].UnitName;
      Inc(Count);
    end;
  SetLength(Anchors, Count);
  // findings inside the code of library units are not the program's: the unit is told only when the function lies between two routines of that unit
  SortedAnchors := Copy(Anchors, 0, Length(Anchors));
  SortDelphiAnchors(SortedAnchors);
  KeptCount := 0;
  SetLength(Kept, Length(Analysis.Functions.Findings));
  for I := 0 to High(Analysis.Functions.Findings) do
  begin
    Analysis.Functions.Findings[I].UnitName := DelphiUnitBetweenAnchors(SortedAnchors, Analysis.Functions.Findings[I].StartRVA);
    if (Analysis.Functions.Findings[I].UnitName <> '') and (DelphiUnitOrigin(Analysis.Functions.Findings[I].UnitName, GroupName) = uoLibrary) then
    begin
      SetLength(Analysis.Functions.LibraryFindings, Length(Analysis.Functions.LibraryFindings) + 1);
      Analysis.Functions.LibraryFindings[High(Analysis.Functions.LibraryFindings)] := Analysis.Functions.Findings[I];
    end
    else
    begin
      Kept[KeptCount] := Analysis.Functions.Findings[I];
      Inc(KeptCount);
    end;
  end;
  SetLength(Kept, KeptCount);
  Analysis.Functions.Findings := Kept;
  Analysis.ResourceStrings := FindDelphiResStrings(Image, Analysis.Resources, Anchors, Analysis.Functions);

  // for the unit of a routine without a name: the same anchors and the code of the virtual methods that a class declares or overrides (it lies in the unit of the class too)
  SetLength(Anchors, Count);
  for I := 0 to High(Analysis.Rtti.Classes) do
  begin
    if (I > High(Analysis.Types.Classes)) or (Analysis.Types.Classes[I].UnitName = '') or (Pos('<', Analysis.Types.Classes[I].Name) > 0) then Continue;
    for J := 0 to High(Analysis.Rtti.Classes[I].Slots) do
      if (Analysis.Rtti.Classes[I].Slots[J].Origin <> soInherited) and (Analysis.Rtti.Classes[I].Slots[J].CodeRVA <> 0) then
      begin
        SetLength(Anchors, Count + 1);
        Anchors[Count].RVA := Analysis.Rtti.Classes[I].Slots[J].CodeRVA;
        Anchors[Count].UnitName := Analysis.Types.Classes[I].UnitName;
        Inc(Count);
      end;
  end;
  SetLength(Anchors, Count);
  SortDelphiAnchors(Anchors);
  Analysis.UnitAnchors := Anchors;
end;

procedure AnnotateInitFromRtti(var Analysis: TDelphiAnalysis);
var
  Extra: TArray<TDelphiInitAnchor>;
  Count, I, J: Integer;
begin
  if not Analysis.InitTable.Found then Exit;
  SetLength(Extra, 0);
  Count := 0;
  for I := 0 to High(Analysis.Rtti.Classes) do
  begin
    if (Analysis.Types.Classes[I].UnitName = '') or (Pos('<', Analysis.Types.Classes[I].Name) > 0) then Continue;
    for J := 0 to High(Analysis.Rtti.Classes[I].Slots) do
      if (Analysis.Rtti.Classes[I].Slots[J].Origin <> soInherited) and (Analysis.Rtti.Classes[I].Slots[J].CodeRVA <> 0) then
      begin
        if Count = Length(Extra) then SetLength(Extra, Count * 2 + 256);
        Extra[Count].RVA := Analysis.Rtti.Classes[I].Slots[J].CodeRVA;
        Extra[Count].UnitName := Analysis.Types.Classes[I].UnitName;
        Inc(Count);
      end;
  end;
  SetLength(Extra, Count);
  AnnotateDelphiInitTable(Analysis.InitTable, Analysis.Types, Extra);
end;

function AnalyzeDelphiImage(Image: TDelphiImage; const Resources: TDelphiResourceCatalog;
  const Limits: TDelphiLimits): TDelphiAnalysis;
var
  Bytes: TBytes;
  Packages: TList<TDelphiPackageResource>;
  Forms: TList<TDelphiFormResource>;
  Bindings: TList<TDelphiBinding>;
  Graphics: TList<TDelphiGraphicEvidence>;
  Symbols: TList<TDelphiCodeSymbol>;
  Issues: TList<TDelphiIssue>;
  Resource: TDelphiResource;
  PackageData: TDelphiPackageResource;
  FormData: TDelphiFormResource;
  Node: TDelphiFormNode;
  GraphicWork, BindingWork, RemainingNodes, RemainingPackageEntries: Integer;
  I, J, K: Integer;
  Symbol: TDelphiCodeSymbol;
  CompilerLimited, IsPackage, IsForm: Boolean;
  Pass: Integer;
  ResourceBytesLeft: UInt64;
  ClassMemo: TDictionary<string, Integer>;
  ClassData: TArray<TDelphiClass>;

  procedure AddIssue(Kind: TDelphiIssueKind; Offset: NativeInt; const Context, Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count >= Limits.MaxIssues then Exit;
    V.Kind := Kind;
    V.Offset := Offset;
    V.Context := Context;
    V.Detail := Detail;
    Issues.Add(V);
  end;

  function SpendCheck: Boolean;
  begin
    Result := BindingWork > 0;
    if Result then Dec(BindingWork);
  end;

  function FindClass(const Qualified: string): Integer;
  var
    C, Dot: Integer;
    ClassName, UnitName: string;
  begin
    Result := -1;
    if Qualified = '' then Exit;
    if ClassMemo.TryGetValue(Qualified, C) then Exit(C);
    Dot := LastDelimiter('.', Qualified);
    ClassName := Copy(Qualified, Dot + 1, MaxInt);
    UnitName := Copy(Qualified, 1, Dot - 1);
    for C := 0 to High(ClassData) do
    begin
      if not SpendCheck then Exit(-3);
      if SameDelphiName(ClassData[C].Name, ClassName) and
        ((UnitName = '') or SameDelphiName(ClassData[C].UnitName, UnitName)) then
      begin
        if Result >= 0 then
        begin
          Result := -2;
          Break;
        end;
        Result := C;
      end;
    end;
    ClassMemo.Add(Qualified, Result);
  end;

  function IsInlineObject(const AForm: TDelphiForm; Index: Integer): Boolean;
  begin
    while Index >= 0 do
    begin
      if (AForm.Nodes[Index].Kind = fnObject) and ((AForm.Nodes[Index].Flags and 4) <> 0) then
        Exit(True);
      Index := AForm.Nodes[Index].Parent;
    end;
    Result := False;
  end;

  function FindPropertyKind(ClassIndex: Integer; const Name: string; out Tag: Byte): Boolean;
  var
    A, M: Integer;
  begin
    for A := 0 to 127 do
    begin
      if ClassIndex < 0 then Break;
      for M := 0 to High(ClassData[ClassIndex].Properties) do
      begin
        if not SpendCheck then Exit(False);
        if SameDelphiName(ClassData[ClassIndex].Properties[M].Name, Name) then
        begin
          Tag := ClassData[ClassIndex].Properties[M].TypeKind;
          Exit(ClassData[ClassIndex].Properties[M].HasTypeKind);
        end;
      end;
      ClassIndex := ClassData[ClassIndex].ParentIndex;
    end;
    Result := False;
  end;

  procedure ReadBindings(const AForm: TDelphiFormResource; FormIndex: Integer);
  var
    N, P, Owner, OwnerClass: Integer;
    PropertyName, Handler: string;
    Kind: Byte;
    B: TDelphiBinding;
    HasType, EventLike: Boolean;
  begin
    for N := 0 to High(AForm.Form.Nodes) do
    begin
      if (AForm.Form.Nodes[N].Kind <> fnValue) or (AForm.Form.Nodes[N].Tag <> 7) then Continue;
      P := AForm.Form.Nodes[N].Parent;
      if (P < 0) or (AForm.Form.Nodes[P].Kind <> fnProperty) then Continue;
      Owner := AForm.Form.Nodes[P].Parent;
      if (Owner < 0) or (AForm.Form.Nodes[Owner].Kind <> fnObject) then Continue;
      PropertyName := DelphiName(Bytes, AForm.Form.Nodes[P].Name);
      Handler := DelphiName(Bytes, AForm.Form.Nodes[N].Data);
      if (PropertyName = '') or (Handler = '') then Continue;
      EventLike := (Length(PropertyName) > 2) and SameDelphiName(Copy(PropertyName, 1, 2), 'On');
      HasType := False;
      if BindingWork > 0 then
      begin
        if Owner = 0 then OwnerClass := AForm.RootClassIndex
        else OwnerClass := FindClass(DelphiName(Bytes, AForm.Form.Nodes[Owner].Data));
        HasType := FindPropertyKind(OwnerClass, PropertyName, Kind);
      end;
      if (HasType and (Kind <> 8)) or (not HasType and not EventLike) then Continue;
      B := Default(TDelphiBinding);
      B.FormIndex := FormIndex;
      B.ObjectNode := Owner;
      B.PropertyNode := P;
      B.DeclaringClassIndex := -1;
      B.MethodIndex := -1;
      B.Source := AForm.Form.Nodes[P].Source;
      B.PropertyName := PropertyName;
      B.EventKind := StoredEventKind(PropertyName);
      B.HandlerName := Handler;
      B.EventTypeFromRTTI := HasType;
      if IsInlineObject(AForm.Form, Owner) then B.State := bsInlineScope
      else BindDelphiMethod(B, AForm.RootClassIndex, ClassData, BindingWork);
      Bindings.Add(B);
    end;
  end;

  procedure Probe(const Data: TDelphiSpan; ResourceIndex, FormIndex, NodeIndex: Integer;
    RawDIB, IconDIB: Boolean);
  var
    G: TDelphiGraphicEvidence;
    Steps: Integer;
  begin
    if (Data.Size < 4) or (Graphics.Count >= Limits.MaxGraphics) or (GraphicWork <= 0) then Exit;
    Steps := 2 * 1024 * 1024;
    if Steps > Data.Size then Steps := Integer(Data.Size);
    if Steps > GraphicWork then Steps := GraphicWork;
    Dec(GraphicWork, Steps);
    if ProbeDelphiGraphic(Bytes, Data, 128, Steps, IconDIB, G.Graphic, RawDIB) then
    begin
      G.ResourceIndex := ResourceIndex;
      G.FormIndex := FormIndex;
      G.NodeIndex := NodeIndex;
      G.PixelFindings := InspectBitmapPixels(Bytes, G.Graphic);
      Graphics.Add(G);
    end;
  end;

begin
  if (Limits.MaxResourcePayloadBytes = 0) or (Limits.MaxIssues < 1) or (Limits.MaxGraphics < 1) or (Limits.MaxBindingChecks < 1) or
    (Limits.MaxFormNodes < 1) or (Limits.MaxFormDepth < 1) or (Limits.MaxFormDepth > 128) or
    (Limits.MaxCompilerHits < 1) or (Limits.MaxPackageEntries < 1) then
    raise EArgumentException.Create('Invalid Delphi analysis limits');
  Result := Default(TDelphiAnalysis);
  Bytes := Image.Bytes;
  Result.ImageBase := Image.ImageBase;
  Result.Container := Image.Container;
  Result.Machine := Image.Machine;
  Result.PointerSize := Image.Width;
  Result.MappedLayout := Image.MappedLayout;
  Result.CoffTimestamp := Image.Timestamp;
  Result.TimestampSource := TDelphiSpan.At(Image.TimestampOffset, 4);
  Result.HasClassicBorlandTimestamp := Image.Timestamp = $2A425E19;
  Result.PackerSectionMarker := Image.PackerSectionMarker;
  Result.Packing := InspectPackers(Image, 256 * 1024 * 1024);
  Result.Resources := Resources;
  Result.BplImports := ReadBplImports(Image);
  Result.Types := ReadDelphiClasses(Image, Limits.MaxScanBytes, Limits.MaxClasses, Limits.MaxMembers, Limits.MaxIssues);
  if Length(Result.Types.Classes) = 0 then
  begin
    // a program of Free Pascal: another layout of the class tables
    Result.Types := ReadFpcClasses(Image, Limits.MaxClasses, Limits.MaxMembers);
    Result.FreePascal := Length(Result.Types.Classes) >= 8;
    if not Result.FreePascal then Result.Types := Default(TDelphiClassCatalog);
  end;
  Result.Interfaces := ReadDelphiInterfaces(Image, Result.Types);
  Result.InitTable := ReadDelphiInitTable(Image, Result.Types);
  try
    Result.Rtti := ReadDelphiRtti(Image, Result.Types, Result.InitTable);
  except
    on E: Exception do
    begin
      SetLength(Result.Rtti.Issues, 1);
      Result.Rtti.Issues[0].Kind := diMalformed;
      Result.Rtti.Issues[0].Context := 'RTTI';
      Result.Rtti.Issues[0].Detail := E.ClassName + ': ' + E.Message;
    end;
  end;
  AnnotateInitFromRtti(Result);
  try
    ScanFunctionsOfAnalysis(Image, Result);
  except
    on E: Exception do
    begin
      SetLength(Result.Functions.Issues, 1);
      Result.Functions.Issues[0].Kind := diMalformed;
      Result.Functions.Issues[0].Context := 'CodeScan';
      Result.Functions.Issues[0].Detail := E.ClassName + ': ' + E.Message;
    end;
  end;
  // the fields that RTTI does not name are taken from the code of the methods (they fill the gaps of the layout)
  try
    RefineLayoutFromCode(Image, Result.Types, Result.Rtti, Result.Functions.Starts);
  except
    on Exception do ;
  end;
  ClassData := Result.Types.Classes;
  Result.CompilerEvidence := CompilerEvidence(Image, Limits.MaxScanBytes, Limits.MaxCompilerHits, CompilerLimited);
  Packages := nil;
  Forms := nil;
  Bindings := nil;
  Graphics := nil;
  Symbols := nil;
  Issues := nil;
  ClassMemo := nil;
  try
    Packages := TList<TDelphiPackageResource>.Create;
    Forms := TList<TDelphiFormResource>.Create;
    Bindings := TList<TDelphiBinding>.Create;
    Graphics := TList<TDelphiGraphicEvidence>.Create;
    Symbols := TList<TDelphiCodeSymbol>.Create;
    Issues := TList<TDelphiIssue>.Create;
    ClassMemo := TDictionary<string, Integer>.Create;
    ResourceBytesLeft := Limits.MaxResourcePayloadBytes;
    GraphicWork := 8 * 1024 * 1024;
    BindingWork := Limits.MaxBindingChecks;
    RemainingNodes := Limits.MaxFormNodes;
    RemainingPackageEntries := Limits.MaxPackageEntries;
    if Image.OverlapOffset >= 0 then
      AddIssue(diAmbiguous, Image.OverlapOffset, 'PE sections', 'Overlapping virtual ranges excluded');
    if CompilerLimited then
      AddIssue(diLimit, -1, 'Compiler evidence', 'Compiler scan budget exhausted');
    for I := 0 to High(ClassData) do
      for J := 0 to High(ClassData[I].Methods) do
        if ClassData[I].Methods[J].HasLocalCode then
        begin
          Symbol.RVA := ClassData[I].Methods[J].CodeRVA;
          Symbol.ClassIndex := I;
          Symbol.MethodIndex := J;
          Symbol.Name := ClassData[I].Name + '.' + ClassData[I].Methods[J].Name;
          if ClassData[I].UnitName <> '' then Symbol.Name := ClassData[I].UnitName + '.' + Symbol.Name;
          Symbol.Source := ClassData[I].Methods[J].Entry;
          Symbols.Add(Symbol);
        end;
    // Preserve directory indices while giving Delphi metadata first use of the shared budget.
    for Pass := 0 to 1 do
      for I := 0 to High(Resources.Entries) do
      begin
        Resource := Resources.Entries[I];
        if Resource.ResourceType.Named or not (Resource.ResourceType.ID in [2, 3, 10]) then Continue;
        if not Fits(Resource.Data.Offset, Resource.Data.Size, Length(Bytes)) then
        begin
          if Pass = 0 then AddIssue(diTruncated, Resource.EntryOffset, 'Resource payload', 'Supplied resource span outside image');
          Continue;
        end;
        IsPackage := (Resource.ResourceType.ID = 10) and Resource.Name.Named and
          SameDelphiName(Resource.Name.Name, 'PACKAGEINFO');
        IsForm := (Resource.ResourceType.ID = 10) and not IsPackage and IsBinaryForm(Bytes, Resource.Data);
        if (Pass = 0) <> (IsPackage or IsForm) then Continue;
        if UInt64(Resource.Data.Size) > ResourceBytesLeft then
        begin
          AddIssue(diLimit, Resource.EntryOffset, 'Resource payload', 'Resource payload byte budget exhausted');
          Continue;
        end;
        Dec(ResourceBytesLeft, UInt64(Resource.Data.Size));
        if IsPackage then
        begin
          try
            if RemainingPackageEntries = 0 then
              raise EDelphiRead.CreateAt(diLimit, Resource.Data.Offset, 'PACKAGEINFO budget exhausted');
            PackageData.ResourceIndex := I;
            PackageData.Info := ReadPackageInfo(Bytes, Resource.Data, RemainingPackageEntries);
            Dec(RemainingPackageEntries, Length(PackageData.Info.RequiredPackages) + Length(PackageData.Info.Units));
            Packages.Add(PackageData);
          except
            on E: EDelphiRead do AddIssue(E.Kind, E.Offset, 'PACKAGEINFO', E.Message);
          end;
          Continue;
        end;
        if IsForm then
        begin
          try
            if RemainingNodes = 0 then
              raise EDelphiRead.CreateAt(diLimit, Resource.Data.Offset, 'Image-wide DFM node budget exhausted');
            FormData.ResourceIndex := I;
            FormData.Form := ReadBinaryForm(Bytes, Resource.Data, RemainingNodes, Limits.MaxFormDepth);
            Dec(RemainingNodes, Length(FormData.Form.Nodes));
            FormData.RootClassIndex := FindClass(DelphiName(Bytes, FormData.Form.Nodes[0].Data));
            K := Forms.Count;
            Forms.Add(FormData);
            ReadBindings(FormData, K);
            for J := 0 to High(FormData.Form.Nodes) do
            begin
              Node := FormData.Form.Nodes[J];
              if (Node.Kind = fnValue) and (Node.Tag = 10) then
                Probe(Node.Data, I, K, J, False, False);
            end;
          except
            on E: EDelphiRead do AddIssue(E.Kind, E.Offset, 'DFM', E.Message);
          end;
        end
        else
          Probe(Resource.Data, I, -1, -1, Resource.ResourceType.ID = 2, Resource.ResourceType.ID = 3);
      end;
    if BindingWork = 0 then AddIssue(diLimit, -1, 'Event binding', 'Event lookup budget exhausted');
    if (GraphicWork = 0) or (Graphics.Count >= Limits.MaxGraphics) then
      AddIssue(diLimit, -1, 'Graphics', 'Graphic probe budget exhausted');
    Result.Packages := Packages.ToArray;
    for I := 0 to High(Resources.Entries) do
      if (not Resources.Entries[I].ResourceType.Named) and (Resources.Entries[I].ResourceType.ID = 10) and Resources.Entries[I].Name.Named and
         SameDelphiName(Resources.Entries[I].Name.Name, 'DVCLAL') and (Resources.Entries[I].Data.Size = 16) then
      begin
        Result.EditionHash := '';
        for J := 0 to 15 do Result.EditionHash := Result.EditionHash + IntToHex(Bytes[Resources.Entries[I].Data.Offset + J], 2);
        Result.EditionHash := LowerCase(Result.EditionHash);
        Break;
      end;
    Result.Forms := Forms.ToArray;
    Result.Bindings := Bindings.ToArray;
    Result.Graphics := Graphics.ToArray;
    if (Length(ClassData) = 0) and ((Forms.Count > 0) or (Packages.Count > 0) or
      (Length(Result.CompilerEvidence) > 0)) then
    begin
      Result.ClassRecoveryNote := 'Delphi-compatible metadata found. No VMT recovered.';
      if Result.PackerSectionMarker <> '' then
        Result.ClassRecoveryNote := Result.ClassRecoveryNote + ' Possible packing (' + Result.PackerSectionMarker + ').';
      for I := 0 to High(Result.Types.Issues) do
        if Result.Types.Issues[I].Kind = diLimit then
        begin
          Result.ClassRecoveryNote := Result.ClassRecoveryNote + ' Class analysis reached a configured limit.';
          Break;
        end;
    end;
    Result.Symbols := Symbols.ToArray;
    Result.Payloads := FindDelphiPayloads(Image, Resources, Limits.Payload);
    Result.Issues := Issues.ToArray;
  finally
    ClassMemo.Free;
    Issues.Free;
    Symbols.Free;
    Graphics.Free;
    Bindings.Free;
    Forms.Free;
    Packages.Free;
  end;
end;

function AnalyzeDelphi(const FileBytes: TBytes): TDelphiAnalysis;
begin
  Result := AnalyzeDelphi(FileBytes, TDelphiLimits.Standard);
end;

function AnalyzeDelphi(const FileBytes: TBytes; const Limits: TDelphiLimits): TDelphiAnalysis;
var
  Image: TDelphiImage;
begin
  Image := TDelphiImage.Create(FileBytes);
  try
    Result := AnalyzeDelphiImage(Image, ReadDelphiResources(Image, Limits.MaxResourceEntries, Limits.MaxIssues), Limits);
  finally
    Image.Free;
  end;
end;

function AnalyzeMappedDelphi(const ModuleBytes: TBytes; LoadedBase: UInt64; const Limits: TDelphiLimits): TDelphiAnalysis;
var
  Image: TDelphiImage;
  Candidate: TDelphiAnalysis;
  Width, Attempt: Integer;
  Have: Boolean;
begin
  try
    Image := TDelphiImage.CreateMapped(ModuleBytes, LoadedBase);
    try
      Result := AnalyzeDelphiImage(Image, ReadDelphiResources(Image, Limits.MaxResourceEntries,
        Limits.MaxIssues), Limits);
    finally
      Image.Free;
    end;
  except
    on EDelphiRead do
    begin
      // no usable PE header in the capture: the structures of Delphi (class tables, RTTI, forms) do not need it. Both pointer widths are tried, the one
      // that finds more classes is taken.
      Result := Default(TDelphiAnalysis);
      Have := False;
      for Attempt := 0 to 1 do
      begin
        if Attempt = 0 then Width := 4 else Width := 8;
        try
          Image := TDelphiImage.CreateHeaderless(ModuleBytes, LoadedBase, Width);
          try
            Candidate := AnalyzeDelphiImage(Image, ReadDelphiResources(Image, Limits.MaxResourceEntries, Limits.MaxIssues), Limits);
          finally
            Image.Free;
          end;
        except
          on Exception do Continue;
        end;
        if (not Have) or (Length(Candidate.Types.Classes) > Length(Result.Types.Classes)) then
        begin
          Result := Candidate;
          Have := True;
        end;
      end;
      if not Have then raise;
      Result.ClassRecoveryNote := Trim('Capture without a usable PE header: one section, pointer width guessed; section borders and data directories are unknown. ' + Result.ClassRecoveryNote);
    end;
  end;
end;

end.
