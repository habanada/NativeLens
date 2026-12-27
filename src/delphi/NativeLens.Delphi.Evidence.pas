// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Evidence;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi, NativeLens.Delphi.Binary, NativeLens.Delphi.Image,
  NativeLens.Delphi.Artifacts, NativeLens.Delphi.PackageSymbols;

type
  TDelphiClueKind = (dcNetwork, dcTimer, dcProcessLaunch, dcRegistry, dcCryptography, dcNone, dcInputHook, dcKeyState, dcClipboardRead, dcClipboardWrite,
    dcClipboardMonitor, dcWindowCapture, dcRasterCopy);
  TDelphiClueSource = (csComponent, csLinkedUnit, csRequiredPackage, csImportReference, csStringReference, csPackageCall);

  TDelphiClue = record
    Kind: TDelphiClueKind;
    Origin: TDelphiClueSource;
    Name, ModuleName: string;
    Source: TDelphiSpan;
    FormIndex, ObjectNode, ResourceIndex: Integer;
    HasReference, HasHandler: Boolean;
    InstructionRVA, TargetRVA, HandlerRVA: Cardinal;
    StringInfo: TDelphiString;
    // Indices into Analysis.Bindings or Events, depending on the entry point.
    BindingIndices: TArray<Integer>;
    // Valid for csPackageCall. Thunk.Size is zero for a direct IAT call.
    Instruction, Thunk: TDelphiSpan;
    ThunkRVA: Cardinal;
    PackageSymbol: TBplSymbolLink;
  end;

  TDelphiCodeReferenceKind = (drDirectCall, drIndirectCall, drJump, drData);
  TDelphiCodeReference = record
    Kind: TDelphiCodeReferenceKind;
    InstructionRVA, TargetRVA: Cardinal;
    FunctionStart, FunctionEnd: Cardinal; // End is exclusive; zero means unknown.
    ImportModule, ImportName: string;
  end;

function DelphiMetadataClues(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  MaxClues: Integer; out Limited: Boolean): TArray<TDelphiClue>;
function DelphiReferenceClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const References: TArray<TDelphiCodeReference>; MaxClues, MaxReferences: Integer;
  Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>; overload;
function DelphiReferenceClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const References: TArray<TDelphiCodeReference>; MaxClues, MaxReferences: Integer;
  const PackageLinks: TArray<TBplSymbolLink>; Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>; overload;

function DelphiEffectiveEventClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const Events: TArray<TDelphiEffectiveEvent>; const References: TArray<TDelphiCodeReference>;
  MaxClues, MaxReferences: Integer; const PackageLinks: TArray<TBplSymbolLink>;
  Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Forms, NativeLens.Delphi.Resources;

function MetadataKind(const Name: string): TDelphiClueKind;
var
  Dot: Integer;
  Leaf: string;
begin
  Dot := LastDelimiter('.', Name);
  Leaf := Copy(Name, Dot + 1, MaxInt);
  if SameDelphiName(Leaf, 'TIdHTTP') or SameDelphiName(Leaf, 'IdHTTP') or
    SameDelphiName(Leaf, 'TClientSocket') or SameDelphiName(Leaf, 'ScktComp') or
    SameDelphiName(Leaf, 'TNetHTTPClient') or SameDelphiName(Leaf, 'NetHTTPClient') or
    SameDelphiName(Leaf, 'TIdTCPClient') or SameDelphiName(Leaf, 'IdTCPClient') or
    SameDelphiName(Leaf, 'THTTPClient') or SameDelphiName(Leaf, 'WinInet') or
    SameDelphiName(Leaf, 'Winsock') or SameDelphiName(Leaf, 'Winsock2') then Exit(dcNetwork);
  if SameDelphiName(Leaf, 'TTimer') then Exit(dcTimer);
  if SameDelphiName(Leaf, 'ShellApi') then Exit(dcProcessLaunch);
  if SameDelphiName(Leaf, 'Registry') or SameDelphiName(Leaf, 'TRegistry') then Exit(dcRegistry);
  if SameDelphiName(Leaf, 'BCrypt') or SameDelphiName(Leaf, 'WinCrypt') then Exit(dcCryptography);
  Result := dcNone;
end;

function ImportKind(const ModuleName, Name: string): TDelphiClueKind;
var
  DLL, ProcName: string;
begin
  DLL := LowerCase(ModuleName);
  if Copy(DLL, Length(DLL) - 3, 4) = '.dll' then
    SetLength(DLL, Length(DLL) - 4);
  ProcName := LowerCase(Name);
  if (DLL = 'wininet') or (DLL = 'winhttp') or (DLL = 'ws2_32') or (DLL = 'wsock32') then
    Exit(dcNetwork);
  if (DLL = 'bcrypt') or (DLL = 'ncrypt') or
    ((DLL = 'crypt32') and ((ProcName = 'cryptunprotectdata') or (ProcName = 'cryptprotectdata'))) then
    Exit(dcCryptography);
  if (DLL = 'advapi32') and (Copy(ProcName, 1, 3) = 'reg') then Exit(dcRegistry);
  if ((DLL = 'shell32') and (Copy(ProcName, 1, 12) = 'shellexecute')) or
     (((DLL = 'kernel32') or (DLL = 'kernelbase') or (DLL = 'advapi32')) and
       (Copy(ProcName, 1, 13) = 'createprocess')) then Exit(dcProcessLaunch);
  if DLL = 'user32' then
  begin
    if (ProcName = 'setwindowshookexa') or (ProcName = 'setwindowshookexw') then Exit(dcInputHook);
    if (ProcName = 'getasynckeystate') or (ProcName = 'getkeyboardstate') then Exit(dcKeyState);
    if ProcName = 'getclipboarddata' then Exit(dcClipboardRead);
    if ProcName = 'setclipboarddata' then Exit(dcClipboardWrite);
    if (ProcName = 'addclipboardformatlistener') or (ProcName = 'setclipboardviewer') then Exit(dcClipboardMonitor);
    if ProcName = 'printwindow' then Exit(dcWindowCapture);
  end;
  if (DLL = 'gdi32') and ((ProcName = 'bitblt') or (ProcName = 'stretchblt')) then Exit(dcRasterCopy);
  if (DLL = 'user32') and ((ProcName = 'settimer') or (ProcName = 'killtimer')) then Exit(dcTimer);
  Result := dcNone;
end;

function DelphiMetadataClues(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  MaxClues: Integer; out Limited: Boolean): TArray<TDelphiClue>;
var
  Items: TList<TDelphiClue>;
  I, J: Integer;
  Node: TDelphiFormNode;
  Pkg: TDelphiPackageResource;

  function Add(Origin: TDelphiClueSource; Source: TDelphiSpan;
    FormIndex, ObjectNode, ResourceIndex: Integer): Boolean;
  var
    Clue: TDelphiClue;
  begin
    Clue := Default(TDelphiClue);
    Clue.Name := ByteText(Bytes, Source);
    Clue.Kind := MetadataKind(Clue.Name);
    if Clue.Kind = dcNone then Exit(True);
    if Items.Count >= MaxClues then Exit(False);
    Clue.Origin := Origin;
    Clue.Source := Source;
    Clue.FormIndex := FormIndex;
    Clue.ObjectNode := ObjectNode;
    Clue.ResourceIndex := ResourceIndex;
    Items.Add(Clue);
    Result := True;
  end;

begin
  if MaxClues < 1 then raise EArgumentException.Create('Clue limit must be positive');
  Limited := True;
  Items := TList<TDelphiClue>.Create;
  try
    for I := 0 to High(Analysis.Forms) do
      for J := 0 to High(Analysis.Forms[I].Form.Nodes) do
      begin
        Node := Analysis.Forms[I].Form.Nodes[J];
        if (Node.Kind = fnObject) and not Add(csComponent, Node.Data, I, J,
          Analysis.Forms[I].ResourceIndex) then Exit(Items.ToArray);
      end;
    for Pkg in Analysis.Packages do
    begin
      for I := 0 to High(Pkg.Info.Units) do
        if not Add(csLinkedUnit, Pkg.Info.Units[I].Name, -1, -1, Pkg.ResourceIndex) then Exit(Items.ToArray);
      for I := 0 to High(Pkg.Info.RequiredPackages) do
        if not Add(csRequiredPackage, Pkg.Info.RequiredPackages[I].Name, -1, -1, Pkg.ResourceIndex) then Exit(Items.ToArray);
    end;
    Limited := False;
    Result := Items.ToArray;
  finally
    Items.Free;
  end;
end;

function DelphiReferenceClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const References: TArray<TDelphiCodeReference>; MaxClues, MaxReferences: Integer;
  Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>;
begin
  Result := DelphiReferenceClues(Image, Analysis, References, MaxClues, MaxReferences, nil, Formats, Limited);
end;

function RelativeTarget(Origin: Cardinal; Size: Integer; Raw: UInt64; out RVA: Cardinal): Boolean;
var
  Value: Int64;
begin
  Value := Int64(Raw);
  if Value > High(Int32) then Dec(Value, $100000000);
  Value := Value + Origin + Size;
  Result := (Value >= 0) and (Value <= High(Cardinal));
  if Result then RVA := Cardinal(Value);
end;

function PackageCallSite(Image: TDelphiImage; const Ref: TDelphiCodeReference;
  var Clue: TDelphiClue; out Slot: Cardinal): Boolean;
var
  AtRVA: Cardinal;
  Op: Word;
  S: TDelphiSpan;
  Raw: UInt64;
begin
  Result := False;
  AtRVA := Ref.InstructionRVA;
  if Ref.Kind = drDirectCall then
  begin
    if not Image.Map(AtRVA, 5, Clue.Instruction) or
      (Image.Bytes[Clue.Instruction.Offset] <> $E8) then Exit;
    Raw := ReadLE(Image.Bytes, Clue.Instruction.Offset + 1, 4);
    if not RelativeTarget(Ref.InstructionRVA, 5, Raw, AtRVA) or (AtRVA <> Ref.TargetRVA) then Exit;
    Clue.ThunkRVA := AtRVA;
    Op := $25FF;
  end
  else if Ref.Kind = drIndirectCall then Op := $15FF
  else Exit;
  if not Image.IsCode(AtRVA) or not Image.Map(AtRVA, 6, S) or
    (ReadLE(Image.Bytes, S.Offset, 2) <> Op) then Exit;
  Raw := ReadLE(Image.Bytes, S.Offset + 2, 4);
  if Image.Width = 8 then Result := RelativeTarget(AtRVA, 6, Raw, Slot)
  else Result := Image.VAToRVA(Raw, Slot);
  if Ref.Kind = drDirectCall then Clue.Thunk := S
  else
  begin
    Clue.Instruction := S;
    Result := Result and (Slot = Ref.TargetRVA);
  end;
end;

function DelphiReferenceClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const References: TArray<TDelphiCodeReference>; MaxClues, MaxReferences: Integer;
  const PackageLinks: TArray<TBplSymbolLink>; Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>;
var
  Slots, HandlerStarts: TDictionary<Cardinal, Integer>;
  Slot: Cardinal;
  LinkIndex: Integer;
  Counts: TArray<Integer>;
  Groups: TArray<TArray<Integer>>;
  Group, GroupCount: Integer;
  Items: TList<TDelphiClue>;
  B: TDelphiBinding;
  Ref: TDelphiCodeReference;
  Clue: TDelphiClue;
  F: TDelphiStringFormat;
  N, I: Integer;
  V: TDelphiString;
  Enabled: set of TDelphiStringFormat;

  function Add(const Value: TDelphiClue): Boolean;
  begin
    Result := Items.Count < MaxClues;
    if Result then Items.Add(Value)
    else Limited := True;
  end;

begin
  if (MaxClues < 1) or (MaxReferences < 1) then raise EArgumentException.Create('Reference limits must be positive');
  if (Analysis.ImageBase <> Image.ImageBase) or (Analysis.PointerSize <> Image.Width) then
    raise EArgumentException.Create('Analysis and references use incompatible PE layouts');
  Enabled := [];
  for F in Formats do Include(Enabled, F);
  N := Length(References);
  Limited := N > MaxReferences;
  if Limited then N := MaxReferences;
  Slots := nil;
  HandlerStarts := TDictionary<Cardinal, Integer>.Create;
  try
    Slots := TDictionary<Cardinal, Integer>.Create;
    for I := 0 to High(PackageLinks) do
      if Slots.ContainsKey(PackageLinks[I].IatRVA) then Slots[PackageLinks[I].IatRVA] := -1
      else Slots.Add(PackageLinks[I].IatRVA, I);
    Items := TList<TDelphiClue>.Create;
    try
      SetLength(Counts, Length(Analysis.Bindings));
      GroupCount := 0;
      for B in Analysis.Bindings do
        if B.State = bsResolved then
        begin
          if not HandlerStarts.TryGetValue(B.CodeRVA, Group) then
          begin
            Group := GroupCount;
            Inc(GroupCount);
            HandlerStarts.Add(B.CodeRVA, Group);
          end;
          Inc(Counts[Group]);
        end;
      SetLength(Groups, GroupCount);
      for Group := 0 to GroupCount - 1 do
        SetLength(Groups[Group], Counts[Group]);
      for I := High(Analysis.Bindings) downto 0 do
      begin
        B := Analysis.Bindings[I];
        if B.State <> bsResolved then Continue;
        Group := HandlerStarts[B.CodeRVA];
        Dec(Counts[Group]);
        Groups[Group][Counts[Group]] := I;
      end;
      for I := 0 to N - 1 do
      begin
        Ref := References[I];
        if not Image.IsCode(Ref.InstructionRVA) then Continue;
        Clue := Default(TDelphiClue);
        Clue.FormIndex := -1;
        Clue.ObjectNode := -1;
        Clue.ResourceIndex := -1;
        Clue.HasReference := True;
        Clue.InstructionRVA := Ref.InstructionRVA;
        Clue.TargetRVA := Ref.TargetRVA;
        Clue.HasHandler := (Ref.FunctionStart <= Ref.InstructionRVA) and
          ((Ref.FunctionStart = Ref.InstructionRVA) or (Ref.FunctionEnd > Ref.InstructionRVA)) and
          HandlerStarts.TryGetValue(Ref.FunctionStart, Group);
        if Clue.HasHandler then
        begin
          Clue.HandlerRVA := Ref.FunctionStart;
          Clue.BindingIndices := Groups[Group];
        end;
        if (Slots.Count > 0) and PackageCallSite(Image, Ref, Clue, Slot) and
          Slots.TryGetValue(Slot, LinkIndex) and (LinkIndex >= 0) then
        begin
          Clue.PackageSymbol := PackageLinks[LinkIndex];
          Clue.Name := Clue.PackageSymbol.Name;
          Clue.Kind := dcNone;
          Clue.Origin := csPackageCall;
          if not Add(Clue) then Break;
          Continue;
        end;
        if (Ref.ImportModule <> '') and (Ref.ImportName <> '') then
        begin
          Clue.Origin := csImportReference;
          Clue.Name := Ref.ImportName;
          Clue.ModuleName := Ref.ImportModule;
          Clue.Kind := ImportKind(Ref.ImportModule, Ref.ImportName);
          if not Add(Clue) then Break;
          Continue;
        end;
        if Ref.Kind <> drData then Continue;
        for F := Low(TDelphiStringFormat) to High(TDelphiStringFormat) do
          if (F in Enabled) and TryReadDelphiString(Image, Ref.TargetRVA, F, 1024 * 1024, V) then
          begin
            Clue.Origin := csStringReference;
            Clue.Kind := dcNone;
            Clue.Source := V.Data;
            Clue.StringInfo := V;
            if not Add(Clue) then Exit(Items.ToArray);
          end;
      end;
      Result := Items.ToArray;
    finally
      Items.Free;
    end;
  finally
    Slots.Free;
    HandlerStarts.Free;
  end;
end;

function DelphiEffectiveEventClues(Image: TDelphiImage; const Analysis: TDelphiAnalysis;
  const Events: TArray<TDelphiEffectiveEvent>; const References: TArray<TDelphiCodeReference>;
  MaxClues, MaxReferences: Integer; const PackageLinks: TArray<TBplSymbolLink>;
  Formats: TArray<TDelphiStringFormat>; out Limited: Boolean): TArray<TDelphiClue>;
var
  EventAnalysis: TDelphiAnalysis;
  I: Integer;
begin
  EventAnalysis := Default(TDelphiAnalysis);
  EventAnalysis.ImageBase := Analysis.ImageBase;
  EventAnalysis.PointerSize := Analysis.PointerSize;
  SetLength(EventAnalysis.Bindings, Length(Events));
  for I := 0 to High(Events) do
    if Events[I].State = elAssigned then
      EventAnalysis.Bindings[I] := Events[I].EffectiveBinding
    else
      EventAnalysis.Bindings[I].State := bsMethodUnavailable;
  Result := DelphiReferenceClues(Image, EventAnalysis, References, MaxClues,
    MaxReferences, PackageLinks, Formats, Limited);
end;

end.
