// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EventJson;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi,
  NativeLens.Delphi.Evidence;

// Clue indices correspond to Events passed to DelphiEffectiveEventClues.
// HostID and PackageIDs identify the byte sources used for the reported offsets.
function DelphiEventJson(const Analysis: TDelphiAnalysis; const HostID: string;
  const PackageIDs, ComponentPath: array of string; const PropertyName: string;
  const Event: TDelphiEffectiveEvent; EventIndex: Integer;
  const Clues: TArray<TDelphiClue>; ReferencesLimited: Boolean): string;

implementation

uses NativeLens.Delphi.Binary, NativeLens.Delphi.PackageSymbols;

function Quoted(const Value: string): string;
var
  I: Integer;
  Ch: Char;
  S: TStringBuilder;
begin
  S := TStringBuilder.Create;
  try
    S.Append('"');
    for I := 1 to Length(Value) do
    begin
      Ch := Value[I];
      // Escape UTF-16 code units individually, including surrogate pairs.
      if (Ord(Ch) < 32) or (Ord(Ch) > 126) or (Ch in ['"', '\']) then
      begin
        S.Append('\u');
        S.Append(string(IntToHex(Integer(Ord(Ch)), 4)));
      end
      else S.Append(string(Ch));
    end;
    S.Append('"');
    Result := S.ToString;
  finally
    S.Free;
  end;
end;

function SpanJson(const Span: TDelphiSpan): string;
begin
  if Span.Size = 0 then Exit('null');
  Result := '{"offset":' + IntToStr(Span.Offset) + ',"size":' + IntToStr(Span.Size) + '}';
end;

function DelphiEventJson(const Analysis: TDelphiAnalysis; const HostID: string;
  const PackageIDs, ComponentPath: array of string; const PropertyName: string;
  const Event: TDelphiEffectiveEvent; EventIndex: Integer;
  const Clues: TArray<TDelphiClue>; ReferencesLimited: Boolean): string;
const
  EventStates: array[TDelphiEventLookupState] of string = ('absent', 'assigned', 'cleared',
    'unknownValue', 'ambiguous', 'missingBase', 'inlineScope', 'limited', 'cycle');
  BindingStates: array[TDelphiBindingState] of string = ('resolved', 'classUnavailable',
    'ambiguousClass', 'methodUnavailable', 'ambiguousMethod', 'externalCode',
    'incompleteAncestry', 'inlineScope', 'limited');
  PackageStates: array[TBplSymbolState] of string = ('packageUnavailable', 'missingExport',
    'duplicateName', 'forwarded', 'fileTarget', 'unmappedTarget');
  ClueSources: array[TDelphiClueSource] of string = ('component', 'linkedUnit',
    'requiredPackage', 'importReference', 'stringReference', 'packageCall');
var
  S: TStringBuilder;
  I, Link, ClassIndex, MethodIndex, Pkg: Integer;
  A: TDelphiEventAssignment;
  F: TDelphiFrameInstance;
  C: TDelphiClue;
  B: TDelphiBinding;
  ReferenceWritten, Matches: Boolean;
begin
  if EventIndex < 0 then raise EArgumentException.Create('Event index must be nonnegative');
  S := TStringBuilder.Create;
  try
    S.Append('{"schemaVersion":1,"host":' + Quoted(HostID));
    S.Append(',"property":' + Quoted(PropertyName) + ',"path":[');
    for I := 0 to High(ComponentPath) do
    begin
      if I > 0 then S.Append(',');
      S.Append(Quoted(ComponentPath[I]));
    end;
    S.Append('],"state":' + Quoted(EventStates[Event.State]));
    S.Append(',"historyState":' + Quoted(EventStates[Event.HistoryState]));
    S.Append(',"assignments":[');
    for I := 0 to High(Event.Assignments) do
    begin
      if I > 0 then S.Append(',');
      A := Event.Assignments[I];
      S.Append('{"form":' + IntToStr(A.FormIndex) + ',"objectNode":' + IntToStr(A.ObjectNode) +
        ',"propertyNode":' + IntToStr(A.PropertyNode) + ',"scopeForm":' + IntToStr(A.ScopeFormIndex) +
        ',"source":' + SpanJson(A.Source) + ',"state":' + Quoted(EventStates[A.State]) +
        ',"handler":' + Quoted(A.HandlerName) + '}');
    end;
    S.Append('],"frames":[');
    for I := 0 to High(Event.FrameInstances) do
    begin
      if I > 0 then S.Append(',');
      F := Event.FrameInstances[I];
      S.Append('{"form":' + IntToStr(F.FormIndex) + ',"objectNode":' + IntToStr(F.ObjectNode) +
        ',"templateForm":' + IntToStr(F.TemplateFormIndex) + ',"pathIndex":' + IntToStr(F.PathIndex) +
        ',"source":' + SpanJson(F.Source) + '}');
    end;
    S.Append('],"binding":');
    B := Event.EffectiveBinding;
    if Event.State <> elAssigned then S.Append('null')
    else
    begin
      S.Append('{"state":' + Quoted(BindingStates[B.State]) + ',"handler":' + Quoted(B.HandlerName));
      if B.State = bsResolved then S.Append(',"codeRva":' + IntToStr(B.CodeRVA));
      ClassIndex := B.DeclaringClassIndex;
      MethodIndex := B.MethodIndex;
      if (ClassIndex >= 0) and (ClassIndex < Length(Analysis.Types.Classes)) then
      begin
        S.Append(',"declaringClass":' + Quoted(Analysis.Types.Classes[ClassIndex].Name));
        if (MethodIndex >= 0) and (MethodIndex < Length(Analysis.Types.Classes[ClassIndex].Methods)) then
          S.Append(',"methodSource":' + SpanJson(Analysis.Types.Classes[ClassIndex].Methods[MethodIndex].Entry));
      end;
      S.Append('}');
    end;
    if ReferencesLimited then S.Append(',"referencesLimited":true')
    else S.Append(',"referencesLimited":false');
    S.Append(',"references":[');
    ReferenceWritten := False;
    if (Event.State = elAssigned) and (B.State = bsResolved) then
      for C in Clues do
      begin
        if not (C.HasReference and C.HasHandler and (C.HandlerRVA = B.CodeRVA)) then Continue;
        Matches := False;
        for Link in C.BindingIndices do
          if Link = EventIndex then
          begin
            Matches := True;
            Break;
          end;
        if not Matches then Continue;
        if ReferenceWritten then S.Append(',');
        ReferenceWritten := True;
        S.Append('{"origin":' + Quoted(ClueSources[C.Origin]) + ',"name":' + Quoted(C.Name) +
          ',"module":' + Quoted(C.ModuleName) + ',"instructionRva":' + IntToStr(C.InstructionRVA) +
          ',"targetRva":' + IntToStr(C.TargetRVA) + ',"instruction":' + SpanJson(C.Instruction));
        if C.Origin = csPackageCall then
        begin
          Pkg := C.PackageSymbol.PackageIndex;
          S.Append(',"packageState":' + Quoted(PackageStates[C.PackageSymbol.State]) +
            ',"iatRva":' + IntToStr(C.PackageSymbol.IatRVA) +
            ',"iatSource":' + SpanJson(C.PackageSymbol.IatSlot) +
            ',"lookupSource":' + SpanJson(C.PackageSymbol.LookupSlot) +
            ',"thunk":' + SpanJson(C.Thunk) + ',"packageIndex":' + IntToStr(Pkg));
          if (Pkg >= 0) and (Pkg < Length(PackageIDs)) then
            S.Append(',"package":' + Quoted(PackageIDs[Pkg]));
          if C.PackageSymbol.State = psFileTarget then
            S.Append(',"exportRva":' + IntToStr(C.PackageSymbol.TargetRVA) +
              ',"exportSource":' + SpanJson(C.PackageSymbol.ExportSlot));
          if C.PackageSymbol.State = psForwarded then
            S.Append(',"forwarder":' + Quoted(C.PackageSymbol.Forwarder));
        end;
        S.Append('}');
      end;
    S.Append(']}');
    Result := S.ToString;
  finally
    S.Free;
  end;
end;

end.
