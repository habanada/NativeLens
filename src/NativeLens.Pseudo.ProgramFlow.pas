// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.ProgramFlow;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Flow;

type
  TProgramFlow = class
  private
    FSource: TFlowRoutineSource;
    FIncludeTypes: Boolean;
    FEntries: TStringList;
    FDepth, FNodes, FWork, FDeferred, FRoutineWork, FValidCount: Integer;
    FRoutineBudget: Boolean;
  public
    constructor Create(const ASource: TFlowRoutineSource; const AIncludeTypes: Boolean = False);
    destructor Destroy; override;
    function Lookup(const AAddress: UInt64; const AIs64: Boolean; out ASummary: TFlowCallSummary): Boolean;
    // a new routine of the caller is lifted: its own budget of summaries starts (see MaxRoutineWork)
    procedure BeginRoutine;
  end;

implementation

const
  MaxSummaries = 4096;
  // The summaries that all call sites of ONE routine of the caller may compute together. A summary that a limit refused is not kept (it may succeed from a shallower place), so a routine
  // with hundreds of calls into a large call graph computed them again and again: 1363 routines of Stealc took minutes instead of seconds.
  MaxRoutineWork = 48;
  MaxDepth = 8;
  // how often a refused summary is computed again (see TSummaryEntry)
  MaxRetries = 3;
  MaxCachedNodes = 100000;

type
  TSummaryEntry = class
  public
    Valid: Boolean;
    // a summary that a limit refused (a callee was deferred): it is tried again only from a place with fewer calls above it (lookup depth below this number); -1: not refused
    RetryBelow: Integer;
    // ... or when more summaries are cached than when it was refused, but at most MaxRetries times
    RetryEpoch, Retries: Integer;
    Summary: TFlowCallSummary;
  end;

constructor TProgramFlow.Create(const ASource: TFlowRoutineSource; const AIncludeTypes: Boolean);
begin
  inherited Create;
  FSource := ASource;
  FIncludeTypes := AIncludeTypes;
  FEntries := TStringList.Create;
  FEntries.Sorted := True;
end;

destructor TProgramFlow.Destroy;
var
  I: Integer;
begin
  if FEntries <> nil then
    for I := 0 to FEntries.Count - 1 do FEntries.Objects[I].Free;
  FEntries.Free;
  inherited;
end;

procedure TProgramFlow.BeginRoutine;
begin
  // the budget counts only for callers that announce their routines
  FRoutineBudget := True;
  FRoutineWork := 0;
end;

function TProgramFlow.Lookup(const AAddress: UInt64; const AIs64: Boolean; out ASummary: TFlowCallSummary): Boolean;
var
  LKey: string;
  LEntry: TSummaryEntry;
  LInsns: TAsmInsns;
  LEnd: UInt64;
  LCfg: TCfg;
  LFlow: TScalarFlow;
  I, LDeferredAtEntry, LRetries: Integer;
begin
  Result := False;
  LRetries := 0;
  ASummary := Default(TFlowCallSummary);
  LKey := IntToHex(AAddress, 16) + IntToStr(Ord(AIs64));
  I := FEntries.IndexOf(LKey);
  if I >= 0 then
  begin
    LEntry := TSummaryEntry(FEntries.Objects[I]);
    if LEntry.Valid then ASummary := LEntry.Summary;
    if LEntry.Valid or (LEntry.RetryBelow < 0) or (LEntry.Retries >= MaxRetries) or ((FDepth >= LEntry.RetryBelow) and (FValidCount <= LEntry.RetryEpoch)) then
      Exit(LEntry.Valid);
    // refused before from a deeper place, or before its callees were cached: tried again
    LRetries := LEntry.Retries + 1;
    FEntries.Delete(I);
    LEntry.Free;
  end;
  if FDepth = 0 then
  begin
    FWork := 0;
    FDeferred := 0;
  end;
  if not Assigned(FSource) then Exit;
  if (FDepth >= MaxDepth) or (FWork >= MaxSummaries) or (FEntries.Count >= MaxSummaries) or (FNodes >= MaxCachedNodes) then
  begin
    Inc(FDeferred);
    Exit;
  end;
  if FRoutineBudget and (FRoutineWork >= MaxRoutineWork) then
  begin
    Inc(FDeferred);
    Exit;
  end;
  LDeferredAtEntry := FDeferred;
  Inc(FWork);
  Inc(FRoutineWork);
  LEntry := TSummaryEntry.Create;
  LEntry.RetryBelow := -1;
  LEntry.Retries := LRetries;
  try
    FEntries.AddObject(LKey, LEntry);
  except
    LEntry.Free;
    raise;
  end;
  Inc(FDepth);
  try
    if not FSource(AAddress, AIs64, LInsns, LEnd) or (Length(LInsns) = 0) or (Length(LInsns) > 128) or
      (LEnd <= AAddress) or (LInsns[0].Address <> AAddress) then Exit;
    for I := 1 to High(LInsns) do
      if LInsns[I].Address <= LInsns[I - 1].Address then Exit;
    LCfg := TCfg.Create(LInsns, AAddress, LEnd, AIs64);
    try
      LFlow := TScalarFlow.Create(LCfg, False, 4000, 32000, Lookup);
      try
        if not LFlow.TryCallSummary(ASummary, FIncludeTypes) then Exit;
        if Length(ASummary.Nodes) > MaxCachedNodes - FNodes then
        begin
          ASummary := Default(TFlowCallSummary);
          Exit;
        end;
        LEntry.Summary := ASummary;
        Inc(FNodes, Length(ASummary.Nodes));
        LEntry.Valid := True;
        Inc(FValidCount);
        Result := True;
      finally
        LFlow.Free;
      end;
    finally
      LCfg.Free;
    end;
  finally
    Dec(FDepth);
    // refused because a limit was reached below it: kept, and tried again only from a shallower place (it was deleted and computed again at every call site: Stealc 1363 routines took minutes)
    if not LEntry.Valid and (FDeferred <> LDeferredAtEntry) then
    begin
      LEntry.RetryBelow := FDepth;
      LEntry.RetryEpoch := FValidCount;
    end;
  end;
end;

end.
