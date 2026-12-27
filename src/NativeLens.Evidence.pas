// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Evidence;

// Findings that come from outside the static heuristic rules (scan results, ETW
// triggers, image comparisons), kept per process identity. The risk score of a
// process adds them to the rule findings. UI thread only.

interface

uses
  System.SysUtils, System.Math, System.Generics.Collections,
  NativeLens.Heuristics;

type
  TEvidenceAddedEvent = procedure(const AKey: string; const AFinding: THeuristicFinding) of object;

  TEvidenceStore = class
  private
    FItems: TObjectDictionary<string, TList<THeuristicFinding>>;
    FOnChanged: TProc;
    FOnAdded: TEvidenceAddedEvent;
  public
    constructor Create;
    destructor Destroy; override;
    // Adds a finding unless the same rule already recorded the same text.
    function Add(const AKey, ARuleId: string; const ASeverity: THeuristicSeverity;
      const AScore: Integer; const AText: string): Boolean;
    // Replaces all findings of one rule for a process (used when a newer scan supersedes an older one).
    procedure ClearRule(const AKey, ARuleId: string);
    function Findings(const AKey: string): TArray<THeuristicFinding>;
    function Score(const AKey: string): Integer;
    function Count: Integer;
    // Drops keys that are not in AAliveKeys.
    procedure Prune(const AAliveKeys: TDictionary<string, Boolean>);
    procedure Clear;
    property OnChanged: TProc read FOnChanged write FOnChanged;
    // Fired for every newly recorded finding (key, finding).
    property OnAdded: TEvidenceAddedEvent read FOnAdded write FOnAdded;
  end;

function EvidenceStore: TEvidenceStore;
function MakeEvidenceKey(const AProcessId: NativeUInt; const ACreateTime: Int64): string;

implementation

const
  MaxPerKey = 40;

var
  GStore: TEvidenceStore;

function EvidenceStore: TEvidenceStore;
begin
  if GStore = nil then
    GStore := TEvidenceStore.Create;
  Result := GStore;
end;

function MakeEvidenceKey(const AProcessId: NativeUInt; const ACreateTime: Int64): string;
begin
  Result := UIntToStr(AProcessId) + ':' + IntToStr(ACreateTime);
end;

constructor TEvidenceStore.Create;
begin
  inherited Create;
  FItems := TObjectDictionary<string, TList<THeuristicFinding>>.Create([doOwnsValues]);
end;

destructor TEvidenceStore.Destroy;
begin
  FItems.Free;
  inherited;
end;

function TEvidenceStore.Add(const AKey, ARuleId: string; const ASeverity: THeuristicSeverity;
  const AScore: Integer; const AText: string): Boolean;
var
  LList: TList<THeuristicFinding>;
  LFinding: THeuristicFinding;
  I: Integer;
begin
  if not FItems.TryGetValue(AKey, LList) then
  begin
    LList := TList<THeuristicFinding>.Create;
    FItems.Add(AKey, LList);
  end;
  for I := 0 to LList.Count - 1 do
    if (LList[I].RuleId = ARuleId) and (LList[I].Text = AText) then
      Exit(False);
  if LList.Count >= MaxPerKey then
    LList.Delete(0);
  LFinding.RuleId := ARuleId;
  LFinding.Severity := ASeverity;
  LFinding.Score := AScore;
  LFinding.Text := AText;
  LList.Add(LFinding);
  Result := True;
  if Assigned(FOnAdded) then
    FOnAdded(AKey, LFinding);
  if Assigned(FOnChanged) then
    FOnChanged();
end;

procedure TEvidenceStore.ClearRule(const AKey, ARuleId: string);
var
  LList: TList<THeuristicFinding>;
  I: Integer;
begin
  if not FItems.TryGetValue(AKey, LList) then
    Exit;
  for I := LList.Count - 1 downto 0 do
    if LList[I].RuleId = ARuleId then
      LList.Delete(I);
end;

function TEvidenceStore.Findings(const AKey: string): TArray<THeuristicFinding>;
var
  LList: TList<THeuristicFinding>;
begin
  if FItems.TryGetValue(AKey, LList) then
    Result := LList.ToArray
  else
    Result := nil;
end;

// Rules count once even when they fired several times, so repeated ETW events do
// not inflate the score.
function TEvidenceStore.Score(const AKey: string): Integer;
var
  LList: TList<THeuristicFinding>;
  LBest: TDictionary<string, Integer>;
  LFinding: THeuristicFinding;
  LValue: Integer;
begin
  Result := 0;
  if not FItems.TryGetValue(AKey, LList) then
    Exit;
  LBest := TDictionary<string, Integer>.Create;
  try
    for LFinding in LList do
      if (not LBest.TryGetValue(LFinding.RuleId, LValue)) or (LFinding.Score > LValue) then
        LBest.AddOrSetValue(LFinding.RuleId, LFinding.Score);
    for LValue in LBest.Values do
      Inc(Result, LValue);
  finally
    LBest.Free;
  end;
  Result := Min(Result, 100);
end;

function TEvidenceStore.Count: Integer;
begin
  Result := FItems.Count;
end;

procedure TEvidenceStore.Prune(const AAliveKeys: TDictionary<string, Boolean>);
var
  LKey: string;
begin
  for LKey in FItems.Keys.ToArray do
    if not AAliveKeys.ContainsKey(LKey) then
      FItems.Remove(LKey);
end;

procedure TEvidenceStore.Clear;
begin
  FItems.Clear;
end;

initialization

finalization
  GStore.Free;

end.
