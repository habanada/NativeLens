// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Snapshot;

// A baseline of the programs that were running: name, path, hash, signer. Comparing
// a later state with it shows what is new and what changed on disk.

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections;

type
  TSnapshotEntry = record
    Name: string;
    Path: string;
    Sha256: string;
    Signer: string;
  end;

  TSnapshotDifferenceKind = (sdNew, sdChanged);

  TSnapshotDifference = record
    Kind: TSnapshotDifferenceKind;
    Entry: TSnapshotEntry;
    Text: string;
  end;

procedure SaveSnapshot(const AFileName: string; const AEntries: TArray<TSnapshotEntry>);
function LoadSnapshot(const AFileName: string; out AEntries: TArray<TSnapshotEntry>): Boolean;
// Entries of the current state that are not in the baseline (same path) or whose
// hash differs from the baseline's hash for that path.
function CompareSnapshot(const ABaseline, ACurrent: TArray<TSnapshotEntry>): TArray<TSnapshotDifference>;

implementation

procedure SaveSnapshot(const AFileName: string; const AEntries: TArray<TSnapshotEntry>);
var
  LLines: TStringList;
  LEntry: TSnapshotEntry;
begin
  LLines := TStringList.Create;
  try
    LLines.Add('# NativeLens baseline: name<TAB>path<TAB>sha256<TAB>signer');
    for LEntry in AEntries do
      LLines.Add(LEntry.Name + #9 + LEntry.Path + #9 + LEntry.Sha256 + #9 + LEntry.Signer);
    LLines.SaveToFile(AFileName, TEncoding.UTF8);
  finally
    LLines.Free;
  end;
end;

function LoadSnapshot(const AFileName: string; out AEntries: TArray<TSnapshotEntry>): Boolean;
var
  LLines: TStringList;
  LList: TList<TSnapshotEntry>;
  LParts: TArray<string>;
  LEntry: TSnapshotEntry;
  I: Integer;
begin
  AEntries := nil;
  Result := False;
  if not FileExists(AFileName) then
    Exit;
  LLines := TStringList.Create;
  LList := TList<TSnapshotEntry>.Create;
  try
    try
      LLines.LoadFromFile(AFileName, TEncoding.UTF8);
    except
      Exit;
    end;
    for I := 0 to LLines.Count - 1 do
    begin
      if (LLines[I] = '') or (LLines[I][1] = '#') then
        Continue;
      LParts := LLines[I].Split([#9]);
      if Length(LParts) < 2 then
        Continue;
      LEntry.Name := LParts[0];
      LEntry.Path := LParts[1];
      if Length(LParts) > 2 then LEntry.Sha256 := LParts[2] else LEntry.Sha256 := '';
      if Length(LParts) > 3 then LEntry.Signer := LParts[3] else LEntry.Signer := '';
      LList.Add(LEntry);
    end;
    AEntries := LList.ToArray;
    Result := True;
  finally
    LList.Free;
    LLines.Free;
  end;
end;

function CompareSnapshot(const ABaseline, ACurrent: TArray<TSnapshotEntry>): TArray<TSnapshotDifference>;
var
  LHashes: TDictionary<string, string>;
  LList: TList<TSnapshotDifference>;
  LSeen: TDictionary<string, Boolean>;
  LEntry: TSnapshotEntry;
  LDiff: TSnapshotDifference;
  LKey, LOld: string;
begin
  LHashes := TDictionary<string, string>.Create;
  LList := TList<TSnapshotDifference>.Create;
  LSeen := TDictionary<string, Boolean>.Create;
  try
    for LEntry in ABaseline do
      LHashes.AddOrSetValue(LowerCase(LEntry.Path), LEntry.Sha256);
    for LEntry in ACurrent do
    begin
      LKey := LowerCase(LEntry.Path);
      if (LKey = '') or LSeen.ContainsKey(LKey) then
        Continue;
      LSeen.Add(LKey, True);
      LDiff.Entry := LEntry;
      if not LHashes.TryGetValue(LKey, LOld) then
      begin
        LDiff.Kind := sdNew;
        LDiff.Text := Format('Not in the baseline: %s', [LEntry.Path]);
        LList.Add(LDiff);
      end
      else if (LOld <> '') and (LEntry.Sha256 <> '') and not SameText(LOld, LEntry.Sha256) then
      begin
        LDiff.Kind := sdChanged;
        LDiff.Text := Format('Changed since the baseline: %s (hash %s, was %s)',
          [LEntry.Path, Copy(LEntry.Sha256, 1, 12), Copy(LOld, 1, 12)]);
        LList.Add(LDiff);
      end;
    end;
    Result := LList.ToArray;
  finally
    LSeen.Free;
    LList.Free;
    LHashes.Free;
  end;
end;

end.
