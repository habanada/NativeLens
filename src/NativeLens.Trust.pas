// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Trust;

// Files and signers the user has marked as trusted. Trust lowers the score of the
// static rules for that image; evidence from scans, ETW and image comparison is
// never reduced, because a trusted file can still be hollowed or injected.

interface

uses
  System.SysUtils, System.Classes, System.StrUtils, System.Generics.Collections;

type
  TTrustKind = (tkSha256, tkSigner);

  TTrustEntry = record
    Kind: TTrustKind;
    Value: string;
    Note: string;
  end;

  TTrustStore = class
  private
    FEntries: TList<TTrustEntry>;
    function FindIndex(const AKind: TTrustKind; const AValue: string): Integer;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Load;
    procedure Save;
    function Add(const AKind: TTrustKind; const AValue, ANote: string): Boolean;
    procedure Remove(const AKind: TTrustKind; const AValue: string);
    function Contains(const AKind: TTrustKind; const AValue: string): Boolean;
    // A signer only counts when the signature itself verified.
    function IsTrusted(const ASha256, ASigner, AVerdict: string): Boolean;
    function Count: Integer;
    function Entry(const AIndex: Integer): TTrustEntry;
  end;

function TrustStore: TTrustStore;
function TrustFileName: string;

implementation

uses
  System.IOUtils, NativeLens.Config;

var
  GStore: TTrustStore;

function TrustFileName: string;
begin
  Result := TPath.Combine(DataFolder,
    'trust.txt');
end;

function TrustStore: TTrustStore;
begin
  if GStore = nil then
  begin
    GStore := TTrustStore.Create;
    GStore.Load;
  end;
  Result := GStore;
end;

constructor TTrustStore.Create;
begin
  inherited Create;
  FEntries := TList<TTrustEntry>.Create;
end;

destructor TTrustStore.Destroy;
begin
  FEntries.Free;
  inherited;
end;

function TTrustStore.FindIndex(const AKind: TTrustKind; const AValue: string): Integer;
var
  I: Integer;
begin
  for I := 0 to FEntries.Count - 1 do
    if (FEntries[I].Kind = AKind) and SameText(FEntries[I].Value, AValue) then
      Exit(I);
  Result := -1;
end;

// One entry per line: kind|value|note
procedure TTrustStore.Load;
var
  LLines: TStringList;
  LParts: TArray<string>;
  LEntry: TTrustEntry;
  I: Integer;
begin
  FEntries.Clear;
  if not FileExists(TrustFileName) then
    Exit;
  LLines := TStringList.Create;
  try
    try
      LLines.LoadFromFile(TrustFileName, TEncoding.UTF8);
    except
      Exit;
    end;
    for I := 0 to LLines.Count - 1 do
    begin
      LParts := LLines[I].Split(['|']);
      if Length(LParts) < 2 then
        Continue;
      if LParts[0] = 'sha256' then
        LEntry.Kind := tkSha256
      else if LParts[0] = 'signer' then
        LEntry.Kind := tkSigner
      else
        Continue;
      LEntry.Value := LParts[1];
      if Length(LParts) > 2 then
        LEntry.Note := LParts[2]
      else
        LEntry.Note := '';
      FEntries.Add(LEntry);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTrustStore.Save;
var
  LLines: TStringList;
  LEntry: TTrustEntry;
begin
  LLines := TStringList.Create;
  try
    for LEntry in FEntries do
      LLines.Add(IfThen(LEntry.Kind = tkSha256, 'sha256', 'signer') + '|' + LEntry.Value + '|' +
        StringReplace(LEntry.Note, '|', '/', [rfReplaceAll]));
    try
      ForceDirectories(ExtractFilePath(TrustFileName));
      LLines.SaveToFile(TrustFileName, TEncoding.UTF8);
    except
      // Trust is a convenience; a read-only profile must not stop the program.
    end;
  finally
    LLines.Free;
  end;
end;

function TTrustStore.Add(const AKind: TTrustKind; const AValue, ANote: string): Boolean;
var
  LEntry: TTrustEntry;
begin
  Result := (AValue <> '') and (FindIndex(AKind, AValue) < 0);
  if not Result then
    Exit;
  LEntry.Kind := AKind;
  LEntry.Value := AValue;
  LEntry.Note := ANote;
  FEntries.Add(LEntry);
  Save;
end;

procedure TTrustStore.Remove(const AKind: TTrustKind; const AValue: string);
var
  LIndex: Integer;
begin
  LIndex := FindIndex(AKind, AValue);
  if LIndex >= 0 then
  begin
    FEntries.Delete(LIndex);
    Save;
  end;
end;

function TTrustStore.Contains(const AKind: TTrustKind; const AValue: string): Boolean;
begin
  Result := (AValue <> '') and (FindIndex(AKind, AValue) >= 0);
end;

function TTrustStore.IsTrusted(const ASha256, ASigner, AVerdict: string): Boolean;
begin
  Result := Contains(tkSha256, ASha256) or
    ((ASigner <> '') and SameText(AVerdict, 'Trusted') and Contains(tkSigner, ASigner));
end;

function TTrustStore.Count: Integer;
begin
  Result := FEntries.Count;
end;

function TTrustStore.Entry(const AIndex: Integer): TTrustEntry;
begin
  Result := FEntries[AIndex];
end;

initialization

finalization
  GStore.Free;

end.
