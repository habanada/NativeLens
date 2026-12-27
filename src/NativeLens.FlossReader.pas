// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.FlossReader;

// Reads the JSON that FLOSS writes ("floss file -j"): the texts that a program builds or decrypts when it runs (decoded strings, stack strings, tight strings). FLOSS of Mandiant
// (Apache 2.0) is not part of NativeLens (it is run from where the user installed it; see NativeLens.ExternalTool); this unit only reads what it said. Runs under FPC and Delphi.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TFlossString = record
    Text: string;
    Kind: string;        // 'decoded', 'stack' or 'tight'
    Encoding: string;    // 'ASCII' or 'UTF-16LE'
  end;

// False when the text is not the JSON of FLOSS. AStrings holds the texts without doubles (same text and kind), AVersion the version of FLOSS when it says one.
// ALanguageCount: how many strings of a Go or Rust program FLOSS found (they are not listed here: there are thousands and they are plain texts).
function ReadFlossJson(const AJson: string; out AStrings: TArray<TFlossString>; out AVersion: string; out ALanguageCount: Integer): Boolean;

// One text for a person (and for the step ioc): the kind in front, one string a line.
function FlossText(const AStrings: TArray<TFlossString>): string;

implementation

uses
  {$IFDEF FPC}fpjson, jsonparser, Classes{$ELSE}System.JSON, System.Classes{$ENDIF};

{$IFDEF FPC}
function Member(const AObject: TJSONData; const AName: string): TJSONData;
begin
  Result := nil;
  if (AObject <> nil) and (AObject.JSONType = jtObject) then
    Result := TJSONObject(AObject).Find(AName);
end;

function AsText(const AValue: TJSONData): string;
begin
  Result := '';
  if (AValue <> nil) and (AValue.JSONType in [jtString, jtNumber, jtBoolean]) then
    Result := AValue.AsString;
end;

function ItemCount(const AArray: TJSONData): Integer;
begin
  Result := 0;
  if (AArray <> nil) and (AArray.JSONType = jtArray) then
    Result := TJSONArray(AArray).Count;
end;

function ItemAt(const AArray: TJSONData; const AIndex: Integer): TJSONData;
begin
  Result := TJSONArray(AArray).Items[AIndex];
end;

function PairCount(const AObject: TJSONData): Integer;
begin
  Result := 0;
  if (AObject <> nil) and (AObject.JSONType = jtObject) then
    Result := TJSONObject(AObject).Count;
end;

function PairName(const AObject: TJSONData; const AIndex: Integer): string;
begin
  Result := TJSONObject(AObject).Names[AIndex];
end;

function PairValue(const AObject: TJSONData; const AIndex: Integer): TJSONData;
begin
  Result := TJSONObject(AObject).Items[AIndex];
end;

function ParseJson(const AText: string): TJSONData;
begin
  try
    Result := GetJSON(AText);
  except
    Result := nil;
  end;
end;
{$ELSE}
type
  TJSONData = TJSONValue;

function Member(const AObject: TJSONData; const AName: string): TJSONData;
begin
  Result := nil;
  if AObject is TJSONObject then
    Result := TJSONObject(AObject).GetValue(AName);
end;

function AsText(const AValue: TJSONData): string;
begin
  Result := '';
  if (AValue is TJSONString) or (AValue is TJSONNumber) or (AValue is TJSONBool) then
    Result := AValue.Value;
end;

function ItemCount(const AArray: TJSONData): Integer;
begin
  Result := 0;
  if AArray is TJSONArray then
    Result := TJSONArray(AArray).Count;
end;

function ItemAt(const AArray: TJSONData; const AIndex: Integer): TJSONData;
begin
  Result := TJSONArray(AArray).Items[AIndex];
end;

function PairCount(const AObject: TJSONData): Integer;
begin
  Result := 0;
  if AObject is TJSONObject then
    Result := TJSONObject(AObject).Count;
end;

function PairName(const AObject: TJSONData; const AIndex: Integer): string;
begin
  Result := TJSONObject(AObject).Pairs[AIndex].JsonString.Value;
end;

function PairValue(const AObject: TJSONData; const AIndex: Integer): TJSONData;
begin
  Result := TJSONObject(AObject).Pairs[AIndex].JsonValue;
end;

function ParseJson(const AText: string): TJSONData;
begin
  try
    Result := TJSONObject.ParseJSONValue(AText);
  except
    Result := nil;
  end;
end;
{$ENDIF}

function ReadFlossJson(const AJson: string; out AStrings: TArray<TFlossString>; out AVersion: string; out ALanguageCount: Integer): Boolean;
const
  Kinds: array[0..2] of string = ('decoded', 'stack', 'tight');
  Names: array[0..2] of string = ('decoded_strings', 'stack_strings', 'tight_strings');
var
  LRoot, LStrings, LList, LItem: TJSONData;
  LSeen: TStringList;
  K, I: Integer;
  LText: string;
  LString: TFlossString;
begin
  AStrings := nil;
  AVersion := '';
  ALanguageCount := 0;
  Result := False;
  LRoot := ParseJson(AJson);
  if LRoot = nil then
    Exit;
  try
    LStrings := Member(LRoot, 'strings');
    if LStrings = nil then
      Exit;
    Result := True;
    AVersion := AsText(Member(Member(LRoot, 'metadata'), 'version'));
    ALanguageCount := ItemCount(Member(LStrings, 'language_strings'));
    LSeen := TStringList.Create;
    try
      LSeen.Sorted := True;
      LSeen.Duplicates := dupIgnore;
      for K := 0 to 2 do
      begin
        LList := Member(LStrings, Names[K]);
        for I := 0 to ItemCount(LList) - 1 do
        begin
          LItem := ItemAt(LList, I);
          LText := AsText(Member(LItem, 'string'));
          if (LText = '') or (LSeen.IndexOf(Kinds[K] + #1 + LText) >= 0) then
            Continue;
          LSeen.Add(Kinds[K] + #1 + LText);
          LString.Text := LText;
          LString.Kind := Kinds[K];
          LString.Encoding := AsText(Member(LItem, 'encoding'));
          SetLength(AStrings, Length(AStrings) + 1);
          AStrings[High(AStrings)] := LString;
        end;
      end;
    finally
      LSeen.Free;
    end;
  finally
    LRoot.Free;
  end;
end;

function FlossText(const AStrings: TArray<TFlossString>): string;
const
  Kinds: array[0..2] of string = ('decoded', 'stack', 'tight');
var
  K, I: Integer;
begin
  Result := '';
  for K := 0 to 2 do
    for I := 0 to High(AStrings) do
      if AStrings[I].Kind = Kinds[K] then
      begin
        if Result = '' then
          Result := '# strings that the program builds or decrypts when it runs (FLOSS)' + sLineBreak;
        Result := Result + Kinds[K] + ': ' + AStrings[I].Text + sLineBreak;
      end;
end;

end.
