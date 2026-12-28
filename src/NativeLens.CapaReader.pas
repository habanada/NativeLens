// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.CapaReader;

// Reads the JSON that capa writes ("capa -j file"): the rules that matched, with their namespace and the ATT&CK and MBC ids. capa is not part of NativeLens (it is run
// from where the user installed it; see NativeLens.ExternalTool); this unit only reads what it said. Runs under FPC and Delphi.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TCapaRule = record
    Name: string;
    Namespace: string;
    // "T1055 Process Injection" and so on
    Attack: TArray<string>;
    Mbc: TArray<string>;
    // the virtual addresses where the rule matched (empty for a match of the whole file)
    Addresses: TArray<UInt64>;
  end;

// False when the text is not the JSON of capa. ARules holds every rule of the document that is not a library rule.
function ReadCapaJson(const AJson: string; out ARules: TArray<TCapaRule>; out AVersion: string): Boolean;
// The category of the hypothesis engine ("anti-analysis", "persistence") for a capa namespace ("anti-analysis/anti-vm/vm-detection"); '' for what says nothing about behaviour
// (compiler, library, linking).
function CapaCategory(const ANamespace: string): string;

implementation

uses
  {$IFDEF FPC}fpjson, jsonparser{$ELSE}System.JSON{$ENDIF};

function CapaCategory(const ANamespace: string): string;
var
  LFirst, LLower: string;
  P: Integer;
begin
  LLower := LowerCase(ANamespace);
  P := Pos('/', LLower);
  if P > 0 then
    LFirst := Copy(LLower, 1, P - 1)
  else
    LFirst := LLower;
  Result := '';
  if (LFirst = '') or (LFirst = 'compiler') or (LFirst = 'lib') or (LFirst = 'linking') or (LFirst = 'nursery') or (LFirst = 'targeting') or (LFirst = 'runtime') then
    Exit;
  if LFirst = 'communication' then Result := 'network'
  else if LFirst = 'load-code' then Result := 'loader'
  else if Pos('host-interaction/process/inject', LLower) = 1 then Result := 'injection'
  else if (Pos('host-interaction/process', LLower) = 1) or (Pos('host-interaction/cli', LLower) = 1) then Result := 'execution'
  else if (Pos('data-manipulation/encryption', LLower) = 1) or (Pos('data-manipulation/hashing', LLower) = 1) then Result := 'crypto'
  else if Pos('host-interaction/service', LLower) = 1 then Result := 'persistence'
  else if LFirst = 'host-interaction' then Result := 'host-interaction'
  else if LFirst = 'executable' then Result := 'structure'
  else Result := LFirst;
end;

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

function SpecList(const AList: TJSONData): TArray<string>;
var
  I, N: Integer;
  LItem: TJSONData;
  LId, LText: string;
begin
  Result := nil;
  N := ItemCount(AList);
  for I := 0 to N - 1 do
  begin
    LItem := ItemAt(AList, I);
    LId := AsText(Member(LItem, 'id'));
    LText := AsText(Member(LItem, 'technique'));
    if LText = '' then
      LText := AsText(Member(LItem, 'behavior'));
    if LText = '' then
      LText := AsText(Member(LItem, 'objective'));
    if LId <> '' then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Trim(LId + ' ' + LText);
    end;
  end;
end;

function ReadCapaJson(const AJson: string; out ARules: TArray<TCapaRule>; out AVersion: string): Boolean;
var
  LRoot, LRules, LRule, LMeta: TJSONData;
  I, J: Integer;
  LItem: TCapaRule;
  LLib: string;
  LMatches, LPlace: TJSONData;
  LValue: Int64;
begin
  ARules := nil;
  AVersion := '';
  Result := False;
  LRoot := ParseJson(AJson);
  if LRoot = nil then
    Exit;
  try
    LRules := Member(LRoot, 'rules');
    if PairCount(LRules) = 0 then
    begin
      // a document without a match is still a document of capa when it has the meta block
      Result := Member(LRoot, 'meta') <> nil;
      AVersion := AsText(Member(Member(LRoot, 'meta'), 'version'));
      Exit;
    end;
    AVersion := AsText(Member(Member(LRoot, 'meta'), 'version'));
    Result := True;
    for I := 0 to PairCount(LRules) - 1 do
    begin
      LRule := PairValue(LRules, I);
      LMeta := Member(LRule, 'meta');
      LLib := LowerCase(AsText(Member(LMeta, 'lib')));
      if LLib = 'true' then
        Continue;
      LItem.Name := AsText(Member(LMeta, 'name'));
      if LItem.Name = '' then
        LItem.Name := PairName(LRules, I);
      LItem.Namespace := AsText(Member(LMeta, 'namespace'));
      if Member(LMeta, 'att&ck') <> nil then
        LItem.Attack := SpecList(Member(LMeta, 'att&ck'))
      else
        LItem.Attack := SpecList(Member(LMeta, 'attack'));
      LItem.Mbc := SpecList(Member(LMeta, 'mbc'));
      // "matches": [ [ {"type": "absolute", "value": n}, {...} ], ... ]
      LItem.Addresses := nil;
      LMatches := Member(LRule, 'matches');
      for J := 0 to ItemCount(LMatches) - 1 do
      begin
        LPlace := ItemAt(ItemAt(LMatches, J), 0);
        if (AsText(Member(LPlace, 'type')) = 'absolute') and TryStrToInt64(AsText(Member(LPlace, 'value')), LValue) then
        begin
          SetLength(LItem.Addresses, Length(LItem.Addresses) + 1);
          LItem.Addresses[High(LItem.Addresses)] := UInt64(LValue);
        end;
      end;
      SetLength(ARules, Length(ARules) + 1);
      ARules[High(ARules)] := LItem;
    end;
  finally
    LRoot.Free;
  end;
end;

end.
