// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.ExifToolReader;

// Reads the JSON that ExifTool writes ("exiftool -j -G file"): the metadata tags of a file (author, program, times, camera, GPS, ...). ExifTool of Phil Harvey (Perl Artistic
// License or GPL) is not part of NativeLens (it is run from where the user installed it; see NativeLens.ExternalTool); this unit only reads what it said. Runs under FPC and
// Delphi.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TExifTag = record
    Group: string;
    Name: string;
    Value: string;
  end;

// False when the text is not the JSON of ExifTool. ATags holds the tags without what is about the copy on the disk of the analyst (group "System", "SourceFile", the name,
// folder, times and rights of the file in the group "File") and without the group "ExifTool" (its own messages).
function ReadExifToolJson(const AJson: string; out ATags: TArray<TExifTag>): Boolean;

// One text for a person and for the step ioc: "Group:Name: value" one tag a line
function ExifToolText(const ATags: TArray<TExifTag>): string;

implementation

uses
  {$IFDEF FPC}fpjson, jsonparser{$ELSE}System.JSON{$ENDIF};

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

function ReadExifToolJson(const AJson: string; out ATags: TArray<TExifTag>): Boolean;
var
  LRoot, LObject, LValue: TJSONData;
  I, J, N: Integer;
  LKey, LText: string;
  LTag: TExifTag;
  P: Integer;
begin
  ATags := nil;
  Result := False;
  LRoot := ParseJson(AJson);
  if LRoot = nil then
    Exit;
  try
    LObject := nil;
    if ItemCount(LRoot) > 0 then
      LObject := ItemAt(LRoot, 0);
    if (LObject = nil) or (PairCount(LObject) = 0) then
      Exit;
    // every file has "SourceFile"
    if Member(LObject, 'SourceFile') = nil then
      Exit;
    Result := True;
    for I := 0 to PairCount(LObject) - 1 do
    begin
      LKey := PairName(LObject, I);
      LValue := PairValue(LObject, I);
      if (LKey = 'SourceFile') or (Pos('System:', LKey) = 1) or (Pos('ExifTool:', LKey) = 1) or (LKey = 'File:FileName') or (LKey = 'File:Directory') or
         (LKey = 'File:FileModifyDate') or (LKey = 'File:FileAccessDate') or (LKey = 'File:FileCreateDate') or (LKey = 'File:FilePermissions') then
        Continue;
      LText := AsText(LValue);
      if LText = '' then
      begin
        N := ItemCount(LValue);
        for J := 0 to N - 1 do
        begin
          if J > 0 then
            LText := LText + ', ';
          LText := LText + AsText(ItemAt(LValue, J));
        end;
      end;
      if LText = '' then
        Continue;
      P := Pos(':', LKey);
      if P > 0 then
      begin
        LTag.Group := Copy(LKey, 1, P - 1);
        LTag.Name := Copy(LKey, P + 1, MaxInt);
      end
      else
      begin
        LTag.Group := '';
        LTag.Name := LKey;
      end;
      LTag.Value := LText;
      SetLength(ATags, Length(ATags) + 1);
      ATags[High(ATags)] := LTag;
      if Length(ATags) >= 1500 then
        Break;
    end;
  finally
    LRoot.Free;
  end;
end;

function ExifToolText(const ATags: TArray<TExifTag>): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(ATags) do
  begin
    if Result = '' then
      Result := '# metadata of the file (ExifTool)' + sLineBreak;
    Result := Result + ATags[I].Group + ':' + ATags[I].Name + ': ' + Copy(ATags[I].Value, 1, 500) + sLineBreak;
  end;
end;

end.
