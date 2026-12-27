// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Tags;

// Comments and bookmarks of a file as JSON (schema nativelens-tags/1), to keep them, share them and load them
// into another version of the same file. Every item has the file offset and, when it lies in the image, the
// RVA: another build of the file is matched by RVA, the same file by offset.

interface

uses
  System.SysUtils;

const
  TagsSchema = 'nativelens-tags/1';

type
  TTagItem = record
    Offset: Int64;
    // -1 when the offset is not inside a section
    Rva: Int64;
    // the comment text or the name of the bookmark
    Text: string;
  end;

  TTagSet = record
    FileName: string;
    Sha256: string;
    Comments: TArray<TTagItem>;
    Bookmarks: TArray<TTagItem>;
  end;

function TagsToJson(const ATags: TTagSet): string;
function TagsFromJson(const AText: string; out ATags: TTagSet; out AError: string): Boolean;

implementation

uses
  System.Classes, System.JSON;

function ItemsToJson(const AItems: TArray<TTagItem>; const ATextName: string): TJSONArray;
var
  LItem: TTagItem;
  LObject: TJSONObject;
begin
  Result := TJSONArray.Create;
  for LItem in AItems do
  begin
    LObject := TJSONObject.Create;
    LObject.AddPair('offset', TJSONNumber.Create(LItem.Offset));
    if LItem.Rva >= 0 then
      LObject.AddPair('rva', TJSONNumber.Create(LItem.Rva));
    LObject.AddPair(ATextName, LItem.Text);
    Result.AddElement(LObject);
  end;
end;

// Delphi leaves control characters inside strings as they are, which is not valid JSON.
function Escaped(const AText: string): string;
var
  LBuilder: TStringBuilder;
  LChar: Char;
begin
  LBuilder := TStringBuilder.Create;
  try
    for LChar in AText do
      if (LChar < ' ') and (LChar <> #13) and (LChar <> #10) then
        LBuilder.Append('\u').Append(IntToHex(Ord(LChar), 4))
      else
        LBuilder.Append(LChar);
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

function TagsToJson(const ATags: TTagSet): string;
var
  LRoot: TJSONObject;
begin
  LRoot := TJSONObject.Create;
  try
    LRoot.AddPair('schema', TagsSchema);
    LRoot.AddPair('file', ATags.FileName);
    if ATags.Sha256 <> '' then
      LRoot.AddPair('sha256', ATags.Sha256);
    LRoot.AddPair('comments', ItemsToJson(ATags.Comments, 'text'));
    LRoot.AddPair('bookmarks', ItemsToJson(ATags.Bookmarks, 'name'));
    Result := Escaped(LRoot.Format(2));
  finally
    LRoot.Free;
  end;
end;

function ArrayOf(const AObject: TJSONObject; const AName: string): TJSONArray;
var
  LValue: TJSONValue;
begin
  Result := nil;
  LValue := AObject.GetValue(AName);
  if LValue is TJSONArray then
    Result := TJSONArray(LValue);
end;

function ReadItems(const AArray: TJSONArray; const ATextName: string): TArray<TTagItem>;
var
  I: Integer;
  LObject: TJSONObject;
  LItem: TTagItem;
  LOffset, LRva: Int64;
  LText: string;
begin
  Result := nil;
  if AArray = nil then
    Exit;
  for I := 0 to AArray.Count - 1 do
  begin
    if not (AArray.Items[I] is TJSONObject) then
      Continue;
    LObject := TJSONObject(AArray.Items[I]);
    if not LObject.TryGetValue<Int64>('offset', LOffset) or (LOffset < 0) then
      Continue;
    if not LObject.TryGetValue<Int64>('rva', LRva) then
      LRva := -1;
    if not LObject.TryGetValue<string>(ATextName, LText) then
      LText := '';
    LItem.Offset := LOffset;
    LItem.Rva := LRva;
    LItem.Text := LText;
    Result := Result + [LItem];
  end;
end;

function TagsFromJson(const AText: string; out ATags: TTagSet; out AError: string): Boolean;
var
  LValue: TJSONValue;
  LRoot: TJSONObject;
  LSchema: string;
begin
  Result := False;
  ATags := Default(TTagSet);
  AError := '';
  LValue := nil;
  try
    try
      LValue := TJSONObject.ParseJSONValue(AText);
    except
      LValue := nil;
    end;
    if not (LValue is TJSONObject) then
    begin
      AError := 'This is not a JSON file';
      Exit;
    end;
    LRoot := TJSONObject(LValue);
    if not LRoot.TryGetValue<string>('schema', LSchema) or not LSchema.StartsWith('nativelens-tags/') then
    begin
      AError := 'This JSON file is not a NativeLens tags file (schema nativelens-tags/1)';
      Exit;
    end;
    LRoot.TryGetValue<string>('file', ATags.FileName);
    LRoot.TryGetValue<string>('sha256', ATags.Sha256);
    ATags.Comments := ReadItems(ArrayOf(LRoot, 'comments'), 'text');
    ATags.Bookmarks := ReadItems(ArrayOf(LRoot, 'bookmarks'), 'name');
    Result := True;
  finally
    LValue.Free;
  end;
end;

end.
