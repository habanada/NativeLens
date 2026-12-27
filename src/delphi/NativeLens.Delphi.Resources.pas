// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Resources;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image;

type
  TDelphiIssue = record
    Kind: TDelphiIssueKind;
    Offset: NativeInt;
    Context, Detail: string;
    class function FromError(const AContext: string; E: EDelphiRead): TDelphiIssue; static;
  end;

  TDelphiResourceKey = record
    Named: Boolean;
    ID: Cardinal;
    Name: string;
  end;

  TDelphiResource = record
    ResourceType, Name, Language: TDelphiResourceKey;
    EntryOffset: NativeInt;
    RVA, CodePage: Cardinal;
    Data: TDelphiSpan;
  end;

  TDelphiResourceCatalog = record
    Entries: TArray<TDelphiResource>;
    Issues: TArray<TDelphiIssue>;
  end;

  TDelphiPackageEntry = record
    Name: TDelphiSpan;
    Offset: NativeInt;
    Flags, Hash: Byte;
  end;

  TDelphiPackageInfo = record
    Flags: Cardinal;
    RequiredPackages, Units: TArray<TDelphiPackageEntry>;
    TrailingBytes: TDelphiSpan;
  end;

  TDelphiStringBlock = record
    FirstID: Cardinal;
    Values: array[0..15] of TDelphiSpan;
    TrailingBytes: TDelphiSpan;
  end;

function ReadDelphiStringBlock(const Bytes: TBytes; const Resource: TDelphiResource): TDelphiStringBlock;
function ReadDelphiResources(Image: TDelphiImage; MaxEntries, MaxIssues: Integer): TDelphiResourceCatalog;
function ReadPackageInfo(const Bytes: TBytes; Data: TDelphiSpan; MaxEntries: Integer): TDelphiPackageInfo;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function ReadDelphiStringBlock(const Bytes: TBytes; const Resource: TDelphiResource): TDelphiStringBlock;
var
  Cursor: TDelphiCursor;
  I, Chars: Integer;
begin
  if Resource.ResourceType.Named or (Resource.ResourceType.ID <> 6) or
    Resource.Name.Named or (Resource.Name.ID = 0) or (Resource.Name.ID > $10000000) then
    raise EDelphiRead.CreateAt(diUnsupported, Resource.EntryOffset, 'Expected numeric RT_STRING block');
  Result.FirstID := (Resource.Name.ID - 1) shl 4;
  Cursor := TDelphiCursor.Open(Bytes, Resource.Data);
  for I := 0 to 15 do
  begin
    Chars := Cursor.U16;
    Result.Values[I] := Cursor.Take(Chars * 2);
  end;
  Result.TrailingBytes := Cursor.Take(Cursor.Remaining);
end;

class function TDelphiIssue.FromError(const AContext: string; E: EDelphiRead): TDelphiIssue;
begin
  Result.Kind := E.Kind;
  Result.Offset := E.Offset;
  Result.Context := AContext;
  Result.Detail := E.Message;
end;

function ReadDelphiResources(Image: TDelphiImage; MaxEntries, MaxIssues: Integer): TDelphiResourceCatalog;
const
  HighBit = Cardinal($80000000);
  OffsetMask = Cardinal($7FFFFFFF);
var
  Region: TDelphiSpan;
  Path: array[0..2] of TDelphiResourceKey;
  Ancestors: array[0..2] of Cardinal;
  Visited: Integer;
  Stopped: Boolean;
  Entries: TList<TDelphiResource>;
  Issues: TList<TDelphiIssue>;
  Bytes: TBytes;

  procedure Note(E: EDelphiRead);
  begin
    if Issues.Count < MaxIssues then
      Issues.Add(TDelphiIssue.FromError('PE resources', E))
    else
      Issues[MaxIssues - 1] := TDelphiIssue.FromError('PE resources', E);
  end;

  function Relative(RelativeOffset: Cardinal; Count: NativeInt): TDelphiCursor;
  begin
    if (UInt64(RelativeOffset) > UInt64(Region.Size)) or
      not Fits(NativeInt(RelativeOffset), Count, Region.Size) then
      raise EDelphiRead.CreateAt(diTruncated, Region.Offset, 'Resource-relative range outside directory');
    Result := TDelphiCursor.Open(Bytes, TDelphiSpan.At(Region.Offset + NativeInt(RelativeOffset), Count));
  end;

  function DecodeKey(Raw: Cardinal): TDelphiResourceKey;
  var
    C: TDelphiCursor;
    Off: Cardinal;
    Chars: Integer;
  begin
    Result := Default(TDelphiResourceKey);
    Result.Named := (Raw and HighBit) <> 0;
    if not Result.Named then
    begin
      Result.ID := Raw;
      Exit;
    end;
    Off := Raw and OffsetMask;
    C := Relative(Off, 2);
    Chars := C.U16;
    if Chars > 4096 then
      raise EDelphiRead.CreateAt(diLimit, C.Position - 2, 'Resource name too long');
    C := Relative(Off + 2, Chars * 2);
    Result.Name := Utf16Text(Bytes, C.Take(Chars * 2));
  end;

  procedure Walk(Off: Cardinal; Depth: Integer);
  var
    Dir, Row, Leaf: TDelphiCursor;
    Count, NamedCount, I, A: Integer;
    RawKey, Target, Size: Cardinal;
    Item: TDelphiResource;
  begin
    for A := 0 to Depth - 1 do
      if Ancestors[A] = Off then
        raise EDelphiRead.CreateAt(diMalformed, Region.Offset + Off, 'Resource directory cycle');
    Ancestors[Depth] := Off;
    Dir := Relative(Off, 16);
    Dir.Take(12);
    NamedCount := Dir.U16;
    Count := NamedCount + Dir.U16;
    Row := Relative(Off + 16, Count * 8);
    for I := 0 to Count - 1 do
    begin
      if Visited >= MaxEntries then
      begin
        Stopped := True;
        raise EDelphiRead.CreateAt(diLimit, Row.Position, 'Resource traversal limit reached');
      end;
      Inc(Visited);
      RawKey := Row.U32;
      Target := Row.U32;
      try
        if ((RawKey and HighBit) <> 0) <> (I < NamedCount) then
          raise EDelphiRead.CreateAt(diMalformed, Row.Position - 8, 'Resource key outside its declared partition');
        Path[Depth] := DecodeKey(RawKey);
        if Depth < 2 then
        begin
          if (Target and HighBit) = 0 then
            raise EDelphiRead.CreateAt(diMalformed, Row.Position - 4, 'Premature resource leaf');
          Walk(Target and OffsetMask, Depth + 1);
        end
        else
        begin
          if (Target and HighBit) <> 0 then
            raise EDelphiRead.CreateAt(diUnsupported, Row.Position - 4, 'Unexpected resource directory depth');
          Leaf := Relative(Target, 16);
          Item.EntryOffset := Leaf.Position;
          Item.RVA := Leaf.U32;
          Size := Leaf.U32;
          Item.CodePage := Leaf.U32;
          if Size = 0 then
            Item.Data := TDelphiSpan.At(Item.EntryOffset, 0)
          else if (UInt64(Size) > UInt64(High(NativeInt))) or
            not Image.Map(Item.RVA, NativeInt(Size), Item.Data) then
            raise EDelphiRead.CreateAt(diTruncated, Item.EntryOffset, 'Resource data is not file-backed');
          Item.ResourceType := Path[0];
          Item.Name := Path[1];
          Item.Language := Path[2];
          Entries.Add(Item);
        end;
      except
        on E: EDelphiRead do
          if Stopped then
            raise
          else
            Note(E);
      end;
    end;
  end;

begin
  Result := Default(TDelphiResourceCatalog);
  if (MaxEntries < 1) or (MaxIssues < 1) then
    raise EArgumentException.Create('Resource limits must be positive');
  if (Image.ResourceRVA = 0) and (Image.ResourceSize = 0) then
    Exit;
  Bytes := Image.Bytes;
  Entries := TList<TDelphiResource>.Create;
  try
    Issues := TList<TDelphiIssue>.Create;
    try
      Visited := 0;
      Stopped := False;
      try
        if (Image.ResourceRVA = 0) or (Image.ResourceSize < 16) or
          (UInt64(Image.ResourceSize) > UInt64(High(NativeInt))) or
          not Image.Map(Image.ResourceRVA, NativeInt(Image.ResourceSize), Region) then
          raise EDelphiRead.CreateAt(diTruncated, -1, 'Resource directory is not file-backed');
        Walk(0, 0);
      except
        on E: EDelphiRead do
          Note(E);
      end;
      Result.Entries := Entries.ToArray;
      Result.Issues := Issues.ToArray;
    finally
      Issues.Free;
    end;
  finally
    Entries.Free;
  end;
end;

function ReadPackageInfo(const Bytes: TBytes; Data: TDelphiSpan; MaxEntries: Integer): TDelphiPackageInfo;
var
  C: TDelphiCursor;
  RemainingEntries: Integer;

  function ReadEntries(HasFlags: Boolean): TArray<TDelphiPackageEntry>;
  var
    Count: Cardinal;
    I, MinSize: Integer;
  begin
    Count := C.U32;
    if Count > Cardinal(RemainingEntries) then
      raise EDelphiRead.CreateAt(diLimit, C.Position - 4, 'PACKAGEINFO entry limit reached');
    MinSize := 2 + Ord(HasFlags);
    if UInt64(Count) > UInt64(C.Remaining div MinSize) then
      raise EDelphiRead.CreateAt(diTruncated, C.Position, 'Incomplete PACKAGEINFO table');
    Dec(RemainingEntries, Integer(Count));
    Result := nil;
    SetLength(Result, Count);
    for I := 0 to Integer(Count) - 1 do
    begin
      Result[I].Offset := C.Position;
      if HasFlags then
        Result[I].Flags := C.U8;
      Result[I].Hash := C.U8;
      Result[I].Name := C.ZeroTerminated(1024);
      if Result[I].Name.Size = 0 then
        raise EDelphiRead.CreateAt(diMalformed, Result[I].Name.Offset, 'Empty PACKAGEINFO name');
    end;
  end;

begin
  Result := Default(TDelphiPackageInfo);
  if MaxEntries < 1 then
    raise EArgumentException.Create('Package entry limit must be positive');
  C := TDelphiCursor.Open(Bytes, Data);
  RemainingEntries := MaxEntries;
  Result.Flags := C.U32;
  Result.RequiredPackages := ReadEntries(False);
  Result.Units := ReadEntries(True);
  Result.TrailingBytes := C.Take(C.Remaining);
end;

end.
