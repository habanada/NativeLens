// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.VersionInfo;

{$B-}

interface

uses System.SysUtils, NativeLens.Restore.ResourceTree;

type
  TVersionTextEdit = record
    Key, Value: string;
  end;
  TVersionChanges = record
    FileVersion, ProductVersion: string;
    Text: TArray<TVersionTextEdit>;
    MarkPatched: Boolean;
  end;

function ModernVersionNumber(const AText: string): UInt64;
function ModernVersionSummary(const AData: TBytes): string;
function ModernVersionEdit(const AData: TBytes; const AEdit: TVersionChanges;
  ALanguage: Word; AIsDll: Boolean): TBytes;

implementation

uses System.Classes, System.Generics.Collections;

type
  TVersionNode = class
    Key: string;
    Kind: Word;
    Value: TBytes;
    Children: TObjectList<TVersionNode>;
    constructor Create(const AKey: string; AKind: Word);
    destructor Destroy; override;
    function Child(const AKey: string; AKind: Word): TVersionNode;
  end;

constructor TVersionNode.Create(const AKey: string; AKind: Word);
begin inherited Create; Key := AKey; Kind := AKind; Children := TObjectList<TVersionNode>.Create(True); end;
destructor TVersionNode.Destroy;
begin Children.Free; inherited; end;
function TVersionNode.Child(const AKey: string; AKind: Word): TVersionNode;
var N: TVersionNode;
begin
  for N in Children do if N.Key = AKey then
  begin
    if N.Kind <> AKind then
    begin
      ModernNeed((Length(N.Value) = 0) and (AKind = 1), 'Unexpected VERSIONINFO node type: ' + AKey);
      N.Kind := AKind;
    end;
    Exit(N);
  end;
  Result := TVersionNode.Create(AKey, AKind);
  try Children.Add(Result); except Result.Free; raise; end;
end;

function Align4(N: Integer): Integer;
begin Result := (N + 3) and not 3; end;

function ParseVersion(const B: TBytes): TVersionNode;
var Visits: Integer;
  function ReadNode(Start, Limit, Depth: Integer; out Last: Integer): TVersionNode;
  var P, Size, Count, Kind, VSize, I, ChildEnd: Integer; K: string; C: TVersionNode;
  begin
    ModernNeed((Depth <= 8) and (Visits < 4096) and (Start + 6 <= Limit), 'Invalid/excessive VERSIONINFO tree'); Inc(Visits);
    Size := Integer(ModernRead(B, Start, 2)); Count := Integer(ModernRead(B, Start + 2, 2)); Kind := Integer(ModernRead(B, Start + 4, 2));
    ModernNeed((Size >= 8) and (Size <= Limit - Start) and (Kind <= 1), 'Invalid VERSIONINFO length or type');
    Last := Start + Size; P := Start + 6; K := '';
    while True do
    begin
      ModernNeed(P + 2 <= Last, 'Unterminated VERSIONINFO key'); I := Integer(ModernRead(B, P, 2)); Inc(P, 2);
      if I = 0 then Break;
      ModernNeed(Length(K) < 1024, 'VERSIONINFO key exceeds budget'); K := K + Char(I);
    end;
    ModernNeed(K <> '', 'Empty VERSIONINFO key');
    if Kind = 1 then VSize := Count * 2 else VSize := Count;
    P := Align4(P);
    ModernNeed((VSize = 0) or ((P <= Last) and (VSize <= Last - P)), 'VERSIONINFO value exceeds block');
    Result := TVersionNode.Create(K, Word(Kind));
    try
      if VSize > 0 then Result.Value := Copy(B, P, VSize);
      P := Align4(P + VSize);
      while P < Last do
      begin
        if Last - P < 8 then
        begin for I := P to Last - 1 do ModernNeed(B[I] = 0, 'Nonzero VERSIONINFO trailer'); Break; end;
        C := ReadNode(P, Last, Depth + 1, ChildEnd);
        try
          for I := 0 to Result.Children.Count - 1 do
            ModernNeed(Result.Children[I].Key <> C.Key, 'Duplicate VERSIONINFO key: ' + C.Key);
          Result.Children.Add(C);
        except C.Free; raise; end;
        ModernNeed(ChildEnd > P, 'VERSIONINFO parser did not advance'); P := Align4(ChildEnd);
      end;
    except Result.Free; raise; end;
  end;
var Last, I: Integer;
begin
  ModernNeed((Length(B) >= 8) and (Length(B) <= 65535 + 3), 'VERSIONINFO size exceeds WORD extent'); Visits := 0;
  Result := ReadNode(0, Length(B), 0, Last);
  try
    ModernNeed((Result.Key = 'VS_VERSION_INFO') and (Result.Kind = 0), 'Expected binary VS_VERSION_INFO root');
    ModernNeed((Length(Result.Value) = 0) or ((Length(Result.Value) = 52) and
      (ModernRead(Result.Value, 0, 4) = $FEEF04BD)), 'Invalid VS_FIXEDFILEINFO');
    for I := Last to High(B) do ModernNeed(B[I] = 0, 'Nonzero bytes after VERSIONINFO root');
  except Result.Free; raise; end;
end;

function EncodeVersion(Root: TVersionNode): TBytes;
var B: TBytes; P: Integer;
  procedure Emit(N: TVersionNode);
  var Start, Len: Integer; KeyBytes: TBytes; C: TVersionNode;
  begin
    P := Align4(P); Start := P; KeyBytes := TEncoding.Unicode.GetBytes(N.Key + #0);
    ModernNeed(P + 6 + Length(KeyBytes) <= 65535, 'VERSIONINFO tree exceeds WORD size');
    Inc(P, 6); Move(KeyBytes[0], B[P], Length(KeyBytes)); Inc(P, Length(KeyBytes));
    P := Align4(P); ModernNeed(P + Length(N.Value) <= 65535, 'VERSIONINFO value exceeds size');
    if Length(N.Value) > 0 then Move(N.Value[0], B[P], Length(N.Value)); Inc(P, Length(N.Value));
    for C in N.Children do Emit(C);
    ModernStore(B, Start, 2, P - Start); Len := Length(N.Value);
    if N.Kind = 1 then begin ModernNeed(Len mod 2 = 0, 'Odd UTF-16 value length'); Len := Len div 2; end;
    ModernStore(B, Start + 2, 2, Len); ModernStore(B, Start + 4, 2, N.Kind);
  end;
begin
  SetLength(B, 65535); P := 0; Emit(Root); SetLength(B, P); Result := B;
end;

function ModernVersionNumber(const AText: string): UInt64;
var I, Part, Digits, N: Integer; C: Char;
begin
  Result := 0; Part := 0; Digits := 0; N := 0;
  for I := 1 to Length(AText) + 1 do
  begin
    if I > Length(AText) then C := '.' else C := AText[I];
    if C = '.' then
    begin
      ModernNeed((Digits > 0) and (Part < 4), 'Version requires four decimal WORDs: 1.2.3.4');
      Result := (Result shl 16) or UInt64(N); Inc(Part); Digits := 0; N := 0;
    end
    else
    begin
      ModernNeed(CharInSet(C, ['0'..'9']) and (Digits < 5), 'Invalid decimal version component');
      N := N * 10 + Ord(C) - Ord('0'); Inc(Digits); ModernNeed(N <= 65535, 'Version component exceeds WORD');
    end;
  end;
  ModernNeed(Part = 4, 'Version requires four decimal WORDs: 1.2.3.4');
end;

function VersionText(V: UInt64): string;
begin
  Result := UIntToStr((V shr 48) and $FFFF) + '.' + UIntToStr((V shr 32) and $FFFF) + '.' +
    UIntToStr((V shr 16) and $FFFF) + '.' + UIntToStr(V and $FFFF);
end;

function ModernVersionSummary(const AData: TBytes): string;
var Root: TVersionNode; Lines: TStringList;
  procedure Walk(N: TVersionNode; const Path: string);
  var C: TVersionNode; S: string;
  begin
    if (N.Kind = 1) and (Length(N.Value) > 0) then
    begin
      S := TEncoding.Unicode.GetString(N.Value);
      while (Length(S) > 0) and (S[Length(S)] = #0) do Delete(S, Length(S), 1);
      Lines.Add(Path + '/' + N.Key + '=' + S);
    end;
    for C in N.Children do Walk(C, Path + '/' + N.Key);
  end;
begin
  Root := ParseVersion(AData); Lines := nil;
  try
    Lines := TStringList.Create;
    if Length(Root.Value) = 52 then
    begin
      Lines.Add('Fixed.FileVersion=' + VersionText((ModernRead(Root.Value, 8, 4) shl 32) or ModernRead(Root.Value, 12, 4)));
      Lines.Add('Fixed.ProductVersion=' + VersionText((ModernRead(Root.Value, 16, 4) shl 32) or ModernRead(Root.Value, 20, 4)));
      Lines.Add('Fixed.FileFlags=0x' + IntToHex(ModernRead(Root.Value, 28, 4), 8));
    end;
    Walk(Root, ''); Result := Lines.Text;
  finally Lines.Free; Root.Free; end;
end;

function ModernVersionEdit(const AData: TBytes; const AEdit: TVersionChanges;
  ALanguage: Word; AIsDll: Boolean): TBytes;
var Root, Strings, Table, VarInfo, Translation, Check: TVersionNode;
  E: TVersionTextEdit; V: UInt64; I, J: Integer; Found: Boolean; TableKey: string;
  procedure SetText(ATable: TVersionNode; const Key, Text: string);
  var Item: TVersionNode;
  begin
    ModernNeed((Key <> '') and (Length(Key) <= 128) and (Pos(#0, Key) = 0) and
      (Length(Text) <= 8192) and (Pos(#0, Text) = 0), 'Invalid version text');
    Item := ATable.Child(Key, 1); Item.Value := TEncoding.Unicode.GetBytes(Text + #0);
  end;
  procedure FixedVersion(const S: string; P: Integer);
  begin
    if S = '' then Exit; V := ModernVersionNumber(S);
    ModernStore(Root.Value, P, 4, V shr 32); ModernStore(Root.Value, P + 4, 4, V and $FFFFFFFF);
  end;
begin
  if Length(AData) = 0 then Root := TVersionNode.Create('VS_VERSION_INFO', 0) else Root := ParseVersion(AData);
  try
    if Length(Root.Value) = 0 then
    begin
      SetLength(Root.Value, 52); ModernStore(Root.Value, 0, 4, $FEEF04BD); ModernStore(Root.Value, 4, 4, $00010000);
      ModernStore(Root.Value, 24, 4, $3F); ModernStore(Root.Value, 32, 4, $00040004);
      if AIsDll then ModernStore(Root.Value, 36, 4, 2) else ModernStore(Root.Value, 36, 4, 1);
    end;
    FixedVersion(AEdit.FileVersion, 8); FixedVersion(AEdit.ProductVersion, 16);
    if AEdit.MarkPatched then
    begin
      ModernStore(Root.Value, 24, 4, ModernRead(Root.Value, 24, 4) or 4);
      ModernStore(Root.Value, 28, 4, ModernRead(Root.Value, 28, 4) or 4);
    end;
    Strings := Root.Child('StringFileInfo', 1);
    if Strings.Children.Count = 0 then
    begin
      TableKey := IntToHex(ALanguage, 4) + '04B0'; Strings.Child(TableKey, 1);
      VarInfo := Root.Child('VarFileInfo', 1); Translation := VarInfo.Child('Translation', 0);
      ModernNeed(Length(Translation.Value) mod 4 = 0, 'Invalid VERSIONINFO translation pairs'); Found := False;
      for I := 0 to Length(Translation.Value) div 4 - 1 do
        if (ModernRead(Translation.Value, I * 4, 2) = ALanguage) and (ModernRead(Translation.Value, I * 4 + 2, 2) = 1200) then Found := True;
      if not Found then
      begin
        I := Length(Translation.Value); SetLength(Translation.Value, I + 4);
        ModernStore(Translation.Value, I, 2, ALanguage); ModernStore(Translation.Value, I + 2, 2, 1200);
      end;
    end;
    for Table in Strings.Children do
    begin
      ModernNeed((Length(Table.Key) = 8) and (Length(Table.Value) = 0), 'Invalid VERSIONINFO string-table identity');
      Table.Kind := 1;
      for I := 1 to 8 do ModernNeed(CharInSet(Table.Key[I], ['0'..'9', 'a'..'f', 'A'..'F']), 'Non-hex VERSIONINFO language/codepage');
      if AEdit.FileVersion <> '' then SetText(Table, 'FileVersion', VersionText(ModernVersionNumber(AEdit.FileVersion)));
      if AEdit.ProductVersion <> '' then SetText(Table, 'ProductVersion', VersionText(ModernVersionNumber(AEdit.ProductVersion)));
      for I := 0 to High(AEdit.Text) do
      begin
        E := AEdit.Text[I];
        ModernNeed((E.Key <> 'FileVersion') and (E.Key <> 'ProductVersion'), 'Use the numeric version fields for version strings');
        for J := 0 to I - 1 do ModernNeed(AEdit.Text[J].Key <> E.Key, 'Duplicate version edit');
        SetText(Table, E.Key, E.Value);
        if E.Key = 'PrivateBuild' then
        begin
          ModernStore(Root.Value, 24, 4, ModernRead(Root.Value, 24, 4) or 8);
          V := ModernRead(Root.Value, 28, 4);
          if E.Value <> '' then V := V or 8 else V := V and $FFFFFFF7;
          ModernStore(Root.Value, 28, 4, V);
        end;
      end;
    end;
    Result := EncodeVersion(Root); Check := ParseVersion(Result); Check.Free;
    // Unknown nodes remain part of the parsed tree and are emitted unchanged in value and order.
  finally Root.Free; end;
end;

end.
