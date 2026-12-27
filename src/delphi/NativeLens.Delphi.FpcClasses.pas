// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.FpcClasses;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R-}{$Q-}

// The classes of a Free Pascal (Lazarus) program. They have another layout than the classes of Delphi: the table of a class starts with the instance size and
// the same size negated, then come the parent (a pointer to a cell that holds the parent table), the class name, and the tables for dynamic methods, published
// methods, fields, type information, initialisation, automation and interfaces.
// The result uses the record of the Delphi class catalog, so the lists of the analysis show Free Pascal classes like the others.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes;

function ReadFpcClasses(Image: TDelphiImage; MaxClasses, MaxMembers: Integer): TDelphiClassCatalog;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function ReadFpcClasses(Image: TDelphiImage; MaxClasses, MaxMembers: Integer): TDelphiClassCatalog;
var
  Bytes: TBytes;
  Width: Integer;
  Slot: NativeInt;
  Classes: TList<TDelphiClass>;
  ByVA: TDictionary<UInt64, Integer>;
  ParentCell: TArray<UInt64>;
  S, K: Integer;
  At, First, Last: NativeInt;
  Item: TDelphiClass;
  ClassVA, V3, V2: UInt64;
  Size, Negated: UInt64;
  Mask: UInt64;
  Budget: Integer;

  function OffsetOfVA(VA: UInt64; out Offset: NativeInt): Boolean;
  var
    R: Cardinal;
    Span: TDelphiSpan;
  begin
    Result := (VA <> 0) and Image.VAToRVA(VA, R) and Image.Tail(R, Span);
    if Result then Offset := Span.Offset;
  end;

  function Pointer_(Offset: NativeInt): UInt64;
  begin
    Result := ReadLE(Bytes, Offset, Width);
  end;

  function IsIdentifier(const Name: string): Boolean;
  var
    C: Integer;
  begin
    Result := (Name <> '') and (Name[1] in ['A'..'Z', 'a'..'z', '_']);
    for C := 2 to Length(Name) do
      if not (Name[C] in ['A'..'Z', 'a'..'z', '0'..'9', '_', '$', '.']) then Exit(False);
  end;

  function ShortAtVA(VA: UInt64; out Name: string): Boolean;
  var
    Off: NativeInt;
    N: Integer;
  begin
    Result := False;
    Name := '';
    if not OffsetOfVA(VA, Off) or (Off >= Length(Bytes)) then Exit;
    N := Bytes[Off];
    if (N = 0) or (N > 120) or (Off + 1 + N > Length(Bytes)) then Exit;
    Name := ByteText(Bytes, TDelphiSpan.At(Off + 1, N));
    Result := IsIdentifier(Name);
  end;

  procedure ReadMethods(var V: TDelphiClass; VA: UInt64);
  var
    Off: NativeInt;
    N, M: Integer;
    Entry: TDelphiMethod;
    Name: string;
    CodeVA: UInt64;
  begin
    if not OffsetOfVA(VA, Off) or (Off + 4 > Length(Bytes)) then Exit;
    N := Integer(ReadLE(Bytes, Off, 4));
    if (N <= 0) or (N > 4096) or (N > Budget) or (Off + 4 + N * 2 * Width > Length(Bytes)) then Exit;
    Dec(Budget, N);
    SetLength(V.Methods, N);
    for M := 0 to N - 1 do
    begin
      Entry := Default(TDelphiMethod);
      if not ShortAtVA(Pointer_(Off + 4 + M * 2 * Width), Name) then
      begin
        SetLength(V.Methods, M);
        Exit;
      end;
      CodeVA := Pointer_(Off + 4 + M * 2 * Width + Width);
      Entry.Name := Name;
      Entry.CodeVA := CodeVA;
      Entry.HasLocalCode := (CodeVA <> 0) and Image.VAToRVA(CodeVA, Entry.CodeRVA) and Image.IsCode(Entry.CodeRVA);
      V.Methods[M] := Entry;
    end;
    V.MethodsComplete := True;
  end;

  procedure ReadTypeInfo(var V: TDelphiClass; VA: UInt64);
  var
    Off, Start: NativeInt;
    Name, UnitText, PropName: string;
    Count, M: Integer;
    Prop: TDelphiProperty;
    Cur: NativeInt;
  begin
    if not OffsetOfVA(VA, Off) or (Off + 4 > Length(Bytes)) then Exit;
    if Bytes[Off] <> 15 then Exit;
    Cur := Off + 1;
    if (Cur >= Length(Bytes)) or (Cur + 1 + Bytes[Cur] + 2 * Width + 2 > Length(Bytes)) then Exit;
    Name := ByteText(Bytes, TDelphiSpan.At(Cur + 1, Bytes[Cur]));
    if not SameDelphiName(Name, V.Name) then Exit;
    Cur := Cur + 1 + Bytes[Cur];
    Cur := Cur + 2 * Width; // the class, the parent type
    V.RTTIPropertyCount := Word(ReadLE(Bytes, Cur, 2));
    Cur := Cur + 2;
    if (Cur >= Length(Bytes)) or (Cur + 1 + Bytes[Cur] + 2 > Length(Bytes)) then Exit;
    UnitText := ByteText(Bytes, TDelphiSpan.At(Cur + 1, Bytes[Cur]));
    Cur := Cur + 1 + Bytes[Cur];
    V.UnitName := UnitText;
    V.TypeInfoVA := VA;
    V.HasMatchingTypeInfo := True;
    Count := Integer(ReadLE(Bytes, Cur, 2));
    Cur := Cur + 2;
    if (Count < 0) or (Count > 2048) or (Count > Budget) then Exit;
    SetLength(V.Properties, Count);
    for M := 0 to Count - 1 do
    begin
      Start := Cur;
      if Cur + 4 * Width + 11 > Length(Bytes) then
      begin
        SetLength(V.Properties, M);
        Exit;
      end;
      Prop := Default(TDelphiProperty);
      Prop.TypeRefVA := Pointer_(Cur);
      Prop.Getter := Pointer_(Cur + Width);
      Prop.Setter := Pointer_(Cur + 2 * Width);
      Prop.Stored := Pointer_(Cur + 3 * Width);
      Cur := Cur + 4 * Width;
      Prop.IndexBits := Cardinal(ReadLE(Bytes, Cur, 4));
      Prop.DefaultBits := Cardinal(ReadLE(Bytes, Cur + 4, 4));
      Prop.NameIndex := Word(ReadLE(Bytes, Cur + 8, 2));
      Cur := Cur + 11;
      if (Cur >= Length(Bytes)) or (Bytes[Cur] = 0) or (Cur + 1 + Bytes[Cur] > Length(Bytes)) then
      begin
        SetLength(V.Properties, M);
        Exit;
      end;
      PropName := ByteText(Bytes, TDelphiSpan.At(Cur + 1, Bytes[Cur]));
      Cur := Cur + 1 + Bytes[Cur];
      if not IsIdentifier(PropName) then
      begin
        SetLength(V.Properties, M);
        Exit;
      end;
      Prop.Name := PropName;
      Prop.Source := TDelphiSpan.At(Start, Cur - Start);
      V.Properties[M] := Prop;
      Dec(Budget);
    end;
  end;

  procedure ReadInterfaces(var V: TDelphiClass; VA: UInt64);
  var
    Off: NativeInt;
  begin
    if OffsetOfVA(VA, Off) and (Off + Width <= Length(Bytes)) and (ReadLE(Bytes, Off, Width) > 0) and (ReadLE(Bytes, Off, Width) < 256) then
      V.InterfaceVA := VA;
  end;

begin
  Result := Default(TDelphiClassCatalog);
  Bytes := Image.Bytes;
  Width := Image.Width;
  if not (Width in [4, 8]) then Exit;
  if Width = 8 then Mask := High(UInt64) else Mask := $FFFFFFFF;
  Budget := MaxMembers;
  Classes := TList<TDelphiClass>.Create;
  ByVA := TDictionary<UInt64, Integer>.Create;
  try
    for S := 0 to Image.SectionCount - 1 do
    begin
      First := Image.Sections[S].Raw.Offset;
      Last := First + Image.Sections[S].Raw.Size - 12 * Width;
      if (Image.Sections[S].Raw.Size < 12 * Width) or (First < 0) then Continue;
      if Image.IsCode(Image.Sections[S].RVA) then Continue;
      At := First;
      while (At <= Last) and (Classes.Count < MaxClasses) do
      begin
        Size := ReadLE(Bytes, At, Width);
        Negated := ReadLE(Bytes, At + Width, Width);
        if (Size >= Cardinal(Width)) and (Size <= $100000) and (((Size + Negated) and Mask) = 0) and (Size mod Cardinal(Width) = 0) then
        begin
          V2 := Pointer_(At + 2 * Width);
          V3 := Pointer_(At + 3 * Width);
          Item := Default(TDelphiClass);
          if ShortAtVA(V3, Item.Name) then
            if (V2 = 0) or OffsetOfVA(V2, Slot) then
            begin
              ClassVA := Image.ImageBase + Image.Sections[S].RVA + UInt64(At - First);
              Item.ClassRVA := Cardinal(Image.Sections[S].RVA + UInt64(At - First));
              Item.HeaderRVA := Item.ClassRVA;
              Item.InstanceSize := Cardinal(Size);
              Item.ParentRefVA := V2;
              Item.ParentIndex := -1;
              Item.NameBytes := TDelphiSpan.At(At + 3 * Width, Width);
              Item.Header := TDelphiSpan.At(At, 12 * Width);
              Item.MethodVA := Pointer_(At + 5 * Width);
              ReadMethods(Item, Item.MethodVA);
              ReadTypeInfo(Item, Pointer_(At + 7 * Width));
              ReadInterfaces(Item, Pointer_(At + 10 * Width));
              ByVA.AddOrSetValue(ClassVA, Classes.Count);
              Classes.Add(Item);
              SetLength(ParentCell, Classes.Count);
              ParentCell[Classes.Count - 1] := V2;
              At := At + 12 * Width;
              Continue;
            end;
        end;
        At := At + Width;
      end;
    end;
    // the parent: the cell holds the table of the parent
    for K := 0 to Classes.Count - 1 do
      if ParentCell[K] <> 0 then
        if OffsetOfVA(ParentCell[K], Slot) and (Slot + Width <= Length(Bytes)) then
        begin
          Item := Classes[K];
          if not ByVA.TryGetValue(Pointer_(Slot), Item.ParentIndex) then Item.ParentIndex := -1;
          Item.ParentTypeRefVA := Pointer_(Slot);
          Classes[K] := Item;
        end;
    Result.Classes := Classes.ToArray;
    Result.ScanComplete := Classes.Count < MaxClasses;
  finally
    ByVA.Free;
    Classes.Free;
  end;
end;

end.
