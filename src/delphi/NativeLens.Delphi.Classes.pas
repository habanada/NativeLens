// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Classes;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources;

type
  TDelphiMethod = record
    Name: string;
    Entry, Extra: TDelphiSpan;
    CodeVA: UInt64;
    CodeRVA: Cardinal;
    HasLocalCode: Boolean;
  end;

  TDelphiExtendedMethod = record
    Method: TDelphiMethod;
    Reference: TDelphiSpan;
    Flags, SlotBits: Word;
  end;

  TDelphiDynamicMethod = record
    IndexBits: Word;
    IndexSource, CodeSource: TDelphiSpan;
    CodeVA: UInt64;
    CodeRVA: Cardinal;
    HasLocalCode: Boolean;
  end;

  TDelphiExtendedField = record
    Name: string;
    Flags: Byte;
    InstanceOffset: Cardinal;
    TypeRefVA, TypeInfoVA: UInt64;
    Source, AttributeBytes: TDelphiSpan;
  end;

  TDelphiField = record
    Name: string;
    InstanceOffset: Cardinal;
    TypeIndex: Word;
    Source: TDelphiSpan;
    TypeClassVA: UInt64;
  end;

  TDelphiProperty = record
    Name: string;
    Source: TDelphiSpan;
    TypeRefVA, TypeInfoVA, Getter, Setter, Stored: UInt64;
    IndexBits, DefaultBits: Cardinal;
    NameIndex: Word;
    HasTypeKind: Boolean;
    TypeKind: Byte;
  end;

  TDelphiClass = record
    Name, UnitName: string;
    Header, NameBytes, TypeInfoSource: TDelphiSpan;
    HeaderRVA, ClassRVA, InstanceSize: Cardinal;
    HeaderSlots: Byte;
    InterfaceVA, AutoVA, InitVA, TypeInfoVA, FieldVA, MethodVA, DynamicVA,
      ParentRefVA, ParentTypeRefVA: UInt64;
    ParentIndex: Integer;
    RTTIPropertyCount: Word;
    HasMatchingTypeInfo, MethodsComplete: Boolean;
    Methods: TArray<TDelphiMethod>;
    Fields: TArray<TDelphiField>;
    Properties: TArray<TDelphiProperty>;
    ExtendedFields: TArray<TDelphiExtendedField>;
    ExtendedMethods: TArray<TDelphiExtendedMethod>;
    DynamicMethods: TArray<TDelphiDynamicMethod>;
  end;

  TDelphiClassCatalog = record
    Classes: TArray<TDelphiClass>;
    Issues: TArray<TDelphiIssue>;
    ScannedBytes: UInt64;
    ScanComplete: Boolean;
  end;

function ReadDelphiClasses(Image: TDelphiImage; MaxScanBytes: UInt64;
  MaxClasses, MaxMembers, MaxIssues: Integer): TDelphiClassCatalog;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function ReadDelphiClasses(Image: TDelphiImage; MaxScanBytes: UInt64;
  MaxClasses, MaxMembers, MaxIssues: Integer): TDelphiClassCatalog;
var
  Bytes: TBytes;
  Width: Integer;
  Classes: TList<TDelphiClass>;
  Issues: TList<TDelphiIssue>;
  ByClassRVA: TDictionary<Cardinal, Integer>;
  Scanned, SectionBudget: UInt64;
  I, J, AtIndex, DirectParent, IndirectParent, RemainingMembers: Integer;
  AtOffset, LastOffset: NativeInt;
  CVA, CodeVA, HeaderRVA64, ParentVA: UInt64;
  CodeRVA, ClassRVA: Cardinal;
  S: TDelphiSection;
  Item: TDelphiClass;
  Complete, Found: Boolean;
  CoveredUpTo: Cardinal;

  procedure Issue(Kind: TDelphiIssueKind; Offset: NativeInt; const Context, Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count < MaxIssues then
    begin
      V.Kind := Kind;
      V.Offset := Offset;
      V.Context := Context;
      V.Detail := Detail;
      Issues.Add(V);
    end;
  end;

  function CursorAtVA(VA: UInt64; out Cur: TDelphiCursor): Boolean;
  var
    R: Cardinal;
    Range: TDelphiSpan;
  begin
    Result := (VA <> 0) and Image.VAToRVA(VA, R) and Image.Tail(R, Range);
    if Result then
      Cur := TDelphiCursor.Open(Bytes, Range);
  end;

  function Dereference(VA: UInt64): UInt64;
  var
    Cur: TDelphiCursor;
  begin
    Result := 0;
    if CursorAtVA(VA, Cur) and (Cur.Remaining >= Width) then
      Result := Cur.Ptr(Width);
  end;

  function ClassIndex(VA: UInt64): Integer;
  var
    R: Cardinal;
  begin
    if (VA = 0) or not Image.VAToRVA(VA, R) or not ByClassRVA.TryGetValue(R, Result) then
      Result := -1;
  end;

  procedure Reserve(Count, MinSize: Integer; const Cur: TDelphiCursor);
  begin
    if Count > RemainingMembers then
      raise EDelphiRead.CreateAt(diLimit, Cur.Position, 'Class member budget exhausted');
    if Count > Cur.Remaining div MinSize then
      raise EDelphiRead.CreateAt(diTruncated, Cur.Position, 'Class member table exceeds file-backed section');
    Dec(RemainingMembers, Count);
  end;

  procedure ReadTypeInfo(var V: TDelphiClass);
  var
    Cur, TypeCur: TDelphiCursor;
    NameSpan: TDelphiSpan;
    Start: NativeInt;
    N, K: Integer;
    Prop: TDelphiProperty;
  begin
    if V.TypeInfoVA = 0 then Exit;
    if not CursorAtVA(V.TypeInfoVA, Cur) then
      Exit;
    Start := Cur.Position;
    if Cur.U8 <> 7 then
      raise EDelphiRead.CreateAt(diMalformed, Start, 'VMT typeinfo is not tkClass');
    NameSpan := Cur.ShortBytes;
    if not SameDelphiName(DelphiName(Bytes, NameSpan), V.Name) then
      raise EDelphiRead.CreateAt(diMalformed, Start, 'RTTI name disagrees with VMT');
    if Cur.Ptr(Width) <> Image.ImageBase + V.ClassRVA then
      raise EDelphiRead.CreateAt(diMalformed, Start, 'RTTI class pointer disagrees with VMT');
    V.ParentTypeRefVA := Cur.Ptr(Width);
    V.RTTIPropertyCount := Cur.U16;
    V.UnitName := DelphiName(Bytes, Cur.ShortBytes);
    V.TypeInfoSource := TDelphiSpan.At(Start, Cur.Position - Start);
    V.HasMatchingTypeInfo := True;
    N := Cur.U16;
    Reserve(N, Width * 4 + 12, Cur);
    SetLength(V.Properties, N);
    try
      for K := 0 to N - 1 do
      begin
        Prop := Default(TDelphiProperty);
        Start := Cur.Position;
        Prop.TypeRefVA := Cur.Ptr(Width);
        Prop.Getter := Cur.Ptr(Width);
        Prop.Setter := Cur.Ptr(Width);
        Prop.Stored := Cur.Ptr(Width);
        Prop.IndexBits := Cur.U32;
        Prop.DefaultBits := Cur.U32;
        Prop.NameIndex := Cur.U16;
        Prop.Name := DelphiName(Bytes, Cur.ShortBytes);
        if Prop.Name = '' then
          raise EDelphiRead.CreateAt(diMalformed, Start, 'Invalid RTTI property name');
        Prop.Source := TDelphiSpan.At(Start, Cur.Position - Start);
        Prop.TypeInfoVA := Dereference(Prop.TypeRefVA);
        Prop.HasTypeKind := CursorAtVA(Prop.TypeInfoVA, TypeCur) and (TypeCur.Remaining >= 2);
        if Prop.HasTypeKind then
          Prop.TypeKind := TypeCur.U8;
        V.Properties[K] := Prop;
      end;
    except
      SetLength(V.Properties, K);
      raise;
    end;
  end;

  function ReadMethod(var Cur: TDelphiCursor): TDelphiMethod;
  var
    Start: NativeInt;
    Size: Word;
    Cell: TDelphiCursor;
  begin
    Start := Cur.Position;
    Size := Cur.U16;
    if Size < 4 + Width then
      raise EDelphiRead.CreateAt(diMalformed, Start, 'Invalid method entry size');
    Result := Default(TDelphiMethod);
    Result.Entry := TDelphiSpan.At(Start, Size);
    Cell := TDelphiCursor.Open(Bytes, Cur.Take(Size - 2));
    Result.CodeVA := Cell.Ptr(Width);
    Result.Name := DelphiName(Bytes, Cell.ShortBytes);
    if Result.Name = '' then
      raise EDelphiRead.CreateAt(diMalformed, Start, 'Invalid method name');
    Result.Extra := Cell.Take(Cell.Remaining);
    Result.HasLocalCode := (Result.CodeVA <> 0) and Image.VAToRVA(Result.CodeVA, Result.CodeRVA)
      and Image.IsCode(Result.CodeRVA);
  end;

  procedure ReadExtendedMethods(var V: TDelphiClass; Cur: TDelphiCursor);
  var
    Entry: TDelphiCursor;
    N, K: Integer;
    Start: NativeInt;
    Info: TDelphiExtendedMethod;
    Methods: TArray<TDelphiExtendedMethod>;
    LocalCount: Integer;
  begin
    if (V.HeaderSlots < 22) or not V.HasMatchingTypeInfo or (Cur.Remaining < 2) then Exit;
    N := Cur.U16;
    if (N = 0) or (N > 4096) or (N > Cur.Remaining div (Width + 4)) then Exit;
    Reserve(N, Width + 4, Cur);
    SetLength(Methods, N);
    LocalCount := 0;
    for K := 0 to N - 1 do
    begin
      Start := Cur.Position;
      if not CursorAtVA(Cur.Ptr(Width), Entry) then Exit;
      Info.Method := ReadMethod(Entry);
      Info.Flags := Cur.U16;
      Info.SlotBits := Cur.U16;
      Info.Reference := TDelphiSpan.At(Start, Cur.Position - Start);
      if Info.Method.HasLocalCode then Inc(LocalCount);
      Methods[K] := Info;
    end;
    if LocalCount > 0 then V.ExtendedMethods := Methods;
  end;

  procedure ReadMethods(var V: TDelphiClass);
  var
    Cur: TDelphiCursor;
    N, K: Integer;
  begin
    V.MethodsComplete := V.MethodVA = 0;
    if V.MethodVA = 0 then Exit;
    if not CursorAtVA(V.MethodVA, Cur) then
      raise EDelphiRead.CreateAt(diUnsupported, V.Header.Offset, 'Method table outside file-backed image');
    N := Cur.U16;
    Reserve(N, 4 + Width, Cur);
    SetLength(V.Methods, N);
    try
      for K := 0 to N - 1 do V.Methods[K] := ReadMethod(Cur);
      V.MethodsComplete := True;
    except
      SetLength(V.Methods, K);
      raise;
    end;
    try
      ReadExtendedMethods(V, Cur);
    except
      on E: EDelphiRead do
        if E.Kind = diLimit then raise;
    end;
  end;

  procedure ReadExtendedFields(var V: TDelphiClass; Cur: TDelphiCursor);
  var
    K, N: Integer;
    Start, AttrStart: NativeInt;
    LengthField: Word;
    Entry: TDelphiExtendedField;
    Fields: TArray<TDelphiExtendedField>;
    Anchors: Integer;
  begin
    if (V.HeaderSlots < 22) or not V.HasMatchingTypeInfo or (Cur.Remaining < 2) then Exit;
    N := Cur.U16;
    if (N = 0) or (N > 4096) or (N > Cur.Remaining div (Width + 9)) then Exit;
    Reserve(N, Width + 9, Cur);
    SetLength(Fields, N);
    Anchors := 0;
    for K := 0 to N - 1 do
    begin
      Start := Cur.Position;
      Entry.Flags := Cur.U8;
      Entry.TypeRefVA := Cur.Ptr(Width);
      Entry.TypeInfoVA := Dereference(Entry.TypeRefVA);
      if Entry.TypeInfoVA <> 0 then Inc(Anchors);
      Entry.InstanceOffset := Cur.U32;
      Entry.Name := DelphiName(Bytes, Cur.ShortBytes);
      if (Entry.Name = '') or (Entry.InstanceOffset < Cardinal(Width)) or
        (Entry.InstanceOffset >= V.InstanceSize) then Exit;
      AttrStart := Cur.Position;
      LengthField := Cur.U16;
      if LengthField < 2 then Exit;
      Cur.Take(LengthField - 2);
      Entry.AttributeBytes := TDelphiSpan.At(AttrStart, LengthField);
      Entry.Source := TDelphiSpan.At(Start, Cur.Position - Start);
      Fields[K] := Entry;
    end;
    // a table whose types are all missing (a field of an array type has no type record) counts when every name is an identifier: found by comparing with System.Rtti
    if Anchors = 0 then
      for K := 0 to N - 1 do
      begin
        if (Fields[K].Name = '') or not (Fields[K].Name[1] in ['A'..'Z', 'a'..'z', '_']) then Exit;
        for Start := 2 to Length(Fields[K].Name) do
          if not (Fields[K].Name[Start] in ['A'..'Z', 'a'..'z', '0'..'9', '_']) then Exit;
      end;
    V.ExtendedFields := Fields;
  end;

  procedure ReadFields(var V: TDelphiClass);
  var
    Cur, Types: TDelphiCursor;
    TypeSpan: TDelphiSpan;
    Start: NativeInt;
    TypesVA, TypeSlot: UInt64;
    TypeCount: Integer;
    Field: TDelphiField;
    N, K: Integer;
  begin
    if V.FieldVA = 0 then Exit;
    if not CursorAtVA(V.FieldVA, Cur) then
      raise EDelphiRead.CreateAt(diUnsupported, V.Header.Offset, 'Field table outside file-backed image');
    N := Cur.U16;
    TypesVA := Cur.Ptr(Width);
    TypeCount := 0;
    if CursorAtVA(TypesVA, Types) then
    begin
      if Types.Remaining < 2 then
        raise EDelphiRead.CreateAt(diTruncated, Types.Position, 'Incomplete field class table count');
      TypeCount := Types.U16;
      if TypeCount > Types.Remaining div Width then
        raise EDelphiRead.CreateAt(diTruncated, Types.Position, 'Incomplete field class table');
      TypeSpan := Types.Take(TypeCount * Width);
    end;
    Reserve(N, 8, Cur);
    SetLength(V.Fields, N);
    try
      for K := 0 to N - 1 do
      begin
        Field := Default(TDelphiField);
        Start := Cur.Position;
        Field.InstanceOffset := Cur.U32;
        Field.TypeIndex := Cur.U16;
        Field.Name := DelphiName(Bytes, Cur.ShortBytes);
        if (Field.Name = '') or (Field.InstanceOffset < Cardinal(Width)) or
          (Field.InstanceOffset >= V.InstanceSize) then
          raise EDelphiRead.CreateAt(diMalformed, Start, 'Invalid published field');
        Field.Source := TDelphiSpan.At(Start, Cur.Position - Start);
        if Field.TypeIndex < TypeCount then
        begin
          TypeSlot := ReadLE(Bytes, TypeSpan.Offset + Field.TypeIndex * Width, Width);
          Field.TypeClassVA := Dereference(TypeSlot);
        end;
        V.Fields[K] := Field;
      end;
    except
      SetLength(V.Fields, K);
      raise;
    end;
    try
      ReadExtendedFields(V, Cur);
    except
      on E: EDelphiRead do
        if E.Kind = diLimit then raise;
    end;
  end;

  procedure ReadDynamicMethods(var V: TDelphiClass);
  var
    Cur, IDs: TDelphiCursor;
    N, K: Integer;
    Entry: TDelphiDynamicMethod;
  begin
    if V.DynamicVA = 0 then Exit;
    if not CursorAtVA(V.DynamicVA, Cur) then
      raise EDelphiRead.CreateAt(diUnsupported, V.Header.Offset, 'Dynamic table outside file-backed image');
    N := Cur.U16;
    Reserve(N, Width + 2, Cur);
    IDs := TDelphiCursor.Open(Bytes, Cur.Take(N * 2));
    SetLength(V.DynamicMethods, N);
    for K := 0 to N - 1 do
    begin
      Entry := Default(TDelphiDynamicMethod);
      Entry.IndexSource := TDelphiSpan.At(IDs.Position, 2);
      Entry.IndexBits := IDs.U16;
      Entry.CodeSource := TDelphiSpan.At(Cur.Position, Width);
      Entry.CodeVA := Cur.Ptr(Width);
      Entry.HasLocalCode := (Entry.CodeVA <> 0) and Image.VAToRVA(Entry.CodeVA, Entry.CodeRVA)
        and Image.IsCode(Entry.CodeRVA);
      V.DynamicMethods[K] := Entry;
    end;
  end;

  function Candidate(HeaderRVA: Cardinal; Offset: NativeInt; SelfVA: UInt64;
    var V: TDelphiClass): Boolean;
  var
    Cur, NameCur: TDelphiCursor;
    NameVA, Instance: UInt64;
    PtrAt: NativeInt;
    Slot, CodeSlots: Integer;
  begin
    Result := False;
    if not Image.VAToRVA(SelfVA, ClassRVA) or (ClassRVA <= HeaderRVA) then Exit;
    Instance := ClassRVA - HeaderRVA;
    if (Instance < UInt64(14 * Width)) or (Instance > UInt64(30 * Width)) or
      (Instance mod UInt64(Width) <> 0) or (Instance > UInt64(S.Raw.Size - (Offset - S.Raw.Offset))) then
      Exit;
    PtrAt := Offset + NativeInt(Instance) - Width;
    CodeSlots := 0;
    for Slot := 0 to 2 do
    begin
      CodeVA := ReadLE(Bytes, PtrAt - Slot * Width, Width);
      if (CodeVA <> 0) and Image.VAToRVA(CodeVA, CodeRVA) and Image.IsCode(CodeRVA) then
        Inc(CodeSlots);
    end;
    if CodeSlots < 2 then Exit;
    Cur := TDelphiCursor.Open(Bytes, TDelphiSpan.At(Offset, NativeInt(Instance)));
    V := Default(TDelphiClass);
    V.Header := TDelphiSpan.At(Offset, NativeInt(Instance));
    V.HeaderRVA := HeaderRVA;
    V.ClassRVA := ClassRVA;
    V.HeaderSlots := Byte(Instance div UInt64(Width));
    Cur.Take(Width);
    V.InterfaceVA := Cur.Ptr(Width);
    V.AutoVA := Cur.Ptr(Width);
    V.InitVA := Cur.Ptr(Width);
    V.TypeInfoVA := Cur.Ptr(Width);
    V.FieldVA := Cur.Ptr(Width);
    V.MethodVA := Cur.Ptr(Width);
    V.DynamicVA := Cur.Ptr(Width);
    NameVA := Cur.Ptr(Width);
    V.InstanceSize := Cur.U32;
    Cur.Take(Width - 4);
    V.ParentRefVA := Cur.Ptr(Width);
    V.ParentIndex := -1;
    if (V.InstanceSize < Cardinal(Width)) or (V.InstanceSize > 16 * 1024 * 1024) then Exit;
    if not CursorAtVA(NameVA, NameCur) or (NameCur.Remaining < 2) then Exit;
    Slot := NameCur.U8;
    if Slot > NameCur.Remaining then Exit;
    V.NameBytes := NameCur.Take(Slot);
    V.Name := DelphiName(Bytes, V.NameBytes);
    Result := V.Name <> '';
  end;

  // The class table of Delphi 2 has no pointer to itself and no tables for interfaces, automation and initialisation: before the table (the address that a class
  // reference holds) lie 11 words: the type info, the field table, the method table, the dynamic table, the class name, the instance size, the parent (the table of
  // the parent) and four methods of TObject. So the table is found by its class name (a pointer to a short string), a plausible instance size, a parent that is nil
  // (TObject) or points to a table, and code pointers in the four last words.
  function CandidateOld(HeaderRVA: Cardinal; Offset: NativeInt; var V: TDelphiClass): Boolean;
  var
    Cur, NameCur: TDelphiCursor;
    NameVA, TableVA: UInt64;
    Slot, CodeSlots: Integer;
    R: Cardinal;
    AtTable: NativeInt;
  begin
    Result := False;
    if Width <> 4 then Exit;
    AtTable := Offset + 11 * Width;
    if AtTable > S.Raw.Offset + S.Raw.Size then Exit;
    ClassRVA := HeaderRVA + Cardinal(11 * Width);
    CodeSlots := 0;
    for Slot := 1 to 4 do
    begin
      CodeVA := ReadLE(Bytes, AtTable - Slot * Width, Width);
      if (CodeVA <> 0) and Image.VAToRVA(CodeVA, CodeRVA) and Image.IsCode(CodeRVA) then
        Inc(CodeSlots);
    end;
    if CodeSlots < 3 then Exit;
    Cur := TDelphiCursor.Open(Bytes, TDelphiSpan.At(Offset, 7 * Width));
    V := Default(TDelphiClass);
    V.Header := TDelphiSpan.At(Offset, 11 * Width);
    V.HeaderRVA := HeaderRVA;
    V.ClassRVA := ClassRVA;
    V.HeaderSlots := 11;
    V.TypeInfoVA := Cur.Ptr(Width);
    V.FieldVA := Cur.Ptr(Width);
    V.MethodVA := Cur.Ptr(Width);
    V.DynamicVA := Cur.Ptr(Width);
    NameVA := Cur.Ptr(Width);
    V.InstanceSize := Cur.U32;
    V.ParentRefVA := Cur.Ptr(Width);
    V.ParentIndex := -1;
    if (V.InstanceSize < Cardinal(Width)) or (V.InstanceSize > 1024 * 1024) or (V.InstanceSize mod Cardinal(Width) <> 0) then Exit;
    // every pointer of the head is nil or points into the image
    if (V.TypeInfoVA <> 0) and not Image.VAToRVA(V.TypeInfoVA, R) then Exit;
    if (V.FieldVA <> 0) and not Image.VAToRVA(V.FieldVA, R) then Exit;
    if (V.MethodVA <> 0) and not Image.VAToRVA(V.MethodVA, R) then Exit;
    if (V.DynamicVA <> 0) and not Image.VAToRVA(V.DynamicVA, R) then Exit;
    if not CursorAtVA(NameVA, NameCur) or (NameCur.Remaining < 2) then Exit;
    Slot := NameCur.U8;
    if (Slot = 0) or (Slot > NameCur.Remaining) then Exit;
    V.NameBytes := NameCur.Take(Slot);
    V.Name := DelphiName(Bytes, V.NameBytes);
    if (V.Name = '') or not CharInSet(V.Name[1], ['A'..'Z', 'a'..'z', '_']) then Exit;
    if V.ParentRefVA = 0 then
      Result := V.Name = 'TObject'
    else
    begin
      TableVA := Dereference(V.ParentRefVA);
      Result := (TableVA <> 0) and Image.VAToRVA(TableVA, R);
    end;
  end;

begin
  Result := Default(TDelphiClassCatalog);
  if (MaxScanBytes = 0) or (MaxClasses < 1) or (MaxMembers < 1) or (MaxIssues < 1) then
    raise EArgumentException.Create('Class limits must be positive');
  Bytes := Image.Bytes;
  Width := Image.Width;
  Classes := TList<TDelphiClass>.Create;
  try
    Issues := TList<TDelphiIssue>.Create;
    try
      ByClassRVA := TDictionary<Cardinal, Integer>.Create;
      try
        Scanned := 0;
        CoveredUpTo := 0;
        Complete := True;
        RemainingMembers := MaxMembers;
        for I := 0 to Image.SectionCount - 1 do
        begin
          S := Image.Sections[I];
          if S.Raw.Size < Width * 14 then Continue;
          SectionBudget := UInt64(S.Raw.Size);
          if SectionBudget > MaxScanBytes - Scanned then
          begin
            SectionBudget := MaxScanBytes - Scanned;
            Complete := False;
            Issue(diLimit, S.Raw.Offset + NativeInt(SectionBudget), 'VMT scan', 'Scan byte budget exhausted');
          end;
          AtOffset := S.Raw.Offset + ((Width - Integer(S.RVA mod Cardinal(Width))) mod Width);
          LastOffset := S.Raw.Offset + NativeInt(SectionBudget) - Width * 14;
          Inc(Scanned, SectionBudget);
          while AtOffset <= LastOffset do
          begin
            HeaderRVA64 := UInt64(S.RVA) + UInt64(AtOffset - S.Raw.Offset);
            CVA := ReadLE(Bytes, AtOffset, Width);
            Found := Candidate(Cardinal(HeaderRVA64), AtOffset, CVA, Item);
            // a table of Delphi 2 (found by its class name); a class that the layout with a pointer to itself has found already is not taken twice
            // (not inside the head of a class that is found already: with the head of a newer Delphi the same words fit the old layout by chance)
            if not Found and (Cardinal(HeaderRVA64) >= CoveredUpTo) then
              Found := CandidateOld(Cardinal(HeaderRVA64), AtOffset, Item) and not ByClassRVA.ContainsKey(Item.ClassRVA);
            if Found then CoveredUpTo := Item.ClassRVA;
            if Found then
            begin
              if not ByClassRVA.ContainsKey(Item.ClassRVA) then
              begin
                if Classes.Count = MaxClasses then
                begin
                  Complete := False;
                  Issue(diLimit, AtOffset, 'VMT scan', 'Class count budget exhausted');
                  Break;
                end;
                ByClassRVA.Add(Item.ClassRVA, Classes.Count);
                Classes.Add(Item);
              end
              else
                Issue(diAmbiguous, AtOffset, 'VMT scan', 'Duplicate class-pointer candidate');
            end;
            Inc(AtOffset, Width);
          end;
          if not Complete then Break;
        end;
        for J := 0 to Classes.Count - 1 do
        begin
          Item := Classes[J];
          try
            ReadTypeInfo(Item);
          except
            on E: EDelphiRead do Issue(E.Kind, E.Offset, Item.Name + ' RTTI', E.Message);
          end;
          try
            ReadMethods(Item);
          except
            on E: EDelphiRead do Issue(E.Kind, E.Offset, Item.Name + ' methods', E.Message);
          end;
          try
            ReadFields(Item);
          except
            on E: EDelphiRead do Issue(E.Kind, E.Offset, Item.Name + ' fields', E.Message);
          end;
          try
            ReadDynamicMethods(Item);
          except
            on E: EDelphiRead do Issue(E.Kind, E.Offset, Item.Name + ' dynamic methods', E.Message);
          end;
          if Item.ParentRefVA <> 0 then
          begin
            ParentVA := Dereference(Item.ParentRefVA);
            DirectParent := ClassIndex(Item.ParentRefVA);
            IndirectParent := ClassIndex(ParentVA);
            AtIndex := DirectParent;
            if AtIndex < 0 then AtIndex := IndirectParent;
            if (AtIndex = J) or ((DirectParent >= 0) and (IndirectParent >= 0) and
              (DirectParent <> IndirectParent)) then
            begin
              Issue(diAmbiguous, Item.Header.Offset, Item.Name, 'Ambiguous or self-referential parent');
              AtIndex := -1;
            end;
            Item.ParentIndex := AtIndex;
          end;
          Classes[J] := Item;
        end;
        Result.Classes := Classes.ToArray;
        Result.Issues := Issues.ToArray;
        Result.ScannedBytes := Scanned;
        Result.ScanComplete := Complete;
      finally
        ByClassRVA.Free;
      end;
    finally
      Issues.Free;
    end;
  finally
    Classes.Free;
  end;
end;

end.
