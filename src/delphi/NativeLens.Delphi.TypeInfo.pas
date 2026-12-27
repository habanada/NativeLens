// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.TypeInfo;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Decoder for the RTTI type records (PTypeInfo): integer, char, enumeration (with the names), float, string types, set, class, method pointer,
// variants, array, record (managed fields), interface (GUID), int64, dynamic array, class reference, pointer, procedure type.
// The types are collected from the type table of the module (Delphi 2010 and later: every RTTI type, grouped by unit) and from what the
// classes, properties and other types refer to. Layouts follow the Delphi 6 ... 12 type records; sizes and offsets that depend on the pointer width
// use the width of the image. Everything is read from the file as bytes; a record that does not read plausibly is skipped and reported.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources,
  NativeLens.Delphi.Classes, NativeLens.Delphi.InitTable;

const
  tkUnknown = 0; tkInteger = 1; tkChar = 2; tkEnumeration = 3; tkFloat = 4; tkString = 5; tkSet = 6; tkClass = 7; tkMethod = 8; tkWChar = 9;
  tkLString = 10; tkWString = 11; tkVariant = 12; tkArray = 13; tkRecord = 14; tkInterface = 15; tkInt64 = 16; tkDynArray = 17; tkUString = 18;
  tkClassRef = 19; tkPointer = 20; tkProcedure = 21; tkMRecord = 22;

type
  TDelphiManagedField = record
    TypeRefVA, TypeVA: UInt64;   // the cell and the type record it leads to
    TypeName: string;
    Offset: Cardinal;            // offset in the record / instance
  end;

  TDelphiType = record
    VA: UInt64;
    RVA: Cardinal;
    Source: TDelphiSpan;         // the part of the record that was read
    Kind: Byte;
    KindName, Name, UnitName: string;
    UnitIndex: Integer;          // index of the unit in the type table, -1 if the type did not come from it
    Detail: string;              // what it is, in one line
    OrdType: Byte;               // integer, char, enumeration: 0 Int8, 1 UInt8, 2 Int16, 3 UInt16, 4 Int32, 5 UInt32
    Guid: string;                // interface
    EnumNames: TArray<string>;
    Managed: TArray<TDelphiManagedField>;   // record
    RecordSize: Cardinal;
    Refs: TArray<UInt64>;        // cells of the types it refers to (PPTypeInfo)
  end;

  TDelphiTypeCatalog = record
    Types: TArray<TDelphiType>;
    UnitNames: TArray<string>;
    FromTypeTable: Integer;      // how many types the type table lists (not removed)
    Removed: Integer;            // slots whose type the linker removed
    Issues: TArray<TDelphiIssue>;
    Limited: Boolean;
  end;

function DelphiTypeKindName(Kind: Byte): string;
function ReadDelphiTypes(Image: TDelphiImage; const Classes: TDelphiClassCatalog; const Init: TDelphiInitTable; MaxTypes: Integer = 100000): TDelphiTypeCatalog;
function FindDelphiType(const Catalog: TDelphiTypeCatalog; TypeVA: UInt64): Integer;
// one type record at an address (a TTypeInfo, not the cell that leads to it)
function DecodeDelphiTypeAt(Image: TDelphiImage; TypeVA: UInt64; out T: TDelphiType): Boolean;
// the name of the type a PPTypeInfo cell leads to, empty if there is none
function DelphiTypeNameOfCell(Image: TDelphiImage; CellVA: UInt64): string;
// the kind of the type a cell leads to (tkInteger ...), -1 if there is none
function DelphiTypeKindOfCell(Image: TDelphiImage; CellVA: UInt64): Integer;
// the size of a variable of this type if the kind alone tells it (pointers, strings, interfaces, dynamic arrays, method pointers, floats, Int64), otherwise 0
function DelphiNaturalSize(Image: TDelphiImage; Kind: Integer): Cardinal;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function DelphiTypeKindName(Kind: Byte): string;
const
  Names: array[0..22] of string = ('unknown', 'integer', 'char', 'enumeration', 'float', 'shortstring', 'set', 'class', 'method', 'widechar', 'ansistring',
    'widestring', 'variant', 'array', 'record', 'interface', 'int64', 'dynamic array', 'unicodestring', 'class reference', 'pointer', 'procedure',
    'managed record');
begin
  if Kind <= High(Names) then Result := Names[Kind] else Result := 'kind ' + IntToStr(Kind);
end;

function OrdTypeName(B: Byte): string;
const
  Names: array[0..5] of string = ('Int8', 'UInt8', 'Int16', 'UInt16', 'Int32', 'UInt32');
begin
  if B <= 5 then Result := Names[B] else Result := 'ord' + IntToStr(B);
end;

function FloatTypeName(B: Byte): string;
const
  Names: array[0..4] of string = ('Single', 'Double', 'Extended', 'Comp', 'Currency');
begin
  if B <= 4 then Result := Names[B] else Result := 'float' + IntToStr(B);
end;

function CallConvName(B: Byte): string;
const
  Names: array[0..4] of string = ('register', 'cdecl', 'pascal', 'stdcall', 'safecall');
begin
  if B <= 4 then Result := Names[B] else Result := 'cc' + IntToStr(B);
end;

function ParamPrefix(Flags: Byte): string;
begin
  Result := '';
  if Flags and $20 <> 0 then Result := 'out '
  else if Flags and 1 <> 0 then Result := 'var '
  else if Flags and 2 <> 0 then Result := 'const ';
  if Flags and 4 <> 0 then Result := Result + 'array of ';
end;

function Max2(A, B: Integer): Integer;
begin
  if A > B then Result := A else Result := B;
end;

function FindDelphiType(const Catalog: TDelphiTypeCatalog; TypeVA: UInt64): Integer;
var
  Lo, Hi, Mid: Integer;
begin
  // the catalog is sorted by VA
  Lo := 0;
  Hi := High(Catalog.Types);
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if Catalog.Types[Mid].VA = TypeVA then Exit(Mid);
    if Catalog.Types[Mid].VA < TypeVA then Lo := Mid + 1 else Hi := Mid - 1;
  end;
  Result := -1;
end;

type
  TTypeReader = class
  private
    FImage: TDelphiImage;
    FBytes: TBytes;
    FWidth: Integer;
  public
    constructor Create(AImage: TDelphiImage);
    function Locate(VA: UInt64; out Offset, Room: NativeInt): Boolean;
    function Deref(CellVA: UInt64): UInt64;
    function ShortAt(Offset: NativeInt; out Text: string): Integer;
    function NameOfCell(CellVA: UInt64): string;
    function Decode(VA: UInt64; var T: TDelphiType): Boolean;
  end;

constructor TTypeReader.Create(AImage: TDelphiImage);
begin
  inherited Create;
  FImage := AImage;
  FBytes := AImage.Bytes;
  FWidth := AImage.Width;
end;

function TTypeReader.Locate(VA: UInt64; out Offset, Room: NativeInt): Boolean;
var
  R: Cardinal;
  Range: TDelphiSpan;
begin
  Result := (VA <> 0) and (VA <> 1) and FImage.VAToRVA(VA, R) and FImage.Tail(R, Range);
  if Result then
  begin
    Offset := Range.Offset;
    Room := Range.Size;
  end;
end;

function TTypeReader.Deref(CellVA: UInt64): UInt64;
var
  O, R: NativeInt;
begin
  Result := 0;
  if Locate(CellVA, O, R) and (R >= FWidth) then Result := ReadLE(FBytes, O, FWidth);
end;

// the short string at a file offset; answers the number of bytes it takes (length byte included), -1 if it does not fit
function TTypeReader.ShortAt(Offset: NativeInt; out Text: string): Integer;
var
  L: Integer;
begin
  Text := '';
  Result := -1;
  if (Offset < 0) or (Offset >= Length(FBytes)) then Exit;
  L := FBytes[Offset];
  if Offset + 1 + L > Length(FBytes) then Exit;
  Text := DelphiName(FBytes, TDelphiSpan.At(Offset + 1, L));
  Result := 1 + L;
end;

function TTypeReader.NameOfCell(CellVA: UInt64): string;
var
  VA: UInt64;
  O, R: NativeInt;
begin
  Result := '';
  if CellVA = 0 then Exit;
  VA := Deref(CellVA);
  if Locate(VA, O, R) and (R >= 2) and (O + 2 + FBytes[O + 1] <= Length(FBytes)) then
    Result := DelphiName(FBytes, TDelphiSpan.At(O + 2, FBytes[O + 1]));
end;

function TTypeReader.Decode(VA: UInt64; var T: TDelphiType): Boolean;
var
  O, Room, At, Start: NativeInt;
  K: Byte;
  Used, I, N, Count: Integer;
  Txt, Txt2, Params: string;
  Min, Max: Integer;
  Cell, Sig: UInt64;
  Names: TArray<string>;
  Refs: array of UInt64;
  F: TDelphiManagedField;
  MK, PFlags: Byte;

  procedure AddRef(C: UInt64);
  begin
    if (C = 0) or (C = 1) then Exit;
    SetLength(Refs, Length(Refs) + 1);
    Refs[High(Refs)] := C;
  end;

  function Ptr(Offset: NativeInt): UInt64;
  begin
    Result := ReadLE(FBytes, Offset, FWidth);
  end;

  function TypeText(C: UInt64): string;
  begin
    Result := NameOfCell(C);
    if Result = '' then Result := '?';
  end;

begin
  Result := False;
  if not Locate(VA, O, Room) or (Room < 3) then Exit;
  K := FBytes[O];
  if K > tkMRecord then Exit;
  Used := FBytes[O + 1];
  // the init table of a class is a record without a name
  if (O + 2 + Used > Length(FBytes)) or (Used = 0) and not (K in [tkRecord, tkMRecord]) then Exit;
  T := Default(TDelphiType);
  T.VA := VA;
  T.Kind := K;
  T.KindName := DelphiTypeKindName(K);
  T.Name := DelphiName(FBytes, TDelphiSpan.At(O + 2, Used));
  T.UnitIndex := -1;
  At := O + 2 + Used;
  Start := O;
  FImage.VAToRVA(VA, T.RVA);
  try
    case K of
      tkInteger, tkChar, tkWChar:
        begin
          Min := Integer(ReadLE(FBytes, At + 1, 4));
          Max := Integer(ReadLE(FBytes, At + 5, 4));
          T.OrdType := FBytes[At];
          T.Detail := Format('%s %d..%d (%s)', [T.KindName, Min, Max, OrdTypeName(FBytes[At])]);
          At := At + 9;
        end;
      tkEnumeration:
        begin
          T.OrdType := FBytes[At];
          Min := Integer(ReadLE(FBytes, At + 1, 4));
          Max := Integer(ReadLE(FBytes, At + 5, 4));
          Cell := Ptr(At + 9);
          At := At + 9 + FWidth;
          N := Max - Min + 1;
          // a boolean type (ByteBool, WordBool, LongBool) has the range of its storage but two names
          if (Min < 0) or (Max < Min) then N := 2;
          if (N < 0) or (N > 4096) then Exit;
          if (Cell <> 0) and (Deref(Cell) <> VA) then
          begin
            // a subrange: the names are in the base type
            AddRef(Cell);
            T.Detail := Format('subrange %d..%d of %s', [Min, Max, TypeText(Cell)]);
          end
          else
          begin
            SetLength(Names, N);
            for I := 0 to N - 1 do
            begin
              Used := ShortAt(At, Txt);
              if Used < 0 then Exit;
              Names[I] := Txt;
              Inc(At, Used);
            end;
            T.EnumNames := Names;
            Txt := '';
            for I := 0 to N - 1 do
              if I < 8 then
              begin
                if I > 0 then Txt := Txt + ', ';
                Txt := Txt + Names[I];
              end;
            if N > 8 then Txt := Txt + ', ... (' + IntToStr(N) + ' values)';
            T.Detail := 'enumeration (' + Txt + ')';
          end;
          Used := ShortAt(At, Txt);
          if (Used > 0) and (Txt <> '') then
          begin
            T.UnitName := Txt;
            Inc(At, Used);
          end;
        end;
      tkFloat:
        begin
          T.Detail := FloatTypeName(FBytes[At]);
          At := At + 1;
        end;
      tkString:
        begin
          T.Detail := 'string[' + IntToStr(FBytes[At]) + ']';
          At := At + 1;
        end;
      tkSet:
        begin
          Cell := Ptr(At + 1);
          AddRef(Cell);
          T.Detail := 'set of ' + TypeText(Cell);
          At := At + 1 + FWidth;
        end;
      tkClass:
        begin
          Cell := Ptr(At + FWidth);
          AddRef(Cell);
          Used := ShortAt(At + 2 * FWidth + 2, Txt);
          if Used > 0 then T.UnitName := Txt;
          T.Detail := 'class';
          if Cell <> 0 then T.Detail := T.Detail + ', parent ' + TypeText(Cell);
          At := At + 2 * FWidth + 2 + Max2(Used, 0);
        end;
      tkMethod:
        begin
          MK := FBytes[At];
          Count := FBytes[At + 1];
          Inc(At, 2);
          Params := '';
          for I := 0 to Count - 1 do
          begin
            PFlags := FBytes[At];
            Used := ShortAt(At + 1, Txt);
            if Used < 0 then Exit;
            Inc(At, 1 + Used);
            Used := ShortAt(At, Txt2);
            if Used < 0 then Exit;
            Inc(At, Used);
            if I > 0 then Params := Params + '; ';
            Params := Params + ParamPrefix(PFlags) + Txt + ': ' + Txt2;
          end;
          if MK = 1 then
          begin
            Used := ShortAt(At, Txt);
            if Used < 0 then Exit;
            Inc(At, Used);
            T.Detail := 'function (' + Params + '): ' + Txt + ' of object';
          end
          else
            T.Detail := 'procedure (' + Params + ') of object';
        end;
      tkLString: T.Detail := 'AnsiString';
      tkWString: T.Detail := 'WideString';
      tkUString: T.Detail := 'UnicodeString';
      tkVariant: T.Detail := 'Variant';
      tkArray:
        begin
          T.RecordSize := Cardinal(ReadLE(FBytes, At, 4));
          Count := Integer(ReadLE(FBytes, At + 4, 4));
          Cell := Ptr(At + 8);
          AddRef(Cell);
          T.Detail := Format('array[%d] of %s, %d bytes', [Count, TypeText(Cell), T.RecordSize]);
          At := At + 8 + FWidth;
        end;
      tkRecord, tkMRecord:
        begin
          T.RecordSize := Cardinal(ReadLE(FBytes, At, 4));
          Count := Integer(ReadLE(FBytes, At + 4, 4));
          At := At + 8;
          if (Count < 0) or (Count > 4096) or (At + Count * (FWidth + 4) > Length(FBytes)) then Exit;
          SetLength(T.Managed, Count);
          for I := 0 to Count - 1 do
          begin
            F := Default(TDelphiManagedField);
            F.TypeRefVA := Ptr(At);
            F.Offset := Cardinal(ReadLE(FBytes, At + FWidth, 4));
            F.TypeVA := Deref(F.TypeRefVA);
            F.TypeName := TypeText(F.TypeRefVA);
            AddRef(F.TypeRefVA);
            T.Managed[I] := F;
            Inc(At, FWidth + 4);
          end;
          T.Detail := Format('%s, %d bytes, %d managed field(s)', [T.KindName, T.RecordSize, Count]);
        end;
      tkInterface:
        begin
          Cell := Ptr(At);
          AddRef(Cell);
          At := At + FWidth;
          T.Detail := 'interface';
          if Cell <> 0 then T.Detail := T.Detail + ', parent ' + TypeText(Cell);
          // flags (1), GUID (16), unit name
          T.Guid := '{' + IntToHex(ReadLE(FBytes, At + 1, 4), 8) + '-' + IntToHex(ReadLE(FBytes, At + 5, 2), 4) + '-' + IntToHex(ReadLE(FBytes, At + 7, 2), 4) + '-';
          for I := 9 to 10 do T.Guid := T.Guid + IntToHex(FBytes[At + I], 2);
          T.Guid := T.Guid + '-';
          for I := 11 to 16 do T.Guid := T.Guid + IntToHex(FBytes[At + I], 2);
          T.Guid := T.Guid + '}';
          Used := ShortAt(At + 17, Txt);
          if Used > 0 then T.UnitName := Txt;
          At := At + 17 + Max2(Used, 0);
        end;
      tkInt64:
        begin
          T.Detail := Format('Int64 %d..%d', [Int64(ReadLE(FBytes, At, 8)), Int64(ReadLE(FBytes, At + 8, 8))]);
          At := At + 16;
        end;
      tkDynArray:
        begin
          Cell := Ptr(At + 4);
          if Cell = 0 then Cell := Ptr(At + 8 + FWidth);
          AddRef(Cell);
          T.RecordSize := Cardinal(ReadLE(FBytes, At, 4));
          Used := ShortAt(At + 8 + 2 * FWidth, Txt);
          if Used > 0 then T.UnitName := Txt;
          T.Detail := 'array of ' + TypeText(Cell);
          At := At + 8 + 2 * FWidth + Max2(Used, 0);
        end;
      tkClassRef:
        begin
          Cell := Ptr(At);
          AddRef(Cell);
          T.Detail := 'class of ' + TypeText(Cell);
          At := At + FWidth;
        end;
      tkPointer:
        begin
          Cell := Ptr(At);
          AddRef(Cell);
          if Cell <> 0 then T.Detail := '^' + TypeText(Cell) else T.Detail := 'Pointer';
          At := At + FWidth;
        end;
      tkProcedure:
        begin
          Sig := Ptr(At);
          At := At + FWidth;
          T.Detail := 'procedure type';
          if Locate(Sig, O, Room) and (Room > 4 + FWidth) and (FBytes[O] <> $FF) then
          begin
            // flags (1), calling convention (1), result type, parameter count, parameters {flags, type, name, attributes}
            Cell := Ptr(O + 2);
            Count := FBytes[O + 2 + FWidth];
            N := O + 3 + FWidth;
            Params := '';
            for I := 0 to Count - 1 do
            begin
              PFlags := FBytes[N];
              Used := ShortAt(N + 1 + FWidth, Txt);
              if Used < 0 then Break;
              if I > 0 then Params := Params + '; ';
              Params := Params + ParamPrefix(PFlags) + Txt + ': ' + TypeText(Ptr(N + 1));
              AddRef(Ptr(N + 1));
              N := N + 1 + FWidth + Used;
              // the attribute data of the parameter: its length counts itself
              N := N + ReadLE(FBytes, N, 2);
            end;
            AddRef(Cell);
            if Cell <> 0 then
              T.Detail := 'function (' + Params + '): ' + TypeText(Cell) + ' [' + CallConvName(FBytes[O + 1]) + ']'
            else
              T.Detail := 'procedure (' + Params + ') [' + CallConvName(FBytes[O + 1]) + ']';
          end;
        end;
    end;
  except
    on EDelphiRead do Exit;
  end;
  SetLength(T.Refs, Length(Refs));
  for I := 0 to High(Refs) do T.Refs[I] := Refs[I];
  T.Source := TDelphiSpan.At(Start, At - Start);
  Result := True;
end;

function DecodeDelphiTypeAt(Image: TDelphiImage; TypeVA: UInt64; out T: TDelphiType): Boolean;
var
  Reader: TTypeReader;
begin
  Reader := TTypeReader.Create(Image);
  try
    T := Default(TDelphiType);
    Result := Reader.Decode(TypeVA, T);
  finally
    Reader.Free;
  end;
end;

function DelphiTypeNameOfCell(Image: TDelphiImage; CellVA: UInt64): string;
var
  Reader: TTypeReader;
begin
  Reader := TTypeReader.Create(Image);
  try
    Result := Reader.NameOfCell(CellVA);
  finally
    Reader.Free;
  end;
end;

function DelphiTypeKindOfCell(Image: TDelphiImage; CellVA: UInt64): Integer;
var
  Reader: TTypeReader;
  VA: UInt64;
  O, R: NativeInt;
begin
  Result := -1;
  Reader := TTypeReader.Create(Image);
  try
    VA := Reader.Deref(CellVA);
    if Reader.Locate(VA, O, R) and (R >= 2) then Result := Image.Bytes[O];
  finally
    Reader.Free;
  end;
end;

function DelphiNaturalSize(Image: TDelphiImage; Kind: Integer): Cardinal;
begin
  case Kind of
    tkClass, tkLString, tkWString, tkUString, tkDynArray, tkInterface, tkPointer, tkClassRef, tkProcedure: Result := Image.Width;
    tkMethod: Result := 2 * Cardinal(Image.Width);
    tkInt64: Result := 8;
    tkVariant: Result := 16;
  else
    Result := 0;
  end;
end;

function ReadDelphiTypes(Image: TDelphiImage; const Classes: TDelphiClassCatalog; const Init: TDelphiInitTable; MaxTypes: Integer): TDelphiTypeCatalog;
var
  Reader: TTypeReader;
  Found: TDictionary<UInt64, Integer>;
  List: TList<TDelphiType>;
  Issues: TList<TDelphiIssue>;
  Queue: TList<Integer>;
  Width, I, J, UnitIdx: Integer;
  O, Room, P: NativeInt;
  Cell: UInt64;
  T: TDelphiType;
  Used: Integer;
  Txt: string;
  Units: TList<string>;
  Order: TArray<Integer>;
  Sorted: TArray<TDelphiType>;

  procedure Issue(Offset: NativeInt; const Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count >= 64 then Exit;
    V.Kind := diMalformed;
    V.Offset := Offset;
    V.Context := 'TypeInfo';
    V.Detail := Detail;
    Issues.Add(V);
  end;

  procedure Take(CellVA: UInt64; UnitIndex: Integer);
  var
    VA: UInt64;
    Idx: Integer;
  begin
    VA := Reader.Deref(CellVA);
    if (VA = 0) or (VA = CellVA) then Exit;
    if Found.TryGetValue(VA, Idx) then
    begin
      if (UnitIndex >= 0) and (List[Idx].UnitIndex < 0) then
      begin
        T := List[Idx];
        T.UnitIndex := UnitIndex;
        List[Idx] := T;
      end;
      Exit;
    end;
    if List.Count >= MaxTypes then
    begin
      Result.Limited := True;
      Exit;
    end;
    if Reader.Decode(VA, T) then
    begin
      T.UnitIndex := UnitIndex;
      Found.Add(VA, List.Count);
      List.Add(T);
      Queue.Add(List.Count - 1);
    end
    else
      Issue(0, 'Type record at 0x' + IntToHex(VA, 8) + ' does not read as RTTI');
  end;

  procedure SortOrder(Lo, Hi: Integer);
  var
    L, H, Pivot, Tmp: Integer;
  begin
    while Lo < Hi do
    begin
      L := Lo;
      H := Hi;
      Pivot := Order[(Lo + Hi) div 2];
      repeat
        while List[Order[L]].VA < List[Pivot].VA do Inc(L);
        while List[Order[H]].VA > List[Pivot].VA do Dec(H);
        if L <= H then
        begin
          Tmp := Order[L];
          Order[L] := Order[H];
          Order[H] := Tmp;
          Inc(L);
          Dec(H);
        end;
      until L > H;
      if H - Lo < Hi - L then
      begin
        SortOrder(Lo, H);
        Lo := L;
      end
      else
      begin
        SortOrder(L, Hi);
        Hi := H;
      end;
    end;
  end;

  procedure TakeVA(VA: UInt64);
  begin
    if (VA = 0) or Found.ContainsKey(VA) then Exit;
    if List.Count >= MaxTypes then
    begin
      Result.Limited := True;
      Exit;
    end;
    if Reader.Decode(VA, T) then
    begin
      Found.Add(VA, List.Count);
      List.Add(T);
      Queue.Add(List.Count - 1);
    end;
  end;

begin
  Result := Default(TDelphiTypeCatalog);
  Width := Image.Width;
  Reader := TTypeReader.Create(Image);
  Found := TDictionary<UInt64, Integer>.Create;
  List := TList<TDelphiType>.Create;
  Issues := TList<TDelphiIssue>.Create;
  Queue := TList<Integer>.Create;
  Units := TList<string>.Create;
  try
    // 1. the type table of the module: slots in unit order, 1 ends a unit
    if Init.HasTypeTable and (Init.TypeCount > 0) and (Init.TypeCount < 1000000) and Reader.Locate(Init.TypeTableVA, O, Room) and
       (NativeInt(Init.TypeCount) * Width <= Room) then
    begin
      // the unit names: UnitCount short strings one after the other
      if Reader.Locate(Init.UnitNamesVA, P, Room) then
        for I := 0 to Integer(Init.UnitCount) - 1 do
        begin
          Used := Reader.ShortAt(P, Txt);
          if Used < 0 then Break;
          Units.Add(Txt);
          Inc(P, Used);
        end;
      UnitIdx := 0;
      for I := 0 to Integer(Init.TypeCount) - 1 do
      begin
        Cell := ReadLE(Image.Bytes, O + I * Width, Width);
        if Cell = 1 then
        begin
          Inc(UnitIdx);
          Continue;
        end;
        if Cell = 0 then Continue;
        if Reader.Deref(Cell) = 0 then
        begin
          Inc(Result.Removed);
          Continue;
        end;
        Inc(Result.FromTypeTable);
        Take(Cell, UnitIdx);
      end;
    end;
    // 2. what the classes lead to
    for I := 0 to High(Classes.Classes) do
    begin
      TakeVA(Classes.Classes[I].TypeInfoVA);
      for J := 0 to High(Classes.Classes[I].Properties) do
        Take(Classes.Classes[I].Properties[J].TypeRefVA, -1);
      for J := 0 to High(Classes.Classes[I].ExtendedFields) do
        Take(Classes.Classes[I].ExtendedFields[J].TypeRefVA, -1);
    end;
    // 3. what the types refer to, until nothing new comes up
    I := 0;
    while I < Queue.Count do
    begin
      J := Queue[I];
      for P := 0 to High(List[J].Refs) do
        Take(List[J].Refs[P], -1);
      Inc(I);
    end;
    Result.Types := List.ToArray;
    // sorted by address (for the search): quicksort of the indices
    SetLength(Order, Length(Result.Types));
    for I := 0 to High(Order) do Order[I] := I;
    SortOrder(0, High(Order));
    SetLength(Sorted, Length(Order));
    for I := 0 to High(Order) do Sorted[I] := Result.Types[Order[I]];
    Result.Types := Sorted;
    SetLength(Result.UnitNames, Units.Count);
    for I := 0 to Units.Count - 1 do Result.UnitNames[I] := Units[I];
    for I := 0 to High(Result.Types) do
      if (Result.Types[I].UnitName = '') and (Result.Types[I].UnitIndex >= 0) and (Result.Types[I].UnitIndex < Units.Count) then
        Result.Types[I].UnitName := Units[Result.Types[I].UnitIndex];
    Result.Issues := Issues.ToArray;
  finally
    Units.Free;
    Queue.Free;
    Issues.Free;
    List.Free;
    Found.Free;
    Reader.Free;
  end;
end;

end.
