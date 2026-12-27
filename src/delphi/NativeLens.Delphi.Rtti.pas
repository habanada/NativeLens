// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Rtti;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What the classes carry beyond the published tables, per class:
//   Slots       the virtual method table: every slot from the class pointer on, with the code address, where the slot comes from (new in this
//               class, override of the parent's, inherited unchanged) and a name (the 8 virtuals of TObject, published and extended methods
//               that point to the same code)
//   Managed     the init table of the class: the fields the runtime initializes and finalizes (strings, interfaces, dynamic arrays, records)
//   Layout      the instance by offset: VMT pointer, inherited part, published and extended fields, managed fields, gaps
//   Properties  the extended property list (Delphi 2010 and later): visibility, type, accessors, attributes
//   Methods     the extended method list: visibility, dispatch, calling convention, parameters, result type, attributes
//   Attributes  attribute type names on the class
// The slot count of a class is not stored. It is bounded by the next block that follows the slots (the next class header or one of the tables of
// the class itself), and a slot ends at the first value that is not a code address; for this reason it is reported as "at most".

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources,
  NativeLens.Delphi.Classes, NativeLens.Delphi.InitTable, NativeLens.Delphi.TypeInfo;

type
  TDelphiSlotOrigin = (soNew, soOverride, soInherited);

  TDelphiVirtualSlot = record
    Index: Integer;              // negative: the standard virtuals of TObject, which sit in the header in front of the class pointer
    Offset: Integer;             // from the class pointer
    CodeVA: UInt64;
    CodeRVA: Cardinal;
    Origin: TDelphiSlotOrigin;
    DeclaredIn: string;          // the class the slot first appears in
    Name: string;                // empty if unknown
    NameSource: string;          // where the name comes from
  end;

  TDelphiLayoutKind = (lkVmtPointer, lkInherited, lkPublishedField, lkExtendedField, lkManagedField, lkUnknown, lkInferredField);

  TDelphiLayoutItem = record
    Offset, Size: Cardinal;      // Size: up to the next item (the size of the item itself is not stored)
    Natural: Cardinal;           // the size of the item itself if its type tells it, otherwise 0
    Kind: TDelphiLayoutKind;
    Name, TypeName, Note: string;
  end;

  TDelphiAttribute = record
    TypeName: string;
    CtorRVA: Cardinal;
    ArgBytes: Integer;
    ArgOffset: NativeInt;        // the argument bytes in the file
  end;

  TDelphiExtProperty = record
    Name, TypeName, Visibility: string;
    Getter, Setter, Stored: string;      // field at offset N / virtual slot N / code 0x... / none
    Attributes: TArray<TDelphiAttribute>;
    Source: TDelphiSpan;
  end;

  TDelphiMethodParam = record
    Name, TypeName, Mode: string;
    Flags: Byte;
    Offset: Word;
  end;

  TDelphiMethodSignature = record
    Name, Visibility, Dispatch, CallConv, ResultType: string;
    VmtIndex: Integer;
    Abstract, ClassMethod, HasSignature: Boolean;
    CodeRVA: Cardinal;
    Params: TArray<TDelphiMethodParam>;
    AbiParams: TArray<TDelphiMethodParam>;
    Attributes: TArray<TDelphiAttribute>;
    Text: string;                         // the declaration as text
    Source: TDelphiSpan;
  end;

  TDelphiClassRtti = record
    ClassIndex: Integer;
    SlotsComplete: Boolean;               // the slot count ended at a boundary that is known (not at the limit)
    Slots: TArray<TDelphiVirtualSlot>;
    Managed: TArray<TDelphiManagedField>;
    Layout: TArray<TDelphiLayoutItem>;
    Properties: TArray<TDelphiExtProperty>;
    Methods: TArray<TDelphiMethodSignature>;
    Attributes: TArray<TDelphiAttribute>;
  end;

  TDelphiRttiReport = record
    Types: TDelphiTypeCatalog;
    Classes: TArray<TDelphiClassRtti>;     // same order as the class catalog
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxVirtualSlots = 2048;

function ReadDelphiRtti(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; const Init: TDelphiInitTable): TDelphiRttiReport;
function DelphiLayoutKindText(Kind: TDelphiLayoutKind): string;
// The arguments of an attribute as text, decoded with the parameter types of the constructor of the attribute class: "'abc', 3, True". Types it cannot decode are shown as bytes.
function DecodeDelphiAttributeArguments(const Bytes: TBytes; const Rtti: TDelphiRttiReport; const Catalog: TDelphiClassCatalog; const Attr: TDelphiAttribute): string;
function DelphiSlotOriginText(Origin: TDelphiSlotOrigin): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  // the standard virtuals in front of the class pointer, the last one is Destroy at -1; Delphi 2009 and later have three more (in front of them)
  // the virtuals of TObject that sit in front of the class pointer, in memory order (Delphi 6 ... 2007: the first 8; 2009 and later: all 11, Equals/GetHashCode/ToString last).
  // Checked 2.12.2026 against the knowledge base: slot -4 of a 2009+ class holds the body of Destroy.
  ObjectSlotNames: array[0..10] of string = ('SafeCallException', 'AfterConstruction', 'BeforeDestruction', 'Dispatch', 'DefaultHandler', 'NewInstance',
    'FreeInstance', 'Destroy', 'Equals', 'GetHashCode', 'ToString');

function DelphiLayoutKindText(Kind: TDelphiLayoutKind): string;
begin
  case Kind of
    lkVmtPointer: Result := 'VMT pointer';
    lkInherited: Result := 'inherited';
    lkPublishedField: Result := 'published field';
    lkExtendedField: Result := 'field (extended RTTI)';
    lkManagedField: Result := 'managed field';
    lkInferredField: Result := 'field (found in the code)';
  else
    Result := 'unknown';
  end;
end;

function DelphiSlotOriginText(Origin: TDelphiSlotOrigin): string;
begin
  case Origin of
    soNew: Result := 'new';
    soOverride: Result := 'override';
  else
    Result := 'inherited';
  end;
end;

function VisibilityText(V: Integer): string;
begin
  case V and 3 of
    0: Result := 'private';
    1: Result := 'protected';
    2: Result := 'public';
  else
    Result := 'published';
  end;
end;

function CallConvText(B: Byte): string;
const
  Names: array[0..4] of string = ('register', 'cdecl', 'pascal', 'stdcall', 'safecall');
begin
  if B <= 4 then Result := Names[B] else Result := 'cc' + IntToStr(B);
end;

function Min2(A, B: Integer): Integer;
begin
  if A < B then Result := A else Result := B;
end;

function DecodeDelphiAttributeArguments(const Bytes: TBytes; const Rtti: TDelphiRttiReport; const Catalog: TDelphiClassCatalog; const Attr: TDelphiAttribute): string;
var
  C, M, Candidates: Integer;
  Stop: Integer;
  Best: string;
  BestExact: Boolean;

  function SizeOfType(const Name: string): Integer;
  var
    Lo: string;
    I2: Integer;
  begin
    Lo := LowerCase(Name);
    if (Lo = 'byte') or (Lo = 'boolean') or (Lo = 'shortint') or (Lo = 'ansichar') or (Lo = 'bytebool') then Exit(1);
    if (Lo = 'word') or (Lo = 'smallint') or (Lo = 'widechar') or (Lo = 'wordbool') then Exit(2);
    if (Lo = 'integer') or (Lo = 'cardinal') or (Lo = 'longint') or (Lo = 'longword') or (Lo = 'longbool') then Exit(4);
    if (Lo = 'int64') or (Lo = 'uint64') then Exit(8);
    // another type of the program: an enumeration takes the size of its ordinal type
    for I2 := 0 to High(Rtti.Types.Types) do
      if SameDelphiName(Rtti.Types.Types[I2].Name, Name) and (Rtti.Types.Types[I2].Kind in [tkInteger, tkChar, tkWChar, tkEnumeration]) then
        case Rtti.Types.Types[I2].OrdType of
          0, 1: Exit(1);
          2, 3: Exit(2);
        else
          Exit(4);
        end;
    Result := 0;
  end;

  // the arguments with one constructor: Exact when every parameter was decoded and no byte is left
  function Decode(const Params: TArray<TDelphiMethodParam>; out Exact: Boolean): string;
  var
    P, K, N, T, Len, At: Integer;
    Low, TypeName: string;
    V: UInt64;
    Start: Integer;
  begin
    Result := '';
    Exact := False;
    At := Attr.ArgOffset;
    Start := 0;
    // the first parameter of a method is Self
    if (Length(Params) > 0) and SameDelphiName(Params[0].Name, 'Self') then Start := 1;
    for P := Start to High(Params) do
    begin
      TypeName := Params[P].TypeName;
      Low := LowerCase(TypeName);
      if P > Start then Result := Result + ', ';
      if (Low = 'string') or (Low = 'unicodestring') or (Low = 'ansistring') or (Low = 'utf8string') or (Low = 'rawbytestring') or (Low = 'widestring') or (Low = 'shortstring') then
      begin
        // a string: length (2 bytes), then its characters as 8 bit text (UTF-8)
        if At + 2 > Stop then Exit(Result + '?');
        Len := Integer(ReadLE(Bytes, At, 2));
        Inc(At, 2);
        if At + Len > Stop then Exit(Result + '?');
        Result := Result + Chr(39) + Utf8Lenient(Bytes, At, Len) + Chr(39);
        Inc(At, Len);
      end
      else
      begin
        N := SizeOfType(TypeName);
        if (N = 0) or (At + N > Stop) then Exit(Result + '?');
        V := ReadLE(Bytes, At, N);
        Inc(At, N);
        if (Low = 'boolean') or (Low = 'bytebool') then
        begin
          if V <> 0 then Result := Result + 'True' else Result := Result + 'False';
        end
        else
        begin
          T := -1;
          for K := 0 to High(Rtti.Types.Types) do
            if SameDelphiName(Rtti.Types.Types[K].Name, TypeName) and (Rtti.Types.Types[K].Kind = tkEnumeration) then
            begin
              T := K;
              Break;
            end;
          if (T >= 0) and (V < UInt64(Length(Rtti.Types.Types[T].EnumNames))) then Result := Result + Rtti.Types.Types[T].EnumNames[V]
          else Result := Result + IntToStr(Int64(V));
        end;
      end;
    end;
    Exact := At = Stop;
    if not Exact then Result := Result + ' (' + IntToStr(Stop - At) + ' bytes left)';
  end;

  procedure Try_(const Params: TArray<TDelphiMethodParam>);
  var
    Text: string;
    Exact: Boolean;
  begin
    Inc(Candidates);
    try
      Text := Decode(Params, Exact);
    except
      on EDelphiRead do
      begin
        Text := '?';
        Exact := False;
      end;
    end;
    if (Best = '') or (Exact and not BestExact) then
    begin
      Best := Text;
      BestExact := Exact;
    end;
  end;

begin
  Result := '';
  if (Attr.ArgBytes = 0) or (Attr.ArgOffset <= 0) or (Attr.ArgOffset + Attr.ArgBytes > Length(Bytes)) then Exit;
  Stop := Attr.ArgOffset + Attr.ArgBytes;
  Best := '';
  BestExact := False;
  Candidates := 0;
  // the constructors of the attribute class (the methods Create); the one that uses exactly the bytes is the one that was called
  for C := 0 to High(Catalog.Classes) do
    if (Catalog.Classes[C].Name = Attr.TypeName) and (C <= High(Rtti.Classes)) then
      for M := 0 to High(Rtti.Classes[C].Methods) do
        if Rtti.Classes[C].Methods[M].HasSignature and SameDelphiName(Rtti.Classes[C].Methods[M].Name, 'Create') then
          Try_(Rtti.Classes[C].Methods[M].Params);
  if Candidates = 0 then
    Result := '(' + IntToStr(Attr.ArgBytes) + ' bytes, constructor not known)'
  else
  begin
    Result := Best;
    if (Candidates > 1) and not BestExact then Result := Result + ' (no constructor fits exactly)';
  end;
end;

function ReadDelphiRtti(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; const Init: TDelphiInitTable): TDelphiRttiReport;
var
  Bytes: TBytes;
  Width: Integer;
  ByRVA: TDictionary<Cardinal, Integer>;
  Done: TArray<Boolean>;
  HeaderStarts: TArray<Cardinal>;
  Issues: TList<TDelphiIssue>;

  procedure Issue(Offset: NativeInt; const Context, Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count >= 64 then Exit;
    V.Kind := diMalformed;
    V.Offset := Offset;
    V.Context := Context;
    V.Detail := Detail;
    Issues.Add(V);
  end;

  function Locate(VA: UInt64; out Offset, Room: NativeInt): Boolean;
  var
    R: Cardinal;
    Range: TDelphiSpan;
  begin
    Result := (VA <> 0) and Image.VAToRVA(VA, R) and Image.Tail(R, Range);
    if Result then
    begin
      Offset := Range.Offset;
      Room := Range.Size;
    end;
  end;

  function TypeNameOf(CellVA: UInt64): string;
  begin
    Result := DelphiTypeNameOfCell(Image, CellVA);
  end;

  function ShortAt(Offset: NativeInt; out Text: string): Integer;
  begin
    Text := '';
    Result := -1;
    if (Offset < 0) or (Offset >= Length(Bytes)) or (Offset + 1 + Bytes[Offset] > Length(Bytes)) then Exit;
    Text := DelphiName(Bytes, TDelphiSpan.At(Offset + 1, Bytes[Offset]));
    Result := 1 + Bytes[Offset];
  end;

  // attribute data: u16 length (counts itself), then entries {type cell, constructor, u16 length of the arguments, arguments}
  function ReadAttrData(Offset: NativeInt; out Attrs: TArray<TDelphiAttribute>; out Next: NativeInt): Boolean;
  var
    Len: Integer;
    Pos, EndAt: NativeInt;
    A: TDelphiAttribute;
    Ctor: UInt64;
    R: Cardinal;
    List: TList<TDelphiAttribute>;
  begin
    Result := False;
    Attrs := nil;
    Next := Offset;
    if Offset + 2 > Length(Bytes) then Exit;
    Len := Integer(ReadLE(Bytes, Offset, 2));
    if (Len < 2) or (Offset + Len > Length(Bytes)) then Exit;
    List := TList<TDelphiAttribute>.Create;
    try
      Pos := Offset + 2;
      EndAt := Offset + Len;
      while Pos + 2 * Width + 2 <= EndAt do
      begin
        A := Default(TDelphiAttribute);
        A.TypeName := TypeNameOf(ReadLE(Bytes, Pos, Width));
        Ctor := ReadLE(Bytes, Pos + Width, Width);
        if (Ctor <> 0) and Image.VAToRVA(Ctor, R) then A.CtorRVA := R;
        A.ArgBytes := Integer(ReadLE(Bytes, Pos + 2 * Width, 2));
        A.ArgOffset := Pos + 2 * Width + 2;
        if Pos + 2 * Width + 2 + A.ArgBytes > EndAt then Exit;
        List.Add(A);
        Inc(Pos, 2 * Width + 2 + A.ArgBytes);
      end;
      if Pos <> EndAt then Exit;
      Attrs := List.ToArray;
      Next := EndAt;
      Result := True;
    finally
      List.Free;
    end;
  end;

  function AccessorText(Value: UInt64): string;
  var
    Top: Cardinal;
    R: Cardinal;
  begin
    if Value = 0 then Exit('');
    if Width = 8 then Top := Cardinal(Value shr 56) else Top := Cardinal(Value shr 24);
    if Top = $FF then Exit('field at offset ' + IntToStr(Value and $FFFFFF));
    if Top = $FE then Exit('virtual slot ' + IntToStr(SmallInt(Value and $FFFF)));
    if Image.VAToRVA(Value, R) then Result := 'code 0x' + IntToHex(R, 8) else Result := 'value 0x' + IntToHex(Value, 1);
  end;

  // the class properties after the classic ones: PropCountEx, entries {flags, PPropInfo, attributes}, then the class's attributes
  procedure ReadExtendedProperties(const C: TDelphiClass; var R: TDelphiClassRtti);
  var
    Offset, Room, At, Next, InfoOff, InfoRoom: NativeInt;
    N, K, Used: Integer;
    Txt: string;
    Props: TList<TDelphiExtProperty>;
    P: TDelphiExtProperty;
    Info: UInt64;
    Attrs: TArray<TDelphiAttribute>;
    Flags: Byte;
  begin
    if (C.TypeInfoVA = 0) or not C.HasMatchingTypeInfo or not Locate(C.TypeInfoVA, Offset, Room) then Exit;
    // kind, name, class pointer, parent cell, count (u16), unit name, PropData
    At := Offset + 2 + Bytes[Offset + 1] + 2 * Width + 2;
    Used := ShortAt(At, Txt);
    if Used < 0 then Exit;
    Inc(At, Used);
    try
      N := Integer(ReadLE(Bytes, At, 2));
      Inc(At, 2);
      for K := 0 to N - 1 do
      begin
        Used := ShortAt(At + 4 * Width + 10, Txt);
        if Used < 0 then Exit;
        Inc(At, 4 * Width + 10 + Used);
      end;
      if C.HeaderSlots < 22 then Exit;
      N := Integer(ReadLE(Bytes, At, 2));
      Inc(At, 2);
      if (N < 0) or (N > 4096) then Exit;
      Props := TList<TDelphiExtProperty>.Create;
      try
        for K := 0 to N - 1 do
        begin
          Flags := Bytes[At];
          Info := ReadLE(Bytes, At + 1, Width);
          P := Default(TDelphiExtProperty);
          P.Source := TDelphiSpan.At(At, 1 + Width);
          P.Visibility := VisibilityText(Flags);
          if Locate(Info, InfoOff, InfoRoom) and (InfoRoom > 4 * Width + 11) then
          begin
            P.TypeName := TypeNameOf(ReadLE(Bytes, InfoOff, Width));
            P.Getter := AccessorText(ReadLE(Bytes, InfoOff + Width, Width));
            P.Setter := AccessorText(ReadLE(Bytes, InfoOff + 2 * Width, Width));
            P.Stored := AccessorText(ReadLE(Bytes, InfoOff + 3 * Width, Width));
            ShortAt(InfoOff + 4 * Width + 10, P.Name);
          end;
          if not ReadAttrData(At + 1 + Width, Attrs, Next) then
          begin
            Issue(At, 'ExtendedRTTI', 'Attribute data of an extended property of ' + C.Name + ' does not read');
            Break;
          end;
          P.Attributes := Attrs;
          Props.Add(P);
          At := Next;
        end;
        R.Properties := Props.ToArray;
      finally
        Props.Free;
      end;
      if ReadAttrData(At, Attrs, Next) then R.Attributes := Attrs;
    except
      on EDelphiRead do Exit;
    end;
  end;

  function ParamModeText(Flags: Byte): string;
  begin
    if Flags and $20 <> 0 then Result := 'out'
    else if Flags and 1 <> 0 then Result := 'var'
    else if Flags and 2 <> 0 then Result := 'const'
    else Result := '';
  end;

  // the trailer behind the name of an extended method entry: version, calling convention, result type, parameter offset (u16), count,
  // parameters {flags, type cell, offset (u16), name, attributes}, attributes of the method
  procedure DecodeSignature(const M: TDelphiExtendedMethod; var S: TDelphiMethodSignature);
  var
    At, Next, EndAt: NativeInt;
    Count, I, Used: Integer;
    Txt: string;
    Prm: TDelphiMethodParam;
    List, AbiList: TList<TDelphiMethodParam>;
    Attrs: TArray<TDelphiAttribute>;
    Params: string;
    Hidden: Boolean;
  begin
    S.HasSignature := False;
    if (M.Method.Extra.Size < 2 + Width + 3) or not Fits(M.Method.Extra.Offset, M.Method.Extra.Size, Length(Bytes)) then Exit;
    At := M.Method.Extra.Offset;
    EndAt := At + M.Method.Extra.Size;
    List := TList<TDelphiMethodParam>.Create;
    AbiList := TList<TDelphiMethodParam>.Create;
    try
      try
        S.CallConv := CallConvText(Bytes[At + 1]);
        S.ResultType := TypeNameOf(ReadLE(Bytes, At + 2, Width));
        Count := Bytes[At + 2 + Width + 2];
        At := At + 2 + Width + 3;
        for I := 0 to Count - 1 do
        begin
          if not Fits(At, Width + 4, EndAt) then Exit;
          Prm := Default(TDelphiMethodParam);
          Prm.Flags := Bytes[At];
          Prm.Offset := Word(ReadLE(Bytes, At + 1 + Width, 2));
          Prm.Mode := ParamModeText(Bytes[At]);
          Prm.TypeName := TypeNameOf(ReadLE(Bytes, At + 1, Width));
          Used := ShortAt(At + 1 + Width + 2, Txt);
          if (Used < 0) or (Used > EndAt - At - Width - 3) then Exit;
          Prm.Name := Txt;
          Hidden := Bytes[At] and $40 <> 0;
          At := At + 1 + Width + 2 + Used;
          if not Fits(At, 2, EndAt) or not ReadAttrData(At, Attrs, Next) or (Next <= At) or (Next > EndAt) then Exit;
          At := Next;
          AbiList.Add(Prm);
          if not Hidden then List.Add(Prm);
        end;
        if At < EndAt then
        begin
          if not Fits(At, 2, EndAt) or not ReadAttrData(At, Attrs, Next) or (Next <= At) or (Next > EndAt) then Exit;
          S.Attributes := Attrs;
        end;
      except
        on EDelphiRead do Exit;
      end;
      S.Params := List.ToArray;
      S.AbiParams := AbiList.ToArray;
      S.HasSignature := True;
      Params := '';
      for I := 0 to High(S.Params) do
      begin
        if I > 0 then Params := Params + '; ';
        if S.Params[I].Mode <> '' then Params := Params + S.Params[I].Mode + ' ';
        Params := Params + S.Params[I].Name + ': ' + S.Params[I].TypeName;
      end;
      if S.ResultType <> '' then
        S.Text := 'function ' + S.Name + '(' + Params + '): ' + S.ResultType + '; ' + S.CallConv + ';'
      else
        S.Text := 'procedure ' + S.Name + '(' + Params + '); ' + S.CallConv + ';';
      if S.Dispatch = 'virtual' then S.Text := S.Text + ' virtual;'
      else if S.Dispatch = 'dynamic' then S.Text := S.Text + ' dynamic;'
      else if S.Dispatch = 'message' then S.Text := S.Text + ' message;';
      if S.Abstract then S.Text := S.Text + ' abstract;';
    finally
      AbiList.Free;
      List.Free;
    end;
  end;

  procedure ReadMethodSignatures(const C: TDelphiClass; var R: TDelphiClassRtti);
  var
    I: Integer;
    S: TDelphiMethodSignature;
    M: TDelphiExtendedMethod;
    Flags: Word;
  begin
    SetLength(R.Methods, Length(C.ExtendedMethods));
    for I := 0 to High(C.ExtendedMethods) do
    begin
      M := C.ExtendedMethods[I];
      Flags := M.Flags;
      S := Default(TDelphiMethodSignature);
      S.Name := M.Method.Name;
      S.Visibility := VisibilityText(Flags shr 5);
      case (Flags shr 3) and 3 of
        0: S.Dispatch := 'static';
        1: S.Dispatch := 'virtual';
        2: S.Dispatch := 'dynamic';
      else
        S.Dispatch := 'message';
      end;
      S.Abstract := Flags and $80 <> 0;
      S.ClassMethod := Flags and 1 <> 0;
      S.VmtIndex := SmallInt(M.SlotBits);
      if M.Method.HasLocalCode then S.CodeRVA := M.Method.CodeRVA;
      S.Source := M.Reference;
      DecodeSignature(M, S);
      R.Methods[I] := S;
    end;
  end;

  // the class chain's slot lists must exist before a child's slots are compared with the parent's
  procedure BuildSlots(Index: Integer; var All: TArray<TDelphiClassRtti>);
  var
    C: TDelphiClass;
    ParentIdx, I, J, MaxSlots, Std, StdParent, PIdx: Integer;
    Offset, Room: NativeInt;
    VA: UInt64;
    RVA, Bound, Cand: Cardinal;
    Slot: TDelphiVirtualSlot;
    List: TList<TDelphiVirtualSlot>;
    Tables: array[0..6] of UInt64;
    Ended: Boolean;
  begin
    if Done[Index] then Exit;
    Done[Index] := True;
    C := Catalog.Classes[Index];
    ParentIdx := C.ParentIndex;
    if (ParentIdx >= 0) and (ParentIdx <> Index) then BuildSlots(ParentIdx, All);
    // the bound: the next class header, the own tables behind the class pointer
    Bound := High(Cardinal);
    for I := 0 to High(HeaderStarts) do
      if (HeaderStarts[I] > C.ClassRVA) and (HeaderStarts[I] < Bound) then Bound := HeaderStarts[I];
    Tables[0] := C.MethodVA; Tables[1] := C.FieldVA; Tables[2] := C.DynamicVA; Tables[3] := C.InitVA;
    Tables[4] := C.TypeInfoVA; Tables[5] := C.AutoVA; Tables[6] := C.InterfaceVA;
    for I := 0 to High(Tables) do
      if (Tables[I] <> 0) and Image.VAToRVA(Tables[I], Cand) and (Cand >= C.ClassRVA) and (Cand < Bound) then Bound := Cand;
    List := TList<TDelphiVirtualSlot>.Create;
    try
      Ended := False;
      // the standard virtuals sit in the header in front of the class pointer (Delphi 2009 and later: 11 of them, before: 8)
      Std := 0;
      // header sizes seen: 19 (Delphi 6 ... 2007), 22 (2009 and later, 32 bit), 25 (2009 and later, 64 bit)
      if (C.HeaderSlots = 22) or (C.HeaderSlots = 25) then Std := 11 else if C.HeaderSlots = 19 then Std := 8;
      StdParent := 0;
      if (ParentIdx >= 0) and (ParentIdx <> Index) then
        for I := 0 to High(All[ParentIdx].Slots) do
          if All[ParentIdx].Slots[I].Index < 0 then Inc(StdParent);
      if (Std > 0) and Locate(Image.ImageBase + C.ClassRVA - UInt64(Std * Width), Offset, Room) and (Room >= Std * Width) then
        for I := 0 to Std - 1 do
        begin
          VA := ReadLE(Bytes, Offset + I * Width, Width);
          Slot := Default(TDelphiVirtualSlot);
          Slot.Index := I - Std;
          Slot.Offset := (I - Std) * Width;
          Slot.CodeVA := VA;
          if (VA <> 0) and Image.VAToRVA(VA, RVA) then Slot.CodeRVA := RVA;
          List.Add(Slot);
        end;
      if Locate(Image.ImageBase + C.ClassRVA, Offset, Room) then
      begin
        MaxSlots := MaxVirtualSlots;
        if Bound <> High(Cardinal) then
        begin
          if (Bound - C.ClassRVA) div Cardinal(Width) < Cardinal(MaxSlots) then MaxSlots := Integer((Bound - C.ClassRVA) div Cardinal(Width));
          Ended := True;
        end;
        for I := 0 to MaxSlots - 1 do
        begin
          if (I + 1) * Width > Room then Break;
          VA := ReadLE(Bytes, Offset + I * Width, Width);
          if (VA = 0) or not Image.VAToRVA(VA, RVA) or not Image.IsCode(RVA) then Break;
          Slot := Default(TDelphiVirtualSlot);
          Slot.Index := I;
          Slot.Offset := I * Width;
          Slot.CodeVA := VA;
          Slot.CodeRVA := RVA;
          List.Add(Slot);
        end;
      end;
      All[Index].ClassIndex := Index;
      All[Index].SlotsComplete := Ended;
      // origin and names
      for I := 0 to List.Count - 1 do
      begin
        Slot := List[I];
        // the slot of the parent with the same index
        PIdx := -1;
        if (ParentIdx >= 0) and (ParentIdx <> Index) then
        begin
          PIdx := Slot.Index + StdParent;
          if (PIdx < 0) or (PIdx >= Length(All[ParentIdx].Slots)) or (All[ParentIdx].Slots[PIdx].Index <> Slot.Index) then PIdx := -1;
        end;
        if PIdx >= 0 then
        begin
          if All[ParentIdx].Slots[PIdx].CodeVA = Slot.CodeVA then Slot.Origin := soInherited else Slot.Origin := soOverride;
          Slot.DeclaredIn := All[ParentIdx].Slots[PIdx].DeclaredIn;
          Slot.Name := All[ParentIdx].Slots[PIdx].Name;
          Slot.NameSource := All[ParentIdx].Slots[PIdx].NameSource;
        end
        else
        begin
          Slot.Origin := soNew;
          Slot.DeclaredIn := C.Name;
          if (Slot.Index < 0) and (ParentIdx < 0) then
          begin
            Slot.Name := ObjectSlotNames[Slot.Index + Std];
            Slot.NameSource := 'TObject';
          end;
        end;
        // a published or extended method that points to the same code names the slot
        if Slot.Name = '' then
          for J := 0 to High(C.ExtendedMethods) do
            if C.ExtendedMethods[J].Method.HasLocalCode and (C.ExtendedMethods[J].Method.CodeRVA = Slot.CodeRVA) and
               (((C.ExtendedMethods[J].Flags shr 3) and 3) = 1) then
            begin
              Slot.Name := C.ExtendedMethods[J].Method.Name;
              Slot.NameSource := 'extended RTTI of ' + C.Name;
              Break;
            end;
        if Slot.Name = '' then
          for J := 0 to High(C.Methods) do
            if C.Methods[J].HasLocalCode and (C.Methods[J].CodeRVA = Slot.CodeRVA) then
            begin
              Slot.Name := C.Methods[J].Name;
              Slot.NameSource := 'published method of ' + C.Name;
              Break;
            end;
        List[I] := Slot;
      end;
      All[Index].Slots := List.ToArray;
    finally
      List.Free;
    end;
  end;

  procedure BuildManaged(const C: TDelphiClass; var R: TDelphiClassRtti);
  var
    T: TDelphiType;
  begin
    if (C.InitVA <> 0) and DecodeDelphiTypeAt(Image, C.InitVA, T) and (T.Kind in [tkRecord, tkMRecord]) then
      R.Managed := T.Managed;
  end;

  function ClassNameByVA(CellOrClassVA: UInt64): string;
  var
    RVA: Cardinal;
    Idx: Integer;
  begin
    Result := '';
    if (CellOrClassVA <> 0) and Image.VAToRVA(CellOrClassVA, RVA) and ByRVA.TryGetValue(RVA, Idx) then Result := Catalog.Classes[Idx].Name;
  end;

  procedure BuildLayout(Index: Integer; const C: TDelphiClass; var All: TArray<TDelphiClassRtti>);
  var
    Items: TList<TDelphiLayoutItem>;
    It: TDelphiLayoutItem;
    I, J, K: Integer;
    Tmp: TDelphiLayoutItem;
    ParentSize: Cardinal;
    Found: Boolean;
    EndOf: Cardinal;
    ParentName: string;
    ParentIdx: Integer;
  begin
    Items := TList<TDelphiLayoutItem>.Create;
    try
      It := Default(TDelphiLayoutItem);
      It.Offset := 0;
      It.Size := Width;
      It.Kind := lkVmtPointer;
      It.Name := 'VMT pointer';
      Items.Add(It);
      ParentIdx := C.ParentIndex;
      ParentSize := Width;
      ParentName := '';
      if (ParentIdx >= 0) and (ParentIdx <> Index) then
      begin
        ParentSize := Catalog.Classes[ParentIdx].InstanceSize;
        ParentName := Catalog.Classes[ParentIdx].Name;
        if ParentSize > Cardinal(Width) then
        begin
          It := Default(TDelphiLayoutItem);
          It.Offset := Width;
          It.Kind := lkInherited;
          It.Name := 'fields of ' + ParentName + ' and its ancestors';
          Items.Add(It);
        end;
      end;
      for I := 0 to High(C.ExtendedFields) do
      begin
        It := Default(TDelphiLayoutItem);
        It.Offset := C.ExtendedFields[I].InstanceOffset;
        It.Kind := lkExtendedField;
        It.Name := C.ExtendedFields[I].Name;
        It.TypeName := TypeNameOf(C.ExtendedFields[I].TypeRefVA);
        It.Natural := DelphiNaturalSize(Image, DelphiTypeKindOfCell(Image, C.ExtendedFields[I].TypeRefVA));
        It.Note := VisibilityText(C.ExtendedFields[I].Flags);
        Items.Add(It);
      end;
      for I := 0 to High(C.Fields) do
      begin
        Found := False;
        for J := 0 to Items.Count - 1 do
          if (Items[J].Kind = lkExtendedField) and (Items[J].Offset = C.Fields[I].InstanceOffset) and SameDelphiName(Items[J].Name, C.Fields[I].Name) then Found := True;
        if Found then Continue;
        It := Default(TDelphiLayoutItem);
        It.Offset := C.Fields[I].InstanceOffset;
        It.Kind := lkPublishedField;
        It.Name := C.Fields[I].Name;
        It.TypeName := ClassNameByVA(C.Fields[I].TypeClassVA);
        It.Note := 'published';
        Items.Add(It);
      end;
      for I := 0 to High(All[Index].Managed) do
      begin
        Found := False;
        for J := 0 to Items.Count - 1 do
          if Items[J].Offset = All[Index].Managed[I].Offset then
          begin
            It := Items[J];
            if It.Note <> '' then It.Note := It.Note + ', ';
            It.Note := It.Note + 'managed (' + All[Index].Managed[I].TypeName + ')';
            Items[J] := It;
            Found := True;
          end;
        if not Found then
        begin
          It := Default(TDelphiLayoutItem);
          It.Offset := All[Index].Managed[I].Offset;
          It.Kind := lkManagedField;
          It.Name := '(not published)';
          It.TypeName := All[Index].Managed[I].TypeName;
          It.Natural := DelphiNaturalSize(Image, DelphiTypeKindOfCell(Image, All[Index].Managed[I].TypeRefVA));
          It.Note := 'managed';
          Items.Add(It);
        end;
      end;
      // by offset
      for I := 1 to Items.Count - 1 do
      begin
        Tmp := Items[I];
        K := I - 1;
        while (K >= 0) and (Items[K].Offset > Tmp.Offset) do
        begin
          Items[K + 1] := Items[K];
          Dec(K);
        end;
        Items[K + 1] := Tmp;
      end;
      // sizes up to the next item; the area between the end of the inherited part and the first own item is not claimed
      for I := 0 to Items.Count - 1 do
      begin
        if I + 1 < Items.Count then EndOf := Items[I + 1].Offset else EndOf := C.InstanceSize;
        It := Items[I];
        if EndOf >= It.Offset then It.Size := EndOf - It.Offset else It.Size := 0;
        Items[I] := It;
      end;
      // the inherited part ends where the parent class ends; the space behind it up to the next item is the class's own (fields without RTTI)
      for I := Items.Count - 1 downto 0 do
        if (Items[I].Kind = lkInherited) and (Items[I].Offset + Items[I].Size > ParentSize) and (ParentSize > Items[I].Offset) then
        begin
          It := Default(TDelphiLayoutItem);
          It.Offset := ParentSize;
          It.Size := Items[I].Offset + Items[I].Size - ParentSize;
          It.Kind := lkUnknown;
          It.Name := '(not in RTTI)';
          It.Note := 'fields of this class without RTTI (private), padding, or the hidden monitor field of Delphi 2009 and later';
          Tmp := Items[I];
          Tmp.Size := ParentSize - Tmp.Offset;
          Items[I] := Tmp;
          Items.Insert(I + 1, It);
        end;
      // an item whose size is known and smaller than the space up to the next one leaves a gap: padding, or a field that has no RTTI
      for I := Items.Count - 1 downto 0 do
        if (Items[I].Natural > 0) and (Items[I].Size > Items[I].Natural) then
        begin
          It := Default(TDelphiLayoutItem);
          It.Offset := Items[I].Offset + Items[I].Natural;
          It.Size := Items[I].Size - Items[I].Natural;
          It.Kind := lkUnknown;
          It.Name := '(not in RTTI)';
          It.Note := 'padding or an unpublished field';
          Tmp := Items[I];
          Tmp.Size := Tmp.Natural;
          Items[I] := Tmp;
          Items.Insert(I + 1, It);
        end;
      All[Index].Layout := Items.ToArray;
    finally
      Items.Free;
    end;
  end;

var
  I: Integer;
  All: TArray<TDelphiClassRtti>;
begin
  Result := Default(TDelphiRttiReport);
  Bytes := Image.Bytes;
  Width := Image.Width;
  Issues := TList<TDelphiIssue>.Create;
  ByRVA := TDictionary<Cardinal, Integer>.Create;
  try
    Result.Types := ReadDelphiTypes(Image, Catalog, Init);
    SetLength(All, Length(Catalog.Classes));
    SetLength(Done, Length(Catalog.Classes));
    SetLength(HeaderStarts, Length(Catalog.Classes));
    for I := 0 to High(Catalog.Classes) do
    begin
      ByRVA.AddOrSetValue(Catalog.Classes[I].ClassRVA, I);
      HeaderStarts[I] := Catalog.Classes[I].HeaderRVA;
    end;
    for I := 0 to High(Catalog.Classes) do
      BuildSlots(I, All);
    for I := 0 to High(Catalog.Classes) do
    begin
      BuildManaged(Catalog.Classes[I], All[I]);
      ReadExtendedProperties(Catalog.Classes[I], All[I]);
      ReadMethodSignatures(Catalog.Classes[I], All[I]);
      BuildLayout(I, Catalog.Classes[I], All);
    end;
    Result.Classes := All;
    Result.Issues := Issues.ToArray;
  finally
    ByRVA.Free;
    Issues.Free;
  end;
end;

end.
