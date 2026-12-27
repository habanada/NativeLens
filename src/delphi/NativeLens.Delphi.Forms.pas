// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Forms;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary;

type
  TDelphiFormProfile = (fpDelphi, fpFreePascal);
  TDelphiScalarKind = (fsNil, fsBoolean, fsSigned, fsUnsigned, fsSingleBits, fsDoubleBits,
    fsExtendedBits, fsCurrencyScaled, fsDateBits);

  TDelphiScalar = record
    Kind: TDelphiScalarKind;
    SignedValue: Int64;
    Bits: UInt64;
    ExtendedSignExponent: Word;
  end;

  TDelphiFormNodeKind = (fnObject, fnProperty, fnValue, fnSetMember, fnCollectionItem);

  TDelphiFormNode = record
    Kind: TDelphiFormNodeKind;
    Parent: Integer;
    Source, Name, Data: TDelphiSpan;
    Tag, Flags: Byte;
    Profile: TDelphiFormProfile;
    HasPosition: Boolean;
    Position: Int32;
  end;

  TDelphiForm = record
    FormatVersion: Byte;
    HasStreamPrefix: Boolean;
    Nodes: TArray<TDelphiFormNode>;
    TrailingBytes: TDelphiSpan;
  end;

function IsBinaryForm(const Bytes: TBytes; Data: TDelphiSpan): Boolean;
function ReadBinaryForm(const Bytes: TBytes; Data: TDelphiSpan; MaxNodes, MaxDepth: Integer;
  Profile: TDelphiFormProfile = fpDelphi): TDelphiForm;
function ReadFormText(const Bytes: TBytes; const Node: TDelphiFormNode): string;
function TryReadFormScalar(const Bytes: TBytes; const Node: TDelphiFormNode; out Value: TDelphiScalar): Boolean;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  TPF = $00465054;
  MaxNesting = 128;

function IsBinaryForm(const Bytes: TBytes; Data: TDelphiSpan): Boolean;
var
  Signature: UInt64;
begin
  if not Fits(Data.Offset, Data.Size, Length(Bytes)) or (Data.Size < 4) then
    Exit(False);
  if (Data.Size >= 5) and (Bytes[Data.Offset] = $FF) then
    Inc(Data.Offset);
  Signature := ReadLE(Bytes, Data.Offset, 4);
  Result := (Signature and $00FFFFFF = TPF) and (Signature shr 24 in [Ord('0'), Ord('1')]);
end;

function ReadBinaryForm(const Bytes: TBytes; Data: TDelphiSpan; MaxNodes, MaxDepth: Integer;
  Profile: TDelphiFormProfile): TDelphiForm;
var
  C: TDelphiCursor;
  Nodes: TList<TDelphiFormNode>;

  procedure CheckDepth(Depth: Integer);
  begin
    if Depth >= MaxDepth then
      raise EDelphiRead.CreateAt(diLimit, C.Position, 'DFM nesting limit reached');
  end;

  function AddNode(const Node: TDelphiFormNode): Integer;
  begin
    if Nodes.Count >= MaxNodes then
      raise EDelphiRead.CreateAt(diLimit, Node.Source.Offset, 'DFM node limit reached');
    Result := Nodes.Count;
    Nodes.Add(Node);
  end;

  function NewNode(Kind: TDelphiFormNodeKind; Parent: Integer): TDelphiFormNode;
  begin
    Result := Default(TDelphiFormNode);
    Result.Kind := Kind;
    Result.Parent := Parent;
    Result.Profile := Profile;
    Result.Source.Offset := C.Position;
  end;

  procedure Finish(Index: Integer);
  var
    Node: TDelphiFormNode;
  begin
    Node := Nodes[Index];
    Node.Source.Size := C.Position - Node.Source.Offset;
    Nodes[Index] := Node;
  end;

  function ReadPosition: Int32;
  var
    N: UInt64;
    Start: NativeInt;
  begin
    Start := C.Position;
    case C.U8 of
      2:
        begin
          N := C.U8;
          if N > $7F then Exit(Int32(N) - $100);
        end;
      3:
        begin
          N := C.U16;
          if N > $7FFF then Exit(Int32(N) - $10000);
        end;
      4:
        begin
          N := C.U32;
          if N > $7FFFFFFF then Exit(Int32(Int64(N) - $100000000));
        end;
    else
      raise EDelphiRead.CreateAt(diMalformed, Start, 'Invalid tagged DFM order');
    end;
    Result := Int32(N);
  end;

  procedure ReadProperties(Parent, Depth: Integer); forward;

  procedure ReadValue(Parent, Depth: Integer);
  var
    Node, Child: TDelphiFormNode;
    Index, ItemIndex: Integer;
    Count: UInt64;
    WireTag: Byte;
  begin
    CheckDepth(Depth);
    Node := NewNode(fnValue, Parent);
    Node.Tag := C.U8;
    WireTag := Node.Tag;
    if Profile = fpDelphi then
    begin
      if Node.Tag > 21 then
        raise EDelphiRead.CreateAt(diUnsupported, Node.Source.Offset,
          'Unknown Delphi DFM value tag ' + IntToStr(Node.Tag));
      if Node.Tag = 21 then WireTag := 23;
    end;
    case WireTag of
      0, 8, 9, 13: ;
      1, 11, 14:
        begin
          Index := AddNode(Node);
          while C.Peek <> 0 do
            case Node.Tag of
              1: ReadValue(Index, Depth + 1);
              11:
                begin
                  Child := NewNode(fnSetMember, Index);
                  Child.Data := C.ShortBytes;
                  Child.Source.Size := C.Position - Child.Source.Offset;
                  AddNode(Child);
                end;
              14:
                begin
                  Child := NewNode(fnCollectionItem, Index);
                  Child.HasPosition := C.Peek in [2, 3, 4];
                  if Child.HasPosition then
                    Child.Position := ReadPosition;
                  if C.U8 <> 1 then
                    raise EDelphiRead.CreateAt(diMalformed, C.Position - 1, 'DFM collection item must begin with list tag');
                  ItemIndex := AddNode(Child);
                  ReadProperties(ItemIndex, Depth + 1);
                  Finish(ItemIndex);
                end;
            end;
          C.U8;
          Finish(Index);
          Exit;
        end;
      2: Node.Data := C.Take(1);
      3: Node.Data := C.Take(2);
      4, 15: Node.Data := C.Take(4);
      5: Node.Data := C.Take(10);
      6, 7: Node.Data := C.ShortBytes;
      10, 12, 18, 20, 21:
        begin
          Count := C.U32;
          if Node.Tag in [18, 21] then
            Count := Count * 2;
          if Count > UInt64(C.Remaining) then
            raise EDelphiRead.CreateAt(diTruncated, C.Position, 'DFM payload exceeds resource');
          Node.Data := C.Take(NativeInt(Count));
        end;
      16, 17, 19, 22, 23: Node.Data := C.Take(8);
    else
      raise EDelphiRead.CreateAt(diUnsupported, Node.Source.Offset,
        'Unknown DFM value tag ' + IntToStr(Node.Tag));
    end;
    Node.Source.Size := C.Position - Node.Source.Offset;
    AddNode(Node);
  end;

  procedure ReadProperties(Parent, Depth: Integer);
  var
    Node: TDelphiFormNode;
    Index: Integer;
  begin
    CheckDepth(Depth);
    while C.Peek <> 0 do
    begin
      Node := NewNode(fnProperty, Parent);
      Node.Name := C.ShortBytes;
      Index := AddNode(Node);
      ReadValue(Index, Depth + 1);
      Finish(Index);
    end;
    C.U8;
  end;

  procedure ReadObject(Parent, Depth: Integer);
  var
    Node: TDelphiFormNode;
    Index: Integer;
  begin
    CheckDepth(Depth);
    Node := NewNode(fnObject, Parent);
    if C.Peek and $F0 = $F0 then
    begin
      Node.Flags := C.U8 and $0F;
      Node.HasPosition := (Node.Flags and 2) <> 0;
      if Node.HasPosition then
        Node.Position := ReadPosition;
    end;
    Node.Data := C.ShortBytes;
    if Node.Data.Size = 0 then
      raise EDelphiRead.CreateAt(diMalformed, Node.Source.Offset, 'Empty DFM class name');
    Node.Name := C.ShortBytes;
    Index := AddNode(Node);
    ReadProperties(Index, Depth + 1);
    while C.Peek <> 0 do
      ReadObject(Index, Depth + 1);
    C.U8;
    Finish(Index);
  end;

begin
  Result := Default(TDelphiForm);
  if (MaxNodes < 1) or (MaxDepth < 1) or (MaxDepth > MaxNesting) then
    raise EArgumentException.Create('Invalid DFM limits');
  if not IsBinaryForm(Bytes, Data) then
    raise EDelphiRead.CreateAt(diUnsupported, Data.Offset, 'Expected a TPF0 or TPF1 form stream');
  C := TDelphiCursor.Open(Bytes, Data);
  Result.HasStreamPrefix := C.Peek = $FF;
  if Result.HasStreamPrefix then
    C.U8;
  C.Take(3);
  Result.FormatVersion := C.U8 - Ord('0');
  Nodes := TList<TDelphiFormNode>.Create;
  try
    ReadObject(-1, 0);
    Result.Nodes := Nodes.ToArray;
    Result.TrailingBytes := C.Take(C.Remaining);
  finally
    Nodes.Free;
  end;
end;

function ReadFormText(const Bytes: TBytes; const Node: TDelphiFormNode): string;
begin
  if Node.Kind <> fnValue then raise EArgumentException.Create('Expected DFM value node');
  if (Node.Tag = 18) or ((Node.Tag = 21) and (Node.Profile = fpFreePascal)) then
    Exit(Utf16Text(Bytes, Node.Data));
  case Node.Tag of
    20:
      if Fits(Node.Data.Offset, Node.Data.Size, Length(Bytes)) then
        Result := Utf8Lenient(Bytes, Node.Data.Offset, Node.Data.Size)
      else
        raise EDelphiRead.CreateAt(diTruncated, Node.Data.Offset, 'DFM UTF-8 payload outside input');
    6, 7, 12: Result := ByteText(Bytes, Node.Data);
  else
    raise EArgumentException.Create('DFM node does not hold a string value');
  end;
end;

function TryReadFormScalar(const Bytes: TBytes; const Node: TDelphiFormNode; out Value: TDelphiScalar): Boolean;
var
  Size: Integer;
  Tag: Byte;
  Mask, Bits: UInt64;
begin
  Value := Default(TDelphiScalar);
  if Node.Kind <> fnValue then Exit(False);
  Tag := Node.Tag;
  if (Tag = 21) and (Node.Profile = fpDelphi) then Tag := 23;
  case Tag of
    0, 13:
      begin
        Value.Kind := fsNil;
        Exit(True);
      end;
    8, 9:
      begin
        Value.Kind := fsBoolean;
        Value.Bits := Ord(Tag = 9);
        Exit(True);
      end;
    2: Size := 1;
    3: Size := 2;
    4, 15: Size := 4;
    5: Size := 10;
    16, 17, 19, 22, 23: Size := 8;
  else
    Exit(False);
  end;
  if (Node.Data.Size <> Size) or not Fits(Node.Data.Offset, Size, Length(Bytes)) then Exit(False);
  if Size = 10 then
  begin
    Value.Kind := fsExtendedBits;
    Value.Bits := ReadLE(Bytes, Node.Data.Offset, 8);
    Value.ExtendedSignExponent := Word(ReadLE(Bytes, Node.Data.Offset + 8, 2));
    Exit(True);
  end;
  Bits := ReadLE(Bytes, Node.Data.Offset, Size);
  Value.Bits := Bits;
  case Tag of
    2, 3, 4, 16, 19:
      begin
        if Tag = 16 then Value.Kind := fsCurrencyScaled else Value.Kind := fsSigned;
        if Size < 8 then
        begin
          Mask := UInt64(1) shl (Size * 8 - 1);
          if (Bits and Mask) <> 0 then
            Bits := Bits or not ((Mask shl 1) - 1);
        end;
        Move(Bits, Value.SignedValue, SizeOf(Bits));
      end;
    15: Value.Kind := fsSingleBits;
    17: Value.Kind := fsDateBits;
    22: Value.Kind := fsUnsigned;
    23: Value.Kind := fsDoubleBits;
  end;
  Result := True;
end;

end.
