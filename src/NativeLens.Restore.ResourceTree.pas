// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.ResourceTree;

{$B-}

interface

uses System.SysUtils, NativeLens.Restore.Workbench;

const
  ModernResourceBudget = 16 * 1024 * 1024;
  ModernResourceRows = 4096;

type
  TModernResource = record
    TypeKey, NameKey: string;
    Language: Word;
    CodePage, Reserved, Rva: Cardinal;
    RootMeta, TypeMeta, NameMeta, Data: TBytes;
  end;
  TModernResourceList = TArray<TModernResource>;

function ModernResources(const AImage: TBytes): TModernResourceList;
function ModernResourceIndex(const ARows: TModernResourceList; const AType, AName: string;
  ALanguage: Word): Integer;
procedure ModernPutResource(var ARows: TModernResourceList; const AType, AName: string;
  ALanguage: Word; ACodePage: Cardinal; const AData: TBytes);
function ModernWriteResources(const AImage: TBytes; const ARows: TModernResourceList): TBytes;
function ModernBytesEqual(const A, B: TBytes): Boolean;
procedure ModernNeed(ACondition: Boolean; const AText: string);
function ModernRead(const B: TBytes; P: Int64; N: Integer): UInt64;
procedure ModernStore(var B: TBytes; P: Int64; N: Integer; V: UInt64);

implementation

uses System.Math, System.Generics.Collections, NativeLens.PeLayout;

procedure ModernNeed(ACondition: Boolean; const AText: string);
begin
  if not ACondition then raise ERestoreWorkbench.Create(AText);
end;

function ModernBytesEqual(const A, B: TBytes): Boolean;
begin
  Result := Length(A) = Length(B);
  if Result and (Length(A) > 0) then Result := CompareMem(@A[0], @B[0], Length(A));
end;

function ModernRead(const B: TBytes; P: Int64; N: Integer): UInt64;
begin
  ModernNeed((N > 0) and (N <= 8) and (P >= 0) and (P <= Length(B)) and
    (N <= Int64(Length(B)) - P), 'Truncated binary structure');
  Result := 0; Move(B[P], Result, N);
end;

procedure ModernStore(var B: TBytes; P: Int64; N: Integer; V: UInt64);
begin
  ModernNeed((N > 0) and (N <= 8) and (P >= 0) and (P <= Length(B)) and
    (N <= Int64(Length(B)) - P), 'Binary write outside allocation');
  if N < 8 then ModernNeed(V < (UInt64(1) shl (N * 8)), 'Binary value overflow');
  Move(V, B[P], N);
end;

function NumericKey(const S: string; out N: Integer): Boolean;
begin
  N := -1;
  Result := (Length(S) > 1) and (S[1] = '#') and TryStrToInt(Copy(S, 2, MaxInt), N) and
    (N >= 0) and (N <= 65535) and (S = '#' + IntToStr(N));
end;

procedure CheckKey(const S: string);
var N: Integer;
begin
  if NumericKey(S, N) then Exit;
  ModernNeed((Copy(S, 1, 5) = 'name:') and (Length(S) > 5) and
    (Length(S) <= 261) and (Pos(#0, S) = 0), 'Unsupported resource identifier');
end;

function ModernResourceIndex(const ARows: TModernResourceList; const AType, AName: string;
  ALanguage: Word): Integer;
var I: Integer;
begin
  for I := 0 to High(ARows) do
    if (ARows[I].TypeKey = AType) and (ARows[I].NameKey = AName) and
      (ARows[I].Language = ALanguage) then Exit(I);
  Result := -1;
end;

function ModernResources(const AImage: TBytes): TModernResourceList;
var Image: TWorkbenchImage; L: TLayout; D: TWorkbenchDirectory; Base, Size: Cardinal;
  Rows: TList<TModernResource>; Seen: TDictionary<Cardinal, Boolean>; Total: Int64;
  function At(R: UInt64; N: Int64): Int64;
  var I: Integer; S: TLayoutSection;
  begin
    ModernNeed((N > 0) and (R <= High(Cardinal)) and (R + UInt64(N) <= UInt64(High(Cardinal)) + 1), 'Resource RVA overflow');
    Result := LayoutRvaToOffset(L, R);
    ModernNeed((Result >= 0) and (Result <= Length(AImage)) and (N <= Int64(Length(AImage)) - Result), 'Resource payload is not file-backed');
    I := LayoutSectionOfRva(L, R);
    if I < 0 then ModernNeed(R + UInt64(N) <= L.SizeOfHeaders, 'Resource outside header mapping')
    else
    begin
      S := L.Sections[I];
      ModernNeed((R - S.VirtualAddress + UInt64(N) <= S.MappedRawSize) and
        (R - S.VirtualAddress + UInt64(N) <= S.MappedVirtualSize), 'Resource span crosses mapped section');
    end;
  end;
  function Rel(R: Cardinal; N: Integer): Int64;
  begin
    ModernNeed((N >= 0) and (UInt64(R) + Cardinal(N) <= Size), 'Resource structure exceeds directory extent');
    Result := At(UInt64(Base) + R, N);
  end;
  function Key(V: Cardinal): string;
  var P: Int64; N: Integer;
  begin
    if V and $80000000 = 0 then
    begin ModernNeed(V <= 65535, 'Resource ID exceeds WORD'); Exit('#' + UIntToStr(V)); end;
    V := V and $7FFFFFFF; P := Rel(V, 2); N := Integer(ModernRead(AImage, P, 2));
    ModernNeed((N > 0) and (N <= 256), 'Resource name length exceeds budget');
    P := Rel(V + 2, N * 2); Result := 'name:' + TEncoding.Unicode.GetString(AImage, Integer(P), N * 2);
    CheckKey(Result);
  end;
  procedure Walk(R: Cardinal; Depth: Integer; Row: TModernResource);
  var P, E, Q: Int64; Count, Named, I: Integer; V, C, N: Cardinal; K: string; Meta: TBytes;
    LocalKeys: TDictionary<string, Boolean>;
  begin
    ModernNeed((Depth <= 2) and (Seen.Count < ModernResourceRows * 3) and
      not Seen.ContainsKey(R), 'Cyclic, aliased or excessive resource directories');
    Seen.Add(R, True); P := Rel(R, 16); Meta := Copy(AImage, Integer(P), 12);
    case Depth of 0: Row.RootMeta := Meta; 1: Row.TypeMeta := Meta; 2: Row.NameMeta := Meta; end;
    Named := Integer(ModernRead(AImage, P + 12, 2)); Count := Named + Integer(ModernRead(AImage, P + 14, 2));
    ModernNeed(Count <= ModernResourceRows, 'Resource node count exceeds budget');
    LocalKeys := TDictionary<string, Boolean>.Create;
    try
      for I := 0 to Count - 1 do
      begin
        E := Rel(R + 16 + Cardinal(I) * 8, 8); V := Cardinal(ModernRead(AImage, E, 4)); C := Cardinal(ModernRead(AImage, E + 4, 4));
        ModernNeed(((V and $80000000) <> 0) = (I < Named), 'Invalid named/ID resource ordering');
        K := Key(V); ModernNeed(not LocalKeys.ContainsKey(K), 'Duplicate resource key'); LocalKeys.Add(K, True);
        if Depth < 2 then
        begin
          ModernNeed(C and $80000000 <> 0, 'Resource directory is not three levels');
          if Depth = 0 then Row.TypeKey := K else Row.NameKey := K;
          Walk(C and $7FFFFFFF, Depth + 1, Row);
        end
        else
        begin
          ModernNeed((C and $80000000 = 0) and (V <= 65535), 'Invalid resource language entry');
          ModernNeed(Rows.Count < ModernResourceRows, 'Resource row budget reached');
          Q := Rel(C, 16); Row.Language := Word(V); Row.Rva := Cardinal(ModernRead(AImage, Q, 4));
          N := Cardinal(ModernRead(AImage, Q + 4, 4)); Row.CodePage := Cardinal(ModernRead(AImage, Q + 8, 4));
          Row.Reserved := Cardinal(ModernRead(AImage, Q + 12, 4));
          ModernNeed((N <= ModernResourceBudget) and (Total + N <= ModernResourceBudget), 'Resource byte budget reached');
          Row.Data := nil; if N > 0 then Row.Data := Copy(AImage, Integer(At(Row.Rva, N)), Integer(N));
          Inc(Total, N); Rows.Add(Row);
        end;
      end;
    finally LocalKeys.Free; end;
  end;
begin
  Result := nil; Base := 0; Size := 0; Image := TWorkbenchImage.Create(AImage);
  try
    for D in Image.Directories do if D.Index = 2 then begin Base := D.Address; Size := D.Size; end;
  finally Image.Free; end;
  if (Base = 0) and (Size = 0) then Exit;
  ModernNeed((Base <> 0) and (Size >= 16) and (Size <= ModernResourceBudget), 'Invalid resource directory');
  ModernNeed(LayoutFromImage(AImage, L), 'Invalid PE mapping');
  Rows := TList<TModernResource>.Create; Seen := nil;
  try
    Seen := TDictionary<Cardinal, Boolean>.Create; Total := 0;
    Walk(0, 0, Default(TModernResource)); Result := Rows.ToArray;
  finally Seen.Free; Rows.Free; end;
end;

procedure ModernPutResource(var ARows: TModernResourceList; const AType, AName: string;
  ALanguage: Word; ACodePage: Cardinal; const AData: TBytes);
var I, J: Integer;
begin
  CheckKey(AType); CheckKey(AName); ModernNeed(Length(AData) <= ModernResourceBudget, 'Resource payload exceeds budget');
  I := ModernResourceIndex(ARows, AType, AName, ALanguage);
  if I < 0 then
  begin
    I := Length(ARows); ModernNeed(I < ModernResourceRows, 'Resource row budget reached'); SetLength(ARows, I + 1);
    ARows[I].TypeKey := AType; ARows[I].NameKey := AName; ARows[I].Language := ALanguage;
    if I > 0 then ARows[I].RootMeta := Copy(ARows[0].RootMeta);
    for J := 0 to I - 1 do if ARows[J].TypeKey = AType then
    begin
      ARows[I].TypeMeta := Copy(ARows[J].TypeMeta);
      if ARows[J].NameKey = AName then ARows[I].NameMeta := Copy(ARows[J].NameMeta);
    end;
  end;
  ARows[I].CodePage := ACodePage; ARows[I].Data := Copy(AData);
end;

type
  TResourceNode = class
    Key: string;
    Children: TObjectList<TResourceNode>;
    Meta: TBytes;
    Row: TModernResource;
    DirAt, NameAt, DataAt, PayloadAt: Cardinal;
    constructor Create(const AKey: string);
    destructor Destroy; override;
    function Child(const AKey: string; const AMeta: TBytes): TResourceNode;
  end;
constructor TResourceNode.Create(const AKey: string);
begin inherited Create; Key := AKey; Children := TObjectList<TResourceNode>.Create(True); end;
destructor TResourceNode.Destroy;
begin Children.Free; inherited; end;
function TResourceNode.Child(const AKey: string; const AMeta: TBytes): TResourceNode;
var N: TResourceNode;
begin
  for N in Children do if N.Key = AKey then
  begin ModernNeed(ModernBytesEqual(N.Meta, AMeta), 'Inconsistent resource directory metadata'); Exit(N); end;
  Result := TResourceNode.Create(AKey);
  try Result.Meta := Copy(AMeta); Children.Add(Result); except Result.Free; raise; end;
end;
function CompareKeys(const A, B: string): Integer;
var IA, IB, I: Integer; NA, NB: Boolean;
begin
  NA := NumericKey(A, IA); NB := NumericKey(B, IB);
  if NA and NB then Exit(IA - IB);
  if NA <> NB then Exit(Ord(NA) - Ord(NB));
  for I := 1 to Min(Length(A), Length(B)) do if A[I] <> B[I] then Exit(Ord(A[I]) - Ord(B[I]));
  Result := Length(A) - Length(B);
end;

function ModernWriteResources(const AImage: TBytes; const ARows: TModernResourceList): TBytes;
var Root, N: TResourceNode; R: TModernResource; Cursor: Cardinal; B: TBytes;
  Fixups: TList<Cardinal>; Image: TWorkbenchImage; AfterRows: TModernResourceList; I, J: Integer;
  function Alloc(Size, Alignment: Cardinal): Cardinal;
  begin
    Cursor := (Cursor + Alignment - 1) and not (Alignment - 1);
    ModernNeed(UInt64(Cursor) + Size <= ModernResourceBudget, 'Rebuilt resource tree exceeds budget');
    Result := Cursor; Inc(Cursor, Size);
  end;
  procedure Arrange(Node: TResourceNode; Depth: Integer);
  var I, J, Id: Integer; C: TResourceNode;
  begin
    if Depth = 3 then
    begin
      Node.DataAt := Alloc(16, 4); Node.PayloadAt := Alloc(Cardinal(Length(Node.Row.Data)) + 1, 4); Exit;
    end;
    for I := 1 to Node.Children.Count - 1 do
    begin
      J := I;
      while (J > 0) and (CompareKeys(Node.Children[J - 1].Key, Node.Children[J].Key) > 0) do
      begin Node.Children.Exchange(J - 1, J); Dec(J); end;
    end;
    Node.DirAt := Alloc(16 + Cardinal(Node.Children.Count) * 8, 4);
    for C in Node.Children do
    begin
      if not NumericKey(C.Key, Id) then C.NameAt := Alloc(2 + Cardinal(Length(C.Key) - 5) * 2, 2);
      Arrange(C, Depth + 1);
    end;
  end;
  procedure Emit(Node: TResourceNode; Depth: Integer);
  var I, Named, Id: Integer; C: TResourceNode; P, V: Cardinal; S: string;
  begin
    if Depth = 3 then
    begin
      ModernStore(B, Node.DataAt, 4, Node.PayloadAt); Fixups.Add(Node.DataAt);
      ModernStore(B, Node.DataAt + 4, 4, Length(Node.Row.Data));
      ModernStore(B, Node.DataAt + 8, 4, Node.Row.CodePage); ModernStore(B, Node.DataAt + 12, 4, Node.Row.Reserved);
      if Length(Node.Row.Data) > 0 then Move(Node.Row.Data[0], B[Node.PayloadAt], Length(Node.Row.Data)); Exit;
    end;
    if Length(Node.Meta) = 12 then Move(Node.Meta[0], B[Node.DirAt], 12);
    Named := 0; for C in Node.Children do if not NumericKey(C.Key, Id) then Inc(Named);
    ModernStore(B, Node.DirAt + 12, 2, Named); ModernStore(B, Node.DirAt + 14, 2, Node.Children.Count - Named);
    for I := 0 to Node.Children.Count - 1 do
    begin
      C := Node.Children[I]; P := Node.DirAt + 16 + Cardinal(I) * 8;
      if NumericKey(C.Key, Id) then V := Cardinal(Id)
      else
      begin
        V := C.NameAt or $80000000; S := Copy(C.Key, 6, MaxInt);
        ModernStore(B, C.NameAt, 2, Length(S)); Move(S[1], B[C.NameAt + 2], Length(S) * 2);
      end;
      ModernStore(B, P, 4, V);
      if Depth = 2 then ModernStore(B, P + 4, 4, C.DataAt)
      else ModernStore(B, P + 4, 4, C.DirAt or $80000000);
      Emit(C, Depth + 1);
    end;
  end;
begin
  ModernNeed((Length(ARows) > 0) and (Length(ARows) <= ModernResourceRows), 'Invalid resource row count');
  AfterRows := ModernResources(AImage);
  J := 0;
  if Length(AfterRows) = Length(ARows) then
    for R in ARows do
    begin
      I := ModernResourceIndex(AfterRows, R.TypeKey, R.NameKey, R.Language);
      if (I >= 0) and (AfterRows[I].CodePage = R.CodePage) and (AfterRows[I].Reserved = R.Reserved) and
        ModernBytesEqual(AfterRows[I].Data, R.Data) and ModernBytesEqual(AfterRows[I].RootMeta, R.RootMeta) and
        ModernBytesEqual(AfterRows[I].TypeMeta, R.TypeMeta) and ModernBytesEqual(AfterRows[I].NameMeta, R.NameMeta) then Inc(J);
    end;
  if J = Length(ARows) then Exit(Copy(AImage));
  Root := TResourceNode.Create(''); Fixups := nil;
  try
    Fixups := TList<Cardinal>.Create; Root.Meta := Copy(ARows[0].RootMeta);
    for I := 0 to High(ARows) do
    begin
      R := ARows[I]; CheckKey(R.TypeKey); CheckKey(R.NameKey);
      ModernNeed(ModernResourceIndex(ARows, R.TypeKey, R.NameKey, R.Language) = I, 'Duplicate resource identity');
      ModernNeed(ModernBytesEqual(R.RootMeta, Root.Meta), 'Inconsistent root resource metadata');
      N := Root.Child(R.TypeKey, R.TypeMeta).Child(R.NameKey, R.NameMeta).Child('#' + IntToStr(R.Language), nil); N.Row := R;
    end;
    Cursor := 0; Arrange(Root, 0); SetLength(B, Cursor); Emit(Root, 0);
    Image := TWorkbenchImage.Create(AImage);
    try Result := Image.InstallResources(B, Fixups.ToArray); finally Image.Free; end;
    AfterRows := ModernResources(Result); ModernNeed(Length(AfterRows) = Length(ARows), 'Resource count changed after rebuild');
    for R in ARows do
    begin
      J := ModernResourceIndex(AfterRows, R.TypeKey, R.NameKey, R.Language);
      ModernNeed((J >= 0) and (AfterRows[J].CodePage = R.CodePage) and (AfterRows[J].Reserved = R.Reserved) and
        ModernBytesEqual(AfterRows[J].Data, R.Data), 'Resource roundtrip verification failed');
    end;
  finally Fixups.Free; Root.Free; end;
end;

end.
