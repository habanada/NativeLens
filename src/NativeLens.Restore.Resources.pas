// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Resources;

// Static resource inventory and deterministic replacement of resource trees.
// Keys are '#<numeric id>' or 'name:<literal UTF-16 name>'; language is numeric.
{$B-}

interface

uses System.SysUtils, System.JSON;

const
  RestoreMaxResource = 1024 * 1024;
  RestoreMaxResourceTree = 16 * 1024 * 1024;
  RestoreMaxResourceRows = 4096;

type
  TRestoreResource = record
    TypeKey, NameKey: string;
    Language: Word;
    CodePage: Cardinal;
    Rva: Cardinal;
    Data: TBytes;
    function Hash: string;
  end;

function RestoreResources(const AImage: TBytes): TArray<TRestoreResource>;
function ResourceIndex(const ARows: TArray<TRestoreResource>; const AType, AName: string; ALanguage: Word): Integer;
function RewriteResource(const AImage: TBytes; const AType, AName: string; ALanguage: Word;
  const AExpectedHash: string; const AData: TBytes; ACodePage: Cardinal): TBytes;
function ResourceInventoryJson(const ARows: TArray<TRestoreResource>): TJSONArray;
// XML is parsed by MSXML6 with DTD and external resolution disabled. No network or execution.
function ManifestDetails(const AData: TBytes): TJSONObject;
function ManifestBytes(const AXml: string): TBytes;
function NewCompatibilityManifest(const AIdentity, ADpiMode: string; ACommonControls, ALongPath: Boolean;
  const ASupportedOs: TArray<string>): TBytes;
function DecodeStringTable(const AData: TBytes): TArray<string>;
function EncodeStringTable(const AStrings: TArray<string>): TBytes;

implementation

uses
  System.Classes, System.Generics.Collections, System.Generics.Defaults, System.Variants,
  Winapi.ActiveX, System.Win.ComObj, NativeLens.Restore.Layout, NativeLens.Restore.Pe,
  NativeLens.PeSections;

function TRestoreResource.Hash: string;
begin
  Result := RestoreHash(Data);
end;

function NumericKey(const AKey: string; out AId: Integer): Boolean;
begin
  AId := -1;
  Result := AKey.StartsWith('#') and TryStrToInt(Copy(AKey, 2, MaxInt), AId) and
    (AId >= 0) and (AId <= High(Word)) and (AKey = '#' + IntToStr(AId));
end;

procedure ValidateKey(const AKey: string);
var
  I: Integer;
begin
  if NumericKey(AKey, I) then Exit;
  RestoreRequire(AKey.StartsWith('name:') and (Length(AKey) > 5) and (Length(AKey) <= 261) and
    (Pos(#0, AKey) = 0), 'Invalid resource key');
end;

function ResourceIndex(const ARows: TArray<TRestoreResource>; const AType, AName: string; ALanguage: Word): Integer;
var I: Integer;
begin
  for I := 0 to High(ARows) do
    if (ARows[I].TypeKey = AType) and (ARows[I].NameKey = AName) and (ARows[I].Language = ALanguage) then Exit(I);
  Result := -1;
end;

function RestoreResources(const AImage: TBytes): TArray<TRestoreResource>;
var
  L: TRestoreLayout;
  BaseRva, Size: Cardinal;
  Rows: TList<TRestoreResource>;
  Seen: TDictionary<Cardinal, Boolean>;
  Total, Visits: Integer;

  function At(ARel: Cardinal; ASize: Integer): Int64;
  begin
    RestoreRequire(UInt64(ARel) + Cardinal(ASize) <= Size, 'Resource directory span outside declared size');
    Result := L.Offset(UInt64(BaseRva) + ARel, ASize);
  end;

  function Key(AValue: Cardinal): string;
  var P: Int64; N: Word; R: Cardinal;
  begin
    if (AValue and $80000000) = 0 then
    begin
      RestoreRequire(AValue <= High(Word), 'Invalid numeric resource identifier');
      Exit('#' + IntToStr(AValue));
    end;
    R := AValue and $7FFFFFFF;
    P := At(R, 2);
    N := Read16(AImage, P);
    RestoreRequire((N > 0) and (N <= 256), 'Unsupported resource name length');
    P := At(R + 2, Integer(N) * 2);
    Result := 'name:' + TEncoding.Unicode.GetString(AImage, Integer(P), Integer(N) * 2);
    ValidateKey(Result);
  end;

  procedure Walk(ARel: Cardinal; ALevel: Integer; const AType, AName: string);
  var
    P, E, D: Int64;
    Count, Named, I: Integer;
    RawKey, Child, DataSize: Cardinal;
    K: string;
    R: TRestoreResource;
  begin
    Inc(Visits);
    RestoreRequire((Visits <= RestoreMaxResourceRows * 3) and not Seen.ContainsKey(ARel), 'Aliased/cyclic resource directories');
    Seen.Add(ARel, True);
    P := At(ARel, 16);
    Named := Read16(AImage, P + 12);
    Count := Named + Read16(AImage, P + 14);
    RestoreRequire(Count <= RestoreMaxResourceRows, 'Resource directory entry limit');
    if Count > 0 then At(ARel + 16, Count * 8);
    for I := 0 to Count - 1 do
    begin
      E := At(ARel + 16 + Cardinal(I) * 8, 8);
      RawKey := Read32(AImage, E);
      RestoreRequire(((RawKey and $80000000) <> 0) = (I < Named), 'Resource entry order invalid');
      K := Key(RawKey);
      Child := Read32(AImage, E + 4);
      if ALevel < 2 then
      begin
        RestoreRequire((Child and $80000000) <> 0, 'Resource tree must have three levels');
        if ALevel = 0 then Walk(Child and $7FFFFFFF, 1, K, '')
        else Walk(Child and $7FFFFFFF, 2, AType, K);
      end
      else
      begin
        RestoreRequire(((Child and $80000000) = 0) and (RawKey <= High(Word)), 'Invalid resource language leaf');
        RestoreRequire(Rows.Count < RestoreMaxResourceRows, 'Resource row limit');
        D := At(Child, 16);
        R := Default(TRestoreResource);
        R.TypeKey := AType;
        R.NameKey := AName;
        R.Language := Word(RawKey);
        R.Rva := Read32(AImage, D);
        DataSize := Read32(AImage, D + 4);
        R.CodePage := Read32(AImage, D + 8);
        RestoreRequire((DataSize <= RestoreMaxResourceTree) and (Int64(Total) + DataSize <= RestoreMaxResourceTree), 'Resource data budget reached');
        if DataSize > 0 then R.Data := Copy(AImage, Integer(L.Offset(R.Rva, DataSize)), Integer(DataSize));
        Inc(Total, Integer(DataSize));
        Rows.Add(R);
      end;
    end;
  end;

var I, J: Integer;
begin
  Result := nil;
  L := TRestoreLayout.Read(AImage);
  if not L.Directory(AImage, 2, BaseRva, Size) then Exit;
  RestoreRequire((Size >= 16) and (Size <= RestoreMaxResourceTree), 'Unsupported resource directory size');
  Rows := TList<TRestoreResource>.Create;
  Seen := nil;
  try
    Seen := TDictionary<Cardinal, Boolean>.Create;
    Total := 0;
    Visits := 0;
    Walk(0, 0, '', '');
    Result := Rows.ToArray;
    for I := 0 to High(Result) do
      for J := 0 to I - 1 do
        RestoreRequire(not ((Result[I].TypeKey = Result[J].TypeKey) and (Result[I].NameKey = Result[J].NameKey) and
          (Result[I].Language = Result[J].Language)), 'Duplicate resource identity');
  finally
    Seen.Free;
    Rows.Free;
  end;
end;

type
  TResourceNode = class
    Key: string;
    Children: TObjectList<TResourceNode>;
    Row: TRestoreResource;
    DirAt, KeyAt, DataAt, PayloadAt: Cardinal;
    constructor Create(const AKey: string);
    destructor Destroy; override;
    function Child(const AKey: string): TResourceNode;
  end;

constructor TResourceNode.Create(const AKey: string);
begin
  inherited Create;
  Key := AKey;
  Children := TObjectList<TResourceNode>.Create(True);
end;

destructor TResourceNode.Destroy;
begin
  Children.Free;
  inherited;
end;

function TResourceNode.Child(const AKey: string): TResourceNode;
var N: TResourceNode;
begin
  for N in Children do if N.Key = AKey then Exit(N);
  Result := TResourceNode.Create(AKey);
  Children.Add(Result);
end;

function CompareResourceKeys(const A, B: string): Integer;
var IA, IB, I: Integer; NA, NB: Boolean;
begin
  NA := NumericKey(A, IA);
  NB := NumericKey(B, IB);
  if NA and NB then Exit(IA - IB);
  if NA <> NB then Exit(Ord(NA) - Ord(NB));
  for I := 1 to Length(A) do
  begin
    if I > Length(B) then Exit(1);
    if A[I] <> B[I] then Exit(Ord(A[I]) - Ord(B[I]));
  end;
  Result := Length(A) - Length(B);
end;

function RewriteResource(const AImage: TBytes; const AType, AName: string; ALanguage: Word;
  const AExpectedHash: string; const AData: TBytes; ACodePage: Cardinal): TBytes;
var
  Rows, After: TArray<TRestoreResource>;
  Root, N: TResourceNode;
  R: TRestoreResource;
  L: TRestoreLayout;
  Request: TSectionRequest;
  Buffer: TBytes;
  Cursor, Base: Cardinal;
  I, J: Integer;
  Msg: string;
  Manifest: TJSONObject;

  function Allocate(ASize, AAlign: Cardinal): Cardinal;
  begin
    Cursor := (Cursor + AAlign - 1) and not (AAlign - 1);
    RestoreRequire(UInt64(Cursor) + ASize <= RestoreMaxResourceTree, 'Rebuilt resource tree exceeds budget');
    Result := Cursor;
    Inc(Cursor, ASize);
  end;

  procedure Arrange(ANode: TResourceNode; ALevel: Integer);
  var C: TResourceNode; Id: Integer;
  begin
    if ALevel = 3 then
    begin
      ANode.DataAt := Allocate(16, 4);
      // Even an empty resource points to allocated data.
      ANode.PayloadAt := Allocate(Cardinal(Length(ANode.Row.Data)) + 1, 4);
      Exit;
    end;
    ANode.Children.Sort(TComparer<TResourceNode>.Construct(
      function(const A, B: TResourceNode): Integer
      begin Result := CompareResourceKeys(A.Key, B.Key); end));
    ANode.DirAt := Allocate(16 + Cardinal(ANode.Children.Count) * 8, 4);
    for C in ANode.Children do
    begin
      if not NumericKey(C.Key, Id) then C.KeyAt := Allocate(2 + Cardinal(Length(C.Key) - 5) * 2, 2);
      Arrange(C, ALevel + 1);
    end;
  end;

  procedure Emit(ANode: TResourceNode; ALevel: Integer);
  var C: TResourceNode; Named, K, Id: Integer; P, Value: Cardinal; S: string;
  begin
    if ALevel = 3 then
    begin
      RestoreRequire(UInt64(Base) + ANode.PayloadAt <= High(Cardinal), 'Resource RVA overflow');
      Put32(Buffer, ANode.DataAt, Base + ANode.PayloadAt);
      Put32(Buffer, ANode.DataAt + 4, Cardinal(Length(ANode.Row.Data)));
      Put32(Buffer, ANode.DataAt + 8, ANode.Row.CodePage);
      if Length(ANode.Row.Data) > 0 then Move(ANode.Row.Data[0], Buffer[ANode.PayloadAt], Length(ANode.Row.Data));
      Exit;
    end;
    Named := 0;
    for C in ANode.Children do if not NumericKey(C.Key, Id) then Inc(Named);
    Put16(Buffer, ANode.DirAt + 12, Word(Named));
    Put16(Buffer, ANode.DirAt + 14, Word(ANode.Children.Count - Named));
    for K := 0 to ANode.Children.Count - 1 do
    begin
      C := ANode.Children[K];
      P := ANode.DirAt + 16 + Cardinal(K) * 8;
      if NumericKey(C.Key, Id) then Value := Cardinal(Id)
      else
      begin
        Value := C.KeyAt or $80000000;
        S := Copy(C.Key, 6, MaxInt);
        Put16(Buffer, C.KeyAt, Word(Length(S)));
        Move(S[1], Buffer[C.KeyAt + 2], Length(S) * 2);
      end;
      Put32(Buffer, P, Value);
      if ALevel = 2 then Put32(Buffer, P + 4, C.DataAt)
      else Put32(Buffer, P + 4, C.DirAt or $80000000);
      Emit(C, ALevel + 1);
    end;
  end;

begin
  ValidateKey(AType);
  ValidateKey(AName);
  RestoreRequire(Length(AData) <= RestoreMaxResource, 'Replacement resource too large');
  if AType = '#24' then
  begin
    Manifest := ManifestDetails(AData);
    Manifest.Free;
  end;
  if AType = '#6' then DecodeStringTable(AData);
  Rows := RestoreResources(AImage);
  I := ResourceIndex(Rows, AType, AName, ALanguage);
  if I < 0 then
  begin
    RestoreRequire(AExpectedHash = '', 'Resource does not exist');
    RestoreRequire(Length(Rows) < RestoreMaxResourceRows, 'Resource row limit');
    I := Length(Rows);
    SetLength(Rows, I + 1);
    Rows[I].TypeKey := AType;
    Rows[I].NameKey := AName;
    Rows[I].Language := ALanguage;
  end
  else RestoreRequire((AExpectedHash <> '') and SameText(Rows[I].Hash, AExpectedHash), 'Resource precondition failed');
  Rows[I].CodePage := ACodePage;
  Rows[I].Data := Copy(AData);
  Root := TResourceNode.Create('');
  try
    for R in Rows do
    begin
      N := Root.Child(R.TypeKey).Child(R.NameKey).Child('#' + IntToStr(R.Language));
      N.Row := R;
    end;
    Cursor := 0;
    Arrange(Root, 0);
    Request := Default(TSectionRequest);
    Request.Name := '.nlrsrc';
    Request.VirtualSize := Cursor;
    Request.Characteristics := $40000040;
    L := TRestoreLayout.Read(AImage);
    RestoreRequire(L.DirCount > 2, 'PE has no resource directory slot');
    RestoreRequire(Int64(Length(AImage)) + Cursor + L.Layout.FileAlignment * 2 <= RestoreMaxImage, 'Image growth limit');
    if not AddSectionToImage(AImage, Request, Result, Msg) then raise ERestore.Create(Msg);
    L := TRestoreLayout.Read(Result);
    I := High(L.Layout.Sections);
    Base := L.Layout.Sections[I].VirtualAddress;
    SetLength(Buffer, Cursor);
    Emit(Root, 0);
    Move(Buffer[0], Result[L.Offset(Base, Cursor)], Cursor);
    Put32(Result, L.DirBase + 16, Base);
    Put32(Result, L.DirBase + 20, Cursor);
    // Existing section helper does not update SizeOfInitializedData.
    RestoreRequire(UInt64(Read32(Result, L.Opt + 8)) + L.Layout.Sections[I].RawSize <= High(Cardinal), 'Initialized data size overflow');
    Put32(Result, L.Opt + 8, Read32(Result, L.Opt + 8) + L.Layout.Sections[I].RawSize);
    After := RestoreResources(Result);
    RestoreRequire(Length(After) = Length(Rows), 'Resource count changed');
    for R in Rows do
    begin
      J := ResourceIndex(After, R.TypeKey, R.NameKey, R.Language);
      RestoreRequire((J >= 0) and (After[J].CodePage = R.CodePage) and BytesEqual(After[J].Data, R.Data), 'Resource verification failed');
    end;
  finally
    Root.Free;
  end;
end;

function ResourceInventoryJson(const ARows: TArray<TRestoreResource>): TJSONArray;
var R: TRestoreResource; O: TJSONObject;
begin
  Result := TJSONArray.Create;
  try
    for R in ARows do
    begin
      O := TJSONObject.Create;
      Result.AddElement(O);
      O.AddPair('type', R.TypeKey);
      O.AddPair('name', R.NameKey);
      O.AddPair('language', TJSONNumber.Create(Integer(R.Language)));
      O.AddPair('codePage', TJSONNumber.Create(Int64(R.CodePage)));
      O.AddPair('size', TJSONNumber.Create(Length(R.Data)));
      O.AddPair('rva', TJSONNumber.Create(Int64(R.Rva)));
      O.AddPair('sha256', R.Hash);
    end;
  except Result.Free; raise; end;
end;

// The COM objects (and the temporaries the compiler keeps for variant calls) must be released before CoUninitialize: this function ends first.
function ManifestDetailsOfText(const S: string): TJSONObject;
var
  Doc, Nodes, Node: OleVariant;
  I: Integer;
  Elements: TJSONArray;
  O: TJSONObject;
begin
  Result := nil;
  try
    Doc := CreateOleObject('Msxml2.DOMDocument.6.0');
    Doc.async := False;
    Doc.validateOnParse := False;
    Doc.resolveExternals := False;
    Doc.setProperty('ProhibitDTD', True);
    if not Boolean(Doc.loadXML(S)) then raise ERestore.Create('Invalid manifest XML: ' + VarToStr(Doc.parseError.reason));
    Node := Doc.documentElement;
    RestoreRequire((VarToStr(Node.baseName) = 'assembly') and (VarToStr(Node.namespaceURI) = 'urn:schemas-microsoft-com:asm.v1'),
      'Expected an asm.v1 assembly manifest');
    Result := TJSONObject.Create;
    try
      Result.AddPair('xml', S);
      Elements := TJSONArray.Create;
      Result.AddPair('elements', Elements);
      Nodes := Doc.selectNodes('//*[local-name()="requestedExecutionLevel" or local-name()="dpiAware" or local-name()="dpiAwareness" or local-name()="longPathAware" or local-name()="supportedOS" or local-name()="assemblyIdentity" or local-name()="dependency" or local-name()="activeCodePage"]');
      RestoreRequire(Integer(Nodes.length) <= 1024, 'Manifest element budget');
      for I := 0 to Integer(Nodes.length) - 1 do
      begin
        Node := Nodes.item[I];
        O := TJSONObject.Create;
        Elements.AddElement(O);
        O.AddPair('name', VarToStr(Node.baseName));
        O.AddPair('xml', VarToStr(Node.xml));
      end;
    except FreeAndNil(Result); raise; end;
  finally
    Node := Unassigned;
    Nodes := Unassigned;
    Doc := Unassigned;
  end;
end;

function ManifestDetails(const AData: TBytes): TJSONObject;
var
  Init: HResult;
  S: string;
  Skip: Integer;
begin
  RestoreRequire((Length(AData) > 0) and (Length(AData) <= RestoreMaxResource), 'Invalid manifest size');
  Skip := 0;
  if (Length(AData) >= 2) and (AData[0] = $FF) and (AData[1] = $FE) then
    S := TEncoding.Unicode.GetString(AData, 2, Length(AData) - 2)
  else if (Length(AData) >= 2) and (AData[0] = $FE) and (AData[1] = $FF) then
    S := TEncoding.BigEndianUnicode.GetString(AData, 2, Length(AData) - 2)
  else
  begin
    if (Length(AData) >= 3) and (AData[0] = $EF) and (AData[1] = $BB) and (AData[2] = $BF) then Skip := 3;
    S := TEncoding.UTF8.GetString(AData, Skip, Length(AData) - Skip);
  end;
  RestoreRequire(Pos(#0, S) = 0, 'Manifest contains NUL characters');
  Init := CoInitializeEx(nil, COINIT_APARTMENTTHREADED);
  if (Init < 0) and (Init <> HResult($80010106)) then OleCheck(Init);
  try
    Result := ManifestDetailsOfText(S);
  finally
    if Init >= 0 then CoUninitialize;
  end;
end;

function ManifestBytes(const AXml: string): TBytes;
var S: string; P: Integer; Details: TJSONObject;
begin
  S := TrimLeft(AXml);
  if S.StartsWith('<?xml') then
  begin
    P := Pos('?>', S);
    RestoreRequire(P > 0, 'Unterminated XML declaration');
    S := Copy(S, P + 2, MaxInt);
  end;
  S := '<?xml version="1.0" encoding="UTF-8"?>' + sLineBreak + S;
  Result := TEncoding.UTF8.GetBytes(S);
  Details := ManifestDetails(Result);
  Details.Free;
end;

function NewCompatibilityManifest(const AIdentity, ADpiMode: string; ACommonControls, ALongPath: Boolean;
  const ASupportedOs: TArray<string>): TBytes;
var S, Os, Dpi: string; C: Char; G: TGUID;
begin
  RestoreRequire((Length(AIdentity) > 0) and (Length(AIdentity) <= 128), 'Invalid assembly identity');
  for C in AIdentity do RestoreRequire(CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-']), 'Invalid assembly identity character');
  Dpi := LowerCase(ADpiMode);
  RestoreRequire((Dpi = '') or (Dpi = 'unaware') or (Dpi = 'system') or (Dpi = 'permonitor') or (Dpi = 'permonitorv2'), 'Unknown DPI mode');
  RestoreRequire(Length(ASupportedOs) <= 16, 'Supported OS list too long');
  S := '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">' + sLineBreak +
    '  <assemblyIdentity type="win32" name="' + AIdentity + '" version="1.0.0.0" processorArchitecture="*"/>' + sLineBreak;
  if ACommonControls then S := S + '  <dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>' + sLineBreak;
  if Length(ASupportedOs) > 0 then
  begin
    S := S + '  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>' + sLineBreak;
    for Os in ASupportedOs do
    begin
      G := StringToGUID(Os);
      S := S + '    <supportedOS Id="' + GUIDToString(G) + '"/>' + sLineBreak;
    end;
    S := S + '  </application></compatibility>' + sLineBreak;
  end;
  if (Dpi <> '') or ALongPath then
  begin
    S := S + '  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>' + sLineBreak;
    if Dpi <> '' then
    begin
      if Dpi = 'unaware' then Os := 'false' else if Dpi = 'system' then Os := 'true' else Os := 'true/pm';
      S := S + '    <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">' + Os + '</dpiAware>' + sLineBreak;
      if Dpi = 'permonitorv2' then Dpi := 'PerMonitorV2, PerMonitor'
      else if Dpi = 'permonitor' then Dpi := 'PerMonitor'
      else if Dpi = 'system' then Dpi := 'System'
      else Dpi := 'Unaware';
      S := S + '    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">' + Dpi + '</dpiAwareness>' + sLineBreak;
    end;
    if ALongPath then S := S + '    <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>' + sLineBreak;
    S := S + '  </windowsSettings></application>' + sLineBreak;
  end;
  Result := ManifestBytes(S + '</assembly>');
end;

function DecodeStringTable(const AData: TBytes): TArray<string>;
var I, P, N: Integer;
begin
  SetLength(Result, 16);
  P := 0;
  for I := 0 to 15 do
  begin
    N := Read16(AData, P);
    Inc(P, 2);
    CheckSpan(AData, P, N * 2);
    if N > 0 then Result[I] := TEncoding.Unicode.GetString(AData, P, N * 2);
    Inc(P, N * 2);
  end;
  RestoreRequire(P = Length(AData), 'Unexpected string table trailing data');
end;

function EncodeStringTable(const AStrings: TArray<string>): TBytes;
var I, P, N: Integer;
begin
  RestoreRequire(Length(AStrings) = 16, 'A string-table block contains exactly 16 entries');
  N := 32;
  for I := 0 to 15 do
  begin
    RestoreRequire(Length(AStrings[I]) <= High(Word), 'String-table entry too large');
    Inc(N, Length(AStrings[I]) * 2);
  end;
  RestoreRequire(N <= RestoreMaxResource, 'String table too large');
  SetLength(Result, N);
  P := 0;
  for I := 0 to 15 do
  begin
    N := Length(AStrings[I]);
    Put16(Result, P, Word(N));
    Inc(P, 2);
    if N > 0 then Move(AStrings[I][1], Result[P], N * 2);
    Inc(P, N * 2);
  end;
end;

end.
