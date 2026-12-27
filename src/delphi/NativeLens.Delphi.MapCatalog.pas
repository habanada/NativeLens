// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.MapCatalog;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}Classes, SysUtils{$ELSE}System.Classes, System.SysUtils{$ENDIF},
  {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF},
  NativeLens.Delphi.Image, NativeLens.Delphi.Signatures, NativeLens.Delphi.CodeMask;

type
  TDelphiMapIndex = class
  private
    FNames: TDictionary<string,string>;
    FProfile: string;
    FWidth: Integer;
    FMasked: Boolean;
  public
    constructor Create(const Entries: array of TDelphiRoutineSignature; const Profile: string; Width: Integer); overload;
    // Masked = True: the bytes that depend on the link layout (distances of calls and jumps, absolute addresses, RIP-relative displacements; see
    // NativeLens.Delphi.CodeMask) are left out of the comparison, so that a routine is also found in another build of the same code
    constructor Create(const Entries: array of TDelphiRoutineSignature; const Profile: string; Width: Integer; Masked: Boolean); overload;
    destructor Destroy; override;
    function Lookup(Image: TDelphiImage; RVA: Cardinal; const Profile: string; out Symbol: string): TSignatureMatch;
  end;

// Detailed Delphi MAP for segment 0001, paired with its original linked image.
// Starts are independently identified instruction starts (e.g. direct-call targets).
// Units are exact approved RTL/VCL module names. Patterns are exact 24-byte prefixes.
function BuildDelphiMapCatalog(Image: TDelphiImage; Lines: TStrings; const Profile: string;
  const Units: array of string; const Starts: array of Cardinal): TArray<TDelphiRoutineSignature>;

function LoadMapCatalog(const Path, Profile: string; Width: Integer): TArray<TDelphiRoutineSignature>;
procedure SaveMapCatalog(const Path, Profile: string; Width: Integer;
  const Entries: array of TDelphiRoutineSignature);

implementation

uses NativeLens.Delphi.Binary;

function PrefixKey(const Bytes: TBytes; Offset: NativeInt): string;
var I: Integer;
begin
  SetLength(Result,24);
  for I := 0 to 23 do Result[I+1] := Char(Ord(Bytes[Offset+I])+1);
end;

// the key of 24 bytes of code with the address-dependent bytes masked: the bytes (masked ones 0) and, behind them, the mask
function MaskedPrefixKey(const Code: TBytes; Offset, Limit, Width: Integer): string;
var M, K: TBytes; I: Integer;
begin
  MaskCode(Code, Offset, 24, Limit, Width, M, K);
  SetLength(Result, 48);
  for I := 0 to 23 do
  begin
    Result[I + 1] := Char(Ord(M[I]) + 1);
    Result[I + 25] := Char(Ord(K[I]) + 1);
  end;
end;

constructor TDelphiMapIndex.Create(const Entries: array of TDelphiRoutineSignature;
  const Profile: string; Width: Integer);
begin
  Create(Entries, Profile, Width, False);
end;

constructor TDelphiMapIndex.Create(const Entries: array of TDelphiRoutineSignature;
  const Profile: string; Width: Integer; Masked: Boolean);
var I: Integer; Key, Name: string;
begin
  inherited Create;
  FMasked := Masked;
  FNames := TDictionary<string,string>.Create;
  if (Profile = '') or not (Width in [4,8]) then raise EArgumentException.Create('Invalid signature profile');
  FProfile := Profile;
  FWidth := Width;
  for I := 0 to High(Entries) do
  begin
    if (Entries[I].Width <> Width) or (Entries[I].Profile <> Profile) or
      (Length(Entries[I].Pattern) <> 24) or (Entries[I].Symbol = '') then
      raise EArgumentException.Create('Incompatible signature entry');
    if FMasked then Key := MaskedPrefixKey(Entries[I].Pattern, 0, 24, Width)
    else Key := PrefixKey(Entries[I].Pattern,0);
    if not FNames.TryGetValue(Key,Name) then FNames.Add(Key,Entries[I].Symbol)
    else if (Name <> '') and (Name <> Entries[I].Symbol) then FNames[Key] := '';
  end;
end;

destructor TDelphiMapIndex.Destroy;
begin
  FNames.Free;
  inherited Destroy;
end;

function TDelphiMapIndex.Lookup(Image: TDelphiImage; RVA: Cardinal;
  const Profile: string; out Symbol: string): TSignatureMatch;
var Span: TDelphiSpan;
begin
  Symbol := '';
  if (Image.Width <> FWidth) or (Profile <> FProfile) or not Image.IsCode(RVA) or
    not Image.Map(RVA,24,Span) then Exit(smAbsent);
  if FMasked then
  begin
    if not FNames.TryGetValue(MaskedPrefixKey(Image.Bytes, Span.Offset, Span.Offset + 24, FWidth), Symbol) then Exit(smAbsent);
  end
  else if not FNames.TryGetValue(PrefixKey(Image.Bytes,Span.Offset),Symbol) then Exit(smAbsent);
  if Symbol = '' then Exit(smAmbiguous);
  Result := smCandidate;
end;


function HexNumber(const S: string; out V: UInt64): Boolean; forward;

function CatalogHeader(const Profile: string; Width: Integer): string;
begin
  if (Profile = '') or (Pos(#9,Profile)+Pos(#10,Profile)+Pos(#13,Profile) <> 0) or
    not (Width in [4,8]) then raise EArgumentException.Create('Invalid catalog profile');
  Result := 'NLMAP1'+#9+Profile+#9+IntToStr(Width);
end;

function LoadMapCatalog(const Path, Profile: string; Width: Integer): TArray<TDelphiRoutineSignature>;
var Rows: TStringList; Stream: TFileStream; Line: string; I,J: Integer; V: UInt64;
begin
  Rows := TStringList.Create;
  try
    Stream := TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite);
    try
      if Stream.Size > 64*1024*1024 then raise EArgumentException.Create('Catalog exceeds size limit');
      Rows.LoadFromStream(Stream,TEncoding.UTF8);
    finally Stream.Free; end;
    if (Rows.Count = 0) or (Rows[0] <> CatalogHeader(Profile,Width)) or
      (Rows.Count > 500001) then raise EArgumentException.Create('Invalid catalog header or entry count');
    SetLength(Result,Rows.Count-1);
    for I := 0 to High(Result) do
    begin
      Line := Rows[I+1];
      if (Length(Line) < 50) or (Length(Line)>65536) or (Line[49]<>#9) then
        raise EArgumentException.Create('Invalid signature row');
      Result[I].Profile := Profile;
      Result[I].Width := Width;
      Result[I].Symbol := Copy(Line,50,MaxInt);
      SetLength(Result[I].Pattern,24);
      for J := 0 to 23 do
      begin
        if not HexNumber(Copy(Line,2*J+1,2),V) then raise EArgumentException.Create('Invalid pattern');
        Result[I].Pattern[J] := Byte(V);
      end;
    end;
  finally Rows.Free; end;
end;

procedure SaveMapCatalog(const Path, Profile: string; Width: Integer;
  const Entries: array of TDelphiRoutineSignature);
var Rows: TStringList; Line: string; I,J: Integer;
begin
  Rows := TStringList.Create;
  try
    Rows.Add(CatalogHeader(Profile,Width));
    for I := 0 to High(Entries) do
    begin
      if (Entries[I].Profile <> Profile) or (Entries[I].Width <> Width) or
        (Length(Entries[I].Pattern) <> 24) or (Entries[I].Symbol = '') or
        (Pos(#10,Entries[I].Symbol)+Pos(#13,Entries[I].Symbol) <> 0) then
        raise EArgumentException.Create('Invalid catalog entry');
      Line := '';
      for J := 0 to 23 do Line := Line + IntToHex(Entries[I].Pattern[J],2);
      Rows.Add(Line+#9+Entries[I].Symbol);
    end;
    Rows.SaveToFile(Path,TEncoding.UTF8);
  finally Rows.Free; end;
end;

function Token(const S: string; var P: Integer): string;
var
  First: Integer;
begin
  while (P <= Length(S)) and (S[P] <= ' ') do Inc(P);
  First := P;
  while (P <= Length(S)) and (S[P] > ' ') do Inc(P);
  Result := Copy(S, First, P - First);
end;

function HexNumber(const S: string; out V: UInt64): Boolean;
var
  I: Integer;
begin
  if (S = '') or (Length(S) > 16) then Exit(False);
  for I := 1 to Length(S) do
    if not (S[I] in ['0'..'9','a'..'f','A'..'F']) then Exit(False);
  Result := TryStrToUInt64('$' + S, V);
end;

function BuildDelphiMapCatalog(Image: TDelphiImage; Lines: TStrings; const Profile: string;
  const Units: array of string; const Starts: array of Cardinal): TArray<TDelphiRoutineSignature>;
type
  TContribution = record
    Start, Limit: UInt64;
    Name: string;
  end;
var
  Modules: TList<TContribution>;
  Symbols, Allowed: TStringList;
  Known: TDictionary<Cardinal,Boolean>;
  Output: TList<TDelphiRoutineSignature>;
  M: TContribution;
  I, P, Stage, J, Next, ModIndex: Integer;
  S, Address, Field, Name, ModuleName, Key: string;
  Offset, Size, Following, CodeSize, SegmentStart: UInt64;
  Base, RVA: Cardinal;
  Declared: Boolean;
  Span: TDelphiSpan;
begin
  if (Lines.Count > 1000000) or (Length(Starts) > 1000000) or (Profile = '') then
    raise EArgumentException.Create('Invalid MAP catalog input');
  if (Image.SectionCount = 0) or (Image.OverlapOffset >= 0) or Image.MappedLayout then
    raise EArgumentException.Create('Expected a file image with unambiguous code layout');
  Base := Image.Sections[0].RVA;
  if not Image.IsCode(Base) then raise EArgumentException.Create('Unsupported code segment');
  if Image.ImageBase > High(UInt64)-Base then raise EArgumentException.Create('Invalid image base');
  Known := TDictionary<Cardinal,Boolean>.Create;
  Modules := TList<TContribution>.Create;
  Symbols := TStringList.Create;
  Allowed := TStringList.Create;
  Output := TList<TDelphiRoutineSignature>.Create;
  try
    for RVA in Starts do Known.AddOrSetValue(RVA,True);
    for ModuleName in Units do Allowed.Add(ModuleName);
    Stage := 0;
    Declared := False;
    CodeSize := 0;
    for I := 0 to Lines.Count-1 do
    begin
      S := Trim(Lines[I]);
      if Length(S) > 65536 then raise EArgumentException.Create('Overlong MAP line');
      if SameText(S,'Detailed map of segments') then begin Stage := 1; Continue; end;
      if Pos('Publics by Name', S) > 0 then begin Stage := 2; Continue; end;
      if Pos('Publics by Value', S) > 0 then Break;
      P := 1;
      Address := Token(S,P);
      if Copy(Address,1,5) <> '0001:' then Continue;
      if not HexNumber(Copy(Address,6,MaxInt),Offset) then Continue;
      Field := Token(S,P);
      case Stage of
        0: begin
          if (Field = '') or (Field[Length(Field)] <> 'H') then Continue;
          if not HexNumber(Copy(Field,1,Length(Field)-1),Size) then Continue;
          Name := Token(S,P);
          if not SameText(Name,'.text') or not SameText(Token(S,P),'CODE') then Continue;
          SegmentStart := Image.ImageBase + UInt64(Base);
          if Declared or ((Offset <> 0) and (Offset <> SegmentStart)) or
            (Size > Image.Sections[0].VirtualEnd - Base) then
            raise EArgumentException.Create('MAP code segment disagrees with PE');
          CodeSize := Size;
          Declared := True;
        end;
        1: begin
          if not HexNumber(Field,Size) or (Size = 0) then Continue;
          if (Offset > CodeSize) or (Size > CodeSize-Offset) then
            raise EArgumentException.Create('MAP contribution exceeds segment');
          if Token(S,P) <> 'C=CODE' then Continue;
          ModuleName := '';
          while P <= Length(S) do
          begin
            Field := Token(S,P);
            if Copy(Field,1,2) = 'M=' then ModuleName := Copy(Field,3,MaxInt);
          end;
          if (Modules.Count > 0) and (Offset < Modules[Modules.Count-1].Limit) then
            raise EArgumentException.Create('Unsorted or overlapping MAP contributions');
          M.Start := Offset; M.Limit := Offset+Size; M.Name := ModuleName;
          Modules.Add(M);
        end;
        2: if (Offset < CodeSize) and (Field <> '') then
          Symbols.Add(IntToHex(Cardinal(Offset),8) + #9 + Field);
      end;
    end;
    if not Declared or (Modules.Count = 0) or (Symbols.Count = 0) then
      raise EArgumentException.Create('Expected detailed Delphi MAP with public names');
    Symbols.CaseSensitive := True;
    Symbols.Sort;
    ModIndex := 0;
    J := 0;
    while J < Symbols.Count do
    begin
      Key := Copy(Symbols[J],1,8);
      HexNumber(Key,Offset);
      Next := J+1;
      while (Next < Symbols.Count) and (Copy(Symbols[Next],1,8) = Key) do Inc(Next);
      while (ModIndex < Modules.Count) and (Modules[ModIndex].Limit <= Offset) do Inc(ModIndex);
      if ModIndex >= Modules.Count then Break;
      M := Modules[ModIndex];
      Following := CodeSize;
      if Next < Symbols.Count then HexNumber(Copy(Symbols[Next],1,8),Following);
      RVA := Base + Cardinal(Offset);
      if (Offset >= M.Start) and (Offset+24 <= M.Limit) and (Offset+24 <= Following) and
        (Allowed.IndexOf(M.Name) >= 0) and Known.ContainsKey(RVA) and Image.Map(RVA,24,Span) then
        for I := J to Next-1 do
        begin
          Name := Copy(Symbols[I],10,MaxInt);
          if not SameText(Copy(Name,1,Length(M.Name)+1), M.Name+'.') then
            Name := M.Name+'.'+Name;
          Output.Add(MakeRoutineSignature(Image,RVA,24,Name,Profile));
        end;
      J := Next;
    end;
    Result := Output.ToArray;
  finally
    Output.Free; Allowed.Free; Symbols.Free; Modules.Free; Known.Free;
  end;
end;
end.
