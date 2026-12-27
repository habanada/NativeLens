// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Matlab;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R-}{$Q-}

// A program that the MATLAB Compiler built carries a ZIP archive behind the program (the "MATLAB Compiler Archive": the files of the project, the metadata of the
// compiler, a signature). The archive is read from the bytes of the file (its central directory), so no file is unpacked to the disk and nothing is run.
// The .m files in it are protected by the compiler (the head V2MCC...), the other files (images, data, libraries) are plain.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TMatlabEntry = record
    Name: string;
    Size, PackedSize: Cardinal;
    Method: Word;
    Encrypted: Boolean;
    // the offset of the local header in the file
    HeaderOffset: Int64;
    // a .m file in the format of the compiler (the text of the program is not in it)
    Guarded: Boolean;
  end;

  TMatlabArchive = record
    Found: Boolean;
    // where the archive starts in the file
    Offset: Int64;
    Entries: TArray<TMatlabEntry>;
    // from the metadata of the compiler; empty when the file does not say
    Release, Version, ReleaseDate, Built, ContentType, McrVersion, Architectures: string;
    ProtectedCount, PlainSourceCount: Integer;
    Note: string;
  end;

// A quick look at the names in the file: True when it looks like a program of the MATLAB Compiler.
function MatlabLooksLike(const Bytes: TBytes): Boolean;
// Reads the central directory and the metadata. False with a Note when the file holds no such archive.
function ReadMatlabArchive(const Bytes: TBytes; out Archive: TMatlabArchive): Boolean;
// The data of an entry (decompressed), at most MaxSize bytes; False when it is larger, encrypted or damaged.
function MatlabEntryData(const Bytes: TBytes; const Entry: TMatlabEntry; MaxSize: Cardinal; out Data: TBytes): Boolean;
// The facts of the archive as lines of text: release, runtime, counts, the kinds of files. The licence number, the identifiers and the signature are left out.
function MatlabSummary(const Archive: TMatlabArchive): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Payloads;

function U16At(const B: TBytes; At: NativeInt): Word;
begin
  Result := Word(B[At]) or (Word(B[At + 1]) shl 8);
end;

function U32At(const B: TBytes; At: NativeInt): Cardinal;
begin
  Result := Cardinal(B[At]) or (Cardinal(B[At + 1]) shl 8) or (Cardinal(B[At + 2]) shl 16) or (Cardinal(B[At + 3]) shl 24);
end;

function FindText(const B: TBytes; const Needle: string; From, UpTo: NativeInt): Boolean;
var
  I, J, N: NativeInt;
begin
  Result := False;
  N := Length(Needle);
  if UpTo > Length(B) then UpTo := Length(B);
  if From < 0 then From := 0;
  I := From;
  while I + N <= UpTo do
  begin
    if B[I] = Ord(Needle[1]) then
    begin
      J := 1;
      while (J < N) and (B[I + J] = Ord(Needle[J + 1])) do Inc(J);
      if J = N then Exit(True);
    end;
    Inc(I);
  end;
end;

function MatlabLooksLike(const Bytes: TBytes): Boolean;
var
  L: NativeInt;
begin
  L := Length(Bytes);
  // the names of the first entries stand in the clear in the local headers, the whole list again at the end of the file
  Result := (FindText(Bytes, '.META/manifest.xml', 0, 8 * 1024 * 1024) and FindText(Bytes, 'fsroot/', 0, 8 * 1024 * 1024)) or
    (FindText(Bytes, '.META/manifest.xml', L - 4 * 1024 * 1024, L) and FindText(Bytes, 'fsroot/', L - 4 * 1024 * 1024, L));
end;

// the text between <Tag> and </Tag> (first one), '' when it is not there
function XmlValue(const Text, Tag: string): string;
var
  P, Q: Integer;
begin
  Result := '';
  P := Pos('<' + Tag, Text);
  if P = 0 then Exit;
  // behind the name comes the end of the tag or attributes
  Inc(P, Length(Tag) + 1);
  if (P > Length(Text)) or not ((Text[P] = '>') or (Text[P] = ' ')) then Exit;
  while (P <= Length(Text)) and (Text[P] <> '>') do Inc(P);
  Inc(P);
  Q := Pos('</' + Tag + '>', Text);
  if Q > P then Result := Trim(Copy(Text, P, Q - P));
end;

// the value of an attribute in the first tag that has it: name="value"
function AttrValue(const Text, Name: string): string;
var
  P, Q: Integer;
begin
  Result := '';
  P := Pos(' ' + Name + '="', Text);
  if P = 0 then Exit;
  Inc(P, Length(Name) + 3);
  Q := P;
  while (Q <= Length(Text)) and (Text[Q] <> '"') do Inc(Q);
  Result := Copy(Text, P, Q - P);
end;

function Latin1Text(const D: TBytes): string;
var
  I, N: Integer;
begin
  N := Length(D);
  if N > 400000 then N := 400000;
  SetLength(Result, N);
  for I := 0 to N - 1 do Result[I + 1] := Char(D[I]);
end;

function MatlabEntryData(const Bytes: TBytes; const Entry: TMatlabEntry; MaxSize: Cardinal; out Data: TBytes): Boolean;
var
  H, Start: Int64;
  Raw: TBytes;
begin
  Result := False;
  Data := nil;
  if Entry.Encrypted or (Entry.Size > MaxSize) then Exit;
  H := Entry.HeaderOffset;
  if (H < 0) or (H + 30 > Length(Bytes)) or (U32At(Bytes, H) <> $04034B50) then Exit;
  Start := H + 30 + U16At(Bytes, H + 26) + U16At(Bytes, H + 28);
  if Start + Int64(Entry.PackedSize) > Length(Bytes) then Exit;
  case Entry.Method of
    0:
      begin
        SetLength(Data, Entry.Size);
        if Entry.Size > 0 then Move(Bytes[Start], Data[0], Entry.Size);
        Result := True;
      end;
    8:
      begin
        if Entry.Size = 0 then
        begin
          SetLength(Data, 0);
          Exit(True);
        end;
        Result := InflateRaw(Bytes, Start, Entry.Size, Raw);
        if Result then Data := Raw;
      end;
  end;
end;

function EntryByName(const A: TMatlabArchive; const Name: string): Integer;
var
  I: Integer;
begin
  for I := 0 to High(A.Entries) do
    if A.Entries[I].Name = Name then Exit(I);
  Result := -1;
end;

function ReadMatlabArchive(const Bytes: TBytes; out Archive: TMatlabArchive): Boolean;
var
  L, E, CdOffset, CdSize, P: Int64;
  Count, I: Integer;
  NameLen, ExtraLen, CommentLen: Word;
  Entry: TMatlabEntry;
  List: TList<TMatlabEntry>;
  Data: TBytes;
  Text: string;
  Index: Integer;
begin
  Archive := Default(TMatlabArchive);
  Result := False;
  L := Length(Bytes);
  if L < 64 then
  begin
    Archive.Note := 'the file is too small';
    Exit;
  end;
  // the end of the central directory: PK 05 06, within the last 64 KB
  E := L - 22;
  while (E >= 0) and (E >= L - 22 - 65536) and not ((Bytes[E] = $50) and (Bytes[E + 1] = $4B) and (Bytes[E + 2] = 5) and (Bytes[E + 3] = 6)) do Dec(E);
  if (E < 0) or (E < L - 22 - 65536) then
  begin
    Archive.Note := 'no ZIP archive at the end of the file';
    Exit;
  end;
  Count := U16At(Bytes, E + 10);
  CdSize := U32At(Bytes, E + 12);
  CdOffset := U32At(Bytes, E + 16);
  if (CdSize = $FFFFFFFF) or (CdOffset = $FFFFFFFF) or (Count = $FFFF) then
  begin
    Archive.Note := 'a ZIP64 archive: not read';
    Exit;
  end;
  // the offsets in the directory count from the start of the archive, which lies behind the program
  Archive.Offset := E - CdSize - CdOffset;
  if (Archive.Offset < 0) or (E - CdSize < 0) then
  begin
    Archive.Note := 'the central directory does not fit the file';
    Exit;
  end;
  List := TList<TMatlabEntry>.Create;
  try
    P := E - CdSize;
    for I := 1 to Count do
    begin
      if (P + 46 > L) or (U32At(Bytes, P) <> $02014B50) then Break;
      NameLen := U16At(Bytes, P + 28);
      ExtraLen := U16At(Bytes, P + 30);
      CommentLen := U16At(Bytes, P + 32);
      if P + 46 + NameLen > L then Break;
      Entry := Default(TMatlabEntry);
      Entry.Encrypted := (U16At(Bytes, P + 8) and 1) <> 0;
      Entry.Method := U16At(Bytes, P + 10);
      Entry.PackedSize := U32At(Bytes, P + 20);
      Entry.Size := U32At(Bytes, P + 24);
      Entry.HeaderOffset := Archive.Offset + U32At(Bytes, P + 42);
      Entry.Name := Utf8Lenient(Bytes, P + 46, NameLen);
      List.Add(Entry);
      Inc(P, 46 + NameLen + ExtraLen + CommentLen);
    end;
    Archive.Entries := List.ToArray;
  finally
    List.Free;
  end;
  if Length(Archive.Entries) = 0 then
  begin
    Archive.Note := 'the archive holds no entry';
    Exit;
  end;
  // the metadata of the compiler: its presence is what makes the archive one of the MATLAB Compiler
  Index := EntryByName(Archive, 'metadata/mwcorePropertiesReleaseInfo.xml');
  if (Index >= 0) and MatlabEntryData(Bytes, Archive.Entries[Index], 65536, Data) then
  begin
    Text := Latin1Text(Data);
    Archive.Release := XmlValue(Text, 'release');
    Archive.Version := XmlValue(Text, 'version');
    Archive.ReleaseDate := XmlValue(Text, 'date');
    Index := Pos('<description>', Text);
    if Index > 0 then Archive.Release := Archive.Release + ' ' + XmlValue(Text, 'description');
  end;
  Index := EntryByName(Archive, 'metadata/mwcoreProperties.xml');
  if (Index >= 0) and MatlabEntryData(Bytes, Archive.Entries[Index], 65536, Data) then
  begin
    Text := Latin1Text(Data);
    Archive.ContentType := XmlValue(Text, 'contentTypeFriendlyName');
    if Archive.Release = '' then Archive.Release := XmlValue(Text, 'matlabRelease');
  end;
  Index := EntryByName(Archive, 'metadata/coreProperties.xml');
  if (Index >= 0) and MatlabEntryData(Bytes, Archive.Entries[Index], 65536, Data) then
    Archive.Built := XmlValue(Latin1Text(Data), 'dcterms:created');
  Index := EntryByName(Archive, '.META/manifest.xml');
  if (Index >= 0) and MatlabEntryData(Bytes, Archive.Entries[Index], 16 * 1024 * 1024, Data) then
  begin
    // only the head of the file: the tag of the manifest holds the identifiers, the licence number and the signature, which are not taken
    Text := Latin1Text(Data);
    if (AttrValue(Text, 'mcr-major-version') <> '') then
      Archive.McrVersion := AttrValue(Text, 'mcr-major-version') + '.' + AttrValue(Text, 'mcr-minor-version') + '.' + AttrValue(Text, 'mcr-release-version');
    Archive.Architectures := AttrValue(Text, 'supported_archs');
  end;
  // which .m files are protected
  for I := 0 to High(Archive.Entries) do
    if LowerCase(ExtractFileExt(Archive.Entries[I].Name)) = '.m' then
    begin
      Archive.Entries[I].Guarded := False;
      if MatlabEntryData(Bytes, Archive.Entries[I], 4 * 1024 * 1024, Data) and (Length(Data) >= 5) and
        (Data[0] = Ord('V')) and (Data[1] = Ord('2')) and (Data[2] = Ord('M')) and (Data[3] = Ord('C')) and (Data[4] = Ord('C')) then
        Archive.Entries[I].Guarded := True;
      if Archive.Entries[I].Guarded then Inc(Archive.ProtectedCount) else Inc(Archive.PlainSourceCount);
    end;
  Archive.Found := True;
  Result := True;
end;

function MatlabSummary(const Archive: TMatlabArchive): string;
var
  Counts: TDictionary<string, Integer>;
  Pair: TPair<string, Integer>;
  Ext: string;
  I, N, Shown: Integer;
  Sorted: TArray<TPair<string, Integer>>;
  Swap: TPair<string, Integer>;
  J: Integer;
  TotalSize: Int64;
begin
  Result := 'MATLAB Compiler archive';
  if Archive.Release <> '' then Result := Result + ', release ' + Archive.Release;
  Result := Result + #13#10;
  if Archive.Version <> '' then Result := Result + 'MATLAB version: ' + Archive.Version + #13#10;
  if Archive.ReleaseDate <> '' then Result := Result + 'release date: ' + Archive.ReleaseDate + #13#10;
  if Archive.McrVersion <> '' then Result := Result + 'MATLAB Runtime needed: ' + Archive.McrVersion + #13#10;
  if Archive.Architectures <> '' then Result := Result + 'platform: ' + Archive.Architectures + #13#10;
  if Archive.Built <> '' then Result := Result + 'archive created: ' + Archive.Built + #13#10;
  Result := Result + 'the archive starts at offset ' + IntToStr(Archive.Offset) + ' in the file' + #13#10;
  TotalSize := 0;
  Counts := TDictionary<string, Integer>.Create;
  try
    for I := 0 to High(Archive.Entries) do
    begin
      TotalSize := TotalSize + Archive.Entries[I].Size;
      if (Archive.Entries[I].Name <> '') and (Archive.Entries[I].Name[Length(Archive.Entries[I].Name)] = '/') then Continue;
      Ext := LowerCase(ExtractFileExt(Archive.Entries[I].Name));
      if Ext = '' then Ext := '(none)';
      if Counts.TryGetValue(Ext, N) then Counts[Ext] := N + 1 else Counts.Add(Ext, 1);
    end;
    Result := Result + IntToStr(Length(Archive.Entries)) + ' entries, ' + IntToStr(TotalSize) + ' bytes unpacked' + #13#10;
    Result := Result + '.m files: ' + IntToStr(Archive.ProtectedCount + Archive.PlainSourceCount) + ', of which ' + IntToStr(Archive.ProtectedCount) +
      ' are protected by the compiler (V2MCC) and ' + IntToStr(Archive.PlainSourceCount) + ' are plain text' + #13#10;
    SetLength(Sorted, Counts.Count);
    N := 0;
    for Pair in Counts do
    begin
      Sorted[N] := Pair;
      Inc(N);
    end;
    for I := 0 to High(Sorted) - 1 do
      for J := I + 1 to High(Sorted) do
        if (Sorted[J].Value > Sorted[I].Value) or ((Sorted[J].Value = Sorted[I].Value) and (Sorted[J].Key < Sorted[I].Key)) then
        begin
          Swap := Sorted[I];
          Sorted[I] := Sorted[J];
          Sorted[J] := Swap;
        end;
    Result := Result + 'kinds of files: ';
    Shown := 0;
    for I := 0 to High(Sorted) do
    begin
      if Shown >= 14 then Break;
      if Shown > 0 then Result := Result + ', ';
      Result := Result + Sorted[I].Key + ' ' + IntToStr(Sorted[I].Value);
      Inc(Shown);
    end;
    Result := Result + #13#10;
  finally
    Counts.Free;
  end;
end;

end.
