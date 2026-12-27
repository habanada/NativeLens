// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Packages;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary,
  NativeLens.Delphi.Image, NativeLens.Delphi.Resources;

type
  TBplImport = record
    Name: string;
    Descriptor, NameBytes: TDelphiSpan;
  end;

  TBplImports = record
    Items: TArray<TBplImport>;
    Issues: TArray<TDelphiIssue>;
    Complete: Boolean;
  end;

  // SHA256 is the host-supplied hash of the original on-disk file in both records.
  // A capture with only relocated memory bytes must leave this field empty.
  TBplFileIdentity = record
    Path, SHA256: string;
    PointerSize: Integer;
  end;

  TBplMatch = record
    FileIndex: Integer;
    Compatible, ObservedPath, ObservedContent: Boolean;
  end;

  TBplResolution = record
    Alternatives: TArray<TBplMatch>;
    MatchedFileIndex: Integer; // Unique architecture + observed file content match, otherwise -1.
  end;

function ReadBplImports(Image: TDelphiImage; MaxDescriptors: Integer = 4096): TBplImports;
function ResolveBplImport(const Request: TBplImport; HostWidth: Integer;
  const Files: array of TBplFileIdentity; const Observation: TBplFileIdentity): TBplResolution;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function ReadBplImports(Image: TDelphiImage; MaxDescriptors: Integer): TBplImports;
var
  Entries: TList<TBplImport>;
  Problems: TList<TDelphiIssue>;
  Cur, NameCur: TDelphiCursor;
  Data, Tail: TDelphiSpan;
  Import: TBplImport;
  NameRVA, First, Stamp, Chain, IAT: Cardinal;
  Count: Integer;
begin
  Result := Default(TBplImports);
  if MaxDescriptors <= 0 then raise EArgumentException.Create('Invalid import descriptor limit');
  if (Image.ImportRVA = 0) and (Image.ImportSize = 0) then
  begin
    Result.Complete := True;
    Exit;
  end;
  Entries := TList<TBplImport>.Create;
  try
    Problems := TList<TDelphiIssue>.Create;
    try
      try
        if (Image.ImportRVA = 0) or not Image.Tail(Image.ImportRVA, Data) then
          raise EDelphiRead.CreateAt(diTruncated, -1, 'Import directory has no file-backed RVA');
        if UInt64(Data.Size) > Image.ImportSize then Data.Size := NativeInt(Image.ImportSize);
        Cur := TDelphiCursor.Open(Image.Bytes, Data);
        Count := 0;
        while True do
        begin
          Import.Descriptor := Cur.Take(20);
          NameCur := TDelphiCursor.Open(Image.Bytes, Import.Descriptor);
          First := NameCur.U32;
          Stamp := NameCur.U32;
          Chain := NameCur.U32;
          NameRVA := NameCur.U32;
          IAT := NameCur.U32;
          if (First or Stamp or Chain or NameRVA or IAT) = 0 then
          begin
            Result.Complete := Problems.Count = 0;
            Break;
          end;
          if Count >= MaxDescriptors then
            raise EDelphiRead.CreateAt(diLimit, Import.Descriptor.Offset, 'Import descriptor budget exhausted');
          Inc(Count);
          try
            if (NameRVA = 0) or not Image.Tail(NameRVA, Tail) then
              raise EDelphiRead.CreateAt(diMalformed, Import.Descriptor.Offset + 12, 'Invalid import name RVA');
            NameCur := TDelphiCursor.Open(Image.Bytes, Tail);
            Import.NameBytes := NameCur.ZeroTerminated(1024);
            Import.Name := ByteText(Image.Bytes, Import.NameBytes);
            if SameDelphiName(Copy(Import.Name, Length(Import.Name) - 3, 4), '.bpl') then
              Entries.Add(Import);
          except
            on E: EDelphiRead do Problems.Add(TDelphiIssue.FromError('BPL imports', E));
          end;
        end;
      except
        on E: EDelphiRead do Problems.Add(TDelphiIssue.FromError('BPL imports', E));
      end;
      Result.Items := Entries.ToArray;
      Result.Issues := Problems.ToArray;
    finally
      Problems.Free;
    end;
  finally
    Entries.Free;
  end;
end;

function Leaf(const Path: string): string;
begin
  Result := Copy(Path, LastDelimiter('/\', Path) + 1, MaxInt);
end;

function IsSHA256(const Digest: string): Boolean;
var
  I: Integer;
begin
  if Length(Digest) <> 64 then Exit(False);
  for I := 1 to 64 do
    if not CharInSet(Digest[I], ['0'..'9','a'..'f','A'..'F']) then Exit(False);
  Result := True;
end;

function ResolveBplImport(const Request: TBplImport; HostWidth: Integer;
  const Files: array of TBplFileIdentity; const Observation: TBplFileIdentity): TBplResolution;
var
  Matches: TList<TBplMatch>;
  M: TBplMatch;
  I, Hits: Integer;
  Observed, DigestAvailable: Boolean;
  Name: string;
begin
  Result := Default(TBplResolution);
  Result.MatchedFileIndex := -1;
  if (HostWidth <> 4) and (HostWidth <> 8) then raise EArgumentException.Create('Invalid PE pointer width');
  Name := Leaf(Request.Name);
  if Name = '' then Exit;
  Observed := (Observation.PointerSize = HostWidth) and SameDelphiName(Leaf(Observation.Path), Name);
  DigestAvailable := Observed and IsSHA256(Observation.SHA256);
  Matches := TList<TBplMatch>.Create;
  try
    Hits := 0;
    for I := 0 to High(Files) do
    begin
      if not SameDelphiName(Leaf(Files[I].Path), Name) then Continue;
      M.FileIndex := I;
      M.Compatible := Files[I].PointerSize = HostWidth;
      M.ObservedPath := Observed and SameDelphiName(Files[I].Path, Observation.Path);
      M.ObservedContent := M.Compatible and DigestAvailable and SameDelphiName(Files[I].SHA256, Observation.SHA256);
      if M.ObservedContent then
      begin
        Inc(Hits);
        Result.MatchedFileIndex := I;
      end;
      Matches.Add(M);
    end;
    if Hits <> 1 then Result.MatchedFileIndex := -1;
    Result.Alternatives := Matches.ToArray;
  finally
    Matches.Free;
  end;
end;

end.
