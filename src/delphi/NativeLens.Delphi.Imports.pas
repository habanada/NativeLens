// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Imports;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The import table of a PE file: for every imported function the library, the name (or ordinal) and the address of its slot in the import address
// table. A call through such a slot (call [slot]) or the thunk that jumps through it (jmp [slot]) is a call of that function.

interface

uses {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources, NativeLens.NameCrypt;

type
  TDelphiImportEntry = record
    Module: string;            // lower case, as written in the file ("kernel32.dll")
    Name: string;              // empty for an import by ordinal
    Ordinal: Integer;          // -1 for an import by name
    SlotRVA: Cardinal;         // the slot in the import address table
  end;

  TDelphiImportReport = record
    Entries: TArray<TDelphiImportEntry>;     // sorted by SlotRVA
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxImportEntries = 20000;

function ReadDelphiImports(Image: TDelphiImage): TDelphiImportReport;
// the entry of a slot address, -1 if there is none
function FindImportBySlot(const Report: TDelphiImportReport; SlotRVA: Cardinal): Integer;
// "kernel32.CreateFileW" (without the extension of the module)
function ImportDisplayName(const Entry: TDelphiImportEntry): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function ImportDisplayName(const Entry: TDelphiImportEntry): string;
var
  M: string;
  P: Integer;
begin
  M := Entry.Module;
  P := LastDelimiter('.', M);
  if P > 0 then M := Copy(M, 1, P - 1);
  if Entry.Name <> '' then Result := M + '.' + Entry.Name else Result := M + '.#' + IntToStr(Entry.Ordinal);
end;

function FindImportBySlot(const Report: TDelphiImportReport; SlotRVA: Cardinal): Integer;
var
  Lo, Hi, Mid: Integer;
begin
  Lo := 0;
  Hi := High(Report.Entries);
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if Report.Entries[Mid].SlotRVA = SlotRVA then Exit(Mid);
    if Report.Entries[Mid].SlotRVA < SlotRVA then Lo := Mid + 1 else Hi := Mid - 1;
  end;
  Result := -1;
end;

function ReadDelphiImports(Image: TDelphiImage): TDelphiImportReport;
var
  Bytes: TBytes;
  Width: Integer;
  List: TList<TDelphiImportEntry>;
  Issues: TList<TDelphiIssue>;
  Dir, Tail: TDelphiSpan;
  At: NativeInt;
  Desc: Integer;
  OFT, FT, NameRVA: Cardinal;
  Module: string;
  N: Integer;
  Raw: UInt64;
  E: TDelphiImportEntry;
  HintSpan: TDelphiSpan;
  Sorted: TArray<TDelphiImportEntry>;
  J, K: Integer;
  Tmp: TDelphiImportEntry;
  RawModule: string;
  RawMods: TStringList;
  Cipher: TNameCipher;
  Dict: TArray<string>;
  Strings: TArray<string>;
  Seen: TStringList;
  Whole: Boolean;
  I2: Integer;

  procedure Issue(Offset: NativeInt; const Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count >= 32 then Exit;
    V.Kind := diMalformed;
    V.Offset := Offset;
    V.Context := 'Imports';
    V.Detail := Detail;
    Issues.Add(V);
  end;

  function CString(RVA: Cardinal): string;
  var
    S: TDelphiSpan;
    L: Integer;
  begin
    Result := '';
    if not Image.Tail(RVA, S) then Exit;
    L := 0;
    while (L < S.Size) and (L < 256) and (Bytes[S.Offset + L] <> 0) do Inc(L);
    Result := ByteText(Bytes, TDelphiSpan.At(S.Offset, L));
  end;

begin
  Result := Default(TDelphiImportReport);
  if (Image.Container <> dcPE) or (Image.ImportRVA = 0) then Exit;
  Bytes := Image.Bytes;
  Width := Image.Width;
  List := TList<TDelphiImportEntry>.Create;
  RawMods := TStringList.Create;
  Issues := TList<TDelphiIssue>.Create;
  try
    try
      if not Image.Tail(Image.ImportRVA, Dir) then
      begin
        Issue(0, 'The import directory is outside the file');
        Result.Issues := Issues.ToArray;
        Exit;
      end;
      Desc := 0;
      while (Desc < 4096) and (NativeInt(Desc + 1) * 20 <= Dir.Size) do
      begin
        At := Dir.Offset + Desc * 20;
        OFT := Cardinal(ReadLE(Bytes, At, 4));
        NameRVA := Cardinal(ReadLE(Bytes, At + 12, 4));
        FT := Cardinal(ReadLE(Bytes, At + 16, 4));
        Inc(Desc);
        if (NameRVA = 0) and (FT = 0) then Break;
        RawModule := CString(NameRVA);
        Module := LowerCase(RawModule);
        if (FT = 0) or (Module = '') then Continue;
        if OFT = 0 then OFT := FT;
        if not Image.Tail(OFT, Tail) then Continue;
        N := 0;
        while (N < 65536) and (NativeInt(N + 1) * Width <= Tail.Size) do
        begin
          Raw := ReadLE(Bytes, Tail.Offset + N * Width, Width);
          if Raw = 0 then Break;
          E := Default(TDelphiImportEntry);
          E.Module := Module;
          E.SlotRVA := FT + Cardinal(N * Width);
          if (Raw shr (Width * 8 - 1)) <> 0 then
          begin
            E.Ordinal := Integer(Raw and $FFFF);
          end
          else
          begin
            E.Ordinal := -1;
            if Image.Tail(Cardinal(Raw), HintSpan) and (HintSpan.Size > 2) then E.Name := CString(Cardinal(Raw) + 2);
          end;
          if List.Count >= MaxImportEntries then
          begin
            Issue(At, 'Import limit reached');
            Desc := 4096;
            Break;
          end;
          List.Add(E);
          RawMods.Add(RawModule);
          Inc(N);
        end;
      end;
    except
      on EDelphiRead do Issue(0, 'The import table is truncated');
    end;
    // names that a loader keeps hidden (XOR/ADD/SUB with a key per position, reversed, hex, base64): found by trying the methods against the names of the system libraries
    Seen := TStringList.Create;
    try
      Seen.Sorted := True;
      Seen.Duplicates := dupIgnore;
      Seen.CaseSensitive := True;
      for I2 := 0 to RawMods.Count - 1 do
        Seen.Add(RawMods[I2]);
      SetLength(Strings, Seen.Count);
      for I2 := 0 to Seen.Count - 1 do
        Strings[I2] := Seen[I2];
      if (List.Count >= 5) and ModulesLookHidden(Strings) then
      begin
        for I2 := 0 to List.Count - 1 do
          if List[I2].Name <> '' then
            Seen.Add(List[I2].Name);
        SetLength(Strings, Seen.Count);
        for I2 := 0 to Seen.Count - 1 do
          Strings[I2] := Seen[I2];
        Dict := CachedSystemApiNames;
        if FindNameCipher(Strings, Dict, Cipher) then
        begin
          for I2 := 0 to List.Count - 1 do
          begin
            E := List[I2];
            E.Module := LowerCase(DecodeName(Cipher, RawMods[I2], Whole));
            if E.Name <> '' then
              E.Name := DecodeName(Cipher, E.Name, Whole);
            List[I2] := E;
          end;
          Issue(0, 'The import names were hidden; decoded: ' + Cipher.Describe);
        end;
      end;
    finally
      Seen.Free;
    end;
    Sorted := List.ToArray;
    // by slot
    for J := 1 to High(Sorted) do
    begin
      Tmp := Sorted[J];
      K := J - 1;
      while (K >= 0) and (Sorted[K].SlotRVA > Tmp.SlotRVA) do
      begin
        Sorted[K + 1] := Sorted[K];
        Dec(K);
      end;
      Sorted[K + 1] := Tmp;
    end;
    Result.Entries := Sorted;
    Result.Issues := Issues.ToArray;
  finally
    Issues.Free;
    RawMods.Free;
    List.Free;
  end;
end;

end.
