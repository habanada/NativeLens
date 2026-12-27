// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.InitTable;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The unit initialization/finalization table of an EXE. The program's entry code passes its address to _InitExe:
//   32 bit: B8 imm32 (mov eax, InitTable)      64 bit: 48 8D 0D rel32 (lea rcx, [InitTable])
// The table is {UnitCount (4 bytes, in a pointer-sized slot), pointer to the entries, ...}; an entry is {Init, Fini}, both pointers, 0 if the unit has none.
// Order: initialization order (System first, the program's own units last). The table has no unit names. A unit name is therefore only given as a
// candidate: from the classes of a unit (VMT with unit name) the code range of the unit is estimated (lowest to highest method address); an Init/Fini address
// that lies in exactly one such range is attributed to that unit. Checked against the MAP files of the fixtures (tests/inittable_eval.py).

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources,
  NativeLens.Delphi.Classes, NativeLens.Delphi.Libraries;

type
  TDelphiInitEntry = record
    Index: Integer;
    InitVA, FiniVA: UInt64;
    InitRVA, FiniRVA: Cardinal;
    HasInit, HasFini: Boolean;     // the pointer is set
    InitInCode, FiniInCode: Boolean;
    UnitName: string;              // candidate from the class code ranges; empty if none or ambiguous
    Origin: TDelphiUnitOrigin;
    Source: TDelphiSpan;           // the 2 pointers in the file
  end;

  TDelphiInitTable = record
    Found: Boolean;
    EntryCodeRVA: Cardinal;
    TableVA: UInt64;
    Source: TDelphiSpan;           // header
    Entries: TArray<TDelphiInitEntry>;
    Attributed: Integer;           // entries with a unit candidate
    // Delphi 2010 and later: the header goes on with the list of all RTTI types of the module, grouped by unit
    // (TypeCount slots, each the address of a type's cell or 1 as the end marker of a unit; UnitCount marker slots)
    HasTypeTable: Boolean;
    HeaderSize: Integer;
    TypeCount, UnitCount: Cardinal;
    TypeTableVA, UnitNamesVA: UInt64;
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxInitEntries = 20000;

type
  // a code address of which the unit is known (the code of a method belongs to the unit of its class)
  TDelphiInitAnchor = record
    RVA: Cardinal;
    UnitName: string;
  end;

function ReadDelphiInitTable(Image: TDelphiImage; const Catalog: TDelphiClassCatalog): TDelphiInitTable;
// Names the units of the entries. The anchors are the methods of the classes that RTTI lists plus the ones in Extra (for instance the code of the
// virtual methods a class overrides). The code of a unit is contiguous, so an address between two anchors of the same unit belongs to that unit.
// Only entries that lie between two anchors of the same unit get a name.
procedure AnnotateDelphiInitTable(var Table: TDelphiInitTable; const Catalog: TDelphiClassCatalog; const Extra: TArray<TDelphiInitAnchor>);
// Sorts anchors by address; the unit of an address is the unit of the two anchors around it, if both are of the same unit ('' otherwise).
procedure SortDelphiAnchors(var Anchors: TArray<TDelphiInitAnchor>);
function DelphiUnitBetweenAnchors(const Sorted: TArray<TDelphiInitAnchor>; RVA: Cardinal): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

type
  // a method address and the unit of its class
  TAnchor = TDelphiInitAnchor;

procedure SortAnchors(var Anchors: TArray<TAnchor>; Lo, Hi: Integer);
var
  L, H: Integer;
  Pivot: Cardinal;
  Tmp: TAnchor;
begin
  while Lo < Hi do
  begin
    L := Lo;
    H := Hi;
    Pivot := Anchors[(Lo + Hi) div 2].RVA;
    repeat
      while Anchors[L].RVA < Pivot do Inc(L);
      while Anchors[H].RVA > Pivot do Dec(H);
      if L <= H then
      begin
        Tmp := Anchors[L];
        Anchors[L] := Anchors[H];
        Anchors[H] := Tmp;
        Inc(L);
        Dec(H);
      end;
    until L > H;
    if H - Lo < Hi - L then
    begin
      SortAnchors(Anchors, Lo, H);
      Lo := L;
    end
    else
    begin
      SortAnchors(Anchors, L, Hi);
      Hi := H;
    end;
  end;
end;

function UnitAtAnchors(const Anchors: TArray<TAnchor>; RVA: Cardinal): string;
var
  Lo, Hi, Mid: Integer;
begin
  Result := '';
  if Length(Anchors) = 0 then Exit;
  // the first anchor behind the address
  Lo := 0;
  Hi := Length(Anchors);
  while Lo < Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if Anchors[Mid].RVA <= RVA then Lo := Mid + 1 else Hi := Mid;
  end;
  if (Lo = 0) or (Lo >= Length(Anchors)) then Exit;
  if SameDelphiName(Anchors[Lo - 1].UnitName, Anchors[Lo].UnitName) then Result := Anchors[Lo].UnitName;
end;

procedure SortDelphiAnchors(var Anchors: TArray<TDelphiInitAnchor>);
begin
  if Length(Anchors) > 1 then SortAnchors(Anchors, 0, High(Anchors));
end;

function DelphiUnitBetweenAnchors(const Sorted: TArray<TDelphiInitAnchor>; RVA: Cardinal): string;
begin
  Result := UnitAtAnchors(Sorted, RVA);
end;

procedure AnnotateDelphiInitTable(var Table: TDelphiInitTable; const Catalog: TDelphiClassCatalog; const Extra: TArray<TDelphiInitAnchor>);
var
  List: TList<TAnchor>;
  Anchors: TArray<TAnchor>;
  I, J: Integer;
  A: TAnchor;
  Group: string;
begin
  List := TList<TAnchor>.Create;
  try
    for I := 0 to High(Catalog.Classes) do
    begin
      // the code of an instantiated generic type lies in the unit that instantiates it, not in the unit of the generic
      if (Catalog.Classes[I].UnitName = '') or (Pos('<', Catalog.Classes[I].Name) > 0) then Continue;
      A.UnitName := Catalog.Classes[I].UnitName;
      for J := 0 to High(Catalog.Classes[I].Methods) do
        if Catalog.Classes[I].Methods[J].HasLocalCode then
        begin
          A.RVA := Catalog.Classes[I].Methods[J].CodeRVA;
          List.Add(A);
        end;
      for J := 0 to High(Catalog.Classes[I].ExtendedMethods) do
        if Catalog.Classes[I].ExtendedMethods[J].Method.HasLocalCode then
        begin
          A.RVA := Catalog.Classes[I].ExtendedMethods[J].Method.CodeRVA;
          List.Add(A);
        end;
    end;
    for I := 0 to High(Extra) do
    begin
      A.RVA := Extra[I].RVA;
      A.UnitName := Extra[I].UnitName;
      List.Add(A);
    end;
    Anchors := List.ToArray;
  finally
    List.Free;
  end;
  if Length(Anchors) > 1 then SortAnchors(Anchors, 0, High(Anchors));
  Table.Attributed := 0;
  for I := 0 to High(Table.Entries) do
  begin
    Table.Entries[I].UnitName := '';
    Table.Entries[I].Origin := uoUnknown;
    if Table.Entries[I].InitInCode then Table.Entries[I].UnitName := UnitAtAnchors(Anchors, Table.Entries[I].InitRVA);
    if (Table.Entries[I].UnitName = '') and Table.Entries[I].FiniInCode then Table.Entries[I].UnitName := UnitAtAnchors(Anchors, Table.Entries[I].FiniRVA);
    if Table.Entries[I].UnitName <> '' then
    begin
      Inc(Table.Attributed);
      Table.Entries[I].Origin := DelphiUnitOrigin(Table.Entries[I].UnitName, Group);
    end;
  end;
end;

function ReadDelphiInitTable(Image: TDelphiImage; const Catalog: TDelphiClassCatalog): TDelphiInitTable;
var
  Bytes: TBytes;
  Width: Integer;
  Issues: TList<TDelphiIssue>;

  procedure Issue(Offset: NativeInt; const Detail: string);
  var
    V: TDelphiIssue;
  begin
    V.Kind := diMalformed;
    V.Offset := Offset;
    V.Context := 'InitTable';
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

  // The table address from the entry code, 0 if the code is none of the known shapes
  function TableFromEntry(out EntryRVA: Cardinal): UInt64;
  var
    PE: NativeInt;
    Span: TDelphiSpan;
    Code: NativeInt;
    I: Integer;
    Rel: Int64;
  begin
    Result := 0;
    EntryRVA := Image.EntryRVA;
    // the shape of the entry code is known for PE files only
    if Image.Container <> dcPE then Exit;
    if (EntryRVA = 0) or not Image.Map(EntryRVA, 48, Span) then Exit;
    Code := Span.Offset;
    for I := 0 to 40 do
      if Width = 4 then
      begin
        if Bytes[Code + I] = $B8 then
        begin
          Result := ReadLE(Bytes, Code + I + 1, 4);
          Exit;
        end;
      end
      else if (Bytes[Code + I] in [$48, $4C]) and (Bytes[Code + I + 1] = $8D) and (Bytes[Code + I + 2] in [$0D, $05, $15, $1D]) then
      begin
        Rel := Int32(Cardinal(ReadLE(Bytes, Code + I + 3, 4)));
        Result := Image.ImageBase + UInt64(Int64(EntryRVA) + I + 7 + Rel);
        Exit;
      end;
  end;

  // Without the entry code (other containers, other prologues) the table is found by its shape: the count, the pointer to the entries right behind
  // the header (8 / 24 bytes on 32 bit, 16 / 48 on 64 bit) and, with the type table, plausible type table and unit name pointers.
  function ScanForTable: UInt64;
  var
    SI: Integer;
    Sec: TDelphiSection;
    Off, Last: NativeInt;
    VA, EVA, TVA, NVA: UInt64;
    Cnt: Cardinal;
    K, Ok, NonZero: Integer;
    Entry, ROff, RRoom: NativeInt;
    A, B: UInt64;
    CodeRVA: Cardinal;
    NewLayout: Boolean;
  begin
    Result := 0;
    for SI := 0 to Image.SectionCount - 1 do
    begin
      Sec := Image.Sections[SI];
      // Delphi puts its tables into the code section, too: all sections are searched (the scan is the fallback when the entry code does not show the table, e.g. in a dump of a packed program)
      if Sec.Raw.Size < 8 * Width then Continue;
      Off := Sec.Raw.Offset;
      Last := Sec.Raw.Offset + Sec.Raw.Size - 6 * Width;
      // the table starts at an aligned address
      Off := Off + ((Width - Integer(Sec.RVA mod Cardinal(Width))) mod Width);
      while Off <= Last do
      begin
        Cnt := Cardinal(ReadLE(Bytes, Off, 4));
        if (Cnt >= 3) and (Cnt <= MaxInitEntries) then
        begin
          VA := Image.ImageBase + Sec.RVA + UInt64(Off - Sec.Raw.Offset);
          EVA := ReadLE(Bytes, Off + Width, Width);
          NewLayout := EVA = VA + UInt64(6 * Width);
          if NewLayout or (EVA = VA + UInt64(2 * Width)) then
          begin
            Ok := 0;
            NonZero := 0;
            if Locate(EVA, Entry, RRoom) and (NativeInt(Cnt) * 2 * Width <= RRoom) then
            begin
              for K := 0 to Integer(Cnt) - 1 do
              begin
                A := ReadLE(Bytes, Entry + K * 2 * Width, Width);
                B := ReadLE(Bytes, Entry + K * 2 * Width + Width, Width);
                // a pointer is zero, code, or (from Delphi XE: removed units) the address of a data cell inside the image
                if ((A = 0) or (Image.VAToRVA(A, CodeRVA) and (Image.IsCode(CodeRVA) or Locate(A, ROff, RRoom)))) and
                   ((B = 0) or (Image.VAToRVA(B, CodeRVA) and (Image.IsCode(CodeRVA) or Locate(B, ROff, RRoom)))) then
                begin
                  Inc(Ok);
                  if (A <> 0) and Image.VAToRVA(A, CodeRVA) and Image.IsCode(CodeRVA) then Inc(NonZero);
                  if (B <> 0) and Image.VAToRVA(B, CodeRVA) and Image.IsCode(CodeRVA) then Inc(NonZero);
                end;
              end;
              if (Ok >= Integer(Cnt) - Integer(Cnt) div 20) and (NonZero > 0) then
              begin
                if NewLayout then
                begin
                  TVA := ReadLE(Bytes, Off + 3 * Width, Width);
                  NVA := ReadLE(Bytes, Off + 5 * Width, Width);
                  if Locate(TVA, ROff, RRoom) and Locate(NVA, ROff, RRoom) and (ReadLE(Bytes, Off + 2 * Width, 4) > 0) then Exit(VA);
                end
                else if Cnt >= 8 then Exit(VA);
              end;
            end;
          end;
        end;
        Inc(Off, Width);
      end;
    end;
  end;

  function PlausibleTable(VA: UInt64): Boolean;
  var
    O, R, EO, ER: NativeInt;
    N: Cardinal;
    EVA: UInt64;
  begin
    Result := False;
    if not Locate(VA, O, R) or (R < 2 * Width) then Exit;
    N := Cardinal(ReadLE(Bytes, O, 4));
    EVA := ReadLE(Bytes, O + Width, Width);
    Result := (N > 0) and (N <= MaxInitEntries) and Locate(EVA, EO, ER) and (NativeInt(N) * 2 * Width <= ER);
  end;

var
  Offset, Room, At: NativeInt;
  Count: Cardinal;
  TableVA, EntriesVA: UInt64;
  I: Integer;
  E: TDelphiInitEntry;
  R: Cardinal;
  EntryList: TList<TDelphiInitEntry>;
  EntriesOffset, EntriesRoom: NativeInt;
begin
  Result := Default(TDelphiInitTable);
  Bytes := Image.Bytes;
  Width := Image.Width;
  Issues := TList<TDelphiIssue>.Create;
  try
    try
      TableVA := TableFromEntry(Result.EntryCodeRVA);
    except
      on EDelphiRead do TableVA := 0;
    end;
    // the address from the entry code must lead to a plausible table (the entry code of a dump of a packed program is the code of the packer)
    if (TableVA <> 0) and not PlausibleTable(TableVA) then TableVA := 0;
    if TableVA = 0 then TableVA := ScanForTable;
    if TableVA = 0 then
    begin
      Result.Issues := Issues.ToArray;
      Exit;
    end;
    if not Locate(TableVA, Offset, Room) or (Room < 2 * Width) then
    begin
      Issue(0, 'The address of the init table found in the entry code does not lead into the file');
      Result.Issues := Issues.ToArray;
      Exit;
    end;
    Count := Cardinal(ReadLE(Bytes, Offset, 4));
    EntriesVA := ReadLE(Bytes, Offset + Width, Width);
    if (Count = 0) or (Count > MaxInitEntries) or not Locate(EntriesVA, EntriesOffset, EntriesRoom) or
       (NativeInt(Count) * 2 * Width > EntriesRoom) then
    begin
      Issue(Offset, 'The init table header is not plausible (count ' + IntToStr(Count) + ')');
      Result.Issues := Issues.ToArray;
      Exit;
    end;
    // the entries follow the header directly: 8 / 24 bytes on 32 bit, 16 / 48 on 64 bit (without / with the type table)
    Result.HeaderSize := Width + Width;
    if EntriesVA = TableVA + UInt64(6 * Width) then
    begin
      Result.HeaderSize := 6 * Width;
      Result.HasTypeTable := True;
      Result.TypeCount := Cardinal(ReadLE(Bytes, Offset + 2 * Width, 4));
      Result.TypeTableVA := ReadLE(Bytes, Offset + 3 * Width, Width);
      Result.UnitCount := Cardinal(ReadLE(Bytes, Offset + 4 * Width, 4));
      Result.UnitNamesVA := ReadLE(Bytes, Offset + 5 * Width, Width);
    end;
    EntryList := TList<TDelphiInitEntry>.Create;
    try
      for I := 0 to Integer(Count) - 1 do
      begin
        At := EntriesOffset + I * 2 * Width;
        E := Default(TDelphiInitEntry);
        E.Index := I;
        E.Source := TDelphiSpan.At(At, 2 * Width);
        E.InitVA := ReadLE(Bytes, At, Width);
        E.FiniVA := ReadLE(Bytes, At + Width, Width);
        E.HasInit := E.InitVA <> 0;
        E.HasFini := E.FiniVA <> 0;
        if E.HasInit then
        begin
          if Image.VAToRVA(E.InitVA, R) then
          begin
            E.InitRVA := R;
            E.InitInCode := Image.IsCode(R);
          end
          else
            Issue(At, 'Entry ' + IntToStr(I) + ': init pointer outside the image');
        end;
        if E.HasFini then
        begin
          if Image.VAToRVA(E.FiniVA, R) then
          begin
            E.FiniRVA := R;
            E.FiniInCode := Image.IsCode(R);
          end
          else
            Issue(At + Width, 'Entry ' + IntToStr(I) + ': fini pointer outside the image');
        end;
        E.Origin := uoUnknown;
        EntryList.Add(E);
      end;
      Result.Entries := EntryList.ToArray;
    finally
      EntryList.Free;
    end;
    Result.Found := True;
    AnnotateDelphiInitTable(Result, Catalog, nil);
    Result.TableVA := TableVA;
    Result.Source := TDelphiSpan.At(Offset, 2 * Width);
    Result.Issues := Issues.ToArray;
  finally
    Issues.Free;
  end;
end;

end.
