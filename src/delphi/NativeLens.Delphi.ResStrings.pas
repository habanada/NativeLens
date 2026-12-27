// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.ResStrings;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Resource strings (resourcestring in Delphi): the program holds a small descriptor per string, {pointer to the module handle, string ID}
// (a TResStringRec), and the text in the RT_STRING resources. The descriptors are found by their shape: the pointer to the module variable is
// the same in all of them. The text comes from the string table of the resource. Neither the ID nor the text names the unit. A unit is only
// named when the descriptor lies between two things of the same unit in the same section (classes, types, methods whose unit is known): the
// data of a unit is contiguous. The use is every instruction that loads the address of the descriptor, with the function that contains it.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources, NativeLens.Delphi.InitTable,
  NativeLens.Delphi.CodeScan;

type
  TDelphiResStringUse = record
    SiteRVA: Cardinal;
    FunctionRVA: Cardinal;
    FunctionName: string;
  end;

  TDelphiResString = record
    RVA: Cardinal;                   // the descriptor
    ID: Cardinal;
    Text: string;                    // empty if the string table of the file does not have it
    UnitName: string;                // empty if no unit can be told
    TableUnit: string;               // the unit in whose data a table lies that points to the descriptor: a user of the string, NOT its declaring unit (a table in StdCtrls points to strings of Consts)
    TableRefs: TArray<Cardinal>;     // places in data that hold the address of the descriptor (tables of descriptors)
    Usages: TArray<TDelphiResStringUse>;
  end;

  TDelphiResStringReport = record
    ModuleVariableRVA: Cardinal;     // what all descriptors point to
    Strings: TArray<TDelphiResString>;
    Named: Integer;                  // strings with a unit
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxResourceStrings = 50000;
  MaxUsesPerString = 16;

// Anchors: things of which the unit is known (RVA, unit), in any order. Functions: for the names of the using functions (may be empty).
function FindDelphiResStrings(Image: TDelphiImage; const Resources: TDelphiResourceCatalog; const Anchors: TArray<TDelphiInitAnchor>;
  const Functions: TDelphiFunctionReport): TDelphiResStringReport;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

type
  TIntCountMap = TDictionary<UInt64, Integer>;
  TCardinalList = TList<Cardinal>;
  TUsesMap = TDictionary<UInt64, TCardinalList>;

procedure SortAnchorList(var A: TArray<TDelphiInitAnchor>; Lo, Hi: Integer);
var
  L, H: Integer;
  Pivot: Cardinal;
  Tmp: TDelphiInitAnchor;
begin
  while Lo < Hi do
  begin
    L := Lo;
    H := Hi;
    Pivot := A[(Lo + Hi) div 2].RVA;
    repeat
      while A[L].RVA < Pivot do Inc(L);
      while A[H].RVA > Pivot do Dec(H);
      if L <= H then
      begin
        Tmp := A[L];
        A[L] := A[H];
        A[H] := Tmp;
        Inc(L);
        Dec(H);
      end;
    until L > H;
    if H - Lo < Hi - L then
    begin
      SortAnchorList(A, Lo, H);
      Lo := L;
    end
    else
    begin
      SortAnchorList(A, L, Hi);
      Hi := H;
    end;
  end;
end;

function FindDelphiResStrings(Image: TDelphiImage; const Resources: TDelphiResourceCatalog; const Anchors: TArray<TDelphiInitAnchor>;
  const Functions: TDelphiFunctionReport): TDelphiResStringReport;
var
  Bytes: TBytes;
  Width: Integer;
  Counts: TIntCountMap;
  S, I, Idx: Integer;
  Sec: TDelphiSection;
  Off, Last, Align: NativeInt;
  P, Best: UInt64;
  ID, BestCount: Cardinal;
  Count: Integer;
  List: TList<TDelphiResString>;
  Item: TDelphiResString;
  Sorted: TArray<TDelphiInitAnchor>;
  Blocks: TDictionary<Cardinal, Integer>;
  Block: TDelphiStringBlock;
  Span: TDelphiSpan;
  Pair: TPair<UInt64, Integer>;
  DescIndex: TDictionary<UInt64, Integer>;
  Uses_: TUsesMap;
  UseList: TCardinalList;
  Op1, Op2: Byte;
  VA: UInt64;
  Target: Int64;
  SiteRVA: Cardinal;
  K, Lo, Hi, Mid, Found: Integer;
  U: TDelphiResStringUse;
  UseArr: TList<TDelphiResStringUse>;

  function SameSection(A, B: Cardinal): Boolean;
  begin
    Result := Image.SectionIndexOfRVA(A) = Image.SectionIndexOfRVA(B);
  end;

  // the unit between two anchors of the same unit in the same section
  function UnitOf(RVA: Cardinal): string;
  var
    L, H, M, F: Integer;
  begin
    Result := '';
    L := 0;
    H := Length(Sorted);
    while L < H do
    begin
      M := (L + H) div 2;
      if Sorted[M].RVA <= RVA then L := M + 1 else H := M;
    end;
    F := L;
    if (F = 0) or (F >= Length(Sorted)) then Exit;
    if SameDelphiName(Sorted[F - 1].UnitName, Sorted[F].UnitName) and SameSection(Sorted[F - 1].RVA, RVA) and SameSection(Sorted[F].RVA, RVA) then
      Result := Sorted[F].UnitName;
  end;

begin
  Result := Default(TDelphiResStringReport);
  Bytes := Image.Bytes;
  Width := Image.Width;
  Counts := TIntCountMap.Create;
  List := TList<TDelphiResString>.Create;
  try
    // 1. the pointer that most descriptors share: {pointer, ID} with a pointer into the image and an ID that is a string ID
    for S := 0 to Image.SectionCount - 1 do
    begin
      Sec := Image.Sections[S];
      if Sec.Raw.Size < 2 * Width then Continue;
      Off := Sec.Raw.Offset;
      Last := Sec.Raw.Offset + Sec.Raw.Size - Width - 4;
      Align := 4;
      while Off <= Last do
      begin
        P := ReadLE(Bytes, Off, Width);
        ID := Cardinal(ReadLE(Bytes, Off + Width, 4));
        // the pointer leads to a variable inside the image (the module handle); -1 and other constants do not
        if (P >= Image.ImageBase) and (P - Image.ImageBase < High(Cardinal)) and (ID >= 1) and (ID <= $FFFF) and (Image.SectionIndexOfRVA(Cardinal(P - Image.ImageBase)) >= 0) then
        begin
          if Counts.TryGetValue(P, Idx) then Counts[P] := Idx + 1 else Counts.Add(P, 1);
        end;
        Inc(Off, Align);
      end;
    end;
    Best := 0;
    BestCount := 0;
    for Pair in Counts do
      if Cardinal(Pair.Value) > BestCount then
      begin
        Best := Pair.Key;
        BestCount := Cardinal(Pair.Value);
      end;
    if BestCount < 3 then
    begin
      Result.Strings := nil;
      Exit;
    end;
    Result.ModuleVariableRVA := Cardinal(Best - Image.ImageBase);
    // 2. the string table: block (ID shr 4) + 1 of the RT_STRING resources
    Blocks := TDictionary<Cardinal, Integer>.Create;
    try
      for I := 0 to High(Resources.Entries) do
        if (not Resources.Entries[I].ResourceType.Named) and (Resources.Entries[I].ResourceType.ID = 6) and (not Resources.Entries[I].Name.Named) then
          Blocks.AddOrSetValue(Resources.Entries[I].Name.ID, I);
      Sorted := Copy(Anchors, 0, Length(Anchors));
      if Length(Sorted) > 1 then SortAnchorList(Sorted, 0, High(Sorted));
      // 3. the descriptors
      for S := 0 to Image.SectionCount - 1 do
      begin
        Sec := Image.Sections[S];
        if Sec.Raw.Size < 2 * Width then Continue;
        Off := Sec.Raw.Offset;
        Last := Sec.Raw.Offset + Sec.Raw.Size - Width - 4;
        while Off <= Last do
        begin
          if ReadLE(Bytes, Off, Width) = Best then
          begin
            ID := Cardinal(ReadLE(Bytes, Off + Width, 4));
            if (ID >= 1) and (ID <= $FFFF) and (List.Count < MaxResourceStrings) then
            begin
              Item := Default(TDelphiResString);
              Item.RVA := Sec.RVA + Cardinal(Off - Sec.Raw.Offset);
              Item.ID := ID;
              if Blocks.TryGetValue((ID shr 4) + 1, Idx) then
              begin
                try
                  Block := ReadDelphiStringBlock(Bytes, Resources.Entries[Idx]);
                  Span := Block.Values[ID and 15];
                  if Span.Size > 0 then Item.Text := Utf16Text(Bytes, Span);
                except
                  on EDelphiRead do Item.Text := '';
                end;
              end;
              Item.UnitName := UnitOf(Item.RVA);
              if Item.UnitName <> '' then Inc(Result.Named);
              List.Add(Item);
            end;
          end;
          Inc(Off, 4);
        end;
      end;
    finally
      Blocks.Free;
    end;
    // 3b. tables of descriptors: pointers to a descriptor in data (error message tables); the unit of such a table is the unit of the strings
    DescIndex := TDictionary<UInt64, Integer>.Create;
    try
      for I := 0 to List.Count - 1 do DescIndex.AddOrSetValue(Image.ImageBase + List[I].RVA, I);
      for S := 0 to Image.SectionCount - 1 do
      begin
        Sec := Image.Sections[S];
        if Sec.Raw.Size < Width then Continue;
        Off := Sec.Raw.Offset;
        Last := Sec.Raw.Offset + Sec.Raw.Size - Width;
        while Off <= Last do
        begin
          P := ReadLE(Bytes, Off, Width);
          if (P >= Image.ImageBase) and DescIndex.TryGetValue(P, Idx) then
          begin
            Item := List[Idx];
            if Length(Item.TableRefs) < 8 then
            begin
              SetLength(Item.TableRefs, Length(Item.TableRefs) + 1);
              Item.TableRefs[High(Item.TableRefs)] := Sec.RVA + Cardinal(Off - Sec.Raw.Offset);
              List[Idx] := Item;
            end;
          end;
          Inc(Off, Width);
        end;
      end;
      for I := 0 to List.Count - 1 do
      begin
        Item := List[I];
        for K := 0 to High(Item.TableRefs) do
        begin
          Item.TableUnit := UnitOf(Item.TableRefs[K]);
          if Item.TableUnit <> '' then Break;
        end;
        List[I] := Item;
      end;
    finally
      DescIndex.Free;
    end;
    // 4. the uses: instructions that load the address of a descriptor
    Uses_ := TUsesMap.Create;
    try
      for I := 0 to List.Count - 1 do
        if not Uses_.ContainsKey(Image.ImageBase + List[I].RVA) then Uses_.Add(Image.ImageBase + List[I].RVA, TCardinalList.Create);
      for S := 0 to Image.SectionCount - 1 do
      begin
        Sec := Image.Sections[S];
        if ((Sec.Flags and $20000000) = 0) or (Sec.Raw.Size < 8) then Continue;
        Off := Sec.Raw.Offset + 2;
        Last := Sec.Raw.Offset + Sec.Raw.Size - 6;
        while Off <= Last do
        begin
          Op1 := Bytes[Off - 1];
          Op2 := Bytes[Off - 2];
          SiteRVA := Sec.RVA + Cardinal(Off - 1 - Sec.Raw.Offset);
          VA := 0;
          if Width = 4 then
          begin
            if (Op1 in [$B8..$BF]) or (Op1 = $68) then VA := ReadLE(Bytes, Off, 4);
          end
          else if (Op1 in [$05, $0D, $15, $1D, $25, $2D, $35, $3D]) and (Op2 in [$8B, $8D]) then
          begin
            Target := Int64(SiteRVA) + 5 + Int32(Cardinal(ReadLE(Bytes, Off, 4)));
            if (Target > 0) and (Target < Int64($100000000)) then VA := Image.ImageBase + UInt64(Target);
          end;
          if (VA <> 0) and Uses_.TryGetValue(VA, UseList) and (UseList.Count < MaxUsesPerString) then UseList.Add(SiteRVA);
          Inc(Off);
        end;
      end;
      Result.Strings := List.ToArray;
      for I := 0 to High(Result.Strings) do
      begin
        if not Uses_.TryGetValue(Image.ImageBase + Result.Strings[I].RVA, UseList) then Continue;
        UseArr := TList<TDelphiResStringUse>.Create;
        try
          for K := 0 to UseList.Count - 1 do
          begin
            U.SiteRVA := UseList[K];
            U.FunctionRVA := 0;
            U.FunctionName := '';
            Lo := 0;
            Hi := High(Functions.Starts);
            Found := -1;
            while Lo <= Hi do
            begin
              Mid := (Lo + Hi) div 2;
              if Functions.Starts[Mid] <= UseList[K] then
              begin
                Found := Mid;
                Lo := Mid + 1;
              end
              else Hi := Mid - 1;
            end;
            if Found >= 0 then
            begin
              U.FunctionRVA := Functions.Starts[Found];
              if Found <= High(Functions.StartNames) then U.FunctionName := Functions.StartNames[Found];
            end;
            UseArr.Add(U);
          end;
          Result.Strings[I].Usages := UseArr.ToArray;
        finally
          UseArr.Free;
        end;
      end;
    finally
      for UseList in Uses_.Values do UseList.Free;
      Uses_.Free;
    end;
  finally
    List.Free;
    Counts.Free;
  end;
end;

end.
