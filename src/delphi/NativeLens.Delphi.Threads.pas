// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Threads;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The thread classes of the program: classes that descend from TThread, the code of their Execute method and the places where they are created.
// Execute is the abstract virtual method of TThread: its slot in the virtual method table holds the address of the stub that all abstract methods
// share (the most common code address of "new" slots), and the slot of a descendant that overrides it holds the code of its own Execute.
// A creation is an instruction that loads the address of the class (mov r, imm32 / lea r, [rip+disp32]); the function that contains it comes from the
// function starts of NativeLens.Delphi.CodeScan. Creating a thread class is not the same as running it (CreateSuspended, Start): nothing is claimed about that.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti,
  NativeLens.Delphi.CodeScan;

type
  TDelphiThreadCreation = record
    SiteRVA: Cardinal;
    FunctionRVA: Cardinal;
    FunctionName: string;
  end;

  TDelphiThreadClass = record
    ClassIndex: Integer;
    ClassName, UnitName: string;
    ExecuteRVA: Cardinal;                 // the code of Execute for this class
    ExecuteInherited: Boolean;            // the class does not override Execute: the code is the one of its parent
    Creations: TArray<TDelphiThreadCreation>;
  end;

  TDelphiThreadReport = record
    Found: Boolean;                       // TThread is part of the program
    ExecuteSlot: Integer;                 // slot index of Execute, -1 if it could not be told
    Classes: TArray<TDelphiThreadClass>;
  end;

function FindDelphiThreads(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; const Rtti: TDelphiRttiReport;
  const Functions: TDelphiFunctionReport): TDelphiThreadReport;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

type
  TCardinalList = TList<Cardinal>;
  TCardinalListList = TList<TCardinalList>;

function FindDelphiThreads(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; const Rtti: TDelphiRttiReport;
  const Functions: TDelphiFunctionReport): TDelphiThreadReport;
var
  Bytes: TBytes;
  Width: Integer;
  ThreadIdx, I, J, K, P, Count, BestCount: Integer;
  Counts: TDictionary<Cardinal, Integer>;
  Stub: Cardinal;
  Pair: TPair<Cardinal, Integer>;
  IsThread: TArray<Boolean>;
  Items: TList<TDelphiThreadClass>;
  Item: TDelphiThreadClass;
  C: TDelphiClass;
  Sites: TDictionary<UInt64, TList<Cardinal>>;   // class address -> the places that load it
  S: Integer;
  Sec: TDelphiSection;
  Off, Last: NativeInt;
  Op1, Op2: Byte;
  Target: Int64;
  SiteRVA: Cardinal;
  L: TList<Cardinal>;
  AllLists: TCardinalListList;
  Creation: TDelphiThreadCreation;
  Creations: TList<TDelphiThreadCreation>;
  Lo, Hi, Mid, Found: Integer;
  VA: UInt64;
begin
  Result := Default(TDelphiThreadReport);
  Result.ExecuteSlot := -1;
  Bytes := Image.Bytes;
  Width := Image.Width;
  ThreadIdx := -1;
  for I := 0 to High(Catalog.Classes) do
    if (Catalog.Classes[I].Name = 'TThread') and (Catalog.Classes[I].ParentIndex >= 0) then ThreadIdx := I;
  if (ThreadIdx < 0) or (ThreadIdx > High(Rtti.Classes)) then Exit;
  Result.Found := True;
  // the stub of the abstract methods: the code address that most "new" slots share
  Counts := TDictionary<Cardinal, Integer>.Create;
  try
    for I := 0 to High(Rtti.Classes) do
      for J := 0 to High(Rtti.Classes[I].Slots) do
        if (Rtti.Classes[I].Slots[J].Origin = soNew) and (Rtti.Classes[I].Slots[J].Index >= 0) and (Rtti.Classes[I].Slots[J].CodeRVA <> 0) then
        begin
          if Counts.TryGetValue(Rtti.Classes[I].Slots[J].CodeRVA, Count) then Counts[Rtti.Classes[I].Slots[J].CodeRVA] := Count + 1
          else Counts.Add(Rtti.Classes[I].Slots[J].CodeRVA, 1);
        end;
    Stub := 0;
    BestCount := 2;
    for Pair in Counts do
      if Pair.Value > BestCount then
      begin
        Stub := Pair.Key;
        BestCount := Pair.Value;
      end;
  finally
    Counts.Free;
  end;
  if Stub <> 0 then
    for J := 0 to High(Rtti.Classes[ThreadIdx].Slots) do
      if (Rtti.Classes[ThreadIdx].Slots[J].Origin = soNew) and (Rtti.Classes[ThreadIdx].Slots[J].Index >= 0) and (Rtti.Classes[ThreadIdx].Slots[J].CodeRVA = Stub) then
      begin
        Result.ExecuteSlot := Rtti.Classes[ThreadIdx].Slots[J].Index;
        Break;
      end;
  // the descendants
  SetLength(IsThread, Length(Catalog.Classes));
  for I := 0 to High(Catalog.Classes) do
  begin
    P := I;
    K := 0;
    while (P >= 0) and (K < 64) do
    begin
      if P = ThreadIdx then
      begin
        IsThread[I] := I <> ThreadIdx;
        Break;
      end;
      P := Catalog.Classes[P].ParentIndex;
      Inc(K);
    end;
  end;
  // the places that load the address of a thread class
  Sites := TDictionary<UInt64, TList<Cardinal>>.Create;
  Items := TList<TDelphiThreadClass>.Create;
  AllLists := TCardinalListList.Create;
  try
    for I := 0 to High(Catalog.Classes) do
      if IsThread[I] then
      begin
        // a class is loaded as its address or as the cell at the start of its header (vmtSelfPtr: mov r, [cell]); both lead to the same list
        L := TList<Cardinal>.Create;
        AllLists.Add(L);
        Sites.AddOrSetValue(Image.ImageBase + Catalog.Classes[I].ClassRVA, L);
        Sites.AddOrSetValue(Image.ImageBase + Catalog.Classes[I].HeaderRVA, L);
      end;
    if Sites.Count > 0 then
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
          if (VA <> 0) and Sites.TryGetValue(VA, L) then L.Add(SiteRVA);
          Inc(Off);
        end;
      end;
    for I := 0 to High(Catalog.Classes) do
    begin
      if not IsThread[I] then Continue;
      C := Catalog.Classes[I];
      Item := Default(TDelphiThreadClass);
      Item.ClassIndex := I;
      Item.ClassName := C.Name;
      Item.UnitName := C.UnitName;
      if (Result.ExecuteSlot >= 0) and (I <= High(Rtti.Classes)) then
        for J := 0 to High(Rtti.Classes[I].Slots) do
          if Rtti.Classes[I].Slots[J].Index = Result.ExecuteSlot then
          begin
            Item.ExecuteRVA := Rtti.Classes[I].Slots[J].CodeRVA;
            Item.ExecuteInherited := Rtti.Classes[I].Slots[J].Origin = soInherited;
            Break;
          end;
      Creations := TList<TDelphiThreadCreation>.Create;
      try
        if Sites.TryGetValue(Image.ImageBase + C.ClassRVA, L) then
          for K := 0 to L.Count - 1 do
          begin
            Creation.SiteRVA := L[K];
            Creation.FunctionRVA := 0;
            Creation.FunctionName := '';
            // the last function start that is not behind the site
            Lo := 0;
            Hi := High(Functions.Starts);
            Found := -1;
            while Lo <= Hi do
            begin
              Mid := (Lo + Hi) div 2;
              if Functions.Starts[Mid] <= L[K] then
              begin
                Found := Mid;
                Lo := Mid + 1;
              end
              else Hi := Mid - 1;
            end;
            if Found >= 0 then
            begin
              Creation.FunctionRVA := Functions.Starts[Found];
              if Found <= High(Functions.StartNames) then Creation.FunctionName := Functions.StartNames[Found];
            end;
            Creations.Add(Creation);
          end;
        Item.Creations := Creations.ToArray;
      finally
        Creations.Free;
      end;
      Items.Add(Item);
    end;
    Result.Classes := Items.ToArray;
  finally
    for L in AllLists do L.Free;
    AllLists.Free;
    Sites.Free;
    Items.Free;
  end;
end;

end.
