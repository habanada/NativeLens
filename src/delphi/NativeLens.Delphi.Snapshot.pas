// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Snapshot;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Classes, NativeLens.Delphi.Binary;

type
  TDelphiMemoryRegion = record
    VA: UInt64;
    Bytes: TBytes;
  end;

  TDelphiObjectCandidate = record
    VA: UInt64;
    RegionIndex: Integer;
    RegionOffset: NativeInt;
    ClassIndex: Integer;
    InstanceSize: Cardinal;
  end;

  TDelphiObjectLink = record
    SourceIndex, TargetIndex, DeclaringClass, FieldIndex: Integer;
    PointerVA: UInt64;
  end;

  TDelphiSnapshot = record
    Objects: TArray<TDelphiObjectCandidate>;
    Links: TArray<TDelphiObjectLink>;
    ScanLimited, LinkLimited: Boolean;
  end;

  TDelphiFieldRead = record
    Address, Bits: UInt64;
    Width: Integer;
  end;

function AnalyzeDelphiSnapshot(const Regions: TArray<TDelphiMemoryRegion>;
  const Catalog: TDelphiClassCatalog; PreferredImageBase, LoadedImageBase: UInt64;
  PointerSize: Integer; MaxScanBytes: UInt64; MaxObjects, MaxFieldChecks: Integer): TDelphiSnapshot;
function TryReadDelphiSnapshotField(const Regions: TArray<TDelphiMemoryRegion>;
  const Candidate: TDelphiObjectCandidate; FieldOffset: Cardinal; Width: Integer;
  out Value: TDelphiFieldRead): Boolean;
function TryDelphiPropertyField(const Prop: TDelphiProperty; PointerSize: Integer;
  InstanceSize: Cardinal; out Offset: Cardinal): Boolean;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function TryReadDelphiSnapshotField(const Regions: TArray<TDelphiMemoryRegion>;
  const Candidate: TDelphiObjectCandidate; FieldOffset: Cardinal; Width: Integer;
  out Value: TDelphiFieldRead): Boolean;
var
  Data: TBytes;
  Offset: NativeInt;
begin
  Value := Default(TDelphiFieldRead);
  Result := False;
  if (Width < 1) or (Width > 8) or (Candidate.RegionIndex < 0) or
    (Candidate.RegionIndex >= Length(Regions)) or (Candidate.RegionOffset < 0) or
    (UInt64(FieldOffset) + UInt64(Width) > Candidate.InstanceSize) then Exit;
  Data := Regions[Candidate.RegionIndex].Bytes;
  if (Candidate.RegionOffset > Length(Data)) or
    (UInt64(FieldOffset) > UInt64(Length(Data) - Candidate.RegionOffset)) then Exit;
  if (Candidate.VA < Regions[Candidate.RegionIndex].VA) or
    (Candidate.VA - Regions[Candidate.RegionIndex].VA <> UInt64(Candidate.RegionOffset)) or
    (UInt64(FieldOffset) > High(UInt64) - Candidate.VA) then Exit;
  Offset := Candidate.RegionOffset + NativeInt(FieldOffset);
  if not Fits(Offset, Width, Length(Data)) then Exit;
  Value.Address := Candidate.VA + FieldOffset;
  Value.Width := Width;
  Value.Bits := ReadLE(Data, Offset, Width);
  Result := True;
end;

function TryDelphiPropertyField(const Prop: TDelphiProperty; PointerSize: Integer;
  InstanceSize: Cardinal; out Offset: Cardinal): Boolean;
var
  Shift: Integer;
  Field: UInt64;
begin
  Offset := 0;
  if (PointerSize <> 4) and (PointerSize <> 8) then Exit(False);
  Shift := (PointerSize - 1) * 8;
  if Prop.Getter shr Shift <> $FF then Exit(False);
  Field := Prop.Getter and ((UInt64(1) shl Shift) - 1);
  Result := (Field >= UInt64(PointerSize)) and (Field < InstanceSize);
  if Result then Offset := Cardinal(Field);
end;

function AnalyzeDelphiSnapshot(const Regions: TArray<TDelphiMemoryRegion>;
  const Catalog: TDelphiClassCatalog; PreferredImageBase, LoadedImageBase: UInt64;
  PointerSize: Integer; MaxScanBytes: UInt64; MaxObjects, MaxFieldChecks: Integer): TDelphiSnapshot;
var
  Items: TList<TDelphiObjectCandidate>;
  Links: TList<TDelphiObjectLink>;
  ClassesByVA, ObjectsByVA: TDictionary<UInt64, Integer>;
  I, K, C, J, Budget, Owner, Depth, Target, Wanted: Integer;
  VA, LastEnd, Pointer, Count: UInt64;
  P, StopAt: NativeInt;
  Cand: TDelphiObjectCandidate;
  Link: TDelphiObjectLink;
  Value: TDelphiFieldRead;
  Field: TDelphiField;

  function Compatible(Actual, Expected: Integer): Boolean;
  var
    D: Integer;
  begin
    for D := 0 to 127 do
    begin
      if (Actual < 0) or (Actual >= Length(Catalog.Classes)) or (Budget = 0) then Break;
      Dec(Budget);
      if Actual = Expected then Exit(True);
      Actual := Catalog.Classes[Actual].ParentIndex;
    end;
    Result := False;
  end;

begin
  Result := Default(TDelphiSnapshot);
  if ((PointerSize <> 4) and (PointerSize <> 8)) or (LoadedImageBase = 0) or
    (MaxScanBytes = 0) or (MaxObjects < 1) or (MaxFieldChecks < 1) then
    raise EArgumentException.Create('Invalid snapshot layout or limits');
  LastEnd := 0;
  for I := 0 to High(Regions) do
  begin
    Count := UInt64(Length(Regions[I].Bytes));
    VA := Regions[I].VA;
    if (VA < LastEnd) or (Count > High(UInt64) - VA) or
      ((PointerSize = 4) and ((VA > High(Cardinal)) or (VA + Count > UInt64($100000000)))) then
      raise EArgumentException.Create('Snapshot regions must be sorted, non-overlapping address ranges');
    LastEnd := VA + Count;
  end;
  Items := nil;
  Links := nil;
  ClassesByVA := nil;
  ObjectsByVA := nil;
  try
    Items := TList<TDelphiObjectCandidate>.Create;
    Links := TList<TDelphiObjectLink>.Create;
    ClassesByVA := TDictionary<UInt64, Integer>.Create;
    ObjectsByVA := TDictionary<UInt64, Integer>.Create;
    for I := 0 to High(Catalog.Classes) do
    begin
      if UInt64(Catalog.Classes[I].ClassRVA) > High(UInt64) - LoadedImageBase then
        raise EArgumentException.Create('Loaded image base cannot represent a class RVA');
      VA := LoadedImageBase + Catalog.Classes[I].ClassRVA;
      if (PointerSize = 4) and (VA > High(Cardinal)) then
        raise EArgumentException.Create('Loaded Win32 class pointer exceeds 32 bits');
      if ClassesByVA.ContainsKey(VA) then
        ClassesByVA[VA] := -1
      else
        ClassesByVA.Add(VA, I);
    end;
    for I := 0 to High(Regions) do
    begin
      Count := UInt64(Length(Regions[I].Bytes));
      if Count > MaxScanBytes then
      begin
        Result.ScanLimited := True;
        Count := MaxScanBytes;
      end;
      Dec(MaxScanBytes, Count);
      P := (PointerSize - Integer(Regions[I].VA mod UInt64(PointerSize))) mod PointerSize;
      StopAt := NativeInt(Count) - PointerSize;
      while P <= StopAt do
      begin
        Pointer := ReadLE(Regions[I].Bytes, P, PointerSize);
        if ClassesByVA.TryGetValue(Pointer, C) and (C >= 0) and
          (Catalog.Classes[C].InstanceSize >= Cardinal(PointerSize)) and
          (Catalog.Classes[C].InstanceSize <= UInt64(Length(Regions[I].Bytes) - P)) then
        begin
          if Items.Count >= MaxObjects then
          begin
            Result.ScanLimited := True;
            Break;
          end;
          Cand.VA := Regions[I].VA + UInt64(P);
          Cand.RegionIndex := I;
          Cand.RegionOffset := P;
          Cand.ClassIndex := C;
          Cand.InstanceSize := Catalog.Classes[C].InstanceSize;
          ObjectsByVA.Add(Cand.VA, Items.Count);
          Items.Add(Cand);
        end;
        Inc(P, PointerSize);
      end;
      if Result.ScanLimited then Break;
    end;
    Budget := MaxFieldChecks;
    for I := 0 to Items.Count - 1 do
    begin
      Cand := Items[I];
      Owner := Cand.ClassIndex;
      for Depth := 0 to 127 do
      begin
        if (Owner < 0) or (Owner >= Length(Catalog.Classes)) or (Budget = 0) then Break;
        for J := 0 to High(Catalog.Classes[Owner].Fields) do
        begin
          if Budget = 0 then Break;
          Dec(Budget);
          Field := Catalog.Classes[Owner].Fields[J];
          if (Field.TypeClassVA = 0) or (Field.TypeClassVA < PreferredImageBase) then Continue;
          VA := Field.TypeClassVA - PreferredImageBase;
          if VA > High(UInt64) - LoadedImageBase then Continue;
          if not ClassesByVA.TryGetValue(LoadedImageBase + VA, Wanted) or (Wanted < 0) or
            not TryReadDelphiSnapshotField(Regions, Cand, Field.InstanceOffset, PointerSize, Value) or
            not ObjectsByVA.TryGetValue(Value.Bits, Target) or
            not Compatible(Items[Target].ClassIndex, Wanted) then Continue;
          Link.SourceIndex := I;
          Link.TargetIndex := Target;
          Link.DeclaringClass := Owner;
          Link.FieldIndex := J;
          Link.PointerVA := Value.Address;
          Links.Add(Link);
        end;
        K := Catalog.Classes[Owner].ParentIndex;
        if K = Owner then Break;
        Owner := K;
      end;
      if Budget = 0 then
      begin
        Result.LinkLimited := True;
        Break;
      end;
    end;
    Result.Objects := Items.ToArray;
    Result.Links := Links.ToArray;
  finally
    ObjectsByVA.Free;
    ClassesByVA.Free;
    Links.Free;
    Items.Free;
  end;
end;

end.
