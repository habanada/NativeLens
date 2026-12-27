// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.PackageSymbols;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary,
  NativeLens.Delphi.Image, NativeLens.Delphi.Packages;

type
  TBplSymbolState = (psPackageUnavailable, psMissingExport, psDuplicateName, psForwarded,
    psFileTarget, psUnmappedTarget);
  TBplSymbolLink = record
    Name, Forwarder: string;
    ByOrdinal: Boolean;
    ImportOrdinal: Word;
    IatRVA, TargetRVA, ExportOrdinal: Cardinal;
    LookupSlot, IatSlot, ExportSlot, TargetByte: TDelphiSpan;
    PackageIndex: Integer;
    State: TBplSymbolState;
  end;

// PackageImages uses the same indices and original file bytes as ResolveBplImport's Files.
// Structural errors raise EDelphiRead. Returned spans refer to Host for import slots,
// and to PackageImages[PackageIndex] for export slots and target bytes.
function LinkBplSymbols(Host: TDelphiImage; const Request: TBplImport; const Resolution: TBplResolution;
  const PackageImages: array of TDelphiImage; MaxEntries: Integer = 65536): TArray<TBplSymbolLink>;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function TailAt(Image: TDelphiImage; RVA: Cardinal): TDelphiCursor;
var
  S: TDelphiSpan;
begin
  if (RVA = 0) or not Image.Tail(RVA, S) then
    raise EDelphiRead.CreateAt(diTruncated, -1, 'Referenced symbol table RVA is not file-backed');
  Result := TDelphiCursor.Open(Image.Bytes, S);
end;

function ReadName(Image: TDelphiImage; var C: TDelphiCursor): string;
var
  S: TDelphiSpan;
begin
  S := C.ZeroTerminated(4096);
  if S.Size = 0 then raise EDelphiRead.CreateAt(diMalformed, S.Offset, 'Empty PE symbol name');
  Result := ByteText(Image.Bytes, S);
end;

function LinkBplSymbols(Host: TDelphiImage; const Request: TBplImport; const Resolution: TBplResolution;
  const PackageImages: array of TDelphiImage; MaxEntries: Integer): TArray<TBplSymbolLink>;
var
  D, Lookup, Iat, NameCur, Exp, Names, Ordinals, EAT: TDelphiCursor;
  ILT, Stamp, IatBase, OrdBase, Functions, NamesCount, EatRVA, NamesRVA, OrdRVA, R: Cardinal;
  HighBit, Value, SlotRVA, ExportEnd: UInt64;
  Pkg: TDelphiImage;
  NameIndex: TDictionary<string, Integer>;
  List: TList<TBplSymbolLink>;
  L: TBplSymbolLink;
  Slot, I, P: Integer;
  S: TDelphiSpan;
  N: string;
begin
  if MaxEntries <= 0 then raise EArgumentException.Create('Invalid symbol budget');
  D := TDelphiCursor.Open(Host.Bytes, Request.Descriptor);
  ILT := D.U32;
  Stamp := D.U32;
  D.Take(8);
  IatBase := D.U32;
  if ILT = 0 then
  begin
    if Stamp <> 0 then raise EDelphiRead.CreateAt(diUnsupported, Request.Descriptor.Offset, 'Bound import without lookup table');
    ILT := IatBase;
  end;
  Lookup := TailAt(Host, ILT);
  Iat := TailAt(Host, IatBase);
  P := Resolution.MatchedFileIndex;
  Pkg := nil;
  if (P >= 0) and (P < Length(PackageImages)) then Pkg := PackageImages[P];
  if Assigned(Pkg) and (Pkg.Width <> Host.Width) then Pkg := nil;
  HighBit := UInt64(1) shl (Host.Width * 8 - 1);
  NameIndex := TDictionary<string,Integer>.Create;
  try
    Functions := 0;
    OrdBase := 0;
    ExportEnd := 0;
    if Assigned(Pkg) and ((Pkg.ExportSize <> 0) or (Pkg.ExportRVA <> 0)) then
    begin
      ExportEnd := UInt64(Pkg.ExportRVA) + Pkg.ExportSize;
      if (Pkg.ExportSize < 40) or (ExportEnd > UInt64($100000000)) then
        raise EDelphiRead.CreateAt(diMalformed, -1, 'Invalid export directory size');
      Exp := TailAt(Pkg, Pkg.ExportRVA);
      Exp.Take(16);
      OrdBase := Exp.U32;
      Functions := Exp.U32;
      NamesCount := Exp.U32;
      EatRVA := Exp.U32;
      NamesRVA := Exp.U32;
      OrdRVA := Exp.U32;
      if (Functions > Cardinal(MaxEntries)) or (NamesCount > Cardinal(MaxEntries)) then
        raise EDelphiRead.CreateAt(diLimit, Exp.Position - 20, 'Export table budget exhausted');
      if UInt64(OrdBase) + Functions > UInt64($100000000) then
        raise EDelphiRead.CreateAt(diMalformed, Exp.Position - 24, 'Invalid export ordinal range');
      if Functions > 0 then
      begin
        EAT := TailAt(Pkg, EatRVA);
        if Functions > Cardinal(EAT.Remaining div 4) then
          raise EDelphiRead.CreateAt(diTruncated, EAT.Position, 'Incomplete export address table');
      end;
      if NamesCount > 0 then
      begin
        Names := TailAt(Pkg, NamesRVA);
        Ordinals := TailAt(Pkg, OrdRVA);
        for I := 0 to Integer(NamesCount) - 1 do
        begin
          R := Names.U32;
          NameCur := TailAt(Pkg, R);
          N := ReadName(Pkg, NameCur);
          Slot := Ordinals.U16;
          if Cardinal(Slot) >= Functions then
            raise EDelphiRead.CreateAt(diMalformed, Ordinals.Position - 2, 'Export name ordinal outside table');
          if NameIndex.ContainsKey(N) then NameIndex[N] := -1 else NameIndex.Add(N, Slot);
        end;
      end;
    end;
    List := TList<TBplSymbolLink>.Create;
    try
      while True do
      begin
        L := Default(TBplSymbolLink);
        L.PackageIndex := -1;
        L.LookupSlot := Lookup.Take(Host.Width);
        Value := ReadLE(Host.Bytes, L.LookupSlot.Offset, Host.Width);
        if Value = 0 then Break;
        if List.Count >= MaxEntries then
          raise EDelphiRead.CreateAt(diLimit, L.LookupSlot.Offset, 'Import symbol budget exhausted');
        L.IatSlot := Iat.Take(Host.Width);
        SlotRVA := UInt64(IatBase) + UInt64(List.Count) * Cardinal(Host.Width);
        if SlotRVA > High(Cardinal) then raise EDelphiRead.CreateAt(diMalformed, L.IatSlot.Offset, 'IAT RVA overflow');
        L.IatRVA := Cardinal(SlotRVA);
        L.ByOrdinal := (Value and HighBit) <> 0;
        if L.ByOrdinal then
        begin
          if (Value and not (HighBit or $FFFF)) <> 0 then
            raise EDelphiRead.CreateAt(diMalformed, L.LookupSlot.Offset, 'Invalid ordinal import');
          L.ImportOrdinal := Word(Value and $FFFF);
        end
        else
        begin
          if Value > High(Cardinal) then raise EDelphiRead.CreateAt(diMalformed, L.LookupSlot.Offset, 'Invalid import name RVA');
          NameCur := TailAt(Host, Cardinal(Value));
          NameCur.Take(2);
          L.Name := ReadName(Host, NameCur);
        end;
        if Assigned(Pkg) then
        begin
          L.PackageIndex := P;
          L.State := psMissingExport;
          Slot := -1;
          if L.ByOrdinal then
          begin
            if (L.ImportOrdinal >= OrdBase) and (Cardinal(L.ImportOrdinal) - OrdBase < Functions) then
              Slot := Integer(Cardinal(L.ImportOrdinal) - OrdBase);
          end
          else if NameIndex.TryGetValue(L.Name, I) then
          begin
            Slot := I;
            if Slot < 0 then L.State := psDuplicateName;
          end;
          if Slot >= 0 then
          begin
            L.ExportOrdinal := OrdBase + Cardinal(Slot);
            L.ExportSlot := TDelphiSpan.At(EAT.Position + NativeInt(Slot) * 4, 4);
            R := Cardinal(ReadLE(Pkg.Bytes, L.ExportSlot.Offset, 4));
            L.TargetRVA := R;
            if (R <> 0) and (R >= Pkg.ExportRVA) and (UInt64(R) < ExportEnd) then
            begin
              NameCur := TailAt(Pkg, R);
              S := TDelphiSpan.At(NameCur.Position, NameCur.Remaining);
              if UInt64(S.Size) > ExportEnd - R then S.Size := NativeInt(ExportEnd - R);
              NameCur := TDelphiCursor.Open(Pkg.Bytes, S);
              L.Forwarder := ReadName(Pkg, NameCur);
              L.State := psForwarded;
            end
            else if R <> 0 then
            begin
              if Pkg.Map(R, 1, L.TargetByte) then L.State := psFileTarget
              else L.State := psUnmappedTarget;
            end;
          end;
        end;
        List.Add(L);
      end;
      Result := List.ToArray;
    finally
      List.Free;
    end;
  finally
    NameIndex.Free;
  end;
end;

end.
