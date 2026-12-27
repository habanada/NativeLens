// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Minidump;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
interface
uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary;
type
  TCaptureState = (mcComplete, mcIncomplete, mcAmbiguous, mcNoMemory);
  TModuleCapture = record
    State: TCaptureState;
    FirstProblemVA: UInt64;
    Bytes: TBytes;
  end;
// Base and Size are the actual loaded module interval recorded by the collector.
// Only complete unambiguous intervals are materialized.
function ExtractMinidumpModule(const Dump: TBytes; Base: UInt64; Size: Integer;
  MaxBytes: Integer = 268435456; MaxRanges: Integer = 262144): TModuleCapture;
implementation
uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};
type
  TPiece = record
    Offset, Length, Source: NativeInt;
  end;
// In-place heapsort bounds worst-case work on attacker-controlled descriptor order.
procedure SortCapturePieces(var Items: TArray<TPiece>);
var
  I: Integer;
  Temp: TPiece;
  procedure Sift(Root, Last: Integer);
  var Child: Integer; Held: TPiece;
  begin
    Held := Items[Root];
    while Root * 2 + 1 <= Last do
    begin
      Child := Root * 2 + 1;
      if (Child < Last) and (Items[Child].Offset < Items[Child+1].Offset) then Inc(Child);
      if Held.Offset >= Items[Child].Offset then Break;
      Items[Root] := Items[Child];
      Root := Child;
    end;
    Items[Root] := Held;
  end;
begin
  for I := Length(Items) div 2 - 1 downto 0 do Sift(I,High(Items));
  for I := High(Items) downto 1 do
  begin
    Temp := Items[0]; Items[0] := Items[I]; Items[I] := Temp;
    Sift(0,I-1);
  end;
end;

function ExtractMinidumpModule(const Dump: TBytes; Base: UInt64; Size: Integer;
  MaxBytes: Integer; MaxRanges: Integer): TModuleCapture;
var
  N, Dir, I, P, Kind, J, StreamSize, Expected, Index: NativeInt;
  At, DataAt, Count, StartVA, Len, Lo, Hi, ModuleEnd: UInt64;
  Item: TPiece;
  Pieces: TList<TPiece>;
  Order: TArray<TPiece>;
  Seen: Boolean;
  procedure CheckRange(Offset, Bytes: UInt64);
  begin
    if (Offset > UInt64(Length(Dump))) or (Bytes > UInt64(Length(Dump)) - Offset) then
      raise EDelphiRead.CreateAt(diTruncated, -1, 'Minidump range outside file');
  end;
begin
  Result := Default(TModuleCapture);
  if (Size <= 0) or (Size > MaxBytes) or (MaxRanges < 1) or (Base > High(UInt64) - UInt64(Size)) then
    raise EArgumentException.Create('Invalid module interval or budget');
  ModuleEnd := Base + UInt64(Size);
  CheckRange(0, 32);
  if (ReadLE(Dump, 0, 4) <> $504D444D) or (ReadLE(Dump, 4, 2) <> $A793) then
    raise EDelphiRead.CreateAt(diMalformed, 0, 'Unsupported minidump header');
  Count := ReadLE(Dump, 8, 4);
  if Count > 65536 then raise EDelphiRead.CreateAt(diLimit, 8, 'Stream count');
  N := NativeInt(Count);
  At := ReadLE(Dump, 12, 4);
  CheckRange(At, UInt64(N)*12);
  Dir := NativeInt(At);
  Seen := False;
  Pieces := TList<TPiece>.Create;
  try
    // Memory64 is preferred when both representations exist.
    for Kind := 0 to 1 do
    begin
      Index := -1;
      for I := 0 to N-1 do
      begin
        P := Dir + I*12;
        if ((Kind = 0) and (ReadLE(Dump,P,4) = 9)) or
          ((Kind = 1) and (ReadLE(Dump,P,4) = 5)) then
        begin
          if Index >= 0 then raise EDelphiRead.CreateAt(diAmbiguous,P,'Duplicate memory stream');
          Index := P;
        end;
      end;
      if Index < 0 then Continue;
      Seen := True;
      At := ReadLE(Dump,Index+8,4);
      CheckRange(At,ReadLE(Dump,Index+4,4));
      StreamSize := ReadLE(Dump,Index+4,4);
      if Kind = 0 then Expected := 16 else Expected := 4;
      if StreamSize < Expected then raise EDelphiRead.CreateAt(diTruncated,Index,'Memory stream header');
      P := NativeInt(At);
      DataAt := 0;
      if Kind = 0 then
      begin
        Count := ReadLE(Dump,P,8);
        DataAt := ReadLE(Dump,P+8,8);
      end else Count := ReadLE(Dump,P,4);
      if Count > UInt64(MaxRanges) then raise EDelphiRead.CreateAt(diLimit,P,'Memory range count');
      if Count > UInt64((StreamSize-Expected) div 16) then
        raise EDelphiRead.CreateAt(diTruncated,P,'Memory descriptors');
      Inc(P,Expected);
      for J := 0 to NativeInt(Count)-1 do
      begin
        StartVA := ReadLE(Dump,P,8);
        if Kind = 0 then Len := ReadLE(Dump,P+8,8)
        else begin Len := ReadLE(Dump,P+8,4); DataAt := ReadLE(Dump,P+12,4); end;
        CheckRange(DataAt,Len);
        if StartVA > High(UInt64)-Len then raise EDelphiRead.CreateAt(diMalformed,P,'Memory VA overflow');
        Lo := StartVA;
        if Lo < Base then Lo := Base;
        Hi := StartVA+Len;
        if Hi > ModuleEnd then Hi := ModuleEnd;
        if Hi > Lo then
        begin
          Item.Offset := NativeInt(Lo-Base);
          Item.Length := NativeInt(Hi-Lo);
          Item.Source := NativeInt(DataAt+(Lo-StartVA));
          Pieces.Add(Item);
        end;
        Inc(DataAt,Len);
        Inc(P,16);
      end;
      Break;
    end;
    if not Seen then begin Result.State := mcNoMemory; Exit; end;
    Order := Pieces.ToArray;
  finally Pieces.Free; end;
  SortCapturePieces(Order);
  Expected := 0;
  for Item in Order do
  begin
    if Item.Offset <> Expected then
    begin
      if Item.Offset < Expected then begin Result.State := mcAmbiguous; Expected := Item.Offset; end
      else Result.State := mcIncomplete;
      Result.FirstProblemVA := Base + UInt64(Expected);
      Exit;
    end;
    Inc(Expected, Item.Length);
  end;
  if Expected <> Size then
  begin
    Result.State := mcIncomplete;
    Result.FirstProblemVA := Base + UInt64(Expected);
    Exit;
  end;
  SetLength(Result.Bytes,Size);
  for Item in Order do Move(Dump[Item.Source],Result.Bytes[Item.Offset],Item.Length);
  Result.State := mcComplete;
end;
end.
