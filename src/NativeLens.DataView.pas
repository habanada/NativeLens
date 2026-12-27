// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.DataView;

// What the Disassembly tab shows for bytes that are data and not code. Disassembling a data section gives
// instructions that mean nothing, so a section without the code flags is shown as structured data instead:
// the relocation table decoded block by block and entry by entry, and in other data strings (ASCII and UTF-16),
// runs of zero bytes and pointer sized values, with the place a pointer leads to. The lines use the same record
// as the disassembler (all of them marked as data), so the tab shows them like any other listing.

interface

uses
  System.SysUtils, NativeLens.PeTree, NativeLens.Disasm;

// True when the RVA lies in a section that has the code flags (CNT_CODE or MEM_EXECUTE).
function IsCodeRva(const AModel: TPeModel; const ARva: Cardinal): Boolean;

// The data at an RVA as lines (empty when there is nothing at that RVA). ATitle says what is shown.
function BuildDataLines(const AModel: TPeModel; const ARva: Cardinal; const AMaxLines: Integer;
  out ATitle: string): TArray<TDisasmLine>;

implementation

uses
  System.Math, System.StrUtils, System.Generics.Collections;

const
  ImageScnCntCode = $00000020;
  ImageScnMemExecute = $20000000;

function SectionIndexOf(const AModel: TPeModel; const ARva: Cardinal): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(AModel.Sections) do
    if (ARva >= AModel.Sections[I].VirtualAddress) and
      (UInt64(ARva) < UInt64(AModel.Sections[I].VirtualAddress) +
        Max(AModel.Sections[I].VirtualSize, AModel.Sections[I].RawSize)) then
      Exit(I);
end;

function IsCodeRva(const AModel: TPeModel; const ARva: Cardinal): Boolean;
var
  LIndex: Integer;
begin
  LIndex := SectionIndexOf(AModel, ARva);
  Result := (LIndex >= 0) and ((AModel.Sections[LIndex].Characteristics and (ImageScnCntCode or ImageScnMemExecute)) <> 0);
end;

function U16(const AModel: TPeModel; const AOffset: Int64): Word;
begin
  if (AOffset < 0) or (AOffset + 2 > Length(AModel.Bytes)) then
    Exit(0);
  Move(AModel.Bytes[AOffset], Result, 2);
end;

function U32(const AModel: TPeModel; const AOffset: Int64): Cardinal;
begin
  if (AOffset < 0) or (AOffset + 4 > Length(AModel.Bytes)) then
    Exit(0);
  Move(AModel.Bytes[AOffset], Result, 4);
end;

function U64(const AModel: TPeModel; const AOffset: Int64): UInt64;
begin
  if (AOffset < 0) or (AOffset + 8 > Length(AModel.Bytes)) then
    Exit(0);
  Move(AModel.Bytes[AOffset], Result, 8);
end;

function MakeLine(const AModel: TPeModel; const AOffset: Int64; const ASize: Integer; const AAddress: UInt64;
  const AText: string): TDisasmLine;
var
  LShown: Integer;
begin
  Result := Default(TDisasmLine);
  Result.Address := AAddress;
  Result.Size := ASize;
  LShown := Min(ASize, 10);
  SetLength(Result.Bytes, LShown);
  if LShown > 0 then
    Move(AModel.Bytes[AOffset], Result.Bytes[0], LShown);
  Result.Text := AText;
  Result.IsData := True;
end;

function PlaceOf(const AModel: TPeModel; const ARva: UInt64): string;
var
  LIndex: Integer;
begin
  Result := '';
  if ARva > High(Cardinal) then
    Exit;
  LIndex := SectionIndexOf(AModel, Cardinal(ARva));
  if LIndex >= 0 then
    Result := Format('%s+0x%x', [AModel.Sections[LIndex].Name, ARva - AModel.Sections[LIndex].VirtualAddress]);
end;

// ---------------------------------------------------------------- relocation table

function RelocTypeName(const AType: Integer): string;
begin
  case AType of
    0: Result := 'ABSOLUTE';
    1: Result := 'HIGH';
    2: Result := 'LOW';
    3: Result := 'HIGHLOW';
    4: Result := 'HIGHADJ';
    5: Result := 'ARM_MOV32';
    7: Result := 'THUMB_MOV32';
    10: Result := 'DIR64';
  else
    Result := 'TYPE_' + IntToStr(AType);
  end;
end;

function RelocLines(const AModel: TPeModel; const ARva: Cardinal; const AMaxLines: Integer;
  out ATitle: string): TArray<TDisasmLine>;
var
  LList: TList<TDisasmLine>;
  LStart, LEnd, LPos, LTarget: Int64;
  LPage, LBlockSize: Cardinal;
  LEntries, E, LType, LRoffset: Integer;
  LEntry: Word;
  LBlocks: Integer;
  LPlace: string;

  // the address (image base + RVA) of a place inside the table
  function RelAddr(const AFileOffset: Int64): UInt64;
  begin
    Result := AModel.ImageBase + AModel.DirRva[5] + UInt64(AFileOffset - LStart);
  end;

begin
  Result := nil;
  LStart := AModel.RvaToOffset(AModel.DirRva[5]);
  if LStart < 0 then
    Exit;
  LEnd := Min(LStart + AModel.DirSize[5], Int64(Length(AModel.Bytes)));
  // the block that holds the RVA
  LPos := LStart;
  while LPos + 8 <= LEnd do
  begin
    LBlockSize := U32(AModel, LPos + 4);
    if (LBlockSize < 8) or (LPos + LBlockSize > LEnd) then
      Break;
    if (ARva - AModel.DirRva[5]) < (LPos - LStart) + LBlockSize then
      Break;
    Inc(LPos, LBlockSize);
  end;
  LList := TList<TDisasmLine>.Create;
  try
    LBlocks := 0;
    while (LPos + 8 <= LEnd) and (LList.Count < AMaxLines) do
    begin
      LPage := U32(AModel, LPos);
      LBlockSize := U32(AModel, LPos + 4);
      if (LBlockSize < 8) or (LPos + LBlockSize > LEnd) then
      begin
        LList.Add(MakeLine(AModel, LPos, Integer(Min(Int64(8), LEnd - LPos)), RelAddr(LPos),
          'bad relocation block (size ' + IntToStr(LBlockSize) + ')'));
        Break;
      end;
      LEntries := Integer((LBlockSize - 8) div 2);
      LList.Add(MakeLine(AModel, LPos, 8, RelAddr(LPos),
        Format('reloc block for page 0x%x, %d bytes, %d entries', [LPage, LBlockSize, LEntries])));
      for E := 0 to LEntries - 1 do
      begin
        if LList.Count >= AMaxLines then
          Break;
        LEntry := U16(AModel, LPos + 8 + E * 2);
        LType := LEntry shr 12;
        LRoffset := LEntry and $FFF;
        if LType = 0 then
          LList.Add(MakeLine(AModel, LPos + 8 + E * 2, 2, RelAddr(LPos + 8 + E * 2),
            'ABSOLUTE   padding, nothing to fix'))
        else
        begin
          LTarget := Int64(LPage) + LRoffset;
          LPlace := PlaceOf(AModel, LTarget);
          LList.Add(MakeLine(AModel, LPos + 8 + E * 2, 2, RelAddr(LPos + 8 + E * 2),
            Format('%-9s   fixes 0x%x%s', [RelocTypeName(LType), LTarget, IfThen(LPlace <> '', ' (' + LPlace + ')', '')])));
        end;
      end;
      Inc(LPos, LBlockSize);
      Inc(LBlocks);
    end;
    ATitle := Format('Relocation table: %d block(s) shown', [LBlocks]);
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

// ---------------------------------------------------------------- other data

function PrintableAscii(const AByte: Byte): Boolean;
begin
  Result := (AByte >= 32) and (AByte < 127);
end;

function DataLines(const AModel: TPeModel; const ARva: Cardinal; const AMaxLines: Integer;
  out ATitle: string): TArray<TDisasmLine>;
var
  LList: TList<TDisasmLine>;
  LSection: Integer;
  LOffset, LEnd, LP, LRunEnd: Int64;
  LStep: Integer;
  LRva: UInt64;
  LText: string;
  LLength, K: Integer;
  LValue: UInt64;
  LPlace: string;
  LWide: Boolean;
begin
  Result := nil;
  LOffset := AModel.RvaToOffset(ARva);
  if LOffset < 0 then
    Exit;
  LSection := SectionIndexOf(AModel, ARva);
  LEnd := Length(AModel.Bytes);
  if (LSection >= 0) and not AModel.Mapped then
    LEnd := Min(LEnd, Int64(AModel.Sections[LSection].RawPointer) + AModel.Sections[LSection].RawSize);
  LStep := IfThen(AModel.Is64, 8, 4);
  LList := TList<TDisasmLine>.Create;
  try
    LP := LOffset;
    while (LP < LEnd) and (LList.Count < AMaxLines) do
    begin
      LRva := UInt64(ARva) + UInt64(LP - LOffset);
      // a run of zero bytes
      LRunEnd := LP;
      while (LRunEnd < LEnd) and (AModel.Bytes[LRunEnd] = 0) and (LRunEnd - LP < 65536) do
        Inc(LRunEnd);
      if LRunEnd - LP >= 16 then
      begin
        LList.Add(MakeLine(AModel, LP, Integer(LRunEnd - LP), AModel.ImageBase + LRva,
          Format('db 0 dup (%d)   ; zero bytes', [LRunEnd - LP])));
        LP := LRunEnd;
        Continue;
      end;
      // an ASCII string (5 or more printable characters)
      LRunEnd := LP;
      while (LRunEnd < LEnd) and PrintableAscii(AModel.Bytes[LRunEnd]) and (LRunEnd - LP < 200) do
        Inc(LRunEnd);
      LLength := Integer(LRunEnd - LP);
      if (LLength >= 5) and ((LRunEnd >= LEnd) or (AModel.Bytes[LRunEnd] = 0) or (LLength >= 8)) then
      begin
        LText := TEncoding.ANSI.GetString(AModel.Bytes, Integer(LP), LLength);
        LText := StringReplace(LText, '"', '''', [rfReplaceAll]);
        K := LLength;
        if (LRunEnd < LEnd) and (AModel.Bytes[LRunEnd] = 0) then
          Inc(K);
        LList.Add(MakeLine(AModel, LP, K, AModel.ImageBase + LRva, Format('db "%s"%s', [LText, IfThen(K > LLength, ', 0', '')])));
        Inc(LP, K);
        Continue;
      end;
      // a UTF-16 string
      LRunEnd := LP;
      LWide := False;
      while (LRunEnd + 1 < LEnd) and PrintableAscii(AModel.Bytes[LRunEnd]) and (AModel.Bytes[LRunEnd + 1] = 0) and
        ((LRunEnd - LP) < 400) do
        Inc(LRunEnd, 2);
      LLength := Integer((LRunEnd - LP) div 2);
      if LLength >= 5 then
      begin
        LText := '';
        for K := 0 to LLength - 1 do
          LText := LText + Char(AModel.Bytes[LP + K * 2]);
        LText := StringReplace(LText, '"', '''', [rfReplaceAll]);
        K := LLength * 2;
        if (LRunEnd + 1 < LEnd) and (AModel.Bytes[LRunEnd] = 0) and (AModel.Bytes[LRunEnd + 1] = 0) then
        begin
          Inc(K, 2);
          LWide := True;
        end;
        LList.Add(MakeLine(AModel, LP, K, AModel.ImageBase + LRva, Format('du "%s"%s', [LText, IfThen(LWide, ', 0', '')])));
        Inc(LP, K);
        Continue;
      end;
      // a pointer sized value; a value that lies inside the image is shown with its place
      if LP + LStep > LEnd then
      begin
        LList.Add(MakeLine(AModel, LP, 1, AModel.ImageBase + LRva, Format('db 0x%.2x', [AModel.Bytes[LP]])));
        Inc(LP);
        Continue;
      end;
      if AModel.Is64 then
        LValue := U64(AModel, LP)
      else
        LValue := U32(AModel, LP);
      LPlace := '';
      if (LValue >= AModel.ImageBase) and (LValue - AModel.ImageBase < $40000000) then
        LPlace := PlaceOf(AModel, LValue - AModel.ImageBase);
      // in a 64 bit file most tables hold 32 bit values (RVAs, sizes): a value that is neither an address inside the
      // image nor small is shown as two 32 bit values
      if AModel.Is64 and (LValue > High(Cardinal)) and (LPlace = '') then
      begin
        LList.Add(MakeLine(AModel, LP, 4, AModel.ImageBase + LRva, Format('dd 0x%.8x', [U32(AModel, LP)])));
        LList.Add(MakeLine(AModel, LP + 4, 4, AModel.ImageBase + LRva + 4, Format('dd 0x%.8x', [U32(AModel, LP + 4)])));
        Inc(LP, 8);
        Continue;
      end;
      LList.Add(MakeLine(AModel, LP, LStep, AModel.ImageBase + LRva,
        Format('%s 0x%s%s', [IfThen(AModel.Is64, 'dq', 'dd'), IntToHex(LValue, LStep * 2),
          IfThen(LPlace <> '', '   ; points to ' + LPlace, '')])));
      Inc(LP, LStep);
    end;
    if LSection >= 0 then
      ATitle := Format('Data of section %s', [AModel.Sections[LSection].Name])
    else
      ATitle := 'Data';
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

function BuildDataLines(const AModel: TPeModel; const ARva: Cardinal; const AMaxLines: Integer;
  out ATitle: string): TArray<TDisasmLine>;
begin
  ATitle := '';
  Result := nil;
  if (AModel = nil) or not AModel.Valid then
    Exit;
  if (AModel.DirCount > 5) and (AModel.DirRva[5] <> 0) and (AModel.DirSize[5] >= 8) and (ARva >= AModel.DirRva[5]) and
    (UInt64(ARva) < UInt64(AModel.DirRva[5]) + AModel.DirSize[5]) then
    Result := RelocLines(AModel, ARva, AMaxLines, ATitle)
  else
    Result := DataLines(AModel, ARva, AMaxLines, ATitle);
end;

end.
