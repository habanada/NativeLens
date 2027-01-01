// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSections;

// Adds and deletes sections of a PE file image. The result is a new file image; the caller
// decides what to do with it (the PE window applies it as editor changes).

interface

uses
  System.SysUtils;

type
  TSectionRequest = record
    Name: string;           // up to 8 characters
    VirtualSize: Cardinal;  // size in memory; the raw size is rounded up to the file alignment
    Characteristics: Cardinal;
    // content of the section (taken from a file); empty = zeros. The section is at least as large as the data.
    Data: TBytes;
  end;

// Characteristics from letters: R read, W write, X execute (with code flag), others ignored.
function SectionFlagsFromText(const AText: string): Cardinal;

// Appends a section (empty, or with the given content) behind the last one (and behind a possible overlay's start).
function AddSectionToImage(const AImage: TBytes; const ARequest: TSectionRequest;
  out AResult: TBytes; out AMessage: string): Boolean;

// Removes the header and the raw data of a section; later raw offsets move up.
function DeleteSectionFromImage(const AImage: TBytes; const AIndex: Integer;
  out AResult: TBytes; out AMessage: string): Boolean;

// Moves the preferred image base and applies the base relocations (HIGHLOW and DIR64).
function RebaseImage(const AImage: TBytes; const ANewBase: UInt64; out AResult: TBytes;
  out AMessage: string): Boolean;

// Repacks the file with another file alignment (sections and headers at new offsets).
function RealignImage(const AImage: TBytes; const ANewAlign: Cardinal; out AResult: TBytes;
  out AMessage: string): Boolean;

// Crops or extends (with zeros) the file to ANewSize; the headers must stay intact.
function ResizeImageFile(const AImage: TBytes; const ANewSize: Int64; out AResult: TBytes;
  out AMessage: string): Boolean;

// The file ends where the last section's raw data ends: crops an overlay (and a certificate behind it) or extends a
// truncated file with zeros.
function FitImageToSections(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;

// For a dump in the mapped (virtual) layout: every section's raw pointer and size become its virtual address and size.
function VirtualLayoutAsRaw(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;

// Unbinds the imports: descriptors with a time stamp get 0 (their names come from the lookup table again) and the
// Bound Import directory is cleared. Descriptors without a lookup table cannot be unbound (the names are gone).
function UnbindImportsInImage(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;

// Makes the last section of the file bigger by AAdded bytes (zeros, rounded up to the file alignment); an overlay and
// a certificate table behind it move on, the virtual size and SizeOfImage grow when needed.
function ExtendLastSectionInImage(const AImage: TBytes; const AAdded: Cardinal; out AResult: TBytes;
  out AMessage: string): Boolean;

implementation

uses
  System.Math, System.StrUtils, NativeLens.PeLayout;

const
  SectionHeaderSize = 40;
  ScnCode = $00000020;
  ScnInitializedData = $00000040;
  ScnMemExecute = $20000000;
  ScnMemRead = $40000000;
  ScnMemWrite = $80000000;

type
  TSec = record
    Va, VSize, RawSize, RawPtr: Cardinal;
  end;

  TPeInfo = record
    Pe, Opt, DirBase, SecTable: Int64;
    NumSec: Integer;
    SecAlign, FileAlign: Cardinal;
    Secs: TArray<TSec>;
    DirCount: Cardinal;
    // how the loader maps the sections (NativeLens.PeLayout)
    Layout: TLayout;
  end;

function AlignUp(const AValue, AAlignment: UInt64): UInt64;
begin
  if AAlignment = 0 then
    Exit(AValue);
  Result := ((AValue + AAlignment - 1) div AAlignment) * AAlignment;
end;

function SectionFlagsFromText(const AText: string): Cardinal;
var
  C: Char;
begin
  Result := 0;
  for C in UpperCase(AText) do
    case C of
      'R': Result := Result or ScnMemRead;
      'W': Result := Result or ScnMemRead or ScnMemWrite;
      'X': Result := Result or ScnMemRead or ScnMemExecute or ScnCode;
    end;
  if Result and ScnCode = 0 then
    Result := Result or ScnInitializedData;
end;

function ReadU16(const AImage: TBytes; const AOffset: Int64): Word;
begin
  if (AOffset < 0) or (AOffset + 2 > Length(AImage)) then
    raise Exception.Create('The file is truncated');
  Move(AImage[AOffset], Result, 2);
end;

function ReadU32(const AImage: TBytes; const AOffset: Int64): Cardinal;
begin
  if (AOffset < 0) or (AOffset + 4 > Length(AImage)) then
    raise Exception.Create('The file is truncated');
  Move(AImage[AOffset], Result, 4);
end;

procedure WriteU32(var AImage: TBytes; const AOffset: Int64; const AValue: Cardinal);
begin
  Move(AValue, AImage[AOffset], 4);
end;

function ParseInfo(const AImage: TBytes): TPeInfo;
var
  I: Integer;
  LIs64: Boolean;
  LOptSize: Integer;
begin
  if (Length(AImage) < $200) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
    raise Exception.Create('This is not a PE file');
  Result.Pe := ReadU32(AImage, $3C);
  if ReadU32(AImage, Result.Pe) <> $00004550 then
    raise Exception.Create('The PE signature is missing');
  Result.NumSec := ReadU16(AImage, Result.Pe + 6);
  LOptSize := ReadU16(AImage, Result.Pe + 20);
  Result.Opt := Result.Pe + 24;
  case ReadU16(AImage, Result.Opt) of
    $10B: LIs64 := False;
    $20B: LIs64 := True;
  else
    raise Exception.Create('Unknown optional header magic');
  end;
  Result.SecAlign := ReadU32(AImage, Result.Opt + 32);
  Result.FileAlign := ReadU32(AImage, Result.Opt + 36);
  if (Result.SecAlign = 0) or (Result.FileAlign = 0) or (Result.SecAlign and (Result.SecAlign - 1) <> 0) or
    (Result.FileAlign and (Result.FileAlign - 1) <> 0) then
    raise Exception.Create('Section or file alignment is not a power of two');
  Result.DirBase := Result.Opt + IfThen(LIs64, 112, 96);
  Result.DirCount := ReadU32(AImage, Result.DirBase - 4);
  Result.SecTable := Result.Opt + LOptSize;
  if (Result.NumSec < 1) or (Result.NumSec > 96) then
    raise Exception.Create('The section count is not plausible');
  SetLength(Result.Secs, Result.NumSec);
  for I := 0 to Result.NumSec - 1 do
  begin
    Result.Secs[I].VSize := ReadU32(AImage, Result.SecTable + I * SectionHeaderSize + 8);
    Result.Secs[I].Va := ReadU32(AImage, Result.SecTable + I * SectionHeaderSize + 12);
    Result.Secs[I].RawSize := ReadU32(AImage, Result.SecTable + I * SectionHeaderSize + 16);
    Result.Secs[I].RawPtr := ReadU32(AImage, Result.SecTable + I * SectionHeaderSize + 20);
  end;
  LayoutFromImage(AImage, Result.Layout);
end;

// File offsets stored in the headers (symbol table, relocation and line number pointers of the sections, the raw data
// pointers of the debug directory) must follow the bytes they point at when data is inserted or removed behind the
// sections. Bytes from AFrom on moved by ADelta; a pointer into the removed range [ACutFrom, ACutTo) is cleared.
// ASectionCount is the number of section headers the result has. The certificate pointer is handled by the callers.
procedure ShiftFilePointers(var AResult: TBytes; const AImage: TBytes; const AInfo: TPeInfo; const AFrom: UInt64;
  const ADelta: Int64; const ACutFrom, ACutTo: UInt64; const ASectionCount: Integer);

  function Moved(const AOld: UInt64; out AInside: Boolean): UInt64;
  begin
    AInside := (ACutTo > ACutFrom) and (AOld >= ACutFrom) and (AOld < ACutTo);
    if AInside then
      Exit(0);
    if AOld >= AFrom then
      Result := UInt64(Int64(AOld) + ADelta)
    else
      Result := AOld;
  end;

var
  LOld, LNew: UInt64;
  LInside: Boolean;
  I, J: Integer;
  LHdr, LDebug, LDebugNew: Int64;
  LDebugRva, LDebugSize: Cardinal;
begin
  // COFF symbol table
  LOld := ReadU32(AResult, AInfo.Pe + 12);
  if LOld <> 0 then
  begin
    LNew := Moved(LOld, LInside);
    WriteU32(AResult, AInfo.Pe + 12, Cardinal(LNew));
    if LInside then
      WriteU32(AResult, AInfo.Pe + 16, 0);
  end;
  // relocation and line number pointers of the sections
  for I := 0 to ASectionCount - 1 do
    for J := 0 to 1 do
    begin
      LHdr := AInfo.SecTable + Int64(I) * SectionHeaderSize + 24 + J * 4;
      LOld := ReadU32(AResult, LHdr);
      if LOld <> 0 then
        WriteU32(AResult, LHdr, Cardinal(Moved(LOld, LInside)));
    end;
  // debug directory entries (PointerToRawData); the directory itself may have moved with its section
  if AInfo.DirCount > 6 then
  begin
    LDebugRva := ReadU32(AImage, AInfo.DirBase + 48);
    LDebugSize := ReadU32(AImage, AInfo.DirBase + 52);
    LDebug := LayoutRvaToOffset(AInfo.Layout, LDebugRva);
    if (LDebugRva <> 0) and (LDebug >= 0) then
    begin
      LNew := Moved(UInt64(LDebug), LInside);
      if not LInside then
      begin
        LDebugNew := Int64(LNew);
        for J := 0 to Min(Integer(LDebugSize div 28), 64) - 1 do
        begin
          if LDebugNew + J * 28 + 28 > Length(AResult) then
            Break;
          LOld := ReadU32(AResult, LDebugNew + J * 28 + 24);
          if LOld <> 0 then
            WriteU32(AResult, LDebugNew + J * 28 + 24, Cardinal(Moved(LOld, LInside)));
        end;
      end;
    end;
  end;
end;

function AddSectionToImage(const AImage: TBytes; const ARequest: TSectionRequest;
  out AResult: TBytes; out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LRawEnd, LMaxVaEnd, LFirstRaw, LNewVa, LNewRaw, LNewRawSize, LNewEnd: UInt64;
  LSlot, LOverlay, LShift: Int64;
  LName: TBytes;
  I: Integer;
  LVSize: Cardinal;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    if (ARequest.Name = '') or (Length(ARequest.Name) > 8) then
      raise Exception.Create('The section name needs 1 to 8 characters');
    LVSize := ARequest.VirtualSize;
    if Int64(Length(ARequest.Data)) > Int64(LVSize) then
      LVSize := Cardinal(Length(ARequest.Data));
    if LVSize = 0 then
      raise Exception.Create('The section size must not be zero');
    LInfo := ParseInfo(AImage);
    if LInfo.NumSec >= 95 then
      raise Exception.Create('There are too many sections');
    LRawEnd := 0;
    LMaxVaEnd := 0;
    LFirstRaw := High(UInt64);
    for I := 0 to High(LInfo.Secs) do
    begin
      if LInfo.Secs[I].RawSize > 0 then
      begin
        LRawEnd := Max(LRawEnd, UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize);
        LFirstRaw := Min(LFirstRaw, UInt64(LInfo.Secs[I].RawPtr));
      end;
      LMaxVaEnd := Max(LMaxVaEnd, UInt64(LInfo.Secs[I].Va) + Max(LInfo.Secs[I].VSize, LInfo.Secs[I].RawSize));
    end;
    if LRawEnd = 0 then
      LRawEnd := AlignUp(ReadU32(AImage, LInfo.Opt + 60), LInfo.FileAlign);
    if LRawEnd > UInt64(Length(AImage)) then
      raise Exception.Create('A section reaches beyond the end of the file');
    LSlot := LInfo.SecTable + Int64(LInfo.NumSec) * SectionHeaderSize;
    if LSlot + SectionHeaderSize > Int64(Min(LFirstRaw, UInt64(ReadU32(AImage, LInfo.Opt + 60)))) then
      raise Exception.Create('There is no room in the headers for another section header');
    for I := 0 to SectionHeaderSize - 1 do
      if AImage[LSlot + I] <> 0 then
        raise Exception.Create('The space behind the section table is not empty');
    LNewVa := AlignUp(LMaxVaEnd, LInfo.SecAlign);
    LNewRaw := AlignUp(LRawEnd, LInfo.FileAlign);
    LNewRawSize := AlignUp(LVSize, LInfo.FileAlign);
    LNewEnd := LNewRaw + LNewRawSize;
    LOverlay := Int64(Length(AImage)) - Int64(LRawEnd);
    LShift := Int64(LNewEnd) - Int64(LRawEnd);
    SetLength(AResult, LNewEnd + Max(0, LOverlay));
    FillChar(AResult[0], Length(AResult), 0);
    Move(AImage[0], AResult[0], LRawEnd);
    if LOverlay > 0 then
      Move(AImage[LRawEnd], AResult[LNewEnd], LOverlay);
    LName := TEncoding.ASCII.GetBytes(ARequest.Name);
    Move(LName[0], AResult[LSlot], Length(LName));
    if Length(ARequest.Data) > 0 then
      Move(ARequest.Data[0], AResult[LNewRaw], Length(ARequest.Data));
    WriteU32(AResult, LSlot + 8, LVSize);
    WriteU32(AResult, LSlot + 12, Cardinal(LNewVa));
    WriteU32(AResult, LSlot + 16, Cardinal(LNewRawSize));
    WriteU32(AResult, LSlot + 20, Cardinal(LNewRaw));
    WriteU32(AResult, LSlot + 36, ARequest.Characteristics);
    Word(Pointer(@AResult[LInfo.Pe + 6])^) := Word(LInfo.NumSec + 1);
    WriteU32(AResult, LInfo.Opt + 56, Cardinal(AlignUp(LNewVa + LVSize, LInfo.SecAlign)));
    if (LInfo.DirCount > 4) and (ReadU32(AImage, LInfo.DirBase + 32) <> 0) and
      (UInt64(ReadU32(AImage, LInfo.DirBase + 32)) >= LRawEnd) then
      WriteU32(AResult, LInfo.DirBase + 32, Cardinal(Int64(ReadU32(AImage, LInfo.DirBase + 32)) + LShift));
    ShiftFilePointers(AResult, AImage, LInfo, LRawEnd, LShift, 0, 0, LInfo.NumSec + 1);
    AMessage := Format('Section %s added: RVA 0x%x, virtual size 0x%x, file offset 0x%x, raw size 0x%x. ' +
      'The signature and checksum are no longer valid.', [ARequest.Name, LNewVa, LVSize, LNewRaw, LNewRawSize]);
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
    end;
  end;
end;

function DeleteSectionFromImage(const AImage: TBytes; const AIndex: Integer;
  out AResult: TBytes; out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LSec: TSec;
  I, LDir, LInside: Integer;
  LHdr: Int64;
  LRaw, LDirRva, LDirSize: Cardinal;
  LMaxVaEnd: UInt64;
  LEntry: Cardinal;
  LName: string;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    if (AIndex < 0) or (AIndex >= LInfo.NumSec) then
      raise Exception.Create('Select a section first');
    if LInfo.NumSec = 1 then
      raise Exception.Create('The last remaining section cannot be deleted');
    LSec := LInfo.Secs[AIndex];
    LName := TEncoding.ASCII.GetString(AImage, LInfo.SecTable + AIndex * SectionHeaderSize, 8).TrimRight([#0]);
    if (LSec.RawSize > 0) and (UInt64(LSec.RawPtr) + LSec.RawSize > UInt64(Length(AImage))) then
      raise Exception.Create('The section reaches beyond the end of the file');
    // the file without the raw data of the section
    if LSec.RawSize > 0 then
    begin
      SetLength(AResult, Length(AImage) - Integer(LSec.RawSize));
      Move(AImage[0], AResult[0], LSec.RawPtr);
      // nothing follows when the section ends the file
      if Int64(LSec.RawPtr) + LSec.RawSize < Length(AImage) then
        Move(AImage[Int64(LSec.RawPtr) + LSec.RawSize], AResult[LSec.RawPtr],
          Length(AImage) - Int64(LSec.RawPtr) - LSec.RawSize);
    end
    else
      AResult := Copy(AImage);
    // the header: later headers move up, the last slot is cleared
    LHdr := LInfo.SecTable + Int64(AIndex) * SectionHeaderSize;
    if AIndex < LInfo.NumSec - 1 then
      Move(AResult[LHdr + SectionHeaderSize], AResult[LHdr], (LInfo.NumSec - 1 - AIndex) * SectionHeaderSize);
    FillChar(AResult[LInfo.SecTable + Int64(LInfo.NumSec - 1) * SectionHeaderSize], SectionHeaderSize, 0);
    Word(Pointer(@AResult[LInfo.Pe + 6])^) := Word(LInfo.NumSec - 1);
    // raw pointers behind the removed data move up
    if LSec.RawSize > 0 then
      for I := 0 to LInfo.NumSec - 2 do
      begin
        LHdr := LInfo.SecTable + Int64(I) * SectionHeaderSize;
        LRaw := ReadU32(AResult, LHdr + 20);
        if (LRaw > 0) and (LRaw >= LSec.RawPtr) then
          WriteU32(AResult, LHdr + 20, LRaw - LSec.RawSize);
      end;
    if (LSec.RawSize > 0) and (LInfo.DirCount > 4) and (ReadU32(AImage, LInfo.DirBase + 32) > LSec.RawPtr) then
      WriteU32(AResult, LInfo.DirBase + 32, ReadU32(AImage, LInfo.DirBase + 32) - LSec.RawSize);
    if LSec.RawSize > 0 then
      ShiftFilePointers(AResult, AImage, LInfo, UInt64(LSec.RawPtr) + LSec.RawSize, -Int64(LSec.RawSize), LSec.RawPtr,
        UInt64(LSec.RawPtr) + LSec.RawSize, LInfo.NumSec - 1);
    // SizeOfImage follows the highest remaining section
    LMaxVaEnd := 0;
    for I := 0 to High(LInfo.Secs) do
      if I <> AIndex then
        LMaxVaEnd := Max(LMaxVaEnd, UInt64(LInfo.Secs[I].Va) + Max(LInfo.Secs[I].VSize, LInfo.Secs[I].RawSize));
    WriteU32(AResult, LInfo.Opt + 56, Cardinal(AlignUp(LMaxVaEnd, LInfo.SecAlign)));
    // what still points into the removed section
    LInside := 0;
    for LDir := 0 to Min(Integer(LInfo.DirCount), 16) - 1 do
    begin
      LDirRva := ReadU32(AImage, LInfo.DirBase + Int64(LDir) * 8);
      LDirSize := ReadU32(AImage, LInfo.DirBase + Int64(LDir) * 8 + 4);
      if (LDir <> 4) and (LDirRva <> 0) and (LDirSize <> 0) and (LDirRva >= LSec.Va) and
        (UInt64(LDirRva) < UInt64(LSec.Va) + Max(LSec.VSize, LSec.RawSize)) then
        Inc(LInside);
    end;
    LEntry := ReadU32(AImage, LInfo.Opt + 16);
    AMessage := Format('Section %s deleted.', [LName]);
    if LInside > 0 then
      AMessage := AMessage + Format(' %d data directory entries still point into it.', [LInside]);
    if (LEntry >= LSec.Va) and (UInt64(LEntry) < UInt64(LSec.Va) + Max(LSec.VSize, LSec.RawSize)) then
      AMessage := AMessage + ' The entry point was inside it.';
    AMessage := AMessage + ' The file will probably not run; signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
    end;
  end;
end;

function RvaToFileOffset(const AInfo: TPeInfo; const ARva: Cardinal): Int64;
begin
  Result := LayoutRvaToOffset(AInfo.Layout, ARva);
end;

// A relocation adds the distance modulo the pointer size, so the sum is meant to wrap around.
{$IFOPT Q+}{$DEFINE NL_OVERFLOW_CHECKS}{$Q-}{$ENDIF}
function WrappingAdd(const AValue, ADelta: UInt64): UInt64;
begin
  Result := AValue + ADelta;
end;
{$IFDEF NL_OVERFLOW_CHECKS}{$Q+}{$UNDEF NL_OVERFLOW_CHECKS}{$ENDIF}

function RebaseImage(const AImage: TBytes; const ANewBase: UInt64; out AResult: TBytes;
  out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LIs64: Boolean;
  LOld: UInt64;
  LDelta: Int64;
  LRelRva, LRelSize: Cardinal;
  LPos, LEnd, LFile: Int64;
  LPage, LBlock: Cardinal;
  LEntry: Word;
  I, LFixed, LSkipped: Integer;
  L64: UInt64;
  L32: Cardinal;
begin
  Result := False;
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    LIs64 := ReadU16(AImage, LInfo.Opt) = $20B;
    if LIs64 then
    begin
      if Length(AImage) < LInfo.Opt + 32 then
        raise Exception.Create('The file is truncated');
      Move(AImage[LInfo.Opt + 24], LOld, 8);
    end
    else
      LOld := ReadU32(AImage, LInfo.Opt + 28);
    if (ANewBase = 0) or (ANewBase and $FFFF <> 0) then
      raise Exception.Create('The image base must be a multiple of 0x10000');
    if not LIs64 and (ANewBase > $FFFFFFFF) then
      raise Exception.Create('A 32-bit image needs a base below 4 GB');
    if ANewBase = LOld then
      raise Exception.Create('That is already the image base');
    LRelRva := 0;
    LRelSize := 0;
    if LInfo.DirCount > 5 then
    begin
      LRelRva := ReadU32(AImage, LInfo.DirBase + 40);
      LRelSize := ReadU32(AImage, LInfo.DirBase + 44);
    end;
    if (LRelRva = 0) or (LRelSize = 0) then
      raise Exception.Create('The file has no base relocations; moving its base would break it');
    LDelta := Int64(ANewBase) - Int64(LOld);
    AResult := Copy(AImage);
    LPos := RvaToFileOffset(LInfo, LRelRva);
    if LPos < 0 then
      raise Exception.Create('The relocation table is not backed by file data');
    LEnd := Min(LPos + LRelSize, Int64(Length(AImage)));
    LFixed := 0;
    LSkipped := 0;
    while LPos + 8 <= LEnd do
    begin
      LPage := ReadU32(AImage, LPos);
      LBlock := ReadU32(AImage, LPos + 4);
      if LBlock < 8 then
        Break;
      for I := 0 to Integer((LBlock - 8) div 2) - 1 do
      begin
        if LPos + 8 + I * 2 + 2 > LEnd then
          Break;
        LEntry := ReadU16(AImage, LPos + 8 + I * 2);
        if LEntry shr 12 = 0 then
          Continue;
        LFile := RvaToFileOffset(LInfo, LPage + (LEntry and $FFF));
        case LEntry shr 12 of
          3:
            if (LFile >= 0) and (LFile + 4 <= Length(AResult)) then
            begin
              L32 := Cardinal(WrappingAdd(ReadU32(AResult, LFile), UInt64(LDelta)) and $FFFFFFFF);
              WriteU32(AResult, LFile, L32);
              Inc(LFixed);
            end
            else
              Inc(LSkipped);
          10:
            if (LFile >= 0) and (LFile + 8 <= Length(AResult)) then
            begin
              Move(AResult[LFile], L64, 8);
              L64 := WrappingAdd(L64, UInt64(LDelta));
              Move(L64, AResult[LFile], 8);
              Inc(LFixed);
            end
            else
              Inc(LSkipped);
        else
          Inc(LSkipped);
        end;
      end;
      Inc(LPos, LBlock);
    end;
    if LIs64 then
      Move(ANewBase, AResult[LInfo.Opt + 24], 8)
    else
    begin
      L32 := Cardinal(ANewBase);
      Move(L32, AResult[LInfo.Opt + 28], 4);
    end;
    AMessage := Format('Image base moved from 0x%x to 0x%x, %d relocation(s) applied.', [LOld, ANewBase, LFixed]);
    if LSkipped > 0 then
      AMessage := AMessage + Format(' %d entries were skipped (unsupported type or outside the file data).', [LSkipped]);
    AMessage := AMessage + ' Signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
    end;
  end;
end;

function RealignImage(const AImage: TBytes; const ANewAlign: Cardinal; out AResult: TBytes;
  out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LOrder: TArray<Integer>;
  LOldRaw, LNewRawAt: TArray<UInt64>;
  LDbgRva, LDbgSize: Cardinal;
  LDbg, LPtr: Int64;
  LHeaders, LNewHeaders, LNext, LOldEnd, LNewRaw, LNewSize, LCopy, LCert, LOverlayOld: UInt64;
  I, J, LTmp: Integer;
  LHdr: Int64;

  // where a file pointer lands after the repacking: with the block it pointed into, or with the overlay
  function NewPointer(const AOld: UInt64): UInt64;
  var
    K: Integer;
  begin
    Result := AOld;
    for K := 0 to High(LNewRawAt) do
      if (AOld >= LOldRaw[K * 2]) and (AOld < LOldRaw[K * 2] + LOldRaw[K * 2 + 1]) then
        Exit(LNewRawAt[K] + (AOld - LOldRaw[K * 2]));
    if AOld >= LOverlayOld then
      Result := AOld - LOverlayOld + LNext;
  end;

begin
  Result := False;
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    if (ANewAlign < 512) or (ANewAlign > 65536) or (ANewAlign and (ANewAlign - 1) <> 0) then
      raise Exception.Create('The file alignment must be a power of two from 0x200 to 0x10000');
    if ANewAlign = LInfo.FileAlign then
      raise Exception.Create('That is already the file alignment');
    if ANewAlign > LInfo.SecAlign then
      raise Exception.Create('The file alignment cannot exceed the section alignment (0x' +
        IntToHex(LInfo.SecAlign, 1) + ')');
    LHeaders := ReadU32(AImage, LInfo.Opt + 60);
    if (LHeaders < $40) or (LHeaders < UInt64(LInfo.SecTable) + UInt64(LInfo.NumSec) * SectionHeaderSize) then
      raise Exception.Create('The headers reach beyond SizeOfHeaders (a folded or overlapping header); the file cannot be repacked');
    LNewHeaders := AlignUp(LHeaders, ANewAlign);
    // sections in file order
    SetLength(LOrder, LInfo.NumSec);
    for I := 0 to LInfo.NumSec - 1 do
      LOrder[I] := I;
    for I := 0 to High(LOrder) - 1 do
      for J := I + 1 to High(LOrder) do
        if LInfo.Secs[LOrder[J]].RawPtr < LInfo.Secs[LOrder[I]].RawPtr then
        begin
          LTmp := LOrder[I];
          LOrder[I] := LOrder[J];
          LOrder[J] := LTmp;
        end;
    LOldEnd := LHeaders;
    for I := 0 to High(LInfo.Secs) do
      if LInfo.Secs[I].RawSize > 0 then
      begin
        if UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize > UInt64(Length(AImage)) then
          raise Exception.Create('A section reaches beyond the end of the file');
        LOldEnd := Max(LOldEnd, UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize);
      end;
    LOverlayOld := LOldEnd;
    // new layout
    SetLength(AResult, LNewHeaders);
    LCopy := Min(LHeaders, Min(LNewHeaders, UInt64(Length(AImage))));
    Move(AImage[0], AResult[0], LCopy);
    LNext := LNewHeaders;
    for I := 0 to High(LOrder) do
      if LInfo.Secs[LOrder[I]].RawSize > 0 then
      begin
        LNewSize := AlignUp(LInfo.Secs[LOrder[I]].RawSize, ANewAlign);
        LNewRaw := LNext;
        SetLength(AResult, LNewRaw + LNewSize);
        Move(AImage[LInfo.Secs[LOrder[I]].RawPtr], AResult[LNewRaw], LInfo.Secs[LOrder[I]].RawSize);
        LHdr := LInfo.SecTable + Int64(LOrder[I]) * SectionHeaderSize;
        WriteU32(AResult, LHdr + 16, Cardinal(LNewSize));
        WriteU32(AResult, LHdr + 20, Cardinal(LNewRaw));
        LNext := LNewRaw + LNewSize;
        LOldRaw := LOldRaw + [UInt64(LInfo.Secs[LOrder[I]].RawPtr), UInt64(LInfo.Secs[LOrder[I]].RawSize)];
        LNewRawAt := LNewRawAt + [LNewRaw];
      end;
    // debug directory entries keep pointing at their data
    if LInfo.DirCount > 6 then
    begin
      LDbgRva := ReadU32(AImage, LInfo.DirBase + 48);
      LDbgSize := ReadU32(AImage, LInfo.DirBase + 52);
      LDbg := -1;
      for I := 0 to High(LNewRawAt) do
        for J := 0 to High(LInfo.Secs) do
          if (UInt64(LInfo.Secs[J].RawPtr) = LOldRaw[I * 2]) and (LDbgRva >= LInfo.Secs[J].Va) and
            (UInt64(LDbgRva) < UInt64(LInfo.Secs[J].Va) + LInfo.Secs[J].RawSize) then
            LDbg := Int64(LNewRawAt[I]) + (LDbgRva - LInfo.Secs[J].Va);
      if (LDbgRva <> 0) and (LDbg >= 0) then
        for J := 0 to Integer(LDbgSize div 28) - 1 do
        begin
          if LDbg + J * 28 + 28 > Length(AResult) then
            Break;
          LPtr := ReadU32(AResult, LDbg + J * 28 + 24);
          if LPtr = 0 then
            Continue;
          for I := 0 to High(LNewRawAt) do
            if (UInt64(LPtr) >= LOldRaw[I * 2]) and (UInt64(LPtr) < LOldRaw[I * 2] + LOldRaw[I * 2 + 1]) then
            begin
              WriteU32(AResult, LDbg + J * 28 + 24, Cardinal(LNewRawAt[I] + (UInt64(LPtr) - LOldRaw[I * 2])));
              Break;
            end;
        end;
    end;
    // an overlay (certificate data and the like) is kept behind the sections
    if LOverlayOld < UInt64(Length(AImage)) then
    begin
      SetLength(AResult, LNext + (UInt64(Length(AImage)) - LOverlayOld));
      Move(AImage[LOverlayOld], AResult[LNext], UInt64(Length(AImage)) - LOverlayOld);
      if (LInfo.DirCount > 4) and (ReadU32(AImage, LInfo.DirBase + 32) >= LOverlayOld) then
      begin
        LCert := UInt64(ReadU32(AImage, LInfo.DirBase + 32)) - LOverlayOld + LNext;
        WriteU32(AResult, LInfo.DirBase + 32, Cardinal(LCert));
      end;
    end;
    // the symbol table (file header) and the relocation / line number pointers of the section headers
    if ReadU32(AImage, LInfo.Pe + 12) <> 0 then
      WriteU32(AResult, LInfo.Pe + 12, Cardinal(NewPointer(ReadU32(AImage, LInfo.Pe + 12))));
    for I := 0 to LInfo.NumSec - 1 do
      for J := 0 to 1 do
      begin
        LHdr := LInfo.SecTable + Int64(I) * SectionHeaderSize + 24 + J * 4;
        if ReadU32(AImage, LHdr) <> 0 then
          WriteU32(AResult, LHdr, Cardinal(NewPointer(ReadU32(AImage, LHdr))));
      end;
    WriteU32(AResult, LInfo.Opt + 36, ANewAlign);
    WriteU32(AResult, LInfo.Opt + 60, Cardinal(LNewHeaders));
    AMessage := Format('File alignment changed from 0x%x to 0x%x, the file is now %d bytes.',
      [LInfo.FileAlign, ANewAlign, Length(AResult)]);
    AMessage := AMessage + ' The pointers of the debug directory, the symbol table and the section headers were' +
      ' adjusted. Signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
    end;
  end;
end;

function SectionsRawEnd(const AInfo: TPeInfo): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(AInfo.Secs) do
    if AInfo.Secs[I].RawSize > 0 then
      Result := Max(Result, UInt64(AInfo.Secs[I].RawPtr) + AInfo.Secs[I].RawSize);
end;

function ResizeImageFile(const AImage: TBytes; const ANewSize: Int64; out AResult: TBytes;
  out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LHeaders: Int64;
  I: Integer;
  LCut: string;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    LHeaders := LInfo.SecTable + Int64(LInfo.NumSec) * SectionHeaderSize;
    if ANewSize < LHeaders then
      raise Exception.CreateFmt('The file cannot be smaller than its headers (0x%x bytes)', [LHeaders]);
    if ANewSize > Int64(1024) * 1024 * 1024 then
      raise Exception.Create('The new size is above 1 GB');
    if ANewSize = Length(AImage) then
      raise Exception.Create('That is already the size of the file');
    SetLength(AResult, ANewSize);
    FillChar(AResult[0], ANewSize, 0);
    Move(AImage[0], AResult[0], Min(Int64(Length(AImage)), ANewSize));
    LCut := '';
    for I := 0 to High(LInfo.Secs) do
      if (LInfo.Secs[I].RawSize > 0) and (UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize > UInt64(ANewSize)) then
      begin
        LCut := TEncoding.ASCII.GetString(AImage, LInfo.SecTable + I * SectionHeaderSize, 8).TrimRight([#0]);
        Break;
      end;
    if ANewSize < Length(AImage) then
      AMessage := Format('File cropped from %d to %d bytes (%d bytes removed).', [Length(AImage), ANewSize,
        Length(AImage) - ANewSize])
    else
      AMessage := Format('File extended from %d to %d bytes (%d zero bytes added).', [Length(AImage), ANewSize,
        ANewSize - Length(AImage)]);
    if LCut <> '' then
      AMessage := AMessage + ' Section ' + LCut + ' now reaches beyond the end of the file.';
    AMessage := AMessage + ' Signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
    end;
  end;
end;

function FitImageToSections(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LEnd: UInt64;
  LCert: UInt64;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    LEnd := SectionsRawEnd(LInfo);
    if LEnd = 0 then
      raise Exception.Create('No section has raw data');
    if LEnd = UInt64(Length(AImage)) then
      raise Exception.Create('No resizing required: the file already ends with the last section');
    Result := ResizeImageFile(AImage, Int64(LEnd), AResult, AMessage);
    if not Result then
      Exit;
    // a certificate table behind the sections is gone now
    if (LInfo.DirCount > 4) and (ReadU32(AImage, LInfo.DirBase + 32) <> 0) then
    begin
      LCert := ReadU32(AImage, LInfo.DirBase + 32);
      if LCert >= LEnd then
      begin
        WriteU32(AResult, LInfo.DirBase + 32, 0);
        WriteU32(AResult, LInfo.DirBase + 36, 0);
        AMessage := AMessage + ' The certificate table was behind the sections; its directory entry was cleared.';
      end;
    end;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

function VirtualLayoutAsRaw(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LNeeded, LSize: UInt64;
  I, LChanged: Integer;
  LHdr: Int64;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    LNeeded := 0;
    for I := 0 to High(LInfo.Secs) do
      LNeeded := Max(LNeeded, UInt64(LInfo.Secs[I].Va) + AlignUp(LInfo.Secs[I].VSize, LInfo.FileAlign));
    if LNeeded > UInt64(Length(AImage)) then
      raise Exception.Create('The file is too short for the virtual layout: it does not look like a mapped dump');
    AResult := Copy(AImage);
    LChanged := 0;
    for I := 0 to High(LInfo.Secs) do
    begin
      LHdr := LInfo.SecTable + Int64(I) * SectionHeaderSize;
      LSize := AlignUp(LInfo.Secs[I].VSize, LInfo.FileAlign);
      if (LInfo.Secs[I].RawPtr <> LInfo.Secs[I].Va) or (LInfo.Secs[I].RawSize <> LSize) then
        Inc(LChanged);
      WriteU32(AResult, LHdr + 16, Cardinal(LSize));
      WriteU32(AResult, LHdr + 20, LInfo.Secs[I].Va);
    end;
    if LChanged = 0 then
      raise Exception.Create('Virtual section layout is already the same as raw, no changes required');
    AMessage := Format('%d section header(s) now use the virtual offsets and sizes as raw ones. ' +
      'Save the file to get a dump that can be analysed as a file.', [LChanged]);
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

function UnbindImportsInImage(const AImage: TBytes; out AResult: TBytes; out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LImportRva: Cardinal;
  LOffset, LDesc: Int64;
  LCount, LSkipped, I: Integer;
  LBoundDir: Boolean;
  LStamp, LLookup, LName: Cardinal;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    LInfo := ParseInfo(AImage);
    LBoundDir := (LInfo.DirCount > 11) and (ReadU32(AImage, LInfo.DirBase + 11 * 8) <> 0);
    LCount := 0;
    LSkipped := 0;
    AResult := Copy(AImage);
    if LInfo.DirCount > 1 then
    begin
      LImportRva := ReadU32(AImage, LInfo.DirBase + 8);
      LOffset := RvaToFileOffset(LInfo, LImportRva);
      if (LImportRva <> 0) and (LOffset >= 0) then
        for I := 0 to 4095 do
        begin
          LDesc := LOffset + Int64(I) * 20;
          if LDesc + 20 > Length(AImage) then
            Break;
          LLookup := ReadU32(AImage, LDesc);
          LStamp := ReadU32(AImage, LDesc + 4);
          LName := ReadU32(AImage, LDesc + 12);
          if (LName = 0) and (LLookup = 0) and (ReadU32(AImage, LDesc + 16) = 0) then
            Break;
          if LStamp = 0 then
            Continue;
          if LLookup = 0 then
          begin
            Inc(LSkipped);
            Continue;
          end;
          WriteU32(AResult, LDesc + 4, 0);
          WriteU32(AResult, LDesc + 8, 0);
          Inc(LCount);
        end;
    end;
    if (LCount = 0) and not LBoundDir then
      raise Exception.Create('The imports of this file are not bound');
    if LBoundDir then
    begin
      WriteU32(AResult, LInfo.DirBase + 11 * 8, 0);
      WriteU32(AResult, LInfo.DirBase + 11 * 8 + 4, 0);
    end;
    AMessage := Format('%d import descriptor(s) unbound%s.', [LCount, IfThen(LBoundDir, ' and the Bound Import directory cleared', '')]);
    if LSkipped > 0 then
      AMessage := AMessage + Format(' %d descriptor(s) have no lookup table; their address table was overwritten by ' +
        'the binding and cannot be restored.', [LSkipped]);
    AMessage := AMessage + ' Signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

function ExtendLastSectionInImage(const AImage: TBytes; const AAdded: Cardinal; out AResult: TBytes;
  out AMessage: string): Boolean;
var
  LInfo: TPeInfo;
  LLast, I: Integer;
  LRawEnd, LNewRaw, LNewV, LOldRawEnd, LCert: UInt64;
  LHdr, LShift: Int64;
  LName: string;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    if AAdded = 0 then
      raise Exception.Create('The size to add must not be zero');
    LInfo := ParseInfo(AImage);
    LLast := -1;
    LOldRawEnd := 0;
    for I := 0 to High(LInfo.Secs) do
      if (LInfo.Secs[I].RawSize > 0) and (UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize >= LOldRawEnd) then
      begin
        LOldRawEnd := UInt64(LInfo.Secs[I].RawPtr) + LInfo.Secs[I].RawSize;
        LLast := I;
      end;
    if LLast < 0 then
      raise Exception.Create('No section has raw data');
    if LOldRawEnd > UInt64(Length(AImage)) then
      raise Exception.Create('The last section reaches beyond the end of the file');
    if UInt64(LInfo.SecTable) + UInt64(LInfo.NumSec) * SectionHeaderSize > LOldRawEnd then
      raise Exception.Create('The headers lie behind the raw data of the last section (a folded header); it cannot grow');
    for I := 0 to High(LInfo.Secs) do
      if (I <> LLast) and (LInfo.Secs[I].Va > LInfo.Secs[LLast].Va) then
        raise Exception.Create('The section at the end of the file is not the last one in memory; it cannot grow');
    LNewRaw := AlignUp(UInt64(LInfo.Secs[LLast].RawSize) + AAdded, LInfo.FileAlign);
    if LNewRaw > $40000000 then
      raise Exception.Create('The section would grow beyond 1 GB');
    LShift := Int64(LNewRaw) - LInfo.Secs[LLast].RawSize;
    LRawEnd := LOldRawEnd + UInt64(LShift);
    SetLength(AResult, Int64(Length(AImage)) + LShift);
    FillChar(AResult[0], Length(AResult), 0);
    Move(AImage[0], AResult[0], LOldRawEnd);
    if UInt64(Length(AImage)) > LOldRawEnd then
      Move(AImage[LOldRawEnd], AResult[LRawEnd], UInt64(Length(AImage)) - LOldRawEnd);
    LHdr := LInfo.SecTable + Int64(LLast) * SectionHeaderSize;
    WriteU32(AResult, LHdr + 16, Cardinal(LNewRaw));
    // the section is mapped as far as its raw data now goes
    LNewV := Max(UInt64(LInfo.Secs[LLast].VSize), LNewRaw);
    if LNewV <> LInfo.Secs[LLast].VSize then
    begin
      WriteU32(AResult, LHdr + 8, Cardinal(LNewV));
      if AlignUp(UInt64(LInfo.Secs[LLast].Va) + LNewV, LInfo.SecAlign) > ReadU32(AImage, LInfo.Opt + 56) then
        WriteU32(AResult, LInfo.Opt + 56, Cardinal(AlignUp(UInt64(LInfo.Secs[LLast].Va) + LNewV, LInfo.SecAlign)));
    end;
    if (LInfo.DirCount > 4) and (ReadU32(AImage, LInfo.DirBase + 32) <> 0) then
    begin
      LCert := ReadU32(AImage, LInfo.DirBase + 32);
      if LCert >= LOldRawEnd then
        WriteU32(AResult, LInfo.DirBase + 32, Cardinal(LCert + UInt64(LShift)));
    end;
    ShiftFilePointers(AResult, AImage, LInfo, LOldRawEnd, LShift, 0, 0, LInfo.NumSec);
    LName := TEncoding.ASCII.GetString(AImage, LHdr, 8).TrimRight([#0]);
    AMessage := Format('Section %s now has 0x%x bytes of raw data (%d bytes added, rounded up to the file alignment).',
      [LName, LNewRaw, LShift]);
    if LNewV <> LInfo.Secs[LLast].VSize then
      AMessage := AMessage + Format(' Its virtual size is now 0x%x.', [LNewV]);
    AMessage := AMessage + ' Signature and checksum are no longer valid.';
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

end.
