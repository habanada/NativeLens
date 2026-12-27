// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeCarve;

// Finds files that are embedded in another file (in the overlay, in resources, in plain data): PE files, ZIP, CAB,
// 7-Zip, RAR, gzip, OLE (MSI, DOC), PDF, RTF and ELF. Every candidate is checked beyond its magic bytes, so random
// data rarely produces a hit, and the size is taken from the structure where the format has one. Nothing is run or
// unpacked; the caller can write the bytes out (never under an executable name).

interface

uses
  System.SysUtils;

type
  TCarveKind = (ckPe, ckZip, ckCab, ckSevenZip, ckRar, ckGzip, ckOle, ckPdf, ckRtf, ckElf, ckV8Cache);

  TCarveItem = record
    Offset: Int64;
    // 0 when the format does not say where it ends
    Size: Int64;
    Kind: TCarveKind;
    Info: string;
    // the file ends before the structure says it should
    Truncated: Boolean;
    // a program without its DOS header (no MZ): hidden from every tool that looks for MZ
    Headless: Boolean;
    // a program that is kept masked with one byte (every byte XOR XorKey); the bytes at Offset are not readable as they are
    Masked: Boolean;
    XorKey: Byte;
  end;

function CarveKindName(const AKind: TCarveKind): string;
// An extension for a saved copy: always a data extension, never exe or dll.
function CarveFileSuffix(const AKind: TCarveKind): string;

// AStart skips the beginning (a container is usually found at offset 0 and is not listed). At most AMaxItems.
function FindEmbedded(const ABytes: TBytes; const AStart: Int64 = 1; const AMaxItems: Integer = 500): TArray<TCarveItem>;

implementation

uses
  System.Math, System.StrUtils, System.Generics.Collections;

function CarveKindName(const AKind: TCarveKind): string;
begin
  case AKind of
    ckPe: Result := 'PE file';
    ckZip: Result := 'ZIP archive';
    ckCab: Result := 'CAB archive';
    ckSevenZip: Result := '7-Zip archive';
    ckRar: Result := 'RAR archive';
    ckGzip: Result := 'gzip data';
    ckOle: Result := 'OLE document (MSI, DOC, XLS)';
    ckPdf: Result := 'PDF document';
    ckRtf: Result := 'RTF document';
    ckElf: Result := 'ELF file';
    ckV8Cache: Result := 'V8 code cache (compiled JavaScript)';
  else
    Result := '';
  end;
end;

function CarveFileSuffix(const AKind: TCarveKind): string;
begin
  case AKind of
    ckPe: Result := 'pe.bin';
    ckZip: Result := 'zip';
    ckCab: Result := 'cab';
    ckSevenZip: Result := '7z';
    ckRar: Result := 'rar';
    ckGzip: Result := 'gz';
    ckOle: Result := 'ole.bin';
    ckPdf: Result := 'pdf';
    ckRtf: Result := 'rtf';
    ckElf: Result := 'elf.bin';
    ckV8Cache: Result := 'jsc';
  else
    Result := 'bin';
  end;
end;

type
  TScan = record
    Data: PByte;
    Size: Int64;
  end;

function Rd16(const AScan: TScan; const AOffset: Int64): Word;
begin
  if (AOffset < 0) or (AOffset + 2 > AScan.Size) then
    Exit(0);
  Move(PByte(AScan.Data + AOffset)^, Result, 2);
end;

function Rd32(const AScan: TScan; const AOffset: Int64): Cardinal;
begin
  if (AOffset < 0) or (AOffset + 4 > AScan.Size) then
    Exit(0);
  Move(PByte(AScan.Data + AOffset)^, Result, 4);
end;

function Rd64(const AScan: TScan; const AOffset: Int64): UInt64;
begin
  if (AOffset < 0) or (AOffset + 8 > AScan.Size) then
    Exit(0);
  Move(PByte(AScan.Data + AOffset)^, Result, 8);
end;

function Match(const AScan: TScan; const AOffset: Int64; const ASignature: array of Byte): Boolean;
var
  I: Integer;
begin
  Result := AOffset + Length(ASignature) <= AScan.Size;
  if Result then
    for I := 0 to High(ASignature) do
      if PByte(AScan.Data + AOffset + I)^ <> ASignature[I] then
        Exit(False);
end;

// ---------------------------------------------------------------- PE

// AOffset is where the image starts, APe the distance from there to the "PE" signature
function CheckPeHeader(const AScan: TScan; const AOffset, APe: Int64; out AItem: TCarveItem): Boolean;
var
  LPe, LOpt, LSecs, LEnd, LRawEnd, LCert: Int64;
  LMachine, LNumSec, LOptSize, LMagic, LChars, LSub: Word;
  LCount, I: Integer;
  LMachineText, LSubText: string;
  LHeaders: Cardinal;
  LDirs: Cardinal;
  LCertOffset, LCertSize: Cardinal;
begin
  Result := False;
  LPe := APe;
  if (AOffset < 0) or (AOffset + $200 > AScan.Size) then
    Exit;
  if (LPe < $40) or (LPe > $2000) or (AOffset + LPe + $108 > AScan.Size) then
    Exit;
  if Rd32(AScan, AOffset + LPe) <> $00004550 then
    Exit;
  LMachine := Rd16(AScan, AOffset + LPe + 4);
  LNumSec := Rd16(AScan, AOffset + LPe + 6);
  LOptSize := Rd16(AScan, AOffset + LPe + 20);
  LChars := Rd16(AScan, AOffset + LPe + 22);
  if (LNumSec < 1) or (LNumSec > 96) or (LOptSize < $70) or (LOptSize > $400) then
    Exit;
  case LMachine of
    $014C: LMachineText := 'x86';
    $8664: LMachineText := 'x64';
    $01C0, $01C2, $01C4: LMachineText := 'ARM';
    $AA64: LMachineText := 'ARM64';
    $0200: LMachineText := 'IA-64';
    $0EBC: LMachineText := 'EFI byte code';
  else
    Exit;
  end;
  LOpt := AOffset + LPe + 24;
  LMagic := Rd16(AScan, LOpt);
  if ((LMagic <> $10B) or (LOptSize < $E0)) and ((LMagic <> $20B) or (LOptSize < $F0)) then
    Exit;
  LHeaders := Rd32(AScan, LOpt + 60);
  LSub := Rd16(AScan, LOpt + 68);
  case LSub of
    1: LSubText := 'native';
    2: LSubText := 'GUI';
    3: LSubText := 'console';
    9: LSubText := 'Windows CE';
    10..13: LSubText := 'EFI';
  else
    LSubText := 'subsystem ' + IntToStr(LSub);
  end;
  // the size: the end of the last section's raw data, or the certificate table behind it
  LSecs := LOpt + LOptSize;
  LRawEnd := LHeaders;
  LCount := 0;
  for I := 0 to LNumSec - 1 do
  begin
    if LSecs + (I + 1) * 40 > AScan.Size then
      Break;
    if Rd32(AScan, LSecs + I * 40 + 16) > 0 then
      LRawEnd := Max(LRawEnd, Int64(Rd32(AScan, LSecs + I * 40 + 20)) + Rd32(AScan, LSecs + I * 40 + 16));
    Inc(LCount);
  end;
  if LCount = 0 then
    Exit;
  LDirs := Rd32(AScan, LOpt + IfThen(LMagic = $20B, 108, 92));
  LEnd := LRawEnd;
  if LDirs > 4 then
  begin
    LCertOffset := Rd32(AScan, LOpt + IfThen(LMagic = $20B, 112, 96) + 4 * 8);
    LCertSize := Rd32(AScan, LOpt + IfThen(LMagic = $20B, 112, 96) + 4 * 8 + 4);
    LCert := Int64(LCertOffset) + LCertSize;
    if (LCertOffset > 0) and (LCertSize > 0) and (LCert > LEnd) and (LCert < LEnd + 64 * 1024 * 1024) then
      LEnd := LCert;
  end;
  if LEnd <= 0 then
    LEnd := LHeaders;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckPe;
  AItem.Size := LEnd;
  AItem.Info := Format('%s %s %s, %d section(s)', [LMachineText, IfThen((LChars and $2000) <> 0, 'DLL', 'EXE'),
    LSubText, LNumSec]);
  if AOffset + LEnd > AScan.Size then
  begin
    AItem.Truncated := True;
    AItem.Size := AScan.Size - AOffset;
  end;
  Result := True;
end;

function CheckPe(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
begin
  Result := False;
  if AOffset + $200 > AScan.Size then
    Exit;
  Result := CheckPeHeader(AScan, AOffset, Int64(Rd32(AScan, AOffset + $3C)), AItem);
end;

// A program that is kept masked with one byte: the first two bytes give the key (they are "MZ" under it), then the header and the section table are checked after
// the key was applied to the rest of the file (the length is the one of the decoded program)
function CheckMaskedPe(const AScan: TScan; const APos: Int64; out AItem: TCarveItem): Boolean;
var
  LKey: Byte;
  LHead, LFull: TBytes;
  LCount, LPe, I, LTable, LEnd: Int64;
  LSections, LSizeOpt: Integer;
  LSub: TScan;
begin
  Result := False;
  if (APos + $200 > AScan.Size) or ((AScan.Data[APos] xor AScan.Data[APos + 1]) <> $17) or (AScan.Data[APos] = $4D) then
    Exit;
  LKey := AScan.Data[APos] xor $4D;
  LCount := Min(AScan.Size - APos, $1400);
  SetLength(LHead, LCount);
  for I := 0 to LCount - 1 do
    LHead[I] := AScan.Data[APos + I] xor LKey;
  Move(LHead[$3C], LPe, 4);
  LPe := LPe and $FFFFFFFF;
  if (LPe < $40) or (LPe > $1000) or (LPe + 4 > LCount) or (LHead[LPe] <> $50) or (LHead[LPe + 1] <> $45) or (LHead[LPe + 2] <> 0) or (LHead[LPe + 3] <> 0) then
    Exit;
  // the message of the DOS stub of the usual linkers is the second proof (a masked header without it is too easy to find by chance in large files)
  if (LCount < $5C) or (LHead[$4E] <> Ord('T')) or (LHead[$4F] <> Ord('h')) or (LHead[$50] <> Ord('i')) or (LHead[$51] <> Ord('s')) or (LHead[$52] <> $20) or (LHead[$53] <> Ord('p')) then
    Exit;
  // the length that the section table gives (the header part alone is enough for it); only that part is decoded
  LSections := PWord(@LHead[LPe + 6])^;
  LSizeOpt := PWord(@LHead[LPe + 20])^;
  LTable := LPe + 24 + LSizeOpt;
  if (LSections = 0) or (LSections > 96) or (LTable + LSections * 40 > LCount) then
    Exit;
  LEnd := PCardinal(@LHead[LPe + 24 + 60])^;
  for I := 0 to LSections - 1 do
    LEnd := Max(LEnd, Int64(PCardinal(@LHead[LTable + I * 40 + 20])^) + PCardinal(@LHead[LTable + I * 40 + 16])^);
  LCount := AScan.Size - APos;
  if (LEnd > 0) and (LEnd < LCount) then
    LCount := LEnd;
  SetLength(LFull, LCount);
  for I := 0 to High(LFull) do
    LFull[I] := AScan.Data[APos + I] xor LKey;
  LSub.Data := @LFull[0];
  LSub.Size := Length(LFull);
  if not CheckPe(LSub, 0, AItem) then
    Exit;
  AItem.Offset := APos;
  AItem.Masked := True;
  AItem.XorKey := LKey;
  AItem.Info := Format('masked with one byte (XOR 0x%.2X): %s', [LKey, AItem.Info]);
  Result := True;
end;

// A program whose DOS header is gone: the "PE" signature stands with a sound file header and optional header, and no MZ header leads to it. Where the field that
// points to the signature (offset 60 of the DOS header) is still there, the image starts where it says; otherwise the usual 128 bytes before the signature are assumed.
function CheckHeadlessPe(const AScan: TScan; const APos: Int64; out AItem: TCarveItem): Boolean;
var
  D, LStart: Int64;
  LGuessed: Boolean;
begin
  Result := False;
  if (APos < $40) or not Match(AScan, APos, [$50, $45, 0, 0]) then
    Exit;
  LStart := -1;
  // a header that does lead to this signature: the program is not headless (it is found by its MZ), whatever else the DOS header looks like
  for D := $40 to Min(APos, $400) do
    if (APos - D >= 0) and (Int64(Rd32(AScan, APos - D + $3C)) = D) then
    begin
      if (Rd16(AScan, APos - D) = $5A4D) then
        Exit;
      if LStart < 0 then
        LStart := APos - D;
    end;
  LGuessed := LStart < 0;
  if LGuessed then
    LStart := APos - $80;
  if LStart < 0 then
    Exit;
  if not CheckPeHeader(AScan, LStart, APos - LStart, AItem) then
    Exit;
  AItem.Info := AItem.Info + ': the DOS header is missing or wiped (no MZ' + IfThen(LGuessed, ', the start of the image is a guess', '') + ')';
  AItem.Headless := True;
  Result := True;
end;

// V8 code cache (compiled JavaScript: bytenode, Electron, pkg): the magic has 0xC0DE in its upper 16 bits (so the two bytes DE C0 stand at offset 2), the length of the payload
// stands in the header at one of four places and ends 12 bytes after the field. The payload must fit into the file and hold several readable texts (the constants of the code).
function CheckV8Cache(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
var
  LField, LLength, LEnd, I, LRuns, LRun: Int64;
  LChar: Byte;
  LBuild: Word;
  LNameBytes: Int64;
begin
  Result := False;
  if (AOffset < 0) or (AOffset + 64 > AScan.Size) then
    Exit;
  if not Match(AScan, AOffset + 2, [$DE, $C0]) then
    Exit;
  // the number below the magic is the size of the table of external references of the V8 build (a few thousand); the hash of the source is its length
  LBuild := Rd16(AScan, AOffset);
  if (LBuild < $0200) or (LBuild > $1800) then
    Exit;
  if (Rd32(AScan, AOffset + 8) = 0) or (Rd32(AScan, AOffset + 8) > $40000000) or (Rd32(AScan, AOffset + 4) = 0) or (Rd32(AScan, AOffset + 12) = 0) then
    Exit;
  // the two layouts that are known: the length at 16 (header 28 bytes) and at 20 (header 32 bytes, with the checksum of the read-only snapshot)
  for LField := 1 to 2 do
  begin
    LLength := Rd32(AScan, AOffset + 12 + LField * 4);
    LEnd := AOffset + 12 + LField * 4 + 12 + LLength;
    if (LLength < 256) or (LEnd > AScan.Size) then
      Continue;
    // names in the first 128 KB of the payload: the constants of the code are identifiers and paths, in long rows
    LRuns := 0;
    LRun := 0;
    LNameBytes := 0;
    for I := AOffset + 12 + LField * 4 + 12 to Min(LEnd, AOffset + 12 + LField * 4 + 12 + 131072) - 1 do
    begin
      LChar := AScan.Data[I];
      if ((LChar >= Ord('a')) and (LChar <= Ord('z'))) or ((LChar >= Ord('A')) and (LChar <= Ord('Z'))) or ((LChar >= Ord('0')) and (LChar <= Ord('9'))) or
        (LChar = Ord('_')) or (LChar = Ord('$')) or (LChar = Ord('.')) or (LChar = Ord('/')) then
        Inc(LRun)
      else
      begin
        if LRun >= 6 then
        begin
          Inc(LRuns);
          Inc(LNameBytes, LRun);
        end;
        LRun := 0;
      end;
    end;
    // machine code of a program has names too, but few: in a code cache they are a large part of the first 128 KB
    if (LRuns < 20) or (LNameBytes * 12 < Min(LLength, 131072)) then
      Continue;
    AItem := Default(TCarveItem);
    AItem.Offset := AOffset;
    AItem.Kind := ckV8Cache;
    AItem.Size := LEnd - AOffset;
    AItem.Info := Format('V8 code cache (compiled JavaScript), header %d bytes, version hash %.8x, source length %d',
      [12 + LField * 4 + 12, Rd32(AScan, AOffset + 4), Rd32(AScan, AOffset + 8)]);
    Exit(True);
  end;
end;

// ---------------------------------------------------------------- archives

// ZIP: the central directory ends in an "end of central directory" record that points back to the start.
function CheckZip(const AScan: TScan; const AEocds: TList<Int64>; const AOffset: Int64;
  out AItem: TCarveItem): Boolean;
var
  LVersion, LMethod, LNameLength: Word;
  LName: string;
  LEocd, LCdSize, LCdOffset, LCommentLength, LEntries: Int64;
  I, J: Integer;
  LBytes: TBytes;
begin
  Result := False;
  if not Match(AScan, AOffset, [$50, $4B, 3, 4]) then
    Exit;
  LVersion := Rd16(AScan, AOffset + 4);
  LMethod := Rd16(AScan, AOffset + 8);
  LNameLength := Rd16(AScan, AOffset + 26);
  if (LVersion > 63) or (LNameLength = 0) or (LNameLength > 255) or
    not (LMethod in [0, 8, 9, 12, 14, 93, 95, 98]) then
    Exit;
  SetLength(LBytes, LNameLength);
  if AOffset + 30 + LNameLength > AScan.Size then
    Exit;
  Move(PByte(AScan.Data + AOffset + 30)^, LBytes[0], LNameLength);
  for J := 0 to High(LBytes) do
    if LBytes[J] < 32 then
      Exit;
  LName := TEncoding.ANSI.GetString(LBytes);
  // the end record that belongs to this start: its directory ends right before it and starts at the first header
  for I := 0 to AEocds.Count - 1 do
  begin
    LEocd := AEocds[I];
    if LEocd < AOffset + 22 then
      Continue;
    LEntries := Rd16(AScan, LEocd + 10);
    LCdSize := Rd32(AScan, LEocd + 12);
    LCdOffset := Rd32(AScan, LEocd + 16);
    LCommentLength := Rd16(AScan, LEocd + 20);
    if (LEntries > 0) and (LEocd - LCdSize - LCdOffset = AOffset) and (LEocd + 22 + LCommentLength <= AScan.Size) then
    begin
      AItem := Default(TCarveItem);
      AItem.Offset := AOffset;
      AItem.Kind := ckZip;
      AItem.Size := LEocd + 22 + LCommentLength - AOffset;
      AItem.Info := Format('%d entries, first "%s"', [LEntries, LName]);
      Exit(True);
    end;
  end;
end;

function CheckCab(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
var
  LSize, LFiles: Cardinal;
begin
  Result := False;
  if (AOffset + 36 > AScan.Size) or not Match(AScan, AOffset, [Ord('M'), Ord('S'), Ord('C'), Ord('F'), 0, 0, 0, 0]) then
    Exit;
  LSize := Rd32(AScan, AOffset + 8);
  LFiles := Rd32(AScan, AOffset + 16);
  if (LSize < 36) or (LFiles < 36) or (LFiles >= LSize) or (AScan.Data[AOffset + 25] <> 1) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckCab;
  AItem.Size := LSize;
  AItem.Info := Format('%d file(s), %d folder(s)', [Rd16(AScan, AOffset + 28), Rd16(AScan, AOffset + 26)]);
  if AOffset + LSize > AScan.Size then
  begin
    AItem.Truncated := True;
    AItem.Size := AScan.Size - AOffset;
  end;
  Result := True;
end;

function CheckSevenZip(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
var
  LNextOffset, LNextSize, LTotal: UInt64;
begin
  Result := False;
  if (AOffset + 32 > AScan.Size) or not Match(AScan, AOffset, [Ord('7'), Ord('z'), $BC, $AF, $27, $1C, 0]) then
    Exit;
  LNextOffset := Rd64(AScan, AOffset + 12);
  LNextSize := Rd64(AScan, AOffset + 20);
  if (LNextOffset > $FFFFFFFFF) or (LNextSize > $FFFFFFF) then
    Exit;
  LTotal := 32 + LNextOffset + LNextSize;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckSevenZip;
  AItem.Size := Int64(LTotal);
  AItem.Info := Format('format version 0.%d', [AScan.Data[AOffset + 7]]);
  if AOffset + Int64(LTotal) > AScan.Size then
  begin
    AItem.Truncated := True;
    AItem.Size := AScan.Size - AOffset;
  end;
  Result := True;
end;

function CheckRar(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
var
  LInfo: string;
begin
  Result := False;
  if Match(AScan, AOffset, [Ord('R'), Ord('a'), Ord('r'), Ord('!'), $1A, 7, 1, 0]) then
    LInfo := 'RAR 5'
  else if Match(AScan, AOffset, [Ord('R'), Ord('a'), Ord('r'), Ord('!'), $1A, 7, 0]) then
    LInfo := 'RAR 4 and older'
  else
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckRar;
  AItem.Info := LInfo;
  Result := True;
end;

function CheckGzip(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
begin
  Result := False;
  // 1F 8B 08, the reserved flag bits clear, a known extra-flags value and operating system (255 = unknown, as Python writes it)
  if not Match(AScan, AOffset, [$1F, $8B, 8]) or (AOffset + 10 > AScan.Size) then
    Exit;
  if ((AScan.Data[AOffset + 3] and $E0) <> 0) or not (AScan.Data[AOffset + 8] in [0, 2, 4]) or
    ((AScan.Data[AOffset + 9] > 13) and (AScan.Data[AOffset + 9] <> 255)) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckGzip;
  AItem.Info := 'deflate stream with gzip header';
  Result := True;
end;

function CheckOle(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
var
  LSectorShift: Word;
begin
  Result := False;
  if not Match(AScan, AOffset, [$D0, $CF, $11, $E0, $A1, $B1, $1A, $E1]) then
    Exit;
  LSectorShift := Rd16(AScan, AOffset + 30);
  if not (LSectorShift in [9, 12]) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckOle;
  AItem.Info := Format('sector size %d', [1 shl LSectorShift]);
  Result := True;
end;

function CheckPdf(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
begin
  Result := False;
  if not Match(AScan, AOffset, [Ord('%'), Ord('P'), Ord('D'), Ord('F'), Ord('-'), Ord('1'), Ord('.')]) or
    (AOffset + 8 > AScan.Size) or not (AScan.Data[AOffset + 7] in [Ord('0')..Ord('7')]) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckPdf;
  AItem.Info := Format('PDF 1.%s', [Chr(AScan.Data[AOffset + 7])]);
  Result := True;
end;

function CheckRtf(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
begin
  Result := False;
  if not Match(AScan, AOffset, [Ord('{'), Ord('\'), Ord('r'), Ord('t'), Ord('f'), Ord('1')]) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckRtf;
  AItem.Info := 'rich text';
  Result := True;
end;

function CheckElf(const AScan: TScan; const AOffset: Int64; out AItem: TCarveItem): Boolean;
begin
  Result := False;
  if not Match(AScan, AOffset, [$7F, Ord('E'), Ord('L'), Ord('F')]) or (AOffset + 20 > AScan.Size) then
    Exit;
  if not (AScan.Data[AOffset + 4] in [1, 2]) or not (AScan.Data[AOffset + 5] in [1, 2]) or
    (AScan.Data[AOffset + 6] <> 1) then
    Exit;
  AItem := Default(TCarveItem);
  AItem.Offset := AOffset;
  AItem.Kind := ckElf;
  AItem.Info := IfThen(AScan.Data[AOffset + 4] = 2, '64 bit', '32 bit') + ' Linux executable';
  Result := True;
end;

function FindEmbedded(const ABytes: TBytes; const AStart: Int64; const AMaxItems: Integer): TArray<TCarveItem>;
var
  LScan: TScan;
  LList: TList<TCarveItem>;
  LEocds: TList<Int64>;
  LItem: TCarveItem;
  LPos, LEnd, LSkip, K: Int64;
  LByte: Byte;
  LFound: Boolean;
begin
  Result := nil;
  if Length(ABytes) < 16 then
    Exit;
  LScan.Data := @ABytes[0];
  LScan.Size := Length(ABytes);
  LList := TList<TCarveItem>.Create;
  LEocds := TList<Int64>.Create;
  try
    // every ZIP end record once (the search for the end of an archive uses this list)
    K := 0;
    while (K < LScan.Size - 22) and (LEocds.Count < 100000) do
    begin
      if (LScan.Data[K] = $50) and (LScan.Data[K + 1] = $4B) and (LScan.Data[K + 2] = 5) and (LScan.Data[K + 3] = 6) then
        LEocds.Add(K);
      Inc(K);
    end;
    LPos := Max(0, AStart);
    LEnd := LScan.Size - 4;
    while (LPos < LEnd) and (LList.Count < AMaxItems) do
    begin
      LByte := LScan.Data[LPos];
      LFound := False;
      LSkip := 1;
      // one test per start byte keeps the scan fast on large files
      case LByte of
        Ord('M'):
          begin
            if LScan.Data[LPos + 1] = Ord('Z') then
              LFound := CheckPe(LScan, LPos, LItem)
            else if LScan.Data[LPos + 1] = Ord('S') then
              LFound := CheckCab(LScan, LPos, LItem);
          end;
        Ord('P'):
          if (LScan.Data[LPos + 1] = Ord('E')) and (LScan.Data[LPos + 2] = 0) and (LScan.Data[LPos + 3] = 0) then
          begin
            LFound := CheckHeadlessPe(LScan, LPos, LItem);
            if LFound then
              LSkip := 4;
          end
          else if LScan.Data[LPos + 1] = Ord('K') then
          begin
            LFound := CheckZip(LScan, LEocds, LPos, LItem);
            // the entries inside an archive are not listed one by one
            if LFound then
              LSkip := Max(1, LItem.Size);
          end;
        $DE:
          if (LPos >= 2) and (LScan.Data[LPos + 1] = $C0) then
          begin
            LFound := CheckV8Cache(LScan, LPos - 2, LItem);
            // the container itself at the start is not listed (as for every kind)
            if LFound and (LItem.Offset < AStart) then
              LFound := False;
            if LFound then
              LSkip := Max(1, LItem.Size - 2);
          end;
        Ord('7'): LFound := CheckSevenZip(LScan, LPos, LItem);
        Ord('R'): LFound := CheckRar(LScan, LPos, LItem);
        $1F: LFound := CheckGzip(LScan, LPos, LItem);
        $D0: LFound := CheckOle(LScan, LPos, LItem);
        Ord('%'): LFound := CheckPdf(LScan, LPos, LItem);
        Ord('{'): LFound := CheckRtf(LScan, LPos, LItem);
        $7F: LFound := CheckElf(LScan, LPos, LItem);
      end;
      // a program kept masked with one byte (no MZ to be seen)
      if (not LFound) and (LPos + 1 < LEnd) then
      begin
        LFound := CheckMaskedPe(LScan, LPos, LItem);
        if LFound then
          LSkip := 2;
      end;
      if LFound then
      begin
        LList.Add(LItem);
        // an archive or document is skipped as a whole; a PE file is scanned on (it may carry another one)
        if LItem.Kind in [ckCab, ckSevenZip] then
          LSkip := Max(LSkip, LItem.Size)
        else if LItem.Kind = ckPe then
          LSkip := 2;
      end;
      Inc(LPos, LSkip);
    end;
    Result := LList.ToArray;
  finally
    LEocds.Free;
    LList.Free;
  end;
end;

end.
