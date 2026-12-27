// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexAnomalies;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Oddities of a PE file that an analyst looks at first (the "anomalies" of Malcat): an entry point outside the code or in the last section, sections that can be written and executed,
// a header checksum that does not fit, an impossible layout (overlapping sections, raw data behind the end of the file), names of packer sections, a time stamp in the future, much
// data behind the sections, almost no imports. Every anomaly has a severity and the place in the file, so that the hex window can jump to it. The facts come in as plain records (no
// PE parser here), so the same rules run in the hex window, in Auto and in the DLL. An anomaly is a hint, not a verdict: many packed files and many clean files show some.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THexAnomalySeverity = (asInfo, asWarning, asSuspicious);

  THexPeSection = record
    Name: string;
    VirtualSize, VirtualAddress, RawSize, RawPointer, Characteristics: Cardinal;
    // the entropy of the raw data (bits per byte), -1 when not known
    Entropy: Double;
    // where the header of the section lies in the file
    HeaderOffset: Int64;
  end;

  THexPeFacts = record
    FileLength: Int64;
    SizeOfHeaders: Cardinal;
    EntryPointRva: Cardinal;
    EntryPointOffset: Int64;
    // where the entry point field and the checksum field are (offsets in the file)
    EntryFieldOffset, CheckSumFieldOffset, TimeStampFieldOffset: Int64;
    TimeDateStamp: Cardinal;
    CheckSum: Cardinal;
    // the checksum that PeCheckSum computes for the file
    ComputedCheckSum: Cardinal;
    SectionAlignment, FileAlignment: Cardinal;
    IsDll: Boolean;
    OverlayOffset, OverlayLength: Int64;
    // the number of imported functions, -1 when not known
    ImportCount: Integer;
    // now, as seconds since 1970 (for the test of a time stamp in the future)
    Now: Int64;
    Sections: TArray<THexPeSection>;
  end;

  THexAnomaly = record
    Severity: THexAnomalySeverity;
    // a place in the file that belongs to it (-1: none)
    Offset: Int64;
    Text: string;
  end;
  THexAnomalies = TArray<THexAnomaly>;

// the checksum of the optional header as the linker and the loader compute it (the 16 bit words with a carry, the checksum field itself left out, plus the file length)
function PeCheckSum(const AData: TBytes; const ACheckSumOffset: Int64): Cardinal;

function FindPeAnomalies(const AFacts: THexPeFacts): THexAnomalies;

function AnomalySeverityName(const ASeverity: THexAnomalySeverity): string;

implementation

function MaxC(const A, B: Cardinal): Cardinal;
begin
  if A > B then
    Result := A
  else
    Result := B;
end;

function PeCheckSum(const AData: TBytes; const ACheckSumOffset: Int64): Cardinal;
var
  I: Int64;
  LSum: UInt64;
  LWord: Cardinal;
begin
  LSum := 0;
  I := 0;
  while I + 1 < Length(AData) do
  begin
    if (I >= ACheckSumOffset) and (I < ACheckSumOffset + 4) then
      LWord := 0
    else
      LWord := Cardinal(AData[I]) or (Cardinal(AData[I + 1]) shl 8);
    LSum := LSum + LWord;
    // the carry goes round
    LSum := (LSum and $FFFF) + (LSum shr 16);
    Inc(I, 2);
  end;
  if I < Length(AData) then
  begin
    LSum := LSum + AData[I];
    LSum := (LSum and $FFFF) + (LSum shr 16);
  end;
  LSum := (LSum and $FFFF) + (LSum shr 16);
  Result := Cardinal((LSum and $FFFF) + UInt64(Length(AData)));
end;

function AnomalySeverityName(const ASeverity: THexAnomalySeverity): string;
begin
  case ASeverity of
    asInfo: Result := 'info';
    asWarning: Result := 'warning';
  else
    Result := 'suspicious';
  end;
end;

function FindPeAnomalies(const AFacts: THexPeFacts): THexAnomalies;
const
  ScnCode = $00000020;
  ScnExecute = $20000000;
  ScnWrite = $80000000;
  ScnRead = $40000000;
var
  LCount: Integer;
  I, J: Integer;
  LEntrySection: Integer;
  LName, LLower: string;
  LRawEnd, LJ: Int64;
  LPackerNames: array[0..21] of string;
  LExecutable, LBadChars: Boolean;

  procedure Add(const ASeverity: THexAnomalySeverity; const AOffset: Int64; const AText: string);
  begin
    if LCount >= Length(Result) then
      SetLength(Result, Length(Result) * 2 + 16);
    Result[LCount].Severity := ASeverity;
    Result[LCount].Offset := AOffset;
    Result[LCount].Text := AText;
    Inc(LCount);
  end;

  function IsPowerOfTwo(const AValue: Cardinal): Boolean;
  begin
    Result := (AValue <> 0) and ((AValue and (AValue - 1)) = 0);
  end;

begin
  SetLength(Result, 0);
  LCount := 0;
  LPackerNames[0] := 'upx0'; LPackerNames[1] := 'upx1'; LPackerNames[2] := 'upx2'; LPackerNames[3] := '.aspack'; LPackerNames[4] := '.adata'; LPackerNames[5] := '.petite';
  LPackerNames[6] := '.nsp0'; LPackerNames[7] := '.nsp1'; LPackerNames[8] := '.nsp2'; LPackerNames[9] := '.themida'; LPackerNames[10] := '.vmp0'; LPackerNames[11] := '.vmp1';
  LPackerNames[12] := '.vmp2'; LPackerNames[13] := '.enigma1'; LPackerNames[14] := '.enigma2'; LPackerNames[15] := 'mpress1'; LPackerNames[16] := 'mpress2'; LPackerNames[17] := '.mpress1';
  LPackerNames[18] := '.mpress2'; LPackerNames[19] := '.yp'; LPackerNames[20] := '.perplex'; LPackerNames[21] := '.packed';

  // the number of sections
  if Length(AFacts.Sections) = 0 then
    Add(asWarning, -1, 'The file has no sections')
  else if Length(AFacts.Sections) > 20 then
    Add(asWarning, -1, Format('The file has %d sections (more than 20 is unusual)', [Length(AFacts.Sections)]));

  // the entry point
  LEntrySection := -1;
  for I := 0 to High(AFacts.Sections) do
    if (AFacts.EntryPointRva >= AFacts.Sections[I].VirtualAddress) and
      (UInt64(AFacts.EntryPointRva) < UInt64(AFacts.Sections[I].VirtualAddress) + MaxC(AFacts.Sections[I].VirtualSize, AFacts.Sections[I].RawSize)) then
    begin
      LEntrySection := I;
      Break;
    end;
  if AFacts.EntryPointRva = 0 then
  begin
    if not AFacts.IsDll then
      Add(asWarning, AFacts.EntryFieldOffset, 'The entry point is 0 (an executable that starts at the headers)');
  end
  else if LEntrySection < 0 then
    Add(asSuspicious, AFacts.EntryFieldOffset, Format('The entry point (RVA 0x%x) lies in no section', [AFacts.EntryPointRva]))
  else
  begin
    if (AFacts.Sections[LEntrySection].Characteristics and (ScnExecute or ScnCode)) = 0 then
      Add(asSuspicious, AFacts.EntryPointOffset, Format('The entry point is in the section %s, which is not marked as code', [AFacts.Sections[LEntrySection].Name]));
    if LEntrySection = High(AFacts.Sections) then
      Add(asWarning, AFacts.EntryPointOffset, Format('The entry point is in the last section (%s): typical for packers and appended code', [AFacts.Sections[LEntrySection].Name]));
    if (AFacts.Sections[LEntrySection].Characteristics and ScnWrite) <> 0 then
      Add(asWarning, AFacts.EntryPointOffset, Format('The entry point is in a section that can be written (%s)', [AFacts.Sections[LEntrySection].Name]));
  end;

  // the sections
  for I := 0 to High(AFacts.Sections) do
  begin
    LName := AFacts.Sections[I].Name;
    LLower := LowerCase(LName);
    LExecutable := (AFacts.Sections[I].Characteristics and (ScnExecute or ScnCode)) <> 0;
    LBadChars := LName = '';
    for J := 1 to Length(LName) do
      if (Ord(LName[J]) < 32) or (Ord(LName[J]) > 126) then
        LBadChars := True;
    if LBadChars then
      Add(asWarning, AFacts.Sections[I].HeaderOffset, Format('Section %d has no readable name', [I + 1]));
    for J := 0 to High(LPackerNames) do
      if LLower = LPackerNames[J] then
      begin
        Add(asWarning, AFacts.Sections[I].HeaderOffset, Format('The section name %s belongs to a packer or protector', [LName]));
        Break;
      end;
    if ((AFacts.Sections[I].Characteristics and ScnExecute) <> 0) and ((AFacts.Sections[I].Characteristics and ScnWrite) <> 0) then
      Add(asWarning, AFacts.Sections[I].HeaderOffset, Format('The section %s can be written and executed', [LName]));
    if (AFacts.Sections[I].RawSize = 0) and (AFacts.Sections[I].VirtualSize > 0) and LExecutable then
      Add(asInfo, AFacts.Sections[I].HeaderOffset, Format('The code section %s has no raw data (it is filled at run time: unpacking space)', [LName]));
    if (AFacts.Sections[I].RawSize > 0) and (UInt64(AFacts.Sections[I].VirtualSize) > UInt64(AFacts.Sections[I].RawSize) * 10) and (AFacts.Sections[I].VirtualSize > $10000) then
      Add(asInfo, AFacts.Sections[I].HeaderOffset, Format('The section %s is much larger in memory (0x%x) than in the file (0x%x)', [LName, AFacts.Sections[I].VirtualSize, AFacts.Sections[I].RawSize]));
    if (AFacts.Sections[I].RawSize > 0) and (Int64(AFacts.Sections[I].RawPointer) + AFacts.Sections[I].RawSize > AFacts.FileLength) then
      Add(asSuspicious, AFacts.Sections[I].HeaderOffset, Format('The raw data of the section %s reaches 0x%x bytes behind the end of the file (truncated or damaged)', [LName,
        Int64(AFacts.Sections[I].RawPointer) + AFacts.Sections[I].RawSize - AFacts.FileLength]));
    if (AFacts.Sections[I].Entropy >= 7.2) and (AFacts.Sections[I].RawSize > 512) then
      Add(asWarning, AFacts.Sections[I].RawPointer, Format('The section %s has an entropy of %.2f (packed or encrypted data)', [LName, AFacts.Sections[I].Entropy]));
    if (AFacts.Sections[I].Characteristics and (ScnRead or ScnWrite or ScnExecute)) = 0 then
      Add(asInfo, AFacts.Sections[I].HeaderOffset, Format('The section %s has no read, write or execute flag', [LName]));
    // overlaps with later sections
    for J := I + 1 to High(AFacts.Sections) do
    begin
      if (AFacts.Sections[I].RawSize > 0) and (AFacts.Sections[J].RawSize > 0) then
      begin
        LRawEnd := Int64(AFacts.Sections[I].RawPointer) + AFacts.Sections[I].RawSize;
        LJ := Int64(AFacts.Sections[J].RawPointer) + AFacts.Sections[J].RawSize;
        if (Int64(AFacts.Sections[J].RawPointer) < LRawEnd) and (Int64(AFacts.Sections[I].RawPointer) < LJ) then
          Add(asSuspicious, AFacts.Sections[J].HeaderOffset, Format('The raw data of %s and %s overlap', [LName, AFacts.Sections[J].Name]));
      end;
      if (UInt64(AFacts.Sections[J].VirtualAddress) < UInt64(AFacts.Sections[I].VirtualAddress) + MaxC(AFacts.Sections[I].VirtualSize, 1)) and
        (UInt64(AFacts.Sections[I].VirtualAddress) < UInt64(AFacts.Sections[J].VirtualAddress) + MaxC(AFacts.Sections[J].VirtualSize, 1)) then
        Add(asSuspicious, AFacts.Sections[J].HeaderOffset, Format('The sections %s and %s overlap in memory', [LName, AFacts.Sections[J].Name]));
    end;
  end;

  // the headers
  if (Length(AFacts.Sections) > 0) and (AFacts.SizeOfHeaders > 0) and (AFacts.Sections[0].RawSize > 0) and (AFacts.SizeOfHeaders > AFacts.Sections[0].RawPointer) then
    Add(asWarning, AFacts.Sections[0].HeaderOffset, Format('SizeOfHeaders (0x%x) reaches into the first section (raw data at 0x%x)', [AFacts.SizeOfHeaders, AFacts.Sections[0].RawPointer]));
  if (AFacts.FileAlignment <> 0) and (not IsPowerOfTwo(AFacts.FileAlignment) or (AFacts.FileAlignment < 512) or (AFacts.FileAlignment > 65536)) then
    Add(asWarning, -1, Format('FileAlignment 0x%x is no power of two between 512 and 64 KB', [AFacts.FileAlignment]));
  if (AFacts.SectionAlignment <> 0) and (AFacts.FileAlignment <> 0) and (AFacts.SectionAlignment < AFacts.FileAlignment) then
    Add(asSuspicious, -1, Format('SectionAlignment (0x%x) is smaller than FileAlignment (0x%x)', [AFacts.SectionAlignment, AFacts.FileAlignment]));
  if AFacts.TimeDateStamp = 0 then
    Add(asInfo, AFacts.TimeStampFieldOffset, 'The time stamp is 0 (removed, or a reproducible build)')
  else if (AFacts.Now > 0) and (Int64(AFacts.TimeDateStamp) > AFacts.Now + 86400) then
    Add(asWarning, AFacts.TimeStampFieldOffset, 'The time stamp lies in the future (forged, or a reproducible build with a random value)')
  else if AFacts.TimeDateStamp < 725846400 then
    Add(asInfo, AFacts.TimeStampFieldOffset, 'The time stamp is before 1993 (forged: no Windows executable is that old)');
  if (AFacts.CheckSum <> 0) and (AFacts.CheckSum <> AFacts.ComputedCheckSum) then
    Add(asWarning, AFacts.CheckSumFieldOffset, Format('The header checksum 0x%x does not fit the file (0x%x): the file was changed after linking', [AFacts.CheckSum, AFacts.ComputedCheckSum]))
  else if (AFacts.CheckSum = 0) and (Length(AFacts.Sections) > 0) then
    Add(asInfo, AFacts.CheckSumFieldOffset, 'The header checksum is 0 (usual for programs; drivers need it)');

  // data behind the sections
  if AFacts.OverlayLength > 0 then
  begin
    if AFacts.OverlayLength * 2 > AFacts.FileLength then
      Add(asWarning, AFacts.OverlayOffset, Format('More than half of the file (0x%x bytes) lies behind the last section (overlay)', [AFacts.OverlayLength]))
    else
      Add(asInfo, AFacts.OverlayOffset, Format('0x%x bytes lie behind the last section (overlay: a certificate, an installer payload, appended data)', [AFacts.OverlayLength]));
  end;

  // imports
  if (AFacts.ImportCount >= 0) and (AFacts.ImportCount <= 3) and (Length(AFacts.Sections) > 0) and not AFacts.IsDll then
    Add(asWarning, -1, Format('Only %d imported functions (a packed program loads the rest itself)', [AFacts.ImportCount]));

  SetLength(Result, LCount);
end;

end.
