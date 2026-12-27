// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Installers;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Installers and self-extracting archives, read from the bytes of a PE file (nothing is run, nothing is written): which family it is, where the stub ends and the payload
// starts, and the pieces that can be cut out as files (stub, payload, containers, the configuration text of an SFX).
//
// A stub is the program that was there first (the loader, the extractor); the payload is what was put behind it. Every family keeps the payload in a different way, and the
// places are read from the structures of the family, not guessed:
//   NSIS         the first header (DEADBEEF NullsoftInst) in the overlay; everything from the flags in front of it is the payload (NativeLens.Nsis reads the inside)
//   Inno Setup   the table of offsets in the resource RCDATA 11111 ("rDlPtS", checked by its CRC-32): the loader ends where the data begins (setup-1), the headers follow
//                (setup-0, "Inno Setup Setup Data (x.y.z)")
//   WiX Burn     the section .wixburn: the size of the stub and the sizes of the attached containers (cabinets) that follow it
//   7-Zip SFX    the 7z signature with a valid start header in the overlay, with the configuration text (;!@Install@!UTF-8!) in front of it
//   RAR SFX      the RAR 4 or RAR 5 signature in the overlay with a plausible first header
//   ZIP SFX      a local file header in the overlay and the end of the central directory at the end
//   IExpress     a cabinet (MSCF) in the file (the resource CABINET), with the texts of wextract
//   InstallShield  texts and names of the setup (ISSetup, ISSetupStream, InstallShield) with carved pieces of the overlay (cabinets, MSI files, programs); less sure
// Only the geometry is certain where it says "checked". Checked against own files and the corpus (see _dev\NOTES.md).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TInstallerPart = record
    Kind: string;            // stub, payload, data, headers, container, config, archive, cabinet, msi, program
    Name: string;            // a name for the file (without .bin)
    Offset: Int64;
    Size: Int64;
    Note: string;
  end;

  TInstallerInfo = record
    Family: string;          // 'NSIS', 'Inno Setup', 'WiX Burn', '7-Zip self-extractor', 'RAR self-extractor', 'ZIP self-extractor', 'IExpress / cabinet', 'InstallShield'
    Version: string;
    Sure: Boolean;           // the structure of the family was read and checked, not only a text found
    Evidence: TArray<string>;
    OverlayStart: Int64;     // end of the last section: the PE file ends here, the rest is the overlay
    CertStart, CertSize: Int64;
    StubSize: Int64;         // the stub is [0, StubSize); 0: not known
    PayloadStart, PayloadEnd: Int64;
    Config: string;          // the configuration text of a 7-Zip SFX
    Extractor: string;       // who can unpack the inside: 'NativeLens' (NSIS), '7z' (archives, cabinets), 'innoextract' (Inno Setup), '' (nobody here)
    Parts: TArray<TInstallerPart>;
    Note: string;
    // Inno Setup: where the table of offsets is in the file and by how much its offsets are wrong (the loader changed): InnoRepairedCopy makes a copy that tools like innoextract can read
    InnoTableAt: Int64;
    InnoTableShift: Int64;
  end;

// All families that fit the file (normally none or one). Empty when the file is no PE file.
function FindInstallers(const AData: TBytes): TArray<TInstallerInfo>;

// A copy of the file in which the offsets of the table of Inno Setup are corrected by the shift (and the CRC-32 of the table is made again); empty when there is nothing to
// correct. The file itself is not changed.
function InnoRepairedCopy(const AData: TBytes; const AInfo: TInstallerInfo): TBytes;

// The facts of the findings as a readable text (family, version, where the stub ends, the pieces)
function InstallersReportText(const AInfos: TArray<TInstallerInfo>; const AFileSize: Int64): string;

implementation

uses
  NativeLens.Nsis;

const
  MaxSearch = 512 * 1024 * 1024;

var
  GCrcTable: array[0..255] of Cardinal;
  GCrcReady: Boolean;

procedure InitCrc;
var
  I, J: Integer;
  C: Cardinal;
begin
  if GCrcReady then
    Exit;
  for I := 0 to 255 do
  begin
    C := I;
    for J := 1 to 8 do
      if (C and 1) <> 0 then
        C := (C shr 1) xor $EDB88320
      else
        C := C shr 1;
    GCrcTable[I] := C;
  end;
  GCrcReady := True;
end;

function Crc32Of(const AData: TBytes; const AFrom, ACount: Int64): Cardinal;
var
  I: Int64;
begin
  InitCrc;
  Result := $FFFFFFFF;
  if (AFrom < 0) or (ACount < 0) or (AFrom + ACount > Length(AData)) then
    Exit(0);
  for I := AFrom to AFrom + ACount - 1 do
    Result := GCrcTable[(Result xor AData[I]) and $FF] xor (Result shr 8);
  Result := not Result;
end;

function R16(const AData: TBytes; const AAt: Int64): Cardinal;
begin
  if (AAt < 0) or (AAt + 2 > Length(AData)) then
    Exit(0);
  Result := Cardinal(AData[AAt]) or (Cardinal(AData[AAt + 1]) shl 8);
end;

function R32(const AData: TBytes; const AAt: Int64): Cardinal;
begin
  if (AAt < 0) or (AAt + 4 > Length(AData)) then
    Exit(0);
  Result := Cardinal(AData[AAt]) or (Cardinal(AData[AAt + 1]) shl 8) or (Cardinal(AData[AAt + 2]) shl 16) or (Cardinal(AData[AAt + 3]) shl 24);
end;

function R64(const AData: TBytes; const AAt: Int64): Int64;
begin
  Result := Int64(R32(AData, AAt)) or (Int64(R32(AData, AAt + 4)) shl 32);
end;

function Bytes(const AText: AnsiString): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Length(AText));
  for I := 1 to Length(AText) do
    Result[I - 1] := Byte(AText[I]);
end;

// the first place of APattern in AData[AFrom .. ATo - 1], -1 if there is none
function FindPattern(const AData: TBytes; const APattern: TBytes; const AFrom, ATo: Int64): Int64;
var
  I, LLast: Int64;
  J: Integer;
begin
  Result := -1;
  if Length(APattern) = 0 then
    Exit;
  I := AFrom;
  if I < 0 then
    I := 0;
  LLast := ATo;
  if LLast > Length(AData) then
    LLast := Length(AData);
  LLast := LLast - Length(APattern);
  while I <= LLast do
  begin
    if AData[I] = APattern[0] then
    begin
      J := 1;
      while (J < Length(APattern)) and (AData[I + J] = APattern[J]) do
        Inc(J);
      if J = Length(APattern) then
        Exit(I);
    end;
    Inc(I);
  end;
end;

function IfText(const ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then
    Result := AYes
  else
    Result := ANo;
end;

function HasText(const AData: TBytes; const AText: AnsiString): Boolean;
begin
  Result := FindPattern(AData, Bytes(AText), 0, MaxSearch) >= 0;
end;

// ---- the geometry of the PE file

type
  TSection = record
    Name: string;
    VirtualAddress, VirtualSize, RawOffset, RawSize: Cardinal;
  end;

  TGeometry = record
    Valid: Boolean;
    Sections: TArray<TSection>;
    OverlayStart: Int64;
    CertStart, CertSize: Int64;
    ResourceRva, ResourceSize: Cardinal;
  end;

function ReadGeometry(const AData: TBytes): TGeometry;
var
  LPe, LOptional, LDirs: Int64;
  I, LCount: Integer;
  LSection: TSection;
  LName: string;
  J: Integer;
  LEnd: Int64;
begin
  Result := Default(TGeometry);
  if (Length(AData) < 128) or (AData[0] <> Ord('M')) or (AData[1] <> Ord('Z')) then
    Exit;
  LPe := R32(AData, $3C);
  if (LPe < 64) or (LPe + 24 > Length(AData)) or (R32(AData, LPe) <> $00004550) then
    Exit;
  LCount := R16(AData, LPe + 6);
  LOptional := LPe + 24;
  if R16(AData, LPe + 20) < 96 then
    Exit;
  if R16(AData, LOptional) = $20B then
    LDirs := LOptional + 112
  else
    LDirs := LOptional + 96;
  Result.CertStart := R32(AData, LDirs + 4 * 8);
  Result.CertSize := R32(AData, LDirs + 4 * 8 + 4);
  Result.ResourceRva := R32(AData, LDirs + 2 * 8);
  Result.ResourceSize := R32(AData, LDirs + 2 * 8 + 4);
  LOptional := LOptional + R16(AData, LPe + 20);
  if LCount > 96 then
    LCount := 96;
  Result.OverlayStart := 0;
  for I := 0 to LCount - 1 do
  begin
    if LOptional + (I + 1) * 40 > Length(AData) then
      Break;
    LName := '';
    for J := 0 to 7 do
      if AData[LOptional + I * 40 + J] <> 0 then
        LName := LName + Char(AData[LOptional + I * 40 + J]);
    LSection.Name := LName;
    LSection.VirtualSize := R32(AData, LOptional + I * 40 + 8);
    LSection.VirtualAddress := R32(AData, LOptional + I * 40 + 12);
    LSection.RawSize := R32(AData, LOptional + I * 40 + 16);
    LSection.RawOffset := R32(AData, LOptional + I * 40 + 20);
    SetLength(Result.Sections, Length(Result.Sections) + 1);
    Result.Sections[High(Result.Sections)] := LSection;
    LEnd := Int64(LSection.RawOffset) + LSection.RawSize;
    if (LSection.RawSize > 0) and (LEnd > Result.OverlayStart) then
      Result.OverlayStart := LEnd;
  end;
  if Result.OverlayStart > Length(AData) then
    Result.OverlayStart := Length(AData);
  Result.Valid := Length(Result.Sections) > 0;
end;

// file offset of an address of the file in memory, -1 if it is in no section
function RvaToOffset(const AGeometry: TGeometry; const ARva: Cardinal): Int64;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(AGeometry.Sections) do
    if (ARva >= AGeometry.Sections[I].VirtualAddress) and
      (Int64(ARva) < Int64(AGeometry.Sections[I].VirtualAddress) + AGeometry.Sections[I].RawSize) then
      Exit(Int64(AGeometry.Sections[I].RawOffset) + (ARva - AGeometry.Sections[I].VirtualAddress));
end;

// the data of one resource (type, id) by a walk through the resource tree: file offset and size, False if there is none
function FindResource(const AData: TBytes; const AGeometry: TGeometry; const AType, AId: Cardinal; out AOffset, ASize: Int64): Boolean;
var
  LBase: Int64;

  function Entry(const ADirectory: Int64; const AWanted: Cardinal; out ATarget: Cardinal): Boolean;
  var
    K, LNamed, LIds: Integer;
    LId: Cardinal;
  begin
    Result := False;
    if (ADirectory < 0) or (ADirectory + 16 > Length(AData)) then
      Exit;
    LNamed := R16(AData, ADirectory + 12);
    LIds := R16(AData, ADirectory + 14);
    for K := LNamed to LNamed + LIds - 1 do
    begin
      if ADirectory + 16 + (K + 1) * 8 > Length(AData) then
        Break;
      LId := R32(AData, ADirectory + 16 + K * 8);
      if LId = AWanted then
      begin
        ATarget := R32(AData, ADirectory + 16 + K * 8 + 4);
        Exit(True);
      end;
    end;
  end;

  function First(const ADirectory: Int64; out ATarget: Cardinal): Boolean;
  begin
    Result := False;
    if (ADirectory < 0) or (ADirectory + 24 > Length(AData)) then
      Exit;
    if R16(AData, ADirectory + 12) + R16(AData, ADirectory + 14) = 0 then
      Exit;
    ATarget := R32(AData, ADirectory + 16 + 4);
    Result := True;
  end;

var
  LTarget, LTarget2, LTarget3: Cardinal;
  LData: Int64;
begin
  Result := False;
  AOffset := 0;
  ASize := 0;
  if (AGeometry.ResourceRva = 0) then
    Exit;
  LBase := RvaToOffset(AGeometry, AGeometry.ResourceRva);
  if LBase < 0 then
    Exit;
  if not Entry(LBase, AType, LTarget) or ((LTarget and $80000000) = 0) then
    Exit;
  if not Entry(LBase + (LTarget and $7FFFFFFF), AId, LTarget2) or ((LTarget2 and $80000000) = 0) then
    Exit;
  if not First(LBase + (LTarget2 and $7FFFFFFF), LTarget3) or ((LTarget3 and $80000000) <> 0) then
    Exit;
  LData := LBase + LTarget3;
  AOffset := RvaToOffset(AGeometry, R32(AData, LData));
  ASize := R32(AData, LData + 4);
  Result := (AOffset >= 0) and (ASize > 0) and (AOffset + ASize <= Length(AData));
end;

// ---- helpers for the findings

procedure AddEvidence(var AInfo: TInstallerInfo; const AText: string);
begin
  SetLength(AInfo.Evidence, Length(AInfo.Evidence) + 1);
  AInfo.Evidence[High(AInfo.Evidence)] := AText;
end;

procedure AddPart(var AInfo: TInstallerInfo; const AKind, AName: string; const AOffset, ASize: Int64; const ANote: string = '');
begin
  if (ASize <= 0) or (AOffset < 0) then
    Exit;
  SetLength(AInfo.Parts, Length(AInfo.Parts) + 1);
  AInfo.Parts[High(AInfo.Parts)].Kind := AKind;
  AInfo.Parts[High(AInfo.Parts)].Name := AName;
  AInfo.Parts[High(AInfo.Parts)].Offset := AOffset;
  AInfo.Parts[High(AInfo.Parts)].Size := ASize;
  AInfo.Parts[High(AInfo.Parts)].Note := ANote;
end;

procedure SetPayload(var AInfo: TInstallerInfo; const AStart, AEnd: Int64);
begin
  AInfo.StubSize := AStart;
  AInfo.PayloadStart := AStart;
  AInfo.PayloadEnd := AEnd;
  AddPart(AInfo, 'stub', 'stub', 0, AStart, 'the program in front of the payload (the loader or extractor)');
  AddPart(AInfo, 'payload', 'payload', AStart, AEnd - AStart, 'everything from the start of the payload to the end of the data (a certificate behind it is left out)');
end;

// where the data of the file ends: in front of the certificate when that lies at the end
function DataEnd(const AGeometry: TGeometry; const ALength: Int64): Int64;
begin
  Result := ALength;
  if (AGeometry.CertStart > 0) and (AGeometry.CertStart >= AGeometry.OverlayStart) and (AGeometry.CertStart + AGeometry.CertSize >= ALength - 8) and
    (AGeometry.CertStart < ALength) then
    Result := AGeometry.CertStart;
end;

function NewInfo(const AFamily: string; const AGeometry: TGeometry; const ALength: Int64): TInstallerInfo;
begin
  Result := Default(TInstallerInfo);
  Result.Family := AFamily;
  Result.OverlayStart := AGeometry.OverlayStart;
  Result.CertStart := AGeometry.CertStart;
  Result.CertSize := AGeometry.CertSize;
  Result.PayloadEnd := DataEnd(AGeometry, ALength);
end;

// ---- the families

function DetectNsis(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LNsis: TNsisInfo;
  LStart: Int64;
begin
  Result := False;
  if not NsisRead(AData, LNsis) then
    Exit;
  AInfo := NewInfo('NSIS', AGeometry, Length(AData));
  LStart := LNsis.Offset - 4;
  AInfo.Sure := True;
  AddEvidence(AInfo, 'the first header (DEADBEEF NullsoftInst) at offset ' + IntToStr(LNsis.Offset) + ', sizes checked against the file');
  if LNsis.Method <> 'none' then
    AddEvidence(AInfo, 'header compression ' + LNsis.Method + IfText(LNsis.Unicode, ', Unicode', ', ANSI'));
  if Length(LNsis.Files) > 0 then
    AddEvidence(AInfo, IntToStr(Length(LNsis.Files)) + ' files in the script');
  SetPayload(AInfo, LStart, AInfo.PayloadEnd);
  AInfo.Extractor := 'NativeLens';
  AInfo.Note := 'the programs and scripts are taken out by the step nsis --extract';
  Result := True;
end;

function DetectInno(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LOffset, LSize, LMarker, LOffset0, LOffset1, LTotal: Int64;
  LVersion: string;
  I: Integer;
begin
  Result := False;
  // the table of offsets: 12 bytes of an id, the version, the sizes and offsets, the CRC-32 of the first 40 bytes
  if not FindResource(AData, AGeometry, 10, 11111, LOffset, LSize) then
    Exit;
  if (LSize < 44) or (AData[LOffset] <> Ord('r')) or (AData[LOffset + 1] <> Ord('D')) or (AData[LOffset + 2] <> Ord('l')) or (AData[LOffset + 3] <> Ord('P')) or
    (AData[LOffset + 4] <> Ord('t')) or (AData[LOffset + 5] <> Ord('S')) then
    Exit;
  AInfo := NewInfo('Inno Setup', AGeometry, Length(AData));
  AInfo.InnoTableAt := LOffset;
  LTotal := R32(AData, LOffset + 16);
  LOffset0 := R32(AData, LOffset + 12 + 4 * 5);
  LOffset1 := R32(AData, LOffset + 12 + 4 * 6);
  AInfo.Sure := Crc32Of(AData, LOffset, 40) = R32(AData, LOffset + 40);
  if AInfo.Sure then
    AddEvidence(AInfo, 'the table of offsets in the resource RCDATA 11111, its CRC-32 is right')
  else
    AddEvidence(AInfo, 'the table of offsets in the resource RCDATA 11111 (the CRC-32 does not fit: a changed file?)');
  // the offsets of the table count from the start of the loader as it was made; a loader that grew later (a changed or wrapped setup) shifts the data: when the text of the
  // setup data is not at Offset0, the first one behind the sections is taken and all offsets are shifted by the difference
  if not ((LOffset0 > 0) and (LOffset0 + 23 <= Length(AData)) and (FindPattern(AData, Bytes('Inno Setup Setup Data ('), LOffset0, LOffset0 + 23) = LOffset0)) then
  begin
    LMarker := FindPattern(AData, Bytes('Inno Setup Setup Data ('), AGeometry.OverlayStart, Length(AData));
    if (LMarker > 0) and (LOffset1 + (LMarker - LOffset0) > 0) and (LOffset1 + (LMarker - LOffset0) <= LMarker) then
    begin
      AddEvidence(AInfo, 'the offsets of the table are shifted by ' + IntToStr(LMarker - LOffset0) + ' bytes (the loader is not the one that the table was made for); the setup data text is at ' + IntToStr(LMarker));
      AInfo.InnoTableShift := LMarker - LOffset0;
      LOffset1 := LOffset1 + (LMarker - LOffset0);
      LTotal := LTotal + (LMarker - LOffset0);
      LOffset0 := LMarker;
    end;
  end;
  // the version text at the first offset
  LVersion := '';
  if (LOffset0 > 0) and (LOffset0 + 64 <= Length(AData)) then
  begin
    LMarker := LOffset0;
    for I := 0 to 63 do
    begin
      if (AData[LMarker + I] < 32) or (AData[LMarker + I] > 126) then
        Break;
      LVersion := LVersion + Char(AData[LMarker + I]);
    end;
  end;
  if Pos('Inno Setup Setup Data (', LVersion) = 1 then
  begin
    // "Inno Setup Setup Data (5.5.7) (u)": the version, and (u) for the Unicode edition
    AInfo.Version := Copy(LVersion, Length('Inno Setup Setup Data (') + 1, MaxInt);
    if Pos(')', AInfo.Version) > 0 then
    begin
      if Pos('(u)', AInfo.Version) > 0 then
        AInfo.Version := Copy(AInfo.Version, 1, Pos(')', AInfo.Version) - 1) + ' Unicode'
      else
        AInfo.Version := Copy(AInfo.Version, 1, Pos(')', AInfo.Version) - 1);
    end;
    AddEvidence(AInfo, 'setup data "' + LVersion + '" at offset ' + IntToStr(LOffset0));
  end
  else
    AInfo.Sure := False;
  // the loader ends where the data begins (setup-1), the headers follow behind the data (setup-0)
  if (LOffset1 > 0) and (LOffset1 <= Length(AData)) and (LOffset0 >= LOffset1) and (LOffset0 < Length(AData)) then
  begin
    AInfo.StubSize := LOffset1;
    AInfo.PayloadStart := LOffset1;
    if (LTotal > LOffset0) and (LTotal <= Length(AData)) then
      AInfo.PayloadEnd := LTotal;
    AddPart(AInfo, 'stub', 'stub', 0, LOffset1, 'the loader of Setup (setup.exe without its data)');
    AddPart(AInfo, 'data', 'setup-1-data', LOffset1, LOffset0 - LOffset1, 'the data of the files (setup-1; nothing here when the files are in the headers block or in separate .bin files)');
    AddPart(AInfo, 'headers', 'setup-0-headers', LOffset0, AInfo.PayloadEnd - LOffset0, 'the compressed headers (setup-0) and the copy of the loader for the uninstaller');
  end
  else
  begin
    AInfo.Sure := False;
    AInfo.Note := 'the offsets of the table do not fit the file';
    SetPayload(AInfo, AGeometry.OverlayStart, AInfo.PayloadEnd);
  end;
  AInfo.Extractor := 'innoextract';
  if AInfo.Note = '' then
    AInfo.Note := 'the files can be taken out with innoextract (versions 1.2.10 to 6.0.5), if it is on the computer; 7-Zip does not read Inno Setup';
  if not AInfo.Sure then
  begin
    // the text of the setup data is not where the table says: this is a stub without its data, or a changed file; innoextract would only fail
    AInfo.Extractor := '';
    AInfo.Note := AInfo.Note + ' The setup data is not in this file (a stub without its data?): nothing is taken out.';
  end;
  Result := True;
end;

function DetectBurn(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  I, J: Integer;
  LAt, LStub, LPos: Int64;
  LCount: Cardinal;
  LSize: Int64;
begin
  Result := False;
  for I := 0 to High(AGeometry.Sections) do
    if AGeometry.Sections[I].Name = '.wixburn' then
    begin
      LAt := AGeometry.Sections[I].RawOffset;
      // the header of the section: the magic 00F14300, the version, the GUID of the bundle, the size of the stub, ... the number of containers and their sizes
      if (R32(AData, LAt) <> $00F14300) or (AGeometry.Sections[I].RawSize < 56) then
        Exit;
      LStub := R32(AData, LAt + 24);
      LCount := R32(AData, LAt + 44);
      if (LStub <= 0) or (LStub > Length(AData)) or (LCount = 0) or (LCount > 64) then
        Exit;
      AInfo := NewInfo('WiX Burn', AGeometry, Length(AData));
      AInfo.Sure := True;
      AInfo.Version := 'bundle format ' + IntToStr(R32(AData, LAt + 4));
      AddEvidence(AInfo, 'the section .wixburn: magic 00F14300, stub of ' + IntToStr(LStub) + ' bytes, ' + IntToStr(LCount) + ' attached containers');
      AInfo.StubSize := LStub;
      AInfo.PayloadStart := LStub;
      AddPart(AInfo, 'stub', 'stub', 0, LStub, 'the Burn engine (the bootstrapper without its containers)');
      LPos := LStub;
      for J := 0 to Integer(LCount) - 1 do
      begin
        LSize := R32(AData, LAt + 48 + 4 * J);
        if (LSize <= 0) or (LPos + LSize > Length(AData)) then
          Break;
        if (R32(AData, LPos) = $4643534D) then
          AddPart(AInfo, 'container', 'container' + IntToStr(J + 1), LPos, LSize, 'an attached container: a cabinet (MSCF); 7-Zip opens it')
        else
          AddPart(AInfo, 'container', 'container' + IntToStr(J + 1), LPos, LSize, 'an attached container (not a cabinet)');
        Inc(LPos, LSize);
      end;
      AInfo.PayloadEnd := LPos;
      if LPos > LStub then
        AInfo.Extractor := '7z'
      else
        AInfo.Note := 'no container is in this file (a stub without its containers?): nothing is taken out. ';
      AInfo.Note := AInfo.Note + 'the first container holds the manifest and the user interface of the bundle; the packages are cabinets, often next to the file and not in it';
      Exit(True);
    end;
end;

// the 7z start header: the signature, the version (0.x), the CRC-32 of the next 20 bytes, then the offset and the size of the end header
function Valid7z(const AData: TBytes; const AAt: Int64; out AEnd: Int64): Boolean;
begin
  Result := False;
  AEnd := 0;
  if (AAt < 0) or (AAt + 32 > Length(AData)) then
    Exit;
  if (AData[AAt] <> $37) or (AData[AAt + 1] <> $7A) or (AData[AAt + 2] <> $BC) or (AData[AAt + 3] <> $AF) or (AData[AAt + 4] <> $27) or (AData[AAt + 5] <> $1C) then
    Exit;
  if AData[AAt + 6] <> 0 then
    Exit;
  if Crc32Of(AData, AAt + 12, 20) <> R32(AData, AAt + 8) then
    Exit;
  AEnd := AAt + 32 + R64(AData, AAt + 12) + R64(AData, AAt + 20);
  Result := True;
end;

function Detect7zSfx(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LAt, LEnd, LConfig, LConfigEnd: Int64;
  LSignature: TBytes;
  LText: string;
  I: Int64;
  LStart: Int64;
begin
  Result := False;
  LSignature := Bytes(#$37#$7A#$BC#$AF#$27#$1C);
  LAt := AGeometry.OverlayStart - 8;
  if LAt < 0 then
    LAt := 0;
  // the signature must be behind the sections: the same bytes are inside the code of programs that read 7z
  LAt := AGeometry.OverlayStart;
  repeat
    LAt := FindPattern(AData, LSignature, LAt, Length(AData));
    if LAt < 0 then
      Exit;
    if Valid7z(AData, LAt, LEnd) then
      Break;
    Inc(LAt);
  until False;
  AInfo := NewInfo('7-Zip self-extractor', AGeometry, Length(AData));
  AInfo.Sure := True;
  AddEvidence(AInfo, 'a 7z archive with a valid start header (CRC-32 checked) at offset ' + IntToStr(LAt) + ', behind the sections');
  if LAt - AGeometry.OverlayStart > 65536 then
    AInfo.Note := 'the archive lies ' + IntToStr(LAt - AGeometry.OverlayStart) + ' bytes behind the end of the sections: other data is in front of it (not a plain SFX). ';
  LStart := LAt;
  // the configuration text in front of the archive: ;!@Install@!UTF-8! ... ;!@InstallEnd@!
  LConfig := FindPattern(AData, Bytes(';!@Install@!UTF-8!'), AGeometry.OverlayStart, LAt + 1);
  if LConfig >= 0 then
  begin
    LConfigEnd := FindPattern(AData, Bytes(';!@InstallEnd@!'), LConfig, LAt + 32);
    if LConfigEnd >= 0 then
    begin
      Inc(LConfigEnd, Length(';!@InstallEnd@!'));
      LText := '';
      for I := LConfig to LConfigEnd - 1 do
        if (AData[I] >= 32) or (AData[I] = 10) or (AData[I] = 13) or (AData[I] = 9) then
          LText := LText + Char(AData[I]);
      AInfo.Config := LText;
      LStart := LConfig;
      AddEvidence(AInfo, 'the configuration text ;!@Install@!UTF-8! at offset ' + IntToStr(LConfig) + ' (what the extractor runs after it has unpacked)');
    end;
  end;
  SetPayload(AInfo, LStart, AInfo.PayloadEnd);
  AInfo.Parts := nil;
  AddPart(AInfo, 'stub', 'stub', 0, LStart, 'the extractor (the SFX module of 7-Zip)');
  if (LConfig >= 0) and (LStart = LConfig) and (LAt > LConfig) then
    AddPart(AInfo, 'config', 'sfx-config', LConfig, LAt - LConfig, 'the configuration text: the program that is started and its parameters');
  if (LEnd > LAt) and (LEnd <= AInfo.PayloadEnd) then
    AInfo.PayloadEnd := LEnd;
  AddPart(AInfo, 'archive', 'archive.7z', LAt, AInfo.PayloadEnd - LAt, 'the 7z archive');
  if (AInfo.PayloadEnd < DataEnd(AGeometry, Length(AData))) then
    AInfo.Note := AInfo.Note + IntToStr(DataEnd(AGeometry, Length(AData)) - AInfo.PayloadEnd) + ' bytes follow the end of the archive. ';
  AInfo.Extractor := '7z';
  Result := True;
end;

function ValidRar(const AData: TBytes; const AAt: Int64; out AVersion: string): Boolean;
begin
  Result := False;
  AVersion := '';
  if (AAt < 0) or (AAt + 16 > Length(AData)) then
    Exit;
  if (AData[AAt] <> $52) or (AData[AAt + 1] <> $61) or (AData[AAt + 2] <> $72) or (AData[AAt + 3] <> $21) or (AData[AAt + 4] <> $1A) or (AData[AAt + 5] <> $07) then
    Exit;
  if AData[AAt + 6] = 0 then
  begin
    // RAR 4: the marker, then the archive header: CRC (2), type 73, flags (2), size (2)
    if AData[AAt + 7 + 2] <> $73 then
      Exit;
    AVersion := 'RAR 4';
    Exit(True);
  end;
  if (AData[AAt + 6] = 1) and (AData[AAt + 7] = 0) then
  begin
    // RAR 5: the marker (8 bytes), then CRC-32 (4), the size of the header (vint), the type (vint, 1 = main header)
    if (AData[AAt + 8 + 4 + 1] <> 1) and (AData[AAt + 8 + 4 + 2] <> 1) then
      Exit;
    AVersion := 'RAR 5';
    Exit(True);
  end;
end;

function DetectRarSfx(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LAt: Int64;
  LVersion: string;
  LSignature: TBytes;
begin
  Result := False;
  LSignature := Bytes('Rar!' + #$1A + #$07);
  LAt := AGeometry.OverlayStart;
  repeat
    LAt := FindPattern(AData, LSignature, LAt, Length(AData));
    if LAt < 0 then
      Exit;
    if ValidRar(AData, LAt, LVersion) then
      Break;
    Inc(LAt);
  until False;
  AInfo := NewInfo('RAR self-extractor', AGeometry, Length(AData));
  AInfo.Version := LVersion;
  AInfo.Sure := True;
  AddEvidence(AInfo, 'the RAR signature with a plausible first header at offset ' + IntToStr(LAt) + ', behind the sections');
  if LAt - AGeometry.OverlayStart > 65536 then
    AInfo.Note := 'the archive lies ' + IntToStr(LAt - AGeometry.OverlayStart) + ' bytes behind the end of the sections: other data is in front of it (not a plain SFX). ';
  if HasText(AData, 'WinRAR self-extracting archive') then
    AddEvidence(AInfo, 'the text "WinRAR self-extracting archive" in the stub');
  SetPayload(AInfo, LAt, AInfo.PayloadEnd);
  AInfo.Parts := nil;
  AddPart(AInfo, 'stub', 'stub', 0, LAt, 'the extractor (the SFX module of WinRAR)');
  AddPart(AInfo, 'archive', 'archive.rar', LAt, AInfo.PayloadEnd - LAt, 'the RAR archive (with the comment of the SFX in its header, which tells what is run)');
  AInfo.Extractor := '7z';
  Result := True;
end;

function DetectZipSfx(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LAt, LEocd, LTail: Int64;
  LSignature, LEnd: TBytes;
  LName: Cardinal;
begin
  Result := False;
  LSignature := Bytes('PK' + #3#4);
  LEnd := Bytes('PK' + #5#6);
  LAt := AGeometry.OverlayStart;
  repeat
    LAt := FindPattern(AData, LSignature, LAt, Length(AData));
    if LAt < 0 then
      Exit;
    LName := R16(AData, LAt + 26);
    // a local file header: the version needed (up to 6.3), a name of a few characters
    if (R16(AData, LAt + 4) <= 63) and (LName > 0) and (LName < 260) and (LAt + 30 + LName < Length(AData)) then
      Break;
    Inc(LAt);
  until False;
  // the end of the central directory in the last 64 KB
  LTail := Length(AData) - 70000;
  if LTail < LAt then
    LTail := LAt;
  LEocd := FindPattern(AData, LEnd, LTail, Length(AData));
  if LEocd < 0 then
    Exit;
  AInfo := NewInfo('ZIP self-extractor', AGeometry, Length(AData));
  AInfo.Sure := True;
  AddEvidence(AInfo, 'a local file header at offset ' + IntToStr(LAt) + ', behind the sections, and the end of the central directory at ' + IntToStr(LEocd));
  if LAt - AGeometry.OverlayStart > 65536 then
    AInfo.Note := 'the archive lies ' + IntToStr(LAt - AGeometry.OverlayStart) + ' bytes behind the end of the sections: other data is in front of it (not a plain SFX). ';
  SetPayload(AInfo, LAt, AInfo.PayloadEnd);
  AInfo.Parts := nil;
  AddPart(AInfo, 'stub', 'stub', 0, LAt, 'the extractor');
  AddPart(AInfo, 'archive', 'archive.zip', LAt, AInfo.PayloadEnd - LAt, 'the ZIP archive (its offsets count from the start of the whole file: 7-Zip opens the whole file, not this piece)');
  AInfo.Extractor := '7z';
  Result := True;
end;

// a cabinet: MSCF, 4 zero bytes, the size, 4 zero bytes, the offset of the first file, 4 zero bytes, the version (1.3)
function ValidCab(const AData: TBytes; const AAt: Int64; out ASize: Int64): Boolean;
begin
  Result := False;
  ASize := 0;
  if (AAt < 0) or (AAt + 36 > Length(AData)) then
    Exit;
  if (R32(AData, AAt) <> $4643534D) or (R32(AData, AAt + 4) <> 0) or (R32(AData, AAt + 12) <> 0) or (R32(AData, AAt + 20) <> 0) then
    Exit;
  ASize := R32(AData, AAt + 8);
  Result := (ASize >= 36) and (AAt + ASize <= Length(AData)) and (R32(AData, AAt + 16) < ASize) and (AData[AAt + 24] = 3) and (AData[AAt + 25] = 1);
end;

function DetectCab(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LAt, LSize: Int64;
  LSignature: TBytes;
  LExpress: Boolean;
begin
  Result := False;
  LExpress := HasText(AData, 'wextract') or HasText(AData, 'RUNPROGRAM') or HasText(AData, 'IXPROVIDE');
  if not LExpress then
    Exit;
  LSignature := Bytes('MSCF' + #0#0#0#0);
  LAt := 1024;
  repeat
    LAt := FindPattern(AData, LSignature, LAt, Length(AData));
    if LAt < 0 then
      Exit;
    if ValidCab(AData, LAt, LSize) then
      Break;
    Inc(LAt);
  until False;
  AInfo := NewInfo('IExpress / cabinet', AGeometry, Length(AData));
  AInfo.Sure := True;
  AddEvidence(AInfo, 'a cabinet (MSCF, size checked) at offset ' + IntToStr(LAt) + ' and the texts of the extractor wextract (IExpress)');
  AInfo.StubSize := 0;
  AInfo.PayloadStart := LAt;
  AInfo.PayloadEnd := LAt + LSize;
  if LAt >= AGeometry.OverlayStart then
  begin
    AInfo.StubSize := LAt;
    AddPart(AInfo, 'stub', 'stub', 0, LAt, 'the extractor');
  end
  else
    AInfo.Note := 'the cabinet is in a resource (CABINET) of the extractor: the whole file is the stub. ';
  AddPart(AInfo, 'cabinet', 'cabinet.cab', LAt, LSize, 'the cabinet with the files and the command that is run (see the resources RUNPROGRAM and POSTRUNPROGRAM)');
  AInfo.Extractor := '7z';
  Result := True;
end;

function DetectInstallShield(const AData: TBytes; const AGeometry: TGeometry; out AInfo: TInstallerInfo): Boolean;
var
  LAt, LSize, LFrom: Int64;
  LSignature: TBytes;
  LKnown: Integer;
  LNumber: Integer;
begin
  Result := False;
  // the names of the setup are in the file: a text "InstallShield" alone is in many programs that talk about installers
  LKnown := 0;
  if HasText(AData, 'ISSetupStream') then
    Inc(LKnown);
  if HasText(AData, 'ISSetup.dll') or HasText(AData, 'ISSetup') then
    Inc(LKnown);
  if HasText(AData, 'InstallShield Software Corporation') then
    Inc(LKnown);
  if (LKnown = 0) or not HasText(AData, 'InstallShield') then
    Exit;
  // a setup carries its data in the overlay: a program with texts of InstallShield and no overlay is a program that only uses them
  if (AGeometry.OverlayStart <= 0) or (DataEnd(AGeometry, Length(AData)) - AGeometry.OverlayStart < 1024) then
    Exit;
  AInfo := NewInfo('InstallShield', AGeometry, Length(AData));
  AInfo.Sure := False;
  AddEvidence(AInfo, IntToStr(LKnown) + ' names of the InstallShield setup in the file (ISSetupStream, ISSetup, the copyright text) and an overlay of ' + IntToStr(AInfo.PayloadEnd - AGeometry.OverlayStart) + ' bytes');
  AInfo.StubSize := AGeometry.OverlayStart;
  AInfo.PayloadStart := AGeometry.OverlayStart;
  AddPart(AInfo, 'stub', 'stub', 0, AGeometry.OverlayStart, 'the setup program (setup.exe without the overlay)');
  AddPart(AInfo, 'payload', 'payload', AGeometry.OverlayStart, AInfo.PayloadEnd - AGeometry.OverlayStart, 'the overlay: what the setup carries (the format of the family is not read)');
  // pieces that can be recognised by their signatures: cabinets, MSI files and programs
  LNumber := 0;
  LFrom := AGeometry.OverlayStart;
  LSignature := Bytes('MSCF' + #0#0#0#0);
  repeat
    LAt := FindPattern(AData, LSignature, LFrom, AInfo.PayloadEnd);
    if (LAt < 0) or (LNumber >= 16) then
      Break;
    if ValidCab(AData, LAt, LSize) then
    begin
      Inc(LNumber);
      AddPart(AInfo, 'cabinet', 'cabinet' + IntToStr(LNumber), LAt, LSize, 'a cabinet in the overlay');
      LFrom := LAt + LSize;
    end
    else
      LFrom := LAt + 1;
  until False;
  LFrom := AGeometry.OverlayStart;
  LSignature := Bytes(#$D0#$CF#$11#$E0#$A1#$B1#$1A#$E1);
  LAt := FindPattern(AData, LSignature, LFrom, AInfo.PayloadEnd);
  if LAt >= 0 then
    AddPart(AInfo, 'msi', 'package.msi', LAt, AInfo.PayloadEnd - LAt, 'a compound file (OLE2) in the overlay: an MSI package or a transform; 7-Zip opens it. The end is the end of the data');
  AInfo.Extractor := '7z';
  AInfo.Note := 'the format of the data of InstallShield is not read here; only the stub, the overlay and the pieces with a known signature are cut out';
  Result := True;
end;

function FindInstallers(const AData: TBytes): TArray<TInstallerInfo>;
var
  LGeometry: TGeometry;
  LInfo: TInstallerInfo;
  LSure: Boolean;

  procedure Add(const AValue: TInstallerInfo);
  begin
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := AValue;
  end;

begin
  Result := nil;
  LGeometry := ReadGeometry(AData);
  if not LGeometry.Valid then
    Exit;
  // the families that keep their payload in a structure of their own come first; an archive somewhere in their data is one of their files, not an SFX
  LSure := False;
  if DetectNsis(AData, LGeometry, LInfo) then
  begin
    Add(LInfo);
    LSure := True;
  end;
  if DetectInno(AData, LGeometry, LInfo) then
  begin
    Add(LInfo);
    LSure := LSure or LInfo.Sure;
  end;
  if DetectBurn(AData, LGeometry, LInfo) then
  begin
    Add(LInfo);
    LSure := True;
  end;
  if not LSure then
  begin
    if Detect7zSfx(AData, LGeometry, LInfo) then
      Add(LInfo);
    if DetectRarSfx(AData, LGeometry, LInfo) then
      Add(LInfo);
    if DetectZipSfx(AData, LGeometry, LInfo) then
      Add(LInfo);
    if DetectCab(AData, LGeometry, LInfo) then
      Add(LInfo);
  end;
  if (Length(Result) = 0) and DetectInstallShield(AData, LGeometry, LInfo) then
    Add(LInfo);
end;

function InnoRepairedCopy(const AData: TBytes; const AInfo: TInstallerInfo): TBytes;
var
  LAt: Int64;
  LCrc: Cardinal;

  procedure Put(const AOffset: Int64; const AValue: Cardinal);
  var
    K: Integer;
  begin
    for K := 0 to 3 do
      Result[AOffset + K] := Byte(AValue shr (8 * K));
  end;

begin
  Result := nil;
  LAt := AInfo.InnoTableAt;
  if (AInfo.Family <> 'Inno Setup') or (AInfo.InnoTableShift = 0) or (LAt <= 0) or (LAt + 44 > Length(AData)) then
    Exit;
  Result := Copy(AData, 0, Length(AData));
  // TotalSize, Offset0 and Offset1 move by the shift (the other fields are sizes and a checksum of the loader)
  Put(LAt + 16, Cardinal(Int64(R32(AData, LAt + 16)) + AInfo.InnoTableShift));
  Put(LAt + 12 + 4 * 5, Cardinal(Int64(R32(AData, LAt + 12 + 4 * 5)) + AInfo.InnoTableShift));
  Put(LAt + 12 + 4 * 6, Cardinal(Int64(R32(AData, LAt + 12 + 4 * 6)) + AInfo.InnoTableShift));
  LCrc := Crc32Of(Result, LAt, 40);
  Put(LAt + 40, LCrc);
end;

function InstallersReportText(const AInfos: TArray<TInstallerInfo>; const AFileSize: Int64): string;
var
  I, J: Integer;
  LBuilder: TStringBuilder;
  LInfo: TInstallerInfo;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.AppendLine('# Installer or self-extracting archive, read from the bytes of the file (nothing was run). "checked" means the structure of the family was read and its sizes and checksums fit.');
    for I := 0 to High(AInfos) do
    begin
      LInfo := AInfos[I];
      LBuilder.AppendLine;
      LBuilder.Append('## ' + LInfo.Family);
      if LInfo.Version <> '' then
        LBuilder.Append(' ' + LInfo.Version);
      if LInfo.Sure then
        LBuilder.AppendLine('  (checked)')
      else
        LBuilder.AppendLine('  (not checked: names and texts only)');
      for J := 0 to High(LInfo.Evidence) do
        LBuilder.AppendLine('- ' + LInfo.Evidence[J]);
      LBuilder.AppendLine('- the file has ' + IntToStr(AFileSize) + ' bytes; the PE sections end at ' + IntToStr(LInfo.OverlayStart) + ' (the rest is the overlay: ' + IntToStr(AFileSize - LInfo.OverlayStart) + ' bytes)' +
        IfText(LInfo.CertSize > 0, '; a certificate of ' + IntToStr(LInfo.CertSize) + ' bytes at ' + IntToStr(LInfo.CertStart), ''));
      if LInfo.StubSize > 0 then
        LBuilder.AppendLine('- STUB: bytes 0 to ' + IntToStr(LInfo.StubSize - 1) + ' (' + IntToStr(LInfo.StubSize) + ' bytes); PAYLOAD: bytes ' + IntToStr(LInfo.PayloadStart) + ' to ' + IntToStr(LInfo.PayloadEnd - 1) +
          ' (' + IntToStr(LInfo.PayloadEnd - LInfo.PayloadStart) + ' bytes)')
      else
        LBuilder.AppendLine('- stub and payload are not told apart (the whole file is the stub)');
      if LInfo.Config <> '' then
      begin
        LBuilder.AppendLine('- configuration text of the SFX:');
        LBuilder.AppendLine(LInfo.Config);
      end;
      if Length(LInfo.Parts) > 0 then
      begin
        LBuilder.AppendLine('- pieces that can be cut out (with --extract they are written as .bin):');
        for J := 0 to High(LInfo.Parts) do
          LBuilder.AppendLine('    ' + LInfo.Parts[J].Name + '  ' + LInfo.Parts[J].Kind + '  offset ' + IntToStr(LInfo.Parts[J].Offset) + ', ' + IntToStr(LInfo.Parts[J].Size) + ' bytes  ' + LInfo.Parts[J].Note);
      end;
      if LInfo.Extractor <> '' then
        LBuilder.AppendLine('- the inside is taken out by: ' + LInfo.Extractor);
      if LInfo.Note <> '' then
        LBuilder.AppendLine('- note: ' + LInfo.Note);
    end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

end.
