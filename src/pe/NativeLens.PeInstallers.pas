// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeInstallers;

// Recognises how a program is packaged: installers (Inno Setup, NSIS, WiX Burn, InstallShield, 7-Zip and WinRAR
// self-extractors), script and runtime bundles (PyInstaller, AutoIt, Electron, a .NET single-file bundle) and the
// build of Go and Rust programs. Only markers in the file are read; nothing is run or unpacked. A hit says what the
// file is made with and where the evidence is, so the payload can be looked for (see NativeLens.PeCarve).

interface

uses
  System.SysUtils, NativeLens.PeTree;

type
  TInstallerHit = record
    Name: string;
    Version: string;
    // what was found
    Evidence: string;
    Offset: Int64;
    // marker is common text, so the hit is a hint and not proof
    Weak: Boolean;
  end;

function FindInstallers(const AModel: TPeModel): TArray<TInstallerHit>;

implementation

uses
  System.Classes, System.Math, System.StrUtils, System.Generics.Collections;

const
  ScanLimit = 256 * 1024 * 1024;

type
  TMarker = record
    Name: string;
    Text: AnsiString;
    Evidence: string;
    Weak: Boolean;
  end;

const
  // text markers (searched as they are)
  Markers: array[0..15] of TMarker = (
    (Name: 'Inno Setup'; Text: 'Inno Setup Setup Data ('; Evidence: 'setup data header'; Weak: False),
    (Name: 'NSIS'; Text: 'Nullsoft Install System v'; Evidence: 'version text'; Weak: False),
    (Name: 'InstallShield'; Text: 'InstallShield'; Evidence: 'product text'; Weak: True),
    (Name: 'Advanced Installer'; Text: 'Advanced Installer'; Evidence: 'product text'; Weak: True),
    (Name: 'Setup Factory'; Text: 'Setup Factory'; Evidence: 'product text'; Weak: True),
    (Name: 'Wise Installer'; Text: 'WiseMain'; Evidence: 'Wise runtime name'; Weak: False),
    (Name: 'InstallAware'; Text: 'InstallAware'; Evidence: 'product text'; Weak: True),
    (Name: '7-Zip self-extractor'; Text: ';!@Install@!UTF-8!'; Evidence: 'SFX configuration marker'; Weak: False),
    (Name: 'WinRAR self-extractor'; Text: 'WinRAR self-extracting archive'; Evidence: 'SFX text'; Weak: False),
    (Name: 'PyInstaller'; Text: 'pyi-windows-manifest-filename'; Evidence: 'bootloader option'; Weak: False),
    (Name: 'py2exe'; Text: 'PY2EXE_VERBOSE'; Evidence: 'environment variable name'; Weak: False),
    (Name: 'Electron'; Text: 'ELECTRON_RUN_AS_NODE'; Evidence: 'environment variable name'; Weak: False),
    (Name: 'Rust program'; Text: '/rustc/'; Evidence: 'compiler source path'; Weak: False),
    (Name: 'AutoIt script'; Text: 'AutoIt v3'; Evidence: 'product text'; Weak: True),
    (Name: 'Nuitka (Python)'; Text: 'nuitka'; Evidence: 'product text'; Weak: True),
    (Name: 'Node.js (pkg)'; Text: 'PKG_EXECPATH'; Evidence: 'environment variable name'; Weak: False));

  // byte markers
  NsisFirstHeader: array[0..15] of Byte = ($EF, $BE, $AD, $DE, Ord('N'), Ord('u'), Ord('l'), Ord('l'), Ord('s'),
    Ord('o'), Ord('f'), Ord('t'), Ord('I'), Ord('n'), Ord('s'), Ord('t'));
  PyInstallerCookie: array[0..7] of Byte = (Ord('M'), Ord('E'), Ord('I'), $0C, $0B, $0A, $0B, $0E);
  AutoItMarker: array[0..5] of Byte = (Ord('A'), Ord('U'), Ord('3'), Ord('!'), $EA, $06);
  GoBuildInfo: array[0..13] of Byte = ($FF, $20, Ord('G'), Ord('o'), $20, Ord('b'), Ord('u'), Ord('i'), Ord('l'),
    Ord('d'), Ord('i'), Ord('n'), Ord('f'), Ord(':'));
  // SHA-256 based signature of the .NET single-file bundle
  DotNetBundle: array[0..31] of Byte = ($8B, $12, $02, $B9, $6A, $61, $20, $38, $72, $7B, $93, $02, $14, $D7, $A0,
    $32, $13, $F5, $B9, $E6, $EF, $AE, $33, $18, $EE, $3B, $2D, $CE, $24, $B3, $6A, $AE);

function FindBytes(const AData: TBytes; const APattern: array of Byte; const AFrom, ATo: Int64): Int64;
var
  LFirst: Byte;
  P, LLast: Int64;
  I: Integer;
  LMatch: Boolean;
begin
  Result := -1;
  if (Length(APattern) = 0) or (AFrom < 0) then
    Exit;
  LFirst := APattern[0];
  LLast := Min(ATo, Int64(Length(AData))) - Length(APattern);
  P := AFrom;
  while P <= LLast do
  begin
    if AData[P] = LFirst then
    begin
      LMatch := True;
      for I := 1 to High(APattern) do
        if AData[P + I] <> APattern[I] then
        begin
          LMatch := False;
          Break;
        end;
      if LMatch then
        Exit(P);
    end;
    Inc(P);
  end;
end;

function FindText(const AData: TBytes; const AText: AnsiString; const AFrom, ATo: Int64): Int64;
var
  LPattern: TBytes;
  I: Integer;
begin
  SetLength(LPattern, Length(AText));
  for I := 1 to Length(AText) do
    LPattern[I - 1] := Byte(AText[I]);
  Result := FindBytes(AData, LPattern, AFrom, ATo);
end;

// The text that follows a marker, up to a delimiter (for version numbers).
function TextAfter(const AData: TBytes; const AStart: Int64; const AStops: TSysCharSet; const AMax: Integer): string;
var
  I: Int64;
  LText: AnsiString;
begin
  Result := '';
  I := AStart;
  while (I < Length(AData)) and (I - AStart < AMax) and (AData[I] >= 32) and (AData[I] < 127) and
    not (AnsiChar(AData[I]) in AStops) do
  begin
    LText := LText + AnsiChar(AData[I]);
    Inc(I);
  end;
  Result := string(LText);
end;

function FindInstallers(const AModel: TPeModel): TArray<TInstallerHit>;
var
  LList: TList<TInstallerHit>;
  LData: TBytes;
  LLimit, LAt, LAt2: Int64;
  LHit: TInstallerHit;
  I: Integer;
  LVersion: string;

  procedure Add(const AName, AVersion, AEvidence: string; const AOffset: Int64; const AWeak: Boolean);
  var
    K: Integer;
  begin
    for K := 0 to LList.Count - 1 do
      if SameText(LList[K].Name, AName) then
        Exit;
    LHit.Name := AName;
    LHit.Version := AVersion;
    LHit.Evidence := AEvidence;
    LHit.Offset := AOffset;
    LHit.Weak := AWeak;
    LList.Add(LHit);
  end;

begin
  Result := nil;
  if (AModel = nil) or (Length(AModel.Bytes) < $200) then
    Exit;
  LData := AModel.Bytes;
  LLimit := Min(Int64(Length(LData)), Int64(ScanLimit));
  LList := TList<TInstallerHit>.Create;
  try
    // section names that identify a packager
    for I := 0 to High(AModel.Sections) do
      if SameText(AModel.Sections[I].Name, '.wixburn') then
        Add('WiX Burn bundle', '', 'section .wixburn', AModel.Sections[I].RawPointer, False)
      else if SameText(AModel.Sections[I].Name, '.ndata') then
        Add('NSIS', '', 'section .ndata', AModel.Sections[I].RawPointer, False)
      else if SameText(AModel.Sections[I].Name, '.go.buildinfo') then
        Add('Go program', '', 'section .go.buildinfo', AModel.Sections[I].RawPointer, False);
    // byte markers
    LAt := FindBytes(LData, NsisFirstHeader, 0, LLimit);
    if LAt >= 0 then
    begin
      LAt2 := FindText(LData, 'Nullsoft Install System v', 0, LLimit);
      LVersion := '';
      if LAt2 >= 0 then
        LVersion := TextAfter(LData, LAt2 + 25, [' ', #0], 12);
      Add('NSIS', LVersion, 'first header (DEADBEEF NullsoftInst)', LAt, False);
    end;
    LAt := FindBytes(LData, PyInstallerCookie, 0, LLimit);
    if LAt >= 0 then
    begin
      // the Python library the bundle was made with: python311.dll names version 3.11
      LVersion := '';
      LAt2 := FindText(LData, 'python3', 0, LLimit);
      if LAt2 >= 0 then
      begin
        LVersion := TextAfter(LData, LAt2 + 7, ['.', ' ', #0], 3);
        if (LVersion <> '') and CharInSet(LVersion[1], ['0'..'9']) then
          LVersion := '3.' + LVersion
        else
          LVersion := '';
      end;
      Add('PyInstaller', LVersion, 'archive cookie (MEI)', LAt, False);
    end;
    LAt := FindBytes(LData, AutoItMarker, 0, LLimit);
    if LAt >= 0 then
      Add('AutoIt script', 'v3 (EA06)', 'compiled script marker AU3!', LAt, False);
    LAt := FindBytes(LData, GoBuildInfo, 0, LLimit);
    if LAt >= 0 then
    begin
      LVersion := '';
      LAt2 := FindText(LData, 'go1.', 0, LLimit);
      if LAt2 >= 0 then
        LVersion := 'go' + TextAfter(LData, LAt2 + 2, [' ', #0, #9, '/'], 12);
      Add('Go program', LVersion, 'build info header', LAt, False);
    end;
    LAt := FindBytes(LData, DotNetBundle, 0, LLimit);
    if LAt >= 0 then
      Add('.NET single-file bundle', '', 'bundle signature', LAt, False);
    // text markers
    for I := 0 to High(Markers) do
    begin
      LAt := FindText(LData, Markers[I].Text, 0, LLimit);
      if LAt < 0 then
        Continue;
      LVersion := '';
      if Markers[I].Name = 'Inno Setup' then
        LVersion := TextAfter(LData, LAt + Length(Markers[I].Text), [')'], 16);
      Add(Markers[I].Name, LVersion, Markers[I].Evidence, LAt, Markers[I].Weak);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

end.
