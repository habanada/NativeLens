// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeKind;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What kind of program a PE file is, cheaply (no disassembly, nothing is run): .NET, Delphi, Free Pascal, C/C++, Go, Rust ... and which packer wraps it.
// The answer is for the process list and the headers of the windows: it says which analysis fits (the Delphi analysis, the .NET analysis, the PE window)
// and is deliberately conservative: a language is named only when the file carries a marker for it; "Native" otherwise. Packers are named from the section
// names (the packers that leave their own sections); a packed file hides its language, so the language is then not guessed.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Matlab, NativeLens.RustInfo;

type
  TPeKindInfo = record
    Valid: Boolean;
    Is64: Boolean;
    IsDll: Boolean;
    IsDotNet: Boolean;
    IsDelphi: Boolean;
    Language: string;            // '.NET', 'Delphi', 'Free Pascal', 'Visual Basic 6', 'Visual Basic 5', 'C/C++ (Microsoft)', 'C/C++ (GCC)', 'Go', 'Rust', 'AutoIt', 'PyInstaller', 'Native'; '' if not a PE file
    Evidence: string;            // what the answer rests on
    Packers: TArray<string>;
    Note: string;                // a remark that is not part of the language, e.g. the section names of a packer on a program that is already unpacked
  end;

// The first bytes of the file are enough for the headers; the markers are searched in the first 6 MB and the last 2 MB
function ClassifyPe(const ABytes: TBytes): TPeKindInfo;

// The language of the bytes of an unpacked image (no PE header): by the compiler texts and runtime names in it; Valid is True when something was found
function ClassifyImageBytes(const AImage: TBytes): TPeKindInfo;

// What else the file says about its toolchain (compiler version text, the Go version, the Python runtime ...): one line each, none when there is nothing to say
function LanguageDetails(const ABytes: TBytes; const AInfo: TPeKindInfo): TArray<string>;

// 'Delphi, x64', 'UPX, x86', '.NET, x64, DLL': short, for a list cell
function PeKindText(const AInfo: TPeKindInfo): string;

implementation

type
  TSectionName = string;

function U16(const B: TBytes; const O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then
    Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function U32(const B: TBytes; const O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then
    Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

// the bytes of an ASCII text, or the same as UTF-16
function PatternOf(const AText: string; const AWide: Boolean): TBytes;
var
  I, N: Integer;
begin
  N := Length(AText);
  if AWide then
    SetLength(Result, N * 2)
  else
    SetLength(Result, N);
  for I := 1 to N do
    if AWide then
    begin
      Result[(I - 1) * 2] := Byte(Ord(AText[I]));
      Result[(I - 1) * 2 + 1] := 0;
    end
    else
      Result[I - 1] := Byte(Ord(AText[I]));
end;

function FindIn(const B: TBytes; const AFrom, ATo: Integer; const APattern: TBytes): Boolean;
var
  I, J, LLast: Integer;
begin
  Result := False;
  if Length(APattern) = 0 then
    Exit;
  LLast := ATo - Length(APattern);
  if LLast >= Length(B) - Length(APattern) then
    LLast := Length(B) - Length(APattern);
  I := AFrom;
  while I <= LLast do
  begin
    if B[I] = APattern[0] then
    begin
      J := 1;
      while (J < Length(APattern)) and (B[I + J] = APattern[J]) do
        Inc(J);
      if J = Length(APattern) then
        Exit(True);
    end;
    Inc(I);
  end;
end;

// the markers are in the data of the program: the first 6 MB and the last 2 MB are searched
function Has(const B: TBytes; const AText: string; const AWide: Boolean = False): Boolean;
var
  LPattern: TBytes;
begin
  LPattern := PatternOf(AText, AWide);
  Result := FindIn(B, 0, 6 * 1024 * 1024, LPattern);
  if (not Result) and (Length(B) > 6 * 1024 * 1024) then
    Result := FindIn(B, Length(B) - 2 * 1024 * 1024, Length(B), LPattern);
end;

// The paths of the standard library in a Rust program: /rustc/<40 hex digits of the commit>/library/ (or /compiler/). New versions of rustc no longer have the names
// rust_eh_personality or "rustc version" in a program; the paths are in every program that can panic.
function RustcPathIn(const B: TBytes; const AFrom, ATo: Integer): Boolean;
const
  Marker = '/rustc/';
var
  I, J, LLast: Integer;
  LHex: Boolean;
begin
  Result := False;
  LLast := ATo - (Length(Marker) + 40 + 1);
  I := AFrom;
  while I <= LLast do
  begin
    if B[I] = Ord('/') then
    begin
      J := 1;
      while (J < Length(Marker)) and (B[I + J] = Ord(Marker[J + 1])) do
        Inc(J);
      if J = Length(Marker) then
      begin
        LHex := True;
        for J := 0 to 39 do
          if not (AnsiChar(B[I + Length(Marker) + J]) in ['0'..'9', 'a'..'f']) then
          begin
            LHex := False;
            Break;
          end;
        if LHex and (B[I + Length(Marker) + 40] = Ord('/')) then
          Exit(True);
      end;
    end;
    Inc(I);
  end;
end;

function HasRustcPath(const B: TBytes): Boolean;
var
  LEnd: Integer;
begin
  LEnd := Length(B);
  if LEnd > 6 * 1024 * 1024 then
    LEnd := 6 * 1024 * 1024;
  Result := RustcPathIn(B, 0, LEnd);
  if (not Result) and (Length(B) > 6 * 1024 * 1024) then
    Result := RustcPathIn(B, Length(B) - 2 * 1024 * 1024, Length(B));
end;

// An AutoIt program carries its script behind a signature: 16 fixed bytes (a GUID) and the text AU3! with a version (EA06 and so on). Any of the three is a sign;
// the GUID alone is enough when the text was changed.
function HasAutoIt(const B: TBytes): Boolean;
const
  Guid = #$A3#$48#$4B#$BE#$98#$6C#$4A#$A9#$99#$4C#$53#$0A#$86#$D6#$48#$7D;
begin
  Result := Has(B, 'AU3!EA') or Has(B, Guid) or Has(B, 'AutoIt v3');
end;

procedure AddPacker(var AList: TArray<string>; const AName: string);
var
  I: Integer;
begin
  for I := 0 to High(AList) do
    if AList[I] = AName then
      Exit;
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AName;
end;

function PackerOfSection(const AName: string): string;
var
  LName: string;
begin
  LName := LowerCase(AName);
  Result := '';
  if (LName = 'upx0') or (LName = 'upx1') or (LName = 'upx2') or (LName = 'upx!') then Result := 'UPX'
  else if LName = '.mpress1' then Result := 'MPRESS'
  else if (LName = '.petite') then Result := 'Petite'
  else if (LName = '.aspack') or (LName = '.adata') then Result := 'ASPack'
  else if (LName = '.themida') or (LName = '.winlice') then Result := 'Themida'
  else if (LName = '.vmp0') or (LName = '.vmp1') or (LName = '.vmp2') then Result := 'VMProtect'
  else if (LName = '.enigma1') or (LName = '.enigma2') then Result := 'Enigma Protector'
  else if (LName = 'nsp0') or (LName = 'nsp1') or (LName = '.nsp0') then Result := 'NsPack'
  else if (LName = 'pec1') or (LName = 'pec2') or (LName = 'pecompact2') then Result := 'PECompact'
  else if (LName = '.perplex') then Result := 'Perplex'
  else if (LName = '.upack') or (LName = '.spack') then Result := 'Upack'
  else if (LName = 'kkrunchy') then Result := 'kkrunchy'
  else if (LName = '.yp') or (LName = '.y0da') then Result := 'Yoda'
  else if (LName = 'mew') then Result := 'MEW'
  else if (LName = '.packed') then Result := 'unknown packer (section .packed)'
  else if (LName = '.shrink1') or (LName = '.shrink2') then Result := 'Shrinker';
end;

// The language by the markers in the data: the compiler texts and runtime names. ASections are the section names (empty for an image without headers),
// ACode, AData and ABss say that the sections CODE, DATA and BSS of the old Borland linker are there.
procedure ClassifyByMarkers(const ABytes: TBytes; const ASections: TArray<string>; ACode, AData, ABss: Boolean; var R: TPeKindInfo);
var
  I: Integer;
  LWide: Boolean;
begin
  // Delphi: the compiler text, the resources of every Delphi program (UTF-16), or the section layout of the old Borland linker
  LWide := True;
  // C++ Builder carries the Delphi runtime and the VCL (so the Delphi analysis fits), but its compiler text names C++
  if Has(ABytes, 'Borland C++ - Copyright') or Has(ABytes, 'CodeGear C++') or Has(ABytes, 'Embarcadero C++') then
  begin
    if (Has(ABytes, 'DVCLAL', LWide) or Has(ABytes, 'PACKAGEINFO', LWide)) and Has(ABytes, 'TObject') then
    begin
      R.IsDelphi := True;
      R.Language := 'C++ Builder';
      R.Evidence := 'compiler text of C++ Builder, and the VCL (DVCLAL / PACKAGEINFO) is inside';
    end
    else
    begin
      // a program of Borland C++ without the VCL has no Delphi classes: the Delphi analysis does not apply
      R.Language := 'Borland C++';
      R.Evidence := 'compiler text of Borland / CodeGear C++, no VCL classes in the file';
    end;
  end
  else if (Has(ABytes, 'DVCLAL', LWide) or Has(ABytes, 'PACKAGEINFO', LWide)) and Has(ABytes, 'TObject') and (Has(ABytes, 'Dinkumware') or Has(ABytes, 'P.J. Plauger')) then
  begin
    // C++ Builder 2009 and later: the C++ library of Dinkumware next to the VCL
    R.IsDelphi := True;
    R.Language := 'C++ Builder';
    R.Evidence := 'the C++ library of Dinkumware is linked next to the VCL (DVCLAL / PACKAGEINFO)';
  end
  else if Has(ABytes, 'Embarcadero Delphi for') then
  begin
    R.IsDelphi := True;
    R.Language := 'Delphi';
    R.Evidence := 'compiler text "Embarcadero Delphi for"';
  end
  else if Has(ABytes, 'Borland Delphi') then
  begin
    R.IsDelphi := True;
    R.Language := 'Delphi';
    R.Evidence := 'compiler text "Borland Delphi"';
  end
  else if Has(ABytes, 'DVCLAL', LWide) or Has(ABytes, 'PACKAGEINFO', LWide) then
  begin
    R.IsDelphi := True;
    R.Language := 'Delphi';
    R.Evidence := 'resource DVCLAL / PACKAGEINFO';
  end
  else if ACode and AData and ABss then
  begin
    R.IsDelphi := True;
    R.Language := 'Delphi';
    R.Evidence := 'sections CODE, DATA, BSS (Borland linker)';
  end
  else if Has(ABytes, 'FPC 3.') or Has(ABytes, 'FPC 2.') or Has(ABytes, 'FPC 1.') then
  begin
    // the compiler writes its version into the program: "FPC 3.2.2 [2022/05/15] for i386 - Win32"
    R.Language := 'Free Pascal';
    R.Evidence := 'compiler text "FPC <version>"';
  end
  else
    for I := 0 to High(ASections) do
      if ASections[I] = '.fpc' then
      begin
        R.Language := 'Free Pascal';
        R.Evidence := 'section .fpc';
        Exit;
      end;
  if R.Language <> '' then
    Exit;
  // Visual Basic 5 and 6: the runtime library in the imports (MSVBVM60.DLL / MSVBVM50.DLL), with the header "VB5!" of the Visual Basic project in the file
  if Has(ABytes, 'MSVBVM60.DLL') or Has(ABytes, 'MSVBVM60') then
  begin
    R.Language := 'Visual Basic 6';
    R.Evidence := 'imports MSVBVM60.DLL';
    if Has(ABytes, 'VB5!') then
      R.Evidence := R.Evidence + ', header VB5!';
  end
  else if Has(ABytes, 'MSVBVM50.DLL') or Has(ABytes, 'MSVBVM50') then
  begin
    R.Language := 'Visual Basic 5';
    R.Evidence := 'imports MSVBVM50.DLL';
    if Has(ABytes, 'VB5!') then
      R.Evidence := R.Evidence + ', header VB5!';
  end
  else if Has(ABytes, 'Go buildinf:') or Has(ABytes, 'Go build ID') then
  begin
    R.Language := 'Go';
    R.Evidence := 'Go build information';
  end
  // rust_eh_personality alone is not enough: LLVM (a compiler library) holds that name as text; with a text of the Rust runtime next to it it is
  else if (Has(ABytes, 'rust_eh_personality') and (Has(ABytes, 'RUST_BACKTRACE') or Has(ABytes, '__rust_') or Has(ABytes, 'rust_panic'))) or Has(ABytes, 'rustc version') or
    Has(ABytes, '\.cargo\registry') or HasRustcPath(ABytes) then
  begin
    R.Language := 'Rust';
    R.Evidence := 'Rust runtime names or the paths /rustc/<commit>/library/';
  end
  else if Has(ABytes, 'PyInstaller') or Has(ABytes, 'pyi-windows-manifest-filename') then
  begin
    R.Language := 'PyInstaller';
    R.Evidence := 'PyInstaller text';
  end
  else if MatlabLooksLike(ABytes) then
  begin
    R.Language := 'MATLAB';
    R.Evidence := 'the archive of the MATLAB Compiler behind the program (.META/manifest.xml, fsroot/)';
  end
  else if HasAutoIt(ABytes) then
  begin
    R.Language := 'AutoIt';
    R.Evidence := 'AutoIt script marker';
  end
  else if Has(ABytes, 'GCC: (') or Has(ABytes, 'mingw-w64') then
  begin
    R.Language := 'C/C++ (GCC)';
    R.Evidence := 'GCC comment text';
  end
  else if FindIn(ABytes, 0, 1024, PatternOf('Rich', False)) or Has(ABytes, 'VCRUNTIME') or Has(ABytes, 'MSVCP') or Has(ABytes, 'MSVCR') or
    Has(ABytes, 'MSVCR', True) or Has(ABytes, 'api-ms-win-crt') then
  begin
    R.Language := 'C/C++ (Microsoft)';
    R.Evidence := 'Rich header of the Microsoft linker, or the Microsoft runtime';
  end
  else
  begin
    R.Language := 'Native';
    R.Evidence := 'no marker of a language';
  end;
end;

// How random the first bytes of a section are (0 to 8 bits per byte): packed data is near 8, program code 5 to 6.5.
function SectionEntropy(const ABytes: TBytes; AOffset, ASize: Integer): Double;
var
  LCounts: array[0..255] of Integer;
  I, LEnd: Integer;
  LP: Double;
begin
  Result := 0;
  if (AOffset < 0) or (AOffset >= Length(ABytes)) or (ASize <= 0) then
    Exit;
  if ASize > 4096 then
    ASize := 4096;
  LEnd := AOffset + ASize;
  if LEnd > Length(ABytes) then
    LEnd := Length(ABytes);
  FillChar(LCounts, SizeOf(LCounts), 0);
  for I := AOffset to LEnd - 1 do
    Inc(LCounts[ABytes[I]]);
  ASize := LEnd - AOffset;
  if ASize <= 0 then
    Exit;
  for I := 0 to 255 do
    if LCounts[I] > 0 then
    begin
      LP := LCounts[I] / ASize;
      Result := Result - LP * Ln(LP) / Ln(2);
    end;
end;

function ClassifyPe(const ABytes: TBytes): TPeKindInfo;
var
  LPe, LOpt, LSections, LCount, LOptSize, I, J, LDirs: Integer;
  LMagic: Cardinal;
  LNames: TArray<string>;
  LName: string;
  LPacker: string;
  LCode, LData, LBss, LUpxDump, LHasUpx0, LHasUpx1: Boolean;
  LWide: Boolean;
  LEp, LVa, LVSize, LRaw, LRawSize: Cardinal;
  LAspackDump: Boolean;
begin
  Result := Default(TPeKindInfo);
  if (Length(ABytes) < $100) or (ABytes[0] <> Ord('M')) or (ABytes[1] <> Ord('Z')) then
    Exit;
  LPe := Integer(U32(ABytes, $3C));
  if (LPe < 0) or (LPe + $18 > Length(ABytes)) or (U32(ABytes, LPe) <> $00004550) then
    Exit;
  LCount := Integer(U16(ABytes, LPe + 6));
  LOptSize := Integer(U16(ABytes, LPe + $14));
  LOpt := LPe + $18;
  LMagic := U16(ABytes, LOpt);
  if (LMagic <> $10B) and (LMagic <> $20B) then
    Exit;
  Result.Valid := True;
  Result.Is64 := LMagic = $20B;
  Result.IsDll := (U16(ABytes, LPe + $16) and $2000) <> 0;
  LSections := LOpt + LOptSize;
  if LCount > 96 then
    LCount := 96;
  SetLength(LNames, 0);
  LCode := False;
  LData := False;
  LBss := False;
  LUpxDump := False;
  LHasUpx0 := False;
  LHasUpx1 := False;
  for I := 0 to LCount - 1 do
  begin
    J := LSections + I * 40;
    if J + 8 > Length(ABytes) then
      Break;
    LName := '';
    for LDirs := 0 to 7 do
    begin
      if ABytes[J + LDirs] = 0 then
        Break;
      LName := LName + Chr(ABytes[J + LDirs]);
    end;
    SetLength(LNames, Length(LNames) + 1);
    LNames[High(LNames)] := LName;
    LPacker := PackerOfSection(LName);
    if LPacker <> '' then
      AddPacker(Result.Packers, LPacker);
    // UPX leaves its first section (UPX0) empty in the file; with data in it the file is a dump of a program that UPX has already unpacked
    if (LName = 'UPX0') and (U32(ABytes, J + 16) <> 0) then
      LUpxDump := True;
    if LName = 'UPX0' then LHasUpx0 := True;
    if LName = 'UPX1' then LHasUpx1 := True;
    if LName = 'CODE' then LCode := True;
    if LName = 'DATA' then LData := True;
    if LName = 'BSS' then LBss := True;
  end;
  // UPX makes the pair UPX0 and UPX1: a single section with such a name (UPX2, or one left behind) is no sign of UPX
  if not (LHasUpx0 and LHasUpx1) then
    for I := High(Result.Packers) downto 0 do
      if Result.Packers[I] = 'UPX' then
      begin
        for J := I to High(Result.Packers) - 1 do
          Result.Packers[J] := Result.Packers[J + 1];
        SetLength(Result.Packers, Length(Result.Packers) - 1);
      end;
  if LUpxDump then
  begin
    LUpxDump := False;
    // the sections keep the names of UPX but hold the unpacked program: not packed any more
    for I := High(Result.Packers) downto 0 do
      if Result.Packers[I] = 'UPX' then
      begin
        for J := I to High(Result.Packers) - 1 do
          Result.Packers[J] := Result.Packers[J + 1];
        SetLength(Result.Packers, Length(Result.Packers) - 1);
        LUpxDump := True;
      end;
    if LUpxDump then
      Result.Note := 'the sections are named like those of UPX, but UPX0 holds data: a dump of a program that UPX has already unpacked';
  end;
  // ASPack leaves the entry point in its own section (.aspack, .adata); when it lies in an ordinary section with the entropy of program code, the
  // section names are left over from a program that was unpacked
  if (Length(Result.Packers) > 0) and (Result.Packers[0] = 'ASPack') and (Length(Result.Packers) = 1) then
  begin
    LEp := U32(ABytes, LOpt + 16);
    LAspackDump := False;
    for I := 0 to LCount - 1 do
    begin
      J := LSections + I * 40;
      if J + 40 > Length(ABytes) then
        Break;
      LVSize := U32(ABytes, J + 8);
      LVa := U32(ABytes, J + 12);
      LRawSize := U32(ABytes, J + 16);
      LRaw := U32(ABytes, J + 20);
      if (LEp >= LVa) and (LEp < LVa + LVSize) and (I < Length(LNames)) then
        if (LNames[I] <> '.aspack') and (LNames[I] <> '.adata') and (LRawSize > 0) and (SectionEntropy(ABytes, Integer(LRaw), Integer(LRawSize)) < 7.2) then
          LAspackDump := True;
    end;
    if LAspackDump then
    begin
      SetLength(Result.Packers, 0);
      Result.Note := 'the sections are named like those of ASPack, but the entry point lies in the program: a dump of a program that ASPack has already unpacked';
    end;
  end;
  // .NET: a CLR header in the data directories (entry 14)
  if LMagic = $20B then
    LDirs := LOpt + $70
  else
    LDirs := LOpt + $60;
  // entry 14 has to exist: the header declares at least 15 directories and the optional header is long enough to hold them (a PE file with a short optional header has
  // section headers or other bytes there: the tiny test files of the corpus were taken for .NET assemblies)
  if (U32(ABytes, LDirs - 4) >= 15) and (LOptSize >= (LDirs - LOpt) + 15 * 8) and (U32(ABytes, LDirs + 14 * 8) <> 0) and (U32(ABytes, LDirs + 14 * 8 + 4) >= 72) then
  begin
    Result.IsDotNet := True;
    Result.Language := '.NET';
    Result.Evidence := 'CLR header in the data directories';
    Exit;
  end;
  // a packed file hides its language
  if Length(Result.Packers) > 0 then
  begin
    Result.Language := 'Packed';
    Result.Evidence := 'section ' + LNames[0];
    for I := 0 to High(LNames) do
      if PackerOfSection(LNames[I]) <> '' then
      begin
        Result.Evidence := 'section ' + LNames[I];
        Break;
      end;
    // data that a packer leaves readable (script and installer data in the overlay) still tells what the program is
    if HasAutoIt(ABytes) then
      Result.Evidence := Result.Evidence + '; AutoIt script data is readable next to the packer'
    else if Has(ABytes, 'Nullsoft') then
      Result.Evidence := Result.Evidence + '; NSIS installer data is readable next to the packer'
    else if Has(ABytes, 'Inno Setup') then
      Result.Evidence := Result.Evidence + '; Inno Setup data is readable next to the packer'
    else if Has(ABytes, 'MSVBVM60') then
      Result.Evidence := Result.Evidence + '; the runtime of Visual Basic 6 is named in the imports'
    else if Has(ABytes, 'Go buildinf:') then
      Result.Evidence := Result.Evidence + '; Go build information is readable next to the packer';
    Exit;
  end;
  ClassifyByMarkers(ABytes, LNames, LCode, LData, LBss, Result);
end;

function ClassifyImageBytes(const AImage: TBytes): TPeKindInfo;
begin
  Result := Default(TPeKindInfo);
  Result.Valid := True;
  ClassifyByMarkers(AImage, nil, False, False, False, Result);
end;

// the first place where the text stands in the first 6 MB, or -1
function FindPos(const B: TBytes; const AText: string): Integer;
var
  LPattern: TBytes;
  I, J, LLast: Integer;
begin
  Result := -1;
  LPattern := PatternOf(AText, False);
  if (Length(LPattern) = 0) or (Length(B) < Length(LPattern)) then
    Exit;
  LLast := Length(B) - Length(LPattern);
  if LLast > 6 * 1024 * 1024 then
    LLast := 6 * 1024 * 1024;
  for I := 0 to LLast do
    if B[I] = LPattern[0] then
    begin
      J := 1;
      while (J < Length(LPattern)) and (B[I + J] = LPattern[J]) do
        Inc(J);
      if J = Length(LPattern) then
        Exit(I);
    end;
end;

// the printable ASCII text that starts at a place (up to AMax characters)
function AsciiAt(const B: TBytes; const APos, AMax: Integer): string;
var
  I: Integer;
begin
  Result := '';
  I := APos;
  while (I < Length(B)) and (I - APos < AMax) and (B[I] >= 32) and (B[I] <= 126) do
  begin
    Result := Result + Chr(B[I]);
    Inc(I);
  end;
end;

function LanguageDetails(const ABytes: TBytes; const AInfo: TPeKindInfo): TArray<string>;
var
  LPos, I, LStart: Integer;
  LText, LVersion, LDate, LChannel: string;
  LMatlab: TMatlabArchive;
  LCrates: TArray<string>;

  procedure Add(const AText: string);
  begin
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := AText;
  end;

begin
  Result := nil;
  if not AInfo.Valid then
    Exit;
  if AInfo.Language = 'Free Pascal' then
  begin
    LPos := FindPos(ABytes, 'FPC 3.');
    if LPos < 0 then LPos := FindPos(ABytes, 'FPC 2.');
    if LPos >= 0 then
      Add('compiler: ' + AsciiAt(ABytes, LPos, 70));
  end
  else if AInfo.Language = 'MATLAB' then
  begin
    if ReadMatlabArchive(ABytes, LMatlab) then
    begin
      if LMatlab.Release <> '' then
      begin
        LText := 'MATLAB Compiler release ' + LMatlab.Release;
        if LMatlab.McrVersion <> '' then LText := LText + ', MATLAB Runtime ' + LMatlab.McrVersion;
        Add(LText);
      end;
      Add(IntToStr(Length(LMatlab.Entries)) + ' files in the archive, ' + IntToStr(LMatlab.ProtectedCount) + ' of ' +
        IntToStr(LMatlab.ProtectedCount + LMatlab.PlainSourceCount) + ' .m files protected by the compiler');
    end;
  end
  else if (AInfo.Language = 'C++ Builder') or (AInfo.Language = 'Borland C++') then
  begin
    LPos := FindPos(ABytes, 'Borland C++ - Copyright');
    if LPos >= 0 then
      Add('compiler: ' + AsciiAt(ABytes, LPos, 70));
    LPos := FindPos(ABytes, 'Embarcadero Technologies');
    if LPos > 20 then
      Add('built with: ' + AsciiAt(ABytes, LPos - 15, 60));
    if FindPos(ABytes, 'Dinkumware') >= 0 then
      Add('the C++ library of Dinkumware (P.J. Plauger) is linked: C++Builder 2009 or later');
  end
  else if AInfo.Language = 'Go' then
  begin
    // the version text of the Go toolchain: "go1.22.0"
    LStart := 0;
    while True do
    begin
      LPos := -1;
      for I := LStart to Length(ABytes) - 8 do
        if (ABytes[I] = Ord('g')) and (ABytes[I + 1] = Ord('o')) and (ABytes[I + 2] = Ord('1')) and (ABytes[I + 3] = Ord('.')) and
          (ABytes[I + 4] >= Ord('0')) and (ABytes[I + 4] <= Ord('9')) and ((I = 0) or not (ABytes[I - 1] in [48..57, 65..90, 97..122, 46])) then
        begin
          LPos := I;
          Break;
        end;
      if LPos < 0 then
        Break;
      LText := '';
      I := LPos;
      while (I < Length(ABytes)) and (Length(LText) < 14) and (ABytes[I] in [48..57, 97..122, 46, 45]) do
      begin
        LText := LText + Chr(ABytes[I]);
        Inc(I);
      end;
      Add('Go toolchain: ' + LText);
      Break;
    end;
  end
  else if AInfo.Language = 'Rust' then
  begin
    LPos := FindPos(ABytes, '/rustc/');
    if LPos >= 0 then
      Add('rustc commit: ' + Copy(AsciiAt(ABytes, LPos + 7, 40), 1, 40));
    // the compiler version of that commit (table data/rustc-commits.tsv, see NativeLens.RustInfo) and the crates that the program uses
    try
      LText := RustcCommitOf(ABytes);
      if (LText <> '') and RustcVersionOfCommit(LText, LVersion, LDate, LChannel) then
        Add('rustc version: ' + LVersion + ' (' + LChannel + ', ' + LDate + ')');
      LCrates := RustCratesOf(ABytes);
      if Length(LCrates) > 0 then
      begin
        LText := '';
        for I := 0 to High(LCrates) do
        begin
          if I > 0 then
            LText := LText + ', ';
          LText := LText + LCrates[I];
        end;
        Add('Rust crates (' + IntToStr(Length(LCrates)) + '): ' + LText);
      end;
    except
      on Exception do
        ;
    end;
  end
  else if AInfo.Language = 'AutoIt' then
  begin
    if FindPos(ABytes, 'AU3!EA06') >= 0 then
      Add('AutoIt script data in the format EA06 (AutoIt 3.3.x)');
  end
  else if (AInfo.Language = 'PyInstaller') or (FindPos(ABytes, 'python3') >= 0) then
  begin
    LPos := FindPos(ABytes, 'python3');
    if LPos >= 0 then
    begin
      LText := AsciiAt(ABytes, LPos, 14);
      if Pos('.dll', LowerCase(LText)) > 0 then
        Add('Python runtime: ' + Copy(LText, 1, Pos('.dll', LowerCase(LText)) + 3));
    end;
  end
  else if (AInfo.Language = 'Visual Basic 6') or (AInfo.Language = 'Visual Basic 5') then
  begin
    if FindPos(ABytes, 'VB5!') >= 0 then
      Add('Visual Basic project header (VB5!) is present');
  end;
end;

function PeKindText(const AInfo: TPeKindInfo): string;
var
  I: Integer;
  LParts: TArray<string>;

  procedure Add(const AText: string);
  begin
    SetLength(LParts, Length(LParts) + 1);
    LParts[High(LParts)] := AText;
  end;

begin
  Result := '';
  if not AInfo.Valid then
    Exit;
  LParts := nil;
  if (Length(AInfo.Packers) > 0) and (AInfo.Language <> '') and (AInfo.Language <> 'Packed') then
    // packed, and the content was read after unpacking: "Delphi in UPX"
    Add(AInfo.Language + ' in ' + AInfo.Packers[0])
  else if Length(AInfo.Packers) > 0 then
    for I := 0 to High(AInfo.Packers) do
      Add(AInfo.Packers[I])
  else
    Add(AInfo.Language);
  if AInfo.Is64 then Add('x64') else Add('x86');
  if AInfo.IsDll then Add('DLL');
  for I := 0 to High(LParts) do
    if I = 0 then Result := LParts[I] else Result := Result + ', ' + LParts[I];
end;

end.
