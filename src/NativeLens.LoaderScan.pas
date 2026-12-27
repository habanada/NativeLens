// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.LoaderScan;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$IFOPT R+}{$DEFINE LS_RANGE}{$ENDIF}

// Signs of a loader, found in the bytes of a PE file without running anything: a program or library whose job is to carry a payload and start it. None of the signs alone
// proves anything (installers and self-extractors carry data, many programs resolve APIs at run time); the finding becomes "suspicious" (level 2) when a carried payload and
// the means to start it come together. Each finding says what it saw.
//
//   encoded blob      a long run of Base64, Base64-URL or hex text that decodes to high-entropy bytes (a payload kept as text)
//   packed region     a stretch of the file with the entropy of encrypted or compressed data that no known packer explains
//   dynamic start     LoadLibrary + GetProcAddress + VirtualProtect/VirtualAlloc (or the NT versions) and a small import table
//   masquerade        a DLL that exports the names of a well-known library (the Java launcher jli.dll for example) but is built otherwise: few imported DLLs, no C runtime
//
// The unit reads the file itself (sections, imports, exports), so it works on any bytes and can be tested without the rest of NativeLens.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Math, StrUtils{$ELSE}System.SysUtils, System.Classes, System.Math, System.StrUtils{$ENDIF};

type
  TLoaderFinding = record
    Name: string;
    // 1 notable, 2 suspicious in combination
    Level: Integer;
    Evidence: string;
    Note: string;
  end;

  TLoaderFindings = TArray<TLoaderFinding>;

// The findings for the bytes of a PE file (empty for anything else). AExplained: a known packer, an AutoIt or MATLAB program or an installer was found; the data it carries
// and the APIs it resolves are its own, so only the encoded text and the masquerade are looked for then.
function ScanLoaderSigns(const ABytes: TBytes; const AExplained: Boolean): TLoaderFindings;

implementation

type
  TSection = record
    Name: string;
    Va, VSize, Raw, RawSize: Cardinal;
  end;

  TImageInfo = record
    Valid: Boolean;
    Is64: Boolean;
    IsDll: Boolean;
    Sections: TArray<TSection>;
    ImportDlls: TArray<string>;
    ImportNames: TArray<string>;
    ExportNames: TArray<string>;
    CodeSize: Cardinal;
  end;

function U16(const B: TBytes; const At: Int64): Word;
begin
  if (At < 0) or (At + 2 > Length(B)) then Exit(0);
  Result := Word(B[At]) or (Word(B[At + 1]) shl 8);
end;

function U32(const B: TBytes; const At: Int64): Cardinal;
begin
  if (At < 0) or (At + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[At]) or (Cardinal(B[At + 1]) shl 8) or (Cardinal(B[At + 2]) shl 16) or (Cardinal(B[At + 3]) shl 24);
end;

function U64(const B: TBytes; const At: Int64): UInt64;
begin
  Result := UInt64(U32(B, At)) or (UInt64(U32(B, At + 4)) shl 32);
end;

function RvaToOffset(const AInfo: TImageInfo; const ARva: Cardinal): Int64;
var
  I: Integer;
  LSize: Cardinal;
begin
  for I := 0 to High(AInfo.Sections) do
  begin
    LSize := AInfo.Sections[I].VSize;
    if AInfo.Sections[I].RawSize > LSize then
      LSize := AInfo.Sections[I].RawSize;
    if (ARva >= AInfo.Sections[I].Va) and (ARva - AInfo.Sections[I].Va < LSize) then
      Exit(Int64(AInfo.Sections[I].Raw) + (ARva - AInfo.Sections[I].Va));
  end;
  Result := -1;
end;

function CString(const B: TBytes; const At: Int64; const AMax: Integer = 256): string;
var
  I: Int64;
  LText: AnsiString;
begin
  Result := '';
  if (At < 0) or (At >= Length(B)) then Exit;
  I := At;
  LText := '';
  while (I < Length(B)) and (B[I] <> 0) and (Length(LText) < AMax) do
  begin
    LText := LText + AnsiChar(B[I]);
    Inc(I);
  end;
  Result := string(LText);
end;

procedure Add(var AList: TArray<string>; const AValue: string);
begin
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AValue;
end;

function ReadImage(const B: TBytes): TImageInfo;
var
  LPe, LOpt, LDir, LSecAt: Int64;
  LCount, LOptSize, LMagic: Word;
  I: Integer;
  LImportRva, LExportRva, LThunk, LName, LNamesRva, LNum: Cardinal;
  LAt, LThunkAt: Int64;
  LEntry: UInt64;
  LStep: Integer;
begin
  Result := Default(TImageInfo);
  if (Length(B) < 256) or (B[0] <> Ord('M')) or (B[1] <> Ord('Z')) then Exit;
  LPe := U32(B, $3C);
  if (LPe < 64) or (LPe + 264 > Length(B)) or (U32(B, LPe) <> $4550) then Exit;
  LCount := U16(B, LPe + 6);
  LOptSize := U16(B, LPe + 20);
  Result.IsDll := (U16(B, LPe + 22) and $2000) <> 0;
  LOpt := LPe + 24;
  LMagic := U16(B, LOpt);
  if (LMagic <> $10B) and (LMagic <> $20B) then Exit;
  Result.Is64 := LMagic = $20B;
  Result.CodeSize := U32(B, LOpt + 4);
  if Result.Is64 then LDir := LOpt + 112 else LDir := LOpt + 96;
  if (LCount = 0) or (LCount > 96) then Exit;
  SetLength(Result.Sections, LCount);
  for I := 0 to LCount - 1 do
  begin
    LSecAt := LOpt + LOptSize + 40 * I;
    if LSecAt + 40 > Length(B) then Exit;
    Result.Sections[I].Name := CString(B, LSecAt, 8);
    Result.Sections[I].VSize := U32(B, LSecAt + 8);
    Result.Sections[I].Va := U32(B, LSecAt + 12);
    Result.Sections[I].RawSize := U32(B, LSecAt + 16);
    Result.Sections[I].Raw := U32(B, LSecAt + 20);
  end;
  Result.Valid := True;
  // exports: the names
  LExportRva := U32(B, LDir);
  LAt := RvaToOffset(Result, LExportRva);
  if (LExportRva <> 0) and (LAt >= 0) then
  begin
    LNum := U32(B, LAt + 24);
    LNamesRva := U32(B, LAt + 32);
    LThunkAt := RvaToOffset(Result, LNamesRva);
    if (LNum <= 20000) and (LThunkAt >= 0) then
      for I := 0 to Integer(LNum) - 1 do
      begin
        LName := U32(B, LThunkAt + 4 * I);
        Add(Result.ExportNames, CString(B, RvaToOffset(Result, LName)));
      end;
  end;
  // imports: the DLLs and the names of the functions
  LImportRva := U32(B, LDir + 8);
  LAt := RvaToOffset(Result, LImportRva);
  if (LImportRva <> 0) and (LAt >= 0) then
  begin
    if Result.Is64 then LStep := 8 else LStep := 4;
    I := 0;
    while (I < 512) and (LAt + 20 <= Length(B)) do
    begin
      LThunk := U32(B, LAt);
      if LThunk = 0 then LThunk := U32(B, LAt + 16);
      LName := U32(B, LAt + 12);
      if (LName = 0) and (LThunk = 0) then Break;
      Add(Result.ImportDlls, LowerCase(CString(B, RvaToOffset(Result, LName))));
      LThunkAt := RvaToOffset(Result, LThunk);
      while (LThunkAt >= 0) and (LThunkAt + LStep <= Length(B)) and (Length(Result.ImportNames) < 20000) do
      begin
        if Result.Is64 then LEntry := U64(B, LThunkAt) else LEntry := U32(B, LThunkAt);
        if LEntry = 0 then Break;
        // by name only (the high bit marks an ordinal)
        if (LEntry and (UInt64(1) shl (LStep * 8 - 1))) = 0 then
          Add(Result.ImportNames, CString(B, RvaToOffset(Result, Cardinal(LEntry)) + 2));
        Inc(LThunkAt, LStep);
      end;
      Inc(LAt, 20);
      Inc(I);
    end;
  end;
end;

function Has(const AList: TArray<string>; const AName: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(AList) do
    if SameText(AList[I], AName) then
      Exit(True);
  Result := False;
end;

function HasAny(const AList: TArray<string>; const ANames: array of string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(ANames) do
    if Has(AList, ANames[I]) then
      Exit(ANames[I]);
end;

function EntropyOf(const B: TBytes; const AFrom, ALength: Int64): Double;
var
  LCounts: array[0..255] of Integer;
  I: Int64;
  P: Double;
  K: Integer;
begin
  Result := 0;
  if ALength <= 0 then Exit;
  FillChar(LCounts, SizeOf(LCounts), 0);
  for I := AFrom to AFrom + ALength - 1 do
    Inc(LCounts[B[I]]);
  for K := 0 to 255 do
    if LCounts[K] > 0 then
    begin
      P := LCounts[K] / ALength;
      Result := Result - P * Log2(P);
    end;
end;

function IsB64(const C: Byte): Boolean;
begin
  Result := ((C >= Ord('A')) and (C <= Ord('Z'))) or ((C >= Ord('a')) and (C <= Ord('z'))) or ((C >= Ord('0')) and (C <= Ord('9'))) or
    (C = Ord('+')) or (C = Ord('/')) or (C = Ord('-')) or (C = Ord('_'));
end;

function IsHexChar(const C: Byte): Boolean;
begin
  Result := ((C >= Ord('0')) and (C <= Ord('9'))) or ((C >= Ord('a')) and (C <= Ord('f'))) or ((C >= Ord('A')) and (C <= Ord('F')));
end;

function B64Value(const C: Byte): Integer;
begin
  case Char(C) of
    'A'..'Z': Result := C - Ord('A');
    'a'..'z': Result := C - Ord('a') + 26;
    '0'..'9': Result := C - Ord('0') + 52;
    '+', '-': Result := 62;
    '/', '_': Result := 63;
  else
    Result := -1;
  end;
end;

// The entropy of the first AMaxBytes decoded bytes of a Base64 run starting at AFrom.
function B64Entropy(const B: TBytes; const AFrom, ALength: Int64): Double;
var
  LCounts: array[0..255] of Integer;
  I: Int64;
  K, V, LBits, LTotal: Integer;
  LAcc: Cardinal;
  P: Double;
begin
  Result := 0;
  FillChar(LCounts, SizeOf(LCounts), 0);
  LAcc := 0;
  LBits := 0;
  LTotal := 0;
  I := AFrom;
  while (I < AFrom + ALength) and (LTotal < 65536) do
  begin
    V := B64Value(B[I]);
    if V >= 0 then
    begin
      LAcc := ((LAcc shl 6) or Cardinal(V)) and $FFFFFF;
      Inc(LBits, 6);
      if LBits >= 8 then
      begin
        Dec(LBits, 8);
        Inc(LCounts[(LAcc shr LBits) and $FF]);
        Inc(LTotal);
      end;
    end;
    Inc(I);
  end;
  if LTotal < 256 then Exit;
  for K := 0 to 255 do
    if LCounts[K] > 0 then
    begin
      P := LCounts[K] / LTotal;
      Result := Result - P * Log2(P);
    end;
end;

function KB(const AValue: Int64): string;
begin
  Result := IntToStr((AValue + 1023) div 1024) + ' KB';
end;

function ScanLoaderSigns(const ABytes: TBytes; const AExplained: Boolean): TLoaderFindings;
const
  MinTextRun = 8192;
  MinEntropy = 7.5;
  BlockSize = 4096;
  MinBlocks = 16;
var
  LImage: TImageInfo;
  LBlobs, LBlobBytes: Int64;
  LRun, LStart, I, K: Int64;
  LRunHex: Int64;
  LPacked, LBlock: Integer;
  LRunStart: Int64;
  LRunBlocks: Integer;
  LPackedBytes: Int64;
  LHasLoad, LHasProc, LHasAlloc, LHasNtAlloc, LHasSecondary: string;
  LDynamic, LDynamicAlone, LBlobEvidence, LPackedEvidence, LMasq: Boolean;
  LText: string;
  LKnown: string;
  LExportCount, LDllCount: Integer;
  LPrefix: string;
  LLibrary: string;
  LDlls: string;
  LCrt: Boolean;

  procedure AddFinding(const AName: string; const ALevel: Integer; const AEvidence, ANote: string);
  begin
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)].Name := AName;
    Result[High(Result)].Level := ALevel;
    Result[High(Result)].Evidence := AEvidence;
    Result[High(Result)].Note := ANote;
  end;

begin
  Result := nil;
  LImage := ReadImage(ABytes);
  if not LImage.Valid then Exit;

  // encoded blob: a long run of Base64 text (or hex) that decodes to bytes with high entropy
  LBlobs := 0;
  LBlobBytes := 0;
  I := 0;
  while I < Length(ABytes) do
  begin
    if IsB64(ABytes[I]) then
    begin
      LStart := I;
      while (I < Length(ABytes)) and IsB64(ABytes[I]) do Inc(I);
      LRun := I - LStart;
      if (LRun >= MinTextRun) and (B64Entropy(ABytes, LStart, LRun) >= MinEntropy) then
      begin
        Inc(LBlobs);
        Inc(LBlobBytes, LRun);
      end;
    end
    else
      Inc(I);
  end;
  // hex text: pairs of hex digits for a long stretch (kept apart from Base64 by needing no letters beyond f)
  I := 0;
  while I < Length(ABytes) do
  begin
    if IsHexChar(ABytes[I]) then
    begin
      LStart := I;
      while (I < Length(ABytes)) and IsHexChar(ABytes[I]) do Inc(I);
      LRunHex := I - LStart;
      if (LRunHex >= MinTextRun) and (EntropyOf(ABytes, LStart, Min(LRunHex, 65536)) >= 3.8) then
      begin
        Inc(LBlobs);
        Inc(LBlobBytes, LRunHex);
      end;
    end
    else
      Inc(I);
  end;
  LBlobEvidence := LBlobs > 0;

  // packed region: blocks with the entropy of encrypted data, side by side, that a packer does not explain
  LPackedBytes := 0;
  LPackedEvidence := False;
  if not AExplained then
  begin
    LRunBlocks := 0;
    LRunStart := 0;
    K := 0;
    while K + BlockSize <= Length(ABytes) do
    begin
      if EntropyOf(ABytes, K, BlockSize) >= MinEntropy then
      begin
        if LRunBlocks = 0 then LRunStart := K;
        Inc(LRunBlocks);
      end
      else
      begin
        if LRunBlocks >= MinBlocks then Inc(LPackedBytes, Int64(LRunBlocks) * BlockSize);
        LRunBlocks := 0;
      end;
      Inc(K, BlockSize);
    end;
    if LRunBlocks >= MinBlocks then Inc(LPackedBytes, Int64(LRunBlocks) * BlockSize);
    // a share of the file that matters: some compressed resources are in many programs
    LPackedEvidence := (LPackedBytes >= 65536) and (LPackedBytes * 100 >= Int64(Length(ABytes)) * 30);
  end;

  // dynamic start
  LHasLoad := HasAny(LImage.ImportNames, ['LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW', 'LdrLoadDll']);
  LHasProc := HasAny(LImage.ImportNames, ['GetProcAddress', 'LdrGetProcedureAddress']);
  LHasAlloc := HasAny(LImage.ImportNames, ['VirtualProtect', 'VirtualProtectEx', 'VirtualAlloc', 'VirtualAllocEx', 'NtProtectVirtualMemory', 'NtAllocateVirtualMemory']);
  LHasNtAlloc := '';
  LHasSecondary := HasAny(LImage.ImportNames, ['CreateThread', 'CreateRemoteThread', 'NtCreateThreadEx', 'QueueUserAPC', 'CreateProcessA', 'CreateProcessW', 'ResumeThread', 'WinExec', 'ShellExecuteA', 'ShellExecuteW']);
  LDynamic := (not AExplained) and (LHasLoad <> '') and (LHasProc <> '') and (LHasAlloc <> '') and (Length(LImage.ImportNames) <= 80);
  // alone, only a really small import table is worth a mention
  LDynamicAlone := LDynamic and (Length(LImage.ImportNames) <= 40);

  // masquerade: names of a well-known library, built otherwise
  LMasq := False;
  LLibrary := '';
  LExportCount := Length(LImage.ExportNames);
  if LImage.IsDll and (LExportCount > 0) and (LExportCount <= 40) then
  begin
    for I := 0 to High(LImage.ExportNames) do
    begin
      LPrefix := LImage.ExportNames[I];
      if Copy(LPrefix, 1, 4) = 'JLI_' then LLibrary := 'the Java launcher (jli.dll)'
      else if Copy(LPrefix, 1, 7) = 'sqlite3' then LLibrary := 'SQLite (sqlite3.dll)'
      else if Copy(LPrefix, 1, 5) = 'curl_' then LLibrary := 'libcurl'
      else if Copy(LPrefix, 1, 4) = 'cef_' then LLibrary := 'Chromium Embedded (libcef.dll)'
      else if Copy(LPrefix, 1, 3) = 'uv_' then LLibrary := 'libuv'
      else if Copy(LPrefix, 1, 4) = 'SDL_' then LLibrary := 'SDL';
      if LLibrary <> '' then Break;
    end;
    if LLibrary <> '' then
    begin
      // a real build of such a library is linked with the C runtime; this one is not
      LCrt := False;
      for I := 0 to High(LImage.ImportDlls) do
        if (Pos('msvcr', LImage.ImportDlls[I]) = 1) or (Pos('vcruntime', LImage.ImportDlls[I]) = 1) or (Pos('api-ms-win-crt', LImage.ImportDlls[I]) = 1) or
          (Pos('ucrtbase', LImage.ImportDlls[I]) = 1) or (Pos('libgcc', LImage.ImportDlls[I]) = 1) then
          LCrt := True;
      LMasq := not LCrt;
    end;
  end;

  // the findings
  if LBlobEvidence then
    AddFinding('Payload kept as encoded text', IfThen(LDynamic or LMasq, 2, 1),
      Format('%d run(s) of Base64/hex text, %s together, that decode to high-entropy bytes', [LBlobs, KB(LBlobBytes)]),
      'A payload stored as text is not found by a simple search for MZ or PE headers. Resources of installers and web code can look like this too.');
  if LPackedEvidence then
    AddFinding('Region of encrypted or compressed data', IfThen(LDynamic, 2, 1),
      Format('%s (%d%% of the file) in stretches of at least %s with the entropy of encrypted data, and no known packer', [KB(LPackedBytes), LPackedBytes * 100 div Length(ABytes), KB(MinBlocks * BlockSize)]),
      'Compressed resources (images, archives) have this entropy too. It matters together with a way to start it.');
  if LDynamic and (LDynamicAlone or LBlobEvidence or LPackedEvidence or LMasq) then
  begin
    LText := Format('%s + %s + %s, %d imported functions in %d DLL(s)', [LHasLoad, LHasProc, LHasAlloc, Length(LImage.ImportNames), Length(LImage.ImportDlls)]);
    if LHasSecondary <> '' then LText := LText + ', also ' + LHasSecondary;
    AddFinding('Starts code it resolves at run time', IfThen(LBlobEvidence or LPackedEvidence or LMasq, 2, 1), LText,
      'The files that have a small import table and load everything else by name: loaders, packers, and some small tools.');
  end;
  if LMasq then
  begin
    LDlls := '';
    for I := 0 to High(LImage.ImportDlls) do
      LDlls := LDlls + IfThen(LDlls <> '', ', ') + LImage.ImportDlls[I];
    AddFinding('Exports the names of ' + LLibrary + ' without being linked like it', IfThen(LBlobEvidence or LPackedEvidence or LDynamic, 2, 1),
      Format('%d export(s) (%s ...), imports only %s, no C runtime', [LExportCount, LImage.ExportNames[0], LDlls]),
      'A DLL that a program loads by name instead of the real library (DLL side-loading) must export the same names. The real library is usually linked with the C runtime.');
  end;
end;

end.
