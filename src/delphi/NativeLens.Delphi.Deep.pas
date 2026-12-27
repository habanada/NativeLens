// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Deep;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The Delphi analysis of a file, and when the file is packed (UPX, MPRESS, Petite) of the program inside: the packer is unpacked in memory (nothing is run) and the
// analysis of a mapped image reads the unpacked data. The bytes that the analysis was made from are returned as well, because the view of the analysis (BuildDelphiView)
// needs the same bytes: the file itself, or the unpacked image.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi, NativeLens.Delphi.Imports;

// Image: the bytes the analysis was made from (the file, or the unpacked image); Note: what was done ('' for a file that is not packed)
function AnalyzeDelphiDeep(const FileBytes: TBytes; out Image: TBytes; out Note: string): TDelphiAnalysis;

// A packed file whose unpacked program can be written as a PE file with a real import directory (MPRESS, see BuildMpressExe): the unpacked image has no import
// directory, so the names of the imports are only in this file. The addresses are those of the image. False: the file is not of this kind.
function RebuildUnpackedFile(const FileBytes: TBytes; out ExeBytes: TBytes): Boolean;

// The imports of a UPX file: UPX keeps them in its own list behind the unpacked sections (per library: the offset of its name, the RVA of the first slot, then the
// names of the functions one after the other, each behind a byte 1, ended by a 0 byte; the address of the slot counts from the start of the unpacked data); the names of the libraries lie in the loader of the file, the offset counts
// from a place that is found by the names. The slots of a record follow each other in the order of the list (the order of the Delphi linker is the same in a file whose
// imports are known). Sorted by slot. False: no list found.
function UpxImportEntries(const FileBytes: TBytes; out Entries: TArray<TDelphiImportEntry>): Boolean;

implementation

uses
  NativeLens.Delphi.StaticUnpack, NativeLens.Delphi.UpxUnpack, NativeLens.Delphi.EmuUnpack;

// the file has a base relocation directory (data directory 5)
function HasRelocations(const B: TBytes): Boolean;
var
  PE: Integer;
begin
  Result := False;
  if Length(B) < $200 then Exit;
  PE := Integer(B[$3C]) or (Integer(B[$3D]) shl 8) or (Integer(B[$3E]) shl 16);
  if (PE <= 0) or (PE + 24 + 96 + 6 * 8 > Length(B)) then Exit;
  // 32 bit optional header: the directories start at +96; the size of the relocation directory is the second word of entry 5
  if (B[PE + 24] = $0B) and (B[PE + 25] = $01) then
    Result := (B[PE + 24 + 96 + 5 * 8 + 4] or B[PE + 24 + 96 + 5 * 8 + 5] or B[PE + 24 + 96 + 5 * 8 + 6] or B[PE + 24 + 96 + 5 * 8 + 7]) <> 0;
end;

function Found(const A: TDelphiAnalysis): Boolean;
begin
  Result := Length(A.Types.Classes) > 0;
end;

function AnalyzeDelphiDeep(const FileBytes: TBytes; out Image: TBytes; out Note: string): TDelphiAnalysis;
var
  LUpx: TUpxResult;
  LPacked: TStaticUnpackResult;
  LTry: TDelphiAnalysis;
  LEmuTry: TDelphiAnalysis;
  LExeTry: TDelphiAnalysis;
  LExe: TBytes;
  LExeNote: string;
  LStaticDone: Boolean;
  LEmuImage: TBytes;
  LEmuBase: UInt64;
  LEmuEntry: Cardinal;
  LEmuNote: string;
begin
  Image := FileBytes;
  Note := '';
  LStaticDone := False;
  Result := AnalyzeDelphi(FileBytes);
  if Found(Result) then
    Exit;
  // UPX: the filter of the calls is undone here only for the filter 0x26, and the relocations of a DLL (or of a file that has them) are the work of the loader of UPX. For such a file the
  // loader itself is interpreted (the result is what the loader makes of the file; nothing is run on the processor); when that does not work the static result is used as before.
  if UpxUnpackStatic(FileBytes, LUpx) then
  begin
    LStaticDone := True;
    LTry := AnalyzeMappedDelphi(LUpx.Image, LUpx.ImageBase, TDelphiLimits.Standard);
    if Found(LTry) then
    begin
      // a Delphi program: when the static image is not exact (another filter, relocations) the interpreted loader gives the better one
      if ((LUpx.Filter <> 0) and (LUpx.Filter <> $26)) or HasRelocations(FileBytes) then
        if EmuUnpackImage(FileBytes, LEmuImage, LEmuBase, LEmuEntry, LEmuNote) then
        begin
          LEmuTry := AnalyzeMappedDelphi(LEmuImage, LEmuBase, TDelphiLimits.Standard);
          if Found(LEmuTry) then
          begin
            Image := LEmuImage;
            Note := LEmuNote + ' (UPX: ' + LUpx.Note + ')';
            Exit(LEmuTry);
          end;
        end;
      Image := LUpx.Image;
      Note := 'unpacked statically (nothing was run): ' + LUpx.Note;
      Exit(LTry);
    end;
  end;
  // MPRESS
  if StaticUnpackMPRESS(FileBytes, LPacked) then
  begin
    LStaticDone := True;
    LTry := AnalyzeMappedDelphi(LPacked.Mapped, LPacked.ImageBase, TDelphiLimits.Standard);
    if Found(LTry) then
    begin
      // the static image of MPRESS has no import directory, and the scan of the functions needs the names of the imports (calls of APIs, thunks): the same program as a PE file
      // with a real import directory (same addresses) gives the facts and rule findings of the functions; the image stays the one for the view
      if BuildMpressExe(FileBytes, LPacked, LExe, LExeNote) then
      begin
        LExeTry := AnalyzeDelphi(LExe);
        if Found(LExeTry) and (Length(LExeTry.Functions.Functions) > Length(LTry.Functions.Functions)) then
        begin
          Image := LPacked.Mapped;
          Note := 'unpacked statically (nothing was run): ' + LPacked.Note;
          Exit(LExeTry);
        end;
      end;
      Image := LPacked.Mapped;
      Note := 'unpacked statically (nothing was run): ' + LPacked.Note;
      Exit(LTry);
    end;
  end;
  // Petite
  if StaticUnpackPetite(FileBytes, LPacked) then
  begin
    LStaticDone := True;
    LTry := AnalyzeMappedDelphi(LPacked.Mapped, LPacked.ImageBase, TDelphiLimits.Standard);
    if Found(LTry) then
    begin
      Image := LPacked.Mapped;
      Note := 'unpacked statically (nothing was run): ' + LPacked.Note;
      Exit(LTry);
    end;
  end;
  // another packer (ASPack, Upack, PECompact, a changed UPX ...): the loader is interpreted in memory until it jumps into the code it wrote (nothing is run on the processor)
  // (not for a file that an unpacker above has opened already: its image is not a Delphi program, and the loader is not interpreted for nothing)
  if (not LStaticDone) and EmuUnpackImage(FileBytes, LEmuImage, LEmuBase, LEmuEntry, LEmuNote) then
  begin
    LTry := AnalyzeMappedDelphi(LEmuImage, LEmuBase, TDelphiLimits.Standard);
    if Found(LTry) then
    begin
      Image := LEmuImage;
      Note := LEmuNote;
      Exit(LTry);
    end;
  end;
end;

function RebuildUnpackedFile(const FileBytes: TBytes; out ExeBytes: TBytes): Boolean;
var
  LPacked: TStaticUnpackResult;
  LNote: string;
begin
  Result := StaticUnpackMPRESS(FileBytes, LPacked) and BuildMpressExe(FileBytes, LPacked, ExeBytes, LNote);
end;

function LE32At(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function IsNameChar(const C: Byte): Boolean;
begin
  Result := (C >= Ord('0')) and (C <= Ord('9')) or (C >= Ord('A')) and (C <= Ord('Z')) or (C >= Ord('a')) and (C <= Ord('z')) or (C = Ord('_')) or (C = Ord('.')) or
    (C = Ord('-')) or (C = Ord('@')) or (C = Ord('?')) or (C = Ord('$'));
end;

function AsciiOf(const B: TBytes; const AFrom, ATo: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := AFrom to ATo - 1 do
    Result := Result + Chr(B[I]);
end;

// a text of name characters that ends in 0 at AAt; AText is it
function NameAt(const B: TBytes; const AAt: Integer; const AMax: Integer; out AText: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  AText := '';
  if (AAt < 0) or (AAt >= Length(B)) then
    Exit;
  I := AAt;
  while (I < Length(B)) and (I - AAt <= AMax) and IsNameChar(B[I]) do
  begin
    AText := AText + Chr(B[I]);
    Inc(I);
  end;
  Result := (I < Length(B)) and (B[I] = 0) and (I > AAt);
end;

function IsLibraryName(const B: TBytes; const AAt: Integer; out AText: string): Boolean;
begin
  Result := NameAt(B, AAt, 40, AText) and (Length(AText) > 4) and SameText(Copy(AText, Length(AText) - 3, 4), '.dll');
end;

function UpxImportEntries(const FileBytes: TBytes; out Entries: TArray<TDelphiImportEntry>): Boolean;
type
  TRec = record
    NameOff, Iat: Cardinal;
    Names: TArray<string>;
  end;
var
  LUpx: TUpxResult;
  LRecs: TArray<TRec>;
  LD: TBytes;
  LStart, P, Q, I, J, K, LBase, LCount: Integer;
  LFound: Boolean;
  LText, LLib: string;
  LRec: TRec;
  LOffsets: TArray<Cardinal>;
  LAll: TArray<TDelphiImportEntry>;
  LEntry, LTmp: TDelphiImportEntry;
  LBaseOk: Boolean;
begin
  Result := False;
  Entries := nil;
  // the imports that an interpreted loader resolved (see NativeLens.Delphi.EmuUnpack), when the analysis was made from that run (not UPX, or a UPX file that is interpreted)
  if EmuCachedImports(FileBytes, Entries) then
    Exit(True);
  if not UpxUnpackStatic(FileBytes, LUpx) then
    Exit;
  LD := LUpx.Data;
  // the first record of the list
  LStart := -1;
  for P := 0 to Length(LD) - 12 do
    if (LD[P + 8] = 1) and (LE32At(LD, P) < $4000) and (LE32At(LD, P) > 0) and (LE32At(LD, P + 4) >= $100) and (LE32At(LD, P + 4) < Cardinal(Length(LD))) and
       (LD[P + 4] and 3 = 0) and IsNameChar(LD[P + 9]) then
    begin
      Q := P + 8;
      LCount := 0;
      while (Q < Length(LD)) and (LD[Q] = 1) do
      begin
        J := Q + 1;
        while (J < Length(LD)) and IsNameChar(LD[J]) do
          Inc(J);
        if (J >= Length(LD)) or (LD[J] <> 0) or (J = Q + 1) then
          Break;
        Inc(LCount);
        Q := J + 1;
      end;
      if (LCount > 0) and (Q < Length(LD)) and (LD[Q] = 0) then
      begin
        LStart := P;
        Break;
      end;
    end;
  if LStart < 0 then
    Exit;
  // all records behind it
  P := LStart;
  while (P + 9 < Length(LD)) and (LE32At(LD, P) <> 0) and (LE32At(LD, P) < $4000) and (LD[P + 8] = 1) do
  begin
    LRec := Default(TRec);
    LRec.NameOff := LE32At(LD, P);
    LRec.Iat := LE32At(LD, P + 4);
    Q := P + 8;
    while (Q < Length(LD)) and (LD[Q] = 1) do
    begin
      J := Q + 1;
      while (J < Length(LD)) and IsNameChar(LD[J]) do
        Inc(J);
      if (J >= Length(LD)) or (LD[J] <> 0) or (J = Q + 1) then
        Break;
      SetLength(LRec.Names, Length(LRec.Names) + 1);
      LRec.Names[High(LRec.Names)] := AsciiOf(LD, Q + 1, J);
      Q := J + 1;
    end;
    if (Q >= Length(LD)) or (LD[Q] <> 0) or (Length(LRec.Names) = 0) then
      Break;
    SetLength(LRecs, Length(LRecs) + 1);
    LRecs[High(LRecs)] := LRec;
    P := Q + 1;
  end;
  if Length(LRecs) = 0 then
    Exit;
  // where the offsets of the names count from: a place in the file from which every offset leads to the name of a library
  SetLength(LOffsets, 0);
  for I := 0 to High(LRecs) do
  begin
    LFound := False;
    for J := 0 to High(LOffsets) do
      if LOffsets[J] = LRecs[I].NameOff then
        LFound := True;
    if not LFound then
    begin
      SetLength(LOffsets, Length(LOffsets) + 1);
      LOffsets[High(LOffsets)] := LRecs[I].NameOff;
    end;
  end;
  LBase := -1;
  for I := 0 to Length(FileBytes) - 1 do
    if IsLibraryName(FileBytes, I, LText) and (I >= Integer(LOffsets[0])) and ((I = 0) or not IsNameChar(FileBytes[I - 1])) then
    begin
      LBaseOk := True;
      for J := 0 to High(LOffsets) do
        if not IsLibraryName(FileBytes, I - Integer(LOffsets[0]) + Integer(LOffsets[J]), LText) then
          LBaseOk := False;
      if LBaseOk then
      begin
        LBase := I - Integer(LOffsets[0]);
        Break;
      end;
    end;
  if LBase < 0 then
    Exit;
  K := 0;
  for I := 0 to High(LRecs) do
    if IsLibraryName(FileBytes, LBase + Integer(LRecs[I].NameOff), LLib) then
      for J := 0 to High(LRecs[I].Names) do
      begin
        LEntry.Module := LowerCase(LLib);
        LEntry.Name := LRecs[I].Names[J];
        LEntry.Ordinal := -1;
        // the address in the list counts from the start of the unpacked data (the RVA of UPX0)
        LEntry.SlotRVA := LRecs[I].Iat + LUpx.RvaBase + Cardinal(J) * 4;
        SetLength(LAll, K + 1);
        LAll[K] := LEntry;
        Inc(K);
      end;
  if K = 0 then
    Exit;
  // sorted by slot
  for I := 1 to High(LAll) do
  begin
    LTmp := LAll[I];
    J := I - 1;
    while (J >= 0) and (LAll[J].SlotRVA > LTmp.SlotRVA) do
    begin
      LAll[J + 1] := LAll[J];
      Dec(J);
    end;
    LAll[J + 1] := LTmp;
  end;
  Entries := LAll;
  Result := True;
end;

end.
