// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.GoCut;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The routines of a Go program (PE) and which of them are the program itself and which the library (runtime, standard library, other modules).
//
// A Go program carries a table of all its functions, the pclntab (the "pc-line table", it is what makes stack traces work, so it is in every program, also in one that was built with
// -ldflags="-s -w"): the address and the name of every function, `package/path.Func`, `package/path.(*Type).Method`, `main.main.func1`. The names are the ones of the author's source,
// not a guess. The program is the package `main` and every package below the module path of the build info (`path`/`mod` line of the module information); everything else is library.
//
// The layout of the table (runtime/symtab.go) by version of the header magic:
//   0xFFFFFFF1 (Go 1.20 and later), 0xFFFFFFF0 (1.18, 1.19): header 8 bytes, then 8 values of the width of a pointer: number of functions, files, text start (an address), offset of the
//     name table, of the compile units, of the file table, of the pc tables, of the function table; all offsets from the start of the header. The function table has an entry per
//     function (offset of the code from the text start, offset of the function record) and one more for the end of the code; the function record starts with the offset of the code and
//     the offset of the name in the name table (both 32 bit).
//   0xFFFFFFFA (1.16, 1.17): the same without the text start; the entries hold addresses of the width of a pointer.
//   0xFFFFFFFB (1.2 to 1.15): number of functions, then the function table (address, offset of the record from the start of the header); the record starts with the address and the
//     offset of the name from the start of the header.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Image;

type
  TGoFunction = record
    RVA: Cardinal;
    // the name as the Go linker has it ('main.main', 'runtime.(*mheap).alloc'); the form that goes into the output has only letters, digits, '.', '_' and '$'
    GoName: string;
    Name: string;
    IsProgram: Boolean;
  end;

  TGoFunctions = array of TGoFunction;

// True when the file looks like a Go program (the build information or a function table is in it)
function LooksLikeGo(AImage: TDelphiImage): Boolean;

// The functions of the program in the order of the addresses; AModule is the module path of the build information ('' if there is none). False if no function table is found.
function GoFunctionTable(AImage: TDelphiImage; out AFunctions: TGoFunctions; out AModule: string): Boolean;

// The package of a function name: 'nlfix/g07/internal/shape.(*Circle).Area' -> 'nlfix/g07/internal/shape'
function GoPackageOf(const AName: string): string;

// The name for the output: letters, digits and '.', '_', '$' are kept, everything else becomes '_'
function GoOutputName(const AName: string): string;

implementation

const
  BuildInfoMagic: AnsiString = #$FF' Go buildinf:';

function U32(const B: TBytes; AAt: NativeInt): Cardinal;
begin
  Result := Cardinal(B[AAt]) or (Cardinal(B[AAt + 1]) shl 8) or (Cardinal(B[AAt + 2]) shl 16) or (Cardinal(B[AAt + 3]) shl 24);
end;

function UPtr(const B: TBytes; AAt: NativeInt; APtr: Integer): UInt64;
begin
  Result := U32(B, AAt);
  if APtr = 8 then
    Result := Result or (UInt64(U32(B, AAt + 4)) shl 32);
end;

function FindBytes(const B: TBytes; const AText: AnsiString; AFrom, ATo: NativeInt): NativeInt;
var
  I, J, L: NativeInt;
begin
  Result := -1;
  L := Length(AText);
  if ATo > Length(B) then
    ATo := Length(B);
  I := AFrom;
  while I <= ATo - L do
  begin
    if B[I] = Ord(AText[1]) then
    begin
      J := 1;
      while (J < L) and (B[I + J] = Ord(AText[J + 1])) do
        Inc(J);
      if J = L then
        Exit(I);
    end;
    Inc(I);
  end;
end;

function CStringAt(const B: TBytes; AAt: NativeInt; AMax: Integer): string;
var
  I: NativeInt;
  LText: AnsiString;
begin
  Result := '';
  if (AAt < 0) or (AAt >= Length(B)) then
    Exit;
  I := AAt;
  while (I < Length(B)) and (B[I] <> 0) and (I - AAt < AMax) do
    Inc(I);
  SetLength(LText, I - AAt);
  if I > AAt then
    Move(B[AAt], LText[1], I - AAt);
  Result := string(LText);
end;

// the header of a function table at AAt: the magic, two zero bytes, the smallest instruction size (1, 2, 4) and the width of a pointer (4, 8)
function IsTableHeader(const B: TBytes; AAt: NativeInt; out AMagic: Cardinal; out APtr: Integer): Boolean;
begin
  Result := False;
  if (AAt < 0) or (AAt + 16 > Length(B)) then
    Exit;
  AMagic := U32(B, AAt);
  if (AMagic <> $FFFFFFF1) and (AMagic <> $FFFFFFF0) and (AMagic <> $FFFFFFFA) and (AMagic <> $FFFFFFFB) then
    Exit;
  if (B[AAt + 4] <> 0) or (B[AAt + 5] <> 0) or not (B[AAt + 6] in [1, 2, 4]) or not (B[AAt + 7] in [4, 8]) then
    Exit;
  APtr := B[AAt + 7];
  Result := True;
end;

function LooksLikeGo(AImage: TDelphiImage): Boolean;
var
  LAt: NativeInt;
  LMagic: Cardinal;
  LPtr: Integer;
begin
  Result := False;
  if (AImage = nil) or (AImage.Container <> dcPE) then
    Exit;
  if FindBytes(AImage.Bytes, BuildInfoMagic, 0, Length(AImage.Bytes)) >= 0 then
    Exit(True);
  // no build information (a program that was changed): a function table at an aligned place that is followed by a believable number of functions
  LAt := 0;
  while LAt + 16 <= Length(AImage.Bytes) do
  begin
    if (AImage.Bytes[LAt + 1] = $FF) and IsTableHeader(AImage.Bytes, LAt, LMagic, LPtr) and (UPtr(AImage.Bytes, LAt + 8, LPtr) >= 1) and (UPtr(AImage.Bytes, LAt + 8, LPtr) <= 2000000) then
      Exit(True);
    Inc(LAt, 4);
  end;
end;

// the module path of the build information: the line `path<TAB>...` of the module information that follows the text "\xFF Go buildinf:"
function ModulePathOf(const B: TBytes): string;
var
  LAt, LPath, LEnd: NativeInt;
begin
  Result := '';
  LAt := FindBytes(B, BuildInfoMagic, 0, Length(B));
  if LAt < 0 then
    Exit;
  LPath := FindBytes(B, 'path'#9, LAt, LAt + 4096);
  if LPath < 0 then
    Exit;
  Inc(LPath, 5);
  LEnd := LPath;
  while (LEnd < Length(B)) and (B[LEnd] >= 32) and (LEnd - LPath < 512) do
    Inc(LEnd);
  Result := CStringAt(B, LPath, LEnd - LPath);
  // a program that was built from files has no module path
  if Result = 'command-line-arguments' then
    Result := '';
end;

function GoPackageOf(const AName: string): string;
var
  LName: string;
  LSlash, LDot: Integer;
  I: Integer;
begin
  LName := AName;
  // the functions that the compiler makes for a type: type:.eq.<package>.<Type>, type:.hash.<package>.<Type>
  if Copy(LName, 1, 6) = 'type:.' then
  begin
    I := Pos('.', Copy(LName, 7, MaxInt));
    if I > 0 then
      LName := Copy(LName, 6 + I + 1, MaxInt);
  end;
  LSlash := 0;
  for I := Length(LName) downto 1 do
    if LName[I] = '/' then
    begin
      LSlash := I;
      Break;
    end;
  LDot := 0;
  for I := LSlash + 1 to Length(LName) do
    if LName[I] = '.' then
    begin
      LDot := I;
      Break;
    end;
  if LDot = 0 then
    Result := LName
  else
    Result := Copy(LName, 1, LDot - 1);
end;

function GoOutputName(const AName: string): string;
var
  I: Integer;
  C: Char;
begin
  SetLength(Result, Length(AName));
  for I := 1 to Length(AName) do
  begin
    C := AName[I];
    if CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '$']) then
      Result[I] := C
    else
      Result[I] := '_';
  end;
end;

function IsNew(AMagic: Cardinal): Boolean;
begin
  Result := (AMagic = $FFFFFFF1) or (AMagic = $FFFFFFF0);
end;

function IsProgramPackage(const APackage, AModule: string): Boolean;
begin
  Result := (APackage = 'main') or ((AModule <> '') and ((APackage = AModule) or (Copy(APackage, 1, Length(AModule) + 1) = AModule + '/')));
end;

// A file whose header says 64 bit but whose Go table has 4 byte pointers (a 386 program in a PE header that a dump tool made wrong: 21 files of the corpus, Go 1.9, machine 8664 and
// PE32+ but code of a 32 bit program at the image base 0x400000): only the old formats (the entries are addresses), and only when the first two entries are addresses in code in
// rising order.
function OldFormatFits(AImage: TDelphiImage; AAt: NativeInt; AMagic: Cardinal; APtr: Integer; out ABase: UInt64): Boolean;
var
  B: TBytes;
  LNFunc: UInt64;
  LFirst, LSecond: UInt64;
  LRva: Cardinal;
  LRec: NativeInt;
  I: Integer;
begin
  Result := False;
  ABase := 0;
  if (AMagic <> $FFFFFFFB) and (AMagic <> $FFFFFFFA) then
    Exit;
  B := AImage.Bytes;
  LNFunc := UPtr(B, AAt + 8, APtr);
  if (LNFunc < 2) or (LNFunc > 2000000) then
    Exit;
  if AMagic = $FFFFFFFB then
    LRec := AAt + 8 + APtr
  else
    LRec := AAt + NativeInt(UPtr(B, AAt + 8 + 6 * APtr, APtr));
  if (LRec < 0) or (LRec + 4 * APtr > Length(B)) then
    Exit;
  LFirst := UPtr(B, LRec, APtr);
  LSecond := UPtr(B, LRec + 2 * APtr, APtr);
  if LSecond <= LFirst then
    Exit;
  // the image base of the header is not the one of the program (0x140000000 in the header, 0x400000 in the table): the first function starts the first code section
  for I := 0 to AImage.SectionCount - 1 do
    if AImage.IsCode(AImage.Sections[I].RVA) then
    begin
      if LFirst >= AImage.Sections[I].RVA then
      begin
        ABase := LFirst - AImage.Sections[I].RVA;
        // a base that is a multiple of 64 KB and a first function at the start of the code section
        Result := (ABase mod $10000 = 0) and (LFirst - ABase = AImage.Sections[I].RVA);
      end;
      Break;
    end;
end;

function GoFunctionTable(AImage: TDelphiImage; out AFunctions: TGoFunctions; out AModule: string): Boolean;
var
  B: TBytes;
  LAt, LTable: NativeInt;
  LMagic: Cardinal;
  LPtr, LCount, I, N: Integer;
  LNFunc, LTextVA, LFuncNames, LPcln: UInt64;
  LTextRVA, LRVA: Cardinal;
  LEntry, LRecord, LNameOff: UInt64;
  LRecAt, LNameAt: NativeInt;
  LName: string;
  LFound: Boolean;
  LForeignBase: UInt64;
begin
  SetLength(AFunctions, 0);
  LForeignBase := 0;
  AModule := '';
  Result := False;
  if (AImage = nil) or (AImage.Container <> dcPE) then
    Exit;
  B := AImage.Bytes;
  AModule := ModulePathOf(B);
  LFound := False;
  LAt := 0;
  LTable := 0;
  // the table: the magic at an aligned place whose number of functions is believable and whose function table lies in the file
  while LAt + 16 <= Length(B) do
  begin
    if (B[LAt + 1] = $FF) and IsTableHeader(B, LAt, LMagic, LPtr) and ((LPtr = AImage.Width) or OldFormatFits(AImage, LAt, LMagic, LPtr, LForeignBase)) then
    begin
      LNFunc := UPtr(B, LAt + 8, LPtr);
      if LPtr = AImage.Width then
        LForeignBase := 0;
      if (LNFunc >= 1) and (LNFunc <= 2000000) then
      begin
        LTable := LAt;
        LFound := True;
        Break;
      end;
    end;
    Inc(LAt, 4);
  end;
  if not LFound then
    Exit;
  LCount := Integer(LNFunc);
  SetLength(AFunctions, LCount);
  N := 0;
  LTextRVA := 0;
  LFuncNames := 0;
  LPcln := 0;
  if IsNew(LMagic) then
  begin
    LTextVA := UPtr(B, LTable + 8 + 2 * LPtr, LPtr);
    LFuncNames := UPtr(B, LTable + 8 + 3 * LPtr, LPtr);
    LPcln := UPtr(B, LTable + 8 + 7 * LPtr, LPtr);
    // the field is 0 in the file of a program that the loader relocates (measured: Go 1.27, amd64 and 386): the code starts with runtime.text, the start of the first code section
    if (LTextVA = 0) or not AImage.VAToRVA(LTextVA, LTextRVA) then
    begin
      LTextRVA := 0;
      for I := 0 to AImage.SectionCount - 1 do
        if AImage.IsCode(AImage.Sections[I].RVA) then
        begin
          LTextRVA := AImage.Sections[I].RVA;
          Break;
        end;
      // an image without sections (made from a file that UPX packed: the memory from RVA 0 as one block): the Go linker puts the code at RVA 0x1000 in every PE file
      if LTextRVA = 0 then
        LTextRVA := $1000;
    end;
  end
  else if LMagic = $FFFFFFFA then
  begin
    LFuncNames := UPtr(B, LTable + 8 + 2 * LPtr, LPtr);
    LPcln := UPtr(B, LTable + 8 + 6 * LPtr, LPtr);
  end;
  for I := 0 to LCount - 1 do
  begin
    if IsNew(LMagic) then
    begin
      LRecAt := LTable + NativeInt(LPcln) + 8 * I;
      if (LRecAt < 0) or (LRecAt + 8 > Length(B)) then
        Break;
      LEntry := U32(B, LRecAt);
      LRecord := U32(B, LRecAt + 4);
      LRecAt := LTable + NativeInt(LPcln) + NativeInt(LRecord);
      if (LRecAt < 0) or (LRecAt + 8 > Length(B)) then
        Break;
      LNameOff := U32(B, LRecAt + 4);
      LNameAt := LTable + NativeInt(LFuncNames) + NativeInt(LNameOff);
      LRVA := LTextRVA + Cardinal(LEntry);
    end
    else
    begin
      if LMagic = $FFFFFFFA then
        LRecAt := LTable + NativeInt(LPcln) + 2 * LPtr * I
      else
        LRecAt := LTable + 8 + LPtr + 2 * LPtr * I;
      if (LRecAt < 0) or (LRecAt + 2 * LPtr > Length(B)) then
        Break;
      LEntry := UPtr(B, LRecAt, LPtr);
      LRecord := UPtr(B, LRecAt + LPtr, LPtr);
      if LMagic = $FFFFFFFA then
        LRecAt := LTable + NativeInt(LPcln) + NativeInt(LRecord)
      else
        LRecAt := LTable + NativeInt(LRecord);
      if (LRecAt < 0) or (LRecAt + LPtr + 4 > Length(B)) then
        Break;
      LNameOff := U32(B, LRecAt + LPtr);
      if LMagic = $FFFFFFFA then
        LNameAt := LTable + NativeInt(LFuncNames) + NativeInt(LNameOff)
      else
        LNameAt := LTable + NativeInt(LNameOff);
      if LForeignBase <> 0 then
      begin
        if (LEntry < LForeignBase) or (LEntry - LForeignBase > High(Cardinal)) then
          Continue;
        LRVA := Cardinal(LEntry - LForeignBase);
      end
      else if not AImage.VAToRVA(LEntry, LRVA) then
        Continue;
    end;
    LName := CStringAt(B, LNameAt, 512);
    if LName = '' then
      Continue;
    AFunctions[N].RVA := LRVA;
    AFunctions[N].GoName := LName;
    AFunctions[N].Name := GoOutputName(LName);
    AFunctions[N].IsProgram := IsProgramPackage(GoPackageOf(LName), AModule);
    Inc(N);
  end;
  SetLength(AFunctions, N);
  Result := N > 0;
end;

end.
