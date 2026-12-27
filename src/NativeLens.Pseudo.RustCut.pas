// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.RustCut;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Where the code of the program ends in a Rust program (PE, linked by MSVC).
//
// The linker puts the code of the crate first in the code section; behind it come the standard library (std, core, alloc, ...) and the C run time. The code of the crate ends with the
// object of the allocator shims that rustc makes for every program: __rust_alloc, __rust_dealloc, __rust_realloc (each a jump into std, in a slot of 16 bytes filled up with CC) and one
// or two more tiny routines. So the end is the end of the first run of at least three such slots in the code section.
//
// Measured with the linker MAPs of own builds (rustc 1.100, x64): in 11 builds (release and debug, 9 programs) the end is exactly the address of the first symbol of the standard library;
// 661 symbols of the crate lie in front of it, 25 behind it (the linker folded them into identical code of the library), no symbol of the library lies in front of it. Builds
// with LTO (opt-level z, lto=fat) put the crate and the library in one object: no end is found there (0), and nothing is cut.
// Not measured: 32 bit programs (the shims are the same jumps; no target installed).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Image, NativeLens.Pseudo.RustNames;

// True when the file is a Rust program (the paths of the standard library or the text of the backtrace switch are in it)
function LooksLikeRust(AImage: TDelphiImage): Boolean;

// The RVA where the code of the crate ends (the first routine of the library), 0 if the file is not a Rust program or the end cannot be found
function RustProgramEnd(AImage: TDelphiImage): Cardinal;

// The RVA where the standard library starts at the end of the code, for the builds where RustProgramEnd finds no allocator shims (GNU / MinGW, 32 bit): the linker puts the objects of the
// crate first and the standard library (with the crates it needs, gimli, addr2line ...) last. The routines that hold a place of panic in `library\...` are told by the paths; the
// start is the first of them that begins a dense run (10 of them within 192 KB; single ones in front of it are generic code of the standard library that the crate instantiated).
// AStarts: the routine starts (sorted). 0 if there are fewer than 20 such routines or the start would be in the first fifth of the code.
function RustLibraryTailStart(AImage: TDelphiImage; const AStarts: TArray<Cardinal>): Cardinal;

implementation

function ContainsText(const ABytes: TBytes; const AText: AnsiString): Boolean;
var
  I, J, LLast: Integer;
begin
  Result := False;
  if (Length(ABytes) = 0) or (Length(AText) = 0) then
    Exit;
  LLast := Length(ABytes) - Length(AText);
  I := 0;
  while I <= LLast do
  begin
    if ABytes[I] = Ord(AText[1]) then
    begin
      J := 1;
      while (J < Length(AText)) and (ABytes[I + J] = Ord(AText[J + 1])) do
        Inc(J);
      if J = Length(AText) then
        Exit(True);
    end;
    Inc(I);
  end;
end;

// a slot of 16 bytes that holds one jump (E9 rel32), or one return, and is filled up with CC
function IsShimSlot(const ABytes: TBytes; AAt: Integer; out AIsJump: Boolean): Boolean;
var
  I, LFrom: Integer;
begin
  Result := False;
  AIsJump := False;
  if (AAt < 0) or (AAt + 16 > Length(ABytes)) then
    Exit;
  if ABytes[AAt] = $E9 then
  begin
    AIsJump := True;
    LFrom := 5;
  end
  else if ABytes[AAt] = $C3 then
    LFrom := 1
  else if (ABytes[AAt] in [$31, $33]) and (ABytes[AAt + 2] = $C3) then
    LFrom := 3
  else
    Exit;
  for I := LFrom to 15 do
    if ABytes[AAt + I] <> $CC then
      Exit;
  Result := True;
end;

function LooksLikeRust(AImage: TDelphiImage): Boolean;
begin
  Result := (AImage <> nil) and (AImage.Container = dcPE) and (ContainsText(AImage.Bytes, '/rustc/') or ContainsText(AImage.Bytes, 'RUST_BACKTRACE'));
end;

function RustProgramEnd(AImage: TDelphiImage): Cardinal;
var
  I, LAt, LEnd, K: Integer;
  LSection: TDelphiSection;
  LJump1, LJump2, LJump3, LJump: Boolean;
begin
  Result := 0;
  if (AImage = nil) or (AImage.Container <> dcPE) then
    Exit;
  // a Rust program: the paths of the standard library or the text of the backtrace switch (the same evidence as NativeLens.PeKind)
  if not LooksLikeRust(AImage) then
    Exit;
  // the first section with code
  for I := 0 to AImage.SectionCount - 1 do
  begin
    LSection := AImage.Sections[I];
    if not AImage.IsCode(LSection.RVA) then
      Continue;
    LAt := Integer(LSection.Raw.Offset);
    LEnd := LAt + Integer(LSection.Raw.Size);
    if LEnd > Length(AImage.Bytes) then
      LEnd := Length(AImage.Bytes);
    // slots are 16 bytes from the start of the section; the allocator shims are three jumps in a row
    while LAt + 48 <= LEnd do
    begin
      if IsShimSlot(AImage.Bytes, LAt, LJump1) and LJump1 and IsShimSlot(AImage.Bytes, LAt + 16, LJump2) and LJump2 and
        IsShimSlot(AImage.Bytes, LAt + 32, LJump3) and LJump3 then
      begin
        K := 3;
        while (LAt + 16 * (K + 1) <= LEnd) and IsShimSlot(AImage.Bytes, LAt + 16 * K, LJump) do
          Inc(K);
        Exit(Cardinal(LSection.RVA + UInt64(LAt - Integer(LSection.Raw.Offset)) + UInt64(16 * K)));
      end;
      Inc(LAt, 16);
    end;
    Exit;
  end;
end;

function RustLibraryTailStart(AImage: TDelphiImage; const AStarts: TArray<Cardinal>): Cardinal;
const
  RunLength = 10;
  RunSpan = 192 * 1024;
var
  LPlace: TRustPlace;
  LEnd, LFirst, LLast: Cardinal;
  I, N: Integer;
  LStd: TArray<Cardinal>;
  LPath: string;
begin
  Result := 0;
  if (AImage = nil) or (AImage.Container <> dcPE) or (Length(AStarts) < 100) then
    Exit;
  SetLength(LStd, 0);
  for I := 0 to High(AStarts) - 1 do
  begin
    LEnd := AStarts[I + 1];
    if (LEnd <= AStarts[I]) or (LEnd - AStarts[I] > 65536) then
      Continue;
    LPlace := RustPlaceOfRoutine(AImage, AStarts[I], LEnd);
    if not LPlace.Found then
      Continue;
    LPath := StringReplace(LPlace.File_, chr(92), '/', [rfReplaceAll]);
    if Pos('/library/', '/' + LPath) = 0 then
      Continue;
    SetLength(LStd, Length(LStd) + 1);
    LStd[High(LStd)] := AStarts[I];
  end;
  N := Length(LStd);
  if N < 20 then
    Exit;
  // the first start that begins a dense run
  for I := 0 to N - RunLength do
    if LStd[I + RunLength - 1] - LStd[I] <= RunSpan then
    begin
      Result := LStd[I];
      Break;
    end;
  // not in the first fifth of the code (the start code of the run time library and the crate lie in front of it)
  LFirst := AStarts[0];
  LLast := AStarts[High(AStarts)];
  if (Result <> 0) and (Result < LFirst + (LLast - LFirst) div 5) then
    Result := 0;
end;

end.
