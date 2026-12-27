// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.RustNames;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Names for the routines of a Rust program from the places where they can panic.
//
// A program that can panic (an index out of range, an unwrap, an overflow, an assert) carries for every such place a record of the compiler, std::panic::Location: the address of the
// name of the source file with its length, the line and the column (24 bytes on 64 bit, 16 on 32 bit). The routine that panics loads the address of that record just before it
// calls the code that panics. So the routine tells in which file and at which line of the source it stands, as far as it has such a place:
//   * code of the program itself:   the file as it was given to the compiler (src\main.rs, src\net\client.rs)  ->  main.L12   net.client.L88
//   * code of the library:          /rustc/<commit>/library/<crate>/src/<path>.rs                              ->  std.sync.once.L55   core.slice.index.L210
//   * code of other crates:         ...\.cargo\registry\src\<index>\<crate>-<version>\src\<path>.rs            ->  <crate>_<version>.<path>.L<line>
// The name is the smallest line of the places in the routine. It is a place in the source, not the name of the function: a routine without a place of panic gets no name, and a
// function that is long can have places far apart. Nothing is run; only the bytes of the routine and of the records are read.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image;

type
  TRustPlace = record
    Found: Boolean;
    Name: string;        // main.L12, std.sync.once.L55
    File_: string;       // the file as the compiler had it
    Line: Cardinal;
    Own: Boolean;        // not the library and not a crate from the registry
    Places: Integer;     // how many different places the routine has
  end;

// The place of the routine at AStart (RVA) that ends before AEnd (RVA): the places of panic that it loads. Found is False when there is none.
function RustPlaceOfRoutine(AImage: TDelphiImage; const AStart, AEnd: Cardinal): TRustPlace;

// A name for a path of a source file ("src\net\client.rs" -> "net::client", the library and registry forms see above); '' for something that is not a path of a .rs file
function RustModuleOfPath(const APath: string; out AOwn: Boolean): string;

implementation

const
  MaxRoutineBytes = 65536;

function Read32(AImage: TDelphiImage; const AOffset: Int64): Cardinal;
begin
  Result := Cardinal(AImage.Bytes[AOffset]) or (Cardinal(AImage.Bytes[AOffset + 1]) shl 8) or (Cardinal(AImage.Bytes[AOffset + 2]) shl 16) or (Cardinal(AImage.Bytes[AOffset + 3]) shl 24);
end;

function Read64(AImage: TDelphiImage; const AOffset: Int64): UInt64;
begin
  Result := UInt64(Read32(AImage, AOffset)) or (UInt64(Read32(AImage, AOffset + 4)) shl 32);
end;

// the file offset of a virtual address inside the image, -1 if it is not in the image (and not in code)
function DataOffset(AImage: TDelphiImage; const AVa: UInt64; out ARva: Cardinal): Int64;
var
  LSpan: TDelphiSpan;
begin
  Result := -1;
  ARva := 0;
  if AVa < AImage.ImageBase then
    Exit;
  if AVa - AImage.ImageBase > $7FFFFFFF then
    Exit;
  ARva := Cardinal(AVa - AImage.ImageBase);
  if AImage.IsCode(ARva) then
    Exit;
  if not AImage.Map(ARva, 4, LSpan) then
    Exit;
  Result := LSpan.Offset;
end;

function ReplaceBackslash(const AText: string): string;
var
  I: Integer;
begin
  Result := AText;
  for I := 1 to Length(Result) do
    if Result[I] = Char(92) then
      Result[I] := '/';
end;

function RustModuleOfPath(const APath: string; out AOwn: Boolean): string;
var
  LPath, LRest, LCrate: string;
  P, Q: Integer;
  LParts: TArray<string>;
  I, LStart: Integer;
begin
  Result := '';
  AOwn := False;
  LPath := ReplaceBackslash(APath);
  if (Length(LPath) < 4) or (LowerCase(Copy(LPath, Length(LPath) - 2, 3)) <> '.rs') then
    Exit;
  LPath := Copy(LPath, 1, Length(LPath) - 3);
  // the library of Rust: /rustc/<commit>/library/<crate>/src/<path>
  P := Pos('/rustc/', LPath);
  if P > 0 then
  begin
    LRest := Copy(LPath, P + 7, MaxInt);
    Q := Pos('/', LRest);
    if Q = 0 then
      Exit;
    LRest := Copy(LRest, Q + 1, MaxInt);
    if Copy(LRest, 1, 8) = 'library/' then
      LRest := Copy(LRest, 9, MaxInt);
    Q := Pos('/', LRest);
    if Q = 0 then
      Exit;
    LCrate := Copy(LRest, 1, Q - 1);
    LRest := Copy(LRest, Q + 1, MaxInt);
    if Copy(LRest, 1, 4) = 'src/' then
      LRest := Copy(LRest, 5, MaxInt);
    Result := LCrate + '::' + StringReplace(LRest, '/', '::', [rfReplaceAll]);
    Exit;
  end;
  // a crate of the registry: .../registry/src/<index>/<crate>-<version>/src/<path>, and the form that the std of Rust has for the crates it uses: .../registry/<index>/<crate>-<version>/src/<path>
  P := Pos('/registry/', LPath);
  if P > 0 then
  begin
    LRest := Copy(LPath, P + 10, MaxInt);
    if Copy(LRest, 1, 4) = 'src/' then
      LRest := Copy(LRest, 5, MaxInt);
    Q := Pos('/', LRest);
    if Q = 0 then
      Exit;
    LRest := Copy(LRest, Q + 1, MaxInt);
    Q := Pos('/', LRest);
    if Q = 0 then
      Exit;
    LCrate := Copy(LRest, 1, Q - 1);
    LRest := Copy(LRest, Q + 1, MaxInt);
    if Copy(LRest, 1, 4) = 'src/' then
      LRest := Copy(LRest, 5, MaxInt);
    Result := LCrate + '::' + StringReplace(LRest, '/', '::', [rfReplaceAll]);
    Exit;
  end;
  // the program itself: the part after the last "src/", else the name of the file
  AOwn := True;
  LParts := nil;
  LStart := 1;
  for I := 1 to Length(LPath) + 1 do
    if (I > Length(LPath)) or (LPath[I] = '/') then
    begin
      SetLength(LParts, Length(LParts) + 1);
      LParts[High(LParts)] := Copy(LPath, LStart, I - LStart);
      LStart := I + 1;
    end;
  LStart := 0;
  for I := High(LParts) downto 0 do
    if LParts[I] = 'src' then
    begin
      LStart := I + 1;
      Break;
    end;
  if (LStart = 0) or (LStart > High(LParts)) then
    LStart := High(LParts);
  for I := LStart to High(LParts) do
  begin
    if Result <> '' then
      Result := Result + '::';
    Result := Result + LParts[I];
  end;
end;

// the name of a routine as a name of the pseudo-Pascal (letters, digits, _ and . only): net::client, 88 -> net.client.L88
function NameOf(const AModule: string; const ALine: Cardinal): string;
var
  I: Integer;
begin
  Result := StringReplace(AModule, '::', '.', [rfReplaceAll]);
  for I := 1 to Length(Result) do
    if not CharInSet(Result[I], ['A'..'Z', 'a'..'z', '0'..'9', '_', '.']) then
      Result[I] := '_';
  Result := Result + '.L' + IntToStr(ALine);
end;

// a record of a place at AVa: the address and length of the name of the file, the line and the column
function ReadPlace(AImage: TDelphiImage; const AVa: UInt64; const AIs64: Boolean; out APath: string; out ALine: Cardinal): Boolean;
var
  LOffset, LNameOffset: Int64;
  LRva: Cardinal;
  LPointer, LLength: UInt64;
  LColumn: Cardinal;
  I: Integer;
  C: Byte;
begin
  Result := False;
  APath := '';
  ALine := 0;
  LOffset := DataOffset(AImage, AVa, LRva);
  if (LOffset < 0) then
    Exit;
  if AIs64 then
  begin
    if LOffset + 24 > Length(AImage.Bytes) then
      Exit;
    LPointer := Read64(AImage, LOffset);
    LLength := Read64(AImage, LOffset + 8);
    ALine := Read32(AImage, LOffset + 16);
    LColumn := Read32(AImage, LOffset + 20);
  end
  else
  begin
    if LOffset + 16 > Length(AImage.Bytes) then
      Exit;
    LPointer := Read32(AImage, LOffset);
    LLength := Read32(AImage, LOffset + 4);
    ALine := Read32(AImage, LOffset + 8);
    LColumn := Read32(AImage, LOffset + 12);
  end;
  if (LLength < 4) or (LLength > 300) or (ALine = 0) or (ALine > 5000000) or (LColumn = 0) or (LColumn > 2000) then
    Exit;
  LNameOffset := DataOffset(AImage, LPointer, LRva);
  if (LNameOffset < 0) or (LNameOffset + Int64(LLength) > Length(AImage.Bytes)) then
    Exit;
  for I := 0 to Integer(LLength) - 1 do
  begin
    C := AImage.Bytes[LNameOffset + I];
    if (C < 32) or (C > 126) then
      Exit;
    APath := APath + Char(C);
  end;
  Result := LowerCase(Copy(APath, Length(APath) - 2, 3)) = '.rs';
end;

function RustPlaceOfRoutine(AImage: TDelphiImage; const AStart, AEnd: Cardinal): TRustPlace;
var
  LSpan: TDelphiSpan;
  LIs64: Boolean;
  LFrom, LTo, Q: Int64;
  LVa, LTarget: UInt64;
  LPath, LModule: string;
  LLine: Cardinal;
  LOwn: Boolean;
  LBestOwn: Boolean;
  LBestLine: Cardinal;
  LSeen: array of UInt64;

  procedure Consider(const ATarget: UInt64);
  var
    K: Integer;
  begin
    for K := 0 to High(LSeen) do
      if LSeen[K] = ATarget then
        Exit;
    SetLength(LSeen, Length(LSeen) + 1);
    LSeen[High(LSeen)] := ATarget;
    if not ReadPlace(AImage, ATarget, LIs64, LPath, LLine) then
      Exit;
    LModule := RustModuleOfPath(LPath, LOwn);
    if LModule = '' then
      Exit;
    Inc(Result.Places);
    // the program itself first; then the smallest line of the same kind
    if (not Result.Found) or (LOwn and not LBestOwn) or ((LOwn = LBestOwn) and (LLine < LBestLine)) then
    begin
      Result.Found := True;
      LBestOwn := LOwn;
      LBestLine := LLine;
      Result.Name := NameOf(LModule, LLine);
      Result.File_ := LPath;
      Result.Line := LLine;
      Result.Own := LOwn;
    end;
  end;

begin
  Result := Default(TRustPlace);
  LBestOwn := False;
  LBestLine := 0;
  LSeen := nil;
  if (AImage = nil) or (AEnd <= AStart) or not AImage.Map(AStart, 1, LSpan) then
    Exit;
  LIs64 := AImage.Width = 8;
  LFrom := LSpan.Offset;
  LTo := LFrom + (AEnd - AStart);
  if LTo - LFrom > MaxRoutineBytes then
    LTo := LFrom + MaxRoutineBytes;
  if LTo > Length(AImage.Bytes) then
    LTo := Length(AImage.Bytes);
  Q := LFrom;
  while Q + 5 <= LTo do
  begin
    LVa := AImage.ImageBase + AStart + UInt64(Q - LFrom);
    if LIs64 then
    begin
      // lea reg, [rip + disp32]: REX.W (48 or 4C), 8D, a modrm byte with mod 00 and r/m 101
      if (Q + 7 <= LTo) and ((AImage.Bytes[Q] = $48) or (AImage.Bytes[Q] = $4C)) and (AImage.Bytes[Q + 1] = $8D) and ((AImage.Bytes[Q + 2] and $C7) = $05) then
        Consider(UInt64(Int64(LVa) + 7 + Integer(Read32(AImage, Q + 3))));
    end
    else
    begin
      // push imm32, mov reg, imm32, lea reg, [imm32]
      if (AImage.Bytes[Q] = $68) or ((AImage.Bytes[Q] >= $B8) and (AImage.Bytes[Q] <= $BF)) then
        Consider(Read32(AImage, Q + 1))
      else if (AImage.Bytes[Q] = $8D) and ((AImage.Bytes[Q + 1] and $C7) = $05) then
        Consider(Read32(AImage, Q + 2));
    end;
    Inc(Q);
  end;
end;

end.
