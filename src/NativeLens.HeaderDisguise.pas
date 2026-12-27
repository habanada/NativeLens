// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HeaderDisguise;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Looks at the first bytes of a program file for signs that the header was made to look like something else, or to be run as code. Only bytes are read, nothing is run.
// Nothing about one family is built in; the checks are independent of each other:
//   1  the start is a magic number of another file type (PNG, GIF, JPEG, PDF, ZIP ...) with the first one or two bytes replaced by 'MZ' (the rest of the magic is kept)
//   2  a whole magic number of another type stands inside the DOS header (offset 2 to 59)
//   3  the file begins with a whole magic number of another type, and a program header (MZ, PE signature) follows later (a file that is an image and a program at once)
//   4  the bytes behind 'MZ' are machine code (loaders that jump into the header: call/pop, push/mov prologues)
//   5  the DOS header holds values that a linker does not write: the size of the header in paragraphs, filled reserved fields, the value of e_lfanew repeated
// A finding is a hint (legitimate packers and tiny test files do some of this), not a verdict.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THeaderDisguiseFinding = record
    Level: Integer;        // 1 note, 2 warning, 3 suspicious
    Text: string;
  end;

function FindHeaderDisguise(const ABytes: TBytes; const ASize: Int64): TArray<THeaderDisguiseFinding>;

implementation

type
  TMagic = record
    Name: string;
    Bytes: array[0..9] of Byte;
    Len: Integer;
  end;

const
  Magics: array[0..12] of TMagic = (
    (Name: 'PNG image'; Bytes: ($89, $50, $4E, $47, $0D, $0A, $1A, $0A, 0, 0); Len: 8),
    (Name: 'GIF image'; Bytes: ($47, $49, $46, $38, $39, $61, 0, 0, 0, 0); Len: 6),
    (Name: 'GIF image'; Bytes: ($47, $49, $46, $38, $37, $61, 0, 0, 0, 0); Len: 6),
    (Name: 'JPEG image'; Bytes: ($FF, $D8, $FF, $E0, 0, 0, 0, 0, 0, 0); Len: 4),
    (Name: 'PDF document'; Bytes: ($25, $50, $44, $46, $2D, 0, 0, 0, 0, 0); Len: 5),
    (Name: 'ZIP archive'; Bytes: ($50, $4B, $03, $04, 0, 0, 0, 0, 0, 0); Len: 4),
    (Name: 'RAR archive'; Bytes: ($52, $61, $72, $21, $1A, $07, 0, 0, 0, 0); Len: 6),
    (Name: '7-Zip archive'; Bytes: ($37, $7A, $BC, $AF, $27, $1C, 0, 0, 0, 0); Len: 6),
    (Name: 'ELF file'; Bytes: ($7F, $45, $4C, $46, 0, 0, 0, 0, 0, 0); Len: 4),
    (Name: 'Office (OLE) document'; Bytes: ($D0, $CF, $11, $E0, $A1, $B1, $1A, $E1, 0, 0); Len: 8),
    (Name: 'RIFF file'; Bytes: ($52, $49, $46, $46, 0, 0, 0, 0, 0, 0); Len: 4),
    (Name: 'TIFF image'; Bytes: ($49, $49, $2A, $00, 0, 0, 0, 0, 0, 0); Len: 4),
    (Name: 'GZIP file'; Bytes: ($1F, $8B, $08, 0, 0, 0, 0, 0, 0, 0); Len: 3));

function U16(const B: TBytes; const AOffset: Integer): Cardinal;
begin
  Result := B[AOffset] or (Cardinal(B[AOffset + 1]) shl 8);
end;

function U32(const B: TBytes; const AOffset: Integer): Cardinal;
begin
  Result := U16(B, AOffset) or (U16(B, AOffset + 2) shl 16);
end;

procedure Add(var AList: TArray<THeaderDisguiseFinding>; const ALevel: Integer; const AText: string);
begin
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)].Level := ALevel;
  AList[High(AList)].Text := AText;
end;

function MatchAt(const B: TBytes; const ASize: Int64; const AAt: Integer; const AMagic: TMagic; const AFrom: Integer): Boolean;
var
  I: Integer;
begin
  Result := AAt + AMagic.Len <= ASize;
  if not Result then
    Exit;
  for I := AFrom to AMagic.Len - 1 do
    if B[AAt + I] <> AMagic.Bytes[I] then
      Exit(False);
end;

// 'MZ' + 'PE' + 0 + 0 behind e_lfanew at AAt
function ProgramHeaderAt(const B: TBytes; const ASize: Int64; const AAt: Integer): Boolean;
var
  LNt: Int64;
begin
  Result := False;
  if (AAt + 64 > ASize) or (B[AAt] <> $4D) or (B[AAt + 1] <> $5A) then
    Exit;
  LNt := Int64(AAt) + U32(B, AAt + 60);
  Result := (U32(B, AAt + 60) >= 4) and (LNt + 4 <= ASize) and (B[LNt] = $50) and (B[LNt + 1] = $45) and (B[LNt + 2] = 0) and (B[LNt + 3] = 0);
end;

function FindHeaderDisguise(const ABytes: TBytes; const ASize: Int64): TArray<THeaderDisguiseFinding>;
var
  LMagic, LAt, I, LLimit: Integer;
  LStartsMz, LDone, LCparhdr, LCopy: Boolean;
  LNt: Cardinal;
  LOdd: string;
begin
  Result := nil;
  if (ASize < 64) or (Length(ABytes) < ASize) then
    Exit;
  LStartsMz := (ABytes[0] = $4D) and (ABytes[1] = $5A);
  LDone := False;
  if LStartsMz then
  begin
    // 1: the magic of another type with its first one or two bytes replaced by MZ
    for LMagic := 0 to High(Magics) do
    begin
      if Magics[LMagic].Len < 5 then
        Continue;
      if (not LDone) and MatchAt(ABytes, ASize, 0, Magics[LMagic], 2) and (Magics[LMagic].Bytes[0] <> $4D) then
      begin
          Add(Result, 3, 'Header disguise: the file starts with "MZ" followed by the rest of the magic number of a ' + Magics[LMagic].Name + ' (the first byte(s) of the magic were replaced by MZ); '
            + 'a tool that looks only at the first bytes sees an image or archive, a loader that puts MZ back sees a program');
          LDone := True;
        end;
    end;
    // 2: a whole magic of another type inside the DOS header
    if not LDone then
      for LMagic := 0 to High(Magics) do
        if Magics[LMagic].Len >= 4 then
          for LAt := 2 to 56 do
            if (not LDone) and MatchAt(ABytes, ASize, LAt, Magics[LMagic], 0) then
            begin
              Add(Result, 2, 'Header disguise: the magic number of a ' + Magics[LMagic].Name + ' stands inside the DOS header at offset ' + IntToStr(LAt));
              LDone := True;
            end;
    // 4: machine code behind MZ
    if ((ASize >= 8) and (ABytes[2] = $41) and (ABytes[3] = $52) and (ABytes[4] = $55) and (ABytes[5] = $48) and (ABytes[6] = $89) and (ABytes[7] = $E5)) then
      Add(Result, 3, 'Header start is code: "MZ" followed by the bytes of a prologue (push/mov frame) that a loader jumps into at offset 0 (reflective loaders do this)')
    else if (ABytes[2] = $E8) and (U32(ABytes, 3) = 0) then
      Add(Result, 3, 'Header start is code: "MZ" followed by a call to the next instruction (the way a loader finds its own address)')
    else if (ABytes[2] = $52) and (ABytes[3] = $45) then
      Add(Result, 2, 'Header start is code: "MZ" followed by "RE" (pop/push), the start of a 32-bit bootstrap that some loaders write into the header');
  end
  else
  begin
    // 3: a whole magic of another type at 0, a program header later
    for LMagic := 0 to High(Magics) do
      if (not LDone) and MatchAt(ABytes, ASize, 0, Magics[LMagic], 0) then
      begin
        LLimit := Integer(ASize - 64);
        if LLimit > 65536 then
          LLimit := 65536;
        for I := 1 to LLimit do
          if (not LDone) and ProgramHeaderAt(ABytes, ASize, I) then
          begin
            Add(Result, 3, 'Header disguise: the file starts as a ' + Magics[LMagic].Name + ' but a program (MZ and PE signature) begins at offset ' + IntToStr(I) + ': it is an image or archive and a program at once');
            LDone := True;
          end;
      end;
  end;
  // 5: values of the DOS header that a linker does not write (only for a file that starts with MZ and has a program header)
  if LStartsMz and ProgramHeaderAt(ABytes, ASize, 0) then
  begin
    LNt := U32(ABytes, 60);
    LOdd := '';
    LCparhdr := U16(ABytes, 8) <> 4;
    LCopy := False;
    if LCparhdr then
      LOdd := LOdd + 'e_cparhdr (offset 8) is 0x' + IntToHex(U16(ABytes, 8), 1) + ' where linkers write 4; ';
    for I := 28 to 59 do
      if ABytes[I] <> 0 then
      begin
        LOdd := LOdd + 'the reserved fields (offset 28 to 59) are not zero; ';
        Break;
      end;
    if LNt >= 128 then
      for I := 1 to 14 do
        if (I * 4 <> 60) and (U32(ABytes, I * 4) = LNt) then
        begin
          LOdd := LOdd + 'the value of e_lfanew (0x' + IntToHex(LNt, 1) + ') is repeated at offset ' + IntToStr(I * 4) + '; ';
          LCopy := True;
          Break;
        end;
    // one odd value alone is common (tiny programs, hand-made headers); the header size and the copy of e_lfanew together are the mark of a header that was written for a loader
    if LCopy and LCparhdr then
      Add(Result, 1, 'DOS header values that a linker does not write: ' + Copy(LOdd, 1, Length(LOdd) - 2));
  end;
end;

end.
