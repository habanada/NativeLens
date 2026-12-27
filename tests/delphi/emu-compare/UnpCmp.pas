// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Corpus compare tool of the two interpreters: UnpCmp <file> prints one line  name|x64|ok|stop#|stop text|steps|oep|image bytes|image FNV|imports|note.
// Nothing of the file runs on the processor (the interpreters read the bytes). Build basic: fpc ... UnpCmp.pas; advanced: add -dADV. See run_cmp.sh.
program UnpCmp;
{$MODE DELPHIUNICODE}
{$IFDEF ADV}
uses SysUtils, Classes, NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;
{$ELSE}
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Emu.X64;
{$ENDIF}

function LoadBytes(const P: string): TBytes;
var S: TFileStream;
begin
  Result := nil;
  S := TFileStream.Create(P, fmOpenRead or fmShareDenyNone);
  try SetLength(Result, S.Size); if S.Size > 0 then S.ReadBuffer(Result[0], S.Size); finally S.Free; end;
end;

function Hash(const B: TBytes): Cardinal;
var I: Integer; H: Cardinal;
begin
  H := 2166136261;
  for I := 0 to High(B) do H := (H xor B[I]) * 16777619;
  Result := H;
end;

function LE16(const B: TBytes; O: Integer): Cardinal; begin Result := B[O] or (B[O+1] shl 8); end;
function LE32(const B: TBytes; O: Integer): Cardinal; begin Result := LE16(B,O) or (LE16(B,O+2) shl 16); end;

var
  F: TBytes; R: TEmuResult; L: TEmuLimits; Ok, X64: Boolean; Nt: Integer; Note: string;
begin
  L := EmuDefaultLimits;
  L.MaxSteps := 250000000; L.MaxMilliseconds := 20000;   // the defaults of the product (EmuSettings)
  F := LoadBytes(ParamStr(1));
  Ok := False; X64 := False;
  try
    if (Length(F) > $40) then
    begin
      Nt := Integer(LE32(F, $3C));
      if (Nt > 0) and (Nt + 6 < Length(F)) then X64 := LE16(F, Nt + 4) = $8664;
    end;
    if X64 then Ok := Emu64Unpack(F, L, R) else Ok := EmuUnpack(F, L, R);
    Note := R.Note;
    Note := StringReplace(StringReplace(Note, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
    WriteLn(ExtractFileName(ParamStr(1)), '|', X64, '|', Ok, '|', Ord(R.Stop), '|', EmuStopText(R.Stop), '|', R.Steps, '|', IntToHex(R.OepRVA, 1), '|', Length(R.Image), '|', IntToHex(Hash(R.Image), 8), '|', Length(R.Imports), '|', Copy(Note, 1, 160));
  except
    on E: Exception do WriteLn(ExtractFileName(ParamStr(1)), '|', X64, '|EXC|', E.ClassName, ': ', Copy(E.Message, 1, 120));
  end;
end.
