// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexText;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// What kind of text do bytes hold? For the text viewer of the hex editor (and Auto, the DLL): a byte order mark, UTF-16 by the zero bytes, UTF-8 by its rules, plain ASCII, else the
// Windows code page 1252; bytes that are no text at all are told as such. No window code.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  TextBinary = 'binary (no text)';
  TextAscii = 'ASCII';
  TextUtf8 = 'UTF-8';
  TextUtf16Le = 'UTF-16 LE';
  TextUtf16Be = 'UTF-16 BE';
  TextAnsi = 'Windows-1252';

// the name of the encoding that fits the first 4096 bytes best (one of the constants above); AHasBom: the bytes start with a byte order mark
function DetectTextEncoding(const AData: TBytes; out AHasBom: Boolean): string;

implementation

function DetectTextEncoding(const AData: TBytes; out AHasBom: Boolean): string;
var
  N, I, LControl, LZeroEven, LZeroOdd, LHigh, LMulti, LNeed: Integer;
  LBad: Boolean;
begin
  AHasBom := False;
  N := Length(AData);
  if N > 4096 then
    N := 4096;
  if N = 0 then
    Exit(TextBinary);
  if (N >= 3) and (AData[0] = $EF) and (AData[1] = $BB) and (AData[2] = $BF) then
  begin
    AHasBom := True;
    Exit(TextUtf8);
  end;
  if (N >= 2) and (AData[0] = $FF) and (AData[1] = $FE) then
  begin
    AHasBom := True;
    Exit(TextUtf16Le);
  end;
  if (N >= 2) and (AData[0] = $FE) and (AData[1] = $FF) then
  begin
    AHasBom := True;
    Exit(TextUtf16Be);
  end;
  LZeroEven := 0;
  LZeroOdd := 0;
  LControl := 0;
  LHigh := 0;
  for I := 0 to N - 1 do
  begin
    if AData[I] = 0 then
    begin
      if I mod 2 = 0 then
        Inc(LZeroEven)
      else
        Inc(LZeroOdd);
    end
    else if ((AData[I] < 9) or ((AData[I] > 13) and (AData[I] < 32))) then
      Inc(LControl)
    else if AData[I] >= $80 then
      Inc(LHigh);
  end;
  // UTF-16: the high bytes of the letters are zero, every second byte
  if (N >= 8) and (LZeroOdd * 100 >= (N div 2) * 30) and (LZeroEven * 100 < (N div 2) * 5) and (LControl * 100 < N * 5) then
    Exit(TextUtf16Le);
  if (N >= 8) and (LZeroEven * 100 >= (N div 2) * 30) and (LZeroOdd * 100 < (N div 2) * 5) and (LControl * 100 < N * 5) then
    Exit(TextUtf16Be);
  // other bytes of 0 or control characters: no text
  if (LZeroEven + LZeroOdd + LControl) * 100 > N * 5 then
    Exit(TextBinary);
  if LHigh = 0 then
    Exit(TextAscii);
  // UTF-8 when every byte of 80 and more belongs to a sequence of the rules (a sequence cut at the end of the 4096 bytes is allowed)
  LBad := False;
  LMulti := 0;
  I := 0;
  while (I < N) and not LBad do
  begin
    if AData[I] < $80 then
      Inc(I)
    else
    begin
      if (AData[I] and $E0) = $C0 then
        LNeed := 1
      else if (AData[I] and $F0) = $E0 then
        LNeed := 2
      else if (AData[I] and $F8) = $F0 then
        LNeed := 3
      else
      begin
        LBad := True;
        Break;
      end;
      if I + LNeed >= N + 0 then
      begin
        // cut by the end of the sample: fine when the bytes so far fit
        Inc(I, LNeed + 1);
        Break;
      end;
      while LNeed > 0 do
      begin
        Inc(I);
        if (AData[I] and $C0) <> $80 then
        begin
          LBad := True;
          Break;
        end;
        Dec(LNeed);
      end;
      Inc(I);
      Inc(LMulti);
    end;
  end;
  if not LBad and (LMulti > 0) then
    Result := TextUtf8
  else
    Result := TextAnsi;
end;

end.
