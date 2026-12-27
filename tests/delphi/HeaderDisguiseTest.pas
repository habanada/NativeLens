// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HeaderDisguiseTest;
{$MODE DELPHIUNICODE}
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform -Fu../../src/pe HeaderDisguiseTest.pas      Run: HeaderDisguiseTest [file ...]
uses SysUtils, Classes, NativeLens.HeaderDisguise;
var
  Fail: Integer;

function MakePe(AFirst: TBytes): TBytes;
var I: Integer;
begin
  SetLength(Result, 512);
  FillChar(Result[0], 512, 0);
  Result[0] := $4D; Result[1] := $5A; Result[8] := 4;
  PCardinal(@Result[60])^ := $80;
  Result[$80] := $50; Result[$81] := $45;
  for I := 0 to High(AFirst) do Result[I] := AFirst[I];
end;

procedure Check(const AName: string; const B: TBytes; AWantLevel: Integer);
var R: TArray<THeaderDisguiseFinding>; I, Best: Integer;
begin
  R := FindHeaderDisguise(B, Length(B));
  Best := 0;
  for I := 0 to High(R) do if R[I].Level > Best then Best := R[I].Level;
  if Best <> AWantLevel then begin Inc(Fail); WriteLn('FAIL ', AName, ' level ', Best, ' want ', AWantLevel); end
  else WriteLn('ok   ', AName, ' (', Length(R), ' finding(s))');
end;

var
  B: TBytes;
  I, J: Integer;
  F: TFileStream;
  R: TArray<THeaderDisguiseFinding>;
begin
  Check('clean', MakePe(nil), 0);
  Check('png tail', MakePe(TBytes.Create($4D, $5A, $4E, $47, $0D, $0A, $1A, $0A)), 3);
  Check('mzarush', MakePe(TBytes.Create($4D, $5A, $41, $52, $55, $48, $89, $E5)), 3);
  Check('call', MakePe(TBytes.Create($4D, $5A, $E8, 0, 0, 0, 0, $5B)), 3);
  B := MakePe(nil); B[8] := $18; B[9] := 1; PCardinal(@B[60])^ := $118; SetLength(B, 800); B[$118] := $50; B[$119] := $45;
  Check('odd dos header', B, 1);
  B := MakePe(nil); B[20] := $47; B[21] := $49; B[22] := $46; B[23] := $38; B[24] := $39; B[25] := $61;
  Check('gif inside dos header', B, 2);
  SetLength(B, 1024); FillChar(B[0], 1024, 0);
  B[0] := $89; B[1] := $50; B[2] := $4E; B[3] := $47; B[4] := $0D; B[5] := $0A; B[6] := $1A; B[7] := $0A;
  B[100] := $4D; B[101] := $5A; PCardinal(@B[160])^ := $80; B[100 + $80] := $50; B[100 + $81] := $45;
  Check('png then pe', B, 3);
  SetLength(B, 1024); FillChar(B[0], 1024, 0); B[0] := $89; B[1] := $50; B[2] := $4E; B[3] := $47; B[4] := $0D; B[5] := $0A; B[6] := $1A; B[7] := $0A;
  Check('plain png', B, 0);
  for J := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(J), fmOpenRead or fmShareDenyNone);
    try
      SetLength(B, F.Size); if F.Size > 0 then F.ReadBuffer(B[0], F.Size);
    finally F.Free; end;
    R := FindHeaderDisguise(B, Length(B));
    WriteLn(ParamStr(J), ': ', Length(R), ' finding(s)');
    for I := 0 to High(R) do WriteLn('  [', R[I].Level, '] ', R[I].Text);
  end;
  if Fail > 0 then Halt(1);
end.
