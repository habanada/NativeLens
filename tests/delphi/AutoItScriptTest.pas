// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program AutoItScriptTest;
{$MODE DELPHIUNICODE}
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform -Fu../../src/pe AutoItScriptTest.pas      Run: AutoItScriptTest <script.au3> [out.au3]
uses SysUtils, Classes, NativeLens.AutoItScript, NativeLens.Hypotheses;
var
  S: TStringList;
  R: TAutoItScriptReading;
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
  F: TFileStream;
  B, B2: TBytes;
begin
  S := TStringList.Create;
  S.LoadFromFile(ParamStr(1), TEncoding.UTF8);
  R := ReadAutoItScript(S.Text);
  WriteLn('function ', R.FunctionName, ' key ', R.Key, ' step ', R.Step, ' replaced ', R.Replaced);
  WriteLn('loader: ', R.ShellcodeLoader, ' | aliased ', R.Aliased, ' | hidden: ', R.Hidden);
  E := THypothesisEngine.Create;
  if R.FunctionName <> '' then
    AddObfuscationFact(E, 'The script decrypts its own texts', 'f', 2);
  if R.ShellcodeLoader <> '' then
    AddScriptShellcodeFact(E, R.ShellcodeLoader);
  if ParamCount > 2 then
    AddObfuscationFact(E, '.NET code scrambled on purpose: flattening', 'net', 2);
  H := E.Evaluate;
  for I := 0 to High(H) do
    WriteLn(H[I].Id, ' ', ConfidenceName(H[I].Confidence), ' ', H[I].Score);
  if ParamCount > 3 then
  begin
    F := TFileStream.Create(ParamStr(4), fmOpenRead);
    SetLength(B, F.Size);
    F.ReadBuffer(B[0], F.Size);
    F.Free;
    WriteLn('file ', ParamStr(4), ': ', DecryptAutoItFile(B, R.Key, R.Step, B2), ' ', Length(B2), ' ', IntToHex(B2[0],2), IntToHex(B2[1],2));
  end;
  if ParamCount > 1 then
  begin
    S.Text := R.Decoded;
    S.SaveToFile(ParamStr(2), TEncoding.UTF8);
  end;
end.
