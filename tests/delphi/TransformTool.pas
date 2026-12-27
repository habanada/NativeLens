// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TransformTool;

// TransformTool <hex input | @file> <chain>: the result of a transformation chain as hex text (or ERROR: reason). With @file the input is the content of the file.
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform TransformTool.pas
{$mode delphiunicode}
uses SysUtils, Classes, NativeLens.Transform;
var
  LIn, LOut: TBytes;
  LStream: TFileStream;
  LSteps: TTransformSteps;
  LErr, LLog: string;
  I: Integer;
  S: string;
begin
  if Copy(ParamStr(1), 1, 1) = '@' then
  begin
    LStream := TFileStream.Create(Copy(ParamStr(1), 2, MaxInt), fmOpenRead or fmShareDenyNone);
    try
      SetLength(LIn, LStream.Size);
      if Length(LIn) > 0 then
        LStream.ReadBuffer(LIn[0], Length(LIn));
    finally
      LStream.Free;
    end;
  end
  else if not BytesOfHexText(ParamStr(1), LIn) then
    SetLength(LIn, 0);
  if not ParseTransformChain(ParamStr(2), LSteps, LErr) then begin WriteLn('ERROR: ', LErr); Halt(1); end;
  if not ApplyTransformChain(LIn, LSteps, LOut, LErr, LLog) then begin WriteLn('ERROR: ', LErr); Halt(1); end;
  S := '';
  for I := 0 to High(LOut) do S := S + LowerCase(IntToHex(LOut[I], 2));
  WriteLn(S);
  if Pos('(', LLog) > 0 then WriteLn(StringReplace(Trim(LLog), sLineBreak, ' | ', [rfReplaceAll]));
end.
