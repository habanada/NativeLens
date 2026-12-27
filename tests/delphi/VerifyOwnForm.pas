// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program VerifyOwnForm;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.Image, NativeLens.Delphi.Binary;

var
  Input: TFileStream;
  Bytes: TBytes;
  Analysis: TDelphiAnalysis;
  Event: TDelphiEffectiveEvent;
  Path: TArray<string>;
  I, Found: Integer;
begin
  if ParamCount < 5 then Halt(2);
  Input := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try
    SetLength(Bytes, Input.Size);
    if Length(Bytes) > 0 then Input.ReadBuffer(Bytes[0], Length(Bytes));
  finally
    Input.Free;
  end;
  Analysis := AnalyzeDelphi(Bytes);
  Found := -1;
  for I := 0 to High(Analysis.Forms) do
    if SameDelphiName(DelphiName(Bytes, Analysis.Forms[I].Form.Nodes[0].Name), ParamStr(2)) then
    begin
      if Found >= 0 then raise Exception.Create('Ambiguous root form');
      Found := I;
    end;
  if Found < 0 then raise Exception.Create('Missing root form');
  SetLength(Path, ParamCount - 5);
  for I := 0 to High(Path) do Path[I] := ParamStr(6 + I);
  Event := LookupDelphiFormEvent(Bytes, Analysis, Found, Path, ParamStr(3));
  if (Event.State <> elAssigned) or (Event.EffectiveBinding.State <> bsResolved) or
    not SameDelphiName(Event.EffectiveBinding.HandlerName, ParamStr(4)) or
    (Event.EffectiveBinding.CodeRVA <> StrToInt64(ParamStr(5))) then
    raise Exception.Create('DFM handler differs from MAP/disassembly oracle');
  WriteLn('PASS ', ParamStr(2), ' ', Event.EffectiveBinding.HandlerName,
    ' RVA 0x', IntToHex(Event.EffectiveBinding.CodeRVA, 8));
end.
