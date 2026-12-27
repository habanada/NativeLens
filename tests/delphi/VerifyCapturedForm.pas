// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program VerifyCapturedForm;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.Binary,
  NativeLens.Delphi.Minidump;

function Load(const Path: string): TBytes;
var S: TFileStream;
begin
  S := TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite);
  try
    if S.Size > 1024*1024*1024 then raise Exception.Create('Test input exceeds 1 GiB');
    SetLength(Result,S.Size);
    if Length(Result)>0 then S.ReadBuffer(Result[0],Length(Result));
  finally S.Free; end;
end;

function Lookup(const B: TBytes; const A: TDelphiAnalysis; const Path: array of string): TDelphiEffectiveEvent;
var I, Found: Integer;
begin
  Found := -1;
  for I := 0 to High(A.Forms) do
    if SameDelphiName(DelphiName(B,A.Forms[I].Form.Nodes[0].Name),ParamStr(5)) then
    begin
      if Found >= 0 then raise Exception.Create('Ambiguous root form');
      Found := I;
    end;
  if Found < 0 then raise Exception.Create('Form unavailable');
  Result := LookupDelphiFormEvent(B,A,Found,Path,ParamStr(6));
  if (Result.State <> elAssigned) or (Result.EffectiveBinding.State <> bsResolved) then
    raise Exception.Create('Handler unresolved');
end;

var
  Original, Dump: TBytes;
  Capture: TModuleCapture;
  A: TDelphiAnalysis;
  E, OriginalEvent: TDelphiEffectiveEvent;
  B: TDelphiBinding;
  Base, Rva: UInt64;
  Size, I: Integer;
  Path: TArray<string>;
begin
  if ParamCount < 8 then Halt(2);
  Base := StrToUInt64(ParamStr(3));
  Size := StrToInt(ParamStr(4));
  Rva := StrToUInt64(ParamStr(8));
  SetLength(Path,ParamCount-8);
  for I := 0 to High(Path) do Path[I] := ParamStr(9+I);
  Original := Load(ParamStr(1));
  OriginalEvent := Lookup(Original,AnalyzeDelphi(Original),Path);
  Dump := Load(ParamStr(2));
  Capture := ExtractMinidumpModule(Dump,Base,Size);
  if Capture.State <> mcComplete then
    raise Exception.CreateFmt('Capture state %d at VA %s',[Ord(Capture.State),IntToHex(Capture.FirstProblemVA,16)]);
  A := AnalyzeMappedDelphi(Capture.Bytes,Base,TDelphiLimits.Standard);
  E := Lookup(Capture.Bytes,A,Path);
  B := E.EffectiveBinding;
  if (OriginalEvent.EffectiveBinding.CodeRVA <> Rva) or (B.CodeRVA <> Rva) or
    not SameDelphiName(B.HandlerName,ParamStr(7)) or
    not SameDelphiName(OriginalEvent.EffectiveBinding.HandlerName,B.HandlerName) then
    raise Exception.Create('Handler differs from original or MAP oracle');
  WriteLn('PASS ',B.HandlerName,' RVA ',IntToHex(B.CodeRVA,8));
  for I := 0 to High(E.Assignments) do WriteLn('DFM VA ',IntToHex(Base+UInt64(E.Assignments[I].Source.Offset),16),
    ' bytes ',E.Assignments[I].Source.Size);
  WriteLn('method entry VA ',IntToHex(Base+UInt64(A.Types.Classes[B.DeclaringClassIndex].Methods[B.MethodIndex].Entry.Offset),16));
  WriteLn('code VA ',IntToHex(Base+B.CodeRVA,16));
end.
