// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program AttrTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Rtti, NativeLens.Delphi.Classes, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; I, J, K, N, WithArgs: Integer; Seen: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B); N := 0; WithArgs := 0; Seen := '';
  for I := 0 to High(A.Rtti.Classes) do
  begin
    for J := 0 to High(A.Rtti.Classes[I].Attributes) do begin Inc(N); if A.Rtti.Classes[I].Attributes[J].ArgBytes > 0 then begin Inc(WithArgs); if Length(Seen) < 400 then Seen := Seen + A.Rtti.Classes[I].Attributes[J].TypeName + '[' + DecodeDelphiAttributeArguments(B, A.Rtti, A.Types, A.Rtti.Classes[I].Attributes[J]) + '] '; end; end;
    for K := 0 to High(A.Rtti.Classes[I].Properties) do for J := 0 to High(A.Rtti.Classes[I].Properties[K].Attributes) do begin Inc(N); if A.Rtti.Classes[I].Properties[K].Attributes[J].ArgBytes > 0 then Inc(WithArgs); end;
    for K := 0 to High(A.Rtti.Classes[I].Methods) do for J := 0 to High(A.Rtti.Classes[I].Methods[K].Attributes) do begin Inc(N); if A.Rtti.Classes[I].Methods[K].Attributes[J].ArgBytes > 0 then Inc(WithArgs); end;
  end;
  for I := 0 to High(A.Rtti.Classes) do
    if A.Types.Classes[I].Name = 'HPPGENAttribute' then
      for J := 0 to High(A.Rtti.Classes[I].Methods) do
      begin
        Write('ctor ', A.Rtti.Classes[I].Methods[J].Name, ' ', A.Rtti.Classes[I].Methods[J].Text, ' params=', Length(A.Rtti.Classes[I].Methods[J].Params), ' ');
        for K := 0 to High(A.Rtti.Classes[I].Methods[J].Params) do Write(A.Rtti.Classes[I].Methods[J].Params[K].TypeName, ';');
        WriteLn;
      end;
  for I := 0 to High(A.Rtti.Classes) do
    for J := 0 to High(A.Rtti.Classes[I].Attributes) do
      if A.Rtti.Classes[I].Attributes[J].TypeName = 'HPPGENAttribute' then
      begin
        Seen := '';
        for K := 0 to A.Rtti.Classes[I].Attributes[J].ArgBytes - 1 do Seen := Seen + IntToHex(B[A.Rtti.Classes[I].Attributes[J].ArgOffset + K], 2) + ' ';
        WriteLn('decoded ', DecodeDelphiAttributeArguments(B, A.Rtti, A.Types, A.Rtti.Classes[I].Attributes[J]));
        Break;
      end;
  WriteLn(N, #9, WithArgs, #9, Seen);
end.
