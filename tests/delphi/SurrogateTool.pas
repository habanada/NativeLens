// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SurrogateTool;
{$MODE DELPHIUNICODE}
// Looks for broken surrogate pairs in the text of the Delphi view (they make TEncoding.UTF8.GetBytes raise in Delphi). Only reads the file as bytes.
uses SysUtils, Classes, NativeLens.Delphi.View, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; V: TDelphiView; T: TDelphiViewTab; I, J, K: Integer;

function Broken(const S: string): Boolean;
var
  N, C: Integer;
begin
  Result := False;
  N := 1;
  while N <= Length(S) do
  begin
    C := Ord(S[N]);
    if (C >= $D800) and (C <= $DBFF) then
    begin
      if (N < Length(S)) and (Ord(S[N + 1]) >= $DC00) and (Ord(S[N + 1]) <= $DFFF) then Inc(N)
      else Exit(True);
    end
    else if (C >= $DC00) and (C <= $DFFF) then Exit(True);
    Inc(N);
  end;
end;

begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  V := BuildDelphiView(B, AnalyzeDelphi(B));
  if Pos(#$FFFD, V.Summary) > 0 then WriteLn('FFFD in summary');
  if Broken(V.Summary) then WriteLn('summary');
  if Broken(V.Identity) then WriteLn('identity');
  for I := 0 to High(V.Tabs) do
  begin
    T := V.Tabs[I];
    for J := 0 to High(T.Rows) do
      for K := 0 to High(T.Rows[J].Cells) do
        if (Pos(#$FFFD, T.Rows[J].Cells[K]) > 0) then WriteLn('FFFD ', T.Title, ' row ', J, ': ', Length(T.Rows[J].Cells[K]), ' chars');
        if Broken(T.Rows[J].Cells[K]) then WriteLn(T.Title, ' row ', J, ' cell ', K, ': ', Length(T.Rows[J].Cells[K]), ' chars');
  end;
  WriteLn('done');
end.
