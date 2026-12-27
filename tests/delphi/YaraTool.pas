// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program YaraTool;
{$MODE DELPHIUNICODE}
// YaraTool cand <list.txt>                  : path <TAB> every candidate feature (text, kind, offset), for counting how common they are
// YaraTool rule <list.txt> <common.txt>     : path <TAB> required <TAB> the suggested features (text), common.txt = one lower-case string per line
// Files are only read as bytes. The matching of the rules is done by tests/yara_eval.py.
uses SysUtils, Classes, NativeLens.Delphi.Yara, NativeLens.Delphi;

function ReadAll(const P: string): TBytes;
var
  F: TFileStream;
begin
  F := TFileStream.Create(P, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, F.Size);
    if F.Size > 0 then F.ReadBuffer(Result[0], F.Size);
  finally
    F.Free;
  end;
end;

var
  List, Common: TStringList;
  I, J: Integer;
  Bytes: TBytes;
  A: TDelphiAnalysis;
  C: TArray<TYaraFeature>;
  S: TYaraSuggestion;
  Line: string;
begin
  if ParamCount < 2 then Halt(2);
  List := TStringList.Create;
  Common := TStringList.Create;
  try
    List.LoadFromFile(ParamStr(2));
    if (ParamStr(1) = 'rule') and (ParamCount >= 3) then Common.LoadFromFile(ParamStr(3));
    for I := 0 to List.Count - 1 do
    begin
      if Trim(List[I]) = '' then Continue;
      try
        Bytes := ReadAll(Trim(List[I]));
        A := AnalyzeDelphi(Bytes);
        if ParamStr(1) = 'cand' then
        begin
          C := YaraCandidates(Bytes, A);
          Line := '';
          for J := 0 to High(C) do Line := Line + #9 + C[J].Text + '|' + C[J].Kind + '|' + IntToStr(C[J].Offset);
          WriteLn(Trim(List[I]), Line);
        end
        else
        begin
          S := SuggestYaraRule(Bytes, A, 'x', Common);
          Line := '';
          for J := 0 to High(S.Features) do Line := Line + #9 + S.Features[J].Text;
          if S.Available then WriteLn(Trim(List[I]), #9, S.Required, Line) else WriteLn(Trim(List[I]), #9, 0);
        end;
      except
        on E: Exception do WriteLn(Trim(List[I]), #9, 'ERROR');
      end;
    end;
  finally
    Common.Free;
    List.Free;
  end;
end.
