// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program YaraCountTool;
{$MODE DELPHIUNICODE}
// YaraCountTool <rules folder> <folder of files>   How many files each rule matches (the files are read as bytes only).
uses SysUtils, Classes, Generics.Collections, Yara.Api, Yara, NativeLens.YaraScan;
var
  S: TYaraSession; Note: string; Search: TSearchRec; F: TFileStream; B: TBytes; M: TArray<TYaraMatch>; I, N: Integer;
  Counts: TDictionary<string, Integer>; Pair: TPair<string, Integer>; Dir: string; Files: Integer; Failed: Integer;
begin
  S := TYaraSession.Create;
  Counts := TDictionary<string, Integer>.Create;
  try
    if not S.Load(ParamStr(1), Note) then begin WriteLn('not loaded: ', Note); Halt(1); end;
    WriteLn('rule files: ', S.FilesLoaded, ' skipped: ', S.FilesSkipped);
    Dir := IncludeTrailingPathDelimiter(ParamStr(2));
    Files := 0; Failed := 0;
    if FindFirst(Dir + '*', faAnyFile, Search) = 0 then
    repeat
      if (Search.Attr and faDirectory) <> 0 then Continue;
      Inc(Files);
      try
        F := TFileStream.Create(Dir + Search.Name, fmOpenRead or fmShareDenyNone);
        try SetLength(B, F.Size); if F.Size > 0 then F.ReadBuffer(B[0], F.Size); finally F.Free; end;
        M := S.Scan(B);
        for I := 0 to High(M) do
          if Counts.TryGetValue(M[I].RuleName, N) then Counts[M[I].RuleName] := N + 1 else Counts.Add(M[I].RuleName, 1);
      except
        Inc(Failed);
      end;
    until FindNext(Search) <> 0;
    FindClose(Search);
    WriteLn('files: ', Files, ' failed: ', Failed);
    for Pair in Counts do WriteLn(Pair.Value, #9, Pair.Key);
  finally
    Counts.Free; S.Free;
  end;
end.
