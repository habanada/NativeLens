// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program FlossReaderTest;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.FlossReader;
var
  S: TArray<TFlossString>; V, J: string; L, Fail: Integer; F: TStringList;
procedure Check(const AName: string; const AOk: Boolean);
begin
  if AOk then WriteLn('ok   ', AName) else begin WriteLn('FAIL ', AName); Inc(Fail); end;
end;
begin
  Fail := 0;
  J := '{"metadata":{"version":"4.0.0"},"strings":{"decoded_strings":[{"string":"http://evil.example/a","encoding":"ASCII"},{"string":"http://evil.example/a","encoding":"ASCII"}],' +
    '"stack_strings":[{"string":"cmd.exe /c","encoding":"UTF-16LE"}],"tight_strings":[{"string":"9347616901","encoding":"ASCII"}],"language_strings":[{"string":"x"},{"string":"y"}],"static_strings":[]}}';
  Check('read', ReadFlossJson(J, S, V, L));
  Check('three texts without the double', Length(S) = 3);
  Check('version', V = '4.0.0');
  Check('language count', L = 2);
  Check('kinds', (S[0].Kind = 'decoded') and (S[1].Kind = 'stack') and (S[2].Kind = 'tight'));
  Check('encoding', S[1].Encoding = 'UTF-16LE');
  Check('text has heading and lines', Pos('stack: cmd.exe /c', FlossText(S)) > 0);
  Check('not floss json', not ReadFlossJson('{"rules":{}}', S, V, L));
  Check('garbage', not ReadFlossJson('abc', S, V, L));
  Check('empty strings list', ReadFlossJson('{"strings":{}}', S, V, L) and (Length(S) = 0) and (FlossText(S) = ''));
  if ParamCount > 0 then
  begin
    F := TStringList.Create;
    try
      F.LoadFromFile(ParamStr(1), TEncoding.UTF8);
      Check('real file', ReadFlossJson(F.Text, S, V, L) and (Length(S) > 0));
      WriteLn('real: ', Length(S), ' texts, floss ', V);
    finally
      F.Free;
    end;
  end;
  WriteLn(Fail, ' failed');
  if Fail > 0 then Halt(1);
end.
