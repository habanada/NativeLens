// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program cltest;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.CommandLine;
var C: TLensCommandLine; I: Integer; L: TStringList;
begin
  L := TStringList.Create; L.Text := 'pe.entry'#10'run pe.delphi'#10'goto r:1000'#10'delay 250'#10'quit'#10; L.SaveToFile('t.flow');
  C := ParseCommandLine(['a.exe','/run:pe.net','/flow:t.flow'], ['goto']);
  Write('runs:'); for I := 0 to High(C.Runs) do Write(' ', C.Runs[I]); WriteLn;
  WriteLn('goto=', C.Value('goto'), ' delay=', C.IntValue('delay',0), ' quit=', C.Quit, ' unknown=', Length(C.Unknown));
  C := ParseCommandLine(['/flow:missing.flow'], []);
  WriteLn('unknown=', Length(C.Unknown), ' ', C.Unknown[0]);
end.
