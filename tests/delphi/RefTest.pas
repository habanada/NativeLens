// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program reftest;
{$MODE DELPHIUNICODE}
uses SysUtils, NativeLens.Refs;
procedure Show(const S: string);
var R: TArray<TTextRef>; I: Integer;
begin
  WriteLn('> ', S);
  R := ExtractRefs(S);
  for I := 0 to High(R) do WriteLn('    ', RefMenuText(R[I]), '   @', R[I].Start, '+', R[I].Length, '  value ', IntToHex(R[I].Address, 1));
  if Length(R) = 0 then WriteLn('    (nothing)');
end;
begin
  Show('Scan: 2 module(s) with patched or hooked code');
  Show('Thread start at 0x00007FF6A1B2C3D4 outside every module (PID 4120)');
  Show('Image C:\Windows\System32\drivers\foo.sys loaded at 7FFE12345678 from C:\Users\Test User\AppData\Local\Temp\x.dll, signed: no');
  Show('Module kernel32.dll is hooked at 0x7FFA1000 and ntdll.dll too; pid=312.');
  Show('Version 12345678 build 20250101 count 100 size 4096 at 0xFF');
  Show('Process 88 started cmd.exe /c "D:\tools\run.exe" --x');
end.
