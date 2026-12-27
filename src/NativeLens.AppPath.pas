// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.AppPath;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// The folder of the module that holds this code: for a program the folder of the exe, for nativelens.dll the folder of the DLL (not the folder of the program that loaded it).
// The helper files (capstone, signature databases, .NET helpers, rules) are looked for there.

interface

function ModuleDir: string;

implementation

uses
  {$IFDEF FPC}Windows, SysUtils{$ELSE}Winapi.Windows, System.SysUtils{$ENDIF};

function ModuleDir: string;
var
  LName: array[0..MAX_PATH] of WideChar;
  LLength: Cardinal;
begin
  LLength := GetModuleFileNameW(HInstance, @LName[0], MAX_PATH);
  if LLength = 0 then
    Result := ExtractFilePath(ParamStr(0))
  else
    Result := ExtractFilePath(string(PWideChar(@LName[0])));
end;

end.
