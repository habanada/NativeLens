// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
library nativelens;

{$R 'NativeLens.Core.res'}

{$E dll}

// nativelens.dll: the analysis of NativeLens as a C interface (cdecl, UTF-8 text, JSON results). See include\nativelens.h and NativeLens.Core.pas.
// Files are only read, nothing is run. Every function catches its exceptions; a result is never an exception.

uses
  System.SysUtils,
  System.Math,
  NativeLens.AppPath in '..\..\src\NativeLens.AppPath.pas',
  NativeLens.Log in '..\..\src\NativeLens.Log.pas',
  NativeLens.Flow in '..\..\src\NativeLens.Flow.pas',
  NativeLens.Inflate in '..\..\src\transform\NativeLens.Inflate.pas',
  NativeLens.Transform in '..\..\src\transform\NativeLens.Transform.pas',
  NativeLens.TransformCrypto in '..\..\src\transform\NativeLens.TransformCrypto.pas',
  NativeLens.Sosemanuk in '..\..\src\transform\NativeLens.Sosemanuk.pas',
  NativeLens.Blowfish in '..\..\src\transform\NativeLens.Blowfish.pas',
  NativeLens.TransformPack in '..\..\src\transform\NativeLens.TransformPack.pas',
  NativeLens.HexStats in '..\..\src\NativeLens.HexStats.pas',
  NativeLens.HexStruct in '..\..\src\NativeLens.HexStruct.pas',
  NativeLens.HexHash in '..\..\src\NativeLens.HexHash.pas',
  NativeLens.HexTlsh in '..\..\src\NativeLens.HexTlsh.pas',
  NativeLens.HexSteps in '..\..\src\NativeLens.HexSteps.pas',
  NativeLens.HexRegions in '..\..\src\NativeLens.HexRegions.pas',
  NativeLens.Auto in '..\..\src\NativeLens.Auto.pas',
  NativeLens.YaraScan in '..\..\src\NativeLens.YaraScan.pas',
  NativeLens.Core in '..\..\src\NativeLens.Core.pas';

// a copy of the text that the caller frees with nl_free
function AllocUtf8(const AText: string): PAnsiChar;
var
  LBytes: TBytes;
begin
  LBytes := TEncoding.UTF8.GetBytes(AText);
  GetMem(Result, Length(LBytes) + 1);
  if Length(LBytes) > 0 then
    Move(LBytes[0], Result^, Length(LBytes));
  Result[Length(LBytes)] := #0;
end;

function FromUtf8(const AText: PAnsiChar): string;
begin
  if AText = nil then
    Result := ''
  else
    Result := string(UTF8String(AText));
end;

function nl_interface_version: Integer; cdecl;
begin
  Result := NlInterfaceVersion;
end;

var
  GVersion: array[0..15] of AnsiChar;

function nl_version: PAnsiChar; cdecl;
begin
  Result := @GVersion[0];
end;

function nl_analyze_file(const APath, AOptionsJson: PAnsiChar): PAnsiChar; cdecl;
begin
  try
    Result := AllocUtf8(NlAnalyzeFile(FromUtf8(APath), FromUtf8(AOptionsJson)));
  except
    // out of memory while the text was made: try a short answer, else NULL
    try
      Result := AllocUtf8('{"interface_version":1,"ok":false,"error_code":9,"error_name":"internal","error":"out of memory"}');
    except
      Result := nil;
    end;
  end;
end;

function nl_describe: PAnsiChar; cdecl;
begin
  try
    Result := AllocUtf8(NlDescribe);
  except
    Result := nil;
  end;
end;

procedure nl_reset; cdecl;
begin
  try
    NlReset;
  except
  end;
end;

procedure nl_free(const AText: Pointer); cdecl;
begin
  if AText <> nil then
    FreeMem(AText);
end;

exports
  nl_interface_version name 'nl_interface_version',
  nl_version name 'nl_version',
  nl_analyze_file name 'nl_analyze_file',
  nl_describe name 'nl_describe',
  nl_reset name 'nl_reset',
  nl_free name 'nl_free';

var
  I: Integer;
begin
  // the host creates the threads, not Delphi: without this the memory manager does not lock and parallel calls would corrupt the heap
  IsMultiThread := True;
  for I := 1 to Min(Length(NlVersion), High(GVersion)) do
    GVersion[I - 1] := AnsiChar(NlVersion[I]);
end.
