// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GoRuntime;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Which addresses of a Go program belong to the run time and the standard library. Every Go program carries them, so what is found only there says nothing about
// the program. The names come from the function table of the file; packages of other modules are not counted to the standard library. The file is only read.

interface

uses
  {$IFDEF FPC}SysUtils, Generics.Collections{$ELSE}System.SysUtils, System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Image, NativeLens.Pseudo.GoCut;

type
  TGoStandardMap = class
  private
    FImageBase: UInt64;
    FFunctions: TGoFunctions;
  public
    // nil when the file is no Go program or has no function table
    class function Load(const ABytes: TBytes): TGoStandardMap; static;
    // True when the address lies in a function of the run time or the standard library
    function IsStandard(const AAddress: UInt64): Boolean;
  end;

function IsGoStandardName(const AName: string): Boolean;

implementation

function IsGoStandardName(const AName: string): Boolean;
const
  Packages: array[0..30] of string = ('runtime', 'internal', 'sync', 'syscall', 'unicode', 'strconv', 'strings', 'bytes', 'math', 'io', 'os', 'reflect', 'sort',
    'errors', 'time', 'crypto', 'encoding', 'fmt', 'path', 'iter', 'slices', 'maps', 'context', 'bufio', 'hash', 'log', 'net', 'compress', 'container', 'vendor', '_');
var
  I, P: Integer;
  LFirst: string;
begin
  // the routines written in assembler have no package (memeqbody, gogo)
  if (Pos('.', AName) = 0) or (Copy(AName, 1, 5) = 'type:') or (Copy(AName, 1, 3) = 'go:') then
    Exit(True);
  P := 1;
  while (P <= Length(AName)) and (AName[P] <> '/') and (AName[P] <> '.') do
    Inc(P);
  LFirst := Copy(AName, 1, P - 1);
  for I := Low(Packages) to High(Packages) do
    if LFirst = Packages[I] then
      Exit(True);
  Result := False;
end;

class function TGoStandardMap.Load(const ABytes: TBytes): TGoStandardMap;
var
  LImage: TDelphiImage;
  LFunctions: TGoFunctions;
  LModule: string;
begin
  Result := nil;
  try
    LImage := TDelphiImage.Create(ABytes);
    try
      if LooksLikeGo(LImage) and GoFunctionTable(LImage, LFunctions, LModule) and (Length(LFunctions) > 0) then
      begin
        Result := TGoStandardMap.Create;
        Result.FImageBase := LImage.ImageBase;
        Result.FFunctions := LFunctions;
      end;
    finally
      LImage.Free;
    end;
  except
    on Exception do
      FreeAndNil(Result);
  end;
end;

function TGoStandardMap.IsStandard(const AAddress: UInt64): Boolean;
var
  L, R, M: Integer;
  LRva: UInt64;
begin
  Result := False;
  if AAddress < FImageBase then
    Exit;
  LRva := AAddress - FImageBase;
  L := 0;
  R := High(FFunctions);
  while L <= R do
  begin
    M := L + (R - L) div 2;
    if FFunctions[M].RVA <= LRva then
      L := M + 1
    else
      R := M - 1;
  end;
  // the table is in the order of the code; behind the last start nothing is known
  if (R >= 0) and (R < High(FFunctions)) then
    Result := IsGoStandardName(FFunctions[R].GoName);
end;

end.
