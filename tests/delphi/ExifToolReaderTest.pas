// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ExifToolReaderTest;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.ExifToolReader;
var Fail: Integer; T: TArray<TExifTag>; F: TStringList; I: Integer; S: string;
procedure Check(const N: string; const Ok: Boolean);
begin
  if Ok then WriteLn('ok   ', N) else begin WriteLn('FAIL ', N); Inc(Fail); end;
end;
function Has(const A: TArray<TExifTag>; const G, N: string): Boolean;
var K: Integer;
begin
  Result := False;
  for K := 0 to High(A) do if (A[K].Group = G) and (A[K].Name = N) then Exit(True);
end;
begin
  Fail := 0;
  Check('read', ReadExifToolJson('[{"SourceFile":"C:/x/a.docx","ExifTool:ExifToolVersion":13.68,"File:FileName":"a.docx","File:FileType":"DOCX","XMP:Creator":"Max","PDF:Keywords":["a","b"],"System:Foo":"x","EXIF:GPSLatitude":"52 deg","XML:Empty":""}]', T));
  Check('creator', Has(T, 'XMP', 'Creator'));
  Check('file type kept', Has(T, 'File', 'FileType'));
  Check('file name dropped', not Has(T, 'File', 'FileName'));
  Check('exiftool group dropped', not Has(T, 'ExifTool', 'ExifToolVersion'));
  Check('system group dropped', not Has(T, 'System', 'Foo'));
  Check('empty dropped', not Has(T, 'XML', 'Empty'));
  Check('array joined', (Length(T) > 0) and Has(T, 'PDF', 'Keywords'));
  Check('gps', Has(T, 'EXIF', 'GPSLatitude'));
  Check('text', Pos('XMP:Creator: Max', ExifToolText(T)) > 0);
  Check('not exiftool', not ReadExifToolJson('{"strings":{}}', T));
  Check('garbage', not ReadExifToolJson('x', T));
  Check('empty list', not ReadExifToolJson('[]', T));
  for I := 1 to ParamCount do
  begin
    F := TStringList.Create;
    try
      F.LoadFromFile(ParamStr(I), TEncoding.UTF8);
      Check('real ' + ExtractFileName(ParamStr(I)), ReadExifToolJson(F.Text, T) and (Length(T) > 0));
      WriteLn('     ', Length(T), ' tags');
    finally F.Free; end;
  end;
  WriteLn(Fail, ' failed');
  if Fail > 0 then Halt(1);
end.
