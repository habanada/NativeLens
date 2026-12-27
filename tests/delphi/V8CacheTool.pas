// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program V8CacheTool;
{$MODE DELPHIUNICODE}
// V8CacheTool <file>...: the header of a V8 code cache and its first texts (read only).
uses SysUtils, Classes, Math, NativeLens.V8Cache;
var
  I, K: Integer;
  S: TFileStream;
  B: TBytes;
  Info: TV8CacheInfo;
  Texts: TArray<string>;
begin
  for I := 1 to ParamCount do
  begin
    S := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    try
      SetLength(B, S.Size);
      if S.Size > 0 then S.ReadBuffer(B[0], S.Size);
    finally
      S.Free;
    end;
    if not DetectV8Cache(B, Info) then
      WriteLn(ExtractFileName(ParamStr(I)), #9, 'no V8 code cache')
    else
    begin
      WriteLn(ExtractFileName(ParamStr(I)), #9, V8CacheText(Info));
      Texts := V8CacheStrings(B, Info, 8, 200000);
      WriteLn('  ', Length(Texts), ' texts');
      for K := 0 to Min(5, High(Texts)) do WriteLn('  ', Copy(Texts[K], 1, 80));
    end;
  end;
end.
