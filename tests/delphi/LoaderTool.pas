// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program LoaderTool;
{$MODE DELPHIUNICODE}
// LoaderTool <file|folder>...  Prints the loader signs of each file (NativeLens.LoaderScan). Files are read as bytes only.
uses SysUtils, Classes, NativeLens.LoaderScan, NativeLens.PeKind;
procedure One(const P: string);
var F: TFileStream; B: TBytes; R: TLoaderFindings; I: Integer; K: TPeKindInfo; Ex: Boolean;
begin
  try
    F := TFileStream.Create(P, fmOpenRead or fmShareDenyNone);
    try SetLength(B, F.Size); if F.Size > 0 then F.ReadBuffer(B[0], F.Size); finally F.Free; end;
    K := ClassifyPe(B);
    Ex := K.Valid and ((Length(K.Packers) > 0) or (K.Language = 'AutoIt') or (K.Language = 'MATLAB') or (Pos('AutoIt', K.Evidence) > 0));
    R := ScanLoaderSigns(B, Ex);
    for I := 0 to High(R) do WriteLn(ExtractFileName(P), #9, R[I].Level, #9, R[I].Name, #9, R[I].Evidence);
  except on E: Exception do WriteLn(ExtractFileName(P), #9, 'error ', E.Message); end;
end;
var I: Integer; S: TSearchRec;
begin
  for I := 1 to ParamCount do
    if DirectoryExists(ParamStr(I)) then
    begin
      if FindFirst(IncludeTrailingPathDelimiter(ParamStr(I)) + '*', faAnyFile, S) = 0 then repeat
        if (S.Attr and faDirectory) = 0 then One(IncludeTrailingPathDelimiter(ParamStr(I)) + S.Name);
      until FindNext(S) <> 0;
      FindClose(S);
    end else One(ParamStr(I));
end.
