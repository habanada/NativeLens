// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program KindDeepTool;
{$MODE DELPHIUNICODE}
// Prints the kind of each file (NativeLens.PeKind). Files are read as bytes only.
uses SysUtils, Classes, NativeLens.PeKind, NativeLens.PeKindDeep;
var
  I: Integer;
  F: TFileStream;
  B: TBytes;
  K: TPeKindInfo;
begin
  for I := 1 to ParamCount do
  begin
    try
      F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
      try
        SetLength(B, F.Size);
        if F.Size > 0 then F.ReadBuffer(B[0], F.Size);
      finally
        F.Free;
      end;
      K := ClassifyPeDeep(B);
      Write(ExtractFileName(ParamStr(I)), #9, PeKindText(K), #9, K.Evidence);
      if K.Note <> '' then Write(#9'note: ', K.Note);
      WriteLn;
    except
      on E: Exception do WriteLn(ExtractFileName(ParamStr(I)), #9, 'error ', E.Message);
    end;
  end;
end.
