// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program FingerprintTool;
{$MODE DELPHIUNICODE}
// Prints the fingerprint of every file of a list (one path per line): path, the text form, and the item hashes of each part.
// Files are only read as bytes. Usage: FingerprintTool <list.txt>
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Fingerprint, NativeLens.Delphi;

function ReadAll(const P: string): TBytes;
var
  F: TFileStream;
begin
  F := TFileStream.Create(P, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, F.Size);
    if F.Size > 0 then F.ReadBuffer(Result[0], F.Size);
  finally
    F.Free;
  end;
end;

var
  List: TStringList;
  I, J: Integer;
  Bytes: TBytes;
  A: TDelphiAnalysis;
  Fp: TDelphiFingerprint;
  K: TFingerprintPartKind;
  Line, Items: string;
begin
  if ParamCount < 1 then
  begin
    WriteLn(StdErr, 'FingerprintTool <list.txt>');
    Halt(2);
  end;
  List := TStringList.Create;
  try
    List.LoadFromFile(ParamStr(1));
    for I := 0 to List.Count - 1 do
    begin
      if Trim(List[I]) = '' then Continue;
      try
        Bytes := ReadAll(Trim(List[I]));
        A := AnalyzeDelphi(Bytes);
        Fp := BuildDelphiFingerprint(Bytes, A);
        Line := Trim(List[I]) + #9 + FingerprintToText(Fp);
        for K := Low(K) to High(K) do
        begin
          Items := '';
          for J := 0 to High(Fp.Parts[K].Items) do
          begin
            if J > 0 then Items := Items + ',';
            Items := Items + LowerCase(IntToHex(Fp.Parts[K].Items[J], 8));
          end;
          Line := Line + #9 + Items;
        end;
        WriteLn(Line);
      except
        on E: Exception do WriteLn(Trim(List[I]), #9, 'ERROR ', E.ClassName, ': ', E.Message);
      end;
    end;
  finally
    List.Free;
  end;
end.
