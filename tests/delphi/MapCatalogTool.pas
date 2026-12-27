// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MapCatalogTool;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
uses Classes, SysUtils, NativeLens.Delphi.Image, NativeLens.Delphi.MapCatalog,
  NativeLens.Delphi.Signatures;

function ReadImage(const Path: string): TDelphiImage;
var S: TFileStream; B: TBytes;
begin
  S := TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite);
  try
    if S.Size > 512*1024*1024 then raise Exception.Create('Image too large');
    SetLength(B,S.Size);
    if Length(B)>0 then S.ReadBuffer(B[0],Length(B));
    Result := TDelphiImage.Create(B);
  finally S.Free; end;
end;

var
  Image: TDelphiImage;
  Rows, Addresses: TStringList;
  Catalog: TArray<TDelphiRoutineSignature>;
  Starts: TArray<Cardinal>;
  Units: TArray<string>;
  I: Integer;
  Index: TDelphiMapIndex;
  Symbol: string;
  Profile: string;
  V: Int64;
  Match: TSignatureMatch;
begin
  // build IMAGE PROFILE STARTS MAP CATALOG UNIT...  |  query IMAGE PROFILE STARTS CATALOG [masked]
  if ParamCount < 5 then Halt(2);
  Image := ReadImage(ParamStr(2));
  Profile := ParamStr(3);
  Rows := TStringList.Create;
  Addresses := TStringList.Create;
  try
    Addresses.LoadFromFile(ParamStr(4));
    SetLength(Starts,Addresses.Count);
    for I := 0 to High(Starts) do
    begin
      V := StrToInt64('$'+Addresses[I]);
      if (V < 0) or (V > High(Cardinal)) then raise Exception.Create('Invalid RVA');
      Starts[I] := V;
    end;
    if ParamStr(1) = 'build' then
    begin
      if ParamCount < 7 then Halt(2);
      Rows.LoadFromFile(ParamStr(5));
      SetLength(Units,ParamCount-6);
      for I := 0 to High(Units) do Units[I] := ParamStr(7+I);
      Catalog := BuildDelphiMapCatalog(Image,Rows,Profile,Units,Starts);
      SaveMapCatalog(ParamStr(6),Profile,Image.Width,Catalog);
      WriteLn(Length(Catalog),' catalog entries');
    end
    else if ParamStr(1) = 'query' then
    begin
      Catalog := LoadMapCatalog(ParamStr(5),Profile,Image.Width);
      Index := TDelphiMapIndex.Create(Catalog,Profile,Image.Width,(ParamCount >= 6) and (ParamStr(6) = 'masked'));
      try
       for I := 0 to High(Starts) do
       begin
        Match := Index.Lookup(Image,Starts[I],Profile,Symbol);
        Write(IntToHex(Starts[I],8),#9);
        case Match of
          smAbsent: WriteLn('unknown');
          smCandidate: WriteLn('candidate',#9,Symbol);
          smAmbiguous: WriteLn('ambiguous');
          smLimited: WriteLn('limited');
        end;
       end;
      finally Index.Free; end;
    end else Halt(2);
  finally
    Addresses.Free; Rows.Free; Image.Free;
  end;
end.
