// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Import.Map;
{$B-}

interface
uses NativeLens.KB.Builder;
function ImportMAP(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string):Boolean;
implementation
uses System.SysUtils,System.Classes,System.JSON,System.Hash,NativeLens.KB.Types;
function ImportMAP(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string):Boolean;
var R:TStreamReader; F:TFileStream; M:TMemoryStream; W:TStreamWriter; J:TJSONObject; L,P,H:string; Width,N,I:Integer; C:TBytes;
  procedure Emit; begin try W.WriteLine(J.ToJSON) finally J.Free end end;
begin F:=TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite); try if F.Size>64*1024*1024 then raise EKBError.Create('MAP budget'); H:=THashSHA2.GetHashString(F); F.Position:=0; R:=TStreamReader.Create(F,TEncoding.UTF8,True,4096); try
  if R.EndOfStream then raise EKBError.Create('Empty MAP'); L:=R.ReadLine; if Copy(L,1,7)<>'NLMAP1'+#9 then raise EKBError.Create('Expected NLMAP1 catalog, not raw MAP'); I:=LastDelimiter(#9,L); P:=Copy(L,8,I-8); if (P<>Profile) or not TryStrToInt(Copy(L,I+1,MaxInt),Width) or not (Width in [4,8]) then raise EKBError.Create('MAP profile mismatch');
  M:=TMemoryStream.Create; try W:=TStreamWriter.Create(M,TEncoding.UTF8,4096); try
    J:=TJSONObject.Create; J.AddPair('record','header'); J.AddPair('schema',TJSONNumber.Create(1)); J.AddPair('origin','NLMAP1'); J.AddPair('pointer_size',TJSONNumber.Create(Width)); J.AddPair('original_catalog_sha256',H); Emit; N:=0;
    while not R.EndOfStream do begin L:=R.ReadLine; Inc(N); if (N>500000) or (Length(L)<50) or (Length(L)>65536) or (L[49]<>#9) then raise EKBError.Create('Invalid MAP row'); C:=Unhex(Copy(L,1,48));
      J:=TJSONObject.Create; J.AddPair('record','routine'); J.AddPair('name',Copy(L,50,MaxInt)); J.AddPair('code_hex',Hex(C)); J.AddPair('code_size_raw',TJSONNumber.Create(24)); Emit;
      if M.Size>200*1024*1024 then raise EKBError.Create('MAP conversion budget');
    end;
    J:=TJSONObject.Create; J.AddPair('record','end'); J.AddPair('routines',TJSONNumber.Create(N)); J.AddPair('types',TJSONNumber.Create(0)); J.AddPair('declarations',TJSONNumber.Create(0)); Emit; W.Flush;
  finally W.Free end;
  M.Position:=0; Result:=B.ImportStream(M,ExpandFileName(Path),Profile,LibraryName,LibraryVersion,'NLMAP1'); finally M.Free end;
  finally R.Free end; finally F.Free end;
end;
end.
