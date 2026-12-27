// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Builder;
{$B-}

interface
uses System.SysUtils,System.Classes,System.JSON,System.Generics.Collections,NativeLens.KB.Types,NativeLens.KB.Storage;
type
  TKBBuilder=class
  private
    FStore:TKBStorage; FSeen:TDictionary<string,Byte>; FPath:string; FFinished:Boolean;
  public
    constructor Create(const OutputPath:string; const BasePath:string='');
    destructor Destroy; override;
    function ImportStream(Input:TStream; const Path,Profile,LibraryName,LibraryVersion,ExpectedOrigin:string; const DCUHash:string=''):Boolean;
    function ImportFile(const Path,Profile,LibraryName,LibraryVersion,ExpectedOrigin:string; const DCUHash:string=''):Boolean;
    procedure Finish;
  end;
implementation
uses System.Hash,System.IOUtils,NativeLens.KB.Signatures;
function SourceKey(const S:TKBSource):string;
  function Part(const X:string):string; begin Result:=IntToStr(Length(X))+':'+X end;
begin Result:=Part(S.ExportSHA256)+Part(S.DCUSHA256)+Part(S.Profile)+Part(S.LibraryName)+Part(S.LibraryVersion) end;
constructor TKBBuilder.Create(const OutputPath,BasePath:string);
var Old:TKBStorage; P,N:Int64; J:TJSONObject; Text,Kind:string; Active:Boolean;
begin inherited Create; FSeen:=TDictionary<string,Byte>.Create; FPath:=ExpandFileName(OutputPath); if FileExists(FPath) then raise EKBError.Create('Output exists');
  // Write into an unpublished sibling; Finish moves it into the requested name.
  FStore:=TKBStorage.Create(FPath+'.building',True);
  if BasePath<>'' then begin Old:=TKBStorage.Create(BasePath,False); try P:=8; Active:=False;
    while P<Old.Size do begin Text:=Old.ReadAt(P,N); J:=Obj(Text); try Kind:=JStr(J,'record');
      if Kind='header' then begin if Active then raise EKBError.Create('Nested source'); Active:=True; FSeen.Add(SourceKey(SourceOf(J)),0) end
      else begin if not Active then raise EKBError.Create('Record outside source'); if Kind='end' then Active:=False end;
      FStore.Append(Text);
    finally J.Free end; P:=N end; if Active then raise EKBError.Create('Incomplete base');
  finally Old.Free end end;
end;
destructor TKBBuilder.Destroy; begin FStore.Free; FSeen.Free; inherited end;
function TKBBuilder.ImportFile(const Path,Profile,LibraryName,LibraryVersion,ExpectedOrigin:string; const DCUHash:string):Boolean;
var F:TFileStream;
begin F:=TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite); try Result:=ImportStream(F,ExpandFileName(Path),Profile,LibraryName,LibraryVersion,ExpectedOrigin,DCUHash) finally F.Free end end;
function TKBBuilder.ImportStream(Input:TStream; const Path,Profile,LibraryName,LibraryVersion,ExpectedOrigin:string; const DCUHash:string):Boolean;
const IDRKinds:array[0..5] of string=('module','constant','type','variable','resource','routine');
var R:TStreamReader; J,C:TJSONObject; V:TJSONValue; Line,Kind,Origin,Digest,Key:string; At,Bytes:Int64; Lines,I,NR,NT,ND:Integer; Counts:array[0..5] of Integer; S:TKBSource; Ended:Boolean; H:string; B:TBytes; Sig:TKBSignature;
begin Result:=False; if FFinished or (Profile='') then raise EKBError.Create('Builder closed or missing profile'); if (Input.Size<=0) or (Input.Size>1024*Int64(1024)*1024) then raise EKBError.Create('Input budget');
  Input.Position:=0; Digest:=LowerCase(THashSHA2.GetHashString(Input)); Input.Position:=0; At:=FStore.Size; Lines:=0; NR:=0; NT:=0; ND:=0; Bytes:=0; FillChar(Counts,SizeOf(Counts),0); Ended:=False;
  R:=TStreamReader.Create(Input,TEncoding.UTF8,True,4096); try
    try while not R.EndOfStream do begin Line:=R.ReadLine; Inc(Lines); if (Lines>2000000) or (Length(Line)>KBMaxFrame) or Ended then raise EKBError.Create('Record budget or trailing data'); J:=Obj(Line);
      try Kind:=JStr(J,'record');
        if Lines=1 then begin
          Origin:=JStr(J,'origin'); if (Kind<>'header') or (JInt(J,'schema')<>1) or (Origin<>ExpectedOrigin) then raise EKBError.Create('Unexpected source schema');
          if (J.GetValue('kb_profile')<>nil) or (J.GetValue('kb_library')<>nil) or (J.GetValue('kb_version')<>nil) or (J.GetValue('kb_sha256')<>nil) or (J.GetValue('kb_path')<>nil) or (J.GetValue('kb_dcu_sha256')<>nil) then raise EKBError.Create('Reserved metadata');
          if (Origin='DCU32INT-object-model') and (not JBool(J,'known_stop_tag') or (JInt(J,'parsed_offset')<0) or (JInt(J,'parsed_offset')<>JInt(J,'size')) or (JStr(J,'unit')='')) then raise EKBError.Create('Incomplete DCU export');
          J.AddPair('kb_profile',Profile); J.AddPair('kb_library',LibraryName); J.AddPair('kb_version',LibraryVersion); J.AddPair('kb_sha256',Digest); J.AddPair('kb_path',Path); if DCUHash<>'' then begin if (Length(DCUHash)<>64) or (Length(Unhex(DCUHash))<>32) then raise EKBError.Create('Bad DCU SHA256'); J.AddPair('kb_dcu_sha256',LowerCase(DCUHash)) end;
          S:=SourceOf(J); if Origin='DCU32INT-object-model' then begin if (Length(S.Magic)<>8) or (Length(Unhex(S.Magic))<>4) then raise EKBError.Create('Missing DCU magic'); if ((S.Magic='2400034D') or (S.Magic='2500034D')) and (S.Width<>4) then raise EKBError.Create('DCU width mismatch'); if ((S.Magic='2400234D') or (S.Magic='2500234D')) and (S.Width<>8) then raise EKBError.Create('DCU width mismatch') end; Key:=SourceKey(S); if FSeen.ContainsKey(Key) then Exit(False);
        end else if Kind='end' then begin
          if Origin='IDR-KB-v2' then begin V:=J.GetValue('counts'); if not (V is TJSONObject) then raise EKBError.Create('Missing IDR counts'); C:=TJSONObject(V); for I:=0 to 5 do if JInt(C,IDRKinds[I])<>Counts[I] then raise EKBError.Create('IDR count mismatch') end
          else begin if (JInt(J,'routines')<>NR) or (JInt(J,'types')<>NT) or (JInt(J,'declarations')<>ND) then raise EKBError.Create('Footer count mismatch'); if (Origin='DCU32INT-object-model') and (JInt(J,'code_bytes')<>Bytes) then raise EKBError.Create('Code byte count mismatch') end;
          Ended:=True;
        end else begin
          if Origin='IDR-KB-v2' then begin I:=0; while (I<=5) and (Kind<>IDRKinds[I]) do Inc(I); if I>5 then raise EKBError.Create('Unexpected IDR record'); Inc(Counts[I]) end
          else if Kind='routine' then begin Inc(NR); H:=JStr(J,'code_hex'); if H<>'' then begin B:=Unhex(H); if Length(B)<>JInt(J,'code_size_raw') then raise EKBError.Create('Code length mismatch'); Inc(Bytes,Length(B)) end end
          else if Kind='type' then Inc(NT) else if Kind='declaration' then Inc(ND) else if Kind<>'dependencies' then raise EKBError.Create('Unexpected export record');
        end;
        if Kind='routine' then MakeSignature(S,J,Sig); // validate candidate shape before publishing
        FStore.Append(J.ToJSON);
      finally J.Free end;
    end; if not Ended then raise EKBError.Create('Missing footer'); FSeen.Add(Key,0); Result:=True;
    except FStore.Rollback(At); raise end;
  finally R.Free end;
end;
procedure TKBBuilder.Finish;
begin if FFinished then raise EKBError.Create('Already finished'); FreeAndNil(FStore); TFile.Move(FPath+'.building',FPath); FFinished:=True end;
end.
