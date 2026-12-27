// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensKBTests;
{$APPTYPE CONSOLE}
{$B-}
uses System.SysUtils,System.Classes,System.IOUtils,System.JSON,
  NativeLens.Delphi.CodeMask in '..\..\src\delphi\NativeLens.Delphi.CodeMask.pas',
  NativeLens.KB.Builder in 'src\NativeLens.KB.Builder.pas',
  NativeLens.KB.Confidence in 'src\NativeLens.KB.Confidence.pas',
  NativeLens.KB.Fingerprint in 'src\NativeLens.KB.Fingerprint.pas',
  NativeLens.KB.Import.DCU in 'src\NativeLens.KB.Import.DCU.pas',
  NativeLens.KB.Import.IDR in 'src\NativeLens.KB.Import.IDR.pas',
  NativeLens.KB.Import.Map in 'src\NativeLens.KB.Import.Map.pas',
  NativeLens.KB.Index in 'src\NativeLens.KB.Index.pas',
  NativeLens.KB.Matcher in 'src\NativeLens.KB.Matcher.pas',
  NativeLens.KB.Resolver in 'src\NativeLens.KB.Resolver.pas',
  NativeLens.KB.Service in 'src\NativeLens.KB.Service.pas',
  NativeLens.KB.Signatures in 'src\NativeLens.KB.Signatures.pas',
  NativeLens.KB.Storage in 'src\NativeLens.KB.Storage.pas',
  NativeLens.KB.Types in 'src\NativeLens.KB.Types.pas',
  NativeLens.Pseudo.KbHints in '..\NativeLens.Pseudo.KbHints.pas';
const ExactCode='558BEC83EC105356578B450883C0018945FC8B4DFC8BC15F5E5B8BE55DC3';
  DistinctCode='558BEC83EC105356578B450883C0018945FC8B4DFC8BC15F5E5B8BE55DC2';
  MaskCode='558BEC83EC10535657E8000000008B450883C0018945FC8B4DFC8BC15F5E5B8BE55DC3';
procedure Check(OK:Boolean;const Msg:string);
begin if not OK then raise Exception.Create('FAIL '+Msg); Writeln('PASS ',Msg) end;
function Hx(const AFill:string; const ACount:Integer):string;
var I:Integer;
begin Result:=''; for I:=1 to ACount do Result:=Result+AFill end;
function Fx(const AOffset,AKind,AWidth:Integer):string;
begin Result:='{"offset":'+IntToStr(AOffset)+',"width_hint":'+IntToStr(AWidth)+',"kind_raw":'+IntToStr(AKind)+'}' end;
function Sign(const AMagic,AHex,AFixups:string; out ASig:TKBSignature):Boolean;
var S:TKBSource; J:TJSONObject;
begin S:=Default(TKBSource); S.Magic:=AMagic; S.Width:=4; S.Origin:='DCU32INT-object-model';
  J:=TJSONObject(TJSONObject.ParseJSONValue('{"record":"routine","name":"R","just_data":false,"fixup_table_present":true,"code_size_raw":'+IntToStr(Length(AHex) div 2)+',"code_hex":"'+AHex+'","fixups":['+AFixups+']}'));
  try Result:=MakeSignature(S,J,ASig) finally J.Free end end;
procedure WriteExport(const APath,AUnit:string; const ARoutines:array of string; const ACodes:array of string);
var L:TStringList; I,Bytes:Integer;
begin L:=TStringList.Create; try Bytes:=0;
    L.Add('{"record":"header","schema":1,"origin":"DCU32INT-object-model","unit":"'+AUnit+'","magic":"2500034D","compiler":"synthetic","pointer_size":4,"experimental":true,"known_stop_tag":true,"parsed_offset":100,"size":100,"semantic_validated":false}');
    for I:=0 to High(ARoutines) do begin Inc(Bytes,Length(ACodes[I]) div 2);
      L.Add('{"record":"routine","id":'+IntToStr(I+1)+',"name":"'+ARoutines[I]+'","class_type_id":0,"just_data":false,"fixup_table_present":true,"code_size_raw":'+IntToStr(Length(ACodes[I]) div 2)+',"code_hex":"'+ACodes[I]+'","fixups":[]}') end;
    L.Add('{"record":"end","routines":'+IntToStr(Length(ARoutines))+',"types":0,"declarations":0,"code_bytes":'+IntToStr(Bytes)+',"semantic_validated":false}');
    L.SaveToFile(APath,TEncoding.UTF8);
  finally L.Free end end;
procedure RunRules;
var Sig:TKBSignature; G:TGUID; Dir,DB,FSys,FOth,FNs,FCls:string; B:TKBBuilder; H:TKbHints;
  C32,Short12:string;
const Legacy='0F0000DF'; Seattle='1E00034D'; Modern='2500034D';
  SysShort='5589E5B801000000B802000000C3'; OthShort='5589E5B803000000B804000000C3';
  NsShort='5589E5B805000000B806000000C3'; ClsShort='5589E5B807000000B808000000C3';
begin C32:=Hx('90',32); Short12:=Hx('90',12);
  // Delphi 6 DCUs: start marker of kind 5 without width, 4 byte fields of the kinds 1, 2 and 3
  Check(Sign(Legacy,C32,Fx(0,5,-1)+','+Fx(10,2,4),Sig) and (Sig.Mask[0]=0) and (Sig.Mask[10]=255) and (Sig.Mask[13]=255) and (Sig.Mask[14]=0),'legacy rule: Delphi 6 marker and field');
  Check(Sign(Legacy,C32,Fx(0,1,4)+','+Fx(8,3,4),Sig),'legacy rule: kinds 1 and 3');
  // Delphi 7 DCUs: the start marker is kind 6
  Check(Sign(Legacy,C32,Fx(0,6,-1)+','+Fx(10,2,4),Sig),'legacy rule: Delphi 7 marker of kind 6');
  Check(not Sign(Legacy,C32,Fx(0,6,-1)+','+Fx(10,5,4),Sig),'legacy rule: field of kind 5 rejected');
  Check(not Sign(Legacy,C32,Fx(0,6,-1)+','+Fx(10,4,4),Sig),'legacy rule: field of kind 4 rejected');
  Check(not Sign(Legacy,C32,Fx(0,6,-1)+','+Fx(10,2,2),Sig),'legacy rule: field of width 2 rejected');
  // Delphi 10 Seattle (magic 1E) follows the modern rules
  Check(Sign(Seattle,C32,Fx(0,0,0)+','+Fx(4,5,4)+','+Fx(12,4,4),Sig) and (Sig.Mask[4]=255) and (Sig.Mask[12]=255) and (Sig.Mask[8]=0),'Seattle rule: marker of kind 0 and fields of the kinds 4 and 5');
  Check(not Sign(Seattle,C32,Fx(0,0,0)+','+Fx(4,7,4),Sig),'Seattle rule: unknown kind rejected');
  Check(not Sign(Seattle,C32,Fx(0,6,-1),Sig),'Seattle rule: marker of the legacy kind rejected');
  Check(Sign(Modern,C32,Fx(0,0,0)+','+Fx(4,5,4),Sig),'modern rule unchanged');
  // shortest routine: 12 fixed bytes
  Check(Sign(Seattle,Short12,'',Sig),'12 fixed bytes are indexed');
  Check(not Sign(Seattle,Hx('90',11),'',Sig),'11 fixed bytes are not indexed');
  Check(not Sign(Seattle,Short12,Fx(4,5,4),Sig),'12 bytes with a masked field have too few fixed bytes');
  // names of short routines: only the units System and SysInit
  CreateGUID(G); Dir:=TPath.Combine(TPath.GetTempPath,'NLKB-'+GUIDToString(G)); ForceDirectories(Dir); DB:=TPath.Combine(Dir,'names.nlkb');
  FSys:=TPath.Combine(Dir,'sys.jsonl'); FOth:=TPath.Combine(Dir,'oth.jsonl'); FNs:=TPath.Combine(Dir,'ns.jsonl'); FCls:=TPath.Combine(Dir,'cls.jsonl');
  WriteExport(FSys,'System',['Short'],[SysShort]);
  WriteExport(FOth,'Vcl.Other',['Short2','Long','TBox<Integer>.Get'],[OthShort,'5589E5'+Hx('90',27)+'C3','5589E5'+Hx('91',27)+'C3']);
  WriteExport(FNs,'System.SysUtils',['TStringHelper.Format'],[NsShort]);
  WriteExport(FCls,'System',['TObject.Free'],[ClsShort]);
  B:=TKBBuilder.Create(DB); try Check(ImportDCU(B,FNs,'T-Win32','Fixture','1'),'import short routine of a unit of the namespace System'); Check(ImportDCU(B,FCls,'T-Win32','Fixture','1'),'import short method of System'); Check(ImportDCU(B,FSys,'T-Win32','Fixture','1'),'import short System routine'); Check(ImportDCU(B,FOth,'T-Win32','Fixture','1'),'import other unit'); B.Finish finally B.Free end;
  H:=TKbHints.Create(DB,'T-Win32'); try
    Check(H.NameOf(Unhex(SysShort),4,14,0)='System.Short','short routine of System gets its name');
    Check(H.NameOf(Unhex(OthShort),4,14,0)='','short routine of another unit gets no name');
    Check(H.NameOf(Unhex(NsShort),4,14,0)='','short routine of System.SysUtils gets no name');
    Check(H.NameOf(Unhex(ClsShort),4,14,0)='System.TObject.Free','short method of a class of System gets its name');
    Check(H.NameOf(Unhex('5589E5'+Hx('90',27)+'C3'),4,31,0)='Vcl.Other.Long','long routine of another unit gets its name');
    Check(H.NameOf(Unhex('5589E5'+Hx('91',27)+'C3'),4,31,0)='','instance of a generic type gets no name');
  finally H.Free end;
  TDirectory.Delete(Dir,True); Writeln('RULE TESTS PASSED');
end;
procedure Run;
var B:TKBBuilder; S:TKBService; R:TKBResult; Data:TBytes; Dir,DB,DB2,DB3,Profile:string; Bad:Boolean; G:TGUID; C:TKBCandidate;
begin CreateGUID(G); Dir:=TPath.Combine(TPath.GetTempPath,'NLKB-'+GUIDToString(G)); ForceDirectories(Dir); DB:=TPath.Combine(Dir,'test.nlkb'); DB2:=TPath.Combine(Dir,'extended.nlkb'); DB3:=TPath.Combine(Dir,'rollback.nlkb'); Profile:='D13-Win32-Release';
  B:=TKBBuilder.Create(DB); try
    Check(ImportDCU(B,'tests\fixture.jsonl',Profile,'Fixture','1'),'import DCU');
    Check(not ImportDCU(B,'tests\fixture.jsonl',Profile,'Fixture','1'),'dedup same source and profile');
    Bad:=False; try ImportDCU(B,'tests\truncated.jsonl',Profile,'Fixture','1') except on E:EKBError do Bad:=True end;
    Check(Bad,'reject missing footer and rollback'); B.Finish;
  finally B.Free end;
  S:=TKBService.Create(DB); try
    Check((S.Index.Sources=1) and (S.Index.Routines=4) and (S.Index.Indexed=4),'index counts');
    Data:=Unhex(ExactCode); R:=S.Match(Data,4,Profile); Check((Length(R.Candidates)=2) and R.Ambiguous and (R.SuggestedSymbol=''),'exact collision');
    R:=S.Match(Data,8,Profile); Check(Length(R.Candidates)=0,'architecture isolation'); R:=S.Match(Data,4,'Wrong'); Check(Length(R.Candidates)=0,'profile isolation');
    R:=S.Match(Unhex(DistinctCode),4,Profile); Check((Length(R.Candidates)=1) and (R.SuggestedSymbol='Fixture.Gamma'),'unique exact candidate'); C:=R.Candidates[0]; Check(S.SourceType(C,1)<>'','source-scoped type'); Check(S.Declaration(C)<>'','raw declaration');
    Data:=Unhex(MaskCode); Data[10]:=$AB; Data[11]:=$CD; R:=S.Match(Data,4,Profile); Check((Length(R.Candidates)=1) and (R.Candidates[0].Kind=mkMasked),'relocation-aware match'); Data[20]:=Data[20] xor $01; R:=S.Match(Data,4,Profile); Check(Length(R.Candidates)=0,'fixed byte mismatch');
  finally S.Free end;
  B:=TKBBuilder.Create(DB2,DB); try
    Check(not ImportDCU(B,'tests\fixture.jsonl',Profile,'Fixture','1'),'base dedup'); Check(ImportMAP(B,'tests\fixture.nlmap',Profile,'Fixture','1'),'MAP catalog'); Check(ImportIDR(B,'tests\idr-fixture.jsonl','D7-Win32','Fixture','1'),'IDR export'); B.Finish;
  finally B.Free end;
  S:=TKBService.Create(DB2); try Check(S.Index.Sources=3,'incremental snapshot'); R:=S.Match(Unhex(ExactCode),4,Profile); Check(Length(R.Candidates)=3,'MAP prefix match'); R:=S.Match(Unhex(DistinctCode),4,'D7-Win32'); Check((Length(R.Candidates)=1) and (R.Candidates[0].Symbol='Old.OldRoutine'),'IDR profile match'); finally S.Free end;
  // Truncated on-disk database must fail to open/index.
  TFile.Copy(DB,DB3); with TFileStream.Create(DB3,fmOpenReadWrite) do try Size:=Size-1 finally Free end;
  Bad:=False; try S:=TKBService.Create(DB3); S.Free except on E:Exception do Bad:=True end; Check(Bad,'truncated snapshot rejected');
  TDirectory.Delete(Dir,True); Writeln('ALL NATIVE TESTS PASSED');
end;
begin try Run; RunRules except on E:Exception do begin Writeln(ErrOutput,E.ClassName,': ',E.Message); ExitCode:=1 end end end.
