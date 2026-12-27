// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Real-world corpus regression. Reads files as data; never loads/executes a PE image.
program NativeLensRestoreCorpusRegression;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses
 {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
 System.SysUtils, System.Classes, NativeLens.Restore.Workbench,
 NativeLens.Restore.ResourceTree, NativeLens.Restore.VersionInfo,
 NativeLens.Restore.Icons, NativeLens.Restore.Modernize.Core;

var Checks, Parsed, Writable, ResRead, Noop, Cks, Headers, ResEdit, VEdited,
    MalformedRejected, Cases, Exported, GeneralBlocked:Integer;

procedure Check(X:Boolean;const Why:string);
begin Inc(Checks);if not X then raise Exception.Create(Why);end;
function Load(const Path:string):TBytes;
var F:TFileStream;
begin
 F:=TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite);
 try
   if F.Size>WorkbenchMaxImage then raise ERestoreWorkbench.Create('Budget');
   SetLength(Result,Integer(F.Size));if Length(Result)>0 then F.ReadBuffer(Result[0],Length(Result));
 finally F.Free;end;
end;
procedure Save(const Path:string;const B:TBytes);
var F:TFileStream;
begin
 if FileExists(Path) then raise Exception.Create('Output must be fresh: '+Path);
 F:=TFileStream.Create(Path,fmCreate);try if Length(B)>0 then F.WriteBuffer(B[0],Length(B));finally F.Free;end;
end;
function SafeParse(const B:TBytes):Boolean;
var X:TWorkbenchImage;
begin
 Result:=False;X:=nil;
 try X:=TWorkbenchImage.Create(B);Result:=True;
 except on E:ERestoreWorkbench do begin end;end;
 X.Free;
end;
function IndependentChecksum(const B:TBytes;At:Integer):Cardinal;
var Sum,W:UInt64; I,J:Integer;
begin
 Sum:=0;I:=0;
 while I<Length(B) do begin
  W:=0;
  for J:=0 to 3 do if I+J<Length(B) then
   if not ((I+J>=At) and (I+J<At+4)) then
    W:=W or (UInt64(B[I+J]) shl (8*J));
  Sum:=Sum+W;Inc(I,4);
 end;
 repeat Sum:=(Sum and $FFFFFFFF)+(Sum shr 32); until Sum<=High(Cardinal);
 Sum:=(Sum and $FFFF)+(Sum shr 16);Sum:=(Sum and $FFFF)+(Sum shr 16);
 Result:=Cardinal((Sum and $FFFF)+UInt64(Length(B)));
end;
procedure CheckCorrupt(const B:TBytes; Pe, Opt:Integer);
var X:TBytes; Good:Boolean;
begin
 X:=Copy(B);X[0]:=0;Good:=SafeParse(X);Check(not Good,'Bad DOS header accepted');Inc(MalformedRejected);
 X:=Copy(B);X[Pe]:=0;Good:=SafeParse(X);Check(not Good,'Bad PE signature accepted');Inc(MalformedRejected);
 X:=Copy(B);X[Opt]:=0;X[Opt+1]:=0;Good:=SafeParse(X);Check(not Good,'Bad optional-header magic accepted');Inc(MalformedRejected);
end;
function Reuse(const B:TBytes;const Rows:TModernResourceList):Boolean;
var C:TBytes;
begin
 C:=ModernWriteResources(B,Rows);Result:=ModernBytesEqual(B,C);
end;
var Paths:TStringList; Base,OutDir,Name,Status,Phases:string; B,C,D,EData,V:TBytes;
  Image:TWorkbenchImage; R, Existing:TModernResource; Rows,After:TModernResourceList;
  Options:TModernOptions; Changes:TVersionChanges; I,J,K,Idx,Opt,P:Integer;
  CanWrite,HasVersion,DoneResource:Boolean; ValidBytes:Int64;
begin
 if ParamCount<>2 then begin Writeln('Usage: CorpusRegression input-paths.txt fresh-output-dir');Halt(2);end;
 Paths:=TStringList.Create;Options:=nil;
 try
  Paths.LoadFromFile(ParamStr(1));OutDir:=IncludeTrailingPathDelimiter(ParamStr(2));ForceDirectories(OutDir);
  Options:=TModernOptions.Create('risk-accepted=true'#10'allow-signature-invalidation=true'#10'nx=enable'#10'large-address=enable'#10'checksum=true');
  for I:=0 to Paths.Count-1 do begin
   Base:=Paths[I];Name:='case-'+Format('%.4d',[I]);Status:='';Phases:='';
   try B:=Load(Base);except on X:Exception do begin Inc(GeneralBlocked);Continue;end;end;
   if Length(B)<$100 then begin Inc(GeneralBlocked);Continue;end;
   Image:=nil;
   try
    Image:=TWorkbenchImage.Create(B);Inc(Parsed);
    P:=Integer(ModernRead(B,$3C,4));Opt:=P+24;
    CheckCorrupt(B,P,Opt);
    Image.ValidateForWrite;
    ModernRequireEditable(B,True);Inc(Writable);
    CanWrite:=True;
   except on X:ERestoreWorkbench do begin Inc(GeneralBlocked);CanWrite:=False;end;
   end;
   Image.Free;
   if not CanWrite then Continue;
   try
    C:=ModernChecksum(B);Check(Length(C)=Length(B),'Checksum must preserve file length');
    Check(ModernRead(C,Opt+64,4)=IndependentChecksum(B,Opt+64),'Independent checksum for real PE');
    D:=Copy(C); Move(B[Opt+64],D[Opt+64],4);
    Check(ModernBytesEqual(B,D),'Checksum changed bytes outside its field');
    D:=ModernChecksum(C);Check(ModernBytesEqual(C,D),'Checksum idempotent on corpus');
    Inc(Cks);
    if Exported<45 then begin Save(OutDir+Name+'.checksum.bin',C);Writeln(Name,#9,'checksum',#9,Base);end;
   except on X:ERestoreWorkbench do begin Writeln(Name,#9,'checksum-refused',#9,X.Message);Continue;end;end;
   try
    C:=ModernApplyHeaders(B,Options);D:=ModernApplyHeaders(C,Options);
    Check(ModernBytesEqual(C,D),'Risk opt-in header operation must be idempotent');
    Check((ModernRead(C,Opt+70,2) and $100)<>0,'NX must be set');
    Check((ModernRead(C,P+22,2) and $20)<>0,'LAA must be set');
    Inc(Headers);
    if Exported<45 then begin Save(OutDir+Name+'.headers.bin',C);Writeln(Name,#9,'headers',#9,Base);end;
   except on X:ERestoreWorkbench do Writeln(Name,#9,'headers-refused',#9,X.Message);end;
   try
    Rows:=ModernResources(B);Inc(ResRead);
    if Length(Rows)>0 then begin
      Check(Reuse(B,Rows),'Unchanged resource inventory must be byte-exact no-op');Inc(Noop);
    end;
   except on X:ERestoreWorkbench do begin Writeln(Name,#9,'resources-refused',#9,X.Message);Continue;end;end;
   if (Length(Rows)=0) or (Exported>=45) then Continue;
   try
     Existing:=Default(TModernResource);Existing.TypeKey:='#10';Existing.NameKey:='name:NL_TEST';Existing.Language:=1033;
     if ModernResourceIndex(Rows,Existing.TypeKey,Existing.NameKey,Existing.Language)>=0 then Continue;
     EData:=TEncoding.UTF8.GetBytes('NativeLens resource regression. Static fixture only.');
     ModernPutResource(Rows,Existing.TypeKey,Existing.NameKey,Existing.Language,65001,EData);
     C:=ModernWriteResources(B,Rows);After:=ModernResources(C);
     Check(Length(After)=Length(Rows),'New resource count');
     for J:=0 to High(Rows) do begin
       Idx:=ModernResourceIndex(After,Rows[J].TypeKey,Rows[J].NameKey,Rows[J].Language);
       Check(Idx>=0,'Resource key preserved');
       Check((After[Idx].CodePage=Rows[J].CodePage) and ModernBytesEqual(After[Idx].Data,Rows[J].Data),'All resource bytes & metadata preserved');
     end;
     D:=ModernWriteResources(C,After);Check(ModernBytesEqual(C,D),'Real corpus write must be idempotent');
     C:=ModernChecksum(C);
     Inc(ResEdit);Save(OutDir+Name+'.resource.bin',C);Writeln(Name,#9,'resource',#9,Base);
     Inc(Exported);
   except on X:ERestoreWorkbench do Writeln(Name,#9,'resource-edit-refused',#9,X.Message);end;
  end;
  Check(Parsed>=100,'Corpus selection did not exercise enough PE files');
  Check(Writable>=50,'Insufficient writable corpus coverage');
  Check(Cks>=50,'Insufficient checksum cases');
  Check(ResRead>=30,'Insufficient real resource tables');
  Check(ResEdit>=10,'Insufficient real resource rewrite cases');
  Check(MalformedRejected>=300,'Insufficient hard-refused malformed PE cases');
  Writeln('PASS corpus parsed=',Parsed,' writable=',Writable,' checksum=',Cks,' headers=',Headers,
          ' resource_inventory=',ResRead,' resource_noop=',Noop,' resource_edit=',ResEdit,
          ' malformed_rejected=',MalformedRejected,' other_refused=',GeneralBlocked,' assertions=',Checks);
  Writeln('No PE image was executed.');
 finally Options.Free;Paths.Free;end;
end.
