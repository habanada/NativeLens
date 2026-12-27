// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RestoreModernizeChecks;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
 System.SysUtils, System.Classes, NativeLens.Restore.Workbench, NativeLens.Restore.ResourceTree,
 NativeLens.Restore.VersionInfo, NativeLens.Restore.Icons, NativeLens.Restore.Modernize.Core;
var Checks:Integer;
procedure Check(OK:Boolean;const Why:string);
begin Inc(Checks); if not OK then raise Exception.Create(Why); end;
procedure Put(var B:TBytes; P,W:Integer;V:UInt64);
begin ModernStore(B,P,W,V);end;
function Get(const B:TBytes;P,W:Integer):UInt64;
begin Result:=ModernRead(B,P,W);end;
function Fixture(Is64: Boolean): TBytes;
var OptSize, I: Integer;
begin
  SetLength(Result, $400); FillChar(Result[0], Length(Result), 0);
  Put(Result, 0, 2, $5A4D); Put(Result, $3C, 4, $80); Put(Result, $80, 4, $4550);
  if Is64 then begin Put(Result, $84, 2, $8664); OptSize := $F0; end
  else begin Put(Result, $84, 2, $14C); OptSize := $E0; end;
  Put(Result, $86, 2, 1); Put(Result, $94, 2, OptSize); Put(Result, $96, 2, $22);
  Put(Result, $9C, 4, $200); Put(Result, $A8, 4, $1000); Put(Result, $AC, 4, $1000);
  if Is64 then
  begin
    Put(Result, $98, 2, $20B); Put(Result, $B0, 8, $140000000);
    Put(Result, $E0, 8, $100000); Put(Result, $E8, 8, $1000);
    Put(Result, $F0, 8, $100000); Put(Result, $F8, 8, $1000); Put(Result, $104, 4, 16);
  end
  else
  begin
    Put(Result, $98, 2, $10B); Put(Result, $B0, 4, $1000); Put(Result, $B4, 4, $400000);
    Put(Result, $E0, 4, $100000); Put(Result, $E4, 4, $1000);
    Put(Result, $E8, 4, $100000); Put(Result, $EC, 4, $1000); Put(Result, $F4, 4, 16);
  end;
  Put(Result, $B8, 4, $1000); Put(Result, $BC, 4, $200);
  Put(Result, $D0, 4, $2000); Put(Result, $D4, 4, $200); Put(Result, $DC, 2, 3);
  I := $98 + OptSize; Result[I] := Ord('.'); Result[I+1] := Ord('t'); Result[I+2] := Ord('e');
  Result[I+3] := Ord('x'); Result[I+4] := Ord('t');
  Put(Result, I+8, 4, $200); Put(Result, I+12, 4, $1000); Put(Result, I+16, 4, $200);
  Put(Result, I+20, 4, $200); Put(Result, I+36, 4, $60000020);
  for I := $200 to $3FF do Result[I] := Byte(I and $FF);
end;

function Headers(const B: TBytes; const Recipe: string): TBytes;
var O: TModernOptions;
begin O := TModernOptions.Create(Recipe); try Result := ModernApplyHeaders(B,O); finally O.Free; end; end;
procedure RejectHeaders(const B: TBytes; const Recipe: string);
var Failed: Boolean; C: TBytes;
begin Failed:=False; try C:=Headers(B,Recipe); except on E: ERestoreWorkbench do Failed:=True; end; Check(Failed,'Expected header rejection: '+Recipe); end;
procedure OptionsAndHeaders;
const BadRecipes:array[0..5] of string=('bogus=true','nx=yes','dpi=system'#10'dpi=unaware','manifest-language=65536','file-version=1.2.3.65536','file-version=1.2.3.4.5');
var B,C: TBytes; O: TModernOptions; Failed: Boolean; S: string; I: Integer; Image:TWorkbenchImage;
begin
  for S in BadRecipes do
  begin Failed:=False; try O:=TModernOptions.Create(S); O.Free; except on E: ERestoreWorkbench do Failed:=True; end; Check(Failed,'Reject recipe: '+S); end;
  B:=Fixture(False); Check(not ModernApplicationOverlay(B),'No application overlay');
  C:=Copy(B); SetLength(C,Length(C)+16); Check(not ModernApplicationOverlay(C),'Zero overlay padding is not application data');
  C[High(C)]:=1; Check(ModernApplicationOverlay(C),'Nonzero application overlay detected');
  C:=Headers(B,'checksum=keep'); Check(ModernBytesEqual(B,C),'Explicit checksum keep preserves all bytes');
  RejectHeaders(B,'nx=enable'); RejectHeaders(B,'risk-accepted=true'#10'aslr=enable');
  RejectHeaders(B,'risk-accepted=true'#10'high-entropy=enable');
  C:=Headers(B,'risk-accepted=true'#10'nx=enable'#10'large-address=enable'#10'terminal-server=enable'#10'subsystem-version=6.1');
  Check(Get(C,$DE,2) and $8100=$8100,'NX/TSA bits'); Check(Get(C,$96,2) and $20<>0,'LAA bit');
  Check((Get(C,$C8,2)=6) and (Get(C,$CA,2)=1),'Subsystem version');
  Check(ModernBytesEqual(C,ModernChecksum(C)),'Checksum idempotent');
  for I:=0 to 1 do
  begin
    B:=Fixture(I=1); Image:=TWorkbenchImage.Create(B);
    try if I=0 then C:=Image.RebuildRelocations('0x1020'#9'3') else C:=Image.RebuildRelocations('0x1020'#9'10'); finally Image.Free; end;
    if I=0 then C:=Headers(C,'risk-accepted=true'#10'aslr=enable')
    else C:=Headers(C,'risk-accepted=true'#10'large-address=enable'#10'high-entropy=enable');
    Check(Get(C,$DE,2) and $40<>0,'ASLR enabled on validated table');
    if I=1 then Check(Get(C,$DE,2) and $20<>0,'High entropy enabled');
  end;
  B:=Fixture(False); Put(B,$F8+4*8,4,Length(B)); Put(B,$F8+4*8+4,4,16); SetLength(B,Length(B)+16);
  RejectHeaders(B,'checksum=true'); C:=Headers(B,'allow-signature-invalidation=true');
  Check(Get(C,$F8+4*8,4)=Length(B)-16,'Certificate offset retained');
  B[High(B)]:=1; Check(not ModernApplicationOverlay(B),'Certificate bytes are not an application overlay');
  Writeln('PASS strict recipes, opt-in gates, header changes, ASLR prerequisites and checksum');
end;
procedure VersionAndResources;
var Rows,After:TModernResourceList; V,B,C,D:TBytes; E:TVersionChanges; S:string; I:Integer; Failed:Boolean;
begin
 E:=Default(TVersionChanges); E.FileVersion:='65535.2.3.4'; E.ProductVersion:='4.3.2.1'; E.MarkPatched:=True;
 SetLength(E.Text,2); E.Text[0].Key:='CompanyName'; E.Text[0].Value:='Example'; E.Text[1].Key:='PrivateBuild'; E.Text[1].Value:='edited';
 V:=ModernVersionEdit(nil,E,1033,False); S:=ModernVersionSummary(V);
 Check(Pos('Fixed.FileVersion=65535.2.3.4',S)>0,'Fixed file version'); Check(Pos('CompanyName=Example',S)>0,'Version text');
 Check(Pos('PrivateBuild=edited',S)>0,'Private build text');
 E:=Default(TVersionChanges); SetLength(E.Text,1); E.Text[0].Key:='Comments'; E.Text[0].Value:='New comment';
 V:=ModernVersionEdit(V,E,1033,False); S:=ModernVersionSummary(V); Check(Pos('CompanyName=Example',S)>0,'Unselected version key preserved');
 Check(Pos('Comments=New comment',S)>0,'Selected version key changed');
 for I:=0 to 1 do
 begin
  B:=Fixture(I=1); Rows:=nil;
  ModernPutResource(Rows,'#16','#1',1033,1200,V);
  ModernPutResource(Rows,'#10','name:APP_DATA',0,0,TEncoding.UTF8.GetBytes('unchanged payload'));
  ModernPutResource(Rows,'#10','name:App_Data',0,0,TEncoding.UTF8.GetBytes('case distinct payload'));
  ModernPutResource(Rows,'#24','#1',0,65001,TEncoding.UTF8.GetBytes('<assembly/>'));
  C:=ModernWriteResources(B,Rows); After:=ModernResources(C);
  Check(Length(After)=4,'Resource identities retained');
  Check(ModernBytesEqual(After[ModernResourceIndex(After,'#16','#1',1033)].Data,V),'Version payload roundtrip');
  D:=ModernWriteResources(C,After); Check(ModernBytesEqual(C,D),'Resource identity no-op');
  Rows:=After; ModernPutResource(Rows,'#10','name:APP_DATA',0,0,TEncoding.UTF8.GetBytes('changed payload'));
  D:=ModernWriteResources(C,Rows); After:=ModernResources(D);
  Check(ModernBytesEqual(After[ModernResourceIndex(After,'#16','#1',1033)].Data,V),'Other resource payload preserved');
 end;
 Failed:=False; C:=Copy(V); Put(C,0,2,7); try S:=ModernVersionSummary(C); except on X:ERestoreWorkbench do Failed:=True; end;
 Check(Failed,'Reject malformed version length');
 Writeln('PASS VERSIONINFO fixed/text changes, preserved keys, PE32/PE32+ resource rebuild and no-op');
end;
function IcoFixture:TBytes;
var P:Integer;
begin
 SetLength(Result,22+40+16*16*4+16*4); FillChar(Result[0],Length(Result),0);
 Put(Result,2,2,1); Put(Result,4,2,1); Result[6]:=16;Result[7]:=16;Put(Result,10,2,1);Put(Result,12,2,32);
 Put(Result,14,4,Length(Result)-22);Put(Result,18,4,22);P:=22;
 Put(Result,P,4,40);Put(Result,P+4,4,16);Put(Result,P+8,4,32);Put(Result,P+12,2,1);Put(Result,P+14,2,32);
end;
procedure IconsAndEncoding;
var B,C:TBytes; Rows:TModernResourceList; S:string; N:Integer; Failed:Boolean;
begin
 B:=WorkbenchParseHex('00 00 01 00 01 00 01 01 00 00 01 00 20 00 46 00 00 00 16 00 00 00 89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52 00 00 00 01 00 00 00 01 08 06 00 00 00 1f 15 c4 89 00 00 00 0d 49 44 41 54 78 9c 63 50 70 48 f8 0f 00 03 04 01 c0 80 28 70 da 00 00 00 00 49 45 4e 44 ae 42 60 82'); Check(Pos('1x1 32-bit PNG',ModernIconSummary(B))>0,'PNG frame with CRC validation');
 C:=Copy(B); C[Length(C)-1]:=C[Length(C)-1] xor 1;Failed:=False;try S:=ModernIconSummary(C);except on X:ERestoreWorkbench do Failed:=True;end;Check(Failed,'Corrupt PNG CRC rejected');
 B:=IcoFixture; Check(Pos('16x16 32-bit DIB',ModernIconSummary(B))>0,'ICO frame summary'); Rows:=nil;
 ModernReplaceIcon(Rows,'#1',1033,B); N:=Length(Rows); Check(N=2,'Icon and group added');
 ModernReplaceIcon(Rows,'#1',1033,B); Check(Length(Rows)=N,'Repeated icon reuses frames');
 ModernReplaceIcon(Rows,'#2',1033,B); Check(Length(Rows)=N+1,'Second group shares identical frame');
 C:=ModernWriteResources(Fixture(False),Rows); Rows:=ModernResources(C); Check(Length(Rows)=3,'Icons survive resource writer');
 C:=Copy(B);SetLength(C,62);Put(C,14,4,40);Failed:=False;try S:=ModernIconSummary(C);except on X:ERestoreWorkbench do Failed:=True;end;Check(Failed,'Truncated ICO pixels rejected');
 C:=Copy(B);Put(C,18,4,High(Cardinal));Failed:=False;try S:=ModernIconSummary(C);except on X:ERestoreWorkbench do Failed:=True;end;Check(Failed,'Reject invalid ICO offset');
 S:='<assembly/>'; B:=TEncoding.Unicode.GetBytes(S);Check(ModernDecodeXml(B)=S,'UTF16LE autodetection');
 B:=TEncoding.UTF8.GetBytes(S);Check(ModernDecodeXml(B)=S,'UTF8 decode');
 SetLength(B,4); B[0]:=$FF;B[1]:=$FE;B[2]:=$00;B[3]:=$DC;Failed:=False;
 try S:=ModernDecodeXml(B);except on X:ERestoreWorkbench do Failed:=True;end;Check(Failed,'Invalid UTF16 surrogate rejected');
 Writeln('PASS ICO resource groups, frame reuse, bounds and strict manifest text decoding');
end;
begin
 try
  OptionsAndHeaders;VersionAndResources;IconsAndEncoding;
  Writeln('PASS 3 focused groups; ',Checks,' assertions. PE images were not executed.');
 except on E:Exception do begin Writeln('FAIL ',E.ClassName,': ',E.Message);Halt(1);end;end;
end.
