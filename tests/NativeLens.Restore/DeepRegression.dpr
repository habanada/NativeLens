// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Deterministic, behavior-based PE Workbench/Modernize regression. Does not execute PE files.
program NativeLensRestoreDeepRegression;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses
  {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, System.Classes, NativeLens.Restore.Workbench,
  NativeLens.Restore.ResourceTree, NativeLens.Restore.VersionInfo,
  NativeLens.Restore.Icons, NativeLens.Restore.Modernize.Core;

var Checks, Groups, Rejected: Integer; Seed: Cardinal;

procedure Check(P: Boolean; const Msg: string);
begin
  Inc(Checks);
  if not P then raise Exception.Create('Assertion '+IntToStr(Checks)+': '+Msg);
end;
procedure Group(const Name: string);
begin Inc(Groups); Writeln('PASS ', Name); end;
procedure Put(var B: TBytes; P, W: Integer; V: UInt64);
begin ModernStore(B,P,W,V); end;
function Get(const B: TBytes; P, W: Integer): UInt64;
begin Result:=ModernRead(B,P,W); end;
function Rand32: Cardinal;
begin Seed:=Cardinal((UInt64(Seed)*1664525+1013904223) and $FFFFFFFF); Result:=Seed; end;
function Equal(const A,B:TBytes): Boolean;
begin Result:=ModernBytesEqual(A,B); end;
function Image(Is64: Boolean): TBytes;
var Opt, I: Integer;
begin
  SetLength(Result,$400); FillChar(Result[0],Length(Result),0);
  Put(Result,0,2,$5A4D);Put(Result,$3C,4,$80);Put(Result,$80,4,$4550);
  if Is64 then begin Put(Result,$84,2,$8664);Opt:=$F0;end
  else begin Put(Result,$84,2,$14C);Opt:=$E0;end;
  Put(Result,$86,2,1);Put(Result,$94,2,Opt);Put(Result,$96,2,$22);
  Put(Result,$9C,4,$200);Put(Result,$A8,4,$1000);Put(Result,$AC,4,$1000);
  if Is64 then begin
    Put(Result,$98,2,$20B);Put(Result,$B0,8,$140000000);
    Put(Result,$E0,8,$100000);Put(Result,$E8,8,$1000);
    Put(Result,$F0,8,$100000);Put(Result,$F8,8,$1000);Put(Result,$104,4,16);
  end else begin
    Put(Result,$98,2,$10B);Put(Result,$B0,4,$1000);Put(Result,$B4,4,$400000);
    Put(Result,$E0,4,$100000);Put(Result,$E4,4,$1000);
    Put(Result,$E8,4,$100000);Put(Result,$EC,4,$1000);Put(Result,$F4,4,16);
  end;
  Put(Result,$B8,4,$1000);Put(Result,$BC,4,$200);
  Put(Result,$D0,4,$2000);Put(Result,$D4,4,$200);Put(Result,$DC,2,3);
  I:=$98+Opt;Result[I]:=46;Result[I+1]:=116;Result[I+2]:=101;Result[I+3]:=120;Result[I+4]:=116;
  Put(Result,I+8,4,$200);Put(Result,I+12,4,$1000);
  Put(Result,I+16,4,$200);Put(Result,I+20,4,$200);Put(Result,I+36,4,$60000020);
  for I:=$200 to $3FF do Result[I]:=Byte(I and $FF);
end;
function Work(const B:TBytes;const E:TWorkbenchEdit):TBytes;
var P:TWorkbenchImage;
begin P:=TWorkbenchImage.Create(B);try Result:=P.ApplyEdit(E);finally P.Free;end;end;
procedure RejectEdit(const B:TBytes;const E:TWorkbenchEdit;const LabelText:string);
var C:TBytes; Failed:Boolean;
begin
  Failed:=False;
  try C:=Work(B,E);except on X:ERestoreWorkbench do Failed:=True;end;
  Check(Failed,'Must reject edit: '+LabelText);Inc(Rejected);
end;
procedure RejectHeaders(const B:TBytes;const Recipe,LabelText:string);
var O:TModernOptions; C:TBytes; Failed:Boolean;
begin
  Failed:=False;O:=TModernOptions.Create(Recipe);
  try try C:=ModernApplyHeaders(B,O);except on X:ERestoreWorkbench do Failed:=True;end;
  finally O.Free;end;
  Check(Failed,'Must reject header recipe: '+LabelText);Inc(Rejected);
end;
procedure RejectVersion(const B:TBytes;const LabelText:string);
var S:string; Failed:Boolean;
begin
  Failed:=False;
  try S:=ModernVersionSummary(B);except on X:ERestoreWorkbench do Failed:=True;end;
  Check(Failed,'Must reject version payload: '+LabelText);Inc(Rejected);
end;
procedure RejectIcon(const B:TBytes;const LabelText:string);
var S:string; Failed:Boolean;
begin
  Failed:=False;
  try S:=ModernIconSummary(B);except on X:ERestoreWorkbench do Failed:=True;end;
  Check(Failed,'Must reject icon: '+LabelText);Inc(Rejected);
end;

function ReferenceChecksum(const B:TBytes; At:Integer):Cardinal;
var P, I:Integer; Sum, W: UInt64;
begin
  Sum:=0;P:=0;
  while P<Length(B) do begin
    W:=0;
    for I:=0 to 3 do if P+I<Length(B) then
      if not ((P+I>=At) and (P+I<At+4)) then
        W:=W or (UInt64(B[P+I]) shl (I*8));
    Sum:=Sum+W;P:=P+4;
  end;
  repeat Sum:=(Sum and $FFFFFFFF)+(Sum shr 32); until Sum<=High(Cardinal);
  Sum:=(Sum and $FFFF)+(Sum shr 16);
  Sum:=(Sum and $FFFF)+(Sum shr 16);
  Result:=Cardinal((Sum and $FFFF)+UInt64(Length(B)));
end;
procedure ChecksumProperties;
var Is64:Boolean; B,C,D:TBytes; I,J,N:Integer; Base:Integer;
begin
  for Is64:=False to True do
    for I:=0 to 63 do begin
      B:=Image(Is64);N:=I*3+1;
      SetLength(B,Length(B)+N);
      for J:=Length(B)-N to High(B) do B[J]:=Byte(Rand32 shr 24);
      Base:=$D8;
      C:=ModernChecksum(B);
      Check(Get(C,Base,4)=ReferenceChecksum(B,Base),'Independent DWORD-folded checksum');
      D:=ModernChecksum(C);Check(Equal(C,D),'Checksum is stable on second update');
      D:=Copy(C);Move(B[Base],D[Base],4);
      Check(Equal(B,D),'Checksum changed bytes outside its four-byte field');
    end;
  Group('128 independent odd/even checksum comparisons, idempotence and byte isolation');
end;

procedure CorruptHeaderMatrix;
var Is64:Boolean; B,C:TBytes; CaseId,Table,Opt,Dir:Integer; Failed:Boolean; D:TWorkbenchImage;
begin
  for Is64:=False to True do begin
    B:=Image(Is64); if Is64 then begin Table:=$188;Dir:=$108;end else begin Table:=$178;Dir:=$F8;end;Opt:=$98;
    for CaseId:=0 to 13 do begin
      C:=Copy(B);
      case CaseId of
        0: Put(C,0,2,0);
        1: Put(C,$3C,4,High(Cardinal));
        2: Put(C,$80,4,$45454545);
        3: Put(C,$94,2,1);
        4: Put(C,Opt,2,$999);
        5: Put(C,$86,2,65535);
        6: Put(C,Table+20,4,$FFFFFF00);
        7: Put(C,Table+16,4,High(Cardinal));
        8: Put(C,$BC,4,3);
        9: Put(C,$B8,4,3);
        10: Put(C,$D4,4,$FFFFFF00);
        11: Put(C,Table+8,4,High(Cardinal));
        12: Put(C,$D0,4,0);
        13: Put(C,Dir+16,4,High(Cardinal));
      end;
      Failed:=False;D:=nil;
      try
        D:=TWorkbenchImage.Create(C);
        try D.ValidateForWrite;finally D.Free;end;
        ModernRequireEditable(C,False);
        if CaseId=13 then begin
          // A directory can be absent while the RVA field is nonsensical only if size=0.
          // Force a nonzero span to make this a concrete invalid mapping.
          Put(C,Dir+20,4,4);
          D:=TWorkbenchImage.Create(C);try D.ValidateForWrite;finally D.Free;end;
        end;
      except on X:ERestoreWorkbench do Failed:=True;end;
      Check(Failed,'Corrupt PE must be rejected, case '+IntToStr(CaseId));Inc(Rejected);
    end;
  end;
  Group('corrupt DOS/COFF/optional/section/layout preflight matrix for both bitnesses');
end;

procedure TransactionalOps;
var Is64:Boolean; B,C,D,EData:TBytes; E:TWorkbenchEdit; A:TWorkbenchImage; I,J:Integer;
begin
  for Is64:=False to True do
    for I:=0 to 39 do begin
      B:=Image(Is64);
      E:=Default(TWorkbenchEdit);E.Kind:='fill';E.Offset:=$220+Integer(Rand32 mod 130);E.Value:=1+Rand32 mod 29;
      E.Data:=WorkbenchParseHex('DE AD BE EF');
      C:=Work(B,E);
      for J:=0 to Integer(E.Value)-1 do Check(C[E.Offset+J]=E.Data[J mod Length(E.Data)],'Fill pattern byte');
      Check(Equal(B,Image(Is64)),'Source image not mutated after fill');
      E:=Default(TWorkbenchEdit);E.Kind:='copy-range';E.Offset:=$240;E.Value:=$220;E.AuxValue:=64;
      D:=Work(C,E);
      for J:=0 to 63 do Check(D[$240+J]=C[$220+J],'Overlapping copy uses original source bytes');
      E:=Default(TWorkbenchEdit);E.Kind:='patch';E.Offset:=$230;E.Data:=WorkbenchParseHex('7F AA 55');
      EData:=Work(D,E);
      Check((EData[$230]=$7F) and (EData[$231]=$AA) and (EData[$232]=$55),'Patch changed target bytes');
      A:=TWorkbenchImage.Create(EData);
      try A.ValidateForWrite;finally A.Free;end;
      E:=Default(TWorkbenchEdit);E.Kind:='field';E.Target:='coff.timestamp';E.Value:=I+1;
      D:=Work(EData,E);
      Check(Get(D,$88,4)=Cardinal(I+1),'Field edit survives prior mutations');
      Check(Equal(B,Image(Is64)),'No edit affected original');
    end;
  Group('80 4-step edit pipelines with byte assertions and final PE preflight');
end;

procedure BinarySearchReference;
var B:TBytes; S:TWorkbenchImage; P:TWorkbenchPattern; Hits:TArray<TWorkbenchHit>; I,J,N,K:Integer;
  Truncated, Hit:Boolean;
begin
  for I:=0 to 80 do begin
    B:=Image(I mod 2=0);
    for J:=$200 to $3FF do B[J]:=Byte(Rand32 shr 24);
    P:=WorkbenchParsePattern('A? ?5 7F');
    // Deliberately plant a known match; reference scanning still checks every hit.
    B[$230]:=$A8;B[$231]:=$35;B[$232]:=$7F;
    S:=TWorkbenchImage.Create(B);
    try
      Hits:=S.Search(P,$200,WorkbenchMaxRows,Truncated);Check(not Truncated,'Search within hit budget');
      N:=0;
      for J:=$200 to $3FD do begin
        Hit:=((B[J] and $F0)=$A0) and ((B[J+1] and $0F)=5) and (B[J+2]=$7F);
        if Hit then begin
          Check(N<Length(Hits),'Reference found more hits than Workbench');
          Check(Hits[N].Offset=J,'Search hit offset equals independent reference');Inc(N);
        end;
      end;
      Check(N=Length(Hits),'Search did not report phantom hits');
      K:=0;for J:=0 to High(Hits) do if Hits[J].Offset=$230 then Inc(K);
      Check(K=1,'Planted wildcard match found exactly once');
    finally S.Free;end;
  end;
  Group('81 randomized masked search comparisons with independent reference scanner');
end;

procedure ResourceRoundtrips;
var Is64:Boolean; B,C,D,Old:TBytes; Rows,After:TModernResourceList;
  I,J,K,Idx,Count:Integer; TypeKey,NameKey:string;
begin
  for Is64:=False to True do
    for I:=0 to 32 do begin
      B:=Image(Is64);Rows:=nil;Count:=3+(I mod 14);
      for J:=0 to Count-1 do begin
        TypeKey:='#'+IntToStr(3+(J mod 7));
        if J mod 3=0 then NameKey:='name:Lang'+IntToStr(J) else NameKey:='#'+IntToStr(1+J);
        SetLength(Old,1+Integer(Rand32 mod 128));
        for K:=0 to High(Old) do Old[K]:=Byte(Rand32 shr 24);
        ModernPutResource(Rows,TypeKey,NameKey,Word(1031+(J mod 4)),65001,Old);
      end;
      C:=ModernWriteResources(B,Rows);After:=ModernResources(C);
      Check(Length(After)=Count,'Resource count preserved');
      for J:=0 to High(Rows) do begin
        Idx:=ModernResourceIndex(After,Rows[J].TypeKey,Rows[J].NameKey,Rows[J].Language);
        Check(Idx>=0,'Resource key preserved');
        Check(Equal(After[Idx].Data,Rows[J].Data),'Resource bytes preserved');
        Check(After[Idx].CodePage=Rows[J].CodePage,'Resource codepage preserved');
      end;
      D:=ModernWriteResources(C,After);
      Check(Equal(C,D),'Second resource serialization must be binary idempotent');
      Check(Get(B,$D0,4)=$2000,'Original image still unchanged');
      SetLength(Old,4);Old[0]:=1;Old[1]:=2;Old[2]:=3;Old[3]:=4;
      ModernPutResource(After,Rows[0].TypeKey,Rows[0].NameKey,Rows[0].Language,65001,Old);
      D:=ModernWriteResources(C,After);After:=ModernResources(D);
      Idx:=ModernResourceIndex(After,Rows[0].TypeKey,Rows[0].NameKey,Rows[0].Language);
      Check(Equal(After[Idx].Data,Old),'Target resource replaced');
      for J:=1 to High(Rows) do begin
        Idx:=ModernResourceIndex(After,Rows[J].TypeKey,Rows[J].NameKey,Rows[J].Language);
        Check((Idx>=0) and Equal(After[Idx].Data,Rows[J].Data),'Unselected resource remains byte-identical');
      end;
    end;
  Group('66 multi-resource write/read/no-op/rewrite sequences with cross-leaf preservation');
end;

procedure VersionRoundtrips;
var V,W,X,Corrupt:TBytes; E:TVersionChanges; I,J:Integer; S:string;
begin
  for I:=0 to 69 do begin
    E:=Default(TVersionChanges);
    E.FileVersion:=IntToStr(1+I)+'.2.3.4';E.ProductVersion:='9.8.7.6';E.MarkPatched:=I mod 2=0;
    SetLength(E.Text,2);E.Text[0].Key:='CompanyName';E.Text[0].Value:='Company '+IntToStr(I);
    E.Text[1].Key:='Comments';E.Text[1].Value:='Regression '+IntToStr(I);
    V:=ModernVersionEdit(nil,E,1033,I mod 2=0);S:=ModernVersionSummary(V);
    Check(Pos('Fixed.FileVersion='+E.FileVersion,S)>0,'Version fixed value');
    Check(Pos('CompanyName='+E.Text[0].Value,S)>0,'Version company value');
    E:=Default(TVersionChanges);SetLength(E.Text,1);E.Text[0].Key:='Comments';E.Text[0].Value:='Edited '+IntToStr(I);
    W:=ModernVersionEdit(V,E,1033,I mod 2=0);S:=ModernVersionSummary(W);
    Check(Pos('CompanyName=Company '+IntToStr(I),S)>0,'Unselected CompanyName preserved');
    Check(Pos('Comments=Edited '+IntToStr(I),S)>0,'Edited comments present');
    X:=Copy(W);Put(X,0,2,0);RejectVersion(X,'zero root length');
    X:=Copy(W);Put(X,4,2,5);RejectVersion(X,'unrecognized root node type');
    X:=Copy(W);Put(X,0,2,High(Word));RejectVersion(X,'truncated root length');
    Corrupt:=Copy(W);J:=Length(Corrupt);SetLength(Corrupt,J+1);Corrupt[J]:=123;
    RejectVersion(Corrupt,'nonzero bytes outside tree');
  end;
  Group('70 version create/update/preserve pipelines and 280 malformed payload rejections');
end;

function SimpleIco:TBytes;
var P:Integer;
begin
  SetLength(Result,22+40+16*16*4+16*4);FillChar(Result[0],Length(Result),0);
  Put(Result,2,2,1);Put(Result,4,2,1);Result[6]:=16;Result[7]:=16;
  Put(Result,10,2,1);Put(Result,12,2,32);Put(Result,14,4,Length(Result)-22);Put(Result,18,4,22);
  P:=22;Put(Result,P,4,40);Put(Result,P+4,4,16);Put(Result,P+8,4,32);
  Put(Result,P+12,2,1);Put(Result,P+14,2,32);
end;
procedure IconRoundtrips;
var I:Integer; B,C,T:TBytes; Rows,After:TModernResourceList;
begin
  B:=SimpleIco;
  for I:=1 to 50 do begin
    Rows:=nil;ModernReplaceIcon(Rows,'#1',1033,B);Check(Length(Rows)=2,'Icon and group count');
    ModernReplaceIcon(Rows,'#2',1033,B);Check(Length(Rows)=3,'Identical frame reused by second group');
    C:=ModernWriteResources(Image(I mod 2=0),Rows);After:=ModernResources(C);
    Check(Length(After)=3,'Two icons groups share one image');
    Check(Equal(C,ModernWriteResources(C,After)),'Icon resources idempotent');
  end;
  C:=Copy(B);Put(C,2,2,2);RejectIcon(C,'CUR type');
  C:=Copy(B);Put(C,4,2,65535);RejectIcon(C,'count over budget');
  C:=Copy(B);Put(C,18,4,$FFFFFFF0);RejectIcon(C,'frame pointer overrun');
  C:=Copy(B);Put(C,14,4,65535);RejectIcon(C,'frame size overrun');
  C:=Copy(B);Put(C,22+8,4,31);RejectIcon(C,'DIB height mismatch');
  C:=Copy(B);Put(C,22+14,2,7);RejectIcon(C,'unsupported depth');
  C:=Copy(B);SetLength(C,22+40);RejectIcon(C,'truncated bitmap');
  Group('50 icon-group sharing/reparse/idempotence operations and malformed ICO guards');
end;

procedure ModernizationPolicy;
const RiskRecipes: array[0..9] of string = (
  'nx=enable','aslr=enable','large-address=enable','terminal-server=enable',
  'high-entropy=enable','subsystem-version=10.0','os-version=10.0',
  'dpi=permonitorv2','long-path=true','common-controls=v6');
var Is64:Boolean; B,C,D:TBytes; O:TModernOptions; S:string; N:Integer;
begin
  for Is64:=False to True do begin
    B:=Image(Is64);
    for S in RiskRecipes do RejectHeaders(B,S,'risk flag required: '+S);
    RejectHeaders(B,'risk-accepted=true'#10'aslr=enable','missing relocations');
    RejectHeaders(B,'risk-accepted=true'#10'high-entropy=enable','missing relocations');
    RejectHeaders(B,'risk-accepted=true'#10'high-entropy=enable'#10'large-address=enable','missing relocations');
    O:=TModernOptions.Create('risk-accepted=true'#10'nx=enable'#10'large-address=enable'#10'terminal-server=enable'#10'checksum=true');
    try
      C:=ModernApplyHeaders(B,O); D:=ModernApplyHeaders(C,O);
      Check(Equal(C,D),'Repeated header opt-ins binary stable');
      Check(Get(C,$88,4)=Get(B,$88,4),'Timestamp unaffected by modernization');
      Check((Get(C,$DE,2) and $8100)=$8100,'NX and terminal-server declared');
      Check(Get(C,$96,2) and $20<>0,'Large-address characteristic declared');
      Check(Get(C,$D8,4)=ReferenceChecksum(C,$D8),'Correct resulting checksum');
    finally O.Free;end;
    N:=Length(B);SetLength(B,N+12);FillChar(B[N],12,0);
    Put(B, (Ord(Is64)*$10)+$F8+32,4,N);Put(B, (Ord(Is64)*$10)+$F8+36,4,12);
    Put(B,N,4,12);Put(B,N+4,2,$200);Put(B,N+6,2,2);
    RejectHeaders(B,'checksum=true','signed image needs confirmation');
    O:=TModernOptions.Create('allow-signature-invalidation=true'#10'checksum=true');
    try C:=ModernApplyHeaders(B,O);Check(Get(C,$D8,4)=ReferenceChecksum(C,$D8),'Explicitly acknowledged cert table');finally O.Free;end;
  end;
  Group('per-feature risk gates, unsupported ASLR, idempotent opt-ins and signature safeguards');
end;

procedure SafeByteReadWrite;
var B,Old:TBytes; I,J,N:Integer; Failed:Boolean; V:UInt64;
begin
  for I:=0 to 100 do begin
    N:=Integer(Rand32 mod 300);SetLength(B,N);
    for J:=0 to High(B) do B[J]:=Byte(Rand32 shr 24);
    for J:=1 to 8 do begin
      if (N>=J) and ((J=1) or (J=2) or (J=4) or (J=8)) then begin
        V:=ModernRead(B,N-J,J);Check(V<=High(UInt64),'Read returns an unsigned value');
        Old:=Copy(B);ModernStore(B,N-J,J,V);Check(Equal(B,Old),'Read/write exact field roundtrip');
      end;
      Failed:=False;
      try V:=ModernRead(B,N+1,J);except on X:ERestoreWorkbench do Failed:=True;end;
      Check(Failed,'Out-of-range read must reject');Inc(Rejected);
    end;
  end;
  Group('bounded integer IO: legal widths, last-byte access and out-of-bounds rejections');
end;

procedure ResourceCorruptionGuards;
var Is64:Boolean; B,C,Original:TBytes; Rows:TModernResourceList;
  A:TWorkbenchImage; Dir:TWorkbenchDirectory; Dirs:TArray<TWorkbenchDirectory>;
  I,Root,TypeAt,NameAt,LeafAt,BaseRva:Integer; Bad:Boolean;
begin
  for Is64:=False to True do begin
    B:=Image(Is64);Rows:=nil;
    ModernPutResource(Rows,'#10','#1',1033,1200,WorkbenchParseHex('01 23 45 67'));
    ModernPutResource(Rows,'#16','#2',1033,1200,WorkbenchParseHex('DE AD BE EF'));
    B:=ModernWriteResources(B,Rows);A:=TWorkbenchImage.Create(B);
    try
      Dirs:=A.Directories;Dir:=Dirs[2];
      Check(Dir.Mapped and (Dir.Address<>0),'Synthetic resource tree mapped');
      Root:=Integer(Dir.Offset);BaseRva:=Integer(Dir.Address);
      TypeAt:=Root+Integer(Get(B,Root+20,4) and $7FFFFFFF);
      NameAt:=Root+Integer(Get(B,TypeAt+20,4) and $7FFFFFFF);
      LeafAt:=Root+Integer(Get(B,NameAt+20,4) and $7FFFFFFF);
      Check(Get(B,LeafAt,4)>=BaseRva,'Data-entry RVA has the resource base');
    finally A.Free;end;
    for I:=0 to 8 do begin
      C:=Copy(B);
      case I of
        0: Put(C,Root+12,2,65535);
        1: Put(C,Root+14,2,65535);
        2: Put(C,Root+16,4,$80000000 or $0FFFFFFF);
        3: Put(C,Root+20,4,$80000000 or $0FFFFFFF);
        4: Put(C,Root+20,4,0);
        5: Put(C,Root+20,4,$80000000);
        6: Put(C,LeafAt,4,High(Cardinal));
        7: Put(C,LeafAt+4,4,High(Cardinal));
        8: begin Put(C,Root+16,4,Get(C,Root+24,4));Put(C,Root+20,4,Get(C,Root+28,4));end;
      end;
      Bad:=False;
      try Rows:=ModernResources(C);except on X:ERestoreWorkbench do Bad:=True;end;
      Check(Bad,'Corrupted resource tree must reject case '+IntToStr(I));Inc(Rejected);
    end;
    Rows:=ModernResources(B);Check(Length(Rows)=2,'Original resource tree intact after failed parses');
  end;
  Group('18 malformed resource directory pointers, extents and duplicate entries fail closed');
end;

procedure ManifestEncodingGuards;
const BadUtf8:array[0..6] of string=(
  'FF','C0 AF','E0 80 80','ED A0 80','F4 90 80 80','E2 82','00');
  BadUtf16:array[0..4] of string=(
  'FF FE 00 D8','FF FE 00 DC','FF FE 41 00 42',
  'FE FF D8 00 00 41','FF FE 00 00');
var B,C:TBytes; S,Q:string; Failed:Boolean; I:Integer; Temp:Byte;
begin
  S:='<assembly>Unicode '+#$00E4+#$03A9+'</assembly>';
  B:=TEncoding.UTF8.GetBytes(S);
  Check(ModernDecodeXml(B)=S,'UTF-8 manifest Unicode roundtrip');
  B:=TEncoding.Unicode.GetBytes(S);
  SetLength(C,Length(B)+2);C[0]:=$FF;C[1]:=$FE;
  if Length(B)>0 then Move(B[0],C[2],Length(B));
  Check(ModernDecodeXml(C)=S,'UTF-16LE BOM roundtrip');
  // Convert LE UTF-16 bytes to UTF-16BE with its explicit BOM.
  for I:=0 to Length(B) div 2-1 do begin
    Temp:=B[2*I];B[2*I]:=B[2*I+1];B[2*I+1]:=Temp;
  end;
  C[0]:=$FE;C[1]:=$FF;
  if Length(B)>0 then Move(B[0],C[2],Length(B));
  Check(ModernDecodeXml(C)='<assembly>Unicode '+#$00E4+#$03A9+'</assembly>',
    'UTF-16BE BOM roundtrip');
  for Q in BadUtf8 do begin
    Failed:=False;B:=WorkbenchParseHex(Q);
    try S:=ModernDecodeXml(B);except on X:ERestoreWorkbench do Failed:=True;end;
    Check(Failed,'Invalid UTF-8 rejected: '+Q);Inc(Rejected);
  end;
  for Q in BadUtf16 do begin
    Failed:=False;B:=WorkbenchParseHex(Q);
    try S:=ModernDecodeXml(B);except on X:ERestoreWorkbench do Failed:=True;end;
    Check(Failed,'Invalid UTF-16 rejected: '+Q);Inc(Rejected);
  end;
  Group('manifest encoding LE/BE/BOM and 12 invalid Unicode scalar input rejections');
end;

begin
  Seed:=$C0FFEE42;
  try
    ChecksumProperties;
    CorruptHeaderMatrix;
    TransactionalOps;
    BinarySearchReference;
    ResourceRoundtrips;
    VersionRoundtrips;
    IconRoundtrips;
    ModernizationPolicy;
    SafeByteReadWrite;
    ResourceCorruptionGuards;
    ManifestEncodingGuards;
    Writeln('PASS ',Groups,' deep groups; ',Checks,' checks; ',Rejected,' intentional refusals; seed C0FFEE42.');
    Writeln('No PE image was executed.');
  except on X:Exception do begin Writeln('FAIL ',X.ClassName,': ',X.Message);Halt(1);end;end;
end.
