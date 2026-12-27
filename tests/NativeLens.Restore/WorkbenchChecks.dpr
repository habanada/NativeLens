program RestoreWorkbenchChecks;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses
  {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, System.Classes, NativeLens.Restore.Workbench;
var Checks:Integer;
procedure Check(Condition:Boolean;const MessageText:string);
begin
  Inc(Checks);
  if not Condition then raise Exception.Create(MessageText);
end;
procedure Put(var B:TBytes;At,Size:Integer;Value:UInt64);
begin
  Move(Value,B[At],Size);
end;
function Fixture(Is64:Boolean):TBytes;
var Opt,Tab:Integer;
begin
  SetLength(Result,$400);FillChar(Result[0],Length(Result),0);
  Put(Result,0,2,$5A4D);Put(Result,$3C,4,$80);Put(Result,$80,4,$4550);
  if Is64 then begin Put(Result,$84,2,$8664);Opt:=$F0;end
  else begin Put(Result,$84,2,$14C);Opt:=$E0;end;
  Put(Result,$86,2,1);Put(Result,$94,2,Opt);Put(Result,$96,2,$22);
  Put(Result,$9C,4,$200);Put(Result,$A8,4,$1000);Put(Result,$AC,4,$1000);
  if Is64 then begin Put(Result,$98,2,$20B);Put(Result,$B0,8,$140000000);Put(Result,$E0,8,$100000);Put(Result,$E8,8,$1000);Put(Result,$F0,8,$100000);Put(Result,$F8,8,$1000);Put(Result,$104,4,16);end
  else begin Put(Result,$98,2,$10B);Put(Result,$B0,4,$1000);Put(Result,$B4,4,$400000);Put(Result,$E0,4,$100000);Put(Result,$E4,4,$1000);Put(Result,$E8,4,$100000);Put(Result,$EC,4,$1000);Put(Result,$F4,4,16);end;
  Put(Result,$B8,4,$1000);Put(Result,$BC,4,$200);Put(Result,$D0,4,$2000);Put(Result,$D4,4,$200);Put(Result,$DC,2,3);
  Tab:=$98+Opt;Result[Tab]:=Ord('.');Result[Tab+1]:=Ord('t');Result[Tab+2]:=Ord('e');Result[Tab+3]:=Ord('x');Result[Tab+4]:=Ord('t');
  Put(Result,Tab+8,4,$200);Put(Result,Tab+12,4,$1000);Put(Result,Tab+16,4,$200);Put(Result,Tab+20,4,$200);Put(Result,Tab+36,4,$60000020);
end;
procedure TestNumbers;
var I:Integer;V:UInt64;Failed:Boolean;
begin
  Check(WorkbenchUnsigned('$ff')=255,'hex prefix');Check(WorkbenchUnsigned('0x1f')=31,'hex 0x');
  Check(WorkbenchUnsigned('18446744073709551615')=High(UInt64),'maximum unsigned');
  Failed:=False;try V:=WorkbenchUnsigned('18446744073709551616');except on E:ERestoreWorkbench do Failed:=True;end;
  Check(Failed,'numeric overflow rejected');
  Failed:=False;try V:=WorkbenchUnsigned('-2');except on E:ERestoreWorkbench do Failed:=True;end;
  Check(Failed,'negative unsigned rejected');
  for I:=0 to 2000 do begin V:=UInt64(I)*UInt64(2135123)+17;Check(WorkbenchUnsigned(UIntToStr(V))=V,'numeric roundtrip');end;
end;
procedure TestEditor(Is64:Boolean);
var B,C,D,PatchBytes:TBytes;A,AfterImage:TWorkbenchImage;Pattern:TWorkbenchPattern;Hits:TArray<TWorkbenchHit>;Diff:TWorkbenchDiff;Truncated,Failed:Boolean;
begin
  B:=Fixture(Is64);A:=TWorkbenchImage.Create(B);
  try
    A.ValidateForWrite;
    Check(Length(A.Sections)=1,'expected section');Check(A.Is64=Is64,'PE architecture');
    Pattern:=WorkbenchParsePattern('DE AD ?? EF');Check((Length(Pattern.Masks)=4) and (Pattern.Masks[2]=0),'wildcard mask');
    PatchBytes:=WorkbenchParseHex('DE AD BE EF');
    C:=A.Patch($300,PatchBytes);Check(Length(C)=Length(B),'patch must retain length');
    Diff:=WorkbenchCompare(B,C);Check(Diff.ChangedBytes=4,'exact patch diff');
    Check(C[$300]=$DE,'patch value');Check(B[$300]=0,'original unchanged');
    AfterImage:=TWorkbenchImage.Create(C);
    try
      AfterImage.ValidateForWrite;
      Pattern:=WorkbenchParsePattern('DE AD ?E EF');
      Hits:=AfterImage.Search(Pattern,0,5,Truncated);
      Check((Length(Hits)=1) and (Hits[0].Offset=$300) and not Truncated,'pattern in patch');
      D:=AfterImage.Slice($300,4);Check(WorkbenchHex(D)='DE AD BE EF','slice and hex view');
      Failed:=False;try D:=AfterImage.Slice(Length(C)-1,4);except on E:ERestoreWorkbench do Failed:=True;end;
      Check(Failed,'out of range slice rejected');
    finally AfterImage.Free;end;
  finally A.Free;end;
end;
begin
  try
    Checks:=0;TestNumbers;TestEditor(False);TestEditor(True);
    Writeln('PASS WorkbenchChecks: ',Checks,' numerical, PE32/PE32+, patch, search, bounds assertions');
  except on E:Exception do begin Writeln('FAIL ',E.ClassName,': ',E.Message);Halt(1);end;end;
end.
