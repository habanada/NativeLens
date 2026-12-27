// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensKB;

{$R 'NativeLensKB.res'}
{$APPTYPE CONSOLE}
{$B-}
uses System.SysUtils,System.Classes,System.IOUtils,System.JSON,System.Generics.Collections,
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
  NativeLens.KB.Types in 'src\NativeLens.KB.Types.pas';
procedure Usage;
begin Writeln('NativeLens KB'); Writeln('build <new.nlkb> <manifest.tsv> [base.nlkb]'); Writeln('stats <file.nlkb>'); Writeln('match <file.nlkb> <4|8> <profile|*> <function-hex> [fingerprint]'); Writeln('The query requires a known function extent (MAP: 24-byte prefix). All hits are advisory.'); end;
procedure Build;
var B:TKBBuilder; Rows,Cols:TStringList; Files:TArray<string>; Row,Path,F,Kind,Base,ManifestDir,DCUHash:string; Added,Skipped,Rejected,I:Integer; OK:Boolean;
  procedure One(const FN:string);
  begin try
    if Kind='dcu' then OK:=ImportDCU(B,FN,Cols[1],Cols[2],Cols[3],DCUHash) else if Kind='idr' then OK:=ImportIDR(B,FN,Cols[1],Cols[2],Cols[3]) else if Kind='map' then OK:=ImportMAP(B,FN,Cols[1],Cols[2],Cols[3]) else raise EKBError.Create('Unknown input kind');
    if OK then Inc(Added) else Inc(Skipped);
  except on E:Exception do begin Inc(Rejected); Writeln(ErrOutput,'REJECT ',FN,': ',E.Message) end end end;
begin if not (ParamCount in [3,4]) then raise EKBError.Create('build arguments'); Base:=''; if ParamCount=4 then Base:=ParamStr(4); ManifestDir:=ExtractFilePath(ExpandFileName(ParamStr(3))); Added:=0; Skipped:=0; Rejected:=0;
  Rows:=TStringList.Create; Cols:=TStringList.Create; try Rows.LoadFromFile(ParamStr(3),TEncoding.UTF8); Cols.Delimiter:=#9; Cols.StrictDelimiter:=True; Cols.QuoteChar:=#0;
    B:=TKBBuilder.Create(ParamStr(2),Base); try
      for I:=0 to Rows.Count-1 do begin Row:=Rows[I]; if (Trim(Row)='') or (Copy(Row,1,1)='#') then Continue; Cols.DelimitedText:=Row; if not (Cols.Count in [5,6]) then raise EKBError.Create('Expected five or six TSV columns on line '+IntToStr(I+1)); DCUHash:=''; if Cols.Count=6 then DCUHash:=Cols[5];
        Kind:=LowerCase(Cols[0]); if not ((Kind='dcu') or (Kind='idr') or (Kind='map')) then raise EKBError.Create('Unknown kind'); Path:=Cols[4]; if not TPath.IsPathRooted(Path) then Path:=TPath.Combine(ManifestDir,Path);
        if DirectoryExists(Path) then begin if DCUHash<>'' then raise EKBError.Create('SHA256 requires individual file'); if Kind='map' then raise EKBError.Create('MAP requires a catalog filename'); Files:=TDirectory.GetFiles(Path,'*.jsonl',TSearchOption.soAllDirectories); if Length(Files)=0 then raise EKBError.Create('No JSONL in '+Path); for F in Files do One(F) end else One(Path);
        Writeln('Profile ',Cols[1],': added=',Added,' duplicate=',Skipped,' rejected=',Rejected);
      end;
      if Rejected<>0 then raise EKBError.Create('Rejected input: snapshot not published; inspect diagnostics');
      if (Added=0) and (Base='') then raise EKBError.Create('No sources added'); B.Finish;
    finally B.Free end;
  finally Cols.Free; Rows.Free end;
  Writeln('Published ',ParamStr(2));
end;
procedure Stats;
var S:TKBService;
begin if ParamCount<>2 then raise EKBError.Create('stats arguments'); S:=TKBService.Create(ParamStr(2)); try Writeln('sources=',S.Index.Sources,' routines=',S.Index.Routines,' types=',S.Index.Types,' indexed=',S.Index.Indexed); finally S.Free end end;
procedure Query;
var S:TKBService; R:TKBResult; C:TKBCandidate; P:string; Width:Integer; Code:TBytes; Fp:Boolean;
begin if not (ParamCount in [5,6]) then raise EKBError.Create('match arguments'); Width:=StrToInt(ParamStr(3)); if not (Width in [4,8]) then raise EKBError.Create('width'); P:=ParamStr(4); if P='*' then P:=''; Code:=Unhex(ParamStr(5)); Fp:=ParamCount=6; if Fp and not SameText(ParamStr(6),'fingerprint') then raise EKBError.Create('Expected fingerprint');
  S:=TKBService.Create(ParamStr(2),Fp); try R:=S.Match(Code,Width,P); Writeln('candidates=',Length(R.Candidates),' ambiguous=',BoolToStr(R.Ambiguous,True),' truncated=',BoolToStr(R.Truncated,True));
    for C in R.Candidates do Writeln(C.Score,' ',Ord(C.Kind),' ',C.Symbol,' | ',C.Source.Profile,' | ',C.Source.LibraryName,' ',C.Source.LibraryVersion,' | ',C.Source.ExportSHA256);
    if R.SuggestedSymbol<>'' then Writeln('Advisory: ',R.SuggestedSymbol);
  finally S.Free end;
end;
begin try if ParamCount=0 then begin Usage; Exit end;
  if SameText(ParamStr(1),'build') then Build else if SameText(ParamStr(1),'stats') then Stats else if SameText(ParamStr(1),'match') then Query else begin Usage; ExitCode:=2 end;
except on E:Exception do begin Writeln(ErrOutput,E.ClassName,': ',E.Message); ExitCode:=1 end end end.
