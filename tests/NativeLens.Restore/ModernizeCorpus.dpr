// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Static portable-core corpus exercise. Never loads or executes a PE image.
program ModernizeCorpus;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, System.Classes, NativeLens.Restore.Workbench, NativeLens.Restore.ResourceTree,
  NativeLens.Restore.VersionInfo, NativeLens.Restore.Modernize.Core;
function Load(const P: string): TBytes;
var S: TFileStream;
begin
  S := TFileStream.Create(P, fmOpenRead or fmShareDenyWrite);
  try ModernNeed(S.Size <= WorkbenchMaxImage, 'Corpus image exceeds budget'); SetLength(Result, Integer(S.Size));
    if Length(Result) > 0 then S.ReadBuffer(Result[0], Length(Result));
  finally S.Free; end;
end;
procedure Save(const P: string; const B: TBytes);
var S: TFileStream;
begin
  ModernNeed(not FileExists(P), 'Corpus output must be new: ' + P);
  S := TFileStream.Create(P, fmCreate); try if Length(B) > 0 then S.WriteBuffer(B[0], Length(B)); finally S.Free; end;
end;
var Files: TStringList; P, Name, OutDir, Summary: string; B, C, D, V: TBytes;
  Rows: TModernResourceList; R: TModernResource; I, Count: Integer;
  Edit: TVersionChanges; Opt, Hardening: TModernOptions; Image: TWorkbenchImage; IsDll: Boolean;
begin
  if ParamCount <> 2 then begin Writeln('Usage: ModernizeCorpus list-of-paths.txt NEW-output-directory'); Halt(2); end;
  Files := TStringList.Create; Opt := nil; Hardening := nil;
  try
    Files.LoadFromFile(ParamStr(1)); OutDir := IncludeTrailingPathDelimiter(ParamStr(2)); ForceDirectories(OutDir);
    Opt := TModernOptions.Create('checksum=true'#10'allow-signature-invalidation=true');
    Hardening := TModernOptions.Create('risk-accepted=true'#10'allow-signature-invalidation=true'#10'nx=enable'#10'aslr=enable');
    for I := 0 to Files.Count - 1 do
    begin
      P := Files[I]; Name := ExtractFileName(P);
      try B := Load(P); except on E: Exception do begin Writeln(Name, #9, 'read', #9, 'blocked: ', E.Message); Continue; end; end;
      try
        Image := TWorkbenchImage.Create(B);
        try IsDll := ModernField(Image,'coff.characteristics').Value and $2000 <> 0; finally Image.Free; end;
        Writeln(Name, #9, 'parse', #9, 'ok');
      except on E: Exception do begin Writeln(Name, #9, 'parse', #9, 'blocked: ', E.Message); Continue; end; end;
      try
        Rows := ModernResources(B); Writeln(Name, #9, 'resources', #9, 'ok ', Length(Rows), ' leaves');
      except on E: Exception do Writeln(Name, #9, 'resources', #9, 'blocked: ', E.Message); end;
      try
        C := ModernApplyHeaders(B, Opt); Save(OutDir + Name + '.checksum.bin', C);
        Writeln(Name, #9, 'checksum', #9, 'ok');
      except on E: Exception do begin Writeln(Name, #9, 'preflight', #9, 'blocked: ', E.Message); Continue; end; end;
      try
        C := ModernApplyHeaders(B, Hardening); Save(OutDir + Name + '.headers.bin', C);
        Writeln(Name, #9, 'header-optins', #9, 'ok');
      except on E: Exception do Writeln(Name, #9, 'header-optins', #9, 'blocked: ', E.Message); end;
      try
        Rows := ModernResources(B); Count := 0;
        for R in Rows do if R.TypeKey = '#16' then
        begin
          Edit := Default(TVersionChanges); Edit.FileVersion := '2.7.65535.4'; Edit.ProductVersion := '3.2.1.0'; Edit.MarkPatched := True;
          SetLength(Edit.Text, 1); Edit.Text[0].Key := 'Comments'; Edit.Text[0].Value := 'NativeLens modernization verification';
          V := ModernVersionEdit(R.Data, Edit, R.Language, IsDll); Summary := ModernVersionSummary(V);
          ModernNeed(Pos('Fixed.FileVersion=2.7.65535.4', Summary) > 0, 'Fixed version differs');
          ModernPutResource(Rows, R.TypeKey, R.NameKey, R.Language, R.CodePage, V); Inc(Count);
        end;
        if Count = 0 then Writeln(Name, #9, 'version', #9, 'skip: no version resource')
        else
        begin
          C := ModernWriteResources(B, Rows); D := ModernWriteResources(C, ModernResources(C));
          ModernNeed(ModernBytesEqual(C, D), 'Second resource serialization not idempotent');
          C := ModernChecksum(C); Save(OutDir + Name + '.resources.bin', C);
          Writeln(Name, #9, 'version', #9, 'ok ', Count, ' resources edited');
        end;
      except on E: Exception do Writeln(Name, #9, 'version', #9, 'blocked: ', E.Message); end;
    end;
  finally Hardening.Free; Opt.Free; Files.Free; end;
end.
