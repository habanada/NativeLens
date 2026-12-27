program IatBoundaryChecks;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses
  {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, System.Classes, NativeLens.PeImportEdit;
var S:TFileStream; B,C:TBytes; E:TImportEdit; Edits:TArray<TImportEdit>; Msg:string; I:Integer; ImportList:TArray<TImportEntry>;
begin
  for I:=1 to ParamCount do begin
    S:=TFileStream.Create(ParamStr(I),fmOpenRead);
    try SetLength(B,S.Size);if Length(B)>0 then S.ReadBuffer(B[0],Length(B)); finally S.Free;end;
    ImportList:=ReadImports(B);
    E:=Default(TImportEdit);E.Descriptor:=0;E.Thunk:=0;E.NewText:='#345';SetLength(Edits,1);Edits[0]:=E;
    if EditImports(B,Edits,C,Msg) then raise Exception.Create('Unsafe import rewrite accepted: '+ParamStr(I))
    else Writeln('REJECTED ',ExtractFileName(ParamStr(I)),' ',Msg);
  end;
  Writeln('PASS IatBoundaryChecks: ',ParamCount,' malformed IAT images rejected');
end.
