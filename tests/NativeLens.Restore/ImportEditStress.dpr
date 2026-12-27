program ImportEditStress;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses
  {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, System.Classes, NativeLens.PeImportEdit, NativeLens.PeLayout;

const
  TargetName = 'NativeLensShim.dll';

var
  Processed, Parsable, Imported, Rewritten, Blocked, Bad: Integer;
  Mutations, GuardFailures: Integer;

procedure Check(AOk: Boolean; const AText: string);
begin
  if not AOk then raise Exception.Create(AText);
end;

function ReadAll(const APath: string): TBytes;
var S: TFileStream;
begin
  S := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
  try
    Check((S.Size >= 0) and (S.Size <= 64 * 1024 * 1024), 'Input exceeds size limit');
    SetLength(Result, Integer(S.Size));
    if Length(Result) > 0 then S.ReadBuffer(Result[0], Length(Result));
  finally S.Free; end;
end;

procedure SaveAll(const APath: string; const AData: TBytes);
var S: TFileStream;
begin
  Check(not FileExists(APath), 'Output already exists');
  S := TFileStream.Create(APath, fmCreate);
  try
    if Length(AData) > 0 then S.WriteBuffer(AData[0], Length(AData));
  finally S.Free; end;
end;

function SameImports(const ABefore, AAfter: TArray<TImportEntry>; ASelected: Integer): Boolean;
var I, J: Integer;
begin
  Result := False;
  if Length(ABefore) <> Length(AAfter) then Exit;
  for I := 0 to High(ABefore) do
  begin
    if I = ASelected then
    begin
      if not SameText(AAfter[I].Dll, TargetName) then Exit;
    end
    else if ABefore[I].Dll <> AAfter[I].Dll then Exit;
    if Length(ABefore[I].Functions) <> Length(AAfter[I].Functions) then Exit;
    for J := 0 to High(ABefore[I].Functions) do
      if ABefore[I].Functions[J] <> AAfter[I].Functions[J] then Exit;
  end;
  Result := True;
end;

procedure Mutate(const ABytes: TBytes);
var B, OutBytes: TBytes; Edits: TArray<TImportEdit>; Imports: TArray<TImportEntry>;
    P, I: Integer; S: string;
begin
  if Length(ABytes) < $200 then Exit;
  P := 0;
  if (ABytes[0] = Ord('M')) and (ABytes[1] = Ord('Z')) then
    Move(ABytes[$3C], P, 4);
  for I := 0 to 11 do
  begin
    B := Copy(ABytes);
    case I of
      0: B[0] := 0;
      1: B[1] := 0;
      2: begin B[$3C] := $FF; B[$3D] := $FF; B[$3E] := $FF; B[$3F] := $7F; end;
      3: begin B[$3C] := 0; B[$3D] := 0; B[$3E] := 0; B[$3F] := 0; end;
      4: if (P >= $40) and (Int64(P) + 24 <= Length(B)) then B[P] := 0;
      5: if (P >= $40) and (Int64(P) + 24 <= Length(B)) then B[P + 6] := $FF;
      6: if (P >= $40) and (Int64(P) + 24 <= Length(B)) then B[P + 20] := 0;
      7: if (P >= $40) and (Int64(P) + 24 <= Length(B)) then B[P + 24] := 0;
      8: if (P >= $40) and (Int64(P) + 24 <= Length(B)) then B[P + 25] := 0;
      9: SetLength(B, $200);
      10: SetLength(B, 1);
      11: SetLength(B, 0);
    end;
    Inc(Mutations);
    try
      Imports := ReadImports(B);
      SetLength(Edits, 1);
      Edits[0].Descriptor := 0;
      Edits[0].Thunk := -1;
      Edits[0].NewText := TargetName;
      if EditImports(B, Edits, OutBytes, S) then
      begin
        Inc(GuardFailures);
        Writeln('MUTATION', #9, I, #9, 'unexpected-edit-ok');
      end
      else if (Pos('Range check', S) > 0) or (Pos('Access violation', S) > 0) or
        (Pos('Overflow', S) > 0) then
      begin
        Inc(GuardFailures);
        Writeln('MUTATION', #9, I, #9, 'internal-exception: ', S);
      end;
    except
      on E: Exception do
      begin
        Inc(GuardFailures);
        Writeln('MUTATION', #9, I, #9, E.ClassName, ': ', E.Message);
      end;
    end;
  end;
end;

procedure Process(const APath, AOutput: string);
var A, B: TBytes; Before, After: TArray<TImportEntry>; E: TImportEdit;
    Edits: TArray<TImportEdit>; Layout: TLayout; I, Selected: Integer; S: string;
begin
  Inc(Processed);
  A := ReadAll(APath);
  if not LayoutFromImage(A, Layout) then
  begin
    Writeln(ExtractFileName(APath), #9, 'layout', #9, 'blocked');
    Exit;
  end;
  Inc(Parsable);
  Before := ReadImports(A);
  if Length(Before) = 0 then
  begin
    Writeln(ExtractFileName(APath), #9, 'imports', #9, 'empty-or-blocked');
    Mutate(A);
    Exit;
  end;
  Inc(Imported);
  Selected := -1;
  for I := 0 to High(Before) do
    if (Selected = -1) and (Before[I].Dll <> '') and (Length(Before[I].Functions) > 0) then Selected := I;
  if Selected >= 0 then
  begin
    E := Default(TImportEdit);
    E.Descriptor := Selected;
    E.Thunk := -1;
    E.NewText := TargetName;
    SetLength(Edits, 1); Edits[0] := E;
    if EditImports(A, Edits, B, S) then
    begin
      After := ReadImports(B);
      Check(SameImports(Before, After, Selected), 'Reparse changed unrelated imports or lost replacement');
      Inc(Rewritten);
      SaveAll(AOutput + ExtractFileName(APath) + '.rewritten.bin', B);
      Writeln(ExtractFileName(APath), #9, 'rewrite', #9, 'ok', #9, Before[Selected].Dll, #9, Length(B));
    end
    else
    begin
      Inc(Blocked);
      Writeln(ExtractFileName(APath), #9, 'rewrite', #9, 'blocked: ', S);
    end;
  end;
  Mutate(A);
end;

var L: TStringList; I: Integer;
begin
  Processed := 0; Parsable := 0; Imported := 0; Rewritten := 0; Blocked := 0; Bad := 0;
  Mutations := 0; GuardFailures := 0;
  Check(ParamCount = 2, 'Supply corpus list and output folder');
  L := TStringList.Create;
  try
    L.LoadFromFile(ParamStr(1));
    for I := 0 to L.Count - 1 do
      try
        Process(L[I], IncludeTrailingPathDelimiter(ParamStr(2)));
      except
        on E: Exception do
        begin
          Inc(Bad);
          Writeln(ExtractFileName(L[I]), #9, 'failure', #9, E.ClassName, ': ', E.Message);
        end;
      end;
  finally L.Free; end;
  Writeln('PASS summary files=', Processed, ' layouts=', Parsable, ' imported=', Imported,
    ' rewritten=', Rewritten, ' blocked=', Blocked, ' exceptions=', Bad,
    ' mutations=', Mutations, ' unexpected-mutations=', GuardFailures);
  if (Bad > 0) or (GuardFailures > 0) then Halt(1);
end.
