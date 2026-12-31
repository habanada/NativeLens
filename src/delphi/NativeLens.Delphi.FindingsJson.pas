// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.FindingsJson;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
// Free Pascal only: BoolToStr with two strings does not exist in Delphi. "Delphi" in the unit name stands for the
// analysed programs, not for the compiler.

// The findings of the per-function rules as JSON for the event export: one entry per finding with the category (execution, persistence, collection,
// injection, downloader, impact, privilege), the severity, the function (address, name where known) and the evidence with the address of the instruction.
// "Basis" says what a finding is: a function of the program can do this. It is no statement that the program does it.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi, NativeLens.Delphi.CodeScan;

function DelphiFunctionFindingsJson(const Analysis: TDelphiAnalysis; const HostID: string): string;

implementation

function Quoted(const Value: string): string;
var
  I: Integer;
  Ch: Char;
  S: TStringBuilder;
begin
  S := TStringBuilder.Create;
  try
    S.Append('"');
    for I := 1 to Length(Value) do
    begin
      Ch := Value[I];
      if (Ord(Ch) < 32) or (Ord(Ch) > 126) or (Ch in ['"', '\']) then
      begin
        S.Append('\u');
        S.Append(string(IntToHex(Integer(Ord(Ch)), 4)));
      end
      else S.Append(string(Ch));
    end;
    S.Append('"');
    Result := S.ToString;
  finally
    S.Free;
  end;
end;

function DelphiFunctionFindingsJson(const Analysis: TDelphiAnalysis; const HostID: string): string;
var
  S: TStringBuilder;
  I, J: Integer;
  F: TDelphiRuleFinding;
  E: TDelphiFunctionEvidence;
begin
  S := TStringBuilder.Create;
  try
    S.Append('{"host":').Append(Quoted(HostID));
    S.Append(',"basis":"a function of the program can do this; that the program does it is not shown"');
    S.Append(',"functions":').Append(IntToStr(Analysis.Functions.FunctionCount));
    S.Append(',"limited":').Append(BoolToStr(Analysis.Functions.Limited, 'true', 'false'));
    S.Append(',"findings":[');
    for I := 0 to High(Analysis.Functions.Findings) do
    begin
      F := Analysis.Functions.Findings[I];
      if I > 0 then S.Append(',');
      S.Append('{"rule":').Append(Quoted(F.Rule));
      S.Append(',"category":').Append(Quoted(F.Category));
      S.Append(',"severity":').Append(IntToStr(F.Severity));
      S.Append(',"description":').Append(Quoted(F.Description));
      S.Append(',"function":{"rva":').Append(IntToStr(F.StartRVA));
      S.Append(',"name":').Append(Quoted(F.FunctionName)).Append('}');
      S.Append(',"evidence":[');
      for J := 0 to High(F.Evidence) do
      begin
        E := F.Evidence[J];
        if J > 0 then S.Append(',');
        S.Append('{"kind":');
        if E.Kind = ekApi then S.Append('"api"') else S.Append('"string"');
        S.Append(',"text":').Append(Quoted(E.Text));
        S.Append(',"siteRva":').Append(IntToStr(E.SiteRVA));
        S.Append(',"wide":').Append(BoolToStr(E.Wide, 'true', 'false')).Append('}');
      end;
      S.Append(']}');
    end;
    S.Append(']}');
    Result := S.ToString;
  finally
    S.Free;
  end;
end;

end.
