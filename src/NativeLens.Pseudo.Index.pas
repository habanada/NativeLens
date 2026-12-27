// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Index;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The index of the routines that the pseudo-Pascal reading made: one JSON object per line (JSON Lines, to be read with jq, ripgrep or by a program) with, for every routine,
// where it is, what it is called and how sure that name is, what it calls (the call graph), who calls it, which imports, strings and named data its code refers to, and how
// well it could be read (instructions that stayed comments, gotos, values that are not known, conditions that could not be written). A reader that does not trust the
// text can start from this file and look at single routines, and every statement about a routine can name its address.
//
// Nothing here is a verdict: a name from a catalog is a guess from the first bytes of the routine ("name_source": "catalog"), an import or a published method is read
// from the file. "called_by" only knows the direct calls that were lifted; a call through a register or a table is not in it.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Lift;

type
  TRoutineRecord = record
    Start, Stop: UInt64;
    Name: string;
    // one of the Name... constants of NativeLens.Pseudo.Lift
    NameSource: Integer;
    Bits: Integer;
    Params: Integer;
    ReturnsValue: Boolean;
    // the bytes of the routine are the code of a routine of the library (a match of the knowledge base); the export counts it as library, not as program
    KbLibrary: Boolean;
    // how well the text could be read
    Lines, AsmLines, Gotos, Undefined, FlagsOpen, UnknownCalls: Integer;
    Calls: TArray<TLiftCall>;
    Strings: TArray<string>;
    // the strings that are UTF-16 texts (a subset of Strings)
    WideStrings: TArray<string>;
    Data: TArray<string>;
    // the pseudo-Pascal text of the routine (what the lifter made), for the export of a whole file
    Text: string;
    CalledBy: TArray<UInt64>;
  end;
  TRoutineRecords = TArray<TRoutineRecord>;

function NameSourceText(const ASource: Integer): string;
// The record of one lifted routine: the facts of the lifter and the measures of its text. AName / ASource: the name that the context gave it.
function MakeRoutineRecord(const ALifter: TLifter; const AText, AName: string; const ASource: Integer): TRoutineRecord;
// The measures of a text that was made for a routine (lines, instructions left as comments, gotos, values not known, conditions not written)
procedure MeasureRoutineText(const AText: string; var ARecord: TRoutineRecord);
// "called_by" of every record: the routines whose direct calls name its start
procedure LinkCallers(var ARecords: TRoutineRecords);
// One line (without the line break) for a routine
function RoutineRecordJson(const ARecord: TRoutineRecord): string;
// The first line of the index: what the file is and how the run went. AExtra: more members, already written as JSON ("a": 1, "b": "x"), may be ''
function IndexHeaderJson(const AName: string; const AImageBase: UInt64; const ABits: Integer; const AScope, AStats, AExtra: string; const ARoutines: Integer): string;
// The whole index as JSON Lines
function IndexJsonLines(const AHeader: string; const ARecords: TRoutineRecords): string;
function JsonString(const AText: string): string;

implementation

function NameSourceText(const ASource: Integer): string;
begin
  case ASource of
    NameScan: Result := 'scan';
    NameRtti: Result := 'rtti';
    NameCatalog: Result := 'catalog';
    NameImport: Result := 'import';
    NameMap: Result := 'map';
    NameUnit: Result := 'unit';
    NamePanic: Result := 'panic';
    NameGo: Result := 'gopclntab';
  else
    Result := 'none';
  end;
end;

function JsonString(const AText: string): string;
var
  I: Integer;
  C: Char;
begin
  Result := '"';
  for I := 1 to Length(AText) do
  begin
    C := AText[I];
    case C of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #8: Result := Result + '\b';
      #9: Result := Result + '\t';
      #10: Result := Result + '\n';
      #12: Result := Result + '\f';
      #13: Result := Result + '\r';
    else
      if C < ' ' then
        Result := Result + '\u' + IntToHex(Ord(C), 4)
      else if (C >= #$D800) and (C <= #$DFFF) then
        // a lone surrogate cannot be written in UTF-8
        Result := Result + '?'
      else
        Result := Result + C;
    end;
  end;
  Result := Result + '"';
end;

// how often a part is in a text
function CountOf(const AText, APart: string): Integer;
var
  P: Integer;
begin
  Result := 0;
  P := Pos(APart, AText);
  while P > 0 do
  begin
    Inc(Result);
    P := Pos(APart, AText, P + Length(APart));
  end;
end;

procedure MeasureRoutineText(const AText: string; var ARecord: TRoutineRecord);
var
  LLines: TStringList;
  I: Integer;
  LLine: string;
begin
  ARecord.Lines := 0;
  ARecord.AsmLines := 0;
  ARecord.Gotos := 0;
  ARecord.Undefined := 0;
  ARecord.FlagsOpen := 0;
  ARecord.UnknownCalls := 0;
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      if (LLine = '') or (Copy(LLine, 1, 2) = '//') then
        Continue;
      Inc(ARecord.Lines);
      if Pos('{ asm:', LLine) > 0 then
        Inc(ARecord.AsmLines);
      if Pos('goto ', LLine) > 0 then
        Inc(ARecord.Gotos);
      if Pos('flags were not set', LLine) > 0 then
        Inc(ARecord.FlagsOpen);
      Inc(ARecord.Undefined, CountOf(LLine, 'undefined>'));
      // a callee that has no name: Sub_XXXXXXXX, Call_XXXXXXXX or a call through a register
      if (Pos('Sub_', LLine) > 0) or (Pos('ICall(', LLine) > 0) or (Pos('Call_', LLine) > 0) then
        Inc(ARecord.UnknownCalls);
    end;
  finally
    LLines.Free;
  end;
end;

function MakeRoutineRecord(const ALifter: TLifter; const AText, AName: string; const ASource: Integer): TRoutineRecord;
var
  I: Integer;
begin
  Result := Default(TRoutineRecord);
  Result.Start := ALifter.Cfg.StartAddress;
  Result.Stop := ALifter.Cfg.EndAddress;
  Result.Name := AName;
  Result.NameSource := ASource;
  if ALifter.Cfg.Is64 then
    Result.Bits := 64
  else
    Result.Bits := 32;
  Result.Params := ALifter.Params.Count;
  Result.ReturnsValue := ALifter.Cfg.ReturnsValue;
  Result.Calls := ALifter.Calls;
  SetLength(Result.Strings, ALifter.StringRefs.Count);
  for I := 0 to ALifter.StringRefs.Count - 1 do
    Result.Strings[I] := ALifter.StringRefs[I];
  SetLength(Result.WideStrings, ALifter.WideRefs.Count);
  for I := 0 to ALifter.WideRefs.Count - 1 do
    Result.WideStrings[I] := ALifter.WideRefs[I];
  Result.Text := AText;
  SetLength(Result.Data, ALifter.DataRefs.Count);
  for I := 0 to ALifter.DataRefs.Count - 1 do
    Result.Data[I] := ALifter.DataRefs[I];
  MeasureRoutineText(AText, Result);
end;

procedure LinkCallers(var ARecords: TRoutineRecords);
var
  I, J, K: Integer;
  LTarget: UInt64;
begin
  for I := 0 to High(ARecords) do
    SetLength(ARecords[I].CalledBy, 0);
  for I := 0 to High(ARecords) do
    for J := 0 to High(ARecords[I].Calls) do
      if (ARecords[I].Calls[J].Kind = 'direct') and (ARecords[I].Calls[J].Target <> 0) then
      begin
        LTarget := ARecords[I].Calls[J].Target;
        for K := 0 to High(ARecords) do
          if ARecords[K].Start = LTarget then
          begin
            if Length(ARecords[K].CalledBy) < 64 then
            begin
              SetLength(ARecords[K].CalledBy, Length(ARecords[K].CalledBy) + 1);
              ARecords[K].CalledBy[High(ARecords[K].CalledBy)] := ARecords[I].Start;
            end;
            Break;
          end;
      end;
end;

function Hex(const AValue: UInt64): string;
begin
  Result := '"0x' + IntToHex(AValue, 8) + '"';
end;

function RoutineRecordJson(const ARecord: TRoutineRecord): string;
var
  I: Integer;
  LAny: Boolean;
begin
  Result := '{"record":"routine","start":' + Hex(ARecord.Start) + ',"end":' + Hex(ARecord.Stop) + ',"name":' + JsonString(ARecord.Name) + ',"name_source":"' +
    NameSourceText(ARecord.NameSource) + '","bits":' + IntToStr(ARecord.Bits) + ',"params":' + IntToStr(ARecord.Params);
  if ARecord.ReturnsValue then
    Result := Result + ',"returns_value":true'
  else
    Result := Result + ',"returns_value":false';
  Result := Result + ',"quality":{"lines":' + IntToStr(ARecord.Lines) + ',"asm_lines":' + IntToStr(ARecord.AsmLines) + ',"gotos":' + IntToStr(ARecord.Gotos) +
    ',"values_not_known":' + IntToStr(ARecord.Undefined) + ',"conditions_not_written":' + IntToStr(ARecord.FlagsOpen) + ',"lines_with_unnamed_callees":' +
    IntToStr(ARecord.UnknownCalls) + '},"calls":[';
  for I := 0 to High(ARecord.Calls) do
  begin
    if I > 0 then
      Result := Result + ',';
    Result := Result + '{"kind":"' + ARecord.Calls[I].Kind + '"';
    if ARecord.Calls[I].Target <> 0 then
      Result := Result + ',"to":' + Hex(ARecord.Calls[I].Target);
    if ARecord.Calls[I].Name <> '' then
      Result := Result + ',"name":' + JsonString(ARecord.Calls[I].Name) + ',"name_source":"' + NameSourceText(ARecord.Calls[I].NameSource) + '"';
    Result := Result + '}';
  end;
  Result := Result + '],"imports":[';
  LAny := False;
  for I := 0 to High(ARecord.Calls) do
    if (ARecord.Calls[I].Kind = 'import') and (ARecord.Calls[I].Name <> '') then
    begin
      if LAny then
        Result := Result + ',';
      Result := Result + JsonString(ARecord.Calls[I].Name);
      LAny := True;
    end;
  Result := Result + '],"strings":[';
  for I := 0 to High(ARecord.Strings) do
  begin
    if I > 0 then
      Result := Result + ',';
    if Length(ARecord.Strings[I]) > 200 then
      Result := Result + JsonString(Copy(ARecord.Strings[I], 1, 200) + '...')
    else
      Result := Result + JsonString(ARecord.Strings[I]);
  end;
  Result := Result + ']';
  if ARecord.KbLibrary then
    Result := Result + ',"kb_library":true';
  if Length(ARecord.WideStrings) > 0 then
  begin
    Result := Result + ',"wide_strings":[';
    for I := 0 to High(ARecord.WideStrings) do
    begin
      if I > 0 then
        Result := Result + ',';
      if Length(ARecord.WideStrings[I]) > 200 then
        Result := Result + JsonString(Copy(ARecord.WideStrings[I], 1, 200) + '...')
      else
        Result := Result + JsonString(ARecord.WideStrings[I]);
    end;
    Result := Result + ']';
  end;
  Result := Result + ',"data":[';
  for I := 0 to High(ARecord.Data) do
  begin
    if I > 0 then
      Result := Result + ',';
    Result := Result + JsonString(ARecord.Data[I]);
  end;
  Result := Result + '],"called_by":[';
  for I := 0 to High(ARecord.CalledBy) do
  begin
    if I > 0 then
      Result := Result + ',';
    Result := Result + Hex(ARecord.CalledBy[I]);
  end;
  Result := Result + ']}';
end;

function IndexHeaderJson(const AName: string; const AImageBase: UInt64; const ABits: Integer; const AScope, AStats, AExtra: string; const ARoutines: Integer): string;
begin
  Result := '{"record":"file","name":' + JsonString(AName) + ',"image_base":' + Hex(AImageBase) + ',"bits":' + IntToStr(ABits) + ',"scope":' + JsonString(AScope) +
    ',"routines":' + IntToStr(ARoutines) + ',"stats":' + JsonString(AStats) + ',"note":"a reading of the machine code, not source; a name from a catalog is a guess; nothing was run"';
  if AExtra <> '' then
    Result := Result + ',' + AExtra;
  Result := Result + '}';
end;

function IndexJsonLines(const AHeader: string; const ARecords: TRoutineRecords): string;
var
  LBuilder: TStringBuilder;
  I: Integer;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.Append(AHeader);
    LBuilder.Append(#10);
    for I := 0 to High(ARecords) do
    begin
      LBuilder.Append(RoutineRecordJson(ARecords[I]));
      LBuilder.Append(#10);
    end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

end.
