// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.CommandLine;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The parameters of the programs (NativeLens and NativeLens PE). Files and options may come in any order:
//   <file> ...            files to open (PE files; the GUI opens each in a PE window)
//   /run:<command>[,..]   commands to run once the window is ready and the file is loaded (the identifiers of NativeLens.GUI.Commands, e.g. pe.delphi)
//   /goto:<place>         go to an offset, r:RVA or v:VA after loading (PE)
//   /tab:<name or number> the tab that is shown first (GUI)
//   /pid:<number>         select this process in the process list (GUI)
//   /theme:<name>         the colour theme for this run
//   /icons:<folder>       the folder with the icons of the commands (default: icons next to the program)
//   /commands:<file>      write the table of all commands (identifier, caption, shortcut, icon file) as Markdown and go on
//   /delay:<ms>           wait this long before the commands of /run start
//   /quit                 close the program when the commands of /run are done
//   /flow:<file>          a flow file (NativeLens.Flow): its commands, goto, delay and quit are added to the ones of the command line
//   /?  /h  /help         show this text
// An option starts with / or - or --; the value follows a : or =. A lone -- ends the options (the rest are files).

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Flow;

type
  TLensCommandLine = record
    Files: TArray<string>;
    Runs: TArray<string>;
    Names: TArray<string>;      // lower case names of the options in the order given
    Values: TArray<string>;     // their values ('' if none)
    Unknown: TArray<string>;    // options that this program does not know
    function Has(const AName: string): Boolean;
    function Value(const AName: string; const ADefault: string = ''): string;
    function IntValue(const AName: string; ADefault: Integer): Integer;
    function Help: Boolean;
    function Quit: Boolean;
  end;

// AArgs are the parameters without the name of the program (ParamStr(1) ...). AKnown lists the options that the program understands (lower case, without the
// leading characters); the ones that are always understood (help, run, theme, icons, commands, delay, quit) need not be named.
function ParseCommandLine(const AArgs: array of string; const AKnown: array of string): TLensCommandLine;

// the parameters of this process
function CurrentArguments: TArray<string>;

// the text for /?; AProgram is the name of the program, AExtra the options that only this program has (one per line)
function CommandLineHelp(const AProgram, AExtra: string): string;

implementation

const
  AlwaysKnown: array[0..9] of string = ('help', 'run', 'theme', 'icons', 'commands', 'delay', 'quit', 'h', 'log', 'flow');

function IsKnown(const AName: string; const AKnown: array of string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(AlwaysKnown) do
    if AlwaysKnown[I] = AName then Exit(True);
  for I := 0 to High(AKnown) do
    if LowerCase(AKnown[I]) = AName then Exit(True);
  Result := False;
end;

procedure Append(var AList: TArray<string>; const AValue: string);
begin
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AValue;
end;

// the steps of /flow:<file> join the options of the command line
procedure ApplyFlow(var ACmd: TLensCommandLine);
var
  LFile: string;
  LLines: TStringList;
  LFlow: TFlow;
  LPlan: TFlowGuiPlan;
  I: Integer;
begin
  LFile := ACmd.Value('flow');
  if LFile = '' then
    Exit;
  LLines := TStringList.Create;
  try
    try
      LLines.LoadFromFile(LFile);
    except
      Append(ACmd.Unknown, '/flow:' + LFile + ' (the file cannot be read)');
      Exit;
    end;
    LFlow := ParseFlow(LLines.Text);
  finally
    LLines.Free;
  end;
  for I := 0 to High(LFlow.Errors) do
    Append(ACmd.Unknown, 'flow ' + LFile + ': ' + LFlow.Errors[I]);
  LPlan := FlowGuiPlan(LFlow);
  for I := 0 to High(LPlan.Runs) do
    Append(ACmd.Runs, LPlan.Runs[I]);
  if (LPlan.GotoPlace <> '') and not ACmd.Has('goto') then
  begin
    Append(ACmd.Names, 'goto');
    Append(ACmd.Values, LPlan.GotoPlace);
  end;
  if (LPlan.DelayMs > 0) and not ACmd.Has('delay') then
  begin
    Append(ACmd.Names, 'delay');
    Append(ACmd.Values, IntToStr(LPlan.DelayMs));
  end;
  if LPlan.Quit and not ACmd.Has('quit') then
  begin
    Append(ACmd.Names, 'quit');
    Append(ACmd.Values, '');
  end;
end;

function ParseCommandLine(const AArgs: array of string; const AKnown: array of string): TLensCommandLine;
var
  I, P, Start: Integer;
  LArg, LName, LValue: string;
  LOnlyFiles: Boolean;
  LPart: string;
begin
  Result := Default(TLensCommandLine);
  LOnlyFiles := False;
  for I := 0 to High(AArgs) do
  begin
    LArg := AArgs[I];
    if LOnlyFiles or (LArg = '') or not CharInSet(LArg[1], ['/', '-']) or (LArg = '-') then
    begin
      if LArg <> '' then Append(Result.Files, LArg);
      Continue;
    end;
    if LArg = '--' then
    begin
      LOnlyFiles := True;
      Continue;
    end;
    // /usr/bin/x is a path, /icons:C:\x is an option: after the name a / or \ comes before any : or =
    if LArg[1] = '/' then
    begin
      P := 2;
      while (P <= Length(LArg)) and not CharInSet(LArg[P], [':', '=', '/', '\']) do Inc(P);
      if (P <= Length(LArg)) and CharInSet(LArg[P], ['/', '\']) then
      begin
        Append(Result.Files, LArg);
        Continue;
      end;
    end;
    Start := 1;
    while (Start <= Length(LArg)) and CharInSet(LArg[Start], ['/', '-']) do Inc(Start);
    LName := Copy(LArg, Start, MaxInt);
    LValue := '';
    P := Pos(':', LName);
    if (P = 0) or ((Pos('=', LName) > 0) and (Pos('=', LName) < P)) then P := Pos('=', LName);
    if P > 0 then
    begin
      LValue := Copy(LName, P + 1, MaxInt);
      LName := Copy(LName, 1, P - 1);
    end;
    LName := LowerCase(LName);
    if LName = '?' then LName := 'help';
    if LName = 'h' then LName := 'help';
    if not IsKnown(LName, AKnown) then
    begin
      Append(Result.Unknown, LArg);
      Continue;
    end;
    Append(Result.Names, LName);
    Append(Result.Values, LValue);
    if LName = 'run' then
    begin
      LPart := '';
      for P := 1 to Length(LValue) + 1 do
        if (P > Length(LValue)) or CharInSet(LValue[P], [',', ';']) then
        begin
          if Trim(LPart) <> '' then Append(Result.Runs, Trim(LPart));
          LPart := '';
        end
        else
          LPart := LPart + LValue[P];
    end;
  end;
  ApplyFlow(Result);
end;

function TLensCommandLine.Has(const AName: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(Names) do
    if Names[I] = LowerCase(AName) then Exit(True);
  Result := False;
end;

function TLensCommandLine.Value(const AName: string; const ADefault: string): string;
var
  I: Integer;
begin
  Result := ADefault;
  for I := 0 to High(Names) do
    if Names[I] = LowerCase(AName) then Result := Values[I];
end;

function TLensCommandLine.IntValue(const AName: string; ADefault: Integer): Integer;
begin
  Result := StrToIntDef(Value(AName), ADefault);
end;

function TLensCommandLine.Help: Boolean;
begin
  Result := Has('help');
end;

function TLensCommandLine.Quit: Boolean;
begin
  Result := Has('quit');
end;

function CurrentArguments: TArray<string>;
var
  I: Integer;
begin
  SetLength(Result, ParamCount);
  for I := 1 to ParamCount do
    Result[I - 1] := ParamStr(I);
end;

function CommandLineHelp(const AProgram, AExtra: string): string;
begin
  Result := AProgram + ' [files] [options]' + sLineBreak + sLineBreak +
    'Files           PE files to open (one tab or window each)' + sLineBreak +
    '/run:<commands> run commands when the file is loaded, e.g. /run:pe.delphi,pe.report (the names are in the table of /commands)' + sLineBreak +
    '/delay:<ms>     wait before the commands of /run start' + sLineBreak +
    '/quit           close the program when the commands of /run are done' + sLineBreak +
    '/theme:<name>   colour theme for this run' + sLineBreak +
    '/icons:<folder> folder with the icons of the commands (<command>.png)' + sLineBreak +
    '/commands:<file> write the table of all commands as Markdown' + sLineBreak +
    '/flow:<file>    run the steps of a flow file (commands, goto, delay, quit; one step per line)' + sLineBreak +
    '/log            also write the details (commands, windows, analyses) to NativeLens.log; errors and crashes are always written' + sLineBreak;
  if AExtra <> '' then
    Result := Result + AExtra + sLineBreak;
  Result := Result + '/? /h /help    this text' + sLineBreak + sLineBreak +
    'An option starts with / or - or --, its value follows a : or =.' + sLineBreak +
    'Examples:  ' + AProgram + ' sample.exe /goto:r:1000' + sLineBreak +
    '           ' + AProgram + ' sample.exe /run:pe.delphi /quit' + sLineBreak;
end;

end.
