// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.ExportAll;

// "Export everything" of a file into a folder: the same steps that NativeLens.Auto runs (kind, PE report as JSON, the Delphi analysis as text, the PE files inside, the YARA
// rules, the hypotheses, the pseudo-Pascal of all routines without the import stubs, and the folder {name}.ai with AI-REPORT.md for an outside reader), so that the window and the headless run write the same files. The file is only read;
// nothing is run. The work is done in a thread of its own and the result is reported to the window when it is done.

interface

uses
  System.SysUtils, System.Classes, System.IOUtils, System.UITypes,
  Vcl.Forms, Vcl.Controls, Vcl.Dialogs,
  NativeLens.Flow, NativeLens.Auto, NativeLens.Log;

type
  // AOk: nothing failed; AText: what was written (and what failed)
  TExportDone = reference to procedure(const AOk: Boolean; const AText: string);

// The folder dialog. Returns False when the user cancels.
function ChooseExportFolder(const AOwner: TComponent; const AInitial: string; out AFolder: string): Boolean;

// Starts the export in a thread. ADone is called in the main thread. The caller makes sure that its window is still there when ADone runs.
procedure StartExportAnalysis(const AFileName, AFolder: string; const ADone: TExportDone);

// The same with the steps of a flow text (a few steps that a person picked); the files are added to the folder
procedure StartFlowOnFile(const AFileName, AFolder, AFlowText: string; const ADone: TExportDone);

implementation

const
  ExportFlowText =
    'kind' + sLineBreak +
    'if pe: pe-json --no-tree --sig --strings' + sLineBreak +
    'if pe: pe-report md' + sLineBreak +
    'if delphi: delphi' + sLineBreak +
    'if pe: embedded' + sLineBreak +
    'if pe: unpack --extract' + sLineBreak +
    'if dotnet: net' + sLineBreak +
    'if autoit: autoit' + sLineBreak +
    'if pe: nsis --extract' + sLineBreak +
    'if pe: installer --extract' + sLineBreak +
    'if pe: yara' + sLineBreak +
    'if pe: decrypt-strings' + sLineBreak +
    'if pe: attack' + sLineBreak +
    'ioc' + sLineBreak +
    'if delphi: hypotheses --code' + sLineBreak +
    'if not delphi: hypotheses' + sLineBreak +
    'if delphi: pseudo --skip-thunks --max 20000' + sLineBreak +
    'if delphi: pseudo --app --skip-thunks --max 20000' + sLineBreak +
    'if pe: pseudo --ai' + sLineBreak +
    'if pe: ai-bundle';

function ChooseExportFolder(const AOwner: TComponent; const AInitial: string; out AFolder: string): Boolean;
var
  LDialog: TFileOpenDialog;
begin
  AFolder := '';
  LDialog := TFileOpenDialog.Create(AOwner);
  try
    LDialog.Options := [fdoPickFolders, fdoPathMustExist, fdoForceFileSystem];
    LDialog.Title := 'Folder for the exported analysis (text and JSON files; the file itself is not copied)';
    if (AInitial <> '') and DirectoryExists(AInitial) then
      LDialog.DefaultFolder := AInitial;
    Result := LDialog.Execute;
    if Result then
      AFolder := LDialog.FileName;
  finally
    LDialog.Free;
  end;
end;

procedure StartExportAnalysis(const AFileName, AFolder: string; const ADone: TExportDone);
begin
  StartFlowOnFile(AFileName, AFolder, ExportFlowText, ADone);
end;

procedure StartFlowOnFile(const AFileName, AFolder, AFlowText: string; const ADone: TExportDone);
var
  LFile, LFolder, LFlowText: string;
begin
  LFile := AFileName;
  LFolder := AFolder;
  LFlowText := AFlowText;
  TThread.CreateAnonymousThread(
    procedure
    var
      LFlow: TFlow;
      LResult: TAutoFileResult;
      LText, LLine, LNotes: string;
      LOk: Boolean;
      I, LNoteCount: Integer;
      LLog: TStringList;
    begin
      LOk := False;
      LLog := TStringList.Create;
      try
        LFlow := ParseFlow(LFlowText);
        TDirectory.CreateDirectory(LFolder);
        LResult := RunFlowOnFile(LFlow, LFile, LFolder,
          procedure(const AText: string)
          begin
            LLog.Add(AText);
          end);
        LOk := LResult.Ok;
        if Length(LResult.Written) = 0 then
          LText := 'Nothing was written (the step found nothing to write)'
        else
          LText := Format('%d file(s) written to %s', [Length(LResult.Written), LFolder]);
        LText := LText + Format('; %d step(s) run, %d skipped', [LResult.StepsRun, LResult.StepsSkipped]);
        // what the steps said (not the lines that only name a written file), the first few
        LNotes := '';
        LNoteCount := 0;
        for I := 0 to LLog.Count - 1 do
        begin
          LLine := Trim(LLog[I]);
          if (LLine = '') or LLine.StartsWith('wrote ') or SameText(Copy(LLine, 1, Length(LFile)), LFile) or (LNoteCount >= 4) then
            Continue;
          LNotes := LNotes + ' | ' + LLine;
          Inc(LNoteCount);
        end;
        LText := LText + LNotes;
        if Length(LResult.Failed) > 0 then
        begin
          LText := LText + '; failed:';
          for I := 0 to High(LResult.Failed) do
            LText := LText + ' ' + LResult.Failed[I] + ';';
        end;
      except
        on E: Exception do
        begin
          LText := 'The export failed: ' + E.ClassName + ': ' + E.Message;
          LogError('Export of ' + LFile + ': ' + E.ClassName + ': ' + E.Message);
        end;
      end;
      LLog.Free;
      TThread.Queue(nil,
        procedure
        begin
          ADone(LOk, LText);
        end);
    end).Start;
end;

end.
