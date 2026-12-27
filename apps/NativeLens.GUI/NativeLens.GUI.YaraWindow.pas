// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.YaraWindow;

// The YARA rules of a folder applied to the file of the window, the result in a window of its own: the rules that matched with tags, meta values and the matching strings.
// The file is only read as bytes. The engine is libyara.dll (DelphiYara); without it the window says so. The folder of the rules is kept for the next time.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.UITypes, System.StrUtils, Vcl.Forms, Vcl.Controls, Vcl.Dialogs, Vcl.Clipbrd,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor,
  NativeLens.Layout, NativeLens.YaraScan, Yara, NativeLens.Log;

type
  TfrmYara = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    CopyButton: TThemedButton;
    SaveButton: TThemedButton;
    FolderButton: TThemedButton;
    InfoLabel: TThemedLabel;
    ReportBox: TThemedTextBox;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  private
    FFileName: string;
    FBytes: TBytes;
    FText: string;
    FCode: TThemedCodeEditor;
    procedure CopyClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
    procedure FolderClick(Sender: TObject);
    // Compiles the rules of AFolder and scans the bytes; the result goes into the window.
    procedure Run(const AFolder: string);
  end;

// Scans the file with the rules of the remembered folder (else the "rules" folder of the program) and shows the result. False with the reason in AMessage when the file or the library
// is missing.
function ShowYaraWindow(const AFileName: string; out AMessage: string): Boolean;

implementation

uses
  NativeLens.GUI.Commands, NativeLens.GUI.CodeView, NativeLens.Config;

{$R *.dfm}

const
  MaxFile = 512 * 1024 * 1024;

function FolderFile: string;
begin
  Result := TPath.Combine(DataFolder, 'yara-rules-folder.txt');
end;

function RememberedFolder: string;
begin
  Result := '';
  try
    if TFile.Exists(FolderFile) then
      Result := Trim(TFile.ReadAllText(FolderFile, TEncoding.UTF8));
  except
    Result := '';
  end;
end;

procedure RememberFolder(const AFolder: string);
begin
  try
    TDirectory.CreateDirectory(ExtractFilePath(FolderFile));
    TFile.WriteAllText(FolderFile, AFolder, TEncoding.UTF8);
  except
    // the folder is only a convenience
  end;
end;

// The folder to look in when nothing was chosen: the remembered one, "rules" next to the program, "rules" of the NativeLens folder that holds this program (bin\Win64\Release)
function StartFolder: string;
var
  LBase: string;
begin
  Result := RememberedFolder;
  if (Result <> '') and DirectoryExists(Result) then
    Exit;
  LBase := IncludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0)));
  Result := LBase + 'rules';
  if DirectoryExists(Result) then
    Exit;
  Result := ExpandFileName(LBase + '..\..\..\rules');
  if not DirectoryExists(Result) then
    Result := DefaultYaraFolder;
end;

function ShowYaraWindow(const AFileName: string; out AMessage: string): Boolean;
var
  LForm: TfrmYara;
  LReason: string;
begin
  Result := False;
  AMessage := '';
  if not FileExists(AFileName) then
  begin
    AMessage := 'The file is not on the disk';
    Exit;
  end;
  if TFile.GetSize(AFileName) > MaxFile then
  begin
    AMessage := 'The file is too large for the YARA scan';
    Exit;
  end;
  if not EnsureYaraLibrary(LReason) then
  begin
    AMessage := 'libyara.dll is not available (' + LReason + '). It is built by DelphiYara: see native\build.ps1 there.';
    Exit;
  end;
  LForm := TfrmYara.Create(Application);
  try
    LForm.FFileName := AFileName;
    LForm.Caption := 'YARA rules - ' + ExtractFileName(AFileName);
    LForm.CopyButton.OnClick := LForm.CopyClick;
    LForm.SaveButton.OnClick := LForm.SaveClick;
    LForm.FolderButton.OnClick := LForm.FolderClick;
    LForm.FBytes := TFile.ReadAllBytes(AFileName);
    LForm.Run(StartFolder);
    LForm.Show;
    Result := True;
  except
    on E: Exception do
    begin
      LForm.Free;
      AMessage := 'The YARA scan failed: ' + E.Message;
      LogError('YARA scan of ' + AFileName + ': ' + E.ClassName + ': ' + E.Message);
    end;
  end;
end;

procedure TfrmYara.Run(const AFolder: string);
var
  LSession: TYaraSession;
  LNote: string;
  LMatches: TArray<TYaraMatch>;
  I: Integer;
begin
  FText := '';
  LSession := TYaraSession.Create;
  try
    if not LSession.Load(AFolder, LNote) then
    begin
      InfoLabel.Caption := 'No rules loaded: ' + LNote;
      FText := 'No rules loaded: ' + LNote + sLineBreak + sLineBreak + 'Choose a folder with YARA rule files (*.yar, *.yara) with "Rules folder...".';
      ShowCodeText(ReportBox, FCode, FText, '');
      Exit;
    end;
    LMatches := LSession.Scan(FBytes);
    InfoLabel.Caption := Format('%d rule file(s) from %s%s: %d rule(s) matched', [LSession.FilesLoaded, AFolder,
      IfThen(LSession.FilesSkipped > 0, ', ' + IntToStr(LSession.FilesSkipped) + ' skipped', ''), Length(LMatches)]);
    FText := YaraReportText(FFileName, LMatches, LSession.FilesLoaded);
    if LSession.Notes.Count > 0 then
    begin
      FText := FText + sLineBreak + 'Rule files that were skipped:' + sLineBreak;
      for I := 0 to LSession.Notes.Count - 1 do
        FText := FText + '  ' + LSession.Notes[I] + sLineBreak;
    end;
    ShowCodeText(ReportBox, FCode, FText, '');
  finally
    LSession.Free;
  end;
end;

procedure TfrmYara.FormShow(Sender: TObject);
begin
  InstallLensCommands(Self);
  with ButtonHelper do
  begin
    IconButton(CopyButton, [], 'Copy all', 'Copies the text to the clipboard');
    IconButton(SaveButton, ['btn.save'], 'Save as text', 'Saves the text as a file');
    IconButton(FolderButton, [], 'Rules folder', 'Opens the folder of the rule files');
  end;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'YaraRules', [], False);
end;

procedure TfrmYara.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'YaraRules', []);
  Action := caFree;
end;

procedure TfrmYara.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := FText;
end;

procedure TfrmYara.SaveClick(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Filter := 'Text (*.txt)|*.txt|All files|*.*';
    LDialog.DefaultExt := 'txt';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFileName), '') + '.yara.txt';
    LDialog.Options := LDialog.Options + [ofOverwritePrompt];
    if LDialog.Execute then
      TFile.WriteAllText(LDialog.FileName, FText, TEncoding.UTF8);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmYara.FolderClick(Sender: TObject);
var
  LDialog: TFileOpenDialog;
begin
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Options := [fdoPickFolders, fdoPathMustExist, fdoForceFileSystem];
    LDialog.Title := 'Folder with YARA rule files (*.yar, *.yara)';
    if not LDialog.Execute then
      Exit;
    RememberFolder(LDialog.FileName);
    Run(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

end.
