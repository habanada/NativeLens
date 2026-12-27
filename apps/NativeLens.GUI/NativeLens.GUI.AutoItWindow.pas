// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.AutoItWindow;

// The script of a program that AutoIt compiled, in a window of its own: the text is read from the file as bytes (nothing is run), shown read only, and can be
// copied (all of it, or with a short introduction for an AI chat) or saved as an .au3 file. Other files that the script carries (FileInstall) are named, not
// written. The text only goes to the clipboard or to a file that the user picks; nothing is sent anywhere.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.UITypes, System.StrUtils, System.Hash,
  Vcl.Forms, Vcl.Controls, Vcl.Clipbrd, Vcl.Dialogs,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor,
  NativeLens.Layout, NativeLens.AutoIt, NativeLens.AutoItScript, NativeLens.Log;

type
  TfrmAutoIt = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    CopyButton: TThemedButton;
    CopyChatButton: TThemedButton;
    SaveButton: TThemedButton;
    InfoLabel: TThemedLabel;
    ScriptBox: TThemedTextBox;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  private
    FCode: TThemedCodeEditor;
    FFileName: string;
    FSha256: string;
    FText: string;
    FOriginal: string;
    FDecoded: string;
    FShowingDecoded: Boolean;
    FToggleButton: TThemedButton;
    procedure ShowText(const AText: string);
    procedure ToggleClick(Sender: TObject);
    procedure CopyClick(Sender: TObject);
    procedure CopyChatClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
  end;

// Reads the script of the file and opens the window. Returns False and says why in AMessage when the file has no AutoIt script.
function ShowAutoItWindow(const AFileName: string; out AMessage: string): Boolean;
// Puts the script on the clipboard without a window; with AForChat a short introduction comes first (what it is, how it was read, what to do with it) and the
// script is set in a code block. AMessage says why it failed, or (on success) gives a hint, for example that the script is large.
function CopyAutoItScript(const AFileName: string; const AForChat: Boolean; out AMessage: string): Boolean;

implementation

uses
  NativeLens.GUI.Commands, NativeLens.GUI.CodeView;

{$R *.dfm}

const
  MaxShown = 1500000;
  LargeScript = 300000;
  MaxFile = 512 * 1024 * 1024;

// the text of the script with broken pairs of surrogates replaced (UTF-8 cannot take them)
function CleanText(const AText: string): string;
var
  I: Integer;
begin
  Result := AText;
  I := 1;
  while I <= Length(Result) do
  begin
    if (Result[I] >= #$D800) and (Result[I] <= #$DBFF) then
    begin
      if (I < Length(Result)) and (Result[I + 1] >= #$DC00) and (Result[I + 1] <= #$DFFF) then
        Inc(I)
      else
        Result[I] := '?';
    end
    else if (Result[I] >= #$DC00) and (Result[I] <= #$DFFF) then
      Result[I] := '?';
    Inc(I);
  end;
end;

// Reads and decodes the script. AInfo describes it (size, checksum, other files, how it was found).
function ReadScript(const AFileName: string; out AText, AInfo, ASha256, AMessage: string; out ADecoded: string): Boolean;
var
  LBytes: TBytes;
  LRead: TAutoItScriptReading;
  LItems: TAutoItItems;
  LNote, LFound, LOthers: string;
  LIndex, I, LCount: Integer;
  LHash: THashSHA2;
begin
  Result := False;
  AText := '';
  AInfo := '';
  ASha256 := '';
  AMessage := '';
  ADecoded := '';
  try
    if not FileExists(AFileName) then
    begin
      AMessage := 'The file is not on the disk';
      Exit;
    end;
    if TFile.GetSize(AFileName) > MaxFile then
    begin
      AMessage := 'The file is too large to read the script';
      Exit;
    end;
    LBytes := TFile.ReadAllBytes(AFileName);
    if not AutoItExtract(LBytes, LItems, LNote) then
    begin
      AMessage := 'No AutoIt script in this file (' + LNote + ')';
      Exit;
    end;
    LFound := LNote;
    LIndex := AutoItScriptIndex(LItems);
    if LIndex < 0 then
    begin
      AMessage := 'The AutoIt container holds no script';
      Exit;
    end;
    if not AutoItScriptText(LItems[LIndex], AText, LNote) then
    begin
      AMessage := 'The script could not be read: ' + LNote;
      Exit;
    end;
    AText := CleanText(AText);
    // a function of the script that decrypts its texts: the script with the texts in place of the calls (the original stays as it is)
    LRead := ReadAutoItScript(AText);
    if (LRead.FunctionName <> '') or (LRead.Aliased > 0) then
      ADecoded := CleanText(LRead.Decoded);
    LHash := THashSHA2.Create;
    LHash.Update(LBytes);
    ASha256 := LHash.HashAsString;
    LCount := 0;
    LOthers := '';
    for I := 0 to High(LItems) do
      if (I <> LIndex) and not LItems[I].Skipped then
      begin
        Inc(LCount);
        if Length(LOthers) < 200 then
          LOthers := LOthers + IfThen(LOthers <> '', ', ') + ExtractFileName(StringReplace(LItems[I].Path, '\', '/', [rfReplaceAll]));
      end;
    AInfo := Format('%s: %d characters, the checksum of the data is %s.', [ExtractFileName(AFileName), Length(AText), IfThen(LItems[LIndex].CrcOk, 'right', 'WRONG')]);
    if LCount > 0 then
      AInfo := AInfo + Format('  The script also carries %d other file(s): %s (not written).', [LCount, LOthers]);
    if LRead.FunctionName <> '' then
      AInfo := AInfo + Format('  The function %s of the script decrypts %d of its texts (key %d, step %d).', [LRead.FunctionName, LRead.Replaced, LRead.Key, LRead.Step]);
    if LRead.Aliased > 0 then
      AInfo := AInfo + Format('  %d calls go through an alias of Execute and are shown with the function names.', [LRead.Aliased]);
    if LRead.Hidden <> '' then
      AInfo := AInfo + '  ' + LRead.Hidden + '.';
    if ADecoded <> '' then
      AInfo := AInfo + '  The resolved script is shown.';
    if LRead.ShellcodeLoader <> '' then
      AInfo := AInfo + '  It looks like a shellcode loader: ' + LRead.ShellcodeLoader + '.';
    if LFound <> '' then
      AInfo := AInfo + '  Found: ' + LFound + '.';
    if LNote <> '' then
      AInfo := AInfo + '  Note: ' + LNote;
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := 'The script could not be read: ' + E.Message;
      LogError('AutoIt script of ' + AFileName + ': ' + E.ClassName + ': ' + E.Message);
    end;
  end;
end;

// The text for an AI chat: what it is and what is wanted, then the script in a code block. A script always carries the paths and names of the machine on which
// it was compiled, so the text should be read once before it is passed on.
function ChatText(const AFileName, ASha256, AScript: string): string;
begin
  Result := 'Below is the script of an AutoIt program, read statically from the file "' + ExtractFileName(AFileName) + '" (SHA-256 ' + ASha256 +
    ') with NativeLens; the program was not run. AutoIt keeps variable names in upper case and drops comments, and the libraries that the script includes ' +
    'are part of the text.' + #13#10 +
    'Please explain what the script does and point out anything suspicious or unusual.' + #13#10#13#10 +
    '```autoit' + #13#10 + AScript + #13#10 + '```' + #13#10;
end;

function ShowAutoItWindow(const AFileName: string; out AMessage: string): Boolean;
var
  LText, LInfo, LSha, LDecoded: string;
  LForm: TfrmAutoIt;
begin
  Result := ReadScript(AFileName, LText, LInfo, LSha, AMessage, LDecoded);
  if not Result then
    Exit;
  LForm := TfrmAutoIt.Create(Application);
  try
    LForm.FFileName := AFileName;
    LForm.FSha256 := LSha;
    LForm.FOriginal := LText;
    LForm.FDecoded := LDecoded;
    LForm.FText := LText;
    LForm.Caption := 'AutoIt script - ' + ExtractFileName(AFileName);
    LForm.InfoLabel.Caption := LInfo;
    LForm.CopyButton.OnClick := LForm.CopyClick;
    LForm.CopyChatButton.OnClick := LForm.CopyChatClick;
    LForm.SaveButton.OnClick := LForm.SaveClick;
    // no limit of the text box (its default is 32767 characters)
    LForm.FCode := AttachCodeView(LForm.ScriptBox, 'autoit');
    if LDecoded <> '' then
    begin
      LForm.FToggleButton := TThemedButton.Create(LForm);
      LForm.FToggleButton.Parent := LForm.TopPanel;
      LForm.FToggleButton.SetBounds(490, 5, 220, 28);
      LForm.FToggleButton.OnClick := LForm.ToggleClick;
      LForm.FShowingDecoded := True;
      LForm.FToggleButton.Caption := 'Show the original script';
      LForm.FText := LDecoded;
      LForm.ShowText(LDecoded);
    end
    else
      LForm.ShowText(LText);
    LForm.Show;
  except
    LForm.Free;
    raise;
  end;
end;

function CopyAutoItScript(const AFileName: string; const AForChat: Boolean; out AMessage: string): Boolean;
var
  LText, LInfo, LSha, LDecoded: string;
begin
  Result := ReadScript(AFileName, LText, LInfo, LSha, AMessage, LDecoded);
  if not Result then
    Exit;
  if AForChat then
    Clipboard.AsText := ChatText(AFileName, LSha, LText)
  else
    Clipboard.AsText := LText;
  AMessage := Format('The script of %s is on the clipboard (%d characters).', [ExtractFileName(AFileName), Length(LText)]);
  if AForChat and (Length(LText) > LargeScript) then
    AMessage := AMessage + ' It is large, mostly the libraries that it includes: many chat services cut so much text.';
  if AForChat then
    AMessage := AMessage + ' Read it once before you paste it: a script holds the paths and names of the machine that built it, and sometimes passwords.';
end;

procedure TfrmAutoIt.FormShow(Sender: TObject);
begin
  InstallLensCommands(Self);
  with ButtonHelper do
  begin
    IconButton(CopyButton, ['pe.autoit_copy'], 'Copy all', 'Copies the whole script to the clipboard');
    IconButton(CopyChatButton, ['pe.autoit_chat'], 'Copy for an AI chat', 'Copies the script with a short note that an AI chat can work with');
    IconButton(SaveButton, ['btn.save'], 'Save as .au3', 'Saves the script as a file');
  end;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'AutoItScript', [], False);
end;

procedure TfrmAutoIt.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'AutoItScript', []);
  Action := caFree;
end;

procedure TfrmAutoIt.ShowText(const AText: string);
begin
  if Length(AText) > MaxShown then
    FCode.Text := Copy(AText, 1, MaxShown) + #13#10#13#10 + '// ... only the first ' + IntToStr(MaxShown) + ' characters are shown; copy and save use all ' +
      IntToStr(Length(AText)) + '.'
  else
    FCode.Text := AText;
end;

// the original script and the one with the decrypted texts; copy and save take the one that is shown
procedure TfrmAutoIt.ToggleClick(Sender: TObject);
begin
  FShowingDecoded := not FShowingDecoded;
  if FShowingDecoded then
  begin
    FText := FDecoded;
    FToggleButton.Caption := 'Show the original script';
  end
  else
  begin
    FText := FOriginal;
    FToggleButton.Caption := 'Show the decrypted script';
  end;
  ShowText(FText);
end;

procedure TfrmAutoIt.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := FText;
  InfoLabel.Caption := 'The script is on the clipboard (' + IntToStr(Length(FText)) + ' characters).';
end;

procedure TfrmAutoIt.CopyChatClick(Sender: TObject);
begin
  Clipboard.AsText := ChatText(FFileName, FSha256, FText);
  InfoLabel.Caption := 'The script with a short introduction is on the clipboard.' + IfThen(Length(FText) > LargeScript,
    ' It is large, mostly the libraries that it includes: many chat services cut so much text.', '') +
    ' Read it once before you paste it: it holds the paths and names of the machine that built it, and sometimes passwords.';
end;

procedure TfrmAutoIt.SaveClick(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Filter := 'AutoIt script (*.au3)|*.au3|All files|*.*';
    LDialog.DefaultExt := 'au3';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFileName), '.au3');
    LDialog.Options := LDialog.Options + [ofOverwritePrompt];
    if LDialog.Execute then
    begin
      // UTF-8 with a byte order mark, so that an editor shows umlauts right
      TFile.WriteAllText(LDialog.FileName, FText, TUTF8Encoding.Create(True));
      InfoLabel.Caption := 'Saved: ' + LDialog.FileName;
    end;
  finally
    LDialog.Free;
  end;
end;

end.
