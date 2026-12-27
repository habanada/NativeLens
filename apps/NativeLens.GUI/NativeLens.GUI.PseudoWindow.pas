// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.PseudoWindow;

// The routines of a file as Pascal-like text, in a window of its own: the code is read from the file as bytes (nothing is run) and turned into statements by
// NativeLens.Pseudo.Run. The text is a reading of the machine code, not source; what cannot be said stays a comment with the instruction. The window shows the
// routine that holds an address (the place that the PE window or the Delphi window had selected), all methods of a class (a form with its handlers), or the first
// routines of the file; it can copy the text and save it as a .pas file. The text only goes to the clipboard or to a file that the user picks; nothing is sent anywhere.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.UITypes, System.StrUtils,
  Vcl.Forms, Vcl.Controls, Vcl.Clipbrd, Vcl.Dialogs, NimbusForms.Controls.CodeEditor, NimbusForms.Controls.CodeEditor.Types,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.TextBox,
  NativeLens.Layout, NativeLens.Log, NativeLens.Pseudo.Run;

type
  TPseudoMode = (pmRoutine, pmClass, pmFile);

  TfrmPseudo = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    RoutineButton: TThemedButton;
    ClassButton: TThemedButton;
    FileButton: TThemedButton;
    CopyButton: TThemedButton;
    SaveButton: TThemedButton;
    InfoLabel: TThemedLabel;
    PascalBox: TThemedTextBox;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  private
    FCode: TThemedCodeEditor;
    FFileName: string;
    // the address (an RVA) of the place that was selected when the window was opened; 0: none
    FRva: Cardinal;
    // the class whose methods are shown ('' : none)
    FClass: string;
    FText: string;
    // the routines that were shown before (the address of each), for the way back after a jump to a called routine
    FBack: TArray<Cardinal>;
    procedure RoutineClick(Sender: TObject);
    procedure ClassClick(Sender: TObject);
    procedure FileClick(Sender: TObject);
    procedure CopyClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
    // Makes the text. Returns False and says why in AMessage.
    function Build(const AMode: TPseudoMode; out AMessage: string): Boolean;
    procedure ShowText(const AInfo: string);
    // F12 or Ctrl+click on a name: the routine in the text, else the routine at that address
    procedure NavigateRequested(Sender: TObject; const AWord: TCodeEditorWordHitInfo; var AResult: TCodeEditorNavigationResult; var AHandled: Boolean);
    procedure CodeKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure OpenRoutine(const ARva: Cardinal);
    procedure GoBack;
    function ImageBase: UInt64;
    function HeaderLine(const AName: string): Integer;
  end;

// Opens the window. ARva is the address (an RVA) whose routine is shown first (0: none); AClassName the class whose methods are shown when there is no address (''
// : none); without both the first routines of the file are shown. Returns False and says why in AMessage when nothing could be made (for example when the file has no
// routines that the analysis finds).
function ShowPseudoWindow(const AFileName: string; const ARva: Cardinal; out AMessage: string; const AClassName: string = ''): Boolean;

implementation

uses
  NativeLens.GUI.Commands, NativeLens.GUI.CodeView, NativeLens.KbPath, NativeLens.Settings{$IFDEF NL_KB}, NativeLens.Pseudo.KbHints{$ENDIF};

{$R *.dfm}

const
  MaxShown = 1500000;
  MaxFile = 512 * 1024 * 1024;
  Honesty = 'A reading of the machine code, not source; what the bytes do not prove stays a comment. Nothing was run.';

{$IFDEF NL_KB}
var
  // the knowledge base is opened once and kept (the index is built when it is opened and takes a while)
  GKbHints: TKbHints;
  GKbOpenFile, GKbOpenProfile: string;
{$ENDIF}

// Candidates from the knowledge base (.nlkb) for the header of each routine. The file: Options (settings.json), else the kb folder next to the program.
// ANote says what was used or why nothing was; '' when no knowledge base is configured or found.
procedure ApplyKnowledgeBase(var AOptions: TPseudoRunOptions; out ANote: string);
{$IFDEF NL_KB}
var
  LSettings: TLensSettings;
  LSource: TKbSource;
  LWarning, LFile: string;
begin
  ANote := '';
  LSettings := TLensSettings.Load;
  LFile := ResolveKbFile('', LSettings.KbFile, LSource, LWarning);
  if LFile = '' then
  begin
    ANote := LWarning;
    Exit;
  end;
  try
    if (GKbHints = nil) or not SameText(GKbOpenFile, LFile) or not SameText(GKbOpenProfile, LSettings.KbProfile) then
    begin
      FreeAndNil(GKbHints);
      GKbHints := TKbHints.Create(LFile, LSettings.KbProfile);
      GKbOpenFile := LFile;
      GKbOpenProfile := LSettings.KbProfile;
    end;
    AOptions.KbLookup := GKbHints.Hint;
    AOptions.KbNameLookup := GKbHints.NameOf;
    ANote := 'knowledge base from ' + KbSourceText(LSource);
  except
    on E: Exception do
    begin
      FreeAndNil(GKbHints);
      ANote := 'the knowledge base ' + LFile + ' could not be opened: ' + E.Message;
    end;
  end;
end;
{$ELSE}
begin
  ANote := '';
end;
{$ENDIF}

// the text with broken pairs of surrogates replaced (UTF-8 cannot take them)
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

function TfrmPseudo.Build(const AMode: TPseudoMode; out AMessage: string): Boolean;
var
  LOptions: TPseudoRunOptions;
  LStats: TPseudoRunStats;
  LBytes: TBytes;
  LText, LNote, LKbNote: string;
begin
  Result := False;
  AMessage := '';
  LKbNote := '';
  try
    if not FileExists(FFileName) then
    begin
      AMessage := 'The file is not on the disk';
      Exit;
    end;
    if TFile.GetSize(FFileName) > MaxFile then
    begin
      AMessage := 'The file is too large to read the routines';
      Exit;
    end;
    LOptions := DefaultPseudoRunOptions;
    case AMode of
      pmFile:
        // the stubs of the imports say nothing that the import table does not say
        LOptions.SkipThunks := True;
      pmClass:
        begin
          if FClass = '' then
          begin
            AMessage := 'No class is selected';
            Exit;
          end;
          LOptions.OnlyClass := FClass;
        end;
    else
      if FRva = 0 then
      begin
        AMessage := 'No place is selected: disassemble somewhere in the code first';
        Exit;
      end;
      LOptions.ContainsRva := FRva;
    end;
    LBytes := TFile.ReadAllBytes(FFileName);
    Screen.Cursor := crHourGlass;
    try
      ApplyKnowledgeBase(LOptions, LKbNote);
      LText := PseudoPascalOfFile(LBytes, LOptions, LStats, LNote);
    finally
      Screen.Cursor := crDefault;
    end;
    if LStats.Lifted = 0 then
    begin
      AMessage := 'No routine was lifted (' + PseudoStatsText(LStats) + ')' + IfThen(Trim(LNote) <> '', ': ' + Trim(LNote), '');
      if (LStats.Failed > 0) and (Length(LStats.Failures) > 0) then
        AMessage := AMessage + '; ' + LStats.Failures[0];
      Exit;
    end;
    FText := CleanText(LText);
    AMessage := PseudoStatsText(LStats);
    if LKbNote <> '' then
      AMessage := AMessage + '; ' + LKbNote;
    if (AMode = pmClass) and (FClass <> '') then
      AMessage := 'the methods of ' + FClass + ': ' + AMessage;
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := 'The routines could not be read: ' + E.Message;
      LogError('Pseudo-Pascal of ' + FFileName + ': ' + E.ClassName + ': ' + E.Message);
    end;
  end;
end;

procedure TfrmPseudo.ShowText(const AInfo: string);
begin
  InfoLabel.Caption := ExtractFileName(FFileName) + ': ' + AInfo + '. ' + Honesty;
  // no limit of the text box (its default is 32767 characters)
  if FCode = nil then
  begin
    FCode := AttachCodeView(PascalBox, 'delphi');
    FCode.OnNavigateToDefinitionRequested := NavigateRequested;
    FCode.OnKeyDown := CodeKeyDown;
  end;
  if Length(FText) > MaxShown then
    FCode.Text := Copy(FText, 1, MaxShown) + #13#10#13#10 + '// ... only the first ' + IntToStr(MaxShown) + ' characters are shown; copy and save use all ' +
      IntToStr(Length(FText)) + '.'
  else
    FCode.Text := FText;
end;

function TfrmPseudo.ImageBase: UInt64;
var
  LStream: TFileStream;
  LPe: Cardinal;
  LMagic: Word;
  LBase32: Cardinal;
begin
  Result := 0;
  try
    LStream := TFileStream.Create(FFileName, fmOpenRead or fmShareDenyNone);
    try
      if LStream.Size < 512 then
        Exit;
      LStream.Position := 60;
      LStream.ReadBuffer(LPe, 4);
      if Int64(LPe) + 120 > LStream.Size then
        Exit;
      LStream.Position := Int64(LPe) + 24;
      LStream.ReadBuffer(LMagic, 2);
      if LMagic = $10B then
      begin
        LStream.Position := Int64(LPe) + 24 + 28;
        LStream.ReadBuffer(LBase32, 4);
        Result := LBase32;
      end
      else if LMagic = $20B then
      begin
        LStream.Position := Int64(LPe) + 24 + 24;
        LStream.ReadBuffer(Result, 8);
      end;
    finally
      LStream.Free;
    end;
  except
    Result := 0;
  end;
end;

// the line of the header `// ===== <name> ` of a routine in the text; -1: there is none
function TfrmPseudo.HeaderLine(const AName: string): Integer;
var
  LMark: string;
  LAt, I: Integer;
begin
  Result := -1;
  LMark := '// ===== ' + AName + ' ';
  LAt := Pos(LMark, FText);
  if LAt <= 0 then
    Exit;
  Result := 0;
  for I := 1 to LAt - 1 do
    if FText[I] = #10 then
      Inc(Result);
end;

procedure TfrmPseudo.OpenRoutine(const ARva: Cardinal);
var
  LMessage: string;
  LOld: Cardinal;
begin
  LOld := FRva;
  FRva := ARva;
  if Build(pmRoutine, LMessage) then
  begin
    if LOld <> 0 then
    begin
      SetLength(FBack, Length(FBack) + 1);
      FBack[High(FBack)] := LOld;
    end;
    RoutineButton.Enabled := True;
    ShowText(LMessage);
  end
  else
  begin
    FRva := LOld;
    InfoLabel.Caption := LMessage;
  end;
end;

procedure TfrmPseudo.GoBack;
var
  LRva: Cardinal;
  LMessage: string;
begin
  if Length(FBack) = 0 then
  begin
    InfoLabel.Caption := 'No routine to go back to';
    Exit;
  end;
  LRva := FBack[High(FBack)];
  SetLength(FBack, Length(FBack) - 1);
  FRva := LRva;
  if Build(pmRoutine, LMessage) then
    ShowText(LMessage)
  else
    InfoLabel.Caption := LMessage;
end;

procedure TfrmPseudo.NavigateRequested(Sender: TObject; const AWord: TCodeEditorWordHitInfo; var AResult: TCodeEditorNavigationResult; var AHandled: Boolean);
var
  LLine: Integer;
  LVa, LBase: UInt64;
  LRva: UInt64;
  LName: string;
begin
  LName := AWord.Word;
  if LName = '' then
    Exit;
  // a routine that is in the text: go to its header
  LLine := HeaderLine(LName);
  if LLine >= 0 then
  begin
    AResult.Found := True;
    AResult.Range := TCodeDocumentRange.Create(TCodeDocumentPosition.Create(LLine, 0), TCodeDocumentPosition.Create(LLine, 0));
    AHandled := True;
    Exit;
  end;
  // sub_<address>: the routine at that address (its header names the address as a virtual address)
  if (Length(LName) > 4) and SameText(Copy(LName, 1, 4), 'sub_') and TryStrToUInt64('$' + Copy(LName, 5, 16), LVa) then
  begin
    LBase := ImageBase;
    if (LBase <> 0) and (LVa > LBase) then
      LRva := LVa - LBase
    else
      LRva := LVa;
    if (LRva = 0) or (LRva > High(Cardinal)) then
      Exit;
    AHandled := True;
    AResult.Success := True;
    // the text is replaced after the editor is done with the request
    TThread.ForceQueue(nil, procedure
      begin
        OpenRoutine(Cardinal(LRva));
      end);
  end;
end;

procedure TfrmPseudo.CodeKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_LEFT) and (ssAlt in Shift) then
  begin
    Key := 0;
    GoBack;
  end;
end;

function ShowPseudoWindow(const AFileName: string; const ARva: Cardinal; out AMessage: string; const AClassName: string): Boolean;
var
  LForm: TfrmPseudo;
  LFirstMessage: string;
begin
  LForm := TfrmPseudo.Create(Application);
  try
    LForm.FFileName := AFileName;
    LForm.FRva := ARva;
    LForm.FClass := AClassName;
    // what was asked for first: the routine under the cursor, else the methods of the class; when that gives nothing (or nothing was asked) the first routines
    // of the file
    LFirstMessage := '';
    Result := False;
    if ARva <> 0 then
      Result := LForm.Build(pmRoutine, AMessage)
    else if AClassName <> '' then
      Result := LForm.Build(pmClass, AMessage);
    if not Result then
    begin
      LFirstMessage := AMessage;
      Result := LForm.Build(pmFile, AMessage);
      if Result and (LFirstMessage <> '') then
        AMessage := AMessage + ' (' + LFirstMessage + ')';
    end;
    if not Result then
    begin
      // when something specific was asked for, its reason is the one that matters
      if LFirstMessage <> '' then
        AMessage := LFirstMessage;
      LForm.Free;
      Exit;
    end;
    LForm.Caption := 'Pascal reading - ' + ExtractFileName(AFileName);
    LForm.RoutineButton.OnClick := LForm.RoutineClick;
    LForm.ClassButton.OnClick := LForm.ClassClick;
    LForm.FileButton.OnClick := LForm.FileClick;
    LForm.CopyButton.OnClick := LForm.CopyClick;
    LForm.SaveButton.OnClick := LForm.SaveClick;
    LForm.RoutineButton.Enabled := ARva <> 0;
    LForm.ClassButton.Enabled := AClassName <> '';
    LForm.ShowText(AMessage);
    LForm.Show;
  except
    LForm.Free;
    raise;
  end;
end;

procedure TfrmPseudo.FormShow(Sender: TObject);
begin
  InstallLensCommands(Self);
  with ButtonHelper do
  begin
    IconButton(RoutineButton, [], 'The selected routine', 'Makes pseudo code of the routine that is selected. In the text, F12 or Ctrl+click on a name (sub_...) goes to that routine, Alt+Left goes back');
    IconButton(ClassButton, [], 'All methods of the class', 'Makes pseudo code of every method of the selected class');
    IconButton(FileButton, [], 'The first routines of the file', 'Makes pseudo code of the first routines of the file');
    IconButton(CopyButton, [], 'Copy all', 'Copies the code to the clipboard');
    IconButton(SaveButton, ['btn.save'], 'Save as .pas', 'Saves the code as a file');
  end;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'PseudoPascal', [], False);
end;

procedure TfrmPseudo.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'PseudoPascal', []);
  Action := caFree;
end;

procedure TfrmPseudo.RoutineClick(Sender: TObject);
var
  LMessage: string;
begin
  if Build(pmRoutine, LMessage) then
    ShowText(LMessage)
  else
    InfoLabel.Caption := LMessage;
end;

procedure TfrmPseudo.ClassClick(Sender: TObject);
var
  LMessage: string;
begin
  if Build(pmClass, LMessage) then
    ShowText(LMessage)
  else
    InfoLabel.Caption := LMessage;
end;

procedure TfrmPseudo.FileClick(Sender: TObject);
var
  LMessage: string;
begin
  if Build(pmFile, LMessage) then
    ShowText(LMessage)
  else
    InfoLabel.Caption := LMessage;
end;

procedure TfrmPseudo.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := FText;
  InfoLabel.Caption := 'The text is on the clipboard (' + IntToStr(Length(FText)) + ' characters). ' + Honesty;
end;

procedure TfrmPseudo.SaveClick(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Filter := 'Pascal text (*.pas)|*.pas|All files|*.*';
    LDialog.DefaultExt := 'pas';
    LDialog.FileName := ExtractFileName(FFileName) + '.pseudo.pas';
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

{$IFDEF NL_KB}
initialization
finalization
  FreeAndNil(GKbHints);
{$ENDIF}

end.
