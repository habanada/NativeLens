// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Recorder;

// Code recorder window (sampling mode): starts a recording of one process, lists the executable
// regions that were kept and opens a record as code in the hex window.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, Winapi.Messages, Winapi.ShellAPI, System.SysUtils, System.Classes, System.UITypes, System.IOUtils, System.StrUtils,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.Dialogs, Vcl.ExtCtrls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.Button,
  NativeProcesses.Processes,
  NativeLens.Memory, NativeLens.Recorder, NativeLens.Layout, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow,
  NativeLens.GUI.HexWindow, NativeLens.GUI.Commands;

type
  TfrmRecorder = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    StartButton: TThemedButton;
    StopButton: TThemedButton;
    OpenButton: TThemedButton;
    SaveButton: TThemedButton;
    FolderButton: TThemedButton;
    MappedButton: TThemedButton;
    InfoLabel: TThemedLabel;
    RecordList: TThemedVirtualList;
    SaveDialog: TLensSaveDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormDestroy(Sender: TObject);
  private
    FCommands: TLensCommands;
    FRecorder: TCodeRecorder;
    FEntries: TArray<TRecordEntry>;
    FProcessName: string;
    FPid: Cardinal;
    FTimer: TTimer;
    procedure StartClick(Sender: TObject);
    procedure StopClick(Sender: TObject);
    procedure OpenClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
    procedure FolderClick(Sender: TObject);
    procedure MappedClick(Sender: TObject);
    procedure TimerTick(Sender: TObject);
    procedure RecorderShortCut(var Msg: TWMKey; var Handled: Boolean);
    procedure RecordItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure RecordText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure RecordActivate(Sender: TObject; AIndex: Integer);
    procedure RefreshView;
    procedure OpenEntry(const AIndex: Integer);
  end;

// Opens the recorder for one process (a recording starts with the Start button).
function ShowRecorderWindow(const AIdentity: TNativeProcessIdentity; const AProcessName: string): TfrmRecorder;

implementation

{$R *.dfm}

const
  IntervalMs = 500;
  MaxRecordingBytes = 256 * 1024 * 1024;

function ShowRecorderWindow(const AIdentity: TNativeProcessIdentity; const AProcessName: string): TfrmRecorder;
begin
  Result := TfrmRecorder.Create(Application);
  Result.FPid := Cardinal(AIdentity.ProcessId);
  Result.FProcessName := AProcessName;
  Result.FRecorder := TCodeRecorder.Create(AIdentity, AProcessName,
    RecordingFolder(AProcessName, Cardinal(AIdentity.ProcessId)), IntervalMs, MaxRecordingBytes);
  Result.Caption := Format('Code recorder - %s (%d)', [AProcessName, Result.FPid]);
  Result.RefreshView;
  Result.Show;
end;

procedure TfrmRecorder.RecorderShortCut(var Msg: TWMKey; var Handled: Boolean);
begin
  if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

procedure TfrmRecorder.FormCreate(Sender: TObject);
begin
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  SaveDialog := TLensSaveDialog.Create(Self);
  SaveDialog.DefaultExt := 'bin';
  SaveDialog.Filter := 'Binary file (*.bin)|*.bin|All files (*.*)|*.*';
  SaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  SaveDialog.Title := 'Save recorded code';
  // the keys of every window (command list, snapshot, panes) are those of this window, not of the main window behind it (B-015)
  FCommands := TLensCommands.Create(Self);
  OnShortCut := RecorderShortCut;
  TListCopyHelper.Create(Self, [RecordList]).SetHandlers(PathFollowHandlers);
  RecordList.OnGetItem := RecordItem;
  RecordList.OnGetCellText := RecordText;
  RecordList.OnItemActivate := RecordActivate;
  StartButton.OnClick := StartClick;
  StopButton.OnClick := StopClick;
  OpenButton.OnClick := OpenClick;
  SaveButton.OnClick := SaveClick;
  FolderButton.OnClick := FolderClick;
  MappedButton.OnClick := MappedClick;
  FTimer := TTimer.Create(Self);
  FTimer.Interval := 400;
  FTimer.OnTimer := TimerTick;
end;

procedure TfrmRecorder.FormShow(Sender: TObject);
begin
  with ButtonHelper do
  begin
    IconButton(StartButton, [], 'Start', 'Starts the recording');
    IconButton(StopButton, [], 'Stop', 'Stops the recording');
    IconButton(OpenButton, [], 'Open as code', 'Opens the recorded calls as code');
    IconButton(SaveButton, ['btn.save'], 'Save as', 'Saves the recording to a file');
    IconButton(FolderButton, [], 'Open folder', 'Opens the folder of the recordings');
  end;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Recorder', [RecordList], False);
end;

procedure TfrmRecorder.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Recorder', [RecordList]);
  FTimer.Enabled := False;
  Action := caFree;
end;

procedure TfrmRecorder.FormDestroy(Sender: TObject);
begin
  FTimer.Enabled := False;
  FreeAndNil(FRecorder);
end;

procedure TfrmRecorder.StartClick(Sender: TObject);
begin
  if (FRecorder = nil) or FRecorder.Running then
    Exit;
  try
    FRecorder.Start;
  except
    on E: Exception do
      InfoLabel.Caption := 'Cannot start: ' + E.Message;
  end;
  RefreshView;
end;

procedure TfrmRecorder.StopClick(Sender: TObject);
begin
  if FRecorder <> nil then
    FRecorder.Stop;
  RefreshView;
end;

procedure TfrmRecorder.TimerTick(Sender: TObject);
begin
  if FRecorder = nil then
    Exit;
  // the recording thread ends by itself (process gone, size limit): the buttons follow
  if FRecorder.Running or (FRecorder.EntryCount <> Length(FEntries)) or
    (StopButton.Enabled <> FRecorder.Running) then
    RefreshView;
end;

procedure TfrmRecorder.RefreshView;
begin
  if FRecorder = nil then
    Exit;
  FEntries := FRecorder.Entries;
  RecordList.ItemCount := Length(FEntries);
  StartButton.Enabled := not FRecorder.Running;
  StopButton.Enabled := FRecorder.Running;
  InfoLabel.Caption := Format('%s - %d record(s), every %d ms, saved in %s',
    [FRecorder.Status, Length(FEntries), IntervalMs, FRecorder.Folder]);
end;

procedure TfrmRecorder.RecordItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FEntries)) and (FEntries[AIndex].Flag = mfPrivateRwx) then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmRecorder.RecordText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
var
  LEntry: TRecordEntry;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FEntries)) then
    Exit;
  LEntry := FEntries[ARowIndex];
  case AColumn.Tag of
    0: AText := IntToStr(LEntry.Id);
    1: AText := FormatDateTime('hh:nn:ss.zzz', LEntry.Time);
    2: AText := '0x' + IntToHex(LEntry.Base, 16);
    3: AText := '0x' + IntToHex(LEntry.Size, 1);
    4: AText := MemoryProtectText(LEntry.Protect);
    5: AText := MemoryFlagText(LEntry.Flag);
    6: AText := IntToStr(LEntry.Version);
    7: AText := LEntry.Hash;
  end;
end;

procedure TfrmRecorder.RecordActivate(Sender: TObject; AIndex: Integer);
begin
  OpenEntry(AIndex);
end;

procedure TfrmRecorder.OpenEntry(const AIndex: Integer);
begin
  if (FRecorder = nil) or (AIndex < 0) or (AIndex >= Length(FEntries)) then
  begin
    InfoLabel.Caption := 'Select a record first';
    Exit;
  end;
  ShowHexFileWindow(FRecorder.PathOf(FEntries[AIndex]), FEntries[AIndex].Base, FRecorder.Is64);
end;

procedure TfrmRecorder.OpenClick(Sender: TObject);
begin
  OpenEntry(RecordList.SelectedIndex);
end;

procedure TfrmRecorder.SaveClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := RecordList.SelectedIndex;
  if (FRecorder = nil) or (LIndex < 0) or (LIndex >= Length(FEntries)) then
  begin
    InfoLabel.Caption := 'Select a record first';
    Exit;
  end;
  SaveDialog.FileName := FEntries[LIndex].FileName;
  if SaveDialog.Execute then
    try
      TFile.Copy(FRecorder.PathOf(FEntries[LIndex]), SaveDialog.FileName, True);
    except
      on E: Exception do
        InfoLabel.Caption := 'Cannot save: ' + E.Message;
    end;
end;

// Chooses whether unnamed mapped executable regions are recorded too (only before the start).
procedure TfrmRecorder.MappedClick(Sender: TObject);
begin
  if (FRecorder = nil) or FRecorder.Running then
  begin
    InfoLabel.Caption := 'Stop the recording to change this';
    Exit;
  end;
  FRecorder.IncludeMapped := not FRecorder.IncludeMapped;
  MappedButton.Caption := 'Mapped code: ' + IfThen(FRecorder.IncludeMapped, 'on', 'off');
end;

procedure TfrmRecorder.FolderClick(Sender: TObject);
begin
  if (FRecorder <> nil) and DirectoryExists(FRecorder.Folder) then
    ShellExecute(0, 'open', PChar(FRecorder.Folder), nil, nil, SW_SHOWNORMAL)
  else
    InfoLabel.Caption := 'Nothing recorded yet';
end;

end.
