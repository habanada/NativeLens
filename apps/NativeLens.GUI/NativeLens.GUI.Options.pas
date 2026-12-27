// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Options;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.StrUtils,
  Vcl.Forms, Vcl.Controls, Vcl.ComCtrls,
  NimbusForms.Theming.Form,
  NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.ComboBox,
  NimbusForms.Controls.CheckBox, NimbusForms.Controls.Button, NimbusForms.Controls.TabControl,
  NimbusForms.Controls.TextBox, NimbusForms.Controls.VirtualList,
  NimbusForms.Theming.Manager, NimbusForms.Theming.Presets,
  NativeLens.Settings, NativeLens.Trust;

type
  TfrmOptions = class(TThemedModernForm)
    OptionTabs: TThemedTabControl;
    GeneralSheet: TTabSheet;
    AppearanceLabel: TThemedLabel;
    ThemeCaption: TThemedLabel;
    ThemeCombo: TThemedComboBox;
    ThemeHint: TThemedLabel;
    UpdateLabel: TThemedLabel;
    RefreshCaption: TThemedLabel;
    RefreshCombo: TThemedComboBox;
    BehaviourLabel: TThemedLabel;
    TreeCheck: TThemedCheckBox;
    DeepSweepCheck: TThemedCheckBox;
    EtwTriggersCheck: TThemedCheckBox;
    TrustMicrosoftCheck: TThemedCheckBox;
    AutoCaptureCheck: TThemedCheckBox;
    BehaviourHint: TThemedLabel;
    ScanSheet: TTabSheet;
    ScanningLabel: TThemedLabel;
    AutoScanCheck: TThemedCheckBox;
    HooksCheck: TThemedCheckBox;
    ShellcodeCheck: TThemedCheckBox;
    IatCheck: TThemedCheckBox;
    ThreadsCheck: TThemedCheckBox;
    DataCheck: TThemedCheckBox;
    SaveReportsCheck: TThemedCheckBox;
    ScanHint: TThemedLabel;
    DetectionCaption: TThemedLabel;
    DetectionCombo: TThemedComboBox;
    AdvancedSheet: TTabSheet;
    ModesLabel: TThemedLabel;
    IatCaption: TThemedLabel;
    IatModeCombo: TThemedComboBox;
    ShellcodeCaption: TThemedLabel;
    ShellcodeModeCombo: TThemedComboBox;
    DataCaption: TThemedLabel;
    DataModeCombo: TThemedComboBox;
    ObfuscationCaption: TThemedLabel;
    ObfuscationCombo: TThemedComboBox;
    DotNetCaption: TThemedLabel;
    DotNetCombo: TThemedComboBox;
    ReflectionCheck: TThemedCheckBox;
    IgnoreCaption: TThemedLabel;
    IgnoredBox: TThemedTextBox;
    DumpLabel: TThemedLabel;
    DumpCheck: TThemedCheckBox;
    DumpModeCaption: TThemedLabel;
    DumpModeCombo: TThemedComboBox;
    ImportCaption: TThemedLabel;
    ImportCombo: TThemedComboBox;
    EmuEngineCaption: TThemedLabel;
    EmuEngineCombo: TThemedComboBox;
    PeLimitsCaption: TThemedLabel;
    PeLimitsBox: TThemedTextBox;
    MiniDumpCheck: TThemedCheckBox;
    KbLabel: TThemedLabel;
    KbFileCaption: TThemedLabel;
    KbFileBox: TThemedTextBox;
    KbProfileCaption: TThemedLabel;
    KbProfileBox: TThemedTextBox;
    TrustSheet: TTabSheet;
    TrustLabel: TThemedLabel;
    TrustHint: TThemedLabel;
    TrustList: TThemedVirtualList;
    TrustRemoveButton: TThemedButton;
    TrustRemoveHint: TThemedLabel;
    OkButton: TThemedButton;
    CancelButton: TThemedButton;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
  private
    FOriginalTheme: string;
    FAccepted: Boolean;
    procedure ThemeComboChanged(Sender: TObject);
    procedure OkClick(Sender: TObject);
    procedure TrustGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure TrustGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure TrustRemoveClick(Sender: TObject);
    procedure CancelClick(Sender: TObject);
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
  public
    procedure LoadFrom(const ASettings: TLensSettings);
    procedure SaveTo(var ASettings: TLensSettings);
  end;

implementation

{$R *.dfm}

const
  RefreshValues: array[0..4] of Cardinal = (250, 500, 1000, 2000, 5000);

function ClampIndex(const AValue, AMax: Integer): Integer;
begin
  if AValue < 0 then
    Result := 0
  else if AValue > AMax then
    Result := AMax
  else
    Result := AValue;
end;

procedure TfrmOptions.FormCreate(Sender: TObject);
var
  LName: string;
begin
  for LName in TThemePresets.GetNames do
    ThemeCombo.Items.Add(LName);
  ThemeCombo.OnChange := ThemeComboChanged;
  OkButton.OnClick := OkClick;
  TrustList.OnGetItem := TrustGetItem;
  TrustList.OnGetCellText := TrustGetCellText;
  TrustRemoveButton.OnClick := TrustRemoveClick;
  TrustList.ItemCount := TrustStore.Count;
  CancelButton.OnClick := CancelClick;
  OnCloseQuery := FormCloseQuery;
end;

procedure TfrmOptions.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmOptions.LoadFrom(const ASettings: TLensSettings);
var
  I, LBest: Integer;
begin
  FOriginalTheme := ASettings.ThemeName;
  ThemeCombo.ItemIndex := ThemeCombo.Items.IndexOf(ASettings.ThemeName);
  LBest := 2;
  for I := 0 to High(RefreshValues) do
    if RefreshValues[I] = ASettings.RefreshMs then
      LBest := I;
  RefreshCombo.ItemIndex := LBest;
  TreeCheck.Checked := ASettings.ProcessTree;
  DeepSweepCheck.Checked := ASettings.DeepSweep;
  EtwTriggersCheck.Checked := ASettings.EtwTriggers;
  TrustMicrosoftCheck.Checked := ASettings.TrustMicrosoft;
  AutoCaptureCheck.Checked := ASettings.AutoCapture;
  AutoScanCheck.Checked := ASettings.AutoScan;
  HooksCheck.Checked := ASettings.ScanHooks;
  ShellcodeCheck.Checked := ASettings.ScanShellcode;
  IatCheck.Checked := ASettings.ScanIat;
  ThreadsCheck.Checked := ASettings.ScanThreads;
  DataCheck.Checked := ASettings.ScanData;
  SaveReportsCheck.Checked := ASettings.SaveReports;
  // The stage switches are the check boxes; the combos choose the variant (mode 0 is "off").
  IatModeCombo.ItemIndex := ClampIndex(ASettings.IatMode - 1, 2);
  ShellcodeModeCombo.ItemIndex := ClampIndex(ASettings.ShellcodeMode - 1, 3);
  DataModeCombo.ItemIndex := ClampIndex(ASettings.DataMode - 1, 4);
  ObfuscationCombo.ItemIndex := ClampIndex(ASettings.ObfuscationMode, 3);
  DotNetCombo.ItemIndex := ClampIndex(ASettings.DotNetPolicy, 4);
  ReflectionCheck.Checked := ASettings.UseReflection;
  IgnoredBox.Text := ASettings.IgnoredModules;
  DumpCheck.Checked := ASettings.DumpSuspicious;
  DumpModeCombo.ItemIndex := ClampIndex(ASettings.DumpMode, 3);
  ImportCombo.ItemIndex := ClampIndex(ASettings.ImportRecovery, 5);
  EmuEngineCombo.ItemIndex := ClampIndex(ASettings.EmuEngine, 3);
  PeLimitsBox.Text := ASettings.PeLimits;
  KbFileBox.Text := ASettings.KbFile;
  KbProfileBox.Text := ASettings.KbProfile;
  MiniDumpCheck.Checked := ASettings.MiniDump;
  DetectionCombo.ItemIndex := ClampIndex(ASettings.OnDetection, 2);
end;

procedure TfrmOptions.SaveTo(var ASettings: TLensSettings);
begin
  if (ThemeCombo.ItemIndex >= 0) and (ThemeCombo.ItemIndex < ThemeCombo.Items.Count) then
    ASettings.ThemeName := ThemeCombo.Items[ThemeCombo.ItemIndex];
  if (RefreshCombo.ItemIndex >= 0) and (RefreshCombo.ItemIndex <= High(RefreshValues)) then
    ASettings.RefreshMs := RefreshValues[RefreshCombo.ItemIndex];
  ASettings.ProcessTree := TreeCheck.Checked;
  ASettings.DeepSweep := DeepSweepCheck.Checked;
  ASettings.EtwTriggers := EtwTriggersCheck.Checked;
  ASettings.TrustMicrosoft := TrustMicrosoftCheck.Checked;
  ASettings.AutoCapture := AutoCaptureCheck.Checked;
  ASettings.AutoScan := AutoScanCheck.Checked;
  ASettings.ScanHooks := HooksCheck.Checked;
  ASettings.ScanShellcode := ShellcodeCheck.Checked;
  ASettings.ScanIat := IatCheck.Checked;
  ASettings.ScanThreads := ThreadsCheck.Checked;
  ASettings.ScanData := DataCheck.Checked;
  ASettings.SaveReports := SaveReportsCheck.Checked;
  ASettings.IatMode := ClampIndex(IatModeCombo.ItemIndex, 2) + 1;
  ASettings.ShellcodeMode := ClampIndex(ShellcodeModeCombo.ItemIndex, 3) + 1;
  ASettings.DataMode := ClampIndex(DataModeCombo.ItemIndex, 4) + 1;
  ASettings.ObfuscationMode := ClampIndex(ObfuscationCombo.ItemIndex, 3);
  ASettings.DotNetPolicy := ClampIndex(DotNetCombo.ItemIndex, 4);
  ASettings.UseReflection := ReflectionCheck.Checked;
  ASettings.IgnoredModules := Trim(IgnoredBox.Text);
  ASettings.DumpSuspicious := DumpCheck.Checked;
  ASettings.DumpMode := ClampIndex(DumpModeCombo.ItemIndex, 3);
  ASettings.ImportRecovery := ClampIndex(ImportCombo.ItemIndex, 5);
  ASettings.EmuEngine := ClampIndex(EmuEngineCombo.ItemIndex, 3);
  ASettings.PeLimits := Trim(PeLimitsBox.Text);
  ASettings.KbFile := Trim(KbFileBox.Text);
  ASettings.KbProfile := Trim(KbProfileBox.Text);
  ASettings.MiniDump := MiniDumpCheck.Checked;
  ASettings.OnDetection := ClampIndex(DetectionCombo.ItemIndex, 2);
end;

// The theme is applied while browsing so the choice can be judged on the real window.
procedure TfrmOptions.ThemeComboChanged(Sender: TObject);
begin
  if (ThemeCombo.ItemIndex >= 0) and (ThemeCombo.ItemIndex < ThemeCombo.Items.Count) then
    if ThemeManager.SetThemeByName(ThemeCombo.Items[ThemeCombo.ItemIndex]) then
      ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmOptions.TrustGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmOptions.TrustGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
var
  LEntry: TTrustEntry;
begin
  if (ARowIndex < 0) or (ARowIndex >= TrustStore.Count) then
    Exit;
  LEntry := TrustStore.Entry(ARowIndex);
  case AColumn.Tag of
    0: AText := IfThen(LEntry.Kind = tkSha256, 'File', 'Signer');
    1: AText := LEntry.Value;
    2: AText := LEntry.Note;
  end;
end;

procedure TfrmOptions.TrustRemoveClick(Sender: TObject);
var
  LRow: Integer;
  LEntry: TTrustEntry;
begin
  LRow := TrustList.SelectedIndex;
  if (LRow < 0) or (LRow >= TrustStore.Count) then
    Exit;
  LEntry := TrustStore.Entry(LRow);
  TrustStore.Remove(LEntry.Kind, LEntry.Value);
  TrustList.ItemCount := TrustStore.Count;
  TrustList.RefreshData;
end;

procedure TfrmOptions.OkClick(Sender: TObject);
begin
  FAccepted := True;
  ModalResult := mrOk;
end;

procedure TfrmOptions.CancelClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

// Closing without OK (Cancel, Escape, close button) restores the previous theme.
procedure TfrmOptions.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
begin
  if (not FAccepted) and (FOriginalTheme <> '') then
    if ThemeManager.SetThemeByName(FOriginalTheme) then
      ThemeManager.ApplyCurrent(Self);
end;

end.
