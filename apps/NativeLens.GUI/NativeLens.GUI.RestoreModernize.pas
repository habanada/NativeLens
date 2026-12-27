// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.RestoreModernize;

{$B-}

interface

uses System.SysUtils, System.Classes, Vcl.Forms, NativeLens.Restore;

type TModernStage = reference to function(const AStep: TRestoreStep): string;

function ShowModernizeEditor(AOwner: TComponent; ASession: TRestoreSession;
  const AStage: TModernStage): Boolean;

implementation

uses System.JSON, System.UITypes, Vcl.Controls, Vcl.StdCtrls, Vcl.ComCtrls,
  Vcl.ExtCtrls, NimbusForms.Theming.Manager, NativeLens.GUI.FileDialogs,
  NativeLens.Restore.Workbench, NativeLens.Restore.Pe, NativeLens.Restore.ResourceTree,
  NativeLens.Restore.Modernize, NativeLens.Restore.Modernize.Core, NativeLens.Restore.Icons, NativeLens.Restore.Layout;

type
  TModernDialog = class(TForm)
  private
    FSession: TRestoreSession;
    FStage: TModernStage;
    FPrepared: TRestoreStep;
    FInputs, FSelected: TStringList;
    FMode, FProfiles: TComboBox;
    FTabs: TPageControl;
    FOptionsPage, FVersionPage, FRecipePage, FIconPage, FAuditPage, FPreviewPage: TTabSheet;
    FRecipe, FAudit, FPreview, FIconInfo: TMemo;
    FRaw, FRisk, FSignature: TCheckBox;
    FIconGroup, FIconLanguage: TEdit;
    FMessage: TLabel;
    FStageButton: TButton;
    FIconData: TBytes;
    FChanging, FHavePreview: Boolean;
    FRevision, FPreviewRevision: Integer;
    procedure Changed(Sender: TObject);
    procedure ProfileClick(Sender: TObject);
    procedure PreviewClick(Sender: TObject);
    procedure StageClick(Sender: TObject);
    procedure LoadRecipeClick(Sender: TObject);
    procedure SaveRecipeClick(Sender: TObject);
    procedure LoadIconClick(Sender: TObject);
    procedure AuditClick(Sender: TObject);
    procedure ExportAuditClick(Sender: TObject);
    procedure ShowRecipeClick(Sender: TObject);
    function RecipeText: string;
    function MakeEdit: TWorkbenchEdit;
    procedure LoadOptions(const AText: string);
    function Page(const AName: string): TTabSheet;
    function Memo(AParent: TWinControl; AReadOnly: Boolean): TMemo;
    procedure Choice(AParent: TWinControl; var Y: Integer; const Key, ACaption, Values: string);
    procedure Input(AParent: TWinControl; var Y: Integer; const Key, ACaption, Value: string; Optional: Boolean);
    procedure AddButton(AParent: TWinControl; const ACaption: string; X, Y, Width: Integer; Click: TNotifyEvent);
  public
    constructor CreateModern(AOwner: TComponent; ASession: TRestoreSession; const AStage: TModernStage);
    destructor Destroy; override;
  end;

function TModernDialog.Page(const AName: string): TTabSheet;
begin Result := TTabSheet.Create(Self); Result.PageControl := FTabs; Result.Caption := AName; end;

function TModernDialog.Memo(AParent: TWinControl; AReadOnly: Boolean): TMemo;
begin
  Result := TMemo.Create(Self); Result.Parent := AParent; Result.Align := alClient;
  Result.ReadOnly := AReadOnly; Result.WordWrap := False; Result.ScrollBars := System.UITypes.TScrollStyle.ssBoth;
  Result.Font.Name := 'Consolas'; Result.Font.Size := 10; Result.WantTabs := True;
end;

procedure TModernDialog.AddButton(AParent: TWinControl; const ACaption: string; X, Y, Width: Integer; Click: TNotifyEvent);
var B: TButton;
begin
  B := TButton.Create(Self); B.Parent := AParent; B.SetBounds(X, Y, Width, 28); B.Caption := ACaption; B.OnClick := Click;
end;

procedure TModernDialog.Choice(AParent: TWinControl; var Y: Integer; const Key, ACaption, Values: string);
var L: TLabel; C: TComboBox; Items: TStringList;
begin
  L := TLabel.Create(Self); L.Parent := AParent; L.SetBounds(14, Y + 5, 270, 24); L.Caption := ACaption;
  C := TComboBox.Create(Self); C.Parent := AParent; C.Style := csDropDownList;
  C.SetBounds(295, Y, 460, 28); C.Anchors := [akLeft, akTop, akRight];
  Items := TStringList.Create;
  try Items.StrictDelimiter := True; Items.Delimiter := '|'; Items.DelimitedText := Values; C.Items.Assign(Items);
  finally Items.Free; end;
  C.ItemIndex := 0; C.OnChange := Changed; C.Name := 'Modern_' + StringReplace(Key, '-', '_', [rfReplaceAll]);
  FInputs.AddObject(Key, C); Inc(Y, 34);
end;

procedure TModernDialog.Input(AParent: TWinControl; var Y: Integer; const Key, ACaption, Value: string; Optional: Boolean);
var L: TLabel; E: TEdit; C: TCheckBox;
begin
  if Optional then
  begin
    C := TCheckBox.Create(Self); C.Parent := AParent; C.SetBounds(14, Y, 275, 28); C.Caption := ACaption;
    C.OnClick := Changed; FSelected.AddObject(Key, C);
  end
  else
  begin L := TLabel.Create(Self); L.Parent := AParent; L.SetBounds(14, Y + 5, 275, 24); L.Caption := ACaption; end;
  E := TEdit.Create(Self); E.Parent := AParent; E.SetBounds(295, Y, 460, 26); E.Anchors := [akLeft, akTop, akRight];
  E.Text := Value; E.MaxLength := 8192; E.OnChange := Changed;
  E.Name := 'Modern_' + StringReplace(Key, '-', '_', [rfReplaceAll]); FInputs.AddObject(Key, E); Inc(Y, 34);
end;

constructor TModernDialog.CreateModern(AOwner: TComponent; ASession: TRestoreSession; const AStage: TModernStage);
var Top, Bottom, Bar: TPanel; Scroll: TScrollBox; Y: Integer; L: TLabel;
begin
  inherited CreateNew(AOwner); FSession := ASession; FStage := AStage; FChanging := True;
  FInputs := TStringList.Create; FSelected := TStringList.Create;
  Caption := 'NativeLens - EXE modernization'; Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI'; Font.Size := 9; ClientWidth := 920; ClientHeight := 760;
  Constraints.MinWidth := 820; Constraints.MinHeight := 620;
  Top := TPanel.Create(Self); Top.Parent := Self; Top.Align := alTop; Top.Height := 84; Top.BevelOuter := bvNone;
  FMode := TComboBox.Create(Self); FMode.Parent := Top; FMode.SetBounds(12, 8, 226, 28); FMode.Style := csDropDownList;
  FMode.Name := 'ModernOperationMode'; FMode.Items.Add('Manifest / version / headers'); FMode.Items.Add('Replace icon group'); FMode.ItemIndex := 0; FMode.OnChange := Changed;
  FProfiles := TComboBox.Create(Self); FProfiles.Parent := Top; FProfiles.SetBounds(252, 8, 200, 28); FProfiles.Style := csDropDownList;
  FProfiles.Items.Add('custom'); FProfiles.Items.Add('legacy-gdi'); FProfiles.Items.Add('desktop'); FProfiles.Items.Add('headers'); FProfiles.Items.Add('metadata'); FProfiles.ItemIndex := 0;
  AddButton(Top, 'Load profile', 462, 7, 112, ProfileClick);
  L := TLabel.Create(Self); L.Parent := Top; L.SetBounds(12, 42, 885, 36); L.Anchors := [akLeft, akTop, akRight]; L.AutoSize := False; L.WordWrap := True;
  L.Caption := 'Profiles are opt-in declarations, not compatibility guarantees. Keep preserves existing settings. Preview shows exact bytes and selected resource changes; Stage changes the working copy only.';
  Bottom := TPanel.Create(Self); Bottom.Parent := Self; Bottom.Align := alBottom; Bottom.Height := 146; Bottom.BevelOuter := bvNone;
  FRisk := TCheckBox.Create(Self); FRisk.Parent := Bottom; FRisk.SetBounds(12, 6, 880, 22); FRisk.Anchors := [akLeft, akTop, akRight];
  FRisk.Caption := 'Behavior / layout risks reviewed (DPI, APIs, pointers, overlays); Windows runtime checks remain required.'; FRisk.OnClick := Changed;
  FSignature := TCheckBox.Create(Self); FSignature.Parent := Bottom; FSignature.SetBounds(12, 31, 880, 22); FSignature.Anchors := [akLeft, akTop, akRight];
  FSignature.Caption := 'Allow editing an Authenticode-bearing file; existing signatures may become invalid. Strong-name edits remain blocked.'; FSignature.OnClick := Changed;
  FMessage := TLabel.Create(Self); FMessage.Parent := Bottom; FMessage.SetBounds(12, 57, 885, 46); FMessage.Anchors := [akLeft, akTop, akRight];
  FMessage.AutoSize := False; FMessage.WordWrap := True; FMessage.Caption := 'No preview yet.';
  AddButton(Bottom, 'Preview changes', 12, 108, 146, PreviewClick);
  FStageButton := TButton.Create(Self); FStageButton.Parent := Bottom; FStageButton.SetBounds(168, 108, 146, 28);
  FStageButton.Caption := 'Stage reviewed edit'; FStageButton.Enabled := False; FStageButton.OnClick := StageClick;
  with TButton.Create(Self) do begin Parent := Bottom; SetBounds(328, 108, 100, 28); Caption := 'Close'; ModalResult := mrCancel; Cancel := True; end;
  FTabs := TPageControl.Create(Self); FTabs.Parent := Self; FTabs.Align := alClient;
  FOptionsPage := Page('Compatibility'); FVersionPage := Page('Version / identity'); FRecipePage := Page('Recipe');
  FIconPage := Page('Icons'); FAuditPage := Page('Current image'); FPreviewPage := Page('Preview');
  Scroll := TScrollBox.Create(Self); Scroll.Parent := FOptionsPage; Scroll.Align := alClient; Scroll.HorzScrollBar.Visible := False;
  Y := 12;
  Input(Scroll, Y, 'manifest-id', 'Manifest resource ID (EXE: normally 1)', '1', False);
  Input(Scroll, Y, 'manifest-language', 'Manifest language (-1: all selected IDs)', '-1', False);
  Choice(Scroll, Y, 'create-manifest', 'Create manifest if absent', 'keep|true|false');
  Choice(Scroll, Y, 'dpi', 'DPI declaration / GDI scaling', 'keep|unaware|system|permonitor|permonitorv2|gdi-scaled');
  Choice(Scroll, Y, 'common-controls', 'Visual styles / Common Controls', 'keep|v6');
  Choice(Scroll, Y, 'long-path', 'Long path awareness', 'keep|true|false');
  Choice(Scroll, Y, 'code-page', 'Process active ANSI code page', 'keep|UTF-8|Legacy');
  Choice(Scroll, Y, 'heap', 'Process heap preference', 'keep|segment|default');
  Choice(Scroll, Y, 'supported-os', 'Add supportedOS declaration', 'keep|vista|windows7|windows8|windows81|windows10');
  Choice(Scroll, Y, 'execution-level', 'Execution level (preserves uiAccess)', 'keep|asInvoker|highestAvailable|requireAdministrator');
  Choice(Scroll, Y, 'printer-isolation', 'Printer driver isolation', 'keep|true|false');
  Choice(Scroll, Y, 'high-resolution-scroll', 'High resolution scrolling', 'keep|true|false');
  Choice(Scroll, Y, 'ultra-resolution-scroll', 'Ultra-high resolution scrolling', 'keep|true|false');
  Choice(Scroll, Y, 'nx', 'NX / DEP opt-in', 'keep|enable');
  Choice(Scroll, Y, 'aslr', 'ASLR (valid relocations required)', 'keep|enable');
  Choice(Scroll, Y, 'high-entropy', 'High-entropy ASLR (PE32+ and LAA)', 'keep|enable');
  Choice(Scroll, Y, 'large-address', 'Large-address-aware opt-in', 'keep|enable');
  Choice(Scroll, Y, 'terminal-server', 'Terminal-server-aware opt-in', 'keep|enable');
  Choice(Scroll, Y, 'subsystem-version', 'Subsystem version declaration', 'keep|6.0|6.1|6.2|6.3|10.0');
  Choice(Scroll, Y, 'os-version', 'OS version header declaration', 'keep|6.0|6.1|6.2|6.3|10.0');
  Choice(Scroll, Y, 'checksum', 'Recompute PE checksum', 'true|false');
  Scroll := TScrollBox.Create(Self); Scroll.Parent := FVersionPage; Scroll.Align := alClient; Scroll.HorzScrollBar.Visible := False; Y := 58;
  L := TLabel.Create(Self); L.Parent := Scroll; L.SetBounds(14, 8, 820, 42); L.AutoSize := False; L.WordWrap := True;
  L.Caption := 'Only checked text fields change. Text edits affect all StringTables in the selected version resources; unselected fields and translation records stay intact. Empty checked text explicitly clears that field.';
  Input(Scroll, Y, 'version-id', 'Version resource ID', '1', False);
  Input(Scroll, Y, 'version-language', 'Version language (-1: all selected IDs)', '-1', False);
  Choice(Scroll, Y, 'create-version', 'Create version resource if absent', 'keep|true|false');
  Choice(Scroll, Y, 'mark-patched', 'Set VS_FF_PATCHED', 'keep|true|false');
  Input(Scroll, Y, 'file-version', 'Set file version (four numbers)', '', True);
  Input(Scroll, Y, 'product-version', 'Set product version (four numbers)', '', True);
  Input(Scroll, Y, 'FileDescription', 'Set FileDescription', '', True);
  Input(Scroll, Y, 'ProductName', 'Set ProductName', '', True);
  Input(Scroll, Y, 'CompanyName', 'Set CompanyName', '', True);
  Input(Scroll, Y, 'InternalName', 'Set InternalName', '', True);
  Input(Scroll, Y, 'OriginalFilename', 'Set OriginalFilename', '', True);
  Input(Scroll, Y, 'LegalCopyright', 'Set LegalCopyright', '', True);
  Input(Scroll, Y, 'LegalTrademarks', 'Set LegalTrademarks', '', True);
  Input(Scroll, Y, 'Comments', 'Set Comments', '', True);
  Input(Scroll, Y, 'PrivateBuild', 'Set PrivateBuild', '', True);
  Input(Scroll, Y, 'identity', 'Identity (new manifests only)', '', True);
  Bar := TPanel.Create(Self); Bar.Parent := FRecipePage; Bar.Align := alTop; Bar.Height := 70; Bar.BevelOuter := bvNone;
  FRaw := TCheckBox.Create(Self); FRaw.Parent := Bar; FRaw.SetBounds(12, 4, 820, 24); FRaw.Caption := 'Use this recipe instead of the form fields (acknowledgements below always apply)'; FRaw.OnClick := Changed;
  AddButton(Bar, 'Form to recipe', 12, 34, 132, ShowRecipeClick); AddButton(Bar, 'Load UTF-8...', 154, 34, 130, LoadRecipeClick); AddButton(Bar, 'Save recipe...', 294, 34, 130, SaveRecipeClick);
  FRecipe := Memo(FRecipePage, False); FRecipe.MaxLength := 65536; FRecipe.OnChange := Changed;
  Bar := TPanel.Create(Self); Bar.Parent := FIconPage; Bar.Align := alTop; Bar.Height := 122; Bar.BevelOuter := bvNone;
  L := TLabel.Create(Self); L.Parent := Bar; L.SetBounds(12, 6, 800, 24); L.Caption := 'Select Replace icon group above. Group: #numericID or name:literal; language: decimal WORD.';
  FIconGroup := TEdit.Create(Self); FIconGroup.Parent := Bar; FIconGroup.SetBounds(12, 34, 220, 26); FIconGroup.Text := '#1'; FIconGroup.OnChange := Changed;
  FIconLanguage := TEdit.Create(Self); FIconLanguage.Parent := Bar; FIconLanguage.SetBounds(244, 34, 96, 26); FIconLanguage.Text := '0'; FIconLanguage.OnChange := Changed;
  AddButton(Bar, 'Load ICO...', 352, 33, 130, LoadIconClick);
  L := TLabel.Create(Self); L.Parent := Bar; L.SetBounds(12, 70, 850, 44); L.AutoSize := False; L.WordWrap := True;
  L.Caption := 'Multi-size DIB / PNG ICO frames are copied without recompression. Existing shared icon resources are kept. This edits the chosen icon group, not every group or shortcut icon; shell caching may delay visible changes.';
  FIconInfo := Memo(FIconPage, True); FIconInfo.Text := 'No icon loaded. See Current image for existing resource names and languages.';
  Bar := TPanel.Create(Self); Bar.Parent := FAuditPage; Bar.Align := alTop; Bar.Height := 38; Bar.BevelOuter := bvNone;
  AddButton(Bar, 'Refresh inventory', 12, 4, 146, AuditClick); AddButton(Bar, 'Export JSON...', 168, 4, 130, ExportAuditClick);
  FAudit := Memo(FAuditPage, True); FPreview := Memo(FPreviewPage, True);
  FTabs.ActivePage := FOptionsPage; FChanging := False; LoadOptions(ModernProfile('custom')); AuditClick(nil);
  ThemeManager.ApplyCurrent(Self);
end;

destructor TModernDialog.Destroy;
begin FSelected.Free; FInputs.Free; inherited; end;

procedure TModernDialog.Changed(Sender: TObject);
begin
  if FChanging then Exit;
  Inc(FRevision); FHavePreview := False; FStageButton.Enabled := False;
  FMessage.Caption := 'Inputs changed. Review a new preview before staging.';
end;

procedure TModernDialog.LoadOptions(const AText: string);
var O: TModernOptions; I, J: Integer; C: TObject; V: string;
begin
  O := TModernOptions.Create(AText);
  try
    FChanging := True;
    try
      for I := 0 to FInputs.Count - 1 do
      begin
        C := FInputs.Objects[I]; J := FSelected.IndexOf(FInputs[I]);
        if J >= 0 then TCheckBox(FSelected.Objects[J]).Checked := O.Has(FInputs[I]);
        if C is TComboBox then
        begin
          V := O.Get(FInputs[I]); J := TComboBox(C).Items.IndexOf(V);
          if J < 0 then J := 0; TComboBox(C).ItemIndex := J;
        end
        else if C is TEdit then
        begin
          V := ''; if (FInputs[I] = 'manifest-id') or (FInputs[I] = 'version-id') then V := '1'
          else if (FInputs[I] = 'manifest-language') or (FInputs[I] = 'version-language') then V := '-1';
          TEdit(C).Text := O.Get(FInputs[I], V);
        end;
      end;
      FRisk.Checked := False; FSignature.Checked := False; FRaw.Checked := False; FRecipe.Text := O.Text;
    finally FChanging := False; end;
    Changed(nil);
  finally O.Free; end;
end;

function TModernDialog.RecipeText: string;
var Lines: TStringList; I, J: Integer; C: TObject; V: string; O: TModernOptions;
begin
  Lines := TStringList.Create;
  try
    Lines.CaseSensitive := True;
    if FRaw.Checked then
    begin
      O := TModernOptions.Create(FRecipe.Text); try Lines.Text := O.Text; finally O.Free; end;
    end
    else
      for I := 0 to FInputs.Count - 1 do
      begin
        J := FSelected.IndexOf(FInputs[I]);
        if (J >= 0) and not TCheckBox(FSelected.Objects[J]).Checked then Continue;
        C := FInputs.Objects[I];
        if C is TComboBox then V := TComboBox(C).Text else V := TEdit(C).Text;
        Lines.Add(FInputs[I] + '=' + V);
      end;
    if FRisk.Checked then Lines.Values['risk-accepted'] := 'true' else Lines.Values['risk-accepted'] := 'false';
    if FSignature.Checked then Lines.Values['allow-signature-invalidation'] := 'true' else Lines.Values['allow-signature-invalidation'] := 'false';
    O := TModernOptions.Create(Lines.Text); try Result := O.Text; finally O.Free; end;
  finally Lines.Free; end;
end;

function TModernDialog.MakeEdit: TWorkbenchEdit;
var Lang: Integer;
begin
  Result := Default(TWorkbenchEdit); Result.Index := -1;
  if FMode.ItemIndex = 0 then
  begin Result.Kind := 'modernize'; Result.Data := TEncoding.UTF8.GetBytes(RecipeText); end
  else
  begin
    RestoreRequire(TryStrToInt(FIconLanguage.Text, Lang) and (Lang >= 0) and (Lang <= 65535), 'Invalid icon resource language');
    RestoreRequire(Length(FIconData) > 0, 'Load an ICO file first');
    Result.Kind := 'modern-icon'; Result.Target := FIconGroup.Text; Result.Value := Lang;
    Result.AuxValue := Ord(FSignature.Checked) or (Ord(FRisk.Checked) shl 1); Result.Data := Copy(FIconData);
  end;
end;

procedure TModernDialog.ProfileClick(Sender: TObject);
begin
  try LoadOptions(ModernProfile(FProfiles.Text)); FMode.ItemIndex := 0; FTabs.ActivePage := FOptionsPage;
  except on E: Exception do FMessage.Caption := E.Message; end;
end;

procedure TModernDialog.PreviewClick(Sender: TObject);
var J: TJSONObject; S: TRestoreStep;
begin
  FHavePreview := False; FStageButton.Enabled := False; Screen.Cursor := crHourGlass;
  try
    try
      S := FSession.MakeWorkbenchStep(MakeEdit); J := FSession.PreviewStep(S);
      try FPreview.Text := J.Format(2); finally J.Free; end;
      FPrepared := S; FPreviewRevision := FRevision; FHavePreview := True; FStageButton.Enabled := True;
      FMessage.Caption := 'Preview ready. Review warnings, changed resources and byte diff. No sample has been executed.';
      FTabs.ActivePage := FPreviewPage;
    except on E: Exception do begin FMessage.Caption := E.Message; FPreview.Text := E.Message; end; end;
  finally Screen.Cursor := crDefault; end;
end;

procedure TModernDialog.StageClick(Sender: TObject);
var ErrorText: string;
begin
  if not FHavePreview or (FPreviewRevision <> FRevision) or (FPrepared.PreHash <> FSession.WorkingHash) then
  begin Changed(nil); FMessage.Caption := 'The image or inputs changed. A fresh preview is required.'; Exit; end;
  try
    ErrorText := FStage(FPrepared);
    if ErrorText <> '' then begin FMessage.Caption := ErrorText; Exit; end;
    ModalResult := mrOk;
  except on E: Exception do FMessage.Caption := E.Message; end;
end;

procedure TModernDialog.ShowRecipeClick(Sender: TObject);
begin
  try FRaw.Checked := False; FRecipe.Text := RecipeText; FTabs.ActivePage := FRecipePage; Changed(nil);
  except on E: Exception do FMessage.Caption := E.Message; end;
end;

procedure TModernDialog.LoadRecipeClick(Sender: TObject);
var D: TLensOpenDialog; O: TModernOptions;
begin
  D := TLensOpenDialog.Create(Self);
  try
    D.Filter := 'Modernization recipe (*.txt)|*.txt|All files (*.*)|*.*'; if not D.Execute then Exit;
    try
      O := TModernOptions.Create(WorkbenchUtf8Text(ReadRestoreFile(D.FileName, 65536)));
      try FRecipe.Text := O.Text; finally O.Free; end;
      FRaw.Checked := True; FRisk.Checked := False; FSignature.Checked := False; Changed(nil); FTabs.ActivePage := FRecipePage;
    except on E: Exception do FMessage.Caption := E.Message; end;
  finally D.Free; end;
end;

procedure TModernDialog.SaveRecipeClick(Sender: TObject);
var D: TLensSaveDialog; Recipe: string;
begin
  D := TLensSaveDialog.Create(Self);
  try
    try
      Recipe := RecipeText; D.Filter := 'Modernization recipe (*.txt)|*.txt'; D.FileName := 'modernization-recipe.txt';
      if D.Execute then begin WriteRestoreNew(D.FileName, TEncoding.UTF8.GetBytes(Recipe)); FMessage.Caption := 'Recipe written: ' + D.FileName; end;
    except on E: Exception do FMessage.Caption := E.Message; end;
  finally D.Free; end;
end;

procedure TModernDialog.LoadIconClick(Sender: TObject);
var D: TLensOpenDialog; Data: TBytes; Info: string;
begin
  D := TLensOpenDialog.Create(Self);
  try
    D.Filter := 'Windows icon (*.ico)|*.ico'; if not D.Execute then Exit;
    try
      Data := ReadRestoreFile(D.FileName, WorkbenchMaxPayload); Info := ModernIconSummary(Data);
      FIconData := Data; FIconInfo.Text := D.FileName + sLineBreak + Info; FMode.ItemIndex := 1; Changed(nil);
    except on E: Exception do FMessage.Caption := E.Message; end;
  finally D.Free; end;
end;

procedure TModernDialog.AuditClick(Sender: TObject);
var J: TJSONObject;
begin
  try J := ModernDetailsJson(FSession.WorkingImage); try FAudit.Text := J.Format(2); finally J.Free; end;
  except on E: Exception do FAudit.Text := E.Message; end;
end;

procedure TModernDialog.ExportAuditClick(Sender: TObject);
var D: TLensSaveDialog; J: TJSONObject;
begin
  D := TLensSaveDialog.Create(Self);
  try
    D.Filter := 'JSON report (*.json)|*.json'; D.FileName := 'modernization-inventory.json'; if not D.Execute then Exit;
    try
      J := ModernDetailsJson(FSession.WorkingImage);
      try WriteRestoreNew(D.FileName, TEncoding.UTF8.GetBytes(J.Format(2))); finally J.Free; end;
      FMessage.Caption := 'Inventory written: ' + D.FileName;
    except on E: Exception do FMessage.Caption := E.Message; end;
  finally D.Free; end;
end;

function ShowModernizeEditor(AOwner: TComponent; ASession: TRestoreSession; const AStage: TModernStage): Boolean;
var D: TModernDialog;
begin
  RestoreRequire(ASession.Loaded, 'Open a PE image first');
  D := TModernDialog.CreateModern(AOwner, ASession, AStage);
  try Result := D.ShowModal = mrOk; finally D.Free; end;
end;

end.
