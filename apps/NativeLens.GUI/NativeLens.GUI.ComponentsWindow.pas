// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.ComponentsWindow;

// The optional parts that NativeLens does not ship (see NativeLens.Components): one line per part with a check mark when it was found, what it adds, its page and,
// for a file that may be downloaded directly (SIG.txt of PE-bear), a download button that asks for the license first. Made in code, with NimbusForms controls only.

interface

// Shows the window (modal)
procedure ShowComponentsWindow;

implementation

uses
  Winapi.Windows, Winapi.ShellAPI, System.SysUtils, System.Classes, System.Math, System.UITypes, Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.Dialogs,
  NimbusForms.Theming.Manager, NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.CheckBox,
  NativeLens.GUI.Dialogs, NativeLens.GUI.ScrollView, NativeLens.Components;

const
  FormW = 720;
  RowH = 66;
  BtnW = 100;
  Pad = 12;
  BottomH = 44;

type
  TComponentsForm = class(TForm)
  private
    FItems: TLensComponents;
    FView: TLensScrollView;
    FContent: TThemedPanel;
    FBottom: TThemedPanel;
    FBusy: Boolean;
    procedure Rebuild;
    procedure CheckClick(Sender: TObject);
    procedure PageClick(Sender: TObject);
    procedure DownloadClick(Sender: TObject);
    procedure RefreshClick(Sender: TObject);
    procedure CloseClick(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
  public
    constructor CreateWindow;
  end;

constructor TComponentsForm.CreateWindow;
var
  LButton: TThemedButton;
  LNote: TThemedLabel;
  LRows: Integer;
begin
  inherited CreateNew(Application);
  Caption := 'Optional components';
  BorderStyle := bsDialog;
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  KeyPreview := True;
  OnKeyDown := FormKeyDown;
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    PopupMode := pmExplicit;
    PopupParent := Screen.ActiveForm;
  end
  else
    Position := poScreenCenter;
  FItems := LensComponents;
  LRows := Length(FItems);
  ClientWidth := FormW;
  ClientHeight := Min(Pad + 34 + LRows * RowH + BottomH, Screen.WorkAreaHeight - 80);
  FBottom := TThemedPanel.Create(Self);
  FBottom.Parent := Self;
  FBottom.Align := alBottom;
  FBottom.Height := BottomH;
  LNote := TThemedLabel.Create(Self);
  LNote.Parent := FBottom;
  LNote.AutoSize := False;
  LNote.WordWrap := True;
  LNote.SetBounds(Pad, 6, FormW - 2 * Pad - 2 * BtnW - 24, BottomH - 10);
  LNote.Caption := 'NativeLens runs without these parts; each one adds the results named in its line.';
  LButton := TThemedButton.Create(Self);
  LButton.Parent := FBottom;
  LButton.SetBounds(FormW - Pad - 2 * BtnW - 8, 10, BtnW, 24);
  LButton.Caption := 'Check again';
  LButton.OnClick := RefreshClick;
  LButton := TThemedButton.Create(Self);
  LButton.Parent := FBottom;
  LButton.SetBounds(FormW - Pad - BtnW, 10, BtnW, 24);
  LButton.Caption := 'Close';
  LButton.Default := True;
  LButton.Cancel := True;
  LButton.OnClick := CloseClick;
  FView := TLensScrollView.Create(Self);
  FView.Parent := Self;
  FView.Align := alClient;
  Rebuild;
end;

procedure TComponentsForm.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    ModalResult := mrCancel;
  end;
end;

procedure TComponentsForm.Rebuild;
var
  I, LTop: Integer;
  LItem: TLensComponent;
  LCheck: TThemedCheckBox;
  LText: TThemedLabel;
  LButton: TThemedButton;
  LStatus: string;
begin
  FBusy := True;
  try
    FreeAndNil(FContent);
    FContent := TThemedPanel.Create(Self);
    FContent.Parent := FView;
    FContent.SetBounds(0, 0, FormW, Pad + 34 + Length(FItems) * RowH);
    LText := TThemedLabel.Create(Self);
    LText.Parent := FContent;
    LText.AutoSize := False;
    LText.WordWrap := True;
    LText.SetBounds(Pad, Pad, FormW - 2 * Pad, 30);
    LText.Caption := 'Files and programs of other projects are not part of NativeLens. A check mark means the part was found. For the others the page and the place are given.';
    LTop := Pad + 34;
    for I := 0 to High(FItems) do
    begin
      LItem := FItems[I];
      LCheck := TThemedCheckBox.Create(Self);
      LCheck.Parent := FContent;
      LCheck.SetBounds(Pad, LTop, FormW - 2 * Pad - 2 * BtnW - 20, 22);
      LCheck.Caption := LItem.Name + '  (' + LItem.LicenseName + ')';
      LCheck.Checked := LItem.Found;
      LCheck.Tag := IfThen(LItem.Found, 1, 0);
      LCheck.OnClick := CheckClick;
      LText := TThemedLabel.Create(Self);
      LText.Parent := FContent;
      LText.AutoSize := False;
      LText.WordWrap := True;
      LText.SetBounds(Pad + 22, LTop + 24, FormW - 2 * Pad - 22, RowH - 28);
      if LItem.Found then
        LStatus := LItem.Purpose + '. Found: ' + LItem.FoundPath
      else
        LStatus := LItem.Purpose + '. Missing: ' + LItem.Where;
      LText.Caption := LStatus;
      if LItem.Url <> '' then
      begin
        LButton := TThemedButton.Create(Self);
        LButton.Parent := FContent;
        LButton.SetBounds(FormW - Pad - BtnW, LTop, BtnW, 24);
        LButton.Caption := 'Open page';
        LButton.Tag := I;
        LButton.OnClick := PageClick;
      end;
      if (not LItem.Found) and (LItem.DownloadUrl <> '') then
      begin
        LButton := TThemedButton.Create(Self);
        LButton.Parent := FContent;
        LButton.SetBounds(FormW - Pad - 2 * BtnW - 8, LTop, BtnW, 24);
        LButton.Caption := 'Download';
        LButton.Tag := I;
        LButton.OnClick := DownloadClick;
      end;
      Inc(LTop, RowH);
    end;
    FView.Content := FContent;
    ThemeManager.ApplyCurrent(Self);
    FView.UpdateBars;
  finally
    FBusy := False;
  end;
end;

// the check marks show what was found; a click does not change them
procedure TComponentsForm.CheckClick(Sender: TObject);
var
  LCheck: TThemedCheckBox;
begin
  if FBusy then
    Exit;
  LCheck := Sender as TThemedCheckBox;
  FBusy := True;
  try
    LCheck.Checked := LCheck.Tag = 1;
  finally
    FBusy := False;
  end;
end;

procedure TComponentsForm.PageClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := (Sender as TComponent).Tag;
  if (LIndex >= 0) and (LIndex < Length(FItems)) then
    ShellExecute(0, 'open', PChar(FItems[LIndex].Url), nil, nil, SW_SHOWNORMAL);
end;

procedure TComponentsForm.DownloadClick(Sender: TObject);
var
  LIndex: Integer;
  LItem: TLensComponent;
  LMessage: string;
  LOk: Boolean;
begin
  LIndex := (Sender as TComponent).Tag;
  if (LIndex < 0) or (LIndex >= Length(FItems)) then
    Exit;
  LItem := FItems[LIndex];
  // the terms of the file are shown first; without a yes nothing is fetched
  if LensMessageDlg(LItem.Terms + sLineBreak + sLineBreak + 'License: ' + LItem.LicenseUrl, mtConfirmation, [mbYes, mbNo], 0, mbNo) <> mrYes then
    Exit;
  Screen.Cursor := crHourGlass;
  try
    LOk := DownloadComponent(LItem, LMessage);
  finally
    Screen.Cursor := crDefault;
  end;
  if LOk then
    LensMessageDlg(LMessage, mtInformation, [mbOK])
  else
    LensMessageDlg(LMessage, mtError, [mbOK]);
  FItems := LensComponents;
  Rebuild;
end;

procedure TComponentsForm.RefreshClick(Sender: TObject);
begin
  FItems := LensComponents;
  Rebuild;
end;

procedure TComponentsForm.CloseClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

procedure ShowComponentsWindow;
var
  LForm: TComponentsForm;
begin
  LForm := TComponentsForm.CreateWindow;
  try
    LForm.ShowModal;
  finally
    LForm.Free;
  end;
end;

end.
