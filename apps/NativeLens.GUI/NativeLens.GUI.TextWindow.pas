// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.TextWindow;

// A window of its own for a text that is too long for the line it comes from (the kind of a file, the findings of a step): the text wrapped at the width of the window,
// a button that copies it and a button that closes the window. The window can stay open next to the others; made in code, with NimbusForms controls only.

interface

// Shows the text in a window (not modal). AKey names the window for its saved size ('' : no saved size).
procedure ShowTextWindow(const ATitle, AText, AKey: string);

implementation

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.UITypes, Vcl.Forms, Vcl.Controls, Vcl.Clipbrd,
  NimbusForms.Theming.Manager, NimbusForms.Controls.Panel, NimbusForms.Controls.Button, NimbusForms.Controls.CodeEditor,
  NativeLens.GUI.CodeView;

const
  BottomH = 40;
  ButtonW = 100;
  Pad = 12;

type
  TTextForm = class(TForm)
  private
    FText: string;
    FEditor: TThemedCodeEditor;
    procedure CopyClick(Sender: TObject);
    procedure CloseClick(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  public
    constructor CreateWindow(const ATitle, AText: string);
  end;

constructor TTextForm.CreateWindow(const ATitle, AText: string);
var
  LBottom: TThemedPanel;
  LButton: TThemedButton;
begin
  inherited CreateNew(Application);
  FText := AText;
  Caption := ATitle;
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  KeyPreview := True;
  OnKeyDown := FormKeyDown;
  OnClose := FormClose;
  Constraints.MinWidth := 420;
  Constraints.MinHeight := 220;
  ClientWidth := 760;
  ClientHeight := 420;
  LBottom := TThemedPanel.Create(Self);
  LBottom.Parent := Self;
  LBottom.Align := alBottom;
  LBottom.Height := BottomH;
  LButton := TThemedButton.Create(Self);
  LButton.Parent := LBottom;
  LButton.Anchors := [akTop, akRight];
  LButton.SetBounds(ClientWidth - Pad - ButtonW, 8, ButtonW, 24);
  LButton.Caption := 'Close';
  LButton.Cancel := True;
  LButton.OnClick := CloseClick;
  LButton := TThemedButton.Create(Self);
  LButton.Parent := LBottom;
  LButton.Anchors := [akTop, akRight];
  LButton.SetBounds(ClientWidth - Pad - 2 * ButtonW - 8, 8, ButtonW, 24);
  LButton.Caption := 'Copy all';
  LButton.OnClick := CopyClick;
  FEditor := TThemedCodeEditor.Create(Self);
  FEditor.Parent := Self;
  FEditor.Align := alClient;
  FEditor.Font.Name := 'Segoe UI';
  FEditor.Font.Size := 10;
  FEditor.ReadOnly := True;
  FEditor.Options.WordWrap := True;
  SetCodeLanguage(FEditor, '');
  FEditor.Text := AText;
  ThemeManager.ApplyCurrent(Self);
end;

procedure TTextForm.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := FText;
end;

procedure TTextForm.CloseClick(Sender: TObject);
begin
  Close;
end;

procedure TTextForm.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    Close;
  end;
end;

procedure TTextForm.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  Action := caFree;
end;

procedure ShowTextWindow(const ATitle, AText, AKey: string);
var
  LForm: TTextForm;
begin
  LForm := TTextForm.CreateWindow(ATitle, AText);
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    LForm.PopupMode := pmExplicit;
    LForm.PopupParent := Screen.ActiveForm;
  end;
  LForm.Show;
end;

end.
