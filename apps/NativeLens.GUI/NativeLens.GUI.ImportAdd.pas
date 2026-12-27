// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.ImportAdd;

// Dialog of the PE window: which imports to add and where the new data goes.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.StrUtils, Vcl.Forms, Vcl.Controls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.CheckBox, NimbusForms.Controls.Button,
  NimbusForms.Controls.TextBox,
  NativeLens.PeImports;

type
  TfrmImportAdd = class(TThemedModernForm)
    HintLabel: TThemedLabel;
    ImportBox: TThemedTextBox;
    NewSectionCheck: TThemedCheckBox;
    SeparateOftCheck: TThemedCheckBox;
    NoteLabel: TThemedLabel;
    OkButton: TThemedButton;
    CancelButton: TThemedButton;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
  private
    procedure OkClick(Sender: TObject);
    procedure ImportChanged(Sender: TObject);
    procedure CancelClick(Sender: TObject);
  public
    FRequests: TArray<TImportRequest>;
    FOptions: TImportAddOptions;
    FFileDir: string;
    FIs64: Boolean;
    FWarned: Boolean;
    // set before ShowModal: the text the box starts with and the caption of the dialog
    FInitialText: string;
    FCaptionText: string;
  end;

implementation

{$R *.dfm}

procedure TfrmImportAdd.FormCreate(Sender: TObject);
begin
  OkButton.OnClick := OkClick;
  ImportBox.OnChange := ImportChanged;
  CancelButton.OnClick := CancelClick;
end;

procedure TfrmImportAdd.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  if FCaptionText <> '' then
    Caption := FCaptionText;
  if FInitialText <> '' then
  begin
    ImportBox.Text := FInitialText;
    ImportBox.SetFocus;
  end;
end;

procedure TfrmImportAdd.OkClick(Sender: TObject);
var
  LError: string;
  LProblems: TArray<string>;
begin
  if not ParseImportRequests(ImportBox.Text, FRequests, LError) then
  begin
    NoteLabel.Caption := LError;
    Exit;
  end;
  // A DLL or function that does not exist is reported once; pressing the button again adds it anyway.
  if not FWarned then
  begin
    LProblems := CheckImports(FRequests, FFileDir, FIs64);
    if Length(LProblems) > 0 then
    begin
      FWarned := True;
      NoteLabel.Caption := LProblems[0] + IfThen(Length(LProblems) > 1, Format(' (+%d more)', [Length(LProblems) - 1]), '') +
        '. Press again to add anyway.';
      OkButton.Caption := 'Add anyway';
      Exit;
    end;
  end;
  FOptions.NewSection := NewSectionCheck.Checked;
  FOptions.SeparateOft := SeparateOftCheck.Checked;
  ModalResult := mrOk;
end;

procedure TfrmImportAdd.ImportChanged(Sender: TObject);
begin
  FWarned := False;
  OkButton.Caption := 'Add';
end;

procedure TfrmImportAdd.CancelClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

end.
