// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Dialogs;

// The question, message and input dialogs of NativeLens, made only of NimbusForms controls (the stock dialogs of the VCL are grey system windows that ignore the theme).
// They have the signatures of MessageDlg, InputQuery and MessageBox, so a call only changes its name, and they are dense like the dialogs of Visual Studio: small
// text, flat buttons, little space. The colours come from the theme of the program (ThemeManager), the same one that the main window shows.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Types, System.UITypes, Vcl.Forms, Vcl.Controls, Vcl.Dialogs,
  NimbusForms.Theming.Palette;

// MessageDlg: the answer is the ModalResult of the pressed button (mrYes, mrNo, mrCancel, mrOk ...). Esc answers Cancel, No or OK (the first of them that exists).
function LensMessageDlg(const AMessage: string; ADlgType: TMsgDlgType; AButtons: TMsgDlgButtons; AHelpCtx: LongInt = 0; ADefaultButton: TMsgDlgBtn = mbHelp): Integer;
// One line of text to enter; False when the person cancels.
function LensInputQuery(const ACaption, APrompt: string; var AValue: string): Boolean; overload;
// Several lines, each with its own prompt (AValues holds as many entries as APrompts)
function LensInputQuery(const ACaption: string; const APrompts: array of string; var AValues: array of string): Boolean; overload;
// MessageBox with the flags of the system (MB_OK, MB_YESNO, MB_ICONWARNING, MB_DEFBUTTON2 ...); the answer is IDYES, IDNO, IDOK, IDCANCEL ...
function LensMessageBox(AParent: HWND; const AText, ACaption: string; AFlags: UINT): Integer;
procedure LensShowMessage(const AMessage: string);
// Lets a notification bar float over the content instead of pushing it down: it takes no place in the layout, lies at the
// top of AContent (nil: the client-aligned control of its parent) over the whole width and stays in front. A bar that
// pushes the content down moves everything under the mouse at the moment it appears, and the next click hits the bar.
procedure FloatNoteBar(const ABar: TControl; const AContent: TControl = nil);

implementation

uses
  System.Math, System.Generics.Collections, Vcl.Graphics, Vcl.StdCtrls,
  NimbusForms.Theming.Types, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Types, NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.TextBox;

const
  // the measures of the dense look (pixels at 96 dpi)
  Pad = 12;
  ButtonW = 76;
  ButtonH = 24;
  ButtonGap = 6;
  RowGap = 6;
  ClientW = 420;
  IconSize = 28;

type
  // a plain form with the system title bar, as the find dialog of the hex editor: the custom title bar of the modern form drew over the first controls of a small dialog
  TLensDialog = class(TForm)
  private
    FEscapeResult: Integer;
    // the first letter of a button answers it (Y for Yes, N for No ...): in the question dialogs, where no text is typed
    FLetterKeys: Boolean;
    FButtons: TList<TThemedButton>;
    procedure DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure ButtonClick(Sender: TObject);
  public
    constructor CreateDialog(const ACaption: string);
    destructor Destroy; override;
    function AddText(const AText: string; const ATop, ALeft, AWidth: Integer; const AMuted: Boolean = False): TThemedLabel;
    procedure AddButtons(const AResults: array of Integer; const ACaptions: array of string; const ADefaultIndex, ATop: Integer);
    property EscapeResult: Integer read FEscapeResult write FEscapeResult;
    property LetterKeys: Boolean read FLetterKeys write FLetterKeys;
  end;

constructor TLensDialog.CreateDialog(const ACaption: string);
begin
  inherited CreateNew(Application);
  Caption := ACaption;
  BorderStyle := bsDialog;
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  KeyPreview := True;
  OnKeyDown := DialogKeyDown;
  FEscapeResult := mrCancel;
  FButtons := TList<TThemedButton>.Create;
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    PopupMode := pmExplicit;
    PopupParent := Screen.ActiveForm;
  end
  else
    Position := poScreenCenter;
end;

destructor TLensDialog.Destroy;
begin
  FButtons.Free;
  inherited Destroy;
end;

procedure TLensDialog.DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
var
  LButton: TThemedButton;
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    ModalResult := FEscapeResult;
  end
  else if FLetterKeys and (Shift = []) and (Key >= Ord('A')) and (Key <= Ord('Z')) then
    for LButton in FButtons do
      if (LButton.Caption <> '') and (UpCase(LButton.Caption[1]) = Char(Key)) then
      begin
        Key := 0;
        ModalResult := LButton.Tag;
        Break;
      end;
end;

procedure TLensDialog.ButtonClick(Sender: TObject);
begin
  ModalResult := (Sender as TComponent).Tag;
end;

function TLensDialog.AddText(const AText: string; const ATop, ALeft, AWidth: Integer; const AMuted: Boolean): TThemedLabel;
var
  LBitmap: TBitmap;
  LRect: TRect;
begin
  Result := TThemedLabel.Create(Self);
  Result.Parent := Self;
  Result.AutoSize := False;
  Result.WordWrap := True;
  Result.Layout := tlTop;
  Result.Caption := AText;
  // the height of the wrapped text
  LBitmap := TBitmap.Create;
  try
    LBitmap.Canvas.Font.Assign(Font);
    LRect := Rect(0, 0, AWidth, 0);
    DrawText(LBitmap.Canvas.Handle, PChar(AText), Length(AText), LRect, DT_CALCRECT or DT_WORDBREAK or DT_NOPREFIX);
  finally
    LBitmap.Free;
  end;
  // the text is drawn with the font of the theme, a little wider than the measure: a longer text gets one more line of room, else its last line is cut off
  Result.SetBounds(ALeft, ATop, AWidth, Max(LRect.Height, 16) + 2 + IfThen(LRect.Height > 45, 15, 0));
end;

procedure TLensDialog.AddButtons(const AResults: array of Integer; const ACaptions: array of string; const ADefaultIndex, ATop: Integer);
var
  I, LLeft: Integer;
  LButton: TThemedButton;
begin
  // ClientW, not ClientWidth: the width is set to ClientW only when the dialog is shown, after the buttons were placed (with the first width of the form they stood
  // outside of the dialog: no buttons to see)
  LLeft := ClientW - Pad - Length(AResults) * ButtonW - (Length(AResults) - 1) * ButtonGap;
  for I := 0 to High(AResults) do
  begin
    LButton := TThemedButton.Create(Self);
    LButton.Parent := Self;
    LButton.SetBounds(LLeft, ATop, ButtonW, ButtonH);
    LButton.Caption := ACaptions[I];
    LButton.Tag := AResults[I];
    LButton.OnClick := ButtonClick;
    LButton.Default := I = ADefaultIndex;
    LButton.Cancel := AResults[I] = FEscapeResult;
    LButton.TabOrder := I;
    FButtons.Add(LButton);
    Inc(LLeft, ButtonW + ButtonGap);
  end;
end;

procedure PrepareAndShow(const ADialog: TLensDialog; const AClientHeight: Integer);
begin
  ADialog.ClientWidth := ClientW;
  ADialog.ClientHeight := AClientHeight;
  ThemeManager.ApplyCurrent(ADialog);
end;

function LensMessageDlg(const AMessage: string; ADlgType: TMsgDlgType; AButtons: TMsgDlgButtons; AHelpCtx: LongInt; ADefaultButton: TMsgDlgBtn): Integer;
const
  Titles: array[TMsgDlgType] of string = ('Warning', 'Error', 'Information', 'Confirm', 'NativeLens');
  Glyphs: array[TMsgDlgType] of string = ('!', '×', 'i', '?', '');
var
  LDialog: TLensDialog;
  LResults: TArray<Integer>;
  LCaptions: TArray<string>;
  LDefault, LTop, LTextLeft: Integer;
  LGlyph, LText: TThemedLabel;
  LButton: TMsgDlgBtn;

  procedure Add(const AButton: TMsgDlgBtn; const AResult: Integer; const ACaption: string);
  begin
    if AButton in AButtons then
    begin
      if (ADefaultButton = AButton) or ((LDefault < 0) and (ADefaultButton = mbHelp) and (Length(LResults) = 0)) then
        LDefault := Length(LResults);
      LResults := LResults + [AResult];
      LCaptions := LCaptions + [ACaption];
    end;
  end;

begin
  LDefault := -1;
  // the order of the buttons as in the system dialogs
  Add(mbYes, mrYes, 'Yes');
  Add(mbNo, mrNo, 'No');
  Add(mbOK, mrOk, 'OK');
  Add(mbCancel, mrCancel, 'Cancel');
  Add(mbAbort, mrAbort, 'Abort');
  Add(mbRetry, mrRetry, 'Retry');
  Add(mbIgnore, mrIgnore, 'Ignore');
  Add(mbAll, mrAll, 'All');
  Add(mbNoToAll, mrNoToAll, 'No to all');
  Add(mbYesToAll, mrYesToAll, 'Yes to all');
  Add(mbHelp, mrHelp, 'Help');
  if Length(LResults) = 0 then
  begin
    LResults := [mrOk];
    LCaptions := ['OK'];
  end;
  if LDefault < 0 then
    LDefault := 0;
  LDialog := TLensDialog.CreateDialog(Titles[ADlgType]);
  try
    LDialog.LetterKeys := True;
    // Esc: Cancel, else No, else OK
    if mbCancel in AButtons then LDialog.EscapeResult := mrCancel
    else if mbNo in AButtons then LDialog.EscapeResult := mrNo
    else LDialog.EscapeResult := LResults[0];
    LTop := Pad;
    LTextLeft := Pad;
    if Glyphs[ADlgType] <> '' then
    begin
      LGlyph := TThemedLabel.Create(LDialog);
      LGlyph.Parent := LDialog;
      LGlyph.AutoSize := False;
      LGlyph.Caption := Glyphs[ADlgType];
      LGlyph.Font.Name := 'Segoe UI';
      LGlyph.Font.Height := -22;
      LGlyph.Font.Style := [fsBold];
      case ADlgType of
        mtWarning: LGlyph.Font.Color := RGB(230, 160, 20);
        mtError: LGlyph.Font.Color := RGB(230, 70, 70);
      else
        LGlyph.Font.Color := RGB(60, 140, 235);
      end;
      LGlyph.SetBounds(Pad, LTop - 2, IconSize, IconSize);
      LTextLeft := Pad + IconSize + 8;
    end;
    LText := LDialog.AddText(AMessage, LTop, LTextLeft, ClientW - LTextLeft - Pad);
    LTop := Max(LText.Top + LText.Height, LTop + IconSize) + Pad;
    LDialog.AddButtons(LResults, LCaptions, LDefault, LTop);
    PrepareAndShow(LDialog, LTop + ButtonH + Pad);
    Result := LDialog.ShowModal;
  finally
    LDialog.Free;
  end;
end;

function LensInputQuery(const ACaption: string; const APrompts: array of string; var AValues: array of string): Boolean;
var
  LDialog: TLensDialog;
  LTop, I: Integer;
  LLabel: TThemedLabel;
  LBox: TThemedTextBox;
  LBoxes: array of TThemedTextBox;
begin
  Result := False;
  LDialog := TLensDialog.CreateDialog(ACaption);
  try
    LTop := Pad;
    SetLength(LBoxes, Length(APrompts));
    for I := 0 to High(APrompts) do
    begin
      LLabel := LDialog.AddText(APrompts[I], LTop, Pad, ClientW - 2 * Pad);
      Inc(LTop, LLabel.Height + 3);
      LBox := TThemedTextBox.Create(LDialog);
      LBox.Parent := LDialog;
      LBox.StyleMode := stCompact;
      LBox.SetBounds(Pad, LTop, ClientW - 2 * Pad, 24);
      if I <= High(AValues) then
        LBox.Text := AValues[I];
      LBox.TabOrder := I;
      LBoxes[I] := LBox;
      Inc(LTop, 24 + RowGap + 2);
    end;
    Inc(LTop, Pad - RowGap - 2);
    LDialog.AddButtons([mrOk, mrCancel], ['OK', 'Cancel'], 0, LTop);
    PrepareAndShow(LDialog, LTop + ButtonH + Pad);
    if Length(LBoxes) > 0 then
    begin
      LDialog.ActiveControl := LBoxes[0];
      LBoxes[0].SelectAll;
    end;
    if LDialog.ShowModal = mrOk then
    begin
      for I := 0 to Min(High(LBoxes), High(AValues)) do
        AValues[I] := LBoxes[I].Text;
      Result := True;
    end;
  finally
    LDialog.Free;
  end;
end;

function LensInputQuery(const ACaption, APrompt: string; var AValue: string): Boolean;
var
  LValues: array[0..0] of string;
begin
  LValues[0] := AValue;
  Result := LensInputQuery(ACaption, [APrompt], LValues);
  if Result then
    AValue := LValues[0];
end;

function LensMessageBox(AParent: HWND; const AText, ACaption: string; AFlags: UINT): Integer;
var
  LType: TMsgDlgType;
  LButtons: TMsgDlgButtons;
  LDefault: TMsgDlgBtn;
  LKind: UINT;
  LText: string;
begin
  case AFlags and $F of
    MB_YESNO: LButtons := [mbYes, mbNo];
    MB_YESNOCANCEL: LButtons := [mbYes, mbNo, mbCancel];
    MB_OKCANCEL: LButtons := [mbOK, mbCancel];
    MB_RETRYCANCEL: LButtons := [mbRetry, mbCancel];
    MB_ABORTRETRYIGNORE: LButtons := [mbAbort, mbRetry, mbIgnore];
  else
    LButtons := [mbOK];
  end;
  LKind := AFlags and $F0;
  if LKind = MB_ICONERROR then LType := mtError
  else if LKind = MB_ICONWARNING then LType := mtWarning
  else if LKind = MB_ICONQUESTION then LType := mtConfirmation
  else LType := mtInformation;
  // MB_DEFBUTTON2 is the second button in the order of the system: Yes/No -> No
  LDefault := mbHelp;
  if (AFlags and $F00) = MB_DEFBUTTON2 then
  begin
    if mbNo in LButtons then LDefault := mbNo
    else if mbCancel in LButtons then LDefault := mbCancel
    else if mbRetry in LButtons then LDefault := mbRetry;
  end;
  LText := AText;
  Result := LensMessageDlg(LText, LType, LButtons, 0, LDefault);
  case Result of
    mrYes: Result := IDYES;
    mrNo: Result := IDNO;
    mrOk: Result := IDOK;
    mrCancel: Result := IDCANCEL;
    mrAbort: Result := IDABORT;
    mrRetry: Result := IDRETRY;
    mrIgnore: Result := IDIGNORE;
  end;
end;

procedure LensShowMessage(const AMessage: string);
begin
  LensMessageDlg(AMessage, mtInformation, [mbOK], 0);
end;

procedure FloatNoteBar(const ABar: TControl; const AContent: TControl);
var
  LContent: TControl;
  LParent: TWinControl;
  LTop, I: Integer;
begin
  LParent := ABar.Parent;
  if LParent = nil then
    Exit;
  LContent := AContent;
  if LContent = nil then
    for I := 0 to LParent.ControlCount - 1 do
      if (LParent.Controls[I] <> ABar) and LParent.Controls[I].Visible and (LParent.Controls[I].Align = alClient) then
      begin
        LContent := LParent.Controls[I];
        Break;
      end;
  LTop := 0;
  if (LContent <> nil) and LParent.HandleAllocated and ((LContent.Parent = nil) or LContent.Parent.HandleAllocated) then
    LTop := LParent.ScreenToClient(LContent.ClientToScreen(Point(0, 0))).Y;
  ABar.Align := alNone;
  ABar.Anchors := [akLeft, akTop, akRight];
  ABar.SetBounds(0, Max(0, LTop), LParent.ClientWidth, ABar.Height);
  ABar.BringToFront;
end;

end.
