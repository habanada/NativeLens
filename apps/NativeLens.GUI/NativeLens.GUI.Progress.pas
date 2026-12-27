// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Progress;

// A small window without a title bar that floats over a window while a long job reads through many bytes: how much is done, where, how fast, how long it still takes, how
// many places were found, and a button (or Esc) to stop. It only appears when the job takes longer than a moment. The window behind it cannot be used meanwhile.
//
// The job runs in the same thread: it works in pieces and calls Step after each piece, which draws the window, handles the button and says whether to go on.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.UITypes, Vcl.Forms, Vcl.Controls,
  NimbusForms.Theming.Manager, NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.ProgressBar, NimbusForms.Controls.Button;

type
  TLensProgress = class
  private
    FOwner: TCustomForm;
    FForm: TForm;
    FBar: TThemedProgressBar;
    FAmount, FSpeed: TThemedLabel;
    FTotal: Int64;
    FStart, FDrawn: UInt64;
    FCancelled: Boolean;
    procedure CancelClick(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
    function NewLabel(AParent: TWinControl; const ATop: Integer; const AText: string): TThemedLabel;
  public
    constructor Create(const AOwner: TCustomForm; const ATitle: string; const ATotal: Int64);
    destructor Destroy; override;
    // ADone: the bytes done so far (also the offset where the job is now); AFound: the places found so far (-1: the job does not look for places). False: the person wants to stop.
    function Step(const ADone: Int64; const AFound: Integer): Boolean;
    property Cancelled: Boolean read FCancelled;
  end;

implementation

uses
  NativeLens.GUI.StateJson;

function SizeText(const ABytes: Double): string;
begin
  if ABytes >= 1024.0 * 1024 * 1024 then
    Result := Format('%.2f GB', [ABytes / (1024.0 * 1024 * 1024)])
  else
    Result := Format('%.0f MB', [ABytes / (1024.0 * 1024)]);
end;

function TLensProgress.NewLabel(AParent: TWinControl; const ATop: Integer; const AText: string): TThemedLabel;
begin
  Result := TThemedLabel.Create(FForm);
  Result.Parent := AParent;
  Result.AutoSize := False;
  Result.SetBounds(16, ATop, 428, 20);
  Result.Caption := AText;
end;

constructor TLensProgress.Create(const AOwner: TCustomForm; const ATitle: string; const ATotal: Int64);
var
  LPanel: TThemedPanel;
  LButton: TThemedButton;
begin
  inherited Create;
  FOwner := AOwner;
  FTotal := ATotal;
  FForm := TForm.CreateNew(nil);
  FForm.BorderStyle := bsNone;
  FForm.ClientWidth := 460;
  FForm.ClientHeight := 156;
  FForm.KeyPreview := True;
  FForm.OnKeyDown := FormKeyDown;
  FForm.OnCloseQuery := FormCloseQuery;
  FForm.PopupMode := pmExplicit;
  FForm.PopupParent := AOwner;
  FForm.Position := poDesigned;
  FForm.Left := AOwner.Left + (AOwner.Width - FForm.Width) div 2;
  FForm.Top := AOwner.Top + (AOwner.Height - FForm.Height) div 2;
  LPanel := TThemedPanel.Create(FForm);
  LPanel.Parent := FForm;
  LPanel.Align := alClient;
  NewLabel(LPanel, 12, ATitle);
  FBar := TThemedProgressBar.Create(FForm);
  FBar.Parent := LPanel;
  FBar.SetBounds(16, 40, 428, 14);
  FBar.Maximum := 1000;
  FAmount := NewLabel(LPanel, 62, '');
  FSpeed := NewLabel(LPanel, 84, '');
  LButton := TThemedButton.Create(FForm);
  LButton.Parent := LPanel;
  LButton.SetBounds(324, 114, 120, 30);
  LButton.Caption := 'Cancel (Esc)';
  LButton.OnClick := CancelClick;
  ThemeManager.ApplyCurrent(FForm);
  FStart := GetTickCount64;
  AOwner.Enabled := False;
  StateJobBegin(ATitle, ATotal);
end;

destructor TLensProgress.Destroy;
begin
  StateJobEnd;
  // the window behind is enabled before this one goes away, so that it gets the focus again
  if FOwner <> nil then
    FOwner.Enabled := True;
  FForm.Free;
  if (FOwner <> nil) and FOwner.Visible then
    SetForegroundWindow(FOwner.Handle);
  inherited;
end;

procedure TLensProgress.CancelClick(Sender: TObject);
begin
  FCancelled := True;
end;

procedure TLensProgress.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if Key = VK_ESCAPE then
  begin
    Key := 0;
    FCancelled := True;
  end;
end;

// Alt+F4 stops the job; the window goes away when the job has ended
procedure TLensProgress.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
begin
  FCancelled := True;
  CanClose := False;
end;

function TLensProgress.Step(const ADone: Int64; const AFound: Integer): Boolean;
var
  LNow: UInt64;
  LSeconds, LRate: Double;
  LRest: Integer;
begin
  StateJobStep(ADone, AFound);
  LNow := GetTickCount64;
  if not FForm.Visible and (LNow - FStart >= 300) then
    FForm.Show;
  if FForm.Visible and (LNow - FDrawn >= 100) and (FTotal > 0) then
  begin
    FDrawn := LNow;
    FBar.Position := Round(1000.0 * ADone / FTotal);
    LSeconds := (LNow - FStart) / 1000;
    LRate := 0;
    if LSeconds > 0 then
      LRate := ADone / LSeconds;
    LRest := 0;
    if LRate > 0 then
      LRest := Round((FTotal - ADone) / LRate);
    FAmount.Caption := Format('%d %%   %s of %s   at 0x%x', [Round(100.0 * ADone / FTotal), SizeText(ADone), SizeText(FTotal), ADone]);
    FSpeed.Caption := Format('%s/s   %d:%.2d left', [SizeText(LRate), LRest div 60, LRest mod 60]);
    if AFound >= 0 then
      FSpeed.Caption := FSpeed.Caption + Format('   %d found', [AFound]);
  end;
  Application.ProcessMessages;
  Result := not FCancelled;
end;

end.
