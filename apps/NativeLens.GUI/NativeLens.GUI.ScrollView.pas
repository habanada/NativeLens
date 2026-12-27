// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.ScrollView;

// A view onto a control that is bigger than the view (a picture of the bytes): the scroll bars are the ones of NimbusForms (the VCL TScrollBox has the grey system
// scroll bars). The content is a control without an alignment; the view moves it with the bars and the mouse wheel.

interface

uses
  System.SysUtils, System.Classes, System.Types, Vcl.Controls, Vcl.Graphics,
  NimbusForms.Controls.Panel, NimbusForms.Controls.VScrollBar, NimbusForms.Controls.HScrollBar;

type
  TLensScrollView = class(TThemedPanel)
  private
    FContent: TControl;
    FVBar: TThemedVScrollBar;
    FHBar: TThemedHScrollBar;
    FBusy: Boolean;
    procedure BarChanged(Sender: TObject);
    procedure SetContent(const AValue: TControl);
  protected
    procedure Resize; override;
    function DoMouseWheel(Shift: TShiftState; WheelDelta: Integer; MousePos: TPoint): Boolean; override;
  public
    constructor Create(AOwner: TComponent); override;
    // after the size of the content (or of the view) has changed: the bars show how much of the content is seen
    procedure UpdateBars;
    property Content: TControl read FContent write SetContent;
  end;

implementation

uses
  System.Math;

const
  BarThickness = 14;

constructor TLensScrollView.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FVBar := TThemedVScrollBar.Create(Self);
  FVBar.Parent := Self;
  FVBar.Visible := False;
  FVBar.SmallChange := 24;
  FVBar.OnValueChanged := BarChanged;
  FHBar := TThemedHScrollBar.Create(Self);
  FHBar.Parent := Self;
  FHBar.Visible := False;
  FHBar.SmallChange := 24;
  FHBar.OnValueChanged := BarChanged;
end;

procedure TLensScrollView.SetContent(const AValue: TControl);
begin
  FContent := AValue;
  UpdateBars;
end;

procedure TLensScrollView.Resize;
begin
  inherited Resize;
  UpdateBars;
end;

procedure TLensScrollView.BarChanged(Sender: TObject);
begin
  if FBusy or (FContent = nil) then
    Exit;
  FContent.SetBounds(-FHBar.Value, -FVBar.Value, FContent.Width, FContent.Height);
end;

procedure TLensScrollView.UpdateBars;
var
  LViewW, LViewH: Integer;
  LNeedV, LNeedH: Boolean;
begin
  if (FContent = nil) or FBusy then
    Exit;
  // a content that fills the view by its alignment has nothing to scroll
  if FContent.Align <> alNone then
  begin
    FVBar.Visible := False;
    FHBar.Visible := False;
    Exit;
  end;
  FBusy := True;
  try
    // a bar takes room from the view, which may make the other bar necessary
    LNeedV := False;
    LNeedH := False;
    LViewW := ClientWidth;
    LViewH := ClientHeight;
    repeat
      LViewW := ClientWidth - Ord(LNeedV) * BarThickness;
      LViewH := ClientHeight - Ord(LNeedH) * BarThickness;
      if (FContent.Height > LViewH) and not LNeedV then
        LNeedV := True
      else if (FContent.Width > LViewW) and not LNeedH then
        LNeedH := True
      else
        Break;
    until False;
    FVBar.Visible := LNeedV;
    FHBar.Visible := LNeedH;
    if LNeedV then
    begin
      FVBar.SetBounds(ClientWidth - BarThickness, 0, BarThickness, LViewH);
      FVBar.Minimum := 0;
      FVBar.Maximum := Max(0, FContent.Height - 1);
      FVBar.LargeChange := Max(1, LViewH);
      FVBar.Value := Min(FVBar.Value, Max(0, FContent.Height - LViewH));
    end
    else
      FVBar.Value := 0;
    if LNeedH then
    begin
      FHBar.SetBounds(0, ClientHeight - BarThickness, LViewW, BarThickness);
      FHBar.Minimum := 0;
      FHBar.Maximum := Max(0, FContent.Width - 1);
      FHBar.LargeChange := Max(1, LViewW);
      FHBar.Value := Min(FHBar.Value, Max(0, FContent.Width - LViewW));
    end
    else
      FHBar.Value := 0;
    // a content that is smaller than the view stays at the top left
    FContent.SetBounds(-FHBar.Value, -FVBar.Value, FContent.Width, FContent.Height);
  finally
    FBusy := False;
  end;
end;

function TLensScrollView.DoMouseWheel(Shift: TShiftState; WheelDelta: Integer; MousePos: TPoint): Boolean;
begin
  Result := True;
  if FVBar.Visible then
    FVBar.Value := Max(0, Min(FVBar.Value - WheelDelta div 120 * 72, Max(0, FContent.Height - (ClientHeight - Ord(FHBar.Visible) * BarThickness))))
  else if FHBar.Visible then
    FHBar.Value := Max(0, Min(FHBar.Value - WheelDelta div 120 * 72, Max(0, FContent.Width - (ClientWidth - Ord(FVBar.Visible) * BarThickness))))
  else
    Result := inherited DoMouseWheel(Shift, WheelDelta, MousePos);
end;

end.
