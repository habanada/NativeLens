// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Splash;

// The splash screen: the picture img\splashscreen.png (with its transparent parts) in a window without a frame, shown while the program starts and faded out when the
// main window is ready. The picture is looked for next to the program, in img\ next to the program and in the folders above (while the program is developed).
// Without the picture there is no splash screen.

interface

// Shows the splash screen (does nothing if there is no picture or the screen is too small); returns at once, the window is painted
procedure ShowSplash;

// Fades the splash screen out after it was shown for at least AMinMs milliseconds
procedure HideSplash(const AMinMs: Integer = 1400);

implementation

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Classes, System.Math, Vcl.Controls, Vcl.Forms, Vcl.Graphics, Vcl.Imaging.pngimage, NativeLens.Log;

var
  GSplash: HWND;
  GShownAt: Cardinal;
  GDib: HBITMAP;
  GBits: Pointer;
  GSize: Integer;

const
  SplashClassName = 'NativeLensSplash';

var
  GClassDone: Boolean;

// a plain window of its own (no VCL form: the form changed the styles of the window and UpdateLayeredWindow failed with error 87)
function CreateSplashWindow(const ALeft, ATop, ASize: Integer): HWND;
var
  LClass: TWndClass;
begin
  if not GClassDone then
  begin
    FillChar(LClass, SizeOf(LClass), 0);
    LClass.lpfnWndProc := @DefWindowProc;
    LClass.hInstance := HInstance;
    LClass.lpszClassName := SplashClassName;
    LClass.hCursor := LoadCursor(0, IDC_ARROW);
    if (Winapi.Windows.RegisterClass(LClass) = 0) and (GetLastError <> ERROR_CLASS_ALREADY_EXISTS) then
      Exit(0);
    GClassDone := True;
  end;
  Result := CreateWindowEx(WS_EX_LAYERED or WS_EX_TOOLWINDOW or WS_EX_TOPMOST or WS_EX_NOACTIVATE, SplashClassName, 'NativeLens', WS_POPUP,
    ALeft, ATop, ASize, ASize, 0, 0, HInstance, nil);
end;

function FindSplashFile: string;
var
  LDir: string;
  I: Integer;
begin
  LDir := ExtractFilePath(ParamStr(0));
  for I := 0 to 4 do
  begin
    if FileExists(LDir + 'img\splashscreen.png') then
      Exit(LDir + 'img\splashscreen.png');
    if FileExists(LDir + 'splashscreen.png') then
      Exit(LDir + 'splashscreen.png');
    LDir := ExtractFilePath(ExcludeTrailingPathDelimiter(LDir));
    if LDir = '' then
      Break;
  end;
  Result := '';
end;

// the picture as a 32 bit DIB of ASize x ASize pixels with premultiplied alpha (what a layered window needs), scaled with bilinear sampling
function MakeDib(const AFile: string; ASize: Integer): Boolean;
var
  LPng: TPngImage;
  LInfo: TBitmapInfo;
  LDC: HDC;
  X, Y, X0, Y0, X1, Y1: Integer;
  FX, FY, SX, SY: Double;
  LDest: PByte;
  W, H: Integer;

  function Sample(AX, AY: Integer; AChannel: Integer): Double;
  var
    LRow: PByteArray;
    LAlpha: PByteArray;
  begin
    LRow := LPng.Scanline[AY];
    if AChannel = 3 then
    begin
      if (LPng.Header.ColorType = COLOR_RGBALPHA) or (LPng.Header.ColorType = COLOR_GRAYSCALEALPHA) then
      begin
        LAlpha := LPng.AlphaScanline[AY];
        if LAlpha <> nil then
          Exit(LAlpha[AX]);
      end;
      Exit(255);
    end;
    Result := LRow[AX * 3 + AChannel];
  end;

  function Bilinear(AChannel: Integer; AFX, AFY: Double; AX0, AY0, AX1, AY1: Integer): Double;
  var
    A, B: Double;
  begin
    A := Sample(AX0, AY0, AChannel) * (1 - AFX) + Sample(AX1, AY0, AChannel) * AFX;
    B := Sample(AX0, AY1, AChannel) * (1 - AFX) + Sample(AX1, AY1, AChannel) * AFX;
    Result := A * (1 - AFY) + B * AFY;
  end;

var
  LB, LG, LR, LA: Double;
begin
  Result := False;
  LPng := TPngImage.Create;
  try
    try
      LPng.LoadFromFile(AFile);
    except
      Exit;
    end;
    if LPng.Header.BitDepth <> 8 then
      Exit;
    // Scanline gives 24 bit BGR for the colour types that carry alpha or a palette that the library has expanded; a palette picture is not supported here
    if not (LPng.Header.ColorType in [COLOR_RGB, COLOR_RGBALPHA]) then
      Exit;
    W := LPng.Width;
    H := LPng.Height;
    if (W < 2) or (H < 2) then
      Exit;
    FillChar(LInfo, SizeOf(LInfo), 0);
    LInfo.bmiHeader.biSize := SizeOf(LInfo.bmiHeader);
    LInfo.bmiHeader.biWidth := ASize;
    LInfo.bmiHeader.biHeight := -ASize;
    LInfo.bmiHeader.biPlanes := 1;
    LInfo.bmiHeader.biBitCount := 32;
    LInfo.bmiHeader.biCompression := BI_RGB;
    LDC := GetDC(0);
    try
      GDib := CreateDIBSection(LDC, LInfo, DIB_RGB_COLORS, GBits, 0, 0);
    finally
      ReleaseDC(0, LDC);
    end;
    if GDib = 0 then
      Exit;
    GSize := ASize;
    SX := (W - 1) / Max(1, ASize - 1);
    SY := (H - 1) / Max(1, ASize - 1);
    for Y := 0 to ASize - 1 do
    begin
      FY := Y * SY;
      Y0 := Trunc(FY);
      Y1 := Min(H - 1, Y0 + 1);
      FY := FY - Y0;
      LDest := PByte(GBits) + Y * ASize * 4;
      for X := 0 to ASize - 1 do
      begin
        FX := X * SX;
        X0 := Trunc(FX);
        X1 := Min(W - 1, X0 + 1);
        FX := FX - X0;
        LB := Bilinear(0, FX, FY, X0, Y0, X1, Y1);
        LG := Bilinear(1, FX, FY, X0, Y0, X1, Y1);
        LR := Bilinear(2, FX, FY, X0, Y0, X1, Y1);
        LA := Bilinear(3, FX, FY, X0, Y0, X1, Y1) / 255;
        // premultiplied
        LDest[0] := Round(LB * LA);
        LDest[1] := Round(LG * LA);
        LDest[2] := Round(LR * LA);
        LDest[3] := Round(LA * 255);
        Inc(LDest, 4);
      end;
    end;
    Result := True;
  finally
    LPng.Free;
  end;
end;

procedure PaintSplash(AAlpha: Byte);
var
  LScreen, LMem: HDC;
  LOld: HGDIOBJ;
  LSize: TSize;
  LPoint: TPoint;
  LBlend: TBlendFunction;
begin
  if (GSplash = 0) or (GDib = 0) then
    Exit;
  LScreen := GetDC(0);
  LMem := CreateCompatibleDC(LScreen);
  try
    LOld := SelectObject(LMem, GDib);
    LSize.cx := GSize;
    LSize.cy := GSize;
    LPoint := Point(0, 0);
    LBlend.BlendOp := AC_SRC_OVER;
    LBlend.BlendFlags := 0;
    LBlend.SourceConstantAlpha := AAlpha;
    LBlend.AlphaFormat := AC_SRC_ALPHA;
    if not UpdateLayeredWindow(GSplash, LScreen, nil, @LSize, LMem, @LPoint, 0, @LBlend, ULW_ALPHA) then
      LogError('Splash screen: UpdateLayeredWindow failed, error ' + IntToStr(GetLastError) + ', exstyle ' + IntToHex(GetWindowLong(GSplash, GWL_EXSTYLE), 8));
    SelectObject(LMem, LOld);
  finally
    DeleteDC(LMem);
    ReleaseDC(0, LScreen);
  end;
end;

procedure ShowSplash;
var
  LFile: string;
  LSize: Integer;
  LWork: TRect;
  LMonitor: TMonitor;
begin
  if GSplash <> 0 then
    Exit;
  try
    LFile := FindSplashFile;
    if LFile = '' then
      Exit;
    // the monitor of the mouse pointer (the main window of the program is placed there when it has no saved position); the work area without the taskbar
    LMonitor := Screen.MonitorFromPoint(Mouse.CursorPos, mdNearest);
    if LMonitor <> nil then
      LWork := LMonitor.WorkareaRect
    else
      SystemParametersInfo(SPI_GETWORKAREA, 0, @LWork, 0);
    // 40 % of the height of the screen, between 320 and 560 pixels
    LSize := EnsureRange((LWork.Bottom - LWork.Top) * 40 div 100, 320, 560);
    if not MakeDib(LFile, LSize) then
      Exit;
    GSplash := CreateSplashWindow(LWork.Left + ((LWork.Right - LWork.Left) - LSize) div 2, LWork.Top + ((LWork.Bottom - LWork.Top) - LSize) div 2, LSize);
    if GSplash = 0 then
    begin
      LogError('Splash screen: the window could not be made, error ' + IntToStr(GetLastError));
      Exit;
    end;
    PaintSplash(255);
    ShowWindow(GSplash, SW_SHOWNOACTIVATE);
    GShownAt := GetTickCount;
    Application.ProcessMessages;
    PaintSplash(255);
  except
    // the splash screen is only decoration: a failure must never stop the program
    if GSplash <> 0 then
      DestroyWindow(GSplash);
    GSplash := 0;
  end;
end;

procedure HideSplash(const AMinMs: Integer);
var
  LElapsed: Cardinal;
  I: Integer;
begin
  if GSplash = 0 then
    Exit;
  try
    LElapsed := GetTickCount - GShownAt;
    while LElapsed < Cardinal(AMinMs) do
    begin
      Application.ProcessMessages;
      Sleep(15);
      LElapsed := GetTickCount - GShownAt;
    end;
    for I := 9 downto 0 do
    begin
      PaintSplash(Byte(I * 28));
      Sleep(18);
    end;
  finally
    DestroyWindow(GSplash);
    GSplash := 0;
    if GDib <> 0 then
      DeleteObject(GDib);
    GDib := 0;
  end;
end;

end.
