// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.IconUtil;

// A PNG file as an icon with its transparency. The themed controls take the pictures of a command from the image list as icons and draw the alpha channel of
// the icon (straight alpha, as an icon stores it); a bitmap that is added to an image list does not keep it reliably. So the icon is made here, with the
// colour bitmap as a 32 bit DIB (alpha as in the file) and an empty mask, and the image list takes the icon (AddIcon).

interface

uses
  Vcl.Graphics;

// nil if the file cannot be read; a picture of another size is sampled to ASize x ASize
function PngFileToIcon(const AFileName: string; ASize: Integer): TIcon;

implementation

uses
  Winapi.Windows, System.SysUtils, Vcl.Imaging.pngimage;

function PngFileToIcon(const AFileName: string; ASize: Integer): TIcon;
var
  LPng: TPngImage;
  LInfo: TBitmapInfo;
  LBits: Pointer;
  LColor, LMask: HBITMAP;
  LMaskBits: TBytes;
  LIconInfo: TIconInfo;
  LRow: PCardinal;
  LHandle: HICON;
  X, Y, SX, SY: Integer;
  LPixel: TColor;
  LAlpha: Byte;
  LHasAlpha: Boolean;
begin
  Result := nil;
  if ASize <= 0 then
    Exit;
  LPng := TPngImage.Create;
  try
    try
      LPng.LoadFromFile(AFileName);
    except
      on Exception do
        Exit;
    end;
    if (LPng.Width <= 0) or (LPng.Height <= 0) then
      Exit;
    LHasAlpha := LPng.Header.ColorType in [COLOR_RGBALPHA, COLOR_GRAYSCALEALPHA];
    ZeroMemory(@LInfo, SizeOf(LInfo));
    LInfo.bmiHeader.biSize := SizeOf(LInfo.bmiHeader);
    LInfo.bmiHeader.biWidth := ASize;
    LInfo.bmiHeader.biHeight := -ASize;
    LInfo.bmiHeader.biPlanes := 1;
    LInfo.bmiHeader.biBitCount := 32;
    LInfo.bmiHeader.biCompression := BI_RGB;
    LBits := nil;
    LColor := CreateDIBSection(0, LInfo, DIB_RGB_COLORS, LBits, 0, 0);
    if (LColor = 0) or (LBits = nil) then
      Exit;
    try
      for Y := 0 to ASize - 1 do
      begin
        LRow := PCardinal(NativeInt(LBits) + NativeInt(Y) * ASize * 4);
        SY := Y * LPng.Height div ASize;
        for X := 0 to ASize - 1 do
        begin
          SX := X * LPng.Width div ASize;
          LPixel := LPng.Pixels[SX, SY];
          if LHasAlpha then
            LAlpha := LPng.AlphaScanline[SY]^[SX]
          else if LPng.Transparent and (ColorToRGB(LPixel) = ColorToRGB(LPng.TransparentColor)) then
            LAlpha := 0
          else
            LAlpha := 255;
          LPixel := ColorToRGB(LPixel);
          LRow^ := (Cardinal(LAlpha) shl 24) or (Cardinal(LPixel and $FF) shl 16) or (Cardinal((LPixel shr 8) and $FF) shl 8) or Cardinal((LPixel shr 16) and $FF);
          Inc(LRow);
        end;
      end;
      // the mask of an icon with alpha is not used, but it must exist: all zero
      SetLength(LMaskBits, ((ASize + 31) div 32) * 4 * ASize);
      LMask := CreateBitmap(ASize, ASize, 1, 1, @LMaskBits[0]);
      try
        LIconInfo.fIcon := True;
        LIconInfo.xHotspot := 0;
        LIconInfo.yHotspot := 0;
        LIconInfo.hbmMask := LMask;
        LIconInfo.hbmColor := LColor;
        LHandle := CreateIconIndirect(LIconInfo);
      finally
        DeleteObject(LMask);
      end;
    finally
      DeleteObject(LColor);
    end;
    if LHandle = 0 then
      Exit;
    Result := TIcon.Create;
    Result.Handle := LHandle;
  finally
    LPng.Free;
  end;
end;

end.
