// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.PeImage;

// Turns an icon, group icon or bitmap resource of a PE file into a picture for the preview.

interface

uses
  System.SysUtils, Vcl.Graphics, NativeLens.PeTree;

// AKind is the resource type (2 bitmap, 3 icon, 14 group icon); False when it cannot be drawn.
function LoadResourcePicture(const AModel: TPeModel; const AKind: Integer; const AData: TBytes;
  const APicture: TPicture): Boolean;

implementation

uses
  System.Classes, System.Math, Vcl.Imaging.pngimage;

function U16At(const ABytes: TBytes; const AOffset: Integer): Word;
begin
  Result := 0;
  if AOffset + 2 <= Length(ABytes) then
    Move(ABytes[AOffset], Result, 2);
end;

function U32At(const ABytes: TBytes; const AOffset: Integer): Cardinal;
begin
  Result := 0;
  if AOffset + 4 <= Length(ABytes) then
    Move(ABytes[AOffset], Result, 4);
end;

function IsPng(const ABytes: TBytes): Boolean;
begin
  Result := (Length(ABytes) > 24) and (ABytes[0] = $89) and (ABytes[1] = Ord('P')) and
    (ABytes[2] = Ord('N')) and (ABytes[3] = Ord('G'));
end;

// One image as a single-entry .ico file.
function IconFile(const AImage: TBytes; const AWidth, AHeight: Integer; const APlanes, ABits: Word): TBytes;
var
  LHeader: array[0..21] of Byte;
  LSize: Cardinal;
begin
  FillChar(LHeader, SizeOf(LHeader), 0);
  LHeader[2] := 1;
  LHeader[4] := 1;
  LHeader[6] := Byte(IfThen(AWidth >= 256, 0, AWidth));
  LHeader[7] := Byte(IfThen(AHeight >= 256, 0, AHeight));
  Move(APlanes, LHeader[10], 2);
  Move(ABits, LHeader[12], 2);
  LSize := Length(AImage);
  Move(LSize, LHeader[14], 4);
  LSize := 22;
  Move(LSize, LHeader[18], 4);
  SetLength(Result, 22 + Length(AImage));
  Move(LHeader[0], Result[0], 22);
  Move(AImage[0], Result[22], Length(AImage));
end;

function IconFileOfImage(const AImage: TBytes): TBytes;
var
  LWidth, LHeight: Integer;
begin
  if IsPng(AImage) then
  begin
    LWidth := (AImage[18] shl 8) or AImage[19];
    LHeight := (AImage[22] shl 8) or AImage[23];
    Result := IconFile(AImage, LWidth, LHeight, 1, 32);
  end
  else
  begin
    LWidth := Integer(U32At(AImage, 4));
    LHeight := Abs(Integer(U32At(AImage, 8))) div 2;
    Result := IconFile(AImage, LWidth, LHeight, Max(1, U16At(AImage, 12)), U16At(AImage, 14));
  end;
end;

// The largest image of a group icon, found through the icon resources of the file.
function LargestOfGroup(const AModel: TPeModel; const AGroup: TBytes; out AImage: TBytes): Boolean;
var
  I, LCount, LBest, LScore, LBestScore, LWidth: Integer;
  LEntry: Integer;
begin
  Result := False;
  LCount := U16At(AGroup, 4);
  LBest := -1;
  LBestScore := -1;
  for I := 0 to Min(LCount, 64) - 1 do
  begin
    LEntry := 6 + I * 14;
    if LEntry + 14 > Length(AGroup) then
      Break;
    LWidth := AGroup[LEntry];
    if LWidth = 0 then
      LWidth := 256;
    LScore := LWidth * 1000 + U16At(AGroup, LEntry + 6);
    if LScore > LBestScore then
    begin
      LBestScore := LScore;
      LBest := U16At(AGroup, LEntry + 12);
    end;
  end;
  if LBest >= 0 then
    Result := AModel.FindResource(3, LBest, AImage);
end;

function BitmapFile(const ADib: TBytes): TBytes;
var
  LInfoSize, LColors, LCompression, LBits, LOffset, LTotal: Cardinal;
begin
  LInfoSize := U32At(ADib, 0);
  LBits := U16At(ADib, 14);
  LCompression := U32At(ADib, 16);
  LColors := U32At(ADib, 32);
  if (LColors = 0) and (LBits <= 8) then
    LColors := Cardinal(1) shl LBits;
  LOffset := 14 + LInfoSize + LColors * 4;
  if (LCompression = 3) and (LInfoSize = 40) then
    Inc(LOffset, 12);
  LTotal := 14 + Cardinal(Length(ADib));
  SetLength(Result, LTotal);
  Result[0] := Ord('B');
  Result[1] := Ord('M');
  Move(LTotal, Result[2], 4);
  Move(LOffset, Result[10], 4);
  Move(ADib[0], Result[14], Length(ADib));
end;

function LoadResourcePicture(const AModel: TPeModel; const AKind: Integer; const AData: TBytes;
  const APicture: TPicture): Boolean;
var
  LImage, LFile, LSource: TBytes;
  LStream: TBytesStream;
  LIcon: TIcon;
  LBitmap: TBitmap;
  LPng: TPngImage;
begin
  Result := False;
  if (APicture = nil) or (Length(AData) < 16) then
    Exit;
  try
    case AKind of
      14:
        begin
          if not LargestOfGroup(AModel, AData, LImage) then
            Exit;
          LFile := IconFileOfImage(LImage);
        end;
      3: LFile := IconFileOfImage(AData);
      2:
        begin
          LStream := TBytesStream.Create(BitmapFile(AData));
          try
            LBitmap := TBitmap.Create;
            try
              LBitmap.LoadFromStream(LStream);
              APicture.Assign(LBitmap);
            finally
              LBitmap.Free;
            end;
          finally
            LStream.Free;
          end;
          Exit(True);
        end;
    else
      Exit;
    end;
    // A PNG image is shown directly, an icon (DIB) through TIcon.
    if AKind = 14 then
      LSource := LImage
    else
      LSource := AData;
    if (AKind in [3, 14]) and IsPng(LSource) then
    begin
      LStream := TBytesStream.Create(LSource);
      try
        LPng := TPngImage.Create;
        try
          LPng.LoadFromStream(LStream);
          APicture.Assign(LPng);
        finally
          LPng.Free;
        end;
      finally
        LStream.Free;
      end;
      Exit(True);
    end;
    LStream := TBytesStream.Create(LFile);
    try
      LIcon := TIcon.Create;
      try
        LIcon.LoadFromStream(LStream);
        APicture.Assign(LIcon);
      finally
        LIcon.Free;
      end;
    finally
      LStream.Free;
    end;
    Result := True;
  except
    Result := False;
  end;
end;

end.
