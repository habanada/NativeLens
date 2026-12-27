// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Layout;

// Remembers window size, position and list column widths between runs.

interface

uses
  Vcl.Forms, NimbusForms.Controls.VirtualList;

function LayoutFileName: string;
// AApplyPosition = False restores only the size (used for windows that open many times).
procedure LoadWindowLayout(const AForm: TForm; const AName: string;
  const ALists: array of TThemedVirtualList; const AApplyPosition: Boolean);
procedure SaveWindowLayout(const AForm: TForm; const AName: string;
  const ALists: array of TThemedVirtualList);
function ReadLayoutInt(const AName, AKey: string; const ADefault: Integer): Integer;
procedure WriteLayoutInt(const AName, AKey: string; const AValue: Integer);

implementation

uses
  System.SysUtils, System.Classes, System.Types, System.IniFiles, System.IOUtils, Vcl.Controls, NativeLens.Config;

const
  LayoutVersion = 5;

function LayoutFileName: string;
begin
  Result := TPath.Combine(DataFolder,
    'layout.ini');
end;

function ReadLayoutInt(const AName, AKey: string; const ADefault: Integer): Integer;
var
  LIni: TIniFile;
begin
  Result := ADefault;
  if not FileExists(LayoutFileName) then
    Exit;
  try
    LIni := TIniFile.Create(LayoutFileName);
    try
      Result := LIni.ReadInteger(AName, AKey, ADefault);
    finally
      LIni.Free;
    end;
  except
    Result := ADefault;
  end;
end;

procedure WriteLayoutInt(const AName, AKey: string; const AValue: Integer);
var
  LIni: TIniFile;
begin
  try
    ForceDirectories(ExtractFilePath(LayoutFileName));
    LIni := TIniFile.Create(LayoutFileName);
    try
      LIni.WriteInteger(AName, AKey, AValue);
    finally
      LIni.Free;
    end;
  except
    // Layout is a convenience only.
  end;
end;

procedure LoadWindowLayout(const AForm: TForm; const AName: string;
  const ALists: array of TThemedVirtualList; const AApplyPosition: Boolean);
var
  LIni: TIniFile;
  LRect: TRect;
  LWidth, LHeight, LLeft, LTop, I, J: Integer;
  LParts: TArray<string>;
  LWidthValue: Integer;
begin
  if not FileExists(LayoutFileName) then
    Exit;
  try
    LIni := TIniFile.Create(LayoutFileName);
    try
      LWidth := LIni.ReadInteger(AName, 'Width', 0);
      LHeight := LIni.ReadInteger(AName, 'Height', 0);
      LLeft := LIni.ReadInteger(AName, 'Left', 0);
      LTop := LIni.ReadInteger(AName, 'Top', 0);
      if (LWidth >= 400) and (LHeight >= 300) then
      begin
        LRect := Rect(LLeft, LTop, LLeft + LWidth, LTop + LHeight);
        if AApplyPosition and (Screen.MonitorFromRect(LRect, mdNull) <> nil) then
        begin
          AForm.Position := poDesigned;
          AForm.SetBounds(LLeft, LTop, LWidth, LHeight);
          if LIni.ReadBool(AName, 'Maximized', False) then
            AForm.WindowState := wsMaximized;
        end
        else if not AApplyPosition then
        begin
          AForm.Width := LWidth;
          AForm.Height := LHeight;
        end;
      end;
      if LIni.ReadInteger(AName, 'Version', 0) <> LayoutVersion then
        Exit;
      for I := 0 to High(ALists) do
      begin
        LParts := LIni.ReadString(AName, ALists[I].Name + '.cols', '').Split([',']);
        if Length(LParts) <> ALists[I].Columns.Count then
          Continue;
        for J := 0 to High(LParts) do
        begin
          LWidthValue := StrToIntDef(LParts[J], 0);
          if (LWidthValue >= 20) and (LWidthValue <= 2000) then
            ALists[I].Columns[J].Width := LWidthValue;
        end;
      end;
    finally
      LIni.Free;
    end;
  except
    // A damaged layout file is ignored.
  end;
end;

procedure SaveWindowLayout(const AForm: TForm; const AName: string;
  const ALists: array of TThemedVirtualList);
var
  LIni: TIniFile;
  LText: string;
  I, J: Integer;
begin
  try
    ForceDirectories(ExtractFilePath(LayoutFileName));
    LIni := TIniFile.Create(LayoutFileName);
    try
      if AForm.WindowState = wsNormal then
      begin
        LIni.WriteInteger(AName, 'Left', AForm.Left);
        LIni.WriteInteger(AName, 'Top', AForm.Top);
        LIni.WriteInteger(AName, 'Width', AForm.Width);
        LIni.WriteInteger(AName, 'Height', AForm.Height);
      end;
      LIni.WriteBool(AName, 'Maximized', AForm.WindowState = wsMaximized);
      LIni.WriteInteger(AName, 'Version', LayoutVersion);
      for I := 0 to High(ALists) do
      begin
        LText := '';
        for J := 0 to ALists[I].Columns.Count - 1 do
        begin
          if J > 0 then
            LText := LText + ',';
          LText := LText + IntToStr(ALists[I].Columns[J].Width);
        end;
        LIni.WriteString(AName, ALists[I].Name + '.cols', LText);
      end;
    finally
      LIni.Free;
    end;
  except
    // Layout is a convenience only.
  end;
end;

end.
