// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Snapshot;

// A picture and a text of the state of a window, written to files (Ctrl+Alt+F12 in every window). The text says what is on the window: the controls that are shown with their text,
// the page of every tab control, the rows of the lists, the check marks, and where the focus is. Together with the keyboard (every command can be run from the command palette)
// it is enough to drive the program from outside and to see what it did: send keys, read last.txt, look at last.png.

interface

uses
  Vcl.Forms;

// The folder of the files: the entry paths.guiFolder of settings.json (a test setup sets it, for example to a folder on a data drive),
// else %TEMP%\nativelens-gui\
function SnapshotFolder: string;

// Writes last.png and last.txt for the form (AExtra: lines that the window adds about its own state); returns the path of the text
function SaveSnapshot(AForm: TCustomForm; const AExtra: string): string;

implementation

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.Math, Vcl.Controls, Vcl.Graphics, Vcl.ComCtrls, Vcl.Imaging.pngimage,
  NimbusForms.Controls.VirtualList, NimbusForms.Controls.CheckBox, NimbusForms.Controls.MenuBar, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor, NativeLens.Config;

type
  // Items of a tree is protected in the base class
  TTreeAccess = class(TCustomTreeView);

function PrintWindow(AWindow: HWND; ADC: HDC; AFlags: UINT): BOOL; stdcall; external 'user32.dll' name 'PrintWindow';

function SnapshotFolder: string;
var
  LFolder: string;
begin
  LFolder := ConfigText('paths.guiFolder');
  if LFolder = '' then
    LFolder := TPath.Combine(TempFolder, 'nativelens-gui')
  else
    LFolder := TPath.Combine(AppFolder, LFolder);
  Result := IncludeTrailingPathDelimiter(LFolder);
end;

function TextOf(AControl: TControl): string;
var
  LLength: Integer;
begin
  Result := '';
  LLength := AControl.GetTextLen;
  if LLength <= 0 then
    Exit;
  SetLength(Result, LLength + 1);
  SetLength(Result, AControl.GetTextBuf(PChar(Result), LLength + 1));
  Result := StringReplace(StringReplace(Result, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
  if Length(Result) > 160 then
    Result := Copy(Result, 1, 160) + '...';
end;

// the rows of a list as they are shown (at most 60), the columns separated by a tab
procedure DescribeList(AList: TThemedVirtualList; const APad: string; AText: TStrings);
var
  I, C, LRows: Integer;
  LLine, LCell: string;
begin
  AText.Add(Format('%s  rows: %d, selected: %d, columns: %d', [APad, AList.ItemCount, AList.SelectedIndex, AList.Columns.Count]));
  LLine := '';
  for C := 0 to AList.Columns.Count - 1 do
    LLine := LLine + AList.Columns[C].HeaderText + #9;
  AText.Add(APad + '  | ' + LLine);
  if not Assigned(AList.OnGetCellText) then
    Exit;
  LRows := Min(AList.ItemCount, 60);
  for I := 0 to LRows - 1 do
  begin
    LLine := '';
    for C := 0 to AList.Columns.Count - 1 do
    begin
      LCell := '';
      try
        AList.OnGetCellText(AList, I, AList.Columns[C], LCell);
      except
        LCell := '?';
      end;
      LLine := LLine + StringReplace(LCell, #13#10, ' ', [rfReplaceAll]) + #9;
    end;
    if I = AList.SelectedIndex then
      AText.Add(APad + '  |>' + LLine)
    else
      AText.Add(APad + '  | ' + LLine);
  end;
  if AList.ItemCount > LRows then
    AText.Add(Format('%s  | ... %d more rows', [APad, AList.ItemCount - LRows]));
end;

procedure DescribeControl(AControl: TControl; AFocus: TWinControl; ADepth: Integer; AText: TStrings);
var
  LPad, LLine: string;
  I: Integer;
  LWin: TWinControl;
  LNode: TTreeNode;
  LCount: Integer;
  LMark: string;
begin
  if (not AControl.Visible) or (ADepth > 30) then
    Exit;
  LPad := StringOfChar(' ', ADepth * 2);
  LLine := LPad + AControl.ClassName;
  if AControl.Name <> '' then
    LLine := LLine + ' ' + AControl.Name;
  if (AControl is TWinControl) and (TWinControl(AControl) = AFocus) then
    LLine := LLine + '  <== FOCUS';
  if not AControl.Enabled then
    LLine := LLine + '  (disabled)';
  if AControl is TThemedCheckBox then
  begin
    if TThemedCheckBox(AControl).Checked then
      LLine := LLine + '  [checked]'
    else
      LLine := LLine + '  [not checked]';
  end;
  LLine := LLine + Format('  [%d,%d %dx%d]', [AControl.Left, AControl.Top, AControl.Width, AControl.Height]);
  if TextOf(AControl) <> '' then
    LLine := LLine + '  "' + TextOf(AControl) + '"';
  AText.Add(LLine);
  if AControl is TThemedVirtualList then
    DescribeList(TThemedVirtualList(AControl), LPad, AText);
  // a tree: the nodes as they are shown (at most 150), indented by their level; '>' marks the selected one, '+' / '-' a closed / open node with children
  if AControl is TCustomTreeView then
  begin
    LCount := 0;
    LNode := TTreeAccess(AControl).Items.GetFirstNode;
    while (LNode <> nil) and (LCount < 150) do
    begin
      LMark := ' ';
      if LNode = TTreeAccess(AControl).Selected then
        LMark := '>'
      else if LNode.HasChildren then
        if LNode.Expanded then LMark := '-' else LMark := '+';
      AText.Add(LPad + '  tree ' + LMark + StringOfChar(' ', LNode.Level * 2) + LNode.Text);
      LNode := LNode.GetNext;
      Inc(LCount);
    end;
    if LNode <> nil then
      AText.Add(LPad + '  tree ... more nodes');
  end;
  // a multi-line text box: the first 3000 characters (the long text of a viewer is what the window shows)
  if AControl is TThemedTextBox then
    if Length(TThemedTextBox(AControl).Text) > 160 then
      AText.Add(LPad + '  text: ' + StringReplace(StringReplace(Copy(TThemedTextBox(AControl).Text, 1, 3000), #13, '', [rfReplaceAll]), #10, ' | ', [rfReplaceAll]));
  // the code editor: the first 3000 characters
  if AControl is TThemedCodeEditor then
    if Length(TThemedCodeEditor(AControl).Text) > 0 then
      AText.Add(LPad + '  text: ' + StringReplace(StringReplace(Copy(TThemedCodeEditor(AControl).Text, 1, 3000), #13, '', [rfReplaceAll]), #10, ' | ', [rfReplaceAll]));
  if AControl is TThemedMenuBar then
  begin
    LLine := '';
    for I := 0 to TThemedMenuBar(AControl).LeftItems.Count - 1 do
      LLine := LLine + TThemedMenuBar(AControl).LeftItems[I].Caption + '   ';
    AText.Add(LPad + '  menu: ' + LLine);
  end;
  if AControl is TPageControl then
  begin
    LLine := '';
    for I := 0 to TPageControl(AControl).PageCount - 1 do
      if TPageControl(AControl).Pages[I] = TPageControl(AControl).ActivePage then
        LLine := LLine + '[' + TPageControl(AControl).Pages[I].Caption + ']  '
      else
        LLine := LLine + TPageControl(AControl).Pages[I].Caption + '  ';
    AText.Add(LPad + '  tabs: ' + LLine);
    if TPageControl(AControl).ActivePage <> nil then
      DescribeControl(TPageControl(AControl).ActivePage, AFocus, ADepth + 1, AText);
    Exit;
  end;
  if AControl is TWinControl then
  begin
    LWin := TWinControl(AControl);
    for I := 0 to LWin.ControlCount - 1 do
      DescribeControl(LWin.Controls[I], AFocus, ADepth + 1, AText);
  end;
end;

function SaveSnapshot(AForm: TCustomForm; const AExtra: string): string;
var
  LText: TStringList;
  LBitmap: TBitmap;
  LPng: TPngImage;
  LRect: TRect;
  LLine: string;
  I: Integer;
begin
  Result := SnapshotFolder + 'last.txt';
  if AForm = nil then
    Exit;
  ForceDirectories(SnapshotFolder);
  LText := TStringList.Create;
  try
    LText.Add('window: ' + AForm.Caption + '  (' + AForm.ClassName + ')');
    LText.Add(Format('size: %dx%d  state: %d', [AForm.Width, AForm.Height, Ord(AForm.WindowState)]));
    LText.Add('forms: ' + IntToStr(Screen.FormCount));
    for I := 0 to Screen.FormCount - 1 do
    begin
      LLine := '  form: ' + Screen.Forms[I].ClassName + ' "' + Screen.Forms[I].Caption + '"';
      if Screen.Forms[I] = AForm then
        LLine := LLine + '  (this one)';
      if not Screen.Forms[I].Visible then
        LLine := LLine + '  (hidden)';
      LText.Add(LLine);
    end;
    if AForm.ActiveControl <> nil then
      LText.Add('focus: ' + AForm.ActiveControl.ClassName + ' ' + AForm.ActiveControl.Name);
    if AExtra <> '' then
    begin
      LText.Add('--- state of the window');
      LText.Add(AExtra);
    end;
    LText.Add('--- controls');
    DescribeControl(AForm, AForm.ActiveControl, 0, LText);
    LText.SaveToFile(Result, TEncoding.UTF8);
  finally
    LText.Free;
  end;
  // the picture: the window as it is drawn (PrintWindow draws all controls, also those that are not VCL controls)
  GetWindowRect(AForm.Handle, LRect);
  LBitmap := TBitmap.Create;
  try
    LBitmap.PixelFormat := pf24bit;
    LBitmap.SetSize(LRect.Width, LRect.Height);
    PrintWindow(AForm.Handle, LBitmap.Canvas.Handle, 2);
    LPng := TPngImage.Create;
    try
      LPng.Assign(LBitmap);
      LPng.SaveToFile(SnapshotFolder + 'last.png');
    finally
      LPng.Free;
    end;
  finally
    LBitmap.Free;
  end;
end;

end.
