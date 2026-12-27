// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.StateJson;

// What can be seen in the windows of the program, as JSON, for tests that drive the program from outside. No key and no focus is needed: the program has a hidden window with
// the title "NativeLensState.<pid>". A WM_COPYDATA message to it (dwData = $4E4C5354, the data is a request in UTF-16) writes the answer to
// <SnapshotFolder>\state-<pid>.json (the temporary folder\nativelens-gui, or paths.guiFolder of settings.json) before SendMessage returns. The sender cannot choose the file. Requests:
//   all                       everything that is visible (the lists and trees with the rows that are on the screen only)
//   status                    the program, the windows and their state, the running job, the last messages; no controls
//   hex                       only the hex views
//   list:<id>[:first[:count]] the rows of one list (id as in "all"), also rows that are not on the screen
// _dev\gui\drive.ps1: Get-LensState.

interface

uses
  System.SysUtils;

// creates the hidden window (once)
procedure EnsureStateServer;
// the JSON for a request
function VisibleState(const ARequest: string): string;

// messages that a window showed (also pop-ups that are gone again); ASource names the window (PE, Hex, ...).
// A message with a source also goes to GMessageSink (the main window sets it: the Log tab), so that nothing a window
// says is lost; one without a source (hints while working) stays in the state only.
procedure StateMessage(const ASeverity, AText: string; const ASource: string = '');

var
  // source, severity (info, success, warning, error), text
  GMessageSink: TProc<string, string, string>;
// the long job of the progress window
procedure StateJobBegin(const ATitle: string; const ATotal: Int64);
procedure StateJobStep(const ADone: Int64; const AFound: Integer);
procedure StateJobEnd;

implementation

uses
  Winapi.Windows, Winapi.Messages, Winapi.PsAPI, System.Classes, System.Types, System.IOUtils, System.Math, System.JSON, System.Generics.Collections,
  Vcl.Forms, Vcl.Controls, Vcl.ComCtrls,
  NimbusForms.Controls.VirtualList, NimbusForms.Controls.CheckBox, NimbusForms.Controls.MenuBar, NimbusForms.Controls.TextBox, NimbusForms.Controls.ComboBox,
  NimbusForms.Controls.ProgressBar, NimbusForms.HexEditor.Control,
  NativeLens.GUI.Snapshot, NativeLens.GUI.Commands;

const
  Magic = $4E4C5354;
  MaxCell = 200;

type
  TListAccess = class(TCustomThemedVirtualList);

  TStateServer = class
  private
    FWindow: HWND;
    procedure WndProc(var AMessage: TMessage);
  public
    constructor Create;
    destructor Destroy; override;
  end;

  // one request while it is answered
  TStateBuilder = record
    Part: string;
    // part = list:... : the wanted list and the rows
    ListId: string;
    First, Count: Integer;
    ListIndex: Integer;
    Form: TCustomForm;
    Controls: TJSONArray;
    procedure Walk(AControl: TControl; const ATab: string);
    procedure AddList(AList: TCustomThemedVirtualList; AEntry: TJSONObject; const AId: string);
    procedure AddTree(ATree: TCustomTreeView; AEntry: TJSONObject);
    procedure AddHex(AHex: TCustomThemedHexEditor; AEntry: TJSONObject);
  end;

var
  GServer: TStateServer;
  GMessages: TStringList;
  GJobActive: Boolean;
  GJobTitle: string;
  GJobDone, GJobTotal: Int64;
  GJobFound: Integer;
  GJobStart: UInt64;

procedure StateMessage(const ASeverity, AText: string; const ASource: string);
begin
  if GMessages = nil then
    GMessages := TStringList.Create;
  GMessages.Add(FormatDateTime('hh:nn:ss', Now) + ' ' + ASeverity + ': ' + AText);
  while GMessages.Count > 30 do
    GMessages.Delete(0);
  if Assigned(GMessageSink) and (ASource <> '') then
    try
      GMessageSink(ASource, ASeverity, AText);
    except
      // the log is a convenience; a message must never fail because of it
    end;
end;

procedure StateJobBegin(const ATitle: string; const ATotal: Int64);
begin
  GJobActive := True;
  GJobTitle := ATitle;
  GJobTotal := ATotal;
  GJobDone := 0;
  GJobFound := -1;
  GJobStart := GetTickCount64;
end;

procedure StateJobStep(const ADone: Int64; const AFound: Integer);
begin
  GJobDone := ADone;
  GJobFound := AFound;
end;

procedure StateJobEnd;
begin
  GJobActive := False;
end;

function Short(const AText: string; const AMax: Integer = MaxCell): string;
begin
  Result := StringReplace(StringReplace(AText, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
  if Length(Result) > AMax then
    Result := Copy(Result, 1, AMax) + '...';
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
  Result := Short(Result);
end;

procedure TStateBuilder.AddList(AList: TCustomThemedVirtualList; AEntry: TJSONObject; const AId: string);
var
  LColumns, LRows, LRow: TJSONArray;
  LColumn: TJSONObject;
  LList: TThemedVirtualList;
  LFirst, LLast, I, C, LLeft: Integer;
  LCell: string;
begin
  AEntry.AddPair('rows', TJSONNumber.Create(TListAccess(AList).ItemCount));
  AEntry.AddPair('selected', TJSONNumber.Create(TListAccess(AList).SelectedIndex));
  AEntry.AddPair('top', TJSONNumber.Create(AList.TopIndex));
  AEntry.AddPair('visibleRows', TJSONNumber.Create(AList.VisibleItemCount));
  if TListAccess(AList).HorizontalOffset <> 0 then
    AEntry.AddPair('hscroll', TJSONNumber.Create(TListAccess(AList).HorizontalOffset));
  LColumns := TJSONArray.Create;
  AEntry.AddPair('columns', LColumns);
  LLeft := -TListAccess(AList).HorizontalOffset;
  for C := 0 to TListAccess(AList).Columns.Count - 1 do
  begin
    if not TListAccess(AList).Columns[C].Visible then
      Continue;
    LColumn := TJSONObject.Create;
    LColumns.AddElement(LColumn);
    LColumn.AddPair('header', TListAccess(AList).Columns[C].HeaderText);
    LColumn.AddPair('width', TJSONNumber.Create(TListAccess(AList).Columns[C].Width));
    // not (wholly) on the screen
    if (LLeft < 0) or (LLeft + TListAccess(AList).Columns[C].Width > AList.ClientWidth) then
      LColumn.AddPair('cut', TJSONBool.Create(True));
    Inc(LLeft, TListAccess(AList).Columns[C].Width);
  end;
  if not (AList is TThemedVirtualList) then
    Exit;
  LList := TThemedVirtualList(AList);
  if not Assigned(LList.OnGetCellText) then
  begin
    AEntry.AddPair('data', 'the texts of this list cannot be read');
    Exit;
  end;
  if (ListId <> '') and (First >= 0) then
  begin
    LFirst := First;
    LLast := Min(TListAccess(AList).ItemCount, LFirst + EnsureRange(Count, 1, 500)) - 1;
  end
  else
  begin
    LFirst := Max(0, AList.TopIndex);
    LLast := Min(TListAccess(AList).ItemCount, LFirst + EnsureRange(AList.VisibleItemCount, 0, 100)) - 1;
  end;
  AEntry.AddPair('dataFrom', TJSONNumber.Create(LFirst));
  LRows := TJSONArray.Create;
  AEntry.AddPair('data', LRows);
  for I := LFirst to LLast do
  begin
    LRow := TJSONArray.Create;
    LRows.AddElement(LRow);
    for C := 0 to LList.Columns.Count - 1 do
    begin
      if not LList.Columns[C].Visible then
        Continue;
      LCell := '';
      try
        LList.OnGetCellText(LList, I, LList.Columns[C], LCell);
      except
        LCell := '?';
      end;
      LRow.Add(Short(LCell));
    end;
  end;
end;

procedure TStateBuilder.AddTree(ATree: TCustomTreeView; AEntry: TJSONObject);
var
  LTree: TTreeView;
  LNode: TTreeNode;
  LRows: TJSONArray;
  LRect: TRect;
  LMark: string;
begin
  // the members that are used are public in the custom class; the cast only names them
  LTree := TTreeView(ATree);
  AEntry.AddPair('nodes', TJSONNumber.Create(LTree.Items.Count));
  LRows := TJSONArray.Create;
  AEntry.AddPair('data', LRows);
  LNode := LTree.TopItem;
  while (LNode <> nil) and (LRows.Count < 100) do
  begin
    LRect := LNode.DisplayRect(True);
    if LRect.Top >= LTree.ClientHeight then
      Break;
    LMark := '  ';
    if LNode.HasChildren then
    begin
      if LNode.Expanded then
        LMark := '- '
      else
        LMark := '+ ';
    end;
    if LNode.Selected then
      LMark := '>' + LMark;
    LRows.Add(StringOfChar(' ', LNode.Level * 2) + LMark + Short(LNode.Text));
    LNode := LNode.GetNextVisible;
  end;
end;

procedure TStateBuilder.AddHex(AHex: TCustomThemedHexEditor; AEntry: TJSONObject);
var
  LRows: TJSONArray;
  LData: TBytes;
  LPerRow, LRow, I: Integer;
  LTop: Int64;
  LHex, LText: string;
begin
  LPerRow := AHex.Options.BytesPerRow;
  LTop := AHex.TopOffset;
  AEntry.AddPair('length', TJSONNumber.Create(AHex.DataLength));
  AEntry.AddPair('cursor', TJSONNumber.Create(AHex.CursorPosition));
  AEntry.AddPair('selectionStart', TJSONNumber.Create(AHex.SelectionStart));
  AEntry.AddPair('selectionLength', TJSONNumber.Create(AHex.SelectionLength));
  AEntry.AddPair('modified', TJSONBool.Create(AHex.Modified));
  AEntry.AddPair('readOnly', TJSONBool.Create(AHex.Options.ReadOnly));
  AEntry.AddPair('topOffset', TJSONNumber.Create(LTop));
  AEntry.AddPair('bytesPerRow', TJSONNumber.Create(LPerRow));
  AEntry.AddPair('visibleRows', TJSONNumber.Create(AHex.VisibleRowCount));
  AEntry.AddPair('hscroll', TJSONNumber.Create(AHex.HorizontalScroll));
  AEntry.AddPair('contentWidth', TJSONNumber.Create(AHex.ContentWidth));
  // the right part (the text column) does not fit into the view
  AEntry.AddPair('rightPartCut', TJSONBool.Create(AHex.ContentWidth - AHex.HorizontalScroll > AHex.ClientWidth));
  AEntry.AddPair('dataFormat', TJSONNumber.Create(Ord(AHex.Options.DataFormat)));
  LRows := TJSONArray.Create;
  AEntry.AddPair('data', LRows);
  if (AHex.DataLength <= 0) or (LTop < 0) or (LTop >= AHex.DataLength) then
    Exit;
  LData := AHex.ReadBytes(LTop, Integer(Min(Int64(LPerRow) * Min(AHex.VisibleRowCount, 100), AHex.DataLength - LTop)));
  // hex and ASCII of the bytes of the visible rows (not the drawing: the view can use another data format or character set)
  for LRow := 0 to (Length(LData) - 1) div LPerRow do
  begin
    LHex := '';
    LText := '';
    for I := LRow * LPerRow to Min(Length(LData), (LRow + 1) * LPerRow) - 1 do
    begin
      LHex := LHex + IntToHex(LData[I], 2) + ' ';
      if (LData[I] >= 32) and (LData[I] < 127) then
        LText := LText + Char(LData[I])
      else
        LText := LText + '.';
    end;
    LRows.Add(IntToHex(LTop + Int64(LRow) * LPerRow, 8) + '  ' + LHex + ' ' + LText);
  end;
end;

procedure TStateBuilder.Walk(AControl: TControl; const ATab: string);
var
  LEntry: TJSONObject;
  LPages: TJSONArray;
  LType, LText, LId: string;
  LPoint: TPoint;
  LWin: TWinControl;
  LFocus, LCut, LWanted: Boolean;
  I: Integer;

  function NewEntry: TJSONObject;
  var
    LBox: TJSONArray;
  begin
    Result := TJSONObject.Create;
    Controls.AddElement(Result);
    Result.AddPair('type', LType);
    if AControl.Name <> '' then
      Result.AddPair('name', AControl.Name);
    if ATab <> '' then
      Result.AddPair('tab', ATab);
    LPoint := Form.ScreenToClient(AControl.ClientToScreen(Point(0, 0)));
    LBox := TJSONArray.Create;
    LBox.Add(LPoint.X);
    LBox.Add(LPoint.Y);
    LBox.Add(AControl.Width);
    LBox.Add(AControl.Height);
    Result.AddPair('rect', LBox);
    if LFocus then
      Result.AddPair('focus', TJSONBool.Create(True));
    if not AControl.Enabled then
      Result.AddPair('disabled', TJSONBool.Create(True));
    if LCut then
      Result.AddPair('cut', TJSONBool.Create(True));
  end;

begin
  if not AControl.Visible then
    Exit;
  LType := AControl.ClassName;
  if LType.StartsWith('TThemed') then
    LType := Copy(LType, 8, MaxInt)
  else if LType.StartsWith('T') then
    LType := Copy(LType, 2, MaxInt);
  LFocus := (AControl is TWinControl) and (Form.ActiveControl = AControl);
  // does not fit into its parent (or has no size at all)
  LCut := (AControl.Parent <> nil) and (AControl <> Form) and ((AControl.Left < 0) or (AControl.Top < 0) or (AControl.Width <= 0) or (AControl.Height <= 0) or
    (AControl.Left + AControl.Width > AControl.Parent.ClientWidth + 1) or (AControl.Top + AControl.Height > AControl.Parent.ClientHeight + 1));
  LWanted := (ListId = '') and (Part = 'all');

  if AControl is TCustomThemedVirtualList then
  begin
    Inc(ListIndex);
    LId := AControl.Name;
    if LId = '' then
      LId := 'list' + IntToStr(ListIndex);
    if LWanted or SameText(LId, ListId) then
    begin
      LEntry := NewEntry;
      LEntry.AddPair('id', LId);
      AddList(TCustomThemedVirtualList(AControl), LEntry, LId);
    end;
    Exit;
  end;
  if AControl is TCustomThemedHexEditor then
  begin
    if LWanted or (Part = 'hex') then
      AddHex(TCustomThemedHexEditor(AControl), NewEntry);
    Exit;
  end;
  if AControl is TCustomTreeView then
  begin
    if LWanted then
      AddTree(TCustomTreeView(AControl), NewEntry);
    Exit;
  end;
  if AControl is TPageControl then
  begin
    if LWanted then
    begin
      LEntry := NewEntry;
      LPages := TJSONArray.Create;
      LEntry.AddPair('tabs', LPages);
      for I := 0 to TPageControl(AControl).PageCount - 1 do
        if TPageControl(AControl).Pages[I].TabVisible then
          LPages.Add(TPageControl(AControl).Pages[I].Caption);
      if TPageControl(AControl).ActivePage <> nil then
        LEntry.AddPair('active', TPageControl(AControl).ActivePage.Caption);
    end;
    if TPageControl(AControl).ActivePage <> nil then
      Walk(TPageControl(AControl).ActivePage, TPageControl(AControl).ActivePage.Caption);
    Exit;
  end;
  if AControl is TThemedTextBox then
  begin
    if LWanted then
      NewEntry.AddPair('text', Short(TThemedTextBox(AControl).Text));
    Exit;
  end;
  if AControl is TThemedComboBox then
  begin
    if LWanted then
      NewEntry.AddPair('text', Short(TThemedComboBox(AControl).Text));
    Exit;
  end;
  if AControl is TThemedMenuBar then
  begin
    if LWanted then
    begin
      LEntry := NewEntry;
      LPages := TJSONArray.Create;
      LEntry.AddPair('items', LPages);
      for I := 0 to TThemedMenuBar(AControl).LeftItems.Count - 1 do
        LPages.Add(TThemedMenuBar(AControl).LeftItems[I].Caption);
    end;
    Exit;
  end;
  if LWanted and (AControl <> Form) then
  begin
    LText := '';
    if not (AControl is TTabSheet) then
      LText := TextOf(AControl);
    if AControl is TThemedCheckBox then
    begin
      LEntry := NewEntry;
      LEntry.AddPair('text', LText);
      LEntry.AddPair('checked', TJSONBool.Create(TThemedCheckBox(AControl).Checked));
    end
    else if AControl is TThemedProgressBar then
    begin
      LEntry := NewEntry;
      LEntry.AddPair('position', TJSONNumber.Create(TThemedProgressBar(AControl).Position));
      LEntry.AddPair('maximum', TJSONNumber.Create(TThemedProgressBar(AControl).Maximum));
    end
    else if LText <> '' then
      NewEntry.AddPair('text', LText)
    else if LFocus then
      NewEntry;
  end;
  if AControl is TWinControl then
  begin
    LWin := TWinControl(AControl);
    for I := 0 to LWin.ControlCount - 1 do
      Walk(LWin.Controls[I], ATab);
  end;
end;

// windows of the program that are not forms: message boxes, file dialogs, open menus
function CollectWindow(AWindow: HWND; AList: LPARAM): BOOL; stdcall;

  function ClassOf(AHandle: HWND): string;
  var
    LBuffer: array[0..255] of Char;
  begin
    SetString(Result, LBuffer, GetClassName(AHandle, LBuffer, Length(LBuffer)));
  end;

  function TitleOf(AHandle: HWND): string;
  var
    LBuffer: array[0..511] of Char;
  begin
    SetString(Result, LBuffer, GetWindowText(AHandle, LBuffer, Length(LBuffer)));
  end;

var
  LEntry: TJSONObject;
  LTexts: TJSONArray;
  LChild: HWND;
begin
  Result := True;
  if not IsWindowVisible(AWindow) or (FindControl(AWindow) is TCustomForm) then
    Exit;
  if (ClassOf(AWindow) = 'TApplication') or (ClassOf(AWindow) = 'IME') or (ClassOf(AWindow) = 'MSCTFIME UI') then
    Exit;
  LEntry := TJSONObject.Create;
  TJSONArray(Pointer(AList)).AddElement(LEntry);
  LEntry.AddPair('class', ClassOf(AWindow));
  if TitleOf(AWindow) <> '' then
    LEntry.AddPair('title', TitleOf(AWindow));
  LTexts := TJSONArray.Create;
  LEntry.AddPair('texts', LTexts);
  LChild := GetWindow(AWindow, GW_CHILD);
  while (LChild <> 0) and (LTexts.Count < 20) do
  begin
    if IsWindowVisible(LChild) and (TitleOf(LChild) <> '') then
      LTexts.Add(Short(TitleOf(LChild)));
    LChild := GetWindow(LChild, GW_HWNDNEXT);
  end;
end;

function VisibleState(const ARequest: string): string;
var
  LRoot, LProgram, LJob, LWindow, LState: TJSONObject;
  LWindows, LOthers, LNotes: TJSONArray;
  LBuilder: TStateBuilder;
  LForm: TCustomForm;
  LParts: TArray<string>;
  LMemory: TProcessMemoryCounters;
  I, K: Integer;
begin
  LBuilder := Default(TStateBuilder);
  LBuilder.Part := LowerCase(Trim(ARequest));
  if LBuilder.Part = '' then
    LBuilder.Part := 'all';
  LBuilder.First := -1;
  LBuilder.Count := 50;
  if LBuilder.Part.StartsWith('list:') then
  begin
    LParts := Trim(ARequest).Split([':']);
    LBuilder.ListId := LParts[1];
    if Length(LParts) > 2 then
      LBuilder.First := Max(0, StrToIntDef(LParts[2], 0));
    if Length(LParts) > 3 then
      LBuilder.Count := StrToIntDef(LParts[3], 50);
    LBuilder.Part := 'list';
  end;
  LRoot := TJSONObject.Create;
  try
    LProgram := TJSONObject.Create;
    LRoot.AddPair('program', LProgram);
    LProgram.AddPair('exe', ParamStr(0));
    LProgram.AddPair('built', FormatDateTime('yyyy-mm-dd hh:nn:ss', TFile.GetLastWriteTime(ParamStr(0))));
    LProgram.AddPair('pid', TJSONNumber.Create(GetCurrentProcessId));
    LProgram.AddPair('time', FormatDateTime('hh:nn:ss.zzz', Now));
    FillChar(LMemory, SizeOf(LMemory), 0);
    LMemory.cb := SizeOf(LMemory);
    if GetProcessMemoryInfo(GetCurrentProcess, @LMemory, SizeOf(LMemory)) then
    begin
      LProgram.AddPair('privateMB', TJSONNumber.Create(Int64(LMemory.PagefileUsage) div (1024 * 1024)));
      LProgram.AddPair('peakWorkingSetMB', TJSONNumber.Create(Int64(LMemory.PeakWorkingSetSize) div (1024 * 1024)));
    end;
    if GJobActive then
    begin
      LJob := TJSONObject.Create;
      LRoot.AddPair('job', LJob);
      LJob.AddPair('title', GJobTitle);
      LJob.AddPair('done', TJSONNumber.Create(GJobDone));
      LJob.AddPair('total', TJSONNumber.Create(GJobTotal));
      if GJobFound >= 0 then
        LJob.AddPair('found', TJSONNumber.Create(GJobFound));
      LJob.AddPair('seconds', TJSONNumber.Create(Int64((GetTickCount64 - GJobStart) div 1000)));
    end;
    LNotes := TJSONArray.Create;
    LRoot.AddPair('messages', LNotes);
    if GMessages <> nil then
      for I := Max(0, GMessages.Count - 10) to GMessages.Count - 1 do
        LNotes.Add(Short(GMessages[I], 300));
    LWindows := TJSONArray.Create;
    LRoot.AddPair('windows', LWindows);
    for I := 0 to Screen.FormCount - 1 do
    begin
      LForm := Screen.Forms[I];
      if not LForm.Visible or not LForm.HandleAllocated then
        Continue;
      LWindow := TJSONObject.Create;
      LWindows.AddElement(LWindow);
      LWindow.AddPair('class', LForm.ClassName);
      LWindow.AddPair('title', TForm(LForm).Caption);
      LWindow.AddPair('width', TJSONNumber.Create(LForm.Width));
      LWindow.AddPair('height', TJSONNumber.Create(LForm.Height));
      LWindow.AddPair('dpi', TJSONNumber.Create(TForm(LForm).CurrentPPI));
      if LForm = Screen.ActiveForm then
        LWindow.AddPair('active', TJSONBool.Create(True));
      if fsModal in LForm.FormState then
        LWindow.AddPair('modal', TJSONBool.Create(True));
      if not LForm.Enabled then
        LWindow.AddPair('disabled', TJSONBool.Create(True));
      if TForm(LForm).WindowState <> wsNormal then
        LWindow.AddPair('windowState', TJSONNumber.Create(Ord(TForm(LForm).WindowState)));
      if LForm.ActiveControl <> nil then
        LWindow.AddPair('focus', Trim(LForm.ActiveControl.ClassName + ' ' + LForm.ActiveControl.Name));
      // what the window says about itself
      for K := 0 to LForm.ComponentCount - 1 do
        if (LForm.Components[K] is TLensCommands) and Assigned(TLensCommands(LForm.Components[K]).OnState) then
        begin
          LState := TJSONObject.Create;
          LWindow.AddPair('state', LState);
          try
            TLensCommands(LForm.Components[K]).OnState(LState);
          except
            on E: Exception do
              LState.AddPair('error', E.Message);
          end;
          Break;
        end;
      if LBuilder.Part <> 'status' then
      begin
        LBuilder.Form := LForm;
        LBuilder.Controls := TJSONArray.Create;
        LWindow.AddPair('controls', LBuilder.Controls);
        LBuilder.ListIndex := 0;
        try
          LBuilder.Walk(LForm, '');
        except
          on E: Exception do
            LWindow.AddPair('error', E.ClassName + ': ' + E.Message);
        end;
      end;
    end;
    LOthers := TJSONArray.Create;
    LRoot.AddPair('otherWindows', LOthers);
    EnumThreadWindows(MainThreadID, @CollectWindow, LPARAM(Pointer(LOthers)));
    Result := LRoot.ToJSON;
  finally
    LRoot.Free;
  end;
end;

{ TStateServer }

constructor TStateServer.Create;
begin
  inherited Create;
  FWindow := AllocateHWnd(WndProc);
  SetWindowText(FWindow, PChar('NativeLensState.' + IntToStr(GetCurrentProcessId)));
end;

destructor TStateServer.Destroy;
begin
  if FWindow <> 0 then
    DeallocateHWnd(FWindow);
  inherited;
end;

procedure TStateServer.WndProc(var AMessage: TMessage);
var
  LData: PCopyDataStruct;
  LRequest, LAnswer: string;
begin
  if AMessage.Msg <> WM_COPYDATA then
  begin
    AMessage.Result := DefWindowProc(FWindow, AMessage.Msg, AMessage.WParam, AMessage.LParam);
    Exit;
  end;
  AMessage.Result := 0;
  LData := PCopyDataStruct(AMessage.LParam);
  if (LData = nil) or (LData.dwData <> Magic) or (LData.cbData > 1024) then
    Exit;
  SetString(LRequest, PChar(LData.lpData), LData.cbData div SizeOf(Char));
  try
    try
      LAnswer := VisibleState(LRequest);
    except
      on E: Exception do
        LAnswer := '{"error":"' + StringReplace(StringReplace(E.Message, '\', '\\', [rfReplaceAll]), '"', '''', [rfReplaceAll]) + '"}';
    end;
    ForceDirectories(SnapshotFolder);
    TFile.WriteAllText(SnapshotFolder + 'state-' + IntToStr(GetCurrentProcessId) + '.json', LAnswer, TEncoding.UTF8);
    AMessage.Result := 1;
  except
    // an exception must not leave a window procedure
  end;
end;

procedure EnsureStateServer;
begin
  if GServer = nil then
    GServer := TStateServer.Create;
end;

initialization

finalization
  FreeAndNil(GServer);
  FreeAndNil(GMessages);

end.
