// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.NetWindow;

// The .NET analysis of a file in its own window: the findings with their evidence, the data flow as a Sankey chart (where the
// bytes of a load come from, what is done to them, where they end up), the hidden .NET files that were found and analysed on
// their own, and facts about the file. The analysis is made by NativeLens.NetJson (it reads the file as data; the file is never
// loaded or run) in a background thread.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.UITypes, System.IOUtils, System.Math, System.Generics.Collections, System.SyncObjs,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.Dialogs, Vcl.ComCtrls, Vcl.ExtCtrls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.Button, NimbusForms.Controls.TabControl, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor,
  NimbusForms.Controls.Sankey, NimbusForms.Charts.Sankey.Types, NimbusForms.Controls.Chart,
  NimbusForms.HexEditor.Control, NimbusForms.Controls.ComboBox, NimbusForms.Rendering.Canvas, NimbusForms.Rendering.Types,
  NimbusForms.Theming.Types, System.StrUtils, System.Types,
  NativeLens.Layout, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow, NativeLens.Log, NativeLens.NetAnalysis, NativeLens.Disasm, NativeLens.DisasmNotes, NativeLens.GUI.DisasmView;

type
  TfrmNet = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    ReloadButton: TThemedButton;
    DotButton: TThemedButton;
    JsonButton: TThemedButton;
    ExtractButton: TThemedButton;
    DecompileButton: TThemedButton;
    InfoLabel: TThemedLabel;
    NetTabs: TThemedTabControl;
    FindingsSheet: TTabSheet;
    FindingList: TThemedVirtualList;
    FindingDetail: TThemedTextBox;
    FlowSheet: TTabSheet;
    FlowInfo: TThemedLabel;
    PayloadSheet: TTabSheet;
    PayloadList: TThemedVirtualList;
    PayloadBar: TThemedPanel;
    SaveBinButton: TThemedButton;
    SaveViewButton: TThemedButton;
    ViewCombo: TThemedComboBox;
    PayloadHex: TThemedHexEditor;
    PayloadAsm: TThemedVirtualList;
    DecryptSheet: TTabSheet;
    DecryptList: TThemedVirtualList;
    CodeSheet: TTabSheet;
    MethodList: TThemedVirtualList;
    CodeList: TThemedVirtualList;
    ChildSheet: TTabSheet;
    ChildList: TThemedVirtualList;
    FactsSheet: TTabSheet;
    FactsBox: TThemedTextBox;
    FFactsCode: TThemedCodeEditor;
    SaveDialog: TLensSaveDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormDestroy(Sender: TObject);
  private
    FPath: string;
    FResult: TNetResult;
    FSankey: TThemedSankeyChart;
    FBusy: Boolean;
    FClosing: Boolean;
    FBlobDir: string;
    FOwnsBlobDir: Boolean;
    FPayloadBytes: TBytes;
    FBinder: TDisasmListBinder;
    FCodeLines: TArray<string>;
    FCodeMarks: TDictionary<string, Boolean>;
    FDecompiling: Boolean;
    procedure DecompileClick(Sender: TObject);
    procedure StartDecompile(const APath, ATarget, AReader: string);
    procedure ReloadClick(Sender: TObject);
    procedure DotClick(Sender: TObject);
    procedure JsonClick(Sender: TObject);
    procedure ExtractClick(Sender: TObject);
    procedure FindingItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure FindingText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure FindingSelected(Sender: TObject);
    procedure ChildText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ChildActivate(Sender: TObject; AIndex: Integer);
    procedure PayloadItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure PayloadText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure PayloadSelected(Sender: TObject);
    procedure ViewChanged(Sender: TObject);
    procedure SaveBinClick(Sender: TObject);
    procedure SaveViewClick(Sender: TObject);
    function PayloadPath(const AIndex: Integer): string;
    procedure ShowPayload(const AIndex: Integer);
    procedure RenderPayload;
    procedure FollowTarget(const ATarget: UInt64);
    function DisassembleBlob(const ABytes: TBytes; const AX64: Boolean; const ALimit: Integer;
      out AMessage: string): TArray<TDisasmLine>;
    function BuildDisassembly(const ABytes: TBytes; const AX64: Boolean; const ALimit: Integer): string;
    procedure FindingActivate(Sender: TObject; AIndex: Integer);
    procedure DecryptText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure DecryptActivate(Sender: TObject; AIndex: Integer);
    procedure MethodText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure MethodSelected(Sender: TObject);
    procedure CodeItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure CodeText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure CodeRender(Sender: TObject; const ACanvas: INimbusRenderCanvas; const ABounds: TRect; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; const AItem: TThemedVirtualListItemData;
      const AState: TThemedVirtualListCellRenderState; var AHandled: Boolean);
    procedure LoadMethod(const AIndex: Integer);
    procedure ShowCode(const AToken, AOffset: string);
    procedure StartAnalysis;
    procedure ShowResult(const AResult: TNetResult);
    procedure FillSankey;
    procedure SetBusy(const ABusy: Boolean);
    // the info line of the window, and the Log tab of the main window (results, saved files, errors)
    procedure Say(const AText, ASeverity: string);
  end;

// Opens the window for a file and starts the analysis (in the background).
function ShowNetWindow(const APath: string): TfrmNet;
// True while an analysis of a .NET window is running
function NetAnalysisBusy: Boolean;

// Opens the window for a result that exists already (the JSON of a hidden file found inside another one).
// ABlobDir is the folder with the payload files of the analysis this result comes from.
function ShowNetWindowFromJson(const AJson, ACaption: string; const ABlobDir: string = ''): TfrmNet;

implementation

uses
  NativeLens.GUI.Commands, NativeLens.GUI.Dialogs, NativeLens.GUI.StateJson, NativeLens.GUI.CodeView, NativeLens.Config;

procedure TfrmNet.Say(const AText, ASeverity: string);
begin
  InfoLabel.Caption := AText;
  StateMessage(ASeverity, AText, Caption);
end;

{$R *.dfm}

var
  // the windows that exist: the result of an analysis that arrives after its window is gone (the program ends while it runs) is dropped
  GNetLive: TList<TObject>;
  GNetRunning: Integer;

function NetAnalysisBusy: Boolean;
begin
  Result := TInterlocked.CompareExchange(GNetRunning, 0, 0) > 0;
end;

const
  ColorHigh = TColor($003C3CC8);
  ColorMedium = TColor($000A8CF0);
  ColorLow = TColor($0028B4C8);
  SourceColor = TColor($00B46E46);
  StepColor = TColor($00787878);
  SinkColor = TColor($003C3CC8);
  PayloadColor = TColor($001E64C8);

function ShowNetWindow(const APath: string): TfrmNet;
begin
  if Application.Terminated then
    Exit(nil);
  Log('open .NET analysis: ' + APath);
  Result := TfrmNet.Create(Application);
  GNetLive.Add(Result);
  Result.FPath := APath;
  Result.Caption := '.NET analysis - ' + ExtractFileName(APath);
  Result.Show;
  Result.StartAnalysis;
end;

function ShowNetWindowFromJson(const AJson, ACaption: string; const ABlobDir: string): TfrmNet;
begin
  Result := TfrmNet.Create(Application);
  Result.Caption := '.NET analysis - ' + ACaption;
  Result.FBlobDir := ABlobDir;
  Result.Show;
  Result.ReloadButton.Enabled := False;
  Result.ShowResult(ParseNetResult(AJson));
end;

procedure TfrmNet.FormCreate(Sender: TObject);
begin
  with InstallLensCommands(Self) do
    Add('Analysis', 'net.decompile', 'Decompile to C# (ILSpy)', 'Writes the whole assembly as C# text with ILSpy (needs the managed worker)', 0,
      DecompileClick);
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  SaveDialog := TLensSaveDialog.Create(Self);
  SaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  TListCopyHelper.Create(Self, [FindingList, PayloadList, DecryptList, MethodList, CodeList, ChildList]).SetHandlers(PathFollowHandlers);
  FindingList.OnGetItem := FindingItem;
  FindingList.OnGetCellText := FindingText;
  FindingList.OnSelectionChanged := FindingSelected;
  PayloadList.OnGetItem := PayloadItem;
  PayloadList.OnGetCellText := PayloadText;
  PayloadList.OnSelectionChanged := PayloadSelected;
  FBinder := TDisasmListBinder.Create(PayloadAsm, FollowTarget);
  FCodeMarks := TDictionary<string, Boolean>.Create;
  FindingList.OnItemActivate := FindingActivate;
  DecryptList.OnGetCellText := DecryptText;
  DecryptList.OnItemActivate := DecryptActivate;
  MethodList.OnGetCellText := MethodText;
  MethodList.OnSelectionChanged := MethodSelected;
  CodeList.OnGetItem := CodeItem;
  CodeList.OnGetCellText := CodeText;
  CodeList.OnRenderCell := CodeRender;
  SaveBinButton.OnClick := SaveBinClick;
  SaveViewButton.OnClick := SaveViewClick;
  ViewCombo.Items.Add('Hex editor');
  ViewCombo.Items.Add('Disassembly x86 (32 bit)');
  ViewCombo.Items.Add('Disassembly x64');
  ViewCombo.ItemIndex := 0;
  ViewCombo.OnChange := ViewChanged;
  SaveBinButton.Enabled := False;
  SaveViewButton.Enabled := False;
  ChildList.OnGetCellText := ChildText;
  ChildList.OnItemActivate := ChildActivate;
  ReloadButton.OnClick := ReloadClick;
  DotButton.OnClick := DotClick;
  JsonButton.OnClick := JsonClick;
  ExtractButton.OnClick := ExtractClick;
  DecompileButton.OnClick := DecompileClick;
  FSankey := TThemedSankeyChart.Create(FlowSheet);
  FSankey.Parent := FlowSheet;
  FSankey.Align := alClient;
  FSankey.AlignWithMargins := True;
  FSankey.Margins.SetBounds(6, 6, 6, 6);
  FSankey.Title := 'Where the bytes of a load come from, and what happens to them';
  FSankey.Visible := False;
  DotButton.Enabled := False;
  JsonButton.Enabled := False;
  ExtractButton.Enabled := False;
  DecompileButton.Enabled := False;
end;

procedure TfrmNet.FormShow(Sender: TObject);
begin
  with ButtonHelper do
  begin
    IconButton(ReloadButton, ['delphi.reload'], 'Analyze again', 'Reads the file again and makes the lists new');
    IconButton(DotButton, [], 'Save graph', 'Saves the call graph as a .dot file');
    IconButton(JsonButton, [], 'Save JSON', 'Saves the findings as a JSON file');
    IconButton(ExtractButton, ['pe.save_embedded'], 'Save all payloads', 'Saves every payload that was found as a .bin file');
    IconButton(DecompileButton, [], 'Decompile to C#...', 'Writes the whole assembly as C# text with ILSpy (needs the managed worker; the file is only read)');
    IconButton(SaveBinButton, [], 'Save selected', 'Saves the selected payload as a .bin file');
    IconButton(SaveViewButton, [], 'Save view', 'Saves the shown text to a file');
  end;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'NetAnalysis', [FindingList, PayloadList, DecryptList, MethodList, CodeList, ChildList], False);
end;

procedure TfrmNet.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'NetAnalysis', [FindingList, PayloadList, DecryptList, MethodList, CodeList, ChildList]);
  FClosing := True;
  // while the background analysis runs the window stays alive (hidden) and frees itself when the result arrives
  if FBusy then
    Action := caHide
  else
    Action := caFree;
end;

procedure TfrmNet.FormDestroy(Sender: TObject);
begin
  if GNetLive <> nil then
    GNetLive.Remove(Self);
  FreeAndNil(FCodeMarks);
  FreeAndNil(FBinder);
  FreeAndNil(FResult);
  if FOwnsBlobDir and (FBlobDir <> '') and TDirectory.Exists(FBlobDir) then
    try
      TDirectory.Delete(FBlobDir, True);
    except
      on EInOutError do
        ;
    end;
end;

procedure TfrmNet.SetBusy(const ABusy: Boolean);
begin
  FBusy := ABusy;
  ReloadButton.Enabled := (not ABusy) and (FPath <> '');
  if ABusy then
    ExtractButton.Enabled := False;
end;

// The tool runs in a thread: a big file takes seconds. The result is handed over to the window thread.
procedure TfrmNet.StartAnalysis;
var
  LPath, LBlobDir: string;
begin
  if FBusy or (FPath = '') then
    Exit;
  SetBusy(True);
  if FBlobDir = '' then
  begin
    FBlobDir := TPath.Combine(TempFolder, 'nativelens-blobs-' + TGUID.NewGuid.ToString.Replace('{', '').Replace('}', ''));
    FOwnsBlobDir := True;
  end;
  LBlobDir := FBlobDir;
  InfoLabel.Caption := 'Analysing ' + ExtractFileName(FPath) + ' ... (the file is read as data, nothing is run)';
  LPath := FPath;
  TInterlocked.Increment(GNetRunning);
  TThread.CreateAnonymousThread(
    procedure
    var
      LResult: TNetResult;
    begin
      LResult := Default(TNetResult);
      Log('.NET analysis starts: ' + LPath);
      try
        LResult := AnalyzeNetFile(LPath, 240000, LBlobDir);
        Log('.NET analysis done: ' + LPath);
      except
        on E: Exception do
          LogException('.NET analysis of ' + LPath, E);
      end;
      TThread.Queue(nil,
        procedure
        begin
          if not Application.Terminated and (GNetLive <> nil) and (GNetLive.IndexOf(Self) >= 0) then
            ShowResult(LResult);
        end);
      TInterlocked.Decrement(GNetRunning);
    end).Start;
end;

procedure TfrmNet.ReloadClick(Sender: TObject);
begin
  StartAnalysis;
end;

// ILSpy in the worker turns the IL into C# text. Reading work like the analysis: the file is only read, nothing is loaded or run.
procedure TfrmNet.DecompileClick(Sender: TObject);
begin
  if FBusy or FDecompiling or (FPath = '') then
    Exit;
  if NetWorkerPath = '' then
  begin
    Say('Decompile needs NativeLens.ManagedWorker.exe: build dotnet\NativeLens.ManagedWorker (dotnet build), then try again', 'warning');
    Exit;
  end;
  SaveDialog.Filter := 'C# file (*.cs)|*.cs|All files (*.*)|*.*';
  SaveDialog.DefaultExt := 'cs';
  SaveDialog.FileName := ChangeFileExt(ExtractFileName(FPath), '') + '.decompiled.cs';
  if not SaveDialog.Execute then
    Exit;
  StartDecompile(FPath, SaveDialog.FileName, 'default');
end;

// AReader 'default': ILSpy (a file with known metadata tricks is repaired in memory first). 'dnlib': the opt-in tolerant reader, offered below when ILSpy fails.
procedure TfrmNet.StartDecompile(const APath, ATarget, AReader: string);
begin
  FDecompiling := True;
  DecompileButton.Enabled := False;
  InfoLabel.Caption := 'Decompiling ' + ExtractFileName(APath) + IfThen(AReader = 'dnlib', ' with dnlib and ILSpy', ' with ILSpy') +
    ' ... (the file is read as data, nothing is run)';
  TInterlocked.Increment(GNetRunning);
  TThread.CreateAnonymousThread(
    procedure
    var
      LSource, LError, LMessage: string;
      LOffer: Boolean;
    begin
      LMessage := '';
      LOffer := False;
      try
        if DecompileNetFile(APath, LSource, LError, AReader) then
        begin
          TFile.WriteAllText(ATarget, LSource, TUTF8Encoding.Create(False));
          LMessage := Format('C# text saved: %s (%d characters). A reading aid made from the IL, not the original source.',
            [ATarget, Length(LSource)]);
          if AReader = 'dnlib' then
            LMessage := LMessage + ' Read by dnlib: the text is that of a rewritten copy in memory.';
        end
        else
        begin
          LMessage := 'Decompile: ' + LError;
          // the tolerant reader is offered, never started by itself; not for a file that has no .NET metadata at all
          LOffer := (AReader <> 'dnlib') and (Pos('managed metadata', LError) = 0) and (Pos('was not found', LError) = 0);
        end;
      except
        on E: Exception do
        begin
          LogException('Decompile of ' + APath, E);
          LMessage := 'Decompile failed: ' + E.Message;
        end;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if not Application.Terminated and (GNetLive <> nil) and (GNetLive.IndexOf(Self) >= 0) then
          begin
            FDecompiling := False;
            DecompileButton.Enabled := (FPath <> '') and not FBusy;
            Say(LMessage, 'info');
            if LOffer and (LensMessageDlg(LMessage + sLineBreak + sLineBreak + 'Try the tolerant reader (dnlib)? It reads the file leniently and ' +
              'gives ILSpy a rewritten COPY made in memory (other bytes, other hash). The file on disk is not changed and nothing is run.',
              mtConfirmation, [mbYes, mbNo], 0, mbNo) = mrYes) then
              StartDecompile(APath, ATarget, 'dnlib');
          end;
        end);
      TInterlocked.Decrement(GNetRunning);
    end).Start;
end;

procedure TfrmNet.ShowResult(const AResult: TNetResult);
var
  LText: string;
begin
  SetBusy(False);
  if FClosing then
  begin
    AResult.Free;
    Release;
    Exit;
  end;
  FreeAndNil(FResult);
  FResult := AResult;
  if not FResult.Valid then
    Say(FResult.Error, 'error')
  else
  begin
    LText := Format('%d high, %d medium, %d low', [FResult.High, FResult.Medium, FResult.Low]);
    if FResult.HiddenPayloads > 0 then
      LText := LText + Format(' - %d hidden file(s)', [FResult.HiddenPayloads]);
    if FResult.NoGo then
      LText := 'NO-GO: the metadata is manipulated to break analysis tools - ' + LText;
    Say(LText, 'info');
  end;
  FindingList.ItemCount := FResult.Findings.Count;
  FindingList.Invalidate;
  FindingDetail.Text := '';
  if FResult.Findings.Count > 0 then
    FindingList.SelectedIndex := 0;
  PayloadList.ItemCount := FResult.Payloads.Count;
  PayloadList.Invalidate;
  if FResult.Payloads.Count > 0 then
  begin
    PayloadList.SelectedIndex := 0;
    ShowPayload(0);
    PayloadSheet.Caption := Format('Payloads (%d)', [FResult.Payloads.Count]);
  end
  else
    PayloadSheet.Caption := 'Payloads';
  DecryptList.ItemCount := FResult.Decrypted.Count;
  DecryptList.Invalidate;
  if FResult.Decrypted.Count > 0 then
    DecryptSheet.Caption := Format('Decrypted strings (%d)', [FResult.Decrypted.Count])
  else
    DecryptSheet.Caption := 'Decrypted strings';
  MethodList.ItemCount := FResult.Code.Count;
  MethodList.Invalidate;
  LoadMethod(-1);
  if FResult.Code.Count > 0 then
    CodeSheet.Caption := Format('Code (%d)', [FResult.Code.Count])
  else
    CodeSheet.Caption := 'Code';
  ChildList.ItemCount := FResult.Children.Count;
  ChildList.Invalidate;
  ShowCodeText(FactsBox, FFactsCode, FResult.Facts.Text, '');
  FillSankey;
  DotButton.Enabled := FResult.Nodes.Count > 0;
  JsonButton.Enabled := FResult.Json <> '';
  ExtractButton.Enabled := (FBlobDir <> '') and (FResult.Payloads.Count > 0);
  DecompileButton.Enabled := (FPath <> '') and not FDecompiling;
  if FResult.Children.Count > 0 then
    ChildSheet.Caption := Format('Hidden files (%d)', [FResult.Children.Count])
  else
    ChildSheet.Caption := 'Hidden files';
  if FResult.Findings.Count > 0 then
    FindingsSheet.Caption := Format('Findings (%d)', [FResult.Findings.Count])
  else
    FindingsSheet.Caption := 'Findings';
end;

{ ---------------------------------------------------------------- findings }

function FindingColor(const AConfidence: string): TColor;
begin
  if SameText(AConfidence, 'high') then
    Result := ColorHigh
  else if SameText(AConfidence, 'medium') then
    Result := ColorMedium
  else
    Result := ColorLow;
end;

procedure TfrmNet.FindingItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (FResult <> nil) and (AIndex >= 0) and (AIndex < FResult.Findings.Count) then
  begin
    AItem.StatusColor := FindingColor(FResult.Findings[AIndex].Confidence);
    AItem.AccentColor := AItem.StatusColor;
  end;
end;

procedure TfrmNet.FindingText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LFinding: TNetFinding;
begin
  if (FResult = nil) or (ARowIndex < 0) or (ARowIndex >= FResult.Findings.Count) then
    Exit;
  LFinding := FResult.Findings[ARowIndex];
  case AColumn.Tag of
    0: AText := UpperCase(LFinding.Confidence);
    1: AText := LFinding.Id;
    2:
      if LFinding.Method <> '' then
        AText := LFinding.Method
      else
        AText := '(the file as a whole)';
    3: AText := LFinding.Title;
  end;
end;

// The evidence of the selected finding: where in the code it is based on (method, token, IL offsets).
procedure TfrmNet.FindingSelected(Sender: TObject);
var
  LRow: Integer;
  LFinding: TNetFinding;
  LLines: TStringList;
  LLine: string;
begin
  LRow := FindingList.SelectedIndex;
  if (FResult = nil) or (LRow < 0) or (LRow >= FResult.Findings.Count) then
    Exit;
  LFinding := FResult.Findings[LRow];
  LLines := TStringList.Create;
  try
    LLines.Add(LFinding.Title);
    if LFinding.Method <> '' then
      LLines.Add('Method: ' + LFinding.Method + '  (' + LFinding.Token + ')');
    LLines.Add('');
    for LLine in LFinding.Evidence do
      LLines.Add('  ' + LLine);
    if LFinding.Token <> '' then
    begin
      LLines.Add('');
      LLines.Add('Double click the finding to see the code of the method, with the places marked.');
    end;
    FindingDetail.Text := LLines.Text;
  finally
    LLines.Free;
  end;
end;

{ ---------------------------------------------------------------- hidden files }

procedure TfrmNet.ChildText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LChild: TNetChild;
begin
  if (FResult = nil) or (ARowIndex < 0) or (ARowIndex >= FResult.Children.Count) then
    Exit;
  LChild := FResult.Children[ARowIndex];
  case AColumn.Tag of
    0:
    begin
      AText := Format('%d high, %d medium, %d low', [LChild.High, LChild.Medium, LChild.Low]);
      if LChild.NoGo then
        AText := 'NO-GO, ' + AText;
    end;
    1: AText := LChild.Name;
    2: AText := LChild.Origin;
  end;
end;

procedure TfrmNet.ChildActivate(Sender: TObject; AIndex: Integer);
begin
  if (FResult <> nil) and (AIndex >= 0) and (AIndex < FResult.Children.Count) and (FResult.Children[AIndex].Json <> '') then
    ShowNetWindowFromJson(FResult.Children[AIndex].Json, FResult.Children[AIndex].Name, FBlobDir);
end;

{ ---------------------------------------------------------------- the data flow as a Sankey chart }

function Shorten(const AText: string; const AMax: Integer): string;
begin
  if Length(AText) > AMax then
    Result := Copy(AText, 1, AMax - 1) + '...'
  else
    Result := AText;
end;

// source -> the steps done to the data -> the load (the sink) -> the payload that could be rebuilt. One chain per row of the
// result; every chain has its own step nodes, so the chart never contains a cycle.
procedure TfrmNet.FillSankey;
var
  LData: TNimbusSankeyData;
  LSeen: TDictionary<string, Boolean>;
  LFlow: TNetFlow;
  I, J, LChains: Integer;
  LSinkId, LStepId, LPreviousId, LFirstId, LSource: string;

  procedure AddNode(const AId, AText: string; const AColor: TColor);
  var
    LNode: TNimbusSankeyNode;
  begin
    if LSeen.ContainsKey(AId) then
      Exit;
    LSeen.Add(AId, True);
    LNode := LData.Nodes.Add(AId, Shorten(AText, 40));
    LNode.Color := AColor;
  end;

begin
  LData := FSankey.Model.Sankey;
  LData.Nodes.Clear;
  LData.Links.Clear;
  LData.StageTitles.Clear;
  LChains := 0;
  LSeen := TDictionary<string, Boolean>.Create;
  try
    LData.ShowNodeLabels := True;
    LData.ShowNodeValues := False;
    LData.ShowLinkLabels := False;
    LData.ShowStageHeaders := False;
    LData.UseLinkGradient := True;
    // one chain fills the whole height: wide nodes carry their text, the bands between them stay light
    LData.NodeWidth := 150;
    LData.NodePadding := 18;
    LData.LinkOpacity := 0.35;
    LData.SmartNodeLabelPlacement := True;
    LData.ShowNodeLabelBackplates := True;
    for I := 0 to FResult.Flows.Count - 1 do
    begin
      LFlow := FResult.Flows[I];
      if Length(LFlow.Sources) = 0 then
        Continue;
      Inc(LChains);
      LSinkId := 'sink:' + LFlow.Sink;
      AddNode(LSinkId, LFlow.Sink, SinkColor);
      LPreviousId := '';
      LFirstId := LSinkId;
      for J := 0 to High(LFlow.Steps) do
      begin
        LStepId := Format('step:%d:%d', [I, J]);
        AddNode(LStepId, LFlow.Steps[J], StepColor);
        if J = 0 then
          LFirstId := LStepId
        else
          LData.Links.Add(LPreviousId, LStepId, 1);
        LPreviousId := LStepId;
      end;
      if LPreviousId <> '' then
        LData.Links.Add(LPreviousId, LSinkId, 1);
      for LSource in LFlow.Sources do
      begin
        AddNode('src:' + LSource, LSource, SourceColor);
        LData.Links.Add('src:' + LSource, LFirstId, 1);
      end;
      if LFlow.Recovered <> '' then
      begin
        AddNode('payload:' + IntToStr(I), Copy(LFlow.Recovered, 1, Pos(',', LFlow.Recovered + ',') - 1), PayloadColor);
        LData.Links.Add(LSinkId, 'payload:' + IntToStr(I), 1);
      end;
    end;
  finally
    LSeen.Free;
  end;
  FSankey.Visible := LChains > 0;
  if LChains > 0 then
  begin
    FlowInfo.Caption := Format('  %d chain(s) from a source to a load. Blue = where the data comes from, grey = what is done to it, red = where it ends up, orange = the payload that was rebuilt.', [LChains]);
    FSankey.Invalidate;
  end
  else
    FlowInfo.Caption := '  No data flow from a source to a load or a reflective call was found in this file.';
end;

{ ---------------------------------------------------------------- saving }

procedure TfrmNet.DotClick(Sender: TObject);
begin
  if FResult = nil then
    Exit;
  SaveDialog.Filter := 'Graphviz file (*.dot)|*.dot|All files (*.*)|*.*';
  SaveDialog.DefaultExt := 'dot';
  SaveDialog.FileName := ChangeFileExt(ExtractFileName(FPath), '') + '.dot';
  if not SaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllText(SaveDialog.FileName, NetGraphToDot(FResult), TUTF8Encoding.Create(False));
    Say('Graph saved to ' + SaveDialog.FileName + '  (dot -Tsvg file.dot -o file.svg draws it)', 'success');
  except
    on E: Exception do
      Say('Cannot save: ' + E.Message, 'error');
  end;
end;

{ ---------------------------------------------------------------- code }

// "IL_0003: newarr System.Char" -> offset, opcode, operand; a comment line ("; ...") has only an operand.
procedure SplitIl(const ALine: string; out AOffset, AOpcode, AOperand: string);
var
  LColon, LSpace: Integer;
  LRest: string;
begin
  AOffset := '';
  AOpcode := '';
  AOperand := '';
  LColon := Pos(':', ALine);
  if (not StartsStr('IL_', ALine)) or (LColon = 0) then
  begin
    AOperand := ALine;
    Exit;
  end;
  AOffset := Copy(ALine, 1, LColon - 1);
  LRest := Trim(Copy(ALine, LColon + 1, MaxInt));
  LSpace := Pos(' ', LRest);
  if LSpace = 0 then
    AOpcode := LRest
  else
  begin
    AOpcode := Copy(LRest, 1, LSpace - 1);
    AOperand := Trim(Copy(LRest, LSpace + 1, MaxInt));
  end;
end;

procedure TfrmNet.MethodText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (FResult = nil) or (ARowIndex < 0) or (ARowIndex >= FResult.Code.Count) then
    Exit;
  case AColumn.Tag of
    0: AText := FResult.Code[ARowIndex].Name;
    1:
      if Length(FResult.Code[ARowIndex].Marks) > 0 then
        AText := IntToStr(Length(FResult.Code[ARowIndex].Marks));
  end;
end;

procedure TfrmNet.MethodSelected(Sender: TObject);
begin
  LoadMethod(MethodList.SelectedIndex);
end;

// The IL of one method goes into the code list; the places that findings, flows and strings point to are marked.
procedure TfrmNet.LoadMethod(const AIndex: Integer);
var
  I: Integer;
begin
  FCodeMarks.Clear;
  if (FResult = nil) or (AIndex < 0) or (AIndex >= FResult.Code.Count) then
  begin
    SetLength(FCodeLines, 0);
    CodeList.ItemCount := 0;
    CodeList.Invalidate;
    Exit;
  end;
  FCodeLines := FResult.Code[AIndex].Lines;
  for I := 0 to High(FResult.Code[AIndex].Marks) do
    FCodeMarks.AddOrSetValue(FResult.Code[AIndex].Marks[I], True);
  CodeList.ItemCount := Length(FCodeLines);
  CodeList.Invalidate;
end;

procedure TfrmNet.CodeItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
var
  LOffset, LOpcode, LOperand: string;
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FCodeLines)) then
  begin
    SplitIl(FCodeLines[AIndex], LOffset, LOpcode, LOperand);
    if (LOffset <> '') and FCodeMarks.ContainsKey(LOffset) then
    begin
      AItem.StatusColor := ColorMedium;
      AItem.AccentColor := ColorMedium;
    end;
  end;
end;

procedure TfrmNet.CodeText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LOffset, LOpcode, LOperand: string;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FCodeLines)) then
    Exit;
  SplitIl(FCodeLines[ARowIndex], LOffset, LOpcode, LOperand);
  case AColumn.Tag of
    0: AText := LOffset;
    1: AText := LOpcode;
    2: AText := LOperand;
  end;
end;

procedure TfrmNet.CodeRender(Sender: TObject; const ACanvas: INimbusRenderCanvas; const ABounds: TRect; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; const AItem: TThemedVirtualListItemData;
  const AState: TThemedVirtualListCellRenderState; var AHandled: Boolean);
var
  LOffset, LOpcode, LOperand: string;
  LColor: TThemeColor;
  LBounds: TRect;
begin
  if (AColumn.Tag <> 1) or (ARowIndex < 0) or (ARowIndex >= Length(FCodeLines)) then
    Exit;
  SplitIl(FCodeLines[ARowIndex], LOffset, LOpcode, LOperand);
  if not IlOpcodeColor(LOpcode, LColor) then
    Exit;
  LBounds := ABounds;
  Inc(LBounds.Left, 6);
  ACanvas.DrawText(LOpcode, CodeList.Font, LColor, LBounds, [ntfSingleLine, ntfVCenter, ntfNoPrefix, ntfEndEllipsis]);
  AHandled := True;
end;

// Opens the code of a method (by its token) in the Code tab and selects the line of an IL offset.
procedure TfrmNet.ShowCode(const AToken, AOffset: string);
var
  I, LMethod: Integer;
begin
  if FResult = nil then
    Exit;
  LMethod := -1;
  for I := 0 to FResult.Code.Count - 1 do
    if SameText(FResult.Code[I].Token, AToken) then
    begin
      LMethod := I;
      Break;
    end;
  if LMethod < 0 then
  begin
    InfoLabel.Caption := 'The code of ' + AToken + ' is not in the result.';
    Exit;
  end;
  NetTabs.ActivePage := CodeSheet;
  MethodList.SelectedIndex := LMethod;
  LoadMethod(LMethod);
  InfoLabel.Caption := FResult.Code[LMethod].Name + '  ' + FResult.Code[LMethod].Token + '  ' + FResult.Code[LMethod].Signature;
  if AOffset = '' then
    Exit;
  for I := 0 to High(FCodeLines) do
    if StartsText(AOffset + ':', FCodeLines[I]) then
    begin
      CodeList.SelectedIndex := I;
      CodeList.ScrollToIndex(I);
      Break;
    end;
end;

procedure TfrmNet.FindingActivate(Sender: TObject; AIndex: Integer);
var
  LFinding: TNetFinding;
  LLine, LOffset: string;
begin
  if (FResult = nil) or (AIndex < 0) or (AIndex >= FResult.Findings.Count) then
    Exit;
  LFinding := FResult.Findings[AIndex];
  if LFinding.Token = '' then
  begin
    InfoLabel.Caption := 'This finding is about the file as a whole: there is no method code to show.';
    Exit;
  end;
  LOffset := '';
  for LLine in LFinding.Evidence do
    if (Length(LLine) >= 7) and StartsStr('IL_', LLine) then
    begin
      LOffset := Copy(LLine, 1, 7);
      Break;
    end;
  ShowCode(LFinding.Token, LOffset);
end;

procedure TfrmNet.DecryptText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LItem: TNetDecrypted;
begin
  if (FResult = nil) or (ARowIndex < 0) or (ARowIndex >= FResult.Decrypted.Count) then
    Exit;
  LItem := FResult.Decrypted[ARowIndex];
  case AColumn.Tag of
    0: AText := LItem.Text;
    1: AText := LItem.Call;
    2:
      if Length(LItem.Sites) > 0 then
      begin
        AText := LItem.Sites[0].Method + ' ' + LItem.Sites[0].Offset;
        if Length(LItem.Sites) > 1 then
          AText := AText + Format('  (+%d more place(s))', [Length(LItem.Sites) - 1]);
      end;
  end;
end;

procedure TfrmNet.DecryptActivate(Sender: TObject; AIndex: Integer);
begin
  if (FResult <> nil) and (AIndex >= 0) and (AIndex < FResult.Decrypted.Count) and (Length(FResult.Decrypted[AIndex].Sites) > 0) then
    ShowCode(FResult.Decrypted[AIndex].Sites[0].Token, FResult.Decrypted[AIndex].Sites[0].Offset);
end;

{ ---------------------------------------------------------------- payloads }

function HexDumpText(const ABytes: TBytes; const ACount: Integer): string;
var
  LBuilder: TStringBuilder;
  LRow, I, LEnd: Integer;
  LAscii: string;
  LByte: Byte;
begin
  LBuilder := TStringBuilder.Create;
  try
    LRow := 0;
    while LRow < ACount do
    begin
      LEnd := Min(LRow + 16, ACount);
      LBuilder.Append(IntToHex(LRow, 8)).Append('  ');
      LAscii := '';
      for I := LRow to LRow + 15 do
        if I < LEnd then
        begin
          LByte := ABytes[I];
          LBuilder.Append(IntToHex(LByte, 2)).Append(' ');
          if (LByte >= 32) and (LByte < 127) then
            LAscii := LAscii + Char(LByte)
          else
            LAscii := LAscii + '.';
        end
        else
          LBuilder.Append('   ');
      LBuilder.Append(' ').AppendLine(LAscii);
      Inc(LRow, 16);
    end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

// A REX prefix (40..4F) at the start, or the usual cld / and rsp stub, means 64 bit code; otherwise 32 bit.
function GuessX64(const ABytes: TBytes): Boolean;
begin
  Result := (Length(ABytes) > 1) and (((ABytes[0] >= $40) and (ABytes[0] <= $4F)) or ((ABytes[0] = $FC) and (ABytes[1] = $48)));
end;

function TfrmNet.PayloadPath(const AIndex: Integer): string;
begin
  Result := '';
  if (FResult <> nil) and (FBlobDir <> '') and (AIndex >= 0) and (AIndex < FResult.Payloads.Count) then
    Result := TPath.Combine(FBlobDir, FResult.Payloads[AIndex].FileName);
end;

procedure TfrmNet.PayloadItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
var
  LKind: string;
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (FResult <> nil) and (AIndex >= 0) and (AIndex < FResult.Payloads.Count) then
  begin
    LKind := FResult.Payloads[AIndex].Kind;
    if (LKind = 'pe') or (LKind = 'shellcode-like') or (LKind = 'script') or (LKind = 'native-code') then
    begin
      AItem.StatusColor := ColorMedium;
      AItem.AccentColor := ColorMedium;
    end;
  end;
end;

procedure TfrmNet.PayloadText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LPayload: TNetPayload;
begin
  if (FResult = nil) or (ARowIndex < 0) or (ARowIndex >= FResult.Payloads.Count) then
    Exit;
  LPayload := FResult.Payloads[ARowIndex];
  case AColumn.Tag of
    0: AText := LPayload.Kind;
    1: AText := FormatFloat('#,##0', LPayload.Size);
    2: AText := FormatFloat('0.00', LPayload.Entropy);
    3: AText := LPayload.StoredAs;
    4: AText := LPayload.Detail;
    5:
      if LPayload.Owner <> '' then
        AText := LPayload.Source + '  (inside ' + LPayload.Owner + ')'
      else
        AText := LPayload.Source;
  end;
end;

procedure TfrmNet.PayloadSelected(Sender: TObject);
begin
  ShowPayload(PayloadList.SelectedIndex);
end;

// The bytes of the selected payload go into the hex editor; code-like payloads open in the disassembly of the likely mode.
procedure TfrmNet.ShowPayload(const AIndex: Integer);
var
  LPath: string;
begin
  SetLength(FPayloadBytes, 0);
  LPath := PayloadPath(AIndex);
  if (LPath <> '') and TFile.Exists(LPath) then
    FPayloadBytes := TFile.ReadAllBytes(LPath);
  SaveBinButton.Enabled := Length(FPayloadBytes) > 0;
  SaveViewButton.Enabled := Length(FPayloadBytes) > 0;
  if (Length(FPayloadBytes) > 0) and (FResult.Payloads[AIndex].Kind = 'shellcode-like') then
  begin
    if GuessX64(FPayloadBytes) then
      ViewCombo.ItemIndex := 2
    else
      ViewCombo.ItemIndex := 1;
  end
  else
    ViewCombo.ItemIndex := 0;
  RenderPayload;
end;

procedure TfrmNet.ViewChanged(Sender: TObject);
begin
  RenderPayload;
end;

procedure TfrmNet.RenderPayload;
var
  LLines: TArray<TDisasmLine>;
  LMessage: string;
begin
  if ViewCombo.ItemIndex <= 0 then
  begin
    PayloadAsm.Visible := False;
    PayloadHex.Visible := True;
    if Length(FPayloadBytes) > 0 then
      PayloadHex.LoadBytes(FPayloadBytes);
  end
  else
  begin
    PayloadHex.Visible := False;
    PayloadAsm.Visible := True;
    LLines := DisassembleBlob(FPayloadBytes, ViewCombo.ItemIndex = 2, 65536, LMessage);
    FBinder.SetCode(LLines, AnnotateDisasm(LLines, nil));
    if LMessage <> '' then
      InfoLabel.Caption := LMessage;
  end;
end;

// A jump or call target is an offset in the payload: the row of that instruction is selected.
procedure TfrmNet.FollowTarget(const ATarget: UInt64);
var
  I: Integer;
begin
  for I := 0 to FBinder.LineCount - 1 do
    if FBinder.LineAt(I).Address = ATarget then
    begin
      PayloadAsm.SelectedIndex := I;
      Exit;
    end;
end;

// Linear disassembly from offset 0 (addresses are offsets in the blob). ALimit bytes at most; AMessage says what went wrong
// or that the blob was cut.
function TfrmNet.DisassembleBlob(const ABytes: TBytes; const AX64: Boolean; const ALimit: Integer;
  out AMessage: string): TArray<TDisasmLine>;
var
  LDisassembler: IDisassembler;
  LArch: TDisasmArch;
  LCode: TBytes;
begin
  SetLength(Result, 0);
  AMessage := '';
  if AX64 then
    LArch := daX64
  else
    LArch := daX86;
  if Length(ABytes) = 0 then
  begin
    AMessage := 'The payload file is not available (it is deleted when the analysis window that made it is closed).';
    Exit;
  end;
  LDisassembler := CreateDisassemblerFor(LArch);
  if LDisassembler = nil then
  begin
    AMessage := 'No disassembler backend is available for ' + ArchName(LArch);
    Exit;
  end;
  LCode := Copy(ABytes, 0, Min(Length(ABytes), ALimit));
  try
    Result := LDisassembler.DisassembleArch(LCode, 0, LArch, ALimit);
  except
    on E: Exception do
      AMessage := 'Cannot disassemble: ' + E.Message;
  end;
  if (AMessage = '') and (Length(ABytes) > ALimit) then
    AMessage := 'Only the first ' + IntToStr(ALimit) + ' bytes are shown here.';
end;

function TfrmNet.BuildDisassembly(const ABytes: TBytes; const AX64: Boolean; const ALimit: Integer): string;
var
  LLines: TArray<TDisasmLine>;
  LMessage: string;
  LBuilder: TStringBuilder;
  I: Integer;
begin
  LLines := DisassembleBlob(ABytes, AX64, ALimit, LMessage);
  LBuilder := TStringBuilder.Create;
  try
    if AX64 then
      LBuilder.AppendLine('; ' + ArchName(daX64) + ', ' + IntToStr(Length(ABytes)) + ' bytes, addresses are offsets in the payload')
    else
      LBuilder.AppendLine('; ' + ArchName(daX86) + ', ' + IntToStr(Length(ABytes)) + ' bytes, addresses are offsets in the payload');
    if LMessage <> '' then
      LBuilder.AppendLine('; ' + LMessage);
    for I := 0 to High(LLines) do
      LBuilder.AppendLine(FormatDisasmLine(LLines[I]));
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

// The bytes as they are in the file the tool wrote: never as .exe or .dll, so nothing starts by a double click.
procedure TfrmNet.SaveBinClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := PayloadList.SelectedIndex;
  if (FResult = nil) or (Length(FPayloadBytes) = 0) or (LRow < 0) or (LRow >= FResult.Payloads.Count) then
    Exit;
  SaveDialog.Filter := 'Binary file (*.bin)|*.bin|All files (*.*)|*.*';
  SaveDialog.DefaultExt := 'bin';
  SaveDialog.FileName := FResult.Payloads[LRow].FileName;
  if not SaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllBytes(SaveDialog.FileName, FPayloadBytes);
    Say('Saved ' + SaveDialog.FileName + '. These are the bytes themselves: handle them as unknown software.', 'success');
  except
    on E: Exception do
      Say('Cannot save: ' + E.Message, 'error');
  end;
end;

// The shown view as a text file: the hex dump (4 MB at most) or the disassembly (1 MB of code at most).
procedure TfrmNet.SaveViewClick(Sender: TObject);
var
  LRow: Integer;
  LText, LSuffix: string;
begin
  LRow := PayloadList.SelectedIndex;
  if (FResult = nil) or (Length(FPayloadBytes) = 0) or (LRow < 0) or (LRow >= FResult.Payloads.Count) then
    Exit;
  if ViewCombo.ItemIndex <= 0 then
  begin
    LText := HexDumpText(FPayloadBytes, Min(Length(FPayloadBytes), 4 shl 20));
    LSuffix := '.hex.txt';
  end
  else
  begin
    LText := BuildDisassembly(FPayloadBytes, ViewCombo.ItemIndex = 2, 1 shl 20);
    LSuffix := '.asm.txt';
  end;
  SaveDialog.Filter := 'Text file (*.txt)|*.txt|All files (*.*)|*.*';
  SaveDialog.DefaultExt := 'txt';
  SaveDialog.FileName := ChangeFileExt(FResult.Payloads[LRow].FileName, '') + LSuffix;
  if not SaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllText(SaveDialog.FileName, LText, TUTF8Encoding.Create(False));
    Say('Saved ' + SaveDialog.FileName, 'success');
  except
    on E: Exception do
      Say('Cannot save: ' + E.Message, 'error');
  end;
end;

// All payloads of the analysis into a folder of the user's choice, as the <sha16>.bin files.
procedure TfrmNet.ExtractClick(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LPayload: TNetPayload;
  LFolder, LSource: string;
  LCount: Integer;
begin
  if (FResult = nil) or (FBlobDir = '') then
    Exit;
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Options := [fdoPickFolders, fdoPathMustExist, fdoForceFileSystem];
    LDialog.Title := 'Folder for the payloads (written as .bin, never as .exe or .dll)';
    if not LDialog.Execute then
      Exit;
    LFolder := LDialog.FileName;
  finally
    LDialog.Free;
  end;
  LCount := 0;
  try
    for LPayload in FResult.Payloads do
    begin
      LSource := TPath.Combine(FBlobDir, LPayload.FileName);
      if TFile.Exists(LSource) then
      begin
        TFile.Copy(LSource, TPath.Combine(LFolder, LPayload.FileName), True);
        Inc(LCount);
      end;
    end;
    Say(Format('%d .bin file(s) saved in %s. They are the bytes themselves: handle them as unknown software.',
      [LCount, LFolder]), 'success');
  except
    on E: Exception do
      Say('Cannot save: ' + E.Message, 'error');
  end;
end;

procedure TfrmNet.JsonClick(Sender: TObject);
begin
  if FResult = nil then
    Exit;
  SaveDialog.Filter := 'JSON file (*.json)|*.json|All files (*.*)|*.*';
  SaveDialog.DefaultExt := 'json';
  SaveDialog.FileName := ChangeFileExt(ExtractFileName(FPath), '') + '.net.json';
  if not SaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllText(SaveDialog.FileName, FResult.Json, TUTF8Encoding.Create(False));
  except
    on E: Exception do
      Say('Cannot save: ' + E.Message, 'error');
  end;
end;

initialization
  GNetLive := TList<TObject>.Create;

finalization
  FreeAndNil(GNetLive);

end.
