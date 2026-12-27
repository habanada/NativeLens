unit NativeLens.GUI.RestoreShim;

{$B-}

interface

uses System.SysUtils, System.Classes, Vcl.Forms, Vcl.Controls, Vcl.StdCtrls, Vcl.ComCtrls,
  Vcl.ExtCtrls, NativeLens.Restore;

function ShowRestoreShim(AOwner: TComponent; ASession: TRestoreSession; out AExportedPath: string): Boolean;

implementation

uses System.JSON, System.IOUtils, System.Math, Vcl.Dialogs, NativeLens.Restore.Pe, NativeLens.Restore.Shim,
  NativeLens.Restore.ShimProfiles, NativeLens.Shim.Rules, NativeLens.PeImportEdit;

type
  TfrmRestoreShim = class(TForm)
  private
    FSession: TRestoreSession;
    FChanged: Boolean;
    FAnalysisOverview: string;
    FRuntimeBrowse: TButton;
    FShimClose: TButton;
    FExportedPath: string;
    FPages: TPageControl;
    FImports: TListBox;
    FAnalysis, FConfig, FPreview, FDiagnostics, FProfileJson, FProfileStatus: TMemo;
    FProfileId, FProfileDescription: TEdit;
    FProfileEnforced: TCheckBox;
    FDiagApi, FDiagRule: TEdit;
    FDiagStatus: TComboBox;
    FRuleList: TListBox;
    FId, FSource, FTarget, FPriority, FRuntime, FOutput, FSourcePort, FTargetPort: TEdit;
    FGroup, FMode, FFallback, FProtocol: TComboBox;
    FEnabled: TCheckBox;
    function Tab(const AName: string): TTabSheet;
    function Button(AParent: TWinControl; const ACaption: string; X, Y, W: Integer; AClick: TNotifyEvent): TButton;
    function Input(AParent: TWinControl; const ACaption: string; X, Y, W: Integer): TEdit;
    function Combo(AParent: TWinControl; const ACaption: string; X, Y, W: Integer; const AItems: array of string): TComboBox;
    procedure Build;
    procedure RefreshAnalysis;
    procedure LoadStagedShim;
    procedure CheckStagedRules;
    procedure LayoutTabs(Sender: TObject);
    procedure RefreshRules;
    procedure RefreshDiagnostics;
    procedure ImportSelected(Sender: TObject);
    procedure RuleSelected(Sender: TObject);
    procedure GroupChanged(Sender: TObject);
    procedure BrowseRuntime(Sender: TObject);
    procedure ImportRules(Sender: TObject);
    procedure ExportRules(Sender: TObject);
    procedure SaveRule(Sender: TObject);
    procedure DeleteRule(Sender: TObject);
    procedure ValidateRules(Sender: TObject);
    procedure PreviewClick(Sender: TObject);
    procedure StageClick(Sender: TObject);
    procedure DeployClick(Sender: TObject);
    procedure DiagnosticsClick(Sender: TObject);
    procedure ProfileCreateClick(Sender: TObject);
    procedure ProfileOpenClick(Sender: TObject);
    procedure ProfileSaveClick(Sender: TObject);
    procedure ProfileDuplicateClick(Sender: TObject);
    procedure ProfileBindRuntimeClick(Sender: TObject);
    procedure ProfileUpdateClick(Sender: TObject);
    procedure ProfileCheckClick(Sender: TObject);
    procedure ProfileDiffClick(Sender: TObject);
    procedure ProfileSync;
    procedure ProfileStatus;
    procedure CloseClick(Sender: TObject);
    procedure Execute(const AWork: TProc);
    function RuleObject: TJSONObject;
    function ParseRules: TJSONObject;
    procedure ChangeRule(ADelete: Boolean);
    function SelectedStep: TRestoreStep;
  public
    constructor CreateDialog(AOwner: TComponent; ASession: TRestoreSession);
  end;

function ShowRestoreShim(AOwner: TComponent; ASession: TRestoreSession; out AExportedPath: string): Boolean;
var F: TfrmRestoreShim;
begin
  F := TfrmRestoreShim.CreateDialog(AOwner, ASession);
  try
    F.ShowModal;
    AExportedPath := F.FExportedPath;
    Result := F.FChanged;
  finally F.Free; end;
end;

constructor TfrmRestoreShim.CreateDialog(AOwner: TComponent; ASession: TRestoreSession);
begin
  inherited CreateNew(AOwner);
  FSession := ASession;
  Caption := 'NativeLens Restore - Compatibility Shim';
  Width := 1000;
  Height := 750;
  Position := poScreenCenter;
  BorderStyle := bsSizeable;
  Constraints.MinWidth := 820;
  Constraints.MinHeight := 620;
  Build;
  FConfig.Text := '{"schema":"nativelens.shim/1","diagnostics":{"logPaths":false},"rules":[]}';
  LoadStagedShim;
  FOutput.Text := ChangeFileExt(FSession.Source, '') + '.shim-package';
  FProfileId.Text := 'legacy.' + Copy(FSession.SourceHash,1,16);
  RefreshRules;
  RefreshAnalysis;
  RefreshDiagnostics;
end;

function TfrmRestoreShim.Tab(const AName: string): TTabSheet;
begin
  Result := TTabSheet.Create(FPages);
  Result.PageControl := FPages;
  Result.Caption := AName;
end;

function TfrmRestoreShim.Button(AParent: TWinControl; const ACaption: string; X, Y, W: Integer; AClick: TNotifyEvent): TButton;
begin
  Result := TButton.Create(Self);
  Result.Parent := AParent;
  Result.Caption := ACaption;
  Result.SetBounds(X,Y,W,29);
  Result.OnClick := AClick;
end;

function TfrmRestoreShim.Input(AParent: TWinControl; const ACaption: string; X, Y, W: Integer): TEdit;
var L: TLabel;
begin
  L := TLabel.Create(Self);
  L.Parent := AParent;
  L.Caption := ACaption;
  L.Left := X;
  L.Top := Y;
  Result := TEdit.Create(Self);
  Result.Parent := AParent;
  Result.SetBounds(X,Y+17,W,23);
end;

function TfrmRestoreShim.Combo(AParent: TWinControl; const ACaption: string; X, Y, W: Integer;
  const AItems: array of string): TComboBox;
var L: TLabel; S: string;
begin
  L := TLabel.Create(Self);
  L.Parent := AParent;
  L.Caption := ACaption;
  L.Left := X;
  L.Top := Y;
  Result := TComboBox.Create(Self);
  Result.Parent := AParent;
  Result.Style := csDropDownList;
  Result.SetBounds(X,Y+17,W,23);
  for S in AItems do Result.Items.Add(S);
  Result.ItemIndex := 0;
end;

procedure TfrmRestoreShim.Build;
var Footer: TPanel; P, Head: TTabSheet; L: TLabel;
begin
  Footer := TPanel.Create(Self);
  Footer.Parent := Self;
  Footer.Align := alBottom;
  Footer.Height := 50;
  Footer.BevelOuter := bvNone;
  FShimClose := Button(Footer,'Close',12,10,120,CloseClick);
  FShimClose.Cancel := True;
  L := TLabel.Create(Self);
  L.Parent := Footer;
  L.Left := 150; L.Top := 17;
  L.Caption := 'Preview and staging use the existing Restore session. No program is started.';
  L.AutoSize := False;
  L.Width := ClientWidth - 166;
  L.Height := 35;
  L.WordWrap := True;
  L.Anchors := [akLeft,akTop,akRight];
  FPages := TPageControl.Create(Self);
  FPages.Parent := Self;
  FPages.Align := alClient;
  Head := Tab('API overview');
  FImports := TListBox.Create(Self);
  FImports.Parent := Head;
  FImports.Align := alClient;
  FImports.OnClick := ImportSelected;
  FAnalysis := TMemo.Create(Self);
  FAnalysis.Parent := Head;
  FAnalysis.Align := alBottom;
  FAnalysis.Height := 230;
  FAnalysis.ScrollBars := ssBoth;
  FAnalysis.WordWrap := False;
  FAnalysis.ReadOnly := True;

  P := Tab('Rule editor');
  FRuleList := TListBox.Create(Self);
  FRuleList.Parent := P;
  FRuleList.SetBounds(12,12,270,300);
  FRuleList.Anchors := [akLeft,akTop];
  FRuleList.OnClick := RuleSelected;
  FId := Input(P,'Rule ID',295,12,260);
  FGroup := Combo(P,'Group',568,12,130,['file','registry','network']);
  FGroup.OnChange := GroupChanged;
  FPriority := Input(P,'Priority',713,12,90);
  FPriority.Text := '100';
  FSource := Input(P,'Source: path, registry key or host',295,62,590);
  FSource.Anchors := [akLeft,akTop,akRight];
  FTarget := Input(P,'Target: path, registry key or host',295,112,590);
  FTarget.Anchors := [akLeft,akTop,akRight];
  FMode := Combo(P,'Mode',295,162,165,['observe','redirect','disabled']);
  FFallback := Combo(P,'Failure fallback',478,162,165,['deny','original']);
  FEnabled := TCheckBox.Create(Self);
  FEnabled.Parent := P;
  FEnabled.SetBounds(680,183,120,23);
  FEnabled.Caption := 'Enabled';
  FEnabled.Checked := True;
  FProtocol := Combo(P,'Network API group',295,210,165,['winsock','winhttp','wininet']);
  FSourcePort := Input(P,'Source port (0 = DNS only)',478,210,148);
  FTargetPort := Input(P,'Target port (0 = DNS only)',643,210,148);
  FSourcePort.Text := '0';
  FTargetPort.Text := '0';
  Button(P,'Add / replace rule',295,271,230,SaveRule);
  Button(P,'Remove rule',537,271,150,DeleteRule);
  Button(P,'Validate',700,271,115,ValidateRules);
  Button(P,'Open JSON...',12,357,135,ImportRules);
  Button(P,'Save JSON...',155,357,145,ExportRules);
  FConfig := TMemo.Create(Self);
  FConfig.Parent := P;
  FConfig.Align := alBottom;
  FConfig.Height := 210;
  GroupChanged(Self);
  FConfig.ScrollBars := ssBoth;
  FConfig.WordWrap := False;

  P := Tab('Preview / Staging');
  FRuntime := Input(P,'Path to the matching x86/x64 NativeLensShim.dll (real exporting DLL)',12,12,730);
  FRuntime.Anchors := [akLeft,akTop,akRight];
  FRuntimeBrowse := Button(P,'Choose DLL...',760,29,150,BrowseRuntime);
  FRuntimeBrowse.Anchors := [akTop,akRight];
  Button(P,'Preview',12,72,160,PreviewClick);
  Button(P,'Stage shim step',184,72,165,StageClick);
  FPreview := TMemo.Create(Self);
  FPreview.Parent := P;
  FPreview.Align := alBottom;
  FPreview.Height := 430;
  FPreview.ReadOnly := True;
  FPreview.ScrollBars := ssBoth;
  FPreview.WordWrap := False;
  FPreview.Lines.Text := 'Create the rules, choose the matching NativeLensShim.dll and press Preview. Every import that a rule covers is redirected on its own.';

  P := Tab('Deployment');
  FOutput := Input(P,'New output folder (must not exist yet)',12,12,830);
  FOutput.Anchors := [akLeft,akTop,akRight];
  Button(P,'Export complete package',12,80,265,DeployClick);
  L := TLabel.Create(Self);
  L.Parent := P;
  L.Left := 12; L.Top := 130; L.AutoSize := True;
  L.Caption := 'Output: modified EXE, NativeLensShim.dll with file/registry/network adapters, JSON, Original/ and manifest.';
  L := TLabel.Create(Self);
  L.Parent := P;
  L.Left := 12; L.Top := 157; L.AutoSize := True;
  L.Caption := 'No DLL registration, no system file changes, no automatic start.';

  P := Tab('Diagnostics');
  Button(P,'Reload logs (offline)',12,12,240,DiagnosticsClick);
  FDiagApi := Input(P,'API filter (optional)',12,51,260);
  FDiagRule := Input(P,'Rule ID filter (optional)',285,51,260);
  FDiagStatus := Combo(P,'Result/mode',558,51,165,['all','success','error','observe','redirect','blocked']);
  FDiagnostics := TMemo.Create(Self);
  FDiagnostics.Parent := P;
  FDiagnostics.Align := alBottom;
  FDiagnostics.Height := 500;
  FDiagnostics.ScrollBars := ssBoth;
  FDiagnostics.WordWrap := False;
  FDiagnostics.ReadOnly := True;

  P := Tab('Profile');
  FProfileId := Input(P,'Profile ID',12,12,270);
  FProfileDescription := Input(P,'Description',295,12,580);
  FProfileDescription.Anchors := [akLeft,akTop,akRight];
  FProfileEnforced := TCheckBox.Create(Self);
  FProfileEnforced.Parent := P;
  FProfileEnforced.SetBounds(12,65,620,23);
  FProfileEnforced.Caption := 'Enforce profile binding on preview, staging and export';
  Button(P,'Create from original',12,105,185,ProfileCreateClick);
  Button(P,'Open profile...',209,105,140,ProfileOpenClick);
  Button(P,'Save profile...',361,105,150,ProfileSaveClick);
  Button(P,'Duplicate',523,105,120,ProfileDuplicateClick);
  Button(P,'Apply changes',12,144,195,ProfileUpdateClick);
  Button(P,'Check profile',219,144,130,ProfileCheckClick);
  Button(P,'Compare with file...',361,144,200,ProfileDiffClick);
  Button(P,'Bind DLL hash',575,144,155,ProfileBindRuntimeClick);
  FProfileStatus := TMemo.Create(Self);
  FProfileStatus.Parent := P;
  FProfileStatus.Align := alBottom;
  FProfileStatus.Height := 120;
  FProfileStatus.ReadOnly := True;
  FProfileStatus.ScrollBars := ssBoth;
  FProfileStatus.WordWrap := False;
  FProfileStatus.Text := 'Profile is optional. Binds to the original hash, architecture and supported static imports.';
  FProfileJson := TMemo.Create(Self);
  FProfileJson.Parent := P;
  FProfileJson.Align := alBottom;
  FProfileJson.Height := 240;
  FProfileJson.ScrollBars := ssBoth;
  FProfileJson.WordWrap := False;
  FPages.OnResize := LayoutTabs;
  LayoutTabs(Self);
end;

procedure TfrmRestoreShim.LayoutTabs(Sender: TObject);
begin
  FConfig.Height := Max(100, Min(210, FConfig.Parent.ClientHeight - 405));
  FPreview.Height := Max(110, Min(430, FPreview.Parent.ClientHeight - 125));
  FDiagnostics.Height := Max(140, Min(500, FDiagnostics.Parent.ClientHeight - 115));
  FProfileStatus.Height := Max(75, Min(120, FProfileStatus.Parent.ClientHeight div 5));
  FProfileJson.Height := Max(100, Min(240, FProfileJson.Parent.ClientHeight - 194 - FProfileStatus.Height));
end;

procedure TfrmRestoreShim.LoadStagedShim;
var S: TRestoreStep;
begin
  for S in FSession.Steps do
    if S.Kind = 'shim' then
    begin
      FConfig.Text := TEncoding.UTF8.GetString(S.Data);
      FRuntime.Text := S.ShimRuntimePath;
      Break;
    end;
end;

procedure TfrmRestoreShim.CheckStagedRules;
var S: TRestoreStep; Current, Staged: TJSONObject; V: TJSONValue; Found: Boolean;
begin
  Current := ParseRules;
  try
    Found := False;
    for S in FSession.Steps do
      if S.Kind = 'shim' then
      begin
        Found := True;
        V := TJSONObject.ParseJSONValue(TEncoding.UTF8.GetString(S.Data));
        if not (V is TJSONObject) then
        begin
          V.Free;
          raise ERestore.Create('Staged shim rules are invalid');
        end;
        Staged := TJSONObject(V);
        try
          if (Current.ToJSON <> Staged.ToJSON) or
            not SameText(ExpandFileName(Trim(FRuntime.Text)), S.ShimRuntimePath) then
            raise ERestore.Create('Shim rules or runtime differ from the staged step. Stage the matching configuration before export.');
        finally Staged.Free; end;
        Break;
      end;
    if not Found then raise ERestore.Create('Stage a compatibility shim before package export');
  finally Current.Free; end;
end;

procedure TfrmRestoreShim.Execute(const AWork: TProc);
begin
  try AWork(); except on E: Exception do MessageDlg(E.Message,mtError,[mbOK],0); end;
end;

procedure TfrmRestoreShim.RefreshAnalysis;
var Pe: TRestorePe; I, Total: Integer; G, Reason, Line: string; Ok: Boolean; Covered: TArray<TShimTarget>;
begin
  FImports.Items.BeginUpdate;
  try
    FImports.Items.Clear;
    Pe := TRestorePe.Create(FSession.WorkingImage);
    try
      FAnalysis.Lines.Clear;
      FAnalysis.Lines.Add('Architecture: ' + FSession.Machine);
      if Pe.HasDelay then FAnalysis.Lines.Add('Delay-load imports by name are covered (entry "All imports covered by the rules"); delay imports by ordinal are not.');
      if Pe.HasBound then FAnalysis.Lines.Add('WARNING: Bound imports cannot be redirected safely.');
      if Pe.HasSignature then FAnalysis.Lines.Add('WARNING: The existing signature becomes invalid after PE changes.');
      FAnalysis.Lines.Add('Dynamically loaded APIs and API sets are outside this analysis.');
      FAnalysis.Lines.Add('Network: WinSock name lookups and exact IP and port targets; WinHTTP and WinINet only a port change for the same host.');
      FAnalysis.Lines.Add('TLS certificates, HTTP host and SNI are not modified; socket paths outside the import shim remain unknown.');
      FAnalysis.Lines.Add('Each selected import is redirected on its own; the other imports of the same library stay unchanged.');
      FImports.Items.Add('All imports covered by the rules (recommended)');
      for I := 0 to High(Pe.Imports) do
      begin
        Ok := ShimInspectDescriptor(Pe,I,G,Reason);
        Covered := ShimCandidates(Pe,I);
        Total := Length(Covered);
        if Ok then Line := Format('%d of %d imports can be taken over (%s)',[Total,Length(Pe.Imports[I].Functions),G])
        else Line := 'not available: '+Reason;
        FImports.Items.Add(Format('#%d  %s  - %s', [I,Pe.Imports[I].Dll,Line]));
      end;
      FImports.ItemIndex := 0;
    finally Pe.Free; end;
  finally FImports.Items.EndUpdate; end;
  FAnalysisOverview := FAnalysis.Lines.Text;
end;

procedure TfrmRestoreShim.ImportSelected(Sender: TObject);
var Imports: TArray<TImportEntry>; I: Integer;
begin
  Imports := FSession.Imports;
  I := FImports.ItemIndex - 1;
  FAnalysis.Lines.Text := FAnalysisOverview;
  if (I < 0) or (I >= Length(Imports)) then Exit;
  FAnalysis.Lines.Add('Import #' + IntToStr(I) + ': ' + Imports[I].Dll);
  FAnalysis.Lines.Add(string.Join(', ',Imports[I].Functions));
end;

function TfrmRestoreShim.ParseRules: TJSONObject;
var V: TJSONValue;
begin
  V := TJSONObject.ParseJSONValue(FConfig.Text);
  if not (V is TJSONObject) then
  begin V.Free; raise ERestore.Create('Rule file must be a JSON object'); end;
  Result := TJSONObject(V);
  if not (Result.GetValue('rules') is TJSONArray) then
  begin Result.Free; raise ERestore.Create('Rule file contains no rules list'); end;
end;

procedure TfrmRestoreShim.RefreshRules;
var O: TJSONObject; A: TJSONArray; I: Integer; V: TJSONObject;
begin
  O := ParseRules;
  try
    A := TJSONArray(O.GetValue('rules'));
    FRuleList.Items.Clear;
    for I := 0 to A.Count - 1 do
    begin
      if not (A.Items[I] is TJSONObject) then raise ERestore.Create('Invalid rule');
      V := TJSONObject(A.Items[I]);
      FRuleList.Items.Add(V.GetValue('id').Value + '  [' + V.GetValue('group').Value + ', ' + V.GetValue('mode').Value + ']');
    end;
  finally O.Free; end;
end;

procedure TfrmRestoreShim.GroupChanged(Sender: TObject);
var IsNetwork: Boolean;
begin
  IsNetwork := FGroup.Text = 'network';
  FProtocol.Enabled := IsNetwork;
  FSourcePort.Enabled := IsNetwork;
  FTargetPort.Enabled := IsNetwork;
end;

procedure TfrmRestoreShim.RuleSelected(Sender: TObject);
var O, Item: TJSONObject; A: TJSONArray; I: Integer; IsNetwork: Boolean;
begin
  I := FRuleList.ItemIndex;
  if I < 0 then Exit;
  O := ParseRules;
  try
    A := TJSONArray(O.GetValue('rules'));
    if I >= A.Count then Exit;
    Item := TJSONObject(A.Items[I]);
    FId.Text := Item.GetValue('id').Value;
    IsNetwork := Item.GetValue('group').Value = 'network';
    if IsNetwork then
    begin
      FSource.Text := Item.GetValue('sourceHost').Value;
      FTarget.Text := Item.GetValue('targetHost').Value;
      FSourcePort.Text := Item.GetValue('sourcePort').Value;
      FTargetPort.Text := Item.GetValue('targetPort').Value;
      FProtocol.ItemIndex := FProtocol.Items.IndexOf(Item.GetValue('protocol').Value);
    end
    else
    begin
      FSource.Text := Item.GetValue('source').Value;
      FTarget.Text := Item.GetValue('target').Value;
      FSourcePort.Text := '0';
      FTargetPort.Text := '0';
    end;
    FPriority.Text := Item.GetValue('priority').Value;
    FGroup.ItemIndex := FGroup.Items.IndexOf(Item.GetValue('group').Value);
    FMode.ItemIndex := FMode.Items.IndexOf(Item.GetValue('mode').Value);
    FFallback.ItemIndex := FFallback.Items.IndexOf(Item.GetValue('fallback').Value);
    FEnabled.Checked := SameText(Item.GetValue('enabled').Value,'true');
    GroupChanged(Self);
  finally O.Free; end;
end;

function TfrmRestoreShim.RuleObject: TJSONObject;
var N, P, Q: Integer;
begin
  if not TryStrToInt(FPriority.Text,N) then raise ERestore.Create('Priority must be an integer');
  if (FGroup.ItemIndex < 0) or (FMode.ItemIndex < 0) or (FFallback.ItemIndex < 0) then
    raise ERestore.Create('Rule options incomplete');
  Result := TJSONObject.Create;
  Result.AddPair('id',Trim(FId.Text));
  Result.AddPair('enabled',TJSONBool.Create(FEnabled.Checked));
  Result.AddPair('group',FGroup.Text);
  if FGroup.Text = 'network' then
  begin
    if not TryStrToInt(FSourcePort.Text,P) or not TryStrToInt(FTargetPort.Text,Q) or
       (P < 0) or (P > 65535) or (Q < 0) or (Q > 65535) then
      raise ERestore.Create('Network ports must be between 0 and 65535');
    Result.AddPair('sourceHost',Trim(FSource.Text));
    Result.AddPair('sourcePort',TJSONNumber.Create(P));
    Result.AddPair('targetHost',Trim(FTarget.Text));
    Result.AddPair('targetPort',TJSONNumber.Create(Q));
    Result.AddPair('protocol',FProtocol.Text);
  end
  else
  begin
    Result.AddPair('source',Trim(FSource.Text));
    Result.AddPair('target',Trim(FTarget.Text));
  end;
  Result.AddPair('mode',FMode.Text);
  Result.AddPair('priority',TJSONNumber.Create(N));
  Result.AddPair('fallback',FFallback.Text);
end;

procedure TfrmRestoreShim.ChangeRule(ADelete: Boolean);
var O, Item: TJSONObject; Old, NewList: TJSONArray; Pair: TJSONPair; I, Selected: Integer;
    Rules: TShimRules; Text: string;
begin
  O := ParseRules;
  try
    Old := TJSONArray(O.GetValue('rules'));
    Selected := FRuleList.ItemIndex;
    if ADelete and (Selected < 0) then raise ERestore.Create('Select a rule');
    Item := nil;
    if Selected >= Old.Count then raise ERestore.Create('Invalid rule selection');
    if not ADelete then Item := RuleObject;
    NewList := TJSONArray.Create;
    try
      for I := 0 to Old.Count - 1 do
      begin
        if I = Selected then
        begin
          if not ADelete then NewList.AddElement(Item);
        end
        else NewList.AddElement(TJSONObject.ParseJSONValue(Old.Items[I].ToJSON));
      end;
      if not ADelete and (Selected < 0) then NewList.AddElement(Item);
      if not ADelete and (FGroup.Text = 'network') and
         (O.GetValue('schema') <> nil) and (O.GetValue('schema').Value = 'nativelens.shim/1') then
      begin
        Pair := O.RemovePair('schema');
        Pair.Free;
        O.AddPair('schema', 'nativelens.shim/2');
      end;
      Pair := O.RemovePair('rules');
      Pair.Free;
      O.AddPair('rules', NewList);
      NewList := nil;
      Text := O.ToJSON;
      Rules := TShimRules.Create;
      try Rules.LoadText(Text); finally Rules.Free; end;
      FConfig.Text := Text;
      RefreshRules;
      FRuleList.ItemIndex := -1;
    GroupChanged(Self);
    finally NewList.Free; end;
  finally O.Free; end;
end;

procedure TfrmRestoreShim.SaveRule(Sender: TObject);
begin Execute(procedure begin ChangeRule(False); end); end;

procedure TfrmRestoreShim.DeleteRule(Sender: TObject);
begin Execute(procedure begin ChangeRule(True); end); end;

procedure TfrmRestoreShim.ValidateRules(Sender: TObject);
begin
  Execute(procedure
  begin
    ShimValidateRules(TEncoding.UTF8.GetBytes(FConfig.Text),'');
    RefreshRules;
    MessageDlg('Rules validated successfully. No import change was made.',mtInformation,[mbOK],0);
  end);
end;

procedure TfrmRestoreShim.ImportRules(Sender: TObject);
var D: TOpenDialog; B: TBytes;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Filter := 'Shim JSON (*.json)|*.json';
    if not D.Execute then Exit;
    Execute(procedure
    begin
      B := ReadRestoreFile(D.FileName,ShimMaxRulesBytes);
      ShimValidateRules(B,'');
      FConfig.Text := TEncoding.UTF8.GetString(B);
      RefreshRules;
    end);
  finally D.Free; end;
end;

procedure TfrmRestoreShim.ExportRules(Sender: TObject);
var D: TSaveDialog;
begin
  D := TSaveDialog.Create(Self);
  try
    D.Filter := 'Shim JSON (*.json)|*.json';
    D.FileName := ShimRulesName;
    if not D.Execute then Exit;
    Execute(procedure
    begin
      ShimValidateRules(TEncoding.UTF8.GetBytes(FConfig.Text),'');
      WriteRestoreNew(D.FileName,TEncoding.UTF8.GetBytes(FConfig.Text));
    end);
  finally D.Free; end;
end;

procedure TfrmRestoreShim.BrowseRuntime(Sender: TObject);
var D: TOpenDialog;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Filter := 'Shim-DLL (NativeLensShim.dll)|NativeLensShim.dll|DLL (*.dll)|*.dll';
    if D.Execute then FRuntime.Text := D.FileName;
  finally D.Free; end;
end;

function TfrmRestoreShim.SelectedStep: TRestoreStep;
var RulesText: string;
begin
  RulesText := FConfig.Text;
  if FProfileEnforced.Checked then
  begin
    ProfileSync;
    RulesText := ShimProfileRules(FProfileJson.Text,ReadRestoreFile(FSession.Source),ExtractFileName(FSession.Source));
    ShimProfileRequireRuntime(FProfileJson.Text,Trim(FRuntime.Text));
  end;
  // item 0 = whole program; the others restrict the shim to the imports of one library
  Result := FSession.MakeShimStep(FImports.ItemIndex - 1,Trim(FRuntime.Text),RulesText);
end;

procedure TfrmRestoreShim.PreviewClick(Sender: TObject);
var S: TRestoreStep; O: TJSONObject;
begin
  Execute(procedure
  begin
    S := SelectedStep;
    O := FSession.PreviewStep(S);
    try FPreview.Text := O.ToJSON; finally O.Free; end;
    FPages.ActivePageIndex := 2;
  end);
end;

procedure TfrmRestoreShim.StageClick(Sender: TObject);
var S: TRestoreStep; O: TJSONObject;
begin
  Execute(procedure
  begin
    S := SelectedStep;
    O := FSession.PreviewStep(S);
    try FPreview.Text := O.ToJSON; finally O.Free; end;
    if MessageDlg('Stage the reviewed imports as a compatibility shim? No application is started.',
      mtConfirmation,[mbYes,mbNo],0) <> mrYes then Exit;
    FSession.StageStep(S);
    FChanged := True;
    RefreshAnalysis;
    FPages.ActivePageIndex := 2;
    MessageDlg('The shim step is staged in the existing Restore session. Undo/redo and plan saving are available.',mtInformation,[mbOK],0);
  end);
end;

procedure TfrmRestoreShim.DeployClick(Sender: TObject);
begin
  Execute(procedure
  begin
    CheckStagedRules;
    if FProfileEnforced.Checked then
    begin
      ProfileSync;
      FSession.ExportShimPackage(Trim(FOutput.Text),FProfileJson.Text);
    end
    else FSession.ExportShimPackage(Trim(FOutput.Text));
    FExportedPath := Trim(FOutput.Text);
    FChanged := True;
    MessageDlg('Complete package created: ' + Trim(FOutput.Text),mtInformation,[mbOK],0);
  end);
end;

procedure TfrmRestoreShim.RefreshDiagnostics;
var O: TJSONObject; A: TJSONArray; I: Integer;
begin
  O := FSession.ShimDiagnosticsJsonFiltered(Trim(FDiagApi.Text),Trim(FDiagRule.Text),FDiagStatus.Text,200);
  try
    FDiagnostics.Lines.Clear;
    FDiagnostics.Lines.Add('Existing shim log files only; no execution and no attaching to processes.');
    FDiagnostics.Lines.Add('Only calls that go through the shim import path can be observed.');
    FDiagnostics.Lines.Add('Matches: ' + O.GetValue('count').Value + ', scanned logs: ' + O.GetValue('scannedFiles').Value +
      ', skipped entries/files: ' + O.GetValue('skippedEntriesOrFiles').Value);
    A := TJSONArray(O.GetValue('events'));
    for I := 0 to A.Count - 1 do FDiagnostics.Lines.Add(A.Items[I].ToJSON);
  finally O.Free; end;
end;

procedure TfrmRestoreShim.DiagnosticsClick(Sender: TObject);
begin Execute(procedure begin RefreshDiagnostics; end); end;

procedure TfrmRestoreShim.ProfileStatus;
var O: TJSONObject;
begin
  if Trim(FProfileJson.Text) = '' then
  begin
    FProfileStatus.Text := 'No profile created or imported yet.';
    Exit;
  end;
  O := ShimProfileValidate(FProfileJson.Text,ReadRestoreFile(FSession.Source),ExtractFileName(FSession.Source));
  try FProfileStatus.Text := O.ToJSON; finally O.Free; end;
end;

procedure TfrmRestoreShim.ProfileSync;
begin
  if Trim(FProfileJson.Text) = '' then raise ERestore.Create('Profile is missing');
  FProfileJson.Text := ShimProfileUpdate(FProfileJson.Text,Trim(FProfileId.Text),
    Trim(FProfileDescription.Text),FConfig.Text);
  ProfileStatus;
end;

procedure TfrmRestoreShim.ProfileCreateClick(Sender: TObject);
begin
  Execute(procedure
  begin
    FProfileJson.Text := ShimProfileCreate(ReadRestoreFile(FSession.Source),ExtractFileName(FSession.Source),
      Trim(FProfileId.Text),Trim(FProfileDescription.Text),FConfig.Text);
    FProfileEnforced.Checked := True;
    ProfileStatus;
  end);
end;

procedure TfrmRestoreShim.ProfileOpenClick(Sender: TObject);
var D: TOpenDialog; O: TJSONObject; Text: string;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Filter := 'NativeLens Profile (*.json)|*.json';
    if not D.Execute then Exit;
    Execute(procedure
    begin
      Text := TEncoding.UTF8.GetString(ReadRestoreFile(D.FileName,ShimProfileMaxBytes));
      O := ShimProfileValidate(Text,ReadRestoreFile(FSession.Source),ExtractFileName(FSession.Source));
      try
        FProfileStatus.Text := O.ToJSON;
        FProfileEnforced.Checked := SameText(O.GetValue('compatible').Value,'true');
      finally O.Free; end;
      FProfileJson.Text := Text;
      O := TJSONObject(TJSONObject.ParseJSONValue(Text));
      try
        FProfileId.Text := O.GetValue('id').Value;
        FProfileDescription.Text := O.GetValue('description').Value;
        if FProfileEnforced.Checked then
        begin
          FConfig.Text := TJSONObject(O.GetValue('rules')).ToJSON;
          RefreshRules;
        end;
      finally O.Free; end;
    end);
  finally D.Free; end;
end;

procedure TfrmRestoreShim.ProfileSaveClick(Sender: TObject);
var D: TSaveDialog;
begin
  D := TSaveDialog.Create(Self);
  try
    D.Filter := 'NativeLens Profile (*.json)|*.json';
    D.FileName := ShimProfileFileName;
    if not D.Execute then Exit;
    Execute(procedure
    begin
      ProfileSync;
      WriteRestoreNew(D.FileName,TEncoding.UTF8.GetBytes(FProfileJson.Text));
    end);
  finally D.Free; end;
end;

procedure TfrmRestoreShim.ProfileDuplicateClick(Sender: TObject);
var Id: string;
begin
  Id := Trim(FProfileId.Text) + '.copy';
  if not InputQuery('Duplicate profile','New profile ID:',Id) then Exit;
  Execute(procedure
  begin
    FProfileJson.Text := ShimProfileDuplicate(FProfileJson.Text,Trim(Id));
    FProfileId.Text := Trim(Id);
    FProfileEnforced.Checked := True;
    ProfileStatus;
  end);
end;

procedure TfrmRestoreShim.ProfileBindRuntimeClick(Sender: TObject);
begin
  Execute(procedure
  begin
    ProfileSync;
    FProfileJson.Text := ShimProfileBindRuntime(FProfileJson.Text,Trim(FRuntime.Text));
    FProfileEnforced.Checked := True;
    ProfileStatus;
  end);
end;

procedure TfrmRestoreShim.ProfileUpdateClick(Sender: TObject);
begin Execute(procedure begin ProfileSync; end); end;

procedure TfrmRestoreShim.ProfileCheckClick(Sender: TObject);
begin Execute(procedure begin ProfileStatus; end); end;

procedure TfrmRestoreShim.ProfileDiffClick(Sender: TObject);
var D: TOpenDialog; O: TJSONObject;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Filter := 'NativeLens Profile (*.json)|*.json';
    if not D.Execute then Exit;
    Execute(procedure
    begin
      O := ShimProfileDiff(FProfileJson.Text,TEncoding.UTF8.GetString(ReadRestoreFile(D.FileName,ShimProfileMaxBytes)));
      try FProfileStatus.Text := O.ToJSON; finally O.Free; end;
    end);
  finally D.Free; end;
end;

procedure TfrmRestoreShim.CloseClick(Sender: TObject);
begin ModalResult := mrOk; end;

end.
