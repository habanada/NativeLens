// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.PeInsights;

// "Insights" tab of the PE window: one list with a view selector. Views:
// Capabilities, Strings (classified, with XOR and stack strings), Timeline,
// Hashes (incl. similarity hashes), Functions and References (who points at an address).
// The quick views are computed when selected; strings and functions run on a
// worker thread that owns copies of the bytes, so the window can change files meanwhile.

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, Vcl.Graphics, Vcl.ComCtrls,
  NimbusForms.Controls.VirtualList, NimbusForms.Controls.ComboBox, NimbusForms.Controls.ThemedLabel,
  NativeLens.Jobs, NativeLens.PeTree, NativeLens.PeStringIntel, NativeLens.PeXrefs, NativeLens.TransformSolve;

type
  // Called when a row is activated: a file offset and/or an RVA to show (-1 when the row has none).
  TInsightGoto = reference to procedure(const AOffset: Int64; const ARva: Int64);
  // The model of the file that is shown now (nil when none); asked on every refresh, never stored.
  TInsightModel = reference to function: TPeModel;

  TInsightRow = record
    Cells: array[0..3] of string;
    // 0 normal, 1 notable, 2 suspicious
    Level: Integer;
    Offset: Int64;
    Rva: Int64;
  end;

  // what the Decoding view shows for one block: the block and the hits of the search
  TDecodeResult = record
    Name: string;
    Offset: Int64;
    Size: Integer;
    Hits: TSolveHits;
    Stats: TSolveStats;
  end;
  TDecodeResults = TArray<TDecodeResult>;

  TInsightsView = class
  private
    FList: TThemedVirtualList;
    FCombo: TThemedComboBox;
    FInfo: TThemedLabel;
    FSheet: TTabSheet;
    FGoto: TInsightGoto;
    FModelProvider: TInsightModel;
    FDirty: Boolean;
    FAlive: IAliveFlag;
    FGeneration: Integer;
    FRows: TArray<TInsightRow>;
    // results of the worker (nil/empty until done)
    FStrings: TStringIntel;
    FStringsDone, FStringsBusy: Boolean;
    FXrefs: TPeXrefs;
    FXrefsDone, FXrefsBusy: Boolean;
    FXrefsMessage: string;
    FReferenceTarget: Int64;
    FDecode: TDecodeResults;
    FDecodeDone, FDecodeBusy: Boolean;
    procedure GetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure GetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure Activate(Sender: TObject; AIndex: Integer);
    procedure ViewChanged(Sender: TObject);
    procedure Reset;
    function Model: TPeModel;
    procedure ShowRows(const ARows: TArray<TInsightRow>; const AInfo: string);
    procedure ShowCapabilities;
    procedure ShowStrings;
    procedure ShowTimeline;
    procedure ShowHashes;
    procedure ShowFunctions;
    procedure ShowReferences;
    procedure ShowPackaging;
    procedure ShowDecoding;
    procedure StartDecode;
    procedure StartStrings;
    procedure StartXrefs;
    procedure JobDone(const AKind: Integer; const AGeneration: Integer; const AStrings: TStringIntel;
      const AXrefs: TPeXrefs; const ADecode: TDecodeResults; const AMessage: string);
  public
    constructor Create(const AList: TThemedVirtualList; const ACombo: TThemedComboBox;
      const AInfo: TThemedLabel; const ASheet: TTabSheet; const AModel: TInsightModel; const AGoto: TInsightGoto);
    destructor Destroy; override;
    // The shown file changed: drop every result; the list is rebuilt when the tab is shown.
    procedure Invalidate;
    // Call when the tab is about to be shown.
    procedure Shown;
    // Switches to the references view for an RVA (builds the reference index first when needed).
    procedure ShowReferencesTo(const ARva: UInt64);
    procedure Refresh;
  end;

implementation

uses
  System.Hash, System.Math, System.StrUtils, System.SyncObjs, NimbusForms.Theming.Types,
  NativeLens.SolveBlocks, NativeLens.SolveParallel, NativeLens.EncodedBlobs, NativeLens.PeCapabilities, NativeLens.PeFuzzy, NativeLens.PeTimeline, NativeLens.PeCarve, NativeLens.PeInstallers;

const
  ViewCapabilities = 0;
  ViewStrings = 1;
  ViewTimeline = 2;
  ViewHashes = 3;
  ViewFunctions = 4;
  ViewReferences = 5;
  ViewPackaging = 6;
  ViewDecoding = 7;
  JobStrings = 1;
  JobXrefs = 2;
  JobDecode = 3;
  MaxStringRows = 4000;
  FuzzyLimit = 64 * 1024 * 1024;
  ColorSuspicious = TColor($0000A5FF);
  ColorNotable = TColor($0000D7FF);

type
  // Runs the slow analyses off the UI thread on private copies of the data.
  TInsightJob = class(TThread)
  private
    FOwner: TInsightsView;
    FAlive: IAliveFlag;
    FGeneration: Integer;
    FKind: Integer;
    FBytes: TBytes;
    FMapped: Boolean;
    FStrings: TStringIntel;
    FXrefs: TPeXrefs;
    FDecode: TDecodeResults;
    FMessage: string;
    FCancelled: Integer;
    procedure Done(Sender: TObject);
    function Stopped: Boolean;
  protected
    procedure Execute; override;
  public
    constructor Create(const AOwner: TInsightsView; const AAlive: IAliveFlag; const AGeneration: Integer;
      const AKind: Integer; const ABytes: TBytes; const AMapped: Boolean);
    destructor Destroy; override;
  end;

constructor TInsightJob.Create(const AOwner: TInsightsView; const AAlive: IAliveFlag; const AGeneration: Integer;
  const AKind: Integer; const ABytes: TBytes; const AMapped: Boolean);
begin
  inherited Create(True);
  FreeOnTerminate := True;
  FOwner := AOwner;
  FAlive := AAlive;
  FGeneration := AGeneration;
  FKind := AKind;
  FBytes := ABytes;
  FMapped := AMapped;
  OnTerminate := Done;
end;

destructor TInsightJob.Destroy;
begin
  // ownership of the xref index passes to the view in Done; free it only when it was not taken
  FXrefs.Free;
  inherited;
end;

function TInsightJob.Stopped: Boolean;
begin
  Result := (not FAlive.IsAlive) or (FOwner.FGeneration <> FGeneration);
end;

procedure TInsightJob.Execute;
var
  LModel: TPeModel;
  LMessage: string;
  LBlocks: TSolveBlocks;
  LOptions: TSolveOptions;
  I, LProcesses: Integer;
begin
  try
    if FKind = JobDecode then
    begin
      // the resources and the overlay, each tried with the methods and the keys of the file; one processor stays free for the window
      LBlocks := ReadSolveBlocks(FBytes, 32, 8 * 1024 * 1024);
      AddBlobBlocks(FBytes, True, 40, LBlocks);
      SetLength(FDecode, Length(LBlocks));
      LOptions := DefaultSolveOptions;
      LOptions.Threads := Max(2, SolveProcessorCount - 1);
      LOptions.Cancel := Stopped;
      for I := 0 to High(LBlocks) do
      begin
        if Stopped then
          Break;
        FDecode[I].Name := LBlocks[I].Name;
        FDecode[I].Offset := LBlocks[I].Offset;
        FDecode[I].Size := Length(LBlocks[I].Data);
        FDecode[I].Hits := SolveDataParallel(LBlocks[I].Data, FBytes, LOptions, FDecode[I].Stats, LProcesses);
      end;
    end
    else if FKind = JobStrings then
      FStrings := AnalyzeStrings(FBytes)
    else
    begin
      LModel := ParsePeModel(FBytes, FMapped, '');
      try
        FXrefs := TPeXrefs.Create;
        FXrefs.Build(LModel, function: Boolean
          begin
            Result := (not FAlive.IsAlive) or (FOwner.FGeneration <> FGeneration);
          end, LMessage);
        FMessage := LMessage;
      finally
        LModel.Free;
      end;
    end;
  except
    on E: Exception do
      FMessage := E.Message;
  end;
end;

procedure TInsightJob.Done(Sender: TObject);
var
  LXrefs: TPeXrefs;
begin
  // runs on the UI thread
  if FAlive.IsAlive and (FOwner <> nil) then
  begin
    LXrefs := FXrefs;
    FXrefs := nil;
    FOwner.JobDone(FKind, FGeneration, FStrings, LXrefs, FDecode, FMessage);
  end;
end;

{ TInsightsView }

constructor TInsightsView.Create(const AList: TThemedVirtualList; const ACombo: TThemedComboBox;
  const AInfo: TThemedLabel; const ASheet: TTabSheet; const AModel: TInsightModel; const AGoto: TInsightGoto);
begin
  inherited Create;
  FModelProvider := AModel;
  FDirty := True;
  FList := AList;
  FCombo := ACombo;
  FInfo := AInfo;
  FSheet := ASheet;
  FGoto := AGoto;
  FAlive := TAliveFlag.Create;
  FReferenceTarget := -1;
  FList.OnGetItem := GetItem;
  FList.OnGetCellText := GetCellText;
  FList.OnItemActivate := Activate;
  FCombo.Items.Clear;
  FCombo.Items.Add('Capabilities');
  FCombo.Items.Add('Strings');
  FCombo.Items.Add('Timeline');
  FCombo.Items.Add('Hashes');
  FCombo.Items.Add('Functions');
  FCombo.Items.Add('References');
  FCombo.Items.Add('Packaging');
  FCombo.Items.Add('Decoding');
  FCombo.ItemIndex := ViewCapabilities;
  FCombo.OnChange := ViewChanged;
end;

destructor TInsightsView.Destroy;
begin
  FAlive.Clear;
  FXrefs.Free;
  inherited;
end;

procedure TInsightsView.Reset;
begin
  Inc(FGeneration);
  FStrings := nil;
  FStringsDone := False;
  FStringsBusy := False;
  FreeAndNil(FXrefs);
  FXrefsDone := False;
  FXrefsBusy := False;
  FXrefsMessage := '';
  FDecode := nil;
  FDecodeDone := False;
  FDecodeBusy := False;
  FReferenceTarget := -1;
  FRows := nil;
end;

procedure TInsightsView.Invalidate;
begin
  Reset;
  FDirty := True;
  FList.ItemCount := 0;
  FList.RefreshData;
  FSheet.Caption := 'Insights';
  FInfo.Caption := '';
end;

procedure TInsightsView.Shown;
begin
  if FDirty then
    Refresh;
end;

function TInsightsView.Model: TPeModel;
begin
  Result := nil;
  if Assigned(FModelProvider) then
    Result := FModelProvider();
end;

procedure TInsightsView.Refresh;
begin
  FDirty := False;
  if (Model = nil) or not Model.Valid then
  begin
    ShowRows(nil, 'Open a valid PE file first');
    Exit;
  end;
  case FCombo.ItemIndex of
    ViewCapabilities: ShowCapabilities;
    ViewStrings: ShowStrings;
    ViewTimeline: ShowTimeline;
    ViewHashes: ShowHashes;
    ViewFunctions: ShowFunctions;
    ViewReferences: ShowReferences;
    ViewPackaging: ShowPackaging;
    ViewDecoding: ShowDecoding;
  end;
end;

procedure TInsightsView.ViewChanged(Sender: TObject);
begin
  Refresh;
end;

procedure TInsightsView.ShowRows(const ARows: TArray<TInsightRow>; const AInfo: string);
begin
  FRows := ARows;
  FList.ItemCount := Length(FRows);
  FList.RefreshData;
  FInfo.Caption := AInfo;
end;

function EmptyRow: TInsightRow;
begin
  Result := Default(TInsightRow);
  Result.Offset := -1;
  Result.Rva := -1;
end;

// How the file is packaged and which files are inside it (installers, bundles, archives, embedded PE files).
procedure TInsightsView.ShowPackaging;
var
  LInstallers: TArray<TInstallerHit>;
  LItems: TArray<TCarveItem>;
  LRows: TArray<TInsightRow>;
  I, LCount: Integer;
begin
  LInstallers := FindInstallers(Model);
  LItems := FindEmbedded(Model.Bytes, 1);
  SetLength(LRows, Length(LInstallers) + Length(LItems));
  LCount := 0;
  for I := 0 to High(LInstallers) do
  begin
    LRows[LCount] := EmptyRow;
    LRows[LCount].Cells[0] := 'packaging';
    LRows[LCount].Cells[1] := Trim(LInstallers[I].Name + ' ' + LInstallers[I].Version);
    LRows[LCount].Cells[2] := LInstallers[I].Evidence + IfThen(LInstallers[I].Weak, ' (weak: the text is common)', '');
    LRows[LCount].Cells[3] := Format('offset 0x%x', [LInstallers[I].Offset]);
    LRows[LCount].Level := IfThen(LInstallers[I].Weak, 0, 1);
    LRows[LCount].Offset := LInstallers[I].Offset;
    Inc(LCount);
  end;
  for I := 0 to High(LItems) do
  begin
    LRows[LCount] := EmptyRow;
    LRows[LCount].Cells[0] := 'embedded';
    LRows[LCount].Cells[1] := CarveKindName(LItems[I].Kind);
    LRows[LCount].Cells[2] := LItems[I].Info + IfThen(LItems[I].Truncated, ' (cut off by the end of the file)', '');
    LRows[LCount].Cells[3] := Format('offset 0x%x, %s', [LItems[I].Offset,
      IfThen(LItems[I].Size > 0, IntToStr(LItems[I].Size) + ' bytes', 'size unknown')]);
    // a program inside a program is the one that deserves a look
    LRows[LCount].Level := IfThen(LItems[I].Kind = ckPe, 2, 1);
    LRows[LCount].Offset := LItems[I].Offset;
    Inc(LCount);
  end;
  ShowRows(LRows, Format('%d packaging hint(s), %d embedded file(s). Double-click shows the bytes; the tree menu saves them as data files.',
    [Length(LInstallers), Length(LItems)]));
end;

procedure TInsightsView.ShowCapabilities;
var
  LHits: TCapabilityHits;
  LRows: TArray<TInsightRow>;
  I, LSuspicious: Integer;
begin
  LHits := FindModelCapabilities(Model);
  SetLength(LRows, Length(LHits));
  LSuspicious := 0;
  for I := 0 to High(LHits) do
  begin
    LRows[I] := EmptyRow;
    LRows[I].Cells[0] := LHits[I].Category;
    LRows[I].Cells[1] := LHits[I].Name;
    LRows[I].Cells[2] := LHits[I].Evidence;
    LRows[I].Cells[3] := LHits[I].Note;
    LRows[I].Level := LHits[I].Level;
    if LHits[I].Level >= 2 then
      Inc(LSuspicious);
  end;
  if Length(LHits) = 0 then
    ShowRows(LRows, 'No capability rule matched the imports and strings of this file')
  else
    ShowRows(LRows, Format('%d capability hint(s), %d suspicious in combination. Hints from imports and strings, ' +
      'not a verdict: legitimate programs use the same functions.', [Length(LHits), LSuspicious]));
end;

procedure TInsightsView.StartStrings;
var
  LJob: TInsightJob;
begin
  if FStringsBusy then
    Exit;
  FStringsBusy := True;
  LJob := TInsightJob.Create(Self, FAlive, FGeneration, JobStrings, Copy(Model.Bytes), Model.Mapped);
  LJob.Start;
end;

procedure TInsightsView.StartDecode;
var
  LJob: TInsightJob;
begin
  if FDecodeBusy then
    Exit;
  FDecodeBusy := True;
  LJob := TInsightJob.Create(Self, FAlive, FGeneration, JobDecode, Copy(Model.Bytes), Model.Mapped);
  LJob.Start;
end;

// The resources and the overlay tried with every method of the transformation chain and with the texts of the file as keys (see the step decrypt-data).
procedure TInsightsView.ShowDecoding;
var
  LRows: TArray<TInsightRow>;
  I, J, LHits: Integer;
  LRow: TInsightRow;
begin
  if not FDecodeDone then
  begin
    StartDecode;
    ShowRows(nil, 'Trying the resources and the overlay with all methods and the texts of the file as keys (several processors)...');
    Exit;
  end;
  LHits := 0;
  for I := 0 to High(FDecode) do
  begin
    if Length(FDecode[I].Hits) = 0 then
    begin
      LRow := EmptyRow;
      LRow.Cells[0] := FDecode[I].Name;
      LRow.Cells[1] := 'nothing decoded';
      LRow.Cells[2] := Format('%d keys, %d tries', [FDecode[I].Stats.Keys, FDecode[I].Stats.Tries]);
      LRow.Cells[3] := Format('%d bytes at 0x%x', [FDecode[I].Size, FDecode[I].Offset]);
      LRow.Offset := FDecode[I].Offset;
      SetLength(LRows, Length(LRows) + 1);
      LRows[High(LRows)] := LRow;
    end;
    for J := 0 to High(FDecode[I].Hits) do
    begin
      LRow := EmptyRow;
      LRow.Cells[0] := FDecode[I].Name;
      LRow.Cells[1] := Format('%s, %.0f%% readable', [FDecode[I].Hits[J].Kind, FDecode[I].Hits[J].Score * 100]);
      LRow.Cells[2] := FDecode[I].Hits[J].Method + IfThen(FDecode[I].Hits[J].KeyText <> '', ', key ' + FDecode[I].Hits[J].KeyText, '');
      LRow.Cells[3] := FDecode[I].Hits[J].Chain;
      LRow.Level := IfThen(J = 0, 2, 1);
      LRow.Offset := FDecode[I].Offset;
      SetLength(LRows, Length(LRows) + 1);
      LRows[High(LRows)] := LRow;
      Inc(LHits);
    end;
  end;
  ShowRows(LRows, Format('%d block(s) read, %d result(s). The chain can be pasted into the transformation dialog of the hex window. ' +
    'Double-click shows the bytes of the block. A result is data that reads as text or as a known file; for short data it can be a coincidence.',
    [Length(FDecode), LHits]));
end;

procedure TInsightsView.StartXrefs;
var
  LJob: TInsightJob;
begin
  if FXrefsBusy then
    Exit;
  FXrefsBusy := True;
  LJob := TInsightJob.Create(Self, FAlive, FGeneration, JobXrefs, Copy(Model.Bytes), Model.Mapped);
  LJob.Start;
end;

procedure TInsightsView.JobDone(const AKind: Integer; const AGeneration: Integer; const AStrings: TStringIntel;
  const AXrefs: TPeXrefs; const ADecode: TDecodeResults; const AMessage: string);
begin
  if AGeneration <> FGeneration then
  begin
    AXrefs.Free;
    Exit;
  end;
  if AKind = JobDecode then
  begin
    FDecode := ADecode;
    FDecodeDone := True;
    FDecodeBusy := False;
  end
  else if AKind = JobStrings then
  begin
    FStrings := AStrings;
    FStringsDone := True;
    FStringsBusy := False;
  end
  else
  begin
    FXrefs.Free;
    FXrefs := AXrefs;
    FXrefsMessage := AMessage;
    FXrefsDone := True;
    FXrefsBusy := False;
  end;
  Refresh;
end;

procedure TInsightsView.ShowStrings;
var
  LRows: TArray<TInsightRow>;
  I, LCount, LHidden: Integer;
  LDetail: string;
begin
  if not FStringsDone then
  begin
    StartStrings;
    ShowRows(nil, 'Analysing the strings (including XOR encoded text and stack strings)...');
    Exit;
  end;
  SetLength(LRows, 0);
  LCount := 0;
  LHidden := 0;
  for I := 0 to High(FStrings) do
  begin
    if (FStrings[I].Source in [ssXor, ssStack]) then
      Inc(LHidden);
    // plain strings without a class are not listed here (the Strings tab has them)
    if (FStrings[I].Kind = skPlain) and (FStrings[I].Source in [ssPlain, ssUtf16]) then
      Continue;
    if LCount >= MaxStringRows then
      Break;
    SetLength(LRows, LCount + 1);
    LRows[LCount] := EmptyRow;
    LRows[LCount].Cells[0] := KindName(FStrings[I].Kind);
    LRows[LCount].Cells[1] := FStrings[I].Text;
    LDetail := SourceName(FStrings[I].Source);
    if FStrings[I].Source = ssXor then
      LDetail := LDetail + ' key 0x' + IntToHex(FStrings[I].Key, 2);
    if FStrings[I].Note <> '' then
      LDetail := LDetail + ' - ' + FStrings[I].Note;
    LRows[LCount].Cells[2] := LDetail;
    LRows[LCount].Cells[3] := '0x' + IntToHex(FStrings[I].Offset, 8);
    LRows[LCount].Offset := FStrings[I].Offset;
    if FStrings[I].Score >= 70 then
      LRows[LCount].Level := 2
    else if (FStrings[I].Score >= 45) or (FStrings[I].Source in [ssXor, ssStack]) then
      LRows[LCount].Level := 1;
    Inc(LCount);
  end;
  ShowRows(LRows, Format('%d classified string(s), %d hidden (XOR / stack); best first.', [LCount, LHidden]));
end;

procedure TInsightsView.ShowTimeline;
var
  LTimeline: TTimeline;
  LRows: TArray<TInsightRow>;
  I, LIndex: Integer;
begin
  LTimeline := BuildTimeline(Model);
  SetLength(LRows, Length(LTimeline.Findings) + Length(LTimeline.Entries));
  LIndex := 0;
  for I := 0 to High(LTimeline.Findings) do
  begin
    LRows[LIndex] := EmptyRow;
    if LTimeline.Findings[I].Level >= 2 then
      LRows[LIndex].Cells[0] := 'contradiction'
    else
      LRows[LIndex].Cells[0] := 'note';
    LRows[LIndex].Cells[1] := LTimeline.Findings[I].Text;
    LRows[LIndex].Level := LTimeline.Findings[I].Level;
    Inc(LIndex);
  end;
  for I := 0 to High(LTimeline.Entries) do
  begin
    LRows[LIndex] := EmptyRow;
    if LTimeline.Entries[I].Known then
      LRows[LIndex].Cells[0] := FormatDateTime('yyyy-mm-dd hh:nn:ss', LTimeline.Entries[I].Utc)
    else
      LRows[LIndex].Cells[0] := '-';
    LRows[LIndex].Cells[1] := LTimeline.Entries[I].Source;
    LRows[LIndex].Cells[2] := LTimeline.Entries[I].Note;
    // file system times have no raw value
    if not LTimeline.Entries[I].Source.StartsWith('File ') then
      LRows[LIndex].Cells[3] := '0x' + IntToHex(LTimeline.Entries[I].Raw, 8);
    Inc(LIndex);
  end;
  ShowRows(LRows, Format('%d time stamp(s), %d note(s). All times UTC.', [Length(LTimeline.Entries),
    Length(LTimeline.Findings)]));
end;

procedure TInsightsView.ShowHashes;
var
  LRows: TArray<TInsightRow>;
  LSha256: THashSHA2;
  LSha1: THashSHA1;
  LMd5: THashMD5;
  LText: string;
  I: Integer;
  LModel: TPeModel;

  procedure Add(const AKind, AName, AValue: string);
  begin
    SetLength(LRows, Length(LRows) + 1);
    LRows[High(LRows)] := EmptyRow;
    LRows[High(LRows)].Cells[0] := AKind;
    LRows[High(LRows)].Cells[1] := AName;
    LRows[High(LRows)].Cells[2] := AValue;
  end;

begin
  LModel := Model;
  SetLength(LRows, 0);
  if Length(LModel.Bytes) > 0 then
  begin
    LSha256 := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
    LSha256.Update(LModel.Bytes, Length(LModel.Bytes));
    LSha1 := THashSHA1.Create;
    LSha1.Update(LModel.Bytes, Length(LModel.Bytes));
    LMd5 := THashMD5.Create;
    LMd5.Update(LModel.Bytes, Length(LModel.Bytes));
    Add('file', 'SHA-256', LSha256.HashAsString);
    Add('file', 'SHA-1', LSha1.HashAsString);
    Add('file', 'MD5', LMd5.HashAsString);
  end;
  if LModel.ImpHash <> '' then
    Add('imports', 'imphash', LModel.ImpHash);
  if LModel.NetTypeRefHash <> '' then
    Add('.NET', 'type reference hash', LModel.NetTypeRefHash);
  if LModel.NetMvid <> '' then
    Add('.NET', 'module version id', LModel.NetMvid);
  if LModel.NetTypeLibId <> '' then
    Add('.NET', 'type library id', LModel.NetTypeLibId);
  LText := ExportHash(LModel);
  if LText <> '' then
    Add('exports', 'export hash', LText);
  if Length(LModel.Bytes) <= FuzzyLimit then
  begin
    Add('similarity', 'fuzzy hash (ssdeep scheme) of the file', FuzzyHash(LModel.Bytes));
    for I := 0 to High(LModel.Sections) do
      if LModel.Mapped then
        Add('similarity', 'fuzzy ' + LModel.Sections[I].Name,
          FuzzyHash(LModel.Bytes, LModel.Sections[I].VirtualAddress, LModel.Sections[I].VirtualSize))
      else
        Add('similarity', 'fuzzy ' + LModel.Sections[I].Name,
          FuzzyHash(LModel.Bytes, LModel.Sections[I].RawPointer, LModel.Sections[I].RawSize));
  end
  else
    Add('similarity', 'fuzzy hash', '(file too large)');
  ShowRows(LRows, 'The fuzzy hashes stay similar when a file changes a little: compare two of them with a ' +
    'tool that reads the ssdeep format. Empty section hashes mean no file data.');
end;

procedure TInsightsView.ShowFunctions;
var
  LRows: TArray<TInsightRow>;
  I: Integer;
  LFunction: TPeFunction;
begin
  if not FXrefsDone then
  begin
    StartXrefs;
    ShowRows(nil, 'Disassembling the code to find functions and references...');
    Exit;
  end;
  if (FXrefs = nil) or not FXrefs.Built then
  begin
    ShowRows(nil, 'No function list: ' + IfThen(FXrefsMessage <> '', FXrefsMessage, 'the code could not be analysed'));
    Exit;
  end;
  SetLength(LRows, Length(FXrefs.Functions));
  for I := 0 to High(LRows) do
  begin
    LFunction := FXrefs.Functions[I];
    LRows[I] := EmptyRow;
    LRows[I].Cells[0] := '0x' + IntToHex(LFunction.Rva, 8);
    LRows[I].Cells[1] := IfThen(LFunction.Name <> '', LFunction.Name, 'sub_' + IntToHex(LFunction.Rva, 8));
    LRows[I].Cells[2] := LFunction.Source;
    LRows[I].Cells[3] := IfThen(LFunction.CallerCount > 0, IntToStr(LFunction.CallerCount) + ' caller(s)', '');
    LRows[I].Rva := Int64(LFunction.Rva);
  end;
  ShowRows(LRows, Format('%d function(s), %d reference(s). %s Double click disassembles, the Disassembly menu ' +
    'finds references to an instruction.', [Length(LRows), Length(FXrefs.References),
    IfThen(FXrefsMessage <> '', FXrefsMessage + '.', 'Sources: entry point, exports, exception table, call targets.')]));
end;

procedure TInsightsView.ShowReferences;
var
  LRows: TArray<TInsightRow>;
  LRefs: TArray<TXref>;
  LFunction: TPeFunction;
  I: Integer;
begin
  if FReferenceTarget < 0 then
  begin
    ShowRows(nil, 'Select an instruction in the Disassembly tab and choose "Find references to this address"');
    Exit;
  end;
  if not FXrefsDone then
  begin
    StartXrefs;
    ShowRows(nil, 'Disassembling the code to find references...');
    Exit;
  end;
  if (FXrefs = nil) or not FXrefs.Built then
  begin
    ShowRows(nil, 'No references: ' + IfThen(FXrefsMessage <> '', FXrefsMessage, 'the code could not be analysed'));
    Exit;
  end;
  LRefs := FXrefs.ReferencesTo(UInt64(FReferenceTarget));
  SetLength(LRows, Length(LRefs));
  for I := 0 to High(LRefs) do
  begin
    LRows[I] := EmptyRow;
    LRows[I].Cells[0] := '0x' + IntToHex(LRefs[I].FromRva, 8);
    LRows[I].Cells[1] := XrefKindName(LRefs[I].Kind);
    LRows[I].Cells[2] := LRefs[I].Text;
    if FXrefs.FunctionAt(LRefs[I].FromRva, LFunction) then
      LRows[I].Cells[3] := IfThen(LFunction.Name <> '', LFunction.Name, 'sub_' + IntToHex(LFunction.Rva, 8));
    LRows[I].Rva := Int64(LRefs[I].FromRva);
  end;
  ShowRows(LRows, Format('%d reference(s) to 0x%s', [Length(LRows), IntToHex(FReferenceTarget, 8)]));
end;

procedure TInsightsView.ShowReferencesTo(const ARva: UInt64);
begin
  FReferenceTarget := Int64(ARva);
  FCombo.ItemIndex := ViewReferences;
  if FSheet.PageControl <> nil then
  begin
    FSheet.PageControl.ActivePage := FSheet;
    FSheet.PageControl.Invalidate;
  end;
  Refresh;
end;

procedure TInsightsView.GetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FRows)) then
    case FRows[AIndex].Level of
      2:
        begin
          AItem.StatusColor := ColorSuspicious;
          AItem.AccentColor := ColorSuspicious;
        end;
      1:
        begin
          AItem.StatusColor := ColorNotable;
          AItem.AccentColor := ColorNotable;
        end;
    end;
end;

procedure TInsightsView.GetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FRows)) then
    Exit;
  if (AColumn.Tag >= 0) and (AColumn.Tag <= 3) then
    AText := FRows[ARowIndex].Cells[AColumn.Tag];
end;

procedure TInsightsView.Activate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= Length(FRows)) or not Assigned(FGoto) then
    Exit;
  if (FRows[AIndex].Offset >= 0) or (FRows[AIndex].Rva >= 0) then
    FGoto(FRows[AIndex].Offset, FRows[AIndex].Rva);
end;

end.
