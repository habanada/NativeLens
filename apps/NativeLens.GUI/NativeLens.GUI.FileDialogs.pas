// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.FileDialogs;

// The Open and Save dialogs of NativeLens: the Windows "Common Item Dialog" (IFileDialog), the dialog that Visual Studio and the Explorer show, with the navigation pane,
// the address bar with the path as buttons, the search box and the preview. TOpenDialog / TSaveDialog of the VCL fall back to the old dialog (the one with "Save in:" and the
// strip of places) in some cases (see the conditions in Vcl.Dialogs); these classes ask for the new one directly. They keep the properties of TOpenDialog / TSaveDialog (Title, Filter,
// FilterIndex, FileName, Files, DefaultExt, InitialDir, Options, Execute), so that a call only changes the name of the class.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, Vcl.Dialogs;

type
  TLensFileDialog = class(TComponent)
  private
    FTitle: string;
    FFilter: string;
    FFilterIndex: Integer;
    FFileName: string;
    FInitialDir: string;
    FDefaultExt: string;
    FOptions: TOpenOptions;
    FFiles: TStringList;
  protected
    FSaving: Boolean;
    FFolders: Boolean;
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
    function Execute: Boolean; overload;
    function Execute(AParent: HWND): Boolean; overload;
    // all chosen files (one with a single choice)
    property Files: TStringList read FFiles;
  published
    property DefaultExt: string read FDefaultExt write FDefaultExt;
    property FileName: string read FFileName write FFileName;
    property Filter: string read FFilter write FFilter;
    property FilterIndex: Integer read FFilterIndex write FFilterIndex default 1;
    property InitialDir: string read FInitialDir write FInitialDir;
    property Options: TOpenOptions read FOptions write FOptions default [ofHideReadOnly, ofEnableSizing];
    property Title: string read FTitle write FTitle;
  end;

  TLensOpenDialog = class(TLensFileDialog)
  public
    constructor Create(AOwner: TComponent); override;
  end;

  TLensSaveDialog = class(TLensFileDialog)
  public
    constructor Create(AOwner: TComponent); override;
  end;

  // picks a folder (FileName is the folder); InitialDir or FileName say where it opens
  TLensFolderDialog = class(TLensFileDialog)
  public
    constructor Create(AOwner: TComponent); override;
  end;

implementation

uses
  System.StrUtils, Vcl.Forms;

var
  GLastFolder: string;

constructor TLensFileDialog.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FFiles := TStringList.Create;
  FFilterIndex := 1;
  FOptions := [ofHideReadOnly, ofEnableSizing];
end;

destructor TLensFileDialog.Destroy;
begin
  FFiles.Free;
  inherited Destroy;
end;

function TLensFileDialog.Execute: Boolean;
begin
  // Owned by the window that is in front: without an owner Windows puts the dialog beside the windows of the program, and when it closes the window that asked
  // goes behind the others (found when testing Save as).
  Result := Execute(Application.ActiveFormHandle);
end;

function TLensFileDialog.Execute(AParent: HWND): Boolean;
var
  LDialog: TCustomFileDialog;
  LParts: TArray<string>;
  LType: TFileTypeItem;
  I: Integer;
  LOptions: TFileDialogOptions;
begin
  if FSaving then
    LDialog := TFileSaveDialog.Create(nil)
  else
    LDialog := TFileOpenDialog.Create(nil);
  try
    LDialog.Title := FTitle;
    LParts := FFilter.Split(['|']);
    for I := 0 to Length(LParts) div 2 - 1 do
    begin
      LType := LDialog.FileTypes.Add;
      LType.DisplayName := LParts[I * 2];
      LType.FileMask := LParts[I * 2 + 1];
    end;
    if LDialog.FileTypes.Count > 0 then
      LDialog.FileTypeIndex := FFilterIndex;
    if FDefaultExt <> '' then
      LDialog.DefaultExtension := FDefaultExt;
    // where it opens: the folder that is asked for, else the folder of the file name, else the folder of the last choice (Windows would choose Documents)
    if (FInitialDir <> '') and DirectoryExists(FInitialDir) then
      LDialog.DefaultFolder := FInitialDir
    else if FFolders and (FFileName <> '') and DirectoryExists(FFileName) then
      LDialog.DefaultFolder := FFileName
    else if (FFileName <> '') and DirectoryExists(ExtractFilePath(FFileName)) then
      LDialog.DefaultFolder := ExtractFilePath(FFileName)
    else if (GLastFolder <> '') and DirectoryExists(GLastFolder) then
      LDialog.DefaultFolder := GLastFolder;
    if not FFolders then
      LDialog.FileName := ExtractFileName(FFileName);
    LOptions := [fdoForceFileSystem];
    if FFolders then Include(LOptions, fdoPickFolders);
    if ofOverwritePrompt in FOptions then Include(LOptions, fdoOverWritePrompt);
    if ofFileMustExist in FOptions then Include(LOptions, fdoFileMustExist);
    if ofPathMustExist in FOptions then Include(LOptions, fdoPathMustExist);
    if ofAllowMultiSelect in FOptions then Include(LOptions, fdoAllowMultiSelect);
    LDialog.Options := LOptions;
    if AParent = 0 then
      AParent := Application.ActiveFormHandle;
    Result := LDialog.Execute(AParent);
    // back to the window that asked
    if AParent <> 0 then
      SetForegroundWindow(AParent);
    FFiles.Clear;
    if Result then
    begin
      FFileName := LDialog.FileName;
      if FFolders then
        GLastFolder := IncludeTrailingPathDelimiter(FFileName)
      else
        GLastFolder := ExtractFilePath(FFileName);
      FFilterIndex := LDialog.FileTypeIndex;
      if LDialog is TFileOpenDialog then
        FFiles.Assign(TFileOpenDialog(LDialog).Files)
      else
        FFiles.Add(LDialog.FileName);
      if FFiles.Count = 0 then
        FFiles.Add(FFileName);
    end;
  finally
    LDialog.Free;
  end;
end;

constructor TLensOpenDialog.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FSaving := False;
end;

constructor TLensSaveDialog.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FSaving := True;
end;

constructor TLensFolderDialog.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FSaving := False;
  FFolders := True;
end;

initialization
  RegisterClasses([TLensOpenDialog, TLensSaveDialog, TLensFolderDialog]);

end.
