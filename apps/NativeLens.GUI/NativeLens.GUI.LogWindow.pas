// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.LogWindow;

// Log viewer in its own window (search, level filter, follow, export, large files);
// opens the activity log of NativeLens and any other text log.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, Vcl.Forms, Vcl.Controls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager, NimbusForms.Controls.LogViewer,
  NativeLens.Layout;

type
  TfrmLogView = class(TThemedModernForm)
    LogViewer: TThemedLogViewer;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  end;

// Opens a log file in a new window; AFollow keeps reading what is appended to it.
function ShowLogWindow(const AFileName: string; const AFollow: Boolean): TfrmLogView;

implementation

uses
  NativeLens.GUI.Commands;


{$R *.dfm}

function ShowLogWindow(const AFileName: string; const AFollow: Boolean): TfrmLogView;
begin
  Result := TfrmLogView.Create(Application);
  try
    Result.LogViewer.LoadFile(AFileName);
    Result.Caption := 'Log - ' + ExtractFileName(AFileName);
    if AFollow then
      Result.LogViewer.StartMonitoring(AFileName, False);
    Result.Show;
  except
    Result.Free;
    raise;
  end;
end;

procedure TfrmLogView.FormShow(Sender: TObject);
begin
  InstallLensCommands(Self);
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Log', [], False);
end;

procedure TfrmLogView.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Log', []);
  Action := caFree;
end;

end.
