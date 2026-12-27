// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.AppLog;

// The log of the programs (NativeLens.Log) for the user interface: the exceptions that nobody handles in the windows are written to the log, then shown as before.

interface

// Opens the log, installs the filter for crashes and the handler of the application; call it right after Application.Initialize
procedure InstallAppLogging(const AProgram: string);

implementation

uses
  System.SysUtils, Vcl.Forms, NativeLens.Log;

type
  TLogSink = class
  public
    procedure Handle(Sender: TObject; E: Exception);
  end;

var
  GSink: TLogSink;

procedure TLogSink.Handle(Sender: TObject; E: Exception);
begin
  LogException('unhandled exception in the user interface', E);
  Application.ShowException(E);
end;

procedure InstallAppLogging(const AProgram: string);
begin
  LogStart(AProgram);
  InstallCrashFilter;
  GSink := TLogSink.Create;
  Application.OnException := GSink.Handle;
end;

initialization

finalization
  LogStop;
  FreeAndNil(GSink);

end.
