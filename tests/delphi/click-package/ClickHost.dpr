// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ClickHost;

uses Vcl.Forms, FixtureForm in 'FixtureForm.pas', FixtureFrame in 'FixtureFrame.pas';

var
  Probe: TProbeForm;
begin
  Application.Initialize;
  Application.CreateForm(TProbeForm, Probe);
  Application.Run;
end.
