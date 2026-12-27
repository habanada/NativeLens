// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit FixtureForm;

interface

uses System.Classes, Vcl.Forms, FixtureFrame;

type
  TProbeForm = class(TForm)
    ProbeFrame: TProbeFrame;
    procedure ProbeButtonClick(Sender: TObject);
  private
    FLastValue: Integer;
  end;

implementation

uses FixtureValue;

{$R *.dfm}

procedure TProbeForm.ProbeButtonClick(Sender: TObject);
begin
  FLastValue := ReadFixtureValue;
end;

end.
