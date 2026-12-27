object frmLogView: TfrmLogView
  Left = 0
  Top = 0
  Caption = 'Log'
  ClientHeight = 640
  ClientWidth = 1000
  Color = clWindow
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poDefaultPosOnly
  OnClose = FormClose
  OnShow = FormShow
  TextHeight = 15
  object LogViewer: TThemedLogViewer
    Left = 0
    Top = 0
    Width = 1000
    Height = 640
    Align = alClient
    StyleMode = stCompact
    ShowDetails = False
  end
end
