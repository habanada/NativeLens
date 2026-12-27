object frmDelphi: TfrmDelphi
  Left = 0
  Top = 0
  Caption = 'Delphi analysis'
  ClientHeight = 640
  ClientWidth = 1100
  Color = clWindow
  Constraints.MinHeight = 360
  Constraints.MinWidth = 760
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poDefaultPosOnly
  OnClose = FormClose
  OnCreate = FormCreate
  OnDestroy = FormDestroy
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 1100
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object ReloadButton: TThemedButton
      Left = 8
      Top = 5
      Width = 120
      Height = 28
      Caption = 'Analyze again'
      TabOrder = 0
    end
    object SaveBinButton: TThemedButton
      Left = 134
      Top = 5
      Width = 230
      Height = 28
      Caption = 'Save selected payload (.bin)...'
      TabOrder = 1
    end
    object SaveYaraButton: TThemedButton
      Left = 370
      Top = 5
      Width = 190
      Height = 28
      Caption = 'Save identity text...'
      TabOrder = 2
    end
    object LiveButton: TThemedButton
      Left = 566
      Top = 5
      Width = 250
      Height = 28
      Caption = 'Read the forms of a running process...'
      TabOrder = 3
    end
  end
  object InfoLabel: TThemedLabel
    Left = 0
    Top = 38
    Width = 1100
    Height = 28
    Align = alTop
    AutoSize = False
    Caption = ''
    Layout = tlCenter
  end
  object DelphiTabs: TThemedTabControl
    Left = 0
    Top = 66
    Width = 1100
    Height = 574
    Align = alClient
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 2
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 28
  end
end
