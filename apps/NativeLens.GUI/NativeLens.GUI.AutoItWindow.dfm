object frmAutoIt: TfrmAutoIt
  Left = 0
  Top = 0
  Caption = 'AutoIt script'
  ClientHeight = 640
  ClientWidth = 1000
  Color = clWindow
  Constraints.MinHeight = 300
  Constraints.MinWidth = 640
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poDefaultPosOnly
  OnClose = FormClose
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 1000
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object CopyButton: TThemedButton
      Left = 8
      Top = 5
      Width = 120
      Height = 28
      Caption = 'Copy all'
      TabOrder = 0
    end
    object CopyChatButton: TThemedButton
      Left = 134
      Top = 5
      Width = 190
      Height = 28
      Caption = 'Copy for an AI chat'
      TabOrder = 1
    end
    object SaveButton: TThemedButton
      Left = 330
      Top = 5
      Width = 150
      Height = 28
      Caption = 'Save as .au3...'
      TabOrder = 2
    end
  end
  object InfoLabel: TThemedLabel
    Left = 0
    Top = 38
    Width = 1000
    Height = 28
    Align = alTop
    AutoSize = False
    Caption = ''
    Layout = tlCenter
  end
  object ScriptBox: TThemedTextBox
    Left = 0
    Top = 66
    Width = 1000
    Height = 574
    StyleMode = stCompact
    Align = alClient
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -12
    Font.Name = 'Consolas'
    Font.Style = []
    InnerPadding.Left = 6
    InnerPadding.Top = 5
    InnerPadding.Right = 6
    InnerPadding.Bottom = 5
    Multiline = True
    ReadOnly = True
    ScrollBars = ssBoth
    TabOrder = 2
  end
end
