object frmAnalysis: TfrmAnalysis
  Left = 0
  Top = 0
  Caption = 'Analysis explorer'
  ClientHeight = 700
  ClientWidth = 1120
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
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 1120
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object RefreshButton: TThemedButton
      Left = 8
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Refresh'
      TabOrder = 0
    end
    object FolderButton: TThemedButton
      Left = 94
      Top = 5
      Width = 110
      Height = 28
      Caption = 'Open folder...'
      TabOrder = 1
    end
    object ExplorerButton: TThemedButton
      Left = 210
      Top = 5
      Width = 120
      Height = 28
      Caption = 'Show in Explorer'
      TabOrder = 2
    end
    object PeButton: TThemedButton
      Left = 336
      Top = 5
      Width = 120
      Height = 28
      Caption = 'Open as PE file'
      TabOrder = 3
    end
    object ClaudeButton: TThemedButton
      Left = 520
      Top = 5
      Width = 110
      Height = 28
      Caption = 'Ask Claude'
      TabOrder = 4
    end
    object CodexButton: TThemedButton
      Left = 636
      Top = 5
      Width = 110
      Height = 28
      Caption = 'Ask Codex'
      TabOrder = 5
    end
    object LocalButton: TThemedButton
      Left = 752
      Top = 5
      Width = 140
      Height = 28
      Caption = 'Ask local agent...'
      TabOrder = 6
    end
  end
  object InfoLabel: TThemedLabel
    Left = 0
    Top = 38
    Width = 1120
    Height = 28
    Align = alTop
    AutoSize = False
    Caption = ''
    Layout = tlCenter
  end
  object TreePanel: TThemedPanel
    Left = 0
    Top = 66
    Width = 340
    Height = 634
    Align = alLeft
    ShowBorder = False
    TabOrder = 2
    object FileTree: TThemedTreeView
      Left = 0
      Top = 0
      Width = 340
      Height = 634
      StyleMode = stCompact
      Align = alClient
      HideSelection = False
      ReadOnly = True
      TabOrder = 0
    end
  end
  object TreeSplitter: TThemedSplitter
    Left = 340
    Top = 66
    Width = 7
    Height = 634
    Align = alLeft
    ResizeControl = TreePanel
  end
  object ChartPanel: TThemedPanel
    Left = 347
    Top = 66
    Width = 773
    Height = 190
    Align = alTop
    ShowBorder = False
    TabOrder = 4
  end
  object ViewerBox: TThemedTextBox
    Left = 347
    Top = 256
    Width = 773
    Height = 444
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
    TabOrder = 5
  end
end
