object frmCompare: TfrmCompare
  Left = 0
  Top = 0
  Caption = 'Compare'
  ClientHeight = 760
  ClientWidth = 1400
  Color = clWindow
  Constraints.MinHeight = 420
  Constraints.MinWidth = 800
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poDefaultPosOnly
  OnClose = FormClose
  OnCreate = FormCreate
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 1400
    Height = 36
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object PrevButton: TThemedButton
      Left = 6
      Top = 4
      Width = 60
      Height = 28
      Caption = 'Prev'
      TabOrder = 0
    end
    object NextButton: TThemedButton
      Left = 70
      Top = 4
      Width = 60
      Height = 28
      Caption = 'Next'
      TabOrder = 1
    end
    object CopyButton: TThemedButton
      Left = 134
      Top = 4
      Width = 90
      Height = 28
      Caption = 'Copy list'
      TabOrder = 2
    end
    object InfoLabel: TThemedLabel
      Left = 236
      Top = 4
      Width = 1150
      Height = 28
      AutoSize = False
      Caption = ''
      Layout = tlCenter
    end
  end
  object DiffList: TThemedVirtualList
    Left = 0
    Top = 600
    Width = 1400
    Height = 160
    StyleMode = stCompact
    Align = alBottom
    ParentColor = False
    TabOrder = 1
    Columns = <
      item
        HeaderText = '#'
        Width = 50
        Alignment = taRightJustify
        Sortable = False
      end
      item
        HeaderText = 'OFFSET'
        Width = 110
        Sortable = False
        Tag = 1
      end
      item
        HeaderText = 'SIZE'
        Width = 80
        Alignment = taRightJustify
        Sortable = False
        Tag = 2
      end
      item
        HeaderText = 'LEFT FILE'
        Width = 260
        Sortable = False
        Tag = 3
      end
      item
        HeaderText = 'RIGHT FILE'
        Width = 260
        Sortable = False
        Tag = 4
      end
      item
        HeaderText = 'MEANING'
        Width = 300
        Sortable = False
        Tag = 5
      end>
    HeaderHeight = 22
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -13
    Font.Name = 'Consolas'
    Font.Style = []
  end
  object ListSplitter: TThemedSplitter
    Left = 0
    Top = 593
    Width = 1400
    Height = 7
    Align = alBottom
    ResizeControl = DiffList
    MinSize = 60
    MinRemainingSize = 160
    TabOrder = 2
  end
  object LeftPanel: TThemedPanel
    Left = 0
    Top = 36
    Width = 700
    Height = 557
    Align = alLeft
    ShowBorder = False
    TabOrder = 3
    object LeftTitle: TThemedLabel
      Left = 0
      Top = 0
      Width = 700
      Height = 24
      Align = alTop
      AutoSize = False
      Caption = ''
      Layout = tlCenter
    end
    object LeftEditor: TThemedHexEditor
      Left = 0
      Top = 24
      Width = 700
      Height = 533
      Align = alClient
      TabOrder = 1
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -13
      Font.Name = 'Consolas'
      Font.Style = []
    end
  end
  object PaneSplitter: TThemedSplitter
    Left = 700
    Top = 36
    Width = 7
    Height = 557
    Align = alLeft
    ResizeControl = LeftPanel
    MinSize = 200
    MinRemainingSize = 200
    TabOrder = 4
  end
  object RightPanel: TThemedPanel
    Left = 707
    Top = 36
    Width = 693
    Height = 557
    Align = alClient
    ShowBorder = False
    TabOrder = 5
    object RightTitle: TThemedLabel
      Left = 0
      Top = 0
      Width = 693
      Height = 24
      Align = alTop
      AutoSize = False
      Caption = ''
      Layout = tlCenter
    end
    object RightEditor: TThemedHexEditor
      Left = 0
      Top = 24
      Width = 693
      Height = 533
      Align = alClient
      TabOrder = 1
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -13
      Font.Name = 'Consolas'
      Font.Style = []
    end
  end
end
