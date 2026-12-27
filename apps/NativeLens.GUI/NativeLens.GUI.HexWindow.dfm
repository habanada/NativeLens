object frmHex: TfrmHex
  Left = 0
  Top = 0
  Caption = 'Hex'
  ClientHeight = 720
  ClientWidth = 1100
  Color = clWindow
  Constraints.MinHeight = 420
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
    object BackButton: TThemedButton
      Left = 8
      Top = 5
      Width = 60
      Height = 28
      Caption = 'Back'
      TabOrder = 0
    end
    object ForwardButton: TThemedButton
      Left = 72
      Top = 5
      Width = 70
      Height = 28
      Caption = 'Forward'
      TabOrder = 1
    end
    object GotoBox: TThemedTextBox
      Left = 150
      Top = 6
      Width = 300
      Height = 26
      StyleMode = stCompact
      InnerPadding.Left = 6
      InnerPadding.Top = 5
      InnerPadding.Right = 6
      InnerPadding.Bottom = 5
      PlaceholderText = 'Go to: 0x1000, ntdll+0x1230, cursor-20, base+40'
      ShowClearButton = True
      TabOrder = 2
      Text = ''
    end
    object GotoButton: TThemedButton
      Left = 456
      Top = 5
      Width = 50
      Height = 28
      Caption = 'Go'
      TabOrder = 3
    end
    object FindButton: TThemedButton
      Left = 512
      Top = 5
      Width = 70
      Height = 28
      Caption = 'Find...'
      TabOrder = 4
    end
    object BookmarkButton: TThemedButton
      Left = 588
      Top = 5
      Width = 90
      Height = 28
      Caption = 'Bookmark'
      TabOrder = 5
    end
    object RemoveButton: TThemedButton
      Left = 684
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Remove'
      TabOrder = 6
    end
    object DisasmButton: TThemedButton
      Left = 770
      Top = 5
      Width = 100
      Height = 28
      Caption = 'Disassemble'
      TabOrder = 7
    end
    object SaveButton: TThemedButton
      Left = 876
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Save...'
      TabOrder = 8
    end
  end
  object InfoLabel: TThemedLabel
    Left = 0
    Top = 38
    Width = 1100
    Height = 24
    Align = alTop
    AutoSize = False
    Caption = ''
    Layout = tlCenter
  end
  object BottomTabs: TThemedTabControl
    Left = 0
    Top = 470
    Width = 1100
    Height = 250
    ActivePage = DisasmSheet
    Align = alBottom
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 1
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 28
    object DisasmSheet: TTabSheet
      Caption = 'Disassembly'
      object DisasmList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 900
        Height = 220
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'ADDRESS'
            Width = 140
            Sortable = False
          end
          item
            HeaderText = 'BYTES'
            Width = 210
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'MNEMONIC'
            Width = 90
            Sortable = False
            Tag = 4
          end
          item
            HeaderText = 'OPERANDS'
            Width = 280
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'NOTES'
            Width = 500
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
        ShowGlobalSearch = True
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -12
        Font.Name = 'Consolas'
        Font.Style = []
      end
    end
    object BookmarkSheet: TTabSheet
      Caption = 'Bookmarks'
      object BookmarkList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 900
        Height = 220
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'ADDRESS'
            Width = 150
            Sortable = False
          end
          item
            HeaderText = 'OFFSET'
            Width = 90
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'MODULE'
            Width = 220
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'NAME'
            Width = 600
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
      end
    end
    object StringsSheet: TTabSheet
      Caption = 'Strings'
      object StringList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 900
        Height = 220
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'ADDRESS'
            Width = 150
            Sortable = False
          end
          item
            HeaderText = 'TYPE'
            Width = 70
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'TEXT'
            Width = 800
            Sortable = False
            Tag = 2
          end>
        HeaderHeight = 22
        ShowGlobalSearch = True
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -12
        Font.Name = 'Consolas'
        Font.Style = []
      end
    end
  end
  object HexSplitter: TThemedSplitter
    Left = 0
    Top = 463
    Width = 1100
    Height = 7
    Align = alBottom
    ResizeControl = BottomTabs
    MinSize = 80
    MinRemainingSize = 120
    TabOrder = 2
  end
  object HexEditor: TThemedHexEditor
    Left = 0
    Top = 62
    Width = 1100
    Height = 401
    Align = alClient
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -13
    Font.Name = 'Consolas'
    Font.Style = []
    TabOrder = 3
  end
end
