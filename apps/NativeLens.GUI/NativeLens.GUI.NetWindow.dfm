object frmNet: TfrmNet
  Left = 0
  Top = 0
  Caption = '.NET analysis'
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
    object DotButton: TThemedButton
      Left = 134
      Top = 5
      Width = 170
      Height = 28
      Caption = 'Save graph (.dot)...'
      TabOrder = 1
    end
    object JsonButton: TThemedButton
      Left = 310
      Top = 5
      Width = 130
      Height = 28
      Caption = 'Save JSON...'
      TabOrder = 2
    end
    object ExtractButton: TThemedButton
      Left = 446
      Top = 5
      Width = 230
      Height = 28
      Caption = 'Save all payloads (.bin)...'
      TabOrder = 3
    end
    object DecompileButton: TThemedButton
      Left = 682
      Top = 5
      Width = 170
      Height = 28
      Caption = 'Decompile to C#...'
      TabOrder = 4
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
  object NetTabs: TThemedTabControl
    Left = 0
    Top = 66
    Width = 1100
    Height = 574
    ActivePage = FindingsSheet
    Align = alClient
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 2
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 28
    object FindingsSheet: TTabSheet
      Caption = 'Findings'
      object FindingDetail: TThemedTextBox
        Left = 0
        Top = 360
        Width = 1092
        Height = 176
        StyleMode = stCompact
        Align = alBottom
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
        TabOrder = 1
        Text = ''
      end
      object FindingList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1092
        Height = 360
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'LEVEL'
            Width = 70
            Sortable = False
          end
          item
            HeaderText = 'FINDING'
            Width = 230
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'WHERE'
            Width = 330
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'WHAT'
            Width = 700
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
        ShowGlobalSearch = True
      end
    end
    object FlowSheet: TTabSheet
      Caption = 'Data flow'
      object FlowInfo: TThemedLabel
        Left = 0
        Top = 0
        Width = 1092
        Height = 26
        Align = alTop
        AutoSize = False
        Caption = ''
        Layout = tlCenter
      end
    end
    object PayloadSheet: TTabSheet
      Caption = 'Payloads'
      object PayloadList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1092
        Height = 190
        StyleMode = stCompact
        Align = alTop
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'KIND'
            Width = 130
            Sortable = False
          end
          item
            HeaderText = 'SIZE'
            Width = 80
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'ENTROPY'
            Width = 70
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'STORED AS'
            Width = 120
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'WHAT IT LOOKS LIKE'
            Width = 380
            Sortable = False
            Tag = 4
          end
          item
            HeaderText = 'FOUND IN'
            Width = 520
            Sortable = False
            Tag = 5
          end>
        HeaderHeight = 22
      end
      object PayloadBar: TThemedPanel
        Left = 0
        Top = 190
        Width = 1092
        Height = 34
        Align = alTop
        ShowBorder = False
        TabOrder = 1
        object SaveBinButton: TThemedButton
          Left = 6
          Top = 4
          Width = 180
          Height = 26
          Caption = 'Save selected (.bin)...'
          TabOrder = 0
        end
        object SaveViewButton: TThemedButton
          Left = 192
          Top = 4
          Width = 170
          Height = 26
          Caption = 'Save view as text...'
          TabOrder = 1
        end
        object ViewCombo: TThemedComboBox
          Left = 370
          Top = 4
          Width = 230
          Height = 26
          TabOrder = 2
        end
      end
      object PayloadHex: TThemedHexEditor
        Left = 0
        Top = 224
        Width = 1092
        Height = 312
        Align = alClient
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Consolas'
        Font.Style = []
        TabOrder = 2
      end
      object PayloadAsm: TThemedVirtualList
        Left = 0
        Top = 224
        Width = 1092
        Height = 312
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 3
        Visible = False
        Columns = <
          item
            HeaderText = 'ADDRESS'
            Width = 110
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
            Width = 400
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
    object DecryptSheet: TTabSheet
      Caption = 'Decrypted strings'
      object DecryptList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1092
        Height = 536
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'TEXT'
            Width = 400
            Sortable = False
          end
          item
            HeaderText = 'CALL (double click: show the code)'
            Width = 300
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'USED IN'
            Width = 380
            Sortable = False
            Tag = 2
          end>
        HeaderHeight = 22
        ShowGlobalSearch = True
      end
    end
    object CodeSheet: TTabSheet
      Caption = 'Code'
      object MethodList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 330
        Height = 536
        StyleMode = stCompact
        Align = alLeft
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'METHOD'
            Width = 250
            Sortable = False
          end
          item
            HeaderText = 'PLACES'
            Width = 60
            Sortable = False
            Tag = 1
          end>
        HeaderHeight = 22
        ShowGlobalSearch = True
      end
      object CodeList: TThemedVirtualList
        Left = 330
        Top = 0
        Width = 762
        Height = 536
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'OFFSET'
            Width = 90
            Sortable = False
          end
          item
            HeaderText = 'OPCODE'
            Width = 110
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'OPERAND'
            Width = 560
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
    object ChildSheet: TTabSheet
      Caption = 'Hidden files'
      object ChildList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1092
        Height = 536
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'FINDINGS'
            Width = 150
            Sortable = False
          end
          item
            HeaderText = 'ASSEMBLY'
            Width = 300
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'FOUND IN (double click to open)'
            Width = 640
            Sortable = False
            Tag = 2
          end>
        HeaderHeight = 22
      end
    end
    object FactsSheet: TTabSheet
      Caption = 'Facts'
      object FactsBox: TThemedTextBox
        Left = 0
        Top = 0
        Width = 1092
        Height = 536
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
        TabOrder = 0
        Text = ''
      end
    end
  end
end
