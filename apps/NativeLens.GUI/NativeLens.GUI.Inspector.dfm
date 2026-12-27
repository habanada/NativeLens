object frmInspector: TfrmInspector
  Left = 0
  Top = 0
  Caption = 'Process'
  ClientHeight = 640
  ClientWidth = 1000
  Color = clWindow
  Constraints.MinHeight = 420
  Constraints.MinWidth = 720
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
  object HeaderBox: TThemedTextBox
    Left = 0
    Top = 0
    Width = 1000
    Height = 172
    StyleMode = stCompact
    Align = alTop
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -12
    Font.Name = 'Consolas'
    Font.Style = []
    InnerPadding.Left = 8
    InnerPadding.Top = 6
    InnerPadding.Right = 8
    InnerPadding.Bottom = 6
    Multiline = True
    ReadOnly = True
    ScrollBars = ssBoth
    TabOrder = 0
    Text = ''
  end
  object ActionPanel: TThemedPanel
    Left = 0
    Top = 172
    Width = 1000
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 1
    object ScanButton: TThemedButton
      Left = 8
      Top = 5
      Width = 70
      Height = 28
      Caption = 'Scan'
      TabOrder = 0
    end
    object SuspendButton: TThemedButton
      Left = 84
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Suspend'
      TabOrder = 1
    end
    object ResumeButton: TThemedButton
      Left = 170
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Resume'
      TabOrder = 2
    end
    object EndButton: TThemedButton
      Left = 256
      Top = 5
      Width = 60
      Height = 28
      Caption = 'End'
      TabOrder = 3
    end
    object EndTreeButton: TThemedButton
      Left = 322
      Top = 5
      Width = 80
      Height = 28
      Caption = 'End tree'
      TabOrder = 4
    end
    object PeButton: TThemedButton
      Left = 408
      Top = 5
      Width = 96
      Height = 28
      Caption = 'PE window'
      TabOrder = 5
    end
    object CompareButton: TThemedButton
      Left = 510
      Top = 5
      Width = 90
      Height = 28
      Caption = 'Compare'
      TabOrder = 6
    end
    object RefreshButton: TThemedButton
      Left = 606
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Refresh'
      TabOrder = 7
    end
    object CopyButton: TThemedButton
      Left = 692
      Top = 5
      Width = 70
      Height = 28
      Caption = 'Copy'
      TabOrder = 8
    end
    object StringsButton: TThemedButton
      Left = 768
      Top = 5
      Width = 80
      Height = 28
      Caption = 'Strings'
      TabOrder = 9
    end
    object StatusLabel: TThemedLabel
      Left = 856
      Top = 6
      Width = 136
      Height = 26
      Anchors = [akLeft, akTop, akRight]
      AutoSize = False
      Caption = ''
      Layout = tlCenter
    end
  end
  object InspectorTabs: TThemedTabControl
    Left = 0
    Top = 188
    Width = 1000
    Height = 452
    ActivePage = EvidenceSheet
    Align = alClient
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 2
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 28
      object EvidenceSheet: TTabSheet
        Caption = 'Evidence'
        object EvidenceList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'SEVERITY'
              Width = 90
              Sortable = False
            end
            item
              HeaderText = 'SCORE'
              Width = 60
              Alignment = taRightJustify
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'SOURCE'
              Width = 140
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'FINDING'
              Width = 680
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
        end
      end
      object ModulesSheet: TTabSheet
        Caption = 'Modules'
        object ModuleList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'BASE'
              Width = 150
              Sortable = False
            end
            item
              HeaderText = 'SIZE'
              Width = 90
              Alignment = taRightJustify
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'MODULE'
              Width = 680
              Sortable = False
              Tag = 2
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
          PopupMenu = ModuleMenu
        end
      end
      object MemorySheet: TTabSheet
        Caption = 'Memory'
        object MemoryList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'BASE'
              Width = 150
              Sortable = False
            end
            item
              HeaderText = 'SIZE'
              Width = 100
              Alignment = taRightJustify
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'STATE'
              Width = 70
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'TYPE'
              Width = 70
              Sortable = False
              Tag = 3
            end
            item
              HeaderText = 'PROT'
              Width = 70
              Sortable = False
              Tag = 4
            end
            item
              HeaderText = 'MAPPED FILE'
              Width = 330
              Sortable = False
              Tag = 5
            end
            item
              HeaderText = 'FLAG'
              Width = 200
              Sortable = False
              Tag = 6
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
          PopupMenu = MemoryMenu
        end
      end
      object ThreadsSheet: TTabSheet
        Caption = 'Threads'
        object ThreadList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'TID'
              Width = 80
              Alignment = taRightJustify
              Sortable = False
            end
            item
              HeaderText = 'START ADDRESS'
              Width = 150
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'START MODULE'
              Width = 360
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'STATE'
              Width = 140
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          PopupMenu = ThreadMenu
        end
      end
      object EtwSheet: TTabSheet
        Caption = 'ETW'
        object EtwList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'EVENT'
              Width = 940
              Sortable = False
            end>
          HeaderHeight = 22
        end
      end
      object SummarySheet: TTabSheet
        Caption = 'Map summary'
        object SummaryList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'KIND'
              Width = 220
              Sortable = False
            end
            item
              HeaderText = 'REGIONS'
              Width = 80
              Alignment = taRightJustify
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'SIZE'
              Width = 110
              Alignment = taRightJustify
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'MEANING'
              Width = 520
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
          Height = 400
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
              HeaderText = 'PROT'
              Width = 70
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'TEXT'
              Width = 640
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
          PopupMenu = StringMenu
        end
      end
      object SearchSheet: TTabSheet
        Caption = 'Memory search'
        object SearchPanel: TThemedPanel
          Left = 0
          Top = 0
          Width = 992
          Height = 38
          Align = alTop
          ShowBorder = False
          TabOrder = 0
          object SearchBox: TThemedTextBox
            Left = 8
            Top = 6
            Width = 340
            Height = 26
            StyleMode = stCompact
            InnerPadding.Left = 6
            InnerPadding.Top = 5
            InnerPadding.Right = 6
            InnerPadding.Bottom = 5
            PlaceholderText = 'Text or hex bytes, e.g. 4D 5A ?? 00 (?? = any byte)'
            ShowClearButton = True
            TabOrder = 0
            Text = ''
          end
          object SearchModeCombo: TThemedComboBox
            Left = 356
            Top = 6
            Width = 150
            Height = 26
            ItemIndex = 0
            Text = 'Text (ASCII)'
            TabOrder = 1
            Items.Strings = (
              'Text (ASCII)'
              'Text (UTF-16)'
              'Hex bytes')
          end
          object ScopeCombo: TThemedComboBox
            Left = 514
            Top = 6
            Width = 220
            Height = 26
            ItemIndex = 0
            Text = 'Private and unnamed mapped'
            TabOrder = 2
            Items.Strings = (
              'Private and unnamed mapped'
              'All readable memory')
          end
          object SearchRunButton: TThemedButton
            Left = 742
            Top = 5
            Width = 80
            Height = 28
            Caption = 'Search'
            TabOrder = 3
          end
          object SearchStatusLabel: TThemedLabel
            Left = 830
            Top = 6
            Width = 156
            Height = 26
            Anchors = [akLeft, akTop, akRight]
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object SearchList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 900
          Height = 400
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
              HeaderText = 'PROT'
              Width = 70
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'MATCH'
              Width = 700
              Sortable = False
              Tag = 2
            end>
          HeaderHeight = 22
        end
      end
    end
  object ModuleMenu: TThemedPopupMenu
    Left = 40
    Top = 220
    object ModHexItem: TMenuItem
      Caption = 'Open module in hex window'
      OnClick = ModHexItemClick
    end
    object ModCompareItem: TMenuItem
      Caption = 'Compare module in memory with file'
      OnClick = ModCompareItemClick
    end
    object ModPeItem: TMenuItem
      Caption = 'Analyze file (PE window)'
      OnClick = ModPeItemClick
    end
    object ModLocItem: TMenuItem
      Caption = 'Open file location'
      OnClick = ModLocationItemClick
    end
    object ModCopyItem: TMenuItem
      Caption = 'Copy module path'
      OnClick = ModCopyItemClick
    end
  end
  object MemoryMenu: TThemedPopupMenu
    Left = 104
    Top = 220
    object MemHexItem: TMenuItem
      Caption = 'Open in hex window'
      OnClick = MemHexItemClick
    end
    object MemPeItem: TMenuItem
      Caption = 'Open as PE image'
      OnClick = MemPeItemClick
    end
    object MemCopyItem: TMenuItem
      Caption = 'Copy base address'
      OnClick = MemCopyItemClick
    end
  end
  object ThreadMenu: TThemedPopupMenu
    Left = 168
    Top = 220
    object ThrHexItem: TMenuItem
      Caption = 'Open start address in hex window'
      Tag = 1
      OnClick = ThrHexItemClick
    end
    object ThrDisasmItem: TMenuItem
      Caption = 'Disassemble start address'
      Tag = 2
      OnClick = ThrHexItemClick
    end
    object ThrCopyItem: TMenuItem
      Caption = 'Copy start address'
      OnClick = ThrCopyItemClick
    end
  end
  object StringMenu: TThemedPopupMenu
    Left = 232
    Top = 220
    object StrHexItem: TMenuItem
      Caption = 'Open in hex window'
      OnClick = StrHexItemClick
    end
    object StrCopyTextItem: TMenuItem
      Caption = 'Copy text'
      Tag = 1
      OnClick = StrCopyItemClick
    end
    object StrCopyAddrItem: TMenuItem
      Caption = 'Copy address'
      Tag = 2
      OnClick = StrCopyItemClick
    end
  end
end
