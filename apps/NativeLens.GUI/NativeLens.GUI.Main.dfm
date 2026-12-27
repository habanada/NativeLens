object frmNativeLens: TfrmNativeLens
  Left = 0
  Top = 0
  Caption = 'NativeLens'
  ClientHeight = 720
  ClientWidth = 1200
  Color = clWindow
  Constraints.MinHeight = 480
  Constraints.MinWidth = 800
  DoubleBuffered = True
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  KeyPreview = True
  Position = poScreenCenter
  OnCreate = FormCreate
  OnDestroy = FormDestroy
  OnKeyDown = FormKeyDown
  OnShow = FormShow
  TextHeight = 15
  object MainMenuBar: TThemedMenuBar
    Left = 0
    Top = 0
    Width = 1200
    Height = 22
    Align = alTop
    AutoSize = False
    TabOrder = 0
    LeftItems = <
      item
        Caption = 'File'
        Width = 46
        DropDownMenu = FileMenu
      end
      item
        Caption = 'View'
        Width = 50
        DropDownMenu = ViewMenu
      end
      item
        Caption = 'Process'
        Width = 66
        DropDownMenu = ProcessMenu
      end
      item
        Caption = 'Scan'
        Width = 50
        DropDownMenu = ScanMenu
      end>
    CenterItems = <>
    RightItems = <>
    ItemPadding.Left = 5
    ItemPadding.Top = 2
    ItemPadding.Right = 5
    ItemPadding.Bottom = 2
    StyleMode = stCompact
    ItemHeight = 20
    OverflowButtonWidth = 19
  end
  object ElevationBar: TThemedPanel
    Left = 0
    Top = 22
    Width = 1200
    Height = 30
    Align = alTop
    ShowBorder = False
    TabOrder = 4
    Visible = False
    DesignSize = (
      1200
      30)
    object ElevationLabel: TThemedLabel
      Left = 8
      Top = 2
      Width = 900
      Height = 26
      AutoSize = False
      Layout = tlCenter
    end
    object ElevationButton: TThemedButton
      Left = 1010
      Top = 1
      Width = 180
      Height = 28
      Anchors = [akTop, akRight]
      ContentPadding.Left = 10
      ContentPadding.Top = 5
      ContentPadding.Right = 10
      ContentPadding.Bottom = 5
      Caption = 'Restart as administrator'
      Constraints.MinHeight = 24
      Constraints.MinWidth = 24
      TabOrder = 0
    end
  end
  object ScanBarPanel: TThemedPanel
    Left = 0
    Top = 52
    Width = 1200
    Height = 28
    Align = alTop
    ShowBorder = False
    TabOrder = 3
    Visible = False
    DesignSize = (
      1200
      28)
    object ScanActivityLabel: TThemedLabel
      Left = 180
      Top = 2
      Width = 880
      Height = 24
      AutoSize = False
      Layout = tlCenter
    end
    object ScanProgress: TThemedProgressBar
      Left = 8
      Top = 7
      Width = 160
      Height = 14
      StyleMode = stCompact
    end
    object ScanStopButton: TThemedButton
      Left = 1090
      Top = 1
      Width = 100
      Height = 26
      Anchors = [akTop, akRight]
      ContentPadding.Left = 10
      ContentPadding.Top = 5
      ContentPadding.Right = 10
      ContentPadding.Bottom = 5
      Caption = 'Stop scans'
      Constraints.MinHeight = 24
      Constraints.MinWidth = 24
      TabOrder = 1
    end
  end
  object NoteBar: TThemedIdeNotificationBar
    Left = 0
    Top = 80
    Width = 1200
    Height = 40
    Align = alTop
    Visible = False
    TabOrder = 5
    Messages = <>
    MaxStackItems = 3
    CompactMode = True
  end
  object StatusPanel: TThemedPanel
    Left = 0
    Top = 696
    Width = 1200
    Height = 24
    Align = alBottom
    ShowBorder = False
    TabOrder = 1
    DesignSize = (
      1200
      24)
    object StatusLabel: TThemedLabel
      Left = 8
      Top = 0
      Width = 640
      Height = 24
      AutoSize = False
      Caption = 'Ready'
      Layout = tlCenter
    end
    object CountLabel: TThemedLabel
      Left = 656
      Top = 0
      Width = 536
      Height = 24
      Alignment = taRightJustify
      Anchors = [akTop, akRight]
      AutoSize = False
      Layout = tlCenter
    end
  end
  object MainTabs: TThemedTabControl
    Left = 0
    Top = 120
    Width = 1200
    Height = 576
    ActivePage = OverviewTab
    Align = alClient
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 2
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 30
    object OverviewTab: TTabSheet
      Caption = 'Overview'
      object OverviewInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1200
        Height = 28
        Align = alTop
        AutoSize = False
        Caption = 'Collecting data...'
        Layout = tlCenter
        ExplicitWidth = 1192
      end
      object TopRiskList: TThemedVirtualList
        Left = 0
        Top = 28
        Width = 1200
        Height = 260
        StyleMode = stCompact
        Align = alTop
        ParentColor = False
        PopupMenu = ProcActionMenu
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'RISK'
            Sortable = False
          end
          item
            HeaderText = 'PROCESS'
            Width = 200
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'PID'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 2
          end
          item
            HeaderText = 'WHY'
            Width = 800
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
        FilterHeight = 22
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
      object AlertList: TThemedVirtualList
        Left = 0
        Top = 288
        Width = 1200
        Height = 266
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = AlertMenu
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'TIME'
            Width = 80
            Sortable = False
          end
          item
            HeaderText = 'SEVERITY'
            Width = 80
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'SOURCE'
            Width = 130
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'PROCESS'
            Width = 200
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'ALERT'
            Width = 700
            Sortable = False
            Tag = 4
          end>
        HeaderHeight = 22
        FilterHeight = 22
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object ProcessesTab: TTabSheet
      Caption = 'Processes'
      object ProcessList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1192
        Height = 634
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = ProcessContextMenu
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'NAME'
            Width = 220
          end
          item
            HeaderText = 'PID'
            Width = 60
            Alignment = taRightJustify
            Tag = 1
          end
          item
            HeaderText = 'PPID'
            Width = 60
            Alignment = taRightJustify
            Tag = 2
          end
          item
            HeaderText = 'CPU %'
            Width = 60
            Alignment = taRightJustify
            Tag = 3
          end
          item
            HeaderText = 'WORKING SET'
            Width = 95
            Alignment = taRightJustify
            Tag = 4
          end
          item
            HeaderText = 'PRIVATE'
            Width = 85
            Alignment = taRightJustify
            Tag = 5
          end
          item
            HeaderText = 'THREADS'
            Width = 70
            Alignment = taRightJustify
            Tag = 6
          end
          item
            HeaderText = 'HANDLES'
            Width = 70
            Alignment = taRightJustify
            Tag = 7
          end
          item
            HeaderText = 'IO READ/s'
            Width = 85
            Alignment = taRightJustify
            Tag = 8
          end
          item
            HeaderText = 'IO WRITE/s'
            Width = 85
            Alignment = taRightJustify
            Tag = 9
          end
          item
            HeaderText = 'SESSION'
            Width = 65
            Alignment = taRightJustify
            Tag = 10
          end
          item
            HeaderText = 'SCAN'
            Width = 110
            Tag = 11
          end
          item
            HeaderText = 'CREATED'
            Width = 150
            Tag = 12
          end
          item
            HeaderText = 'RISK'
            Width = 90
            Alignment = taRightJustify
            Tag = 13
          end
          item
            HeaderText = 'USER'
            Width = 150
            Tag = 14
          end
          item
            HeaderText = 'INTEGRITY'
            Width = 100
            Tag = 15
          end
          item
            HeaderText = 'SIGNER'
            Width = 230
            Tag = 16
          end
          item
            HeaderText = 'BUILT WITH / PACKER'
            Width = 260
            Tag = 18
          end
          item
            HeaderText = 'COMMAND LINE'
            Width = 520
            Tag = 17
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object ModulesTab: TTabSheet
      Caption = 'Modules'
      object ModulesInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'Select a process in the Processes tab'
        Layout = tlCenter
      end
      object ModuleList: TThemedVirtualList
        Left = 0
        Top = 24
        Width = 1192
        Height = 610
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = ModuleContextMenu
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
            Sortable = False
            Alignment = taRightJustify
            Tag = 1
          end
          item
            HeaderText = 'MODULE'
            Width = 880
            Sortable = False
            Tag = 2
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object ThreadsTab: TTabSheet
      Caption = 'Threads'
      object ThreadsInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'Select a process in the Processes tab'
        Layout = tlCenter
      end
      object ThreadList: TThemedVirtualList
        Left = 0
        Top = 24
        Width = 1192
        Height = 610
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = ThreadMenu
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'TID'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
          end
          item
            HeaderText = 'START ADDRESS'
            Width = 140
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'START MODULE'
            Width = 260
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'STATE'
            Width = 90
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'WAIT REASON'
            Width = 140
            Sortable = False
            Tag = 4
          end
          item
            HeaderText = 'PRIORITY'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 5
          end
          item
            HeaderText = 'BASE'
            Width = 60
            Sortable = False
            Alignment = taRightJustify
            Tag = 6
          end
          item
            HeaderText = 'CTX SWITCHES'
            Width = 100
            Sortable = False
            Alignment = taRightJustify
            Tag = 7
          end
          item
            HeaderText = 'KERNEL ms'
            Width = 90
            Sortable = False
            Alignment = taRightJustify
            Tag = 8
          end
          item
            HeaderText = 'USER ms'
            Width = 90
            Sortable = False
            Alignment = taRightJustify
            Tag = 9
          end
          item
            HeaderText = 'CREATED'
            Width = 150
            Sortable = False
            Tag = 10
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object MemoryTab: TTabSheet
      Caption = 'Memory'
      object MemoryInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'Select a process in the Processes tab'
        Layout = tlCenter
      end
      object MemoryFilterPanel: TThemedPanel
        Left = 0
        Top = 24
        Width = 1192
        Height = 32
        Align = alTop
        ShowBorder = False
        TabOrder = 0
        object MemoryFlaggedCheck: TThemedCheckBox
          Left = 8
          Top = 3
          Width = 340
          Height = 26
          StyleMode = stCompact
          Caption = 'Show only flagged regions (private executable, RWX)'
          TabOrder = 0
        end
        object MemoryHexButton: TThemedButton
          Left = 360
          Top = 3
          Width = 100
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'View in hex'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 1
        end
        object MemoryDumpButton: TThemedButton
          Left = 468
          Top = 3
          Width = 110
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Dump to file'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 2
        end
      end
      object MemoryList: TThemedVirtualList
        Left = 0
        Top = 56
        Width = 1192
        Height = 578
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = MemoryContextMenu
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'BASE'
            Width = 150
            Sortable = False
          end
          item
            HeaderText = 'SIZE'
            Width = 100
            Sortable = False
            Alignment = taRightJustify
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
            HeaderText = 'ALLOC BASE'
            Width = 150
            Sortable = False
            Tag = 5
          end
          item
            HeaderText = 'MAPPED FILE'
            Width = 330
            Sortable = False
            Tag = 6
          end
          item
            HeaderText = 'FLAG'
            Width = 240
            Sortable = False
            Tag = 7
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object HexTab: TTabSheet
      Caption = 'Hex View'
      object HexInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 
          'Select a process, then press Process image or open a region from' +
          ' the Memory tab'
        Layout = tlCenter
      end
      object HexPanel: TThemedPanel
        Left = 0
        Top = 24
        Width = 1192
        Height = 32
        Align = alTop
        ShowBorder = False
        TabOrder = 0
        object HexGotoBox: TThemedTextBox
          Left = 8
          Top = 4
          Width = 300
          Height = 20
          StyleMode = stCompact
          InnerPadding.Left = 6
          InnerPadding.Top = 5
          InnerPadding.Right = 6
          InnerPadding.Bottom = 5
          PlaceholderText = 'Address (hex, absolute or offset)'
          ShowClearButton = True
          TabOrder = 0
          Text = ''
        end
        object HexGotoButton: TThemedButton
          Left = 316
          Top = 3
          Width = 70
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Go to'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 1
        end
        object HexFindButton: TThemedButton
          Left = 394
          Top = 3
          Width = 80
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Find...'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 2
        end
        object HexReloadButton: TThemedButton
          Left = 482
          Top = 3
          Width = 80
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Reload'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 3
        end
        object HexImageButton: TThemedButton
          Left = 570
          Top = 3
          Width = 120
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Process image'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 4
        end
        object HexRegionsButton: TThemedButton
          Left = 698
          Top = 3
          Width = 100
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Regions...'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 5
        end
        object HexDisasmButton: TThemedButton
          Left = 806
          Top = 3
          Width = 110
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Disassemble'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 6
        end
        object HexPopButton: TThemedButton
          Left = 1062
          Top = 3
          Width = 118
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'New window'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 8
        end
        object HexDisasm32Check: TThemedCheckBox
          Left = 926
          Top = 3
          Width = 130
          Height = 26
          StyleMode = stCompact
          Caption = '32-bit code'
          TabOrder = 7
        end
      end
      object DisasmList: TThemedVirtualList
        Left = 0
        Top = 414
        Width = 1192
        Height = 220
        StyleMode = stCompact
        Align = alBottom
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -12
        Font.Name = 'Consolas'
        Font.Style = []
        ParentColor = False
        ParentFont = False
        TabOrder = 2
        Visible = False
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
            HeaderText = 'INSTRUCTION'
            Width = 330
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
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
      object DisasmSplitter: TThemedSplitter
        Left = 0
        Top = 407
        Width = 1192
        Height = 7
        Cursor = crVSplit
        Align = alBottom
        Visible = False
        TabOrder = 3
        ResizeControl = DisasmList
        MinSize = 60
        MinRemainingSize = 120
      end
      object HexEditor: TThemedHexEditor
        Left = 0
        Top = 56
        Width = 1192
        Height = 578
        Align = alClient
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Consolas'
        Font.Style = []
        TabOrder = 1
      end
    end
    object HandlesTab: TTabSheet
      Caption = 'Handles'
      object HandlesInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'Select a process in the Processes tab'
        Layout = tlCenter
      end
      object HandleFilterPanel: TThemedPanel
        Left = 0
        Top = 24
        Width = 1192
        Height = 32
        Align = alTop
        ShowBorder = False
        TabOrder = 0
        object HandleFilterBox: TThemedTextBox
          Left = 8
          Top = 4
          Width = 420
          Height = 20
          StyleMode = stCompact
          InnerPadding.Left = 6
          InnerPadding.Top = 5
          InnerPadding.Right = 6
          InnerPadding.Bottom = 5
          PlaceholderText = 'Filter by type, handle or access'
          ShowClearButton = True
          TabOrder = 0
          Text = ''
        end
      end
      object HandleList: TThemedVirtualList
        Left = 0
        Top = 56
        Width = 1192
        Height = 578
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = RowMenu
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'HANDLE'
            Width = 90
            Sortable = False
          end
          item
            HeaderText = 'TYPE'
            Width = 180
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'ACCESS'
            Width = 110
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'ATTRIBUTES'
            Width = 220
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
        FilterHeight = 22
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object NetworkTab: TTabSheet
      Caption = 'Network'
      object NetworkList: TThemedVirtualList
        Left = 0
        Top = 0
        Width = 1192
        Height = 634
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = NetworkMenu
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'PROTO'
            Width = 70
            Sortable = False
          end
          item
            HeaderText = 'LOCAL'
            Width = 220
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'REMOTE'
            Width = 220
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'STATE'
            Width = 110
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'PID'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 4
          end
          item
            HeaderText = 'PROCESS'
            Width = 300
            Sortable = False
            Tag = 5
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object EtwTab: TTabSheet
      Caption = 'ETW Events'
      object EtwInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1200
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'ETW starting...'
        Layout = tlCenter
        ExplicitWidth = 1192
      end
      object EtwFilterPanel: TThemedPanel
        Left = 0
        Top = 24
        Width = 1200
        Height = 32
        Align = alTop
        ShowBorder = False
        TabOrder = 0
        ExplicitWidth = 1192
        object EtwKindCombo: TThemedComboBox
          Left = 8
          Top = 3
          Width = 160
          Height = 24
          ItemIndex = 0
          TabOrder = 0
          Text = 'All events'
          Items.Strings = (
            'All events'
            'Threads'
            'Images'
            'File'
            'Network'
            'Registry'
            'Memory / CPU')
        end
        object EtwFilterBox: TThemedTextBox
          Left = 176
          Top = 4
          Width = 420
          Height = 20
          StyleMode = stCompact
          InnerPadding.Left = 6
          InnerPadding.Top = 5
          InnerPadding.Right = 6
          InnerPadding.Bottom = 5
          PlaceholderText = 'Filter by process, PID or detail text'
          ShowClearButton = True
          TabOrder = 1
          Text = ''
        end
        object EtwSelectedCheck: TThemedCheckBox
          Left = 608
          Top = 3
          Width = 190
          Height = 26
          StyleMode = stCompact
          Caption = 'Selected process only'
          TabOrder = 2
        end
      end
      object EtwList: TThemedVirtualList
        Left = 0
        Top = 56
        Width = 1200
        Height = 498
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = EtwMenu
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'TIME'
            Width = 90
            Sortable = False
          end
          item
            HeaderText = 'EVENT'
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'PID'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 2
          end
          item
            HeaderText = 'PROCESS'
            Width = 200
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'TID'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 4
          end
          item
            HeaderText = 'DETAIL'
            Width = 620
            Sortable = False
            Tag = 5
          end>
        HeaderHeight = 22
        FilterHeight = 22
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
        ExplicitWidth = 1192
        ExplicitHeight = 578
      end
    end
    object ScansTab: TTabSheet
      Caption = 'Scans'
      object ScansInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'No scans yet. Use the Scan menu or enable auto-scan.'
        Layout = tlCenter
      end
      object ScanDetailPanel: TThemedPanel
        Left = 0
        Top = 404
        Width = 1192
        Height = 230
        Align = alBottom
        ShowBorder = False
        TabOrder = 0
        object ScanFindingList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 470
          Height = 230
          StyleMode = stCompact
          Align = alLeft
          ParentColor = False
          PopupMenu = FindingContextMenu
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'CATEGORY'
              Width = 110
              Sortable = False
            end
            item
              HeaderText = 'MODULE'
              Width = 130
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'SIZE'
              Width = 70
              Sortable = False
              Alignment = taRightJustify
              Tag = 2
            end
            item
              HeaderText = 'FILE'
              Width = 300
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          FilterHeight = 22
          GroupHeaderHeight = 20
          RowHeight = 20
          RowBadgeOptions.Anchor = vlibaCenterRight
          RowBadgeOptions.ClipMode = vlibcClipToTarget
          RowBadgeOptions.OffsetX = -8
          RowBadgeOptions.Scale = 1.000000000000000000
          RowBadgeOptions.Opacity = 1.000000000000000000
          RowBadgeOptions.DrawShadow = False
          CellBadgeOptions.Anchor = vlibaCenterRight
          CellBadgeOptions.ClipMode = vlibcClipToTarget
          CellBadgeOptions.OffsetX = -4
          CellBadgeOptions.Scale = 1.000000000000000000
          CellBadgeOptions.Opacity = 1.000000000000000000
          CellBadgeOptions.DrawShadow = False
          ItemHeight = 20
        end
        object ScanDetailBox: TThemedTextBox
          Left = 470
          Top = 0
          Width = 722
          Height = 189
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
          ParentFont = False
          ReadOnly = True
          ScrollBars = ssBoth
          TabOrder = 1
          Text = ''
        end
      end
      object ScanList: TThemedVirtualList
        Left = 0
        Top = 24
        Width = 1192
        Height = 380
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = ScanResultMenu
        TabOrder = 1
        Columns = <
          item
            HeaderText = 'TIME'
            Width = 80
            Sortable = False
          end
          item
            HeaderText = 'PROCESS'
            Width = 200
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'PID'
            Width = 60
            Sortable = False
            Alignment = taRightJustify
            Tag = 2
          end
          item
            HeaderText = 'TRIGGER'
            Width = 70
            Sortable = False
            Tag = 3
          end
          item
            HeaderText = 'VERDICT'
            Width = 90
            Sortable = False
            Tag = 4
          end
          item
            HeaderText = 'SCANNED'
            Width = 75
            Sortable = False
            Alignment = taRightJustify
            Tag = 5
          end
          item
            HeaderText = 'SUSPICIOUS'
            Width = 85
            Sortable = False
            Alignment = taRightJustify
            Tag = 6
          end
          item
            HeaderText = 'PATCHED'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 7
          end
          item
            HeaderText = 'IAT'
            Width = 50
            Sortable = False
            Alignment = taRightJustify
            Tag = 8
          end
          item
            HeaderText = 'REPLACED'
            Width = 75
            Sortable = False
            Alignment = taRightJustify
            Tag = 9
          end
          item
            HeaderText = 'HDR MOD'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 10
          end
          item
            HeaderText = 'IMPLANTS'
            Width = 75
            Sortable = False
            Alignment = taRightJustify
            Tag = 11
          end
          item
            HeaderText = 'MS'
            Width = 70
            Sortable = False
            Alignment = taRightJustify
            Tag = 12
          end>
        HeaderHeight = 22
        FilterHeight = 22
        ShowGlobalSearch = True
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object HeurTab: TTabSheet
      Caption = 'Heuristics'
      object HeurInfoLabel: TThemedLabel
        Left = 0
        Top = 0
        Width = 1192
        Height = 24
        Align = alTop
        AutoSize = False
        Caption = 'Select a process in the Processes tab'
        Layout = tlCenter
      end
      object HeurList: TThemedVirtualList
        Left = 0
        Top = 24
        Width = 1192
        Height = 610
        StyleMode = stCompact
        Align = alClient
        ParentColor = False
        PopupMenu = ProcActionMenu
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'SEVERITY'
            Width = 80
            Sortable = False
          end
          item
            HeaderText = 'SCORE'
            Width = 60
            Sortable = False
            Alignment = taRightJustify
            Tag = 1
          end
          item
            HeaderText = 'RULE'
            Width = 130
            Sortable = False
            Tag = 2
          end
          item
            HeaderText = 'FINDING'
            Width = 900
            Sortable = False
            Tag = 3
          end>
        HeaderHeight = 22
        FilterHeight = 22
        GroupHeaderHeight = 20
        RowHeight = 20
        RowBadgeOptions.Anchor = vlibaCenterRight
        RowBadgeOptions.ClipMode = vlibcClipToTarget
        RowBadgeOptions.OffsetX = -8
        RowBadgeOptions.Scale = 1.000000000000000000
        RowBadgeOptions.Opacity = 1.000000000000000000
        RowBadgeOptions.DrawShadow = False
        CellBadgeOptions.Anchor = vlibaCenterRight
        CellBadgeOptions.ClipMode = vlibcClipToTarget
        CellBadgeOptions.OffsetX = -4
        CellBadgeOptions.Scale = 1.000000000000000000
        CellBadgeOptions.Opacity = 1.000000000000000000
        CellBadgeOptions.DrawShadow = False
        ItemHeight = 20
      end
    end
    object ActivityTab: TTabSheet
      Caption = 'Log'
      object ActivityLog: TThemedLogViewer
        Left = 0
        Top = 0
        Width = 1200
        Height = 554
        Align = alClient
        StyleMode = stCompact
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -12
        Font.Name = 'Consolas'
        Font.Style = []
        ParentFont = False
        MaxLines = 20000
        ShowDetails = False
        ShowLineNumbers = False
        ExplicitWidth = 1000
        ExplicitHeight = 634
      end
    end
    object PeTab: TTabSheet
      Caption = 'PE Analysis'
      object PePanel: TThemedPanel
        Left = 0
        Top = 0
        Width = 1192
        Height = 34
        Align = alTop
        ShowBorder = False
        TabOrder = 0
        object PePathBox: TThemedTextBox
          Left = 8
          Top = 5
          Width = 760
          Height = 20
          StyleMode = stCompact
          InnerPadding.Left = 6
          InnerPadding.Top = 5
          InnerPadding.Right = 6
          InnerPadding.Bottom = 5
          PlaceholderText = 'Full path of an executable or DLL'
          ShowClearButton = True
          TabOrder = 0
          Text = ''
        end
        object PeAnalyzeButton: TThemedButton
          Left = 776
          Top = 4
          Width = 90
          Height = 26
          ContentPadding.Left = 10
          ContentPadding.Top = 5
          ContentPadding.Right = 10
          ContentPadding.Bottom = 5
          Caption = 'Analyze'
          Constraints.MinHeight = 24
          Constraints.MinWidth = 24
          TabOrder = 1
        end
        object PeVerifyCheck: TThemedCheckBox
          Left = 876
          Top = 4
          Width = 200
          Height = 26
          StyleMode = stCompact
          Caption = 'Verify signature'
          Checked = True
          State = cbChecked
          TabOrder = 2
        end
      end
      object PeReportBox: TThemedTextBox
        Left = 0
        Top = 34
        Width = 1192
        Height = 493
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
        ParentFont = False
        ReadOnly = True
        ScrollBars = ssBoth
        TabOrder = 1
        Text = ''
      end
    end
  end
  object FileMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 24
    Top = 64
    object RefreshItem: TMenuItem
      Caption = 'Refresh now'
      ShortCut = 116
      OnClick = RefreshItemClick
    end
    object FileMenuSep1351: TMenuItem
      Caption = '-'
    end
    object OpenReportsItem: TMenuItem
      Caption = 'Open report folder'
      ShortCut = 24658
      OnClick = OpenReportsItemClick
    end
    object OpenPeItem: TMenuItem
      Caption = 'Open PE file...'
      ShortCut = 16464
      OnClick = OpenPeItemClick
    end
    object OpenHexFileItem: TMenuItem
      Caption = 'Open file in hex window...'
      ShortCut = 16456
      OnClick = HexWindowFileItemClick
    end
    object OpenLogItem: TMenuItem
      Caption = 'Open log file...'
      ShortCut = 16460
      OnClick = OpenLogItemClick
    end
    object OpenCaptureItem: TMenuItem
      Caption = 'Open capture folder'
      ShortCut = 49219
      OnClick = OpenCaptureItemClick
    end
    object SaveSnapshotItem: TMenuItem
      Caption = 'Save baseline snapshot...'
      ShortCut = 16450
      OnClick = SaveSnapshotItemClick
    end
    object CompareSnapshotItem: TMenuItem
      Caption = 'Compare with baseline...'
      ShortCut = 24642
      OnClick = CompareSnapshotItemClick
    end
    object ExportListItem: TMenuItem
      Caption = 'Export current list (CSV)...'
      ShortCut = 16453
      OnClick = ExportListItemClick
    end
    object ExportReportItem: TMenuItem
      Caption = 'Export report (HTML)...'
      ShortCut = 24645
      OnClick = ExportReportItemClick
    end
    object OptionsItem: TMenuItem
      Caption = 'Options...'
      ShortCut = 16463
      OnClick = OptionsItemClick
    end
    object FileMenuSep1392: TMenuItem
      Caption = '-'
    end
    object ExitItem: TMenuItem
      Caption = 'Exit'
      ShortCut = 16465
      OnClick = ExitItemClick
    end
  end
  object ViewMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 88
    Top = 64
    object TreeModeItem: TMenuItem
      Caption = 'Process tree'
      Checked = True
      ShortCut = 16468
      OnClick = TreeModeItemClick
    end
    object ViewMenuSep1408: TMenuItem
      Caption = '-'
    end
    object PauseItem: TMenuItem
      Caption = 'Pause live update'
      ShortCut = 16416
      OnClick = PauseItemClick
    end
    object AutoScrollItem: TMenuItem
      Caption = 'Auto-scroll ETW events'
      Checked = True
      ShortCut = 24659
      OnClick = ToggleItemClick
    end
    object ClearEventsItem: TMenuItem
      Caption = 'Clear ETW events'
      ShortCut = 24664
      OnClick = ClearEventsItemClick
    end
  end
  object ProcessMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 152
    Top = 64
    object ProcessKindItem: TMenuItem
      Caption = 'Kind: -'
      Enabled = False
    end
    object ProcessMenuSepKind: TMenuItem
      Caption = '-'
    end
    object EndProcessItem: TMenuItem
      Caption = 'End process...'
      ShortCut = 46
      OnClick = EndProcessItemClick
    end
    object OpenLocationItem: TMenuItem
      Caption = 'Open file location'
      ShortCut = 24655
      OnClick = OpenLocationItemClick
    end
    object CopyPidItem: TMenuItem
      Caption = 'Copy PID'
      ShortCut = 24649
      OnClick = CopyPidItemClick
    end
    object ProcessMenuSep1441: TMenuItem
      Caption = '-'
    end
    object AnalyzeImageItem: TMenuItem
      Caption = 'Analyze process image (PE)'
      ShortCut = 24656
      OnClick = AnalyzeImageItemClick
    end
    object DelphiImageItem: TMenuItem
      Caption = 'Analyze as Delphi program'
      ShortCut = 49220
      OnClick = DelphiImageItemClick
    end
    object NetImageItem: TMenuItem
      Caption = 'Analyze as .NET assembly'
      ShortCut = 49230
      OnClick = NetImageItemClick
    end
    object CompareImageItem: TMenuItem
      Caption = 'Compare image in memory with file'
      ShortCut = 24653
      OnClick = CompareImageItemClick
    end
    object HexImageItem: TMenuItem
      Caption = 'View process image in memory (hex)'
      ShortCut = 24648
      OnClick = HexProcessImageItemClick
    end
    object RecordCodeItem: TMenuItem
      Caption = 'Record executable memory (code recorder)...'
      ShortCut = 16466
      OnClick = RecordCodeItemClick
    end
    object DumpImageItem: TMenuItem
      Caption = 'Dump process image from memory'
      ShortCut = 16452
      OnClick = DumpProcessImageItemClick
    end
    object DumpRepairedItem: TMenuItem
      Caption = 'Dump process image (repaired) and open'
      ShortCut = 24644
      OnClick = DumpRepairedItemClick
    end
    object ProcessMenuSep1460: TMenuItem
      Caption = '-'
    end
    object PropertiesItem: TMenuItem
      Caption = 'File properties...'
      ShortCut = 32781
      OnClick = PropertiesItemClick
    end
    object CopyNameItem: TMenuItem
      Caption = 'Copy file name'
      ShortCut = 24654
      OnClick = CopyNameItemClick
    end
    object CopyPathItem: TMenuItem
      Caption = 'Copy full path'
      ShortCut = 24652
      OnClick = CopyPathItemClick
    end
  end
  object ScanMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 216
    Top = 64
    object ScanSelectedItem: TMenuItem
      Caption = 'Scan selected process'
      ShortCut = 117
      OnClick = ScanSelectedItemClick
    end
    object ScanAllItem: TMenuItem
      Caption = 'Scan all processes'
      ShortCut = 8309
      OnClick = ScanAllItemClick
    end
    object CancelScansItem: TMenuItem
      Caption = 'Stop all scans'
      ShortCut = 32885
      OnClick = CancelScansItemClick
    end
    object ScanMenuSep1492: TMenuItem
      Caption = '-'
    end
    object AutoScanItem: TMenuItem
      Caption = 'Auto-scan new processes'
      Checked = True
      OnClick = ToggleItemClick
    end
    object HooksItem: TMenuItem
      Caption = 'Scan hooks and patches'
      Checked = True
      OnClick = ToggleItemClick
    end
    object ShellcodeItem: TMenuItem
      Caption = 'Scan for shellcode'
      Checked = True
      OnClick = ToggleItemClick
    end
    object IatItem: TMenuItem
      Caption = 'Scan IAT hooks'
      OnClick = ToggleItemClick
    end
    object ThreadScanItem: TMenuItem
      Caption = 'Scan thread contexts'
      OnClick = ToggleItemClick
    end
    object DataScanItem: TMenuItem
      Caption = 'Scan non-executable data'
      OnClick = ToggleItemClick
    end
    object SaveReportsItem: TMenuItem
      Caption = 'Save reports of suspicious scans'
      Checked = True
      OnClick = ToggleItemClick
    end
    object ScanMenuSep1527: TMenuItem
      Caption = '-'
    end
    object OpenScanDumpsItem: TMenuItem
      Caption = 'Open scan dump folder'
      OnClick = OpenScanDumpsItemClick
    end
    object ClearScansItem: TMenuItem
      Caption = 'Clear scan results'
      ShortCut = 24622
      OnClick = ClearScansItemClick
    end
  end
  object ProcessContextMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 280
    Top = 64
    object CtxInspectItem: TMenuItem
      Caption = 'Open inspector'
      OnClick = InspectItemClick
    end
    object CtxScanItem: TMenuItem
      Caption = 'Scan process'
      OnClick = ScanSelectedItemClick
    end
    object CtxShowScanItem: TMenuItem
      Caption = 'Show scan result'
      OnClick = ShowScanResultItemClick
    end
    object ProcessContextMenuSep1554: TMenuItem
      Caption = '-'
    end
    object CtxHexImageItem: TMenuItem
      Caption = 'View image in memory (hex)'
      OnClick = HexProcessImageItemClick
    end
    object CtxHexWindowImageItem: TMenuItem
      Caption = 'Open image in hex window'
      OnClick = HexWindowImageItemClick
    end
    object CtxDumpImageItem: TMenuItem
      Caption = 'Dump image from memory'
      OnClick = DumpProcessImageItemClick
    end
    object CtxDumpRepairedItem: TMenuItem
      Caption = 'Dump image (repaired) and open'
      OnClick = DumpRepairedItemClick
    end
    object CtxCaptureItem: TMenuItem
      Caption = 'Capture memory evidence now'
      OnClick = CaptureProcessItemClick
    end
    object CtxShowMemoryItem: TMenuItem
      Tag = 3
      Caption = 'Show memory regions'
      OnClick = ShowTabItemClick
    end
    object CtxShowModulesItem: TMenuItem
      Tag = 1
      Caption = 'Show modules'
      OnClick = ShowTabItemClick
    end
    object CtxShowThreadsItem: TMenuItem
      Tag = 2
      Caption = 'Show threads'
      OnClick = ShowTabItemClick
    end
    object CtxShowHandlesItem: TMenuItem
      Tag = 4
      Caption = 'Show handles'
      OnClick = ShowTabItemClick
    end
    object ProcessContextMenuSep1589: TMenuItem
      Caption = '-'
    end
    object CtxAnalyzeItem: TMenuItem
      Caption = 'Analyze image (PE window)'
      OnClick = AnalyzeImageItemClick
    end
    object CtxCompareItem: TMenuItem
      Caption = 'Compare image in memory with file'
      OnClick = CompareImageItemClick
    end
    object CtxLocationItem: TMenuItem
      Caption = 'Open file location'
      OnClick = OpenLocationItemClick
    end
    object CtxPropertiesItem: TMenuItem
      Caption = 'File properties...'
      OnClick = PropertiesItemClick
    end
    object ProcessContextMenuSep1608: TMenuItem
      Caption = '-'
    end
    object CtxCopyNameItem: TMenuItem
      Caption = 'Copy file name'
      OnClick = CopyNameItemClick
    end
    object CtxCopyPathItem: TMenuItem
      Caption = 'Copy full path'
      OnClick = CopyPathItemClick
    end
    object CtxCopyItem: TMenuItem
      Caption = 'Copy PID'
      OnClick = CopyPidItemClick
    end
    object ProcessContextMenuSep1623: TMenuItem
      Caption = '-'
    end
    object CtxTrustFileItem: TMenuItem
      Caption = 'Trust this file'
      OnClick = TrustFileItemClick
    end
    object CtxTrustSignerItem: TMenuItem
      Caption = 'Trust this signer'
      OnClick = TrustSignerItemClick
    end
    object CtxUntrustItem: TMenuItem
      Caption = 'Remove trust'
      OnClick = UntrustItemClick
    end
    object ProcessContextMenuSep1638: TMenuItem
      Caption = '-'
    end
    object CtxEndItem: TMenuItem
      Caption = 'End process...'
      OnClick = EndProcessItemClick
    end
  end
  object MemoryContextMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 408
    Top = 64
    object CtxMemHexItem: TMenuItem
      Caption = 'Show region in hex view'
      OnClick = HexRegionItemClick
    end
    object CtxMemHexWindowItem: TMenuItem
      Caption = 'Open region in hex window'
      OnClick = HexWindowRegionItemClick
    end
    object CtxMemDumpItem: TMenuItem
      Caption = 'Dump region to file'
      OnClick = DumpRegionItemClick
    end
    object CtxMemPeItem: TMenuItem
      Caption = 'Open region as PE image'
      OnClick = MemoryPeItemClick
    end
    object MemoryContextMenuSep1665: TMenuItem
      Caption = '-'
    end
    object CtxMemCopyItem: TMenuItem
      Caption = 'Copy base address'
      OnClick = CopyRegionAddressItemClick
    end
  end
  object FindingContextMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 472
    Top = 64
    object CtxFindingHexItem: TMenuItem
      Caption = 'Show module memory in hex view'
      OnClick = HexFindingItemClick
    end
  end
  object ModuleContextMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 344
    Top = 64
    object CtxModHexItem: TMenuItem
      Caption = 'View module memory in hex'
      OnClick = HexModuleMemoryItemClick
    end
    object CtxModHexWindowItem: TMenuItem
      Caption = 'Open module in hex window'
      OnClick = HexWindowModuleItemClick
    end
    object CtxModFileHexItem: TMenuItem
      Caption = 'View file on disk in hex'
      OnClick = HexModuleFileItemClick
    end
    object CtxModDumpItem: TMenuItem
      Caption = 'Dump module memory to file'
      OnClick = DumpModuleItemClick
    end
    object ModuleContextMenuSep1700: TMenuItem
      Caption = '-'
    end
    object CtxModAnalyzeItem: TMenuItem
      Caption = 'Analyze module (PE window)'
      OnClick = AnalyzeModuleItemClick
    end
    object CtxModCompareItem: TMenuItem
      Caption = 'Compare module in memory with file'
      OnClick = CompareModuleItemClick
    end
    object CtxModLocationItem: TMenuItem
      Caption = 'Open file location'
      OnClick = OpenModuleLocationItemClick
    end
    object ModuleContextMenuSep1715: TMenuItem
      Caption = '-'
    end
    object CtxModCopyNameItem: TMenuItem
      Caption = 'Copy module name'
      OnClick = CopyModuleNameItemClick
    end
    object CtxModCopyPathItem: TMenuItem
      Caption = 'Copy module path'
      OnClick = CopyModulePathItemClick
    end
  end
  object ProcActionMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 600
    Top = 64
    object PaInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object PaShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object PaScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object ProcActionMenuSep1745: TMenuItem
      Caption = '-'
    end
    object PaPe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object PaCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object PaHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object PaHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object PaLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object ProcActionMenuSep1773: TMenuItem
      Caption = '-'
    end
    object PaCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object PaCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object PaCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object PaCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object PaCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object ProcActionMenuSep1801: TMenuItem
      Caption = '-'
    end
    object PaTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object PaTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object ProcActionMenuSep1814: TMenuItem
      Caption = '-'
    end
    object PaCapture: TMenuItem
      Tag = 20
      Caption = 'Capture memory evidence now'
      OnClick = ProcessActionClick
    end
    object PaSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object PaResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object PaEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object AlertMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 664
    Top = 64
    object AlCopy: TMenuItem
      Caption = 'Copy alert text'
      OnClick = AlertCopyItemClick
    end
    object AlertMenuSep1840: TMenuItem
      Caption = '-'
    end
    object AlInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object AlShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object AlScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object AlertMenuSep1858: TMenuItem
      Caption = '-'
    end
    object AlPe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object AlCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object AlHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object AlHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object AlLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object AlertMenuSep1886: TMenuItem
      Caption = '-'
    end
    object AlCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object AlCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object AlCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object AlCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object AlCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object AlertMenuSep1914: TMenuItem
      Caption = '-'
    end
    object AlTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object AlTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object AlertMenuSep1927: TMenuItem
      Caption = '-'
    end
    object AlSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object AlResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object AlEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object NetworkMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 728
    Top = 64
    object NetCopyLocal: TMenuItem
      Tag = 1
      Caption = 'Copy local address'
      OnClick = NetworkCopyItemClick
    end
    object NetCopyRemote: TMenuItem
      Tag = 2
      Caption = 'Copy remote address'
      OnClick = NetworkCopyItemClick
    end
    object NetCopyRow: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
    object NetworkMenuSep1963: TMenuItem
      Caption = '-'
    end
    object NeInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object NeShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object NeScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object NetworkMenuSep1981: TMenuItem
      Caption = '-'
    end
    object NePe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object NeCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object NeHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object NeHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object NeLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object NetworkMenuSep2009: TMenuItem
      Caption = '-'
    end
    object NeCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object NeCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object NeCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object NeCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object NeCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object NetworkMenuSep2037: TMenuItem
      Caption = '-'
    end
    object NeTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object NeTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object NetworkMenuSep2050: TMenuItem
      Caption = '-'
    end
    object NeSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object NeResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object NeEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object EtwMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 792
    Top = 64
    object EtwCopyRow: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
    object EtwMenuSep2076: TMenuItem
      Caption = '-'
    end
    object EtInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object EtShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object EtScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object EtwMenuSep2094: TMenuItem
      Caption = '-'
    end
    object EtPe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object EtCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object EtHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object EtHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object EtLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object EtwMenuSep2122: TMenuItem
      Caption = '-'
    end
    object EtCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object EtCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object EtCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object EtCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object EtCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object EtwMenuSep2150: TMenuItem
      Caption = '-'
    end
    object EtTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object EtTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object EtwMenuSep2163: TMenuItem
      Caption = '-'
    end
    object EtSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object EtResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object EtEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object ScanResultMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 856
    Top = 64
    object ScReport: TMenuItem
      Caption = 'Open saved report'
      OnClick = OpenScanReportItemClick
    end
    object ScCopyRow: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
    object ScanResultMenuSep2193: TMenuItem
      Caption = '-'
    end
    object ScInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object ScShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object ScScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object ScanResultMenuSep2211: TMenuItem
      Caption = '-'
    end
    object ScPe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object ScCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object ScHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object ScHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object ScLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object ScanResultMenuSep2239: TMenuItem
      Caption = '-'
    end
    object ScCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object ScCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object ScCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object ScCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object ScCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object ScanResultMenuSep2267: TMenuItem
      Caption = '-'
    end
    object ScTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object ScTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object ScanResultMenuSep2280: TMenuItem
      Caption = '-'
    end
    object ScSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object ScResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object ScEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object ThreadMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 920
    Top = 64
    object ThHex: TMenuItem
      Tag = 1
      Caption = 'Open start address in hex window'
      OnClick = ThreadHexItemClick
    end
    object ThDisasm: TMenuItem
      Tag = 2
      Caption = 'Disassemble start address'
      OnClick = ThreadHexItemClick
    end
    object ThCopy: TMenuItem
      Caption = 'Copy start address'
      OnClick = ThreadCopyItemClick
    end
    object ThCopyRow: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
    object ThreadMenuSep2320: TMenuItem
      Caption = '-'
    end
    object ThInspect: TMenuItem
      Tag = 1
      Caption = 'Open inspector'
      OnClick = ProcessActionClick
    end
    object ThShow: TMenuItem
      Tag = 2
      Caption = 'Show in the Processes tab'
      OnClick = ProcessActionClick
    end
    object ThScan: TMenuItem
      Tag = 3
      Caption = 'Scan process'
      OnClick = ProcessActionClick
    end
    object ThreadMenuSep2338: TMenuItem
      Caption = '-'
    end
    object ThPe: TMenuItem
      Tag = 4
      Caption = 'Analyze image (PE window)'
      OnClick = ProcessActionClick
    end
    object ThCompare: TMenuItem
      Tag = 5
      Caption = 'Compare image in memory with file'
      OnClick = ProcessActionClick
    end
    object ThHexMem: TMenuItem
      Tag = 6
      Caption = 'Open image in hex window (memory)'
      OnClick = ProcessActionClick
    end
    object ThHexFile: TMenuItem
      Tag = 7
      Caption = 'Open file in hex window (disk)'
      OnClick = ProcessActionClick
    end
    object ThLoc: TMenuItem
      Tag = 8
      Caption = 'Open file location'
      OnClick = ProcessActionClick
    end
    object ThreadMenuSep2366: TMenuItem
      Caption = '-'
    end
    object ThCopyName: TMenuItem
      Tag = 10
      Caption = 'Copy file name'
      OnClick = ProcessActionClick
    end
    object ThCopyPath: TMenuItem
      Tag = 11
      Caption = 'Copy full path'
      OnClick = ProcessActionClick
    end
    object ThCopyPid: TMenuItem
      Tag = 12
      Caption = 'Copy PID'
      OnClick = ProcessActionClick
    end
    object ThCopyCmd: TMenuItem
      Tag = 13
      Caption = 'Copy command line'
      OnClick = ProcessActionClick
    end
    object ThCopyHash: TMenuItem
      Tag = 14
      Caption = 'Copy SHA-256'
      OnClick = ProcessActionClick
    end
    object ThreadMenuSep2394: TMenuItem
      Caption = '-'
    end
    object ThTrustFile: TMenuItem
      Tag = 15
      Caption = 'Trust this file'
      OnClick = ProcessActionClick
    end
    object ThTrustSigner: TMenuItem
      Tag = 16
      Caption = 'Trust this signer'
      OnClick = ProcessActionClick
    end
    object ThreadMenuSep2407: TMenuItem
      Caption = '-'
    end
    object ThSuspend: TMenuItem
      Tag = 17
      Caption = 'Suspend process'
      OnClick = ProcessActionClick
    end
    object ThResume: TMenuItem
      Tag = 18
      Caption = 'Resume process'
      OnClick = ProcessActionClick
    end
    object ThEnd: TMenuItem
      Tag = 19
      Caption = 'End process...'
      OnClick = ProcessActionClick
    end
  end
  object RowMenu: TThemedPopupMenu
    OwnerDraw = True
    Left = 984
    Top = 64
    object RowCopy: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
    object RowExport: TMenuItem
      Caption = 'Export list (CSV)...'
      OnClick = ExportListItemClick
    end
  end
end
