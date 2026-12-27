object frmPe: TfrmPe
  Left = 0
  Top = 0
  Caption = 'PE'
  ClientHeight = 800
  ClientWidth = 1380
  Color = clWindow
  Constraints.MinHeight = 480
  Constraints.MinWidth = 800
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poDefaultPosOnly
  OnClose = FormClose
  OnCloseQuery = FormCloseQuery
  OnCreate = FormCreate
  OnDestroy = FormDestroy
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 1380
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object PePathBox: TThemedTextBox
      Left = 8
      Top = 6
      Width = 280
      Height = 26
      StyleMode = stCompact
      InnerPadding.Left = 6
      InnerPadding.Top = 5
      InnerPadding.Right = 6
      InnerPadding.Bottom = 5
      PlaceholderText = 'Path of a PE file (Enter to open)'
      ShowClearButton = True
      TabOrder = 0
      Text = ''
    end
    object OpenButton: TThemedButton
      Left = 296
      Top = 5
      Width = 66
      Height = 28
      Caption = 'Open...'
      TabOrder = 1
    end
    object EntryButton: TThemedButton
      Left = 366
      Top = 5
      Width = 96
      Height = 28
      Caption = 'Entry point'
      TabOrder = 2
    end
    object DisasmButton: TThemedButton
      Left = 466
      Top = 5
      Width = 100
      Height = 28
      Caption = 'Disassemble'
      TabOrder = 3
    end
    object UndoButton: TThemedButton
      Left = 570
      Top = 5
      Width = 56
      Height = 28
      Caption = 'Undo'
      TabOrder = 4
    end
    object RedoButton: TThemedButton
      Left = 630
      Top = 5
      Width = 56
      Height = 28
      Caption = 'Redo'
      TabOrder = 5
    end
    object SaveAsButton: TThemedButton
      Left = 690
      Top = 5
      Width = 84
      Height = 28
      Caption = 'Save as...'
      TabOrder = 6
    end
    object ChecksumButton: TThemedButton
      Left = 778
      Top = 5
      Width = 108
      Height = 28
      Caption = 'Fix checksum'
      TabOrder = 7
    end
    object CompareFileButton: TThemedButton
      Left = 890
      Top = 5
      Width = 92
      Height = 28
      Caption = 'Compare...'
      TabOrder = 8
    end
    object ReparseButton: TThemedButton
      Left = 986
      Top = 5
      Width = 84
      Height = 28
      Caption = 'Re-parse'
      TabOrder = 9
    end
    object ImportsButton: TThemedButton
      Left = 1076
      Top = 5
      Width = 122
      Height = 28
      Caption = 'Add imports...'
      TabOrder = 10
    end
    object GotoBox: TThemedTextBox
      Left = 1204
      Top = 6
      Width = 110
      Height = 26
      StyleMode = stCompact
      InnerPadding.Left = 6
      InnerPadding.Top = 5
      InnerPadding.Right = 6
      InnerPadding.Bottom = 5
      PlaceholderText = 'Go to: offset, r:RVA, v:VA'
      TabOrder = 10
      Text = ''
    end
    object AddrButton: TThemedButton
      Left = 1320
      Top = 5
      Width = 56
      Height = 28
      Caption = 'Raw'
      TabOrder = 11
    end
  end
  object FileTabs: TThemedTabControl
    Left = 0
    Top = 38
    Width = 1380
    Height = 34
    Align = alTop
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 1
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmActiveAndHovered
    TabHeaderHeight = 30
  end
  object NoteBar: TThemedIdeNotificationBar
    Left = 0
    Top = 96
    Width = 1380
    Height = 40
    Align = alTop
    CompactMode = True
    Visible = False
    ShowCountdown = True
    MaxStackItems = 3
  end
  object ExportPanel: TThemedPanel
    Left = 0
    Top = 136
    Width = 1380
    Height = 30
    Align = alTop
    ShowBorder = False
    Visible = False
    TabOrder = 5
    object ExportProgress: TThemedProgressBar
      Left = 8
      Top = 8
      Width = 300
      Height = 14
      StyleMode = stCompact
      Maximum = 100
    end
    object ExportLabel: TThemedLabel
      Left = 322
      Top = 2
      Width = 640
      Height = 26
      AutoSize = False
      Caption = ''
      Layout = tlCenter
    end
    object ExportCancelButton: TThemedButton
      Left = 972
      Top = 1
      Width = 90
      Height = 28
      Caption = 'Cancel'
      TabOrder = 0
    end
  end
  object SummaryLabel: TThemedLabel
    Left = 0
    Top = 72
    Width = 1380
    Height = 24
    Align = alTop
    AutoSize = False
    Caption = 'Open a file to inspect it'
    Layout = tlCenter
  end
  object TreePanel: TThemedPanel
    Left = 0
    Top = 38
    Width = 330
    Height = 760
    Align = alLeft
    ShowBorder = False
    TabOrder = 1
    object TreeFilterBox: TThemedTextBox
      Left = 0
      Top = 0
      Width = 330
      Height = 28
      StyleMode = stCompact
      Align = alTop
      InnerPadding.Left = 6
      InnerPadding.Top = 5
      InnerPadding.Right = 6
      InnerPadding.Bottom = 5
      PlaceholderText = 'Filter the structure'
      ShowClearButton = True
      TabOrder = 0
      Text = ''
    end
    object StructureTree: TThemedTreeView
      Left = 0
      Top = 28
      Width = 330
      Height = 732
      StyleMode = stCompact
      Align = alClient
      HideSelection = False
      ReadOnly = True
      ShowStatusColor = True
      TabOrder = 1
      PopupMenu = TreeMenu
    end
  end
  object TreeSplitter: TThemedSplitter
    Left = 330
    Top = 38
    Width = 7
    Height = 7
    Align = alLeft
    ResizeControl = TreePanel
    MinSize = 80
    MinRemainingSize = 120
    TabOrder = 2
  end
  object RightPanel: TThemedPanel
    Left = 337
    Top = 38
    Width = 943
    Height = 760
    Align = alClient
    ShowBorder = False
    TabOrder = 3
    object FieldList: TThemedVirtualList
      Left = 0
      Top = 0
      Width = 800
      Height = 300
      StyleMode = stCompact
      Align = alTop
      ParentColor = False
      TabOrder = 0
      Columns = <
        item
          HeaderText = 'FIELD'
          Width = 230
          Sortable = False
        end
        item
          HeaderText = 'OFFSET'
          Width = 150
          Sortable = False
          Tag = 1
        end
        item
          HeaderText = 'SIZE'
          Width = 60
          Alignment = taRightJustify
          Sortable = False
          Tag = 2
        end
        item
          HeaderText = 'VALUE'
          Width = 230
          Sortable = False
          Tag = 3
        end
        item
          HeaderText = 'MEANING'
          Width = 520
          Sortable = False
          Tag = 4
        end>
      HeaderHeight = 22
      ShowGlobalSearch = True
      PopupMenu = FieldMenu
    end
    object FieldSplitter: TThemedSplitter
      Left = 0
      Top = 300
      Width = 7
      Height = 7
      Align = alTop
      ResizeControl = FieldList
      MinSize = 80
      MinRemainingSize = 120
      TabOrder = 1
    end
    object BottomTabs: TThemedTabControl
      Left = 0
      Top = 307
      Width = 943
      Height = 453
      ActivePage = HexSheet
      Align = alClient
      DoubleBuffered = True
      ParentDoubleBuffered = False
      TabOrder = 2
      StyleElements = []
      StyleMode = stCompact
      CloseButtonMode = tcbmNone
      TabHeaderHorizontalPadding = 12
      TabHeaderHeight = 28
      object HexSheet: TTabSheet
        Caption = 'Hex'
        object HexBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 935
          Height = 32
          Align = alTop
          ShowBorder = False
          TabOrder = 0
            object HexFindButton: TThemedButton
              Left = 6
              Top = 3
              Width = 76
              Height = 26
              Caption = 'Find...'
              TabOrder = 0
            end
            object HexReplaceButton: TThemedButton
              Left = 86
              Top = 3
              Width = 92
              Height = 26
              Caption = 'Replace...'
              TabOrder = 1
            end
            object HexFindNextButton: TThemedButton
              Left = 182
              Top = 3
              Width = 60
              Height = 26
              Caption = 'Next'
              TabOrder = 2
            end
            object HexFindPrevButton: TThemedButton
              Left = 246
              Top = 3
              Width = 80
              Height = 26
              Caption = 'Previous'
              TabOrder = 3
            end
            object HexFillButton: TThemedButton
              Left = 334
              Top = 3
              Width = 60
              Height = 26
              Caption = 'Fill...'
              TabOrder = 4
            end
            object HexNopButton: TThemedButton
              Left = 398
              Top = 3
              Width = 52
              Height = 26
              Caption = 'NOP'
              TabOrder = 5
            end
            object HexHintLabel: TThemedLabel
              Left = 462
              Top = 3
              Width = 458
              Height = 26
              AutoSize = False
              Caption = 'Hex pattern: 4D 5A ?? 00 (?? is any byte), 4?&F0 (mask); also text and numbers.  Ctrl+F, Ctrl+H, F3'
              Layout = tlCenter
            end
          end
        object HexMap: TThemedIDEScrollBar
          Left = 909
          Top = 0
          Width = 26
          Height = 415
          Align = alRight
          TabOrder = 1
          ShowHint = True
          MarkerWidth = 9
          Minimum = 0
          Maximum = 100
          LargeChange = 24
        end
        object HexEditor: TThemedHexEditor
          Left = 0
          Top = 0
          Width = 935
          Height = 415
          Align = alClient
          Font.Charset = DEFAULT_CHARSET
          Font.Color = clWindowText
          Font.Height = -13
          Font.Name = 'Consolas'
          Font.Style = []
          PopupMenu = HexMenu
          TabOrder = 0
        end
      end
      object DisasmSheet: TTabSheet
        Caption = 'Disassembly'
        object DisasmBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 935
          Height = 30
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object ArchLabel: TThemedLabel
            Left = 8
            Top = 2
            Width = 110
            Height = 26
            AutoSize = False
            Caption = 'Instruction set:'
            Layout = tlCenter
          end
          object ArchCombo: TThemedComboBox
            Left = 122
            Top = 2
            Width = 200
            Height = 26
            TabOrder = 0
          end
        end
        object DisasmList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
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
      object DiffSheet: TTabSheet
        Caption = 'Differences'
        object DiffBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 800
          Height = 62
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object DiffPrevButton: TThemedButton
            Left = 6
            Top = 4
            Width = 56
            Height = 26
            Caption = 'Prev'
            TabOrder = 0
          end
          object DiffNextButton: TThemedButton
            Left = 66
            Top = 4
            Width = 56
            Height = 26
            Caption = 'Next'
            TabOrder = 1
          end
          object DiffCopyButton: TThemedButton
            Left = 126
            Top = 4
            Width = 84
            Height = 26
            Caption = 'Copy list'
            TabOrder = 2
          end
          object DiffSaveButton: TThemedButton
            Left = 214
            Top = 4
            Width = 96
            Height = 26
            Caption = 'Save list...'
            TabOrder = 3
          end
          object DiffSideButton: TThemedButton
            Left = 314
            Top = 4
            Width = 104
            Height = 26
            Caption = 'Side by side'
            TabOrder = 6
          end
          object DiffFilterCombo: TThemedComboBox
            Left = 426
            Top = 4
            Width = 170
            Height = 26
            TabOrder = 4
          end
          object DiffNoiseCheck: TThemedCheckBox
            Left = 606
            Top = 4
            Width = 260
            Height = 26
            StyleMode = stCompact
            Caption = 'Hide time stamp and checksum'
            TabOrder = 5
          end
          object DiffInfoLabel: TThemedLabel
            Left = 8
            Top = 34
            Width = 780
            Height = 24
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object DiffList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'RVA'
              Width = 110
              Sortable = False
            end
            item
              HeaderText = 'SIZE'
              Width = 80
              Alignment = taRightJustify
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'SECTION'
              Width = 130
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'MEANING'
              Width = 600
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
        end
      end
      object ChangesSheet: TTabSheet
        Caption = 'Changes'
        object ChangeBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 800
          Height = 62
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object ChangeRevertButton: TThemedButton
            Left = 6
            Top = 4
            Width = 120
            Height = 26
            Caption = 'Revert selected'
            TabOrder = 0
          end
          object ChangeCopyButton: TThemedButton
            Left = 130
            Top = 4
            Width = 84
            Height = 26
            Caption = 'Copy list'
            TabOrder = 1
          end
          object ChangeSaveListButton: TThemedButton
            Left = 218
            Top = 4
            Width = 96
            Height = 26
            Caption = 'Save list...'
            TabOrder = 2
          end
          object ChangeSavePatchButton: TThemedButton
            Left = 318
            Top = 4
            Width = 100
            Height = 26
            Caption = 'Save patch...'
            TabOrder = 3
          end
          object ChangeLoadPatchButton: TThemedButton
            Left = 422
            Top = 4
            Width = 104
            Height = 26
            Caption = 'Load patch...'
            TabOrder = 4
          end
          object ChangeInfoLabel: TThemedLabel
            Left = 8
            Top = 34
            Width = 780
            Height = 24
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object ChangeList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = '#'
              Width = 46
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
              HeaderText = 'KIND'
              Width = 90
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'SIZE'
              Width = 70
              Alignment = taRightJustify
              Sortable = False
              Tag = 3
            end
            item
              HeaderText = 'WHERE'
              Width = 280
              Sortable = False
              Tag = 4
            end
            item
              HeaderText = 'OLD BYTES'
              Width = 230
              Sortable = False
              Tag = 5
            end
            item
              HeaderText = 'NEW BYTES'
              Width = 230
              Sortable = False
              Tag = 6
            end>
          HeaderHeight = 22
          Font.Charset = DEFAULT_CHARSET
          Font.Color = clWindowText
          Font.Height = -12
          Font.Name = 'Consolas'
          Font.Style = []
        end
      end
      object CommentsSheet: TTabSheet
        Caption = 'Comments'
        object CommentBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 935
          Height = 62
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object CommentRemoveButton: TThemedButton
            Left = 6
            Top = 4
            Width = 126
            Height = 26
            Caption = 'Remove selected'
            TabOrder = 0
          end
          object CommentCopyButton: TThemedButton
            Left = 136
            Top = 4
            Width = 84
            Height = 26
            Caption = 'Copy list'
            TabOrder = 1
          end
          object CommentSaveButton: TThemedButton
            Left = 224
            Top = 4
            Width = 116
            Height = 26
            Caption = 'Export JSON...'
            TabOrder = 2
          end
          object CommentLoadButton: TThemedButton
            Left = 344
            Top = 4
            Width = 116
            Height = 26
            Caption = 'Import JSON...'
            TabOrder = 3
          end
          object CommentInfoLabel: TThemedLabel
            Left = 8
            Top = 34
            Width = 900
            Height = 24
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object CommentList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'OFFSET'
              Width = 110
              Sortable = False
            end
            item
              HeaderText = 'RVA'
              Width = 110
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'WHERE'
              Width = 280
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'COMMENT'
              Width = 520
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
        end
      end
      object IdentSheet: TTabSheet
        Caption = 'Identify'
        object IdentInfoLabel: TThemedLabel
          Left = 0
          Top = 0
          Width = 935
          Height = 28
          Align = alTop
          AutoSize = False
          Caption = ''
          Layout = tlCenter
        end
        object IdentList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'TYPE'
              Width = 120
              Sortable = False
            end
            item
              HeaderText = 'NAME'
              Width = 260
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'VERSION'
              Width = 140
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'INFO'
              Width = 330
              Sortable = False
              Tag = 3
            end
            item
              HeaderText = 'ENGINE TEXT'
              Width = 420
              Sortable = False
              Tag = 4
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
        end
      end
      object InsightSheet: TTabSheet
        Caption = 'Insights'
        object InsightBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 935
          Height = 30
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object InsightCombo: TThemedComboBox
            Left = 6
            Top = 2
            Width = 170
            Height = 26
            TabOrder = 0
          end
          object InsightInfoLabel: TThemedLabel
            Left = 188
            Top = 2
            Width = 740
            Height = 26
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object InsightList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'KIND'
              Width = 160
              Sortable = False
            end
            item
              HeaderText = 'ITEM'
              Width = 420
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'DETAIL'
              Width = 320
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'WHERE'
              Width = 150
              Sortable = False
              Tag = 3
            end>
          HeaderHeight = 22
          ShowGlobalSearch = True
        end
      end
      object SectionsSheet: TTabSheet
        Caption = 'Sections'
        object SectionList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'NAME'
              Width = 80
              Sortable = False
            end
            item
              HeaderText = 'VIRTUAL'
              Width = 140
              Sortable = False
              Tag = 1
            end
            item
              HeaderText = 'VSIZE'
              Width = 80
              Alignment = taRightJustify
              Sortable = False
              Tag = 2
            end
            item
              HeaderText = 'RAW'
              Width = 140
              Sortable = False
              Tag = 3
            end
            item
              HeaderText = 'RSIZE'
              Width = 80
              Alignment = taRightJustify
              Sortable = False
              Tag = 4
            end
            item
              HeaderText = 'ENTROPY'
              Width = 74
              Alignment = taRightJustify
              Sortable = False
              Tag = 5
            end
            item
              HeaderText = 'FLAGS'
              Width = 90
              Sortable = False
              Tag = 6
            end
            item
              HeaderText = 'MEMORY / FILE'
              Width = 300
              Sortable = False
              Tag = 7
            end>
          HeaderHeight = 22
        end
      end
      object EntropySheet: TTabSheet
        Caption = 'Entropy'
        object EntropyImage: TImage
          Left = 0
          Top = 0
          Width = 935
          Height = 415
          Align = alClient
          Stretch = True
        end
      end
      object StringsSheet: TTabSheet
        Caption = 'Strings'
        object StringBar: TThemedPanel
          Left = 0
          Top = 0
          Width = 935
          Height = 30
          Align = alTop
          ShowBorder = False
          TabOrder = 1
          object StringCaseCheck: TThemedCheckBox
            Left = 6
            Top = 2
            Width = 140
            Height = 26
            StyleMode = stCompact
            Caption = 'Case sensitive'
            TabOrder = 0
          end
          object StringRegexCheck: TThemedCheckBox
            Left = 152
            Top = 2
            Width = 170
            Height = 26
            StyleMode = stCompact
            Caption = 'Regular expression'
            TabOrder = 1
          end
          object StringTypeCombo: TThemedComboBox
            Left = 330
            Top = 2
            Width = 130
            Height = 26
            TabOrder = 2
          end
          object StringInfoLabel: TThemedLabel
            Left = 472
            Top = 2
            Width = 440
            Height = 26
            AutoSize = False
            Caption = ''
            Layout = tlCenter
          end
        end
        object StringList: TThemedVirtualList
          Left = 0
          Top = 0
          Width = 800
          Height = 415
          StyleMode = stCompact
          Align = alClient
          ParentColor = False
          TabOrder = 0
          Columns = <
            item
              HeaderText = 'OFFSET'
              Width = 110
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
              Width = 700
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
      object PreviewSheet: TTabSheet
        Caption = 'Preview'
        object PreviewImagePanel: TThemedPanel
          Left = 0
          Top = 0
          Width = 280
          Height = 415
          Align = alRight
          ShowBorder = False
          TabOrder = 1
          Visible = False
          object PreviewImage: TImage
            Left = 0
            Top = 0
            Width = 280
            Height = 415
            Align = alClient
            Center = True
            Proportional = True
            Transparent = True
          end
        end
        object PreviewBox: TThemedTextBox
          Left = 0
          Top = 0
          Width = 935
          Height = 415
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
  object HexMenu: TThemedPopupMenu
    Left = 40
    Top = 120
  end
  object FieldMenu: TThemedPopupMenu
    Left = 80
    Top = 120
    object FollowItem: TMenuItem
      Caption = 'Follow the value in the hex view'
      OnClick = FollowItemClick
    end
    object DisasmFieldItem: TMenuItem
      Caption = 'Disassemble here'
      OnClick = DisasmFieldItemClick
    end
    object EditValueItem: TMenuItem
      Caption = 'Edit value...'
      OnClick = EditValueItemClick
    end
    object CommentItem: TMenuItem
      Caption = 'Comment...'
      OnClick = CommentItemClick
    end
    object CopyValueItem: TMenuItem
      Caption = 'Copy value'
      OnClick = CopyValueItemClick
    end
    object CopyRowItem: TMenuItem
      Caption = 'Copy row'
      OnClick = CopyRowItemClick
    end
  end
  object TreeMenu: TThemedPopupMenu
    Left = 120
    Top = 120
    object SaveNodeItem: TMenuItem
      Caption = 'Save the bytes of this node...'
      OnClick = SaveNodeItemClick
    end
    object RemoveOverlayItem: TMenuItem
      Caption = 'Remove the overlay'
      OnClick = RemoveOverlayItemClick
    end
    object ClearRichItem: TMenuItem
      Caption = 'Clear the Rich header'
      OnClick = ClearRichItemClick
    end
    object CopyNodeItem: TMenuItem
      Caption = 'Copy the node name'
      OnClick = CopyNodeItemClick
    end
  end
end
