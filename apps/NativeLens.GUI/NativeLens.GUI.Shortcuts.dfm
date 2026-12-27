object ShortcutForm: TShortcutForm
  Left = 0
  Top = 0
  Caption = 'Keyboard shortcuts'
  ClientHeight = 600
  ClientWidth = 980
  Color = clWindow
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  KeyPreview = True
  Position = poScreenCenter
  OnClose = FormClose
  OnKeyDown = FormKeyDown
  OnShow = FormShow
  TextHeight = 15
  object TopPanel: TThemedPanel
    Left = 0
    Top = 0
    Width = 980
    Height = 40
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object SearchBox: TThemedTextBox
      Left = 8
      Top = 7
      Width = 380
      Height = 26
      StyleMode = stCompact
      InnerPadding.Left = 6
      InnerPadding.Top = 5
      InnerPadding.Right = 6
      InnerPadding.Bottom = 5
      PlaceholderText = 'Search a command, a key or a word of its description (Enter runs the first one)'
      ShowClearButton = True
      TabOrder = 0
      Text = ''
    end
    object AllCheck: TThemedCheckBox
      Left = 400
      Top = 7
      Width = 300
      Height = 26
      StyleMode = stCompact
      Caption = 'Also the commands without a shortcut'
      TabOrder = 1
    end
    object CountLabel: TThemedLabel
      Left = 720
      Top = 12
      Width = 120
      Height = 15
      Caption = ''
    end
  end
  object ShortcutList: TThemedVirtualList
    Left = 0
    Top = 40
    Width = 980
    Height = 560
    StyleMode = stCompact
    Align = alClient
    ParentColor = False
    TabOrder = 1
    Columns = <
      item
        HeaderText = 'SHORTCUT'
        Width = 150
        Sortable = False
      end
      item
        HeaderText = 'COMMAND'
        Width = 300
        Sortable = False
        Tag = 1
      end
      item
        HeaderText = 'GROUP'
        Width = 110
        Sortable = False
        Tag = 2
      end
      item
        HeaderText = 'WHAT IT DOES'
        Width = 400
        Sortable = False
        Tag = 3
      end>
    HeaderHeight = 22
  end
end
