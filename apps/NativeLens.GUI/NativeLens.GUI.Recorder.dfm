object frmRecorder: TfrmRecorder
  Left = 0
  Top = 0
  Caption = 'Code recorder'
  ClientHeight = 560
  ClientWidth = 1000
  Color = clWindow
  Constraints.MinHeight = 320
  Constraints.MinWidth = 700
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
    Width = 1000
    Height = 38
    Align = alTop
    ShowBorder = False
    TabOrder = 0
    object StartButton: TThemedButton
      Left = 8
      Top = 5
      Width = 90
      Height = 28
      Caption = 'Start'
      TabOrder = 0
    end
    object StopButton: TThemedButton
      Left = 104
      Top = 5
      Width = 90
      Height = 28
      Caption = 'Stop'
      TabOrder = 1
    end
    object OpenButton: TThemedButton
      Left = 206
      Top = 5
      Width = 130
      Height = 28
      Caption = 'Open as code'
      TabOrder = 2
    end
    object SaveButton: TThemedButton
      Left = 342
      Top = 5
      Width = 90
      Height = 28
      Caption = 'Save as...'
      TabOrder = 3
    end
    object FolderButton: TThemedButton
      Left = 438
      Top = 5
      Width = 130
      Height = 28
      Caption = 'Open folder'
      TabOrder = 4
    end
    object MappedButton: TThemedButton
      Left = 574
      Top = 5
      Width = 190
      Height = 28
      Caption = 'Mapped code: off'
      TabOrder = 5
    end
  end
  object InfoLabel: TThemedLabel
    Left = 0
    Top = 38
    Width = 1000
    Height = 24
    Align = alTop
    AutoSize = False
    Caption = ''
    Layout = tlCenter
  end
  object RecordList: TThemedVirtualList
    Left = 0
    Top = 62
    Width = 1000
    Height = 498
    StyleMode = stCompact
    Align = alClient
    ParentColor = False
    TabOrder = 2
    Columns = <
      item
        HeaderText = 'ID'
        Width = 50
        Alignment = taRightJustify
        Sortable = False
      end
      item
        HeaderText = 'TIME'
        Width = 150
        Sortable = False
        Tag = 1
      end
      item
        HeaderText = 'BASE'
        Width = 150
        Sortable = False
        Tag = 2
      end
      item
        HeaderText = 'SIZE'
        Width = 90
        Alignment = taRightJustify
        Sortable = False
        Tag = 3
      end
      item
        HeaderText = 'PROTECT'
        Width = 100
        Sortable = False
        Tag = 4
      end
      item
        HeaderText = 'KIND'
        Width = 220
        Sortable = False
        Tag = 5
      end
      item
        HeaderText = 'VER'
        Width = 50
        Alignment = taRightJustify
        Sortable = False
        Tag = 6
      end
      item
        HeaderText = 'SHA-256'
        Width = 300
        Sortable = False
        Tag = 7
      end>
    HeaderHeight = 22
  end
end
