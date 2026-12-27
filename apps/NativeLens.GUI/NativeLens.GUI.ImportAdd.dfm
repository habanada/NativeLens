object frmImportAdd: TfrmImportAdd
  Left = 0
  Top = 0
  AllowResize = False
  ShowMinimizeButton = False
  ShowMaximizeButton = False
  BorderStyle = bsSizeable
  Caption = 'Add imports'
  ClientHeight = 420
  ClientWidth = 560
  Color = clWindow
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  KeyPreview = True
  Position = poOwnerFormCenter
  OnCreate = FormCreate
  OnShow = FormShow
  TextHeight = 15
  object HintLabel: TThemedLabel
    Left = 16
    Top = 12
    Width = 528
    Height = 24
    AutoSize = False
    Caption = 'One import per line: dll!Function, dll!#ordinal, or just dll (loads the library only). Lines may also be separated by ;'
    Layout = tlCenter
  end
  object ImportBox: TThemedTextBox
    Left = 16
    Top = 44
    Width = 528
    Height = 240
    StyleMode = stCompact
    Multiline = True
    AcceptsReturn = True
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -12
    Font.Name = 'Consolas'
    Font.Style = []
    InnerPadding.Left = 6
    InnerPadding.Top = 5
    InnerPadding.Right = 6
    InnerPadding.Bottom = 5
    TabOrder = 0
    Text = ''
  end
  object NewSectionCheck: TThemedCheckBox
    Left = 16
    Top = 296
    Width = 528
    Height = 26
    StyleMode = stCompact
    Caption = 'Put the data in a new section (otherwise it is appended to the last section)'
    Checked = True
    TabOrder = 1
  end
  object SeparateOftCheck: TThemedCheckBox
    Left = 16
    Top = 326
    Width = 528
    Height = 26
    StyleMode = stCompact
    Caption = 'Separate OriginalFirstThunk and FirstThunk arrays (recommended)'
    Checked = True
    TabOrder = 2
  end
  object NoteLabel: TThemedLabel
    Left = 16
    Top = 358
    Width = 528
    Height = 24
    AutoSize = False
    Caption = 'The signature and checksum become invalid; use Fix checksum afterwards.'
    Layout = tlCenter
  end
  object OkButton: TThemedButton
    Left = 348
    Top = 382
    Width = 92
    Height = 28
    Caption = 'Add'
    TabOrder = 3
  end
  object CancelButton: TThemedButton
    Left = 452
    Top = 382
    Width = 92
    Height = 28
    Caption = 'Cancel'
    TabOrder = 4
  end
end
