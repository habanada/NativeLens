object frmOptions: TfrmOptions
  Left = 0
  Top = 0
  AllowResize = False
  ShowMinimizeButton = False
  ShowMaximizeButton = False
  BorderStyle = bsSizeable
  Caption = 'Options'
  ClientHeight = 600
  ClientWidth = 548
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
  object OptionTabs: TThemedTabControl
    Left = 8
    Top = 8
    Width = 532
    Height = 540
    ActivePage = GeneralSheet
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 0
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 14
    TabHeaderHeight = 30
    object GeneralSheet: TTabSheet
      Caption = 'General'
      object AppearanceLabel: TThemedLabel
        Left = 16
        Top = 12
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Appearance'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object ThemeCaption: TThemedLabel
        Left = 28
        Top = 42
        Width = 90
        Height = 22
        AutoSize = False
        Caption = 'Theme'
        Layout = tlCenter
      end
      object ThemeCombo: TThemedComboBox
        Left = 124
        Top = 40
        Width = 300
        Height = 26
        TabOrder = 0
      end
      object ThemeHint: TThemedLabel
        Left = 28
        Top = 70
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Applied while you browse the list. Cancel restores the previous theme.'
        Layout = tlCenter
      end
      object UpdateLabel: TThemedLabel
        Left = 16
        Top = 110
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Updates'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object RefreshCaption: TThemedLabel
        Left = 28
        Top = 140
        Width = 90
        Height = 22
        AutoSize = False
        Caption = 'Refresh every'
        Layout = tlCenter
      end
      object RefreshCombo: TThemedComboBox
        Left = 124
        Top = 138
        Width = 160
        Height = 26
        TabOrder = 1
        ItemIndex = 2
        Text = '1000 ms'
        Items.Strings = (
          '250 ms'
          '500 ms'
          '1000 ms'
          '2000 ms'
          '5000 ms')
      end
      object BehaviourLabel: TThemedLabel
        Left = 16
        Top = 184
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Behaviour'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object TreeCheck: TThemedCheckBox
        Left = 28
        Top = 212
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Show processes as a tree (parent and child)'
        TabOrder = 2
      end
      object DeepSweepCheck: TThemedCheckBox
        Left = 28
        Top = 242
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Run deep checks for all processes in the background'
        TabOrder = 3
      end
      object EtwTriggersCheck: TThemedCheckBox
        Left = 28
        Top = 272
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'React to ETW events: risky image loads and thread starts'
        TabOrder = 4
      end
      object TrustMicrosoftCheck: TThemedCheckBox
        Left = 28
        Top = 302
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Treat Microsoft-signed files as trusted (lowers the rule score, never evidence)'
        TabOrder = 5
      end
      object AutoCaptureCheck: TThemedCheckBox
        Left = 28
        Top = 332
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Save memory and files of suspicious processes right away (captures folder)'
        TabOrder = 6
      end
      object BehaviourHint: TThemedLabel
        Left = 28
        Top = 368
        Width = 480
        Height = 40
        AutoSize = False
        Caption = 'Deep checks read modules and memory of each process; ETW reactions add evidence and queue scans.'
        Layout = tlCenter
      end
      object KbLabel: TThemedLabel
        Left = 16
        Top = 420
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Knowledge base'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object KbFileCaption: TThemedLabel
        Left = 28
        Top = 452
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'File (.nlkb)'
        Layout = tlCenter
      end
      object KbFileBox: TThemedTextBox
        Left = 184
        Top = 450
        Width = 320
        Height = 26
        StyleMode = stCompact
        InnerPadding.Left = 6
        InnerPadding.Top = 5
        InnerPadding.Right = 6
        InnerPadding.Bottom = 5
        PlaceholderText = 'empty: kb\NativeLens.nlkb next to the program'
        TabOrder = 7
        Text = ''
      end
      object KbProfileCaption: TThemedLabel
        Left = 28
        Top = 488
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Profile'
        Layout = tlCenter
      end
      object KbProfileBox: TThemedTextBox
        Left = 184
        Top = 486
        Width = 320
        Height = 26
        StyleMode = stCompact
        InnerPadding.Left = 6
        InnerPadding.Top = 5
        InnerPadding.Right = 6
        InnerPadding.Bottom = 5
        PlaceholderText = 'D13-Win64-Release (empty: every profile)'
        TabOrder = 8
        Text = ''
      end
    end
    object ScanSheet: TTabSheet
      Caption = 'Scanning'
      object ScanningLabel: TThemedLabel
        Left = 16
        Top = 12
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Stages'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object AutoScanCheck: TThemedCheckBox
        Left = 28
        Top = 42
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan new processes automatically'
        TabOrder = 0
      end
      object HooksCheck: TThemedCheckBox
        Left = 28
        Top = 72
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan hooks and patches'
        TabOrder = 1
      end
      object ShellcodeCheck: TThemedCheckBox
        Left = 28
        Top = 102
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan for shellcode and implanted code'
        TabOrder = 2
      end
      object IatCheck: TThemedCheckBox
        Left = 28
        Top = 132
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan IAT hooks (slower)'
        TabOrder = 3
      end
      object ThreadsCheck: TThemedCheckBox
        Left = 28
        Top = 162
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan thread contexts (slower)'
        TabOrder = 4
      end
      object DataCheck: TThemedCheckBox
        Left = 28
        Top = 192
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan non-executable data (slowest)'
        TabOrder = 5
      end
      object SaveReportsCheck: TThemedCheckBox
        Left = 28
        Top = 232
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Save the report of suspicious scans'
        TabOrder = 6
      end
      object DetectionCaption: TThemedLabel
        Left = 16
        Top = 268
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'When a scan finds something'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object DetectionCombo: TThemedComboBox
        Left = 28
        Top = 298
        Width = 400
        Height = 26
        TabOrder = 7
        ItemIndex = 0
        Text = 'Do nothing'
        Items.Strings = (
          'Do nothing'
          'Ask whether to suspend the process'
          'Suspend the process automatically')
      end
      object ScanHint: TThemedLabel
        Left = 28
        Top = 340
        Width = 480
        Height = 40
        AutoSize = False
        Caption = 'The Advanced tab refines each stage. Critical system processes are never suspended. Changes apply to the next scan.'
        Layout = tlCenter
      end
    end
    object AdvancedSheet: TTabSheet
      Caption = 'Advanced'
      object ModesLabel: TThemedLabel
        Left = 16
        Top = 8
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Scan modes'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object IatCaption: TThemedLabel
        Left = 28
        Top = 38
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'IAT hook scan'
        Layout = tlCenter
      end
      object IatModeCombo: TThemedComboBox
        Left = 184
        Top = 36
        Width = 320
        Height = 26
        TabOrder = 0
        ItemIndex = 0
        Text = 'Clean system modules, filtered'
        Items.Strings = (
          'Clean system modules, filtered'
          'All system modules, filtered'
          'Unfiltered')
      end
      object ShellcodeCaption: TThemedLabel
        Left = 28
        Top = 70
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Shellcode detection'
        Layout = tlCenter
      end
      object ShellcodeModeCombo: TThemedComboBox
        Left = 184
        Top = 68
        Width = 320
        Height = 26
        TabOrder = 1
        ItemIndex = 2
        Text = 'Patterns or statistics'
        Items.Strings = (
          'Patterns'
          'Statistics'
          'Patterns or statistics'
          'Patterns and statistics')
      end
      object DataCaption: TThemedLabel
        Left = 28
        Top = 102
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Data scan'
        Layout = tlCenter
      end
      object DataModeCombo: TThemedComboBox
        Left = 184
        Top = 100
        Width = 320
        Height = 26
        TabOrder = 2
        ItemIndex = 2
        Text = 'Always'
        Items.Strings = (
          '.NET only'
          'Without DEP'
          'Always'
          'Inaccessible pages too'
          'Inaccessible pages only')
      end
      object ObfuscationCaption: TThemedLabel
        Left = 28
        Top = 134
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Obfuscation'
        Layout = tlCenter
      end
      object ObfuscationCombo: TThemedComboBox
        Left = 184
        Top = 132
        Width = 320
        Height = 26
        TabOrder = 3
        ItemIndex = 0
        Text = 'Off'
        Items.Strings = (
          'Off'
          'Strong'
          'Weak'
          'Any')
      end
      object DotNetCaption: TThemedLabel
        Left = 28
        Top = 166
        Width = 150
        Height = 22
        AutoSize = False
        Caption = '.NET policy'
        Layout = tlCenter
      end
      object DotNetCombo: TThemedComboBox
        Left = 184
        Top = 164
        Width = 320
        Height = 26
        TabOrder = 4
        ItemIndex = 0
        Text = 'Scan everything'
        Items.Strings = (
          'Scan everything'
          'Skip mapping scan'
          'Skip shellcode scan'
          'Skip hook scan'
          'Skip all')
      end
      object ReflectionCheck: TThemedCheckBox
        Left = 28
        Top = 200
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Scan a process reflection (snapshot) instead of the live process'
        TabOrder = 5
      end
      object IgnoreCaption: TThemedLabel
        Left = 28
        Top = 234
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Ignored modules'
        Layout = tlCenter
      end
      object IgnoredBox: TThemedTextBox
        Left = 184
        Top = 232
        Width = 320
        Height = 26
        StyleMode = stCompact
        InnerPadding.Left = 6
        InnerPadding.Top = 5
        InnerPadding.Right = 6
        InnerPadding.Bottom = 5
        PlaceholderText = 'module names separated by ;'
        TabOrder = 6
        Text = ''
      end
      object DumpLabel: TThemedLabel
        Left = 16
        Top = 280
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Dumps'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object DumpCheck: TThemedCheckBox
        Left = 28
        Top = 308
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Dump modified modules and implants of suspicious scans'
        TabOrder = 7
      end
      object DumpModeCaption: TThemedLabel
        Left = 28
        Top = 342
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Dump mode'
        Layout = tlCenter
      end
      object DumpModeCombo: TThemedComboBox
        Left = 184
        Top = 340
        Width = 320
        Height = 26
        TabOrder = 8
        ItemIndex = 0
        Text = 'Auto'
        Items.Strings = (
          'Auto'
          'Virtual'
          'Unmapped'
          'Realigned')
      end
      object ImportCaption: TThemedLabel
        Left = 28
        Top = 374
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Import recovery'
        Layout = tlCenter
      end
      object ImportCombo: TThemedComboBox
        Left = 184
        Top = 372
        Width = 320
        Height = 26
        TabOrder = 9
        ItemIndex = 0
        Text = 'None'
        Items.Strings = (
          'None'
          'Auto'
          'Unerase'
          'Rebuild (level 0)'
          'Rebuild (level 1)'
          'Rebuild (level 2)')
      end
      object MiniDumpCheck: TThemedCheckBox
        Left = 28
        Top = 408
        Width = 480
        Height = 26
        StyleMode = stCompact
        Caption = 'Also create a minidump'
        TabOrder = 10
      end
      object EmuEngineCaption: TThemedLabel
        Left = 28
        Top = 446
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'Packed programs'
        Layout = tlCenter
      end
      object EmuEngineCombo: TThemedComboBox
        Left = 184
        Top = 444
        Width = 320
        Height = 26
        TabOrder = 11
        ItemIndex = 0
        Text = 'Automatic: basic interpreter, then advanced'
        Items.Strings = (
          'Automatic: basic interpreter, then advanced'
          'Basic interpreter only'
          'Advanced interpreter only')
      end
      object PeLimitsCaption: TThemedLabel
        Left = 28
        Top = 482
        Width = 150
        Height = 22
        AutoSize = False
        Caption = 'PE parser limits'
        Layout = tlCenter
      end
      object PeLimitsBox: TThemedTextBox
        Left = 184
        Top = 480
        Width = 320
        Height = 26
        StyleMode = stCompact
        InnerPadding.Left = 6
        InnerPadding.Top = 5
        InnerPadding.Right = 6
        InnerPadding.Bottom = 5
        PlaceholderText = 'import-functions=20000,resource-entries=1024'
        TabOrder = 12
        Text = ''
      end
    end
    object TrustSheet: TTabSheet
      Caption = 'Trust'
      object TrustLabel: TThemedLabel
        Left = 16
        Top = 8
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Trusted files and signers'
        Layout = tlCenter
        Font.Charset = DEFAULT_CHARSET
        Font.Color = clWindowText
        Font.Height = -13
        Font.Name = 'Segoe UI'
        Font.Style = [fsBold]
      end
      object TrustHint: TThemedLabel
        Left = 28
        Top = 36
        Width = 480
        Height = 22
        AutoSize = False
        Caption = 'Trusted entries lower the rule score of a process; they never hide evidence.'
        Layout = tlCenter
      end
      object TrustList: TThemedVirtualList
        Left = 16
        Top = 66
        Width = 496
        Height = 330
        StyleMode = stCompact
        ParentColor = False
        TabOrder = 0
        Columns = <
          item
            HeaderText = 'KIND'
            Width = 70
            Sortable = False
          end
          item
            HeaderText = 'VALUE'
            Width = 290
            Sortable = False
            Tag = 1
          end
          item
            HeaderText = 'NOTE'
            Width = 130
            Sortable = False
            Tag = 2
          end>
        HeaderHeight = 22
      end
      object TrustRemoveButton: TThemedButton
        Left = 16
        Top = 408
        Width = 92
        Height = 28
        Caption = 'Remove'
        TabOrder = 1
      end
      object TrustRemoveHint: TThemedLabel
        Left = 116
        Top = 408
        Width = 396
        Height = 28
        AutoSize = False
        Caption = 'Removes the selected entry at once.'
        Layout = tlCenter
      end
    end
  end
  object OkButton: TThemedButton
    Left = 336
    Top = 558
    Width = 92
    Height = 28
    Caption = 'OK'
    TabOrder = 1
  end
  object CancelButton: TThemedButton
    Left = 440
    Top = 558
    Width = 92
    Height = 28
    Caption = 'Cancel'
    TabOrder = 2
  end
end
