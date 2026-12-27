object AboutForm: TAboutForm
  Left = 0
  Top = 0
  Caption = 'About NativeLens'
  ClientHeight = 580
  ClientWidth = 820
  Color = clWindow
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  KeyPreview = True
  Position = poScreenCenter
  OnKeyDown = FormKeyDown
  OnShow = FormShow
  TextHeight = 15
  object BottomPanel: TThemedPanel
    Left = 0
    Top = 536
    Width = 820
    Height = 44
    Align = alBottom
    ShowBorder = False
    TabOrder = 1
    object CopyButton: TThemedButton
      Left = 540
      Top = 8
      Width = 170
      Height = 28
      Anchors = [akTop, akRight]
      Caption = 'Copy the information'
      TabOrder = 0
      OnClick = CopyClick
    end
    object CloseButton: TThemedButton
      Left = 720
      Top = 8
      Width = 84
      Height = 28
      Anchors = [akTop, akRight]
      Caption = 'Close'
      TabOrder = 1
      OnClick = CloseClick
    end
  end
  object Tabs: TThemedTabControl
    Left = 0
    Top = 0
    Width = 820
    Height = 536
    ActivePage = AboutSheet
    Align = alClient
    DoubleBuffered = True
    ParentDoubleBuffered = False
    TabOrder = 0
    StyleElements = []
    StyleMode = stCompact
    CloseButtonMode = tcbmNone
    TabHeaderHorizontalPadding = 12
    TabHeaderHeight = 28
    object AboutSheet: TTabSheet
      Caption = 'About'
    end
    object VersionSheet: TTabSheet
      Caption = 'Version notes'
      object VersionView: TThemedRichEdit
        Left = 0
        Top = 0
        Width = 812
        Height = 500
        Align = alClient
        StyleMode = stCompact
        ReadOnly = True
        ScrollBars = ssVertical
        ShowBorder = False
        TabStop = True
      end
    end
    object HelpSheet: TTabSheet
      Caption = 'Help'
      object HelpView: TThemedRichEdit
        Left = 0
        Top = 0
        Width = 812
        Height = 500
        Align = alClient
        StyleMode = stCompact
        ReadOnly = True
        ScrollBars = ssVertical
        ShowBorder = False
        TabStop = True
      end
    end
    object LicenseSheet: TTabSheet
      Caption = 'License'
      object LicenseView: TThemedRichEdit
        Left = 0
        Top = 0
        Width = 812
        Height = 500
        Align = alClient
        StyleMode = stCompact
        ReadOnly = True
        ScrollBars = ssVertical
        ShowBorder = False
        TabStop = True
      end
    end
    object ThanksSheet: TTabSheet
      Caption = 'Thanks and third party'
      object ThanksView: TThemedRichEdit
        Left = 0
        Top = 0
        Width = 812
        Height = 500
        Align = alClient
        StyleMode = stCompact
        ReadOnly = True
        ScrollBars = ssVertical
        ShowBorder = False
        TabStop = True
      end
    end
    object SystemSheet: TTabSheet
      Caption = 'System'
      object SystemView: TThemedRichEdit
        Left = 0
        Top = 0
        Width = 812
        Height = 500
        Align = alClient
        StyleMode = stCompact
        ReadOnly = True
        ScrollBars = ssVertical
        ShowBorder = False
        TabStop = True
      end
    end
  end
end
