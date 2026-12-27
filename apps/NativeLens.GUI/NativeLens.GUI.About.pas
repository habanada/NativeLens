// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.About;

// The information window: the program, its author, the version notes, a short help, the license, the thanks to the work of others (the third party notices) and the system the program runs on.
// The texts are written in Markdown (headings, **bold**, `code`, lists, code blocks, rules) and shown in a read-only rich edit (they scroll, select and copy).

interface

type
  TAboutTab = (atAbout, atVersion, atHelp, atLicense, atThanks, atSystem);

// Shows the window (modal); ATab is the page that is shown first
procedure ShowAboutWindow(const ATab: TAboutTab = atAbout);

// "1.2.3.4" from the version information of the program, '' if it has none
function ProgramVersionText: string;

// What the program knows about itself as plain text (for a report of a problem)
function AboutInfoText: string;

const
  AuthorName = 'Selahattin Erkoc';
  AuthorHandle = 'Habanda';
  AuthorGitHub = 'https://github.com/habanada';
  ProjectPage = 'https://github.com/habanada/NativeLens';

implementation

{$R *.dfm}

uses
  Winapi.Windows, Winapi.Messages, Winapi.RichEdit, Winapi.ShellAPI, System.SysUtils, System.Classes, System.IOUtils, System.DateUtils, System.Math, System.StrUtils,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.ExtCtrls, Vcl.Imaging.pngimage, Vcl.Clipbrd, Vcl.ComCtrls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager, NimbusForms.Controls.TabControl, NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel,
  NimbusForms.Controls.Button, NimbusForms.Controls.RichEdit,
  NativeLens.CommandLine;

type
  TAboutForm = class(TThemedModernForm)
    BottomPanel: TThemedPanel;
    CopyButton: TThemedButton;
    CloseButton: TThemedButton;
    Tabs: TThemedTabControl;
    AboutSheet: TTabSheet;
    VersionSheet: TTabSheet;
    VersionView: TThemedRichEdit;
    HelpSheet: TTabSheet;
    HelpView: TThemedRichEdit;
    LicenseSheet: TTabSheet;
    LicenseView: TThemedRichEdit;
    ThanksSheet: TTabSheet;
    ThanksView: TThemedRichEdit;
    SystemSheet: TTabSheet;
    SystemView: TThemedRichEdit;
    procedure FormShow(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure CopyClick(Sender: TObject);
    procedure CloseClick(Sender: TObject);
  private
    FInitialTab: TAboutTab;
    procedure LinkClick(Sender: TObject);
    function AddLabel(AParent: TWinControl; const ACaption: string; ASize: Integer; ABold: Boolean; ATop: Integer): TThemedLabel;
    procedure BuildAbout(ASheet: TTabSheet);
    procedure Fill(AView: TThemedRichEdit; const AText: string);
  end;

// the folders where a file next to the program (or in the folder of the project while it is developed) is looked for
function FindNearProgram(const AName: string): string;
var
  LDir: string;
  I: Integer;
begin
  LDir := ExtractFilePath(ParamStr(0));
  for I := 0 to 4 do
  begin
    if FileExists(LDir + AName) then
      Exit(LDir + AName);
    if FileExists(LDir + 'img\' + AName) then
      Exit(LDir + 'img\' + AName);
    LDir := ExtractFilePath(ExcludeTrailingPathDelimiter(LDir));
    if LDir = '' then
      Break;
  end;
  Result := '';
end;

function ProgramVersionText: string;
var
  LSize, LHandle: DWORD;
  LData: TBytes;
  LInfo: PVSFixedFileInfo;
  LLength: UINT;
begin
  Result := '';
  LSize := GetFileVersionInfoSize(PChar(ParamStr(0)), LHandle);
  if LSize = 0 then
    Exit;
  SetLength(LData, LSize);
  if not GetFileVersionInfo(PChar(ParamStr(0)), 0, LSize, @LData[0]) then
    Exit;
  if VerQueryValue(@LData[0], '\', Pointer(LInfo), LLength) and (LInfo <> nil) then
    Result := Format('%d.%d.%d.%d', [HiWord(LInfo.dwFileVersionMS), LoWord(LInfo.dwFileVersionMS), HiWord(LInfo.dwFileVersionLS), LoWord(LInfo.dwFileVersionLS)]);
end;

function BuildDateText: string;
var
  LTime: TDateTime;
begin
  try
    if FileAge(ParamStr(0), LTime) then
      Exit(FormatDateTime('yyyy-mm-dd hh:nn', LTime));
  except
  end;
  Result := '';
end;

function BitnessText: string;
begin
{$IFDEF WIN64}
  Result := '64 bit';
{$ELSE}
  Result := '32 bit';
{$ENDIF}
end;

function WindowsVersionText: string;
begin
  Result := Format('Windows %d.%d (build %d)', [TOSVersion.Major, TOSVersion.Minor, TOSVersion.Build]);
end;

function FilePresentText(const AName: string): string;
var
  LDir: string;
begin
  LDir := ExtractFilePath(ParamStr(0));
  if FileExists(LDir + AName) then
    Result := 'found'
  else
    Result := 'not found';
  Result := Format('%-16s %s', [AName, Result]);
end;

function AboutInfoText: string;
var
  LVersion: string;
begin
  LVersion := ProgramVersionText;
  if LVersion = '' then
    LVersion := '(a development build without version information)';
  Result := 'NativeLens' + sLineBreak +
    'Version:   ' + LVersion + sLineBreak +
    'Built:     ' + BuildDateText + sLineBreak +
    'Program:   ' + ParamStr(0) + ' (' + BitnessText + ')' + sLineBreak +
    'System:    ' + WindowsVersionText + sLineBreak +
    'Author:    ' + AuthorName + ' (' + AuthorHandle + ')' + sLineBreak +
    'GitHub:    ' + AuthorGitHub + sLineBreak + sLineBreak +
    'Components next to the program' + sLineBreak +
    '  ' + FilePresentText('libyara.dll') + sLineBreak +
    '  ' + FilePresentText('capstone.dll') + sLineBreak +
    '  ' + FilePresentText('die.dll') + sLineBreak +
    '  ' + FilePresentText('nativelens.dll');
end;

function LicenseText: string;
var
  LFile: string;
begin
  Result :=
    '# NativeLens' + sLineBreak + sLineBreak +
    'Copyright (c) 2026 ' + AuthorName + ' (' + AuthorHandle + ')' + sLineBreak + sLineBreak +
    'NativeLens is released under the **MIT License**. The full text follows below (file LICENSE).' + sLineBreak + sLineBreak +
    'THE PROGRAM IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. The author is not liable for any damage that comes from its use.' + sLineBreak + sLineBreak +
    'NativeLens analyses programs, among them malicious ones. It reads such files as data and does not run them. Use it only on files and systems that you are ' +
    'allowed to examine.' + sLineBreak + sLineBreak +
    '## Projects of the author' + sLineBreak + sLineBreak +
    '- **NativeLens**: this program' + sLineBreak +
    '- **NativePe**: the PE processing library, MIT License' + sLineBreak +
    '- **NimbusForms**: the controls of every window, MIT License' + sLineBreak + sLineBreak +
    'GitHub: ' + AuthorGitHub + sLineBreak + sLineBreak +
    'The licenses of the libraries and of the work of others that NativeLens uses are on the page "Thanks and third party".';
  LFile := FindNearProgram('LICENSE');
  if LFile = '' then
    LFile := FindNearProgram('LICENSE.txt');
  if LFile <> '' then
    Result := Result + sLineBreak + sLineBreak + '---' + sLineBreak + sLineBreak + '```' + sLineBreak + TFile.ReadAllText(LFile) + sLineBreak + '```';
end;

// NativeLens, NativePe and NimbusForms are projects of the author; they are not "third party"
function OwnProjectsText: string;
begin
  Result := '# Projects of the author' + sLineBreak + sLineBreak +
    AuthorName + ' (' + AuthorHandle + ' on GitHub: ' + AuthorGitHub + ')' + sLineBreak + sLineBreak +
    '- **NativeLens**: this program' + sLineBreak +
    '- **NativePe**: the PE processing library (MIT License)' + sLineBreak +
    '- **NimbusForms**: the themed controls of every window (MIT License)' + sLineBreak + sLineBreak +
    '---' + sLineBreak + sLineBreak;
end;

function ThanksText: string;
var
  LFile: string;
begin
  LFile := FindNearProgram('THIRD-PARTY-NOTICES.md');
  if LFile <> '' then
    try
      Exit(OwnProjectsText + TFile.ReadAllText(LFile));
    except
    end;
  Result := OwnProjectsText +
    '# Thanks to the work of others' + sLineBreak + sLineBreak +
    '- **hasherezade** (libpeconv, PE-sieve, PE-bear), BSD 2-Clause: the way a process image is turned back into a usable file follows this work. Thank you.' + sLineBreak +
    '- **Detect It Easy** (horsicq), MIT: used when `die.dll` is next to the program' + sLineBreak +
    '- **DCU32INT, IDR**: the knowledge of how Delphi programs are built' + sLineBreak +
    '- **RIFT** (Microsoft), MIT: the table of rustc versions' + sLineBreak +
    '- **Skia4Delphi**, MIT' + sLineBreak +
    '- **YARA** (VirusTotal), BSD 3-Clause: `libyara.dll`' + sLineBreak +
    '- **Capstone**, BSD: the disassembler engine' + sLineBreak +
    '- **TLSH** (Trend Micro), Apache 2.0 or BSD: the similarity hash' + sLineBreak + sLineBreak +
    'The file `THIRD-PARTY-NOTICES.md` in the folder of the program has the full notices and license texts.';
end;

// CHANGELOG.md next to the program; without it, where the notes are found
function VersionNotesText: string;
var
  LFile: string;
begin
  LFile := FindNearProgram('CHANGELOG.md');
  if LFile <> '' then
    try
      Exit(TFile.ReadAllText(LFile, TEncoding.UTF8));
    except
    end;
  Result := '# Version notes' + sLineBreak + sLineBreak +
    'The file `CHANGELOG.md` was not found next to the program.' + sLineBreak + sLineBreak +
    'Changes: ' + ProjectPage + '/blob/main/CHANGELOG.md' + sLineBreak +
    'Releases: ' + ProjectPage + '/releases';
end;

function HelpText: string;
var
  LProgram: string;
begin
  LProgram := TPath.GetFileNameWithoutExtension(ParamStr(0));
  Result :=
    '# Help' + sLineBreak + sLineBreak +
    '## Keyboard' + sLineBreak + sLineBreak +
    '- **F1**: the list of all keyboard shortcuts of the window' + sLineBreak +
    '- **Ctrl+Shift+K**: find a command by a part of its name and run it' + sLineBreak +
    '- **Ctrl+F6** / **Ctrl+Shift+F6**: next / previous part of the window' + sLineBreak +
    '- **Ctrl+Shift+F12**: save a picture and the state of the window' + sLineBreak + sLineBreak +
    '## Command line' + sLineBreak + sLineBreak +
    '```' + sLineBreak + CommandLineHelp(LProgram, '') + '```' + sLineBreak + sLineBreak +
    '## Documentation' + sLineBreak + sLineBreak +
    '- Overview: ' + ProjectPage + sLineBreak +
    '- Manuals (folder `docs`): ' + ProjectPage + '/tree/main/docs' + sLineBreak +
    '- Known limits: ' + ProjectPage + '/blob/main/docs/KNOWN-LIMITS.md' + sLineBreak +
    '- Report a problem: ' + ProjectPage + '/issues' + sLineBreak + sLineBreak +
    'For a report, the button **Copy the information** copies the version and the system.';
end;

// One piece of text in the style that is asked for, at the end of the text
procedure AddRun(AEdit: TRichEdit; const AText: string; const ASize: Integer; const AStyle: TFontStyles; const AFontName: string; const AColor: TColor);
begin
  if AText = '' then
    Exit;
  AEdit.SelStart := AEdit.GetTextLen;
  AEdit.SelLength := 0;
  AEdit.SelAttributes.Name := AFontName;
  AEdit.SelAttributes.Size := ASize;
  AEdit.SelAttributes.Style := AStyle;
  AEdit.SelAttributes.Color := AColor;
  AEdit.SelText := AText;
end;

// **bold**, *italic*, `code` and [text](address) inside a line
procedure AddInline(AEdit: TRichEdit; const ALine: string; const ASize: Integer; const ABase: TFontStyles; const AColor: TColor);
var
  I, J, K: Integer;
  LPlain: string;

  procedure Flush;
  begin
    AddRun(AEdit, LPlain, ASize, ABase, AEdit.Font.Name, AColor);
    LPlain := '';
  end;

begin
  I := 1;
  LPlain := '';
  while I <= Length(ALine) do
  begin
    if (ALine[I] = '*') and (I < Length(ALine)) and (ALine[I + 1] = '*') then
    begin
      J := PosEx('**', ALine, I + 2);
      if J > 0 then
      begin
        Flush;
        AddRun(AEdit, Copy(ALine, I + 2, J - I - 2), ASize, ABase + [fsBold], AEdit.Font.Name, AColor);
        I := J + 2;
        Continue;
      end;
    end
    else if ALine[I] = '`' then
    begin
      J := PosEx('`', ALine, I + 1);
      if J > 0 then
      begin
        Flush;
        AddRun(AEdit, Copy(ALine, I + 1, J - I - 1), ASize, ABase, 'Consolas', clHotLight);
        I := J + 1;
        Continue;
      end;
    end
    else if ALine[I] = '[' then
    begin
      J := PosEx('](', ALine, I + 1);
      if J > 0 then
      begin
        K := PosEx(')', ALine, J + 2);
        if K > 0 then
        begin
          Flush;
          AddRun(AEdit, Copy(ALine, I + 1, J - I - 1), ASize, ABase + [fsUnderline], AEdit.Font.Name, clHotLight);
          AddRun(AEdit, ' (' + Copy(ALine, J + 2, K - J - 2) + ')', ASize, ABase, AEdit.Font.Name, AColor);
          I := K + 1;
          Continue;
        end;
      end;
    end;
    LPlain := LPlain + ALine[I];
    Inc(I);
  end;
  Flush;
end;

procedure TAboutForm.Fill(AView: TThemedRichEdit; const AText: string);
var
  LLines: TStringList;
  LEdit: TRichEdit;
  LLine, LTrim: string;
  I, LBase, LLevel: Integer;
  LColor: TColor;
  LInCode: Boolean;
begin
  LEdit := AView.Editor;
  LBase := LEdit.Font.Size;
  if LBase < 9 then
    LBase := 9;
  LColor := LEdit.Font.Color;
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    LInCode := False;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      LTrim := Trim(LLine);
      if Copy(LTrim, 1, 3) = '```' then
      begin
        LInCode := not LInCode;
        Continue;
      end;
      if LInCode then
        AddRun(LEdit, LLine + sLineBreak, LBase - 1, [], 'Consolas', LColor)
      else if (Length(LTrim) >= 3) and (LTrim = StringOfChar('-', Length(LTrim))) then
        AddRun(LEdit, StringOfChar(Char($2500), 64) + sLineBreak, LBase - 2, [], LEdit.Font.Name, clGrayText)
      else if (LTrim <> '') and (LTrim[1] = '#') then
      begin
        LLevel := 0;
        while (LLevel < Length(LTrim)) and (LTrim[LLevel + 1] = '#') do
          Inc(LLevel);
        AddInline(LEdit, Trim(Copy(LTrim, LLevel + 1, MaxInt)), LBase + 7 - 2 * Min(LLevel, 3), [fsBold], LColor);
        AddRun(LEdit, sLineBreak, LBase, [], LEdit.Font.Name, LColor);
      end
      else if (Length(LTrim) > 2) and CharInSet(LTrim[1], ['-', '*']) and (LTrim[2] = ' ') then
      begin
        AddRun(LEdit, '   ' + Char($2022) + '  ', LBase, [], LEdit.Font.Name, LColor);
        AddInline(LEdit, Copy(LTrim, 3, MaxInt), LBase, [], LColor);
        AddRun(LEdit, sLineBreak, LBase, [], LEdit.Font.Name, LColor);
      end
      else
      begin
        AddInline(LEdit, LLine, LBase, [], LColor);
        AddRun(LEdit, sLineBreak, LBase, [], LEdit.Font.Name, LColor);
      end;
    end;
  finally
    LLines.Free;
  end;
  LEdit.SelStart := 0;
  LEdit.Perform(EM_SCROLLCARET, 0, 0);
end;

function TAboutForm.AddLabel(AParent: TWinControl; const ACaption: string; ASize: Integer; ABold: Boolean; ATop: Integer): TThemedLabel;
begin
  Result := TThemedLabel.Create(AParent);
  Result.Parent := AParent;
  Result.AutoSize := True;
  Result.Caption := ACaption;
  Result.Font.Size := ASize;
  if ABold then
    Result.Font.Style := [fsBold];
  Result.Left := 280;
  Result.Top := ATop;
end;

procedure TAboutForm.BuildAbout(ASheet: TTabSheet);
var
  LImage: TImage;
  LPng: TPngImage;
  LFile, LVersion, LBuilt: string;
  LLink: TThemedLabel;
begin
  LImage := TImage.Create(ASheet);
  LImage.Parent := ASheet;
  LImage.SetBounds(24, 24, 240, 240);
  LImage.Proportional := True;
  LImage.Stretch := True;
  LImage.Center := True;
  LFile := FindNearProgram('splashscreen.png');
  if LFile <> '' then
  begin
    LPng := TPngImage.Create;
    try
      try
        LPng.LoadFromFile(LFile);
        LImage.Picture.Assign(LPng);
      except
        on Exception do ;
      end;
    finally
      LPng.Free;
    end;
  end;
  LVersion := ProgramVersionText;
  LBuilt := BuildDateText;
  AddLabel(ASheet, 'NativeLens', 26, True, 28);
  if LVersion <> '' then
    AddLabel(ASheet, 'Version ' + LVersion + '   (' + BitnessText + ')', 10, False, 78)
  else
    AddLabel(ASheet, 'Development build   (' + BitnessText + ')', 10, False, 78);
  if LBuilt <> '' then
    AddLabel(ASheet, 'Built ' + LBuilt, 9, False, 100);
  AddLabel(ASheet, 'Analysis of running processes, PE files, .NET and Delphi programs,' + sLineBreak + 'with a hex editor, a disassembler and rules (YARA).', 10, False, 140);
  AddLabel(ASheet, 'Author', 9, True, 220);
  AddLabel(ASheet, AuthorName + '  (' + AuthorHandle + ')', 12, False, 240);
  AddLabel(ASheet, 'GitHub', 9, True, 280);
  LLink := AddLabel(ASheet, AuthorGitHub, 11, False, 300);
  LLink.Font.Style := [fsUnderline];
  LLink.Cursor := crHandPoint;
  LLink.Hint := 'Open in the browser';
  LLink.ShowHint := True;
  LLink.Tag := 1;
  LLink.OnClick := LinkClick;
  LLink := AddLabel(ASheet, ProjectPage, 11, False, 332);
  LLink.Font.Style := [fsUnderline];
  LLink.Cursor := crHandPoint;
  LLink.Hint := 'Open in the browser';
  LLink.ShowHint := True;
  LLink.Tag := 2;
  LLink.OnClick := LinkClick;
  AddLabel(ASheet, 'Built with Delphi and NimbusForms (MIT License, same author).', 9, False, 440);
  AddLabel(ASheet, 'Copyright (c) 2026 ' + AuthorName, 9, False, 462);
end;

procedure TAboutForm.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  BuildAbout(AboutSheet);
  Fill(VersionView, VersionNotesText);
  Fill(HelpView, HelpText);
  Fill(LicenseView, LicenseText);
  Fill(ThanksView, ThanksText);
  Fill(SystemView, '# System' + sLineBreak + sLineBreak + '```' + sLineBreak + AboutInfoText + sLineBreak + '```');
  Tabs.ActivePageIndex := Ord(FInitialTab);
end;

procedure TAboutForm.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if Key = VK_ESCAPE then
  begin
    Key := 0;
    Close;
  end;
end;

procedure TAboutForm.LinkClick(Sender: TObject);
begin
  if (Sender as TComponent).Tag = 2 then
    ShellExecute(0, 'open', PChar(ProjectPage), nil, nil, SW_SHOWNORMAL)
  else
    ShellExecute(0, 'open', PChar(AuthorGitHub), nil, nil, SW_SHOWNORMAL);
end;

procedure TAboutForm.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := AboutInfoText;
end;

procedure TAboutForm.CloseClick(Sender: TObject);
begin
  Close;
end;

procedure ShowAboutWindow(const ATab: TAboutTab);
var
  LForm: TAboutForm;
begin
  LForm := TAboutForm.Create(Application);
  try
    LForm.FInitialTab := ATab;
    LForm.ShowModal;
  finally
    LForm.Free;
  end;
end;

initialization
  // the classes of the .dfm (a program may not have registered them yet)
  RegisterClasses([TThemedTabControl, TThemedRichEdit, TThemedPanel, TThemedButton, TThemedLabel, TTabSheet]);

end.
