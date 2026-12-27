// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.CodeView;

// The read-only code editor of NimbusForms (colours for Pascal, AutoIt, Markdown ..., line breaks of every kind, a scroll bar that keeps up with long texts) in the place of a plain text box.
// The text box stays in the form (hidden); the editor takes its place and its size.

interface

uses
  Vcl.Controls, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor;

// The editor in the place of ABox; ALanguage is a name of the language registry of the editor ('delphi', 'autoit', 'markdown', 'powershell', 'javascript' ...) or '' for plain text.
function AttachCodeView(const ABox: TThemedTextBox; const ALanguage: string): TThemedCodeEditor;

// The language of the editor; '' or a name that the registry does not know gives plain text (the setter LanguageName would raise for an unknown name)
procedure SetCodeLanguage(const AEditor: TThemedCodeEditor; const ALanguage: string);

// The text in the editor that replaces ABox (made on first use and kept in ACode)
procedure ShowCodeText(const ABox: TThemedTextBox; var ACode: TThemedCodeEditor; const AText, ALanguage: string);

// The language that a file name suggests ('' = plain text)
function CodeLanguageOfFile(const AFileName: string): string;

implementation

uses
  System.SysUtils;

function AttachCodeView(const ABox: TThemedTextBox; const ALanguage: string): TThemedCodeEditor;
begin
  Result := TThemedCodeEditor.Create(ABox.Owner);
  Result.Parent := ABox.Parent;
  Result.Align := ABox.Align;
  Result.SetBounds(ABox.Left, ABox.Top, ABox.Width, ABox.Height);
  Result.Font.Name := 'Consolas';
  Result.Font.Size := 10;
  Result.ReadOnly := True;
  Result.TabStop := True;
  SetCodeLanguage(Result, ALanguage);
  ABox.Visible := False;
end;

procedure SetCodeLanguage(const AEditor: TThemedCodeEditor; const ALanguage: string);
begin
  if (ALanguage = '') or not AEditor.SetLanguage(ALanguage) then
    AEditor.SyntaxHighlighter := nil;
end;

procedure ShowCodeText(const ABox: TThemedTextBox; var ACode: TThemedCodeEditor; const AText, ALanguage: string);
begin
  if ACode = nil then
    ACode := AttachCodeView(ABox, ALanguage);
  ACode.Text := AText;
end;

function CodeLanguageOfFile(const AFileName: string): string;
var
  LExt: string;
begin
  LExt := LowerCase(ExtractFileExt(AFileName));
  if (LExt = '.pas') or (LExt = '.dpr') or (LExt = '.inc') then Result := 'delphi'
  else if LExt = '.md' then Result := 'markdown'
  else if (LExt = '.json') or (LExt = '.jsonl') or (LExt = '.js') then Result := 'javascript'
  else if (LExt = '.ps1') or (LExt = '.psm1') then Result := 'powershell'
  else if (LExt = '.au3') then Result := 'autoit'
  else if (LExt = '.bat') or (LExt = '.cmd') then Result := 'batch'
  else if (LExt = '.cs') then Result := 'csharp'
  else if (LExt = '.cpp') or (LExt = '.c') or (LExt = '.h') then Result := 'cpp'
  else if (LExt = '.vb') or (LExt = '.vbs') then Result := 'vb'
  else if (LExt = '.css') then Result := 'css'
  else Result := '';
end;

end.
