// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeReport;

// A readable report of one analysed file, as a self-contained HTML page (light and dark, no scripts, no external
// files) or as Markdown. The report is made from the JSON of NativeLens.PeJson, so it says exactly what the JSON
// says: the data is analysed once and rendered in whatever form is wanted.

interface

uses
  System.SysUtils, System.JSON;

type
  TReportFormat = (rfHtml, rfMarkdown);

function BuildReport(const AJson: TJSONObject; const AFormat: TReportFormat): string;
function ReportFileExtension(const AFormat: TReportFormat): string;

implementation

uses
  System.Classes, System.Math, System.StrUtils, System.Generics.Collections;

type
  // Writes the same content as HTML or Markdown.
  TReportWriter = class
  private
    FFormat: TReportFormat;
    FOut: TStringBuilder;
    function Cell(const AText: string): string;
  public
    constructor Create(const AFormat: TReportFormat);
    destructor Destroy; override;
    procedure Heading(const ALevel: Integer; const AText: string);
    procedure Para(const AText: string);
    procedure Bullets(const AItems: TArray<string>);
    // AFlags: one entry per row, 0 normal, 1 notable, 2 serious
    procedure Table(const AHeaders: TArray<string>; const ARows: TArray<TArray<string>>; const AFlags: TArray<Integer>);
    function Text: string;
  end;

function Escape(const AText: string): string;
begin
  Result := StringReplace(AText, '&', '&amp;', [rfReplaceAll]);
  Result := StringReplace(Result, '<', '&lt;', [rfReplaceAll]);
  Result := StringReplace(Result, '>', '&gt;', [rfReplaceAll]);
  Result := StringReplace(Result, '"', '&quot;', [rfReplaceAll]);
end;

constructor TReportWriter.Create(const AFormat: TReportFormat);
begin
  inherited Create;
  FFormat := AFormat;
  FOut := TStringBuilder.Create;
end;

destructor TReportWriter.Destroy;
begin
  FOut.Free;
  inherited Destroy;
end;

function TReportWriter.Cell(const AText: string): string;
begin
  if FFormat = rfHtml then
    Result := Escape(AText)
  else
    // a Markdown table cell stays on one line and has no bare pipe
    Result := StringReplace(StringReplace(StringReplace(AText, '|', '\|', [rfReplaceAll]), #13, ' ', [rfReplaceAll]),
      #10, ' ', [rfReplaceAll]);
end;

procedure TReportWriter.Heading(const ALevel: Integer; const AText: string);
begin
  if FFormat = rfHtml then
    FOut.AppendFormat('<h%d>%s</h%d>'#10, [ALevel, Escape(AText), ALevel])
  else
    FOut.Append(StringOfChar('#', ALevel)).Append(' ').Append(AText).Append(#10#10);
end;

procedure TReportWriter.Para(const AText: string);
begin
  if AText = '' then
    Exit;
  if FFormat = rfHtml then
    FOut.Append('<p>').Append(Escape(AText)).Append('</p>'#10)
  else
    FOut.Append(AText).Append(#10#10);
end;

procedure TReportWriter.Bullets(const AItems: TArray<string>);
var
  LItem: string;
begin
  if Length(AItems) = 0 then
    Exit;
  if FFormat = rfHtml then
  begin
    FOut.Append('<ul>'#10);
    for LItem in AItems do
      FOut.Append('<li>').Append(Escape(LItem)).Append('</li>'#10);
    FOut.Append('</ul>'#10);
  end
  else
  begin
    for LItem in AItems do
      FOut.Append('- ').Append(LItem).Append(#10);
    FOut.Append(#10);
  end;
end;

procedure TReportWriter.Table(const AHeaders: TArray<string>; const ARows: TArray<TArray<string>>;
  const AFlags: TArray<Integer>);
var
  I, J: Integer;
  LClass: string;
begin
  if Length(ARows) = 0 then
    Exit;
  if FFormat = rfHtml then
  begin
    FOut.Append('<table>'#10'<thead><tr>');
    for I := 0 to High(AHeaders) do
      FOut.Append('<th>').Append(Escape(AHeaders[I])).Append('</th>');
    FOut.Append('</tr></thead>'#10'<tbody>'#10);
    for I := 0 to High(ARows) do
    begin
      LClass := '';
      if (I < Length(AFlags)) and (AFlags[I] = 1) then
        LClass := ' class="notable"'
      else if (I < Length(AFlags)) and (AFlags[I] >= 2) then
        LClass := ' class="serious"';
      FOut.Append('<tr').Append(LClass).Append('>');
      for J := 0 to High(ARows[I]) do
        FOut.Append('<td>').Append(Escape(ARows[I][J])).Append('</td>');
      FOut.Append('</tr>'#10);
    end;
    FOut.Append('</tbody></table>'#10);
  end
  else
  begin
    FOut.Append('|');
    for I := 0 to High(AHeaders) do
      FOut.Append(' ').Append(Cell(AHeaders[I])).Append(' |');
    FOut.Append(#10'|');
    for I := 0 to High(AHeaders) do
      FOut.Append(' --- |');
    FOut.Append(#10);
    for I := 0 to High(ARows) do
    begin
      FOut.Append('|');
      for J := 0 to High(ARows[I]) do
      begin
        if (J = 0) and (I < Length(AFlags)) and (AFlags[I] >= 2) then
          FOut.Append(' **!** ').Append(Cell(ARows[I][J])).Append(' |')
        else
          FOut.Append(' ').Append(Cell(ARows[I][J])).Append(' |');
      end;
      FOut.Append(#10);
    end;
    FOut.Append(#10);
  end;
end;

function TReportWriter.Text: string;
begin
  Result := FOut.ToString;
end;

// ---------------------------------------------------------------- JSON access

function JText(const AObject: TJSONObject; const AName: string): string;
var
  LValue: TJSONValue;
begin
  Result := '';
  if AObject = nil then
    Exit;
  LValue := AObject.GetValue(AName);
  if (LValue <> nil) and not (LValue is TJSONNull) then
    Result := LValue.Value;
end;

function Obj(const AObject: TJSONObject; const AName: string): TJSONObject;
var
  LValue: TJSONValue;
begin
  Result := nil;
  if AObject = nil then
    Exit;
  LValue := AObject.GetValue(AName);
  if LValue is TJSONObject then
    Result := TJSONObject(LValue);
end;

function Arr(const AObject: TJSONObject; const AName: string): TJSONArray;
var
  LValue: TJSONValue;
begin
  Result := nil;
  if AObject = nil then
    Exit;
  LValue := AObject.GetValue(AName);
  if LValue is TJSONArray then
    Result := TJSONArray(LValue);
end;

function Item(const AArray: TJSONArray; const AIndex: Integer): TJSONObject;
begin
  Result := nil;
  if (AArray <> nil) and (AIndex >= 0) and (AIndex < AArray.Count) and (AArray.Items[AIndex] is TJSONObject) then
    Result := TJSONObject(AArray.Items[AIndex]);
end;

function Count(const AArray: TJSONArray): Integer;
begin
  if AArray = nil then
    Result := 0
  else
    Result := AArray.Count;
end;

function Number(const AObject: TJSONObject; const AName: string; const ADefault: Int64 = 0): Int64;
var
  LValue: TJSONValue;
begin
  Result := ADefault;
  if AObject = nil then
    Exit;
  LValue := AObject.GetValue(AName);
  if LValue is TJSONNumber then
    Result := TJSONNumber(LValue).AsInt64;
end;

function Rights(const ACharacteristics: string): string;
var
  LValue: Cardinal;
begin
  Result := '';
  LValue := Cardinal(StrToInt64Def(StringReplace(ACharacteristics, '0x', '$', [rfIgnoreCase]), 0));
  if (LValue and $40000000) <> 0 then
    Result := Result + 'R';
  if (LValue and $80000000) <> 0 then
    Result := Result + 'W';
  if (LValue and $20000000) <> 0 then
    Result := Result + 'X';
  if (LValue and $20) <> 0 then
    Result := Result + ' code';
end;

function Join(const AItems: TArray<string>; const ASeparator: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(AItems) do
    Result := Result + IfThen(I > 0, ASeparator, '') + AItems[I];
end;

// ---------------------------------------------------------------- content

procedure Overview(const W: TReportWriter; const AJson: TJSONObject);
var
  LHashes, LSimilarity, LDotNet: TJSONObject;
  LRows: TArray<TArray<string>>;

  procedure Add(const AName, AValue: string);
  begin
    if AValue <> '' then
    begin
      SetLength(LRows, Length(LRows) + 1);
      LRows[High(LRows)] := [AName, AValue];
    end;
  end;

begin
  LHashes := Obj(AJson, 'hashes');
  LSimilarity := Obj(AJson, 'similarity');
  LDotNet := Obj(AJson, 'dotnet');
  Add('File', JText(AJson, 'file'));
  Add('Size', Format('%d bytes', [Number(AJson, 'size')]));
  Add('Type', Format('%s-bit PE, image base %s, entry point RVA %s', [JText(AJson, 'bits'), JText(AJson, 'imageBase'),
    JText(AJson, 'entryPointRva')]));
  Add('SHA-256', JText(LHashes, 'sha256'));
  Add('SHA-1', JText(LHashes, 'sha1'));
  Add('MD5', JText(LHashes, 'md5'));
  Add('Import hash', JText(AJson, 'imphash'));
  Add('Fuzzy hash', JText(LSimilarity, 'file'));
  Add('Export hash', JText(LSimilarity, 'exportHash'));
  Add('.NET module version id', JText(LDotNet, 'mvid'));
  Add('.NET type library id', JText(LDotNet, 'typeLibId'));
  Add('.NET type reference hash', JText(LDotNet, 'typeRefHash'));
  W.Table(['Item', 'Value'], LRows, nil);
end;

// What stands out, in a few lines: the reason to read on.
procedure Assessment(const W: TReportWriter; const AJson: TJSONObject);
var
  LLines: TList<string>;
  LAuth, LSignature, LPackaging, LTimeline: TJSONObject;
  LArray: TJSONArray;
  I, LSerious, LEmbeddedPe, LStrong: Integer;
  LText: string;
begin
  LLines := TList<string>.Create;
  try
    LSignature := Obj(AJson, 'signature');
    if LSignature <> nil then
      LLines.Add(Format('Signature: %s%s', [JText(LSignature, 'verdict'),
        IfThen(JText(LSignature, 'signer') <> '', ', signer ' + JText(LSignature, 'signer'), '')]));
    LAuth := Obj(AJson, 'authenticode');
    if LAuth <> nil then
    begin
      LArray := Arr(LAuth, 'signatures');
      LText := '';
      for I := 0 to Count(LArray) - 1 do
        if JText(Item(LArray, I), 'digestCheck') = 'different' then
        begin
          LLines.Add('The file was changed after it was signed (the digest in the signature does not match the file).');
          LText := LText + IfThen(LText <> '', '; ', '') + 'the digest does not match the file';
        end;
      if Number(LAuth, 'trailingBytes') > 0 then
      begin
        LLines.Add(Format('%d bytes are appended behind the certificate table.', [Number(LAuth, 'trailingBytes')]));
        LText := LText + IfThen(LText <> '', '; ', '') + 'data behind the certificate table';
      end;
      // the notes of the check name the other ways in which a certificate table is broken or was changed
      LArray := Arr(LAuth, 'notes');
      for I := 0 to Count(LArray) - 1 do
        if (Pos('does not fit the table', LArray.Items[I].Value) > 0) or (Pos('reaches beyond the end of the file', LArray.Items[I].Value) > 0) then
        begin
          LText := LText + IfThen(LText <> '', '; ', '') + 'the table of certificates is damaged';
          Break;
        end;
      // one line for all of it, so that a manipulated signature is not lost between the single findings
      if LText <> '' then
        LLines.Add('Signature manipulated or broken: ' + LText + '. A signature that looks valid at the first glance is no proof here.');
      LText := '';
    end
    else if (LSignature = nil) and (Obj(Obj(AJson, 'directories'), 'security') = nil) then
      LLines.Add('The file is not signed.');
    if (Obj(AJson, 'windowsImage') <> nil) and (JText(Obj(AJson, 'windowsImage'), 'mapped') = 'false') then
      LLines.Add('Windows refuses to load this file as an image: ' + JText(Obj(AJson, 'windowsImage'), 'text'));
    // packer signatures: the weak matches of the signature databases are left out here (they stay in the JSON)
    LArray := Arr(AJson, 'packers');
    LText := '';
    for I := 0 to Count(LArray) - 1 do
      if (Pos('weak match', LArray.Items[I].Value) = 0) and (Length(LArray.Items[I].Value) <= 80) then
        LText := LText + IfThen(LText <> '', '; ', '') + LArray.Items[I].Value;
    if LText <> '' then
      LLines.Add('Packer or protector signatures: ' + LText);
    LPackaging := Obj(AJson, 'packaging');
    LArray := Arr(LPackaging, 'installers');
    for I := 0 to Count(LArray) - 1 do
      LLines.Add(Format('Packaged with %s %s (%s).', [JText(Item(LArray, I), 'name'), JText(Item(LArray, I), 'version'),
        JText(Item(LArray, I), 'evidence')]));
    LArray := Arr(LPackaging, 'embedded');
    LEmbeddedPe := 0;
    for I := 0 to Count(LArray) - 1 do
      if JText(Item(LArray, I), 'kind') = 'PE file' then
        Inc(LEmbeddedPe);
    if LEmbeddedPe > 0 then
      LLines.Add(Format('%d PE file(s) are embedded in this file.', [LEmbeddedPe]));
    if Count(LArray) - LEmbeddedPe > 0 then
      LLines.Add(Format('%d other embedded file(s) (archives, documents).', [Count(LArray) - LEmbeddedPe]));
    LArray := Arr(AJson, 'capabilities');
    LSerious := 0;
    for I := 0 to Count(LArray) - 1 do
      if Number(Item(LArray, I), 'level') >= 2 then
        Inc(LSerious);
    if LSerious > 0 then
      LLines.Add(Format('%d capability hint(s) that deserve a look (see the table below).', [LSerious]));
    LTimeline := Obj(AJson, 'timeline');
    LArray := Arr(LTimeline, 'findings');
    for I := 0 to Min(2, Count(LArray) - 1) do
      LLines.Add('Time stamps: ' + JText(Item(LArray, I), 'text'));
    LArray := Arr(AJson, 'strings');
    LStrong := 0;
    for I := 0 to Count(LArray) - 1 do
      if Number(Item(LArray, I), 'score') >= 70 then
        Inc(LStrong);
    if LStrong > 0 then
      LLines.Add(Format('%d string(s) with a high interest score (URLs, paths, commands, hidden strings).', [LStrong]));
    LArray := Arr(AJson, 'findings');
    if Count(LArray) > 0 then
      LLines.Add(Format('%d structural finding(s) about the file layout.', [Count(LArray)]));
    if LLines.Count = 0 then
      LLines.Add('Nothing stands out in the checks that were made.');
    W.Heading(2, 'What stands out');
    W.Bullets(LLines.ToArray);
  finally
    LLines.Free;
  end;
end;

procedure Sections(const W: TReportWriter; const AJson: TJSONObject);
var
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LFlags: TArray<Integer>;
  I: Integer;
  LItem: TJSONObject;
  LEntropy: Double;
begin
  LArray := Arr(AJson, 'sections');
  if Count(LArray) = 0 then
    Exit;
  SetLength(LRows, Count(LArray));
  SetLength(LFlags, Count(LArray));
  for I := 0 to Count(LArray) - 1 do
  begin
    LItem := Item(LArray, I);
    LEntropy := StrToFloatDef(StringReplace(JText(LItem, 'entropy'), '.', FormatSettings.DecimalSeparator, []), 0);
    LRows[I] := [JText(LItem, 'name'), JText(LItem, 'virtualAddress'), JText(LItem, 'virtualSize'), JText(LItem, 'rawPointer'),
      JText(LItem, 'rawSize'), JText(LItem, 'entropy'), Rights(JText(LItem, 'characteristics'))];
    // very high entropy in a section is the usual sign of packed or encrypted data
    if LEntropy >= 7.2 then
      LFlags[I] := 2
    else if (Pos('W', LRows[I][6]) > 0) and (Pos('X', LRows[I][6]) > 0) then
      LFlags[I] := 2
    else
      LFlags[I] := 0;
  end;
  W.Heading(2, 'Sections');
  W.Table(['Name', 'Virtual address', 'Virtual size', 'Raw offset', 'Raw size', 'Entropy', 'Rights'], LRows, LFlags);
end;

procedure Directories(const W: TReportWriter; const AJson: TJSONObject);
var
  LObject: TJSONObject;
  LPair: TJSONPair;
  LRows: TArray<TArray<string>>;
begin
  LObject := Obj(AJson, 'directories');
  if LObject = nil then
    Exit;
  for LPair in LObject do
  begin
    SetLength(LRows, Length(LRows) + 1);
    LRows[High(LRows)] := [LPair.JsonString.Value, JText(TJSONObject(LPair.JsonValue), 'rva'),
      JText(TJSONObject(LPair.JsonValue), 'size')];
  end;
  W.Heading(2, 'Data directories');
  W.Table(['Directory', 'RVA', 'Size'], LRows, nil);
end;

procedure Signature(const W: TReportWriter; const AJson: TJSONObject);
var
  LSignature, LAuth, LItem: TJSONObject;
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LFlags: TArray<Integer>;
  LLines: TList<string>;
  I: Integer;
begin
  LSignature := Obj(AJson, 'signature');
  LAuth := Obj(AJson, 'authenticode');
  if (LSignature = nil) and (LAuth = nil) then
    Exit;
  W.Heading(2, 'Signature');
  LLines := TList<string>.Create;
  try
    if LSignature <> nil then
    begin
      LLines.Add('Windows verdict: ' + JText(LSignature, 'verdict'));
      if JText(LSignature, 'signer') <> '' then
        LLines.Add('Signer: ' + JText(LSignature, 'signer'));
      LArray := Arr(LSignature, 'crlUrls');
      for I := 0 to Count(LArray) - 1 do
        LLines.Add('Revocation list: ' + LArray.Items[I].Value);
      LArray := Arr(LSignature, 'authorityUrls');
      for I := 0 to Count(LArray) - 1 do
        LLines.Add('Authority information: ' + LArray.Items[I].Value);
    end;
    if LAuth <> nil then
    begin
      LLines.Add(Format('Certificate table at offset %d, %d bytes', [Number(LAuth, 'tableOffset'), Number(LAuth, 'tableSize')]));
      LArray := Arr(LAuth, 'signatures');
      for I := 0 to Count(LArray) - 1 do
      begin
        LItem := Item(LArray, I);
        LLines.Add(Format('Digest (%s) in the signature: %s', [JText(LItem, 'digestAlgorithm'), JText(LItem, 'signedDigest')]));
        LLines.Add('Digest of the file: ' + JText(LItem, 'fileDigest') + ' (' + JText(LItem, 'digestCheck') + ')');
        if JText(LItem, 'signingTime') <> '' then
          LLines.Add('Signing time: ' + JText(LItem, 'signingTime'));
        LLines.Add('Time stamp: ' + JText(LItem, 'timestampKind') +
          IfThen(JText(LItem, 'timestampTime') <> '', ', ' + JText(LItem, 'timestampTime'), ''));
      end;
      LArray := Arr(LAuth, 'notes');
      for I := 0 to Count(LArray) - 1 do
        LLines.Add('Note: ' + LArray.Items[I].Value);
    end;
    W.Bullets(LLines.ToArray);
  finally
    LLines.Free;
  end;
  if LAuth <> nil then
  begin
    LArray := Arr(LAuth, 'certificates');
    if Count(LArray) > 0 then
    begin
      SetLength(LRows, Count(LArray));
      SetLength(LFlags, Count(LArray));
      for I := 0 to Count(LArray) - 1 do
      begin
        LItem := Item(LArray, I);
        LRows[I] := [IfThen(JText(LItem, 'signer') = 'true', 'signer', IfThen(JText(LItem, 'selfSigned') = 'true', 'root', 'other')),
          JText(LItem, 'subject'), JText(LItem, 'issuer'), JText(LItem, 'notBefore') + ' to ' + JText(LItem, 'notAfter'),
          JText(LItem, 'sha1')];
      end;
      W.Heading(3, 'Certificates in the signature');
      W.Table(['Role', 'Subject', 'Issuer', 'Valid', 'SHA-1'], LRows, LFlags);
    end;
  end;
end;

procedure Capabilities(const W: TReportWriter; const AJson: TJSONObject);
var
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LFlags: TArray<Integer>;
  I: Integer;
  LItem: TJSONObject;
begin
  LArray := Arr(AJson, 'capabilities');
  if Count(LArray) = 0 then
    Exit;
  SetLength(LRows, Count(LArray));
  SetLength(LFlags, Count(LArray));
  for I := 0 to Count(LArray) - 1 do
  begin
    LItem := Item(LArray, I);
    LRows[I] := [JText(LItem, 'category'), JText(LItem, 'name'), JText(LItem, 'evidence'), JText(LItem, 'note')];
    LFlags[I] := Integer(Number(LItem, 'level'));
  end;
  W.Heading(2, 'Capabilities');
  W.Para('Hints from imports and strings, not a verdict: legitimate programs use the same functions.');
  W.Table(['Category', 'Capability', 'Evidence', 'Note'], LRows, LFlags);
end;

procedure Packaging(const W: TReportWriter; const AJson: TJSONObject);
var
  LPackaging, LItem: TJSONObject;
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LFlags: TArray<Integer>;
  I: Integer;
begin
  LPackaging := Obj(AJson, 'packaging');
  if LPackaging = nil then
    Exit;
  LArray := Arr(LPackaging, 'installers');
  if Count(LArray) > 0 then
  begin
    SetLength(LRows, Count(LArray));
    for I := 0 to Count(LArray) - 1 do
    begin
      LItem := Item(LArray, I);
      LRows[I] := [Trim(JText(LItem, 'name') + ' ' + JText(LItem, 'version')), JText(LItem, 'evidence') +
        IfThen(JText(LItem, 'weak') = 'true', ' (weak)', ''), 'offset ' + IntToStr(Number(LItem, 'offset'))];
    end;
    W.Heading(2, 'Packaging');
    W.Table(['Made with', 'Evidence', 'Where'], LRows, nil);
  end;
  LArray := Arr(LPackaging, 'embedded');
  if Count(LArray) > 0 then
  begin
    SetLength(LRows, Count(LArray));
    SetLength(LFlags, Count(LArray));
    for I := 0 to Count(LArray) - 1 do
    begin
      LItem := Item(LArray, I);
      LRows[I] := [JText(LItem, 'kind'), JText(LItem, 'info'), 'offset ' + IntToStr(Number(LItem, 'offset')),
        IfThen(Number(LItem, 'size') > 0, IntToStr(Number(LItem, 'size')) + ' bytes', 'size unknown')];
      LFlags[I] := IfThen(JText(LItem, 'kind') = 'PE file', 2, 0);
    end;
    W.Heading(2, 'Embedded files');
    W.Table(['Kind', 'Details', 'Where', 'Size'], LRows, LFlags);
  end;
end;

procedure Timeline(const W: TReportWriter; const AJson: TJSONObject);
var
  LTimeline, LItem: TJSONObject;
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LLines: TList<string>;
  I: Integer;
begin
  LTimeline := Obj(AJson, 'timeline');
  LArray := Arr(LTimeline, 'entries');
  if Count(LArray) = 0 then
    Exit;
  SetLength(LRows, Count(LArray));
  for I := 0 to Count(LArray) - 1 do
  begin
    LItem := Item(LArray, I);
    LRows[I] := [JText(LItem, 'source'), IfThen(JText(LItem, 'utc') <> '', JText(LItem, 'utc'), JText(LItem, 'raw')), JText(LItem, 'note')];
  end;
  W.Heading(2, 'Time stamps');
  LLines := TList<string>.Create;
  try
    LArray := Arr(LTimeline, 'findings');
    for I := 0 to Count(LArray) - 1 do
      LLines.Add(JText(Item(LArray, I), 'text'));
    W.Bullets(LLines.ToArray);
  finally
    LLines.Free;
  end;
  W.Table(['Source', 'Time (UTC)', 'Note'], LRows, nil);
end;

procedure Strings(const W: TReportWriter; const AJson: TJSONObject);
const
  MaxRows = 60;
var
  LArray: TJSONArray;
  LRows: TArray<TArray<string>>;
  LFlags: TArray<Integer>;
  I, LCount: Integer;
  LItem: TJSONObject;
  LText: string;
begin
  LArray := Arr(AJson, 'strings');
  if Count(LArray) = 0 then
    Exit;
  LCount := Min(MaxRows, Count(LArray));
  SetLength(LRows, LCount);
  SetLength(LFlags, LCount);
  for I := 0 to LCount - 1 do
  begin
    LItem := Item(LArray, I);
    LText := JText(LItem, 'text');
    if Length(LText) > 160 then
      LText := Copy(LText, 1, 160) + '...';
    LRows[I] := [JText(LItem, 'kind'), JText(LItem, 'source') + IfThen(JText(LItem, 'xorKey') <> '', ' key ' + JText(LItem, 'xorKey'), ''),
      LText, 'offset ' + IntToStr(Number(LItem, 'offset')), JText(LItem, 'score')];
    LFlags[I] := IfThen(Number(LItem, 'score') >= 80, 2, IfThen(Number(LItem, 'score') >= 60, 1, 0));
  end;
  W.Heading(2, 'Interesting strings');
  W.Para(Format('The %d strings with the highest score of %d found.', [LCount, Count(LArray)]));
  W.Table(['Kind', 'Source', 'Text', 'Where', 'Score'], LRows, LFlags);
end;

procedure Findings(const W: TReportWriter; const AJson: TJSONObject);
var
  LArray: TJSONArray;
  LLines: TList<string>;
  I: Integer;
begin
  // limits that were reached and fields that could not be read: said in the report, not left out silently
  LArray := Arr(AJson, 'parser_notes');
  if Count(LArray) > 0 then
  begin
    LLines := TList<string>.Create;
    try
      for I := 0 to Count(LArray) - 1 do
        LLines.Add(LArray.Items[I].Value);
      W.Heading(2, 'What the parsers could not show');
      W.Bullets(LLines.ToArray);
    finally
      LLines.Free;
    end;
  end;
  LArray := Arr(AJson, 'findings');
  if Count(LArray) = 0 then
    Exit;
  LLines := TList<string>.Create;
  try
    for I := 0 to Min(99, Count(LArray) - 1) do
      LLines.Add(LArray.Items[I].Value);
    if Count(LArray) > 100 then
      LLines.Add(Format('... and %d more', [Count(LArray) - 100]));
    W.Heading(2, 'Structural findings');
    W.Bullets(LLines.ToArray);
  finally
    LLines.Free;
  end;
end;

function ReportFileExtension(const AFormat: TReportFormat): string;
begin
  if AFormat = rfHtml then
    Result := 'html'
  else
    Result := 'md';
end;

const
  HtmlHead =
    '<!DOCTYPE html>'#10'<html lang="en">'#10'<head>'#10'<meta charset="utf-8">'#10 +
    '<meta name="viewport" content="width=device-width, initial-scale=1">'#10 +
    '<title>%s</title>'#10'<style>'#10 +
    ':root{--bg:#ffffff;--fg:#1c2024;--muted:#5b6670;--line:#d6dce1;--head:#eef2f5;--notable:#fff6dd;--serious:#ffe3df;--accent:#1f5fbf}'#10 +
    '@media (prefers-color-scheme:dark){:root{--bg:#14181c;--fg:#e3e8ec;--muted:#9aa6b0;--line:#2b343c;--head:#1e252b;--notable:#3a3216;--serious:#41201d;--accent:#7db0ff}}'#10 +
    'body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,sans-serif}'#10 +
    'main{max-width:1100px;margin:0 auto;padding:24px 16px 48px}'#10 +
    'h1{font-size:1.6rem;margin:0 0 4px}h2{font-size:1.2rem;margin:28px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}h3{font-size:1rem}'#10 +
    '.sub{color:var(--muted);margin:0 0 12px;word-break:break-all}'#10 +
    'table{border-collapse:collapse;width:100%%;margin:8px 0;font-size:.9rem}'#10 +
    'th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}'#10 +
    'th{background:var(--head)}tr.notable td{background:var(--notable)}tr.serious td{background:var(--serious)}'#10 +
    'ul{padding-left:20px}footer{margin-top:32px;color:var(--muted);font-size:.8rem}'#10 +
    '@media (max-width:640px){main{padding:16px 16px 32px}table{font-size:.8rem}}'#10 +
    '</style>'#10'</head>'#10'<body>'#10'<main>'#10;

function BuildReport(const AJson: TJSONObject; const AFormat: TReportFormat): string;
var
  W: TReportWriter;
  LName: string;
begin
  LName := ExtractFileName(StringReplace(JText(AJson, 'file'), '/', '\', [rfReplaceAll]));
  if LName = '' then
    LName := 'file';
  W := TReportWriter.Create(AFormat);
  try
    if AFormat = rfHtml then
      W.FOut.Append(Format(HtmlHead, [Escape('Report: ' + LName)]));
    W.Heading(1, 'Analysis of ' + LName);
    if JText(AJson, 'valid') <> 'true' then
    begin
      W.Para('This is not a valid PE file.');
      if JText(AJson, 'error') <> '' then
        W.Para(JText(AJson, 'error'));
    end;
    Overview(W, AJson);
    if JText(AJson, 'valid') = 'true' then
    begin
      Assessment(W, AJson);
      Sections(W, AJson);
      Directories(W, AJson);
      Signature(W, AJson);
      Capabilities(W, AJson);
      Packaging(W, AJson);
      Timeline(W, AJson);
      Strings(W, AJson);
      Findings(W, AJson);
    end;
    if AFormat = rfHtml then
      W.FOut.Append('<footer>Made by NativeLens PE from the analysis data (schema ' + Escape(JText(AJson, 'schema')) +
        '). Nothing in the file was run.</footer>'#10'</main>'#10'</body>'#10'</html>'#10)
    else
      W.FOut.Append('---'#10'Made by NativeLens PE from the analysis data (schema ' + JText(AJson, 'schema') +
        '). Nothing in the file was run.'#10);
    Result := W.Text;
  finally
    W.Free;
  end;
end;

end.
