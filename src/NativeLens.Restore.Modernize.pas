// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Modernize;

{$B-}

interface

uses System.SysUtils, System.JSON, NativeLens.Restore.Workbench;

function ModernOperation(const AKind: string): Boolean;
function ModernApply(const AImage: TBytes; const AEdit: TWorkbenchEdit): TBytes;
function ModernDetailsJson(const AImage: TBytes): TJSONObject;
function ModernChangesJson(const ABefore, AAfter: TBytes; const AEdit: TWorkbenchEdit): TJSONObject;

implementation

uses System.Classes, NativeLens.Restore.Modernize.Core, NativeLens.Restore.Modernize.Manifest,
  NativeLens.Restore.ResourceTree, NativeLens.Restore.VersionInfo, NativeLens.Restore.Icons,
  NativeLens.Restore.Pe;

function ModernOperation(const AKind: string): Boolean;
begin Result := (AKind = 'modernize') or (AKind = 'modern-icon'); end;

function ApplyRecipe(const AImage: TBytes; O: TModernOptions): TBytes;
var Rows: TModernResourceList; Image: TWorkbenchImage; Data: TBytes;
  Id, Lang, I, Count: Integer; Name: string; IsDll: Boolean; Edits: TVersionChanges;
begin
  Result := ModernApplyHeaders(AImage, O);
  if not O.ManifestWanted and not O.VersionWanted then Exit;
  ModernNeed(not ModernApplicationOverlay(AImage) or O.Enabled('risk-accepted'),
    'Application overlay present: resource layout changes require risk-accepted=true; EOF-relative payloads may stop working');
  Image := TWorkbenchImage.Create(Result);
  try IsDll := ModernField(Image, 'coff.characteristics').Value and $2000 <> 0;
  finally Image.Free; end;
  Rows := ModernResources(Result);
  if O.ManifestWanted then
  begin
    ModernNeed(not IsDll, 'Process manifest modernization belongs to the host EXE, not a DLL. Use the resource editor for DLL activation manifests.');
    Id := O.Number('manifest-id', 1, 1, 65535); Lang := O.Number('manifest-language', -1, -1, 65535); Name := '#' + IntToStr(Id); Count := 0;
    for I := 0 to High(Rows) do
      if (Rows[I].TypeKey = '#24') and (Rows[I].NameKey = Name) and ((Lang < 0) or (Rows[I].Language = Lang)) then
      begin
        Data := ModernMergeManifest(Rows[I].Data, O); Rows[I].Data := Data; Rows[I].CodePage := 65001; Inc(Count);
      end;
    if Count = 0 then
    begin
      ModernNeed(O.Enabled('create-manifest'), 'Selected manifest does not exist; enable create-manifest explicitly');
      if Lang < 0 then Lang := 0; Data := ModernMergeManifest(nil, O);
      ModernPutResource(Rows, '#24', Name, Word(Lang), 65001, Data);
    end;
  end;
  if O.VersionWanted then
  begin
    Id := O.Number('version-id', 1, 1, 65535); Lang := O.Number('version-language', -1, -1, 65535); Name := '#' + IntToStr(Id); Count := 0;
    Edits := O.VersionChanges;
    for I := 0 to High(Rows) do
      if (Rows[I].TypeKey = '#16') and (Rows[I].NameKey = Name) and ((Lang < 0) or (Rows[I].Language = Lang)) then
      begin Rows[I].Data := ModernVersionEdit(Rows[I].Data, Edits, Rows[I].Language, IsDll); Inc(Count); end;
    if Count = 0 then
    begin
      ModernNeed(O.Enabled('create-version'), 'Selected version resource does not exist; enable create-version explicitly');
      if Lang < 0 then Lang := 0; Data := ModernVersionEdit(nil, Edits, Word(Lang), IsDll);
      ModernPutResource(Rows, '#16', Name, Word(Lang), 1200, Data);
    end;
  end;
  Result := ModernWriteResources(Result, Rows);
  if O.Get('checksum', 'true') = 'true' then Result := ModernChecksum(Result);
end;

function ModernApply(const AImage: TBytes; const AEdit: TWorkbenchEdit): TBytes;
var O: TModernOptions; Rows: TModernResourceList; Image: TWorkbenchImage;
begin
  ModernNeed(Length(AEdit.Data) <= WorkbenchMaxPayload, 'Modernization payload exceeds budget');
  if AEdit.Kind = 'modernize' then
  begin
    O := TModernOptions.Create(WorkbenchUtf8Text(AEdit.Data));
    try Result := ApplyRecipe(AImage, O); finally O.Free; end;
  end
  else if AEdit.Kind = 'modern-icon' then
  begin
    ModernNeed((AEdit.Value <= 65535) and (AEdit.AuxValue <= 3), 'Icon language must fit WORD; auxValue flags: 1=signature acknowledgement, 2=overlay layout acknowledgement');
    ModernRequireEditable(AImage, AEdit.AuxValue and 1 <> 0);
    ModernNeed(not ModernApplicationOverlay(AImage) or (AEdit.AuxValue and 2 <> 0),
      'Application overlay present: acknowledge layout risk with auxValue bit 2');
    Rows := ModernResources(AImage);
    ModernReplaceIcon(Rows, AEdit.Target, Word(AEdit.Value), AEdit.Data);
    Result := ModernChecksum(ModernWriteResources(AImage, Rows));
  end
  else raise ERestoreWorkbench.Create('Unknown modernization operation');
  ModernNeed(not ModernBytesEqual(AImage, Result), 'The modernization recipe does not change any bytes');
  Image := TWorkbenchImage.Create(Result); try Image.ValidateForWrite; finally Image.Free; end;
end;

function ModernDetailsJson(const AImage: TBytes): TJSONObject;
var Items, Resources: TJSONArray; J: TJSONObject; F: TModernFinding; R: TModernResource;
  Rows: TModernResourceList; Text: string; Remaining: Integer;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('schema', 'nativelens.modernization.inventory.1');
    Result.AddPair('sourceSha256', RestoreHash(AImage)); Result.AddPair('executed', TJSONBool.Create(False));
    Items := TJSONArray.Create; Result.AddPair('findings', Items);
    for F in ModernAudit(AImage) do
    begin
      J := TJSONObject.Create; Items.AddElement(J); J.AddPair('category', F.Category); J.AddPair('feature', F.Feature);
      J.AddPair('state', F.State); J.AddPair('detail', F.Detail);
    end;
    Resources := TJSONArray.Create; Result.AddPair('resources', Resources); Remaining := 1024 * 1024;
    try
      Rows := ModernResources(AImage);
      for R in Rows do if (R.TypeKey = '#24') or (R.TypeKey = '#16') or (R.TypeKey = '#14') then
      begin
        J := TJSONObject.Create; Resources.AddElement(J); J.AddPair('type', R.TypeKey); J.AddPair('name', R.NameKey);
        J.AddPair('language', TJSONNumber.Create(Integer(R.Language))); J.AddPair('size', TJSONNumber.Create(Length(R.Data)));
        J.AddPair('sha256', RestoreHash(R.Data));
        try
          Text := '';
          if R.TypeKey = '#24' then Text := ModernDecodeXml(R.Data)
          else if R.TypeKey = '#16' then Text := ModernVersionSummary(R.Data);
          if Length(Text) <= Remaining then begin J.AddPair('text', Text); Dec(Remaining, Length(Text)); end
          else J.AddPair('textOmitted', TJSONBool.Create(True));
        except on E: Exception do J.AddPair('detailError', E.Message); end;
      end;
    except on E: Exception do Result.AddPair('resourceError', E.Message); end;
  except Result.Free; raise; end;
end;

function ModernChangesJson(const ABefore, AAfter: TBytes; const AEdit: TWorkbenchEdit): TJSONObject;
var O: TModernOptions; BeforeRows, AfterRows: TModernResourceList; R: TModernResource;
  Items, Headers: TJSONArray; J: TJSONObject; I, Budget: Integer; S: string;
  BeforeImage, AfterImage: TWorkbenchImage; F, Old: TWorkbenchField;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('schema', 'nativelens.modernization.changes.1');
    Result.AddPair('runtimeCompatibilityProven', TJSONBool.Create(False));
    BeforeImage := TWorkbenchImage.Create(ABefore); AfterImage := nil;
    try
      AfterImage := TWorkbenchImage.Create(AAfter); Headers := TJSONArray.Create; Result.AddPair('headerChanges', Headers);
      for F in AfterImage.Fields do
      begin
        Old := ModernField(BeforeImage, F.Key);
        if F.Value = Old.Value then Continue;
        J := TJSONObject.Create; Headers.AddElement(J); J.AddPair('field', F.Key);
        J.AddPair('before', '0x' + IntToHex(Old.Value, Old.Width * 2));
        J.AddPair('after', '0x' + IntToHex(F.Value, F.Width * 2));
      end;
    finally AfterImage.Free; BeforeImage.Free; end;
    if AEdit.Kind = 'modernize' then
    begin
      O := TModernOptions.Create(WorkbenchUtf8Text(AEdit.Data));
      try Result.AddPair('recipe', O.Text); Result.AddPair('warnings', O.Warnings); finally O.Free; end;
    end
    else
    begin
      Result.AddPair('iconFrames', ModernIconSummary(AEdit.Data));
      Result.AddPair('warnings', 'ICO spans, DIB pixel extents and PNG chunk CRCs are checked; PNG decompression and rendering are not executed. Old/shared icon resources are retained. Windows shell icon caching may delay visible changes.');
    end;
    Items := TJSONArray.Create; Result.AddPair('resourceChanges', Items); Budget := 1024 * 1024;
    try
      BeforeRows := ModernResources(ABefore); AfterRows := ModernResources(AAfter);
      for R in AfterRows do
      begin
        I := ModernResourceIndex(BeforeRows, R.TypeKey, R.NameKey, R.Language);
        if (I >= 0) and ModernBytesEqual(BeforeRows[I].Data, R.Data) and (BeforeRows[I].CodePage = R.CodePage) then Continue;
        J := TJSONObject.Create; Items.AddElement(J); J.AddPair('type', R.TypeKey); J.AddPair('name', R.NameKey);
        J.AddPair('language', TJSONNumber.Create(Integer(R.Language))); J.AddPair('added', TJSONBool.Create(I < 0));
        if I >= 0 then begin J.AddPair('beforeSha256', RestoreHash(BeforeRows[I].Data)); J.AddPair('beforeSize', TJSONNumber.Create(Length(BeforeRows[I].Data))); end;
        J.AddPair('afterSha256', RestoreHash(R.Data)); J.AddPair('afterSize', TJSONNumber.Create(Length(R.Data)));
        S := '';
        if R.TypeKey = '#24' then S := ModernDecodeXml(R.Data)
        else if R.TypeKey = '#16' then S := ModernVersionSummary(R.Data);
        if Length(S) <= Budget then begin J.AddPair('afterText', S); Dec(Budget, Length(S)); end;
      end;
    except on E: Exception do Result.AddPair('resourceDetailError', E.Message); end;
  except Result.Free; raise; end;
end;

end.
