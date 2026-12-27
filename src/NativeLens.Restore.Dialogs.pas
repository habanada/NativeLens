// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Dialogs;

// Standard and extended RT_DIALOG templates. Edit text and dialog units;
// preserve control IDs, style, menu, class, fonts and creation data.
{$B-}

interface

uses System.SysUtils, System.JSON;

type
  TRestoreDialogBounds = record
    X, Y, CX, CY: SmallInt;
  end;
  TRestoreDialogItem = record
    Id: Cardinal;
    ClassName, Text: string;
    TextEditable: Boolean;
    Bounds: TRestoreDialogBounds;
    Style, ExStyle: Cardinal;
  end;
  TRestoreDialog = record
    Extended: Boolean;
    Caption: string;
    Bounds: TRestoreDialogBounds;
    Items: TArray<TRestoreDialogItem>;
    function ToJson: TJSONObject;
  end;
  TRestoreDialogEdit = record
    Index: Integer; // -1 dialog, 0..n-1 control
    ChangeText, ChangeBounds: Boolean;
    Text: string;
    Bounds: TRestoreDialogBounds;
  end;

function DecodeRestoreDialog(const AData: TBytes): TRestoreDialog;
function RewriteRestoreDialog(const AData: TBytes; const AEdit: TRestoreDialogEdit): TBytes;

implementation

uses System.Classes, NativeLens.Restore.Layout, NativeLens.Restore.Pe, NativeLens.Restore.Resources;

type
  TDialogSpan = record
    StartAt, EndAt, TextAt, TextEnd, BoundsAt: Integer;
    Editable: Boolean;
  end;

function ParseDialog(const AData: TBytes; out ASpans: TArray<TDialogSpan>): TRestoreDialog;
var P, I, Count, Extra, Start: Integer; Style: Cardinal; Dummy: Boolean;

  function W: Word;
  begin Result := Read16(AData, P); Inc(P, 2); end;

  function D: Cardinal;
  begin Result := Read32(AData, P); Inc(P, 4); end;

  function V(out AEditable: Boolean): string;
  var First, Len, S: Integer;
  begin
    S := P;
    First := W;
    AEditable := First <> $FFFF;
    if not AEditable then Exit('#' + IntToStr(W));
    if First = 0 then Exit('');
    Len := 1;
    while W <> 0 do
    begin
      Inc(Len);
      RestoreRequire(Len <= 32768, 'Dialog string limit');
    end;
    Result := TEncoding.Unicode.GetString(AData, S, Len * 2);
  end;

  function Bounds: TRestoreDialogBounds;
  var Raw: Word;
  begin
    Raw := W; Move(Raw, Result.X, 2);
    Raw := W; Move(Raw, Result.Y, 2);
    Raw := W; Move(Raw, Result.CX, 2);
    Raw := W; Move(Raw, Result.CY, 2);
  end;

begin
  RestoreRequire((Length(AData) >= 18) and (Length(AData) <= RestoreMaxResource), 'Invalid dialog template size');
  Result := Default(TRestoreDialog);
  Result.Extended := Read16(AData, 2) = $FFFF;
  P := 0;
  if Result.Extended then
  begin
    RestoreRequire(W = 1, 'Unsupported extended dialog version');
    W; D; D;
    Style := D;
  end
  else begin Style := D; D; end;
  Count := W;
  RestoreRequire(Count <= 2048, 'Dialog item limit');
  SetLength(ASpans, Count + 1);
  ASpans[0].BoundsAt := P;
  Result.Bounds := Bounds;
  V(Dummy); V(Dummy);
  ASpans[0].TextAt := P;
  Result.Caption := V(ASpans[0].Editable);
  RestoreRequire(ASpans[0].Editable, 'Dialog caption must be text');
  ASpans[0].TextEnd := P;
  if (Style and $40) <> 0 then
  begin
    W;
    if Result.Extended then begin W; W; end;
    V(Dummy);
    RestoreRequire(Dummy, 'Invalid dialog font');
  end;
  ASpans[0].EndAt := P;
  SetLength(Result.Items, Count);
  for I := 0 to Count - 1 do
  begin
    P := (P + 3) and not 3;
    ASpans[I + 1].StartAt := P;
    if Result.Extended then
    begin
      D;
      Result.Items[I].ExStyle := D;
      Result.Items[I].Style := D;
    end
    else
    begin
      Result.Items[I].Style := D;
      Result.Items[I].ExStyle := D;
    end;
    ASpans[I + 1].BoundsAt := P;
    Result.Items[I].Bounds := Bounds;
    if Result.Extended then Result.Items[I].Id := D else Result.Items[I].Id := W;
    Result.Items[I].ClassName := V(Dummy);
    ASpans[I + 1].TextAt := P;
    Result.Items[I].Text := V(ASpans[I + 1].Editable);
    Result.Items[I].TextEditable := ASpans[I + 1].Editable;
    ASpans[I + 1].TextEnd := P;
    Start := P;
    Extra := W;
    if Extra > 0 then
    begin
      if Result.Extended then Inc(P, Extra)
      else
      begin
        RestoreRequire(Extra >= 2, 'Invalid standard dialog creation data');
        P := Start + Extra;
      end;
      CheckSpan(AData, Start, P - Start);
    end;
    ASpans[I + 1].EndAt := P;
  end;
  RestoreRequire((Length(AData) - P >= 0) and (Length(AData) - P <= 3), 'Unexpected dialog trailing data');
  for I := P to High(AData) do RestoreRequire(AData[I] = 0, 'Nonzero dialog padding');
end;

function DecodeRestoreDialog(const AData: TBytes): TRestoreDialog;
var Spans: TArray<TDialogSpan>;
begin Result := ParseDialog(AData, Spans); end;

function RewriteRestoreDialog(const AData: TBytes; const AEdit: TRestoreDialogEdit): TBytes;
var
  Before, After: TRestoreDialog;
  Spans: TArray<TDialogSpan>;
  Span: TDialogSpan;
  Stream: TMemoryStream;
  B, T: TBytes;
  I, Selected, At: Integer;
  Zero: Byte;
  Expected: string;
begin
  Before := ParseDialog(AData, Spans);
  RestoreRequire((AEdit.Index >= -1) and (AEdit.Index < Length(Before.Items)) and
    (AEdit.ChangeText or AEdit.ChangeBounds), 'Select dialog or control and edit');
  Selected := AEdit.Index + 1;
  RestoreRequire(not AEdit.ChangeText or (Spans[Selected].Editable and (Length(AEdit.Text) <= 32768) and
    (Pos(#0, AEdit.Text) = 0) and ((AEdit.Text = '') or (AEdit.Text[1] <> #$FFFF))), 'Invalid dialog text edit');
  RestoreRequire(not AEdit.ChangeBounds or ((AEdit.Bounds.CX >= 0) and (AEdit.Bounds.CY >= 0)), 'Invalid dialog size');
  Stream := TMemoryStream.Create;
  try
    Zero := 0;
    for I := 0 to High(Spans) do
    begin
      if I > 0 then while Stream.Size mod 4 <> 0 do Stream.WriteBuffer(Zero, 1);
      Span := Spans[I];
      B := Copy(AData, Span.StartAt, Span.EndAt - Span.StartAt);
      if (I = Selected) and AEdit.ChangeBounds then
      begin
        At := Span.BoundsAt - Span.StartAt;
        Move(AEdit.Bounds.X, B[At], 2);
        Move(AEdit.Bounds.Y, B[At + 2], 2);
        Move(AEdit.Bounds.CX, B[At + 4], 2);
        Move(AEdit.Bounds.CY, B[At + 6], 2);
      end;
      if (I = Selected) and AEdit.ChangeText then
      begin
        At := Span.TextAt - Span.StartAt;
        if At > 0 then Stream.WriteBuffer(B[0], At);
        T := TEncoding.Unicode.GetBytes(AEdit.Text + #0);
        Stream.WriteBuffer(T[0], Length(T));
        At := Span.TextEnd - Span.StartAt;
        if Length(B) > At then Stream.WriteBuffer(B[At], Length(B) - At);
      end
      else if Length(B) > 0 then Stream.WriteBuffer(B[0], Length(B));
      RestoreRequire(Stream.Size <= RestoreMaxResource, 'Dialog payload too large');
    end;
    SetLength(Result, Integer(Stream.Size));
    Stream.Position := 0;
    Stream.ReadBuffer(Result[0], Length(Result));
  finally Stream.Free; end;
  After := DecodeRestoreDialog(Result);
  RestoreRequire((After.Extended = Before.Extended) and (Length(After.Items) = Length(Before.Items)), 'Dialog shape changed');
  Expected := Before.Caption;
  if (AEdit.Index = -1) and AEdit.ChangeText then Expected := AEdit.Text;
  RestoreRequire(After.Caption = Expected, 'Dialog caption verification failed');
  for I := 0 to High(Before.Items) do
  begin
    Expected := Before.Items[I].Text;
    if (I = AEdit.Index) and AEdit.ChangeText then Expected := AEdit.Text;
    RestoreRequire((After.Items[I].Text = Expected) and (Before.Items[I].Id = After.Items[I].Id) and
      (Before.Items[I].ClassName = After.Items[I].ClassName) and (Before.Items[I].Style = After.Items[I].Style) and
      (Before.Items[I].ExStyle = After.Items[I].ExStyle), 'Dialog control verification failed');
  end;
end;

function BoundsJson(const ABounds: TRestoreDialogBounds): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('x', TJSONNumber.Create(Integer(ABounds.X)));
  Result.AddPair('y', TJSONNumber.Create(Integer(ABounds.Y)));
  Result.AddPair('cx', TJSONNumber.Create(Integer(ABounds.CX)));
  Result.AddPair('cy', TJSONNumber.Create(Integer(ABounds.CY)));
end;

function TRestoreDialog.ToJson: TJSONObject;
var A: TJSONArray; O: TJSONObject; I: Integer; R: TRestoreDialogItem;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('extended', TJSONBool.Create(Extended));
    Result.AddPair('caption', Caption);
    Result.AddPair('bounds', BoundsJson(Bounds));
    A := TJSONArray.Create;
    Result.AddPair('items', A);
    for I := 0 to High(Items) do
    begin
      R := Items[I];
      O := TJSONObject.Create;
      A.AddElement(O);
      O.AddPair('index', TJSONNumber.Create(I));
      O.AddPair('id', TJSONNumber.Create(Int64(R.Id)));
      O.AddPair('class', R.ClassName);
      O.AddPair('text', R.Text);
      O.AddPair('textEditable', TJSONBool.Create(R.TextEditable));
      O.AddPair('bounds', BoundsJson(R.Bounds));
      O.AddPair('style', '0x' + IntToHex(R.Style, 8));
      O.AddPair('exStyle', '0x' + IntToHex(R.ExStyle, 8));
    end;
  except Result.Free; raise; end;
end;

end.
