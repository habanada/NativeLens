// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.DisasmView;

// Fills a TThemedVirtualList with disassembly: address, bytes, instruction and
// notes, with the instruction coloured by kind. Windows share this binder.
// A list with a column of Tag 4 shows the mnemonic in that column (coloured by the kind of instruction: calls, jumps,
// returns, data moves, arithmetic, logic, compares) and only the operands in the column of Tag 2; a list without it
// shows the whole instruction in the column of Tag 2, as before.

interface

uses
  System.SysUtils, System.Classes, System.Types, System.StrUtils, Vcl.Graphics,
  NimbusForms.Controls.VirtualList, NimbusForms.Rendering.Canvas, NimbusForms.Rendering.Types,
  NimbusForms.Theming.Types,
  NativeLens.Disasm, NativeLens.DisasmNotes;

type
  TDisasmFollowEvent = reference to procedure(const ATarget: UInt64);

  TDisasmListBinder = class
  private
    FList: TThemedVirtualList;
    FLines: TArray<TDisasmLine>;
    FNotes: TArray<TDisasmNote>;
    FOnFollow: TDisasmFollowEvent;
    FSplit: Boolean;
    function KindColor(const ARow: Integer; out AColor: TThemeColor; out ABranch: Boolean): Boolean;
    procedure GetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure GetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure RenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas; const ABounds: TRect;
      ARowIndex: Integer; AColumn: TThemedVirtualListColumn; const AItem: TThemedVirtualListItemData;
      const AState: TThemedVirtualListCellRenderState; var AHandled: Boolean);
    procedure Activate(Sender: TObject; AIndex: Integer);
  public
    constructor Create(const AList: TThemedVirtualList; const AOnFollow: TDisasmFollowEvent);
    procedure SetCode(const ALines: TArray<TDisasmLine>; const ANotes: TArray<TDisasmNote>);
    function LineCount: Integer;
    function LineAt(const AIndex: Integer): TDisasmLine;
  end;

// Colour of an IL opcode by what it does (same palette as the disassembly); False for the ones that keep the normal text colour.
function IlOpcodeColor(const AOpcode: string; out AColor: TThemeColor): Boolean;

implementation

function IlOpcodeColor(const AOpcode: string; out AColor: TThemeColor): Boolean;
begin
  Result := True;
  if MatchText(AOpcode, ['call', 'callvirt', 'newobj', 'calli', 'jmp']) then
    AColor := ThemeColor(255, 60, 140, 235)
  else if StartsText('br', AOpcode) or MatchText(Copy(AOpcode, 1, 3), ['beq', 'bge', 'bgt', 'ble', 'blt', 'bne']) or
    StartsText('switch', AOpcode) or StartsText('leave', AOpcode) or StartsText('endfinally', AOpcode) then
    AColor := ThemeColor(255, 215, 130, 20)
  else if SameText(AOpcode, 'ret') then
    AColor := ThemeColor(255, 70, 170, 90)
  else if MatchText(AOpcode, ['throw', 'rethrow']) then
    AColor := ThemeColor(255, 225, 60, 60)
  else if MatchText(AOpcode, ['nop']) then
    AColor := ThemeColor(255, 140, 140, 140)
  else if MatchText(AOpcode, ['and', 'or', 'xor', 'not', 'shl', 'shr', 'shr.un']) then
    AColor := ThemeColor(255, 220, 110, 160)
  else if MatchText(AOpcode, ['ceq', 'cgt', 'clt', 'cgt.un', 'clt.un']) then
    AColor := ThemeColor(255, 165, 160, 215)
  else if MatchText(Copy(AOpcode, 1, 3), ['add', 'sub', 'mul', 'div', 'rem', 'neg']) then
    AColor := ThemeColor(255, 150, 180, 60)
  else if StartsText('ld', AOpcode) or StartsText('st', AOpcode) or StartsText('conv', AOpcode) or MatchText(AOpcode, ['dup', 'pop']) then
    AColor := ThemeColor(255, 45, 175, 170)
  else
    Result := False;
end;

// The mnemonic with its prefixes ("rep movsb" -> "rep movsb", operands ""), and the operands after it.
procedure SplitText(const AText: string; out AMnemonic, AOperands: string);
var
  LText, LReal: string;
  LPos: Integer;
begin
  LText := Trim(AText);
  LReal := MnemonicOf(LText);
  LPos := Pos(LReal, LowerCase(LText));
  if (LReal = '') or (LPos = 0) then
  begin
    AMnemonic := LText;
    AOperands := '';
    Exit;
  end;
  AMnemonic := Copy(LText, 1, LPos + Length(LReal) - 1);
  AOperands := Trim(Copy(LText, LPos + Length(LReal), MaxInt));
end;

// Colour of an ordinary instruction by what it does; False for the ones that keep the normal text colour.
function ClassColor(const AMnemonic: string; out AColor: TThemeColor): Boolean;
begin
  Result := True;
  if MatchText(AMnemonic, ['mov', 'movzx', 'movsx', 'movsxd', 'movabs', 'lea', 'push', 'pop', 'pushfq', 'popfq', 'pushad',
    'popad', 'xchg', 'cbw', 'cwde', 'cdqe', 'cdq', 'cqo', 'bswap', 'movsb', 'movsw', 'movsd', 'movsq', 'stosb', 'stosw',
    'stosd', 'stosq', 'lodsb', 'lodsw', 'lodsd', 'lodsq', 'leave']) or StartsText('cmov', AMnemonic) then
    AColor := ThemeColor(255, 45, 175, 170)
  else if MatchText(AMnemonic, ['add', 'adc', 'sub', 'sbb', 'inc', 'dec', 'neg', 'mul', 'imul', 'div', 'idiv']) then
    AColor := ThemeColor(255, 150, 180, 60)
  else if MatchText(AMnemonic, ['and', 'or', 'xor', 'not', 'shl', 'shr', 'sal', 'sar', 'rol', 'ror', 'rcl', 'rcr', 'shld',
    'shrd', 'bt', 'bts', 'btr', 'btc', 'bsf', 'bsr', 'popcnt', 'andn']) then
    AColor := ThemeColor(255, 220, 110, 160)
  else if MatchText(AMnemonic, ['cmp', 'test', 'cmpxchg']) or StartsText('set', AMnemonic) then
    AColor := ThemeColor(255, 165, 160, 215)
  else
    Result := False;
end;

constructor TDisasmListBinder.Create(const AList: TThemedVirtualList;
  const AOnFollow: TDisasmFollowEvent);
var
  I: Integer;
begin
  inherited Create;
  FList := AList;
  FOnFollow := AOnFollow;
  for I := 0 to FList.Columns.Count - 1 do
    if FList.Columns[I].Tag = 4 then
      FSplit := True;
  FList.OnGetItem := GetItem;
  FList.OnGetCellText := GetCellText;
  FList.OnRenderCell := RenderCell;
  FList.OnItemActivate := Activate;
end;

procedure TDisasmListBinder.SetCode(const ALines: TArray<TDisasmLine>;
  const ANotes: TArray<TDisasmNote>);
begin
  FLines := ALines;
  FNotes := ANotes;
  FList.ItemCount := Length(FLines);
  FList.RefreshData;
end;

function TDisasmListBinder.LineCount: Integer;
begin
  Result := Length(FLines);
end;

function TDisasmListBinder.LineAt(const AIndex: Integer): TDisasmLine;
begin
  Result := FLines[AIndex];
end;

procedure TDisasmListBinder.GetItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FNotes)) and FNotes[AIndex].Important then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TDisasmListBinder.GetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  I: Integer;
  LMnemonic, LOperands: string;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FLines)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FLines[ARowIndex].Address, 16);
    1:
      begin
        AText := '';
        for I := 0 to High(FLines[ARowIndex].Bytes) do
          AText := AText + IntToHex(FLines[ARowIndex].Bytes[I], 2) + ' ';
        AText := TrimRight(AText);
      end;
    2:
      if FSplit then
      begin
        SplitText(FLines[ARowIndex].Text, LMnemonic, LOperands);
        AText := LOperands;
      end
      else
        AText := FLines[ARowIndex].Text;
    4:
      begin
        SplitText(FLines[ARowIndex].Text, LMnemonic, LOperands);
        AText := LMnemonic;
      end;
    3:
      if ARowIndex < Length(FNotes) then
        AText := FNotes[ARowIndex].Text;
  end;
end;

// The colour of the instruction in a row; ABranch says that it is a control transfer (its operands get the colour too).
function TDisasmListBinder.KindColor(const ARow: Integer; out AColor: TThemeColor; out ABranch: Boolean): Boolean;
var
  LKind: TDisasmKind;
begin
  ABranch := False;
  Result := True;
  if ARow < Length(FNotes) then
    LKind := FNotes[ARow].Kind
  else
    LKind := dkPlain;
  case LKind of
    dkCall: AColor := ThemeColor(255, 60, 140, 235);
    dkJump, dkCondJump: AColor := ThemeColor(255, 215, 130, 20);
    dkReturn: AColor := ThemeColor(255, 70, 170, 90);
    dkSyscall, dkTrampoline: AColor := ThemeColor(255, 225, 60, 60);
    dkIndirect: AColor := ThemeColor(255, 190, 90, 210);
    dkPadding, dkData: AColor := ThemeColor(255, 140, 140, 140);
  else
    Exit(ClassColor(MnemonicOf(FLines[ARow].Text), AColor));
  end;
  ABranch := LKind in [dkCall, dkJump, dkCondJump, dkIndirect, dkSyscall, dkTrampoline];
end;

procedure TDisasmListBinder.RenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas;
  const ABounds: TRect; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  const AItem: TThemedVirtualListItemData; const AState: TThemedVirtualListCellRenderState;
  var AHandled: Boolean);
var
  LColor: TThemeColor;
  LBounds: TRect;
  LBranch: Boolean;
  LMnemonic, LOperands, LText: string;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FLines)) then
    Exit;
  if FSplit then
  begin
    if (AColumn.Tag <> 4) and (AColumn.Tag <> 2) then
      Exit;
    if not KindColor(ARowIndex, LColor, LBranch) then
      Exit;
    // the operands keep the normal text colour, except for branch targets
    if (AColumn.Tag = 2) and not LBranch then
      Exit;
    SplitText(FLines[ARowIndex].Text, LMnemonic, LOperands);
    if AColumn.Tag = 4 then
      LText := LMnemonic
    else
      LText := LOperands;
  end
  else
  begin
    if AColumn.Tag <> 2 then
      Exit;
    if not KindColor(ARowIndex, LColor, LBranch) then
      Exit;
    LText := FLines[ARowIndex].Text;
  end;
  LBounds := ABounds;
  Inc(LBounds.Left, 6);
  ACanvas.DrawText(LText, FList.Font, LColor, LBounds, [ntfSingleLine, ntfVCenter, ntfNoPrefix, ntfEndEllipsis]);
  AHandled := True;
end;

procedure TDisasmListBinder.Activate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FLines)) and FLines[AIndex].HasTarget and
    Assigned(FOnFollow) then
    FOnFollow(FLines[AIndex].Target);
end;

end.
