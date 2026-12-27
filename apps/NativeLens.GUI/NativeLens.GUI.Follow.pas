// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Follow;

// "Follow the reference": what a row of a list says (a finding, an alert, an event) names places - an address, a file, a module, a process - and a double click or
// Enter takes the person there. The window that shows the row says what each kind of place means in this window (open the memory, open the file in the PE window,
// show the module, show the process); this unit finds the places in the text (NativeLens.Refs), takes the one place directly or asks which one if there are
// several (a small menu at the mouse), and runs the matching action.

interface

uses
  Winapi.Windows, System.Classes, System.SysUtils, Vcl.Menus, Vcl.Controls,
  NimbusForms.Menus.PopupMenu, NativeLens.Refs;

type
  TFollowAddress = reference to procedure(AAddress: UInt64; ADisassemble: Boolean);
  TFollowText = reference to procedure(const AText: string);
  TFollowPid = reference to procedure(APid: Cardinal);

  // an action that is nil is not offered
  TFollowHandlers = record
    OnAddress: TFollowAddress;
    OnPath: TFollowText;
    OnModule: TFollowText;
    OnPid: TFollowPid;
  end;

  // set by the main window: show the scan result of a process
  TShowScanProc = reference to procedure(APid: Cardinal; ACreateTime: Int64);

var
  ShowScanForProcess: TShowScanProc;
  // opens a file in the PE window (set by the PE window unit, so that windows that do not know it can still offer the file)
  OpenPeFile: TFollowText;

// Handlers that only open a file (a path in a row opens it in the PE window)
function PathFollowHandlers: TFollowHandlers;

// The places in the text that the handlers can open
function FollowableRefs(const AText: string; const AHandlers: TFollowHandlers): TArray<TTextRef>;

// Follows the references of the text and of the extra paths. Returns how many places there were (0: nothing happened, the caller can do something else).
// With Shift held an address opens as disassembly.
function FollowReferences(AOwner: TComponent; const AText: string; const APaths: array of string; const AHandlers: TFollowHandlers): Integer;

implementation

type
  TFollowStep = class(TComponent)
  private
    FProc: TProc;
  public
    constructor Create(AOwner: TComponent; const AProc: TProc); reintroduce;
    procedure Run(Sender: TObject);
  end;

var
  GFollowMenu: TThemedPopupMenu;

constructor TFollowStep.Create(AOwner: TComponent; const AProc: TProc);
begin
  inherited Create(AOwner);
  FProc := AProc;
end;

procedure TFollowStep.Run(Sender: TObject);
begin
  if Assigned(FProc) then
    FProc();
end;

function Wanted(const ARef: TTextRef; const AHandlers: TFollowHandlers): Boolean;
begin
  case ARef.Kind of
    rkAddress: Result := Assigned(AHandlers.OnAddress);
    rkPath: Result := Assigned(AHandlers.OnPath);
    rkModule: Result := Assigned(AHandlers.OnModule);
    rkPid: Result := Assigned(AHandlers.OnPid);
  else
    Result := False;
  end;
end;

procedure Execute(const ARef: TTextRef; ADisassemble: Boolean; const AHandlers: TFollowHandlers);
begin
  case ARef.Kind of
    rkAddress: AHandlers.OnAddress(ARef.Address, ADisassemble);
    rkPath: AHandlers.OnPath(ARef.Text);
    rkModule: AHandlers.OnModule(ARef.Text);
    rkPid: AHandlers.OnPid(Cardinal(ARef.Address));
  end;
end;

function PathFollowHandlers: TFollowHandlers;
begin
  Result := Default(TFollowHandlers);
  Result.OnPath := procedure(const APath: string)
    begin
      if Assigned(OpenPeFile) then
        OpenPeFile(APath);
    end;
end;

function FollowableRefs(const AText: string; const AHandlers: TFollowHandlers): TArray<TTextRef>;
var
  LRef: TTextRef;
begin
  Result := nil;
  for LRef in ExtractRefs(AText) do
    if Wanted(LRef, AHandlers) then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := LRef;
    end;
end;

// one step with its own copy of the place (a closure over a loop variable would see the last place only)
function StepFor(ARef: TTextRef; ADisassemble: Boolean; AHandlers: TFollowHandlers): TProc;
begin
  Result := procedure
    begin
      Execute(ARef, ADisassemble, AHandlers);
    end;
end;

function FollowReferences(AOwner: TComponent; const AText: string; const APaths: array of string; const AHandlers: TFollowHandlers): Integer;
var
  LAll, LRefs: TArray<TTextRef>;
  LRef: TTextRef;
  I, J: Integer;
  LKnown: Boolean;
  LItem: TMenuItem;
  LPoint: TPoint;

  procedure AddItem(const ACaption: string; const AProc: TProc);
  var
    LStep: TFollowStep;
  begin
    LItem := TMenuItem.Create(GFollowMenu);
    LItem.Caption := StringReplace(ACaption, '&', '&&', [rfReplaceAll]);
    LStep := TFollowStep.Create(LItem, AProc);
    LItem.OnClick := LStep.Run;
    GFollowMenu.Items.Add(LItem);
  end;

begin
  LAll := ExtractRefs(AText);
  // the extra paths (the files a finding is about) when the text does not name them
  for I := 0 to High(APaths) do
    if APaths[I] <> '' then
    begin
      LKnown := False;
      for J := 0 to High(LAll) do
        if (LAll[J].Kind = rkPath) and SameText(LAll[J].Text, APaths[I]) then
          LKnown := True;
      if not LKnown then
      begin
        SetLength(LAll, Length(LAll) + 1);
        LAll[High(LAll)].Kind := rkPath;
        LAll[High(LAll)].Text := APaths[I];
        LAll[High(LAll)].Address := 0;
        LAll[High(LAll)].Start := 0;
        LAll[High(LAll)].Length := Length(APaths[I]);
      end;
    end;
  LRefs := nil;
  for LRef in LAll do
    if Wanted(LRef, AHandlers) then
    begin
      SetLength(LRefs, Length(LRefs) + 1);
      LRefs[High(LRefs)] := LRef;
    end;
  Result := Length(LRefs);
  if Result = 0 then
    Exit;
  if Result = 1 then
  begin
    Execute(LRefs[0], (GetKeyState(VK_SHIFT) < 0) and (LRefs[0].Kind = rkAddress), AHandlers);
    Exit;
  end;
  // several places: a menu at the mouse. A popup menu runs its items after the call has returned, so the menu is kept until the next one.
  FreeAndNil(GFollowMenu);
  GFollowMenu := TThemedPopupMenu.Create(nil);
  for LRef in LRefs do
    if LRef.Kind = rkAddress then
    begin
      AddItem('Open ' + RefMenuText(LRef) + ' as hex', StepFor(LRef, False, AHandlers));
      AddItem('Open ' + RefMenuText(LRef) + ' as code', StepFor(LRef, True, AHandlers));
    end
    else
      AddItem('Open ' + RefMenuText(LRef), StepFor(LRef, False, AHandlers));
  GetCursorPos(LPoint);
  GFollowMenu.Popup(LPoint.X, LPoint.Y);
end;

initialization

finalization
  FreeAndNil(GFollowMenu);

end.
