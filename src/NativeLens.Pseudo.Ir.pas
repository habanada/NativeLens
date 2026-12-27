// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Ir;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Expressions and statements of the pseudo-Pascal lifter, and the printing of expressions. All objects belong to a TPseudoArena that frees them together, so the
// lifter never has to track who owns what.
//
// The honesty rule of the lifter lives in the statement kind sAsm: whatever the lifter cannot show as a statement it keeps as a comment with the original
// instruction ("{ asm: 00401234  cmovl eax, edx }") and the registers it may have changed are treated as unknown afterwards. The output never says more than the
// bytes prove.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Contnrs{$ELSE}System.SysUtils, System.Classes, System.Contnrs{$ENDIF};

type
  TExprKind = (xConst, xVar, xAddr, xDeref, xBin, xUn, xCall, xText, xIndex);

  TExpr = class
  public
    Kind: TExprKind;
    // xVar: the name; xBin/xUn: the operator ('+', '-', '*', 'and', 'or', 'xor', 'shl', 'shr', 'sar', '=', '<>', '<', '<=', '>', '>=', 'not', 'neg'); xCall: the callee
    // as it is written; xText: the text
    Name: string;
    A, B: TExpr;
    Args: TArray<TExpr>;
    Value: Int64;
    // xConst: width of the value; xDeref: bits accessed (8, 16, 32, 64); xVar: the width of the variable if known
    Bits: Integer;
    // relational comparisons use Bits for the operand width (0 means no explicit signed width, or the legacy unsigned 32-bit default)
    // comparisons of unsigned numbers (below, above) are written with a cast
    Unsigned: Boolean;
    // the value depends on memory, on a variable that a call may change, or on the result of a call: its place in the order of the statements matters
    Volatile: Boolean;
    // the number of nodes
    Cost: Integer;
    // xCall: the result goes to a statement (the call has side effects and must not be duplicated)
    SideEffect: Boolean;
  end;

  TDerefFormatter = function(const AExpr: TExpr; out AText: string): Boolean of object;

  TStmtKind = (sAssign, sCall, sAsm, sComment, sIf, sWhile, sRepeat, sFor, sTry, sGoto, sLabel, sExit, sBreak, sContinue, sCase, sForIn);

  TStmt = class;
  TStmts = TArray<TStmt>;

  TStmt = class
  public
    Kind: TStmtKind;
    // sAssign: Target := Value; sCall: Value is the call; sIf/sWhile/sRepeat: Value is the condition (sRepeat: until the condition holds); sExit: Value = result or nil
    Target: TExpr;
    Value: TExpr;
    Text: string;
    // sIf: Body is the then part; sWhile/sRepeat/sFor: the loop body; sTry: the body
    Body: TStmts;
    // sIf: the else part; sTry: the finally part
    Other: TStmts;
    // sGoto/sLabel
    LabelNo: Integer;
    // sLabel: some goto uses it (a label that nothing jumps to is not printed)
    Used: Boolean;
    // the address of the first instruction that this statement stands for (0: none)
    Address: UInt64;
    // the addresses of the statements that were folded into this one (a for loop that replaced an assignment, a test and a repeat; an expression that moved in)
    Origins: TArray<UInt64>;
    // sTry: 'finally' or 'except'
    TryKind: string;
    // sFor: the loop variable and the final value
    Limit: TExpr;
    Descending: Boolean;
  end;

  // raised when a routine needs more nodes than the budget allows: the routine is reported as not lifted
  EPseudoBudget = class(Exception);

  TPseudoArena = class
  private
    FObjects: TObjectList;
    FTempCounter: Integer;
    FStable: TStringList;
    FStrings: TStringList;
    FInterfaces: TStringList;
    FDropped: TArray<UInt64>;
    FMaxObjects: Integer;
    procedure Track(const AObject: TObject);
  public
    // the most objects (expressions and statements) that a routine may make; 0: 2,000,000
    property MaxObjects: Integer read FMaxObjects write FMaxObjects;
    // A variable that holds a string: it was assigned a string literal or the result of a routine that returns a string, or its address went to a routine of the run time
    // library that works on strings. Only then is "if s <> 0 then [s - 4]" the length of a string.
    procedure MarkString(const AName: string);
    function IsString(const AName: string): Boolean;
    procedure MarkInterface(const AName: string);
    function IsInterface(const AName: string): Boolean;
    // the address of a statement that was removed because nothing used its result
    procedure NoteDropped(const AAddress: UInt64);
    property Dropped: TArray<UInt64> read FDropped;
    // a variable that is set once, at the start, and never changes afterwards (a parameter that was copied to its slot): reading it does not depend on the order
    procedure MarkStable(const AName: string);
    function IsStable(const AName: string): Boolean;
    constructor Create;
    destructor Destroy; override;
    function NewTemp: string;
    function Const_(const AValue: Int64; const ABits: Integer): TExpr;
    function Var_(const AName: string): TExpr;
    function Text_(const AText: string): TExpr;
    function Addr(const AOf: TExpr): TExpr;
    function Deref(const AAddress: TExpr; const ABits: Integer): TExpr;
    function Index(const AArray, AIndex: TExpr; const ABits: Integer): TExpr;
    function Bin(const AOp: string; const A, B: TExpr): TExpr;
    function Un(const AOp: string; const A: TExpr): TExpr;
    function Cast(const AName: string; const A: TExpr): TExpr;
    function Call(const AName: string; const AArgs: TArray<TExpr>): TExpr;
    function Select(const ACondition, ATrue, AFalse: TExpr): TExpr;
    // a call on an object: AReceiver.AName(args); the receiver is part of the expression, so that what it reads is counted
    function CallOn(const AReceiver: TExpr; const AName: string; const AArgs: TArray<TExpr>): TExpr;
    function Stmt(const AKind: TStmtKind; const AAddress: UInt64 = 0): TStmt;
    function Assign(const ATarget, AValue: TExpr; const AAddress: UInt64 = 0): TStmt;
    function ReplaceScalarRead(const AExpr, AFrom, ATo: TExpr): TExpr;
  end;

// A = B + C or A - C with a constant folds into one constant; used for addresses
function AddConst(const AArena: TPseudoArena; const AExpr: TExpr; const AValue: Int64): TExpr;
// how many calls an expression contains (a call may change memory and has to be evaluated exactly once, in its place)
function CallCount(const AExpr: TExpr): Integer;
// the calls of an expression that are not on the way to a use of the variable: an expression that moves to the use must not be evaluated in another order than these
function CallCountOutside(const AExpr: TExpr; const AName: string): Integer;
// AStmt takes over the provenance of ASource: its address and the addresses folded into it
procedure MergeOrigins(const ATarget, ASource: TStmt);
// the same value negated as a condition: not (a < b) is a >= b
function NegateCondition(const AArena: TPseudoArena; const ACondition: TExpr): TExpr;
function IsBooleanExpr(const AExpr: TExpr): Boolean;
function CanDiscardExpr(const AExpr: TExpr): Boolean;
function NormalizeCondition(const AArena: TPseudoArena; const ACondition: TExpr): TExpr;
function IsConst(const AExpr: TExpr): Boolean;
function SameExpr(const A, B: TExpr): Boolean;
function ExprHasVar(const AExpr: TExpr; const AName: string): Boolean;
// A copy of AExpr in which every part that equals AWhat is AWith (the tree is rebuilt only where something changed)
function ReplaceExpr(const AArena: TPseudoArena; const AExpr, AWhat, AWith: TExpr): TExpr;
// True if the expression (or a part of it) reads a variable whose name starts with APrefix
function ExprUsesPrefix(const AExpr: TExpr; const APrefix: string): Boolean;
// the expression as Pascal text
function ExprText(const AExpr: TExpr): string; overload;
function ExprText(const AExpr: TExpr; const AFormatter: TDerefFormatter): string; overload;
function ExprText(const AExpr: TExpr; const AFormatter: TDerefFormatter; const ASimplify: Boolean): string; overload;

var
  // The readable form of the text: a cast in a comparison that only repeats what the operand already is (a constant, a variable of that width, a result of Pos) is left out.
  // The exact form keeps every cast. Set by PrintRoutine from the print options; GReadableWide is true in a 64 bit routine (there only e/r..d registers are 32 bit).
  GReadableCasts: Boolean = False;
  GReadableWide: Boolean = False;

implementation

constructor TPseudoArena.Create;
begin
  inherited Create;
  FObjects := TObjectList.Create(True);
  FStable := TStringList.Create;
  FStable.Sorted := True;
  FStable.Duplicates := dupIgnore;
  FStrings := TStringList.Create;
  FStrings.Sorted := True;
  FStrings.Duplicates := dupIgnore;
  FInterfaces := TStringList.Create;
  FInterfaces.Sorted := True;
  FInterfaces.Duplicates := dupIgnore;
  FMaxObjects := 2000000;
end;

destructor TPseudoArena.Destroy;
begin
  FInterfaces.Free;
  FStrings.Free;
  FStable.Free;
  FObjects.Free;
  inherited;
end;

procedure TPseudoArena.MarkStable(const AName: string);
begin
  FStable.Add(AName);
end;

function TPseudoArena.IsStable(const AName: string): Boolean;
begin
  Result := FStable.IndexOf(AName) >= 0;
end;

procedure TPseudoArena.MarkString(const AName: string);
begin
  FStrings.Add(AName);
end;

function TPseudoArena.IsString(const AName: string): Boolean;
begin
  Result := FStrings.IndexOf(AName) >= 0;
end;

procedure TPseudoArena.MarkInterface(const AName: string);
begin
  FInterfaces.Add(AName);
end;

function TPseudoArena.IsInterface(const AName: string): Boolean;
begin
  Result := FInterfaces.IndexOf(AName) >= 0;
end;

procedure TPseudoArena.NoteDropped(const AAddress: UInt64);
begin
  if AAddress <> 0 then
  begin
    SetLength(FDropped, Length(FDropped) + 1);
    FDropped[High(FDropped)] := AAddress;
  end;
end;

procedure TPseudoArena.Track(const AObject: TObject);
begin
  FObjects.Add(AObject);
  if FObjects.Count > FMaxObjects then
    raise EPseudoBudget.Create('the routine needs more than ' + IntToStr(FMaxObjects) + ' nodes');
end;

function TPseudoArena.NewTemp: string;
begin
  Inc(FTempCounter);
  Result := 't' + IntToStr(FTempCounter);
end;

function TPseudoArena.Const_(const AValue: Int64; const ABits: Integer): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xConst;
  Result.Value := AValue;
  Result.Bits := ABits;
  Result.Cost := 1;
end;

function TPseudoArena.Var_(const AName: string): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xVar;
  Result.Name := AName;
  Result.Cost := 1;
  // a stack slot may be changed by a call that receives its address
  Result.Volatile := ((Copy(AName, 1, 4) = 'var_') or (Copy(AName, 1, 4) = 'arg_') or (Copy(AName, 1, 4) = 'loc_') or (Copy(AName, 1, 7) = 'global_')) and
    (FStable.IndexOf(AName) < 0);
end;

function TPseudoArena.Text_(const AText: string): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xText;
  Result.Name := AText;
  Result.Cost := 1;
end;

function TPseudoArena.Addr(const AOf: TExpr): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xAddr;
  Result.A := AOf;
  Result.Cost := AOf.Cost + 1;
end;

function TPseudoArena.Deref(const AAddress: TExpr; const ABits: Integer): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xDeref;
  Result.A := AAddress;
  Result.Bits := ABits;
  Result.Volatile := True;
  Result.Cost := AAddress.Cost + 1;
end;

function TPseudoArena.Index(const AArray, AIndex: TExpr; const ABits: Integer): TExpr;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xIndex;
  Result.A := AArray;
  Result.B := AIndex;
  Result.Bits := ABits;
  Result.Volatile := True;
  Result.SideEffect := AArray.SideEffect or AIndex.SideEffect;
  Result.Cost := AArray.Cost + AIndex.Cost + 1;
end;

function WrapAdd(const A, B: Int64): Int64;
var
  LLow, LHigh: UInt64;
begin
  LLow := (UInt64(A) and $FFFFFFFF) + (UInt64(B) and $FFFFFFFF);
  LHigh := (UInt64(A) shr 32) + (UInt64(B) shr 32) + (LLow shr 32);
  Result := Int64(((LHigh and $FFFFFFFF) shl 32) or (LLow and $FFFFFFFF));
end;

function WrapNeg(const A: Int64): Int64;
begin
  Result := WrapAdd(not A, 1);
end;

function WrapMul(const A, B: Int64): Int64;
var
  LA, LB, LLow, LHigh: UInt64;
begin
  LA := UInt64(A) and $FFFFFFFF;
  LB := UInt64(B) and $FFFFFFFF;
  LLow := LA * LB;
  LHigh := (LLow shr 32) + (((UInt64(A) shr 32) * LB) and $FFFFFFFF) + ((LA * (UInt64(B) shr 32)) and $FFFFFFFF);
  Result := Int64(((LHigh and $FFFFFFFF) shl 32) or (LLow and $FFFFFFFF));
end;

function CanDiscardExpr(const AExpr: TExpr): Boolean;
var Remaining: Integer;

  function Visit(const E: TExpr; const Depth: Integer): Boolean;
  var I: Integer;
  begin
    Result := False;
    Dec(Remaining);
    if (Depth > 64) or (Remaining < 0) then Exit;
    if E = nil then Exit(True);
    if E.Volatile or E.SideEffect then Exit;
    case E.Kind of
      xConst, xVar: Exit(True);
      xText: Exit((E.Name <> '') and ((E.Name[1] = #39) or SameText(E.Name, 'True') or SameText(E.Name, 'False') or SameText(E.Name, 'nil')));
      xAddr: Exit(Visit(E.A, Depth + 1));
      xUn: if (E.Name <> 'not') and (E.Name <> 'neg') then Exit;
      xBin: if (E.Name <> '+') and (E.Name <> '-') and (E.Name <> '*') and (E.Name <> 'and') and (E.Name <> 'or') and (E.Name <> 'xor') and
        (E.Name <> 'shl') and (E.Name <> 'shr') and (E.Name <> 'sar') and (E.Name <> '=') and (E.Name <> '<>') and (E.Name <> '<') and
        (E.Name <> '<=') and (E.Name <> '>') and (E.Name <> '>=') then Exit;
      xCall:
        begin
          if E.A <> nil then Exit;
          if not (((Length(E.Args) = 1) and ((E.Name = 'Ord') or (E.Name = 'Byte') or (E.Name = 'Word') or (E.Name = 'Cardinal') or (E.Name = 'UInt64') or
            (E.Name = 'ShortInt') or (E.Name = 'SmallInt') or (E.Name = 'Integer') or (E.Name = 'Int64') or (E.Name = 'Boolean') or (E.Name = 'LongBool'))) or
            ((E.Name = 'IfThen') and (Length(E.Args) = 3))) then Exit;
        end;
    else Exit;
    end;
    if not Visit(E.A, Depth + 1) or not Visit(E.B, Depth + 1) then Exit;
    for I := 0 to High(E.Args) do if not Visit(E.Args[I], Depth + 1) then Exit;
    Result := True;
  end;

begin
  Remaining := 2048;
  Result := Visit(AExpr, 0);
end;

function TPseudoArena.Bin(const AOp: string; const A, B: TExpr): TExpr;
var
  LValue, LScale: Int64;
  LTerm: TExpr;

  function MaskedZero(const E: TExpr; const Mask: Int64): Boolean;
  begin
    Result := False;
    if (E = nil) or not CanDiscardExpr(E) then Exit;
    if IsConst(E) then Exit((E.Value and Mask) = 0);
    if (E.Kind <> xBin) or not IsConst(E.B) then Exit;
    if E.Name = 'and' then Exit((E.B.Value and Mask) = 0);
    if (E.Name = 'shl') and (E.B.Value > 0) and (E.B.Value < 64) then
      Result := (UInt64(Mask) shr E.B.Value) = 0;
  end;

  function Numeric(const E: TExpr): Boolean;
  begin
    if E = nil then Exit(True);
    if E.Kind = xVar then Exit(not IsString(E.Name) and not IsInterface(E.Name));
    if E.Kind = xConst then Exit(True);
    if not (E.Kind in [xBin, xUn]) then Exit(False);
    Result := Numeric(E.A) and Numeric(E.B);
  end;

begin
  // constants fold
  if IsConst(A) and IsConst(B) then
  begin
    if AOp = '+' then Exit(Const_(WrapAdd(A.Value, B.Value), A.Bits));
    if AOp = '-' then Exit(Const_(WrapAdd(A.Value, WrapNeg(B.Value)), A.Bits));
    if AOp = '*' then Exit(Const_(WrapMul(A.Value, B.Value), A.Bits));
    if AOp = 'and' then Exit(Const_(A.Value and B.Value, A.Bits));
    if AOp = 'or' then Exit(Const_(A.Value or B.Value, A.Bits));
    if AOp = 'xor' then Exit(Const_(A.Value xor B.Value, A.Bits));
    if (AOp = 'shl') and (B.Value >= 0) and (B.Value < 64) then Exit(Const_(A.Value shl B.Value, A.Bits));
    if (AOp = 'shr') and (B.Value >= 0) and (B.Value < 64) then Exit(Const_(Int64(UInt64(A.Value) shr B.Value), A.Bits));
  end;
  // x + 0, x - 0, x * 1, x or 0, x xor 0, x shl 0
  if IsConst(B) then
  begin
    LValue := B.Value;
    if ((AOp = '+') or (AOp = '-') or (AOp = 'or') or (AOp = 'xor') or (AOp = 'shl') or (AOp = 'shr') or (AOp = 'sar')) and (LValue = 0) then
      Exit(A);
    if (AOp = '*') and (LValue = 1) then
      Exit(A);
    if (AOp = '+') or (AOp = '-') then
    begin
      if AOp = '-' then
        LValue := WrapNeg(LValue);
      Exit(AddConst(Self, A, LValue));
    end;
  end;
  if IsConst(A) and not IsConst(B) and ((AOp = '+') or (AOp = '*') or (AOp = 'and') or (AOp = 'or') or (AOp = 'xor')) then
    Exit(Bin(AOp, B, A));
  if IsConst(B) then
  begin
    if AOp = 'and' then
    begin
      if (A.Kind = xBin) and ((A.Name = 'or') or (A.Name = 'xor')) then
      begin
        if MaskedZero(A.A, B.Value) then Exit(Bin('and', A.B, B));
        if MaskedZero(A.B, B.Value) then Exit(Bin('and', A.A, B));
      end;
      if (A.Kind = xCall) and (A.A = nil) and (A.Name = 'Ord') and (Length(A.Args) = 1) and
        ((B.Value and 1) <> 0) and IsBooleanExpr(A.Args[0]) then Exit(A);
    end;
    if (B.Value = 0) and ((AOp = 'and') or (AOp = '*')) and CanDiscardExpr(A) then Exit(Const_(0, A.Bits));
    if (A.Kind = xBin) and (A.Name = AOp) and IsConst(A.B) and ((AOp = 'or') or (AOp = 'xor') or (AOp = '*')) then
      Exit(Bin(AOp, A.A, Bin(AOp, A.B, B)));
    if (A.Kind = xBin) and (A.Name = AOp) and IsConst(A.B) and ((AOp = 'shl') or (AOp = 'shr')) and
      (A.B.Value >= 0) and (B.Value >= 0) and (A.B.Value < 64) and (B.Value < 64 - A.B.Value) then
      Exit(Bin(AOp, A.A, Const_(A.B.Value + B.Value, 32)));
  end;
  if ((AOp = '+') or (AOp = '-')) and CanDiscardExpr(A) and CanDiscardExpr(B) and Numeric(A) and Numeric(B) then
  begin
    LTerm := B; LScale := 1;
    if (B.Kind = xBin) and (B.Name = '*') and IsConst(B.B) then begin LTerm := B.A; LScale := B.B.Value; end;
    if SameExpr(A, LTerm) then
    begin
      if AOp = '-' then LScale := WrapNeg(LScale);
      Exit(Bin('*', A, Const_(WrapAdd(1, LScale), 32)));
    end;
  end;
  if ((AOp = 'and') or (AOp = 'or')) and SameExpr(A, B) and CanDiscardExpr(A) then Exit(A);
  // x xor x = 0, x - x = 0
  if ((AOp = 'xor') or (AOp = '-')) and SameExpr(A, B) and CanDiscardExpr(A) then
    Exit(Const_(0, A.Bits));
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xBin;
  Result.Name := AOp;
  Result.A := A;
  Result.B := B;
  Result.Volatile := A.Volatile or B.Volatile;
  Result.SideEffect := A.SideEffect or B.SideEffect;
  Result.Cost := A.Cost + B.Cost + 1;
end;

function TPseudoArena.Un(const AOp: string; const A: TExpr): TExpr;
begin
  if (AOp = 'not') and (A.Kind = xText) then
  begin
    if SameText(A.Name, 'True') then Exit(Text_('False'));
    if SameText(A.Name, 'False') then Exit(Text_('True'));
  end;
  if (A.Kind = xUn) and (A.Name = AOp) and ((AOp = 'not') or (AOp = 'neg')) then Exit(A.A);
  if IsConst(A) then
  begin
    if AOp = 'neg' then Exit(Const_(WrapNeg(A.Value), A.Bits));
    if AOp = 'not' then Exit(Const_(not A.Value, A.Bits));
  end;
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xUn;
  Result.Name := AOp;
  Result.A := A;
  Result.Volatile := A.Volatile;
  Result.SideEffect := A.SideEffect;
  Result.Cost := A.Cost + 1;
end;

function TPseudoArena.Cast(const AName: string; const A: TExpr): TExpr;
var LBits, LInnerBits: Integer; LSigned: Boolean; LValue, LMask: UInt64;

  function TruncatedZero(const E: TExpr): Boolean;
  begin
    Result := False;
    if (E = nil) or not CanDiscardExpr(E) then Exit;
    if IsConst(E) then Exit((UInt64(E.Value) and LMask) = 0);
    if (E.Kind <> xBin) or not IsConst(E.B) then Exit;
    if E.Name = 'and' then Exit((UInt64(E.B.Value) and LMask) = 0);
    if E.Name = 'shl' then Result := (E.B.Value >= LBits) and (E.B.Value < 64);
  end;

begin
  LBits := 0; LSigned := False;
  if AName = 'Byte' then LBits := 8
  else if AName = 'Word' then LBits := 16
  else if AName = 'Cardinal' then LBits := 32
  else if AName = 'UInt64' then LBits := 64
  else if AName = 'ShortInt' then begin LBits := 8; LSigned := True; end
  else if AName = 'SmallInt' then begin LBits := 16; LSigned := True; end
  else if AName = 'Integer' then begin LBits := 32; LSigned := True; end
  else if AName = 'Int64' then begin LBits := 64; LSigned := True; end;
  if (LBits > 0) and IsConst(A) then
  begin
    LValue := UInt64(A.Value);
    if LBits < 64 then
    begin
      LValue := LValue and ((UInt64(1) shl LBits) - 1);
      if LSigned and ((LValue and (UInt64(1) shl (LBits - 1))) <> 0) then LValue := LValue or (High(UInt64) shl LBits);
    end;
    Exit(Const_(Int64(LValue), LBits));
  end;
  if (LBits > 0) and (A.Kind = xCall) and (A.A = nil) and (Length(A.Args) = 1) then
  begin
    LInnerBits := 0;
    if (A.Name = 'Byte') or (A.Name = 'ShortInt') then LInnerBits := 8
    else if (A.Name = 'Word') or (A.Name = 'SmallInt') then LInnerBits := 16
    else if (A.Name = 'Cardinal') or (A.Name = 'Integer') then LInnerBits := 32
    else if (A.Name = 'UInt64') or (A.Name = 'Int64') then LInnerBits := 64;
    if (LInnerBits > 0) and (LBits <= LInnerBits) then
    begin
      if A.Name = AName then Exit(A);
      Exit(Cast(AName, A.Args[0]));
    end;
  end;
  if (LBits > 0) and (LBits < 64) and (A.Kind = xBin) then
  begin
    LMask := (UInt64(1) shl LBits) - 1;
    if (A.Name = 'or') or (A.Name = 'xor') or (A.Name = '+') then
    begin
      if TruncatedZero(A.A) then Exit(Cast(AName, A.B));
      if TruncatedZero(A.B) then Exit(Cast(AName, A.A));
    end;
    if (A.Name = 'and') and IsConst(A.B) then
    begin
      if (UInt64(A.B.Value) and LMask) = LMask then Exit(Cast(AName, A.A));
      if TruncatedZero(A) then Exit(Const_(0, LBits));
    end;
  end;
  if (A.Kind = xCall) and (A.A = nil) and (A.Name = AName) and (Length(A.Args) = 1) and not A.SideEffect then Exit(A);
  Result := Call(AName, [A]);
  Result.Bits := LBits;
  Result.Unsigned := not LSigned and (LBits > 0);
  Result.Volatile := A.Volatile;
  Result.SideEffect := A.SideEffect;
end;

function TPseudoArena.Call(const AName: string; const AArgs: TArray<TExpr>): TExpr;
var
  I: Integer;
begin
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := xCall;
  Result.Name := AName;
  Result.Args := AArgs;
  Result.Volatile := True;
  Result.SideEffect := True;
  Result.Cost := 1;
  for I := 0 to High(AArgs) do
    Inc(Result.Cost, AArgs[I].Cost);
end;

function TPseudoArena.Select(const ACondition, ATrue, AFalse: TExpr): TExpr;
var C: TExpr;
begin
  C := NormalizeCondition(Self, ACondition);
  if IsConst(ATrue) and IsConst(AFalse) and IsBooleanExpr(C) then
  begin
    if (ATrue.Value = 1) and (AFalse.Value = 0) then Exit(Cast('Ord', C));
    if (ATrue.Value = 0) and (AFalse.Value = 1) then Exit(Cast('Ord', NormalizeCondition(Self, Bin('=', Cast('Ord', C), Const_(0, 32)))));
    if SameExpr(ATrue, AFalse) and CanDiscardExpr(C) then Exit(ATrue);
  end;
  Result := Call('IfThen', [C, ATrue, AFalse]);
  Result.Volatile := C.Volatile or ATrue.Volatile or AFalse.Volatile;
  Result.SideEffect := C.SideEffect or ATrue.SideEffect or AFalse.SideEffect;
  if (ATrue.Bits = AFalse.Bits) and (ATrue.Unsigned = AFalse.Unsigned) then
  begin
    Result.Bits := ATrue.Bits;
    Result.Unsigned := ATrue.Unsigned;
  end;
end;

function TPseudoArena.CallOn(const AReceiver: TExpr; const AName: string; const AArgs: TArray<TExpr>): TExpr;
begin
  Result := Call(AName, AArgs);
  Result.A := AReceiver;
  if AReceiver <> nil then
    Inc(Result.Cost, AReceiver.Cost);
end;

function TPseudoArena.Stmt(const AKind: TStmtKind; const AAddress: UInt64): TStmt;
begin
  Result := TStmt.Create;
  Track(Result);
  Result.Kind := AKind;
  Result.Address := AAddress;
end;

function TPseudoArena.Assign(const ATarget, AValue: TExpr; const AAddress: UInt64): TStmt;
begin
  Result := Stmt(sAssign, AAddress);
  Result.Target := ATarget;
  Result.Value := AValue;
end;

function TPseudoArena.ReplaceScalarRead(const AExpr, AFrom, ATo: TExpr): TExpr;
var L, R: TExpr; Args: TArray<TExpr>; I: Integer; Changed: Boolean;
begin
  Result := AExpr;
  if AExpr = nil then Exit;
  if AExpr.Kind = xVar then
  begin
    if AExpr.Name <> AFrom.Name then Exit;
    L := nil; R := nil;
  end
  else
  begin
    if AExpr.Kind in [xConst, xText, xAddr] then Exit;
    L := ReplaceScalarRead(AExpr.A, AFrom, ATo);
    R := ReplaceScalarRead(AExpr.B, AFrom, ATo);
    Changed := (L <> AExpr.A) or (R <> AExpr.B);
    SetLength(Args, Length(AExpr.Args));
    for I := 0 to High(Args) do
    begin
      Args[I] := ReplaceScalarRead(AExpr.Args[I], AFrom, ATo);
      if Args[I] <> AExpr.Args[I] then Changed := True;
    end;
    if not Changed then Exit;
  end;
  Result := TExpr.Create;
  Track(Result);
  Result.Kind := AExpr.Kind;
  if AExpr.Kind = xVar then Result.Name := ATo.Name else Result.Name := AExpr.Name;
  Result.A := L;
  Result.B := R;
  Result.Args := Args;
  Result.Bits := AExpr.Bits;
  Result.Unsigned := AExpr.Unsigned;
  Result.Value := AExpr.Value;
  Result.Cost := AExpr.Cost;
  Result.Volatile := AExpr.Volatile;
  Result.SideEffect := AExpr.SideEffect;
end;

function CallCount(const AExpr: TExpr): Integer;
var
  I: Integer;
begin
  Result := 0;
  if AExpr = nil then
    Exit;
  if AExpr.Kind = xCall then
    Inc(Result);
  Inc(Result, CallCount(AExpr.A) + CallCount(AExpr.B));
  for I := 0 to High(AExpr.Args) do
    Inc(Result, CallCount(AExpr.Args[I]));
end;

function CallCountOutside(const AExpr: TExpr; const AName: string): Integer;
var
  I: Integer;
begin
  Result := 0;
  if AExpr = nil then
    Exit;
  if not ExprHasVar(AExpr, AName) then
    Exit(CallCount(AExpr));
  // on the way to the use: the node itself is not outside; its other parts may be
  Result := CallCountOutside(AExpr.A, AName) + CallCountOutside(AExpr.B, AName);
  for I := 0 to High(AExpr.Args) do
    Inc(Result, CallCountOutside(AExpr.Args[I], AName));
end;

procedure MergeOrigins(const ATarget, ASource: TStmt);
var
  I, LCount: Integer;
begin
  if (ATarget = nil) or (ASource = nil) or (ATarget = ASource) then
    Exit;
  LCount := Length(ATarget.Origins);
  SetLength(ATarget.Origins, LCount + 1 + Length(ASource.Origins));
  ATarget.Origins[LCount] := ASource.Address;
  for I := 0 to High(ASource.Origins) do
    ATarget.Origins[LCount + 1 + I] := ASource.Origins[I];
end;

function IsConst(const AExpr: TExpr): Boolean;
begin
  Result := (AExpr <> nil) and (AExpr.Kind = xConst);
end;

function AddConst(const AArena: TPseudoArena; const AExpr: TExpr; const AValue: Int64): TExpr;
var
  LValue: Int64;
begin
  if AValue = 0 then
    Exit(AExpr);
  // (x + c1) + c2 = x + (c1 + c2); (x - c1) is stored as x + (-c1)
  if (AExpr.Kind = xBin) and (AExpr.Name = '+') and IsConst(AExpr.B) then
  begin
    LValue := WrapAdd(AExpr.B.Value, AValue);
    if LValue = 0 then
      Exit(AExpr.A);
    Result := TExpr.Create;
    AArena.Track(Result);
    Result.Kind := xBin;
    Result.Name := '+';
    Result.A := AExpr.A;
    Result.B := AArena.Const_(LValue, AExpr.B.Bits);
    Result.Volatile := AExpr.A.Volatile;
    Result.SideEffect := AExpr.A.SideEffect;
    Result.Cost := AExpr.A.Cost + 2;
    Exit;
  end;
  if IsConst(AExpr) then
    Exit(AArena.Const_(WrapAdd(AExpr.Value, AValue), AExpr.Bits));
  Result := TExpr.Create;
  AArena.Track(Result);
  Result.Kind := xBin;
  Result.Name := '+';
  Result.A := AExpr;
  Result.B := AArena.Const_(AValue, 32);
  Result.Volatile := AExpr.Volatile;
  Result.SideEffect := AExpr.SideEffect;
  Result.Cost := AExpr.Cost + 2;
end;

// a value that is a truth value: a comparison, "not" of one, or "and" / "or" of two of them
function IsBooleanExpr(const AExpr: TExpr): Boolean;
var Remaining: Integer;

  function Visit(const E: TExpr; const Depth: Integer): Boolean;
  begin
    Result := False;
    Dec(Remaining);
    if (E = nil) or (Depth > 64) or (Remaining < 0) then Exit;
    if E.Kind = xText then Exit(SameText(E.Name, 'True') or SameText(E.Name, 'False'));
    if E.Kind = xBin then
    begin
      if (E.Name = '=') or (E.Name = '<>') or (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=') then Exit(True);
      if (E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor') then Exit(Visit(E.A, Depth + 1) and Visit(E.B, Depth + 1));
      Exit;
    end;
    Result := (E.Kind = xUn) and (E.Name = 'not') and Visit(E.A, Depth + 1);
  end;

begin
  Remaining := 4096;
  Result := Visit(AExpr, 0);
end;

function NormalizeCondition(const AArena: TPseudoArena; const ACondition: TExpr): TExpr;
var Remaining: Integer; Complete: Boolean;

  function Pure(const E: TExpr): Boolean;
  begin
    Result := (E <> nil) and CanDiscardExpr(E);
  end;

  function Spend(const Depth: Integer): Boolean;
  begin
    Dec(Remaining);
    Result := (Depth <= 48) and (Remaining >= 0);
    if not Result then Complete := False;
  end;

  function Truth(const E: TExpr; out V: Boolean): Boolean;
  begin
    Result := (E <> nil) and (E.Kind = xText) and (SameText(E.Name, 'True') or SameText(E.Name, 'False'));
    V := Result and SameText(E.Name, 'True');
  end;

  function BoolValue(const V: Boolean): TExpr;
  begin
    if V then Result := AArena.Text_('True') else Result := AArena.Text_('False');
  end;

  function LogicalNot(const E: TExpr): TExpr;
  begin
    if (E.Kind = xBin) and (E.Name <> '=') and (E.Name <> '<>') and (E.Bits = 0) and not E.Unsigned then Exit(AArena.Un('not', E));
    Result := NegateCondition(AArena, E);
  end;

  function Compare(const E: TExpr; const X, Y: Int64): Boolean;
  var U, V, Mask: UInt64; S, T: Int64; Bits: Integer;
  begin
    Bits := E.Bits;
    if not (Bits in [8, 16, 32, 64]) then
      if E.Unsigned then Bits := 32 else Bits := 64;
    U := UInt64(X); V := UInt64(Y);
    if Bits < 64 then
    begin
      Mask := (UInt64(1) shl Bits) - 1;
      U := U and Mask; V := V and Mask;
    end;
    if E.Name = '=' then Exit(U = V);
    if E.Name = '<>' then Exit(U <> V);
    if E.Unsigned then
    begin
      if E.Name = '<' then Exit(U < V);
      if E.Name = '<=' then Exit(U <= V);
      if E.Name = '>' then Exit(U > V);
      Exit(U >= V);
    end;
    if Bits < 64 then
    begin
      if (U and (UInt64(1) shl (Bits - 1))) <> 0 then U := U or (High(UInt64) shl Bits);
      if (V and (UInt64(1) shl (Bits - 1))) <> 0 then V := V or (High(UInt64) shl Bits);
    end;
    S := Int64(U); T := Int64(V);
    if E.Name = '<' then Exit(S < T);
    if E.Name = '<=' then Exit(S <= T);
    if E.Name = '>' then Exit(S > T);
    Result := S >= T;
  end;

  function Visit(const E: TExpr; const Depth: Integer): TExpr; forward;

  function OrdinalPredicate(const E: TExpr; const Depth: Integer): TExpr;
  var L, R: TExpr;
  begin
    Result := nil;
    if (E = nil) or not Spend(Depth) then Exit;
    if IsBooleanExpr(E) then Exit(Visit(E, Depth + 1));
    if (E.Kind = xCall) and (E.A = nil) and (Length(E.Args) = 1) and
      ((E.Name = 'Ord') or (E.Name = 'Byte') or (E.Name = 'Word') or (E.Name = 'Cardinal') or (E.Name = 'UInt64') or
       (E.Name = 'ShortInt') or (E.Name = 'SmallInt') or (E.Name = 'Integer') or (E.Name = 'Int64')) then Exit(OrdinalPredicate(E.Args[0], Depth + 1));
    if E.Kind <> xBin then Exit;
    if IsConst(E.B) then
    begin
      if (E.Name = 'and') and ((E.B.Value and 1) <> 0) then Exit(OrdinalPredicate(E.A, Depth + 1));
      if (E.Name = 'xor') and (E.B.Value = 1) then
      begin
        L := OrdinalPredicate(E.A, Depth + 1);
        if L <> nil then Result := LogicalNot(L);
        Exit;
      end;
    end;
    if not ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) then Exit;
    L := OrdinalPredicate(E.A, Depth + 1); R := OrdinalPredicate(E.B, Depth + 1);
    if (L <> nil) and (R <> nil) and Pure(L) and Pure(R) then Result := Visit(AArena.Bin(E.Name, L, R), Depth + 1);
  end;

  function Visit(const E: TExpr; const Depth: Integer): TExpr;
  var L, R, P: TExpr; LV, RV, T0, T1, LC, RC: Boolean;
  begin
    Result := E;
    if (E = nil) or not Spend(Depth) then Exit;
    if (E.Kind = xUn) and (E.Name = 'not') and IsBooleanExpr(E.A) then
    begin
      L := Visit(E.A, Depth + 1);
      if Truth(L, LV) then Exit(BoolValue(not LV));
      if L <> E.A then Result := LogicalNot(L);
      Exit;
    end;
    if E.Kind <> xBin then Exit;
    if ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and IsBooleanExpr(E.A) and IsBooleanExpr(E.B) then
    begin
      L := Visit(E.A, Depth + 1); R := Visit(E.B, Depth + 1);
      LC := Truth(L, LV); RC := Truth(R, RV);
      if LC and RC then
      begin
        if E.Name = 'and' then Exit(BoolValue(LV and RV));
        if E.Name = 'or' then Exit(BoolValue(LV or RV));
        Exit(BoolValue(LV xor RV));
      end;
      if LC then
      begin
        if (E.Name = 'and') and LV or (E.Name = 'or') and not LV or (E.Name = 'xor') and not LV then Exit(R);
        if E.Name = 'xor' then Exit(LogicalNot(R));
        Exit(L);
      end;
      if RC then
      begin
        if (E.Name = 'and') and RV or (E.Name = 'or') and not RV or (E.Name = 'xor') and not RV then Exit(L);
        if E.Name = 'xor' then Exit(LogicalNot(L));
        if Pure(L) then Exit(R);
      end;
      if Pure(L) and Pure(R) then
      begin
        if SameExpr(L, R) then
          if E.Name = 'xor' then Exit(BoolValue(False)) else Exit(L);
        if SameExpr(LogicalNot(L), R) then Exit(BoolValue(E.Name <> 'and'));
        if (R.Kind = xBin) and (((E.Name = 'and') and (R.Name = 'or')) or ((E.Name = 'or') and (R.Name = 'and'))) and
          (SameExpr(L, R.A) or SameExpr(L, R.B)) then Exit(L);
        if (L.Kind = xBin) and (((E.Name = 'and') and (L.Name = 'or')) or ((E.Name = 'or') and (L.Name = 'and'))) and
          (SameExpr(R, L.A) or SameExpr(R, L.B)) then Exit(R);
      end;
      if (L <> E.A) or (R <> E.B) then Result := AArena.Bin(E.Name, L, R);
      Exit;
    end;
    if not ((E.Name = '=') or (E.Name = '<>') or (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=')) then Exit;
    P := nil; T0 := False; T1 := False;
    if IsConst(E.B) then
    begin
      P := OrdinalPredicate(E.A, Depth + 1);
      if P <> nil then begin T0 := Compare(E, 0, E.B.Value); T1 := Compare(E, 1, E.B.Value); end;
    end
    else if IsConst(E.A) then
    begin
      P := OrdinalPredicate(E.B, Depth + 1);
      if P <> nil then begin T0 := Compare(E, E.A.Value, 0); T1 := Compare(E, E.A.Value, 1); end;
    end;
    if P <> nil then
    begin
      if not T0 and T1 then Exit(P);
      if T0 and not T1 then Exit(LogicalNot(P));
      if Pure(P) then Exit(BoolValue(T0));
      Exit;
    end;
    if (E.Name = '=') or (E.Name = '<>') then
    begin
      L := OrdinalPredicate(E.A, Depth + 1); R := OrdinalPredicate(E.B, Depth + 1);
      if (L <> nil) and (R <> nil) and ((L <> E.A) or (R <> E.B)) then Result := AArena.Bin(E.Name, L, R);
    end;
  end;

begin
  Remaining := 2048; Complete := True;
  Result := Visit(ACondition, 0);
  if not Complete then Result := ACondition;
end;

function NegateCondition(const AArena: TPseudoArena; const ACondition: TExpr): TExpr;
var
  LOp: string;
begin
  // not (a or b) = (not a) and (not b), and the other way round, for truth values
  if (ACondition.Kind = xBin) and ((ACondition.Name = 'and') or (ACondition.Name = 'or')) and IsBooleanExpr(ACondition) then
  begin
    if ACondition.Name = 'and' then
      Exit(AArena.Bin('or', NegateCondition(AArena, ACondition.A), NegateCondition(AArena, ACondition.B)))
    else
      Exit(AArena.Bin('and', NegateCondition(AArena, ACondition.A), NegateCondition(AArena, ACondition.B)));
  end;
  if (ACondition.Kind = xBin) then
  begin
    LOp := '';
    if ACondition.Name = '=' then LOp := '<>'
    else if ACondition.Name = '<>' then LOp := '='
    else if ACondition.Name = '<' then LOp := '>='
    else if ACondition.Name = '>=' then LOp := '<'
    else if ACondition.Name = '>' then LOp := '<='
    else if ACondition.Name = '<=' then LOp := '>';
    if LOp <> '' then
    begin
      Result := AArena.Bin(LOp, ACondition.A, ACondition.B);
      Result.Unsigned := ACondition.Unsigned;
      Result.Bits := ACondition.Bits;
      Exit;
    end;
  end;
  if (ACondition.Kind = xUn) and (ACondition.Name = 'not') then
    Exit(ACondition.A);
  Result := AArena.Un('not', ACondition);
end;

function SameExpr(const A, B: TExpr): Boolean;
var
  I: Integer;
begin
  if A = B then
    Exit(True);
  if (A = nil) or (B = nil) or (A.Kind <> B.Kind) then
    Exit(False);
  case A.Kind of
    xConst: Result := A.Value = B.Value;
    xVar, xText: Result := A.Name = B.Name;
    xAddr: Result := SameExpr(A.A, B.A);
    xDeref: Result := (A.Bits = B.Bits) and SameExpr(A.A, B.A);
    xIndex: Result := (A.Bits = B.Bits) and SameExpr(A.A, B.A) and SameExpr(A.B, B.B);
    xUn: Result := (A.Name = B.Name) and SameExpr(A.A, B.A);
    xBin: Result := (A.Name = B.Name) and (A.Unsigned = B.Unsigned) and
      ((A.Bits = B.Bits) or (not A.Unsigned and (A.Name <> '<') and (A.Name <> '<=') and
        (A.Name <> '>') and (A.Name <> '>=') and (A.Name <> '=') and (A.Name <> '<>'))) and SameExpr(A.A, B.A) and SameExpr(A.B, B.B);
    xCall:
      begin
        Result := (A.Name = B.Name) and (Length(A.Args) = Length(B.Args)) and SameExpr(A.A, B.A);
        if Result then
          for I := 0 to High(A.Args) do
            if not SameExpr(A.Args[I], B.Args[I]) then
              Exit(False);
      end;
  else
    Result := False;
  end;
end;

function ExprHasVar(const AExpr: TExpr; const AName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AExpr = nil then
    Exit;
  if (AExpr.Kind = xVar) and (AExpr.Name = AName) then
    Exit(True);
  if ExprHasVar(AExpr.A, AName) or ExprHasVar(AExpr.B, AName) then
    Exit(True);
  for I := 0 to High(AExpr.Args) do
    if ExprHasVar(AExpr.Args[I], AName) then
      Exit(True);
end;

function ReplaceExpr(const AArena: TPseudoArena; const AExpr, AWhat, AWith: TExpr): TExpr;
var
  I: Integer;
  LA, LB, LC: TExpr;
  LArgs: TArray<TExpr>;
  LChanged: Boolean;
begin
  if AExpr = nil then
    Exit(nil);
  if SameExpr(AExpr, AWhat) then
    Exit(AWith);
  case AExpr.Kind of
    xAddr:
      begin
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        if LA = AExpr.A then
          Exit(AExpr);
        Result := AArena.Addr(LA);
      end;
    xDeref:
      begin
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        if LA = AExpr.A then
          Exit(AExpr);
        Result := AArena.Deref(LA, AExpr.Bits);
      end;
    xIndex:
      begin
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        LB := ReplaceExpr(AArena, AExpr.B, AWhat, AWith);
        if (LA = AExpr.A) and (LB = AExpr.B) then Exit(AExpr);
        Result := AArena.Index(LA, LB, AExpr.Bits);
      end;
    xUn:
      begin
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        if LA = AExpr.A then
          Exit(AExpr);
        Result := AArena.Un(AExpr.Name, LA);
      end;
    xBin:
      begin
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        LB := ReplaceExpr(AArena, AExpr.B, AWhat, AWith);
        if (LA = AExpr.A) and (LB = AExpr.B) then
          Exit(AExpr);
        Result := AArena.Bin(AExpr.Name, LA, LB);
        if (Result.Kind = xBin) and (Result.Name = AExpr.Name) then
        begin
          LC := TExpr.Create;
          AArena.Track(LC);
          LC.Kind := Result.Kind;
          LC.Name := Result.Name;
          LC.A := Result.A;
          LC.B := Result.B;
          LC.Value := Result.Value;
          LC.Args := Result.Args;
          LC.Volatile := Result.Volatile;
          LC.SideEffect := Result.SideEffect;
          LC.Cost := Result.Cost;
          LC.Unsigned := AExpr.Unsigned;
          LC.Bits := AExpr.Bits;
          Result := LC;
        end;
      end;
    xCall:
      begin
        LChanged := False;
        LA := ReplaceExpr(AArena, AExpr.A, AWhat, AWith);
        if LA <> AExpr.A then
          LChanged := True;
        SetLength(LArgs, Length(AExpr.Args));
        for I := 0 to High(AExpr.Args) do
        begin
          LArgs[I] := ReplaceExpr(AArena, AExpr.Args[I], AWhat, AWith);
          if LArgs[I] <> AExpr.Args[I] then
            LChanged := True;
        end;
        if not LChanged then
          Exit(AExpr);
        if LA <> nil then
          Result := AArena.CallOn(LA, AExpr.Name, LArgs)
        else
          Result := AArena.Call(AExpr.Name, LArgs);
        Result.Bits := AExpr.Bits;
        Result.Unsigned := AExpr.Unsigned;
        Result.Volatile := AExpr.Volatile or ((LA <> nil) and LA.Volatile);
        Result.SideEffect := AExpr.SideEffect or ((LA <> nil) and LA.SideEffect);
        for I := 0 to High(LArgs) do
        begin
          Result.Volatile := Result.Volatile or LArgs[I].Volatile;
          Result.SideEffect := Result.SideEffect or LArgs[I].SideEffect;
        end;
      end;
  else
    Result := AExpr;
  end;
end;

function ExprUsesPrefix(const AExpr: TExpr; const APrefix: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AExpr = nil then
    Exit;
  if (AExpr.Kind = xVar) and (Copy(AExpr.Name, 1, Length(APrefix)) = APrefix) then
    Exit(True);
  if ExprUsesPrefix(AExpr.A, APrefix) or ExprUsesPrefix(AExpr.B, APrefix) then
    Exit(True);
  for I := 0 to High(AExpr.Args) do
    if ExprUsesPrefix(AExpr.Args[I], APrefix) then
      Exit(True);
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// printing

function Precedence(const AExpr: TExpr): Integer;
begin
  // 5 not/neg/address, 4 multiplying, 3 adding, 2 comparing, 1 and/or/xor lowest here; 9 for what needs no brackets
  if AExpr.Kind <> xBin then
  begin
    if (AExpr.Kind = xUn) then
      Exit(5);
    Exit(9);
  end;
  if (AExpr.Name = '*') or (AExpr.Name = 'div') or (AExpr.Name = 'mod') or (AExpr.Name = 'and') or (AExpr.Name = 'shl') or (AExpr.Name = 'shr') or
    (AExpr.Name = 'sar') then
    Result := 4
  else if (AExpr.Name = '+') or (AExpr.Name = '-') or (AExpr.Name = 'or') or (AExpr.Name = 'xor') then
    Result := 3
  else
    Result := 2;
end;

function ConstText(const AExpr: TExpr): string;
var
  LValue: Int64;
begin
  LValue := AExpr.Value;
  if (LValue >= -9) and (LValue <= 9) then
    Exit(IntToStr(LValue));
  if LValue < 0 then
  begin
    if LValue >= -4096 then
      Exit(IntToStr(LValue));
    // a negative 32-bit number written as an unsigned one
    if (AExpr.Bits = 32) and (LValue >= -2147483648) then
      Exit(IntToStr(LValue));
    Exit('$' + IntToHex(UInt64(LValue), 1));
  end;
  if LValue < 256 then
    Exit('$' + IntToHex(LValue, 2));
  if LValue < 65536 then
    Exit('$' + IntToHex(LValue, 4));
  Result := '$' + IntToHex(LValue, 8);
end;

function PtrTypeName(const ABits: Integer): string;
begin
  case ABits of
    8: Result := 'PByte';
    16: Result := 'PWord';
    64: Result := 'PInt64';
    80: Result := 'PExtended';
  else
    Result := 'PInteger';
  end;
end;

function ExprTextPrec(const AExpr: TExpr; const AContext: Integer; const AFormatter: TDerefFormatter; const ASimplify: Boolean): string;
var
  I: Integer;
  LText, LInner: string;
  LPrec: Integer;
  LMask: Int64;
  LValue: TExpr;
  LLeft, LRight: string;

  // "Cardinal(x) - 1" inside Cardinal(...): the text without the inner cast (the text is returned as it is when it does not start with a cast that is followed by more)
  function StripInnerCardinal(const AText: string): string;
  var
    K, LDeep, LEnd: Integer;
  begin
    Result := AText;
    if Copy(AText, 1, 9) <> 'Cardinal(' then
      Exit;
    LDeep := 0;
    LEnd := 0;
    for K := 10 to Length(AText) do
    begin
      if AText[K] = '(' then Inc(LDeep)
      else if AText[K] = ')' then
      begin
        if LDeep = 0 then
        begin
          LEnd := K;
          Break;
        end;
        Dec(LDeep);
      end;
    end;
    if (LEnd > 0) and (LEnd < Length(AText)) then
      Result := Copy(AText, 10, LEnd - 10) + Copy(AText, LEnd + 1, MaxInt);
  end;

  function CastOperand(const AValue: TExpr; const ABits: Integer): string;
  var V: TExpr; Mask: Int64;
  begin
    V := AValue;
    if ASimplify and (ABits in [0, 8, 16, 32]) then
    begin
      if ABits = 0 then Mask := $FFFFFFFF else Mask := (Int64(1) shl ABits) - 1;
      while (V <> nil) and (V.Kind = xBin) and (V.Name = 'and') and IsConst(V.B) and (V.B.Value = Mask) do V := V.A;
    end;
    Result := ExprTextPrec(V, 0, AFormatter, ASimplify);
  end;

  // a variable name of a 32 bit register in 64 bit code: eax, r8d ...
  function NarrowName(const AName: string): Boolean;
  begin
    Result := ((Length(AName) = 3) and (AName[1] = 'e')) or
      ((Length(AName) >= 3) and (AName[1] = 'r') and CharInSet(AName[2], ['0'..'9']) and CharInSet(AName[Length(AName)], ['d', 'w', 'b']));
  end;

  // one side of a comparison with its cast. The readable form leaves the cast out when the operand has that width and the cast changes nothing.
  function CastedSide(const AValue: TExpr; const ACast: string; const ABits: Integer; const AEqual: Boolean): string;
  var
    LInner: string;
    LDepth, K, LDeclared: Integer;
    LSigned, LDeclaredSigned, LWhole: Boolean;
  begin
    LInner := CastOperand(AValue, ABits);
    if not GReadableCasts then
      Exit(ACast + '(' + LInner + ')');
    if AValue.Kind = xConst then
      Exit(LInner);
    // a 32 bit load that was written as Cardinal(PInteger(x)^) is compared as it is when only equality is asked
    if AEqual and (Copy(LInner, 1, 9) = 'Cardinal(') and (Copy(LInner, 10, 9) = 'PInteger(') and (Copy(LInner, Length(LInner) - 1, 2) = ')^') and (Pos(')^', LInner) = Length(LInner) - 1) then
      Exit(Copy(LInner, 10, Length(LInner) - 10));
    // the text is already this cast (the mask rule of "and $FF" writes Byte(x)): not twice
    if Copy(LInner, 1, Length(ACast) + 1) = ACast + '(' then
    begin
      LDepth := 0;
      LWhole := True;
      for K := Length(ACast) + 1 to Length(LInner) do
      begin
        if LInner[K] = '(' then Inc(LDepth)
        else if LInner[K] = ')' then
        begin
          Dec(LDepth);
          if (LDepth = 0) and (K < Length(LInner)) then
          begin
            LWhole := False;
            Break;
          end;
        end;
      end;
      if LWhole then
        Exit(LInner);
    end;
    // the declared type of the operand: the variables of a 32 bit routine and the 32 bit registers of a 64 bit routine are Integer, the other variables of a 64 bit routine Int64
    LDeclared := 0;
    LDeclaredSigned := True;
    if (AValue.Kind = xVar) and (AValue.Name <> '') then
    begin
      if not GReadableWide then LDeclared := 32
      else if NarrowName(AValue.Name) then LDeclared := 32
      else LDeclared := 64;
    end
    // the result of a call: 32 bit in a 32 bit routine (eax), Pos and Length are Integer everywhere
    else if (Copy(LInner, 1, 7) = 'PInt64(') and (Copy(LInner, Length(LInner) - 1, 2) = ')^') and (Pos(')^', LInner) = Length(LInner) - 1) then
      LDeclared := 64
    else if (Copy(LInner, 1, 9) = 'PInteger(') and (Copy(LInner, Length(LInner) - 1, 2) = ')^') and (Pos(')^', LInner) = Length(LInner) - 1) then
      LDeclared := 32
    else if (AValue.Kind = xCall) and (AValue.A = nil) and (not GReadableWide or SameText(AValue.Name, 'Pos') or SameText(AValue.Name, 'Length')) then
      LDeclared := 32;
    LSigned := (ACast = 'Integer') or (ACast = 'Int64') or (ACast = 'ShortInt') or (ACast = 'SmallInt');
    if (LDeclared = ABits) and (LDeclared in [32, 64]) and (AEqual or (LSigned = LDeclaredSigned)) then
      Exit(LInner);
    Result := ACast + '(' + LInner + ')';
  end;

  // "x op number": a negative number next to a side that kept an unsigned cast is written as the unsigned number (Cardinal(x) = $FFFFFFFF), otherwise as it is
  function UnsignedNumber(const AText, AOther, ACast: string): string;
  var
    LNumber: Int64;
  begin
    Result := AText;
    if not GReadableCasts or (Copy(AOther, 1, Length(ACast) + 1) <> ACast + '(') or (Copy(AText, 1, 1) <> '-') then
      Exit;
    LNumber := StrToInt64Def(AText, 0);
    if (LNumber < 0) and (LNumber >= -$80000000) then
    begin
      if ACast = 'Cardinal' then Result := '$' + IntToHex(Cardinal(LNumber), 8)
      else if ACast = 'Word' then Result := '$' + IntToHex(Word(LNumber), 4)
      else if ACast = 'Byte' then Result := '$' + IntToHex(Byte(LNumber), 2);
    end;
  end;

begin
  if AExpr = nil then
    Exit('?');
  case AExpr.Kind of
    xConst: Result := ConstText(AExpr);
    xVar, xText: Result := AExpr.Name;
    xAddr:
      if AExpr.A.Kind = xDeref then
        Result := ExprTextPrec(AExpr.A.A, AContext, AFormatter, ASimplify)
      else
        Result := '@' + ExprTextPrec(AExpr.A, 9, AFormatter, ASimplify);
    xDeref:
      begin
        if Assigned(AFormatter) then
          if AFormatter(AExpr, Result) then Exit;
        // a part of a variable: Byte(x), Word(x)
        if (AExpr.A.Kind = xAddr) and (AExpr.A.A.Kind = xVar) and ((AExpr.Bits = 8) or (AExpr.Bits = 16) or (AExpr.Bits = 64)) then
        begin
          if AExpr.Bits = 8 then
            Exit('Byte(' + AExpr.A.A.Name + ')');
          if AExpr.Bits = 16 then
            Exit('Word(' + AExpr.A.A.Name + ')');
          Exit('Int64(' + AExpr.A.A.Name + ')');
        end;
        LInner := ExprTextPrec(AExpr.A, 0, AFormatter, ASimplify);
        Result := PtrTypeName(AExpr.Bits) + '(' + LInner + ')^';
      end;
    xIndex: Result := ExprTextPrec(AExpr.A, 9, AFormatter, ASimplify) + '[' + ExprTextPrec(AExpr.B, 0, AFormatter, ASimplify) + ']';
    xUn:
      begin
        if AExpr.Name = 'neg' then
          Result := '-' + ExprTextPrec(AExpr.A, 5, AFormatter, ASimplify)
        else
          Result := 'not ' + ExprTextPrec(AExpr.A, 5, AFormatter, ASimplify);
        if AContext > 5 then
          Result := '(' + Result + ')';
      end;
    xBin:
      begin
        LPrec := Precedence(AExpr);
        // "x and $FF" is Byte(x), the same for $FFFF and $FFFFFFFF
        if (AExpr.Name = 'and') and IsConst(AExpr.B) and ((AExpr.B.Value = $FF) or (AExpr.B.Value = $FFFF) or (AExpr.B.Value = $FFFFFFFF)) then
        begin
          // Consecutive low-bit masks are the narrower mask. Simplify only
          // the text: the IR cost and evaluation order used by the lifter stay intact.
          LMask := AExpr.B.Value;
          LValue := AExpr.A;
          while (LValue.Kind = xBin) and (LValue.Name = 'and') and IsConst(LValue.B) and
            ((LValue.B.Value = $FF) or (LValue.B.Value = $FFFF) or (LValue.B.Value = $FFFFFFFF)) do
          begin
            if LValue.B.Value < LMask then
              LMask := LValue.B.Value;
            LValue := LValue.A;
          end;
          if LMask = $FF then LText := 'Byte'
          else if LMask = $FFFF then LText := 'Word'
          else LText := 'Cardinal';
          LInner := ExprTextPrec(LValue, 0, AFormatter, ASimplify);
          if GReadableCasts and (LText = 'Cardinal') then
            LInner := StripInnerCardinal(LInner);
          Exit(LText + '(' + LInner + ')');
        end;
        if (AExpr.Name = '+') and IsConst(AExpr.B) and (AExpr.B.Value < 0) and (AExpr.B.Value > -65536) then
          Result := ExprTextPrec(AExpr.A, LPrec, AFormatter, ASimplify) + ' - ' + IntToStr(-AExpr.B.Value)
        else if (LPrec = 2) and (AExpr.Unsigned or ((AExpr.Bits in [8, 16, 32, 64]) and ((AExpr.Name = '=') or (AExpr.Name = '<>')))) then
        begin
          case AExpr.Bits of
            8: LText := 'Byte';
            16: LText := 'Word';
            64: LText := 'UInt64';
          else
            LText := 'Cardinal';
          end;
          LLeft := CastedSide(AExpr.A, LText, AExpr.Bits, (AExpr.Name = '=') or (AExpr.Name = '<>'));
          LRight := CastedSide(AExpr.B, LText, AExpr.Bits, (AExpr.Name = '=') or (AExpr.Name = '<>'));
          Result := UnsignedNumber(LLeft, LRight, LText) + ' ' + AExpr.Name + ' ' + UnsignedNumber(LRight, LLeft, LText);
        end
        else if (LPrec = 2) and (AExpr.Bits in [8, 16, 32, 64]) and
          ((AExpr.Name = '<') or (AExpr.Name = '<=') or (AExpr.Name = '>') or (AExpr.Name = '>=')) then
        begin
          case AExpr.Bits of
            8: LText := 'ShortInt';
            16: LText := 'SmallInt';
            32: LText := 'Integer';
          else
            LText := 'Int64';
          end;
          Result := CastedSide(AExpr.A, LText, AExpr.Bits, False) + ' ' + AExpr.Name + ' ' + CastedSide(AExpr.B, LText, AExpr.Bits, False);
        end
        else if (LPrec = 2) and IsBooleanExpr(AExpr.A) then
          Result := ExprTextPrec(AExpr.A, LPrec + 1, AFormatter, ASimplify) + ' ' + AExpr.Name + ' ' + ExprTextPrec(AExpr.B, LPrec + 1, AFormatter, ASimplify)
        else
          // the right side needs brackets for the same precedence (a - (b - c))
          Result := ExprTextPrec(AExpr.A, LPrec, AFormatter, ASimplify) + ' ' + AExpr.Name + ' ' + ExprTextPrec(AExpr.B, LPrec + 1, AFormatter, ASimplify);
        if AContext > LPrec then
          Result := '(' + Result + ')';
      end;
    xCall:
      begin
        LText := '';
        for I := 0 to High(AExpr.Args) do
        begin
          if I > 0 then
            LText := LText + ', ';
          LText := LText + ExprTextPrec(AExpr.Args[I], 0, AFormatter, ASimplify);
        end;
        if (Copy(AExpr.Name, 1, 1) = '^') and (AExpr.A = nil) and (Length(AExpr.Args) = 1) then
          // a float in memory: PDouble(address)^
          Result := Copy(AExpr.Name, 2, MaxInt) + '(' + LText + ')^'
        else if (AExpr.Name = '[]') and (AExpr.A = nil) then
          // the elements of an array of const: [a, b, c]
          Result := '[' + LText + ']'
        else
        begin
          // readable text: Cardinal(Cardinal(x) - 1): the inner cast says nothing more than the outer one
          if GReadableCasts and (AExpr.Name = 'Cardinal') and (AExpr.A = nil) and (Length(AExpr.Args) = 1) then
            LText := StripInnerCardinal(LText);
          Result := StringReplace(AExpr.Name, '@', '_', [rfReplaceAll]) + '(' + LText + ')';
        end;
        if AExpr.A <> nil then
          Result := ExprTextPrec(AExpr.A, 9, AFormatter, ASimplify) + '.' + Result;
      end;
  else
    Result := '?';
  end;
end;

function ExprText(const AExpr: TExpr): string;
begin
  Result := ExprTextPrec(AExpr, 0, nil, False);
end;

function ExprText(const AExpr: TExpr; const AFormatter: TDerefFormatter): string;
begin
  Result := ExprTextPrec(AExpr, 0, AFormatter, False);
end;

function ExprText(const AExpr: TExpr; const AFormatter: TDerefFormatter; const ASimplify: Boolean): string;
begin
  Result := ExprTextPrec(AExpr, 0, AFormatter, ASimplify);
end;

end.
