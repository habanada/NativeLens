// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Print;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The statement tree as Pascal text: the header of the routine, the variables, the statements. The text says in its first lines that it is a reading of the machine
// code and not source: every type is Integer or a pointer, the names of the variables are registers and stack slots, and a line that the lifter could not express is
// a comment with the instruction.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Idioms;

type
  TPrintOptions = record
    // the name of the routine as written ('' : Sub_<address>)
    Name: string;
    // show the address of the instruction in a comment behind each statement
    ShowAddresses: Boolean;
    // the readable text: casts in comparisons that only repeat what the operand already is are left out (the exact text keeps all of them)
    Readable: Boolean;
  end;

function DefaultPrintOptions: TPrintOptions;
// The routine as text. ABody comes from TStructurer.Build.
function PrintRoutine(const ALifter: TLifter; const ABody: TStmts; const AOptions: TPrintOptions): string; overload;
function PrintRoutine(const ALifter: TLifter; const ABody: TStmts; const AOptions: TPrintOptions; const ATypedReturn: Boolean): string; overload;
// Only statements (no header), for tests and for embedding in other reports
function PrintStatements(const AStmts: TStmts; const AIndent: Integer): string;

implementation

uses NativeLens.Pseudo.Flow, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Known;

type
  TIndexedView = record
    Offset, Stride, Last: Integer;
    Fields: array[0..255] of Byte;
    Simple: Boolean;
  end;
  TRecordView = record
    Fields: array[0..4095] of Byte;
    Arrays: TArray<TIndexedView>;
    Blocked, HasRead, HasWrite, Valid, ArrayValid: Boolean;
  end;
  TRecordViews = class
  private
    FViews: TArray<TRecordView>;
    FNames: TStringList;
    FRemaining: Integer;
    FComplete: Boolean;
    FAliases: TArray<TArray<string>>;
    function DirectParameterIndex(const AExpr: TExpr): Integer;
    function ParameterIndex(const AExpr: TExpr): Integer;
    function FieldAddress(const AExpr: TExpr; out AParam, AOffset: Integer; out ABase: TExpr): Boolean;
    function ArrayAddress(const AExpr: TExpr; out AParam, AOffset, AStride, AField, ALast: Integer; out ABase, AIndex: TExpr): Boolean;
    function ArrayAt(const AParam, AOffset: Integer): Integer;
    function ElementName(const AParam, AArray: Integer): string;
    function ArrayText(const AParam, AArray, AField: Integer; const ABase, AIndex: string): string;
    procedure FindAliases(const ABody: TStmts);
    procedure CollectExpr(const AExpr: TExpr; const AWrite: Boolean);
    procedure CollectStmts(const ABody: TStmts);
    procedure Field(const AParam, AOffset, AWidth: Integer);
    procedure ArrayField(const AParam, AOffset, AStride, AField, ALast, AWidth: Integer);
    procedure ValidateView(const AParam: Integer);
  public
    constructor Create(const ALifter: TLifter; const ABody: TStmts);
    destructor Destroy; override;
    function Format(const AExpr: TExpr; out AText: string): Boolean;
    function EmitTypes(const AOut: TStringList): Boolean;
  end;

function TRecordViews.DirectParameterIndex(const AExpr: TExpr): Integer;
begin
  Result := 0;
  if (AExpr <> nil) and (AExpr.Kind = xVar) then Result := FNames.IndexOf(AExpr.Name) + 1;
end;

function TRecordViews.ParameterIndex(const AExpr: TExpr): Integer;
var P, I: Integer;
begin
  Result := DirectParameterIndex(AExpr);
  if (Result <> 0) or (AExpr = nil) or (AExpr.Kind <> xVar) then Exit;
  for P := 1 to High(FAliases) do
    for I := 0 to High(FAliases[P]) do if AExpr.Name = FAliases[P][I] then Exit(P);
end;

function TRecordViews.FieldAddress(const AExpr: TExpr; out AParam, AOffset: Integer; out ABase: TExpr): Boolean;
begin
  AParam := 0; AOffset := 0; ABase := nil;
  if (AExpr = nil) or (AExpr.Kind <> xDeref) or not (AExpr.Bits in [8, 16, 32, 64]) then Exit(False);
  ABase := AExpr.A;
  while (ABase <> nil) and (ABase.Kind = xBin) and (ABase.Name = '+') and IsConst(ABase.B) do
  begin
    if (ABase.B.Value < 0) or (ABase.B.Value > 4096 - AExpr.Bits div 8 - AOffset) then Exit(False);
    Inc(AOffset, Integer(ABase.B.Value));
    ABase := ABase.A;
  end;
  AParam := ParameterIndex(ABase);
  Result := AParam <> 0;
end;

function TRecordViews.ArrayAddress(const AExpr: TExpr; out AParam, AOffset, AStride, AField, ALast: Integer; out ABase, AIndex: TExpr): Boolean;
var E, T: TExpr; W, Extra, Factor: Integer;

  function UpperBound(const X: TExpr; const Depth: Integer): Integer;
  var Bound, Shift: Integer;
  begin
    Result := -1;
    if (X = nil) or (Depth > 16) then Exit;
    if IsConst(X) and (X.Value >= 0) and (X.Value <= 4095) then Exit(Integer(X.Value));
    if (X.Kind = xBin) and (X.Name = 'and') and IsConst(X.B) and (X.B.Value >= 0) and (X.B.Value <= 4095) then Exit(Integer(X.B.Value));
    if (X.Kind = xBin) and (X.Name = '+') and IsConst(X.B) and (X.B.Value >= 0) and (X.B.Value <= 4095) then
    begin
      Bound := UpperBound(X.A, Depth + 1);
      if (Bound >= 0) and (Bound <= 4095 - X.B.Value) then Result := Bound + Integer(X.B.Value);
      Exit;
    end;
    if (X.Kind = xBin) and (X.Name = 'shr') and IsConst(X.B) and (X.B.Value >= 0) and (X.B.Value < 64) then
    begin
      Bound := UpperBound(X.A, Depth + 1);
      Shift := Integer(X.B.Value);
      if Bound >= 0 then Result := Integer(UInt64(Bound) shr Shift);
      Exit;
    end;
    if (X.Kind = xCall) and (X.A = nil) and (Length(X.Args) = 1) then
    begin
      if X.Name = 'Byte' then Exit(255);
      if (X.Name = 'Cardinal') or (X.Name = 'UInt64') or (X.Name = 'Word') then Exit(UpperBound(X.Args[0], Depth + 1));
      if (X.Name = 'Ord') and IsBooleanExpr(X.Args[0]) then Exit(1);
    end;
  end;

  function BaseOf(var X: TExpr; out AExtra: Integer): Boolean;
  begin
    AExtra := 0;
    while (X <> nil) and (X.Kind = xBin) and (X.Name = '+') and IsConst(X.B) do
    begin
      if (X.B.Value < 0) or (X.B.Value > 4095 - AExtra) then Exit(False);
      Inc(AExtra, Integer(X.B.Value));
      X := X.A;
    end;
    Result := ParameterIndex(X) <> 0;
  end;

begin
  Result := False; AParam := 0; AOffset := 0; AStride := 1; AField := 0; ALast := -1; ABase := nil; AIndex := nil;
  if (AExpr = nil) or (AExpr.Kind <> xDeref) or not (AExpr.Bits in [8, 16, 32, 64]) then Exit;
  W := AExpr.Bits div 8; E := AExpr.A;
  while (E <> nil) and (E.Kind = xBin) and (E.Name = '+') and IsConst(E.B) do
  begin
    if (E.B.Value < 0) or (E.B.Value > 4095 - AOffset) then Exit;
    Inc(AOffset, Integer(E.B.Value));
    E := E.A;
  end;
  if (E = nil) or (E.Kind <> xBin) or (E.Name <> '+') then Exit;
  ABase := E.A; AIndex := E.B;
  if not BaseOf(ABase, Extra) then
  begin
    ABase := E.B; AIndex := E.A;
    if not BaseOf(ABase, Extra) then Exit;
  end;
  if Extra > 4095 - AOffset then Exit;
  Inc(AOffset, Extra);
  AParam := ParameterIndex(ABase);
  while AIndex.Kind = xBin do
  begin
    Factor := 0; T := nil;
    if (AIndex.Name = '*') and IsConst(AIndex.B) and (AIndex.B.Value >= 1) and (AIndex.B.Value <= 256) then
    begin Factor := Integer(AIndex.B.Value); T := AIndex.A; end
    else if (AIndex.Name = 'shl') and IsConst(AIndex.B) and (AIndex.B.Value >= 0) and (AIndex.B.Value <= 8) then
    begin Factor := 1 shl Integer(AIndex.B.Value); T := AIndex.A; end;
    if Factor = 0 then Break;
    if AStride > 256 div Factor then Exit;
    AStride := AStride * Factor;
    AIndex := T;
  end;
  if AStride < W then Exit;
  AField := AOffset mod AStride;
  Dec(AOffset, AField);
  if AField + W > AStride then Exit;
  ALast := UpperBound(AIndex, 0);
  if (ALast < 0) or (ALast >= (4096 - AOffset) div AStride) then Exit;
  Result := True;
end;

procedure TRecordViews.FindAliases(const ABody: TStmts);
var I, J, P: Integer; S: TStmt; N: string; LSafe: Boolean;

  function Eligible(const AName: string): Boolean;
  var R: Integer;
  begin
    Result := (AName = 'eax') or (AName = 'ebx') or (AName = 'ecx') or (AName = 'edx') or (AName = 'esi') or (AName = 'edi') or
      (AName = 'rax') or (AName = 'rbx') or (AName = 'rcx') or (AName = 'rdx') or (AName = 'rsi') or (AName = 'rdi') or
      (Copy(AName, 1, 4) = 'var_') or (Copy(AName, 1, 4) = 'loc_');
    if not Result and (Length(AName) in [2, 3]) and (AName[1] = 'r') then
    begin
      R := StrToIntDef(Copy(AName, 2, MaxInt), -1);
      Result := (R >= 8) and (R <= 15) and (AName = 'r' + IntToStr(R));
    end;
  end;

  function Escapes(const E: TExpr): Boolean;
  var K: Integer;
  begin
    Result := False;
    if E = nil then Exit;
    if (E.Kind = xAddr) and ExprHasVar(E.A, N) then Exit(True);
    if Escapes(E.A) or Escapes(E.B) then Exit(True);
    for K := 0 to High(E.Args) do if Escapes(E.Args[K]) then Exit(True);
  end;

  function Mentions(const AStmt: TStmt): Boolean;
  begin
    Result := ExprHasVar(AStmt.Target, N) or ExprHasVar(AStmt.Value, N) or ExprHasVar(AStmt.Limit, N);
  end;

  function Writes(const AStmt: TStmt): Boolean;
  var K: Integer;
  begin
    if Escapes(AStmt.Target) or Escapes(AStmt.Value) or Escapes(AStmt.Limit) then Exit(True);
    if (AStmt.Kind in [sAssign, sFor, sForIn]) and (AStmt.Target <> nil) and (AStmt.Target.Kind = xVar) and (AStmt.Target.Name = N) then Exit(True);
    for K := 0 to High(AStmt.Body) do if Writes(AStmt.Body[K]) then Exit(True);
    for K := 0 to High(AStmt.Other) do if Writes(AStmt.Other[K]) then Exit(True);
    Result := False;
  end;

begin
  for I := 0 to High(ABody) do
  begin
    S := ABody[I];
    if S.Kind <> sAssign then Break;
    if (S.Target = nil) or (S.Target.Kind <> xVar) or not Eligible(S.Target.Name) or (DirectParameterIndex(S.Target) <> 0) then Continue;
    P := ParameterIndex(S.Value);
    if P = 0 then Continue;
    N := S.Target.Name; LSafe := True;
    for J := 0 to I - 1 do if Mentions(ABody[J]) then begin LSafe := False; Break; end;
    if not LSafe then Continue;
    for J := I + 1 to High(ABody) do if Writes(ABody[J]) then begin LSafe := False; Break; end;
    if not LSafe then Continue;
    SetLength(FAliases[P], Length(FAliases[P]) + 1);
    FAliases[P][High(FAliases[P])] := N;
  end;
end;

procedure TRecordViews.Field(const AParam, AOffset, AWidth: Integer);
var I, First, Last: Integer;
begin
  Dec(FRemaining);
  if FRemaining < 0 then begin FComplete := False; Exit; end;
  First := AOffset - 7;
  if First < 0 then First := 0;
  Last := AOffset + AWidth - 1;
  for I := First to Last do
    if (FViews[AParam].Fields[I] <> 0) and (I < AOffset + AWidth) and (AOffset < I + FViews[AParam].Fields[I]) and
      ((I <> AOffset) or (FViews[AParam].Fields[I] <> AWidth)) then FViews[AParam].Blocked := True;
  FViews[AParam].Fields[AOffset] := AWidth;
end;

procedure TRecordViews.ArrayField(const AParam, AOffset, AStride, AField, ALast, AWidth: Integer);
var I, J, First, Last: Integer;
begin
  J := -1;
  for I := 0 to High(FViews[AParam].Arrays) do
    if (FViews[AParam].Arrays[I].Offset = AOffset) and (FViews[AParam].Arrays[I].Stride = AStride) then begin J := I; Break; end;
  if J < 0 then
  begin
    if Length(FViews[AParam].Arrays) >= 16 then begin FViews[AParam].Blocked := True; Exit; end;
    J := Length(FViews[AParam].Arrays);
    SetLength(FViews[AParam].Arrays, J + 1);
    FViews[AParam].Arrays[J].Offset := AOffset;
    FViews[AParam].Arrays[J].Stride := AStride;
  end;
  if ALast > FViews[AParam].Arrays[J].Last then FViews[AParam].Arrays[J].Last := ALast;
  First := AField - 7;
  if First < 0 then First := 0;
  Last := AField + AWidth - 1;
  for I := First to Last do
    if (FViews[AParam].Arrays[J].Fields[I] <> 0) and (I < AField + AWidth) and (AField < I + FViews[AParam].Arrays[J].Fields[I]) and
      ((I <> AField) or (FViews[AParam].Arrays[J].Fields[I] <> AWidth)) then FViews[AParam].Blocked := True;
  FViews[AParam].Arrays[J].Fields[AField] := AWidth;
end;

procedure TRecordViews.CollectExpr(const AExpr: TExpr; const AWrite: Boolean);
var P, O, I, Stride, FieldOffset, Last: Integer; B, X: TExpr;
begin
  if (AExpr = nil) or not FComplete then Exit;
  Dec(FRemaining);
  if FRemaining < 0 then begin FComplete := False; Exit; end;
  if FieldAddress(AExpr, P, O, B) then
  begin
    Field(P, O, AExpr.Bits div 8);
    if AWrite then FViews[P].HasWrite := True else FViews[P].HasRead := True;
    Exit;
  end;
  if ArrayAddress(AExpr, P, O, Stride, FieldOffset, Last, B, X) then
  begin
    ArrayField(P, O, Stride, FieldOffset, Last, AExpr.Bits div 8);
    if AWrite then FViews[P].HasWrite := True else FViews[P].HasRead := True;
    CollectExpr(X, False);
    Exit;
  end;
  P := ParameterIndex(AExpr);
  if P <> 0 then FViews[P].Blocked := True;
  CollectExpr(AExpr.A, False);
  CollectExpr(AExpr.B, False);
  for I := 0 to High(AExpr.Args) do CollectExpr(AExpr.Args[I], False);
end;

procedure TRecordViews.CollectStmts(const ABody: TStmts);
var I, P: Integer; S: TStmt;
begin
  for I := 0 to High(ABody) do
  begin
    if not FComplete then Exit;
    Dec(FRemaining);
    if FRemaining < 0 then begin FComplete := False; Exit; end;
    S := ABody[I];
    if S.Kind = sAsm then begin FComplete := False; Exit; end;
    if S.Kind = sAssign then
    begin
      P := ParameterIndex(S.Value);
      if (P <> 0) and (S.Target <> nil) and (S.Target.Kind = xVar) and (DirectParameterIndex(S.Target) = 0) and (ParameterIndex(S.Target) = P) then Continue;
    end;
    CollectExpr(S.Target, S.Kind in [sAssign, sFor, sForIn]);
    CollectExpr(S.Value, False);
    CollectExpr(S.Limit, False);
    CollectStmts(S.Body);
    CollectStmts(S.Other);
  end;
end;

function TRecordViews.ArrayAt(const AParam, AOffset: Integer): Integer;
var I: Integer;
begin
  Result := -1;
  for I := 0 to High(FViews[AParam].Arrays) do
    if (AOffset >= FViews[AParam].Arrays[I].Offset) and
      (AOffset < FViews[AParam].Arrays[I].Offset + FViews[AParam].Arrays[I].Stride * (FViews[AParam].Arrays[I].Last + 1)) then Exit(I);
end;

procedure TRecordViews.ValidateView(const AParam: Integer);
var I, J, O, W, A, F, First, Last, OtherLast: Integer; Mixed, Outside: Boolean;
begin
  if FViews[AParam].Blocked or not (FViews[AParam].HasRead or FViews[AParam].HasWrite) then Exit;
  for I := 0 to High(FViews[AParam].Arrays) do
  begin
    First := FViews[AParam].Arrays[I].Offset;
    Last := First + FViews[AParam].Arrays[I].Stride * (FViews[AParam].Arrays[I].Last + 1);
    FViews[AParam].Arrays[I].Simple := FViews[AParam].Arrays[I].Fields[0] = FViews[AParam].Arrays[I].Stride;
    for J := I + 1 to High(FViews[AParam].Arrays) do
    begin
      OtherLast := FViews[AParam].Arrays[J].Offset + FViews[AParam].Arrays[J].Stride * (FViews[AParam].Arrays[J].Last + 1);
      if (First < OtherLast) and (FViews[AParam].Arrays[J].Offset < Last) then FViews[AParam].Blocked := True;
    end;
  end;
  W := 0; Mixed := False; Outside := False;
  for O := 0 to High(FViews[AParam].Fields) do
    if FViews[AParam].Fields[O] <> 0 then
    begin
      if W = 0 then W := FViews[AParam].Fields[O]
      else if W <> FViews[AParam].Fields[O] then Mixed := True;
      A := ArrayAt(AParam, O);
      if A < 0 then Outside := True
      else
      begin
        F := (O - FViews[AParam].Arrays[A].Offset) mod FViews[AParam].Arrays[A].Stride;
        if (F + FViews[AParam].Fields[O] > FViews[AParam].Arrays[A].Stride) or
          (FViews[AParam].Arrays[A].Fields[F] <> FViews[AParam].Fields[O]) then FViews[AParam].Blocked := True;
      end;
      for J := 1 to FViews[AParam].Fields[O] - 1 do
        if ArrayAt(AParam, O + J) <> A then FViews[AParam].Blocked := True;
    end;
  if FViews[AParam].Blocked then Exit;
  FViews[AParam].ArrayValid := (Length(FViews[AParam].Arrays) = 1) and (FViews[AParam].Arrays[0].Offset = 0) and not Outside;
  FViews[AParam].Valid := not FViews[AParam].ArrayValid and (Mixed or (Length(FViews[AParam].Arrays) > 0));
end;

constructor TRecordViews.Create(const ALifter: TLifter; const ABody: TStmts);
var P, I: Integer; N: string; LParam: Boolean;
begin
  inherited Create;
  FNames := TStringList.Create;
  for P := 0 to ALifter.Params.Count - 1 do
    if FNames.IndexOf(ALifter.Params[P]) < 0 then FNames.Add(ALifter.Params[P]);
  for P := 0 to ALifter.Vars.Count - 1 do
  begin
    N := ALifter.Vars[P];
    LParam := (Length(N) >= 2) and (N[1] = 'p');
    if LParam then
      for I := 2 to Length(N) do if not CharInSet(N[I], ['0'..'9']) then begin LParam := False; Break; end;
    if ((Copy(N, 1, 4) = 'arg_') or LParam) and (FNames.IndexOf(N) < 0) then FNames.Add(N);
  end;
  if (FNames.Count > 128) or (ALifter.Cfg.BlockCount > 512) or (Length(ALifter.Cfg.Insns) > 8192) then Exit;
  SetLength(FViews, FNames.Count + 1);
  SetLength(FAliases, FNames.Count + 1);
  FComplete := True; FRemaining := 65536;
  FindAliases(ABody);
  CollectStmts(ABody);
  if not FComplete then Exit;
  for P := 1 to High(FViews) do ValidateView(P);
end;

destructor TRecordViews.Destroy;
begin
  FNames.Free;
  inherited;
end;

function TRecordViews.ElementName(const AParam, AArray: Integer): string;
begin
  Result := 'TElement_' + FNames[AParam - 1];
  if FViews[AParam].Arrays[AArray].Offset <> 0 then Result := Result + '_' + IntToHex(FViews[AParam].Arrays[AArray].Offset, 1);
end;

function TRecordViews.ArrayText(const AParam, AArray, AField: Integer; const ABase, AIndex: string): string;
begin
  Result := 'PStorage_' + FNames[AParam - 1] + '(' + ABase + ')^';
  if not FViews[AParam].ArrayValid then Result := Result + '.field_' + IntToHex(FViews[AParam].Arrays[AArray].Offset, 1);
  Result := Result + '[' + AIndex + ']';
  if not FViews[AParam].Arrays[AArray].Simple then Result := Result + '.field_' + IntToHex(AField, 1);
end;

function TRecordViews.Format(const AExpr: TExpr; out AText: string): Boolean;
var P, O, Last, Stride, FieldOffset, J: Integer; B, X: TExpr;
begin
  Result := False;
  if not FComplete then Exit;
  if FieldAddress(AExpr, P, O, B) and (FViews[P].Fields[O] = AExpr.Bits div 8) and (FViews[P].Valid or FViews[P].ArrayValid) then
  begin
    J := ArrayAt(P, O);
    if J >= 0 then
    begin
      FieldOffset := (O - FViews[P].Arrays[J].Offset) mod FViews[P].Arrays[J].Stride;
      AText := ArrayText(P, J, FieldOffset, B.Name, IntToStr((O - FViews[P].Arrays[J].Offset) div FViews[P].Arrays[J].Stride));
    end
    else AText := 'PStorage_' + FNames[P - 1] + '(' + B.Name + ')^.field_' + IntToHex(O, 1);
    Exit(True);
  end;
  if ArrayAddress(AExpr, P, O, Stride, FieldOffset, Last, B, X) and (FViews[P].Valid or FViews[P].ArrayValid) then
    for J := 0 to High(FViews[P].Arrays) do
      if (FViews[P].Arrays[J].Offset = O) and (FViews[P].Arrays[J].Stride = Stride) and (FViews[P].Arrays[J].Fields[FieldOffset] = AExpr.Bits div 8) then
      begin
        AText := ArrayText(P, J, FieldOffset, B.Name, ExprText(X));
        Exit(True);
      end;
end;

function TRecordViews.EmitTypes(const AOut: TStringList): Boolean;
var P, O, LEnd, W, J, K, Limit: Integer; N, T: string;

  function ElementType(const AWidth: Integer): string;
  begin
    case AWidth of
      1: Result := 'Byte';
      2: Result := 'Word';
      4: Result := 'Integer';
    else Result := 'Int64';
    end;
  end;

  procedure Padding(const First, Last: Integer);
  begin
    if Last > First then AOut.Add('    pad_' + IntToHex(First, 1) + ': array[0..' + IntToStr(Last - First - 1) + '] of Byte;');
  end;

  function ArrayType(const AParam, AArray: Integer): string;
  var E: string;
  begin
    if FViews[AParam].Arrays[AArray].Simple then E := ElementType(FViews[AParam].Arrays[AArray].Stride)
    else E := ElementName(AParam, AArray);
    Result := 'array[0..' + IntToStr(FViews[AParam].Arrays[AArray].Last) + '] of ' + E;
  end;

begin
  Result := False;
  for P := 1 to High(FViews) do
  begin
    if not FViews[P].Valid and not FViews[P].ArrayValid then Continue;
    if not Result then AOut.Add('type');
    Result := True; N := FNames[P - 1];
    for J := 0 to High(FViews[P].Arrays) do
      if not FViews[P].Arrays[J].Simple then
      begin
        AOut.Add('  ' + ElementName(P, J) + ' = packed record');
        LEnd := 0;
        for K := 0 to FViews[P].Arrays[J].Stride - 1 do
        begin
          W := FViews[P].Arrays[J].Fields[K];
          if W = 0 then Continue;
          Padding(LEnd, K);
          AOut.Add('    field_' + IntToHex(K, 1) + ': ' + ElementType(W) + ';');
          LEnd := K + W;
        end;
        Padding(LEnd, FViews[P].Arrays[J].Stride);
        AOut.Add('  end;');
      end;
    if FViews[P].ArrayValid then AOut.Add('  TStorage_' + N + ' = ' + ArrayType(P, 0) + ';')
    else
    begin
      AOut.Add('  TStorage_' + N + ' = packed record');
      LEnd := 0; O := 0;
      while O <= High(FViews[P].Fields) do
      begin
        J := ArrayAt(P, O);
        if J >= 0 then
        begin
          Padding(LEnd, O);
          AOut.Add('    field_' + IntToHex(O, 1) + ': ' + ArrayType(P, J) + ';');
          Limit := FViews[P].Arrays[J].Offset + FViews[P].Arrays[J].Stride * (FViews[P].Arrays[J].Last + 1);
          LEnd := Limit; O := Limit;
          Continue;
        end;
        W := FViews[P].Fields[O];
        if W <> 0 then
        begin
          Padding(LEnd, O);
          T := ElementType(W);
          AOut.Add('    field_' + IntToHex(O, 1) + ': ' + T + ';');
          LEnd := O + W;
        end;
        Inc(O);
      end;
      AOut.Add('  end;');
    end;
    AOut.Add('  PStorage_' + N + ' = ^TStorage_' + N + ';');
  end;
end;

const
  UsagePointer = 1;
  UsageBoolean = 2;
  UsageString = 4;
  UsageInteger = 8;
  UsageInterface = 16;
  UsageZero = 32;
  UsageOne = 64;
  UsageNil = 128;
  UsageUnknown = 256;

type
  TUsageTypes = class
  private
    FArena: TPseudoArena;
    FLifter: TLifter;
    FNames: TStringList;
    FChanged, FComplete: Boolean;
    FRemaining: Integer;
    procedure Mark(const AName: string; const AKind: Integer);
    function Kinds(const AName: string): Integer;
    function EffectiveKind(const AKind: Integer): Integer;
    function AssignmentKind(const E: TExpr): Integer;
    function StorageName(const E: TExpr): string;
    function ValueKind(const E: TExpr; const ADepth: Integer): Integer;
    procedure MarkAddress(const E: TExpr);
    procedure CollectExpr(const E: TExpr; const AInteger: Boolean = False);
    procedure CollectBody(const ABody: TStmts);
    procedure ValidateDefinitions(const ABody: TStmts);
    function ConditionValue(const E: TExpr; const ADepth: Integer): TExpr;
    function BooleanValue(const E: TExpr): TExpr;
  public
    constructor Create(const ALifter: TLifter; const ABody: TStmts);
    destructor Destroy; override;
    function TypeName(const AName: string): string;
    procedure Normalize(const ABody: TStmts);
  end;

procedure TUsageTypes.Mark(const AName: string; const AKind: Integer);
var I, K: Integer;
begin
  if (AName = '') or (AKind = 0) then Exit;
  I := FNames.IndexOf(AName);
  if I < 0 then
  begin
    if FNames.Count >= 8192 then begin FComplete := False; Exit; end;
    FNames.AddObject(AName, TObject(NativeInt(AKind)));
    FChanged := True;
  end
  else
  begin
    K := Integer(NativeInt(FNames.Objects[I])) or AKind;
    if K <> Integer(NativeInt(FNames.Objects[I])) then
    begin
      FNames.Objects[I] := TObject(NativeInt(K));
      FChanged := True;
    end;
  end;
end;

function TUsageTypes.Kinds(const AName: string): Integer;
var I: Integer;
begin
  Result := 0;
  I := FNames.IndexOf(AName);
  if I >= 0 then Result := Integer(NativeInt(FNames.Objects[I]));
  if FArena.IsString(AName) then Result := Result or UsageString;
  if FArena.IsInterface(AName) then Result := Result or UsageInterface;
end;

function TUsageTypes.EffectiveKind(const AKind: Integer): Integer;
var K: Integer;
begin
  if (AKind and UsageUnknown) <> 0 then Exit(UsageUnknown);
  if (AKind and UsageInteger) <> 0 then Exit(UsageInteger);
  K := AKind and (UsagePointer or UsageBoolean or UsageString or UsageInterface);
  if K = 0 then Exit(AKind);
  if ((K and (UsageString or UsageInterface or UsagePointer)) <> 0) and ((AKind and UsageOne) <> 0) then Exit(UsageInteger);
  if (K = UsageBoolean) and ((AKind and UsageNil) <> 0) then Exit(UsageInteger);
  if (K = UsageString) or (K = (UsageString or UsagePointer)) then Exit(UsageString);
  if (K = UsageInterface) or (K = (UsageInterface or UsagePointer)) then Exit(UsageInterface);
  Result := K;
end;

function TUsageTypes.AssignmentKind(const E: TExpr): Integer;
begin
  if IsConst(E) then
  begin
    if E.Value = 0 then Exit(UsageZero);
    if E.Value = 1 then Exit(UsageOne);
  end;
  if (E <> nil) and (E.Kind = xText) and SameText(E.Name, 'nil') then Exit(UsageNil);
  Result := ValueKind(E, 0);
end;

function TUsageTypes.StorageName(const E: TExpr): string;
begin
  Result := '';
  if E = nil then Exit;
  if E.Kind = xVar then Exit(E.Name);
  if (E.Kind = xDeref) and (E.A <> nil) and (E.A.Kind = xAddr) and (E.A.A <> nil) and (E.A.A.Kind = xVar) and
    (E.Bits > 0) and (FLifter.StorageBits(E.A.A.Name) = E.Bits) then Result := E.A.A.Name;
end;

function TUsageTypes.ValueKind(const E: TExpr; const ADepth: Integer): Integer;
var A, B: Integer; K: TKnownRoutine; N: string;

  function BooleanShape(const X: TExpr; const Depth: Integer): Boolean;
  begin
    Result := False;
    if (X = nil) or (Depth > 32) then Exit;
    if X.Kind = xText then Exit(SameText(X.Name, 'True') or SameText(X.Name, 'False'));
    if (X.Kind = xUn) and (X.Name = 'not') then Exit(BooleanShape(X.A, Depth + 1));
    if X.Kind <> xBin then Exit;
    if (X.Name = '=') or (X.Name = '<>') or (X.Name = '<') or (X.Name = '<=') or (X.Name = '>') or (X.Name = '>=') then Exit(True);
    if (X.Name = 'and') or (X.Name = 'or') or (X.Name = 'xor') then Result := BooleanShape(X.A, Depth + 1) and BooleanShape(X.B, Depth + 1);
  end;

begin
  Result := 0;
  if (E = nil) or (ADepth > 32) then Exit;
  case E.Kind of
    xVar: Result := EffectiveKind(Kinds(E.Name));
    xAddr: Result := UsagePointer;
    xConst: Result := UsageInteger;
    xDeref:
      begin
        N := StorageName(E);
        if N <> '' then Result := EffectiveKind(Kinds(N)) else Result := UsageInteger;
      end;
    xIndex: Result := UsageInteger;
    xText:
      if (E.Name <> '') and (E.Name[1] = '''') then Result := UsageString
      else if SameText(E.Name, 'True') or SameText(E.Name, 'False') then Result := UsageBoolean
      else if SameText(E.Name, 'nil') then Result := UsageNil;
    xUn:
      if E.Name = 'not' then
      begin
        A := ValueKind(E.A, ADepth + 1);
        if (A = UsageBoolean) and BooleanShape(E.A, 0) then Result := UsageBoolean else Result := UsageInteger;
      end
      else Result := UsageInteger;
    xBin:
      begin
        if (E.Name = '=') or (E.Name = '<>') or (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=') then Exit(UsageBoolean);
        A := ValueKind(E.A, ADepth + 1); B := ValueKind(E.B, ADepth + 1);
        if ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and (A = UsageBoolean) and (B = UsageBoolean) then Exit(UsageBoolean);
        if (E.Name = '+') and (A = UsageString) and (B = UsageString) then Exit(UsageString);
        if ((E.Name = '+') or (E.Name = '-')) and (A = UsagePointer) and ((B = UsageInteger) or ((B <> 0) and ((B and not (UsageZero or UsageOne)) = 0))) then Exit(UsagePointer);
        if (E.Name = 'and') and IsConst(E.B) and ((E.B.Value and 1) <> 0) and (A = UsageBoolean) then Exit(UsageBoolean);
        Result := UsageInteger;
      end;
    xCall:
      if E.A = nil then
      begin
        if (E.Name = 'SameText') or (E.Name = 'SameStr') or (E.Name = 'FileExists') or (E.Name = 'DirectoryExists') then Exit(UsageBoolean);
        if E.Name = 'LongBool' then Exit(UsageInteger);
        if E.Name = 'Boolean' then
        begin
          if (Length(E.Args) = 1) and ((ValueKind(E.Args[0], ADepth + 1) = UsageBoolean) or (IsConst(E.Args[0]) and (E.Args[0].Value in [0, 1]))) then Exit(UsageBoolean);
          Exit(UsageInteger);
        end;
        if LookupKnown(E.Name, K) and K.StringResult then Exit(UsageString);
        if (E.Name = 'Copy') and (Length(E.Args) >= 1) and (ValueKind(E.Args[0], ADepth + 1) = UsageString) then Exit(UsageString);
        if (E.Name = 'Pointer') or (E.Name = 'PAnsiChar') or (E.Name = 'PWideChar') or (E.Name = 'GetMem') then Exit(UsagePointer);
        if E.Name = 'InterfaceCast' then Exit(UsageInterface);
        if (Length(E.Args) = 1) and (E.Name = 'Ord') and (ValueKind(E.Args[0], ADepth + 1) = UsageBoolean) then Exit(UsageBoolean);
        if (Length(E.Args) = 1) and ((E.Name = 'Byte') or (E.Name = 'Word') or (E.Name = 'Cardinal') or (E.Name = 'UInt64') or (E.Name = 'ShortInt') or (E.Name = 'SmallInt') or (E.Name = 'Integer') or (E.Name = 'Int64')) and
          (ValueKind(E.Args[0], ADepth + 1) = UsageBoolean) then Exit(UsageBoolean);
      end;
  end;
end;

procedure TUsageTypes.MarkAddress(const E: TExpr);
begin
  if E = nil then Exit;
  if E.Kind = xVar then Mark(E.Name, UsagePointer)
  else if (E.Kind = xBin) and ((E.Name = '+') or (E.Name = '-')) then
  begin
    if (E.A.Kind = xVar) or (E.A.Kind = xBin) then MarkAddress(E.A);
    CollectExpr(E.B, True);
  end
  else CollectExpr(E);
end;

procedure TUsageTypes.CollectExpr(const E: TExpr; const AInteger: Boolean);
var I, K: Integer; Numeric: Boolean; N: string;
begin
  if (E = nil) or not FComplete then Exit;
  Dec(FRemaining);
  if FRemaining < 0 then begin FComplete := False; Exit; end;
  if E.Kind = xVar then
  begin
    if AInteger then Mark(E.Name, UsageInteger);
    if FArena.IsString(E.Name) then Mark(E.Name, UsageString);
    if FArena.IsInterface(E.Name) then Mark(E.Name, UsageInterface);
    Exit;
  end;
  if E.Kind = xDeref then
  begin
    N := StorageName(E);
    if N <> '' then
    begin
      if AInteger then Mark(N, UsageInteger);
    end
    else MarkAddress(E.A);
    Exit;
  end;
  if E.Kind = xAddr then Exit;
  if E.Kind = xCall then
  begin
    if E.A <> nil then MarkAddress(E.A);
    for I := 0 to High(E.Args) do CollectExpr(E.Args[I]);
    Exit;
  end;
  Numeric := AInteger;
  if (E.Kind = xUn) and (ValueKind(E, 0) = UsageInteger) then Numeric := True;
  if E.Kind = xBin then
  begin
    K := ValueKind(E, 0);
    if (K = UsagePointer) or ((E.Name = '+') and (E.A.Kind = xVar) and ((Kinds(E.A.Name) and UsagePointer) <> 0)) then
    begin
      MarkAddress(E.A); CollectExpr(E.B, True); Exit;
    end;
    if K = UsageString then begin CollectExpr(E.A); CollectExpr(E.B); Exit; end;
    if (E.Name = '*') or (E.Name = 'div') or (E.Name = 'mod') or (E.Name = 'shl') or (E.Name = 'shr') or (E.Name = 'sar') then Numeric := True
    else if (E.Name = '+') or (E.Name = '-') then Numeric := True
    else if ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and (K <> UsageBoolean) then Numeric := True;
  end;
  CollectExpr(E.A, Numeric);
  CollectExpr(E.B, Numeric);
  for I := 0 to High(E.Args) do CollectExpr(E.Args[I], Numeric);
end;

procedure TUsageTypes.CollectBody(const ABody: TStmts);
var I, K: Integer; S: TStmt; N: string;
begin
  for I := 0 to High(ABody) do
  begin
    if not FComplete then Exit;
    S := ABody[I];
    if S.Kind = sAsm then begin FComplete := False; Exit; end;
    N := StorageName(S.Target);
    if (S.Kind = sAssign) and (N <> '') then
    begin
      K := AssignmentKind(S.Value);
      Mark(N, K);
      if (S.Value <> nil) and (S.Value.Kind = xVar) then
      begin
        K := EffectiveKind(Kinds(N));
        if K in [UsagePointer, UsageString, UsageInterface] then Mark(S.Value.Name, K);
      end;
    end;
    if (S.Kind = sFor) and (S.Target <> nil) and (S.Target.Kind = xVar) then Mark(S.Target.Name, UsageInteger);
    if (S.Kind = sExit) and (S.Value <> nil) then Mark('Result', AssignmentKind(S.Value));
    CollectExpr(S.Target);
    CollectExpr(S.Value);
    CollectExpr(S.Limit);
    CollectBody(S.Body);
    CollectBody(S.Other);
  end;
end;

procedure TUsageTypes.ValidateDefinitions(const ABody: TStmts);
var I: Integer; S: TStmt; N: string;
begin
  for I := 0 to High(ABody) do
  begin
    if not FComplete then Exit;
    Dec(FRemaining);
    if FRemaining < 0 then begin FComplete := False; Exit; end;
    S := ABody[I];
    N := StorageName(S.Target);
    if (S.Kind = sAssign) and (N <> '') and (S.Value <> nil) and (AssignmentKind(S.Value) = 0) then Mark(N, UsageUnknown);
    if (S.Kind = sExit) and (S.Value <> nil) and (AssignmentKind(S.Value) = 0) then Mark('Result', UsageUnknown);
    ValidateDefinitions(S.Body);
    ValidateDefinitions(S.Other);
  end;
end;

constructor TUsageTypes.Create(const ALifter: TLifter; const ABody: TStmts);
var I: Integer;
begin
  inherited Create;
  FLifter := ALifter; FArena := ALifter.Arena; FComplete := True;
  FNames := TStringList.Create;
  FNames.Sorted := True;
  FNames.Duplicates := dupIgnore;
  for I := 0 to 7 do
  begin
    FChanged := False; FRemaining := 131072;
    CollectBody(ABody);
    if not FComplete or not FChanged then Break;
  end;
  if FChanged then FComplete := False;
  if not FComplete then Exit;
  FChanged := False; FRemaining := 131072;
  ValidateDefinitions(ABody);
  if FChanged then
    for I := 0 to 7 do
    begin
      FChanged := False; FRemaining := 131072;
      CollectBody(ABody);
      if not FComplete or not FChanged then Break;
    end;
  if FChanged then FComplete := False;
end;

destructor TUsageTypes.Destroy;
begin
  FNames.Free;
  inherited;
end;

function TUsageTypes.TypeName(const AName: string): string;
var K, W, P: Integer;
begin
  Result := '';
  if not FComplete then Exit;
  K := EffectiveKind(Kinds(AName));
  W := FLifter.StorageBits(AName);
  if FLifter.Cfg.Is64 then P := 64 else P := 32;
  if K = UsageBoolean then
  begin
    if not (W in [16, 32, 64]) then Result := 'Boolean';
  end
  else if (W = 0) or (W = P) then
    case K of
      UsageString: Result := 'string';
      UsageInterface: Result := 'IInterface';
      UsagePointer: Result := 'Pointer';
    end;
end;

function TUsageTypes.BooleanValue(const E: TExpr): TExpr;
var N: string;
begin
  Result := E;
  if E = nil then Exit;
  if IsConst(E) and (E.Value in [0, 1]) then
  begin
    if E.Value = 0 then Exit(FArena.Text_('False')) else Exit(FArena.Text_('True'));
  end;
  N := StorageName(E);
  if (N <> '') and (ValueKind(E, 0) = UsageBoolean) then
  begin
    if TypeName(N) = 'Boolean' then
      if E.Kind = xVar then Exit(E) else Exit(FArena.Var_(N));
    Exit(FArena.Bin('<>', E, FArena.Const_(0, 32)));
  end;
  if (E.Kind = xCall) and (E.A = nil) and (Length(E.Args) = 1) and
    ((E.Name = 'Ord') or (E.Name = 'Byte') or (E.Name = 'Word') or (E.Name = 'Cardinal') or (E.Name = 'UInt64') or
     (E.Name = 'ShortInt') or (E.Name = 'SmallInt') or (E.Name = 'Integer') or (E.Name = 'Int64')) and
    (ValueKind(E.Args[0], 0) = UsageBoolean) then Exit(BooleanValue(E.Args[0]));
  if (E.Kind = xBin) and (E.Name = 'and') and IsConst(E.B) and ((E.B.Value and 1) <> 0) and (ValueKind(E.A, 0) = UsageBoolean) then Exit(BooleanValue(E.A));
  if (E.Kind = xBin) and ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and
    (ValueKind(E.A, 0) = UsageBoolean) and (ValueKind(E.B, 0) = UsageBoolean) then
    if E.A.SideEffect or E.B.SideEffect then Result := FArena.Cast('Boolean', E)
    else Result := FArena.Bin(E.Name, BooleanValue(E.A), BooleanValue(E.B));
end;

function TUsageTypes.ConditionValue(const E: TExpr; const ADepth: Integer): TExpr;
var L, R, B: TExpr; V, P0, P1: Boolean; C: Int64;

  function Compare(const X, Y: Int64): Boolean;
  begin
    if E.Name = '=' then Exit(X = Y);
    if E.Name = '<>' then Exit(X <> Y);
    if E.Name = '<' then Exit(X < Y);
    if E.Name = '<=' then Exit(X <= Y);
    if E.Name = '>' then Exit(X > Y);
    Result := X >= Y;
  end;

begin
  Result := E;
  if (E = nil) or (ADepth > 48) or not FComplete then Exit;
  if (E.Kind = xUn) and (E.Name = 'not') and IsBooleanExpr(E.A) then
  begin
    L := ConditionValue(E.A, ADepth + 1);
    if L <> E.A then Result := FArena.Un('not', L);
    Exit;
  end;
  if E.Kind <> xBin then Exit;
  if ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and IsBooleanExpr(E) then
  begin
    L := ConditionValue(E.A, ADepth + 1); R := ConditionValue(E.B, ADepth + 1);
    if (L <> E.A) or (R <> E.B) then Result := FArena.Bin(E.Name, L, R);
    Exit;
  end;
  if not ((E.Name = '=') or (E.Name = '<>') or (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=')) then Exit;
  B := nil; V := False; C := 0;
  if IsConst(E.B) and (E.B.Value in [0, 1]) and (ValueKind(E.A, 0) = UsageBoolean) then begin B := E.A; C := E.B.Value; end
  else if IsConst(E.A) and (E.A.Value in [0, 1]) and (ValueKind(E.B, 0) = UsageBoolean) then begin B := E.B; C := E.A.Value; V := True; end;
  if B = nil then Exit;
  if V then begin P0 := Compare(C, 0); P1 := Compare(C, 1); end
  else begin P0 := Compare(0, C); P1 := Compare(1, C); end;
  if P0 = P1 then
  begin
    if B.Volatile or B.SideEffect then Exit;
    if P0 then Result := FArena.Text_('True') else Result := FArena.Text_('False');
  end
  else if P1 then Result := BooleanValue(B)
  else Result := FArena.Un('not', BooleanValue(B));
end;

procedure TUsageTypes.Normalize(const ABody: TStmts);
var I: Integer; S: TStmt; T, N: string; LZero: Boolean;
begin
  for I := 0 to High(ABody) do
  begin
    S := ABody[I];
    if S.Kind in [sIf, sWhile, sRepeat] then S.Value := ConditionValue(NormalizeCondition(FArena, S.Value), 0);
    N := StorageName(S.Target);
    if (S.Kind = sAssign) and (N <> '') then
    begin
      T := TypeName(N);
      if T = 'Boolean' then
      begin
        S.Target := FArena.Var_(N);
        S.Value := BooleanValue(S.Value);
      end;
      LZero := IsConst(S.Value) and (S.Value.Value = 0);
      if LZero and ((T = 'string') or (T = 'IInterface')) then
      begin
        S.Kind := sCall;
        S.Value := FArena.Call('Initialize', [S.Target]);
        S.Target := nil;
      end
      else if LZero and (T = 'Pointer') then S.Value := FArena.Text_('nil');
    end;
    if S.Kind = sExit then
    begin
      T := TypeName('Result');
      if T = 'Boolean' then S.Value := BooleanValue(S.Value)
      else if IsConst(S.Value) and (S.Value.Value = 0) then
        if T = 'string' then S.Value := FArena.Text_('''''')
        else if (T = 'Pointer') or (T = 'IInterface') then S.Value := FArena.Text_('nil');
    end;
    Normalize(S.Body);
    Normalize(S.Other);
  end;
end;

function DefaultPrintOptions: TPrintOptions;
begin
  Result.Name := '';
  Result.ShowAddresses := False;
  Result.Readable := False;
end;

function IfThenText(const ACondition: Boolean; const A, B: string): string;
begin
  if ACondition then
    Result := A
  else
    Result := B;
end;

function Spaces(const ACount: Integer): string;
begin
  Result := StringOfChar(' ', ACount * 2);
end;

function LabelName(const AStmt: TStmt): string;
begin
  Result := 'L_' + IntToHex(AStmt.Address, 8);
end;

// the number inside var_xx / arg_xx for sorting
function SlotNumber(const AName: string): Integer;
begin
  Result := StrToIntDef('$' + Copy(AName, 5, MaxInt), 0);
end;

procedure Emit(const AOut: TStringList; const AIndent: Integer; const AText: string);
begin
  AOut.Add(Spaces(AIndent) + AText);
end;

procedure PrintList(const AOut: TStringList; const AStmts: TStmts; const AIndent: Integer; const AOptions: TPrintOptions; const AFormatter: TDerefFormatter = nil; const ACardinalReturn: Boolean = False; const ASimplify: Boolean = False); forward;

procedure PrintBlockBody(const AOut: TStringList; const AStmts: TStmts; const AIndent: Integer; const AOptions: TPrintOptions; const AFormatter: TDerefFormatter; const ACardinalReturn, ASimplify: Boolean);
begin
  PrintList(AOut, AStmts, AIndent, AOptions, AFormatter, ACardinalReturn, ASimplify);
end;

// removes what is only noise: a trailing continue in a loop
function TrimTail(const AStmts: TStmts; const AInLoop: Boolean): TStmts;
var
  LCount: Integer;
begin
  Result := AStmts;
  LCount := Length(Result);
  while (LCount > 0) and AInLoop and (Result[LCount - 1].Kind = sContinue) do
    Dec(LCount);
  SetLength(Result, LCount);
end;

// the address of the statement and of the statements that were folded into it (at most six of them are named)
function AddrNote(const AStmt: TStmt; const AOptions: TPrintOptions): string;
var
  I: Integer;
begin
  Result := '';
  if not AOptions.ShowAddresses or ((AStmt.Address = 0) and (Length(AStmt.Origins) = 0)) then
    Exit;
  Result := '  // ' + IntToHex(AStmt.Address, 8);
  for I := 0 to High(AStmt.Origins) do
  begin
    if I >= 6 then
    begin
      Result := Result + ' ... (' + IntToStr(Length(AStmt.Origins)) + ' folded)';
      Break;
    end;
    Result := Result + ' + ' + IntToHex(AStmt.Origins[I], 8);
  end;
end;

function IsNarrowRegister(const AName: string): Boolean; forward;

function ReturnExprText(const AExpr: TExpr; const AFormatter: TDerefFormatter; const ACardinalReturn, ASimplify: Boolean): string;
begin
  Result := ExprText(AExpr, AFormatter, ASimplify);
  // readable text: a 32 bit variable returned from a Cardinal function needs no cast (the same bits)
  if GReadableCasts and (AExpr.Kind = xVar) and (not GReadableWide or IsNarrowRegister(AExpr.Name)) then
    Exit;
  if ACardinalReturn and not (((AExpr.Kind = xCall) and (AExpr.A = nil) and (Length(AExpr.Args) = 1) and SameText(AExpr.Name, 'Cardinal')) or
    ((AExpr.Kind = xBin) and (AExpr.Name = 'and') and IsConst(AExpr.B) and (AExpr.B.Value = $FFFFFFFF))) then
    Result := 'Cardinal(' + Result + ')';
end;

procedure PrintIf(const AOut: TStringList; AStmt: TStmt; const AIndent: Integer; const AOptions: TPrintOptions; const AFormatter: TDerefFormatter; const ACardinalReturn, ASimplify: Boolean);
var LPrefix: string;
begin
  LPrefix := 'if ';
  while AStmt <> nil do
  begin
    Emit(AOut, AIndent, LPrefix + ExprText(AStmt.Value, AFormatter, ASimplify) + ' then' + AddrNote(AStmt, AOptions));
    Emit(AOut, AIndent, 'begin');
    PrintBlockBody(AOut, AStmt.Body, AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
    if (Length(AStmt.Other) = 1) and (AStmt.Other[0].Kind = sIf) then
    begin
      Emit(AOut, AIndent, 'end');
      LPrefix := 'else if ';
      AStmt := AStmt.Other[0];
      Continue;
    end;
    if Length(AStmt.Other) > 0 then
    begin
      Emit(AOut, AIndent, 'end');
      Emit(AOut, AIndent, 'else');
      Emit(AOut, AIndent, 'begin');
      PrintBlockBody(AOut, AStmt.Other, AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
    end;
    Emit(AOut, AIndent, 'end;');
    Break;
  end;
end;

procedure PrintList(const AOut: TStringList; const AStmts: TStmts; const AIndent: Integer; const AOptions: TPrintOptions; const AFormatter: TDerefFormatter; const ACardinalReturn, ASimplify: Boolean);
var
  I, J: Integer;
  S: TStmt;
begin
  for I := 0 to High(AStmts) do
  begin
    S := AStmts[I];
    case S.Kind of
      sAssign:
        if ACardinalReturn and (S.Target.Kind = xVar) and SameText(S.Target.Name, 'Result') then
          Emit(AOut, AIndent, 'Result := ' + ReturnExprText(S.Value, AFormatter, True, ASimplify) + ';' + AddrNote(S, AOptions))
        else if (S.Target.Kind = xVar) and (S.Value.Kind = xBin) and (S.Value.Name = '+') and IsConst(S.Value.B) and SameExpr(S.Value.A, S.Target) and
          (S.Value.B.Value <> 0) and (S.Value.B.Value > -1000) and (S.Value.B.Value < 1000) then
        begin
          // x := x + 1 is Inc(x), x := x - 1 is Dec(x)
          if S.Value.B.Value = 1 then
            Emit(AOut, AIndent, 'Inc(' + S.Target.Name + ');' + AddrNote(S, AOptions))
          else if S.Value.B.Value = -1 then
            Emit(AOut, AIndent, 'Dec(' + S.Target.Name + ');' + AddrNote(S, AOptions))
          else if S.Value.B.Value > 0 then
            Emit(AOut, AIndent, 'Inc(' + S.Target.Name + ', ' + IntToStr(S.Value.B.Value) + ');' + AddrNote(S, AOptions))
          else
            Emit(AOut, AIndent, 'Dec(' + S.Target.Name + ', ' + IntToStr(-S.Value.B.Value) + ');' + AddrNote(S, AOptions));
        end
        else if GReadableCasts and (S.Target.Kind = xDeref) and (S.Value.Kind = xCall) and (S.Value.A = nil) and (S.Value.Name = 'Cardinal') and (Length(S.Value.Args) = 1) and
          (Copy(ExprText(S.Target, AFormatter, ASimplify), 1, 9) = 'PInteger(') then
          // readable text: a 32 bit store of a Cardinal(...) needs no cast
          Emit(AOut, AIndent, ExprText(S.Target, AFormatter, ASimplify) + ' := ' + ExprText(S.Value.Args[0], AFormatter, ASimplify) + ';' + AddrNote(S, AOptions))
        else
          Emit(AOut, AIndent, ExprText(S.Target, AFormatter, ASimplify) + ' := ' + ExprText(S.Value, AFormatter, ASimplify) + ';' + AddrNote(S, AOptions));
      sCall: Emit(AOut, AIndent, ExprText(S.Value, AFormatter, ASimplify) + ';' + AddrNote(S, AOptions));
      sAsm, sComment: Emit(AOut, AIndent, '{ ' + S.Text + ' }');
      sLabel:
        if S.Used then
          AOut.Add(LabelName(S) + ':');
      sGoto: Emit(AOut, AIndent, 'goto L_' + IntToHex(S.Address, 8) + ';');
      sCase:
        begin
          if S.Text = 'jump-table' then
            Emit(AOut, AIndent, 'case ' + ExprText(S.Value, AFormatter, ASimplify) + ' of   { jump-table indices }')
          else Emit(AOut, AIndent, 'case ' + ExprText(S.Value, AFormatter, ASimplify) + ' of');
          for J := 0 to High(S.Body) do
            if S.Body[J].Kind = sGoto then
              Emit(AOut, AIndent + 1, S.Body[J].Text + ': goto L_' + IntToHex(S.Body[J].Address, 8) + ';')
            else
            begin
              // an arm that is written out
              Emit(AOut, AIndent + 1, S.Body[J].Text + ':');
              Emit(AOut, AIndent + 1, 'begin');
              PrintBlockBody(AOut, S.Body[J].Body, AIndent + 2, AOptions, AFormatter, ACardinalReturn, ASimplify);
              Emit(AOut, AIndent + 1, 'end;');
            end;
          if Length(S.Other) > 0 then
          begin
            Emit(AOut, AIndent, 'else');
            Emit(AOut, AIndent + 1, 'begin');
            PrintBlockBody(AOut, S.Other, AIndent + 2, AOptions, AFormatter, ACardinalReturn, ASimplify);
            Emit(AOut, AIndent + 1, 'end;');
          end;
          Emit(AOut, AIndent, 'end;');
        end;
      sBreak: Emit(AOut, AIndent, 'Break;');
      sContinue: Emit(AOut, AIndent, 'Continue;');
      sExit:
        begin
          if S.Value <> nil then
            Emit(AOut, AIndent, 'Result := ' + ReturnExprText(S.Value, AFormatter, ACardinalReturn, ASimplify) + ';');
          Emit(AOut, AIndent, 'Exit;');
        end;
      sIf: PrintIf(AOut, S, AIndent, AOptions, AFormatter, ACardinalReturn, ASimplify);
      sWhile:
        begin
          Emit(AOut, AIndent, 'while ' + ExprText(S.Value, AFormatter, ASimplify) + ' do');
          Emit(AOut, AIndent, 'begin');
          PrintBlockBody(AOut, TrimTail(S.Body, True), AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, 'end;');
        end;
      sFor:
        begin
          if AOptions.ShowAddresses and (Length(S.Origins) > 0) then
            Emit(AOut, AIndent, '// the for loop was folded from ' + IntToStr(Length(S.Origins) + 1) + ' statements: ' + AddrNote(S, AOptions));
          Emit(AOut, AIndent, 'for ' + ExprText(S.Target, AFormatter, ASimplify) + ' := ' + ExprText(S.Value, AFormatter, ASimplify) + ' ' + IfThenText(S.Descending, 'downto', 'to') + ' ' + ExprText(S.Limit, AFormatter, ASimplify) + ' do');
          Emit(AOut, AIndent, 'begin');
          PrintBlockBody(AOut, TrimTail(S.Body, True), AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, 'end;');
        end;
      sForIn:
        begin
          Emit(AOut, AIndent, 'for ' + ExprText(S.Target, AFormatter, ASimplify) + ' in ' + ExprText(S.Value, AFormatter, ASimplify) + ' do');
          Emit(AOut, AIndent, 'begin');
          PrintBlockBody(AOut, TrimTail(S.Body, True), AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, 'end;');
        end;
      sRepeat:
        begin
          Emit(AOut, AIndent, 'repeat');
          PrintBlockBody(AOut, TrimTail(S.Body, True), AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, 'until ' + ExprText(S.Value, AFormatter, ASimplify) + ';');
        end;
      sTry:
        begin
          Emit(AOut, AIndent, 'try');
          PrintBlockBody(AOut, S.Body, AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, S.TryKind);
          PrintBlockBody(AOut, S.Other, AIndent + 1, AOptions, AFormatter, ACardinalReturn, ASimplify);
          Emit(AOut, AIndent, 'end;');
        end;
    else
      Emit(AOut, AIndent, '{ ? }');
    end;
  end;
end;

function PrintStatements(const AStmts: TStmts; const AIndent: Integer): string;
var
  LOut: TStringList;
begin
  LOut := TStringList.Create;
  try
    PrintList(LOut, AStmts, AIndent, DefaultPrintOptions);
    Result := LOut.Text;
  finally
    LOut.Free;
  end;
end;

// the labels that a goto names, once each
procedure CollectLabels(const AStmts: TStmts; const AList: TStringList);
var
  I: Integer;
begin
  for I := 0 to High(AStmts) do
  begin
    if (AStmts[I].Kind = sLabel) and AStmts[I].Used then
      AList.Add('L_' + IntToHex(AStmts[I].Address, 8));
    CollectLabels(AStmts[I].Body, AList);
    CollectLabels(AStmts[I].Other, AList);
  end;
end;

procedure NamesOfExpr(const AExpr: TExpr; const AList: TStringList);
var
  I: Integer;
begin
  if AExpr = nil then
    Exit;
  if AExpr.Kind = xVar then
    AList.Add(AExpr.Name);
  NamesOfExpr(AExpr.A, AList);
  NamesOfExpr(AExpr.B, AList);
  for I := 0 to High(AExpr.Args) do
    NamesOfExpr(AExpr.Args[I], AList);
end;

// the names of the variables that the statements use
procedure CollectNames(const AStmts: TStmts; const AList: TStringList);
var
  I: Integer;
begin
  for I := 0 to High(AStmts) do
  begin
    NamesOfExpr(AStmts[I].Target, AList);
    NamesOfExpr(AStmts[I].Value, AList);
    NamesOfExpr(AStmts[I].Limit, AList);
    CollectNames(AStmts[I].Body, AList);
    CollectNames(AStmts[I].Other, AList);
  end;
end;

function CopyStatements(const AArena: TPseudoArena; const AStmts: TStmts): TStmts;
var I: Integer; S, D: TStmt;
begin
  Result := nil;
  SetLength(Result, Length(AStmts));
  for I := 0 to High(AStmts) do
  begin
    S := AStmts[I]; D := AArena.Stmt(S.Kind, S.Address); Result[I] := D;
    D.Target := S.Target; D.Value := S.Value; D.Text := S.Text;
    D.LabelNo := S.LabelNo; D.Used := S.Used; D.Origins := Copy(S.Origins, 0, Length(S.Origins));
    D.TryKind := S.TryKind; D.Limit := S.Limit; D.Descending := S.Descending;
    D.Body := CopyStatements(AArena, S.Body); D.Other := CopyStatements(AArena, S.Other);
  end;
end;

// the top level: a trailing Exit that has no value is the end of the routine
function TrimExit(const AArena: TPseudoArena; const AStmts: TStmts): TStmts;
var
  LCount: Integer;
  LAssign: TStmt;
begin
  Result := AStmts;
  LCount := Length(Result);
  if (LCount > 0) and (Result[LCount - 1].Kind = sExit) then
  begin
    if Result[LCount - 1].Value = nil then
      SetLength(Result, LCount - 1)
    else
    begin
      // the last statement: Result := x is enough
      LAssign := AArena.Assign(AArena.Var_('Result'), Result[LCount - 1].Value, Result[LCount - 1].Address);
      Result := Copy(Result, 0, LCount);
      Result[LCount - 1] := LAssign;
    end;
  end;
end;

// a register that holds 32 bit or less in 64 bit code: eax, ecx, r8d, r9w ...
function IsNarrowRegister(const AName: string): Boolean;
begin
  Result := False;
  if (Length(AName) = 3) and (AName[1] = 'e') then
    Exit(True);
  if (Length(AName) >= 3) and (AName[1] = 'r') and CharInSet(AName[2], ['0'..'9']) and CharInSet(AName[Length(AName)], ['d', 'w', 'b']) then
    Exit(True);
end;

procedure ApplyCountedLoops(const ALifter: TLifter; const G: TScalarFlow; var ABody: TStmts);
var
  I, J, B, R, Bits, Budget, DefBlock, DefInsn, DefReg: Integer;
  S, Tail, LoopStmt, FinalStmt: TStmt;
  Body, Output: TStmts;
  Info: TFlowInduction;
  Limit, LastValue, InitialValue: UInt64;
  High8, Safe: Boolean;
  CompareOp: string;
  StepMatches: Boolean;
  Left, BoundExpr, ValueExpr: TExpr;

  function Pure(const E: TExpr; const Depth: Integer): Boolean;
  begin
    Result := True;
    if E = nil then Exit;
    Dec(Budget);
    if (Depth > 128) or (Budget < 0) or E.SideEffect or E.Volatile or not (E.Kind in [xVar, xConst, xBin, xUn]) then Exit(False);
    Result := Pure(E.A, Depth + 1) and Pure(E.B, Depth + 1);
  end;

  procedure Append(const AStmt: TStmt);
  begin
    SetLength(Output, Length(Output) + 1);
    Output[High(Output)] := AStmt;
  end;

begin
  if Length(ABody) > 4096 then Exit;
  Output := nil;
  for I := 0 to High(ABody) do
  begin
    S := ABody[I];
    if not (S.Kind in [sRepeat, sWhile]) or (S.Value = nil) then begin Append(S); Continue; end;
    Body := TrimTail(S.Body, True);
    if Length(Body) = 0 then begin Append(S); Continue; end;
    Tail := Body[High(Body)];
    if (Tail.Kind <> sAssign) or (Tail.Target = nil) or (Tail.Target.Kind <> xVar) or
      not RegFromName(Tail.Target.Name, R, Bits, High8) or High8 or (Tail.Value = nil) or (Tail.Value.Kind <> xBin) or
      not SameExpr(Tail.Target, Tail.Value.A) or not IsConst(Tail.Value.B) then begin Append(S); Continue; end;
    B := ALifter.Cfg.BlockAt(S.Address);
    if not G.LoopInduction(B, R, Info) or (Info.PreTest <> (S.Kind = sWhile)) or (Info.Bits <> Bits) or
      not (Info.TripCountKnown or Info.TripCountIsBound) or (Info.Step <> 1) then begin Append(S); Continue; end;
    if Info.PreTest and ((ALifter.Cfg.Blocks[B].Last - ALifter.Cfg.Blocks[B].First <> 1) or
      (S.Address <> ALifter.Cfg.Blocks[B].Start)) then begin Append(S); Continue; end;
    if Info.PreTest and (Bits = 32) and ((G.ValueOf(Info.InitialNode, InitialValue) <> fvConstant) or
      (InitialValue <> Info.Initial)) then begin Append(S); Continue; end;
    if Info.Descending then StepMatches := ((Tail.Value.Name = '+') and (Tail.Value.B.Value = -1)) or ((Tail.Value.Name = '-') and (Tail.Value.B.Value = 1))
    else StepMatches := (Tail.Value.Name = '+') and (Tail.Value.B.Value = 1);
    if not StepMatches or not G.DefinitionLocation(Info.UpdateNode, DefBlock, DefInsn, DefReg) or
      (DefInsn < 0) or (DefReg <> R) or ((Tail.Address <> 0) and (ALifter.Cfg.Insns[DefInsn].Address <> Tail.Address)) then begin Append(S); Continue; end;
    if (Info.Condition = 'b') or (Info.Condition = 'l') then CompareOp := '>='
    else if (Info.Condition = 'be') or (Info.Condition = 'le') then CompareOp := '>'
    else if (Info.Condition = 'a') or (Info.Condition = 'g') then CompareOp := '<='
    else if (Info.Condition = 'ae') or (Info.Condition = 'ge') then CompareOp := '<'
    else if Info.Condition = 'ne' then CompareOp := '='
    else if Info.Condition = 'e' then CompareOp := '<>'
    else begin Append(S); Continue; end;
    if Info.PreTest then
    begin
      if CompareOp = '>=' then CompareOp := '<' else if CompareOp = '>' then CompareOp := '<='
      else if CompareOp = '<=' then CompareOp := '>' else if CompareOp = '<' then CompareOp := '>='
      else if CompareOp = '=' then CompareOp := '<>' else CompareOp := '=';
      if ((S.Value.Bits <> Bits) and not ((Bits = 32) and (S.Value.Bits = 0) and S.Value.Unsigned)) or ((Info.Condition <> 'e') and (Info.Condition <> 'ne') and
        (S.Value.Unsigned <> ((Info.Condition = 'b') or (Info.Condition = 'be') or (Info.Condition = 'a') or (Info.Condition = 'ae')))) then begin Append(S); Continue; end;
    end;
    if (S.Value.Kind <> xBin) or (S.Value.Name <> CompareOp) or (S.Value.B = nil) then begin Append(S); Continue; end;
    Left := S.Value.A;
    if (Bits = 32) and (Left <> nil) and (Left.Kind = xBin) and (Left.Name = 'and') and IsConst(Left.B) and (Left.B.Value = $FFFFFFFF) then Left := Left.A;
    if not SameExpr(Left, Tail.Target) then begin Append(S); Continue; end;
    Budget := 200000;
    Safe := Pure(S.Value, 0) and ExprHasVar(S.Value, Tail.Target.Name);
    for J := 0 to High(Body) - 1 do
      if (Body[J].Kind <> sAssign) or (Body[J].Target = nil) or (Body[J].Target.Kind <> xVar) or
        (Body[J].Target.Name = Tail.Target.Name) or not Pure(Body[J].Target, 0) or not Pure(Body[J].Value, 0) then
      begin
        Safe := False;
        Break;
      end;
    if not Safe then begin Append(S); Continue; end;
    if Info.TripCountIsBound then
    begin
      BoundExpr := S.Value.B;
      if (Bits = 32) and (BoundExpr.Kind = xBin) and (BoundExpr.Name = 'and') and IsConst(BoundExpr.B) and (BoundExpr.B.Value = $FFFFFFFF) then BoundExpr := BoundExpr.A;
      if (Length(Body) <> 1) or (BoundExpr = nil) or (BoundExpr.Kind <> xVar) or
        (ALifter.Params.IndexOf(BoundExpr.Name) < 0) then begin Append(S); Continue; end;
      if Bits = 32 then ValueExpr := ALifter.Arena.Call('Integer', [BoundExpr])
      else ValueExpr := ALifter.Arena.Call('Int64', [BoundExpr]);
      ValueExpr.Bits := Bits;
      ValueExpr.SideEffect := False;
      ValueExpr.Volatile := False;
      FinalStmt := ALifter.Arena.Assign(Tail.Target, ValueExpr, S.Address);
      MergeOrigins(FinalStmt, S);
      MergeOrigins(FinalStmt, Tail);
      Append(FinalStmt);
      Continue;
    end;
    if not IsConst(S.Value.B) then begin Append(S); Continue; end;
    if Bits = 32 then Limit := UInt64(High(Integer)) else Limit := UInt64(High(Int64));
    if (Info.Initial > Limit) or (Info.FinalValue > Limit) or (Info.Bound > Limit) or (S.Value.B.Value <> Int64(Info.Bound)) then begin Append(S); Continue; end;
    if Info.PreTest and (Info.TripCount = 0) then
    begin
      FinalStmt := ALifter.Arena.Assign(Tail.Target, ALifter.Arena.Const_(Int64(Info.Initial), Bits), S.Address);
      MergeOrigins(FinalStmt, S);
      MergeOrigins(FinalStmt, Tail);
      Append(FinalStmt);
      Continue;
    end;
    if Info.Descending then LastValue := Info.FinalValue + 1 else LastValue := Info.FinalValue - 1;
    if (LastValue > Limit) or ((not Info.Descending) and (Info.Initial > LastValue)) or (Info.Descending and (Info.Initial < LastValue)) then begin Append(S); Continue; end;
    LoopStmt := ALifter.Arena.Stmt(sFor, S.Address);
    LoopStmt.Target := Tail.Target;
    LoopStmt.Value := ALifter.Arena.Const_(Int64(Info.Initial), Bits);
    LoopStmt.Limit := ALifter.Arena.Const_(Int64(LastValue), Bits);
    LoopStmt.Descending := Info.Descending;
    LoopStmt.Body := Copy(Body, 0, High(Body));
    MergeOrigins(LoopStmt, S);
    MergeOrigins(LoopStmt, Tail);
    FinalStmt := ALifter.Arena.Assign(Tail.Target, ALifter.Arena.Const_(Int64(Info.FinalValue), Bits), ALifter.Cfg.Insns[DefInsn].Address);
    MergeOrigins(FinalStmt, Tail);
    Append(LoopStmt);
    Append(FinalStmt);
  end;
  ABody := Output;
end;

procedure TypedStorage(const ALifter: TLifter; var ABody: TStmts; out AReturn: Boolean; out AParams: Cardinal);
const Regs: array[0..3] of Integer = (RegEcx, RegEdx, 8, 9);
var G: TScalarFlow; I, K, Budget: Integer; Param: string; Found: Boolean;

  function IsParam(const E: TExpr): Boolean;
  begin
    Result := (E <> nil) and (E.Kind = xVar) and (E.Name = Param);
  end;

  function SafeExpr(const E: TExpr; const Depth: Integer): Boolean;
  var J: Integer;
  begin
    Result := True;
    if E = nil then Exit;
    Dec(Budget);
    if (Budget < 0) or (Depth > 128) or (E.Kind = xText) or IsParam(E) then Exit(False);
    if (E.Kind = xBin) and (E.Name = 'and') and IsParam(E.A) and IsConst(E.B) and
      ((E.B.Value = $FF) or (E.B.Value = $FFFF) or (E.B.Value = $FFFFFFFF)) then
    begin
      Found := True;
      Exit;
    end;
    if not SafeExpr(E.A, Depth + 1) or not SafeExpr(E.B, Depth + 1) then Exit(False);
    for J := 0 to High(E.Args) do
      if not SafeExpr(E.Args[J], Depth + 1) then Exit(False);
  end;

  function SafeBody(const Body: TStmts; const Depth: Integer): Boolean;
  var S: TStmt;
  begin
    Result := False;
    if Depth > 128 then Exit;
    for S in Body do
    begin
      Dec(Budget);
      if (Budget < 0) or (S.Kind = sAsm) or not SafeExpr(S.Target, 0) or not SafeExpr(S.Value, 0) or not SafeExpr(S.Limit, 0) or
        not SafeBody(S.Body, Depth + 1) or not SafeBody(S.Other, Depth + 1) then Exit;
    end;
    Result := True;
  end;

begin
  AReturn := False; AParams := 0;
  if not ALifter.Cfg.Is64 or ALifter.FloatResult then Exit;
  for I := 0 to High(ALifter.Cfg.Order) do
    if ALifter.Cfg.Blocks[ALifter.Cfg.Order[I]].Kind = bkRet then
    begin
      K := ALifter.Cfg.Blocks[ALifter.Cfg.Order[I]].Last;
      if ALifter.Cfg.Role[K] <> irNormal then Exit;
    end;
  G := TScalarFlow.Create(ALifter.Cfg, False);
  try
    if not G.AllScalar then Exit;
    AReturn := ALifter.Cfg.ReturnsValue and not ALifter.Cfg.LowReturn and G.ReturnRegisterZeroUpper32;
    for I := 0 to High(Regs) do
    begin
      Param := 'p' + IntToStr(I + 1);
      if (ALifter.Params.IndexOf(Param) < 0) or not G.InputRegisterLow32Only(Regs[I]) then Continue;
      Budget := 200000; Found := False;
      if SafeBody(ABody, 0) and Found then AParams := AParams or (Cardinal(1) shl I);
    end;
    ApplyCountedLoops(ALifter, G, ABody);
  finally G.Free; end;
end;

function PrintRoutine(const ALifter: TLifter; const ABody: TStmts; const AOptions: TPrintOptions): string;
begin
  Result := PrintRoutine(ALifter, ABody, AOptions, False);
end;

function ParameterNumber(const AName: string): Integer;
var I: Integer;
begin
  Result := 0;
  if (Length(AName) < 2) or (AName[1] <> 'p') then Exit;
  for I := 2 to Length(AName) do if not CharInSet(AName[I], ['0'..'9']) then Exit;
  Result := StrToIntDef(Copy(AName, 2, MaxInt), 0);
  if (Result < 1) or (Result > 128) then Result := 0;
end;

procedure OrderParameters(const AParams, AUsed: TStringList; const AKeepTail: Boolean);
var I, J, A, B, First, Last: Integer; N: string;
begin
  for I := 0 to AParams.Count - 1 do if ParameterNumber(AParams[I]) = 0 then Exit;
  for I := 0 to AParams.Count - 2 do
    for J := I + 1 to AParams.Count - 1 do
      if ParameterNumber(AParams[I]) > ParameterNumber(AParams[J]) then AParams.Exchange(I, J);
  if not AKeepTail then
    while (AParams.Count > 0) and (AUsed.IndexOf(AParams[AParams.Count - 1]) < 0) do AParams.Delete(AParams.Count - 1);
  if AParams.Count < 2 then Exit;
  First := ParameterNumber(AParams[0]); Last := ParameterNumber(AParams[AParams.Count - 1]);
  I := 0;
  for A := First to Last do
  begin
    N := 'p' + IntToStr(A);
    B := AParams.IndexOf(N);
    if B < 0 then AParams.Insert(I, N)
    else if B <> I then AParams.Exchange(B, I);
    Inc(I);
  end;
end;

function PrintRoutine(const ALifter: TLifter; const ABody: TStmts; const AOptions: TPrintOptions; const ATypedReturn: Boolean): string;
var
  LOut: TStringList;
  LName, LHeader, LParams, LVars, LSlot, LWide, LArrayType, LParamType, LPreviousType, LUsageType, LReturnType: string;
  I, J, LStorage: Integer;
  LBody: TStmts;
  LLabels: TStringList;
  LLocals, LRegs, LTemps, LFloats, LTyped: TStringList;
  LReturns, LCardinalReturn: Boolean;
  LParamMask: Cardinal;
  LStackParams, LParamNames: TStringList;
  LUsedNames: TStringList;
  LViews: TRecordViews;
  LUsage: TUsageTypes;
  LFormatter: TDerefFormatter;
  LOldReadable, LOldWide: Boolean;
begin
  LOldReadable := GReadableCasts;
  LOldWide := GReadableWide;
  GReadableCasts := AOptions.Readable;
  GReadableWide := ALifter.Cfg.Is64;
  LOut := TStringList.Create;
  LLabels := TStringList.Create;
  LLocals := TStringList.Create;
  LRegs := TStringList.Create;
  LTemps := TStringList.Create;
  LFloats := TStringList.Create;
  LStackParams := TStringList.Create;
  LParamNames := TStringList.Create;
  LParamNames.Assign(ALifter.Params);
  LTyped := TStringList.Create;
  LViews := nil;
  LUsage := nil;
  LFormatter := nil;
  LUsedNames := nil;
  try
    LName := AOptions.Name;
    if LName = '' then
      LName := 'Sub_' + IntToHex(ALifter.Cfg.StartAddress, 8);
    LReturns := ALifter.Cfg.ReturnsValue or ALifter.FloatResult;
    LCardinalReturn := False; LParamMask := 0;
    LBody := TrimExit(ALifter.Arena, CopyStatements(ALifter.Arena, ABody));
    ApplyAllIdioms(ALifter.Arena, LBody);
    if ATypedReturn then
    begin
      TypedStorage(ALifter, LBody, LCardinalReturn, LParamMask);
      OptimizeScalarCopies(ALifter.Arena, LBody, ALifter.Cfg.Is64, LParamMask);
    end;
    LUsage := TUsageTypes.Create(ALifter, LBody);
    LUsage.Normalize(LBody);
    LViews := TRecordViews.Create(ALifter, LBody);
    // the parameters: in registers p1 ..., on the stack arg_xx
    LParams := '';
    // the variables, by kind (only the ones that the statements still use: inlined temporaries are gone)
    LUsedNames := TStringList.Create;
    LUsedNames.Sorted := True;
    LUsedNames.Duplicates := dupIgnore;
    CollectNames(LBody, LUsedNames);
    for I := 0 to ALifter.Vars.Count - 1 do
    begin
      LSlot := ALifter.Vars[I];
      if LUsedNames.IndexOf(LSlot) < 0 then
        Continue;
      LStorage := ALifter.StorageBits(LSlot);
      LArrayType := ALifter.ArrayType(LSlot);
      LUsageType := LUsage.TypeName(LSlot);
      if LArrayType <> '' then LTyped.Add('  ' + LSlot + ': ' + LArrayType + ';')
      else if (LUsageType <> '') and (ALifter.Params.IndexOf(LSlot) < 0) and (Copy(LSlot, 1, 4) <> 'arg_') and
        not ((Length(LSlot) > 1) and (LSlot[1] = 'p') and CharInSet(LSlot[2], ['0'..'9'])) then LTyped.Add('  ' + LSlot + ': ' + LUsageType + ';')
      else if ((Copy(LSlot, 1, 4) = 'var_') or (Copy(LSlot, 1, 4) = 'loc_')) and
        ((LStorage in [8, 16, 64]) or ((LStorage = 32) and ALifter.Cfg.Is64)) then
      begin
        case LStorage of
          8: LTyped.Add('  ' + LSlot + ': Byte;');
          16: LTyped.Add('  ' + LSlot + ': Word;');
          32: LTyped.Add('  ' + LSlot + ': Cardinal;');
          64: LTyped.Add('  ' + LSlot + ': Int64;');
        end;
      end
      else if (Length(LSlot) > 1) and (LSlot[1] = 'p') and CharInSet(LSlot[2], ['0'..'9']) then
      begin
        // a parameter that is used through its slot (x64) and not a register: it is listed once
        if LParamNames.IndexOf(LSlot) < 0 then LParamNames.Add(LSlot);
      end
      else if Copy(LSlot, 1, 4) = 'arg_' then
        LStackParams.AddObject(LSlot, TObject(NativeInt(SlotNumber(LSlot))))
      else if Copy(LSlot, 1, 4) = 'var_' then
        LLocals.AddObject(LSlot, TObject(NativeInt(SlotNumber(LSlot))))
      else if (Length(LSlot) > 1) and (LSlot[1] = 't') and CharInSet(LSlot[2], ['0'..'9']) then
        LTemps.Add(LSlot)
      else if (Length(LSlot) > 3) and (Copy(LSlot, 1, 3) = 'xmm') and CharInSet(LSlot[4], ['0'..'9']) then
        LFloats.Add(LSlot)
      else
        LRegs.Add(LSlot);
    end;
    // by position in the frame
    for I := 0 to LStackParams.Count - 2 do
      for J := I + 1 to LStackParams.Count - 1 do
        if NativeInt(LStackParams.Objects[J]) < NativeInt(LStackParams.Objects[I]) then
          LStackParams.Exchange(I, J);
    OrderParameters(LParamNames, LUsedNames, ALifter.HasParameterContract or (LStackParams.Count > 0));
    LPreviousType := '';
    for I := 0 to LParamNames.Count + LStackParams.Count - 1 do
    begin
      if I < LParamNames.Count then LSlot := LParamNames[I]
      else LSlot := LStackParams[I - LParamNames.Count];
      LParamType := IfThenText(ALifter.Cfg.Is64, 'Int64', 'Integer');
      if (Length(LSlot) = 2) and (LSlot[1] = 'p') and CharInSet(LSlot[2], ['1'..'4']) and
        ((LParamMask and (Cardinal(1) shl (Ord(LSlot[2]) - Ord('1')))) <> 0) then LParamType := 'Cardinal';
      LStorage := ALifter.StorageBits(LSlot);
      case LStorage of
        8: LParamType := 'Byte';
        16: LParamType := 'Word';
        64: LParamType := 'Int64';
      end;
      LUsageType := LUsage.TypeName(LSlot);
      if LUsageType <> '' then LParamType := LUsageType;
      if LParams <> '' then
        if LParamType = LPreviousType then LParams := LParams + ', '
        else LParams := LParams + ': ' + LPreviousType + '; ';
      LParams := LParams + LSlot;
      LPreviousType := LParamType;
    end;
    if LParams <> '' then LParams := LParams + ': ' + LPreviousType;
    for I := 0 to LLocals.Count - 2 do
      for J := I + 1 to LLocals.Count - 1 do
        if NativeInt(LLocals.Objects[J]) < NativeInt(LLocals.Objects[I]) then
          LLocals.Exchange(I, J);
    LReturnType := LUsage.TypeName('Result');
    if LReturnType = '' then LReturnType := IfThenText(LCardinalReturn, 'Cardinal', IfThenText(ALifter.Cfg.Is64, 'Int64', 'Integer'))
    else LCardinalReturn := False;
    if ALifter.FloatResult then
      LHeader := 'function ' + LName + IfThenText(LParams <> '', '(' + LParams + ')', '') + ': Double;'
    else if LReturns then
      LHeader := 'function ' + LName + IfThenText(LParams <> '', '(' + LParams + ')', '') + ': ' + LReturnType + ';'
    else
      LHeader := 'procedure ' + LName + IfThenText(LParams <> '', '(' + LParams + ')', '') + ';';
    CollectLabels(LBody, LLabels);
    LOut.Add('// ' + IntToHex(ALifter.Cfg.StartAddress, 8) + ' .. ' + IntToHex(ALifter.Cfg.EndAddress, 8) + ', ' + IfThenText(ALifter.Cfg.Is64, '64', '32') +
      ' bit: a reading of the machine code, not source. Storage widths and usage types are inferred; original source declarations are unknown.');
    if LParamMask <> 0 then LOut.Add('// Parameter storage: only low 32 bits used; original source types unknown.');
    if LCardinalReturn then LOut.Add('// Return storage: RAX upper 32 bits proven zero; original source type unknown.');
    for I := 0 to ALifter.Notes.Count - 1 do
      LOut.Add('// note: ' + ALifter.Notes[I]);
    // the instructions whose result nothing used
    if AOptions.ShowAddresses and (Length(ALifter.Arena.Dropped) > 0) then
    begin
      LVars := '';
      for I := 0 to High(ALifter.Arena.Dropped) do
        LVars := LVars + ' ' + IntToHex(ALifter.Arena.Dropped[I], 8);
      LOut.Add('// removed because nothing used the result:' + LVars);
    end;
    LOut.Add(LHeader);
    if LLabels.Count > 0 then
    begin
      LVars := '';
      for I := 0 to LLabels.Count - 1 do
        LVars := LVars + IfThenText(LVars <> '', ', ', '') + LLabels[I];
      LOut.Add('label ' + LVars + ';');
    end;
    if LViews.EmitTypes(LOut) then
    begin
      LOut.Add('  // Inferred storage views; original types and total object sizes are unknown.');
      LFormatter := LViews.Format;
    end;
    LVars := '';
    if (LLocals.Count + LRegs.Count + LTemps.Count + LFloats.Count + LTyped.Count) > 0 then
    begin
      LOut.Add('var');
      LOut.AddStrings(LTyped);
      LSlot := '';
      LWide := '';
      for I := 0 to LLocals.Count - 1 do
        if ALifter.Cfg.Is64 then
          LWide := LWide + IfThenText(LWide <> '', ', ', '') + LLocals[I]
        else
          LSlot := LSlot + IfThenText(LSlot <> '', ', ', '') + LLocals[I];
      for I := 0 to LRegs.Count - 1 do
        if ALifter.Cfg.Is64 and not IsNarrowRegister(LRegs[I]) then
          LWide := LWide + IfThenText(LWide <> '', ', ', '') + LRegs[I]
        else
          LSlot := LSlot + IfThenText(LSlot <> '', ', ', '') + LRegs[I];
      for I := 0 to LTemps.Count - 1 do
        if ALifter.Cfg.Is64 then
          LWide := LWide + IfThenText(LWide <> '', ', ', '') + LTemps[I]
        else
          LSlot := LSlot + IfThenText(LSlot <> '', ', ', '') + LTemps[I];
      if LSlot <> '' then
        LOut.Add('  ' + LSlot + ': Integer;');
      // 64 bit code: the 64 bit registers and the slots and temporaries are Int64 (32 bit registers like eax and r8d stay Integer)
      if LWide <> '' then
        LOut.Add('  ' + LWide + ': Int64;');
      LSlot := '';
      for I := 0 to LFloats.Count - 1 do
        LSlot := LSlot + IfThenText(LSlot <> '', ', ', '') + LFloats[I];
      if LSlot <> '' then
        LOut.Add('  ' + LSlot + ': Double;');
    end;
    LOut.Add('begin');
    PrintList(LOut, LBody, 1, AOptions, LFormatter, LCardinalReturn, ATypedReturn);
    LOut.Add('end;');
    Result := LOut.Text;
  finally
    GReadableCasts := LOldReadable;
    GReadableWide := LOldWide;
    LViews.Free;
    LUsage.Free;
    LUsedNames.Free;
    LTyped.Free;
    LStackParams.Free;
    LParamNames.Free;
    LFloats.Free;
    LTemps.Free;
    LRegs.Free;
    LLocals.Free;
    LLabels.Free;
    LOut.Free;
  end;
end;

end.
