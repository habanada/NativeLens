// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.EmuAdv.Numeric;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R+}{$Q-}

interface

type
  TEmuNumeric128 = array[0..15] of Byte;
  TEmuNumeric256 = array[0..31] of Byte;
  TEmuNumeric512 = array[0..63] of Byte;
  TEmuFloat80 = packed record
    Significand: UInt64;
    Exponent: Word;
  end;
  TEmuFpuState = record
    Data: array[0..7] of TEmuFloat80;
    Tags: array[0..7] of Byte;
    Top: Integer;
    Control, Status: Word;
  end;
  TEmuBmiKind = (ebNone, ebAndn, ebBlsr, ebBlsmsk, ebBlsi, ebBextr,
    ebBzhi, ebPdep, ebPext, ebMulx, ebShlx, ebSarx, ebShrx, ebRorx);

function EmuShaResult(AOp, AImm: Cardinal; const A, B, AXmm0: TEmuNumeric128): TEmuNumeric128;
function EmuBmiKind(AMap, AOp, APrefix, AExtension: Integer): TEmuBmiKind;
procedure EmuBmiValue(AKind: TEmuBmiKind; AWidth: Integer; A, B, AMul: UInt64;
  AImm: Cardinal; out AResult, AHigh: UInt64; out AFlags, AFlagMask: Cardinal);
procedure EmuFpuInit(var AState: TEmuFpuState);
procedure EmuMmxEnter(var AState: TEmuFpuState);
procedure EmuMmxEmpty(var AState: TEmuFpuState);
procedure EmuMmxSet(var AState: TEmuFpuState; AIndex: Integer; AValue: UInt64);
function EmuFpuTag(const AValue: TEmuFloat80): Byte;
function EmuFpuFinite(const AValue: TEmuFloat80): Boolean;
function EmuFpuFromInt(AValue: Int64): TEmuFloat80;
function EmuFpuToInt(const AValue: TEmuFloat80; out AInt: Int64): Boolean;
function EmuFpuLoadIEEE(AValue: UInt64; ABytes: Integer; out AResult: TEmuFloat80): Boolean;
function EmuFpuStoreIEEE(const AValue: TEmuFloat80; ABytes: Integer; out AResult: UInt64): Boolean;
function EmuFpuCompare(const A, B: TEmuFloat80): Integer;
function EmuFpuExactBinary(AOp: Integer; const A, B: TEmuFloat80; AControl: Word;
  out AResult: TEmuFloat80): Boolean;

implementation

function Rol32(A: Cardinal; N: Integer): Cardinal;
begin
  Result := (A shl N) or (A shr (32 - N));
end;

function Ror32(A: Cardinal; N: Integer): Cardinal;
begin
  Result := (A shr N) or (A shl (32 - N));
end;

function Small0(A: Cardinal): Cardinal;
begin
  Result := Ror32(A, 7) xor Ror32(A, 18) xor (A shr 3);
end;

function Small1(A: Cardinal): Cardinal;
begin
  Result := Ror32(A, 17) xor Ror32(A, 19) xor (A shr 10);
end;

function EmuShaResult(AOp, AImm: Cardinal; const A, B, AXmm0: TEmuNumeric128): TEmuNumeric128;
const K: array[0..3] of Cardinal = ($5A827999, $6ED9EBA1, $8F1BBCDC, $CA62C1D6);
var X, Y, Z, W: array[0..3] of Cardinal;
    S0, S1, S2, S3, S4, S5, S6, S7, T, U, LFn: Cardinal;
    I, J: Integer;
begin
  Move(A, X, 16); Move(B, Y, 16); Move(AXmm0, W, 16);
  Z := X;
  case AOp of
    $C8:
      begin Z := Y; Z[3] := Cardinal(UInt64(Y[3]) + Rol32(X[3], 30)); end;
    $C9:
      begin Z[3] := X[3] xor X[1]; Z[2] := X[2] xor X[0];
        Z[1] := X[1] xor Y[3]; Z[0] := X[0] xor Y[2]; end;
    $CA:
      begin
        for I := 3 downto 1 do Z[I] := Rol32(X[I] xor Y[I-1], 1);
        Z[0] := Rol32(X[0] xor Z[3], 1);
      end;
    $CB:
      begin
        S0 := Y[3]; S1 := Y[2]; S2 := X[3]; S3 := X[2];
        S4 := Y[1]; S5 := Y[0]; S6 := X[1]; S7 := X[0];
        for I := 0 to 1 do
        begin
          T := Cardinal(UInt64((S4 and S5) xor ((not S4) and S6)) +
            (Ror32(S4, 6) xor Ror32(S4, 11) xor Ror32(S4, 25)) + W[I] + S7);
          U := Cardinal(UInt64(T) + ((S0 and S1) xor (S0 and S2) xor (S1 and S2)) +
            (Ror32(S0, 2) xor Ror32(S0, 13) xor Ror32(S0, 22)));
          S7 := S6; S6 := S5; S5 := S4; S4 := Cardinal(UInt64(T) + S3);
          S3 := S2; S2 := S1; S1 := S0; S0 := U;
        end;
        Z[3] := S0; Z[2] := S1; Z[1] := S4; Z[0] := S5;
      end;
    $CC:
      begin
        for I := 0 to 2 do Z[I] := Cardinal(UInt64(X[I]) + Small0(X[I+1]));
        Z[3] := Cardinal(UInt64(X[3]) + Small0(Y[0]));
      end;
    $CD:
      begin
        Z[0] := Cardinal(UInt64(X[0]) + Small1(Y[2]));
        Z[1] := Cardinal(UInt64(X[1]) + Small1(Y[3]));
        Z[2] := Cardinal(UInt64(X[2]) + Small1(Z[0]));
        Z[3] := Cardinal(UInt64(X[3]) + Small1(Z[1]));
      end;
    $100:
      begin
        S0 := X[3]; S1 := X[2]; S2 := X[1]; S3 := X[0]; S4 := 0;
        J := Integer(AImm and 3);
        for I := 3 downto 0 do
        begin
          case J of
            0: LFn := (S1 and S2) or ((not S1) and S3);
            2: LFn := (S1 and S2) or (S1 and S3) or (S2 and S3);
          else LFn := S1 xor S2 xor S3;
          end;
          T := Cardinal(UInt64(Rol32(S0, 5)) + LFn + S4 + Y[I] + K[J]);
          S4 := S3; S3 := S2; S2 := Rol32(S1, 30); S1 := S0; S0 := T;
        end;
        Z[3] := S0; Z[2] := S1; Z[1] := S2; Z[0] := S3;
      end;
  end;
  Move(Z, Result, 16);
end;

function EmuBmiKind(AMap, AOp, APrefix, AExtension: Integer): TEmuBmiKind;
begin
  Result := ebNone;
  if AMap = 2 then
    case AOp of
      $F2: if APrefix = 0 then Result := ebAndn;
      $F3: if APrefix = 0 then
        case AExtension of 1: Result := ebBlsr; 2: Result := ebBlsmsk; 3: Result := ebBlsi; end;
      $F5: case APrefix of 0: Result := ebBzhi; 2: Result := ebPext; 3: Result := ebPdep; end;
      $F6: if APrefix = 3 then Result := ebMulx;
      $F7: case APrefix of 0: Result := ebBextr; 1: Result := ebShlx; 2: Result := ebSarx; 3: Result := ebShrx; end;
    end
  else if (AMap = 3) and (AOp = $F0) and (APrefix = 3) then Result := ebRorx;
end;

function LowMask(N: Integer): UInt64;
begin
  if N >= 64 then Result := High(UInt64)
  else Result := (UInt64(1) shl N) - 1;
end;

procedure EmuBmiValue(AKind: TEmuBmiKind; AWidth: Integer; A, B, AMul: UInt64;
  AImm: Cardinal; out AResult, AHigh: UInt64; out AFlags, AFlagMask: Cardinal);
var M, S, P0, P1, P2, P3, Mid: UInt64; I, J, N: Integer;
begin
  M := LowMask(AWidth); S := UInt64(1) shl (AWidth - 1);
  A := A and M; B := B and M; AMul := AMul and M;
  AResult := 0; AHigh := 0; AFlags := 0; AFlagMask := 0;
  case AKind of
    ebAndn: begin AResult := (not B) and A; AFlagMask := $8C1; end;
    ebBlsr, ebBlsmsk, ebBlsi:
      begin
        case AKind of
          ebBlsr: if A <> 0 then AResult := A and (A - 1);
          ebBlsmsk: if A = 0 then AResult := M else AResult := A xor (A - 1);
        else if A <> 0 then AResult := A and (not A + UInt64(1));
        end;
        AFlagMask := $8C1;
        if (A = 0) <> (AKind = ebBlsi) then AFlags := 1;
      end;
    ebBextr:
      begin
        I := Integer(B and $FF); N := Integer((B shr 8) and $FF);
        if I < AWidth then
        begin
          if N > AWidth - I then N := AWidth - I;
          AResult := (A shr I) and LowMask(N);
        end;
        AFlagMask := $841;
      end;
    ebBzhi:
      begin
        N := Integer(B and $FF); AResult := A;
        if N >= AWidth then AFlags := 1 else AResult := A and LowMask(N);
        AFlagMask := $8C1;
      end;
    ebPdep, ebPext:
      begin
        J := 0;
        for I := 0 to AWidth - 1 do
          if ((A shr I) and 1) <> 0 then
          begin
            if AKind = ebPdep then AResult := AResult or (((B shr J) and 1) shl I)
            else AResult := AResult or (((B shr I) and 1) shl J);
            Inc(J);
          end;
      end;
    ebMulx:
      begin
        if AWidth = 32 then
        begin P0 := A * AMul; AResult := P0 and M; AHigh := P0 shr 32; end
        else
        begin
          P0 := (A and $FFFFFFFF) * (AMul and $FFFFFFFF);
          P1 := (A shr 32) * (AMul and $FFFFFFFF);
          P2 := (A and $FFFFFFFF) * (AMul shr 32);
          P3 := (A shr 32) * (AMul shr 32);
          Mid := (P0 shr 32) + (P1 and $FFFFFFFF) + (P2 and $FFFFFFFF);
          AResult := (P0 and $FFFFFFFF) or (Mid shl 32);
          AHigh := P3 + (P1 shr 32) + (P2 shr 32) + (Mid shr 32);
        end;
      end;
    ebShlx, ebSarx, ebShrx, ebRorx:
      begin
        if AKind = ebRorx then N := Integer(AImm and Cardinal(AWidth - 1))
        else N := Integer(B and UInt64(AWidth - 1));
        if N = 0 then AResult := A
        else case AKind of
          ebShlx: AResult := A shl N;
          ebShrx: AResult := A shr N;
          ebSarx:
            begin
              AResult := A shr N;
              if (A and S) <> 0 then AResult := AResult or (M xor LowMask(AWidth - N));
            end;
        else AResult := (A shr N) or (A shl (AWidth - N));
        end;
      end;
  end;
  AResult := AResult and M;
  if AFlagMask <> 0 then
  begin
    if AResult = 0 then AFlags := AFlags or $40;
    if (AResult and S) <> 0 then AFlags := AFlags or $80;
    AFlags := AFlags and AFlagMask;
  end;
end;

procedure EmuFpuInit(var AState: TEmuFpuState);
begin
  AState.Top := 0; AState.Control := $037F; AState.Status := 0;
  FillChar(AState.Tags, SizeOf(AState.Tags), 3);
end;

procedure EmuMmxEnter(var AState: TEmuFpuState);
begin
  AState.Top := 0; FillChar(AState.Tags, SizeOf(AState.Tags), 0);
end;

procedure EmuMmxEmpty(var AState: TEmuFpuState);
begin
  FillChar(AState.Tags, SizeOf(AState.Tags), 3);
end;

procedure EmuMmxSet(var AState: TEmuFpuState; AIndex: Integer; AValue: UInt64);
begin
  EmuMmxEnter(AState);
  AState.Data[AIndex].Significand := AValue; AState.Data[AIndex].Exponent := $FFFF;
end;

function EmuFpuTag(const AValue: TEmuFloat80): Byte;
begin
  if ((AValue.Exponent and $7FFF) = 0) and (AValue.Significand = 0) then Result := 1
  else if EmuFpuFinite(AValue) then Result := 0 else Result := 2;
end;

function EmuFpuFinite(const AValue: TEmuFloat80): Boolean;
var E: Word;
begin
  E := AValue.Exponent and $7FFF;
  Result := ((E = 0) and (AValue.Significand = 0)) or
    ((E > 0) and (E < $7FFF) and ((AValue.Significand shr 63) <> 0));
end;

function EmuFpuFromInt(AValue: Int64): TEmuFloat80;
var U: UInt64; E: Integer;
begin
  Result.Significand := 0; Result.Exponent := 0;
  if AValue = 0 then Exit;
  if AValue = Low(Int64) then U := UInt64(1) shl 63
  else if AValue < 0 then U := UInt64(-AValue) else U := UInt64(AValue);
  E := 63;
  while (U shr 63) = 0 do begin U := U shl 1; Dec(E); end;
  Result.Significand := U; Result.Exponent := Word(E + 16383);
  if AValue < 0 then Result.Exponent := Result.Exponent or $8000;
end;

function EmuFpuToInt(const AValue: TEmuFloat80; out AInt: Int64): Boolean;
var E, N: Integer; U: UInt64;
begin
  Result := False; AInt := 0;
  if not EmuFpuFinite(AValue) then Exit;
  if AValue.Significand = 0 then begin Result := True; Exit; end;
  E := Integer(AValue.Exponent and $7FFF) - 16383;
  if (E < 0) or (E > 63) then Exit;
  N := 63 - E;
  if (AValue.Significand and LowMask(N)) <> 0 then Exit;
  U := AValue.Significand shr N;
  if (AValue.Exponent and $8000) = 0 then
  begin
    if U > UInt64(High(Int64)) then Exit;
    AInt := Int64(U);
  end else
  begin
    if U > (UInt64(1) shl 63) then Exit;
    if U = (UInt64(1) shl 63) then AInt := Low(Int64) else AInt := -Int64(U);
  end;
  Result := True;
end;

function EmuFpuLoadIEEE(AValue: UInt64; ABytes: Integer; out AResult: TEmuFloat80): Boolean;
var F, EBits, Bias, E, LRaw: Integer; U: UInt64;
begin
  Result := False; AResult.Significand := 0; AResult.Exponent := 0;
  if ABytes = 4 then begin F := 23; EBits := 8; Bias := 127; end
  else if ABytes = 8 then begin F := 52; EBits := 11; Bias := 1023; end else Exit;
  LRaw := Integer((AValue shr F) and LowMask(EBits));
  U := AValue and LowMask(F);
  if LRaw = Integer(LowMask(EBits)) then Exit;
  if LRaw = 0 then
  begin
    if U <> 0 then Exit; // subnormal operand exceptions are not modeled
  end else
  begin
    E := LRaw - Bias;
    AResult.Exponent := Word(E + 16383);
    AResult.Significand := (U or (UInt64(1) shl F)) shl (63 - F);
  end;
  if ((AValue shr (ABytes * 8 - 1)) and 1) <> 0 then AResult.Exponent := AResult.Exponent or $8000;
  Result := True;
end;

function EmuFpuStoreIEEE(const AValue: TEmuFloat80; ABytes: Integer; out AResult: UInt64): Boolean;
var F, EBits, Bias, E, LRaw: Integer;
begin
  Result := False; AResult := 0;
  if not EmuFpuFinite(AValue) then Exit;
  if ABytes = 4 then begin F := 23; EBits := 8; Bias := 127; end
  else if ABytes = 8 then begin F := 52; EBits := 11; Bias := 1023; end else Exit;
  if AValue.Significand <> 0 then
  begin
    E := Integer(AValue.Exponent and $7FFF) - 16383;
    LRaw := E + Bias;
    if (LRaw <= 0) or (LRaw >= Integer(LowMask(EBits))) then Exit;
    if (AValue.Significand and LowMask(63 - F)) <> 0 then Exit;
    AResult := (UInt64(LRaw) shl F) or ((AValue.Significand shr (63 - F)) and LowMask(F));
  end;
  if (AValue.Exponent and $8000) <> 0 then AResult := AResult or (UInt64(1) shl (ABytes * 8 - 1));
  Result := True;
end;

function EmuFpuCompare(const A, B: TEmuFloat80): Integer;
var EA, EB: Word; NA, NB: Boolean;
begin
  EA := A.Exponent and $7FFF; EB := B.Exponent and $7FFF;
  NA := (A.Exponent and $8000) <> 0; NB := (B.Exponent and $8000) <> 0;
  if (A.Significand = 0) and (B.Significand = 0) then Exit(0);
  if NA <> NB then begin if NA then Exit(-1) else Exit(1); end;
  Result := 0;
  if (EA > EB) or ((EA = EB) and (A.Significand > B.Significand)) then Result := 1
  else if (EA < EB) or ((EA = EB) and (A.Significand < B.Significand)) then Result := -1;
  if NA then Result := -Result;
end;

function EmuFpuExactBinary(AOp: Integer; const A, B: TEmuFloat80; AControl: Word;
  out AResult: TEmuFloat80): Boolean;
var X, Y, Z, T: UInt64; EX, EY, EZ, E, N, P, I: Integer;
    NX, NY, NZ, NT: Boolean;
  procedure Unpack(const V: TEmuFloat80; out U: UInt64; out AExp: Integer; out ANeg: Boolean);
  begin
    U := V.Significand; AExp := Integer(V.Exponent and $7FFF) - 16446;
    ANeg := (V.Exponent and $8000) <> 0;
    if U <> 0 then while (U and 1) = 0 do begin U := U shr 1; Inc(AExp); end;
  end;
  function Align(var U: UInt64; AShift: Integer): Boolean;
  begin
    Result := True;
    if U = 0 then Exit;
    if (AShift >= 64) or (U > (High(UInt64) shr AShift)) then Exit(False);
    U := U shl AShift;
  end;
begin
  Result := False;
  // Exact finite dyadic arithmetic. No rounded results, denormals or host FP state.
  if not EmuFpuFinite(A) or not EmuFpuFinite(B) then Exit;
  Unpack(A, X, EX, NX); Unpack(B, Y, EY, NY);
  if AOp in [5,7] then
  begin
    T := X; X := Y; Y := T; I := EX; EX := EY; EY := I;
    NT := NX; NX := NY; NY := NT; Dec(AOp);
  end;
  case AOp of
    0,4:
      begin
        if AOp = 4 then NY := not NY;
        if X = 0 then begin Z := Y; EZ := EY; NZ := NY; end
        else if Y = 0 then begin Z := X; EZ := EX; NZ := NX; end
        else
        begin
          EZ := EX; if EY < EZ then EZ := EY;
          if not Align(X, EX - EZ) or not Align(Y, EY - EZ) then Exit;
          if NX = NY then
          begin if X > High(UInt64) - Y then Exit; Z := X + Y; NZ := NX; end
          else if X >= Y then begin Z := X - Y; NZ := NX; end
          else begin Z := Y - X; NZ := NY; end;
        end;
        if Z = 0 then
        begin
          if NX = NY then NZ := NX else NZ := (AControl and $0C00) = $0400;
        end;
      end;
    1:
      begin
        NZ := NX <> NY; EZ := EX + EY;
        if (Y <> 0) and (X > High(UInt64) div Y) then Exit;
        Z := X * Y;
      end;
    6:
      begin
        NZ := NX <> NY; EZ := EX - EY;
        if (Y = 0) or (X mod Y <> 0) then Exit;
        Z := X div Y;
      end;
  else Exit;
  end;
  AResult.Significand := 0; AResult.Exponent := 0;
  if NZ then AResult.Exponent := $8000;
  if Z = 0 then Exit(True);
  N := 63;
  while (Z shr 63) = 0 do begin Z := Z shl 1; Dec(N); end;
  E := EZ + N + 16383;
  if (E <= 0) or (E >= $7FFF) then Exit;
  case (AControl shr 8) and 3 of
    0: P := 24;
    2: P := 53;
    3: P := 64;
  else Exit;
  end;
  if (Z and LowMask(64 - P)) <> 0 then Exit;
  AResult.Significand := Z; AResult.Exponent := AResult.Exponent or Word(E);
  Result := True;
end;

end.
