// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Signatures;
{$B-}

interface
uses System.SysUtils,System.Math,System.JSON,NativeLens.KB.Types;
function MakeSignature(const S:TKBSource; J:TJSONObject; out Sig:TKBSignature):Boolean;
function FixedCount(const Sig:TKBSignature):Integer;
function Anchor(const Sig:TKBSignature):Integer;
function Matches(const Sig:TKBSignature; const B:TBytes):Boolean;
implementation
function FixedCount(const Sig:TKBSignature):Integer;
var B:Byte;
begin Result:=0; for B in Sig.Mask do if B=0 then Inc(Result) end;
function Anchor(const Sig:TKBSignature):Integer;
var I,J:Integer;
begin Result:=-1; for I:=0 to Min(56,Length(Sig.Mask)-8) do begin J:=0; while (J<8) and (Sig.Mask[I+J]=0) do Inc(J); if J=8 then Exit(I) end end;
function MakeSignature(const S:TKBSource; J:TJSONObject; out Sig:TKBSignature):Boolean;
var F:TJSONArray; V:TJSONValue; O,W,K:Int64; I:Integer; X:TJSONObject; H:string;
begin Result:=False; Sig:=Default(TKBSignature); H:=JStr(J,'code_hex'); if (H='') or (JStr(J,'name')='') or (JStr(J,'name')='?') then Exit;
  Sig.Code:=Unhex(H); if (Length(Sig.Code)<KBMinFixed) or (Length(Sig.Code)<>JInt(J,'code_size_raw')) then Exit;
  SetLength(Sig.Mask,Length(Sig.Code));
  if S.Origin='NLMAP1' then begin Sig.PrefixOnly:=True; if Length(Sig.Code)<>24 then Exit end
  else if S.Origin='IDR-KB-v2' then begin
    if not JBool(J,'candidate_eligible') then Exit; Sig.Mask:=Unhex(JStr(J,'mask_hex')); if Length(Sig.Mask)<>Length(Sig.Code) then Exit;
  end else if S.Origin='DCU32INT-object-model' then begin
    if JBool(J,'just_data',True) or not JBool(J,'fixup_table_present') then Exit;
    F:=JArray(J,'fixups'); for V in F do begin
      if not (V is TJSONObject) then Exit; X:=TJSONObject(V); O:=JInt(X,'offset'); W:=JInt(X,'width_hint'); K:=JInt(X,'kind_raw');
      if (O<0) or (O>=Length(Sig.Code)) or (K<0) or (K>23) then Exit;
      if (Copy(S.Magic,1,2)='1E') or (Copy(S.Magic,1,2)='24') or (Copy(S.Magic,1,2)='25') then begin
        // Zero-width start/end markers in modern D12/D13 and in the 32 bit units of Delphi 10 Seattle (magic 1E).
        if (W=0) and (((K=0) or (K=1))) then Continue;
        // Conservative modern width hints; unknown kinds and overlapping fields reject the signature.
        if not (((W=4) and ((Integer(K) in [4,5,6,8]) or ((S.Width=8) and (Integer(K) in [21,23])) or ((S.Width=4) and (K=18)))) or ((W=8) and (S.Width=8) and (Integer(K) in [14,17,19]))) then Exit;
      end else begin
        // Legacy DCUs (Delphi 6 and 7, 32 bit): the start marker (kind 5 in Delphi 6, kind 6 in Delphi 7, no width) of every routine, and 4 byte fields of the kinds 1, 2 and 3 (addresses of declarations, calls, data).
        // Every other kind or width rejects the signature.
        if (Integer(K) in [5,6]) and (W=-1) and (S.Width=4) then Continue;
        if not ((W=4) and (S.Width=4) and (Integer(K) in [1,2,3])) then Exit;
      end;
      if W>Length(Sig.Code)-O then Exit;
      for I:=Integer(O) to Integer(O+W-1) do begin if Sig.Mask[I]<>0 then Exit; Sig.Mask[I]:=255 end;
    end;
  end else Exit;
  for I:=0 to High(Sig.Mask) do begin if not (Sig.Mask[I] in [0,255]) then Exit; if Sig.Mask[I]=255 then Sig.Masked:=True end;
  Result:=(FixedCount(Sig)>=KBMinFixed) and (FixedCount(Sig)*2>=Length(Sig.Code)) and (Anchor(Sig)>=0);
end;
function Matches(const Sig:TKBSignature; const B:TBytes):Boolean;
var I:Integer;
begin Result:=False; if Length(B)<Length(Sig.Code) then Exit; if not Sig.PrefixOnly and (Length(B)<>Length(Sig.Code)) then Exit; for I:=0 to High(Sig.Code) do if (Sig.Mask[I]=0) and (Sig.Code[I]<>B[I]) then Exit; Result:=True end;
end.
