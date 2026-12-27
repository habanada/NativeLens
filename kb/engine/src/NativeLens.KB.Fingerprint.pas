// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Fingerprint;
{$B-}

interface
uses System.SysUtils,NativeLens.KB.Types;
// Conservative full-decode fingerprint. Relative fields only; not semantic equivalence.
function InstructionFingerprint(const Code:TBytes; Width:Integer):string;
implementation
uses System.Hash,NativeLens.Delphi.CodeMask;
function InstructionFingerprint(const Code:TBytes; Width:Integer):string;
var P,I,J,Count:Integer; Ins:TCodeInstruction; B:TBytes; Text:string;
begin Result:=''; if not (Width in [4,8]) or (Length(Code)<KBMinFixed) or (Length(Code)>65536) then Exit;
  P:=0; Count:=0; Text:=''; while P<Length(Code) do begin
    if not DecodeCodeInstruction(Code,P,Length(Code),Width,Ins) or (Ins.Length<=0) or (Ins.Length>Length(Code)-P) then Exit;
    B:=Copy(Code,P,Ins.Length); Text:=Text+IntToHex(Ins.Length,2)+':';
    for I:=0 to Ins.FieldCount-1 do if Ins.Fields[I].Kind in [cmRelative,cmRipRelative] then begin
      if (Ins.Fields[I].Pos<0) or (Ins.Fields[I].Size<=0) or (Ins.Fields[I].Size>Ins.Length-Ins.Fields[I].Pos) then Exit;
      Text:=Text+IntToHex(Ins.Fields[I].Pos,2)+IntToHex(Ins.Fields[I].Size,2)+',';
      for J:=Ins.Fields[I].Pos to Ins.Fields[I].Pos+Ins.Fields[I].Size-1 do B[J]:=0;
    end;
    Text:=Text+'='+Hex(B)+';'; Inc(P,Ins.Length); Inc(Count); if Count>4096 then Exit;
  end; if Count>=6 then Result:=THashSHA2.GetHashString(Text);
end;
end.
