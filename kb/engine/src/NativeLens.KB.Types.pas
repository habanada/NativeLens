// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Types;
{$B-}

interface
uses System.SysUtils, System.JSON;
const KBMaxFrame = 16*1024*1024; KBMaxCode = 1024*1024; KBMinFixed = 12;
type
  EKBError = class(Exception);
  TKBSource = record
    Origin, Profile, LibraryName, LibraryVersion, UnitName, Magic, ExportSHA256, DCUSHA256, Path, Revision, LineMap: string;
    Width: Integer;
    Experimental: Boolean;
  end;
  TKBRef = record
    HeaderOffset, RowOffset: Int64;
  end;
  TKBSignature = record
    Code, Mask: TBytes; // 0 = fixed, 255 = ignore; all other masks forbidden
    PrefixOnly, Masked: Boolean;
  end;
  TKBMatchKind = (mkExact, mkMasked, mkMapPrefix, mkInstruction);
  TKBCandidate = record
    Source: TKBSource;
    Ref: TKBRef;
    Symbol: string;
    Kind: TKBMatchKind;
    FixedBytes, Score: Integer;
  end;
  TKBResult = record
    Candidates: TArray<TKBCandidate>;
    Ambiguous, Truncated: Boolean;
    // The engine intentionally never asserts validated ABI or auto-renames.
    SuggestedSymbol: string;
  end;
function Obj(const S: string): TJSONObject;
function JStr(J:TJSONObject; const K:string; const Fallback:string=''):string;
function JInt(J:TJSONObject; const K:string; Fallback:Int64=-1):Int64;
function JBool(J:TJSONObject; const K:string; Fallback:Boolean=False):Boolean;
function JArray(J:TJSONObject; const K:string):TJSONArray;
function Hex(const B:TBytes; Start:Integer=0; Count:Integer=-1):string;
function Unhex(const S:string):TBytes;
function SourceOf(J:TJSONObject):TKBSource;
function Qualified(const S:TKBSource; J:TJSONObject):string;
implementation
function Obj(const S:string):TJSONObject;
var V:TJSONValue;
begin V:=TJSONObject.ParseJSONValue(S,True,True); if not (V is TJSONObject) then begin V.Free; raise EKBError.Create('Expected JSON object') end; Result:=TJSONObject(V) end;
function JStr(J:TJSONObject; const K,Fallback:string):string;
var V:TJSONValue;
begin V:=J.GetValue(K); if V=nil then Exit(Fallback); if not (V is TJSONString) then raise EKBError.Create('Expected string '+K); Result:=V.Value end;
function JInt(J:TJSONObject; const K:string; Fallback:Int64):Int64;
var V:TJSONValue;
begin V:=J.GetValue(K); if V=nil then Exit(Fallback); if not (V is TJSONNumber) or not TryStrToInt64(V.Value,Result) then raise EKBError.Create('Expected integer '+K) end;
function JBool(J:TJSONObject; const K:string; Fallback:Boolean):Boolean;
var V:TJSONValue;
begin V:=J.GetValue(K); if V=nil then Exit(Fallback); if not (V is TJSONBool) then raise EKBError.Create('Expected boolean '+K); Result:=SameText(V.Value,'true') end;
function JArray(J:TJSONObject; const K:string):TJSONArray;
var V:TJSONValue;
begin V:=J.GetValue(K); if not (V is TJSONArray) then raise EKBError.Create('Expected array '+K); Result:=TJSONArray(V) end;
function Hex(const B:TBytes; Start,Count:Integer):string;
const D='0123456789ABCDEF';
var I:Integer;
begin if Count=-1 then Count:=Length(B)-Start; if (Start<0) or (Count<0) or (Start>Length(B)) or (Count>Length(B)-Start) then raise EKBError.Create('Hex bounds'); SetLength(Result,Count*2); for I:=0 to Count-1 do begin Result[2*I+1]:=D[(B[Start+I] shr 4)+1]; Result[2*I+2]:=D[(B[Start+I] and 15)+1] end end;
function Nibble(C:Char):Integer;
begin case C of '0'..'9':Result:=Ord(C)-48; 'A'..'F':Result:=Ord(C)-55; 'a'..'f':Result:=Ord(C)-87; else raise EKBError.Create('Bad hex'); end end;
function Unhex(const S:string):TBytes;
var I:Integer;
begin if (Length(S) mod 2<>0) or (Length(S)>KBMaxCode*2) then raise EKBError.Create('Bad hex length'); SetLength(Result,Length(S) div 2); for I:=0 to High(Result) do Result[I]:=Byte(Nibble(S[2*I+1])*16+Nibble(S[2*I+2])) end;
function SourceOf(J:TJSONObject):TKBSource;
var W:Int64;
begin Result:=Default(TKBSource); Result.Origin:=JStr(J,'origin'); Result.Profile:=JStr(J,'kb_profile'); Result.LibraryName:=JStr(J,'kb_library'); Result.LibraryVersion:=JStr(J,'kb_version'); Result.UnitName:=JStr(J,'unit'); Result.Magic:=JStr(J,'magic'); Result.ExportSHA256:=JStr(J,'kb_sha256'); Result.DCUSHA256:=JStr(J,'kb_dcu_sha256'); Result.Path:=JStr(J,'kb_path'); Result.Revision:=JStr(J,'parser_revision'); Result.LineMap:=JStr(J,'debug_line_table_status','unknown'); Result.Experimental:=JBool(J,'experimental',True); W:=JInt(J,'pointer_size'); if ((W<>4) and (W<>8)) then raise EKBError.Create('Unsupported pointer size'); Result.Width:=Integer(W); if (Result.Profile='') or (Length(Result.ExportSHA256)<>64) then raise EKBError.Create('Missing provenance') end;
function Qualified(const S:TKBSource; J:TJSONObject):string;
var U:string;
begin Result:=JStr(J,'name'); U:=JStr(J,'unit',S.UnitName); if (S.Origin='DCU32INT-object-model') and (JInt(J,'class_type_id',0)>0) and (Pos('.',Result)=0) then Result:='[class#'+IntToStr(JInt(J,'class_type_id'))+'].'+Result; if (U<>'') and (Result<>'') then Result:=U+'.'+Result end;
end.
