// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Resolver;
{$B-}

interface
uses System.SysUtils,System.JSON,NativeLens.KB.Types,NativeLens.KB.Storage;
// Raw data stays namespaced by source. No ABI or type propagation until fixture validation.
function ResolveDeclaration(Store:TKBStorage; const Candidate:TKBCandidate):string;
function ResolveSourceType(Store:TKBStorage; const Candidate:TKBCandidate; TypeId:Int64):string;
implementation
function ResolveDeclaration(Store:TKBStorage; const Candidate:TKBCandidate):string;
var J:TJSONObject;
begin J:=Store.ReadObject(Candidate.Ref.RowOffset); try if JStr(J,'record')<>'routine' then raise EKBError.Create('Not routine'); Result:=J.ToJSON finally J.Free end end;
function ResolveSourceType(Store:TKBStorage; const Candidate:TKBCandidate; TypeId:Int64):string;
var P,N:Int64; J:TJSONObject; K:string;
begin Result:=''; if (Candidate.Source.Origin<>'DCU32INT-object-model') or (TypeId<=0) then Exit; Store.ReadAt(Candidate.Ref.HeaderOffset,P);
  while P<Store.Size do begin J:=Obj(Store.ReadAt(P,N)); try K:=JStr(J,'record'); if (K='end') or (K='header') then Exit;
    if (K='type') and (JInt(J,'id')=TypeId) then Exit(J.ToJSON);
  finally J.Free end; P:=N end;
end;
end.
