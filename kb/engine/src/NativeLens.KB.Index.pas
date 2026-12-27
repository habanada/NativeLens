// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Index;
{$B-}

interface
uses System.SysUtils,System.Generics.Collections,System.JSON,NativeLens.KB.Types,NativeLens.KB.Storage;
type
  TKBIndex=class
  private
    FStore:TKBStorage; FBuckets:TObjectDictionary<string,TList<TKBRef>>; FSources,FRoutines,FIndexed,FTypes:Int64; FFingerprints:Boolean;
    procedure Add(const Key:string; const Ref:TKBRef);
  public
    constructor Create(Store:TKBStorage; BuildFingerprints:Boolean=False);
    destructor Destroy; override;
    function Candidates(const Code:TBytes; Width:Integer; out Truncated:Boolean):TArray<TKBRef>;
    property Sources:Int64 read FSources;
    property Routines:Int64 read FRoutines;
    property Indexed:Int64 read FIndexed;
    property Types:Int64 read FTypes;
    property Fingerprints:Boolean read FFingerprints;
  end;
function AnchorKey(const Code:TBytes; Width,Size,At:Integer):string;
implementation
uses System.Math,NativeLens.KB.Signatures,NativeLens.KB.Fingerprint;
function AnchorKey(const Code:TBytes; Width,Size,At:Integer):string;
begin Result:=IntToStr(Width)+':'+IntToStr(Size)+':'+IntToStr(At)+':'+Hex(Code,At,8) end;
procedure TKBIndex.Add(const Key:string; const Ref:TKBRef);
var L:TList<TKBRef>;
begin if not FBuckets.TryGetValue(Key,L) then begin L:=TList<TKBRef>.Create; FBuckets.Add(Key,L) end; L.Add(Ref) end;
constructor TKBIndex.Create(Store:TKBStorage; BuildFingerprints:Boolean);
var P,N,H:Int64; J:TJSONObject; Kind,Key:string; Source:TKBSource; Sig:TKBSignature; Ref:TKBRef; Active:Boolean; A:Integer;
begin inherited Create; FStore:=Store; FFingerprints:=BuildFingerprints; FBuckets:=TObjectDictionary<string,TList<TKBRef>>.Create([doOwnsValues]); P:=8; H:=0; Active:=False;
  while P<Store.Size do begin J:=Obj(Store.ReadAt(P,N)); try Kind:=JStr(J,'record');
    if Kind='header' then begin if Active then raise EKBError.Create('Nested header'); Source:=SourceOf(J); H:=P; Active:=True; Inc(FSources) end
    else begin if not Active then raise EKBError.Create('Missing header');
      if Kind='end' then Active:=False else if Kind='type' then Inc(FTypes) else if Kind='routine' then begin Inc(FRoutines);
        if MakeSignature(Source,J,Sig) then begin Inc(FIndexed); Ref.HeaderOffset:=H; Ref.RowOffset:=P; A:=Anchor(Sig); if Sig.PrefixOnly then Add(AnchorKey(Sig.Code,Source.Width,0,A),Ref) else begin
          Add(AnchorKey(Sig.Code,Source.Width,Length(Sig.Code),A),Ref);
          if BuildFingerprints then begin Key:=InstructionFingerprint(Sig.Code,Source.Width); if Key<>'' then Add('F:'+IntToStr(Source.Width)+':'+Key,Ref) end;
        end end;
      end;
    end;
  finally J.Free end; P:=N end;
  if Active then raise EKBError.Create('Incomplete snapshot');
end;
destructor TKBIndex.Destroy; begin FBuckets.Free; inherited end;
function TKBIndex.Candidates(const Code:TBytes; Width:Integer; out Truncated:Boolean):TArray<TKBRef>;
const MaxCandidates=10000;
var L:TList<TKBRef>; Seen:TDictionary<Int64,Byte>; I:Integer; K:string; Cut:Boolean;
  procedure Collect(const Key:string);
  var Bucket:TList<TKBRef>; Ref:TKBRef;
  begin if FBuckets.TryGetValue(Key,Bucket) then for Ref in Bucket do begin if Seen.ContainsKey(Ref.RowOffset) then Continue; if L.Count>=MaxCandidates then begin Cut:=True; Break end; Seen.Add(Ref.RowOffset,0); L.Add(Ref) end end;
begin Result:=nil; Truncated:=False; Cut:=False; if not (Width in [4,8]) or (Length(Code)<KBMinFixed) or (Length(Code)>KBMaxCode) then Exit;
  L:=TList<TKBRef>.Create; Seen:=TDictionary<Int64,Byte>.Create; try
    for I:=0 to Min(56,Length(Code)-8) do Collect(AnchorKey(Code,Width,Length(Code),I));
    Collect(AnchorKey(Code,Width,0,0));
    if FFingerprints then begin K:=InstructionFingerprint(Code,Width); if K<>'' then Collect('F:'+IntToStr(Width)+':'+K) end;
    Result:=L.ToArray; Truncated:=Cut;
  finally Seen.Free; L.Free end;
end;
end.
