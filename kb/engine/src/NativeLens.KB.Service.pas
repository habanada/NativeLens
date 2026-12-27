// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Service;
{$B-}

interface
uses System.SysUtils,NativeLens.KB.Types,NativeLens.KB.Storage,NativeLens.KB.Index;
type
  TKBService=class
  private FStore:TKBStorage; FIndex:TKBIndex;
  public
    constructor Create(const Path:string; BuildFingerprints:Boolean=False);
    destructor Destroy; override;
    function Match(const Code:TBytes; Width:Integer; const Profile:string=''):TKBResult;
    function Declaration(const C:TKBCandidate):string;
    function SourceType(const C:TKBCandidate; TypeId:Int64):string;
    property Index:TKBIndex read FIndex;
  end;
implementation
uses NativeLens.KB.Matcher,NativeLens.KB.Resolver;
constructor TKBService.Create(const Path:string; BuildFingerprints:Boolean);
begin inherited Create; FStore:=TKBStorage.Create(Path,False); FIndex:=TKBIndex.Create(FStore,BuildFingerprints) end;
destructor TKBService.Destroy; begin FIndex.Free; FStore.Free; inherited end;
function TKBService.Match(const Code:TBytes; Width:Integer; const Profile:string):TKBResult;
begin Result:=MatchRoutine(FStore,FIndex,Code,Width,Profile) end;
function TKBService.Declaration(const C:TKBCandidate):string;
begin Result:=ResolveDeclaration(FStore,C) end;
function TKBService.SourceType(const C:TKBCandidate; TypeId:Int64):string;
begin Result:=ResolveSourceType(FStore,C,TypeId) end;
end.
