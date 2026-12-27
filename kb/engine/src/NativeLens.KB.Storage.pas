// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Storage;
{$B-}

interface
uses System.SysUtils,System.Classes,System.JSON,NativeLens.KB.Types;
type
  TKBStorage=class
  private F:TFileStream; FLock:TObject; FWritable:Boolean;
  public
    constructor Create(const Path:string; NewFile:Boolean);
    destructor Destroy; override;
    function Size:Int64;
    function Append(const S:string):Int64;
    procedure Rollback(At:Int64);
    function ReadAt(At:Int64; out Next:Int64):string;
    function ReadObject(At:Int64):TJSONObject;
  end;
implementation
const Magic:array[0..7] of AnsiChar=('N','L','K','B','0','0','0','1');
constructor TKBStorage.Create(const Path:string; NewFile:Boolean);
var H:array[0..7] of AnsiChar;
begin inherited Create; FLock:=TObject.Create; FWritable:=NewFile; if NewFile then begin if FileExists(Path) then raise EKBError.Create('Refusing to overwrite '+Path); F:=TFileStream.Create(Path,fmCreate or fmShareExclusive); F.WriteBuffer(Magic,SizeOf(Magic)) end else begin F:=TFileStream.Create(Path,fmOpenRead or fmShareDenyWrite); F.ReadBuffer(H,SizeOf(H)); if not CompareMem(@H,@Magic,SizeOf(H)) then raise EKBError.Create('Bad NLKB version') end end;
destructor TKBStorage.Destroy; begin F.Free; FLock.Free; inherited end;
function TKBStorage.Size:Int64; begin TMonitor.Enter(FLock); try Result:=F.Size finally TMonitor.Exit(FLock) end end;
function TKBStorage.Append(const S:string):Int64;
var B:TBytes; N:Cardinal;
begin if not FWritable then raise EKBError.Create('Read only'); B:=TEncoding.UTF8.GetBytes(S); if (Length(B)=0) or (Length(B)>KBMaxFrame) then raise EKBError.Create('Frame budget'); N:=Length(B); TMonitor.Enter(FLock); try F.Position:=F.Size; Result:=F.Position; F.WriteBuffer(N,4); F.WriteBuffer(B[0],N) finally TMonitor.Exit(FLock) end end;
procedure TKBStorage.Rollback(At:Int64);
begin if not FWritable then raise EKBError.Create('Read only'); TMonitor.Enter(FLock); try if (At<8) or (At>F.Size) then raise EKBError.Create('Rollback bounds'); F.Size:=At; F.Position:=At finally TMonitor.Exit(FLock) end end;
function TKBStorage.ReadAt(At:Int64; out Next:Int64):string;
var N:Cardinal; B:TBytes;
begin TMonitor.Enter(FLock); try if (At<8) or (At>F.Size-4) then raise EKBError.Create('Frame offset'); F.Position:=At; F.ReadBuffer(N,4); if (N=0) or (N>KBMaxFrame) or (Int64(N)>F.Size-F.Position) then raise EKBError.Create('Frame length'); SetLength(B,Integer(N)); F.ReadBuffer(B[0],N); Next:=F.Position; Result:=TEncoding.UTF8.GetString(B) finally TMonitor.Exit(FLock) end end;
function TKBStorage.ReadObject(At:Int64):TJSONObject;
var N:Int64;
begin Result:=Obj(ReadAt(At,N)) end;
end.
