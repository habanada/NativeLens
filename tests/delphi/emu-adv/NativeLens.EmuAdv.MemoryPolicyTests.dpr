// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuMemoryPolicyTests;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$R+}{$Q-}
uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  NativeLens.EmuAdv.X86, NativeLens.EmuAdv.X64;

const
  PE = $80;
  Opt = PE + 24;
  ImageBase = $400000;
  TextFlags = $60000020;
  DataFlags = $C0000040;
  ROFlags = $40000040;
var
  Checks: Integer;

procedure Check(AOk: Boolean; const AName: string);
begin
  if not AOk then raise Exception.Create('FAIL: ' + AName);
  Inc(Checks);
  WriteLn('PASS: ', AName);
end;

procedure Put(var B: TBytes; O, N: Integer; V: UInt64);
var I: Integer;
begin
  for I := 0 to N - 1 do B[O + I] := Byte(V shr (I * 8));
end;

procedure TextAt(var B: TBytes; O: Integer; const S: string);
var I: Integer;
begin
  for I := 1 to Length(S) do B[O + I - 1] := Byte(Ord(S[I]));
end;

function SectionAt(X64: Boolean): Integer;
begin
  if X64 then Result := Opt + $F0 else Result := Opt + $E0;
end;

function Fixture(X64: Boolean; const Code: array of Byte; const ApiName: string = ''): TBytes;
var S, Dir, Elem, I: Integer;
  procedure Section(At: Integer; const Name: string; RVA, Raw, Flags: Cardinal);
  begin
    TextAt(Result, At, Name);
    Put(Result, At + 8, 4, $1000); Put(Result, At + 12, 4, RVA);
    Put(Result, At + 16, 4, $1000); Put(Result, At + 20, 4, Raw);
    Put(Result, At + 36, 4, Flags);
  end;
begin
  Result := nil; SetLength(Result, $3400);
  Put(Result, 0, 2, $5A4D); Put(Result, $3C, 4, PE);
  Put(Result, PE, 4, $4550); Put(Result, PE + 6, 2, 3);
  Put(Result, PE + 22, 2, $2002);
  if X64 then
  begin
    Put(Result, PE + 4, 2, $8664); Put(Result, PE + 20, 2, $F0);
    Put(Result, Opt, 2, $20B); Put(Result, Opt + 24, 8, ImageBase);
    Dir := Opt + 112; Elem := 8;
  end
  else
  begin
    Put(Result, PE + 4, 2, $14C); Put(Result, PE + 20, 2, $E0);
    Put(Result, Opt, 2, $10B); Put(Result, Opt + 28, 4, ImageBase);
    Dir := Opt + 96; Elem := 4;
  end;
  Put(Result, Dir - 4, 4, 16);
  Put(Result, Opt + 16, 4, $1000); Put(Result, Opt + 32, 4, $1000);
  Put(Result, Opt + 36, 4, $200); Put(Result, Opt + 56, 4, $5000);
  Put(Result, Opt + 60, 4, $400);
  S := SectionAt(X64);
  Section(S, '.text', $1000, $400, TextFlags);
  Section(S + 40, '.data', $2000, $1400, DataFlags);
  Section(S + 80, '.rdata', $3000, $2400, ROFlags);
  Put(Result, $1400, 4, 42);
  Put(Result, $23FE, 2, $2211); Put(Result, $2400, 2, $4433);
  for I := 0 to High(Code) do Result[$400 + I] := Code[I];
  if ApiName <> '' then
  begin
    Put(Result, Dir + 8, 4, $1100); Put(Result, Dir + 12, 4, 40);
    Put(Result, $500, 4, $1180); Put(Result, $50C, 4, $1140); Put(Result, $510, 4, $1200);
    TextAt(Result, $540, 'kernel32.dll');
    Put(Result, $580, Elem, $1240); Put(Result, $600, Elem, $1240);
    TextAt(Result, $642, ApiName);
  end;
end;

function HasLog(const R: TEmuResult; const S: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(R.ApiLog) do if Pos(S, R.ApiLog[I]) <> 0 then Exit(True);
  Result := False;
end;

// The instruction fixtures below were independently assembled with GNU as (see fixture log).
function CodeReturn42(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$2A,$00,$00,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$2A,$00,$00,$00,$C3], ApiName);
end;

function CodeReadData(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$20,$40,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$20,$40,$00,$8B,$00,$C3], ApiName);
end;

function CodeReadByte(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$20,$40,$00,$0F,$B6,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$20,$40,$00,$0F,$B6,$00,$C3], ApiName);
end;

function CodeReadHeader(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$00,$40,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$00,$40,$00,$8B,$00,$C3], ApiName);
end;

function CodeReadGap(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$40,$40,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$40,$40,$00,$8B,$00,$C3], ApiName);
end;

function CodeReadText(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$80,$10,$40,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$80,$10,$40,$00,$8B,$00,$C3], ApiName);
end;

function CodeWriteData(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$20,$40,$00,$C7,$00,$2A,$00,$00,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$20,$40,$00,$C7,$00,$2A,$00,$00,$00,$8B,$00,$C3], ApiName);
end;

function CodeWriteText(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$80,$10,$40,$00,$C6,$00,$55,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$80,$10,$40,$00,$C6,$00,$55,$C3], ApiName);
end;

function CodeWriteHeader(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$00,$40,$00,$C6,$00,$55,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$00,$40,$00,$C6,$00,$55,$C3], ApiName);
end;

function CodeWriteRO(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$30,$40,$00,$C7,$00,$2A,$00,$00,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$30,$40,$00,$C7,$00,$2A,$00,$00,$00,$C3], ApiName);
end;

function CodeWriteGap(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$40,$40,$00,$C6,$00,$55,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$00,$40,$40,$00,$C6,$00,$55,$C3], ApiName);
end;

function CodeWriteAcross(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$FE,$2F,$40,$00,$C7,$00,$78,$56,$34,$12,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$FE,$2F,$40,$00,$C7,$00,$78,$56,$34,$12,$C3], ApiName);
end;

function CodeReadAcross(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$FE,$2F,$40,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$FE,$2F,$40,$00,$8B,$00,$C3], ApiName);
end;

function CodeJumpData(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$20,$40,$00,$FF,$E0], ApiName)
  else Result := Fixture(X64, [$B8,$00,$20,$40,$00,$FF,$E0], ApiName);
end;

function CodeWriteJumpData(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$20,$40,$00,$C6,$00,$C3,$FF,$E0], ApiName)
  else Result := Fixture(X64, [$B8,$00,$20,$40,$00,$C6,$00,$C3,$FF,$E0], ApiName);
end;

function CodeJumpStack(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$FF,$E4], ApiName)
  else Result := Fixture(X64, [$FF,$E4], ApiName);
end;

function CodeJumpHeader(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$00,$40,$00,$FF,$E0], ApiName)
  else Result := Fixture(X64, [$B8,$00,$00,$40,$00,$FF,$E0], ApiName);
end;

function CodeJumpGap(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$B8,$00,$40,$40,$00,$FF,$E0], ApiName)
  else Result := Fixture(X64, [$B8,$00,$40,$40,$00,$FF,$E0], ApiName);
end;

function CodeWrapRead(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$48,$B8,$FE,$FF,$FF,$FF,$FF,$7F,$00,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$B8,$FE,$FF,$FF,$FF,$8B,$00,$C3], ApiName);
end;

function CodeWrapWrite(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$48,$B8,$FE,$FF,$FF,$FF,$FF,$7F,$00,$00,$C7,$00,$2A,$00,$00,$00,
    $C3], ApiName)
  else Result := Fixture(X64, [$B8,$FE,$FF,$FF,$FF,$C7,$00,$2A,$00,$00,$00,$C3], ApiName);
end;

function CodeCallApi(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$30,$40,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$30,$40,
    $00,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocRW(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C7,$00,$2A,$00,$00,$00,$8B,$00,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,
    $00,$12,$40,$00,$C7,$00,$2A,$00,$00,$00,$8B,$00,$C3], ApiName);
end;

function CodeAllocExec(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$40,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$40,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,
    $00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocReserve(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$20,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$00,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$20,$00,$00,$68,$00,$10,$00,$00,$6A,$00,$FF,$15,
    $00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocImage(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$20,$00,
    $00,$B9,$00,$F0,$3F,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$20,$00,$00,$68,$00,$F0,$3F,
    $00,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocStack(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$10,$00,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$00,$10,
    $00,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocUnaligned(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$01,$00,$00,$21,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$01,$00,$00,
    $21,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocOutOfRange(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$00,$70,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$00,$00,
    $70,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeAllocHeapCollision(X64: Boolean; const ApiName: string = ''): TBytes;
begin
  if X64 then Result := Fixture(X64, [$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,$00,$BA,$00,$10,$00,
    $00,$B9,$00,$00,$00,$20,$48,$83,$EC,$28,$FF,$14,$25,$00,$12,$40,
    $00,$48,$83,$C4,$28,$41,$B9,$04,$00,$00,$00,$41,$B8,$00,$30,$00,
    $00,$BA,$00,$10,$00,$00,$B9,$00,$00,$00,$00,$48,$83,$EC,$28,$FF,
    $14,$25,$00,$12,$40,$00,$48,$83,$C4,$28,$C3], ApiName)
  else Result := Fixture(X64, [$6A,$04,$68,$00,$30,$00,$00,$68,$00,$10,$00,$00,$68,$00,$00,$00,
    $20,$FF,$15,$00,$12,$40,$00,$6A,$04,$68,$00,$30,$00,$00,$68,$00,
    $10,$00,$00,$6A,$00,$FF,$15,$00,$12,$40,$00,$C3], ApiName);
end;

function CodeVectorBoundary: TBytes;
begin
  Result := Fixture(True, [$B8,$F8,$2F,$40,$00,$66,$0F,$EF,$C0,$F3,$0F,$7F,$00,$C3]);
end;

procedure TestArch(X64: Boolean);
var B: TBytes; R: TEmuResult; L: TEmuLimits; A: string; Ok: Boolean;
  procedure Run;
  begin
    if X64 then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  end;
  procedure Denied(const TestName, Reason: string);
  begin
    Run;
    Check((not Ok) and (R.Stop = esMemoryProtection) and (Pos(Reason, R.Note) <> 0) and HasLog(R, Reason),
      A + TestName + ' [' + R.Note + ']');
  end;
  procedure PolicyDenied(const TestName, Reason: string);
  begin
    Run;
    Check((not Ok) and (R.Stop = esPolicyDenied) and (Pos(Reason, R.Note) <> 0) and HasLog(R, Reason),
      A + TestName + ' [' + R.Note + ']');
  end;
  procedure Returned(const TestName: string; V: UInt64);
  begin
    Run;
    Check((R.Stop = esExit) and (R.Rax = V), A + TestName + ' [' + R.Note + ']');
  end;
begin
  if X64 then A := 'x64 ' else A := 'x86 ';
  L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
  B := CodeReturn42(X64); Returned('RX executes', 42);
  Put(B, SectionAt(X64) + 36, 4, $20000020); Returned('execute-only fetch independent of read', 42);
  B := CodeReadText(X64); Put(B, SectionAt(X64) + 36, 4, $20000020); Denied('execute-only data read denied', 'denied read');
  B := CodeReadData(X64); Returned('RW data readable', 42);
  B := CodeReadHeader(X64); Returned('header readable', $5A4D);
  B := CodeReadGap(X64); Denied('image gap read denied', 'denied read');
  B := CodeReadData(X64); Put(B, SectionAt(X64) + 40 + 36, 4, $80000040); Denied('write-only data fast read denied', 'denied read');
  B := CodeReadByte(X64); Put(B, SectionAt(X64) + 40 + 36, 4, $80000040); Denied('write-only data byte read denied', 'denied read');
  B := CodeWriteData(X64); Returned('RW data writable', 42);
  Check((Length(R.Written) = 1) and (R.Written[0] = $2000), A + 'guest writes tracked');
  B := CodeWriteText(X64); Denied('RX text write denied', 'denied write');
  Check((R.Image[$1080] = 0) and (Length(R.Written) = 0), A + 'RX text unchanged');
  B := CodeWriteHeader(X64); Denied('header write denied', 'denied write');
  Check(R.Image[0] = $4D, A + 'header unchanged');
  B := CodeWriteRO(X64); Denied('read-only data write denied', 'denied write');
  B := CodeWriteGap(X64); Denied('image gap write denied', 'denied write');
  B := CodeWriteAcross(X64); Denied('cross-page write denied before byte changes', 'denied write');
  Check((R.Image[$2FFE] = $11) and (R.Image[$2FFF] = $22) and (R.Image[$3000] = $33) and
    (R.Image[$3001] = $44) and (Length(R.Written) = 0), A + 'cross-page scalar write leaves both pages unchanged');
  B := CodeReadAcross(X64); Returned('cross-page read allowed', $44332211);
  Put(B, SectionAt(X64) + 80 + 36, 4, 0); Denied('cross-page read into inaccessible page denied', 'denied read');
  B := CodeJumpData(X64); Denied('NX data jump denied', 'denied execute');
  B := CodeWriteJumpData(X64); Denied('written NX target is not an unpack-success', 'denied execute');
  Check((R.OepRVA = 0) and (R.Image[$2000] = $C3), A + 'no false OEP for denied written NX target');
  B := CodeJumpStack(X64); Denied('stack execution denied', 'denied execute');
  B := CodeJumpHeader(X64); Denied('header execution denied', 'denied execute');
  B := CodeJumpGap(X64); Denied('gap execution denied', 'denied execute');
  B := CodeReturn42(X64);
  Put(B, Opt + 16, 4, $1FFE); Put(B, $13FE, 2, $2AB8); Put(B, $1400, 4, $C3000000);
  Denied('instruction immediate cannot cross into NX page', 'denied execute');
  Put(B, SectionAt(X64) + 40 + 36, 4, TextFlags); Returned('instruction crossing two executable pages', 42);
  if X64 then
  begin
    B := CodeReturn42(True);
    Put(B, Opt + 16, 4, $1FFC); Put(B, $13FC, 4, $002AB848); Put(B, $1400, 7, UInt64($00C3000000000000));
    Denied('64-bit immediate cannot cross into NX page', 'denied execute');
    Put(B, SectionAt(True) + 40 + 36, 4, TextFlags); Returned('64-bit immediate crosses executable boundary', 42);
    B := CodeVectorBoundary;
    Put(B, $23F8, 8, UInt64($1122334455667788)); Put(B, $2400, 8, UInt64($8877665544332211));
    Denied('16-byte vector write preflights both pages', 'denied write');
    Check((R.Image[$2FF8] = $88) and (R.Image[$2FFF] = $11) and (R.Image[$3000] = $11) and
      (R.Image[$3007] = $88) and (Length(R.Written) = 0), 'x64 denied vector write leaves both pages unchanged');
    Put(B, SectionAt(True) + 80 + 36, 4, DataFlags);
    Run;
    Check((R.Stop = esExit) and (R.Image[$2FF8] = 0) and (R.Image[$2FFF] = 0) and (R.Image[$3000] = 0) and
      (R.Image[$3007] = 0) and (Length(R.Written) = 2), 'x64 cross-page vector write permitted on two RW pages');
  end;
  B := CodeWrapRead(X64); Denied('read span cannot wrap address limit', 'memory span outside');
  B := CodeWrapWrite(X64); Denied('write span cannot wrap address limit', 'memory span outside');
  B := CodeAllocRW(X64, 'VirtualAlloc'); Returned('RW allocation remains usable', 42);
  B := CodeAllocExec(X64, 'VirtualAlloc'); Returned('explicit executable guest allocation', $20000000);
  B := CodeAllocReserve(X64, 'VirtualAlloc'); PolicyDenied('unsupported allocation mode rejected', 'only combined reserve/commit');
  B := CodeAllocImage(X64, 'VirtualAlloc'); Denied('fixed mapping cannot overlap image', 'mapping overlaps');
  B := CodeAllocStack(X64, 'VirtualAlloc'); Denied('fixed mapping cannot overlap stack', 'mapping overlaps');
  B := CodeAllocUnaligned(X64, 'VirtualAlloc'); Denied('unaligned fixed mapping rejected', 'invalid fixed allocation range');
  // NativeLens change: in the 64 bit interpreter a fixed address above the memory of the made-up machine is not kept (the block comes from the heap, as in the basic interpreter)
  B := CodeAllocHeapCollision(X64, 'VirtualAlloc'); Denied('automatic allocation cannot alias existing mapping', 'mapping overlaps');
  B := CodeCallApi(X64, 'VirtualProtectEx'); PolicyDenied('external protection change fails closed', 'blocked process/thread');
  // NativeLens change: VirtualFree and HeapFree are answered locally with success (nothing is given back)
  B := CodeCallApi(X64, 'HeapReAlloc'); PolicyDenied('unimplemented reallocation fails closed', 'not supported');
end;

var B: TBytes; R: TEmuResult; L: TEmuLimits; Ok: Boolean;
begin
  try
    Emu64ModuleDir := '';
    TestArch(False); TestArch(True);
    L := EmuDefaultLimits; L.MaxSteps := 100; L.MaxMilliseconds := 10000;
    B := CodeReturn42(True);
    Ok := Emu64CallRoutine(B, $2000, [], [], L, R);
    Check((not Ok) and (R.Stop = esMemoryProtection) and HasLog(R, 'denied execute'), 'x64 routine entry honors NX');
    Ok := Emu64CallRoutine(B, $1000, [], [$2000,42], L, R);
    Check((not Ok) and (R.Stop = esMemoryProtection) and HasLog(R, 'denied execute'), 'x64 trusted stub cannot bypass NX');
    Ok := Emu64CallRoutine(B, $1000, [], [High(UInt64),42], L, R);
    Check((not Ok) and (R.Stop = esMemoryProtection) and HasLog(R, 'stub outside image'), 'x64 routine stub RVA overflow rejected');
    SetLength(Emu64Pokes, 2); Emu64Pokes[0] := High(UInt64); Emu64Pokes[1] := 42;
    try
      Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
      Check((not Ok) and (R.Stop = esMemoryProtection) and HasLog(R, 'poke outside image'), 'x64 routine poke RVA overflow rejected');
    finally Emu64Pokes := nil; end;
    B := CodeWriteJumpData(True);
    Ok := Emu64Capture(B, L, R);
    Check((not Ok) and (R.Stop = esMemoryProtection) and (Length(R.Captures) = 0), 'x64 capture preserves protection stop');
    B := CodeAllocHeapCollision(True, 'VirtualAlloc');
    Ok := Emu64CallRoutine(B, $1000, [], [], L, R);
    Check((not Ok) and (R.Stop = esMemoryProtection) and (Length(R.Heap) = 0), 'x64 failed heap mapping not reported as allocated');
    WriteLn('TOTAL: ', Checks, ' checks passed');
  except
    on E: Exception do
    begin
      WriteLn(E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
