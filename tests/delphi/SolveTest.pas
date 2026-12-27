// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SolveTest;

// Checks NativeLens.TransformSolve with data that is made unreadable by each kind of method and a key that lies in an "image" among other texts.
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform SolveTest.pas
{$mode delphiunicode}
uses SysUtils, Classes, NativeLens.Transform, NativeLens.TransformSolve, NativeLens.SolveBlocks;

var
  GFailed, GChecked: Integer;
  GPlain, GImage: TBytes;

function Bytes(const S: string): TBytes;
var I: Integer;
begin
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do Result[I - 1] := Ord(S[I]);
end;

function Hex(const B: TBytes): string;
var I: Integer;
begin
  Result := '';
  for I := 0 to High(B) do Result := Result + LowerCase(IntToHex(B[I], 2));
end;

function Apply(const AIn: TBytes; const AChain: string): TBytes;
var Steps: TTransformSteps; Err, Log: string;
begin
  if not ParseTransformChain(AChain, Steps, Err) then begin WriteLn('chain error ', Err); Halt(2); end;
  if not ApplyTransformChain(AIn, Steps, Result, Err, Log) then begin WriteLn('apply error ', Err, ' in ', AChain); Halt(2); end;
end;

function Cat(const A, B: TBytes): TBytes;
begin
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then Move(B[0], Result[Length(A)], Length(B));
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

procedure Check(const AName: string; const AData: TBytes; const AWantMethod, AWantKey: string);
var
  O: TSolveOptions; St: TSolveStats; H: TSolveHits; I: Integer; Found: Boolean;
begin
  Inc(GChecked);
  O := DefaultSolveOptions;
  O.Threads := 4;
  H := SolveData(AData, GImage, O, St);
  Found := False;
  for I := 0 to High(H) do
    if SameBytes(H[I].Output, GPlain) and (Pos(AWantMethod, H[I].Method) = 1) and ((AWantKey = '') or (H[I].KeyText = AWantKey)) then Found := True;
  if Found then WriteLn('ok   ', AName, '  (', Length(H), ' hits, ', St.Tries, ' tries, ', St.Seconds:0:1, ' s)')
  else begin Inc(GFailed); WriteLn('FAIL ', AName, '  (', Length(H), ' hits)'); for I := 0 to High(H) do WriteLn('       ', H[I].Method, ' ', H[I].KeyText, ' ', H[I].Chain); end;
end;

var
  Text: string;
  Iv: TBytes;
  I: Integer;
  Blocks: TSolveBlocks;
  Long, Short: TBytes;
  O2: TSolveOptions;
  St2, St3: TSolveStats;
  Parts: array of TSolveHits;
  Merged, Back: TSolveHits;
begin
  Text := '#BEGIN CONFIG --' + #10 + 'MUTEX={ABC-123}' + #10 + 'HOST={example.invalid:8080|192.0.2.7:443}' + #10 + 'KEYNAME={Task}' + #10 + 'DELAY={30}' + #10 +
    'The quick brown fox jumps over the lazy dog, again and again, to make the block long enough.' + #10;
  GPlain := Bytes(Text);
  // an "image": random bytes with texts among them; the key is `Sup3rKey#-` and 12 behind it
  GImage := Bytes('MZ' + #0#0#0 + 'garbage' + #0 + 'GetProcAddress' + #0 + 'Sup3rKey#-' + #0 + 'kernel32.dll' + #0 + 'Pass1234word' + #0 + 'abcdefghijklmnop' + #0 + '12' + #0 + 'des8key!' + #0 + 'Software\Test' + #0);
  SetLength(Iv, 16);
  for I := 0 to 15 do Iv[I] := Byte(I * 7 + 3);

  Check('xor one byte', Apply(GPlain, 'xor 5a'), 'xor', '5A');
  Check('add one byte', Apply(GPlain, 'sub 17'), 'add', '17');
  Check('rc4, key in the image', Apply(GPlain, 'rc4 ' + Hex(Bytes('Sup3rKey#-12'))), 'rc4', 'Sup3rKey#-12');
  Check('rc4 on hex text', Bytes(Hex(Apply(GPlain, 'rc4 ' + Hex(Bytes('Sup3rKey#-12'))))), 'rc4', 'Sup3rKey#-12');
  Check('rc4 on base64 text', Apply(Apply(GPlain, 'rc4 ' + Hex(Bytes('Pass1234word'))), 'base64'), 'rc4', 'Pass1234word');
  Check('xor with a text key', Apply(GPlain, 'xorstr Pass1234word'), 'xorstr', 'Pass1234word');
  Check('aes ecb, 16 byte key in the image', Apply(GPlain, 'aes ' + Hex(Bytes('abcdefghijklmnop')) + ' enc ecb'), 'aes', 'abcdefghijklmnop');
  Check('aes cbc, IV in front', Cat(Iv, Apply(GPlain, 'aes ' + Hex(Bytes('abcdefghijklmnop')) + ' ' + Hex(Iv) + ' enc')), 'aes', 'abcdefghijklmnop');
  Check('blowfish ecb, key in the image', Apply(GPlain, 'blowfish ' + Hex(Bytes('Pass1234word')) + ' enc ecb'), 'blowfish', 'Pass1234word');
  Check('des cbc, IV zero', Apply(GPlain, 'des ' + Hex(Bytes('des8key!')) + ' 0000000000000000 enc'), 'des', 'des8key!');
  Check('3des ecb', Apply(GPlain, '3des ' + Hex(Bytes('abcdefghijklmnop')) + ' enc ecb'), '3des', 'abcdefghijklmnop');
  // a repeating xor key that is not in the image (binary data with zeros, and text)
  Check('repeating xor, key of 6 bytes (text)', Apply(GPlain, 'xor ' + Hex(Bytes('qZ!8vK'))), 'xor (repeating', '');
  // longer text: a key of 11 bytes needs about 50 bytes per key byte to be read exactly
  Long := GPlain;
  for I := 1 to 6 do Long := Cat(Long, GPlain);
  Short := GPlain;
  GPlain := Long;
  Check('repeating xor, key of 11 bytes (long text)', Apply(GPlain, 'xor ' + Hex(Bytes('Lq9#x2Wd5Ea'))), 'xor (repeating', '');
  GPlain := Short;
  // a block that holds its own key in front, and at the end
  Check('rc4, key of 16 bytes in front of the data', Cat(Bytes('0123456789abcdef'), Apply(GPlain, 'rc4 ' + Hex(Bytes('0123456789abcdef')))), 'rc4', '');
  Check('xor, key of 8 bytes at the end of the data', Cat(Apply(GPlain, 'xor ' + Hex(Bytes('k3y!8by7'))), Bytes('k3y!8by7')), 'xor', '');
  // the layout of the settings of Remcos: a length byte, the key, the data (rc4)
  Check('rc4, a length byte and a key of 14 bytes in front of the data', Cat(Cat(Bytes(#14), Bytes('RmcKey_9x!Lq#2')), Apply(GPlain, 'rc4 ' + Hex(Bytes('RmcKey_9x!Lq#2')))), 'rc4', '');
  // only the chosen methods are tried
  begin
    O2 := DefaultSolveOptions;
    O2.Threads := 1;
    SetLength(O2.Methods, 1);
    O2.Methods[0] := 'aes';
    Merged := SolveData(Apply(GPlain, 'rc4 ' + Hex(Bytes('Sup3rKey#-12'))), GImage, O2, St2);
    Inc(GChecked);
    if Length(Merged) = 0 then WriteLn('ok   method aes only: no hit for rc4 data') else begin Inc(GFailed); WriteLn('FAIL method filter: ', Length(Merged), ' hits'); end;
    O2.Methods[0] := 'rc4';
    Merged := SolveData(Apply(GPlain, 'rc4 ' + Hex(Bytes('Sup3rKey#-12'))), GImage, O2, St2);
    Inc(GChecked);
    if (Length(Merged) >= 1) and (Merged[0].Method = 'rc4') then WriteLn('ok   method rc4 only: the hit') else begin Inc(GFailed); WriteLn('FAIL method filter rc4'); end;
  end;
  // the search divided in parts finds the same as the whole, and the hits survive the file between a worker and its starter
  begin
    O2 := DefaultSolveOptions;
    O2.Threads := 2;
    SetLength(Parts, 3);
    for I := 0 to 2 do
    begin
      O2.Part := I;
      O2.Parts := 3;
      Parts[I] := SolveData(Apply(GPlain, 'rc4 ' + Hex(Bytes('Sup3rKey#-12'))), GImage, O2, St2);
    end;
    Merged := MergeSolveHits([Parts[0], Parts[1], Parts[2]], 20);
    Inc(GChecked);
    if (Length(Merged) = 1) and SameBytes(Merged[0].Output, GPlain) then WriteLn('ok   three parts together find the hit once')
    else begin Inc(GFailed); WriteLn('FAIL three parts: ', Length(Merged), ' hits'); end;
    Inc(GChecked);
    if SolveHitsFromBytes(SolveHitsToBytes(Merged, St2), Back, St3) and (Length(Back) = 1) and SameBytes(Back[0].Output, GPlain) and (Back[0].KeyText = Merged[0].KeyText) and (Back[0].Chain = Merged[0].Chain) then
      WriteLn('ok   hits written and read back')
    else begin Inc(GFailed); WriteLn('FAIL hits written and read back'); end;
  end;
  // readable data is not a hit for the raw form
  SetLength(Blocks, 0);
  Blocks := ReadSolveBlocks(Bytes('not a pe file'), 1, 1000);
  Inc(GChecked);
  if Length(Blocks) = 0 then WriteLn('ok   no blocks in a file that is no PE file') else begin Inc(GFailed); WriteLn('FAIL blocks of a non-PE file'); end;
  WriteLn(GChecked, ' checks, ', GFailed, ' failed');
  if GFailed > 0 then Halt(1);
end.
