program ShimOverlayChecks;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
// Portable checks of AddImportOverlay on synthetic PE32 / PE32+ images: single imports of a library are redirected
// to another library, the other imports and their address table slots stay unchanged.
uses
  {$IFDEF FPC}{$IFDEF UNIX}cwstring,{$ENDIF}{$ENDIF}
  System.SysUtils, NativeLens.PeImportEdit;

var Checks: Integer;
    Image2, Result2: TBytes; Targets2: TArray<TImportOverlayTarget>; Msg2: string;

procedure Check(Condition: Boolean; const MessageText: string);
begin
  Inc(Checks);
  if not Condition then raise Exception.Create(MessageText);
end;

procedure Put(var B: TBytes; At, Size: Integer; Value: UInt64);
begin
  Move(Value, B[At], Size);
end;

const
  // characteristics of the optional last section: read-only data by default
  Funcs: array[0..4] of string = ('CreateFileW', 'ExitProcess', 'GetFileAttributesW', 'GetStdHandle', 'CreateDirectoryW');

// Sections: .text, .idata (read/write, holds the import data) and optionally a read-only .rsrc as the last section.
// Without .rsrc there is room for one more section header; with it the header area is full.
var RsrcChars: Cardinal = $40000040;

function Fixture(Is64, WithRsrc: Boolean): TBytes;
var
  Opt, Tab, SecCount, Step, I, At, DllAt, IntAt, IatAt, Dir: Integer;
  Names: array[0..4] of Integer;
  procedure Section(Index: Integer; const Name: string; Va, Size, Raw, Chars: Cardinal);
  var O, C: Integer;
  begin
    O := Tab + 40 * Index;
    for C := 1 to Length(Name) do Result[O + C - 1] := Ord(Name[C]);
    Put(Result, O + 8, 4, Size); Put(Result, O + 12, 4, Va); Put(Result, O + 16, 4, Size); Put(Result, O + 20, 4, Raw);
    Put(Result, O + 36, 4, Chars);
  end;
begin
  SecCount := 2 + Ord(WithRsrc);
  SetLength(Result, $200 + $200 + $200 + $200 * Ord(WithRsrc));
  FillChar(Result[0], Length(Result), 0);
  Put(Result, 0, 2, $5A4D); Put(Result, $3C, 4, $80); Put(Result, $80, 4, $4550);
  if Is64 then begin Put(Result, $84, 2, $8664); Opt := $F0; Step := 8; end
  else begin Put(Result, $84, 2, $14C); Opt := $E0; Step := 4; end;
  Put(Result, $86, 2, SecCount); Put(Result, $94, 2, Opt); Put(Result, $96, 2, $22);
  Put(Result, $9C, 4, $200);                       // size of code
  Put(Result, $A8, 4, $1000);                      // entry point
  Put(Result, $AC, 4, $1000);                      // base of code
  if Is64 then begin Put(Result, $98, 2, $20B); Put(Result, $B0, 8, $140000000); end
  else begin Put(Result, $98, 2, $10B); Put(Result, $B0, 4, $1000); Put(Result, $B4, 4, $400000); end;
  Put(Result, $B8, 4, $1000);                      // section alignment
  Put(Result, $BC, 4, $200);                       // file alignment
  Put(Result, $D0, 4, $3000 + $1000 * Ord(WithRsrc)); // size of image
  Put(Result, $D4, 4, $200);                       // size of headers
  Put(Result, $DC, 2, 3);                          // subsystem
  Tab := $98 + Opt;
  Section(0, '.text', $1000, $200, $200, $60000020);
  Section(1, '.idata', $2000, $200, $400, $C0000040);
  if WithRsrc then Section(2, '.rsrc', $3000, $200, $600, RsrcChars);
  // .idata at file offset $400: descriptor, null descriptor, INT, IAT, hint/name entries, dll name
  Dir := $98 + 96 + 16 * Ord(Is64);
  Put(Result, Dir - 4, 4, 16);                     // number of data directories
  Put(Result, Dir + 8, 4, $2000);                  // import directory RVA
  Put(Result, Dir + 12, 4, 40);
  DllAt := $400 + $A0;
  Move(PAnsiChar('kernel32.dll')^, Result[DllAt], 12);
  At := $400 + $B0;
  for I := 0 to High(Funcs) do
  begin
    Names[I] := At;
    Move(PAnsiChar(AnsiString(Funcs[I]))^, Result[At + 2], Length(Funcs[I]));
    At := At + 2 + Length(Funcs[I]) + 1; At := (At + 1) and not 1;
  end;
  IntAt := $400 + $28; IatAt := IntAt + (Length(Funcs) + 1) * Step;
  Put(Result, $400, 4, $2000 + (IntAt - $400));                // OriginalFirstThunk
  Put(Result, $400 + 12, 4, $2000 + (DllAt - $400));           // Name
  Put(Result, $400 + 16, 4, $2000 + (IatAt - $400));           // FirstThunk
  for I := 0 to High(Funcs) do
  begin
    Put(Result, IntAt + I * Step, Step, $2000 + (Names[I] - $400));
    Put(Result, IatAt + I * Step, Step, $2000 + (Names[I] - $400));
  end;
end;

procedure CheckOverlay(Is64, WithRsrc: Boolean);
var
  Image, Result: TBytes;
  Before, After: TArray<TImportEntry>;
  Targets: TArray<TImportOverlayTarget>;
  Msg: string;
  I, J, N: Integer;
  Label_: string;
begin
  Label_ := Format('x64=%s rsrc=%s: ', [BoolToStr(Is64, True), BoolToStr(WithRsrc, True)]);
  Image := Fixture(Is64, WithRsrc);
  Before := ReadImports(Image);
  Check((Length(Before) = 1) and (Length(Before[0].Functions) = Length(Funcs)), Label_ + 'fixture imports');
  SetLength(Targets, 3);
  Targets[0].Descriptor := 0; Targets[0].Thunk := 0;   // CreateFileW
  Targets[1].Descriptor := 0; Targets[1].Thunk := 2;   // GetFileAttributesW
  Targets[2].Descriptor := 0; Targets[2].Thunk := 4;   // CreateDirectoryW
  Check(AddImportOverlay(Image, 'NativeLensShim.dll', Targets, Result, Msg), Label_ + 'overlay failed: ' + Msg);
  After := ReadImports(Result);
  Check(Length(After) = 1 + Length(Targets), Label_ + 'descriptor count');
  Check(After[0].Dll = 'kernel32.dll', Label_ + 'original library changed');
  Check(Length(After[0].Functions) = Length(Funcs), Label_ + 'original function count changed');
  for I := 0 to High(Funcs) do Check(After[0].Functions[I] = Funcs[I], Label_ + 'original function changed');
  for N := 0 to High(Targets) do
  begin
    I := 1 + N;
    Check((After[I].Dll = 'NativeLensShim.dll') and (Length(After[I].Functions) = 1), Label_ + 'overlay descriptor shape');
    Check(After[I].Functions[0] = Funcs[Targets[N].Thunk], Label_ + 'overlay function name');
    Check(ImportThunkIatRva(Result, I, 0) = ImportThunkIatRva(Image, 0, Targets[N].Thunk), Label_ + 'overlay slot differs from the original slot');
  end;
  for J := 0 to High(Funcs) do
    Check(ImportThunkIatRva(Result, 0, J) = ImportThunkIatRva(Image, 0, J), Label_ + 'original slot moved');
  Check(Length(Result) > Length(Image), Label_ + 'image did not grow');
  // a second overlay on the result also works (the table is copied again)
  SetLength(Targets, 1); Targets[0].Descriptor := 0; Targets[0].Thunk := 1;
  Check(AddImportOverlay(Result, 'Other.dll', Targets, Image, Msg), Label_ + 'second overlay failed: ' + Msg);
  Check(Length(ReadImports(Image)) = 5, Label_ + 'second overlay descriptor count');
  // refusals
  SetLength(Targets, 1); Targets[0].Descriptor := 5; Targets[0].Thunk := 0;
  Check(not AddImportOverlay(Result, 'X.dll', Targets, Image, Msg), Label_ + 'bad descriptor accepted');
  Targets[0].Descriptor := 0; Targets[0].Thunk := 99;
  Check(not AddImportOverlay(Result, 'X.dll', Targets, Image, Msg), Label_ + 'bad thunk accepted');
  Check(not AddImportOverlay(Result, 'X.dll', nil, Image, Msg), Label_ + 'empty target list accepted');
end;

begin
  try
    CheckOverlay(False, False); CheckOverlay(True, False);
    CheckOverlay(False, True); CheckOverlay(True, True);
    // the last section may also be executable (code is readable); a discarded last section is refused
    RsrcChars := $60000020;
    CheckOverlay(False, True); CheckOverlay(True, True);
    RsrcChars := $42000040;
    Image2 := Fixture(True, True);
    SetLength(Targets2, 1); Targets2[0].Descriptor := 0; Targets2[0].Thunk := 0;
    Check(not AddImportOverlay(Image2, 'NativeLensShim.dll', Targets2, Result2, Msg2), 'discardable last section accepted');
    Check(Pos('discarded', Msg2) > 0, 'discardable last section: message');
    RsrcChars := $40000040;
    Writeln('PASS import overlay (PE32/PE32+, with a new section and in the last section); ', Checks, ' assertions');
  except
    on E: Exception do begin Writeln('FAIL ', E.Message); Halt(1); end;
  end;
end.
