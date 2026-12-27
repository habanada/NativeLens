// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.CodeScan;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Facts per function from the machine code of the program, without a disassembler:
//   functions   starts from the known routines (RTTI methods, virtual methods, init procedures, the entry point) and from the targets of
//               "call rel32" that follow the end of another routine (ret, int3, padding)
//   API calls   call [import slot], and calls of a thunk that jumps through a slot
//   strings     literals whose address is loaded (mov r, imm32 / push imm32 / lea r, [rip+disp32]); a literal is recognised by the header of a Delphi
//               string (reference count -1, length) or by its characters and terminator
// The rules then ask for facts that belong together *inside one function* (the same facts in different functions do not count): a process start
// with a command line string, pipes with a process, a download with an execution and so on. Every finding lists the evidence with the address of
// the instruction. A finding says what the function can do, not that the program does it.
// x86 and x64 only (the byte patterns are those of the Delphi compilers for Windows); other machines give no facts.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources, NativeLens.Delphi.Imports;

type
  TDelphiNamedStart = record
    RVA: Cardinal;
    Name: string;
  end;

  TDelphiEvidenceKind = (ekApi, ekString);

  TDelphiFunctionEvidence = record
    Kind: TDelphiEvidenceKind;
    Text: string;              // "kernel32.CreateProcessW" or the string
    SiteRVA: Cardinal;         // the instruction
    Wide: Boolean;             // a string: UTF-16
  end;

  TDelphiFunctionFacts = record
    StartRVA, EndRVA: Cardinal;
    Name: string;              // from the known starts, empty otherwise
    Evidence: TArray<TDelphiFunctionEvidence>;
  end;

  TDelphiRuleFinding = record
    Rule, Category, Description: string;
    Severity: Integer;         // 1 low, 2 medium, 3 high
    FunctionIndex: Integer;    // in the report's function list
    StartRVA: Cardinal;
    FunctionName: string;
    UnitName: string;          // the unit of the function where it can be told (between two routines of the same unit), else empty
    Evidence: TArray<TDelphiFunctionEvidence>;
  end;

  TDelphiFunctionReport = record
    FunctionCount: Integer;                  // all functions found
    Starts: TArray<Cardinal>;                // their start addresses, sorted
    StartNames: TArray<string>;              // the names that are known for them (empty if not), same order
    Functions: TArray<TDelphiFunctionFacts>; // only those with facts
    Findings: TArray<TDelphiRuleFinding>;
    // findings in the code of units that ship with Delphi (VCL, RTL: for instance GetDC(0) and StretchBlt in Vcl.Graphics): not findings of the program
    LibraryFindings: TArray<TDelphiRuleFinding>;
    ApiSites, StringSites: Integer;
    Limited: Boolean;
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxFunctionStarts = 400000;
  // the distinct facts (API calls, texts) that are kept per function; the command dispatcher of a server holds hundreds. A function that has more loses the extra ones
  // and the report says so; no function is skipped because of it (96 cut the facts of such functions already in a small server)
  MaxFactsPerFunction = 2048;

function ScanDelphiFunctions(Image: TDelphiImage; const Imports: TDelphiImportReport; const Known: TArray<TDelphiNamedStart>): TDelphiFunctionReport;
function DelphiRuleCount: Integer;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

type
  TRule = record
    Name, Category, Description: string;
    Severity: Integer;
    // every group must be satisfied by at least one of its alternatives (lower case, "|" separated; APIs without the A/W suffix, strings as parts)
    ApiGroups: array[0..3] of string;
    StringGroups: array[0..2] of string;
  end;

const
  Rules: array[0..17] of TRule = (
    (Name: 'process-start-with-command'; Category: 'execution'; Description: 'starts a process and has a command line string that is typical for shells and scripts'; Severity: 2;
     ApiGroups: ('createprocess|winexec|shellexecute|shellexecuteex', '', '', '');
     StringGroups: ('cmd.exe|cmd /c|powershell|wscript|cscript|mshta|rundll32|regsvr32|schtasks|.bat|.vbs|.ps1', '', '')),
    (Name: 'process-with-pipes'; Category: 'execution'; Description: 'starts a process and reads its output through a pipe'; Severity: 2;
     ApiGroups: ('createpipe', 'createprocess', 'readfile', '');
     StringGroups: ('', '', '')),
    (Name: 'download-and-execute'; Category: 'downloader'; Description: 'fetches data from the network and starts a process or opens a file'; Severity: 3;
     ApiGroups: ('urldownloadtofile|internetreadfile|internetopenurl|httpsendrequest|winhttpreaddata|urldownloadtocachefile', 'createprocess|winexec|shellexecute|shellexecuteex', '', '');
     StringGroups: ('', '', '')),
    (Name: 'persistence-run-key'; Category: 'persistence'; Description: 'writes a registry value and names the Run key'; Severity: 2;
     ApiGroups: ('regsetvalueex|regcreatekey|regcreatekeyex|regsetvalue', '', '', '');
     StringGroups: ('currentversion\run', '', '')),
    (Name: 'persistence-scheduled-task'; Category: 'persistence'; Description: 'starts a process and names the scheduler tool'; Severity: 2;
     ApiGroups: ('createprocess|winexec|shellexecute|shellexecuteex', '', '', '');
     StringGroups: ('schtasks|taskschd', '', '')),
    (Name: 'clipboard-read'; Category: 'collection'; Description: 'opens the clipboard and reads its data'; Severity: 1;
     ApiGroups: ('openclipboard', 'getclipboarddata', '', '');
     StringGroups: ('', '', '')),
    (Name: 'keyboard-capture'; Category: 'collection'; Description: 'installs a hook and reads key states'; Severity: 3;
     ApiGroups: ('setwindowshookex#wh_keyboard,wh_keyboard_ll,wh_journalrecord', 'getasynckeystate|getkeystate|getkeyboardstate|mapvirtualkey|callnexthookex', '', '');
     StringGroups: ('', '', '')),
    (Name: 'keyboard-capture-hook-type-unresolved'; Category: 'collection'; Description: 'installs a hook whose type is not visible and reads key states'; Severity: 1;
     ApiGroups: ('setwindowshookex#hook type unknown', 'getasynckeystate|getkeystate|getkeyboardstate', '', '');
     StringGroups: ('', '', '')),
    (Name: 'keyboard-hook-installed'; Category: 'collection'; Description: 'installs a keyboard hook (WH_KEYBOARD or WH_KEYBOARD_LL)'; Severity: 2;
     ApiGroups: ('setwindowshookex#wh_keyboard,wh_keyboard_ll', '', '', '');
     StringGroups: ('', '', '')),
    (Name: 'desktop-capture'; Category: 'collection'; Description: 'copies the contents of the whole screen (the DC of the screen is the source of the copy)'; Severity: 3;
     ApiGroups: ('bitblt#source screen dc|stretchblt#source screen dc|printwindow', 'getdc#screen', '', '');
     StringGroups: ('', '', '')),
    (Name: 'screen-dc-and-copy-source-unresolved'; Category: 'collection'; Description: 'takes the DC of the screen and copies pixels; whether the screen DC is the source is not visible'; Severity: 1;
     ApiGroups: ('bitblt#source unresolved|stretchblt#source unresolved', 'getdc#screen', '', '');
     StringGroups: ('', '', '')),
    (Name: 'desktop-capture-through-desktop-window'; Category: 'collection'; Description: 'copies from the DC of the desktop window'; Severity: 3;
     ApiGroups: ('bitblt|stretchblt|printwindow', 'getwindowdc', 'getdesktopwindow', '');
     StringGroups: ('', '', '')),
    (Name: 'clipboard-watch-read-and-write'; Category: 'collection'; Description: 'watches the clipboard, reads it and writes it (a clipboard that is replaced)'; Severity: 3;
     ApiGroups: ('setclipboardviewer|addclipboardformatlistener', 'getclipboarddata', 'setclipboarddata', '');
     StringGroups: ('', '', '')),
    (Name: 'screen-capture'; Category: 'collection'; Description: 'copies the screen or a window into a bitmap'; Severity: 2;
     ApiGroups: ('bitblt|stretchblt|printwindow', 'getdc|getwindowdc|createdc', 'getdesktopwindow|getforegroundwindow', '');
     StringGroups: ('', '', '')),
    (Name: 'remote-memory-injection'; Category: 'injection'; Description: 'allocates and writes memory in another process and starts a thread there'; Severity: 3;
     ApiGroups: ('virtualallocex', 'writeprocessmemory', 'createremotethread|ntcreatethreadex|queueuserapc|setthreadcontext|rtlcreateuserthread', '');
     StringGroups: ('', '', '')),
    (Name: 'file-encryption'; Category: 'impact'; Description: 'walks over files and calls an encryption API'; Severity: 2;
     ApiGroups: ('findfirstfile|findnextfile|findfirstfileex', 'cryptencrypt|bcryptencrypt|cryptacquirecontext|cryptgenkey|cryptimportkey', '', '');
     StringGroups: ('', '', '')),
    (Name: 'browser-credential-files'; Category: 'collection'; Description: 'names the credential files of browsers or wallets and accesses files'; Severity: 3;
     ApiGroups: ('createfile|copyfile|readfile|sqlite3_open', '', '', '');
     StringGroups: ('login data|logins.json|key3.db|key4.db|wallet.dat|\cookies|signons.sqlite', '', '')),
    (Name: 'uac-bypass-registry'; Category: 'privilege'; Description: 'writes the registry and names a program that is started elevated without a prompt'; Severity: 3;
     ApiGroups: ('regsetvalueex|regcreatekey|regcreatekeyex', '', '', '');
     StringGroups: ('eventvwr|fodhelper|sdclt|computerdefaults|ms-settings\shell', '', ''))
  );

function DelphiRuleCount: Integer;
begin
  Result := Length(Rules);
end;

procedure SortCardinals(var A: TArray<Cardinal>; Lo, Hi: Integer);
var
  L, H: Integer;
  Pivot, Tmp: Cardinal;
begin
  while Lo < Hi do
  begin
    L := Lo;
    H := Hi;
    Pivot := A[(Lo + Hi) div 2];
    repeat
      while A[L] < Pivot do Inc(L);
      while A[H] > Pivot do Dec(H);
      if L <= H then
      begin
        Tmp := A[L];
        A[L] := A[H];
        A[H] := Tmp;
        Inc(L);
        Dec(H);
      end;
    until L > H;
    if H - Lo < Hi - L then
    begin
      SortCardinals(A, Lo, H);
      Lo := L;
    end
    else
    begin
      SortCardinals(A, L, Hi);
      Hi := H;
    end;
  end;
end;

function IsPrintableByte(B: Byte): Boolean;
begin
  Result := (B >= 32) and (B < 127);
end;

type
  TScanner = class
  private
    FImage: TDelphiImage;
    FBytes: TBytes;
    FWidth: Integer;
    FImports: TDelphiImportReport;
    FStarts: TList<Cardinal>;
    FStartNames: TDictionary<Cardinal, string>;
    FThunks: TDictionary<Cardinal, Integer>;        // thunk start RVA -> import index
    FStringCache: TDictionary<Cardinal, string>;    // RVA -> text (#1 prefix: wide, '' = not a string)
    FScreenSlots: TDictionary<Cardinal, string>;    // function start -> where the result of GetDC(0) is kept ('|L:-8|R:3|')
    FFacts: TDictionary<Integer, TList<TDelphiFunctionEvidence>>;
    FSortedStarts: TArray<Cardinal>;
    FLimited: Boolean;
    FApiSites, FStringSites: Integer;
    function CodeAt(RVA: Cardinal; out Offset: NativeInt; out Room: NativeInt): Boolean;
    function DecodeString(RVA: Cardinal; out Wide: Boolean): string;
    function FunctionIndexOf(RVA: Cardinal): Integer;
    function ThunkImport(RVA: Cardinal): Integer;
    function FollowsRoutineEnd(At, SectionStart: NativeInt): Boolean;
    function SectionStartOf(RVA: Cardinal): NativeInt;
    procedure AddFact(FnRVA: Cardinal; const Fact: TDelphiFunctionEvidence);
  public
    constructor Create(AImage: TDelphiImage; const AImports: TDelphiImportReport);
    destructor Destroy; override;
    procedure FindStarts(const Known: TArray<TDelphiNamedStart>);
    procedure ScanFacts;
    function Build(Findings: TList<TDelphiRuleFinding>): TDelphiFunctionReport;
  end;

constructor TScanner.Create(AImage: TDelphiImage; const AImports: TDelphiImportReport);
begin
  inherited Create;
  FImage := AImage;
  FBytes := AImage.Bytes;
  FWidth := AImage.Width;
  FImports := AImports;
  FStarts := TList<Cardinal>.Create;
  FStartNames := TDictionary<Cardinal, string>.Create;
  FThunks := TDictionary<Cardinal, Integer>.Create;
  FStringCache := TDictionary<Cardinal, string>.Create;
  FScreenSlots := TDictionary<Cardinal, string>.Create;
  FFacts := TDictionary<Integer, TList<TDelphiFunctionEvidence>>.Create;
end;

destructor TScanner.Destroy;
var
  L: TList<TDelphiFunctionEvidence>;
begin
  for L in FFacts.Values do L.Free;
  FFacts.Free;
  FStringCache.Free;
  FScreenSlots.Free;
  FThunks.Free;
  FStartNames.Free;
  FStarts.Free;
  inherited;
end;

function TScanner.CodeAt(RVA: Cardinal; out Offset: NativeInt; out Room: NativeInt): Boolean;
var
  Span: TDelphiSpan;
begin
  Offset := 0;
  Room := 0;
  Result := FImage.Tail(RVA, Span);
  if Result then
  begin
    Offset := Span.Offset;
    Room := Span.Size;
  end;
end;

// A Delphi string literal: [code page (2), element size (2),] reference count (-1), length, characters, terminator. Without the header a
// zero terminated run of printable characters of at least 4 counts as a string.
function TScanner.DecodeString(RVA: Cardinal; out Wide: Boolean): string;
var
  Offset, Room, I: NativeInt;
  Len, Printable: Integer;
  Cached: string;
  Sec: Cardinal;
  Head: Boolean;
  Text: string;

  function Back(Delta: Integer): Int64;
  begin
    Result := -1;
    if (Offset - Delta >= 0) and (RVA >= Cardinal(Delta)) then Result := Int64(ReadLE(FBytes, Offset - Delta, 4));
  end;

begin
  Wide := False;
  Result := '';
  if FStringCache.TryGetValue(RVA, Cached) then
  begin
    if Cached <> '' then
    begin
      Wide := Cached[1] = #1;
      Result := Copy(Cached, 2, MaxInt);
    end;
    Exit;
  end;
  Sec := RVA;
  if not CodeAt(RVA, Offset, Room) or (Room < 6) then
  begin
    FStringCache.Add(RVA, '');
    Exit;
  end;
  Text := '';
  Head := False;
  // with header: the length is in front of the characters, the reference count in front of the length
  Len := Integer(Back(4));
  if (Back(8) = $FFFFFFFF) and (Len >= 1) and (Len <= 4000) then
  begin
    // ANSI: the characters follow, then a zero
    if (Len + 1 <= Room) then
    begin
      Printable := 0;
      for I := 0 to Len - 1 do
        if IsPrintableByte(FBytes[Offset + I]) or (FBytes[Offset + I] in [9, 10, 13]) then Inc(Printable);
      if (Printable = Len) and (FBytes[Offset + Len] = 0) then
      begin
        Head := True;
        Text := ByteText(FBytes, TDelphiSpan.At(Offset, Len));
      end;
    end;
    // UTF-16
    if (not Head) and (2 * Len + 2 <= Room) then
    begin
      Printable := 0;
      for I := 0 to Len - 1 do
        if (FBytes[Offset + 2 * I + 1] = 0) and (IsPrintableByte(FBytes[Offset + 2 * I]) or (FBytes[Offset + 2 * I] in [9, 10, 13])) then Inc(Printable);
      if (Printable >= Len - Len div 10) and (FBytes[Offset + 2 * Len] = 0) and (FBytes[Offset + 2 * Len + 1] = 0) then
      begin
        Head := True;
        Wide := True;
        SetLength(Text, Len);
        for I := 0 to Len - 1 do Text[I + 1] := Char(Word(FBytes[Offset + 2 * I]) or (Word(FBytes[Offset + 2 * I + 1]) shl 8));
      end;
    end;
  end;
  if not Head then
  begin
    // a plain zero terminated run
    Len := 0;
    while (Len < Room) and (Len < 260) and IsPrintableByte(FBytes[Offset + Len]) do Inc(Len);
    if (Len >= 4) and (Len < Room) and (FBytes[Offset + Len] = 0) then
      Text := ByteText(FBytes, TDelphiSpan.At(Offset, Len))
    else
    begin
      // wide run
      Len := 0;
      while (2 * Len + 1 < Room) and (Len < 260) and (FBytes[Offset + 2 * Len + 1] = 0) and IsPrintableByte(FBytes[Offset + 2 * Len]) do Inc(Len);
      if (Len >= 4) and (2 * Len + 1 < Room) and (FBytes[Offset + 2 * Len] = 0) and (FBytes[Offset + 2 * Len + 1] = 0) then
      begin
        Wide := True;
        SetLength(Text, Len);
        for I := 0 to Len - 1 do Text[I + 1] := Char(FBytes[Offset + 2 * I]);
      end;
    end;
  end;
  if Length(Text) > 240 then Text := Copy(Text, 1, 240);
  if Text = '' then FStringCache.Add(Sec, '')
  else if Wide then FStringCache.Add(Sec, #1 + Text)
  else FStringCache.Add(Sec, #2 + Text);
  Result := Text;
end;

// the import a routine jumps to (jmp [slot]), -1 if the routine is not such a thunk
function TScanner.ThunkImport(RVA: Cardinal): Integer;
var
  At: NativeInt;
  Rm: NativeInt;
  Slot: UInt64;
begin
  Result := -1;
  if CodeAt(RVA, At, Rm) and (Rm >= 6) and (FBytes[At] = $FF) and (FBytes[At + 1] = $25) then
  begin
    if FWidth = 4 then
    begin
      Slot := ReadLE(FBytes, At + 2, 4);
      if Slot < FImage.ImageBase then Exit;
      Slot := Slot - FImage.ImageBase;
    end
    else
      Slot := UInt64(Int64(RVA) + 6 + Int32(Cardinal(ReadLE(FBytes, At + 2, 4))));
    if Slot < High(Cardinal) then Result := FindImportBySlot(FImports, Cardinal(Slot));
  end;
end;

// The bytes in front of a routine: padding (00, 90, CC, 8B C0, 8D 40 00) behind a ret / ret n, or at least two zero bytes (the end of a string or of
// data that the compiler put between the routines)
function TScanner.FollowsRoutineEnd(At, SectionStart: NativeInt): Boolean;
var
  P, Zeros: NativeInt;
begin
  Result := False;
  P := At - 1;
  Zeros := 0;
  while (P >= SectionStart + 3) and (At - P <= 16) do
  begin
    if FBytes[P] = $00 then
    begin
      Inc(Zeros);
      Dec(P);
    end
    else if (FBytes[P] = $90) or (FBytes[P] = $CC) then Dec(P)
    else if (FBytes[P] = $C0) and (FBytes[P - 1] = $8B) then Dec(P, 2)
    else if (FBytes[P] = $40) and (FBytes[P - 1] = $8D) and (Zeros > 0) then Dec(P, 2)
    else Break;
  end;
  if Zeros >= 2 then Exit(True);
  if P < SectionStart + 3 then Exit;
  Result := (FBytes[P] = $C3) or (FBytes[P - 2] = $C2);
end;

// the file offset where the section that holds the address starts (the target of a call can lie in another section than the call)
function TScanner.SectionStartOf(RVA: Cardinal): NativeInt;
var
  S: Integer;
begin
  Result := 0;
  for S := 0 to FImage.SectionCount - 1 do
    if (RVA >= FImage.Sections[S].RVA) and (UInt64(RVA) < UInt64(FImage.Sections[S].RVA) + UInt64(FImage.Sections[S].Raw.Size)) then
      Exit(FImage.Sections[S].Raw.Offset);
end;

procedure TScanner.FindStarts(const Known: TArray<TDelphiNamedStart>);
var
  I, S: Integer;
  Sec: TDelphiSection;
  Off, Last, At: NativeInt;
  Target: Int64;
  T: Cardinal;
  Seen: TDictionary<Cardinal, Boolean>;
  Idx: Integer;
  Rm: NativeInt;
  Dir: TDelphiSpan;
begin
  Seen := TDictionary<Cardinal, Boolean>.Create;
  try
    for I := 0 to High(Known) do
      if not Seen.ContainsKey(Known[I].RVA) then
      begin
        Seen.Add(Known[I].RVA, True);
        FStarts.Add(Known[I].RVA);
        FStartNames.AddOrSetValue(Known[I].RVA, Known[I].Name);
      end;
    // 64 bit: the exception directory lists the start of every routine that has a frame
    if (FImage.Container = dcPE) and (FImage.Width = 8) and (FImage.ExceptionRVA <> 0) and FImage.Tail(FImage.ExceptionRVA, Dir) then
    begin
      Idx := 0;
      while (NativeInt(Idx + 1) * 12 <= Dir.Size) and (NativeInt(Idx + 1) * 12 <= NativeInt(FImage.ExceptionSize)) and (FStarts.Count < MaxFunctionStarts) do
      begin
        T := Cardinal(ReadLE(FBytes, Dir.Offset + Idx * 12, 4));
        if (T <> 0) and FImage.IsCode(T) and not Seen.ContainsKey(T) then
        begin
          Seen.Add(T, True);
          FStarts.Add(T);
        end;
        Inc(Idx);
      end;
    end;
    for S := 0 to FImage.SectionCount - 1 do
    begin
      Sec := FImage.Sections[S];
      if ((Sec.Flags and $20000000) = 0) or (Sec.Raw.Size < 16) then Continue;
      Off := Sec.Raw.Offset;
      Last := Sec.Raw.Offset + Sec.Raw.Size - 5;
      while Off <= Last do
      begin
        if FBytes[Off] = $E8 then
        begin
          At := Off - Sec.Raw.Offset;
          Target := Int64(Sec.RVA) + At + 5 + Int32(Cardinal(ReadLE(FBytes, Off + 1, 4)));
          if (Target > 0) and (Target < Int64($100000000)) and FImage.IsCode(Cardinal(Target)) then
          begin
            T := Cardinal(Target);
            // a thunk (jmp [import slot]) is a routine of its own wherever it lies
            if not Seen.ContainsKey(T) and (ThunkImport(T) >= 0) then
            begin
              Seen.Add(T, True);
              FStarts.Add(T);
            end;
            if not Seen.ContainsKey(T) and (FStarts.Count < MaxFunctionStarts) then
            begin
              // the target must follow the end of another routine: ret, int3, padding
              if CodeAt(T, At, Rm) and (At >= 4) and FollowsRoutineEnd(At, SectionStartOf(T)) then
              begin
                Seen.Add(T, True);
                FStarts.Add(T);
              end;
            end;
          end;
        end;
        Inc(Off);
      end;
    end;
    // thunks: a start that jumps through an import slot
    for I := 0 to FStarts.Count - 1 do
    begin
      Idx := ThunkImport(FStarts[I]);
      if Idx >= 0 then FThunks.AddOrSetValue(FStarts[I], Idx);
    end;
    FSortedStarts := FStarts.ToArray;
    SortCardinals(FSortedStarts, 0, High(FSortedStarts));
  finally
    Seen.Free;
  end;
end;

function TScanner.FunctionIndexOf(RVA: Cardinal): Integer;
var
  Lo, Hi, Mid: Integer;
begin
  // the last start that is not behind the address
  Lo := 0;
  Hi := Length(FSortedStarts) - 1;
  Result := -1;
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if FSortedStarts[Mid] <= RVA then
    begin
      Result := Mid;
      Lo := Mid + 1;
    end
    else Hi := Mid - 1;
  end;
end;

procedure TScanner.AddFact(FnRVA: Cardinal; const Fact: TDelphiFunctionEvidence);
var
  L: TList<TDelphiFunctionEvidence>;
  I: Integer;
begin
  if not FFacts.TryGetValue(Integer(FnRVA), L) then
  begin
    L := TList<TDelphiFunctionEvidence>.Create;
    FFacts.Add(Integer(FnRVA), L);
  end;
  // the same text once per function (the first site)
  for I := 0 to L.Count - 1 do
    if (L[I].Kind = Fact.Kind) and (L[I].Text = Fact.Text) then Exit;
  if L.Count >= MaxFactsPerFunction then
  begin
    FLimited := True;
    Exit;
  end;
  L.Add(Fact);
end;

procedure TScanner.ScanFacts;
var
  S, FI: Integer;
  Sec: TDelphiSection;
  Off, Last: NativeInt;
  SiteRVA, RVA: Cardinal;
  Op1, Op2: Byte;
  Fact: TDelphiFunctionEvidence;
  Target: Int64;
  Idx: Integer;
  Wide: Boolean;
  Text: string;
  Candidate: Boolean;
  Value: UInt64;
  Slot: Int64;
  Slot0, Known0: string;

  // idHook: x86 pushes it last (push imm8 / push imm32 right before the call); x64 puts it into ecx (mov ecx, imm32 / xor ecx, ecx) in front of the call
  function HookTypeText(CallSite: Cardinal): string;
  var
    At, Room: NativeInt;
    K: Integer;
    Id: Int64;
    Found: Boolean;
  begin
    Result := 'hook type unknown';
    Id := -1;
    Found := False;
    if not CodeAt(CallSite, At, Room) or (At < 32) then Exit;
    if FWidth = 4 then
    begin
      if FBytes[At - 2] = $6A then
      begin
        Id := FBytes[At - 1];
        Found := True;
      end
      else if FBytes[At - 5] = $68 then
      begin
        Id := Int32(Cardinal(ReadLE(FBytes, At - 4, 4)));
        Found := True;
      end;
    end
    else
      for K := 5 to 28 do
        if FBytes[At - K] = $B9 then
        begin
          Id := Int32(Cardinal(ReadLE(FBytes, At - K + 1, 4)));
          Found := True;
          Break;
        end
        else if ((FBytes[At - K] = $33) or (FBytes[At - K] = $31)) and (FBytes[At - K + 1] = $C9) then
        begin
          Id := 0;
          Found := True;
          Break;
        end;
    if not Found then Exit;
    case Id of
      0: Result := 'WH_MSGFILTER';
      1: Result := 'WH_JOURNALRECORD';
      2: Result := 'WH_KEYBOARD';
      3: Result := 'WH_GETMESSAGE';
      4: Result := 'WH_CALLWNDPROC';
      5: Result := 'WH_CBT';
      7: Result := 'WH_MOUSE';
      9: Result := 'WH_DEBUG';
      10: Result := 'WH_SHELL';
      12: Result := 'WH_CALLWNDPROCRET';
      13: Result := 'WH_KEYBOARD_LL';
      14: Result := 'WH_MOUSE_LL';
    else
      // not a hook type: what was found in front of the call is not the first argument
      Result := 'hook type unknown';
    end;
  end;

  // 64 bit: a register number of a mov r64, r64 / mov [mem], r64 with REX (bit 2 of the prefix extends the reg field, bit 0 the rm field)
  function RegName64(Num: Integer): string;
  begin
    Result := 'R:' + IntToStr(Num);
  end;

  // where the result of the call at CallSite (eax / rax) is kept next: a local (mov [ebp+d], eax / mov [rbp+d], rax / mov [rsp+d], rax), a register variable or a global
  function ResultSlot(CallSite: Cardinal): string;
  var
    At, Room, Next: NativeInt;
    Rex, Mod_: Byte;
  begin
    Result := '';
    if not CodeAt(CallSite, At, Room) or (Room < 14) then Exit;
    if FWidth = 4 then
    begin
      if (FBytes[At + 5] = $89) and (FBytes[At + 6] = $45) then Result := 'L:' + IntToStr(ShortInt(FBytes[At + 7]))
      else if (FBytes[At + 5] = $89) and (FBytes[At + 6] = $85) then Result := 'L:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, At + 7, 4))))
      else if (FBytes[At + 5] = $8B) and (FBytes[At + 6] = $D8) then Result := 'R:3'
      else if (FBytes[At + 5] = $8B) and (FBytes[At + 6] = $F0) then Result := 'R:6'
      else if (FBytes[At + 5] = $8B) and (FBytes[At + 6] = $F8) then Result := 'R:7'
      else if FBytes[At + 5] = $A3 then Result := 'G:' + IntToStr(ReadLE(FBytes, At + 6, 4));
      Exit;
    end;
    // x64: the call is E8 (a thunk, 5 bytes) or FF 15 (through the import table, 6 bytes); the instruction behind it takes rax
    if FBytes[At] = $E8 then Next := At + 5
    else if (FBytes[At] = $FF) and (FBytes[At + 1] = $15) then Next := At + 6
    else Exit;
    Rex := FBytes[Next];
    if not (Rex in [$48, $49, $4C, $4D]) then Exit;
    Mod_ := FBytes[Next + 2];
    if FBytes[Next + 1] = $89 then
    begin
      if Mod_ = $45 then Result := 'L:' + IntToStr(ShortInt(FBytes[Next + 3]))                    // mov [rbp+d8], rax
      else if Mod_ = $85 then Result := 'L:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, Next + 3, 4))))
      else if (Mod_ = $44) and (FBytes[Next + 3] = $24) then Result := 'S:' + IntToStr(ShortInt(FBytes[Next + 4]))   // mov [rsp+d8], rax
      else if (Mod_ = $84) and (FBytes[Next + 3] = $24) then Result := 'S:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, Next + 4, 4))))
      else if (Mod_ = $05) and (Rex = $48) then Result := 'G:' + IntToStr(Int64(CallSite) + (Next + 7 - At) + Int32(Cardinal(ReadLE(FBytes, Next + 3, 4))))
      else if ((Mod_ and $C0) = $C0) and ((Mod_ shr 3) and 7 = 0) and (Rex in [$48, $49]) then Result := RegName64((Mod_ and 7) + 8 * (Rex and 1));   // mov r, rax
    end
    else if (FBytes[Next + 1] = $8B) and ((Mod_ and $F8) = $C0) and (Rex in [$48, $4C]) then Result := RegName64(((Mod_ shr 3) and 7) + 8 * ((Rex shr 2) and 1));   // mov r, rax
    // only registers that the callee keeps: rbx rsi rdi r12..r15
    if (Length(Result) > 2) and (Result[1] = 'R') and not (StrToIntDef(Copy(Result, 3, 3), -1) in [3, 6, 7, 12, 13, 14, 15]) then Result := '';
  end;

  // 32 bit: the Nth value pushed (counted from the call backwards, 1 = pushed last) as a slot id; '' if the pushes in front of the call cannot be read
  function PushedSlot(CallSite: Cardinal; Nth: Integer): string;
  var
    At, Room, P: NativeInt;
    Count: Integer;
    Slot: string;
  begin
    Result := '';
    if (FWidth <> 4) or not CodeAt(CallSite, At, Room) or (At < 64) then Exit;
    P := At;
    Count := 0;
    while Count < Nth do
    begin
      Slot := '?';
      if (FBytes[P - 2] = $6A) then
      begin
        Slot := 'I';
        Dec(P, 2);
      end
      else if FBytes[P - 5] = $68 then
      begin
        Slot := 'I';
        Dec(P, 5);
      end
      else if (FBytes[P - 3] = $FF) and (FBytes[P - 2] = $75) then
      begin
        Slot := 'L:' + IntToStr(ShortInt(FBytes[P - 1]));
        Dec(P, 3);
      end
      else if (FBytes[P - 6] = $FF) and (FBytes[P - 5] = $B5) then
      begin
        Slot := 'L:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, P - 4, 4))));
        Dec(P, 6);
      end
      else if (FBytes[P - 6] = $FF) and (FBytes[P - 5] = $35) then
      begin
        Slot := 'G:' + IntToStr(ReadLE(FBytes, P - 4, 4));
        Dec(P, 6);
      end
      else if FBytes[P - 1] in [$53, $56, $57] then
      begin
        Slot := 'R:' + IntToStr(FBytes[P - 1] - $50);
        Dec(P, 1);
      end
      else if FBytes[P - 1] = $50 then
      begin
        // push eax: a local loaded into eax in front of it (mov eax, [ebp+d])
        Dec(P, 1);
        if (FBytes[P - 3] = $8B) and (FBytes[P - 2] = $45) then
        begin
          Slot := 'L:' + IntToStr(ShortInt(FBytes[P - 1]));
          Dec(P, 3);
        end
        else Slot := 'E';
      end
      else Exit('');
      Inc(Count);
      if Count = Nth then Exit(Slot);
    end;
  end;

  // the source DC of BitBlt and StretchBlt is the 6th parameter after the destination DC, so the 6th value pushed counted back from the call (the last parameter is pushed first,
  // the destination DC last): is it the result of GetDC(0) of this function?
  // 64 bit: the 6th parameter is the first on the stack, [rsp+28h]: the last write to it in front of the call, as the slot id of its source ('' if it cannot be read)
  function StackSourceSlot(CallSite: Cardinal; FnStart: Cardinal): string;
  var
    At, Room, P, Low, Q: NativeInt;
    Reg: Integer;
    M: Byte;

    function RVAOf(Offset: NativeInt): Int64;
    begin
      Result := Int64(CallSite) - (At - Offset);
    end;

  begin
    Result := '';
    if not CodeAt(CallSite, At, Room) or (At < 32) then Exit;
    Low := At - 160;
    if Int64(CallSite) - FnStart < 160 then Low := At - NativeInt(CallSite - FnStart);
    if Low < 8 then Low := 8;
    P := At - 5;
    while P >= Low do
    begin
      // mov [rsp+28h], r64: REX.W (48, 4C with R), 89, modrm 01 reg 100, SIB 24, 28
      if (FBytes[P] in [$48, $4C]) and (FBytes[P + 1] = $89) and ((FBytes[P + 2] and $C7) = $44) and (FBytes[P + 3] = $24) and (FBytes[P + 4] = $28) then
      begin
        Reg := ((FBytes[P + 2] shr 3) and 7) + 8 * ((FBytes[P] shr 2) and 1);
        if Reg <> 0 then
        begin
          if Reg in [3, 6, 7, 12, 13, 14, 15] then Exit('R:' + IntToStr(Reg));
          Exit('?');
        end;
        // from rax: the instruction in front that loaded it
        Q := P - 4;
        while (Q >= Low) and (Q >= P - 28) do
        begin
          M := FBytes[Q + 2];
          if (FBytes[Q] = $48) and (FBytes[Q + 1] = $8B) and (M = $45) then Exit('L:' + IntToStr(ShortInt(FBytes[Q + 3])))
          else if (FBytes[Q] = $48) and (FBytes[Q + 1] = $8B) and (M = $85) and (Q + 7 <= P) then Exit('L:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, Q + 3, 4)))))
          else if (FBytes[Q] = $48) and (FBytes[Q + 1] = $8B) and (M = $44) and (FBytes[Q + 3] = $24) then Exit('S:' + IntToStr(ShortInt(FBytes[Q + 4])))
          else if (FBytes[Q] = $48) and (FBytes[Q + 1] = $8B) and (M = $84) and (FBytes[Q + 3] = $24) then Exit('S:' + IntToStr(Int32(Cardinal(ReadLE(FBytes, Q + 4, 4)))))
          else if (FBytes[Q] = $48) and (FBytes[Q + 1] = $8B) and (M = $05) then Exit('G:' + IntToStr(RVAOf(Q) + 7 + Int32(Cardinal(ReadLE(FBytes, Q + 3, 4)))))
          else if (FBytes[Q] in [$48, $49]) and (FBytes[Q + 1] = $8B) and ((M and $F8) = $C0) and ((M shr 3) and 7 = 0) then
          begin
            Reg := (M and 7) + 8 * (FBytes[Q] and 1);
            if Reg in [3, 6, 7, 12, 13, 14, 15] then Exit('R:' + IntToStr(Reg));
            Exit('?');
          end;
          Dec(Q);
        end;
        Exit('?');
      end;
      Dec(P);
    end;
  end;

  // the source DC of BitBlt and StretchBlt is the 6th parameter after the destination DC. 32 bit: the 6th value pushed counted back from the call (the last parameter is pushed first,
  // the destination DC last); 64 bit: the write to [rsp+28h]. Is it the result of GetDC(0) of this function?
  function SourceText(CallSite: Cardinal; Nth: Integer; FnStart: Cardinal): string;
  var
    Slot, Known: string;
  begin
    Result := 'source unresolved';
    if FWidth = 4 then Slot := PushedSlot(CallSite, Nth) else Slot := StackSourceSlot(CallSite, FnStart);
    if (Slot = '') or (Slot = 'I') or (Slot = '?') or (Slot = 'E') then Exit;
    if FScreenSlots.TryGetValue(FnStart, Known) and (Pos('|' + Slot + '|', Known) > 0) then Result := 'source screen DC'
    else Result := 'source other DC';
  end;

  // the argument of GetDC: zero (push 0 / xor ecx, ecx right before the call) is the screen
  function DCTypeText(CallSite: Cardinal): string;
  var
    At, Room: NativeInt;
    K: Integer;
  begin
    Result := 'window';
    if not CodeAt(CallSite, At, Room) or (At < 16) then Exit;
    if FWidth = 4 then
    begin
      if (FBytes[At - 2] = $6A) and (FBytes[At - 1] = $00) then Result := 'screen';
    end
    else
      for K := 2 to 8 do
        if ((FBytes[At - K] = $33) or (FBytes[At - K] = $31)) and (FBytes[At - K + 1] = $C9) then
        begin
          Result := 'screen';
          Break;
        end;
  end;

  procedure Api(Index: Integer; Site: Cardinal);
  begin
    FI := FunctionIndexOf(Site);
    if FI < 0 then Exit;
    Fact.Kind := ekApi;
    Fact.Text := ImportDisplayName(FImports.Entries[Index]);
    // GetDC(0) is the DC of the whole screen; with another argument it is the DC of a window
    if (LowerCase(Fact.Text) = 'user32.getdc') then
    begin
      Fact.Text := Fact.Text + '(' + DCTypeText(Site) + ')';
      if DCTypeText(Site) = 'screen' then
      begin
        Slot0 := ResultSlot(Site);
        if Slot0 <> '' then
        begin
          if FScreenSlots.TryGetValue(FSortedStarts[FI], Known0) then FScreenSlots[FSortedStarts[FI]] := Known0 + Slot0 + '|'
          else FScreenSlots.Add(FSortedStarts[FI], '|' + Slot0 + '|');
        end;
      end;
    end;
    // the source of a copy of pixels
    if LowerCase(Fact.Text) = 'gdi32.bitblt' then Fact.Text := Fact.Text + '(' + SourceText(Site, 6, FSortedStarts[FI]) + ')'
    else if LowerCase(Fact.Text) = 'gdi32.stretchblt' then Fact.Text := Fact.Text + '(' + SourceText(Site, 6, FSortedStarts[FI]) + ')';
    // the kind of hook is the first argument of SetWindowsHookEx
    if Pos('setwindowshookex', LowerCase(Fact.Text)) > 0 then Fact.Text := Fact.Text + '(' + HookTypeText(Site) + ')';
    Fact.SiteRVA := Site;
    Fact.Wide := False;
    AddFact(FSortedStarts[FI], Fact);
    Inc(FApiSites);
  end;

begin
  for S := 0 to FImage.SectionCount - 1 do
  begin
    Sec := FImage.Sections[S];
    if ((Sec.Flags and $20000000) = 0) or (Sec.Raw.Size < 8) then Continue;
    Off := Sec.Raw.Offset + 2;
    Last := Sec.Raw.Offset + Sec.Raw.Size - 6;
    while Off <= Last do
    begin
      Op1 := FBytes[Off - 1];
      Op2 := FBytes[Off - 2];
      // Off is the first byte of a 4 byte value; Op1 the byte before it
      SiteRVA := Sec.RVA + Cardinal(Off - 1 - Sec.Raw.Offset);
      // calls through the import address table and calls of a thunk
      if (FWidth = 4) and (Op2 = $FF) and (Op1 = $15) then
      begin
        Value := ReadLE(FBytes, Off, 4);
        if Value >= FImage.ImageBase then
        begin
          Idx := FindImportBySlot(FImports, Cardinal(Value - FImage.ImageBase));
          if Idx >= 0 then Api(Idx, SiteRVA - 1);
        end;
      end
      else if (FWidth = 8) and (Op2 = $FF) and (Op1 = $15) then
      begin
        Slot := Int64(SiteRVA) + 5 + Int32(Cardinal(ReadLE(FBytes, Off, 4)));
        if (Slot > 0) and (Slot < Int64($100000000)) then
        begin
          Idx := FindImportBySlot(FImports, Cardinal(Slot));
          if Idx >= 0 then Api(Idx, SiteRVA - 1);
        end;
      end
      else if Op1 = $E8 then
      begin
        Target := Int64(SiteRVA) + 5 + Int32(Cardinal(ReadLE(FBytes, Off, 4)));
        if (Target > 0) and (Target < Int64($100000000)) and FThunks.TryGetValue(Cardinal(Target), Idx) then Api(Idx, SiteRVA);
      end;
      // addresses of strings
      Candidate := False;
      if FWidth = 4 then
      begin
        // mov r32, imm32 (B8..BF), push imm32 (68), mov/lea r32, [abs32] (8B/8D/89 modrm 05..3D)
        if (Op1 in [$B8..$BF]) or (Op1 = $68) then Candidate := True
        else if (Op1 in [$05, $0D, $15, $1D, $25, $2D, $35, $3D]) and (Op2 in [$8B, $8D, $89]) then Candidate := True;
        if Candidate then
        begin
          Value := ReadLE(FBytes, Off, 4);
          if (Value >= FImage.ImageBase) and (Value - FImage.ImageBase < High(Cardinal)) then
          begin
            RVA := Cardinal(Value - FImage.ImageBase);
            Text := DecodeString(RVA, Wide);
            if Text <> '' then
            begin
              FI := FunctionIndexOf(SiteRVA);
              if FI >= 0 then
              begin
                Fact.Kind := ekString;
                Fact.Text := Text;
                Fact.SiteRVA := SiteRVA;
                Fact.Wide := Wide;
                AddFact(FSortedStarts[FI], Fact);
                Inc(FStringSites);
              end;
            end;
          end;
        end;
      end
      else
      begin
        // lea / mov r64, [rip+disp32]: modrm mod 00 rm 101 behind 8D or 8B (REX in front)
        if (Op1 in [$05, $0D, $15, $1D, $25, $2D, $35, $3D]) and (Op2 in [$8B, $8D]) then
        begin
          Slot := Int64(SiteRVA) + 4 + 1 + Int32(Cardinal(ReadLE(FBytes, Off, 4)));
          if (Slot > 0) and (Slot < Int64($100000000)) then
          begin
            Text := DecodeString(Cardinal(Slot), Wide);
            if Text <> '' then
            begin
              FI := FunctionIndexOf(SiteRVA);
              if FI >= 0 then
              begin
                Fact.Kind := ekString;
                Fact.Text := Text;
                Fact.SiteRVA := SiteRVA;
                Fact.Wide := Wide;
                AddFact(FSortedStarts[FI], Fact);
                Inc(FStringSites);
              end;
            end;
          end;
        end;
      end;
      Inc(Off);
    end;
  end;
end;

function Group2Match(const Group: string; const Item: string; AsString: Boolean): Boolean;
var
  Start, P: Integer;
  Alt, Detail, Name, Have: string;
begin
  Result := False;
  Start := 1;
  while Start <= Length(Group) do
  begin
    P := Pos('|', Copy(Group, Start, MaxInt));
    if P = 0 then
    begin
      Alt := Copy(Group, Start, MaxInt);
      Start := Length(Group) + 1;
    end
    else
    begin
      Alt := Copy(Group, Start, P - 1);
      Start := Start + P;
    end;
    if Alt = '' then Continue;
    if AsString then
    begin
      if Pos(Alt, Item) > 0 then Exit(True);
    end
    else
    begin
      // an API: the name without module, with or without the A/W suffix; "name#detail1,detail2" also asks for the detail in brackets behind the name
      Detail := '';
      if Pos('#', Alt) > 0 then
      begin
        Detail := Copy(Alt, Pos('#', Alt) + 1, MaxInt);
        Alt := Copy(Alt, 1, Pos('#', Alt) - 1);
      end;
      Name := Item;
      Have := '';
      if Pos('(', Name) > 0 then
      begin
        Have := Copy(Name, Pos('(', Name) + 1, MaxInt);
        Have := Copy(Have, 1, Length(Have) - 1);
        Name := Copy(Name, 1, Pos('(', Name) - 1);
      end;
      if (Name = Alt) or (Name = Alt + 'a') or (Name = Alt + 'w') or (Name = Alt + 'exa') or (Name = Alt + 'exw') then
        if (Detail = '') or (Pos(',' + Have + ',', ',' + Detail + ',') > 0) then Exit(True);
    end;
  end;
end;

function TScanner.Build(Findings: TList<TDelphiRuleFinding>): TDelphiFunctionReport;
var
  List: TList<TDelphiFunctionFacts>;
  Pair: TPair<Integer, TList<TDelphiFunctionEvidence>>;
  F: TDelphiFunctionFacts;
  I, J, K, R, G, FnIndex: Integer;
  Lower, Dot: string;
  Rule: TRule;
  Found: Boolean;
  Finding: TDelphiRuleFinding;
  Ev: TList<TDelphiFunctionEvidence>;
  Sorted: TArray<TDelphiFunctionFacts>;
  Tmp: TDelphiFunctionFacts;
  Idx: Integer;
begin
  Result := Default(TDelphiFunctionReport);
  Result.FunctionCount := Length(FSortedStarts);
  Result.Starts := FSortedStarts;
  SetLength(Result.StartNames, Length(FSortedStarts));
  for I := 0 to High(FSortedStarts) do FStartNames.TryGetValue(FSortedStarts[I], Result.StartNames[I]);
  Result.ApiSites := FApiSites;
  Result.StringSites := FStringSites;
  Result.Limited := FLimited;
  List := TList<TDelphiFunctionFacts>.Create;
  try
    for Pair in FFacts do
    begin
      F := Default(TDelphiFunctionFacts);
      F.StartRVA := Cardinal(Pair.Key);
      F.Evidence := Pair.Value.ToArray;
      Idx := FunctionIndexOf(F.StartRVA);
      if (Idx >= 0) and (Idx + 1 < Length(FSortedStarts)) then F.EndRVA := FSortedStarts[Idx + 1];
      FStartNames.TryGetValue(F.StartRVA, F.Name);
      List.Add(F);
    end;
    Sorted := List.ToArray;
  finally
    List.Free;
  end;
  // by address
  for I := 1 to High(Sorted) do
  begin
    Tmp := Sorted[I];
    J := I - 1;
    while (J >= 0) and (Sorted[J].StartRVA > Tmp.StartRVA) do
    begin
      Sorted[J + 1] := Sorted[J];
      Dec(J);
    end;
    Sorted[J + 1] := Tmp;
  end;
  Result.Functions := Sorted;
  Ev := TList<TDelphiFunctionEvidence>.Create;
  try
    for FnIndex := 0 to High(Sorted) do
    begin
      for R := 0 to High(Rules) do
      begin
        Rule := Rules[R];
        Ev.Clear;
        Found := True;
        for G := 0 to High(Rule.ApiGroups) do
        begin
          if Rule.ApiGroups[G] = '' then Continue;
          Found := False;
          for K := 0 to High(Sorted[FnIndex].Evidence) do
            if Sorted[FnIndex].Evidence[K].Kind = ekApi then
            begin
              Lower := LowerCase(Sorted[FnIndex].Evidence[K].Text);
              Dot := Copy(Lower, Pos('.', Lower) + 1, MaxInt);
              if Group2Match(Rule.ApiGroups[G], Dot, False) then
              begin
                Ev.Add(Sorted[FnIndex].Evidence[K]);
                Found := True;
                Break;
              end;
            end;
          if not Found then Break;
        end;
        if not Found then Continue;
        for G := 0 to High(Rule.StringGroups) do
        begin
          if Rule.StringGroups[G] = '' then Continue;
          Found := False;
          for K := 0 to High(Sorted[FnIndex].Evidence) do
            if Sorted[FnIndex].Evidence[K].Kind = ekString then
              if Group2Match(Rule.StringGroups[G], LowerCase(Sorted[FnIndex].Evidence[K].Text), True) then
              begin
                Ev.Add(Sorted[FnIndex].Evidence[K]);
                Found := True;
                Break;
              end;
          if not Found then Break;
        end;
        if not Found or (Ev.Count = 0) then Continue;
        Finding := Default(TDelphiRuleFinding);
        Finding.Rule := Rule.Name;
        Finding.Category := Rule.Category;
        Finding.Description := Rule.Description;
        Finding.Severity := Rule.Severity;
        Finding.FunctionIndex := FnIndex;
        Finding.StartRVA := Sorted[FnIndex].StartRVA;
        Finding.FunctionName := Sorted[FnIndex].Name;
        Finding.Evidence := Ev.ToArray;
        Findings.Add(Finding);
      end;
    end;
  finally
    Ev.Free;
  end;
end;

function ScanDelphiFunctions(Image: TDelphiImage; const Imports: TDelphiImportReport; const Known: TArray<TDelphiNamedStart>): TDelphiFunctionReport;
var
  Scanner: TScanner;
  Findings: TList<TDelphiRuleFinding>;
begin
  Result := Default(TDelphiFunctionReport);
  // the byte patterns are those of x86 and x64 code
  if (Image.Container <> dcPE) and not ((Image.Machine = 3) or (Image.Machine = 62) or (Image.Machine = $014C) or (Image.Machine = $8664) or (Image.Machine = $01000007)) then Exit;
  Scanner := TScanner.Create(Image, Imports);
  Findings := TList<TDelphiRuleFinding>.Create;
  try
    Scanner.FindStarts(Known);
    Scanner.ScanFacts;
    Result := Scanner.Build(Findings);
    Result.Findings := Findings.ToArray;
  finally
    Findings.Free;
    Scanner.Free;
  end;
end;

end.
