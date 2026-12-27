program FileProbe;
{$mode objfpc}
{ Harmless probe. Writes <folder>\settings.ini and reads it back.
  Imports are the ordinary kernel32 functions of an FPC program. }
uses Windows;

var
  Path, Dir: UnicodeString;
  H: THandle;
  Attr, Written, ReadCount: DWORD;
  Buf: array[0..63] of AnsiChar;
const
  Text: AnsiString = 'hello from FileProbe';
begin
  if ParamCount < 1 then Halt(2);
  Dir := UnicodeString(ParamStr(1));
  Path := Dir + '\settings.ini';
  Attr := GetFileAttributesW(PWideChar(Path));
  Writeln('attributes before=', Attr);
  if not CreateDirectoryW(PWideChar(Dir), nil) then Writeln('create directory: error=', GetLastError)
  else Writeln('create directory: ok');
  H := CreateFileW(PWideChar(Path), GENERIC_READ or GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if H = INVALID_HANDLE_VALUE then begin Writeln('create failed, error=', GetLastError); Halt(10); end;
  WriteFile(H, Text[1], Length(Text), Written, nil);
  CloseHandle(H);
  Attr := GetFileAttributesW(PWideChar(Path));
  Writeln('attributes after=', Attr);
  if Attr = $FFFFFFFF then Halt(11);
  H := CreateFileW(PWideChar(Path), GENERIC_READ, 1, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if H = INVALID_HANDLE_VALUE then begin Writeln('reopen failed, error=', GetLastError); Halt(12); end;
  FillChar(Buf, SizeOf(Buf), 0); ReadCount := 0;
  ReadFile(H, Buf, SizeOf(Buf) - 1, ReadCount, nil);
  CloseHandle(H);
  Writeln('read=', PAnsiChar(@Buf[0]));
  if PAnsiChar(@Buf[0]) <> Text then Halt(13);
  Writeln('OK');
end.
