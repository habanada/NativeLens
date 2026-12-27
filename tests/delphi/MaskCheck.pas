// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MaskCheck;
{$MODE DELPHIUNICODE}
// MaskCheck <image> <map>: checks the operand decoder of NativeLens.Delphi.CodeMask against the base relocation table of the file (the places that the linker
// itself marked as addresses). Every routine of the MAP (segment 0001) is decoded from its start to the start of the next one.
//   absolute fields found / of which marked by the linker (true) / not marked (false: a constant that looks like an address)
//   places marked by the linker inside decoded instructions that the decoder did not take as an address (missed)
//   places marked by the linker in bytes that were not decoded (data inside code, jump tables, unknown opcodes)
//   how much of the code bytes of the routines could be decoded
uses SysUtils, Classes, Generics.Collections, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.CodeMask;

var
  Image: TDelphiImage;
  Stream: TFileStream;
  Bytes: TBytes;
  Map: TStringList;
  Starts: TList<Int64>;
  Skip: TList<Boolean>;
  IsLabel: Boolean;
  Shown: Integer = 0;
  Hit: Boolean;
  TextRVA: Int64;
  I, J, K: Integer;
  S, Off: string;
  V: Int64;
  Inside: Boolean;
  Span: TDelphiSpan;
  Cur, Last, Limit: NativeInt;
  Insn: TCodeInstruction;
  RVA: Cardinal;
  AbsFound, AbsTrue, AbsFalse, RelFields, Missed, InData, Decoded, Total, StopCount, RoutineCount: Int64;
  Covered: array of Boolean;
  Start, Stop: Int64;
  P: Integer;
begin
  if ParamCount < 2 then Halt(2);
  Stream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(Bytes, Stream.Size);
  Stream.ReadBuffer(Bytes[0], Stream.Size);
  Stream.Free;
  Image := TDelphiImage.Create(Bytes);
  WriteLn('base relocations in the file: ', Length(Image.BaseRelocations));
  Map := TStringList.Create;
  Starts := TList<Int64>.Create;
  Skip := TList<Boolean>.Create;
  Map.LoadFromFile(ParamStr(2));
  TextRVA := 0;
  Inside := False;
  for I := 0 to Map.Count - 1 do
  begin
    S := Map[I];
    if (TextRVA = 0) and (Pos(' 0001:', S) = 1) and (Pos('CODE', S) > 0) then
    begin
      Off := Trim(Copy(S, 7, 32));
      P := Pos(' ', Off);
      if P > 0 then Off := Copy(Off, 1, P - 1);
      if TryStrToInt64('$' + Off, V) then
        if V >= Int64(Image.ImageBase) then TextRVA := V - Int64(Image.ImageBase) else TextRVA := Image.Sections[0].RVA + V;
      Continue;
    end;
    if Pos('Publics by Value', S) > 0 then
    begin
      Inside := True;
      Continue;
    end;
    if Inside and (Pos(' 0001:', S) = 1) and (Length(S) > 15) and TryStrToInt64('$' + Copy(S, 7, 8), V) then
      if (Starts.Count = 0) or (Starts[Starts.Count - 1] <> TextRVA + V) then
      begin
        Starts.Add(TextRVA + V);
        IsLabel := (Pos('..', S) > 0) or (Pos('$', S) > 0);
        Skip.Add(IsLabel);
      end;
  end;
  AbsFound := 0; AbsTrue := 0; AbsFalse := 0; RelFields := 0; Missed := 0; InData := 0; Decoded := 0; Total := 0; StopCount := 0; RoutineCount := 0;
  for I := 0 to Starts.Count - 2 do
  begin
    Start := Starts[I];
    Stop := Starts[I + 1];
    if Skip[I] or (Stop <= Start) or (Stop - Start > 65536) or not Image.IsCode(Cardinal(Start)) or not Image.Map(Cardinal(Start), Integer(Stop - Start), Span) then Continue;
    Inc(RoutineCount);
    Total := Total + (Stop - Start);
    SetLength(Covered, Stop - Start);
    for J := 0 to High(Covered) do Covered[J] := False;
    Cur := Span.Offset;
    Last := Span.Offset + Span.Size;
    Limit := Last;
    while Cur < Last do
    begin
      if not DecodeCodeInstruction(Bytes, Cur, Limit, Image.Width, Insn) then
      begin
        Inc(StopCount);
        Break;
      end;
      if Cur + Insn.Length > Last then Break;
      for J := 0 to Insn.Length - 1 do Covered[Cur - Span.Offset + J] := True;
      Decoded := Decoded + Insn.Length;
      // a place the linker marked inside this instruction that is not one of the fields found: print the first ones
      if Shown < 40 then
        for K := 0 to Insn.Length - 4 do
          if Image.IsRelocated(Cardinal(Start + (Cur - Span.Offset) + K)) then
          begin
            Hit := False;
            for J := 0 to Insn.FieldCount - 1 do
              if Insn.Fields[J].Pos = K then Hit := True;
            if not Hit then
            begin
              Write('missed at ', IntToHex(Start + (Cur - Span.Offset), 8), ' +', K, ': ');
              for J := 0 to Insn.Length - 1 do Write(IntToHex(Bytes[Cur + J], 2), ' ');
              WriteLn;
              Inc(Shown);
            end;
          end;
      for K := 0 to Insn.FieldCount - 1 do
      begin
        if Insn.Fields[K].Kind = cmRelative then Inc(RelFields)
        else if Insn.Fields[K].Kind = cmAbsolute then
        begin
          Inc(AbsFound);
          RVA := Cardinal(Start + (Cur - Span.Offset) + Insn.Fields[K].Pos);
          if Image.IsRelocated(RVA) then Inc(AbsTrue) else Inc(AbsFalse);
        end;
      end;
      Inc(Cur, Insn.Length);
    end;
    // the places that the linker marked in this routine
    for J := 0 to Integer(Stop - Start) - 4 do
    begin
      RVA := Cardinal(Start + J);
      if Image.IsRelocated(RVA) then
      begin
        if not Covered[J] then Inc(InData);
      end;
    end;
  end;
  // misses: relocations inside decoded instructions minus the true absolute fields
  WriteLn('routines checked: ', RoutineCount, '; code bytes ', Total, ', decoded ', Decoded, Format(' (%.1f%%)', [100.0 * Decoded / (Total + 0.0001)]), '; decoder stopped in ', StopCount, ' routines');
  WriteLn('relative fields (E8, E9, 0F 8x): ', RelFields);
  WriteLn('absolute fields found: ', AbsFound, '; marked by the linker: ', AbsTrue, '; not marked (constants that look like addresses): ', AbsFalse);
  WriteLn('relocations in bytes that were not decoded (data in code, jump tables): ', InData);
  // all relocations in the code range of the decoded routines
  Missed := 0;
  for I := 0 to Starts.Count - 2 do
  begin
    Start := Starts[I];
    Stop := Starts[I + 1];
    if Skip[I] or (Stop <= Start) or (Stop - Start > 65536) then Continue;
    for J := 0 to Integer(Stop - Start) - 4 do
      if Image.IsRelocated(Cardinal(Start + J)) then Inc(Missed);
  end;
  WriteLn('all relocations in these routines: ', Missed, '  => found by the decoder: ', AbsTrue, Format(' (%.1f%%)', [100.0 * AbsTrue / (Missed + 0.0001)]));
end.
