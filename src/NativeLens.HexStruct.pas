// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexStruct;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Structures for the hex editor (and Auto, the DLL): a text such as
//
//   struct IMAGE_FILE_HEADER {
//     u16 Machine;
//     u16 NumberOfSections;
//     u32 TimeDateStamp;      // a comment
//     char Name[8];
//   }
//
// is laid over the bytes at a place and gives every field its offset, size and value. Types: u8 u16 u32 u64, i8 i16 i32 i64, f32 f64, char (text), guid, filetime, and the name of
// another structure (it is put in place, the names get a prefix). `name[N]` is an array of N elements. A line `endian be;` makes the numbers big endian (default little).
// C and Windows headers are read too: `typedef struct _IMAGE_FILE_HEADER { WORD Machine; DWORD TimeDateStamp; unsigned char Name[8]; void *Next; } IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;`
// (BYTE WORD DWORD QWORD UCHAR USHORT ULONG ULONGLONG LONG INT SHORT uint8_t ... int64_t float double BOOL; a pointer is 8 bytes, 4 after the line `pointers 4;`; /* */ and // comments and
// # lines are left out). The alias names of a typedef are structures of their own.
// Dynamic structures: `u8 data[len];` an array whose length is an earlier field of the structure, `cstring name;` (zero terminated text), `wstring name;` (UTF-16 text), `pstring
// name;` (a length byte and the text), `if (flags & 1) u32 extra;` a field that is there only when an earlier field has a value (== != & < > <= >=), and `u32 next -> Node;` a field
// whose value is the file offset of a structure that is laid out as well (its fields get the prefix `next->`). Delphi records (`TFoo = packed record A: Word; B: array[0..7] of Byte;
// end;`) are read too.
// Names for numbers: `enum MachineType { 0x14C = I386; 0x8664 = AMD64; }` and `flags FileFlags { 0x2 = EXECUTABLE_IMAGE; 0x2000 = DLL; }` (items divided by ; or ,), used as
// `u16 Machine as MachineType;` (the value shows its name, flags show every set flag). `time32` / `time64` are Unix times, `pack 4;` aligns the fields like a compiler (padding is
// not shown).
// Untrusted data: nothing reads outside the bytes (a field that does not fit is marked), arrays and nesting are limited. The same code runs under Delphi and Free Pascal.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  THexFieldKind = (fkUnsigned, fkSigned, fkFloat, fkChars, fkGuid, fkFileTime, fkStruct, fkCString, fkWString, fkPString, fkTime32, fkTime64);

  THexStructField = record
    Name: string;
    TypeName: string;
    Kind: THexFieldKind;
    // the size of one element in bytes (0 for a structure: its own size)
    ElementSize: Integer;
    Count: Integer;
    Comment: string;
    // the name of an earlier field that holds the number of elements ('' = Count is fixed)
    CountRef: string;
    // a condition: the field exists only if CondName <op> CondValue (CondName '' = always); CondOp is one of = ! & < > l g (l: <=, g: >=)
    CondName: string;
    CondOp: Char;
    CondValue: Int64;
    // the structure at the file offset that the value of this field gives ('' = none)
    Follow: string;
    // the enum or flags that name the values of this field ('' = none)
    EnumName: string;
  end;

  THexEnumItem = record
    Value: UInt64;
    Name: string;
  end;

  THexStructDef = record
    Name: string;
    BigEndian: Boolean;
    Fields: TArray<THexStructField>;
    // 0: a structure; 1: an enum (values with names); 2: flags (bits with names); the items are in EnumItems
    EnumKind: Integer;
    EnumItems: TArray<THexEnumItem>;
    // the alignment of the fields like a compiler's pack (0 or 1: none)
    Pack: Integer;
  end;
  THexStructDefs = TArray<THexStructDef>;

  // one field of a structure that was laid over bytes
  THexFieldValue = record
    Name: string;
    TypeText: string;
    Offset: Int64;
    Size: Integer;
    ValueText: string;
    Comment: string;
    // False when the bytes of the field are not all there
    Complete: Boolean;
  end;
  THexFieldValues = TArray<THexFieldValue>;

const
  MaxStructNesting = 8;
  MaxArrayCount = 65536;

// the definitions in the text; False with the line in AError when something cannot be read
function ParseStructDefs(const AText: string; out ADefs: THexStructDefs; out AError: string): Boolean;

// The fields of structure AName (from ADefs) read from AData at AAt (offsets in the result are AAt + the offset in the structure; AOrigin is added: the file offset of AData[0]).
function ApplyStruct(const ADefs: THexStructDefs; const AName: string; const AData: TBytes; const AAt: Integer; const AOrigin: Int64; out AFields: THexFieldValues;
  out AError: string): Boolean;

// Delphi records as the text of this unit (`TFoo = packed record A: Word; end;` becomes `struct TFoo { u16 A; }`); text without a record comes back as it is
function DelphiRecordsToStructText(const AText: string): string;

// the definitions as text of this unit again (what ParseStructDefs reads); used to save and to convert structures
function StructDefsToText(const ADefs: THexStructDefs): string;

{$IFNDEF FPC}
// the definitions as JSON {"structs":[{"name":..,"endian":"le","fields":[{"name":..,"type":..,"count":..,"countRef":..,"if":"flags & 1","follow":..,"comment":..}]}]} and back
function StructsToJson(const ADefs: THexStructDefs): string;
function StructsFromJson(const AJson: string; out ADefs: THexStructDefs; out AError: string): Boolean;
{$ENDIF}

// the size of a structure in bytes (-1 if a name is not known or the size depends on the bytes)
function StructSize(const ADefs: THexStructDefs; const AName: string): Integer;

// the structures that NativeLens knows without a file: DOS header, PE headers, section header, import and export directories, ZIP, PNG, BMP, ELF
function BuiltInStructText: string;

implementation

uses
  {$IFDEF FPC}Math, StrUtils{$ELSE}System.Math, System.StrUtils, System.DateUtils, System.JSON{$ENDIF}, NativeLens.HexValues;

// the type names of Windows that are pointers or have the size of a pointer
function IsPointerTypeName(const AName: string): Boolean;
var
  L: string;
begin
  L := UpperCase(AName);
  Result := (L = 'PVOID') or (L = 'LPVOID') or (L = 'HANDLE') or (L = 'HMODULE') or (L = 'HINSTANCE') or (L = 'HWND') or (L = 'LPSTR') or (L = 'LPCSTR') or (L = 'LPWSTR') or
    (L = 'LPCWSTR') or (L = 'PCHAR') or (L = 'PWSTR') or (L = 'PCWSTR') or (L = 'PSTR') or (L = 'PCSTR') or (L = 'ULONG_PTR') or (L = 'DWORD_PTR') or (L = 'UINT_PTR') or (L = 'SIZE_T') or
    (L = 'PBYTE') or (L = 'PDWORD') or (L = 'PWORD') or (L = 'LPBYTE') or (L = 'LPDWORD') or (L = 'POINTER') or (L = 'NATIVEINT') or (L = 'NATIVEUINT') or (L = 'PANSICHAR') or
    (L = 'PWIDECHAR') or (L = 'PCHAR');
end;

// the names of C and Windows types as the types of this unit
function CTypeName(const AName: string): string;
var
  L: string;
begin
  L := LowerCase(AName);
  Result := L;
  if (L = 'byte') or (L = 'uchar') or (L = 'uint8_t') or (L = 'uint8') or (L = 'boolean') or (L = 'unsigned char') then Result := 'u8'
  else if (L = 'word') or (L = 'ushort') or (L = 'uint16_t') or (L = 'uint16') or (L = 'wchar') or (L = 'wchar_t') or (L = 'unsigned short') or (L = 'u_short') then Result := 'u16'
  else if (L = 'dword') or (L = 'ulong') or (L = 'uint') or (L = 'uint32_t') or (L = 'uint32') or (L = 'unsigned long') or (L = 'unsigned int') or (L = 'bool') or (L = 'dword32') then Result := 'u32'
  else if (L = 'qword') or (L = 'ulonglong') or (L = 'uint64_t') or (L = 'uint64') or (L = 'ulong64') or (L = 'dword64') or (L = 'unsigned long long') or (L = 'unsigned __int64') then Result := 'u64'
  else if (L = 'schar') or (L = 'int8_t') or (L = 'int8') or (L = 'signed char') then Result := 'i8'
  else if (L = 'short') or (L = 'int16_t') or (L = 'int16') or (L = 'signed short') then Result := 'i16'
  else if (L = 'long') or (L = 'int') or (L = 'int32_t') or (L = 'int32') or (L = 'signed long') or (L = 'signed int') or (L = 'long32') or (L = 'ntstatus') or (L = 'hresult') then Result := 'i32'
  else if (L = 'longlong') or (L = 'int64_t') or (L = 'int64') or (L = 'long64') or (L = 'long long') or (L = '__int64') or (L = 'signed long long') then Result := 'i64'
  else if (L = 'float') or (L = 'single') then Result := 'f32'
  else if (L = 'double') then Result := 'f64'
  else if (L = 'char') or (L = 'ansichar') then Result := 'char'
  else if (L = 'longword') or (L = 'cardinal') then Result := 'u32'
  else if (L = 'shortint') then Result := 'i8'
  else if (L = 'smallint') then Result := 'i16'
  else if (L = 'integer') or (L = 'longint') then Result := 'i32'
  else if (L = 'widechar') then Result := 'u16'
  else if (L = 'tguid') then Result := 'guid'
  else if (L = 'tfiletime') then Result := 'filetime';
end;

function TypeInfoOf(const ATypeName: string; out AKind: THexFieldKind; out ASize: Integer): Boolean;
var
  LName: string;
begin
  LName := CTypeName(ATypeName);
  Result := True;
  ASize := 0;
  AKind := fkStruct;
  if LName = 'u8' then begin AKind := fkUnsigned; ASize := 1; end
  else if LName = 'u16' then begin AKind := fkUnsigned; ASize := 2; end
  else if LName = 'u32' then begin AKind := fkUnsigned; ASize := 4; end
  else if LName = 'u64' then begin AKind := fkUnsigned; ASize := 8; end
  else if LName = 'i8' then begin AKind := fkSigned; ASize := 1; end
  else if LName = 'i16' then begin AKind := fkSigned; ASize := 2; end
  else if LName = 'i32' then begin AKind := fkSigned; ASize := 4; end
  else if LName = 'i64' then begin AKind := fkSigned; ASize := 8; end
  else if LName = 'f32' then begin AKind := fkFloat; ASize := 4; end
  else if LName = 'f64' then begin AKind := fkFloat; ASize := 8; end
  else if LName = 'char' then begin AKind := fkChars; ASize := 1; end
  else if LName = 'guid' then begin AKind := fkGuid; ASize := 16; end
  else if LName = 'filetime' then begin AKind := fkFileTime; ASize := 8; end
  else if LName = 'time32' then begin AKind := fkTime32; ASize := 4; end
  else if LName = 'time64' then begin AKind := fkTime64; ASize := 8; end
  else if LName = 'cstring' then begin AKind := fkCString; ASize := 0; end
  else if LName = 'wstring' then begin AKind := fkWString; ASize := 0; end
  else if LName = 'pstring' then begin AKind := fkPString; ASize := 0; end
  else
    Result := False;
end;

function IsIdentChar(C: Char): Boolean;
begin
  Result := CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_', '.']);
end;

// /* ... */ comments (over several lines too) become blanks; the line breaks stay, so that the line numbers of messages are right
function StripCComments(const AText: string): string;
var
  I: Integer;
  LInComment: Boolean;
begin
  SetLength(Result, Length(AText));
  LInComment := False;
  I := 1;
  while I <= Length(AText) do
  begin
    if LInComment then
    begin
      if (AText[I] = '*') and (I < Length(AText)) and (AText[I + 1] = '/') then
      begin
        Result[I] := ' ';
        Result[I + 1] := ' ';
        Inc(I, 2);
        LInComment := False;
        Continue;
      end;
      if (AText[I] = #10) or (AText[I] = #13) then
        Result[I] := AText[I]
      else
        Result[I] := ' ';
      Inc(I);
      Continue;
    end;
    if (AText[I] = '/') and (I < Length(AText)) and (AText[I + 1] = '*') then
    begin
      LInComment := True;
      Result[I] := ' ';
      Result[I + 1] := ' ';
      Inc(I, 2);
      Continue;
    end;
    Result[I] := AText[I];
    Inc(I);
  end;
end;

// a Delphi type as a type of this unit
function DelphiTypeName(const AType: string): string;
begin
  Result := Trim(AType);
end;

function DelphiRecordsToStructText(const AText: string): string;
var
  LLines, LOut: TStringList;
  I, P, LEq, LRec, LColon, K, LFrom, LTo, LCount: Integer;
  LLine, LLower, LName, LNames, LType, LLow: string;
  LInRecord, LAny: Boolean;
  LParts: TStringList;
begin
  LLower := LowerCase(AText);
  if Pos('record', LLower) = 0 then
    Exit(AText);
  LLines := TStringList.Create;
  LOut := TStringList.Create;
  LParts := TStringList.Create;
  try
    LLines.Text := AText;
    LInRecord := False;
    LAny := False;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      // a // comment stays as a comment of the field
      LLow := LowerCase(Trim(LLine));
      if not LInRecord then
      begin
        LEq := Pos('=', LLine);
        LRec := Pos('record', LowerCase(LLine));
        if (LEq > 0) and (LRec > LEq) and (Pos('//', LLine) = 0) or (LEq > 0) and (LRec > LEq) and (Pos('//', LLine) > LRec) then
        begin
          LName := Trim(Copy(LLine, 1, LEq - 1));
          LOut.Add('struct ' + LName + ' {');
          LInRecord := True;
          LAny := True;
          Continue;
        end;
        // the word "type" in front of the records is no structure
        if LLow <> 'type' then
          LOut.Add(LLine);
        Continue;
      end;
      if (LLow = 'end;') or (LLow = 'end') or (Copy(LLow, 1, 4) = 'end;') then
      begin
        LOut.Add('}');
        LInRecord := False;
        Continue;
      end;
      // a field line: A, B: Word;  C: array[0..7] of Byte;
      P := Pos('//', LLine);
      if P > 0 then
        LLine := Copy(LLine, 1, P - 1);
      LColon := Pos(':', LLine);
      if LColon = 0 then
        Continue;
      LNames := Trim(Copy(LLine, 1, LColon - 1));
      LType := Trim(Copy(LLine, LColon + 1, MaxInt));
      if (LType <> '') and (LType[Length(LType)] = ';') then
        Delete(LType, Length(LType), 1);
      LType := Trim(LType);
      LCount := 1;
      LLow := LowerCase(LType);
      if Copy(LLow, 1, 5) = 'array' then
      begin
        // array[0..7] of Byte
        P := Pos('[', LType);
        K := Pos(']', LType);
        if (P > 0) and (K > P) then
        begin
          LParts.Clear;
          LParts.Text := StringReplace(Copy(LType, P + 1, K - P - 1), '..', sLineBreak, []);
          if LParts.Count = 2 then
          begin
            LFrom := StrToIntDef(StringReplace(Trim(LParts[0]), '$', '$', []), 0);
            LTo := StrToIntDef(StringReplace(Trim(LParts[1]), '$', '$', []), 0);
            LCount := LTo - LFrom + 1;
          end;
          LType := Trim(Copy(LType, Pos(' of ', LowerCase(LType)) + 4, MaxInt));
        end;
      end
      else if Copy(LLow, 1, 7) = 'string[' then
      begin
        // a short string: a length byte and up to N characters
        LCount := StrToIntDef(Copy(LType, 8, Pos(']', LType) - 8), 255) + 1;
        LType := 'char';
      end;
      LParts.Clear;
      LParts.Delimiter := ',';
      LParts.StrictDelimiter := True;
      LParts.DelimitedText := LNames;
      for K := 0 to LParts.Count - 1 do
        if Trim(LParts[K]) <> '' then
          if LCount > 1 then
            LOut.Add('  ' + DelphiTypeName(LType) + ' ' + Trim(LParts[K]) + '[' + IntToStr(LCount) + '];')
          else
            LOut.Add('  ' + DelphiTypeName(LType) + ' ' + Trim(LParts[K]) + ';');
    end;
    if LAny then
      Result := LOut.Text
    else
      Result := AText;
  finally
    LParts.Free;
    LOut.Free;
    LLines.Free;
  end;
end;

function CondToText(const AField: THexStructField): string;
var
  LOp: string;
begin
  if AField.CondName = '' then
    Exit('');
  case AField.CondOp of
    '=': LOp := '==';
    '!': LOp := '!=';
    'l': LOp := '<=';
    'g': LOp := '>=';
  else
    LOp := AField.CondOp;
  end;
  Result := 'if (' + AField.CondName + ' ' + LOp + ' ' + IntToStr(AField.CondValue) + ') ';
end;

function StructDefsToText(const ADefs: THexStructDefs): string;
var
  I, K: Integer;
  LLine: string;
  LField: THexStructField;
  B: TStringBuilder;
begin
  B := TStringBuilder.Create;
  try
    for I := 0 to High(ADefs) do
    begin
      if ADefs[I].EnumKind <> 0 then
      begin
        B.Append(IfThen(ADefs[I].EnumKind = 2, 'flags ', 'enum ')).Append(ADefs[I].Name).Append(' {').AppendLine;
        for K := 0 to High(ADefs[I].EnumItems) do
          B.Append('  0x').Append(IntToHex(ADefs[I].EnumItems[K].Value, 1)).Append(' = ').Append(ADefs[I].EnumItems[K].Name).Append(';').AppendLine;
        B.Append('}').AppendLine;
        Continue;
      end;
      B.Append('struct ').Append(ADefs[I].Name).Append(' {').AppendLine;
      if ADefs[I].BigEndian then
        B.Append('  endian be;').AppendLine;
      if ADefs[I].Pack > 1 then
        B.Append('  pack ').Append(ADefs[I].Pack).Append(';').AppendLine;
      for K := 0 to High(ADefs[I].Fields) do
      begin
        LField := ADefs[I].Fields[K];
        LLine := '  ' + CondToText(LField) + LField.TypeName + ' ' + LField.Name;
        if LField.CountRef <> '' then
          LLine := LLine + '[' + LField.CountRef + ']'
        else if LField.Count > 1 then
          LLine := LLine + '[' + IntToStr(LField.Count) + ']';
        if LField.EnumName <> '' then
          LLine := LLine + ' as ' + LField.EnumName;
        if LField.Follow <> '' then
          LLine := LLine + ' -> ' + LField.Follow;
        LLine := LLine + ';';
        if LField.Comment <> '' then
          LLine := LLine + ' // ' + LField.Comment;
        B.Append(LLine).AppendLine;
      end;
      B.Append('}').AppendLine;
    end;
    Result := B.ToString;
  finally
    B.Free;
  end;
end;

// "name == 5", "flags & 0x10", "size > 0": the field, the operator (= ! & < > l g) and the number
function ParseCondition(const AText: string; out AName: string; out AOp: Char; out AValue: Int64): Boolean;
var
  LText, LNumber: string;
  P: Integer;
begin
  Result := False;
  LText := Trim(AText);
  P := 1;
  while (P <= Length(LText)) and IsIdentChar(LText[P]) do
    Inc(P);
  AName := Copy(LText, 1, P - 1);
  if AName = '' then
    Exit;
  LText := Trim(Copy(LText, P, MaxInt));
  if Copy(LText, 1, 2) = '==' then begin AOp := '='; Delete(LText, 1, 2); end
  else if Copy(LText, 1, 2) = '!=' then begin AOp := '!'; Delete(LText, 1, 2); end
  else if Copy(LText, 1, 2) = '<=' then begin AOp := 'l'; Delete(LText, 1, 2); end
  else if Copy(LText, 1, 2) = '>=' then begin AOp := 'g'; Delete(LText, 1, 2); end
  else if Copy(LText, 1, 1) = '&' then begin AOp := '&'; Delete(LText, 1, 1); end
  else if Copy(LText, 1, 1) = '<' then begin AOp := '<'; Delete(LText, 1, 1); end
  else if Copy(LText, 1, 1) = '>' then begin AOp := '>'; Delete(LText, 1, 1); end
  else if Copy(LText, 1, 1) = '=' then begin AOp := '='; Delete(LText, 1, 1); end
  else
    Exit;
  LNumber := StringReplace(Trim(LText), '0x', '$', [rfIgnoreCase]);
  Result := TryStrToInt64(LNumber, AValue);
end;

// Takes the enum and flags blocks out of the text (comments are already gone) and returns them as definitions; the text without them goes on to the structure parser
function ExtractEnums(const AText: string; out ARest: string; out AEnums: THexStructDefs; out AError: string): Boolean;
var
  LLower: string;
  P, LOpen, LClose, K, LKind, LLine: Integer;
  LName, LBody, LItem, LLeft, LRight: string;
  LDef: THexStructDef;
  LItems: TStringList;
  LItemDef: THexEnumItem;
  LValue: Int64;
  LWordStart: Integer;

  function IsWordAt(const APos: Integer; const AWord: string): Boolean;
  begin
    Result := (Copy(LLower, APos, Length(AWord)) = AWord) and ((APos = 1) or not IsIdentChar(LLower[APos - 1])) and
      (APos + Length(AWord) <= Length(LLower)) and not IsIdentChar(LLower[APos + Length(AWord)]);
  end;

begin
  SetLength(AEnums, 0);
  AError := '';
  ARest := AText;
  Result := True;
  LLower := LowerCase(AText);
  P := 1;
  while P <= Length(LLower) do
  begin
    LKind := 0;
    if IsWordAt(P, 'enum') then
      LKind := 1
    else if IsWordAt(P, 'flags') then
      LKind := 2;
    if LKind = 0 then
    begin
      Inc(P);
      Continue;
    end;
    LWordStart := P;
    LOpen := P;
    while (LOpen <= Length(AText)) and (AText[LOpen] <> '{') and (AText[LOpen] <> ';') do
      Inc(LOpen);
    // an "enum" without a brace is a C type word in a field ("enum E x;"), not a block
    if (LOpen > Length(AText)) or (AText[LOpen] <> '{') then
    begin
      Inc(P);
      Continue;
    end;
    LName := Trim(Copy(AText, P + IfThen(LKind = 1, 4, 5), LOpen - P - IfThen(LKind = 1, 4, 5)));
    LClose := LOpen;
    while (LClose <= Length(AText)) and (AText[LClose] <> '}') do
      Inc(LClose);
    if (LName = '') or (LClose > Length(AText)) then
    begin
      LLine := 1;
      for K := 1 to LWordStart do
        if AText[K] = #10 then
          Inc(LLine);
      AError := 'line ' + IntToStr(LLine) + ': an enum or flags block needs a name and a closing }';
      Exit(False);
    end;
    LBody := Copy(AText, LOpen + 1, LClose - LOpen - 1);
    LDef := Default(THexStructDef);
    LDef.Name := LName;
    LDef.EnumKind := LKind;
    LItems := TStringList.Create;
    try
      LItems.Delimiter := ';';
      LItems.StrictDelimiter := True;
      LItems.DelimitedText := StringReplace(StringReplace(LBody, ',', ';', [rfReplaceAll]), #10, ';', [rfReplaceAll]);
      for K := 0 to LItems.Count - 1 do
      begin
        LItem := Trim(StringReplace(LItems[K], #13, '', [rfReplaceAll]));
        if LItem = '' then
          Continue;
        // "value = NAME" or "NAME = value"
        if Pos('=', LItem) = 0 then
        begin
          AError := 'the item "' + LItem + '" of ' + LName + ' needs a "value = NAME"';
          Exit(False);
        end;
        LLeft := Trim(Copy(LItem, 1, Pos('=', LItem) - 1));
        LRight := Trim(Copy(LItem, Pos('=', LItem) + 1, MaxInt));
        if TryStrToInt64(StringReplace(LLeft, '0x', '$', [rfIgnoreCase]), LValue) then
          LItemDef.Name := LRight
        else if TryStrToInt64(StringReplace(LRight, '0x', '$', [rfIgnoreCase]), LValue) then
          LItemDef.Name := LLeft
        else
        begin
          AError := 'the item "' + LItem + '" of ' + LName + ' has no number';
          Exit(False);
        end;
        LItemDef.Value := UInt64(LValue);
        SetLength(LDef.EnumItems, Length(LDef.EnumItems) + 1);
        LDef.EnumItems[High(LDef.EnumItems)] := LItemDef;
      end;
    finally
      LItems.Free;
    end;
    SetLength(AEnums, Length(AEnums) + 1);
    AEnums[High(AEnums)] := LDef;
    // the block goes (the line breaks stay, so that the line numbers of messages are right)
    for K := LWordStart to LClose do
      if (AText[K] <> #10) and (AText[K] <> #13) then
        ARest[K] := ' ';
    P := LClose + 1;
  end;
end;

function ParseStructDefs(const AText: string; out ADefs: THexStructDefs; out AError: string): Boolean;
var
  LLines: TStringList;
  LEnums: THexStructDefs;
  LNoEnums: string;
  I, P, LLineNo, LPending, LPointerSize: Integer;
  LLine, LComment, LStatement, LRest: string;
  LInside, LFailed, LTypedef: Boolean;
  LDef: THexStructDef;

  procedure Fail(const AMessage: string);
  begin
    if not LFailed then
      AError := 'line ' + IntToStr(LLineNo) + ': ' + AMessage;
    LFailed := True;
  end;

  // "<type> <name>", "<type> <name>[count]", C declarations (const char *name, unsigned char data[8], PVOID Next), "endian be", "pointers 4"
  procedure Field(const AStatement: string);
  var
    LBracket, LNumber, LSize, K: Integer;
    LText, LHead, LType, LName, LCount, LToken: string;
    LField: THexStructField;
    LKind: THexFieldKind;
    LIsPointer: Boolean;
    LTokens: TStringList;
    LCondName, LFollow: string;
    LCondOp: Char;
    LCondValue: Int64;
    LClose, LArrow, LAsPos, LArrowPos: Integer;
    LEnumName: string;
  begin
    LText := Trim(AStatement);
    if LText = '' then
      Exit;
    // a condition in front: if (name op number) <field>
    LCondName := '';
    LCondOp := #0;
    LCondValue := 0;
    if (LowerCase(Copy(LText, 1, 3)) = 'if ') or (LowerCase(Copy(LText, 1, 3)) = 'if(') then
    begin
      LClose := Pos(')', LText);
      if (Pos('(', LText) = 0) or (LClose = 0) then
      begin
        Fail('"if (name == value) <field>;" expected');
        Exit;
      end;
      if not ParseCondition(Copy(LText, Pos('(', LText) + 1, LClose - Pos('(', LText) - 1), LCondName, LCondOp, LCondValue) then
      begin
        Fail('the condition must look like name == 5, flags & 0x10 or size > 0');
        Exit;
      end;
      LText := Trim(Copy(LText, LClose + 1, MaxInt));
    end;
    // names for the number: <field> as EnumName
    LEnumName := '';
    LAsPos := Pos(' as ', LowerCase(LText));
    if LAsPos > 0 then
    begin
      // the enum name stands behind "as", up to the arrow
      LArrowPos := Pos('->', LText);
      if (LArrowPos = 0) or (LArrowPos > LAsPos) then
      begin
        LEnumName := Trim(Copy(LText, LAsPos + 4, IfThen(LArrowPos > 0, LArrowPos - LAsPos - 4, MaxInt)));
        LText := Trim(Copy(LText, 1, LAsPos - 1) + IfThen(LArrowPos > 0, ' ' + Copy(LText, LArrowPos, MaxInt), ''));
      end;
    end;
    // a pointer to a structure: <field> -> Name
    LFollow := '';
    LArrow := Pos('->', LText);
    if LArrow > 0 then
    begin
      LFollow := Trim(Copy(LText, LArrow + 2, MaxInt));
      LText := Trim(Copy(LText, 1, LArrow - 1));
      if (LFollow = '') or not IsIdentChar(LFollow[1]) then
      begin
        Fail('the name of a structure is needed behind ->');
        Exit;
      end;
    end;
    if LowerCase(Copy(LText, 1, 7)) = 'endian ' then
    begin
      LDef.BigEndian := LowerCase(Trim(Copy(LText, 8, MaxInt))) = 'be';
      Exit;
    end;
    if LowerCase(Copy(LText, 1, 5)) = 'pack ' then
    begin
      LDef.Pack := StrToIntDef(Trim(Copy(LText, 6, MaxInt)), 0);
      if not (LDef.Pack in [0, 1, 2, 4, 8, 16]) then
      begin
        Fail('pack takes 1, 2, 4, 8 or 16');
        Exit;
      end;
      Exit;
    end;
    if LowerCase(Copy(LText, 1, 9)) = 'pointers ' then
    begin
      LPointerSize := StrToIntDef(Trim(Copy(LText, 10, MaxInt)), 8);
      if LPointerSize <> 4 then
        LPointerSize := 8;
      Exit;
    end;
    // the part before [count]
    LBracket := Pos('[', LText);
    LCount := '';
    if LBracket > 0 then
    begin
      LHead := Copy(LText, 1, LBracket - 1);
      LCount := Trim(Copy(LText, LBracket + 1, MaxInt));
      if (LCount = '') or (LCount[Length(LCount)] <> ']') then
      begin
        Fail('the array needs a closing ]');
        Exit;
      end;
      LCount := Trim(Copy(LCount, 1, Length(LCount) - 1));
    end
    else
      LHead := LText;
    LIsPointer := Pos('*', LHead) > 0;
    LHead := StringReplace(LHead, '*', ' ', [rfReplaceAll]);
    LHead := StringReplace(LHead, #9, ' ', [rfReplaceAll]);
    LTokens := TStringList.Create;
    try
      LTokens.Delimiter := ' ';
      LTokens.StrictDelimiter := True;
      LTokens.DelimitedText := Trim(LHead);
      LType := '';
      LName := '';
      for K := 0 to LTokens.Count - 1 do
      begin
        LToken := Trim(LTokens[K]);
        if LToken = '' then
          Continue;
        if (LowerCase(LToken) = 'const') or (LowerCase(LToken) = 'volatile') or (LowerCase(LToken) = 'struct') or (LowerCase(LToken) = 'enum') or (LowerCase(LToken) = 'union') then
          Continue;
        // the last word is the name, the words before it are the type
        if LName <> '' then
        begin
          if LType = '' then
            LType := LName
          else
            LType := LType + ' ' + LName;
        end;
        LName := LToken;
      end;
    finally
      LTokens.Free;
    end;
    if (LType = '') or (LName = '') then
    begin
      Fail('"<type> <name>;" expected');
      Exit;
    end;
    LField := Default(THexStructField);
    LField.Name := LName;
    LField.TypeName := LType;
    LField.Comment := LComment;
    LField.Count := 1;
    LField.CondName := LCondName;
    LField.CondOp := LCondOp;
    LField.CondValue := LCondValue;
    LField.Follow := LFollow;
    LField.EnumName := LEnumName;
    // pointers: a star, or a type with the name of a pointer (PVOID, HANDLE, LPSTR ...): the size of a pointer
    if LIsPointer or IsPointerTypeName(LType) then
    begin
      LField.TypeName := 'u' + IntToStr(LPointerSize * 8);
      LType := LField.TypeName;
    end;
    if (LCount <> '') and CharInSet(LCount[1], ['A'..'Z', 'a'..'z', '_']) then
    begin
      // the number of elements is an earlier field
      LField.CountRef := LCount;
    end
    else if LCount <> '' then
    begin
      if not TryStrToInt(StringReplace(LCount, '0x', '$', [rfIgnoreCase]), LNumber) or (LNumber < 1) or (LNumber > MaxArrayCount) then
      begin
        Fail('"' + LCount + '" is not a size between 1 and ' + IntToStr(MaxArrayCount));
        Exit;
      end;
      LField.Count := LNumber;
    end;
    if TypeInfoOf(LType, LKind, LSize) then
    begin
      LField.Kind := LKind;
      LField.ElementSize := LSize;
    end
    else
    begin
      LField.Kind := fkStruct;
      LField.ElementSize := 0;
    end;
    SetLength(LDef.Fields, Length(LDef.Fields) + 1);
    LDef.Fields[High(LDef.Fields)] := LField;
  end;

  // the names behind the } of a typedef: the first name that is no pointer name names the structure when it had no name of its own, the others are copies with that name
  procedure AliasNames(const AText: string);
  var
    LNames: TStringList;
    K: Integer;
    LName: string;
    LCopy: THexStructDef;
  begin
    LNames := TStringList.Create;
    try
      LNames.Delimiter := ',';
      LNames.StrictDelimiter := True;
      LNames.DelimitedText := AText;
      for K := 0 to LNames.Count - 1 do
      begin
        LName := Trim(LNames[K]);
        if (LName = '') or (LName[1] = '*') then
          Continue;
        if ADefs[LPending].Name = '' then
          ADefs[LPending].Name := LName
        else if not SameText(ADefs[LPending].Name, LName) then
        begin
          LCopy := ADefs[LPending];
          LCopy.Name := LName;
          SetLength(ADefs, Length(ADefs) + 1);
          ADefs[High(ADefs)] := LCopy;
        end;
      end;
    finally
      LNames.Free;
    end;
    LPending := -1;
  end;

  // one statement: "struct Name" before a {, a field, the names behind a } or nothing
  procedure Statement(const AText: string; const AEndsWith: Char);
  var
    LText: string;
  begin
    LText := Trim(AText);
    if AEndsWith = '{' then
    begin
      if LInside then
      begin
        Fail('a structure inside a structure is not possible (use its name as a type)');
        Exit;
      end;
      LTypedef := False;
      if LowerCase(Copy(LText, 1, 8)) = 'typedef ' then
      begin
        LTypedef := True;
        LText := Trim(Copy(LText, 9, MaxInt));
      end;
      if (LowerCase(LText) <> 'struct') and (LowerCase(Copy(LText, 1, 7)) <> 'struct ') then
      begin
        Fail('"struct <name> {" expected');
        Exit;
      end;
      LText := Trim(Copy(LText, 7, MaxInt));
      if (LText = '') and not LTypedef then
      begin
        Fail('the structure needs a name');
        Exit;
      end;
      LDef := Default(THexStructDef);
      LDef.Name := LText;
      LInside := True;
      LPending := -1;
      Exit;
    end;
    if LText = '' then
      Exit;
    if not LInside then
    begin
      if LPending >= 0 then
      begin
        AliasNames(LText);
        Exit;
      end;
      Fail('"struct <name> {" expected');
      Exit;
    end;
    Field(LText);
  end;

begin
  SetLength(ADefs, 0);
  AError := '';
  LInside := False;
  LFailed := False;
  LLineNo := 0;
  LTypedef := False;
  LPending := -1;
  LPointerSize := 8;
  LLines := TStringList.Create;
  try
    if not ExtractEnums(StripCComments(DelphiRecordsToStructText(AText)), LNoEnums, LEnums, AError) then
      Exit(False);
    LLines.Text := LNoEnums;
    for I := 0 to LLines.Count - 1 do
    begin
      LLineNo := I + 1;
      LLine := LLines[I];
      LComment := '';
      P := Pos('//', LLine);
      if P > 0 then
      begin
        LComment := Trim(Copy(LLine, P + 2, MaxInt));
        LLine := Copy(LLine, 1, P - 1);
      end;
      // # lines (define, pragma, include) are left out
      if (Trim(LLine) <> '') and (Trim(LLine)[1] = '#') then
        Continue;
      // the characters ; { } divide the statements
      LStatement := '';
      for P := 1 to Length(LLine) do
      begin
        case LLine[P] of
          ';':
            begin
              Statement(LStatement, ';');
              LStatement := '';
            end;
          '{':
            begin
              Statement(LStatement, '{');
              LStatement := '';
            end;
          '}':
            begin
              Statement(LStatement, ';');
              LStatement := '';
              if not LInside then
                Fail('} without a structure')
              else
              begin
                SetLength(ADefs, Length(ADefs) + 1);
                ADefs[High(ADefs)] := LDef;
                LInside := False;
                if LTypedef then
                  LPending := High(ADefs);
              end;
            end;
        else
          LStatement := LStatement + LLine[P];
        end;
        if LFailed then
          Break;
      end;
      if LFailed then
        Exit(False);
      // a rest without ; at the end of the line: "struct Name" with the { in the next line, or the names of a typedef behind a } without ;
      if Trim(LStatement) <> '' then
      begin
        if (LowerCase(Copy(Trim(LStatement), 1, 7)) = 'struct ') and not LInside then
        begin
          if (I + 1 < LLines.Count) and (Trim(LLines[I + 1]) = '{') then
          begin
            LDef := Default(THexStructDef);
            LDef.Name := Trim(Copy(Trim(LStatement), 8, MaxInt));
            LInside := True;
            LLines[I + 1] := '';
          end
          else
            Fail('"{" expected');
        end
        else if (LowerCase(Copy(Trim(LStatement), 1, 8)) = 'typedef ') and not LInside and (I + 1 < LLines.Count) and (Trim(LLines[I + 1]) = '{') then
        begin
          LDef := Default(THexStructDef);
          LTypedef := True;
          LRest := Trim(Copy(Trim(LStatement), 9, MaxInt));
          if LowerCase(Copy(LRest, 1, 6)) = 'struct' then
            LDef.Name := Trim(Copy(LRest, 7, MaxInt));
          LInside := True;
          LLines[I + 1] := '';
        end
        else
          Statement(LStatement, ';');
        if LFailed then
          Exit(False);
      end;
    end;
    if LInside then
    begin
      Fail('the structure ' + LDef.Name + ' has no closing }');
      Exit(False);
    end;
  finally
    LLines.Free;
  end;
  // the enums come behind the structures
  for I := 0 to High(LEnums) do
  begin
    SetLength(ADefs, Length(ADefs) + 1);
    ADefs[High(ADefs)] := LEnums[I];
  end;
  Result := Length(ADefs) > 0;
  if not Result and (AError = '') then
    AError := 'no structure in the text';
end;

function FindDef(const ADefs: THexStructDefs; const AName: string): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(ADefs) do
    if SameText(ADefs[I].Name, AName) then
      Exit(I);
end;

function SizeOfDef(const ADefs: THexStructDefs; const AIndex, ADepth: Integer): Integer;
var
  I, LElement, LOther: Integer;
begin
  Result := 0;
  if ADepth > MaxStructNesting then
    Exit(-1);
  for I := 0 to High(ADefs[AIndex].Fields) do
  begin
    // the fields of a packed structure start at a multiple of their size (up to the pack)
    if (ADefs[AIndex].Pack > 1) and (ADefs[AIndex].Fields[I].Kind <> fkStruct) and (ADefs[AIndex].Fields[I].ElementSize > 1) then
      Result := ((Result + Min(ADefs[AIndex].Pack, ADefs[AIndex].Fields[I].ElementSize) - 1) div Min(ADefs[AIndex].Pack, ADefs[AIndex].Fields[I].ElementSize)) *
        Min(ADefs[AIndex].Pack, ADefs[AIndex].Fields[I].ElementSize);
    // a size that depends on the bytes (a length from a field, a condition, a text of any length) is no fixed size
    if (ADefs[AIndex].Fields[I].CountRef <> '') or (ADefs[AIndex].Fields[I].CondName <> '') or (ADefs[AIndex].Fields[I].Kind in [fkCString, fkWString, fkPString]) then
      Exit(-1);
    if ADefs[AIndex].Fields[I].Kind = fkStruct then
    begin
      LOther := FindDef(ADefs, ADefs[AIndex].Fields[I].TypeName);
      if LOther < 0 then
        Exit(-1);
      LElement := SizeOfDef(ADefs, LOther, ADepth + 1);
      if LElement < 0 then
        Exit(-1);
    end
    else
      LElement := ADefs[AIndex].Fields[I].ElementSize;
    Inc(Result, LElement * ADefs[AIndex].Fields[I].Count);
  end;
end;

function StructSize(const ADefs: THexStructDefs; const AName: string): Integer;
var
  LIndex: Integer;
begin
  LIndex := FindDef(ADefs, AName);
  if LIndex < 0 then
    Exit(-1);
  Result := SizeOfDef(ADefs, LIndex, 0);
end;

function ReadNumber(const AData: TBytes; const AAt, ASize: Integer; const ABig: Boolean): UInt64;
var
  I: Integer;
begin
  Result := 0;
  if ABig then
    for I := 0 to ASize - 1 do
      Result := (Result shl 8) or AData[AAt + I]
  else
    for I := ASize - 1 downto 0 do
      Result := (Result shl 8) or AData[AAt + I];
end;

function FileTimeText(const AValue: UInt64): string;
var
  LDays, LSeconds: Int64;
  LDate: TDateTime;
begin
  // 100 ns steps since 1601-01-01
  if AValue = 0 then
    Exit('0');
  LSeconds := Int64(AValue div 10000000);
  LDays := LSeconds div 86400;
  if (LDays > 2900000) or (LDays < 0) then
    Exit('0x' + IntToHex(AValue, 16));
  LDate := EncodeDate(1601, 1, 1) + LDays + (LSeconds mod 86400) / 86400;
  Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', LDate) + ' UTC';
end;

// the name of a value (an enum) or the names of the set bits (flags), '' when nothing is named
function EnumValueText(const ADef: THexStructDef; const AValue: UInt64): string;
var
  I: Integer;
  LLeft: UInt64;
begin
  Result := '';
  if ADef.EnumKind = 1 then
  begin
    for I := 0 to High(ADef.EnumItems) do
      if ADef.EnumItems[I].Value = AValue then
        Exit(ADef.EnumItems[I].Name);
    Exit;
  end;
  LLeft := AValue;
  for I := 0 to High(ADef.EnumItems) do
    if (ADef.EnumItems[I].Value <> 0) and ((AValue and ADef.EnumItems[I].Value) = ADef.EnumItems[I].Value) then
    begin
      if Result <> '' then
        Result := Result + ' | ';
      Result := Result + ADef.EnumItems[I].Name;
      LLeft := LLeft and not ADef.EnumItems[I].Value;
    end;
  if AValue = 0 then
    for I := 0 to High(ADef.EnumItems) do
      if ADef.EnumItems[I].Value = 0 then
        Exit(ADef.EnumItems[I].Name);
  if (LLeft <> 0) and (Result <> '') then
    Result := Result + ' | 0x' + IntToHex(LLeft, 1)
  else if (LLeft <> 0) and (AValue <> 0) and (Result = '') then
    Result := '';
end;

function ElementText(const AField: THexStructField; const AData: TBytes; const AAt: Integer; const ABig: Boolean): string;
var
  LValue: UInt64;
  LSigned: Int64;
  LSingle: Single;
  LDouble: Double;
  I: Integer;
begin
  case AField.Kind of
    fkUnsigned:
      begin
        LValue := ReadNumber(AData, AAt, AField.ElementSize, ABig);
        if LValue < 10 then
          Result := IntToStr(LValue)
        else
          Result := '0x' + IntToHex(LValue, AField.ElementSize * 2) + ' (' + UIntToStr(LValue) + ')';
      end;
    fkSigned:
      begin
        LValue := ReadNumber(AData, AAt, AField.ElementSize, ABig);
        case AField.ElementSize of
          1: LSigned := ShortInt(LValue);
          2: LSigned := SmallInt(LValue);
          4: LSigned := Integer(LValue);
        else
          LSigned := Int64(LValue);
        end;
        Result := IntToStr(LSigned) + ' (0x' + IntToHex(LValue, AField.ElementSize * 2) + ')';
      end;
    fkFloat:
      begin
        LValue := ReadNumber(AData, AAt, AField.ElementSize, ABig);
        if AField.ElementSize = 4 then
        begin
          Move(LValue, LSingle, 4);
          Result := FloatToStr(LSingle);
        end
        else
        begin
          Move(LValue, LDouble, 8);
          Result := FloatToStr(LDouble);
        end;
      end;
    fkGuid:
      begin
        // Data1 (4), Data2 (2), Data3 (2) as numbers, then 8 bytes in a row
        Result := '{' + IntToHex(ReadNumber(AData, AAt, 4, ABig), 8) + '-' + IntToHex(ReadNumber(AData, AAt + 4, 2, ABig), 4) + '-' +
          IntToHex(ReadNumber(AData, AAt + 6, 2, ABig), 4) + '-' + IntToHex(AData[AAt + 8], 2) + IntToHex(AData[AAt + 9], 2) + '-';
        for I := 10 to 15 do
          Result := Result + IntToHex(AData[AAt + I], 2);
        Result := Result + '}';
      end;
    fkFileTime:
      Result := FileTimeText(ReadNumber(AData, AAt, 8, ABig));
    fkTime32:
      begin
        LValue := ReadNumber(AData, AAt, 4, ABig);
        Result := '0x' + IntToHex(LValue, 8) + ' (' + UIntToStr(LValue) + ')';
        if UnixSecondsText(Int64(LValue)) <> '' then
          Result := Result + ' = ' + UnixSecondsText(Int64(LValue)) + ' UTC';
      end;
    fkTime64:
      begin
        LValue := ReadNumber(AData, AAt, 8, ABig);
        Result := '0x' + IntToHex(LValue, 16);
        if (Int64(LValue) >= 0) and (UnixSecondsText(Int64(LValue)) <> '') then
          Result := Result + ' = ' + UnixSecondsText(Int64(LValue)) + ' UTC';
      end;
  else
    Result := '';
  end;
end;

function CharsText(const AData: TBytes; const AAt, ACount: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to ACount - 1 do
  begin
    if AData[AAt + I] = 0 then
      Break;
    if (AData[AAt + I] >= 32) and (AData[AAt + I] < 127) then
      Result := Result + Char(AData[AAt + I])
    else
      Result := Result + '.';
  end;
  Result := '"' + Result + '"';
end;

function HexBytesText(const AData: TBytes; const AAt, ACount: Integer): string;
var
  I, LShown: Integer;
begin
  Result := '';
  LShown := Min(ACount, 16);
  for I := 0 to LShown - 1 do
  begin
    if I > 0 then
      Result := Result + ' ';
    Result := Result + IntToHex(AData[AAt + I], 2);
  end;
  if ACount > LShown then
    Result := Result + ' ... (' + IntToStr(ACount) + ' bytes)';
end;

function ApplyStruct(const ADefs: THexStructDefs; const AName: string; const AData: TBytes; const AAt: Integer; const AOrigin: Int64; out AFields: THexFieldValues;
  out AError: string): Boolean;
var
  LCount: Integer;

  procedure Add(const AField: THexFieldValue);
  begin
    if LCount > High(AFields) then
      SetLength(AFields, Length(AFields) * 2 + 16);
    AFields[LCount] := AField;
    Inc(LCount);
  end;

  // lays structure AIndex at APos; returns the position behind it
  function Layout(const AIndex, APos, ADepth: Integer; const APrefix: string): Integer;
  var
    I, K, LStep, LOther, LSize, LElements: Integer;
    LField: THexStructField;
    LValue: THexFieldValue;
    LText: string;
    LNames: TArray<string>;
    LValues: TArray<Int64>;
    LPlaced: Integer;
    LNumber: Int64;
    LHaveNumber: Boolean;
    LTarget: Int64;

    function Known(const AName: string; out AValue: Int64): Boolean;
    var
      J: Integer;
    begin
      for J := LPlaced - 1 downto 0 do
        if SameText(LNames[J], AName) then
        begin
          AValue := LValues[J];
          Exit(True);
        end;
      AValue := 0;
      Result := False;
    end;

    function ConditionHolds(const AField: THexStructField; out AKnown: Boolean): Boolean;
    var
      LOfField: Int64;
    begin
      AKnown := Known(AField.CondName, LOfField);
      if not AKnown then
        Exit(False);
      case AField.CondOp of
        '=': Result := LOfField = AField.CondValue;
        '!': Result := LOfField <> AField.CondValue;
        '&': Result := (LOfField and AField.CondValue) <> 0;
        '<': Result := LOfField < AField.CondValue;
        '>': Result := LOfField > AField.CondValue;
        'l': Result := LOfField <= AField.CondValue;
        'g': Result := LOfField >= AField.CondValue;
      else
        Result := False;
      end;
    end;

    procedure Remember(const AName: string; const AValue: Int64);
    begin
      if LPlaced >= Length(LNames) then
      begin
        SetLength(LNames, Length(LNames) * 2 + 8);
        SetLength(LValues, Length(LNames));
      end;
      LNames[LPlaced] := AName;
      LValues[LPlaced] := AValue;
      Inc(LPlaced);
    end;

    // the bytes of a text field that has no fixed length: its size (with the terminator or the length byte) and the text
    function VariableText(const AKind: THexFieldKind; const AAt: Integer; out ASize: Integer; out AText: string): Boolean;
    var
      J, LLen: Integer;
    begin
      Result := False;
      ASize := 0;
      AText := '';
      case AKind of
        fkCString:
          begin
            J := AAt;
            while (J < Length(AData)) and (J - AAt < 65536) and (AData[J] <> 0) do
              Inc(J);
            if J >= Length(AData) then
              Exit;
            ASize := J - AAt + 1;
            AText := CharsText(AData, AAt, J - AAt);
          end;
        fkWString:
          begin
            J := AAt;
            while (J + 1 < Length(AData)) and (J - AAt < 131072) and ((AData[J] <> 0) or (AData[J + 1] <> 0)) do
              Inc(J, 2);
            if J + 1 >= Length(AData) then
              Exit;
            ASize := J - AAt + 2;
            LLen := (J - AAt) div 2;
            AText := '"';
            for J := 0 to LLen - 1 do
              if (AData[AAt + J * 2 + 1] = 0) and (AData[AAt + J * 2] >= 32) and (AData[AAt + J * 2] < 127) then
                AText := AText + Char(AData[AAt + J * 2])
              else
                AText := AText + '.';
            AText := AText + '"';
          end;
        fkPString:
          begin
            if AAt >= Length(AData) then
              Exit;
            LLen := AData[AAt];
            if AAt + 1 + LLen > Length(AData) then
              Exit;
            ASize := 1 + LLen;
            AText := CharsText(AData, AAt + 1, LLen);
          end;
      end;
      Result := True;
    end;

  begin
    Result := APos;
    LPlaced := 0;
    if ADepth > MaxStructNesting then
      Exit;
    for I := 0 to High(ADefs[AIndex].Fields) do
    begin
      if AError <> '' then
        Exit;
      LField := ADefs[AIndex].Fields[I];
      // a condition: the field is there or it is not
      if LField.CondName <> '' then
      begin
        if not ConditionHolds(LField, LHaveNumber) then
        begin
          if not LHaveNumber then
          begin
            AError := 'the condition of ' + LField.Name + ' uses ' + LField.CondName + ', which is no field before it';
            Exit;
          end;
          Continue;
        end;
      end;
      // the number of elements
      LElements := LField.Count;
      if LField.CountRef <> '' then
      begin
        if not Known(LField.CountRef, LNumber) then
        begin
          AError := 'the length of ' + LField.Name + ' uses ' + LField.CountRef + ', which is no number field before it';
          Exit;
        end;
        if (LNumber < 0) or (LNumber > MaxArrayCount) then
        begin
          AError := LField.CountRef + ' = ' + IntToStr(LNumber) + ' is no length between 0 and ' + IntToStr(MaxArrayCount) + ' (' + LField.Name + ')';
          Exit;
        end;
        LElements := Integer(LNumber);
      end;
      if LField.Kind = fkStruct then
      begin
        LOther := FindDef(ADefs, LField.TypeName);
        if LOther < 0 then
        begin
          AError := 'the structure ' + LField.TypeName + ' is not defined';
          Exit;
        end;
        for K := 0 to LElements - 1 do
        begin
          if LElements > 1 then
            Result := Layout(LOther, Result, ADepth + 1, APrefix + LField.Name + '[' + IntToStr(K) + '].')
          else
            Result := Layout(LOther, Result, ADepth + 1, APrefix + LField.Name + '.');
        end;
        Continue;
      end;
      // a packed structure: the field starts at a multiple of its size (up to the pack), relative to the start of the structure
      if (ADefs[AIndex].Pack > 1) and (LField.ElementSize > 1) and not (LField.Kind in [fkCString, fkWString, fkPString]) then
        Inc(Result, ((Min(ADefs[AIndex].Pack, LField.ElementSize) - ((Result - APos) mod Min(ADefs[AIndex].Pack, LField.ElementSize))) mod Min(ADefs[AIndex].Pack, LField.ElementSize)));
      LValue := Default(THexFieldValue);
      LValue.Name := APrefix + LField.Name;
      LValue.Offset := AOrigin + Result;
      LValue.Comment := LField.Comment;
      LValue.TypeText := LField.TypeName;
      if (LField.Count > 1) or (LField.CountRef <> '') then
        LValue.TypeText := LValue.TypeText + '[' + IfThen(LField.CountRef <> '', LField.CountRef, IntToStr(LField.Count)) + ']';
      LHaveNumber := False;
      LNumber := 0;
      if LField.Kind in [fkCString, fkWString, fkPString] then
      begin
        if VariableText(LField.Kind, Result, LSize, LText) then
        begin
          LValue.Size := LSize;
          LValue.Complete := True;
          LValue.ValueText := LText;
        end
        else
        begin
          LSize := 0;
          LValue.Size := 0;
          LValue.Complete := False;
          LValue.ValueText := '(the text does not end inside the bytes)';
        end;
        Add(LValue);
        Inc(Result, LSize);
        Continue;
      end;
      LSize := LField.ElementSize * LElements;
      LValue.Size := LSize;
      LValue.Complete := Result + LSize <= Length(AData);
      if not LValue.Complete then
        LValue.ValueText := '(the bytes end before the field)'
      else if LField.Kind = fkChars then
        LValue.ValueText := CharsText(AData, Result, LElements)
      else if (LElements > 1) and (LField.ElementSize = 1) then
        LValue.ValueText := HexBytesText(AData, Result, LElements)
      else if LElements = 0 then
        LValue.ValueText := '(no elements)'
      else if LElements > 1 then
      begin
        // an array of numbers: the first few
        LText := '';
        LStep := Min(LElements, 8);
        for K := 0 to LStep - 1 do
        begin
          if K > 0 then
            LText := LText + ', ';
          LText := LText + ElementText(LField, AData, Result + K * LField.ElementSize, ADefs[AIndex].BigEndian);
        end;
        if LElements > LStep then
          LText := LText + ', ... (' + IntToStr(LElements) + ' elements)';
        LValue.ValueText := LText;
      end
      else
      begin
        LValue.ValueText := ElementText(LField, AData, Result, ADefs[AIndex].BigEndian);
        // the name of the value (an enum) or the names of the set bits (flags)
        if (LField.EnumName <> '') and (LField.Kind in [fkUnsigned, fkSigned]) then
        begin
          LOther := FindDef(ADefs, LField.EnumName);
          if (LOther >= 0) and (ADefs[LOther].EnumKind <> 0) then
          begin
            LText := EnumValueText(ADefs[LOther], ReadNumber(AData, Result, LField.ElementSize, ADefs[AIndex].BigEndian));
            if LText <> '' then
              LValue.ValueText := LValue.ValueText + ' = ' + LText;
          end;
        end;
        // a number that later fields can use (a length, a condition, a pointer)
        if (LField.Kind in [fkUnsigned, fkSigned]) and (LField.ElementSize <= 8) then
        begin
          LNumber := Int64(ReadNumber(AData, Result, LField.ElementSize, ADefs[AIndex].BigEndian));
          if LField.Kind = fkSigned then
            case LField.ElementSize of
              1: LNumber := ShortInt(LNumber);
              2: LNumber := SmallInt(LNumber);
              4: LNumber := Integer(LNumber);
            end;
          LHaveNumber := True;
        end;
      end;
      Add(LValue);
      if LHaveNumber then
      begin
        Remember(LField.Name, LNumber);
        // a pointer to a structure: lay it out at that file offset (the position here does not move)
        if LField.Follow <> '' then
        begin
          LOther := FindDef(ADefs, LField.Follow);
          if LOther < 0 then
          begin
            AError := 'the structure ' + LField.Follow + ' is not defined';
            Exit;
          end;
          LTarget := LNumber - AOrigin;
          if (LNumber >= AOrigin) and (LTarget <= Length(AData)) and (ADepth < MaxStructNesting) then
            Layout(LOther, Integer(LTarget), ADepth + 1, APrefix + LField.Name + '->');
        end;
      end;
      Inc(Result, LSize);
    end;
  end;

var
  LIndex: Integer;
begin
  SetLength(AFields, 0);
  AError := '';
  LCount := 0;
  LIndex := FindDef(ADefs, AName);
  if LIndex < 0 then
  begin
    AError := 'the structure ' + AName + ' is not defined';
    Exit(False);
  end;
  if (AAt < 0) or (AAt > Length(AData)) then
  begin
    AError := 'the place is outside the bytes';
    Exit(False);
  end;
  Layout(LIndex, AAt, 0, '');
  SetLength(AFields, LCount);
  Result := (AError = '') and (LCount > 0);
end;

function BuiltInStructText: string;
begin
  Result :=
    'enum MachineType {' + sLineBreak +
    '  0x0 = UNKNOWN; 0x14C = I386; 0x166 = R4000; 0x1C0 = ARM; 0x1C4 = ARMNT; 0x200 = IA64; 0xEBC = EBC; 0x8664 = AMD64; 0xAA64 = ARM64; 0x5064 = RISCV64;' + sLineBreak +
    '}' + sLineBreak +
    'enum OptionalMagic {' + sLineBreak +
    '  0x107 = ROM; 0x10B = PE32; 0x20B = PE32PLUS;' + sLineBreak +
    '}' + sLineBreak +
    'enum SubsystemType {' + sLineBreak +
    '  0 = UNKNOWN; 1 = NATIVE; 2 = WINDOWS_GUI; 3 = WINDOWS_CUI; 5 = OS2_CUI; 7 = POSIX_CUI; 9 = WINDOWS_CE_GUI; 10 = EFI_APPLICATION; 11 = EFI_BOOT_SERVICE_DRIVER;' + sLineBreak +
    '  12 = EFI_RUNTIME_DRIVER; 13 = EFI_ROM; 14 = XBOX; 16 = WINDOWS_BOOT_APPLICATION;' + sLineBreak +
    '}' + sLineBreak +
    'flags FileFlags {' + sLineBreak +
    '  0x1 = RELOCS_STRIPPED; 0x2 = EXECUTABLE_IMAGE; 0x4 = LINE_NUMS_STRIPPED; 0x8 = LOCAL_SYMS_STRIPPED; 0x10 = AGGRESSIVE_WS_TRIM; 0x20 = LARGE_ADDRESS_AWARE;' + sLineBreak +
    '  0x80 = BYTES_REVERSED_LO; 0x100 = 32BIT_MACHINE; 0x200 = DEBUG_STRIPPED; 0x400 = REMOVABLE_RUN_FROM_SWAP; 0x800 = NET_RUN_FROM_SWAP; 0x1000 = SYSTEM; 0x2000 = DLL;' + sLineBreak +
    '  0x4000 = UP_SYSTEM_ONLY; 0x8000 = BYTES_REVERSED_HI;' + sLineBreak +
    '}' + sLineBreak +
    'flags DllFlags {' + sLineBreak +
    '  0x20 = HIGH_ENTROPY_VA; 0x40 = DYNAMIC_BASE; 0x80 = FORCE_INTEGRITY; 0x100 = NX_COMPAT; 0x200 = NO_ISOLATION; 0x400 = NO_SEH; 0x800 = NO_BIND; 0x1000 = APPCONTAINER;' + sLineBreak +
    '  0x2000 = WDM_DRIVER; 0x4000 = GUARD_CF; 0x8000 = TERMINAL_SERVER_AWARE;' + sLineBreak +
    '}' + sLineBreak +
    'flags SectionFlags {' + sLineBreak +
    '  0x20 = CNT_CODE; 0x40 = CNT_INITIALIZED_DATA; 0x80 = CNT_UNINITIALIZED_DATA; 0x200 = LNK_INFO; 0x800 = LNK_REMOVE; 0x1000 = LNK_COMDAT; 0x2000000 = MEM_DISCARDABLE;' + sLineBreak +
    '  0x4000000 = MEM_NOT_CACHED; 0x8000000 = MEM_NOT_PAGED; 0x10000000 = MEM_SHARED; 0x20000000 = MEM_EXECUTE; 0x40000000 = MEM_READ; 0x80000000 = MEM_WRITE;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_DOS_HEADER {' + sLineBreak +
    '  char e_magic[2];     // MZ' + sLineBreak +
    '  u16 e_cblp; u16 e_cp; u16 e_crlc; u16 e_cparhdr; u16 e_minalloc; u16 e_maxalloc; u16 e_ss; u16 e_sp; u16 e_csum; u16 e_ip; u16 e_cs; u16 e_lfarlc; u16 e_ovno;' + sLineBreak +
    '  u16 e_res[4]; u16 e_oemid; u16 e_oeminfo; u16 e_res2[10];' + sLineBreak +
    '  u32 e_lfanew;        // file offset of the PE headers' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_FILE_HEADER {' + sLineBreak +
    '  char Signature[4];   // PE and two zero bytes' + sLineBreak +
    '  u16 Machine as MachineType;' + sLineBreak +
    '  u16 NumberOfSections;' + sLineBreak +
    '  time32 TimeDateStamp;' + sLineBreak +
    '  u32 PointerToSymbolTable; u32 NumberOfSymbols;' + sLineBreak +
    '  u16 SizeOfOptionalHeader;' + sLineBreak +
    '  u16 Characteristics as FileFlags;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_OPTIONAL_HEADER32 {' + sLineBreak +
    '  u16 Magic as OptionalMagic;' + sLineBreak +
    '  u8 MajorLinkerVersion; u8 MinorLinkerVersion;' + sLineBreak +
    '  u32 SizeOfCode; u32 SizeOfInitializedData; u32 SizeOfUninitializedData;' + sLineBreak +
    '  u32 AddressOfEntryPoint; u32 BaseOfCode; u32 BaseOfData;' + sLineBreak +
    '  u32 ImageBase; u32 SectionAlignment; u32 FileAlignment;' + sLineBreak +
    '  u16 MajorOperatingSystemVersion; u16 MinorOperatingSystemVersion; u16 MajorImageVersion; u16 MinorImageVersion; u16 MajorSubsystemVersion; u16 MinorSubsystemVersion;' + sLineBreak +
    '  u32 Win32VersionValue; u32 SizeOfImage; u32 SizeOfHeaders; u32 CheckSum;' + sLineBreak +
    '  u16 Subsystem as SubsystemType; u16 DllCharacteristics as DllFlags;' + sLineBreak +
    '  u32 SizeOfStackReserve; u32 SizeOfStackCommit; u32 SizeOfHeapReserve; u32 SizeOfHeapCommit;' + sLineBreak +
    '  u32 LoaderFlags; u32 NumberOfRvaAndSizes;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_OPTIONAL_HEADER64 {' + sLineBreak +
    '  u16 Magic as OptionalMagic;' + sLineBreak +
    '  u8 MajorLinkerVersion; u8 MinorLinkerVersion;' + sLineBreak +
    '  u32 SizeOfCode; u32 SizeOfInitializedData; u32 SizeOfUninitializedData;' + sLineBreak +
    '  u32 AddressOfEntryPoint; u32 BaseOfCode;' + sLineBreak +
    '  u64 ImageBase; u32 SectionAlignment; u32 FileAlignment;' + sLineBreak +
    '  u16 MajorOperatingSystemVersion; u16 MinorOperatingSystemVersion; u16 MajorImageVersion; u16 MinorImageVersion; u16 MajorSubsystemVersion; u16 MinorSubsystemVersion;' + sLineBreak +
    '  u32 Win32VersionValue; u32 SizeOfImage; u32 SizeOfHeaders; u32 CheckSum;' + sLineBreak +
    '  u16 Subsystem as SubsystemType; u16 DllCharacteristics as DllFlags;' + sLineBreak +
    '  u64 SizeOfStackReserve; u64 SizeOfStackCommit; u64 SizeOfHeapReserve; u64 SizeOfHeapCommit;' + sLineBreak +
    '  u32 LoaderFlags; u32 NumberOfRvaAndSizes;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_DATA_DIRECTORY {' + sLineBreak +
    '  u32 VirtualAddress; u32 Size;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_SECTION_HEADER {' + sLineBreak +
    '  char Name[8];' + sLineBreak +
    '  u32 VirtualSize; u32 VirtualAddress; u32 SizeOfRawData; u32 PointerToRawData;' + sLineBreak +
    '  u32 PointerToRelocations; u32 PointerToLinenumbers; u16 NumberOfRelocations; u16 NumberOfLinenumbers;' + sLineBreak +
    '  u32 Characteristics as SectionFlags;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_IMPORT_DESCRIPTOR {' + sLineBreak +
    '  u32 OriginalFirstThunk; time32 TimeDateStamp; u32 ForwarderChain; u32 Name; u32 FirstThunk;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_EXPORT_DIRECTORY {' + sLineBreak +
    '  u32 Characteristics; u32 TimeDateStamp; u16 MajorVersion; u16 MinorVersion; u32 Name; u32 Base;' + sLineBreak +
    '  u32 NumberOfFunctions; u32 NumberOfNames; u32 AddressOfFunctions; u32 AddressOfNames; u32 AddressOfNameOrdinals;' + sLineBreak +
    '}' + sLineBreak +
    'struct IMAGE_RESOURCE_DIRECTORY {' + sLineBreak +
    '  u32 Characteristics; u32 TimeDateStamp; u16 MajorVersion; u16 MinorVersion; u16 NumberOfNamedEntries; u16 NumberOfIdEntries;' + sLineBreak +
    '}' + sLineBreak +
    'struct ZIP_LOCAL_FILE_HEADER {' + sLineBreak +
    '  char Signature[4];   // PK 03 04' + sLineBreak +
    '  u16 Version; u16 Flags; u16 Method; u16 ModTime; u16 ModDate;' + sLineBreak +
    '  u32 Crc32; u32 CompressedSize; u32 UncompressedSize; u16 NameLength; u16 ExtraLength;' + sLineBreak +
    '}' + sLineBreak +
    'struct ZIP_END_OF_CENTRAL_DIRECTORY {' + sLineBreak +
    '  char Signature[4];   // PK 05 06' + sLineBreak +
    '  u16 DiskNumber; u16 CentralDirectoryDisk; u16 EntriesOnDisk; u16 EntriesTotal; u32 CentralDirectorySize; u32 CentralDirectoryOffset; u16 CommentLength;' + sLineBreak +
    '}' + sLineBreak +
    'struct PNG_IHDR {' + sLineBreak +
    '  endian be;' + sLineBreak +
    '  u8 Signature[8];     // 89 50 4E 47 0D 0A 1A 0A' + sLineBreak +
    '  u32 ChunkLength; char ChunkType[4];' + sLineBreak +
    '  u32 Width; u32 Height; u8 BitDepth; u8 ColourType; u8 Compression; u8 Filter; u8 Interlace;' + sLineBreak +
    '}' + sLineBreak +
    'struct BMP_HEADER {' + sLineBreak +
    '  char Signature[2];   // BM' + sLineBreak +
    '  u32 FileSize; u16 Reserved1; u16 Reserved2; u32 PixelDataOffset;' + sLineBreak +
    '  u32 InfoHeaderSize; i32 Width; i32 Height; u16 Planes; u16 BitsPerPixel; u32 Compression; u32 ImageSize; i32 XPixelsPerMeter; i32 YPixelsPerMeter; u32 ColoursUsed; u32 ColoursImportant;' + sLineBreak +
    '}' + sLineBreak +
    'struct ELF64_HEADER {' + sLineBreak +
    '  u8 Magic[4];         // 7F ELF' + sLineBreak +
    '  u8 Class; u8 Data; u8 Version; u8 OsAbi; u8 Padding[8];' + sLineBreak +
    '  u16 Type; u16 Machine; u32 ElfVersion; u64 Entry; u64 ProgramHeaderOffset; u64 SectionHeaderOffset; u32 Flags;' + sLineBreak +
    '  u16 HeaderSize; u16 ProgramHeaderSize; u16 ProgramHeaderCount; u16 SectionHeaderSize; u16 SectionHeaderCount; u16 SectionNameIndex;' + sLineBreak +
    '}' + sLineBreak +
    'struct GUID_AT {' + sLineBreak +
    '  guid Value;' + sLineBreak +
    '}' + sLineBreak +
    'struct FILETIME_AT {' + sLineBreak +
    '  filetime Value;' + sLineBreak +
    '}' + sLineBreak;
end;

{$IFNDEF FPC}
function CondText(const AField: THexStructField): string;
var
  LOp: string;
begin
  if AField.CondName = '' then
    Exit('');
  case AField.CondOp of
    '=': LOp := '==';
    '!': LOp := '!=';
    'l': LOp := '<=';
    'g': LOp := '>=';
  else
    LOp := AField.CondOp;
  end;
  Result := AField.CondName + ' ' + LOp + ' ' + IntToStr(AField.CondValue);
end;

function StructsToJson(const ADefs: THexStructDefs): string;
var
  LRoot, LDef, LField: TJSONObject;
  LList, LFields: TJSONArray;
  I, K: Integer;
begin
  LRoot := TJSONObject.Create;
  try
    LList := TJSONArray.Create;
    for I := 0 to High(ADefs) do
    begin
      LDef := TJSONObject.Create;
      LDef.AddPair('name', ADefs[I].Name);
      if ADefs[I].BigEndian then
        LDef.AddPair('endian', 'be')
      else
        LDef.AddPair('endian', 'le');
      LFields := TJSONArray.Create;
      for K := 0 to High(ADefs[I].Fields) do
      begin
        LField := TJSONObject.Create;
        LField.AddPair('name', ADefs[I].Fields[K].Name);
        LField.AddPair('type', ADefs[I].Fields[K].TypeName);
        if ADefs[I].Fields[K].CountRef <> '' then
          LField.AddPair('countRef', ADefs[I].Fields[K].CountRef)
        else if ADefs[I].Fields[K].Count > 1 then
          LField.AddPair('count', TJSONNumber.Create(ADefs[I].Fields[K].Count));
        if ADefs[I].Fields[K].CondName <> '' then
          LField.AddPair('if', CondText(ADefs[I].Fields[K]));
        if ADefs[I].Fields[K].Follow <> '' then
          LField.AddPair('follow', ADefs[I].Fields[K].Follow);
        if ADefs[I].Fields[K].Comment <> '' then
          LField.AddPair('comment', ADefs[I].Fields[K].Comment);
        LFields.AddElement(LField);
      end;
      LDef.AddPair('fields', LFields);
      LList.AddElement(LDef);
    end;
    LRoot.AddPair('structs', LList);
    Result := LRoot.Format(2);
  finally
    LRoot.Free;
  end;
end;

function StructsFromJson(const AJson: string; out ADefs: THexStructDefs; out AError: string): Boolean;
var
  LRoot: TJSONValue;
  LList, LFields: TJSONArray;
  LDefValue, LFieldValue: TJSONValue;
  LDef: THexStructDef;
  LField: THexStructField;
  LText, LCond: string;
  LNumber: Integer;
  LKind: THexFieldKind;
  LSize: Integer;
begin
  SetLength(ADefs, 0);
  AError := '';
  LRoot := TJSONObject.ParseJSONValue(AJson);
  try
    if (LRoot = nil) or not LRoot.TryGetValue<TJSONArray>('structs', LList) then
    begin
      AError := 'no "structs" list in the JSON';
      Exit(False);
    end;
    for LDefValue in LList do
    begin
      LDef := Default(THexStructDef);
      if not LDefValue.TryGetValue<string>('name', LDef.Name) or (LDef.Name = '') then
      begin
        AError := 'a structure without a name';
        Exit(False);
      end;
      if LDefValue.TryGetValue<string>('endian', LText) then
        LDef.BigEndian := SameText(LText, 'be');
      if LDefValue.TryGetValue<TJSONArray>('fields', LFields) then
        for LFieldValue in LFields do
        begin
          LField := Default(THexStructField);
          if not LFieldValue.TryGetValue<string>('name', LField.Name) or not LFieldValue.TryGetValue<string>('type', LField.TypeName) then
          begin
            AError := 'a field of ' + LDef.Name + ' needs a name and a type';
            Exit(False);
          end;
          LField.Count := 1;
          if LFieldValue.TryGetValue<Integer>('count', LNumber) then
          begin
            if (LNumber < 1) or (LNumber > MaxArrayCount) then
            begin
              AError := 'the count of ' + LField.Name + ' is not between 1 and ' + IntToStr(MaxArrayCount);
              Exit(False);
            end;
            LField.Count := LNumber;
          end;
          LFieldValue.TryGetValue<string>('countRef', LField.CountRef);
          LFieldValue.TryGetValue<string>('follow', LField.Follow);
          LFieldValue.TryGetValue<string>('comment', LField.Comment);
          if LFieldValue.TryGetValue<string>('if', LCond) then
            if not ParseCondition(LCond, LField.CondName, LField.CondOp, LField.CondValue) then
            begin
              AError := 'the condition "' + LCond + '" of ' + LField.Name + ' cannot be read';
              Exit(False);
            end;
          if TypeInfoOf(LField.TypeName, LKind, LSize) then
          begin
            LField.Kind := LKind;
            LField.ElementSize := LSize;
          end
          else
          begin
            LField.Kind := fkStruct;
            LField.ElementSize := 0;
          end;
          SetLength(LDef.Fields, Length(LDef.Fields) + 1);
          LDef.Fields[High(LDef.Fields)] := LField;
        end;
      SetLength(ADefs, Length(ADefs) + 1);
      ADefs[High(ADefs)] := LDef;
    end;
  finally
    LRoot.Free;
  end;
  Result := Length(ADefs) > 0;
  if not Result and (AError = '') then
    AError := 'no structure in the JSON';
end;
{$ENDIF}

end.
