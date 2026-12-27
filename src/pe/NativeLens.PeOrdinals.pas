// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeOrdinals;

// Function names for imports by ordinal from the three DLLs the import hash resolves (as pefile and
// VirusTotal do): oleaut32, ws2_32 and wsock32 (which uses the ws2_32 table).

interface

// The lower-case name for an import by ordinal, or 'ord<N>' when the DLL or the ordinal is not known.
// ADll is the module name without a path (any case, with or without '.dll').
function ImportOrdinalName(const ADll: string; const AOrdinal: Cardinal): string;

implementation

uses
  System.SysUtils;

type
  TOrdinalName = record
    O: Word;
    N: string;
  end;

const
  Oleaut32: array[0..397] of TOrdinalName = (
    (O: 2; N: 'SysAllocString'), (O: 3; N: 'SysReAllocString'), (O: 4; N: 'SysAllocStringLen'),
    (O: 5; N: 'SysReAllocStringLen'), (O: 6; N: 'SysFreeString'), (O: 7; N: 'SysStringLen'),
    (O: 8; N: 'VariantInit'), (O: 9; N: 'VariantClear'), (O: 10; N: 'VariantCopy'),
    (O: 11; N: 'VariantCopyInd'), (O: 12; N: 'VariantChangeType'), (O: 13; N: 'VariantTimeToDosDateTime'),
    (O: 14; N: 'DosDateTimeToVariantTime'), (O: 15; N: 'SafeArrayCreate'), (O: 16; N: 'SafeArrayDestroy'),
    (O: 17; N: 'SafeArrayGetDim'), (O: 18; N: 'SafeArrayGetElemsize'), (O: 19; N: 'SafeArrayGetUBound'),
    (O: 20; N: 'SafeArrayGetLBound'), (O: 21; N: 'SafeArrayLock'), (O: 22; N: 'SafeArrayUnlock'),
    (O: 23; N: 'SafeArrayAccessData'), (O: 24; N: 'SafeArrayUnaccessData'), (O: 25; N: 'SafeArrayGetElement'),
    (O: 26; N: 'SafeArrayPutElement'), (O: 27; N: 'SafeArrayCopy'), (O: 28; N: 'DispGetParam'),
    (O: 29; N: 'DispGetIDsOfNames'), (O: 30; N: 'DispInvoke'), (O: 31; N: 'CreateDispTypeInfo'),
    (O: 32; N: 'CreateStdDispatch'), (O: 33; N: 'RegisterActiveObject'), (O: 34; N: 'RevokeActiveObject'),
    (O: 35; N: 'GetActiveObject'), (O: 36; N: 'SafeArrayAllocDescriptor'), (O: 37; N: 'SafeArrayAllocData'),
    (O: 38; N: 'SafeArrayDestroyDescriptor'), (O: 39; N: 'SafeArrayDestroyData'), (O: 40; N: 'SafeArrayRedim'),
    (O: 41; N: 'SafeArrayAllocDescriptorEx'), (O: 42; N: 'SafeArrayCreateEx'), (O: 43; N: 'SafeArrayCreateVectorEx'),
    (O: 44; N: 'SafeArraySetRecordInfo'), (O: 45; N: 'SafeArrayGetRecordInfo'), (O: 46; N: 'VarParseNumFromStr'),
    (O: 47; N: 'VarNumFromParseNum'), (O: 48; N: 'VarI2FromUI1'), (O: 49; N: 'VarI2FromI4'),
    (O: 50; N: 'VarI2FromR4'), (O: 51; N: 'VarI2FromR8'), (O: 52; N: 'VarI2FromCy'),
    (O: 53; N: 'VarI2FromDate'), (O: 54; N: 'VarI2FromStr'), (O: 55; N: 'VarI2FromDisp'),
    (O: 56; N: 'VarI2FromBool'), (O: 57; N: 'SafeArraySetIID'), (O: 58; N: 'VarI4FromUI1'),
    (O: 59; N: 'VarI4FromI2'), (O: 60; N: 'VarI4FromR4'), (O: 61; N: 'VarI4FromR8'),
    (O: 62; N: 'VarI4FromCy'), (O: 63; N: 'VarI4FromDate'), (O: 64; N: 'VarI4FromStr'),
    (O: 65; N: 'VarI4FromDisp'), (O: 66; N: 'VarI4FromBool'), (O: 67; N: 'SafeArrayGetIID'),
    (O: 68; N: 'VarR4FromUI1'), (O: 69; N: 'VarR4FromI2'), (O: 70; N: 'VarR4FromI4'),
    (O: 71; N: 'VarR4FromR8'), (O: 72; N: 'VarR4FromCy'), (O: 73; N: 'VarR4FromDate'),
    (O: 74; N: 'VarR4FromStr'), (O: 75; N: 'VarR4FromDisp'), (O: 76; N: 'VarR4FromBool'),
    (O: 77; N: 'SafeArrayGetVartype'), (O: 78; N: 'VarR8FromUI1'), (O: 79; N: 'VarR8FromI2'),
    (O: 80; N: 'VarR8FromI4'), (O: 81; N: 'VarR8FromR4'), (O: 82; N: 'VarR8FromCy'),
    (O: 83; N: 'VarR8FromDate'), (O: 84; N: 'VarR8FromStr'), (O: 85; N: 'VarR8FromDisp'),
    (O: 86; N: 'VarR8FromBool'), (O: 87; N: 'VarFormat'), (O: 88; N: 'VarDateFromUI1'),
    (O: 89; N: 'VarDateFromI2'), (O: 90; N: 'VarDateFromI4'), (O: 91; N: 'VarDateFromR4'),
    (O: 92; N: 'VarDateFromR8'), (O: 93; N: 'VarDateFromCy'), (O: 94; N: 'VarDateFromStr'),
    (O: 95; N: 'VarDateFromDisp'), (O: 96; N: 'VarDateFromBool'), (O: 97; N: 'VarFormatDateTime'),
    (O: 98; N: 'VarCyFromUI1'), (O: 99; N: 'VarCyFromI2'), (O: 100; N: 'VarCyFromI4'),
    (O: 101; N: 'VarCyFromR4'), (O: 102; N: 'VarCyFromR8'), (O: 103; N: 'VarCyFromDate'),
    (O: 104; N: 'VarCyFromStr'), (O: 105; N: 'VarCyFromDisp'), (O: 106; N: 'VarCyFromBool'),
    (O: 107; N: 'VarFormatNumber'), (O: 108; N: 'VarBstrFromUI1'), (O: 109; N: 'VarBstrFromI2'),
    (O: 110; N: 'VarBstrFromI4'), (O: 111; N: 'VarBstrFromR4'), (O: 112; N: 'VarBstrFromR8'),
    (O: 113; N: 'VarBstrFromCy'), (O: 114; N: 'VarBstrFromDate'), (O: 115; N: 'VarBstrFromDisp'),
    (O: 116; N: 'VarBstrFromBool'), (O: 117; N: 'VarFormatPercent'), (O: 118; N: 'VarBoolFromUI1'),
    (O: 119; N: 'VarBoolFromI2'), (O: 120; N: 'VarBoolFromI4'), (O: 121; N: 'VarBoolFromR4'),
    (O: 122; N: 'VarBoolFromR8'), (O: 123; N: 'VarBoolFromDate'), (O: 124; N: 'VarBoolFromCy'),
    (O: 125; N: 'VarBoolFromStr'), (O: 126; N: 'VarBoolFromDisp'), (O: 127; N: 'VarFormatCurrency'),
    (O: 128; N: 'VarWeekdayName'), (O: 129; N: 'VarMonthName'), (O: 130; N: 'VarUI1FromI2'),
    (O: 131; N: 'VarUI1FromI4'), (O: 132; N: 'VarUI1FromR4'), (O: 133; N: 'VarUI1FromR8'),
    (O: 134; N: 'VarUI1FromCy'), (O: 135; N: 'VarUI1FromDate'), (O: 136; N: 'VarUI1FromStr'),
    (O: 137; N: 'VarUI1FromDisp'), (O: 138; N: 'VarUI1FromBool'), (O: 139; N: 'VarFormatFromTokens'),
    (O: 140; N: 'VarTokenizeFormatString'), (O: 141; N: 'VarAdd'), (O: 142; N: 'VarAnd'),
    (O: 143; N: 'VarDiv'), (O: 144; N: 'DllCanUnloadNow'), (O: 145; N: 'DllGetClassObject'),
    (O: 146; N: 'DispCallFunc'), (O: 147; N: 'VariantChangeTypeEx'), (O: 148; N: 'SafeArrayPtrOfIndex'),
    (O: 149; N: 'SysStringByteLen'), (O: 150; N: 'SysAllocStringByteLen'), (O: 151; N: 'DllRegisterServer'),
    (O: 152; N: 'VarEqv'), (O: 153; N: 'VarIdiv'), (O: 154; N: 'VarImp'),
    (O: 155; N: 'VarMod'), (O: 156; N: 'VarMul'), (O: 157; N: 'VarOr'),
    (O: 158; N: 'VarPow'), (O: 159; N: 'VarSub'), (O: 160; N: 'CreateTypeLib'),
    (O: 161; N: 'LoadTypeLib'), (O: 162; N: 'LoadRegTypeLib'), (O: 163; N: 'RegisterTypeLib'),
    (O: 164; N: 'QueryPathOfRegTypeLib'), (O: 165; N: 'LHashValOfNameSys'), (O: 166; N: 'LHashValOfNameSysA'),
    (O: 167; N: 'VarXor'), (O: 168; N: 'VarAbs'), (O: 169; N: 'VarFix'),
    (O: 170; N: 'OaBuildVersion'), (O: 171; N: 'ClearCustData'), (O: 172; N: 'VarInt'),
    (O: 173; N: 'VarNeg'), (O: 174; N: 'VarNot'), (O: 175; N: 'VarRound'),
    (O: 176; N: 'VarCmp'), (O: 177; N: 'VarDecAdd'), (O: 178; N: 'VarDecDiv'),
    (O: 179; N: 'VarDecMul'), (O: 180; N: 'CreateTypeLib2'), (O: 181; N: 'VarDecSub'),
    (O: 182; N: 'VarDecAbs'), (O: 183; N: 'LoadTypeLibEx'), (O: 184; N: 'SystemTimeToVariantTime'),
    (O: 185; N: 'VariantTimeToSystemTime'), (O: 186; N: 'UnRegisterTypeLib'), (O: 187; N: 'VarDecFix'),
    (O: 188; N: 'VarDecInt'), (O: 189; N: 'VarDecNeg'), (O: 190; N: 'VarDecFromUI1'),
    (O: 191; N: 'VarDecFromI2'), (O: 192; N: 'VarDecFromI4'), (O: 193; N: 'VarDecFromR4'),
    (O: 194; N: 'VarDecFromR8'), (O: 195; N: 'VarDecFromDate'), (O: 196; N: 'VarDecFromCy'),
    (O: 197; N: 'VarDecFromStr'), (O: 198; N: 'VarDecFromDisp'), (O: 199; N: 'VarDecFromBool'),
    (O: 200; N: 'GetErrorInfo'), (O: 201; N: 'SetErrorInfo'), (O: 202; N: 'CreateErrorInfo'),
    (O: 203; N: 'VarDecRound'), (O: 204; N: 'VarDecCmp'), (O: 205; N: 'VarI2FromI1'),
    (O: 206; N: 'VarI2FromUI2'), (O: 207; N: 'VarI2FromUI4'), (O: 208; N: 'VarI2FromDec'),
    (O: 209; N: 'VarI4FromI1'), (O: 210; N: 'VarI4FromUI2'), (O: 211; N: 'VarI4FromUI4'),
    (O: 212; N: 'VarI4FromDec'), (O: 213; N: 'VarR4FromI1'), (O: 214; N: 'VarR4FromUI2'),
    (O: 215; N: 'VarR4FromUI4'), (O: 216; N: 'VarR4FromDec'), (O: 217; N: 'VarR8FromI1'),
    (O: 218; N: 'VarR8FromUI2'), (O: 219; N: 'VarR8FromUI4'), (O: 220; N: 'VarR8FromDec'),
    (O: 221; N: 'VarDateFromI1'), (O: 222; N: 'VarDateFromUI2'), (O: 223; N: 'VarDateFromUI4'),
    (O: 224; N: 'VarDateFromDec'), (O: 225; N: 'VarCyFromI1'), (O: 226; N: 'VarCyFromUI2'),
    (O: 227; N: 'VarCyFromUI4'), (O: 228; N: 'VarCyFromDec'), (O: 229; N: 'VarBstrFromI1'),
    (O: 230; N: 'VarBstrFromUI2'), (O: 231; N: 'VarBstrFromUI4'), (O: 232; N: 'VarBstrFromDec'),
    (O: 233; N: 'VarBoolFromI1'), (O: 234; N: 'VarBoolFromUI2'), (O: 235; N: 'VarBoolFromUI4'),
    (O: 236; N: 'VarBoolFromDec'), (O: 237; N: 'VarUI1FromI1'), (O: 238; N: 'VarUI1FromUI2'),
    (O: 239; N: 'VarUI1FromUI4'), (O: 240; N: 'VarUI1FromDec'), (O: 241; N: 'VarDecFromI1'),
    (O: 242; N: 'VarDecFromUI2'), (O: 243; N: 'VarDecFromUI4'), (O: 244; N: 'VarI1FromUI1'),
    (O: 245; N: 'VarI1FromI2'), (O: 246; N: 'VarI1FromI4'), (O: 247; N: 'VarI1FromR4'),
    (O: 248; N: 'VarI1FromR8'), (O: 249; N: 'VarI1FromDate'), (O: 250; N: 'VarI1FromCy'),
    (O: 251; N: 'VarI1FromStr'), (O: 252; N: 'VarI1FromDisp'), (O: 253; N: 'VarI1FromBool'),
    (O: 254; N: 'VarI1FromUI2'), (O: 255; N: 'VarI1FromUI4'), (O: 256; N: 'VarI1FromDec'),
    (O: 257; N: 'VarUI2FromUI1'), (O: 258; N: 'VarUI2FromI2'), (O: 259; N: 'VarUI2FromI4'),
    (O: 260; N: 'VarUI2FromR4'), (O: 261; N: 'VarUI2FromR8'), (O: 262; N: 'VarUI2FromDate'),
    (O: 263; N: 'VarUI2FromCy'), (O: 264; N: 'VarUI2FromStr'), (O: 265; N: 'VarUI2FromDisp'),
    (O: 266; N: 'VarUI2FromBool'), (O: 267; N: 'VarUI2FromI1'), (O: 268; N: 'VarUI2FromUI4'),
    (O: 269; N: 'VarUI2FromDec'), (O: 270; N: 'VarUI4FromUI1'), (O: 271; N: 'VarUI4FromI2'),
    (O: 272; N: 'VarUI4FromI4'), (O: 273; N: 'VarUI4FromR4'), (O: 274; N: 'VarUI4FromR8'),
    (O: 275; N: 'VarUI4FromDate'), (O: 276; N: 'VarUI4FromCy'), (O: 277; N: 'VarUI4FromStr'),
    (O: 278; N: 'VarUI4FromDisp'), (O: 279; N: 'VarUI4FromBool'), (O: 280; N: 'VarUI4FromI1'),
    (O: 281; N: 'VarUI4FromUI2'), (O: 282; N: 'VarUI4FromDec'), (O: 283; N: 'BSTR_UserSize'),
    (O: 284; N: 'BSTR_UserMarshal'), (O: 285; N: 'BSTR_UserUnmarshal'), (O: 286; N: 'BSTR_UserFree'),
    (O: 287; N: 'VARIANT_UserSize'), (O: 288; N: 'VARIANT_UserMarshal'), (O: 289; N: 'VARIANT_UserUnmarshal'),
    (O: 290; N: 'VARIANT_UserFree'), (O: 291; N: 'LPSAFEARRAY_UserSize'), (O: 292; N: 'LPSAFEARRAY_UserMarshal'),
    (O: 293; N: 'LPSAFEARRAY_UserUnmarshal'), (O: 294; N: 'LPSAFEARRAY_UserFree'), (O: 295; N: 'LPSAFEARRAY_Size'),
    (O: 296; N: 'LPSAFEARRAY_Marshal'), (O: 297; N: 'LPSAFEARRAY_Unmarshal'), (O: 298; N: 'VarDecCmpR8'),
    (O: 299; N: 'VarCyAdd'), (O: 300; N: 'DllUnregisterServer'), (O: 301; N: 'OACreateTypeLib2'),
    (O: 303; N: 'VarCyMul'), (O: 304; N: 'VarCyMulI4'), (O: 305; N: 'VarCySub'),
    (O: 306; N: 'VarCyAbs'), (O: 307; N: 'VarCyFix'), (O: 308; N: 'VarCyInt'),
    (O: 309; N: 'VarCyNeg'), (O: 310; N: 'VarCyRound'), (O: 311; N: 'VarCyCmp'),
    (O: 312; N: 'VarCyCmpR8'), (O: 313; N: 'VarBstrCat'), (O: 314; N: 'VarBstrCmp'),
    (O: 315; N: 'VarR8Pow'), (O: 316; N: 'VarR4CmpR8'), (O: 317; N: 'VarR8Round'),
    (O: 318; N: 'VarCat'), (O: 319; N: 'VarDateFromUdateEx'), (O: 322; N: 'GetRecordInfoFromGuids'),
    (O: 323; N: 'GetRecordInfoFromTypeInfo'), (O: 325; N: 'SetVarConversionLocaleSetting'), (O: 326; N: 'GetVarConversionLocaleSetting'),
    (O: 327; N: 'SetOaNoCache'), (O: 329; N: 'VarCyMulI8'), (O: 330; N: 'VarDateFromUdate'),
    (O: 331; N: 'VarUdateFromDate'), (O: 332; N: 'GetAltMonthNames'), (O: 333; N: 'VarI8FromUI1'),
    (O: 334; N: 'VarI8FromI2'), (O: 335; N: 'VarI8FromR4'), (O: 336; N: 'VarI8FromR8'),
    (O: 337; N: 'VarI8FromCy'), (O: 338; N: 'VarI8FromDate'), (O: 339; N: 'VarI8FromStr'),
    (O: 340; N: 'VarI8FromDisp'), (O: 341; N: 'VarI8FromBool'), (O: 342; N: 'VarI8FromI1'),
    (O: 343; N: 'VarI8FromUI2'), (O: 344; N: 'VarI8FromUI4'), (O: 345; N: 'VarI8FromDec'),
    (O: 346; N: 'VarI2FromI8'), (O: 347; N: 'VarI2FromUI8'), (O: 348; N: 'VarI4FromI8'),
    (O: 349; N: 'VarI4FromUI8'), (O: 360; N: 'VarR4FromI8'), (O: 361; N: 'VarR4FromUI8'),
    (O: 362; N: 'VarR8FromI8'), (O: 363; N: 'VarR8FromUI8'), (O: 364; N: 'VarDateFromI8'),
    (O: 365; N: 'VarDateFromUI8'), (O: 366; N: 'VarCyFromI8'), (O: 367; N: 'VarCyFromUI8'),
    (O: 368; N: 'VarBstrFromI8'), (O: 369; N: 'VarBstrFromUI8'), (O: 370; N: 'VarBoolFromI8'),
    (O: 371; N: 'VarBoolFromUI8'), (O: 372; N: 'VarUI1FromI8'), (O: 373; N: 'VarUI1FromUI8'),
    (O: 374; N: 'VarDecFromI8'), (O: 375; N: 'VarDecFromUI8'), (O: 376; N: 'VarI1FromI8'),
    (O: 377; N: 'VarI1FromUI8'), (O: 378; N: 'VarUI2FromI8'), (O: 379; N: 'VarUI2FromUI8'),
    (O: 401; N: 'OleLoadPictureEx'), (O: 402; N: 'OleLoadPictureFileEx'), (O: 411; N: 'SafeArrayCreateVector'),
    (O: 412; N: 'SafeArrayCopyData'), (O: 413; N: 'VectorFromBstr'), (O: 414; N: 'BstrFromVector'),
    (O: 415; N: 'OleIconToCursor'), (O: 416; N: 'OleCreatePropertyFrameIndirect'), (O: 417; N: 'OleCreatePropertyFrame'),
    (O: 418; N: 'OleLoadPicture'), (O: 419; N: 'OleCreatePictureIndirect'), (O: 420; N: 'OleCreateFontIndirect'),
    (O: 421; N: 'OleTranslateColor'), (O: 422; N: 'OleLoadPictureFile'), (O: 423; N: 'OleSavePictureFile'),
    (O: 424; N: 'OleLoadPicturePath'), (O: 425; N: 'VarUI4FromI8'), (O: 426; N: 'VarUI4FromUI8'),
    (O: 427; N: 'VarI8FromUI8'), (O: 428; N: 'VarUI8FromI8'), (O: 429; N: 'VarUI8FromUI1'),
    (O: 430; N: 'VarUI8FromI2'), (O: 431; N: 'VarUI8FromR4'), (O: 432; N: 'VarUI8FromR8'),
    (O: 433; N: 'VarUI8FromCy'), (O: 434; N: 'VarUI8FromDate'), (O: 435; N: 'VarUI8FromStr'),
    (O: 436; N: 'VarUI8FromDisp'), (O: 437; N: 'VarUI8FromBool'), (O: 438; N: 'VarUI8FromI1'),
    (O: 439; N: 'VarUI8FromUI2'), (O: 440; N: 'VarUI8FromUI4'), (O: 441; N: 'VarUI8FromDec'),
    (O: 442; N: 'RegisterTypeLibForUser'), (O: 443; N: 'UnRegisterTypeLibForUser'));

  Ws2_32: array[0..116] of TOrdinalName = (
    (O: 1; N: 'accept'), (O: 2; N: 'bind'), (O: 3; N: 'closesocket'),
    (O: 4; N: 'connect'), (O: 5; N: 'getpeername'), (O: 6; N: 'getsockname'),
    (O: 7; N: 'getsockopt'), (O: 8; N: 'htonl'), (O: 9; N: 'htons'),
    (O: 10; N: 'ioctlsocket'), (O: 11; N: 'inet_addr'), (O: 12; N: 'inet_ntoa'),
    (O: 13; N: 'listen'), (O: 14; N: 'ntohl'), (O: 15; N: 'ntohs'),
    (O: 16; N: 'recv'), (O: 17; N: 'recvfrom'), (O: 18; N: 'select'),
    (O: 19; N: 'send'), (O: 20; N: 'sendto'), (O: 21; N: 'setsockopt'),
    (O: 22; N: 'shutdown'), (O: 23; N: 'socket'), (O: 24; N: 'GetAddrInfoW'),
    (O: 25; N: 'GetNameInfoW'), (O: 26; N: 'WSApSetPostRoutine'), (O: 27; N: 'FreeAddrInfoW'),
    (O: 28; N: 'WPUCompleteOverlappedRequest'), (O: 29; N: 'WSAAccept'), (O: 30; N: 'WSAAddressToStringA'),
    (O: 31; N: 'WSAAddressToStringW'), (O: 32; N: 'WSACloseEvent'), (O: 33; N: 'WSAConnect'),
    (O: 34; N: 'WSACreateEvent'), (O: 35; N: 'WSADuplicateSocketA'), (O: 36; N: 'WSADuplicateSocketW'),
    (O: 37; N: 'WSAEnumNameSpaceProvidersA'), (O: 38; N: 'WSAEnumNameSpaceProvidersW'), (O: 39; N: 'WSAEnumNetworkEvents'),
    (O: 40; N: 'WSAEnumProtocolsA'), (O: 41; N: 'WSAEnumProtocolsW'), (O: 42; N: 'WSAEventSelect'),
    (O: 43; N: 'WSAGetOverlappedResult'), (O: 44; N: 'WSAGetQOSByName'), (O: 45; N: 'WSAGetServiceClassInfoA'),
    (O: 46; N: 'WSAGetServiceClassInfoW'), (O: 47; N: 'WSAGetServiceClassNameByClassIdA'), (O: 48; N: 'WSAGetServiceClassNameByClassIdW'),
    (O: 49; N: 'WSAHtonl'), (O: 50; N: 'WSAHtons'), (O: 51; N: 'gethostbyaddr'),
    (O: 52; N: 'gethostbyname'), (O: 53; N: 'getprotobyname'), (O: 54; N: 'getprotobynumber'),
    (O: 55; N: 'getservbyname'), (O: 56; N: 'getservbyport'), (O: 57; N: 'gethostname'),
    (O: 58; N: 'WSAInstallServiceClassA'), (O: 59; N: 'WSAInstallServiceClassW'), (O: 60; N: 'WSAIoctl'),
    (O: 61; N: 'WSAJoinLeaf'), (O: 62; N: 'WSALookupServiceBeginA'), (O: 63; N: 'WSALookupServiceBeginW'),
    (O: 64; N: 'WSALookupServiceEnd'), (O: 65; N: 'WSALookupServiceNextA'), (O: 66; N: 'WSALookupServiceNextW'),
    (O: 67; N: 'WSANSPIoctl'), (O: 68; N: 'WSANtohl'), (O: 69; N: 'WSANtohs'),
    (O: 70; N: 'WSAProviderConfigChange'), (O: 71; N: 'WSARecv'), (O: 72; N: 'WSARecvDisconnect'),
    (O: 73; N: 'WSARecvFrom'), (O: 74; N: 'WSARemoveServiceClass'), (O: 75; N: 'WSAResetEvent'),
    (O: 76; N: 'WSASend'), (O: 77; N: 'WSASendDisconnect'), (O: 78; N: 'WSASendTo'),
    (O: 79; N: 'WSASetEvent'), (O: 80; N: 'WSASetServiceA'), (O: 81; N: 'WSASetServiceW'),
    (O: 82; N: 'WSASocketA'), (O: 83; N: 'WSASocketW'), (O: 84; N: 'WSAStringToAddressA'),
    (O: 85; N: 'WSAStringToAddressW'), (O: 86; N: 'WSAWaitForMultipleEvents'), (O: 87; N: 'WSCDeinstallProvider'),
    (O: 88; N: 'WSCEnableNSProvider'), (O: 89; N: 'WSCEnumProtocols'), (O: 90; N: 'WSCGetProviderPath'),
    (O: 91; N: 'WSCInstallNameSpace'), (O: 92; N: 'WSCInstallProvider'), (O: 93; N: 'WSCUnInstallNameSpace'),
    (O: 94; N: 'WSCUpdateProvider'), (O: 95; N: 'WSCWriteNameSpaceOrder'), (O: 96; N: 'WSCWriteProviderOrder'),
    (O: 97; N: 'freeaddrinfo'), (O: 98; N: 'getaddrinfo'), (O: 99; N: 'getnameinfo'),
    (O: 101; N: 'WSAAsyncSelect'), (O: 102; N: 'WSAAsyncGetHostByAddr'), (O: 103; N: 'WSAAsyncGetHostByName'),
    (O: 104; N: 'WSAAsyncGetProtoByNumber'), (O: 105; N: 'WSAAsyncGetProtoByName'), (O: 106; N: 'WSAAsyncGetServByPort'),
    (O: 107; N: 'WSAAsyncGetServByName'), (O: 108; N: 'WSACancelAsyncRequest'), (O: 109; N: 'WSASetBlockingHook'),
    (O: 110; N: 'WSAUnhookBlockingHook'), (O: 111; N: 'WSAGetLastError'), (O: 112; N: 'WSASetLastError'),
    (O: 113; N: 'WSACancelBlockingCall'), (O: 114; N: 'WSAIsBlocking'), (O: 115; N: 'WSAStartup'),
    (O: 116; N: 'WSACleanup'), (O: 151; N: '__WSAFDIsSet'), (O: 500; N: 'WEP'));

function Find(const ATable: array of TOrdinalName; const AOrdinal: Cardinal): string;
var
  LLow, LHigh, LMid: Integer;
begin
  Result := '';
  LLow := 0;
  LHigh := High(ATable);
  while LLow <= LHigh do
  begin
    LMid := (LLow + LHigh) div 2;
    if ATable[LMid].O = AOrdinal then
      Exit(ATable[LMid].N)
    else if ATable[LMid].O < AOrdinal then
      LLow := LMid + 1
    else
      LHigh := LMid - 1;
  end;
end;

function ImportOrdinalName(const ADll: string; const AOrdinal: Cardinal): string;
var
  LDll: string;
begin
  LDll := LowerCase(ADll);
  if LDll.EndsWith('.dll') then
    LDll := Copy(LDll, 1, Length(LDll) - 4);
  Result := '';
  if LDll = 'oleaut32' then
    Result := Find(Oleaut32, AOrdinal)
  else if (LDll = 'ws2_32') or (LDll = 'wsock32') then
    Result := Find(Ws2_32, AOrdinal);
  if Result = '' then
    Result := 'ord' + IntToStr(AOrdinal)
  else
    Result := LowerCase(Result);
end;

end.
