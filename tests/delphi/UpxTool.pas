// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program UpxTool;
{$MODE DELPHIUNICODE}
// UpxTool <packed or damaged file> <upx.exe> <private work folder>: what the scanner says about a UPX packed file without running it: the packer report,
// and after the external decoder (on a private copy, with a size budget) the SHA-256 of the unpacked file and the class count. Never starts the file.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Packers, NativeLens.Delphi.Payloads, NativeLens.Delphi.Unpack, NativeLens.Delphi;

function StateText(S: TUPXState): string;
begin
  case S of
    usReady: Result := 'ready';
    usOverBudget: Result := 'over budget';
  else
    Result := 'state ' + IntToStr(Ord(S));
  end;
end;

var
  F: TFileStream;
  B: TBytes;
  R: TUnpackedDelphi;
  A: TDelphiAnalysis;
  Img: TDelphiImage;
  Rep: TPackerReport;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  if F.Size > 0 then F.ReadBuffer(B[0], F.Size);
  F.Free;
  try
    A := AnalyzeDelphi(B);
    Rep := A.Packing;
    WriteLn('packed'#9, 'markers=', Length(Rep.Markers), #9, 'upx=', StateText(Rep.UPXState), #9, 'classes=', Length(A.Types.Classes), #9, 'classnote=', A.ClassRecoveryNote);
  except
    on E: Exception do
    begin
      WriteLn('packed'#9, 'ERROR', #9, E.ClassName, ': ', E.Message);
      Halt(0);
    end;
  end;
  try
    R := AnalyzeUPX(B, ParamStr(2), ParamStr(3), 256 * 1024 * 1024, TDelphiLimits.Standard);
    WriteLn('unpacked'#9, 'bytes=', Length(R.Bytes), #9, 'sha=', Sha256Hex(R.Bytes), #9, 'classes=', Length(R.Analysis.Types.Classes), #9, 'types=', Length(R.Analysis.Rtti.Types.Types));
  except
    on E: Exception do WriteLn('unpacked'#9, 'REFUSED', #9, E.ClassName, ': ', Copy(E.Message, 1, 120));
  end;
end.
