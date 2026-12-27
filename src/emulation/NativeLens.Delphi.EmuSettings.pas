// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EmuSettings;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The limits of the interpreters and of the worker process, with defaults for the programs of today, changeable in the section "emulation" of settings.json (next to the program) so that larger or slower samples
// can be analysed later without a new build (the worker program gets the values on its command line).
//
//   maxImageMb       largest SizeOfImage that is interpreted            default 64    (1 .. 1024)
//   memoryMb         all memory of one interpreted run                  default 768   (128 .. 3072); at least the image + 256 MB
//   stepsMillion     instructions of one run, in millions               default 250   (1 .. 1000000)
//   runSeconds       time of the interpreter itself                     default 20    (1 .. 86400)
//   timeoutSeconds   the watchdog: how long the worker process may run  default 60    (5 .. 86400); at least runSeconds + 10
//   engine           basic | advanced | auto                           default auto  (Auto: --emu-engine <name>)
//                    basic: the interpreter of NativeLens.Emu.X86/X64; advanced: NativeLens.EmuAdv.* (more instructions, policy, audit log);
//                    auto: basic first, advanced as the second way when the basic one does not unpack, and its audit log explains where it stops
//   inProcess        true: without NativeLens.EmuWorker.exe the interpreter may run inside the analysing program   default off (Auto: --emu-inprocess)
//
// Without the worker program the loaders of packed files are NOT interpreted unless this is set: the interpreter works on foreign code, and inside the analysing program a fault of
// it would have no wall around it.
//
// The memory limit of the worker process (job object) is the run memory + 512 MB, its CPU time limit the timeout + 30 seconds. A value that is missing, not a number or not in the
// range is replaced by the default (or the nearest end of the range).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Emu.X86, NativeLens.Config;

type
  TEmuEngineChoice = (eeAuto, eeBasic, eeAdvanced);

// Set by a program (Auto option --emu-engine, the GUI) to beat the environment variable; '' = not set
var
  EmuEngineOverride: string = '';

type
  TEmuSettings = record
    Engine: TEmuEngineChoice;
    Run: TEmuLimits;
    TimeoutSeconds: Cardinal;       // the watchdog of the worker process
    WorkerMemoryBytes: UInt64;      // limit of the job object
    WorkerCpuSeconds: Cardinal;
    AllowInProcess: Boolean;        // run the interpreter in this program when the worker program is missing (off by default)
  end;

// The settings of this moment (the file is checked at every call; it costs nothing compared with a run)
function EmuSettings: TEmuSettings;

// One line that says what is set, for notes and logs
function EmuSettingsText(const ASettings: TEmuSettings): string;

implementation

function Setting(const AName: string; ADefault, AMin, AMax: Int64): Int64;
begin
  Result := ConfigInt(AName, ADefault, AMin, AMax);
end;

function EmuSettings: TEmuSettings;
var
  LImageMB, LMemoryMB, LRunSeconds, LTimeout: Int64;
  LEngine: string;
begin
  LImageMB := Setting('emulation.maxImageMb', 64, 1, 1024);
  LMemoryMB := Setting('emulation.memoryMb', 768, 128, 3072);
  if LMemoryMB < LImageMB + 256 then LMemoryMB := LImageMB + 256;
  if LMemoryMB > 3072 then LMemoryMB := 3072;
  LRunSeconds := Setting('emulation.runSeconds', 20, 1, 86400);
  LTimeout := Setting('emulation.timeoutSeconds', 60, 5, 86400);
  if LTimeout < LRunSeconds + 10 then LTimeout := LRunSeconds + 10;
  Result.Run.MaxSteps := Setting('emulation.stepsMillion', 250, 1, 1000000) * 1000000;
  Result.Run.MaxMilliseconds := Cardinal(LRunSeconds * 1000);
  Result.Run.MaxImageBytes := Cardinal(LImageMB * 1024 * 1024);
  Result.Run.MaxMemoryBytes := Cardinal(LMemoryMB * 1024 * 1024);
  Result.TimeoutSeconds := Cardinal(LTimeout);
  Result.WorkerMemoryBytes := UInt64(LMemoryMB + 512) * 1024 * 1024;
  Result.WorkerCpuSeconds := Cardinal(LTimeout + 30);
  Result.AllowInProcess := ConfigFlag('emulation.inProcess');
  LEngine := LowerCase(Trim(EmuEngineOverride));
  if LEngine = '' then LEngine := LowerCase(ConfigText('emulation.engine'));
  if (LEngine = 'basic') or (LEngine = 'old') then Result.Engine := eeBasic
  else if (LEngine = 'advanced') or (LEngine = 'adv') or (LEngine = 'new') then Result.Engine := eeAdvanced
  else Result.Engine := eeAuto;
end;

function EmuSettingsText(const ASettings: TEmuSettings): string;
begin
  Result := Format('image up to %d MB, memory %d MB, %d million steps, run %d s, watchdog %d s',
    [ASettings.Run.MaxImageBytes div (1024 * 1024), ASettings.Run.MaxMemoryBytes div (1024 * 1024), ASettings.Run.MaxSteps div 1000000,
     ASettings.Run.MaxMilliseconds div 1000, ASettings.TimeoutSeconds]);
end;

end.
