// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Hypotheses;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Hypotheses with a chain of evidence. The other parts of NativeLens (capabilities, structure, signature, packer, embedded files, YARA, later the
// run time of a process) only report single findings; this unit turns them into statements an analyst can check, argue with and keep.
//
//   fact          one thing that was seen, with a tag ("cap.injection.thread-hijacking"), plain text, where it was seen and a strength
//   rule          what a hypothesis needs (the core), what speaks for it, what speaks against it
//   hypothesis    "possible process injection": confidence, the evidence for and against, what is missing, and the state the analyst gave it
//
// Principles (they decide the numbers below):
//   - A fact counts once. A fact that carries the core of a hypothesis does not count again as support for the same hypothesis.
//   - Information (strength 0) is shown but never creates a hypothesis and never adds points.
//   - One kind of evidence alone (only imports and strings of the capability scan) never gets above "low". Two kinds allow "medium". "High" needs three
//     kinds, or two where one fact is direct (strength 3: observed at run time, followed in the code, a signature that is proven broken).
//   - A trusted signature, an installer and an unpacked file speak against a hypothesis; they do not delete it.
//   - Nothing is confirmed by the program. The analyst sets the state (open, confirmed, rejected) and a note; both are kept per sample (SHA-256).
//   - The program only reads. What a file is able to do is not what it does: the output says so.
//
// The unit has no reference to the PE units, so it runs under FPC and is called from the DLL, the flows and the windows alike. The facts are collected by
// NativeLens.Hypotheses.Collect (PE model), later by the process side.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  // what kind of evidence a fact is; "independent kinds" in the confidence rule are counted by this
  TFactSource = (fsCapability, fsStructure, fsSignature, fsPacker, fsKind, fsRule, fsEmbedded, fsTimeline, fsString, fsCode, fsRuntime, fsName);

  TFact = record
    Id: string;
    Source: TFactSource;
    // lower-case, dotted: cap.<category>.<name>, struct.*, pack.*, unpack.*, kind.*, sig.*, time.*, embed.*, str.*, yara.*, run.*
    Tag: string;
    Text: string;
    // where it was seen (offset, section, "imports") or ''
    Where: string;
    // 0 information, 1 notable, 2 strong in combination, 3 direct (observed, followed in the code, proven)
    Strength: Integer;
  end;

  TEvidenceDirection = (edSupports, edAgainst, edMissing);

  TEvidenceItem = record
    Direction: TEvidenceDirection;
    // the fact that carries it ('' for something that is missing)
    FactId: string;
    Text: string;
    // points it added (supports) or took away (against); 0 for information and for what is missing
    Weight: Integer;
  end;

  TConfidence = (hcUnlikely, hcLow, hcMedium, hcHigh);
  THypothesisState = (hsOpen, hsConfirmed, hsRejected);

  THypothesis = record
    Id: string;
    Title: string;
    Explanation: string;
    Confidence: TConfidence;
    // supporting points minus the points against
    Score: Integer;
    // one sentence: what the confidence rests on and what limits it
    Basis: string;
    // the kinds of evidence behind it
    Sources: TArray<string>;
    Evidence: TArray<TEvidenceItem>;
    State: THypothesisState;
    Note: string;
  end;

  THypotheses = TArray<THypothesis>;

  THypothesisEngine = class
  private
    FFacts: TArray<TFact>;
    function FindMatches(const APatterns: string; const AUsed: TArray<Boolean>; out ABest: Integer; out AMore: Integer): Boolean;
    function EvaluateRule(const ARuleIndex: Integer; out AResult: THypothesis): Boolean;
  public
    // Adds a fact and returns its id. The same tag with the same text is added once (the first id is returned).
    function AddFact(const ASource: TFactSource; const ATag, AText, AWhere: string; const AStrength: Integer): string;
    function FactCount: Integer;
    function Fact(const AIndex: Integer): TFact;
    function FactById(const AId: string; out AFact: TFact): Boolean;
    // The hypotheses that the facts carry, the most certain first. Nothing in them is stored: call again after more facts.
    function Evaluate: THypotheses;
  end;

// The mapping from the texts of the analysis to tags, shared by the collectors (the PE model in NativeLens.Hypotheses.Collect, saved reports in the tests).
// ALevel is the level of a capability hit (0 information, 1 notable, 2 suspicious in combination).
procedure AddCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer);
// the same capability found in the machine code of the program (fsCode): another kind of evidence for the same observation, see the implementation
procedure AddCodeCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer; const AByFunction: Boolean = True);
// a capability that only the names of routines point to (fsName): a kind of evidence of its own, never a direct fact
procedure AddNameCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer);
// a structural finding of the analysis ("Section .text is writable and executable"); texts that mean nothing for a hypothesis add no fact
procedure AddStructureText(const AEngine: THypothesisEngine; const AText: string);
// a finding of the time stamp timeline
procedure AddTimelineText(const AEngine: THypothesisEngine; const AText: string);
// the verdict of Windows on the signature: Trusted, Unsigned, Revoked, Untrusted, InvalidDigest (anything else adds nothing)
procedure AddSignatureVerdict(const AEngine: THypothesisEngine; const AVerdict, ASigner: string);
// the table of certificates: a digest that differs, bytes behind the table, a damaged table
procedure AddCertificateTable(const AEngine: THypothesisEngine; const AOffset: Int64; const ADigestDiffers: Boolean; const ATrailingBytes: Int64;
  const ABroken: Boolean; const ABrokenNote: string);
// the installers and packers; AUnpackedStatically: the packer was undone in memory so the content could be read
procedure AddPackerFact(const AEngine: THypothesisEngine; const APacker, AEvidence: string);
procedure AddUnpackedFact(const AEngine: THypothesisEngine; const AEvidence: string);
// code that is scrambled on purpose (control-flow flattening, junk code, a script that decrypts its own texts): tag struct.obfuscated-code; AStrength 0..3
procedure AddObfuscationFact(const AEngine: THypothesisEngine; const ATitle, AEvidence: string; const AStrength: Integer);
// a script that writes data into memory, makes it executable and jumps into it (AutoIt: DllStructCreate + VirtualProtect + CallWindowProc); tag cap.loader.script-shellcode-loader
procedure AddScriptShellcodeFact(const AEngine: THypothesisEngine; const AEvidence: string);
procedure AddInstallerFact(const AEngine: THypothesisEngine; const AName, AVersion, AEvidence: string; const AWeak: Boolean);
procedure AddEmbeddedFacts(const AEngine: THypothesisEngine; const APeCount: Integer; const AFirstPe: string; const AOtherCount: Integer; const AFirstOther: string; const AHeadlessCount: Integer; const AFirstHeadless: string; const AV8Count: Integer = 0; const AFirstV8: string = '');
// a case-insensitive "contains"
function TextHas(const AText, APart: string): Boolean;

function ConfidenceName(const AValue: TConfidence): string;
function StateName(const AValue: THypothesisState): string;
function SourceName(const AValue: TFactSource): string;
function DirectionName(const AValue: TEvidenceDirection): string;
// lower-case, every run of other characters becomes one '-': "Hides its window" -> "hides-its-window"
function TagSlug(const AText: string): string;
// the number of rules (for a test that every rule is reachable)
function HypothesisRuleCount: Integer;
function HypothesisRuleId(const AIndex: Integer): string;

// The report as text (for the analyst) and as JSON (schema nativelens-hypotheses/1; for the flows and the DLL).
function HypothesesText(const AEngine: THypothesisEngine; const AHypotheses: THypotheses): string;
function HypothesesJson(const AEngine: THypothesisEngine; const AHypotheses: THypotheses; const ASampleKey: string): string;

const
  HypothesesSchemaName = 'nativelens-hypotheses/1';
  // the end of the text of a fact that every Go program has; such a fact has no strength and is listed apart in the text report
  GoRuntimeMark = ' [Go run time, not counted]';

// What the analyst decided, kept in a text file per sample: AFolder\<ASampleKey>.hyp (one line per hypothesis: id, state, note).
// ASampleKey is the SHA-256 of the file. Without a folder nothing is read or written.
procedure ApplyStoredStates(var AHypotheses: THypotheses; const AFolder, ASampleKey: string);
// False when the file could not be written. A state of hsOpen with an empty note removes the line.
function StoreAnalystState(const AFolder, ASampleKey, AHypothesisId: string; const AState: THypothesisState; const ANote: string): Boolean;

implementation

type
  TRuleDef = record
    Id: string;
    Title: string;
    Explanation: string;
    // groups separated by ' + ', alternatives by '|'; a pattern is a tag or a tag prefix ending in '*'. Every group must be met; at least one with strength >= 1.
    Need: string;
    // items separated by '#': patterns '=' weight '=' text
    Support: string;
    Against: string;
  end;

const
  // The rules. Patterns for the capability facts follow TagSlug of the category and the name in NativeLens.PeCapabilities.
  Rules: array[0..20] of TRuleDef = (
    (Id: 'process-injection';
     Title: 'Places code into other processes';
     Explanation: 'The file can write into the memory of another process and run code there, or take over one of its threads. Debuggers, security tools and installers do this too.';
     Need: 'cap.injection.writes-into*|cap.injection.thread-hijacking|cap.injection.injects-a-dll*|cap.injection.allocates-memory*';
     Support:
       'cap.privilege.debug-privilege|cap.privilege.enables-a-privilege=2=It enables privileges (needed to open other processes)#' +
       'cap.anti-analysis.enumerates-processes=1=It looks through the running processes (to find a target)#' +
       'cap.execution.resolves-apis*=1=It resolves APIs at run time (the import list does not show it all)#' +
       'cap.execution.allocates-and-re-protects*=1=It prepares executable memory#' +
       'struct.rwx-section=1=A section is writable and executable#' +
       'pack.*=1=The file is packed#' +
       'time.forged|time.none=1=The compile time was removed or forged#' +
       'embed.pe=1=It carries other programs#' +
       'cap.defense-evasion.*=1=It also works against defenses';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher (debuggers and security tools use these functions)#' +
       'kind.installer*=1=It is an installer'),

    (Id: 'process-hollowing';
     Title: 'Replaces the code of a process it started (hollowing)';
     Explanation: 'The file has the functions to start a process, empty its image and write another one in its place.';
     Need: 'cap.injection.process-hollowing*';
     Support:
       'cap.execution.starts-other-programs=2=It starts other processes#' +
       'cap.injection.thread-hijacking=1=It can change the context of a thread#' +
       'struct.rwx-section=1=A section is writable and executable#' +
       'pack.*=1=The file is packed#' +
       'cap.execution.resolves-apis*=1=It resolves APIs at run time';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher'),

    (Id: 'downloader';
     Title: 'Downloads and starts other programs';
     Explanation: 'The file can fetch a file from the network and run it. Update tools and installers do the same.';
     Need: 'cap.network.downloads-and-runs|cap.execution.downloads-and-runs|cap.network.downloads-a-file';
     Support:
       'cap.execution.starts-other-programs|cap.execution.runs-a-command*|cap.execution.starts-powershell|cap.execution.powershell-with*=2=It starts programs or scripts#' +
       'str.url=2=The file contains web addresses#' +
       'cap.loader.*=2=It carries a payload or starts code it resolves at run time#' +
       'embed.pe=1=It carries other programs#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher#' +
       'kind.installer*=2=It is an installer (installers download too)'),

    (Id: 'payload-loader';
     Title: 'Carries a payload and starts it (loader or dropper)';
     Explanation: 'The file holds a payload (an encoded or encrypted block, or another program) together with the means to start it.';
     Need: 'cap.loader.*|embed.pe|embed.pe-headless';
     Support:
       'cap.execution.allocates-and-re-protects*=2=It prepares executable memory#' +
       'cap.execution.resolves-apis*=1=It resolves APIs at run time#' +
       'struct.high-entropy-section=2=A section holds encrypted or compressed data#' +
       'struct.rwx-section=1=A section is writable and executable#' +
       'cap.execution.starts-other-programs=1=It starts other programs#' +
       'cap.injection.*=2=It can place code into other processes#' +
       'struct.obfuscated-code=1=The code or script is scrambled on purpose#' +
       'struct.encrypted-config=1=It keeps data encrypted that NativeLens could read#' +
       'pack.*=1=The file is packed#' +
       'time.forged|time.none=1=The compile time was removed or forged';
     Against:
       'kind.installer*=2=It is an installer (installers carry and start programs)#' +
       'sig.trusted=2=The file is signed by a trusted publisher'),

    (Id: 'persistence';
     Title: 'Makes itself start again (persistence)';
     Explanation: 'The file can write an autostart entry, create a service or a task. Most programs that install themselves do this.';
     Need: 'cap.persistence.*';
     Support:
       'cap.system.single-instance-mutex=1=It makes sure only one copy runs#' +
       'cap.defense-evasion.*=1=It hides or defends itself#' +
       'cap.collection.*=2=It collects data#' +
       'cap.network.downloads*|cap.network.sends*=2=It downloads or sends data#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher#' +
       'kind.installer*=2=It is an installer'),

    (Id: 'spying';
     Title: 'Spies on the user (keys, screen, microphone)';
     Explanation: 'The file can read keys, copy the screen or record sound. Hotkey tools, screen recorders and games do this too.';
     Need: 'cap.collection.keyboard-capture|cap.collection.screen-capture|cap.collection.audio*';
     Support:
       'cap.network.*=2=It has network functions#' +
       'cap.persistence.*=2=It makes itself start again#' +
       'cap.defense-evasion.hides-its-window|cap.system.single-instance-mutex=1=It hides its window or runs only once#' +
       'cap.collection.clipboard-access=1=It reads the clipboard#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher'),

    (Id: 'credential-theft';
     Title: 'Reads saved passwords and keys';
     Explanation: 'The file looks for stored logins (browsers, mail and chat clients, wallets, the Windows store).';
     Need: 'cap.credentials.*';
     Support:
       'cap.network.*=2=It has network functions#' +
       'cap.crypto.windows-crypto-api=1=It uses the crypto functions that unprotect stored data#' +
       'cap.privilege.debug-privilege=1=It has the debug privilege#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.collection.*=1=It also collects other data#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher (password managers read the same stores)'),

    (Id: 'ransomware';
     Title: 'Encrypts or destroys data for extortion';
     Explanation: 'The file can encrypt many files, delete shadow copies or turn off recovery. Backup tools look similar in part.';
     Need: 'cap.crypto.encrypts-files-in-bulk*|cap.crypto.deletes-shadow-copies|cap.impact.turns-off-recovery*';
     Support:
       'cap.crypto.windows-crypto-api=1=It uses the Windows crypto functions#' +
       'cap.impact.*|cap.crypto.deletes-shadow-copies=2=It removes backups or recovery#' +
       'cap.defense-evasion.stops-security-software=2=It stops security software#' +
       'cap.system.shuts-down*=1=It can restart the machine#' +
       'cap.network.*=1=It has network functions#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher'),

    (Id: 'security-evasion';
     Title: 'Turns off or avoids security software';
     Explanation: 'The file can stop security software, change protection settings, patch scanning functions in memory or clear event logs.';
     Need: 'cap.defense-evasion.tampers*|cap.defense-evasion.patches*|cap.defense-evasion.clears-event-logs|cap.defense-evasion.stops-security-software|' +
       'cap.defense-evasion.turns-off-windows-protections*|cap.defense-evasion.opens-or-turns-off-the-firewall';
     Support:
       'cap.privilege.*=1=It works with privileges#' +
       'cap.execution.starts-powershell|cap.execution.powershell-with*=1=It starts PowerShell#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.anti-analysis.*=1=It checks for analysis#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher (security tools and installers change these settings)#' +
       'kind.installer*=1=It is an installer'),

    (Id: 'anti-analysis';
     Title: 'Checks whether it is being analysed';
     Explanation: 'The file looks for debuggers, virtual machines or analysis tools, or measures time. Copy protection does the same.';
     Need: 'cap.anti-analysis.debugger-detection + cap.anti-analysis.looks-for*|cap.anti-analysis.timing-checks|cap.anti-analysis.enumerates-processes';
     Support:
       'pack.*=1=The file is packed#' +
       'struct.high-entropy-section=1=A section holds encrypted or compressed data#' +
       'cap.execution.resolves-apis*=1=It resolves APIs at run time#' +
       'struct.entry-in-last-section=1=The entry point is in the last section#' +
       'cap.injection.*=1=It can place code into other processes';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher (copy protection uses the same checks)'),

    (Id: 'hidden-content';
     Title: 'Hides its real content (packed or encrypted)';
     Explanation: 'The file is packed or holds blocks of high entropy, so the code and strings that run are not visible in it. Many legal programs are packed too.';
     Need: 'pack.*|embed.pe-headless|struct.packed-and-encrypted|struct.high-entropy-section|struct.obfuscated-code|struct.encrypted-config|cap.loader.region-of-encrypted*|cap.loader.payload-kept*';
     Support:
       'struct.rwx-section=1=A section is writable and executable#' +
       'struct.entry-in-last-section=1=The entry point is in the last section#' +
       'struct.odd-section-names|struct.unnamed-section=1=Section names are unusual or missing#' +
       'struct.stub-target=2=A section is empty on disk and large in memory (target of an unpacking stub)#' +
       'cap.execution.resolves-apis*=1=Few functions are imported openly#' +
       'time.forged|time.none=1=The compile time was removed or forged';
     Against:
       'unpack.static=2=The packing was undone without running the file, so its content could be read#' +
       'sig.trusted=2=The file is signed by a trusted publisher#' +
       'kind.installer*=2=It is an installer (installers keep their content compressed)'),

    (Id: 'hidden-program';
     Title: 'A program is hidden in the file (its DOS header is removed)';
     Explanation: 'A program stands in the file with its file header and sections, but the DOS header (the MZ at the start) is wiped or missing. Tools that look for MZ do not see it; a loader that knows where it is can still put it into memory. Nothing that is built by a linker looks like this.';
     Need: 'embed.pe-headless';
     Support:
       'struct.header-disguise|struct.header-code=2=The start of the file is made to look like something else#' +
       'cap.loader.*=1=It carries a payload or starts code it resolves at run time#' +
       'cap.execution.allocates-and-re-protects*=1=It prepares executable memory#' +
       'cap.execution.resolves-apis*=1=Few functions are imported openly#' +
       'struct.high-entropy-section=1=A section holds encrypted or compressed data#' +
       'pack.*=1=The file is packed#' +
       'time.forged|time.none=1=The compile time was removed or forged';
     Against:
       'unpack.static=1=The packing was undone without running the file'),

    (Id: 'hidden-script';
     Title: 'Its script code is compiled (V8 bytecode): the source cannot be read';
     Explanation: 'The file carries JavaScript as a V8 code cache (JSC, bytenode, Electron or Node programs). The source text is not in it: only bytecode and the constants of the code. A way to hide a script, but also to start a program faster; many ordinary Electron programs do it.';
     Need: 'embed.v8-bytecode';
     Support:
       'cap.collection.*=1=It collects data it could send out#' +
       'cap.execution.runs-a-command*|cap.execution.starts-powershell|cap.execution.powershell-with*=1=It runs commands#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.defense-evasion.*=1=It also works against defenses#' +
       'str.url|str.ip=1=Web addresses or IP addresses are in the file#' +
       'struct.high-entropy-section=1=A section holds encrypted or compressed data#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher#' +
       'kind.installer*=1=It is an installer'),

    (Id: 'disguised-header';
     Title: 'The header of the file is made to look like something else or to run as code';
     Explanation: 'The first bytes carry the magic number of an image or archive, or machine code, so that a tool that only looks at the start sees something else, or a loader can jump into the header. Nothing in a normal program does this.';
     Need: 'struct.header-disguise|struct.header-code';
     Support:
       'struct.hidden-import-names=2=The names of the imports are kept encrypted#' +
       'struct.stub-target=1=A section is empty on disk and large in memory#' +
       'cap.execution.resolves-apis*=1=Few functions are imported openly#' +
       'struct.high-entropy-section=1=A section holds encrypted or compressed data#' +
       'time.forged|time.none=1=The compile time was removed or forged';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher'),

    (Id: 'signature-tampering';
     Title: 'The signature was damaged or misused';
     Explanation: 'The file was changed after it was signed, the table of certificates is damaged or data was appended behind it. A signature that looks valid is no proof then.';
     Need: 'sig.invalid-digest|sig.broken-table|sig.revoked|sig.appended-data';
     Support:
       'sig.untrusted=1=The chain of the signature is not trusted#' +
       'time.edited=1=A time stamp was changed after linking#' +
       'struct.high-entropy-section=1=A section holds encrypted or compressed data#' +
       'embed.pe=1=The file carries other programs';
     Against:
       ''),

    (Id: 'masquerade';
     Title: 'Imitates another program or library';
     Explanation: 'The file exports the names of a well-known library but is built differently (few imported libraries, no C runtime).';
     Need: 'cap.loader.exports-the-names*';
     Support:
       'sig.unsigned=1=It is not signed (the real library is)#' +
       'cap.loader.*=2=It also carries a payload or starts code it resolves at run time#' +
       'embed.pe=1=It carries other programs';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher'),

    // the side-loading view is about the file and its folder: a signed program is part of the pattern, so sig.trusted is no evidence against it
    (Id: 'dll-sideloading';
     Title: 'Part of a DLL side-loading setup';
     Explanation: 'Windows loads an imported DLL first from the folder of the program. A DLL with the name of a Windows library beside a program, ' +
       'or such a DLL itself outside the Windows folder, lets a trusted program run foreign code. Some programs ship their own copies on purpose.';
     Need: 'load.local-copy*|load.windows-name-dll*';
     Support:
       'cap.loader.exports-the-names*=2=It exports the names of a known library without being linked like it#' +
       'cap.loader.*=1=It carries a payload or starts code it resolves at run time#' +
       'sig.unsigned=1=It is not signed#' +
       'pack.*=1=The file is packed';
     Against:
       'kind.installer*=1=It is an installer (installers place libraries beside themselves)'),

    (Id: 'system-level';
     Title: 'Works at system level (driver, service, raw disk)';
     Explanation: 'The file can load a kernel driver, install a service or write to the raw disk.';
     Need: 'cap.execution.loads-a-kernel-driver|cap.persistence.installs-a-service|cap.persistence.creates-a-service*|cap.impact.writes-to-the-raw-disk|cap.execution.adds-users-or-changes-groups';
     Support:
       'cap.privilege.*=2=It works with privileges#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.defense-evasion.*=1=It works against defenses#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher#' +
       'kind.installer*=1=It is an installer'),

    (Id: 'remote-control';
     Title: 'Lets someone else control the machine';
     Explanation: 'The file has remote access functions: a remote tool, a hidden desktop, simulated keys and mouse. Administration tools do this too.';
     Need: 'cap.control.contains-a-remote-access-tool|cap.defense-evasion.works-on-a-hidden-desktop*|cap.control.blocks-the-keyboard*|cap.control.simulates-keys*';
     Support:
       'cap.network.*=2=It has network functions#' +
       'cap.collection.*=2=It collects data#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.execution.runs-a-command*|cap.execution.starts-other-programs=1=It can run commands#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=3=The file is signed by a trusted publisher (remote administration tools are signed)'),

    (Id: 'network-service';
     Title: 'Talks to remote servers in a hidden or unusual way';
     Explanation: 'The file sends data to chat or web services, tunnels, listens for connections or mines cryptocurrency. Most programs use the network; only these forms are notable.';
     Need: 'cap.network.sends-data*|cap.network.tunnels*|cap.network.listens*|cap.network.mines*';
     Support:
       'str.url|str.ip=1=Web addresses or IP addresses are in the file#' +
       'cap.execution.runs-a-command*|cap.execution.starts-other-programs=1=It can run commands#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'cap.collection.*=2=It collects data it could send out#' +
       'cap.crypto.windows-crypto-api=1=It uses the crypto functions#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher'),

    (Id: 'script-launcher';
     Title: 'Runs hidden, encoded or generated scripts';
     Explanation: 'The file starts PowerShell with hidden or encoded options, runs scripts through the script host or compiles code while it runs.';
     Need: 'cap.execution.powershell-with*|cap.execution.runs-scripts-through*|cap.execution.compiles-and-runs*|cap.execution.runs-code-from-a-string*|cap.runtime.net-dynamic-code';
     Support:
       'cap.network.downloads*=2=It downloads files#' +
       'str.base64=1=Encoded text is in the file#' +
       'cap.defense-evasion.*=1=It works against defenses#' +
       'cap.persistence.*=1=It makes itself start again#' +
       'pack.*=1=The file is packed';
     Against:
       'sig.trusted=2=The file is signed by a trusted publisher')
  );

function HypothesisRuleCount: Integer;
begin
  Result := Length(Rules);
end;

function HypothesisRuleId(const AIndex: Integer): string;
begin
  Result := Rules[AIndex].Id;
end;

function ConfidenceName(const AValue: TConfidence): string;
begin
  case AValue of
    hcUnlikely: Result := 'unlikely';
    hcLow: Result := 'low';
    hcMedium: Result := 'medium';
  else
    Result := 'high';
  end;
end;

function StateName(const AValue: THypothesisState): string;
begin
  case AValue of
    hsConfirmed: Result := 'confirmed';
    hsRejected: Result := 'rejected';
  else
    Result := 'open';
  end;
end;

function SourceName(const AValue: TFactSource): string;
begin
  case AValue of
    fsCapability: Result := 'imports and strings';
    fsStructure: Result := 'file structure';
    fsSignature: Result := 'signature';
    fsPacker: Result := 'packer';
    fsKind: Result := 'kind of file';
    fsRule: Result := 'rule match';
    fsEmbedded: Result := 'embedded files';
    fsTimeline: Result := 'time stamps';
    fsString: Result := 'strings';
    fsCode: Result := 'code';
    fsName: Result := 'routine names';
  else
    Result := 'run time';
  end;
end;

function DirectionName(const AValue: TEvidenceDirection): string;
begin
  case AValue of
    edSupports: Result := 'supports';
    edAgainst: Result := 'against';
  else
    Result := 'missing';
  end;
end;

function TagSlug(const AText: string): string;
var
  I: Integer;
  C: Char;
  LGap: Boolean;
begin
  Result := '';
  LGap := False;
  for I := 1 to Length(AText) do
  begin
    C := AText[I];
    if (C >= 'A') and (C <= 'Z') then
      C := Chr(Ord(C) + 32);
    if ((C >= 'a') and (C <= 'z')) or ((C >= '0') and (C <= '9')) then
    begin
      if LGap and (Result <> '') then
        Result := Result + '-';
      LGap := False;
      Result := Result + C;
    end
    else
      LGap := True;
  end;
end;

function TextHas(const AText, APart: string): Boolean;
begin
  Result := Pos(LowerCase(APart), LowerCase(AText)) > 0;
end;

function Shorten(const AText: string; const AMax: Integer): string;
begin
  if Length(AText) <= AMax then
    Result := AText
  else
    Result := Copy(AText, 1, AMax - 3) + '...';
end;

procedure AddCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer);
var
  LLevel: Integer;
begin
  LLevel := ALevel;
  if LLevel < 0 then
    LLevel := 0;
  if LLevel > 2 then
    LLevel := 2;
  AEngine.AddFact(fsCapability, 'cap.' + TagSlug(ACategory) + '.' + TagSlug(AName), AName, Shorten(AEvidence, 160), LLevel);
end;

// The same capability, seen in the machine code of the program (its calls and strings, see NativeLens.Pseudo.Index): the tag is the one of the capability scan, so the
// engine reads it as the same observation seen a second time (no second set of points) with a second kind of evidence. The text differs, or the engine would merge
// the two facts and the kind would be lost. A level 2 capability that the code calls is a direct fact (strength 3): it is no longer only a name in a table.
procedure AddCodeCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer; const AByFunction: Boolean = True);
var
  LStrength: Integer;
begin
  case ALevel of
    0: LStrength := 0;
    1: LStrength := 2;
  else
    LStrength := 3;
  end;
  // a text that the code refers to shows less than a call: a program that looks for something (a scanner) carries the same texts
  if not AByFunction and (LStrength > 2) then
    LStrength := 2;
  AEngine.AddFact(fsCode, 'cap.' + TagSlug(ACategory) + '.' + TagSlug(AName), AName + ' (followed in the code of the program)', 'code of the program: ' + Shorten(AEvidence, 140), LStrength);
end;

procedure AddNameCapabilityFact(const AEngine: THypothesisEngine; const ACategory, AName, AEvidence: string; const ALevel: Integer);
var
  LStrength: Integer;
begin
  LStrength := ALevel;
  if LStrength < 0 then
    LStrength := 0;
  if LStrength > 2 then
    LStrength := 2;
  AEngine.AddFact(fsName, 'cap.' + TagSlug(ACategory) + '.' + TagSlug(AName), AName + ' (from the names of routines)', 'names: ' + Shorten(AEvidence, 150), LStrength);
end;

procedure AddObfuscationFact(const AEngine: THypothesisEngine; const ATitle, AEvidence: string; const AStrength: Integer);
var
  LStrength: Integer;
begin
  LStrength := AStrength;
  if LStrength < 0 then
    LStrength := 0;
  if LStrength > 3 then
    LStrength := 3;
  AEngine.AddFact(fsStructure, 'struct.obfuscated-code', ATitle, Shorten(AEvidence, 160), LStrength);
end;

procedure AddScriptShellcodeFact(const AEngine: THypothesisEngine; const AEvidence: string);
begin
  AEngine.AddFact(fsCapability, 'cap.loader.script-shellcode-loader', 'A script writes data into memory, makes it executable and jumps into it', Shorten(AEvidence, 160), 3);
end;

procedure AddStructureText(const AEngine: THypothesisEngine; const AText: string);
var
  LStrength: Integer;
begin
  if TextHas(AText, 'writable and executable') then
    AEngine.AddFact(fsStructure, 'struct.rwx-section', AText, 'section table', 1)
  else if TextHas(AText, 'high entropy') then
    AEngine.AddFact(fsStructure, 'struct.high-entropy-section', AText, 'section table', 1)
  else if TextHas(AText, 'entry point is in the last section') then
    AEngine.AddFact(fsStructure, 'struct.entry-in-last-section', AText, 'entry point', 1)
  else if TextHas(AText, 'entry point is outside every section') then
    AEngine.AddFact(fsStructure, 'struct.entry-outside-sections', AText, 'entry point', 2)
  else if TextHas(AText, 'unpacking stub target') then
    AEngine.AddFact(fsStructure, 'struct.stub-target', AText, 'section table', 2)
  else if TextHas(AText, 'overlap in') then
    AEngine.AddFact(fsStructure, 'struct.sections-overlap', AText, 'section table', 1)
  else if TextHas(AText, 'beyond the end of the file') then
    AEngine.AddFact(fsStructure, 'struct.beyond-file-end', AText, 'section table', 1)
  else if TextHas(AText, 'has no name') or TextHas(AText, 'have no name') then
    AEngine.AddFact(fsStructure, 'struct.unnamed-section', AText, 'section table', 1)
  else if TextHas(AText, 'Header disguise') then
    // a header that was made false on purpose is the thing itself, not a hint: strength 3 when the magic of another type replaces the start of MZ or the file is both
    begin
      LStrength := 2;
      if TextHas(AText, 'were replaced by MZ') or TextHas(AText, 'at once') then
        LStrength := 3;
      AEngine.AddFact(fsStructure, 'struct.header-disguise', AText, 'DOS header', LStrength);
    end
  else if TextHas(AText, 'Header start is code') then
    AEngine.AddFact(fsStructure, 'struct.header-code', AText, 'DOS header', 2)
  else if TextHas(AText, 'DOS header values that a linker does not write') then
    AEngine.AddFact(fsStructure, 'struct.dos-header-odd', AText, 'DOS header', 0)
  else if TextHas(AText, 'Non-standard section name') then
    AEngine.AddFact(fsStructure, 'struct.odd-section-names', AText, 'section table', 1);
end;

procedure AddTimelineText(const AEngine: THypothesisEngine; const AText: string);
begin
  if TextHas(AText, 'before') and TextHas(AText, 'no Windows PE toolchain') then
    AEngine.AddFact(fsTimeline, 'time.forged', AText, 'file header', 1)
  else if TextHas(AText, 'last written before its own compile time') then
    AEngine.AddFact(fsTimeline, 'time.forged', AText, 'file header', 1)
  else if TextHas(AText, 'lies in the future') then
    AEngine.AddFact(fsTimeline, 'time.future', AText, 'file header', 1)
  else if TextHas(AText, 'debug directory time stamp differs') then
    AEngine.AddFact(fsTimeline, 'time.edited', AText, 'debug directory', 1)
  else if TextHas(AText, 'no time stamp') or TextHas(AText, 'placeholder') then
    AEngine.AddFact(fsTimeline, 'time.none', AText, 'file header', 0)
  else if TextHas(AText, 'reproducible-build marker') then
    AEngine.AddFact(fsTimeline, 'time.reproducible', AText, 'file header', 0)
  else
    AEngine.AddFact(fsTimeline, 'time.note', AText, '', 0);
end;

procedure AddSignatureVerdict(const AEngine: THypothesisEngine; const AVerdict, ASigner: string);
begin
  if SameText(AVerdict, 'Trusted') then
    AEngine.AddFact(fsSignature, 'sig.trusted', 'Signed by ' + ASigner + '; Windows trusts the signature', 'certificate table', 2)
  else if SameText(AVerdict, 'Unsigned') then
    AEngine.AddFact(fsSignature, 'sig.unsigned', 'The file is not signed', '', 1)
  else if SameText(AVerdict, 'Revoked') then
    AEngine.AddFact(fsSignature, 'sig.revoked', 'The certificate of ' + ASigner + ' was revoked', 'certificate table', 2)
  else if SameText(AVerdict, 'Untrusted') then
    AEngine.AddFact(fsSignature, 'sig.untrusted', 'Signed by ' + ASigner + ', but Windows does not trust the chain', 'certificate table', 1)
  else if SameText(AVerdict, 'InvalidDigest') then
    AEngine.AddFact(fsSignature, 'sig.invalid-digest', 'Signed by ' + ASigner + ', but the digest in the signature does not match the file: it was changed after signing',
      'certificate table', 3);
end;

procedure AddCertificateTable(const AEngine: THypothesisEngine; const AOffset: Int64; const ADigestDiffers: Boolean; const ATrailingBytes: Int64;
  const ABroken: Boolean; const ABrokenNote: string);
var
  LWhere: string;
begin
  LWhere := 'certificate table at offset ' + IntToStr(AOffset);
  if ADigestDiffers then
    AEngine.AddFact(fsSignature, 'sig.invalid-digest', 'The digest in the signature differs from the file: it was changed after signing', LWhere, 3);
  if ATrailingBytes > 0 then
    AEngine.AddFact(fsSignature, 'sig.appended-data', IntToStr(ATrailingBytes) + ' byte(s) follow the certificate table: data appended behind the signature', LWhere, 2);
  if ABroken then
  begin
    if ABrokenNote <> '' then
      AEngine.AddFact(fsSignature, 'sig.broken-table', 'The table of certificates is damaged: ' + ABrokenNote, LWhere, 2)
    else
      AEngine.AddFact(fsSignature, 'sig.broken-table', 'The table of certificates is damaged', LWhere, 2);
  end;
end;

procedure AddPackerFact(const AEngine: THypothesisEngine; const APacker, AEvidence: string);
begin
  AEngine.AddFact(fsPacker, 'pack.' + TagSlug(APacker), 'Packed with ' + APacker, Shorten(AEvidence, 160), 1);
end;

procedure AddUnpackedFact(const AEngine: THypothesisEngine; const AEvidence: string);
begin
  AEngine.AddFact(fsPacker, 'unpack.static', 'The packing was undone in memory without running the file', Shorten(AEvidence, 200), 2);
end;

procedure AddInstallerFact(const AEngine: THypothesisEngine; const AName, AVersion, AEvidence: string; const AWeak: Boolean);
var
  LStrength: Integer;
begin
  // the list of packagers also names the run time of a language; such a program is no installer, and the rules must not count it as one
  if SameText(AName, 'Go program') or SameText(AName, 'Rust program') then
    Exit;
  if AWeak then
    LStrength := 0
  else
    LStrength := 1;
  AEngine.AddFact(fsKind, 'kind.installer.' + TagSlug(AName),Trim('Installer: ' + AName + ' ' + AVersion), Shorten(AEvidence, 120), LStrength);
end;

procedure AddEmbeddedFacts(const AEngine: THypothesisEngine; const APeCount: Integer; const AFirstPe: string; const AOtherCount: Integer; const AFirstOther: string; const AHeadlessCount: Integer; const AFirstHeadless: string; const AV8Count: Integer; const AFirstV8: string);
var
  LStrength: Integer;
begin
  if APeCount > 0 then
  begin
    if APeCount >= 3 then
      LStrength := 2
    else
      LStrength := 1;
    AEngine.AddFact(fsEmbedded, 'embed.pe', IntToStr(APeCount) + ' PE file(s) inside the file', AFirstPe, LStrength);
  end;
  // a program with no DOS header: nothing that leaves the header out does it by accident, and every tool that looks for MZ passes it by
  if AHeadlessCount > 0 then
    AEngine.AddFact(fsEmbedded, 'embed.pe-headless', IntToStr(AHeadlessCount) + ' program(s) without a DOS header inside the file', AFirstHeadless, 3);
  if AV8Count > 0 then
    AEngine.AddFact(fsEmbedded, 'embed.v8-bytecode', IntToStr(AV8Count) + ' V8 code cache(s) (compiled JavaScript) inside the file', AFirstV8, 2);
  if AOtherCount > 0 then
    AEngine.AddFact(fsEmbedded, 'embed.archive', IntToStr(AOtherCount) + ' other embedded file(s) (archives, documents)', AFirstOther, 0);
end;

// points of a fact for its strength
function Points(const AStrength: Integer): Integer;
begin
  case AStrength of
    0: Result := 0;
    1: Result := 1;
    2: Result := 2;
  else
    Result := 5;
  end;
end;

function TagMatches(const ATag, APattern: string): Boolean;
var
  LLen: Integer;
begin
  LLen := Length(APattern);
  if LLen = 0 then
    Exit(False);
  if APattern[LLen] = '*' then
    Result := (Length(ATag) >= LLen - 1) and (Copy(ATag, 1, LLen - 1) = Copy(APattern, 1, LLen - 1))
  else
    Result := ATag = APattern;
end;

// splits at ASeparator (a string of any length); empty parts are dropped
function SplitText(const AText, ASeparator: string): TArray<string>;
var
  LStart, LAt, LCount: Integer;
  LPart: string;
begin
  SetLength(Result, 0);
  LCount := 0;
  LStart := 1;
  while LStart <= Length(AText) + 1 do
  begin
    LAt := Pos(ASeparator, Copy(AText, LStart, MaxInt));
    if LAt = 0 then
      LPart := Copy(AText, LStart, MaxInt)
    else
      LPart := Copy(AText, LStart, LAt - 1);
    if LPart <> '' then
    begin
      SetLength(Result, LCount + 1);
      Result[LCount] := LPart;
      Inc(LCount);
    end;
    if LAt = 0 then
      Break;
    LStart := LStart + LAt - 1 + Length(ASeparator);
  end;
end;

function THypothesisEngine.AddFact(const ASource: TFactSource; const ATag, AText, AWhere: string; const AStrength: Integer): string;
var
  I: Integer;
  LStrength: Integer;
begin
  LStrength := AStrength;
  if LStrength < 0 then
    LStrength := 0;
  if LStrength > 3 then
    LStrength := 3;
  for I := 0 to High(FFacts) do
    if (FFacts[I].Tag = LowerCase(ATag)) and (FFacts[I].Text = AText) then
    begin
      // the same observation reported twice: the stronger one stands
      if LStrength > FFacts[I].Strength then
        FFacts[I].Strength := LStrength;
      Exit(FFacts[I].Id);
    end;
  SetLength(FFacts, Length(FFacts) + 1);
  I := High(FFacts);
  FFacts[I].Id := 'F' + IntToStr(I + 1);
  FFacts[I].Source := ASource;
  FFacts[I].Tag := LowerCase(ATag);
  FFacts[I].Text := AText;
  FFacts[I].Where := AWhere;
  FFacts[I].Strength := LStrength;
  Result := FFacts[I].Id;
end;

function THypothesisEngine.FactCount: Integer;
begin
  Result := Length(FFacts);
end;

function THypothesisEngine.Fact(const AIndex: Integer): TFact;
begin
  Result := FFacts[AIndex];
end;

function THypothesisEngine.FactById(const AId: string; out AFact: TFact): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(FFacts) do
    if FFacts[I].Id = AId then
    begin
      AFact := FFacts[I];
      Exit(True);
    end;
  Result := False;
end;

// The best fact (highest strength, the first among equals) that matches one of the alternatives and is not used yet. AMore: how many others match.
function THypothesisEngine.FindMatches(const APatterns: string; const AUsed: TArray<Boolean>; out ABest: Integer; out AMore: Integer): Boolean;
var
  LAlternatives: TArray<string>;
  I, J: Integer;
  LHit: Boolean;
begin
  ABest := -1;
  AMore := 0;
  LAlternatives := SplitText(APatterns, '|');
  for I := 0 to High(FFacts) do
  begin
    // what every Go program brings along supports nothing: it is listed in the report, apart from the evidence
    if AUsed[I] or FFacts[I].Text.EndsWith(GoRuntimeMark) then
      Continue;
    LHit := False;
    for J := 0 to High(LAlternatives) do
      if TagMatches(FFacts[I].Tag, LAlternatives[J]) then
      begin
        LHit := True;
        Break;
      end;
    if not LHit then
      Continue;
    if ABest < 0 then
      ABest := I
    else
    begin
      Inc(AMore);
      if FFacts[I].Strength > FFacts[ABest].Strength then
        ABest := I;
    end;
  end;
  Result := ABest >= 0;
end;

function THypothesisEngine.EvaluateRule(const ARuleIndex: Integer; out AResult: THypothesis): Boolean;
var
  LRule: TRuleDef;
  LGroups, LItems, LParts: TArray<string>;
  LUsed: TArray<Boolean>;
  LBest, LMore, I, K, LWeight, LCore, LSupport, LAgainst, LRaw, LKinds: Integer;
  LStrongestCore: Integer;
  LSources: array[TFactSource] of Boolean;
  LHasDirect, LHasObserved, LHasCode: Boolean;
  LText: string;
  LSourceNames: string;
  LSource: TFactSource;
  LCount: Integer;
  LOrdered: TArray<TEvidenceItem>;
  LDirection: TEvidenceDirection;

  procedure AddEvidence(const ADirection: TEvidenceDirection; const AFactId, AText: string; const AWeight: Integer);
  begin
    SetLength(AResult.Evidence, Length(AResult.Evidence) + 1);
    AResult.Evidence[High(AResult.Evidence)].Direction := ADirection;
    AResult.Evidence[High(AResult.Evidence)].FactId := AFactId;
    AResult.Evidence[High(AResult.Evidence)].Text := AText;
    AResult.Evidence[High(AResult.Evidence)].Weight := AWeight;
  end;

  function Cite(const AIndex, AOthers: Integer): string;
  begin
    Result := FFacts[AIndex].Text;
    if FFacts[AIndex].Where <> '' then
      Result := Result + ' (' + FFacts[AIndex].Where + ')';
    if AOthers > 0 then
      Result := Result + ' and ' + IntToStr(AOthers) + ' more';
  end;

  // The fact carries the evidence. Every other fact with the same patterns is the same evidence seen a second time (the same capability from the code and
  // from the imports, say): it is used up too, and its kind of evidence counts, but its points do not.
  procedure Use(const AIndex: Integer; const APatterns: string);
  var
    K, L: Integer;
    LAlternatives: TArray<string>;
  begin
    LAlternatives := SplitText(APatterns, '|');
    for K := 0 to High(FFacts) do
    begin
      if LUsed[K] and (K <> AIndex) then
        Continue;
      for L := 0 to High(LAlternatives) do
        if (K = AIndex) or TagMatches(FFacts[K].Tag, LAlternatives[L]) then
        begin
          LUsed[K] := True;
          if FFacts[K].Strength >= 1 then
          begin
            LSources[FFacts[K].Source] := True;
            if FFacts[K].Strength >= 3 then
              LHasDirect := True;
            // observed: seen while the program ran; followed in the code: read in the machine code of the program (nothing was run)
            if FFacts[K].Source = fsRuntime then
              LHasObserved := True;
            if FFacts[K].Source = fsCode then
              LHasCode := True;
          end;
          Break;
        end;
    end;
  end;

begin
  Result := False;
  LRule := Rules[ARuleIndex];
  AResult := Default(THypothesis);
  AResult.Id := LRule.Id;
  AResult.Title := LRule.Title;
  AResult.Explanation := LRule.Explanation;
  AResult.State := hsOpen;
  SetLength(LUsed, Length(FFacts));
  for I := 0 to High(LUsed) do
    LUsed[I] := False;
  for LSource := Low(TFactSource) to High(TFactSource) do
    LSources[LSource] := False;
  LHasDirect := False;
  LHasObserved := False;
  LHasCode := False;
  LCore := 0;
  LStrongestCore := 0;

  // the core: every group needs a fact
  LGroups := SplitText(LRule.Need, ' + ');
  for I := 0 to High(LGroups) do
  begin
    if not FindMatches(LGroups[I], LUsed, LBest, LMore) then
      Exit(False);
    if FFacts[LBest].Strength > LStrongestCore then
      LStrongestCore := FFacts[LBest].Strength;
    LCore := LCore + Points(FFacts[LBest].Strength);
    AddEvidence(edSupports, FFacts[LBest].Id, Cite(LBest, LMore), Points(FFacts[LBest].Strength));
    Use(LBest, LGroups[I]);
  end;
  // information alone does not make a hypothesis
  if LStrongestCore < 1 then
    Exit(False);

  LSupport := 0;
  LAgainst := 0;
  // what speaks for it
  LItems := SplitText(LRule.Support, '#');
  for I := 0 to High(LItems) do
  begin
    LParts := SplitText(LItems[I], '=');
    if Length(LParts) < 3 then
      Continue;
    LWeight := StrToIntDef(LParts[1], 1);
    LText := LParts[2];
    if FindMatches(LParts[0], LUsed, LBest, LMore) then
    begin
      if FFacts[LBest].Strength >= 1 then
      begin
        LSupport := LSupport + LWeight;
        AddEvidence(edSupports, FFacts[LBest].Id, LText + ': ' + Cite(LBest, LMore), LWeight);
        Use(LBest, LParts[0]);
      end
      else
      begin
        // seen, but only as information: shown, no points
        AddEvidence(edSupports, FFacts[LBest].Id, LText + ' (information only): ' + Cite(LBest, LMore), 0);
        Use(LBest, LParts[0]);
      end;
    end
    else if LWeight >= 2 then
      AddEvidence(edMissing, '', 'Not seen: ' + LowerCase(Copy(LText, 1, 1)) + Copy(LText, 2, MaxInt), 0);
  end;
  // what speaks against it
  LItems := SplitText(LRule.Against, '#');
  for I := 0 to High(LItems) do
  begin
    LParts := SplitText(LItems[I], '=');
    if Length(LParts) < 3 then
      Continue;
    LWeight := StrToIntDef(LParts[1], 1);
    if FindMatches(LParts[0], LUsed, LBest, LMore) and (FFacts[LBest].Strength >= 1) then
    begin
      LAgainst := LAgainst + LWeight;
      AddEvidence(edAgainst, FFacts[LBest].Id, LParts[2] + ': ' + Cite(LBest, LMore), LWeight);
      LUsed[LBest] := True;
    end;
  end;

  AResult.Score := LCore + LSupport - LAgainst;
  // the kinds of evidence behind it; a packer, the sections it leaves (writable and executable, high entropy, entry in the last section) and its stub are one
  // observation, not two
  LKinds := 0;
  LSourceNames := '';
  for LSource := Low(TFactSource) to High(TFactSource) do
    if LSources[LSource] then
    begin
      // the packer and the structure it leaves are named as one
      if (LSource = fsPacker) and LSources[fsStructure] then
        Continue;
      if (LSource = fsStructure) and LSources[fsPacker] then
        LText := 'file structure and packer'
      else
        LText := SourceName(LSource);
      Inc(LKinds);
      SetLength(AResult.Sources, LKinds);
      AResult.Sources[LKinds - 1] := LText;
      if LSourceNames <> '' then
        LSourceNames := LSourceNames + ', ';
      LSourceNames := LSourceNames + LText;
    end;
  // the confidence: the points say how much, the kinds of evidence say how far it may go
  if AResult.Score <= 0 then
    LRaw := Ord(hcUnlikely)
  else if AResult.Score >= 6 then
    LRaw := Ord(hcHigh)
  else if AResult.Score >= 4 then
    LRaw := Ord(hcMedium)
  else
    LRaw := Ord(hcLow);
  if LRaw > Ord(hcUnlikely) then
  begin
    if (LKinds < 2) and LHasDirect then
      K := Ord(hcHigh)   // a checked fact (a signature proven broken) is no guess: the points decide
    else if LKinds < 2 then
      K := Ord(hcLow)
    else if (LKinds < 3) and not LHasDirect then
      K := Ord(hcMedium)
    else
      K := Ord(hcHigh);
    if LRaw > K then
      LRaw := K;
  end;
  AResult.Confidence := TConfidence(LRaw);

  // the basis in words
  LCount := 0;
  for I := 0 to High(AResult.Evidence) do
    if (AResult.Evidence[I].Direction = edSupports) and (AResult.Evidence[I].Weight > 0) then
      Inc(LCount);
  if AResult.Confidence = hcUnlikely then
    AResult.Basis := 'What speaks against it outweighs what speaks for it (' + IntToStr(LCore + LSupport) + ' points for, ' + IntToStr(LAgainst) + ' against).'
  else
  begin
    AResult.Basis := 'Based on ' + IntToStr(LCount) + ' indicator(s) from ' + IntToStr(LKinds) + ' kind(s) of evidence (' + LSourceNames + ')';
    if LAgainst > 0 then
      AResult.Basis := AResult.Basis + ', ' + IntToStr(LAgainst) + ' point(s) against it';
    AResult.Basis := AResult.Basis + '. ';
    if (LKinds < 2) and not LHasDirect then
      AResult.Basis := AResult.Basis + 'One kind of evidence alone keeps the confidence at low. '
    else if (LKinds < 3) and not LHasDirect and (LRaw = Ord(hcMedium)) and (AResult.Score >= 6) then
      AResult.Basis := AResult.Basis + 'Two kinds of evidence limit the confidence to medium. ';
    if LHasObserved then
      AResult.Basis := AResult.Basis + 'Part of it was observed.'
    else if LHasCode then
      AResult.Basis := AResult.Basis + 'Part of it was followed in the machine code of the program (the code was only read; none of it was observed while the program ran).'
    else
      AResult.Basis := AResult.Basis + 'All of it comes from reading the file; none of it was observed.';
  end;
  if (not LHasObserved) and LHasCode then
    AddEvidence(edMissing, '', 'Not seen: the behaviour at run time (the code was followed, but only read, never run).', 0)
  else if not LHasObserved then
    AddEvidence(edMissing, '', 'Not seen: the behaviour at run time or followed in the code (the file was only read).', 0);
  // for, against, missing (each group keeps the order of the rule)
  LOrdered := nil;
  for LDirection := Low(TEvidenceDirection) to High(TEvidenceDirection) do
    for I := 0 to High(AResult.Evidence) do
      if AResult.Evidence[I].Direction = LDirection then
      begin
        SetLength(LOrdered, Length(LOrdered) + 1);
        LOrdered[High(LOrdered)] := AResult.Evidence[I];
      end;
  AResult.Evidence := LOrdered;
  Result := True;
end;

function THypothesisEngine.Evaluate: THypotheses;
var
  I, J, LCount: Integer;
  LItem, LTemp: THypothesis;
  LHasRegion, LHasSection: Boolean;
begin
  SetLength(Result, 0);
  LCount := 0;
  // an encrypted stretch of the file and a section of encrypted data together are more than each alone: the typical shape of a packed file
  LHasRegion := False;
  LHasSection := False;
  for I := 0 to High(FFacts) do
  begin
    if (FFacts[I].Strength >= 1) and TagMatches(FFacts[I].Tag, 'cap.loader.region-of-encrypted*') then LHasRegion := True;
    if (FFacts[I].Strength >= 1) and (FFacts[I].Tag = 'struct.high-entropy-section') then LHasSection := True;
  end;
  if LHasRegion and LHasSection then
    AddFact(fsStructure, 'struct.packed-and-encrypted', 'Encrypted data in a large part of the file and in a section: the shape of a packed file', 'file structure', 2);
  for I := 0 to High(Rules) do
    if EvaluateRule(I, LItem) then
    begin
      SetLength(Result, LCount + 1);
      Result[LCount] := LItem;
      Inc(LCount);
    end;
  // the most certain first, then by score (insertion sort: the list is short)
  for I := 1 to High(Result) do
  begin
    LTemp := Result[I];
    J := I - 1;
    while (J >= 0) and ((Ord(Result[J].Confidence) < Ord(LTemp.Confidence)) or
      ((Result[J].Confidence = LTemp.Confidence) and (Result[J].Score < LTemp.Score))) do
    begin
      Result[J + 1] := Result[J];
      Dec(J);
    end;
    Result[J + 1] := LTemp;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// output

function JsonText(const AText: string): string;
var
  I: Integer;
  C: Char;
begin
  Result := '"';
  for I := 1 to Length(AText) do
  begin
    C := AText[I];
    case C of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #8: Result := Result + '\b';
      #9: Result := Result + '\t';
      #10: Result := Result + '\n';
      #12: Result := Result + '\f';
      #13: Result := Result + '\r';
    else
      if C < ' ' then
        Result := Result + '\u' + IntToHex(Ord(C), 4)
      else
        Result := Result + C;
    end;
  end;
  Result := Result + '"';
end;

function IfThenText(const ACondition: Boolean; const AText: string): string;
begin
  if ACondition then
    Result := AText
  else
    Result := '';
end;

function WeightText(const AWeight: Integer): string;
begin
  if AWeight = 0 then
    Result := ''
  else
    Result := '  [' + IntToStr(AWeight) + ' pt]';
end;

function HypothesesText(const AEngine: THypothesisEngine; const AHypotheses: THypotheses): string;
var
  I, J: Integer;
  LLines: TStringList;
  LMark, LReason: string;
  LFact: TFact;
  LHeader: Boolean;
begin
  LLines := TStringList.Create;
  try
    if Length(AHypotheses) = 0 then
      LLines.Add('No hypothesis: the facts that were found do not carry any. (' + IntToStr(AEngine.FactCount) + ' facts). This is not a statement that the file is harmless: a file with few imports, texts that are not readable or calls without names gives few facts. See "How much the tool could see" in the AI report.')
    else
    begin
      LLines.Add(IntToStr(Length(AHypotheses)) + ' hypothesis(es) from ' + IntToStr(AEngine.FactCount) + ' facts. They are statements to check, not verdicts:');
      LLines.Add('the file was only read; what it is able to do is not what it does.');
    end;
    for I := 0 to High(AHypotheses) do
    begin
      LLines.Add('');
      if AHypotheses[I].Confidence = hcUnlikely then
      begin
        // considered and countered: one line with the reason
        LReason := '';
        for J := 0 to High(AHypotheses[I].Evidence) do
          if (AHypotheses[I].Evidence[J].Direction = edAgainst) and (LReason = '') then
            LReason := AHypotheses[I].Evidence[J].Text;
        LLines.Add('[UNLIKELY] ' + AHypotheses[I].Title + '  (' + AHypotheses[I].Id + ', ' + IntToStr(AHypotheses[I].Score) + ' points, ' +
          StateName(AHypotheses[I].State) + ')' + IfThenText(LReason <> '', '  against: ' + LReason));
        Continue;
      end;
      LLines.Add('[' + UpperCase(ConfidenceName(AHypotheses[I].Confidence)) + '] ' + AHypotheses[I].Title + '  (' + AHypotheses[I].Id + ', ' +
        IntToStr(AHypotheses[I].Score) + ' points, ' + StateName(AHypotheses[I].State) + ')');
      LLines.Add('  ' + AHypotheses[I].Explanation);
      LLines.Add('  ' + AHypotheses[I].Basis);
      if AHypotheses[I].Note <> '' then
        LLines.Add('  Note: ' + AHypotheses[I].Note);
      for J := 0 to High(AHypotheses[I].Evidence) do
      begin
        case AHypotheses[I].Evidence[J].Direction of
          edSupports: LMark := '  + ';
          edAgainst: LMark := '  - ';
        else
          LMark := '  ? ';
        end;
        if AHypotheses[I].Evidence[J].FactId <> '' then
          LLines.Add(LMark + '[' + AHypotheses[I].Evidence[J].FactId + '] ' + AHypotheses[I].Evidence[J].Text +
            WeightText(AHypotheses[I].Evidence[J].Weight))
        else
          LLines.Add(LMark + AHypotheses[I].Evidence[J].Text);
      end;
    end;
    LHeader := False;
    for I := 0 to AEngine.FactCount - 1 do
    begin
      LFact := AEngine.Fact(I);
      if not LFact.Text.EndsWith(GoRuntimeMark) then
        Continue;
      if not LHeader then
      begin
        LLines.Add('');
        LLines.Add('NOT COUNTED - every Go program brings this along (its run time and standard library), so it says nothing about this program:');
        LHeader := True;
      end;
      LLines.Add('  . [' + LFact.Id + '] ' + Copy(LFact.Text, 1, Length(LFact.Text) - Length(GoRuntimeMark)) + '  (' + LFact.Where + ')');
    end;
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

function HypothesesJson(const AEngine: THypothesisEngine; const AHypotheses: THypotheses; const ASampleKey: string): string;
var
  LBuilder: TStringBuilder;
  I, J: Integer;
  LFact: TFact;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.Append('{' + sLineBreak);
    LBuilder.Append('  "schema": ' + JsonText(HypothesesSchemaName) + ',' + sLineBreak);
    LBuilder.Append('  "sample": ' + JsonText(ASampleKey) + ',' + sLineBreak);
    LBuilder.Append('  "facts": [');
    for I := 0 to AEngine.FactCount - 1 do
    begin
      LFact := AEngine.Fact(I);
      if I > 0 then
        LBuilder.Append(',');
      LBuilder.Append(sLineBreak + '    {"id": ' + JsonText(LFact.Id) + ', "source": ' + JsonText(SourceName(LFact.Source)) + ', "tag": ' + JsonText(LFact.Tag) +
        ', "strength": ' + IntToStr(LFact.Strength) + ', "text": ' + JsonText(LFact.Text) + ', "where": ' + JsonText(LFact.Where) + '}');
    end;
    LBuilder.Append(sLineBreak + '  ],' + sLineBreak);
    LBuilder.Append('  "hypotheses": [');
    for I := 0 to High(AHypotheses) do
    begin
      if I > 0 then
        LBuilder.Append(',');
      LBuilder.Append(sLineBreak + '    {' + sLineBreak);
      LBuilder.Append('      "id": ' + JsonText(AHypotheses[I].Id) + ',' + sLineBreak);
      LBuilder.Append('      "title": ' + JsonText(AHypotheses[I].Title) + ',' + sLineBreak);
      LBuilder.Append('      "explanation": ' + JsonText(AHypotheses[I].Explanation) + ',' + sLineBreak);
      LBuilder.Append('      "confidence": ' + JsonText(ConfidenceName(AHypotheses[I].Confidence)) + ',' + sLineBreak);
      LBuilder.Append('      "score": ' + IntToStr(AHypotheses[I].Score) + ',' + sLineBreak);
      LBuilder.Append('      "basis": ' + JsonText(AHypotheses[I].Basis) + ',' + sLineBreak);
      LBuilder.Append('      "state": ' + JsonText(StateName(AHypotheses[I].State)) + ',' + sLineBreak);
      LBuilder.Append('      "note": ' + JsonText(AHypotheses[I].Note) + ',' + sLineBreak);
      LBuilder.Append('      "sources": [');
      for J := 0 to High(AHypotheses[I].Sources) do
      begin
        if J > 0 then
          LBuilder.Append(', ');
        LBuilder.Append(JsonText(AHypotheses[I].Sources[J]));
      end;
      LBuilder.Append('],' + sLineBreak);
      LBuilder.Append('      "evidence": [');
      for J := 0 to High(AHypotheses[I].Evidence) do
      begin
        if J > 0 then
          LBuilder.Append(',');
        LBuilder.Append(sLineBreak + '        {"direction": ' + JsonText(DirectionName(AHypotheses[I].Evidence[J].Direction)) + ', "fact": ' +
          JsonText(AHypotheses[I].Evidence[J].FactId) + ', "weight": ' + IntToStr(AHypotheses[I].Evidence[J].Weight) + ', "text": ' +
          JsonText(AHypotheses[I].Evidence[J].Text) + '}');
      end;
      LBuilder.Append(sLineBreak + '      ]' + sLineBreak + '    }');
    end;
    LBuilder.Append(sLineBreak + '  ]' + sLineBreak + '}' + sLineBreak);
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// the decisions of the analyst

function StoreFile(const AFolder, ASampleKey: string): string;
var
  I: Integer;
  LKey: string;
begin
  // the key becomes a file name: only letters and digits stay
  LKey := '';
  for I := 1 to Length(ASampleKey) do
    if CharInSet(ASampleKey[I], ['0'..'9', 'a'..'z', 'A'..'Z']) then
      LKey := LKey + ASampleKey[I];
  if (AFolder = '') or (LKey = '') then
    Exit('');
  Result := IncludeTrailingPathDelimiter(AFolder) + LowerCase(LKey) + '.hyp';
end;

function EscapeNote(const AText: string): string;
begin
  Result := StringReplace(StringReplace(StringReplace(StringReplace(AText, '\', '\\', [rfReplaceAll]), #9, '\t', [rfReplaceAll]),
    #13, '', [rfReplaceAll]), #10, '\n', [rfReplaceAll]);
end;

function UnescapeNote(const AText: string): string;
var
  I: Integer;
begin
  Result := '';
  I := 1;
  while I <= Length(AText) do
  begin
    if (AText[I] = '\') and (I < Length(AText)) then
    begin
      Inc(I);
      case AText[I] of
        'n': Result := Result + #10;
        't': Result := Result + #9;
      else
        Result := Result + AText[I];
      end;
    end
    else
      Result := Result + AText[I];
    Inc(I);
  end;
end;

function StateFromName(const AText: string): THypothesisState;
begin
  if AText = 'confirmed' then
    Result := hsConfirmed
  else if AText = 'rejected' then
    Result := hsRejected
  else
    Result := hsOpen;
end;

procedure ApplyStoredStates(var AHypotheses: THypotheses; const AFolder, ASampleKey: string);
var
  LFile, LLine, LId, LState, LNote: string;
  LLines: TStringList;
  I, J, LTab1, LTab2: Integer;
begin
  // what is not stored is open
  for I := 0 to High(AHypotheses) do
  begin
    AHypotheses[I].State := hsOpen;
    AHypotheses[I].Note := '';
  end;
  LFile := StoreFile(AFolder, ASampleKey);
  if (LFile = '') or not FileExists(LFile) then
    Exit;
  LLines := TStringList.Create;
  try
    try
      LLines.LoadFromFile(LFile, TEncoding.UTF8);
    except
      Exit;
    end;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      LTab1 := Pos(#9, LLine);
      if LTab1 = 0 then
        Continue;
      LId := Copy(LLine, 1, LTab1 - 1);
      LLine := Copy(LLine, LTab1 + 1, MaxInt);
      LTab2 := Pos(#9, LLine);
      if LTab2 = 0 then
      begin
        LState := LLine;
        LNote := '';
      end
      else
      begin
        LState := Copy(LLine, 1, LTab2 - 1);
        LNote := UnescapeNote(Copy(LLine, LTab2 + 1, MaxInt));
      end;
      for J := 0 to High(AHypotheses) do
        if AHypotheses[J].Id = LId then
        begin
          AHypotheses[J].State := StateFromName(LState);
          AHypotheses[J].Note := LNote;
        end;
    end;
  finally
    LLines.Free;
  end;
end;

function StoreAnalystState(const AFolder, ASampleKey, AHypothesisId: string; const AState: THypothesisState; const ANote: string): Boolean;
var
  LFile, LLine: string;
  LLines: TStringList;
  I: Integer;
  LFound: Boolean;
begin
  Result := False;
  LFile := StoreFile(AFolder, ASampleKey);
  if (LFile = '') or (AHypothesisId = '') then
    Exit;
  LLines := TStringList.Create;
  try
    if FileExists(LFile) then
      try
        LLines.LoadFromFile(LFile, TEncoding.UTF8);
      except
        Exit;
      end;
    LFound := False;
    for I := LLines.Count - 1 downto 0 do
      if Copy(LLines[I], 1, Length(AHypothesisId) + 1) = AHypothesisId + #9 then
      begin
        LFound := True;
        if (AState = hsOpen) and (ANote = '') then
          LLines.Delete(I)
        else
          LLines[I] := AHypothesisId + #9 + StateName(AState) + #9 + EscapeNote(ANote);
      end;
    if not LFound and not ((AState = hsOpen) and (ANote = '')) then
    begin
      LLine := AHypothesisId + #9 + StateName(AState) + #9 + EscapeNote(ANote);
      LLines.Add(LLine);
    end;
    try
      ForceDirectories(AFolder);
      LLines.SaveToFile(LFile, TEncoding.UTF8);
      Result := True;
    except
      Result := False;
    end;
  finally
    LLines.Free;
  end;
end;

end.
