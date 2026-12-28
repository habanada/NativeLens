# NativeLens.GUI: the main window

`NativeLens.GUI.exe` is the toolbox window. It has two sides:

* **Files:** it opens PE files in the PE window ([PE.md](PE.md)), files in the hex window ([HEX.md](HEX.md)), and the analysis windows for Delphi programs, .NET assemblies, AutoIt scripts, Pascal-like code and YARA scans.
* **Running processes:** it lists the processes of the computer and shows what can be read from them: modules, threads, handles, connections, memory, events, and scan results.

The first side only reads files. The second side reads the memory of other processes and is used only when you ask for it (see "Safety" below).

## Start

    NativeLens.GUI.exe [file ...] [options]

| Option | Meaning |
|---|---|
| `<file>` | opens each PE file in a PE window |
| `/tab:<name or number>` | the tab that is shown first |
| `/run:<command>[,...]` | commands to run when the window is ready (identifiers in `apps\NativeLens.GUI\COMMANDS.md`) |
| `/goto:<place>` | for the PE window: an offset, `r:<RVA>` or `v:<VA>` |
| `/flow:<file>`, `/delay:<ms>`, `/quit` | run the commands of a flow file, wait, close the program |
| `/theme:<name>`, `/icons:<folder>` | colour theme and icon folder for this run |
| `/commands:<file>` | write the table of all commands as Markdown and go on |
| `/?` | the list of options |

![The main window with the toolbar, the tabs and the overview of the risk scores](img/gui-overview.png)

*The main window on the Overview tab: toolbar, tabs, the totals and the processes with the highest risk score.*

## Tabs of the main window

| Tab | Shows |
|---|---|
| Overview | the processes with the highest risk score, and the totals |
| Processes | the process list, flat or as a tree (Ctrl+T), with the signature and the checks that were run |
| Modules | the loaded libraries of the selected process |
| Threads | the threads and their start addresses |
| Memory | the memory regions; an option shows only flagged regions (private executable, RWX). Private executable memory outside a JIT runtime is a finding (low for read and execute, medium for RWX) and is saved as evidence when saving is on, unless the program is trusted |
| Hex View | the bytes of the selected region or module |
| Handles | the open handles |
| Network | the connections |
| ETW Events | events of the system that the program listens to (image loads, thread starts); auto-scroll and clear are in the View menu |
| Scans | the results of the scans (below) |
| Heuristics | the rules that fired for a process, with the score |
| Log | what the program did |
| PE Analysis | the PE analysis of the image of the selected process |

The list refreshes at an interval that is set in **Options**. **Pause live update** (Ctrl+Space) stops it.

## Processes

The Process menu works on the selected process:

* Analyse the process image as a PE file, as a Delphi program or as a .NET assembly; compare the image in memory with the file on disk; view the image in memory as hex.
* **Dump the process image** from memory, or dump it repaired and open the result in the PE window (see [PE-EDITING.md](PE-EDITING.md)).
* **Record executable memory** (the code recorder): copies the executable regions to a folder.
* End the process, open its folder, copy the PID, the name or the path, show the file properties.

## Scans

The Scan menu starts scans of the selected process or of all processes, and can scan new processes automatically:

* hooks and patches, shellcode, IAT hooks, thread contexts, non-executable data;
* the results are listed in the Scans tab; reports of suspicious scans can be saved; the dumps go to a scan dump folder.

A scan result is a hint to look at, not a verdict. The checks use rules with a score; **Treat Microsoft-signed files as trusted** in the Options lowers the score and is never evidence.

## Baseline and comparison

**Save baseline snapshot...** (Ctrl+B) writes the programs that are running (name, path, hash, signer) to a file; **Compare with baseline...** (Ctrl+Shift+B) shows what is new and what changed on disk since then.

## Export

The current list as CSV (Ctrl+E) and a report as HTML (Ctrl+Shift+E).

## Options

**File > Options** (Ctrl+O): the colour theme, the refresh interval, the process tree, deep checks of all processes in the background, reactions to ETW events (risky image loads and thread starts), trust of Microsoft-signed files, saving memory and files of suspicious processes right away (the captures folder), the knowledge base file and profile (only in a build with the knowledge base), and the scan stages.

**Help > Optional components** lists the programs and files that NativeLens can use when they are installed (YARA rules, Detect It Easy, Capstone, PE-bear signatures, capa, FLOSS, ExifTool, 7-Zip) and where to get them. NativeLens works without them.

## Safety

Reading files starts nothing of them. The commands that work on **running processes** read the memory of other processes, can dump it and, with the code recorder, copy executable memory. They are done only on request from this window and need the rights of your user (administrator rights for protected processes). `NativeLens.Auto`, `NativeLens.PE` and `NativeLens.Hex` have none of them. Do this work on a machine or a virtual machine that can be lost.

## Flows and commands

Every command has an identifier (`main.scan_all`, `pe.delphi`, ...) that is also the name of its icon file. The table is `apps\NativeLens.GUI\COMMANDS.md`. **File > Run a flow...** runs a flow file, **Save the steps as a flow...** saves the commands that you chose so far; a flow runs again with `/flow:<file>`. See [AUTO.md](AUTO.md).

## Log

The program writes `NativeLens.log` next to itself (errors and crashes always, details with `/log`).
