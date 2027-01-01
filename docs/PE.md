# NativeLens.PE: the window for one PE file

`NativeLens.PE.exe` opens PE files (EXE, DLL, drivers, memory dumps) and shows how they are built. It reads the file; nothing is run. Several files open as tabs of one window. Editing is described in [PE-EDITING.md](PE-EDITING.md).

## Start

    NativeLens.PE.exe [file ...] [options]

| Option | Meaning |
|---|---|
| `/goto:<place>` | go to an offset, `r:<RVA>` or `v:<VA>` as soon as the file is loaded |
| `/run:<command>[,...]` | commands to run when the file is loaded (identifiers such as `pe.delphi`; the list is in `apps\NativeLens.GUI\COMMANDS.md`) |
| `/flow:<file>` | a flow file: its commands, `goto`, `delay` and `quit` are added |
| `/delay:<ms>` | wait before the commands of `/run` start |
| `/quit` | close the program when the commands are done |
| `/theme:<name>`, `/icons:<folder>` | colour theme and icon folder for this run |
| `/?` | the list of options |

Options start with `/`, `-` or `--`; the value follows `:` or `=`. Without a file the window starts empty (File > Open, or drop a file on it). **Explorer context menu...** in the File menu adds or removes "Open with NativeLens PE" for your user (no change for the machine).

## The window

The header and the directories are a tree of **fields**: every field has its offset, size, value and a note. A field that looks wrong is marked (information, warning, suspicious). A value that points somewhere (an RVA, a file offset, a virtual address) can be followed into the hex view. The context menu of a field offers: follow the value in the hex view, disassemble here, edit the value, write a comment, copy the value, copy the row, save the bytes of the node, remove the overlay, clear the Rich header.

![The PE window: the tree of fields, and the Insights tab with the capabilities found in the demo program](img/pe-insights.png)

*The tree of fields (left, top) and the Insights tab with its capability view. The program is the demo program of the `demo` folder.*

Tabs below the tree:

| Tab | Shows |
|---|---|
| Hex | the bytes, with selection, find, replace, fill and NOP |
| Disassembly | the code at the selected place or at the entry point |
| Differences | the bytes that differ from a file that you compared with |
| Changes | what you changed, in order (undo and redo) |
| Comments | your comments on fields |
| Identify | what was found about the kind of program and the packer |
| Insights | one list with a view selector: capabilities, classified strings (also XOR and stack strings), timeline, hashes (with similarity hashes), functions, references to an address, packaging, and decoding (resources and overlay tried with the methods of the transformation chain and the texts of the file as keys, on several processors; a hit shows the method, the key and the chain for the transformation dialog) |
| Sections | the section table, with the entropy of each; long names of GNU tools (`/4` in the header) are written out |
| Entropy | the entropy over the file |
| Strings | texts of the file |
| Preview | the selected resource as a picture (bitmap, icon) or as text |

![The Disassembly tab at the entry point](img/pe-disassembly.png)

*The Disassembly tab at the entry point of the demo program.*

**Offsets** (Ctrl+Shift+A) switches the offset column between file offset, RVA and virtual address. **Go to** takes an offset, `r:` for an RVA and `v:` for a virtual address.

## Analyses started from the window

All of them only read the file.

| Command | Result |
|---|---|
| Analyse as a Delphi program | classes, forms, RTTI and code |
| Analyse as a .NET assembly | metadata and code |
| Read the AutoIt script | the script of a program that AutoIt compiled |
| Show as Pascal | the routine at the selected place as Pascal-like text |
| Scan with YARA rules | the rules of a folder against the file |
| Search the packer signatures | packers and protectors |
| Unpack to a file | the loader is interpreted on a made-up machine and the unpacked program is saved as a PE file, for reading only |
| Copy SHA-256, Look up SHA-256 on VirusTotal | the hash goes to the clipboard, or the page opens in the browser (only the hash is sent) |
| Export report | the report as HTML, Markdown or JSON |
| Export the analysis to a folder | report, kind analysis, hypotheses and the Pascal reading of all routines as text files |
| Analyse and open the explorer | the same into a folder, then a viewer with tree, charts and extracted programs |
| Open a hex window | the file, the selection, a section or the overlay in a window of its own |

The PE part can also be used without the window: see [PE-PARSER.md](PE-PARSER.md).

## From the command line: `NativeLens.PeJson`

    NativeLens.PeJson <file|folder> [--out <file|folder>] [--no-tree] [--sig] [--strings] [--functions] [--recurse]

The PE report as JSON. `--no-tree` writes the summary without the field tree (much smaller); `--sig` adds the signature, `--strings` the strings and `--functions` the imported and exported functions. The limits of the parsers can be set with the entry `scan.peLimits` of `settings.json` (`"name=number,..."`); the names are listed in [AUTO.md](AUTO.md).

## Flows

In the File menu, **Run a flow...** runs a flow file, **Save the steps as a flow...** saves the commands that you chose so far, and **Forget the noted steps** starts noting again. A work done once by hand then runs again with `/flow:<file>`.
