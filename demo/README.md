# Demo

A small sample and a recording of NativeLens reading it. Nothing in this folder is malware, and nothing is ever started.

## The sample

`sample\` holds the source of `demo-downloader.exe`, a program with the structure of a simple downloader:

* a download function imported from `urlmon.dll`, and `WinExec`;
* an autostart registry key;
* the address, the registry key and the name masked with one byte (XOR 0x5A);
* a second program carried inside the file, masked the same way.

The branch that uses them runs only with more than three command line parameters, and the address uses the reserved top level domain `.invalid`. The file is meant to be read by NativeLens.

Build it with Free Pascal 3.2.2 (`fpc` for Win64). With `DEMO_UPX` set to a `upx.exe` that supports Win64 (3.96 or newer), a packed copy `demo-downloader-upx.exe` is made too:

    set FPC=C:\path\to\fpc.exe
    python -I demo\sample\build-sample.py <output folder>

## Run the analysis

    NativeLens.Auto.exe <output folder>\demo-downloader.exe --out <report folder>

The report folder contains `report.md`, `report.html`, the hypotheses, the ATT&CK hints, the indicators (the masked address is found with its key and offset), a YARA rule suggestion and the `.ai` folder with `AI-REPORT.md`.

## The recordings

* `auto.gif`: the console output of the command above. `make-terminal-gif.py` renders a text file of a console session as a GIF (needs Pillow): `python -I demo\make-terminal-gif.py session.txt auto.gif`.
* `gui.mp4` and `gui.gif` (the same clip, 82 seconds, windows at full screen):
  1. `NativeLens.PE.exe`, read by hand with the keyboard: the DOS header, the optional header, the section headers, the import table down to `URLDownloadToFileA` in `urlmon.dll`, then the tabs for the sections, the entropy graph and the strings. The URL is not among the strings.
  2. `NativeLens.Hex.exe` with `/regions:` from the analysis: the part at 0x13A00 that the analysis marked as an embedded program; the bytes are the same value over and over (`5A`), which is what a program masked with one byte looks like. The 45568 bytes are selected (Ctrl+Shift+R), the transformation chain `xor 5a` (Ctrl+T) is run, and the result opens in a window of its own: it starts with `MZ` and the DOS stub text.

The clips were recorded from the area of the windows only.

## Second recording: a Delphi remote access tool

This recording uses a real malware sample from a collection (not part of this repository). The file is only read, never started.

* File: `6ec4a56cbf21b654de7cd5fce1a62f0684ab5fcd48688421d08c2119a69f3492.babylon.delphi.bin`, 273408 bytes, SHA-256 as in the name. The word `babylon` comes from the collection and is not a result of the analysis.
* Family: the command names in the code (`ACTIVEREMOTESHELL`, `DESKTOPCAPTURE`, `WEBCAMLIVE`, `ActiveOnlineKeylogger`, `#BOT#URLDownload`), the mutex `DCMUTEX`, the folder `dclogs\` and the class `TDCWebCam` match the DarkComet remote access tool. NativeLens does not name the family; this is a reading of the texts and is not checked against a reference.

Run: `NativeLens.Auto <file> --out report`.

* `darkcomet-auto.gif`: the console output. MPRESS is undone without running the file (232628 bytes of LZMA give 757762 bytes, original entry 0x8F888, 34 import DLLs), the file is read as a Delphi 7 to 2007 program with 213 classes, and the code is lifted: 487 of 488 routines belong to the program. The hypotheses (`spying`, medium; `downloader`, low) and the ATT&CK hints (T1123, T1105, T1057) are listed with their evidence.
* `darkcomet-gui.mp4` and `darkcomet-gui.gif` (the same clip, 112 seconds, windows at full screen):
  1. `NativeLens.PE.exe`: the kind line (Delphi in MPRESS), the section headers `.MPRESS1` and `.MPRESS2`, and the import table with `wsock32.dll`, `URLMON.DLL` and `AVICAP32.DLL`.
  2. Delphi analysis (Ctrl+Shift+D): the overview, the class list, the search for `TDC` (`TDCWebCam`) and `TSend` (`TSendFileThread`, `TSendDataFluxThread`, both derived from `TThread`), and the function `sub_000760A4` with the command names as evidence.
  3. Pascal reading (Ctrl+P) of that function: the command dispatcher as Pascal-like text, scrolled from the top to the end (1476 lines, a reading of the machine code and not source).

What the recording does not show: the resource `DCDATA` (1544 bytes, high entropy, probably the encrypted settings of the program) is not decoded, and no server address is among the indicators.

## Third recording: the hex editor

A made-up file, `demo-config.bin` (1279 bytes), is read in `NativeLens.Hex.exe`. `sample\make-hex-demo.py <output file>` writes it: a header, a text masked with one byte, a Base64 text, a block in the layout length byte + key + RC4 data (the layout used by some remote access tools) and noise. All texts are made up, the host uses the reserved top level domain `.invalid`. Nothing is started.

* `hex-editor.mp4` and `hex-editor.gif` (the same clip, 144 seconds, window at full screen):
  1. The bytes, the data inspector, the search bar (Ctrl+F) with a text hit.
  2. A part masked with one byte: select it (Ctrl+Shift+R, `0xA8+43`), the chain `xor 37` (Ctrl+T) opens the result in a window of its own: a URL.
  3. A Base64 text: the chain `unbase64`.
  4. A block with an unknown method and key: **Try** in the Transform tab finds `skip 14 | rc4 <key>` with the key taken from the data itself (the length byte and the key in front of the data); a double click opens the decoded settings.
  5. The Scripts, Analysis and Search menus.

## Fourth recording: UPX with a destroyed header

This recording uses a real malware sample from a collection (not part of this repository). The file is only read, never started.

* File: `virussign.com_500108974d5cbab8796b8ea0d6073386.vir`, 445104 bytes, SHA-256 `99399a957778b61b74894da22fa8e93d7f7a9c25d4ba4f3962febf3b0154ac45`. NativeLens makes no statement about its family.
* The file is packed with UPX (sections `UPX0` and `UPX1`), but the signature `UPX!` and the packer header are not in it. Tools that look for the header do not recognise it. NativeLens finds the compressed block from the section layout and the end marker of the data (compression method 8 of UPX, NRV2E; 1248068 bytes unpacked) and reads the original program without running anything.

Run: `NativeLens.Auto <file> --out report`.

* `upx-no-header-auto.gif`: the console output. The kind line says `C/C++ (Microsoft) in UPX` and `UPX without its header`; the `unpack` step builds a PE file from the memory image (34 import DLLs, 459 imports) by interpreting the loader; the loader was interpreted in memory and nothing was run. The unpacked program is analysed in turn: 15 rules of the capability scan (among them writing into another process) against 2 for the packed file.
* `upx-no-header-gui.mp4` and `upx-no-header-gui.gif` (the same clip, 128 seconds, windows at full screen):
  1. `NativeLens.PE.exe` on the packed file: the kind line, the section headers `UPX0` (virtual size 0xCF000, raw size 0) and `UPX1` (entropy 7.91), the sections view and the entropy graph.
  2. `NativeLens.Hex.exe`: the search for `UPX!` finds nothing; `UPX0` is found once, in the section table.
  3. `NativeLens.PE.exe` on the unpacked program: the kind line (the section names are those of UPX, but `UPX0` holds data), the section headers and the strings (among them the markers `VMProtect begin` and `VMProtect end`).

## Fifth recording: MPRESS and the Delphi tables ordered by relevance

The sample is the one of the second recording (a Delphi remote access tool packed with MPRESS, see above). The file is only read, never started.

* `mpress-delphi-gui.mp4` and `mpress-delphi-gui.gif` (the same clip, 90 seconds, windows at full screen):
  1. `NativeLens.PE.exe` on the packed file: the kind line (`unpacked statically`: 232628 bytes of LZMA give 757762 bytes), the sections `.MPRESS1` and `.MPRESS2`, the imports of the loader and the entropy graph (the packed block is at about 8 bits per byte).
  2. The Delphi window (Ctrl+Shift+D) on the same file: the loader is not run; the unpacked program is read from the file. The Classes tab lists the classes in sections (program code first, library classes last), with the column `WHY IT MATTERS`: `TRemoteShell` and `TScreenThumb` come first with the rules `process-with-pipes` and `screen-dc-and-copy-source-unresolved`, then the other thread classes.
  3. The Functions tab starts with the 11 rule findings (download and execute, keyboard hook, persistence in the Run key, remote memory injection, screen capture), then the routines of the program, then the library. The Threads tab lists the 17 thread classes.
