# NativeLens.Hex: the hex editor

`NativeLens.Hex.exe` opens any file as bytes. The same window is used by `NativeLens.GUI.exe` and `NativeLens.PE.exe` ("Open in a hex window"). Every file, and every part of a file, can have a window of its own, so the windows can be spread over several monitors. Nothing is run; a file that is a program is read as data.

## Start

    NativeLens.Hex.exe [file ...] [options]

The first file is the main window; further files open as windows of their own.

| Option | Meaning |
|---|---|
| `/goto:<place>` | go to an offset or an expression (`0x1F40`, `+20`) when the file is loaded |
| `/base:<hex>` | the address shown for the first byte (a part of a larger file, a recorded code region) |
| `/regions:<file>` | named parts of the file as JSON (written by `NativeLens.Auto`); they show in the colour map |
| `/project:<file>` | open a project (`.nlhex`: the file with its bookmarks, names, pictures and view) |
| `/register`, `/unregister` | add or remove "Open with NativeLens Hex" in the Explorer menu of every file (a key of your user, nothing for the machine) |
| `/x86` | read the code as 32 bit in the disassembly (64 bit is the default) |
| `/run:`, `/flow:`, `/delay:`, `/quit`, `/theme:`, `/icons:` | as for the other windows (see [PE.md](PE.md)) |

## The window

The hex view is in the middle. Left: the **parts of the file** (sections, overlay, directories, hits of the analysis, entropy zones, your own names). Right: the **data inspector** (the bytes at the cursor as numbers and other types). Below: tabs for the disassembly, bookmarks, strings, search results, folder results, pictures of the bytes and the transformation chain. Left, right and bottom can be hidden.

![The hex window: parts of the file on the left, the bytes in the middle, the strings below](img/hex-strings.png)

*The hex window on the demo program: the parts of the file (sections, directories, the embedded PE file), the bytes, and the Strings tab.*

**Search bar** (Ctrl+F): bytes with wildcards (`48 8B ?? 05`), text (ASCII and UTF-16), numbers in a range, bytes that are similar to the selection except for a few, and a search over every file of a folder or over every open window. **Go to** takes an offset or an expression (`0x1000`, `cursor+20`, `module+0x1230`); Back and Forward return to the place before a jump.

## Editing

Changes are made on the bytes in the window and written with **Save**, **Save as...** or exported as an `.ips` patch. Undo and redo cover every change; the **History** shows what was changed in order. **Protect: read only** switches editing off.

* Overwrite, insert and delete; paste as insert or as overwrite; cut.
* Fill with a value or a repeated pattern, zero, NOP (0x90), random bytes, NOT, XOR, AND and OR with a value, byte order swap (16, 32, 64 bit), pad to an alignment (16, 0x200, 0x1000 ...).
* Write a file over the selection, save the part under the cursor as a file, replace it by a file.
* New file of a size you give; open Intel HEX, Motorola S-records or a text of hex bytes; make a file from the clipboard text.

**Copy as:** hex text, text, UTF-8, UTF-16, hex in reverse order, a C#, C, Delphi, Python, Rust or Go array, a YARA hex string, JSON, Base64, SQL binary, an HTML or Markdown table, CSV, a hex dump, a hexdump with disassembly, or the raw bytes for another hex editor.

**Sessions and projects.** A session (`Save the session...`) keeps the file with the changes that were not saved, the undo history, bookmarks, selection and view, so that the work can go on later. A project (`.nlhex`) keeps the file, bookmarks, names, pictures and the view.

## Reading

* **Structures** laid over the bytes at the cursor: PE headers, ZIP, PNG, ELF and more, or your own in `hex-structs.txt`; import and export as C header, Delphi records or JSON.
* **Disassembly** at the cursor (64 or 32 bit); find functions (a guess from call targets and prologues), next function, next basic block, references to the cursor (calls, jumps, rip-relative operands, pointers), follow the pointer at the cursor.
* **Anomalies** of a PE file (entry point, sections, checksum, time stamp, overlay): hints, not a verdict.
* **Statistics:** entropy, byte values, a guess of a repeating XOR key; an entropy map of the parts that look packed or encrypted.
* **Pictures of the bytes:** byte plot, byte chart, the bytes as a bitmap, heat maps of the parts, the changes and the YARA hits.
* **Comparison** with another file (it finds its way back after inserted or deleted bytes) with next and previous difference.
* **Text viewer** for the selection in a code page, UTF-8 or UTF-16; **Bytes shown as** hex, HexII, binary, decimal or floating point; colour bytes by kind.
* **Hashes** (MD5, SHA-1, SHA-256) of the selection or the whole file.
* **YARA:** scan the selection or the file with the rules of a folder (the matches become parts of the colour map); scan a whole folder; make a YARA rule from the selected bytes, as a hex string or as text.
* **Names:** give the selected bytes a name that is kept for the next time.

## The transformation chain

**Analysis > Transformation chain...** decodes the selection with steps joined by `|` and opens the result in a new window: `xor 5a | unbase64 | inflate`. The steps are listed in [FEATURES.md](FEATURES.md); the dialog shows each step with its arguments and the size after every step.

The **Transform** tab at the bottom has a second row, **Try**, for data whose method and key are not known. It takes the selection (or the whole file) and tries it as it is and as hex, base64 or base85 text with the methods of the chain: every method or the one that is chosen in the list (XOR, add, rotate, RC4, AES, DES, 3DES, RC2, TEA, XTEA, XXTEA, Blowfish, ChaCha20, Salsa20). Keys are one-byte keys, repeating XOR keys, the first or last bytes of the data itself (also behind a length byte), the texts of the key list (one per line, tried as they are and as MD5 and SHA-1 of the text), and, when **Keys from the file** is on, the texts of the whole file. A result counts when it is readable text or a known file type. The hits are listed with chain, method, key, kind and the share of readable signs; a double click opens the result in a window and puts the chain into the chain box, where it can be changed or run again. The search runs in the background with worker programs (one per processor) and can be stopped with the same button. It finds data whose key is in the file or in the list; a key that the program computes at run time is not found.

## Scripts

**Scripts > Run a script...** gives the selection to a script (Python, PowerShell or batch) as a file; the script writes a result file that opens as bytes. The scripts are in a folder (the examples are made when it is empty; **Scripts > Add the example scripts** adds those that are missing and keeps the others) and also in the right mouse menu. The examples cover what the chain does not: LZMA, bzip2, AES with a key from PBKDF2, AES-GCM, the layout of the Remcos settings (length byte, key, data) and Base32/Base58. The values to change are constants at the top of a script. AES needs the Python package `cryptography`. The files of a script run go to the temporary folder, or to the folder `paths.temp` of `settings.json` ([CONFIG.md](CONFIG.md)).

## Shortcuts

**Help > Keyboard shortcuts** lists them. **Edit > Copy the list of functions as Markdown** writes every command of the editor as a table.
