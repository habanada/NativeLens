# Third-party notices and thanks

NativeLens is built on its own libraries and on the work of others. This file records where code or ideas come from.

## NativePe

NativePe is a PE processing library for Delphi by the same author (MIT License, https://github.com/habanda). NativeLens uses it to repair images that were read out of a process (unmap or realign the sections, rebuild the import table, fix a .NET entry point). Only `NativeLens.Reconstruct` talks to it.

The core of NativePe is a source-level Object Pascal port of libpeconv, not a clean-room design: the 29 modules of libpeconv have counterparts with the same split of operations. The libpeconv-derived parts stay under the BSD 2-Clause terms of libpeconv (below); the original additions of NativePe are MIT. NativePe also contains a port of the instruction-length decoder of hde64 (see below). The details are in `docs/PROVENANCE.md` and `THIRD-PARTY-NOTICES.md` of NativePe.

## NativeMirror

NativeMirror is an Object Pascal adaptation of PE-sieve 0.4.1.5 by hasherezade, by the same author. It is a new implementation in Delphi that follows the scanner workflow, the decision logic and the algorithms of PE-sieve; it is the scan engine of NativeLens (`NativeLens.Scanner`: scan selected / all processes, the reports `scan_report`). Its code is not in this repository; the programs are built with it.
NativeMirror is licensed under the BSD 2-Clause License (Copyright (c) 2026, Selahattin Erkoc; Copyright (c) 2017-2026, @hasherezade), like PE-sieve. The license text below (the one of libpeconv and PE-sieve) applies to it and goes with every copy of a NativeLens program that contains it. The MIT License of NativeLens does not cover it. NativeMirror uses NativePe as its PE engine.

## libpeconv and PE-sieve (hasherezade)

- Projects: https://github.com/hasherezade/libpeconv and https://github.com/hasherezade/pe-sieve
- Author: hasherezade
- License: BSD 2-Clause

NativePe's PE processing core is a source-level port of libpeconv. The way a process image is turned back into a usable
file (the dump modes "virtual", "unmap" and "realign", the import reconstruction from the exports of the loaded modules)
follows the ideas of libpeconv and PE-sieve. Thank you, hasherezade, for publishing this work and for explaining it so
well.

```
BSD 2-Clause License

Copyright (c) 2017-2026, hasherezade
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## hde64 (Hacker Disassembler Engine 64)

- Author: Vyacheslav Patkov
- License: BSD 2-Clause
- Copyright (c) 2008-2009, Vyacheslav Patkov

`NativePe.Lde` (in NativePe) is a port of the instruction-length table and of the table-driven decoding of hde64. It is part of the programs that are built with NativePe, and the notice goes with them.

```
Copyright (c) 2008-2009, Vyacheslav Patkov.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## Decompressors

The decompressors of NativeLens are written for this project from the published or observed formats; no source code of another project is copied into them.

* `NativeLens.Inflate`: deflate with the zlib and gzip wrappers (RFC 1950, RFC 1951, RFC 1952).
* `NativeLens.Delphi.UpxUnpack`: the compression methods NRV2B, NRV2D, NRV2E and LZMA of UPX, from the format of the UPX header and packed data. No code of UPX or UCL is included.
* `NativeLens.Delphi.StaticUnpack`: the LZMA decoder and the call filter of MPRESS and the deflate variant of Petite, written from the decompression loops of the packer stubs.
* `NativeLens.Nsis`: reads NSIS installers; zlib data is decoded with the zlib unit of the compiler or the Free Pascal `zstream` unit.

LZMA is the algorithm of Igor Pavlov (public domain). NativeLens does not contain the LZMA SDK.

The steps `aplib`, `lznt1`, `xpress` and `xpresshuff` of the transformation chain (`src\transform\NativeLens.TransformPack.pas`) are written from the published descriptions of the formats ([MS-XCA] and the NTFS compression format of Microsoft, the stream format of aPLib by Joergen Ibsen as documented by its decoders). No code of the aPLib library or of another project is included. The Blowfish unit (`src/transform/NativeLens.Blowfish.pas`) is written from the description by Bruce Schneier; its tables are the hexadecimal digits of pi.

## Sosemanuk (`src\transform\NativeLens.Sosemanuk.pas`)

The cipher is described in "SOSEMANUK, a fast software-oriented stream cipher" (Berbain, Billet, Canteaut, Courtois, Gilbert, Goubin, Gouget, Granboulan, Lauradoux, Minier, Pornin, Sibert), part of the eSTREAM portfolio. The unit is written from that description. The Serpent S-box circuits are those published by Dag Arne Osvik in "Speeding up Serpent". The output was checked against the reference implementation of the X-CRYPT project (2005), which is released for any use without restriction, and against a Python port by Pedro Albanese (ISC licence). No code of either is part of NativeLens.

## Packer signatures

`data/packers.json` is made by NativeLens (`tools/packer_sigs`) from entry-point bytes of sample files. The labels come from the dataset [dataset-packed-pe](https://github.com/packing-box/dataset-packed-pe) (packing-box, a fork of [PackingData](https://github.com/chesvectain/PackingData): benign programs packed with 25 packers, folders named after the packer) and from Detect It Easy. Only short patterns of the entry point are kept; no sample and no signature file of another project is part of NativeLens.

`SIG.txt` (PE-bear, GPL v2; the signatures come from the PEiD user database, converted by crashish) and `userdb.txt` (PEiD) are read when they are present next to the program. NativeLens does not ship them.

## PE-bear

PE-bear (https://github.com/hasherezade/pe-bear) was used as a reference for which features a PE viewer should have and for
comparing results. No code of PE-bear or of its parser library is part of NativeLens.

## Detect It Easy

If `die.dll` of Detect It Easy (https://github.com/horsicq/Detect-It-Easy) is present next to the program it is loaded at
run time to identify packers and compilers. It is not shipped with NativeLens. Detect It Easy is released under the MIT license; its library files (including the Qt libraries
that come with it) are obtained and licensed by the person who installs it. `data/packers.json` contains no signature scripts or database content of Detect It Easy.

## DCU32INT (knowledge base: DCU parser)

The DCU exporter of the knowledge base (the separate project `NativeLens-KBDCU`, units `DCU32`, `DCURecs`, `DCU_In`, `DCUTbl`, `FixUp` and others) is based on the DCU parser module of
**DCU32INT by Alexei Hmelnov** (http://hmelnov.icc.ru/DCU/, alex@icc.ru). It is NOT part of the NativeLens programs; only the exported text files (JSONL) are read by `kb\engine`.
The notice of the author in every source file stays, and the files are changed versions of the original (see the headers). The terms of the author:

```
This software is provided 'as-is', without any expressed or implied warranty. In no event will the author be held liable for any damages arising from the use of this software.
Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
1. The origin of this software must not be misrepresented, you must not claim that you wrote the original software.
2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.
```

The disassembler units that come with it (`DasmX86`, `x86Dasm`, `80x86\*`) may have other authors and terms: check the header of each file before the exporter is shipped.

## IDR (Interactive Delphi Reconstructor)

The importer `NativeLensIdrImport` reads the knowledge base files `syskb*.bin` / `kb*.7z` of IDR (https://github.com/crypto2011/IDR, MIT License, Copyright (c) 2006-2018 crypto).
The program is MIT licensed; the data of the knowledge bases was made from the libraries of Borland / Embarcadero compilers. NativeLens does not ship these files and does not ship a
knowledge base: it is made from the installation and the files of the person who runs the builder (see kb\README.md).

## Embarcadero libraries and the knowledge base

Names, signatures and declarations that the knowledge base builder reads from the DCU files of a Delphi installation come from Embarcadero material. The license of RAD Studio / Delphi
(Community Edition: use for revenue up to 5000 USD, no redistribution of Embarcadero source or libraries except the Redistributables) does not allow to pass such data on.
NativeLens therefore ships the builder and the importers, never a generated knowledge base (`*.nlkb`).

## RIFT (Rust Interactive Function Tool)

`data\rustc-commits.tsv` (commit of a rustc -> version and date) is made from `data\rustc_hashes.json` of RIFT by `tools\rustc_commits_from_rift.py`. RIFT: Copyright (c) Microsoft Corporation,
MIT License, https://github.com/microsoft/RIFT. The permission notice of the MIT License (the text of its LICENSE.txt) goes with every copy of the table:

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without
    restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom
    the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial
    portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.

No RIFT code is in NativeLens.

## TLSH (Trend Micro)

- Project: https://github.com/trendmicro/tlsh
- Copyright 2010-2014 Trend Micro; provided under the Apache License 2.0 OR the BSD license (the licensee may choose one)
- Paper: Jonathan Oliver, Chun Cheng and Yanggui Chen, "TLSH - A Locality Sensitive Hash", 4th Cybercrime and Trustworthy Computing Workshop, 2013

`NativeLens.HexTlsh` is a port of the algorithm of the reference code (the default build: 128 buckets, 1 byte checksum, hash text "T1..."). The Pearson permutation and the
table of the length values are taken from `tlsh_impl.cpp` and `tlsh_util.cpp`; the table of the distance of bit pairs is made by the rule that the reference table follows.
The port is checked against the 80 hashes and 140 scores that the reference code made for its example data. The text of the license of TLSH goes
with every copy of the source of this unit: https://github.com/trendmicro/tlsh/blob/master/LICENSE

## Libraries of the managed engine (`dotnet\NativeLens.ManagedWorker`)

The optional .NET worker uses five NuGet packages (restored on the first build, pinned by `packages.lock.json`). All five are published under the MIT license.

| Package | Version | Authors | Used for |
|---|---|---|---|
| ICSharpCode.Decompiler (ILSpy) | 11.2.0.10050 | ILSpy Contributors, https://github.com/icsharpcode/ILSpy | decompiling methods to C# |
| Microsoft.Diagnostics.Runtime (ClrMD) | 4.2.751201 | Microsoft, https://github.com/Microsoft/clrmd | reading CLR data from dumps and snapshots |
| Microsoft.Diagnostics.Tracing.TraceEvent | 4.0.2 | Microsoft, https://github.com/Microsoft/perfview | ETW / trace files |
| Microsoft.Diagnostics.NETCore.Client | 0.2.750501 | Microsoft, https://github.com/dotnet/diagnostics | EventPipe |
| dnlib | 4.5.0 | 0xd4d, https://github.com/0xd4d/dnlib | the optional tolerant reader of `decompile --reader dnlib` (never used unless asked for) |

Their own dependencies (Microsoft.Extensions.*, System.Reflection.Metadata, System.Text.Json and others) come along through NuGet with their own licenses; the list is in the lock file. The text of each license goes with the package (https://licenses.nuget.org/MIT).

## Capstone

- Project: https://www.capstone-engine.org (Nguyen Anh Quynh)
- License: BSD 3-Clause, Copyright (c) 2013, COSEINC

`NativeLens.Disasm.Capstone` loads `capstone.dll` at run time (ARM and ARM64 disassembly). The DLL is not linked; it is the unchanged library, kept in `lib\capstone`. Its license text is `lib\capstone\LICENSE.TXT` and goes with every copy of the DLL.

## NativeASM and AsmJit

NativeASM (the same author, MIT License) is the x86/x64 assembler and decoder that NativeLens uses. Its instruction tables are generated from the instruction database of AsmJit (https://github.com/asmjit/asmjit, Petr Kobalicek, zlib License), and some of its tests are adapted from the AsmJit tests. NativeASM is not an official AsmJit port. The license text of AsmJit is kept in NativeASM (`Tools\ASMJIT_LICENSE.md`).

## MITRE ATT&CK

The names and identifiers of the techniques in the step `attack` come from MITRE ATT&CK (Enterprise, version 20.1). ATT&CK is a registered trademark of The MITRE Corporation; Copyright (c) The MITRE Corporation. The terms of use are at https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. A listed technique is a hint from the capabilities of a file, not a statement by MITRE.

## Other projects of the author

NativeLens is built together with DelphiYara, NativeStack (NativeProcesses, NativeTrace), NimbusForms, NativePattern, NativeASM, NativePe and NativeMirror. All of them are projects of the same author. They are MIT licensed, except for NativeMirror (BSD 2-Clause, see above); the third-party parts of each are listed in its own notices. DelphiYara ships `libyara.dll`, which contains YARA (BSD 3-Clause) and OpenSSL (Apache License 2.0); see its `LICENSES.txt`.

## Programs that NativeLens can call (not included)

- capa (Mandiant / Google, Apache License 2.0): the step `capa` runs it when the user has installed it. NativeLens contains no code of capa and ships no rules.
- FLOSS (Mandiant / Google, Apache License 2.0): the step `floss` runs it when the user has installed it. NativeLens contains no code of FLOSS.
- ExifTool (Phil Harvey, Perl Artistic License or GPL): the step `exiftool` runs it when the user has installed it. NativeLens contains no code of ExifTool.
- unthemidator (no licence file in its source): the step `themida` runs it when the user has installed it. NativeLens contains no code of it and does not ship it.
