# VirusTotal

State of the files of release 0.1.1-alpha, scanned 2027-01-01 17:02. The column links to the report of the file, which shows the current result.

| File | Detections | SHA-256 |
|---|---|---|
| `NativeLens.Auto.exe` | [2 / 69](https://www.virustotal.com/gui/file/049971bcda15b0583965bc510a0100edd5acce9687e2d422ed4bcfc81153088c) | `049971bcda15b0583965bc510a0100edd5acce9687e2d422ed4bcfc81153088c` |
| `NativeLens.Diff.exe` | [1 / 70](https://www.virustotal.com/gui/file/3d3c607b4819005353fed260181a5280b8d524869724ab429358fdc1cafcbf57) | `3d3c607b4819005353fed260181a5280b8d524869724ab429358fdc1cafcbf57` |
| `NativeLens.EmuWorker.exe` | [1 / 70](https://www.virustotal.com/gui/file/9c3c26a68af2f08f7459c2dfba76f21478227b46bc1352dc5be511bc5082d801) | `9c3c26a68af2f08f7459c2dfba76f21478227b46bc1352dc5be511bc5082d801` |
| `NativeLens.GUI.exe` | [2 / 70](https://www.virustotal.com/gui/file/c99d11b346e5c34ba8e74193e48a4caf23fd29eea226fddbcd774bd50f6b5f81) | `c99d11b346e5c34ba8e74193e48a4caf23fd29eea226fddbcd774bd50f6b5f81` |
| `NativeLens.Hex.exe` | [0 / 68](https://www.virustotal.com/gui/file/186c533f869b89e006c4c53982b9905c66209c59803d6899dd0f0a1cc8519e53) | `186c533f869b89e006c4c53982b9905c66209c59803d6899dd0f0a1cc8519e53` |
| `NativeLens.PE.exe` | [0 / 67](https://www.virustotal.com/gui/file/a5e9a86f0f1e52aff41782162f1df0f12e2e6323fb132cb91135e75e31af15f3) | `a5e9a86f0f1e52aff41782162f1df0f12e2e6323fb132cb91135e75e31af15f3` |
| `NativeLens.PeJson.exe` | [0 / 69](https://www.virustotal.com/gui/file/436ebf6df3a9a212eb0538c99b62d7bbd2fd92e6b1a19ce864a909443d9414a1) | `436ebf6df3a9a212eb0538c99b62d7bbd2fd92e6b1a19ce864a909443d9414a1` |
| `NativeLens.Restore.CoreTool.exe` | [1 / 69](https://www.virustotal.com/gui/file/d61841dd7605bfdfa545b805ca3f2039f41c3087f072ace9d76b617cd4d5955f) | `d61841dd7605bfdfa545b805ca3f2039f41c3087f072ace9d76b617cd4d5955f` |
| `NativeLens.Restore.exe` | [0 / 70](https://www.virustotal.com/gui/file/6b9bfdc4b4d874f475379533cebe2531e514c88ca6b45f4d5db33383f9235a86) | `6b9bfdc4b4d874f475379533cebe2531e514c88ca6b45f4d5db33383f9235a86` |
| `NativeLens.SolveWorker.exe` | [0 / 70](https://www.virustotal.com/gui/file/fff69631f18f490483f51e71063be35cb7158a3a85e35e205b95f0a6a4d56c49) | `fff69631f18f490483f51e71063be35cb7158a3a85e35e205b95f0a6a4d56c49` |
| `NativeLensKB.exe` | [1 / 69](https://www.virustotal.com/gui/file/7fbb41cdbe9c0fd79580f4dada9f4c970819fa3a2002a0290a990e961cec91cd) | `7fbb41cdbe9c0fd79580f4dada9f4c970819fa3a2002a0290a990e961cec91cd` |

## Engines that report a file

* `NativeLens.Auto.exe`: ClamAV: Win.Packed.Lynx-6899009-0; Elastic: malicious (moderate confidence)
* `NativeLens.Diff.exe`: Microsoft: Trojan:Win32/Wacatac.B!ml
* `NativeLens.EmuWorker.exe`: ClamAV: Win.Packed.Lynx-6899009-0
* `NativeLens.GUI.exe`: ClamAV: Win.Packed.Lynx-6899009-0; Microsoft: Trojan:Win32/Wacatac.C!ml
* `NativeLens.Restore.CoreTool.exe`: Microsoft: Trojan:Win32/Wacatac.B!ml
* `NativeLensKB.exe`: Microsoft: Trojan:Win32/Wacatac.B!ml

## Other files of the release

* `NativeLens.Core.dll` (`c97c0e66b072296e820e3c119f6363f0644f166cc79dfd33352a0255c2fabbd2`): not part of this scan.
* `NativeLensIdrImport.exe` and `libyara.dll`: the same files as in 0.1.0-alpha, no detection on 2026-12-27.

## About the detections

The detections are false positives. NativeLens contains the markers of packers, installers and scripts and the names that its capability scan looks for, which signature rules match. Names ending in `!ml` (Microsoft) come from a machine learning model, not from a signature of a known program. Microsoft Defender may remove such a file while an archive is downloaded or extracted. The analysed files are never started. The source code is public and the programs can be built from it with Delphi.
