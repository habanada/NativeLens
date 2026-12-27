# Process dumps of packed own fixtures (Petite 1.3a, MPRESS 2.19)

The packed fixtures were started for a few seconds, the memory image of the main module was read (read only) and compared with the original file.

| program | packer / options | base (loaded) | classes at the same address as in the original | methods | handlers | forms (dump / original) | types (dump / original) | note |
|---|---|---|---|---|---|---|---|---|
| d6_win32_A | mpress-default | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d6_win32_A | mpress-r | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d6_win32_A | mpress-s | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d6_win32_A | petite13-default | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d6_win32_A | petite13-res | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d6_win32_A | petite13-e0 | 0x00400000 | 170 / 170 | 8 / 8 | 7 / 7 | 1 / 1 | 167 / 167 |  |
| d12_win32_A | mpress-default | 0x00400000 | 771 / 771 | 13 / 13 | 7 / 7 | 1 / 1 | 1737 / 1737 |  |
| d12_win32_A | mpress-r | 0x00400000 | 771 / 771 | 13 / 13 | 7 / 7 | 1 / 1 | 1737 / 1737 |  |
| d12_win32_A | mpress-s | 0x00400000 | 771 / 771 | 13 / 13 | 7 / 7 | 1 / 1 | 1737 / 1737 |  |
| d12_win32_A | petite13-default | 0x00550000 | 0 / 771 | 0 / 13 | 0 / 7 | 1 / 1 | 0 / 1737 |  |
| d12_win32_A | petite13-res | | | | | | | the program ended by itself (exit 3221225477) before it could be read |
| d12_win32_A | petite13-e0 | | | | | | | the program ended by itself (exit 3221225477) before it could be read |
| d12_win64_A | mpress-default | 0x00400000 | 794 / 794 | 13 / 13 | 7 / 7 | 1 / 1 | 1760 / 1760 |  |
| d12_win64_A | mpress-r | 0x00400000 | 794 / 794 | 13 / 13 | 7 / 7 | 1 / 1 | 1760 / 1760 |  |
| d12_win64_A | mpress-s | 0x00400000 | 794 / 794 | 13 / 13 | 7 / 7 | 1 / 1 | 1760 / 1760 |  |
| d12_win64_A | petite13-default | | | | | | | not packed (packer refused or crashed) |
| d12_win64_A | petite13-res | | | | | | | not packed (packer refused or crashed) |
| d12_win64_A | petite13-e0 | | | | | | | not packed (packer refused or crashed) |

Totals: {"started": 15, "dumped": 13, "structures_complete": 12}
