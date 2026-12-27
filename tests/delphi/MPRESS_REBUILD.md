# MPRESS rebuild check

MPRESS 2.19 on copies of own harmless fixtures; the packed file is unpacked without running anything and a PE file is built from the unpacked image; compared with the original.

| program | mode | result |
|---|---|---|
| d6_win32_A | default | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports none; resources equal (30 items); section bytes all equal |
| d6_win32_A | -s | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports none; resources equal (30 items); section bytes all equal |
| d6_win32_A | -r | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports none; resources equal (30 items); section bytes all equal |
| d6_win32_A | -x | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports none; resources equal (30 items); section bytes all equal |
| d6_win32_A | -m | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports none; resources equal (30 items); section bytes all equal |
| d12_win32_A | default | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes all equal |
| d12_win32_A | -s | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes all equal |
| d12_win32_A | -r | not rebuilt: the stream is neither LZMA (parameters tried) nor LZMAT (flags 0x520) |
| d12_win32_A | -x | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes all equal |
| d12_win32_A | -m | EQUAL: entry ok; imports equal incl. IAT addresses (13 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes all equal |
| d12_win64_A | default | differences: entry ok; imports equal incl. IAT addresses (12 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes differences .data:31567 .pdata:132011 |
| d12_win64_A | -s | differences: entry ok; imports equal incl. IAT addresses (12 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes differences .data:31567 .pdata:132011 |
| d12_win64_A | -r | differences: entry ok; imports equal incl. IAT addresses (12 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes differences .data:31567 .pdata:132011 |
| d12_win64_A | -x | EQUAL: entry ok; imports equal incl. IAT addresses (12 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes all equal |
| d12_win64_A | -m | differences: entry ok; imports equal incl. IAT addresses (12 DLL blocks); TLS dir ok; exports equal (2 names); resources equal (44 items); section bytes differences .data:31567 .pdata:132011 |
| ruleprobe_d6 | default | EQUAL: entry ok; imports equal incl. IAT addresses (9 DLL blocks); TLS dir ok; exports none; resources equal (7 items); section bytes all equal |
| ruleprobe_d6 | -s | EQUAL: entry ok; imports equal incl. IAT addresses (9 DLL blocks); TLS dir ok; exports none; resources equal (7 items); section bytes all equal |
| ruleprobe_d6 | -r | EQUAL: entry ok; imports equal incl. IAT addresses (9 DLL blocks); TLS dir ok; exports none; resources equal (7 items); section bytes all equal |
| ruleprobe_d6 | -x | EQUAL: entry ok; imports equal incl. IAT addresses (9 DLL blocks); TLS dir ok; exports none; resources equal (7 items); section bytes all equal |
| ruleprobe_d6 | -m | EQUAL: entry ok; imports equal incl. IAT addresses (9 DLL blocks); TLS dir ok; exports none; resources equal (7 items); section bytes all equal |

Rebuilt equal to the original (entry, imports, resources, section bytes): 15 of 20 packed files.
