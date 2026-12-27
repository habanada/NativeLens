# Test report 2026-12-08 / 09

Plan: 141 checks (78 ok, 39 findings, 24 not testable). 41 findings (B-001..B-041), all handled.
Legend: [x] retested on built program · [~] partly · [ ] not verifiable · S1 = data loss / wrong data, S2 = broken function, S3 = minor

## S1

| | ID | Finding | Fix | Note |
|---|---|---|---|---|
| [x] | B-003 | Strings skipped after 8 MB | scan whole file | |
| [x] | B-008 | Hex closes, unsaved edits lost | close query | |
| [~] | B-017 | Unreadable memory shown as zeros | holes marked "not readable" | Hex window ok, main Hex tab not checked |
| [x] | B-019 | Undo leaves extra byte in empty file | undo fixed | |
| [x] | B-026 | Session applied to changed file | warning | |
| [x] | B-028 | Copy hex text cut at 256 MB | size check | |
| [x] | B-030 | PE window closes, edits lost | close query | Yes/No both tested |
| [x] | B-033 | Thread start address 0, "unbacked" | query with QUERY_INFORMATION | limited right is denied |

## S2

| | ID | Finding | Note |
|---|---|---|---|
| [x] | B-002 | 600 MB file copied for analysis | peak 43 MB (was 660) |
| [x] | B-004 | `help` creates output folder | exit 2, no folder |
| [x] | B-005 | Unknown flow step = success | exit 2 |
| [x] | B-010 | Broken YARA rules = success | exit 1 |
| [x] | B-011 | Paste into empty file | works |
| [x] | B-014 | Ctrl+R does not open recorder | works |
| [x] | B-018 | Shared-write file not openable | opens; exclusive still refused |
| [x] | B-020 | Inspector edit refused | works |
| [x] | B-022 | 20000-hit notice overwritten | warning + `Search (20000+)` |
| [x] | B-023 | Palette arrows dead | works |
| [x] | B-029 | Copy raw 600 MB = 6 GB RAM | 16 MB limit, clear message |
| [x] | B-031 | PE "Go to" invisible when narrow | dialog fallback |
| [x] | B-032 | Non-Delphi called Delphi | "NOT A DELPHI PROGRAM" |
| [x] | B-034 | Ctrl+F6 double bound | Alt+F6 for stop; pane cycling checked in 2 tabs only |
| [~] | B-035 | Finding list empty | list filled; verdict unchanged (see B-016) |
| [x] | B-036 | F6 scan dead | works |
| [ ] | B-037 | Risk for Delphi package folder | built, needs running `bds.exe` |
| [x] | B-039 | Hex ignores `/run /delay /quit` | works |

## S3

| | ID | Finding | Note |
|---|---|---|---|
| [x] | B-007 | Save as: stale name | user-tested |
| [x] | B-009 | Bookmark at cursor -1 | message |
| [x] | B-012 | UTF-8 copy raw exception | clear message |
| [x] | B-013 | UTF-16 odd byte ignored | clear message |
| [x] | B-015 | Keys hit main window | Recorder, Inspector; other windows not each checked |
| [-] | B-016 | pwsh "Suspicious" | decision: leave as is |
| [x] | B-024 | Follow pointer 8 bytes only | 4-byte fallback (view is big-endian by saved setting) |
| [x] | B-025 | Empty file: stats/hash silent | reason shown |
| [x] | B-027 | Locked commands silent | reason shown |
| [x] | B-038 | Wrong file in message | user-tested |
| [x] | B-040 | Small Hex window, 12 px grid | works |
| [~] | B-041 | Alpha documents | LICENSE is owner's call |

## No product defect

B-001 (test tooling) · B-006 (sandbox only) · B-021 (state JSON, test setup)

## Also done (requests during the run)

| | Item |
|---|---|
| [x] | Dialogs (messages, input) from NimbusForms controls, dense look, theme follows main window |
| [x] | Open/Save = Windows common item dialog (like Visual Studio); owned by active window |
| [x] | Nimbus scroll bars in the Visual tab |
| [x] | Every window has the standard command set (palette, snapshot, panes, tabs) |
| [x] | Inspector tabs by command, Ctrl+1..8 (`insp.tab_*`) |

## Method

- Own harmless fixtures only; samples read as data, never run
- Checked against independent oracles (hash, Python, API calls)
- FPC check scripts in `_dev/verify` (string scan 2405, text 900 cases)
- Built programs driven via `_dev/gui/drive.ps1`, state read as JSON
- One local git commit per finding, nothing pushed
