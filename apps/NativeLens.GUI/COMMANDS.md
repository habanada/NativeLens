# Commands, shortcuts and icons

Made by `tools/make_commands_doc.py` from the sources. The **identifier** of a command is also the **name of its icon file**: `<identifier>.png` (16 x 16 px,
transparent background; larger square PNGs are scaled down; `.ico` and `.bmp` also work). The icons are looked for in the folder `icons` next to the program
(`bin\Win64\Release\icons`), or in `apps\NativeLens.GUI\icons` when that folder does not exist, or in the folder given with `/icons:<folder>`.
A command without an icon file shows its text only. The same identifiers are used by `/run:<identifier>` on the command line.

## PE window

| Icon file | Icon | Caption | Shortcut | Menu | Tool bar | Suggested picture |
|---|---|---|---|---|---|---|
| `pe.open.png` | yes | Open... | Ctrl+O | File | yes | open folder |
| `pe.reparse.png` | yes | Re-parse | F5 | File | yes | refresh / circular arrows |
| `pe.save_as.png` | yes | Save as... | Ctrl+S | File | yes | floppy disk with pen |
| `pe.report.png` | yes | Export report... | Ctrl+Shift+R | File |  | document with chart |
| `pe.export_analysis.png` | missing | Export the analysis to a folder... |  | File |  | folder with several document pages |
| `pe.analysis_explorer.png` | missing | Analyse and open the explorer |  | File |  |  |
| `pe.analysis_open.png` | missing | Open an analysis folder... |  | File |  |  |
| `pe.save_sections.png` | yes | Save all sections to a folder... |  | File |  | folder with arrow out |
| `pe.save_embedded.png` | yes | Save the embedded files to a folder... |  | File |  | package / box with arrow out |
| `pe.shell.png` | yes | Explorer context menu... |  | File |  | window with arrow (Explorer) |
| `pe.close.png` | yes | Close window | Ctrl+Q | File |  | door / X |
| `pe.undo.png` | yes | Undo | Ctrl+Z | Edit | yes | curved arrow left |
| `pe.redo.png` | yes | Redo | Ctrl+Y | Edit | yes | curved arrow right |
| `pe.find.png` | yes | Find bytes... | Ctrl+F | Edit | yes | magnifier |
| `pe.find_next.png` | yes | Find next | F3 | Edit |  | magnifier with arrow down |
| `pe.find_prev.png` | yes | Find previous | Shift+F3 | Edit |  | magnifier with arrow up |
| `pe.replace.png` | yes | Replace... | Ctrl+H | Edit |  | magnifier with two arrows |
| `pe.fill.png` | yes | Fill the selection... | Ctrl+Shift+F | Edit |  | paint bucket / filled bar |
| `pe.nop.png` | yes | NOP the selection | Ctrl+Shift+O | Edit |  | empty box / dotted bar |
| `pe.goto.png` | yes | Go to... | Ctrl+G | Edit |  | arrow to a target |
| `pe.focus_path.png` | yes | Path box | Ctrl+L | Edit |  | text field with cursor |
| `pe.entry.png` | yes | Entry point | Ctrl+E | View | yes | flag / start arrow |
| `pe.disasm.png` | yes | Disassemble | Ctrl+D | View | yes | code lines (assembler) |
| `pe.pseudo.png` | missing | Show as Pascal... |  | View |  | code lines turning into Pascal text (begin / end) |
| `pe.hexwindow.png` | missing | Open in a hex window | Ctrl+Shift+X | View |  |  |
| `pe.hexwindow_selection.png` | missing | Open the selection in a hex window |  | View |  |  |
| `pe.hexwindow_section.png` | missing | Open the section in a hex window |  | View |  |  |
| `pe.hexwindow_overlay.png` | missing | Open the overlay in a hex window |  | View |  |  |
| `pe.addrmode.png` | yes | Offsets: Raw | Ctrl+Shift+A | View |  | two arrows left and right (switch) |
| `pe.checksum.png` | yes | Fix checksum | Ctrl+K | Tools | yes | check mark with number |
| `pe.compare.png` | yes | Compare with a file... | Ctrl+M | Tools | yes | two documents side by side |
| `pe.imports.png` | yes | Add imports... | Ctrl+I | Tools | yes | puzzle piece with plus |
| `pe.restore.png` | missing | Repair dependencies (Restore)... |  | Tools |  |  |
| `pe.delphi.png` | yes | Analyse as a Delphi program... | Ctrl+Shift+D | Tools |  | Delphi-like feather / D in a box |
| `pe.net.png` | yes | Analyse as a .NET assembly... | Ctrl+Shift+N | Tools |  | puzzle ring / dot-N-E-T box |
| `pe.autoit.png` | yes | Read the AutoIt script... |  | Tools |  | script scroll with code lines |
| `pe.autoit_copy.png` | yes | Copy the AutoIt script to the clipboard |  | Tools |  | script scroll with clipboard |
| `pe.autoit_chat.png` | yes | Copy the AutoIt script for an AI chat |  | Tools |  | script scroll with speech bubble |
| `pe.unpack.png` | missing | Unpack to a file... |  | Tools |  |  |
| `pe.yara.png` | yes | Scan with YARA rules... |  | Tools |  | document with magnifier and pattern |
| `pe.hash_copy.png` | yes | Copy SHA-256 |  | Tools |  | hash sign with clipboard |
| `pe.virustotal.png` | yes | Look up SHA-256 on VirusTotal... |  | Tools |  | shield with magnifier |
| `pe.packers.png` | yes | Search the packer signatures... | Ctrl+Shift+S | Tools |  | zipped box with magnifier |
| `pe.repair.png` | yes | Check and repair the headers... | Ctrl+Shift+H | Tools |  | wrench |
| `pe.realign.png` | yes | Change the file alignment... |  | Tools |  | ruler with arrows |
| `pe.rebase.png` | yes | Rebase the image... |  | Tools |  | anchor / address pin |
| `pe.resize.png` | yes | Change the file size... |  | Tools |  | arrows pointing out (size) |
| `pe.fit.png` | yes | Fit the file to its sections |  | Tools |  | arrows pointing in (fit) |
| `pe.virtualraw.png` | yes | Use the virtual layout as raw layout... |  | Tools |  | layout blocks to blocks |
| `pe.unbind.png` | yes | Unbind the imports |  | Tools |  | broken chain |
| `pe.patch_save.png` | yes | Save the changes as a patch... | Ctrl+Shift+P | Tools |  | bandage with floppy |
| `pe.patch_load.png` | yes | Load a patch... | Ctrl+Shift+L | Tools |  | bandage with folder |
| `pe.patch_list.png` | yes | Save the list of changes... |  | Tools |  | list with bandage |
| `pe.comment_save.png` | yes | Save the comments... |  | Tools |  | speech bubble with floppy |
| `pe.comment_load.png` | yes | Load comments... |  | Tools |  | speech bubble with folder |
| `pe.shortcuts.png` | yes | Keyboard shortcuts | F1 | Help |  | keyboard |
| `pe.about.png` | missing | About NativeLens... |  | Help |  |  |
| `pe.flow_run.png` | yes | Run a flow... |  | File |  | play triangle with list |
| `pe.flow_save.png` | yes | Save the steps as a flow... |  | File |  | floppy disk with list |
| `pe.flow_clear.png` | yes | Forget the noted steps |  | File |  | broom / eraser |

## Delphi window

| Icon file | Icon | Caption | Shortcut | Menu | Tool bar | Suggested picture |
|---|---|---|---|---|---|---|
| `delphi.reload.png` | yes | Analyze again | F5 | Analysis | yes | refresh / circular arrows |
| `delphi.live.png` | yes | Read the forms of a running process... | Ctrl+L | Analysis | yes | running process (play) with eye |
| `delphi.pseudo.png` | missing | Show as Pascal... | Ctrl+P | Analysis | yes | code lines turning into Pascal text (begin / end) |
| `delphi.export.png` | missing | Export everything to a folder... |  | File | yes | folder with several document pages |
| `delphi.save_payload.png` | yes | Save selected payload (.bin)... | Ctrl+S | File | yes | floppy disk with package |
| `delphi.save_identity.png` | yes | Save identity text... | Ctrl+Shift+S | File | yes | floppy disk with ID card |
| `delphi.close.png` | yes | Close window | Ctrl+W | File |  | door / X |
| `delphi.find.png` | yes | Search in the shown list | Ctrl+F | Edit |  | magnifier |
| `delphi.find_next.png` | yes | Next match | F3 | Edit |  | magnifier with arrow down |
| `delphi.find_prev.png` | yes | Previous match | Shift+F3 | Edit |  | magnifier with arrow up |

## Main window

| Icon file | Icon | Caption | Shortcut | Menu | Tool bar | Suggested picture |
|---|---|---|---|---|---|---|
| `main.refresh.png` | yes | Refresh now | F5 | File | yes | refresh / circular arrows |
| `main.open_reports.png` | yes | Open report folder | Ctrl+Shift+R | File |  | folder with chart |
| `main.open_pe.png` | yes | Open PE file... | Ctrl+P | File | yes | open folder with PE |
| `main.restore.png` | missing | Repair dependencies (Restore)... |  | File |  |  |
| `main.open_hex.png` | yes | Open file in hex window... | Ctrl+H | File |  | open folder with 0x |
| `main.open_log.png` | yes | Open log file... | Ctrl+L | File |  | open folder with log lines |
| `main.open_capture.png` | yes | Open capture folder | Ctrl+Alt+C | File |  | folder with camera |
| `main.snapshot_save.png` | yes | Save baseline snapshot... | Ctrl+B | File |  | camera / floppy (baseline) |
| `main.snapshot_compare.png` | yes | Compare with baseline... | Ctrl+Shift+B | File |  | two cameras / scales |
| `main.export_list.png` | yes | Export current list (CSV)... | Ctrl+E | File |  | table with arrow out (CSV) |
| `main.export_report.png` | yes | Export report (HTML)... | Ctrl+Shift+E | File |  | document with arrow out (HTML) |
| `main.options.png` | yes | Options... | Ctrl+O | File | yes | gear |
| `main.exit.png` | yes | Exit | Ctrl+Q | File |  | door / power |
| `main.tree_mode.png` | yes | Process tree | Ctrl+T | View |  | tree |
| `main.pause.png` | yes | Pause live update | Ctrl+Space | View | yes | pause bars |
| `main.autoscroll.png` | yes | Auto-scroll ETW events | Ctrl+Shift+S | View |  | arrow down with lines |
| `main.clear_events.png` | yes | Clear ETW events | Ctrl+Shift+X | View |  | broom / eraser |
| `main.end_process.png` | yes | End process... | Del | Process |  | red stop / X |
| `main.open_location.png` | yes | Open file location | Ctrl+Shift+O | Process |  | folder with magnifier |
| `main.copy_pid.png` | yes | Copy PID | Ctrl+Shift+I | Process |  | copy with # |
| `main.analyze_image.png` | yes | Analyze process image (PE) | Ctrl+Shift+P | Process | yes | chip / PE with magnifier |
| `main.analyze_delphi.png` | yes | Analyze as Delphi program | Ctrl+Alt+D | Process |  | Delphi-like feather / D in a box |
| `main.analyze_net.png` | yes | Analyze as .NET assembly | Ctrl+Alt+N | Process |  | puzzle ring / dot-N-E-T box |
| `main.compare_image.png` | yes | Compare image in memory with file | Ctrl+Shift+M | Process |  | memory chip and file side by side |
| `main.hex_image.png` | yes | View process image in memory (hex) | Ctrl+Shift+H | Process | yes | chip with 0x |
| `main.record_code.png` | yes | Record executable memory (code recorder)... | Ctrl+R | Process |  | record dot with code |
| `main.dump_image.png` | yes | Dump process image from memory | Ctrl+D | Process | yes | chip with arrow out |
| `main.dump_repaired.png` | yes | Dump process image (repaired) and open | Ctrl+Shift+D | Process |  | chip with arrow out and wrench |
| `main.properties.png` | yes | File properties... | Alt+Enter | Process |  | document with i |
| `main.copy_name.png` | yes | Copy file name | Ctrl+Shift+N | Process |  | copy with name tag |
| `main.copy_path.png` | yes | Copy full path | Ctrl+Shift+L | Process |  | copy with path |
| `main.scan_selected.png` | yes | Scan selected process | F6 | Scan | yes | radar on one item |
| `main.scan_all.png` | yes | Scan all processes | Shift+F6 | Scan | yes | radar on many |
| `main.scan_stop.png` | yes | Stop all scans | Alt+F6 | Scan | yes | radar with stop |
| `main.scan_auto.png` | yes | Auto-scan new processes |  | Scan |  | radar with A |
| `main.scan_hooks.png` | yes | Scan hooks and patches |  | Scan |  | hook |
| `main.scan_shellcode.png` | yes | Scan for shellcode |  | Scan |  | bug in code |
| `main.scan_iat.png` | yes | Scan IAT hooks |  | Scan |  | table with hook |
| `main.scan_threads.png` | yes | Scan thread contexts |  | Scan |  | thread / wires |
| `main.scan_data.png` | yes | Scan non-executable data |  | Scan |  | database / cylinder |
| `main.scan_savereports.png` | yes | Save reports of suspicious scans |  | Scan |  | floppy with shield |
| `main.scan_dumps.png` | yes | Open scan dump folder |  | Scan |  | folder with chip |
| `main.scan_clear.png` | yes | Clear scan results | Ctrl+Shift+Del | Scan |  | broom |
| `main.flow_run.png` | yes | Run a flow... |  | File |  | play triangle with list |
| `main.flow_save.png` | yes | Save the steps as a flow... |  | File |  | floppy disk with list |
| `main.flow_clear.png` | yes | Forget the noted steps |  | File |  | broom / eraser |

Commands that are in the table and have no entry under "Menu" can only be reached with their shortcut or from the tool bar.
