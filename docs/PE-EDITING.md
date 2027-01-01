# Editing PE files

The PE window (`NativeLens.PE.exe`, or the PE window of `NativeLens.GUI.exe`) can change the bytes of a PE file and repair damaged headers. The file on disk is not touched while you work: the changes are made on the bytes in the window and **Save as...** (Ctrl+S) writes them to a file that you choose. Undo (Ctrl+Z) and redo (Ctrl+Y) cover every change; the **Changes** tab lists them in order.

Work on a copy of the file. Editing is meant for analysis (making a damaged or dumped file readable by other tools), not for changing programs that you do not own.

## Changing bytes

| Command | Shortcut | Effect |
|---|---|---|
| Edit value... | context menu of a field | write a new value into a header field |
| Find bytes, Find next, Find previous | Ctrl+F, F3, Shift+F3 | search for bytes or text |
| Replace... | Ctrl+H | replace bytes |
| Fill the selection... | Ctrl+Shift+F | fill the selected bytes with a value |
| NOP the selection | Ctrl+Shift+O | overwrite the selected bytes with 0x90 |
| Go to... | Ctrl+G | an offset, `r:<RVA>` or `v:<VA>` |
| Re-parse | F5 | read the headers again from the bytes in the window |

The hex editor (`NativeLens.Hex.exe`, or **Open in a hex window**) has the longer list of byte operations; see [HEX.md](HEX.md).

## Repairing and reshaping

| Command | Effect |
|---|---|
| Check and repair the headers... (Ctrl+Shift+H) | finds broken header fields and repairs them |
| Delete the selected resource... | removes the resource selected in the tree (one type, name and language) |
| Fix checksum (Ctrl+K) | writes the correct checksum into the header |
| Change the file alignment... | another file alignment |
| Rebase the image... | another preferred load address |
| Change the file size... | cut or extend the file |
| Fit the file to its sections | cut or extend the file to the end of its sections |
| Use the virtual layout as raw layout... | make the file layout equal to the memory layout (for an image that was dumped from memory) |
| Unbind the imports | remove the bound addresses from the imports |
| Add imports... (Ctrl+I) | add libraries and functions to the import table |
| Remove the overlay, Clear the Rich header | context menu of the overlay and Rich header nodes |

For a program whose imported libraries are missing or do not export what is needed, **Repair dependencies (Restore)...** in the Tools menu opens `NativeLens Restore`: it shows where each imported library is found and which exports are missing, lets you replace a library by another one, and saves the result as a new file. The file on disk is read as data; no library is loaded for execution. See [restore/ARCHITECTURE.md](restore/ARCHITECTURE.md).

### Header repairs

**Check and repair the headers** lists every finding before anything is changed. Besides header values that make the loader refuse a file, it offers: `MajorSubsystemVersion` or `Subsystem` left at 0, a section or file alignment that is not a power of two (only when the section table already follows the usual value), an image size that is not aligned, and data directories that point outside the image (the certificate directory: outside the file), which are cleared.

### Deleting a resource

Select a resource in the tree and choose **Delete the selected resource...**. The resource tree is written anew without it, so the file can become larger than before. When the last resource is removed, the resource directory entry is cleared. Undo restores the resource.

## Patches, comments, comparison

| Command | Effect |
|---|---|
| Save the changes as a patch... (Ctrl+Shift+P) | writes the changes to a patch file |
| Load a patch... (Ctrl+Shift+L) | applies a patch file |
| Save the list of changes... | the changes as a text list |
| Save the comments... / Load comments... | your comments on the fields as a file |
| Compare with a file... (Ctrl+M) | marks the bytes that differ from another file; the **Differences** tab lists them |

## Dumps of running programs

The main window (`NativeLens.GUI.exe`) can dump the image of a process from memory, also repaired, and open it in the PE window (see [GUI.md](GUI.md)). The commands above then apply to the dump, for example **Use the virtual layout as raw layout**, **Check and repair the headers** and **Add imports**.

## Automating

Every command has an identifier (`pe.repair`, `pe.checksum`, ...); `/run:<identifier>` runs it from the command line and a flow file can list several. The identifiers are in `apps\NativeLens.GUI\COMMANDS.md`.
