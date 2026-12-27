# Packer signatures (`data\packers.json`)

`data\packers.json` holds byte patterns for the entry point of packers, protectors, installers, compilers and linkers. NativeLens reads it in `NativeLens.PeSignatures` before `SIG.txt` and `userdb.txt`, which stay optional. A pattern says that the bytes at the entry point look like those of the samples it was made from. It is a hint, not proof.

## Format

```json
{
  "schema": "nativelens-packers/1",
  "entries": [
    { "name": "UPX", "kind": "packer", "arch": "x86", "epOnly": true,
      "pattern": "60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ??", "samples": 123, "fixedBytes": 40,
      "precision": 1.0, "source": "dataset-packed-pe", "examples": ["<sha256>"] }
  ]
}
```

`pattern`: hex bytes separated by spaces, `??` matches any byte. `kind`: packer, protector, bundler, cryptor, sfx, installer, joiner, compiler or linker. Entries can be added by hand; the loader needs only `name` and `pattern` (`kind` and `epOnly` are optional).

## How the set is made

The scripts read files as bytes. Nothing is run.

1. `ep_scan.py <out.jsonl> <sigfile|""> <folder>...` reads the entry-point bytes (160), the section names and the SHA-256 of every PE file under the folders. The optional signature file only adds labels to the output.
2. Labels come from two sources:
   * a dataset whose folders are named after the packer that packed the files (`packed\<Packer>\*.exe`, plus `not-packed\` as negatives): `build_from_folders.py <dataset.jsonl> <all.jsonl,...> <out.json>`;
   * Detect It Easy (`die_probe.py <out.jsonl> <list.txt>` runs `die.dll` on the representatives of groups of files with the same first 32 entry-point bytes), then `build_packers.py <out.json> <ep.jsonl,...> <die.jsonl,...>`.
3. Per label the entry-point bytes of the samples are compared: equal positions stay fixed, different positions become `??`. A pattern needs at least 3 samples, 10 fixed bytes, at least half of its length fixed, and no hit in the not-packed files; at least 90 percent of the files it matches must carry the same label.
4. `merge_packers.py <die.json> <dataset.json> <packers.json>` merges both sets and keeps at most 6 patterns per compiler or linker.

## Sources

* [dataset-packed-pe](https://github.com/packing-box/dataset-packed-pe) (a fork of [PackingData](https://github.com/chesvectain/PackingData)): benign programs packed with 25 packers.
* A corpus of PE files from malware collections and Windows system folders, labelled with [Detect It Easy](https://github.com/horsicq/Detect-It-Easy).

The samples are not part of this repository. `SIG.txt` of PE-bear and `userdb.txt` of PEiD are not copied into `packers.json`.
