// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
/*
 * nativelens.h - C interface of NativeLens.Core.dll (the analysis of NativeLens).
 *
 * All text is UTF-8. All functions use the cdecl calling convention, so the same declarations work for the 32 bit and the 64 bit DLL.
 * Files are only read; nothing is run. Results are JSON texts that the library allocates: free every one of them with nl_free.
 * No function raises an exception into the caller. One analysis runs at a time (calls from several threads wait for each other).
 *
 * Typical use:
 *     char* json = nl_analyze_file("C:\samples\a.exe", "{\"steps\":[\"kind\",\"pe-json --no-tree\",\"delphi\"]}");
 *     if (json) { ... parse ...; nl_free(json); }
 */
#ifndef NATIVELENS_H
#define NATIVELENS_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#define NL_API __declspec(dllimport)
#else
#define NL_API
#endif
#define NL_CALL __cdecl

/* The version of this interface (1). Check it before anything else; it changes when an existing function changes. */
NL_API int NL_CALL nl_interface_version(void);

/* The version of the library as text, for example "1.0.0". The pointer stays valid; do not free it. */
NL_API const char* NL_CALL nl_version(void);

/*
 * Analyses a file. path: the file (UTF-8). options_json: a JSON object or NULL/"" for the defaults:
 *   "steps"           ["kind","pe-json --functions","delphi",...]  the steps to run (see nl_describe); default: kind, pe-json, pe-report html, delphi, net, embedded, autoit, matlab
 *   "flow"            the steps as the text of a flow file, with "if <tag>:" conditions; wins over "steps"
 *   "yara_rules"      folder with *.yar / *.yara files; the default steps run a YARA scan only when it is given
 *   "include_outputs" false: the result names the texts of the steps but does not contain them (default true)
 *   "include_log"     true: the progress lines of the run are in the result (default false)
 *   "output_dir"      write the files to this folder like NativeLens.Auto does (the result then lists them)
 *   "reset_yara"      true: compile the YARA rules again for this call
 *   "max_file_mb"     refuse larger files (default and maximum 96)
 *
 * The result is a JSON object:
 *   { "interface_version":1, "ok":true, "file":"...", "size":123, "kind":"Delphi, x64", "tags":["pe","x64","delphi"], "details":[...],
 *     "imphash":"...", "sha256":"...", "steps_run":4, "steps_skipped":2, "failed":[],
 *     "outputs":[ {"name":"a.exe.json","chars":12345,"text":"..."}, ... ], "log":[...] }
 * On a failure of the call itself: { "interface_version":1, "ok":false, "error_code":2, "error_name":"file_not_found", "error":"..." }
 *   error_code: 1 bad_options (not a JSON object, unknown or mistyped option), 2 file_not_found (no path, not there, not a file), 3 file_too_large,
 *   4 bad_steps (steps or flow cannot be read, or a step is not an analysis step), 9 internal (an exception inside the library; the text says which).
 * "ok":false with "failed":[...] means that single steps failed; the other steps still delivered their outputs.
 * Returns NULL only when memory is short. Free the result with nl_free (and only with nl_free: it comes from the heap of the DLL).
 *
 * Threads: any thread may call any function at any time. Analyses run one after the other inside the library (a call waits for the one before it);
 * nl_describe, nl_version, nl_interface_version and nl_free do not wait. The DLL does not keep pointers to the strings that you pass in.
 * ABI: cdecl, UTF-8 (char*), no structures cross the boundary, the exported names are exactly the six below (a Delphi DLL also exports two debugger
 * helpers, __dbk_fcall_wrapper and dbkFCallWrapperAddr; ignore them). Interface version 1 will not change; additions get a higher number.
 */
NL_API char* NL_CALL nl_analyze_file(const char* path, const char* options_json);

/* What the library offers as JSON: version, the steps with their options, the options of nl_analyze_file, the default steps. Free with nl_free. */
NL_API char* NL_CALL nl_describe(void);

/* Frees what the library keeps between calls (the compiled YARA rules). The next call that needs them compiles them again. */
NL_API void NL_CALL nl_reset(void);

/* Frees a text that nl_analyze_file or nl_describe returned. NULL is allowed. */
NL_API void NL_CALL nl_free(void* text);

#ifdef __cplusplus
}
#endif

#endif /* NATIVELENS_H */
