#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo 'Usage: build_sleigh_reference.sh GHIDRA_NATIVE_0.7.2_DIR OUTPUT_DIR [MESON_PY]' >&2; exit 2
fi
source_dir=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
here=$(cd "$(dirname "$0")" && pwd)
[ "$(tr -d '\r\n' < "$source_dir/VERSION")" = '0.7.2' ] || { echo 'Expected pinned ghidra-native 0.7.2' >&2; exit 2; }
if [ "$#" -eq 3 ]; then meson=(python3 "$(realpath "$3")"); else meson=(meson); fi
if [ ! -f "$out/build/build.ninja" ]; then
  "${meson[@]}" setup "$out/build" "$source_dir" -Dtests=false --buildtype=debug -Doptimization=0 --wrap-mode nodownload
fi
ninja -C "$out/build" -j "${JOBS:-4}" sleighc libghidra.a
langs="$source_dir/src/Processors/x86/data/languages"
"$out/build/sleighc" "$langs/x86-64.slaspec" "$out/x86-64.sla"
"$out/build/sleighc" "$langs/x86.slaspec" "$out/x86.sla"
"${CXX:-g++}" -std=c++14 -O0 -I"$source_dir/src/decompiler" "$here/sleigh_reference.cc" -Wl,--start-group "$out/build/libslgh.a" "$out/build/libghidra.a" "$out/build/libbase.a" -Wl,--end-group -lz -o "$out/SleighReferenceTool"
