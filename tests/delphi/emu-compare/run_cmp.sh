#!/bin/bash
# Builds UnpCmp for the basic (ours) and the advanced engine with FPC and runs both over a list of corpus files (read only, nothing is executed).
# usage: run_cmp.sh <list file with names> <corpus folder> <out folder>     e.g. run_cmp.sh sel.txt /e/PE-Corpus/intewild/NewCorpus out
FPC=${FPC:-/c/fpcupdeluxe/fpc/bin/x86_64-win64/fpc.exe}
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$(cygpath -w "$HERE/../../../src")"; HEREW="$(cygpath -m "$HERE")"; OUT="$(mkdir -p "${3:-out}" && cd "${3:-out}" && pwd)"
LIST="$1"; CORPUS="$2"; mkdir -p "$OUT/o_basic" "$OUT/o_adv"
(cd "$OUT" && "$FPC" -Mdelphiunicode -O2 -FUo_basic -FE. -Fu"$SRC" -Fu"$SRC\delphi" -Fu"$SRC\emulation" -Fu"$SRC\unpack" -oUnpCmp_basic.exe "$HEREW/UnpCmp.pas" | grep -E "Fatal|Error|lines compiled"
 "$FPC" -Mdelphiunicode -O2 -dADV -FUo_adv -FE. -Fu"$SRC" -Fu"$SRC\delphi" -Fu"$SRC\emulation" -Fu"$SRC\unpack" -oUnpCmp_adv.exe "$HEREW/UnpCmp.pas" | grep -E "Fatal|Error|lines compiled")
for E in basic adv; do : > "$OUT/$E.txt"; tr -d '\r' < "$LIST" | xargs -P 4 -I{} sh -c "timeout 60 '$OUT/UnpCmp_$E.exe' '$CORPUS/{}' 2>&1 || echo '{}|TIMEOUT/CRASH'" >> "$OUT/$E.txt"; done
