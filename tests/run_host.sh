#!/bin/bash
# needs gcc, dosfstools and mtools
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
OFFSET=$((500 * 512))
FLAGS=(-std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined)

gcc -w "${FLAGS[@]}" -c "$ROOT/tests/legacy/format_2025.c" -o "$TMP/legacy.o"
gcc -Wall -Wextra -Wno-unused-result "${FLAGS[@]}" "$ROOT/tests/test_fat32.c" \
  "$ROOT/fat32.c" "$ROOT/tree.c" "$ROOT/cfw.c" "$TMP/legacy.o" -o "$TMP/test_fat32"

echo "unit tests"
"$TMP/test_fat32" "$TMP/card.img"

# fsck.fat has no offset option, so it gets the partition as its own file.
check_image() {
  local mode=$1 gib=$2 image="$TMP/$1-$2.img" part="$TMP/$1-$2.part"
  "$TMP/test_fat32" "$mode" "$image" "$gib"
  python3 - "$image" "$part" "$OFFSET" <<'PY'
import os, sys
source, target, offset = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(source, "rb") as src, open(target, "wb") as dst:
    size = os.fstat(src.fileno()).st_size
    position = offset
    while position < size:
        try:
            start = os.lseek(src.fileno(), position, os.SEEK_DATA)
        except OSError:
            break
        end = os.lseek(src.fileno(), start, os.SEEK_HOLE)
        while start < end:
            chunk = os.pread(src.fileno(), min(1 << 20, end - start), start)
            os.pwrite(dst.fileno(), chunk, start - offset)
            start += len(chunk)
        position = end
    dst.truncate(size - offset)
PY
  rm "$image"
  fsck.fat -n -v "$part" >"$part.log" 2>&1
}

check_new() {
  local mode=$1 gib=$2 part="$TMP/$1-$2.part"
  check_image "$mode" "$gib" || { cat "$part.log"; return 1; }
  grep -q '65536 bytes per cluster' "$part.log"
  head -c 300000 /dev/urandom >"$part.file"
  export MTOOLS_SKIP_CHECK=1
  mdir -b -/ -i "$part" ::/ | LC_ALL=C sort >"$part.list"
  diff "$ROOT/tests/new_card.txt" "$part.list"
  mmd -i "$part" ::/PSP/GAME/TEST
  mcopy -i "$part" "$part.file" ::/PSP/GAME/TEST.BIN
  mcopy -i "$part" ::/PSP/GAME/TEST.BIN "$part.back"
  cmp "$part.file" "$part.back"
  fsck.fat -n "$part" >"$part.log" 2>&1 || { cat "$part.log"; return 1; }
  echo "  $gib GiB $mode: fsck clean, 64 KB clusters, file copied and read back"
  rm "$part"*
}

echo "file systems on used cards"
jobs=()
for gib in 8 32 128 512; do check_new new "$gib" & jobs+=($!); done
check_new twice 32 & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job"; done

if check_image legacy 32; then
  echo "FAIL: the 2025 formatter passed on a used card, so this test is blind"
  exit 1
fi
echo "  32 GiB legacy: fsck finds errors, as expected"
echo "all host tests passed"
