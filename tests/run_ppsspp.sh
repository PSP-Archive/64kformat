#!/bin/bash
# Formats a 32 GiB image with the PSP build in PPSSPP and compares it byte for
# byte with the image the host build makes.
# Usage: tests/run_ppsspp.sh PPSSPP BUILD_DIR
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PPSSPP=$1
BUILD=$(cd "$2" && pwd)
TMP=$(mktemp -d)
DISPLAY_NUMBER=:$((100 + RANDOM % 400))
WAIT_SECONDS=40
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$TMP"' EXIT

gcc -w -std=gnu11 -O1 -c "$ROOT/tests/legacy/format_2025.c" -o "$TMP/legacy.o"
gcc -w -std=gnu11 -O1 "$ROOT/tests/test_fat32.c" "$ROOT/fat32.c" \
  "$ROOT/cfw.c" "$TMP/legacy.o" -o "$TMP/test_fat32"

# PPSSPP keeps ms0: in the parent of PSP.
CARD="$TMP/home/.config/ppsspp"
mkdir -p "$CARD/PSP/GAME/64ktest" "$CARD/PSP/SYSTEM"
printf '[Sound]\nEnable = False\n' >"$CARD/PSP/SYSTEM/ppsspp.ini"
cp "$BUILD/psp_image_eboot/EBOOT.PBP" "$CARD/PSP/GAME/64ktest/"
"$TMP/test_fat32" new "$TMP/host.img" 32
"$TMP/test_fat32" blank "$CARD/64ktest.img" 32

Xvfb "$DISPLAY_NUMBER" -screen 0 960x544x24 -nolisten tcp >/dev/null 2>&1 &
sleep 1
env -u WAYLAND_DISPLAY HOME="$TMP/home" DISPLAY="$DISPLAY_NUMBER" \
  XDG_CONFIG_HOME="$TMP/home/.config" SDL_VIDEODRIVER=x11 SDL_VIDEO_DRIVER=x11 \
  SDL_AUDIODRIVER=dummy LIBGL_ALWAYS_SOFTWARE=1 \
  "$PPSSPP" --graphics=software "$CARD/PSP/GAME/64ktest/EBOOT.PBP" \
  >"$TMP/ppsspp.log" 2>&1 &

for ((i = 0; i < WAIT_SECONDS * 2; i++)); do
  [ -s "$CARD/64ktest.txt" ] && break
  sleep 0.5
done
if [ "$(cat "$CARD/64ktest.txt" 2>/dev/null)" != "result 0" ]; then
  echo "FAIL: $(cat "$CARD/64ktest.txt" 2>/dev/null || echo "no result")"
  tail -20 "$TMP/ppsspp.log"
  exit 1
fi
# Everything the formatter writes sits in the first 16 MiB.
cmp -n $((16 * 1024 * 1024)) "$TMP/host.img" "$CARD/64ktest.img"
echo "PPSSPP formatted a 32 GiB image, identical to the host build"
