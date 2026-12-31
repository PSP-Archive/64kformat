#!/bin/bash
set -e

cd "$(dirname "$0")"
rm -rf build
mkdir -p build/release/PSP/GAME/64kformat
cd build
psp-cmake -DBUILD_PRX=1 -DENC_PRX=1 ..
make
cp EBOOT.PBP release/PSP/GAME/64kformat/

rm -f ../64kformat.7z ../64kformat.zip
cd release
7z a ../../64kformat.7z PSP
7z a -tzip ../../64kformat.zip PSP
