# 64kformat

```c

/*
 * 64kformat - format your memsticks goddammit
 *
 * This program is licensed under the GPL-v2 license.
 * https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html
 *
 * code from psp_pspident licensed under MIT.
 * https://opensource.org/licenses/MIT
 *
 * format code based on:
 * https://github.com/krazynez/psptool
 * https://github.com/ryansturmer/thinfat32/blob/master/src/thinfat32.c
 *
 * IF YOU PAID FOR THIS YOU'VE GOTTEN SCAMMED
 *
 * I hope she made LOTSA SPAGHETTI !
 */
 
```

Format your PSP memory stick to FAT32 with 64KB clusters for significantly improved read performance and faster load times.
*but on the psp itself*.

[Download](https://the-sauna.icu/64kformat/)

It shows your PSP model, firmware and CFW (ARK-4 and ARK-5 by version), then asks for a button code before it writes anything. After writing, it reads everything back and checks it. The PSPgo and the PS Vita are refused. The card has to be bigger than 4 GB.

If ARK runs from the card, back up `PSP/SAVEDATA/ARK_01234` first and copy it back afterwards.

## Building

You need [pspdev](https://github.com/pspdev/pspdev/releases) from October 2026 or later. `libpspexploit` now lives in [psp-cfw-sdk](https://github.com/pspdev/psp-cfw-sdk) and comes with it, so the old copy in `libs` is gone.

```
./build.sh
```

This makes `64kformat.7z` and `64kformat.zip`.

## Tests

`tests/run_host.sh` formats card images from 8 to 512 GB and checks them with `fsck.fat` and mtools. It also makes every read and write fail in turn, and compares the boot sectors with the 2025 release.

`tests/run_ppsspp.sh PPSSPP BUILD_DIR` runs the PSP build on an image in PPSSPP. Build it with `psp-cmake -DBUILD_PRX=1 -DBUILD_TESTS=1`. The same build makes `psp_probe`, which checks a real PSP over PSPLINK without changing the card.

### Big shoutouts to turan, shinz and totalkommando for testing, and to the PSP homebrew community for their support.
