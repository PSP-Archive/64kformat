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

Needs a card bigger than 4 GB. Not for the PSPgo or the PS Vita. The PSP turns off when it is done.

## ARK

Back up `PSP/SAVEDATA/ARK_01234` first. The next boot can freeze without it:

1. Hold the power switch until the PSP is off.
2. Hold HOME (the PS button on newer models) while you turn it on, until the menu shows. This boots official firmware.
3. Copy `ARK_01234` back to `PSP/SAVEDATA/` over USB.
4. Turn the PSP off, then on again without HOME.

## Building

Get [pspdev](https://github.com/pspdev/pspdev/releases) (October 2026 or later) and run `./build.sh`.

Tests: `tests/run_host.sh`

### Big shoutouts to turan, shinz and totalkommando for testing, and to the PSP homebrew community for their support.
