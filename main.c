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

#include "card.h"
#include "cfw.h"
#include "fat32.h"
#include "hwdetect.h"
#include <libpspexploit.h>
#include <pspctrl.h>
#include <pspdebug.h>
#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <psppower.h>
#include <pspsdk.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

PSP_MODULE_INFO("64kFormat", 0, 1, 3);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER | THREAD_ATTR_VFPU);

#define CARD_DEVICE "msstor:"
#define READING_TIME_US 5000000
#define POWER_OFF_TIME_US 10000000

#define printf pspDebugScreenPrintf
#define RGB(r, g, b) ((r) | ((g) << 8) | ((b) << 16))

#define COL_ORANGE RGB(255, 165, 0)
#define COL_WHITE RGB(255, 255, 255)
#define COL_DARKGREY RGB(160, 160, 160)
#define COL_RED RGB(255, 0, 0)
#define COL_GREEN RGB(0, 255, 0)
#define COL_TRIANGLE RGB(68, 214, 44)
#define COL_CIRCLE RGB(255, 94, 94)
#define COL_CROSS RGB(92, 140, 245)
#define COL_SQUARE RGB(224, 104, 224)

const char *shapes[] = {"triangle", "circle", "cross", "square"};
const int shape_colors[] = {COL_TRIANGLE, COL_CIRCLE, COL_CROSS, COL_SQUARE};

int format_result = -1;
static volatile int is_formatting = 0;
static volatile int is_exit_requested = 0;
static unsigned long long stor_total = 0;
static unsigned long long stor_free = 0;
static unsigned int stor_cluster = 0;

static void getstorinfo(const char *dev) {
  u32 buf[5] = {0, 0, 0, 0, 0};
  u32 *pbuf = buf;
  stor_total = stor_free = 0ULL;
  stor_cluster = 0;
  if (sceIoDevctl(dev, 0x02425818, &pbuf, sizeof(pbuf), NULL, 0) >= 0) {
    stor_total = (unsigned long long)buf[0] * buf[3] * buf[4];
    stor_free = (unsigned long long)buf[1] * buf[3] * buf[4];
    stor_cluster = buf[3] * buf[4];
  }
}

static void LOG(const char *fmt, ...) {
  char _logbuf[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(_logbuf, sizeof(_logbuf), fmt, ap);
  va_end(ap);
  pspDebugScreenSetTextColor(COL_DARKGREY);
  pspDebugScreenPrintf("%s", _logbuf);
  pspDebugScreenSetTextColor(COL_WHITE);
}

static void fail_exit(const char *fmt, ...) {
  char _buf[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(_buf, sizeof(_buf), fmt, ap);
  va_end(ap);
  pspDebugScreenSetTextColor(COL_RED);
  printf("%s\n", _buf);
  pspDebugScreenSetTextColor(COL_WHITE);
  printf("press x to exit.\n");
  SceCtrlData pad;
  do {
    sceCtrlReadBufferPositive(&pad, 1);
  } while (!(pad.Buttons & PSP_CTRL_CROSS));
  sceKernelExitGame();
}

int exit_cb(int arg1, int arg2, void *common) {
  if (is_formatting)
    is_exit_requested = 1;
  else
    sceKernelExitGame();
  return 0;
}

int cb_thread(SceSize args, void *argp) {
  int cbid = sceKernelCreateCallback("Exit Callback", exit_cb, NULL);
  sceKernelRegisterExitCallback(cbid);
  sceKernelSleepThreadCB();
  return 0;
}

static void show_progress(void *ctx, uint32_t done, uint32_t total) {
  int y = pspDebugScreenGetY();
  pspDebugScreenSetTextColor(COL_DARKGREY);
  printf("%3d%%", (int)((uint64_t)done * 100 / total));
  pspDebugScreenSetXY(0, y);
  pspDebugScreenSetTextColor(COL_WHITE);
  scePowerTick(PSP_POWER_TICK_ALL);
}

static int format_card(void) {
  static uint8_t work[FAT32_WORK_SIZE] __attribute__((aligned(64)));
  static uint8_t expected[FAT32_WORK_SIZE] __attribute__((aligned(64)));
  Card card;
  Fat32Layout layout;
  const Fat32Disk disk = {card_read, card_write, show_progress, &card};

  int error = card_open(&card, CARD_DEVICE, PSP_O_RDONLY);
  if (error) {
    LOG("open: 0x%08x\n", error);
    return FAT32_ERR_READ;
  }
  error = fat32_plan(&disk, rand(), &layout, work);
  card_close(&card);
  LOG("old: start=%u sectors=%u\n", layout.old_start, layout.old_sectors);
  if (error) {
    LOG("plan: %d io=0x%08x\n", error, card.last_error);
    return error;
  }
  LOG("new: start=%u sectors=%u clusters=%u fat=%u\n", layout.start,
      layout.sectors, layout.clusters, layout.sectors_per_fat);

  sceIoSync("ms0:", 0);
  LOG("unmount: 0x%08x\n", sceIoUnassign("ms0:"));
  sceKernelDelayThread(2000000);

  error = card_open(&card, CARD_DEVICE, PSP_O_RDWR);
  if (error) {
    LOG("open for writing: 0x%08x\n", error);
    return FAT32_ERR_WRITE;
  }
  LOG("writing...\n");
  error = fat32_write(&disk, &layout, work);
  sceIoSync(CARD_DEVICE, 0);
  sceKernelDelayThread(1000000);
  card_close(&card);
  if (error) {
    LOG("write: io=0x%08x\n", card.last_error);
    return error;
  }

  error = card_open(&card, CARD_DEVICE, PSP_O_RDONLY);
  if (error) {
    LOG("open for checking: 0x%08x\n", error);
    return FAT32_ERR_READ;
  }
  LOG("checking...\n");
  error = fat32_verify(&disk, &layout, work, expected);
  card_close(&card);
  if (error)
    LOG("check: io=0x%08x\n", card.last_error);
  return error;
}

static int do_format_ms(void) {
  is_formatting = 1;
  scePowerLock(0);
  int error = format_card();
  scePowerUnlock(0);
  if (error == FAT32_OK)
    return error;
  is_formatting = 0;
  if (is_exit_requested)
    sceKernelExitGame();
  return error;
}

int read_firmware_version(char *out, int outlen) {
  char buf[1024];
  SceUID fd = sceIoOpen("flash0:/vsh/etc/version.txt", PSP_O_RDONLY, 0777);
  if (fd < 0) {
    out[0] = '\0';
    return -1;
  }
  int r = sceIoRead(fd, buf, sizeof(buf) - 1);
  sceIoClose(fd);
  if (r <= 0) {
    out[0] = '\0';
    return -1;
  }
  buf[r] = '\0';
  char *p = strstr(buf, "release:");
  if (p) {
    p += strlen("release:");
    char *q = strchr(p, ':');
    if (!q)
      q = strchr(p, '\n');
    if (!q)
      q = p + strlen(p);
    int len = q - p;
    if (len > outlen - 1)
      len = outlen - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 0;
  }
  out[0] = '\0';
  return -1;
}

static void show_next_boot_help(void) {
  SceCtrlData pad;

  pspDebugScreenClear();
  pspDebugScreenSetTextColor(COL_GREEN);
  printf("format complete.\n\n");
  pspDebugScreenSetTextColor(COL_ORANGE);
  printf("READ THIS BEFORE YOU TURN THE PSP ON AGAIN\n\n");
  pspDebugScreenSetTextColor(COL_WHITE);
  printf("if you had ARK installed, the next boot can freeze, because\n"
         "the ARK files on the card are gone. to put them back:\n\n"
         "1. if it freezes, hold the power switch until the psp is off.\n\n"
         "2. hold HOME (the PS button on newer models) and turn the psp\n"
         "   on. keep holding it until the psp menu shows. this starts\n"
         "   the official firmware, not ARK.\n\n"
         "3. connect usb and copy your ARK_01234 folder to\n"
         "   PSP/SAVEDATA/ on the card.\n\n"
         "4. turn the psp off, then on again without HOME.\n\n"
         "no ARK? then just turn the psp on as usual.\n\n");
  sceKernelDelayThread(READING_TIME_US);

  pspDebugScreenSetTextColor(COL_GREEN);
  printf("press START when you have read this. the psp then turns off.\n");
  do {
    sceCtrlReadBufferPositive(&pad, 1);
  } while (pad.Buttons & PSP_CTRL_START);
  do {
    sceCtrlReadBufferPositive(&pad, 1);
  } while (!(pad.Buttons & PSP_CTRL_START));
}

static void power_off(void) {
  printf("turning off...\n");
  scePowerRequestStandby();
  sceKernelDelayThread(POWER_OFF_TIME_US);
  printf("still on? hold the power switch until it turns off.\n");
  sceKernelSleepThread();
}

int main(int argc, char *argv[]) {
  pspDebugScreenInit();
  printf("loading...\n");

  int thid =
      sceKernelCreateThread("update_thread", cb_thread, 0x11, 0xFA0, 0, 0);
  if (thid >= 0)
    sceKernelStartThread(thid, 0, 0);

  LOG("init...\n");
  int res = pspXploitInitKernelExploit();
  if (res == 0) {
    LOG("init: OK\n");
    LOG("triggering...\n");
    res = pspXploitDoKernelExploit();
    if (res == 0) {
      LOG("exploit: OK!\n");
      hwdetect_run();
      LOG("helper: done\n");
    } else {
      LOG("exploit: fail 0x%08x\n", res);
    }
  } else {
    LOG("init: fail 0x%08x\n", res);
  }

  if (res < 0) {
    fail_exit("failed: exploit: 0x%08x", res);
    return 0;
  }

  if (!hw_model[0]) {
    fail_exit("failed: could not read the psp model");
    return 0;
  }

  if (hw_cfw.is_vita) {
    fail_exit("failed: ps vita");
    return 0;
  }

  if (strstr(hw_model, "PSP-N10") != NULL) {
    fail_exit("failed: pspgo");
    return 0;
  }

  pspDebugScreenSetTextColor(COL_ORANGE);
  printf("64kformat " __DATE__ " " __TIME__ "\n");
  pspDebugScreenSetTextColor(COL_DARKGREY);
  printf("https://the-sauna.icu/64kformat/\n\n");
  pspDebugScreenSetTextColor(COL_WHITE);
  printf("psp model detected: %s\n", hw_model);
  char fwver[64];
  if (read_firmware_version(fwver, sizeof(fwver)) == 0 && fwver[0]) {
    pspDebugScreenSetTextColor(COL_WHITE);
    printf("firmware: %s\n", fwver);
  } else {
    pspDebugScreenSetTextColor(COL_WHITE);
    printf("firmware: unknown\n");
  }
  char cfw_name[64];
  cfw_describe(&hw_cfw, cfw_name, sizeof(cfw_name));
  printf("cfw: %s\n", cfw_name);
  getstorinfo("ms0:");
  if (stor_cluster)
    printf("card: %llu MB, %u KB clusters now\n", stor_total >> 20,
           stor_cluster >> 10);
  pspDebugScreenSetTextColor(COL_DARKGREY);
  printf("------------------------------\n\n");
  pspDebugScreenSetTextColor(COL_RED);
  printf("warning: all data on the memory stick will be lost!\n\n");
  if (hw_cfw.is_ark_on_card) {
    pspDebugScreenSetTextColor(COL_ORANGE);
    printf("ARK runs from this card. back up PSP/SAVEDATA/ARK_01234 first\n"
           "and copy it back after the format.\n\n");
  }

  {
    u32 seed = (u32)sceKernelLibcTime(NULL);
    srand(seed);
  }
  int code[6];
  int input_idx = 0;
  SceCtrlData pad;

  while (1) {
    pspDebugScreenSetTextColor(COL_WHITE);
    printf("to confirm format, enter the following code:\n\n");
    for (int i = 0; i < 6; i++) {
      code[i] = rand() % 4;
      pspDebugScreenSetTextColor(shape_colors[code[i]]);
      printf("%s ", shapes[code[i]]);
    }
    pspDebugScreenSetTextColor(COL_WHITE);
    printf("\n\n");
    input_idx = 0;
    while (input_idx < 6) {
      sceCtrlReadBufferPositive(&pad, 1);
      if (pad.Buttons) {
        int btn = -1;
        if (pad.Buttons & PSP_CTRL_TRIANGLE)
          btn = 0;
        else if (pad.Buttons & PSP_CTRL_CIRCLE)
          btn = 1;
        else if (pad.Buttons & PSP_CTRL_CROSS)
          btn = 2;
        else if (pad.Buttons & PSP_CTRL_SQUARE)
          btn = 3;
        if (btn != -1) {
          while (pad.Buttons)
            sceCtrlReadBufferPositive(&pad, 1);
          pspDebugScreenSetTextColor(shape_colors[btn]);
          printf("* ");
          if (btn != code[input_idx]) {
            pspDebugScreenSetTextColor(COL_RED);
            printf("\n\nincorrect code! retrying...\n\n");
            break;
          }
          input_idx++;
        }
      }
    }
    if (input_idx == 6)
      break;
  }

  pspDebugScreenSetTextColor(COL_ORANGE);
  printf("\n\ncode confirmed. formatting...\n");

  format_result = do_format_ms();

  if (format_result < 0) {
    fail_exit("failed: %s", fat32_error_text(format_result));
  } else {
    show_next_boot_help();
    power_off();
  }
  return 0;
}
