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
#include "readme.h"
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

PSP_MODULE_INFO("64kFormat", 0, 1, 2);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER | THREAD_ATTR_VFPU);

#define CARD_DEVICE "msstor:"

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

static inline int MScmIsMediumInserted(void) {
  int status;
  int ret = sceIoDevctl("mscmhc0:", 0x02025806, 0, 0, &status, sizeof(status));
  if (ret < 0 || status != 1)
    return 0;
  return 1;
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

  sceIoUnassign("ms0:");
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

/* The power switch and the home menu must not cut a write short. */
static int do_format_ms(void) {
  is_formatting = 1;
  scePowerLock(0);
  int error = format_card();
  scePowerUnlock(0);
  is_formatting = 0;
  if (is_exit_requested)
    sceKernelExitGame();
  return error;
}

void create_default_dirs(void) {
  // ark4 dirs cus tk asked
  // idk
  LOG("dirs: create\n");
  const char *dirs[] = {"ms0:/ISO",
                        "ms0:/ISO/VIDEO",
                        "ms0:/MUSIC",
                        "ms0:/PICTURE",
                        "ms0:/VIDEO",
                        "ms0:/SEPLUGINS",
                        "ms0:/MP_ROOT",
                        "ms0:/MP_ROOT/100MNV01",
                        "ms0:/MP_ROOT/101ANV01",
                        "ms0:/PSP",
                        "ms0:/PSP/COMMON",
                        "ms0:/PSP/GAME",
                        "ms0:/PSP/RSSCH",
                        "ms0:/PSP/RSSCH/IMPORT",
                        "ms0:/PSP/SAVEDATA",
                        "ms0:/PSP/SAVEDATA/ARK_01234",
                        "ms0:/PSP/SYSTEM",
                        "ms0:/PSP/THEME"};
  for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
    int res = sceIoMkdir(dirs[i], 0777);
    LOG("mkdir %s: 0x%08x\n", dirs[i], res);
    sceIoSync("ms0:", 0);
  }
  const char *files[] = {"ms0:/SEPLUGINS/plugins.txt"};
  for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
    SceUID fd =
        sceIoOpen(files[i], PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    if (fd >= 0) {
      LOG("file %s: fd=0x%08x\n", files[i], fd);
      sceIoClose(fd);
      sceIoSync("ms0:", 0);
    } else {
      LOG("file %s: fail 0x%08x\n", files[i], fd);
    }
  }
  SceUID fd = sceIoOpen("ms0:/readme.txt",
                        PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
  if (fd >= 0) {
    LOG("readme: writing fd=0x%08x\n", fd);
    sceIoWrite(fd, readme_text, strlen(readme_text));
    sceIoClose(fd);
    sceIoSync("ms0:", 0);
  } else {
    LOG("readme: fail 0x%08x\n", fd);
  }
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
    pspDebugScreenSetTextColor(COL_GREEN);
    printf("format successful!\n");
    sceIoSync("msstor:", 0);
    sceKernelDelayThread(500000);
    int stop_res = sceIoDevctl("msstor:", 0x02415821, NULL, 0, NULL, 0);
    LOG("msstor stop: 0x%08x\n", stop_res);
    sceKernelDelayThread(1500000);
    pspDebugScreenSetTextColor(COL_RED);
    printf("please remove and re-insert the memory stick, then press x.\n");
    SceCtrlData pad;
    do {
      sceCtrlReadBufferPositive(&pad, 1);
    } while (!(pad.Buttons & PSP_CTRL_CROSS));
    sceKernelDelayThread(500000);
    while (!MScmIsMediumInserted()) {
      sceKernelDelayThread(100000);
    }
    pspDebugScreenSetTextColor(COL_DARKGREY);
    printf("memory detected...\n");
    sceKernelDelayThread(3000000);
    int res =
        sceIoAssign("ms0:", "msstor0p1:", "fatms0:", IOASSIGN_RDWR, NULL, 0);
    if (res < 0) {
      fail_exit("failed: assign: 0x%08x", res);
    } else {
      LOG("assign: OK\n");
      sceKernelDelayThread(200000);
      getstorinfo("ms0:");
      LOG("cluster=%u total=%llu free=%llu\n", stor_cluster, stor_total,
          stor_free);
      if (stor_cluster != (64U * 1024U)) {
        fail_exit("failed: cluster: %u (expected 65536)", stor_cluster);
      }
      pspDebugScreenSetTextColor(COL_GREEN);
      printf("creating default directories...\n");
      create_default_dirs();
      printf("directories created.\n");
    }
    pspDebugScreenSetTextColor(COL_GREEN);
    printf("format complete. exiting in 5...\n");
    sceKernelDelayThread(5000000);
    sceIoSync("msstor:", 0);
    sceIoUnassign("ms0:");
    sceKernelDelayThread(200000);
    sceKernelExitGame();
  }
  return 0;
}
