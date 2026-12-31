/* Runs on a real PSP over PSPLINK and changes nothing on the card: it reads
 * the model and firmware, plans a format, and rewrites the free sectors in
 * front of the new partition with the bytes they already hold. */
#include "../card.h"
#include "../hwdetect.h"
#include <libpspexploit.h>
#include <pspkernel.h>
#include <stdio.h>
#include <string.h>

PSP_MODULE_INFO("64kProbe", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER | THREAD_ATTR_VFPU);

#define GAP_START 64
#define PASSES 80

static uint8_t work[FAT32_WORK_SIZE] __attribute__((aligned(64)));
static uint8_t expected[FAT32_WORK_SIZE] __attribute__((aligned(64)));
static char report[1024];

#define SAY(...)                                                               \
  snprintf(report + strlen(report), sizeof(report) - strlen(report), __VA_ARGS__)

static void probe_card(void) {
  Card card;
  Fat32Layout layout;
  const Fat32Disk disk = {card_read, card_write, NULL, &card};

  int error = card_open(&card, "msstor:", PSP_O_RDONLY);
  SAY("open read 0x%08x\n", error);
  if (error)
    return;
  error = fat32_plan(&disk, 0, &layout, work);
  SAY("plan %d (%s) io 0x%08x\n", error, fat32_error_text(error),
      card.last_error);
  SAY("old start %u sectors %u\n", (unsigned)layout.old_start,
      (unsigned)layout.old_sectors);
  SAY("new start %u sectors %u clusters %u fat %u\n", (unsigned)layout.start,
      (unsigned)layout.sectors, (unsigned)layout.clusters,
      (unsigned)layout.sectors_per_fat);
  if (layout.old_start < GAP_START + FAT32_WORK_SECTORS)
    return;
  int read = card_read(&card, GAP_START, expected, FAT32_WORK_SECTORS);
  card_close(&card);
  if (read < 0)
    return;

  error = card_open(&card, "msstor:", PSP_O_RDWR);
  SAY("open write 0x%08x\n", error);
  if (error)
    return;
  unsigned begin = sceKernelGetSystemTimeLow();
  int failed = 0;
  for (int i = 0; i < PASSES && !failed; i++)
    failed = card_write(&card, GAP_START, expected, FAT32_WORK_SECTORS) < 0;
  unsigned wrote = sceKernelGetSystemTimeLow();
  for (int i = 0; i < PASSES && !failed; i++)
    failed = card_read(&card, GAP_START, work, FAT32_WORK_SECTORS) < 0 ||
             memcmp(work, expected, sizeof(work)) != 0;
  unsigned done = sceKernelGetSystemTimeLow();
  card_close(&card);
  SAY("rewrite %s io 0x%08x, %d KB: write %u ms, read %u ms\n",
      failed ? "FAILED" : "ok", card.last_error, PASSES * FAT32_WORK_SIZE / 1024,
      (wrote - begin) / 1000, (done - wrote) / 1000);
}

int main(void) {
  char name[64];

  int error = pspXploitInitKernelExploit();
  if (!error)
    error = pspXploitDoKernelExploit();
  SAY("exploit 0x%08x\n", error);
  if (!error) {
    hwdetect_run();
    cfw_describe(&hw_cfw, name, sizeof(name));
    SAY("model %s\ncfw %s\nark on card %d, vita %d\n", hw_model, name,
        hw_cfw.is_ark_on_card, hw_cfw.is_vita);
    probe_card();
  }

  SceUID fd = sceIoOpen("host0:/64kprobe/report.txt",
                        PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
  sceIoWrite(fd, report, strlen(report));
  sceIoClose(fd);
  sceKernelExitDeleteThread(0);
  return 0;
}
