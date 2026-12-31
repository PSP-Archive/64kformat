/* Formats ms0:/64ktest.img with the code of the release. For PPSSPP. */
#include "../card.h"
#include <pspkernel.h>
#include <stdio.h>
#include <string.h>

PSP_MODULE_INFO("64kImageTest", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER);

#define IMAGE "ms0:/64ktest.img"
#define RESULT "ms0:/64ktest.txt"
#define VOLUME_ID 0x12345678

static uint8_t work[FAT32_WORK_SIZE] __attribute__((aligned(64)));
static uint8_t expected[FAT32_WORK_SIZE] __attribute__((aligned(64)));

/* PPSSPP v1.20.4 refuses seeks past 4 GB, which the check of the last sector
 * needs. psp_probe covers it on a real PSP. */
static int read_image(void *ctx, uint32_t lba, void *buffer, uint32_t sectors) {
  if (lba >= 0x100000000 / SECTOR_SIZE)
    return 0;
  return card_read(ctx, lba, buffer, sectors);
}

static int format_image(void) {
  Card card;
  Fat32Layout layout;
  const Fat32Disk disk = {read_image, card_write, NULL, &card};

  if (card_open(&card, IMAGE, PSP_O_RDWR))
    return FAT32_ERR_READ;
  int error = fat32_plan(&disk, VOLUME_ID, &layout, work);
  if (!error)
    error = fat32_write(&disk, &layout, work);
  if (!error)
    error = fat32_verify(&disk, &layout, work, expected);
  card_close(&card);
  return error;
}

int main(void) {
  char line[64];
  snprintf(line, sizeof(line), "result %d\n", format_image());
  SceUID fd = sceIoOpen(RESULT, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
  sceIoWrite(fd, line, strlen(line));
  sceIoClose(fd);
  sceKernelExitGame();
  return 0;
}
