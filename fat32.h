#ifndef FAT32_H
#define FAT32_H

#include <stdint.h>

#define SECTOR_SIZE 512
#define FAT32_WORK_SECTORS 128
#define FAT32_WORK_SIZE (FAT32_WORK_SECTORS * SECTOR_SIZE)

enum {
  FAT32_OK = 0,
  FAT32_ERR_READ = -1,
  FAT32_ERR_WRITE = -2,
  FAT32_ERR_NO_MBR = -3,
  FAT32_ERR_NO_FAT = -4,
  FAT32_ERR_TOO_SMALL = -5,
  FAT32_ERR_TOO_BIG = -6,
  FAT32_ERR_CARD_END = -7,
  FAT32_ERR_MISMATCH = -8,
};

/* read and write return 0, or a negative number if any sector failed. */
typedef struct {
  int (*read)(void *ctx, uint32_t lba, void *buffer, uint32_t sectors);
  int (*write)(void *ctx, uint32_t lba, const void *buffer, uint32_t sectors);
  void (*progress)(void *ctx, uint32_t done, uint32_t total);
  void *ctx;
} Fat32Disk;

typedef struct {
  uint8_t mbr[SECTOR_SIZE];
  uint32_t old_start;
  uint32_t old_sectors;
  uint32_t start;
  uint32_t sectors;
  uint32_t sectors_per_fat;
  uint32_t clusters;
  uint32_t volume_id;
} Fat32Layout;

int fat32_geometry(uint32_t old_start, uint32_t old_sectors,
                   Fat32Layout *layout);

/* work and expected are FAT32_WORK_SIZE bytes. fat32_plan never writes. */
int fat32_plan(const Fat32Disk *disk, uint32_t volume_id, Fat32Layout *layout,
               uint8_t *work);

int fat32_write(const Fat32Disk *disk, const Fat32Layout *layout,
                uint8_t *work);

int fat32_verify(const Fat32Disk *disk, const Fat32Layout *layout,
                 uint8_t *work, uint8_t *expected);

const char *fat32_error_text(int error);

#endif
