/*
 * https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc
 * https://elm-chan.org/docs/fat_e.html
 * https://wiki.osdev.org/FAT
 */
#include "fat32.h"
#include <string.h>

/* Sectors 1 to 499 stay free for the DC-ARK IPL. */
#define PARTITION_START 500
#define END_MARGIN 64
#define SECTORS_PER_CLUSTER 128
#define RESERVED_SECTORS 32
#define FAT_COUNT 2
#define FAT_ENTRY_SIZE 4
#define ENTRIES_PER_SECTOR (SECTOR_SIZE / FAT_ENTRY_SIZE)
/* FAT[0] and FAT[1] hold no cluster. */
#define FAT_RESERVED_ENTRIES 2
#define ROOT_CLUSTER 2
#define MIN_CLUSTERS 65536
#define MAX_CLUSTERS 0x0FFFFFF5
#define FSINFO_SECTOR 1
#define BACKUP_BOOT_SECTOR 6
#define MBR_ENTRY 446
#define PARTITION_FAT32_LBA 0x0C
#define END_OF_CHAIN 0x0FFFFFFF

static uint32_t get_le32(const uint8_t *p) {
  return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le16(uint8_t *p, uint32_t number) {
  p[0] = number & 0xFF;
  p[1] = (number >> 8) & 0xFF;
}

static void put_le32(uint8_t *p, uint32_t number) {
  put_le16(p, number);
  put_le16(p + 2, number >> 16);
}

static int has_signature(const uint8_t *sector) {
  return sector[510] == 0x55 && sector[511] == 0xAA;
}

static void put_signature(uint8_t *sector) {
  sector[510] = 0x55;
  sector[511] = 0xAA;
}

int fat32_geometry(uint32_t old_start, uint32_t old_sectors,
                   Fat32Layout *layout) {
  uint64_t old_end = (uint64_t)old_start + old_sectors;

  if (old_end > UINT32_MAX)
    return FAT32_ERR_TOO_BIG;
  if (old_end <= PARTITION_START + END_MARGIN + RESERVED_SECTORS)
    return FAT32_ERR_TOO_SMALL;

  layout->old_start = old_start;
  layout->old_sectors = old_sectors;
  layout->start = PARTITION_START;
  layout->sectors = (uint32_t)old_end - PARTITION_START - END_MARGIN;

  uint32_t usable = layout->sectors - RESERVED_SECTORS;
  uint32_t bytes_per_cluster = SECTORS_PER_CLUSTER * SECTOR_SIZE;
  uint32_t sectors_per_fat =
      (uint64_t)usable * FAT_ENTRY_SIZE /
          (bytes_per_cluster + FAT_ENTRY_SIZE * FAT_COUNT) + 1;
  uint32_t clusters;

  for (;;) {
    if (usable <= FAT_COUNT * sectors_per_fat)
      return FAT32_ERR_TOO_SMALL;
    clusters = (usable - FAT_COUNT * sectors_per_fat) / SECTORS_PER_CLUSTER;
    uint32_t needed =
        (clusters + FAT_RESERVED_ENTRIES + ENTRIES_PER_SECTOR - 1) /
        ENTRIES_PER_SECTOR;
    if (needed <= sectors_per_fat)
      break;
    sectors_per_fat = needed;
  }

  if (clusters < MIN_CLUSTERS)
    return FAT32_ERR_TOO_SMALL;
  if (clusters >= MAX_CLUSTERS)
    return FAT32_ERR_TOO_BIG;

  layout->sectors_per_fat = sectors_per_fat;
  layout->clusters = clusters;
  return FAT32_OK;
}

static void edit_mbr(Fat32Layout *layout) {
  uint8_t *entry = &layout->mbr[MBR_ENTRY];

  entry[0] = 0x80;
  /* The partition is addressed by LBA. All ones marks CHS as unused. */
  memset(&entry[1], 0xFF, 3);
  entry[4] = PARTITION_FAT32_LBA;
  memset(&entry[5], 0xFF, 3);
  put_le32(&entry[8], layout->start);
  put_le32(&entry[12], layout->sectors);
  put_signature(layout->mbr);
}

int fat32_plan(const Fat32Disk *disk, uint32_t volume_id, Fat32Layout *layout,
               uint8_t *work) {
  memset(layout, 0, sizeof(*layout));
  layout->volume_id = volume_id;

  if (disk->read(disk->ctx, 0, work, 1) < 0)
    return FAT32_ERR_READ;
  /* A boot sector in place of the MBR has code where the table should be. */
  if (!has_signature(work) || work[MBR_ENTRY + 4] == 0 ||
      (work[MBR_ENTRY] & 0x7F) != 0)
    return FAT32_ERR_NO_MBR;
  memcpy(layout->mbr, work, SECTOR_SIZE);

  uint32_t old_start = get_le32(&work[MBR_ENTRY + 8]);
  if (old_start == 0)
    return FAT32_ERR_NO_MBR;
  if (disk->read(disk->ctx, old_start, work, 1) < 0)
    return FAT32_ERR_READ;
  uint32_t old_sectors = get_le32(&work[32]);
  /* exFAT and NTFS keep something else at offset 32. */
  if (!has_signature(work) || work[11] != 0x00 || work[12] != 0x02 ||
      old_sectors == 0)
    return FAT32_ERR_NO_FAT;

  int error = fat32_geometry(old_start, old_sectors, layout);
  if (error)
    return error;

  /* A wrong size would put the end of the partition past the card. */
  if (disk->read(disk->ctx, layout->start + layout->sectors - 1, work, 1) < 0)
    return FAT32_ERR_CARD_END;

  edit_mbr(layout);
  return FAT32_OK;
}

static void build_boot_sector(const Fat32Layout *layout, uint8_t *sector) {
  static const uint8_t jump[] = {0xEB, 0x58, 0x90};

  memcpy(&sector[0], jump, sizeof(jump));
  memcpy(&sector[3], "MSWIN4.1", 8);
  put_le16(&sector[11], SECTOR_SIZE);
  sector[13] = SECTORS_PER_CLUSTER;
  put_le16(&sector[14], RESERVED_SECTORS);
  sector[16] = FAT_COUNT;
  sector[21] = 0xF8;           /* fixed disk */
  put_le16(&sector[24], 63);   /* sectors per track */
  put_le16(&sector[26], 255);  /* heads */
  put_le32(&sector[28], layout->start);
  put_le32(&sector[32], layout->sectors);
  put_le32(&sector[36], layout->sectors_per_fat);
  put_le32(&sector[44], ROOT_CLUSTER);
  put_le16(&sector[48], FSINFO_SECTOR);
  put_le16(&sector[50], BACKUP_BOOT_SECTOR);
  sector[64] = 0x80;           /* first hard disk */
  sector[66] = 0x29;           /* the next three fields are present */
  put_le32(&sector[67], layout->volume_id);
  memcpy(&sector[71], "NO NAME    ", 11);
  memcpy(&sector[82], "FAT32   ", 8);
  put_signature(sector);
}

static void build_fsinfo(const Fat32Layout *layout, uint8_t *sector) {
  memcpy(&sector[0], "RRaA", 4);
  memcpy(&sector[484], "rrAa", 4);
  put_le32(&sector[488], layout->clusters - 1); /* the root takes one */
  put_le32(&sector[492], ROOT_CLUSTER + 1);
  put_signature(sector);
}

static void build_fat_head(uint8_t *sector) {
  put_le32(&sector[0], 0x0FFFFFF8);
  put_le32(&sector[4], END_OF_CHAIN);
  put_le32(&sector[8], END_OF_CHAIN); /* root directory */
}

static uint32_t metadata_sectors(const Fat32Layout *layout) {
  return RESERVED_SECTORS + FAT_COUNT * layout->sectors_per_fat +
         SECTORS_PER_CLUSTER;
}

/* Fills buffer with what sectors first to first + count - 1 of the partition
 * must hold. */
static void build_sectors(const Fat32Layout *layout, uint32_t first,
                          uint32_t count, uint8_t *buffer) {
  const uint32_t second_fat = RESERVED_SECTORS + layout->sectors_per_fat;

  memset(buffer, 0, count * SECTOR_SIZE);
  for (uint32_t i = 0; i < count; i++) {
    uint32_t number = first + i;
    uint8_t *sector = &buffer[i * SECTOR_SIZE];

    if (number == 0 || number == BACKUP_BOOT_SECTOR)
      build_boot_sector(layout, sector);
    else if (number == FSINFO_SECTOR ||
             number == BACKUP_BOOT_SECTOR + FSINFO_SECTOR)
      build_fsinfo(layout, sector);
    else if (number == RESERVED_SECTORS || number == second_fat)
      build_fat_head(sector);
  }
}

static uint32_t chunk_size(uint32_t done, uint32_t total) {
  uint32_t left = total - done;
  return left < FAT32_WORK_SECTORS ? left : FAT32_WORK_SECTORS;
}

static void report(const Fat32Disk *disk, uint32_t done, uint32_t total) {
  if (disk->progress)
    disk->progress(disk->ctx, done, total);
}

int fat32_write(const Fat32Disk *disk, const Fat32Layout *layout,
                uint8_t *work) {
  uint32_t total = metadata_sectors(layout);

  for (uint32_t done = 0; done < total;) {
    uint32_t count = chunk_size(done, total);
    build_sectors(layout, done, count, work);
    if (disk->write(disk->ctx, layout->start + done, work, count) < 0)
      return FAT32_ERR_WRITE;
    done += count;
    report(disk, done, total);
  }

  /* The MBR goes last, so it never points at a half-written partition. */
  memcpy(work, layout->mbr, SECTOR_SIZE);
  if (disk->write(disk->ctx, 0, work, 1) < 0)
    return FAT32_ERR_WRITE;
  return FAT32_OK;
}

int fat32_verify(const Fat32Disk *disk, const Fat32Layout *layout,
                 uint8_t *work, uint8_t *expected) {
  uint32_t total = metadata_sectors(layout);

  if (disk->read(disk->ctx, 0, work, 1) < 0)
    return FAT32_ERR_READ;
  if (memcmp(work, layout->mbr, SECTOR_SIZE) != 0)
    return FAT32_ERR_MISMATCH;

  for (uint32_t done = 0; done < total;) {
    uint32_t count = chunk_size(done, total);
    build_sectors(layout, done, count, expected);
    if (disk->read(disk->ctx, layout->start + done, work, count) < 0)
      return FAT32_ERR_READ;
    if (memcmp(work, expected, count * SECTOR_SIZE) != 0)
      return FAT32_ERR_MISMATCH;
    done += count;
    report(disk, done, total);
  }
  return FAT32_OK;
}

const char *fat32_error_text(int error) {
  switch (error) {
  case FAT32_OK:
    return "ok";
  case FAT32_ERR_READ:
    return "the card could not be read";
  case FAT32_ERR_WRITE:
    return "the card could not be written";
  case FAT32_ERR_NO_MBR:
    return "no partition table. format it in the psp settings first";
  case FAT32_ERR_NO_FAT:
    return "not a fat32 card. format it in the psp settings first";
  case FAT32_ERR_TOO_SMALL:
    return "the card is too small. 64 KB clusters need more than 4 GB";
  case FAT32_ERR_TOO_BIG:
    return "the card is bigger than 2 TB";
  case FAT32_ERR_CARD_END:
    return "the card is smaller than its partition says";
  case FAT32_ERR_MISMATCH:
    return "the card did not keep what was written. it may be faulty";
  default:
    return "unknown error";
  }
}
