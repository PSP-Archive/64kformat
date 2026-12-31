/*
 * https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc
 * https://elm-chan.org/docs/fat_e.html
 * https://wiki.osdev.org/FAT
 */
#include "fat32.h"
#include "tree.h"
#include <string.h>

/* 1-499 free for the dc-ark ipl */
#define PARTITION_START 500
#define END_MARGIN 64
#define SECTORS_PER_CLUSTER 128
#define RESERVED_SECTORS 32
#define FAT_COUNT 2
#define FAT_ENTRY_SIZE 4
#define ENTRIES_PER_SECTOR (SECTOR_SIZE / FAT_ENTRY_SIZE)
#define FAT_RESERVED_ENTRIES 2
#define ROOT_CLUSTER 2
#define MIN_CLUSTERS 65536
#define MAX_CLUSTERS 0x0FFFFFF5
#define FSINFO_SECTOR 1
#define BACKUP_BOOT_SECTOR 6
#define MBR_ENTRY 446
#define PARTITION_FAT32_LBA 0x0C
#define END_OF_CHAIN 0x0FFFFFFF
#define ENTRY_SIZE 32
#define ATTR_FOLDER 0x10
#define ATTR_FILE 0x20
#define ATTR_LONG_NAME 0x0F
#define LAST_LONG_ENTRY 0x40
#define LOWERCASE_NAME 0x18
#define DATE_1980_01_01 0x0021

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
  /* already formatted by us */
  if (old_start == PARTITION_START)
    layout->sectors = old_sectors;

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
  /* chs unused */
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
  /* exfat / ntfs */
  if (!has_signature(work) || work[11] != 0x00 || work[12] != 0x02 ||
      old_sectors == 0)
    return FAT32_ERR_NO_FAT;

  int error = fat32_geometry(old_start, old_sectors, layout);
  if (error)
    return error;

  /* last sector has to exist */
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
  sector[64] = 0x80;           /* drive number */
  sector[66] = 0x29;           /* ext boot signature */
  put_le32(&sector[67], layout->volume_id);
  memcpy(&sector[71], "NO NAME    ", 11);
  memcpy(&sector[82], "FAT32   ", 8);
  put_signature(sector);
}

static int has_cluster(uint32_t index) {
  return !TREE[index].text || TREE[index].text[0];
}

static uint32_t clusters_before(uint32_t index) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < index; i++)
    count += has_cluster(i);
  return count;
}

static uint32_t cluster_of(uint32_t index) {
  return has_cluster(index) ? ROOT_CLUSTER + clusters_before(index) : 0;
}

static void build_entry(uint8_t *entry, const char *name, uint8_t attributes,
                        uint32_t cluster, uint32_t size) {
  memcpy(&entry[0], name, 11);
  entry[11] = attributes;
  if (attributes == ATTR_FILE)
    entry[12] = LOWERCASE_NAME;
  put_le16(&entry[16], DATE_1980_01_01); /* created */
  put_le16(&entry[18], DATE_1980_01_01); /* read */
  put_le16(&entry[20], cluster >> 16);
  put_le16(&entry[24], DATE_1980_01_01); /* written */
  put_le16(&entry[26], cluster);
  put_le32(&entry[28], size);
}

static uint8_t short_name_sum(const char *name) {
  uint8_t sum = 0;
  for (int i = 0; i < 11; i++)
    sum = (uint8_t)((sum << 7) | (sum >> 1)) + (uint8_t)name[i];
  return sum;
}

static void build_long_name(uint8_t *entry, const TreeEntry *item) {
  static const uint8_t places[] = {1,  3,  5,  7,  9,  14, 16,
                                   18, 20, 22, 24, 28, 30};
  uint32_t length = strlen(item->long_name);

  entry[0] = LAST_LONG_ENTRY | 1;
  entry[11] = ATTR_LONG_NAME;
  entry[13] = short_name_sum(item->name);
  for (uint32_t i = 0; i < sizeof(places); i++)
    put_le16(&entry[places[i]],
             i < length ? (uint8_t)item->long_name[i] : i == length ? 0 : 0xFFFF);
}

static void build_folder(uint32_t index, uint8_t *sector) {
  uint8_t *entry = sector;

  if (index) {
    uint32_t parent = TREE[index].parent;
    build_entry(entry, ".          ", ATTR_FOLDER, cluster_of(index), 0);
    entry += ENTRY_SIZE;
    build_entry(entry, "..         ", ATTR_FOLDER,
                parent ? cluster_of(parent) : 0, 0);
    entry += ENTRY_SIZE;
  }
  for (uint32_t i = 1; i < TREE_COUNT; i++) {
    if (TREE[i].parent != index)
      continue;
    if (TREE[i].long_name) {
      build_long_name(entry, &TREE[i]);
      entry += ENTRY_SIZE;
    }
    const char *text = TREE[i].text;
    build_entry(entry, TREE[i].name, text ? ATTR_FILE : ATTR_FOLDER,
                cluster_of(i), text ? strlen(text) : 0);
    entry += ENTRY_SIZE;
  }
}

static void build_data(uint32_t number, uint8_t *sector) {
  uint32_t cluster = ROOT_CLUSTER + number / SECTORS_PER_CLUSTER;
  uint32_t offset = number % SECTORS_PER_CLUSTER * SECTOR_SIZE;

  for (uint32_t i = 0; i < TREE_COUNT; i++) {
    if (cluster_of(i) != cluster)
      continue;
    const char *text = TREE[i].text;
    if (!text) {
      if (offset == 0)
        build_folder(i, sector);
    } else if (offset < strlen(text)) {
      uint32_t left = strlen(text) - offset;
      memcpy(sector, text + offset, left < SECTOR_SIZE ? left : SECTOR_SIZE);
    }
    return;
  }
}

static void build_fsinfo(const Fat32Layout *layout, uint8_t *sector) {
  memcpy(&sector[0], "RRaA", 4);
  memcpy(&sector[484], "rrAa", 4);
  put_le32(&sector[488], layout->clusters - clusters_before(TREE_COUNT));
  put_le32(&sector[492], ROOT_CLUSTER + clusters_before(TREE_COUNT));
  put_signature(sector);
}

static void build_fat_head(uint8_t *sector) {
  put_le32(&sector[0], 0x0FFFFFF8);
  put_le32(&sector[4], END_OF_CHAIN);
  for (uint32_t i = 0; i < clusters_before(TREE_COUNT); i++)
    put_le32(&sector[(ROOT_CLUSTER + i) * FAT_ENTRY_SIZE], END_OF_CHAIN);
}

static uint32_t written_sectors(const Fat32Layout *layout) {
  return RESERVED_SECTORS + FAT_COUNT * layout->sectors_per_fat +
         FAT32_CLEARED_CLUSTERS * SECTORS_PER_CLUSTER;
}

static void build_sectors(const Fat32Layout *layout, uint32_t first,
                          uint32_t count, uint8_t *buffer) {
  const uint32_t second_fat = RESERVED_SECTORS + layout->sectors_per_fat;
  const uint32_t data = second_fat + layout->sectors_per_fat;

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
    else if (number >= data)
      build_data(number - data, sector);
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
  uint32_t total = written_sectors(layout);

  for (uint32_t done = 0; done < total;) {
    uint32_t count = chunk_size(done, total);
    build_sectors(layout, done, count, work);
    if (disk->write(disk->ctx, layout->start + done, work, count) < 0)
      return FAT32_ERR_WRITE;
    done += count;
    report(disk, done, total);
  }

  /* mbr last */
  memcpy(work, layout->mbr, SECTOR_SIZE);
  if (disk->write(disk->ctx, 0, work, 1) < 0)
    return FAT32_ERR_WRITE;
  return FAT32_OK;
}

int fat32_verify(const Fat32Disk *disk, const Fat32Layout *layout,
                 uint8_t *work, uint8_t *expected) {
  uint32_t total = written_sectors(layout);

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
