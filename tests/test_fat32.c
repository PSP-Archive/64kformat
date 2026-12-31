#include "../cfw.h"
#include "../fat32.h"
#include "../tree.h"
#include "fake_psp.h"
#include <stdio.h>

#define GIB (1024ULL * 1024 * 1024)

const char *fake_card_path;

static int checks;
static int failures;

#define CHECK(condition)                                                       \
  do {                                                                         \
    checks++;                                                                  \
    if (!(condition)) {                                                        \
      failures++;                                                              \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);              \
    }                                                                          \
  } while (0)

typedef struct {
  int fd;
  uint32_t card_sectors;
  int reads, writes;
  int fail_read_at, fail_write_at; /* 0 = never */
  int drop_writes_from;
  uint32_t lowest_write, highest_write;
} FakeCard;

static uint8_t work[FAT32_WORK_SIZE], expected[FAT32_WORK_SIZE];

static int fake_read(void *ctx, uint32_t lba, void *buffer, uint32_t sectors) {
  FakeCard *card = ctx;
  ssize_t size = (ssize_t)sectors * SECTOR_SIZE;
  if (++card->reads == card->fail_read_at)
    return -1;
  if ((uint64_t)lba + sectors > card->card_sectors)
    return -1;
  return pread(card->fd, buffer, size, (off_t)lba * SECTOR_SIZE) == size ? 0
                                                                         : -1;
}

static int fake_write(void *ctx, uint32_t lba, const void *buffer,
                      uint32_t sectors) {
  FakeCard *card = ctx;
  ssize_t size = (ssize_t)sectors * SECTOR_SIZE;
  if (++card->writes == card->fail_write_at)
    return -1;
  if (card->drop_writes_from && card->writes >= card->drop_writes_from)
    return 0;
  if (lba && lba < card->lowest_write)
    card->lowest_write = lba;
  if (lba + sectors > card->highest_write)
    card->highest_write = lba + sectors;
  return pwrite(card->fd, buffer, size, (off_t)lba * SECTOR_SIZE) == size ? 0
                                                                          : -1;
}

static Fat32Disk disk_for(FakeCard *card) {
  card->lowest_write = UINT32_MAX;
  return (Fat32Disk){fake_read, fake_write, NULL, card};
}

static void put32(uint8_t *p, uint32_t number) { memcpy(p, &number, 4); }

static FakeCard make_card(const char *path, uint64_t bytes, uint32_t start,
                          uint32_t dirty_sectors) {
  uint8_t mbr[SECTOR_SIZE] = {0}, boot[SECTOR_SIZE] = {0};
  uint8_t dirt[SECTOR_SIZE];
  uint32_t sectors = bytes / SECTOR_SIZE;
  FakeCard card = {.card_sectors = sectors};

  unlink(path);
  card.fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (card.fd < 0 || ftruncate(card.fd, bytes) < 0) {
    perror(path);
    exit(1);
  }
  memset(dirt, 0xFF, sizeof(dirt));
  for (uint32_t i = 1; i < dirty_sectors; i++)
    pwrite(card.fd, dirt, SECTOR_SIZE, (off_t)i * SECTOR_SIZE);

  mbr[450] = 0x0C;
  put32(&mbr[454], start);
  put32(&mbr[458], sectors - start);
  mbr[510] = 0x55, mbr[511] = 0xAA;
  boot[12] = 0x02;
  put32(&boot[32], sectors - start);
  boot[510] = 0x55, boot[511] = 0xAA;
  pwrite(card.fd, mbr, SECTOR_SIZE, 0);
  pwrite(card.fd, boot, SECTOR_SIZE, (off_t)start * SECTOR_SIZE);
  return card;
}

static int format(FakeCard *card, Fat32Layout *layout) {
  Fat32Disk disk = disk_for(card);
  int error = fat32_plan(&disk, 0x12345678, layout, work);
  if (!error)
    error = fat32_write(&disk, layout, work);
  if (!error)
    error = fat32_verify(&disk, layout, work, expected);
  return error;
}

/* 2025 formula */
static uint32_t legacy_sectors_per_fat(uint32_t sectors) {
  uint64_t spf = 4ULL * (sectors - 32) / (128 * 512 + 8) + 1;
  for (int i = 0; i < 8; i++) {
    uint64_t clusters = (sectors - 32 - 2 * spf) / 128;
    uint64_t needed = (clusters * 4 + 511) / 512;
    if (needed <= spf)
      break;
    spf = needed;
  }
  return spf;
}

static void test_geometry(void) {
  int corrected = 0, total = 0;

  for (uint64_t end = 8500000; end < UINT32_MAX; end += 2099 * 7) {
    Fat32Layout layout;
    if (fat32_geometry(8192, end - 8192, &layout)) {
      CHECK(end < 8500000);
      continue;
    }
    uint64_t data = 32 + 2ULL * layout.sectors_per_fat;
    uint32_t legacy = legacy_sectors_per_fat(layout.sectors);
    total++;
    if (layout.start != 500 || layout.start + (uint64_t)layout.sectors + 64 != end ||
        data + layout.clusters * 128ULL > layout.sectors ||
        (layout.clusters + 2ULL) * 4 > layout.sectors_per_fat * 512ULL) {
      CHECK(!"geometry");
      return;
    }
    if (legacy != layout.sectors_per_fat) {
      uint32_t clusters = (layout.sectors - 32 - 2 * legacy) / 128;
      CHECK((clusters + 2ULL) * 4 > legacy * 512ULL);
      corrected++;
    }
  }
  printf("  %d sizes, %d had a FAT one sector too short in 2025\n", total,
         corrected);

  Fat32Layout layout;
  CHECK(total > 100000);
  CHECK(fat32_geometry(0, 0, &layout) == FAT32_ERR_TOO_SMALL);
  CHECK(fat32_geometry(8192, 4000000, &layout) == FAT32_ERR_TOO_SMALL);
  CHECK(fat32_geometry(0xFFFFFFFF, 2, &layout) == FAT32_ERR_TOO_BIG);
}

static void test_repeat_keeps_size(void) {
  Fat32Layout first, second;

  CHECK(fat32_geometry(8192, 62325760, &first) == FAT32_OK);
  CHECK(fat32_geometry(first.start, first.sectors, &second) == FAT32_OK);
  CHECK(second.sectors == first.sectors);
  CHECK(second.clusters == first.clusters);
}

static void test_same_as_2025(const char *path, uint64_t bytes) {
  static uint8_t before[33 * SECTOR_SIZE], after[33 * SECTOR_SIZE];
  uint8_t mbr_before[SECTOR_SIZE], mbr_after[SECTOR_SIZE];
  Fat32Layout layout;

  FakeCard card = make_card(path, bytes, 8192, 0);
  fake_card_path = path;
  CHECK(do_format_ms() == 0);
  pread(card.fd, mbr_before, SECTOR_SIZE, 0);
  pread(card.fd, before, sizeof(before), 500 * SECTOR_SIZE);
  close(card.fd);

  card = make_card(path, bytes, 8192, 0);
  CHECK(format(&card, &layout) == FAT32_OK);
  pread(card.fd, mbr_after, SECTOR_SIZE, 0);
  pread(card.fd, after, sizeof(after), 500 * SECTOR_SIZE);
  close(card.fd);

  /* 2025 made the folders later */
  memcpy(&before[SECTOR_SIZE + 488], &after[SECTOR_SIZE + 488], 8);
  memcpy(&before[7 * SECTOR_SIZE + 488], &after[7 * SECTOR_SIZE + 488], 8);
  memset(&before[32 * SECTOR_SIZE + 12], 0, SECTOR_SIZE - 12);
  memset(&after[32 * SECTOR_SIZE + 12], 0, SECTOR_SIZE - 12);
  /* random serial */
  memcpy(&before[67], &after[67], 4);
  memcpy(&before[6 * SECTOR_SIZE + 67], &after[6 * SECTOR_SIZE + 67], 4);
  CHECK(memcmp(mbr_before, mbr_after, SECTOR_SIZE) == 0);
  CHECK(memcmp(before, after, sizeof(before)) == 0);
}

static void test_failures(const char *path) {
  Fat32Layout layout;
  FakeCard card = make_card(path, 8 * GIB, 8192, 0);
  CHECK(format(&card, &layout) == FAT32_OK);
  int reads = card.reads, writes = card.writes;
  close(card.fd);

  for (int i = 1; i <= reads; i++) {
    card = make_card(path, 8 * GIB, 8192, 0);
    card.fail_read_at = i;
    CHECK(format(&card, &layout) != FAT32_OK);
    if (i <= 3)
      CHECK(card.writes == 0);
    close(card.fd);
  }
  for (int i = 1; i <= writes; i++) {
    card = make_card(path, 8 * GIB, 8192, 0);
    card.fail_write_at = i;
    CHECK(format(&card, &layout) == FAT32_ERR_WRITE);
    close(card.fd);

    card = make_card(path, 8 * GIB, 8192, 20000);
    card.drop_writes_from = i;
    CHECK(format(&card, &layout) == FAT32_ERR_MISMATCH);
    close(card.fd);
  }
  printf("  %d reads and %d writes failed in turn\n", reads, writes);
}

static int refuse(FakeCard *card) {
  Fat32Layout layout;
  int error = format(card, &layout);
  CHECK(card->writes == 0);
  close(card->fd);
  return error;
}

static void test_refusals(const char *path) {
  uint8_t zero[SECTOR_SIZE] = {0};
  uint8_t exfat[SECTOR_SIZE] = {0xEB, 0x76, 0x90, 'E', 'X', 'F', 'A', 'T'};
  exfat[510] = 0x55, exfat[511] = 0xAA;

  FakeCard card = make_card(path, 8 * GIB, 8192, 0);
  pwrite(card.fd, zero, SECTOR_SIZE, 0);
  CHECK(refuse(&card) == FAT32_ERR_NO_MBR);

  card = make_card(path, 8 * GIB, 8192, 0);
  pwrite(card.fd, zero, SECTOR_SIZE, 8192 * SECTOR_SIZE);
  CHECK(refuse(&card) == FAT32_ERR_NO_FAT);

  card = make_card(path, 8 * GIB, 8192, 0);
  pwrite(card.fd, exfat, SECTOR_SIZE, 8192 * SECTOR_SIZE);
  CHECK(refuse(&card) == FAT32_ERR_NO_FAT);

  card = make_card(path, 8 * GIB, 8192, 0);
  uint8_t boot[SECTOR_SIZE];
  pread(card.fd, boot, SECTOR_SIZE, 8192 * SECTOR_SIZE);
  pwrite(card.fd, boot, SECTOR_SIZE, 0);
  CHECK(refuse(&card) == FAT32_ERR_NO_MBR);

  card = make_card(path, 2 * GIB, 8192, 0);
  CHECK(refuse(&card) == FAT32_ERR_TOO_SMALL);

  card = make_card(path, 64 * GIB, 8192, 0);
  card.card_sectors = 8 * GIB / SECTOR_SIZE;
  CHECK(refuse(&card) == FAT32_ERR_CARD_END);
}

static void test_ipl_gap(const char *path) {
  uint8_t gap[499 * SECTOR_SIZE], after[499 * SECTOR_SIZE];
  Fat32Layout layout;
  FakeCard card = make_card(path, 8 * GIB, 8192, 0);

  for (size_t i = 0; i < sizeof(gap); i++)
    gap[i] = i * 31 + (i >> 8);
  pwrite(card.fd, gap, sizeof(gap), SECTOR_SIZE);
  CHECK(format(&card, &layout) == FAT32_OK);
  pread(card.fd, after, sizeof(after), SECTOR_SIZE);
  CHECK(memcmp(gap, after, sizeof(gap)) == 0);
  CHECK(card.lowest_write == 500);
  CHECK(card.highest_write == 500 + 32 + 2 * layout.sectors_per_fat +
                                  FAT32_CLEARED_CLUSTERS * 128);
  close(card.fd);
}

static void check_name(CfwInfo cfw, const char *name) {
  char out[64];
  cfw_describe(&cfw, out, sizeof(out));
  CHECK(strcmp(out, name) == 0);
}

static void test_cfw(void) {
  check_name((CfwInfo){0}, "none found");
  check_name((CfwInfo){.has_system_control = 1, .minor = 0x1001},
             "not ARK (0x1001)");
  check_name((CfwInfo){1, 1, 0, 1, 5, 3, 0, "cIPL"}, "ARK-5 5.3.0 (cIPL)");
  check_name((CfwInfo){1, 1, 0, 1, 4, 20, 69, "Infinity"},
             "ARK-4 4.20.69 (Infinity)");
  check_name((CfwInfo){1, 1, 0, 1, 5, 1, 0, ""}, "ARK-5 5.1.0");
  check_name((CfwInfo){1, 1, 0, 1, 0, 0, 0, "Live"}, "ARK (Live)");

  char tiny[8];
  cfw_describe(&(CfwInfo){1, 1, 0, 1, 5, 3, 0, "cIPL"}, tiny, sizeof(tiny));
  CHECK(strcmp(tiny, "ARK-5 5") == 0);
}

static int make_image(const char *mode, const char *path, uint64_t gib) {
  Fat32Layout layout;
  FakeCard card = make_card(path, gib * GIB, 8192, 60000);
  int error;

  if (strcmp(mode, "legacy") == 0) {
    fake_card_path = path;
    error = do_format_ms();
  } else if (strcmp(mode, "blank") == 0) {
    error = 0;
  } else {
    error = format(&card, &layout);
    if (!error && strcmp(mode, "twice") == 0)
      error = format(&card, &layout);
  }
  close(card.fd);
  return error != 0;
}

static uint32_t clusters_in_tree(void) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < TREE_COUNT; i++)
    count += !TREE[i].text || TREE[i].text[0];
  return count;
}

static void test_tree(void) {
  CHECK(clusters_in_tree() <= 126);
  for (uint32_t i = 0; i < TREE_COUNT; i++) {
    uint32_t children = 0;
    for (uint32_t j = 1; j < TREE_COUNT; j++)
      if (TREE[j].parent == i)
        children += TREE[j].long_name ? 2 : 1;
    CHECK(children + (i ? 2 : 0) < 16);
    CHECK(TREE[i].text == NULL || children == 0);
    CHECK(i == 0 || TREE[i].parent < i);
    CHECK(i == 0 || strlen(TREE[i].name) == 11);
    CHECK(!TREE[i].long_name || strlen(TREE[i].long_name) <= 13);
    CHECK(!TREE[i].text || strlen(TREE[i].text) <= 65536);
  }
}

static void test_old_data_cleared(const char *path) {
  static uint8_t zero[128 * SECTOR_SIZE], cluster[128 * SECTOR_SIZE];
  const uint32_t dirty_sectors = 100000;
  Fat32Layout layout;
  FakeCard card = make_card(path, 8ULL << 30, 8192, dirty_sectors);

  CHECK(format(&card, &layout) == FAT32_OK);
  uint32_t first = layout.start + 32 + 2 * layout.sectors_per_fat;
  uint32_t used = clusters_in_tree();
  CHECK(used < FAT32_CLEARED_CLUSTERS);
  for (uint32_t i = used; i < FAT32_CLEARED_CLUSTERS; i++) {
    pread(card.fd, cluster, sizeof(cluster),
          (off_t)(first + i * 128) * SECTOR_SIZE);
    CHECK(memcmp(cluster, zero, sizeof(zero)) == 0);
  }
  pread(card.fd, cluster, sizeof(cluster),
        (off_t)(first + FAT32_CLEARED_CLUSTERS * 128) * SECTOR_SIZE);
  CHECK(cluster[0] == 0xFF);
  close(card.fd);
  unlink(path);
}

int main(int argc, char **argv) {
  if (argc == 4)
    return make_image(argv[1], argv[2], strtoull(argv[3], NULL, 10));
  if (argc != 2) {
    fprintf(stderr, "usage: %s IMAGE | new|twice|legacy|blank IMAGE GIB\n",
            argv[0]);
    return 2;
  }

  const char *path = argv[1];
  test_geometry();
  test_repeat_keeps_size();
  for (uint64_t gib = 8; gib <= 512; gib *= 4)
    test_same_as_2025(path, gib * GIB);
  test_failures(path);
  test_refusals(path);
  test_ipl_gap(path);
  test_old_data_cleared(path);
  test_cfw();
  test_tree();
  unlink(path);
  printf("  %d checks, %d failures\n", checks, failures);
  return failures != 0;
}
