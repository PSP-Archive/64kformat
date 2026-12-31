#ifndef CARD_H
#define CARD_H

#include "fat32.h"
#include <pspiofilemgr.h>

typedef struct {
  SceUID fd;
  int last_error;
} Card;

int card_open(Card *card, const char *path, int flags);
void card_close(Card *card);

int card_read(void *ctx, uint32_t lba, void *buffer, uint32_t sectors);
int card_write(void *ctx, uint32_t lba, const void *buffer, uint32_t sectors);

#endif
