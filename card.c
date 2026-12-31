#include "card.h"

#define ERROR_SHORT_TRANSFER -1

int card_open(Card *card, const char *path, int flags) {
  card->last_error = 0;
  card->fd = sceIoOpen(path, flags, 0777);
  return card->fd < 0 ? card->fd : 0;
}

void card_close(Card *card) {
  sceIoClose(card->fd);
  card->fd = -1;
}

static int seek(Card *card, uint32_t lba) {
  SceOff offset = (SceOff)lba * SECTOR_SIZE;
  SceOff reached = sceIoLseek(card->fd, offset, PSP_SEEK_SET);
  if (reached == offset)
    return 0;
  card->last_error = reached < 0 ? (int)reached : ERROR_SHORT_TRANSFER;
  return -1;
}

int card_read(void *ctx, uint32_t lba, void *buffer, uint32_t sectors) {
  Card *card = ctx;
  int size = sectors * SECTOR_SIZE;

  if (seek(card, lba) < 0)
    return -1;
  for (int done = 0; done < size;) {
    int result = sceIoRead(card->fd, (char *)buffer + done, size - done);
    if (result <= 0) {
      card->last_error = result ? result : ERROR_SHORT_TRANSFER;
      return -1;
    }
    done += result;
  }
  return 0;
}

int card_write(void *ctx, uint32_t lba, const void *buffer, uint32_t sectors) {
  Card *card = ctx;
  int size = sectors * SECTOR_SIZE;

  if (seek(card, lba) < 0)
    return -1;
  for (int done = 0; done < size;) {
    int result =
        sceIoWrite(card->fd, (const char *)buffer + done, size - done);
    if (result <= 0) {
      card->last_error = result ? result : ERROR_SHORT_TRANSFER;
      return -1;
    }
    done += result;
  }
  return 0;
}
