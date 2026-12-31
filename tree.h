#ifndef TREE_H
#define TREE_H

#include <stdint.h>

/* name: padded 8.3, long_name: max 13 chars, text: NULL = folder */
typedef struct {
  char name[12];
  uint8_t parent;
  const char *text;
  const char *long_name;
} TreeEntry;

extern const TreeEntry TREE[];
extern const uint32_t TREE_COUNT;

#endif
