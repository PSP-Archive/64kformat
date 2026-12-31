#ifndef CFW_H
#define CFW_H

#include <stddef.h>

typedef struct {
  int has_system_control;
  int is_ark;
  int is_vita;
  int is_ark_on_card;
  unsigned major;
  unsigned minor;
  unsigned micro;
  char loader[13];
} CfwInfo;

void cfw_describe(const CfwInfo *cfw, char *out, size_t size);

#endif
