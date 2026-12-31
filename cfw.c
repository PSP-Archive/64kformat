#include "cfw.h"
#include <stdio.h>

void cfw_describe(const CfwInfo *cfw, char *out, size_t size) {
  if (!cfw->has_system_control) {
    snprintf(out, size, "none found");
    return;
  }
  if (!cfw->is_ark) {
    snprintf(out, size, "not ARK (0x%04x)", cfw->minor);
    return;
  }

  char name[32] = "ARK";
  if (cfw->major)
    snprintf(name, sizeof(name), "ARK-%u %u.%u.%u", cfw->major, cfw->major,
             cfw->minor, cfw->micro);
  if (cfw->loader[0])
    snprintf(out, size, "%s (%s)", name, cfw->loader);
  else
    snprintf(out, size, "%s", name);
}
