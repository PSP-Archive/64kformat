#include "tree.h"
#include "readme.h"
#include <stddef.h>

enum {
  IN_ROOT,
  IN_ISO,
  IN_SEPLUGINS,
  IN_MP_ROOT,
  IN_PSP,
  IN_RSSCH,
  IN_SAVEDATA
};

const TreeEntry TREE[] = {
    [IN_ROOT] = {"", IN_ROOT, NULL, NULL},
    [IN_ISO] = {"ISO        ", IN_ROOT, NULL, NULL},
    [IN_SEPLUGINS] = {"SEPLUG~1   ", IN_ROOT, NULL, "SEPLUGINS"},
    [IN_MP_ROOT] = {"MP_ROOT    ", IN_ROOT, NULL, NULL},
    [IN_PSP] = {"PSP        ", IN_ROOT, NULL, NULL},
    [IN_RSSCH] = {"RSSCH      ", IN_PSP, NULL, NULL},
    [IN_SAVEDATA] = {"SAVEDATA   ", IN_PSP, NULL, NULL},
    {"MUSIC      ", IN_ROOT, NULL, NULL},
    {"PICTURE    ", IN_ROOT, NULL, NULL},
    {"VIDEO      ", IN_ROOT, NULL, NULL},
    {"VIDEO      ", IN_ISO, NULL, NULL},
    {"100MNV01   ", IN_MP_ROOT, NULL, NULL},
    {"101ANV01   ", IN_MP_ROOT, NULL, NULL},
    {"COMMON     ", IN_PSP, NULL, NULL},
    {"GAME       ", IN_PSP, NULL, NULL},
    {"SYSTEM     ", IN_PSP, NULL, NULL},
    {"THEME      ", IN_PSP, NULL, NULL},
    {"IMPORT     ", IN_RSSCH, NULL, NULL},
    {"ARK_01~1   ", IN_SAVEDATA, NULL, "ARK_01234"},
    {"README  TXT", IN_ROOT, readme_text, NULL},
    {"PLUGINS TXT", IN_SEPLUGINS, "", NULL},
};
const uint32_t TREE_COUNT = sizeof(TREE) / sizeof(TREE[0]);
