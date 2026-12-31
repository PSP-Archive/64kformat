#ifndef FAKE_PSP_H
#define FAKE_PSP_H

/* Enough of the PSP API to run the 2025 formatter against an image file. */
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SceUID int
#define PSP_O_RDONLY O_RDONLY
#define PSP_O_RDWR O_RDWR
#define PSP_SEEK_SET SEEK_SET
#define LOG(...) ((void)0)

extern const char *fake_card_path;

#define sceIoOpen(device, flags, mode) open(fake_card_path, flags)
#define sceIoRead(fd, buffer, size) ((int)read(fd, buffer, size))
#define sceIoWrite(fd, buffer, size) ((int)write(fd, buffer, size))
#define sceIoLseek(fd, offset, whence) lseek(fd, offset, whence)
#define sceIoClose(fd) close(fd)
#define sceIoSync(device, unknown) ((void)0)
#define sceIoUnassign(device) ((void)0)
#define sceKernelDelayThread(microseconds) ((void)0)

int do_format_ms(void);

#endif
