#define _GNU_SOURCE

#include "moonbit.h"

#ifdef _WIN32
#include <stdlib.h>
#include <windows.h>

MOONBIT_FFI_EXPORT int
archive_guard_rename_noreplace(moonbit_bytes_t old_path,
                               moonbit_bytes_t new_path) {
  int old_len = MultiByteToWideChar(CP_UTF8, 0, (const char *)old_path, -1,
                                    NULL, 0);
  int new_len = MultiByteToWideChar(CP_UTF8, 0, (const char *)new_path, -1,
                                    NULL, 0);
  if (old_len <= 0 || new_len <= 0) {
    return -1;
  }
  wchar_t *old_wide = (wchar_t *)malloc(old_len * sizeof(wchar_t));
  wchar_t *new_wide = (wchar_t *)malloc(new_len * sizeof(wchar_t));
  if (old_wide == NULL || new_wide == NULL) {
    free(old_wide);
    free(new_wide);
    return -1;
  }
  int old_ok = MultiByteToWideChar(CP_UTF8, 0, (const char *)old_path, -1,
                                   old_wide, old_len);
  int new_ok = MultiByteToWideChar(CP_UTF8, 0, (const char *)new_path, -1,
                                   new_wide, new_len);
  int result = -1;
  if (old_ok > 0 && new_ok > 0 &&
      MoveFileExW(old_wide, new_wide, MOVEFILE_WRITE_THROUGH)) {
    result = 0;
  }
  free(old_wide);
  free(new_wide);
  return result;
}
#else
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/syscall.h>
#endif

MOONBIT_FFI_EXPORT int
archive_guard_rename_noreplace(moonbit_bytes_t old_path,
                               moonbit_bytes_t new_path) {
#if defined(__linux__)
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
  if (syscall(SYS_renameat2, AT_FDCWD, (const char *)old_path, AT_FDCWD,
              (const char *)new_path, RENAME_NOREPLACE) == 0) {
    return 0;
  }
  if (errno == ENOSYS || errno == EINVAL) {
    errno = ENOTSUP;
  }
#elif defined(__APPLE__)
#ifndef RENAME_EXCL
#define RENAME_EXCL 0x00000004
#endif
  if (renamex_np((const char *)old_path, (const char *)new_path,
                 RENAME_EXCL) == 0) {
    return 0;
  }
#else
  // Never fall back to check-then-rename: unsupported platforms fail closed.
  errno = ENOTSUP;
#endif
  return -1;
}
#endif
