#define _GNU_SOURCE

#include "moonbit.h"

#ifdef _WIN32
#include <windows.h>

MOONBIT_FFI_EXPORT int
archive_guard_rename_noreplace(moonbit_string_t old_path,
                               moonbit_string_t new_path) {
  return MoveFileExW((LPCWSTR)old_path, (LPCWSTR)new_path,
                     MOVEFILE_WRITE_THROUGH)
             ? 0
             : -1;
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
  if (syscall(SYS_renameat2, AT_FDCWD, (const char *)old_path, AT_FDCWD,
              (const char *)new_path, RENAME_NOREPLACE) == 0) {
    return 0;
  }
  if (errno != ENOSYS) {
    return -1;
  }
#endif
  // Portable fallback for platforms without a no-replace rename primitive.
  if (access((const char *)new_path, F_OK) == 0) {
    errno = EEXIST;
    return -1;
  }
  return rename((const char *)old_path, (const char *)new_path);
}
#endif
