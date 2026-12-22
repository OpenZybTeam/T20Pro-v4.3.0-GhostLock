#include "common.h"

#ifndef __NR_init_module
#define __NR_init_module 105
#endif

#define KSU_KSUD_DST "/data/adb/ksud"
#define KSU_BIN_DIR "/data/adb/ksu/bin"

/* linked in from src/ksu_blob.S (build/embed/kernelsu.ko and build/embed/ksud) */
extern const unsigned char embedded_ksu_start[];
extern const unsigned char embedded_ksu_end[];
extern const unsigned char embedded_ksud_start[];
extern const unsigned char embedded_ksud_end[];

static int write_whole_file(const char *path, const void *buf, size_t len,
                            mode_t mode) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0) {
    return 0;
  }
  size_t done = 0;
  while (done < len) {
    ssize_t n = write(fd, (const char *)buf + done, len - done);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      int e = n < 0 ? errno : EIO;
      close(fd);
      errno = e;
      return 0;
    }
    done += (size_t)n;
  }
  if (fchmod(fd, mode) != 0) {
    int e = errno;
    close(fd);
    errno = e;
    return 0;
  }
  (void)fchown(fd, 0, 0);
  if (close(fd) != 0) {
    return 0;
  }
  return 1;
}

static int mkdir_if_needed(const char *path, mode_t mode) {
  if (mkdir(path, mode) == 0 || errno == EEXIST) {
    return 1;
  }
  return 0;
}

static void make_symlink(const char *target, const char *link) {
  (void)unlink(link);
  if (symlink(target, link) != 0) {
    pr_warning("ksu-load: symlink %s -> %s failed errno=%d\n", link, target,
               errno);
  }
}

int ksu_late_load(void) {
  const void *ko = embedded_ksu_start;
  size_t ko_len = (size_t)(embedded_ksu_end - embedded_ksu_start);
  if (ko_len < 64) {
    pr_error("ksu-load: empty embedded module\n");
    return 0;
  }

  uintptr_t kln = canon_addr(KALLSYMS_LOOKUP_NAME_IMAGE);
  uintptr_t kimage = canon_addr(KIMAGE_TEXT_BASE);
  char params[160];
  snprintf(params, sizeof(params),
           "kln=0x%llx kimage=0x%llx level=3 allow_shell=1",
           (unsigned long long)kln, (unsigned long long)kimage);
  pr_success("ksu-load ko=%zu kln=%016llx kimage=%016llx params=%.*s\n",
             ko_len, (unsigned long long)kln,
             (unsigned long long)kimage, (int)sizeof(params), params);

  errno = 0;
  long ret = syscall(__NR_init_module, ko, (unsigned long)ko_len, params);
  int err = errno;
  if (ret != 0) {
    pr_error("ksu-load: init_module failed ret=%ld errno=%d\n", ret, err);
    errno = err;
    return 0;
  }
  pr_success("ksu-load: SukiSU-Nova module loaded (late-load)\n");
  {
    int mfd = open("/proc/modules", O_RDONLY | O_CLOEXEC);
    if (mfd >= 0) {
      char mbuf[4096];
      ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
      close(mfd);
      if (mn > 0) {
        mbuf[mn] = 0;
        if (strstr(mbuf, "kernelsu ")) {
          pr_success("ksu-load: /proc/modules lists kernelsu\n");
        } else {
          pr_warning("ksu-load: kernelsu not listed in /proc/modules\n");
        }
      }
    }
  }

  if (!mkdir_if_needed("/data/adb", 0700) ||
      !mkdir_if_needed("/data/adb/ksu", 0700) ||
      !mkdir_if_needed(KSU_BIN_DIR, 0700)) {
    pr_error("ksu-load: mkdir /data/adb/ksu failed errno=%d\n", errno);
    return 0;
  }
  if (!write_whole_file(KSU_KSUD_DST, embedded_ksud_start,
                        (size_t)(embedded_ksud_end - embedded_ksud_start),
                        0755)) {
    pr_error("ksu-load: install %s failed errno=%d\n", KSU_KSUD_DST, errno);
    return 0;
  }
  pr_success("ksu-load: ksud installed at %s\n", KSU_KSUD_DST);
  make_symlink(KSU_KSUD_DST, KSU_BIN_DIR "/ksud");
  make_symlink(KSU_KSUD_DST, KSU_BIN_DIR "/resetprop");
  make_symlink(KSU_KSUD_DST, KSU_BIN_DIR "/su");
  return 1;
}
