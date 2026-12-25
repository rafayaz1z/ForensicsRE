/* Lab only: makes chosen sectors of ONE file unreadable for the program it is loaded into (LD_PRELOAD), the way a disk
   gives data up to a bad sector and then an input/output error. Used on our own image files, for dd and for run.py copy.
   BAD_FILE=/full/path  BAD_SECTORS=7,8,2047    gcc -shared -fPIC -o bad.so copy_oracle.c -ldl */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

ssize_t read(int fd, void *buf, size_t n) {
    static ssize_t (*real)(int, void *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "read");
    const char *file = getenv("BAD_FILE"), *list = getenv("BAD_SECTORS");
    char link[64], path[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t k = file && list ? readlink(link, path, sizeof path - 1) : -1;
    if (k > 0) {
        path[k] = 0;
        off_t at = lseek(fd, 0, SEEK_CUR);
        if (at >= 0 && !strcmp(path, file)) {
            off_t first = -1;
            for (const char *p = list; *p;) {
                char *e;
                off_t s = strtoll(p, &e, 10) * 512;
                if (s + 512 > at && s < at + (off_t)n && (first < 0 || s < first)) first = s;
                p = *e ? e + 1 : e;
            }
            if (first >= 0) {
                if (first <= at) { errno = EIO; return -1; }
                n = first - at;
            }
        }
    }
    return real(fd, buf, n);
}
