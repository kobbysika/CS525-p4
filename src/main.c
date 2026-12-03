#include "lab.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(void) { printf("Usage: myapp [-s] <capture>\n\n  -s         print only the flow summary\n  <capture>  a pcap file of Ethernet frames\n"); }

static bool read_file(const char *path, uint8_t **bytes, size_t *length) {
    FILE *file = fopen(path, "rb"); long size;
    *bytes = NULL; *length = 0;
    if (!file) return false;
    if (fseek(file, 0, SEEK_END) || (size = ftell(file)) < 0 || fseek(file, 0, SEEK_SET)) { fclose(file); return false; }
    if ((unsigned long)size > SIZE_MAX) { fclose(file); errno = EFBIG; return false; }
    *length = (size_t)size; *bytes = *length ? malloc(*length) : NULL;
    if (*length && (!*bytes || fread(*bytes, 1, *length, file) != *length)) {
        int saved = errno; free(*bytes); *bytes = NULL; fclose(file); errno = saved ? saved : EIO; return false;
    }
    if (fclose(file)) { free(*bytes); *bytes = NULL; return false; }
    return true;
}

int main(int argc, char **argv) {
    bool summary = false; uint8_t *bytes; size_t length; char error[160]; int opt, result;
    if (argc == 1) { usage(); return 0; }
    opterr = 0;
    while ((opt = getopt(argc, argv, "s")) != -1) { if (opt == 's') summary = true; else { usage(); return 1; } }
    if (optind != argc - 1) { usage(); return 1; }
    if (!read_file(argv[optind], &bytes, &length)) { fprintf(stderr, "%s: %s\n", argv[optind], strerror(errno)); return 2; }
    result = run_capture(bytes, length, stdout, summary, error, sizeof(error));
    free(bytes); if (result) fprintf(stderr, "%s\n", error); return result;
}
