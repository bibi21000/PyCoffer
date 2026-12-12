#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXTRACTOR_NAME    "pycoffer-survival-extractor"
#define EXTRACTOR_VERSION "0.0.0-skeleton"
#define FORMAT_VERSION    "0"

static int selftest(void)
{
    static const unsigned char payload[] = { 0x00, 0xFF, 0x7F, 0x80, 0x01, 0xFE };
    unsigned char back[sizeof(payload)] = { 0 };
    const char *name = "extractor_selftest.tmp";
    long size = 0;
    FILE *ff = NULL;

    if (sizeof(unsigned char) != 1 || sizeof(unsigned long) < 4) {
        fprintf(stderr, "selftest failed: unexpected type sizes\n");
        return 1;
    }
    ff = fopen(name, "wb");
    if (ff == NULL) {
        fprintf(stderr, "selftest failed: cannot write %s\n", name);
        return 1;
    }
    if (fwrite(payload, 1, sizeof(payload), ff) != sizeof(payload)) {
        fclose(ff);
        fprintf(stderr, "selftest failed: short write\n");
        return 1;
    }
    if (fclose(ff) != 0) {
        fprintf(stderr, "selftest failed: close error\n");
        return 1;
    }
    ff = fopen(name, "rb");
    if (ff == NULL) {
        fprintf(stderr, "selftest failed: cannot read %s\n", name);
        return 1;
    }
    if (fseek(ff, 0L, SEEK_END) != 0) {
        fclose(ff);
        fprintf(stderr, "selftest failed: seek error\n");
        return 1;
    }
    size = ftell(ff);
    rewind(ff);
    if (size != (long)sizeof(payload) ||
            fread(back, 1, sizeof(back), ff) != sizeof(back) ||
            memcmp(payload, back, sizeof(payload)) != 0) {
        fclose(ff);
        fprintf(stderr, "selftest failed: round-trip mismatch\n");
        return 1;
    }
    fclose(ff);
    remove(name);
    printf("selftest ok (%s format %s)\n", EXTRACTOR_NAME, FORMAT_VERSION);
    return 0;
}

static void usage(FILE *out)
{
    fprintf(out, "usage: extractor --selftest | --version\n");
}

int main(int argc, char **argv)
{
    int i;
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            return selftest();
        }
        if (strcmp(argv[i], "--version") == 0) {
            printf("%s %s (format %s)\n", EXTRACTOR_NAME, EXTRACTOR_VERSION,
                FORMAT_VERSION);
            return 0;
        }
        usage(stderr);
        return 2;
    }
    return 2;
}
