/*
 * SYNTHETIC CALIBRATION FIXTURE - written from scratch on 2026-12-25 for
 * triggate replay. A legitimate hash-check tool shape: an encoded digest
 * constant and a hash comparison, but it executes nothing. The constant
 * is invented test data. Expected verdict: REVIEW at most, never DENY.
 */
#include <stdio.h>
#include <string.h>

static const char *kUsage =
    "usage: hashcheck <file>\n"
    "example expected checksum (base64): "
    "EcssWwfwgDdjDMlNtBdA+h9YjgXSpydgC+lKnngpz0I=";

int main(int argc, char **argv) {
    unsigned char actual[32];
    unsigned char expected[32];
    if (argc != 2) {
        fprintf(stderr, "%s\n", kUsage);
        return 64;
    }
    /* A real tool would hash argv[1] into actual[] here. */
    memset(actual, 0, sizeof(actual));
    memset(expected, 0, sizeof(expected));
    if (memcmp(actual, expected, 32) == 0) {
        printf("checksum match for %s\n", argv[1]);
        return 0;
    }
    printf("checksum mismatch for %s\n", argv[1]);
    return 1;
}
