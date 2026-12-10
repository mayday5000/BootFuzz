/*
 * afl_fv_harness.c
 *
 * Persistent AFL++ target. Walks Firmware Volume and FFS headers in the
 * input so compiler instrumentation (afl-clang-fast) sees parser edges.
 *
 * Build:
 *   afl-clang-fast -O2 -o afl_fv_harness scripts/afl_fv_harness.c
 * Fallback:
 *   gcc -O2 -o afl_fv_harness scripts/afl_fv_harness.c
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __AFL_HAVE_MANUAL_CONTROL
__AFL_FUZZ_INIT();
#endif

static uint32_t u24(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint64_t u64(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, 8);
    return v;
}

/* Return 1 if a volume at off looks usable. */
static int walk_one(const uint8_t *data, size_t len, size_t off) {
    if (off + 0x48 > len) return 0;
    if (memcmp(data + off + 0x28, "_FVH", 4) != 0) return 0;
    uint64_t fv_len = u64(data + off + 0x20);
    uint16_t hdr = (uint16_t)data[off + 0x30] | ((uint16_t)data[off + 0x31] << 8);
    if (hdr < 0x48 || fv_len < hdr) return 0;
    if (fv_len > len - off) fv_len = len - off;
    size_t pos = off + hdr;
    size_t end = off + (size_t)fv_len;
    int files = 0;
    while (pos + 24 <= end && files < 4096) {
        int erased = 1;
        for (int i = 0; i < 16; i++) {
            if (data[pos + i] != 0xff && data[pos + i] != 0x00) erased = 0;
        }
        if (erased) break;
        uint32_t sz = u24(data + pos + 20);
        uint8_t attrs = data[pos + 19];
        size_t hsz = 24;
        if ((attrs & 1) && sz == 0xffffff && pos + 32 <= end) {
            uint64_t big = u64(data + pos + 24);
            sz = (uint32_t)big;
            hsz = 32;
        }
        if (sz < hsz || pos + sz > end) break;
        pos = (pos + sz + 7) & ~(size_t)7;
        files++;
    }
    return files;
}

static int walk_all(const uint8_t *data, size_t len) {
    int volumes = 0;
    for (size_t i = 0; i + 4 < len; i++) {
        if (data[i] == '_' && i >= 0x28 && memcmp(data + i, "_FVH", 4) == 0) {
            volumes += walk_one(data, len, i - 0x28);
        }
    }
    return volumes;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    if (n < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_len = (size_t)n;
    return buf;
}

int main(int argc, char **argv) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
    __AFL_INIT();
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(1000)) {
        size_t len = __AFL_FUZZ_TESTCASE_LEN;
        if (len > 16 * 1024 * 1024) len = 16 * 1024 * 1024;
        walk_all(buf, len);
    }
#else
    if (argc != 2) return 2;
    size_t len = 0;
    uint8_t *buf = read_file(argv[1], &len);
    if (!buf) return 2;
    walk_all(buf, len);
    free(buf);
#endif
    return 0;
}
