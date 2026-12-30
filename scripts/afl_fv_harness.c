/*
 * afl_fv_harness.c
 *
 * Persistent AFL++ / standalone harness for UEFI PI Firmware Volumes,
 * FFS file headers (standard & large), header/data checksums, and
 * EFI_COMMON_SECTION headers.
 *
 * Uses typed enum/static const definitions (no magic numbers or gratuitous
 * preprocessor macros), explicit little-endian decoding, overflow-safe
 * bounds checks, and O(N) non-quadratic volume scanning.
 *
 * Build (instrumented):
 *   afl-clang-fast -Wall -Wextra -Werror -Wpedantic -Wconversion -O2 \
 *     -o scripts/afl_fv_harness scripts/afl_fv_harness.c
 * Build (fallback with sanitizers):
 *   gcc -Wall -Wextra -Werror -Wpedantic -Wconversion -O2 \
 *     -fsanitize=address,undefined -o scripts/afl_fv_harness scripts/afl_fv_harness.c
 * Build (Windows MSVC x64):
 *   cl /nologo /W4 /WX /O2 /GS /sdl /Fe:release\bin\windows-x86_64\afl_fv_harness.exe \
 *     scripts\afl_fv_harness.c /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef __AFL_HAVE_MANUAL_CONTROL
__AFL_FUZZ_INIT();
#endif

enum {
    FV_FS_GUID_OFFSET       = 0x10,
    FV_LENGTH_OFFSET        = 0x20,
    FV_SIG_OFFSET           = 0x28,
    FV_SIG_LEN              = 4,
    FV_ATTR_OFFSET          = 0x2C,
    FV_HDR_LEN_OFFSET       = 0x30,
    FV_EXT_HDR_OFFSET_FIELD = 0x34,
    FV_HEADER_MIN_LEN       = 0x48,
    FV_EXT_HDR_MIN_LEN      = 20,
    FV_EXT_HDR_SIZE_OFFSET  = 16,
    FV_ATTR_ERASE_POLARITY  = 0x0800,

    FFS_GUID_LEN            = 16,
    FFS_HDR_CKSUM_OFFSET    = 16,
    FFS_FILE_CKSUM_OFFSET   = 17,
    FFS_TYPE_OFFSET         = 18,
    FFS_ATTR_OFFSET         = 19,
    FFS_SIZE_OFFSET         = 20,
    FFS_STATE_OFFSET        = 23,
    FFS_EXT_SIZE_OFFSET     = 24,
    FFS_HEADER_V1_LEN       = 24,
    FFS_HEADER_V2_LEN       = 32,
    FFS_ALIGN               = 8,
    FFS_ATTRIB_LARGE_FILE   = 0x01,
    FFS_ATTRIB_CHECKSUM     = 0x40,
    FFS_FILETYPE_PAD        = 0xF0,
    FFS_FIXED_CKSUM_POL1    = 0xAA,
    FFS_FIXED_CKSUM_POL0    = 0x55,
    FFS_SIZE_24_MAX         = 0xFFFFFF,

    SEC_HEADER_V1_LEN       = 4,
    SEC_HEADER_V2_LEN       = 8,
    SEC_ALIGN               = 4,

    MAX_FILES_PER_FV        = 4096,
    MAX_SECTIONS_PER_FFS    = 4096,
    AFL_PERSISTENT_ITERS    = 1000
};

static const size_t kMaxInputBytes = (size_t)16 * 1024 * 1024;
static const uint8_t kFvSignature[FV_SIG_LEN] = {'_', 'F', 'V', 'H'};
/* EFI_SYSTEM_NV_DATA_FV_GUID (fff12b8d-7696-4c8b-a985-2747075b4f50) */
static const uint8_t kNvDataFvGuid[FFS_GUID_LEN] = {
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c,
    0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50
};

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t read_u24_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16);
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p)
         | ((uint64_t)read_u32_le(p + 4) << 32);
}

static size_t align_up_rel(size_t rel, size_t align) {
    size_t mask = align - 1;
    if (rel > SIZE_MAX - mask) {
        return SIZE_MAX;
    }
    return (rel + mask) & ~mask;
}

static int is_uniform_byte(const uint8_t *p, size_t n, uint8_t val) {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != val) {
            return 0;
        }
    }
    return 1;
}

static int verify_fv_header_checksum(const uint8_t *data, size_t off, size_t hdr_len) {
    if (hdr_len < 2 || (hdr_len & 1u) != 0) {
        return 0;
    }
    uint32_t sum = 0;
    for (size_t i = 0; i < hdr_len; i += 2) {
        sum = (sum + read_u16_le(data + off + i)) & 0xFFFFu;
    }
    return sum == 0;
}

static int verify_ffs_checksums(
    const uint8_t *ffs,
    size_t ffs_len,
    size_t hdr_len,
    uint8_t attrs,
    int polarity_ff
) {
    if (ffs_len < hdr_len || hdr_len < FFS_HEADER_V1_LEN) {
        return 0;
    }
    /* PI Spec: sum all header bytes EXCEPT File checksum (+17) and State (+23).
     * Header checksum (+16) MUST be included so the modulo-256 sum equals 0. */
    uint8_t hdr_sum = 0;
    for (size_t i = 0; i < hdr_len; ++i) {
        if (i == FFS_FILE_CKSUM_OFFSET || i == FFS_STATE_OFFSET) {
            continue;
        }
        hdr_sum = (uint8_t)(hdr_sum + ffs[i]);
    }
    if (hdr_sum != 0) {
        return 0;
    }

    uint8_t file_cksum = ffs[FFS_FILE_CKSUM_OFFSET];
    if ((attrs & FFS_ATTRIB_CHECKSUM) != 0) {
        uint8_t data_sum = file_cksum;
        for (size_t i = hdr_len; i < ffs_len; ++i) {
            data_sum = (uint8_t)(data_sum + ffs[i]);
        }
        return data_sum == 0;
    }
    uint8_t expected = polarity_ff ? (uint8_t)FFS_FIXED_CKSUM_POL1
                                   : (uint8_t)FFS_FIXED_CKSUM_POL0;
    return file_cksum == expected;
}

static int walk_sections(const uint8_t *data, size_t start, size_t end) {
    int count = 0;
    size_t rel = 0;
    size_t body_len = (end >= start) ? (end - start) : 0;

    while (count < MAX_SECTIONS_PER_FFS && rel <= body_len && body_len - rel >= SEC_HEADER_V1_LEN) {
        size_t pos = start + rel;
        uint32_t size24 = read_u24_le(data + pos);
        size_t hsz = SEC_HEADER_V1_LEN;
        uint64_t total = size24;

        if (size24 == FFS_SIZE_24_MAX) {
            if (body_len - rel < SEC_HEADER_V2_LEN) {
                break;
            }
            hsz = SEC_HEADER_V2_LEN;
            total = read_u32_le(data + pos + SEC_HEADER_V1_LEN);
        }

        if (total < hsz || total > (uint64_t)(body_len - rel)) {
            break;
        }

        count++;
        size_t next_rel = align_up_rel(rel + (size_t)total, SEC_ALIGN);
        if (next_rel <= rel || next_rel > body_len) {
            break;
        }
        rel = next_rel;
    }
    return count;
}

/* Walk one Firmware Volume starting at `off`; writes consumed end offset to `*out_end`. */
static int walk_one(const uint8_t *data, size_t len, size_t off, size_t *out_end) {
    *out_end = off + 1;
    if (off > len || len - off < FV_HEADER_MIN_LEN) {
        return 0;
    }
    if (memcmp(data + off + FV_SIG_OFFSET, kFvSignature, FV_SIG_LEN) != 0) {
        return 0;
    }

    uint64_t fv_len = read_u64_le(data + off + FV_LENGTH_OFFSET);
    uint32_t fv_attrs = read_u32_le(data + off + FV_ATTR_OFFSET);
    size_t hdr_len = (size_t)read_u16_le(data + off + FV_HDR_LEN_OFFSET);
    size_t ext_off = (size_t)read_u16_le(data + off + FV_EXT_HDR_OFFSET_FIELD);

    /* Validate header fits in buffer BEFORE clamping fv_len. */
    if (hdr_len < FV_HEADER_MIN_LEN || hdr_len > len - off || fv_len < hdr_len) {
        return 0;
    }
    if (fv_len > (uint64_t)(len - off)) {
        fv_len = (uint64_t)(len - off);
    }

    size_t vol_len = (size_t)fv_len;
    size_t end = off + vol_len;
    *out_end = end;

    (void)verify_fv_header_checksum(data, off, hdr_len);

    /* NVRAM variable store volumes hold variable records rather than FFS files. */
    if (memcmp(data + off + FV_FS_GUID_OFFSET, kNvDataFvGuid, FFS_GUID_LEN) == 0) {
        return 0;
    }

    size_t rel = hdr_len;
    if (ext_off != 0 && ext_off < vol_len && vol_len - ext_off >= FV_EXT_HDR_MIN_LEN) {
        uint32_t ext_size = read_u32_le(data + off + ext_off + FV_EXT_HDR_SIZE_OFFSET);
        if (ext_size >= FV_EXT_HDR_MIN_LEN && ext_size <= vol_len - ext_off) {
            size_t after_ext = align_up_rel(ext_off + (size_t)ext_size, FFS_ALIGN);
            if (after_ext != SIZE_MAX && after_ext > rel) {
                rel = after_ext;
            }
        }
    }

    int polarity_ff = (fv_attrs & FV_ATTR_ERASE_POLARITY) != 0;
    uint8_t erased_byte = polarity_ff ? (uint8_t)0xFF : (uint8_t)0x00;

    int files = 0;
    while (files < MAX_FILES_PER_FV) {
        rel = align_up_rel(rel, FFS_ALIGN);
        if (rel == SIZE_MAX || rel > vol_len || vol_len - rel < FFS_HEADER_V1_LEN) {
            break;
        }
        size_t pos = off + rel;

        if (is_uniform_byte(data + pos, FFS_GUID_LEN, erased_byte)) {
            break;
        }

        uint8_t ftype = data[pos + FFS_TYPE_OFFSET];
        uint8_t attrs = data[pos + FFS_ATTR_OFFSET];
        uint32_t size24 = read_u24_le(data + pos + FFS_SIZE_OFFSET);
        size_t hsz = FFS_HEADER_V1_LEN;
        uint64_t total_sz = size24;

        if ((attrs & FFS_ATTRIB_LARGE_FILE) != 0 && size24 == FFS_SIZE_24_MAX) {
            if (vol_len - rel < FFS_HEADER_V2_LEN) {
                break;
            }
            total_sz = read_u64_le(data + pos + FFS_EXT_SIZE_OFFSET);
            hsz = FFS_HEADER_V2_LEN;
        }

        if (total_sz < hsz || total_sz > (uint64_t)(vol_len - rel)) {
            break;
        }

        size_t ffs_len = (size_t)total_sz;
        (void)verify_ffs_checksums(data + pos, ffs_len, hsz, attrs, polarity_ff);
        if (ftype != FFS_FILETYPE_PAD) {
            (void)walk_sections(data, pos + hsz, pos + ffs_len);
        }

        rel += ffs_len;
        files++;
    }
    return files;
}

static int walk_all(const uint8_t *data, size_t len) {
    int total_files = 0;
    if (len < FV_HEADER_MIN_LEN) {
        return 0;
    }

    size_t i = FV_SIG_OFFSET;
    while (i + FV_SIG_LEN <= len) {
        if (data[i] == kFvSignature[0]
            && memcmp(data + i, kFvSignature, FV_SIG_LEN) == 0) {
            size_t fv_start = i - FV_SIG_OFFSET;
            size_t fv_end = fv_start + 1;
            total_files += walk_one(data, len, fv_start, &fv_end);
            /* Advance past valid volume to guarantee O(N) runtime even under
             * adversarial repeated "_FVH" inputs. */
            if (fv_end > i && fv_end + FV_SIG_OFFSET >= fv_end) {
                size_t next_i = fv_end + FV_SIG_OFFSET;
                i = (next_i > i) ? next_i : (i + 1);
                continue;
            }
        }
        i++;
    }
    return total_files;
}

static int stat_regular_file_size(const char *path, uint64_t *out_size) {
    *out_size = 0;
#ifdef _WIN32
    struct _stat64 st;
    if (_stat64(path, &st) != 0 || (st.st_mode & _S_IFREG) == 0 || st.st_size < 0) {
        return -1;
    }
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        return -1;
    }
#endif
    *out_size = (uint64_t)st.st_size;
    return 0;
}

static int read_file_bounded(const char *path, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

    uint64_t raw_size = 0;
    if (stat_regular_file_size(path, &raw_size) != 0) {
        return -1;
    }
    size_t file_size = (raw_size > (uint64_t)kMaxInputBytes)
        ? kMaxInputBytes
        : (size_t)raw_size;
    if (file_size == 0) {
        return 0;
    }

    FILE *f = NULL;
#ifdef _MSC_VER
    if (fopen_s(&f, path, "rb") != 0) {
        f = NULL;
    }
#else
    f = fopen(path, "rb");
#endif
    if (!f) {
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(file_size);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t got = fread(buf, 1, file_size, f);
    int err = ferror(f);
    fclose(f);
    if (err != 0 || got != file_size) {
        free(buf);
        return -1;
    }

    *out_buf = buf;
    *out_len = got;
    return 0;
}

int main(int argc, char **argv) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
    (void)argc;
    (void)argv;
    __AFL_INIT();
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(AFL_PERSISTENT_ITERS)) {
        size_t len = (size_t)__AFL_FUZZ_TESTCASE_LEN;
        if (len > kMaxInputBytes) {
            len = kMaxInputBytes;
        }
        (void)walk_all(buf, len);
    }
#else
    if (argc != 2) {
        fprintf(stderr, "usage: %s <firmware_input>\n", argc > 0 ? argv[0] : "afl_fv_harness");
        return 2;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    if (read_file_bounded(argv[1], &buf, &len) != 0) {
        fprintf(stderr, "error: failed to read regular file: %s\n", argv[1]);
        return 2;
    }
    if (len > 0 && buf != NULL) {
        (void)walk_all(buf, len);
    }
    free(buf);
#endif
    return 0;
}
