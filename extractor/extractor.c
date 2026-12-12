#define _CRT_SECURE_NO_WARNINGS

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#else
#include <direct.h>
#endif

#include "tweetnacl.h"
#include "zstd.h"

#ifdef _WIN32
#include <io.h>
#else
#include <dirent.h>
#endif

#define EXTRACTOR_NAME    "pycoffer-survival-extractor"
#define EXTRACTOR_VERSION "0.1.0"
#define FORMAT_VERSION    "1"

#define META_SIZE       32u
#define HEADER_SIZE     26u
#define NONCE_SIZE      24u
#define MAC_SIZE        16u
#define FLAG_FINAL      0x01u
#define MAX_PAYLOAD_SIZE (33554432u + HEADER_SIZE + NONCE_SIZE + MAC_SIZE)
#define MAX_FILE_SIZE   (4294967296ull)
#define MAX_TAR_SIZE    (1073741824ull)
#define MAX_MEMBER_SIZE (1073741824ull)
#define BLOCK_SIZE      512u
#define NAME_MAX_LEN    4096u

/* ------------------------------------------------------------------ */
/* Growable byte buffer                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char *data;
    size_t size;
    size_t cap;
} buf_t;

static int buf_reserve(buf_t *b, size_t need)
{
    size_t cap;
    unsigned char *p;
    if (need <= b->cap) {
        return 0;
    }
    cap = b->cap == 0 ? 4096 : b->cap;
    while (cap < need) {
        if (cap > (size_t)-1 / 2) {
            return 1;
        }
        cap *= 2;
    }
    p = (unsigned char *)realloc(b->data, cap);
    if (p == NULL) {
        return 1;
    }
    b->data = p;
    b->cap = cap;
    return 0;
}

static int buf_append(buf_t *b, const void *p, size_t n)
{
    if (n == 0) {
        return 0;
    }
    if (buf_reserve(b, b->size + n) != 0) {
        return 1;
    }
    memcpy(b->data + b->size, p, n);
    b->size += n;
    return 0;
}

static void buf_free(buf_t *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
    b->cap = 0;
}

/* ------------------------------------------------------------------ */
/* SHA-256 (FIPS 180-4, self-contained, checked against test vectors) */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t state[8];
    uint64_t bits;
    unsigned char block[64];
    size_t used;
} sha256_ctx;

static uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void sha256_init(sha256_ctx *c)
{
    c->state[0] = 0x6a09e667u; c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u; c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu; c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu; c->state[7] = 0x5be0cd19u;
    c->bits = 0;
    c->used = 0;
}

static void sha256_block(sha256_ctx *c, const unsigned char *p)
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    uint32_t a, b, cc, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->state[0]; b = c->state[1]; cc = c->state[2]; d = c->state[3];
    e = c->state[4]; f = c->state[5]; g = c->state[6]; h = c->state[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d;
    c->state[4] += e; c->state[5] += f; c->state[6] += g; c->state[7] += h;
}

static void sha256_update(sha256_ctx *c, const unsigned char *p, size_t n)
{
    c->bits += (uint64_t)n * 8;
    while (n > 0) {
        size_t take = 64 - c->used;
        if (take > n) {
            take = n;
        }
        memcpy(c->block + c->used, p, take);
        c->used += take;
        p += take;
        n -= take;
        if (c->used == 64) {
            sha256_block(c, c->block);
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, unsigned char out[32])
{
    uint64_t bits = c->bits;
    unsigned char pad = 0x80;
    int i;
    sha256_update(c, &pad, 1);
    pad = 0;
    while (c->used != 56) {
        sha256_update(c, &pad, 1);
    }
    for (i = 7; i >= 0; i--) {
        unsigned char byte = (unsigned char)(bits >> (i * 8));
        sha256_update(c, &byte, 1);
    }
    for (i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(c->state[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->state[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->state[i] >> 8);
        out[i * 4 + 3] = (unsigned char)c->state[i];
    }
}

static void sha256_hex(const unsigned char digest[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

/* TweetNaCl references randombytes in keypair generation only: the
 * read-only extractor never generates keys, so the symbol exists only
 * to satisfy the linker and fails closed if ever reached. */
void randombytes(unsigned char *p, unsigned long long n)
{
    (void)p;
    (void)n;
    fprintf(stderr, "randombytes called: the read-only extractor never "
        "generates keys\n");
    abort();
}

/* ------------------------------------------------------------------ */
/* NaCl SecretBox open (libsodium layout: nonce || mac || ciphertext) */
/* ------------------------------------------------------------------ */

/* payload = nonce(24) || mac(16) || ct(n). Appends the plaintext
 * (n bytes) to out, or returns 1 on MAC/key failure. */
static int secretbox_open(const unsigned char *payload, size_t payload_len,
    const unsigned char key[32], buf_t *out)
{
    size_t n;
    int rc;
    unsigned char *c = NULL;
    unsigned char *m = NULL;
    if (payload_len < NONCE_SIZE + MAC_SIZE) {
        return 1;
    }
    n = payload_len - NONCE_SIZE - MAC_SIZE;
    /* raw NaCl convention: 16 zero bytes, then mac, then ciphertext */
    c = (unsigned char *)calloc(1, MAC_SIZE + MAC_SIZE + n);
    m = (unsigned char *)calloc(1, 32 + n);
    if (c == NULL || m == NULL) {
        free(c);
        free(m);
        return 1;
    }
    memcpy(c + MAC_SIZE, payload + NONCE_SIZE, MAC_SIZE + n);
    if (crypto_secretbox_open(m, c, MAC_SIZE + MAC_SIZE + n,
            payload, key) != 0) {
        free(c);
        free(m);
        return 1;
    }
    free(c);
    rc = buf_append(out, m + 32, n);
    free(m);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Coffer decoding: chunks -> zstd frame (see extractor/FORMAT.md)    */
/* ------------------------------------------------------------------ */

static void fail(char *err, size_t errsz, const char *msg)
{
    if (errsz > 0) {
        strncpy(err, msg, errsz - 1);
        err[errsz - 1] = '\0';
    }
}

static unsigned int le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
        ((uint32_t)p[3] << 24);
}

static unsigned long long le64(const unsigned char *p)
{
    return (unsigned long long)le32(p) |
        ((unsigned long long)le32(p + 4) << 32);
}

static int read_file(const char *path, buf_t *data, char *err, size_t errsz)
{
    FILE *ff;
    long size;
    ff = fopen(path, "rb");
    if (ff == NULL) {
        fail(err, errsz, "cannot open file");
        return 1;
    }
    if (fseek(ff, 0L, SEEK_END) != 0 || (size = ftell(ff)) < 0 ||
            fseek(ff, 0L, SEEK_SET) != 0) {
        fclose(ff);
        fail(err, errsz, "cannot size file");
        return 1;
    }
    if ((unsigned long long)size > MAX_FILE_SIZE) {
        fclose(ff);
        fail(err, errsz, "file too large");
        return 1;
    }
    if (buf_reserve(data, (size_t)size + 1) != 0) {
        fclose(ff);
        fail(err, errsz, "out of memory");
        return 1;
    }
    if (size > 0 && fread(data->data, 1, (size_t)size, ff) != (size_t)size) {
        fclose(ff);
        fail(err, errsz, "short read");
        return 1;
    }
    fclose(ff);
    data->size = (size_t)size;
    return 0;
}

static int decode_chunks(const buf_t *file, const unsigned char key[32],
    buf_t *frame, char *err, size_t errsz)
{
    size_t off = 0;
    unsigned char stream_id[16];
    int have_stream = 0;
    unsigned long long counter = 0;
    int final = 0;
    while (off < file->size) {
        unsigned int meta[8];
        unsigned int payload_size;
        size_t i;
        buf_t plain = { NULL, 0, 0 };
        int bad = 0;
        if (final) {
            fail(err, errsz, "data after the final chunk");
            return 1;
        }
        if (file->size - off < META_SIZE) {
            fail(err, errsz, "truncated META header");
            return 1;
        }
        for (i = 0; i < 8; i++) {
            meta[i] = le32(file->data + off + i * 4);
        }
        payload_size = meta[0];
        if (meta[1] != 1u) {
            fail(err, errsz, "unknown chunk format version");
            return 1;
        }
        if (meta[2] != 0u) {
            fail(err, errsz, "unknown cipher suite");
            return 1;
        }
        for (i = 3; i < 8; i++) {
            if (meta[i] != 0u) {
                fail(err, errsz, "reserved META words must be zero");
                return 1;
            }
        }
        if (payload_size < NONCE_SIZE + MAC_SIZE + HEADER_SIZE ||
                payload_size > MAX_PAYLOAD_SIZE) {
            fail(err, errsz, "invalid payload size");
            return 1;
        }
        if (file->size - off - META_SIZE < payload_size) {
            fail(err, errsz, "truncated chunk payload");
            return 1;
        }
        if (secretbox_open(file->data + off + META_SIZE, payload_size, key,
                &plain) != 0 || plain.size < HEADER_SIZE) {
            buf_free(&plain);
            fail(err, errsz, "decryption failed (wrong key or corrupted chunk)");
            return 1;
        }
        off += META_SIZE + payload_size;
        bad = plain.data[0] != 1u;
        if (!bad) {
            unsigned int flags = plain.data[HEADER_SIZE - 1];
            if (flags & ~FLAG_FINAL) {
                bad = 1;
            }
            if (have_stream) {
                if (memcmp(stream_id, plain.data + 1, 16) != 0 ||
                        le64(plain.data + 17) != counter) {
                    bad = 1;
                }
            } else {
                memcpy(stream_id, plain.data + 1, 16);
                if (le64(plain.data + 17) != 0) {
                    bad = 1;
                }
                have_stream = 1;
            }
        }
        if (bad) {
            buf_free(&plain);
            fail(err, errsz, "invalid chunk header (version, stream id, counter or flags)");
            return 1;
        }
        counter++;
        if (plain.data[HEADER_SIZE - 1] & FLAG_FINAL) {
            final = 1;
        }
        if (buf_append(frame, plain.data + HEADER_SIZE,
                plain.size - HEADER_SIZE) != 0) {
            buf_free(&plain);
            fail(err, errsz, "out of memory");
            return 1;
        }
        buf_free(&plain);
    }
    if (!final) {
        fail(err, errsz, "end of file before the final chunk");
        return 1;
    }
    return 0;
}

static int decompress_frame(const buf_t *frame, buf_t *dst,
    unsigned long long max_out, char *err, size_t errsz)
{
    ZSTD_DStream *ds;
    unsigned char tmp[65536];
    ds = ZSTD_createDStream();
    if (ds == NULL) {
        fail(err, errsz, "cannot create zstd stream");
        return 1;
    }
    if (ZSTD_initDStream(ds) == 0) {
        ZSTD_freeDStream(ds);
        fail(err, errsz, "cannot init zstd stream");
        return 1;
    }
    {
        ZSTD_inBuffer in;
        size_t rc;
        in.src = frame->data;
        in.size = frame->size;
        in.pos = 0;
        while (in.pos < in.size) {
            ZSTD_outBuffer chunk;
            chunk.dst = tmp;
            chunk.size = sizeof(tmp);
            chunk.pos = 0;
            rc = ZSTD_decompressStream(ds, &chunk, &in);
            if (ZSTD_isError(rc)) {
                ZSTD_freeDStream(ds);
                fail(err, errsz, ZSTD_getErrorName(rc));
                return 1;
            }
            if (buf_append(dst, tmp, chunk.pos) != 0) {
                ZSTD_freeDStream(ds);
                fail(err, errsz, "out of memory");
                return 1;
            }
            if (dst->size > max_out) {
                ZSTD_freeDStream(ds);
                fail(err, errsz, "decompressed data too large");
                return 1;
            }
            if (rc == 0 && in.pos < in.size) {
                continue;
            }
        }
    }
    ZSTD_freeDStream(ds);
    return 0;
}

/* ------------------------------------------------------------------ */
/* tar parsing (GNU format, regular files and directories only)       */
/* ------------------------------------------------------------------ */

typedef struct {
    char *name;
    size_t size;
    int matched;
    unsigned char digest[32];
} member_t;

typedef struct {
    member_t *items;
    size_t n;
    size_t cap;
} members_t;

static char *dupstr(const char *s, size_t n)
{
    char *p = (char *)malloc(n + 1);
    if (p != NULL) {
        memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

static int parse_octal(const unsigned char *p, size_t n, size_t *out)
{
    size_t value = 0;
    size_t i;
    if (n == 0 || (p[0] & 0x80) != 0) {
        return 1;
    }
    for (i = 0; i < n; i++) {
        if (p[i] == ' ' || p[i] == '\0') {
            continue;
        }
        if (p[i] < '0' || p[i] > '7') {
            return 1;
        }
        value = value * 8 + (size_t)(p[i] - '0');
    }
    *out = value;
    return 0;
}

static int bad_name(const char *name)
{
    size_t i;
    if (name[0] == '\0' || name[0] == '/' || name[0] == '\\') {
        return 1;
    }
    for (i = 0; name[i] != '\0'; i++) {
        if (name[i] == '\\') {
            return 1;
        }
        if (name[i] == '/' && name[i + 1] == '/') {
            return 1;
        }
        if (name[i] == '.' && name[i + 1] == '.' &&
                (i == 0 || name[i - 1] == '/') &&
                (name[i + 2] == '/' || name[i + 2] == '\0')) {
            return 1;
        }
    }
    return 0;
}

static int members_push(members_t *ms, char *name, size_t size,
    const unsigned char digest[32])
{
    if (ms->n == ms->cap) {
        size_t cap = ms->cap == 0 ? 16 : ms->cap * 2;
        member_t *p = (member_t *)realloc(ms->items, cap * sizeof(member_t));
        if (p == NULL) {
            return 1;
        }
        ms->items = p;
        ms->cap = cap;
    }
    ms->items[ms->n].name = name;
    ms->items[ms->n].size = size;
    ms->items[ms->n].matched = 0;
    if (digest != NULL) {
        memcpy(ms->items[ms->n].digest, digest, 32);
    } else {
        memset(ms->items[ms->n].digest, 0, 32);
    }
    ms->n++;
    return 0;
}

static void members_free(members_t *ms)
{
    size_t i;
    for (i = 0; i < ms->n; i++) {
        free(ms->items[i].name);
    }
    free(ms->items);
    ms->items = NULL;
    ms->n = 0;
    ms->cap = 0;
}

static int parse_pax(const unsigned char *p, size_t size,
    char **path_out, char *err, size_t errsz)
{
    size_t off = 0;
    while (off < size) {
        size_t start = off;
        size_t len = 0;
        const unsigned char *eq;
        if (p[off] < '0' || p[off] > '9') {
            fail(err, errsz, "malformed pax record");
            return 1;
        }
        while (off < size && p[off] >= '0' && p[off] <= '9') {
            len = len * 10 + (size_t)(p[off] - '0');
            if (len > size) {
                fail(err, errsz, "malformed pax record length");
                return 1;
            }
            off++;
        }
        if (off == start || off >= size || p[off] != ' ' ||
                len < 4 || start + len > size ||
                p[start + len - 1] != '\n') {
            fail(err, errsz, "malformed pax record");
            return 1;
        }
        eq = (const unsigned char *)memchr(p + off + 1, '=',
            start + len - 1 - (off + 1));
        if (eq == NULL) {
            fail(err, errsz, "malformed pax record");
            return 1;
        }
        if ((size_t)(eq - p) == off + 1 + 4 &&
                memcmp(p + off + 1, "path", 4) == 0) {
            size_t vlen = start + len - 1 - (size_t)(eq + 1 - p);
            if (vlen > NAME_MAX_LEN) {
                fail(err, errsz, "pax path too long");
                return 1;
            }
            free(*path_out);
            *path_out = dupstr((const char *)(eq + 1), vlen);
            if (*path_out == NULL) {
                fail(err, errsz, "out of memory");
                return 1;
            }
        }
        off = start + len;
    }
    return 0;
}

typedef int (*member_fn)(const char *name, const unsigned char *content,
    size_t size, void *ctx, char *err, size_t errsz);

static int verify_member(const char *name, const unsigned char *content,
    size_t size, void *ctx, char *err, size_t errsz)
{
    members_t *ms = (members_t *)ctx;
    unsigned char digest[32];
    sha256_ctx c;
    char *copy;
    sha256_init(&c);
    sha256_update(&c, content, size);
    sha256_final(&c, digest);
    copy = dupstr(name, strlen(name));
    if (copy == NULL) {
        fail(err, errsz, "out of memory");
        return 1;
    }
    if (members_push(ms, copy, size, digest) != 0) {
        free(copy);
        fail(err, errsz, "out of memory");
        return 1;
    }
    return 0;
}

static int tar_walk(const buf_t *tar, member_fn fn, void *ctx,
    char *err, size_t errsz);

static int parse_tar(const buf_t *tar, members_t *ms, char *err, size_t errsz)
{
    return tar_walk(tar, verify_member, ms, err, errsz);
}

static int tar_walk(const buf_t *tar, member_fn fn, void *ctx,
    char *err, size_t errsz)
{
    size_t off = 0;
    char *pending_name = NULL;
    while (off + BLOCK_SIZE <= tar->size) {
        const unsigned char *h = tar->data + off;
        char name[101];
        size_t size = 0;
        size_t data_blocks;
        size_t i;
        unsigned int sum = 0;
        size_t stored = 0;
        int zero = 1;
        for (i = 0; i < BLOCK_SIZE; i++) {
            if (h[i] != 0) {
                zero = 0;
                break;
            }
        }
        if (zero) {
            break;
        }
        for (i = 0; i < BLOCK_SIZE; i++) {
            if (i >= 148 && i < 156) {
                sum += (unsigned int)' ';
            } else {
                sum += h[i];
            }
        }
        if (parse_octal(h + 148, 8, &stored) != 0 || stored != sum) {
            fail(err, errsz, "tar header checksum mismatch");
            free(pending_name);
            return 1;
        }
        memcpy(name, h, 100);
        name[100] = '\0';
        if (parse_octal(h + 124, 12, &size) != 0) {
            fail(err, errsz, "unsupported tar size field");
            free(pending_name);
            return 1;
        }
        data_blocks = (size + BLOCK_SIZE - 1) / BLOCK_SIZE;
        if (off + BLOCK_SIZE + data_blocks * BLOCK_SIZE > tar->size) {
            fail(err, errsz, "truncated tar member");
            free(pending_name);
            return 1;
        }
        if (h[156] == 'L') {
            const unsigned char *content = tar->data + off + BLOCK_SIZE;
            free(pending_name);
            pending_name = dupstr((const char *)content,
                size > NAME_MAX_LEN ? NAME_MAX_LEN : size);
            if (pending_name == NULL) {
                fail(err, errsz, "out of memory");
                return 1;
            }
            pending_name[size > NAME_MAX_LEN ? NAME_MAX_LEN : size] = '\0';
        } else if (h[156] == 'x') {
            const unsigned char *content = tar->data + off + BLOCK_SIZE;
            free(pending_name);
            pending_name = NULL;
            if (parse_pax(content, size, &pending_name, err, errsz) != 0) {
                free(pending_name);
                return 1;
            }
        } else if (h[156] == '0' || h[156] == '\0') {
            const unsigned char *content = tar->data + off + BLOCK_SIZE;
            char *final_name;
            buf_t packed = { NULL, 0, 0 };
            buf_t member = { NULL, 0, 0 };
            int rc;
            if (pending_name != NULL) {
                final_name = pending_name;
                pending_name = NULL;
            } else {
                final_name = dupstr(name, strlen(name));
                if (final_name == NULL) {
                    fail(err, errsz, "out of memory");
                    return 1;
                }
            }
            if (bad_name(final_name)) {
                free(final_name);
                fail(err, errsz, "unsafe member name (path traversal)");
                return 1;
            }
            packed.data = (unsigned char *)content;
            packed.size = size;
            packed.cap = size;
            if (decompress_frame(&packed, &member, MAX_MEMBER_SIZE,
                    err, errsz) != 0) {
                free(final_name);
                buf_free(&member);
                return 1;
            }
            rc = fn(final_name, member.data, member.size, ctx, err, errsz);
            buf_free(&member);
            free(final_name);
            if (rc != 0) {
                return 1;
            }
        } else if (h[156] == '5') {
            free(pending_name);
            pending_name = NULL;
        } else {
            fail(err, errsz, "unsupported tar member type");
            free(pending_name);
            return 1;
        }
        off += BLOCK_SIZE + data_blocks * BLOCK_SIZE;
    }
    free(pending_name);
    return 0;
}

/* ------------------------------------------------------------------ */
/* ANSWER.txt parsing (plain text, see extractor/FORMAT.md section 7) */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char key[32];
    char coffer[256];
    members_t members;
} answer_t;

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int hi = hex_digit(s[i * 2]);
        int lo = hex_digit(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return 1;
        }
        out[i] = (unsigned char)(hi * 16 + lo);
    }
    return 0;
}

static int parse_u64(const char *s, unsigned long long *out)
{
    unsigned long long v = 0;
    if (*s == '\0') {
        return 1;
    }
    while (*s != '\0') {
        if (*s < '0' || *s > '9' || v > ((unsigned long long)-1 - 9) / 10) {
            return 1;
        }
        v = v * 10 + (unsigned long long)(*s - '0');
        s++;
    }
    *out = v;
    return 0;
}

static void trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
            s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = '\0';
    }
    while (s[0] == ' ' || s[0] == '\t') {
        memmove(s, s + 1, n--);
    }
}

static int read_answer(const char *path, answer_t *a, char *err, size_t errsz)
{
    FILE *ff = fopen(path, "r");
    char line[1024];
    size_t current = (size_t)-1;
    size_t i;
    int have_version = 0;
    int have_key = 0;
    int have_coffer = 0;
    if (ff == NULL) {
        fail(err, errsz, "cannot open ANSWER.txt");
        return 1;
    }
    while (fgets(line, sizeof(line), ff) != NULL) {
        char *keyword = line;
        char *value;
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] != '\n' && len == sizeof(line) - 1) {
            fclose(ff);
            fail(err, errsz, "line too long in ANSWER.txt");
            return 1;
        }
        trim(keyword);
        if (keyword[0] == '\0' || keyword[0] == '#') {
            continue;
        }
        value = strchr(keyword, ' ');
        if (value != NULL) {
            *value = '\0';
            value++;
            trim(value);
        }
        if (strcmp(keyword, "vector-version") == 0) {
            unsigned long long v;
            if (value == NULL || parse_u64(value, &v) != 0 || v != 1) {
                fclose(ff);
                fail(err, errsz, "unsupported vector-version");
                return 1;
            }
            have_version = 1;
        } else if (strcmp(keyword, "key") == 0) {
            if (value == NULL || strlen(value) != 64 ||
                    parse_hex(value, a->key, 32) != 0) {
                fclose(ff);
                fail(err, errsz, "invalid key in ANSWER.txt");
                return 1;
            }
            have_key = 1;
        } else if (strcmp(keyword, "coffer") == 0) {
            if (value == NULL || value[0] == '\0' ||
                    strlen(value) >= sizeof(a->coffer) ||
                    strchr(value, '/') != NULL || strchr(value, '\\') != NULL) {
                fclose(ff);
                fail(err, errsz, "invalid coffer name in ANSWER.txt");
                return 1;
            }
            strcpy(a->coffer, value);
            have_coffer = 1;
        } else if (strcmp(keyword, "member") == 0) {
            char *name;
            if (value == NULL || value[0] == '\0' ||
                    strlen(value) > NAME_MAX_LEN) {
                fclose(ff);
                fail(err, errsz, "invalid member name in ANSWER.txt");
                return 1;
            }
            name = dupstr(value, strlen(value));
            if (name == NULL) {
                fclose(ff);
                fail(err, errsz, "out of memory");
                return 1;
            }
            if (members_push(&a->members, name, 0, NULL) != 0) {
                free(name);
                fclose(ff);
                fail(err, errsz, "out of memory");
                return 1;
            }
            current = a->members.n - 1;
        } else if (strcmp(keyword, "size") == 0) {
            unsigned long long v;
            if (current == (size_t)-1 || value == NULL ||
                    parse_u64(value, &v) != 0) {
                fclose(ff);
                fail(err, errsz, "invalid size in ANSWER.txt");
                return 1;
            }
            a->members.items[current].size = (size_t)v;
        } else if (strcmp(keyword, "sha256") == 0) {
            if (current == (size_t)-1 || value == NULL ||
                    parse_hex(value, a->members.items[current].digest, 32) != 0) {
                fclose(ff);
                fail(err, errsz, "invalid sha256 in ANSWER.txt");
                return 1;
            }
        } else {
            fclose(ff);
            fail(err, errsz, "unexpected keyword in ANSWER.txt");
            return 1;
        }
    }
    fclose(ff);
    if (!have_version || !have_key || !have_coffer || a->members.n == 0) {
        fail(err, errsz, "incomplete ANSWER.txt");
        return 1;
    }
    for (i = 0; i < a->members.n; i++) {
        member_t *member = &a->members.items[i];
        if (member->size == 0 && member->digest[0] == 0 &&
                member->digest[1] == 0 && member->digest[2] == 0 &&
                member->digest[3] == 0) {
            fail(err, errsz, "incomplete member in ANSWER.txt");
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Vector set verification                                            */
/* ------------------------------------------------------------------ */

static int join_path(char *out, size_t outsz, const char *dir,
    const char *name)
{
    size_t n = strlen(dir);
    if (n + 1 + strlen(name) + 1 > outsz) {
        return 1;
    }
    memcpy(out, dir, n);
    if (n > 0 && dir[n - 1] != '/' && dir[n - 1] != '\\') {
        out[n++] = '/';
    }
    strcpy(out + n, name);
    return 0;
}

static int verify_set(const char *dir, char *err, size_t errsz)
{
    char path[1024];
    answer_t answer;
    buf_t file = { NULL, 0, 0 };
    buf_t frame = { NULL, 0, 0 };
    buf_t tar = { NULL, 0, 0 };
    members_t decoded;
    size_t i;
    int rc = 1;
    memset(&answer, 0, sizeof(answer));
    memset(&decoded, 0, sizeof(decoded));
    if (join_path(path, sizeof(path), dir, "ANSWER.txt") != 0 ||
            read_answer(path, &answer, err, errsz) != 0) {
        goto out;
    }
    if (join_path(path, sizeof(path), dir, answer.coffer) != 0 ||
            read_file(path, &file, err, errsz) != 0) {
        goto out;
    }
    if (decode_chunks(&file, answer.key, &frame, err, errsz) != 0) {
        goto out;
    }
    if (decompress_frame(&frame, &tar, MAX_TAR_SIZE, err, errsz) != 0) {
        goto out;
    }
    if (tar.size == 0) {
        fail(err, errsz, "empty zstd frame");
        goto out;
    }
    if (parse_tar(&tar, &decoded, err, errsz) != 0) {
        goto out;
    }
    for (i = 0; i < answer.members.n; i++) {
        member_t *want = &answer.members.items[i];
        member_t *got = NULL;
        size_t j;
        for (j = 0; j < decoded.n; j++) {
            if (strcmp(decoded.items[j].name, want->name) == 0) {
                got = &decoded.items[j];
                break;
            }
        }
        if (got == NULL) {
            fail(err, errsz, "missing member");
            goto out;
        }
        if (got->size != want->size) {
            fail(err, errsz, "member size mismatch");
            goto out;
        }
        if (memcmp(got->digest, want->digest, 32) != 0) {
            fail(err, errsz, "member sha256 mismatch");
            goto out;
        }
        got->matched = 1;
    }
    for (i = 0; i < decoded.n; i++) {
        if (decoded.items[i].matched == 0) {
            fail(err, errsz, "unexpected member not in ANSWER.txt");
            goto out;
        }
    }
    printf("set %s: %llu members verified\n", dir,
        (unsigned long long)answer.members.n);
    rc = 0;
out:
    free(file.data);
    free(frame.data);
    free(tar.data);
    members_free(&decoded);
    members_free(&answer.members);
    return rc;
}


/* ------------------------------------------------------------------ */
/* extract COFFER DEST KEY : write the members back to the disk       */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *dest;
    size_t count;
} extract_ctx;

static int make_parents(char *path)
{
    size_t i;
    for (i = 1; path[i] != '\0'; i++) {
        int rc;
        char save;
        if (path[i] != '/' && path[i] != '\\') {
            continue;
        }
        save = path[i];
        path[i] = '\0';
#ifdef _WIN32
        rc = _mkdir(path);
#else
        rc = mkdir(path, 0777);
#endif
        path[i] = save;
        if (rc != 0 && errno != EEXIST) {
            return 1;
        }
    }
    return 0;
}

static int write_member(const char *name, const unsigned char *content,
    size_t size, void *ctx, char *err, size_t errsz)
{
    extract_ctx *ex = (extract_ctx *)ctx;
    char path[2048];
    unsigned char digest[32];
    char hex[65];
    sha256_ctx c;
    size_t n = strlen(ex->dest);
    FILE *ff;
    if (n == 0 || n + 1 + strlen(name) + 1 > sizeof(path)) {
        fail(err, errsz, "destination path too long");
        return 1;
    }
    memcpy(path, ex->dest, n);
    if (ex->dest[n - 1] != '/' && ex->dest[n - 1] != '\\') {
        path[n++] = '/';
    }
    memcpy(path + n, name, strlen(name) + 1);
    if (make_parents(path) != 0) {
        fail(err, errsz, "cannot create the destination directories");
        return 1;
    }
    ff = fopen(path, "rb");
    if (ff != NULL) {
        fclose(ff);
        fail(err, errsz, "refusing to overwrite an existing file");
        return 1;
    }
    ff = fopen(path, "wb");
    if (ff == NULL) {
        fail(err, errsz, "cannot write the file");
        return 1;
    }
    if (size > 0 && fwrite(content, 1, size, ff) != size) {
        fclose(ff);
        remove(path);
        fail(err, errsz, "short write");
        return 1;
    }
    if (fclose(ff) != 0) {
        remove(path);
        fail(err, errsz, "close error");
        return 1;
    }
    sha256_init(&c);
    sha256_update(&c, content, size);
    sha256_final(&c, digest);
    sha256_hex(digest, hex);
    printf("extracted %s (%llu bytes) sha256 %s\n", name,
        (unsigned long long)size, hex);
    ex->count++;
    return 0;
}

static int parse_key_arg(const char *arg, unsigned char key[32],
    char *err, size_t errsz)
{
    if (arg[0] == '@') {
        FILE *ff = fopen(arg + 1, "rb");
        char line[256];
        if (ff == NULL || fgets(line, sizeof(line), ff) == NULL) {
            if (ff != NULL) {
                fclose(ff);
            }
            fail(err, errsz, "cannot read the key file");
            return 1;
        }
        fclose(ff);
        trim(line);
        if (strlen(line) != 64 || parse_hex(line, key, 32) != 0) {
            fail(err, errsz, "invalid key in the key file");
            return 1;
        }
        return 0;
    }
    if (strlen(arg) != 64 || parse_hex(arg, key, 32) != 0) {
        fail(err, errsz, "invalid key (expected 64 hex chars or @keyfile)");
        return 1;
    }
    return 0;
}

static int extract_command(const char *coffer, const char *dest,
    const char *keyarg)
{
    unsigned char key[32];
    char err[256];
    buf_t file = { NULL, 0, 0 };
    buf_t frame = { NULL, 0, 0 };
    buf_t tar = { NULL, 0, 0 };
    extract_ctx ex;
    int rc = 1;
    err[0] = '\0';
    if (parse_key_arg(keyarg, key, err, sizeof(err)) != 0 ||
            read_file(coffer, &file, err, sizeof(err)) != 0 ||
            decode_chunks(&file, key, &frame, err, sizeof(err)) != 0 ||
            decompress_frame(&frame, &tar, MAX_TAR_SIZE, err,
                sizeof(err)) != 0) {
        goto out;
    }
    if (tar.size == 0) {
        fail(err, sizeof(err), "empty zstd frame");
        goto out;
    }
    ex.dest = dest;
    ex.count = 0;
    if (tar_walk(&tar, write_member, &ex, err, sizeof(err)) != 0) {
        goto out;
    }
    printf("extracted %llu member(s) in %s\n",
        (unsigned long long)ex.count, dest);
    rc = 0;
out:
    free(file.data);
    free(frame.data);
    free(tar.data);
    if (rc != 0) {
        fprintf(stderr, "extract failed: %s\n",
            err[0] != '\0' ? err : "unknown error");
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* Self-test                                                          */
/* ------------------------------------------------------------------ */

static int selftest_sha256(void)
{
    struct {
        const char *input;
        size_t len;
        const char *digest;
    } cases[] = {
        { "", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" }
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        unsigned char digest[32];
        char hex[65];
        sha256_ctx c;
        sha256_init(&c);
        sha256_update(&c, (const unsigned char *)cases[i].input, cases[i].len);
        sha256_final(&c, digest);
        sha256_hex(digest, hex);
        if (strcmp(hex, cases[i].digest) != 0) {
            fprintf(stderr, "selftest failed: sha256 vector %llu\n",
                (unsigned long long)i);
            return 1;
        }
    }
    return 0;
}

static int selftest_secretbox(void)
{
    static const unsigned char key[32] = {
        0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4,
        0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
        0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x79, 0xf2,
        0x15, 0x86, 0x9f, 0xc6, 0x09, 0x5d, 0x5c, 0xc1
    };
    static const unsigned char box[] = {
        0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73,
        0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
        0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        0x7b, 0xcf, 0x1d, 0x45, 0x68, 0x12, 0xf1, 0x50,
        0x91, 0xbb, 0xf2, 0x99, 0x55, 0x34, 0x0f, 0x7b,
        0x62, 0xf2, 0x3c, 0xf3, 0xd6, 0x60, 0x5e, 0x0e,
        0x28, 0x14, 0x81, 0x0f, 0xdb, 0xbb
    };
    static const unsigned char message[] = "Attack at dawn";
    buf_t plain = { NULL, 0, 0 };
    unsigned char tampered[sizeof(box)];
    int rc = 1;
    if (secretbox_open(box, sizeof(box), key, &plain) != 0 ||
            plain.size != sizeof(message) - 1 ||
            memcmp(plain.data, message, sizeof(message) - 1) != 0) {
        fprintf(stderr, "selftest failed: secretbox vector\n");
        goto out;
    }
    memcpy(tampered, box, sizeof(box));
    tampered[30] ^= 0x01;
    if (secretbox_open(tampered, sizeof(tampered), key, &plain) == 0) {
        fprintf(stderr, "selftest failed: tampered secretbox opened\n");
        goto out;
    }
    rc = 0;
out:
    buf_free(&plain);
    return rc;
}

static int selftest_zstd(void)
{
    static unsigned char frame[] = {
        0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x08, 0x00, 0x55,
        0x01, 0x00, 0x14, 0x02, 0x73, 0x75, 0x72, 0x76,
        0x69, 0x76, 0x61, 0x6c, 0x20, 0x65, 0x78, 0x74,
        0x72, 0x61, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x7a,
        0x73, 0x74, 0x64, 0x20, 0x73, 0x65, 0x6c, 0x66,
        0x74, 0x65, 0x73, 0x74, 0x20, 0x01, 0x00, 0x21,
        0x13, 0x4a, 0x3d, 0x01
    };
    buf_t out = { NULL, 0, 0 };
    char err[256];
    const char *expected = "survival extractor zstd selftest ";
    size_t i;
    int rc = 1;
    buf_t in = { (unsigned char *)frame, sizeof(frame), sizeof(frame) };
    err[0] = '\0';
    if (decompress_frame(&in, &out, MAX_MEMBER_SIZE, err, sizeof(err)) != 0) {
        fprintf(stderr, "selftest failed: zstd frame (%s)\n", err);
        goto out;
    }
    if (out.size != 33 * 8) {
        fprintf(stderr, "selftest failed: zstd size %llu\n",
            (unsigned long long)out.size);
        goto out;
    }
    for (i = 0; i < 8; i++) {
        if (memcmp(out.data + i * 33, expected, 33) != 0) {
            fprintf(stderr, "selftest failed: zstd content\n");
            goto out;
        }
    }
    rc = 0;
out:
    buf_free(&out);
    return rc;
}

static int list_entries(const char *dir, int (*visit)(const char *, void *),
    void *ctx)
{
#ifdef _WIN32
    intptr_t handle;
    struct _finddata_t entry;
    char pattern[1024];
    if (join_path(pattern, sizeof(pattern), dir, "*") != 0) {
        return 1;
    }
    handle = _findfirst(pattern, &entry);
    if (handle == -1) {
        return 1;
    }
    do {
        char path[1024];
        if (strcmp(entry.name, ".") == 0 || strcmp(entry.name, "..") == 0) {
            continue;
        }
        if (join_path(path, sizeof(path), dir, entry.name) != 0) {
            continue;
        }
        if (visit(path, ctx) != 0) {
            _findclose(handle);
            return 1;
        }
    } while (_findnext(handle, &entry) == 0);
    _findclose(handle);
    return 0;
#else
    DIR *dd = opendir(dir);
    struct dirent *entry;
    if (dd == NULL) {
        return 1;
    }
    while ((entry = readdir(dd)) != NULL) {
        char path[1024];
        if (strcmp(entry->d_name, ".") == 0 ||
                strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (join_path(path, sizeof(path), dir, entry->d_name) != 0) {
            continue;
        }
        if (visit(path, ctx) != 0) {
            closedir(dd);
            return 1;
        }
    }
    closedir(dd);
    return 0;
#endif
}

static int visit_set(const char *path, void *ctx)
{
    char probe[1024];
    FILE *ff;
    int *count = (int *)ctx;
    char err[256];
    if (join_path(probe, sizeof(probe), path, "ANSWER.txt") != 0) {
        return 0;
    }
    ff = fopen(probe, "rb");
    if (ff == NULL) {
        return 0;
    }
    fclose(ff);
    err[0] = '\0';
    if (verify_set(path, err, sizeof(err)) != 0) {
        fprintf(stderr, "vector set %s FAILED: %s\n", path,
            err[0] != '\0' ? err : "unknown error");
        return 1;
    }
    (*count)++;
    return 0;
}

static int selftest_vectors(const char *dir)
{
    int count = 0;
    char probe[1024];
    FILE *ff;
    if (dir == NULL) {
        dir = "vectors";
    }
    if (join_path(probe, sizeof(probe), dir, "ANSWER.txt") != 0) {
        fprintf(stderr, "selftest failed: path too long\n");
        return 1;
    }
    ff = fopen(probe, "rb");
    if (ff != NULL) {
        fclose(ff);
        return visit_set(dir, &count) != 0 || count == 0;
    }
    if (list_entries(dir, visit_set, &count) != 0) {
        if (count > 0) {
            return 1;
        }
        fprintf(stderr, "selftest failed: no vector set found in '%s' "
            "(pass the vectors directory explicitly)\n", dir);
        return 1;
    }
    if (count == 0) {
        fprintf(stderr, "selftest failed: no vector set found in '%s' "
            "(pass the vectors directory explicitly)\n", dir);
        return 1;
    }
    return 0;
}

static int selftest(const char *vectors_dir)
{
    static const unsigned char payload[] = { 0x00, 0xFF, 0x7F, 0x80, 0x01, 0xFE };
    unsigned char back[sizeof(payload)] = { 0 };
    const char *name = "extractor_selftest.tmp";
    long size = 0;
    FILE *ff = NULL;

    if (sizeof(unsigned char) != 1 || sizeof(unsigned long) < 4 ||
            sizeof(void *) < 4) {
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
    if (selftest_sha256() != 0 || selftest_secretbox() != 0 ||
            selftest_zstd() != 0) {
        return 1;
    }
    if (selftest_vectors(vectors_dir) != 0) {
        return 1;
    }
    printf("selftest ok (%s %s, format %s)\n", EXTRACTOR_NAME,
        EXTRACTOR_VERSION, FORMAT_VERSION);
    return 0;
}

static void usage(FILE *out)
{
    fprintf(out, "usage: extractor --selftest [vectors-dir] | --version\n");
    fprintf(out, "       extractor extract COFFER DEST KEY"
        "  (KEY = 64 hex chars, or @keyfile)\n");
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
            return selftest(i + 1 < argc ? argv[i + 1] : NULL);
        }
        if (strcmp(argv[i], "--version") == 0) {
            printf("%s %s (format %s)\n", EXTRACTOR_NAME, EXTRACTOR_VERSION,
                FORMAT_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "extract") == 0) {
            if (i + 3 >= argc) {
                usage(stderr);
                return 2;
            }
            return extract_command(argv[i + 1], argv[i + 2], argv[i + 3]);
        }
        usage(stderr);
        return 2;
    }
    return 2;
}
