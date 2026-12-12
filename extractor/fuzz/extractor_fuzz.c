/* Fuzzing harness for the survival extractor (D6, discipline 4).
 *
 * It includes extractor.c directly (no API change in the shipped code) and
 * exercises three targets, selected at compile time with -DFUZZ_MODE=n:
 *
 *   FUZZ_MODE=0  container : decode_chunks + decompress_frame (META framing,
 *                          chunk headers, SecretBox MAC, zstd container layer)
 *   FUZZ_MODE=1  tar       : tar_walk + write_member (PAX records, typeflags,
 *                          name checks, path building, file writing) fed with
 *                          arbitrary tar layers; tar header checksums are
 *                          repaired by the standalone fuzzer so the deep
 *                          parsing code is actually reached
 *   FUZZ_MODE=2  pax       : parse_pax alone with arbitrary record streams
 *
 * Two front-ends share the same LLVMFuzzerTestOneInput:
 *
 *   clang -DFUZZ_MODE=1 -fsanitize=fuzzer,address,undefined ... -> libFuzzer
 *   (coverage-guided, the tool of choice for the long campaign)
 *
 *   gcc   -DFUZZ_MODE=1 -fsanitize=address,undefined ...        -> standalone
 *   (built-in mutation engine, for hosts without clang; used by run.sh)
 *
 * A crash writes the offending input to extractor_fuzz_crash_mode<N>.bin in
 * the current directory and exits with code 84.
 *
 * Everything here is test tooling; it is never shipped on the survival key.
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#define main disabled_main

#pragma GCC diagnostic ignored "-Wunused-function"
#include "../extractor.c"

#undef main

#include <time.h>

#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#endif

#define FUZZ_MAX_INPUT (1024u * 1024u)

/* The public test key of the golden vector set (pycoffer/vectors.py). */
static const unsigned char fuzz_key[32] = {
    0xe1, 0xe0, 0x6c, 0x10, 0x92, 0x56, 0x40, 0x03,
    0x7b, 0x3b, 0x0f, 0xb8, 0xe0, 0x07, 0x38, 0xf2,
    0x9d, 0x2b, 0x6d, 0xd7, 0xeb, 0x3f, 0x27, 0xbb,
    0x2c, 0x45, 0x28, 0x71, 0xcd, 0xac, 0xc7, 0x23
};

static char fuzz_dest[64] = "";
static unsigned char fuzz_work[FUZZ_MAX_INPUT];

static void ensure_dest(void)
{
#ifdef _WIN32
    if (fuzz_dest[0] == '\0') {
        strcpy(fuzz_dest, "extractor_fuzz_dest");
        _mkdir(fuzz_dest);
    }
#else
    if (fuzz_dest[0] == '\0') {
        strcpy(fuzz_dest, "/tmp/extractor_fuzz_dest");
        mkdir(fuzz_dest, 0777);
    }
#endif
}

static int run_one(const unsigned char *data, size_t size)
{
    char err[256];
    if (size > FUZZ_MAX_INPUT) {
        size = FUZZ_MAX_INPUT;
    }
    memcpy(fuzz_work, data, size);
    err[0] = '\0';
#if FUZZ_MODE == 0
    {
        buf_t file = { fuzz_work, size, size };
        buf_t frame = { NULL, 0, 0 };
        buf_t tar = { NULL, 0, 0 };
        if (decode_chunks(&file, fuzz_key, &frame, err, sizeof(err)) == 0) {
            if (decompress_frame(&frame, &tar, MAX_TAR_SIZE,
                    err, sizeof(err)) == 0) {
                buf_free(&tar);
            }
        }
        buf_free(&frame);
    }
#elif FUZZ_MODE == 1
    {
        buf_t tar = { fuzz_work, size, size };
        extract_ctx ex;
        ensure_dest();
        ex.dest = fuzz_dest;
        ex.count = 0;
        (void)tar_walk(&tar, write_member, &ex, err, sizeof(err));
    }
#else
    {
        char *name = NULL;
        if (parse_pax(fuzz_work, size, &name, err, sizeof(err)) == 0) {
            free(name);
        } else {
            free(name);
        }
    }
#endif
    return 0;
}

/* ---------------- libFuzzer front-end ---------------- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    run_one(data, size);
    return 0;
}

/* ---------------- standalone front-end ---------------- */

#ifndef _WIN32

#define FUZZ_N_OPS 7

static volatile sig_atomic_t fuzz_stop = 0;
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static int crash_fd = -1;

static uint64_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static size_t rnd_below(size_t n)
{
    return n == 0 ? 0 : (size_t)(rnd() % (uint64_t)n);
}

static void on_stop(int sig)
{
    (void)sig;
    fuzz_stop = 1;
}

static void on_crash(int sig)
{
    (void)sig;
    if (crash_fd >= 0) {
        (void)lseek(crash_fd, 0, SEEK_SET);
        (void)write(crash_fd, fuzz_work, FUZZ_MAX_INPUT);
    }
    _exit(84);
}

static void install_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_crash;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

/* Interesting little-endian words: sizes, counters, flags, sentinels. */
static const uint32_t interesting[] = {
    0u, 1u, 0x1fu, 0xffu, 0x1ffu, 0x200u, 512u, 1024u,
    65504u, 65535u, 0x7fffffffu, 0xffffffffu,
    26u, 32u, 512u, 33554432u
};

static size_t mutate(unsigned char *dst, size_t dsize,
    unsigned char **seeds, size_t *slens, size_t nseeds)
{
    size_t len;
    size_t nops;
    size_t i;
    size_t s = rnd_below(nseeds);
    len = slens[s] < dsize ? slens[s] : dsize;
    memcpy(dst, seeds[s], len);
    if (rnd() % 10 == 0) {
        len = rnd_below(dsize);
    }
    nops = 1 + rnd_below(8);
    for (i = 0; i < nops && len > 0; i++) {
        size_t off = rnd_below(len);
        switch (rnd() % FUZZ_N_OPS) {
        case 0:
            dst[off] ^= (unsigned char)(1u << rnd_below(8));
            break;
        case 1:
            dst[off] = (unsigned char)rnd();
            break;
        case 2: {
            uint32_t v = interesting[rnd_below(
                sizeof(interesting) / sizeof(interesting[0]))];
            size_t k;
            for (k = 0; k < 4 && off + k < len; k++) {
                dst[off + k] = (unsigned char)(v >> (k * 8));
            }
            break;
        }
        case 3:
            len = 1 + rnd_below(len);
            break;
        case 4: {
            size_t n = 1 + rnd_below(64);
            size_t k;
            for (k = 0; k < n; k++) {
                dst[off + k] = (unsigned char)rnd();
            }
            break;
        }
        case 5: {
            size_t t = rnd_below(nseeds);
            size_t toff = slens[t] > 0 ? rnd_below(slens[t]) : 0;
            size_t n = 1 + rnd_below(256);
            size_t k;
            for (k = 0; k < n && toff + k < slens[t] && off + k < dsize; k++) {
                dst[off + k] = seeds[t][toff + k];
            }
            if (off + n > len && off + n <= dsize) {
                len = off + n;
            }
            break;
        }
        default:
            if (len + 1 <= dsize) {
                dst[len++] = (unsigned char)rnd();
            }
            break;
        }
    }
    if (len > dsize) {
        len = dsize;
    }
    return len;
}

/* Make tar headers valid again so mutated streams reach the deep parsing
 * code (typeflags, PAX records, name checks) instead of dying on the first
 * checksum. A quarter of the blocks are left untouched on purpose. */
static void repair_tar(unsigned char *b, size_t len)
{
    size_t off;
    for (off = 0; off + BLOCK_SIZE <= len && off + BLOCK_SIZE <= FUZZ_MAX_INPUT;
            off += BLOCK_SIZE) {
        unsigned char *h = b + off;
        unsigned int sum = 0;
        size_t i;
        if (rnd() % 4 == 0) {
            continue;
        }
        for (i = 0; i < BLOCK_SIZE; i++) {
            sum += (i >= 148 && i < 156) ? (unsigned int)' ' : h[i];
        }
        h[148] = (unsigned char)('0' + ((sum >> 18) & 7));
        h[149] = (unsigned char)('0' + ((sum >> 15) & 7));
        h[150] = (unsigned char)('0' + ((sum >> 12) & 7));
        h[151] = (unsigned char)('0' + ((sum >> 9) & 7));
        h[152] = (unsigned char)('0' + ((sum >> 6) & 7));
        h[153] = (unsigned char)('0' + ((sum >> 3) & 7));
        h[154] = (unsigned char)('0' + (sum & 7));
        h[155] = 0;
    }
}

static int load_corpus(const char *dir, unsigned char ***out_data,
    size_t **out_lens, size_t *out_n)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    unsigned char **data = NULL;
    size_t *lens = NULL;
    size_t n = 0;
    size_t cap = 0;
    char path[1024];
    if (d == NULL) {
        return 1;
    }
    while ((e = readdir(d)) != NULL) {
        buf_t b = { NULL, 0, 0 };
        FILE *ff;
        if (e->d_name[0] == '.') {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name)
                >= (int)sizeof(path)) {
            continue;
        }
        ff = fopen(path, "rb");
        if (ff == NULL) {
            continue;
        }
        if (read_file(path, &b, path, sizeof(path)) != 0) {
            fclose(ff);
            buf_free(&b);
            continue;
        }
        fclose(ff);
        if (b.size == 0 || b.size > FUZZ_MAX_INPUT || n == 512) {
            buf_free(&b);
            continue;
        }
        if (n == cap) {
            size_t ncap = cap == 0 ? 16 : cap * 2;
            unsigned char **nd;
            size_t *nl;
            nd = (unsigned char **)realloc(data, ncap * sizeof(*nd));
            nl = (size_t *)realloc(lens, ncap * sizeof(*nl));
            if (nd == NULL || nl == NULL) {
                free(nd);
                free(nl);
                buf_free(&b);
                continue;
            }
            data = nd;
            lens = nl;
            cap = ncap;
        }
        data[n] = b.data;
        lens[n] = b.size;
        n++;
    }
    closedir(d);
    *out_data = data;
    *out_lens = lens;
    *out_n = n;
    return 0;
}

int main(int argc, char **argv)
{
    unsigned long long count = 0;
    time_t start;
    long seconds;
    unsigned char **seeds = NULL;
    size_t *slens = NULL;
    size_t nseeds = 0;
    char crashname[64];
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: extractor_fuzz CORPUS_DIR [SECONDS]\n");
        return 2;
    }
    seconds = argc == 3 ? atol(argv[2]) : 30;
    if (load_corpus(argv[1], &seeds, &slens, &nseeds) != 0 || nseeds == 0) {
        fprintf(stderr, "cannot load corpus %s\n", argv[1]);
        return 2;
    }
    rng_state ^= (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    if (rng_state == 0) {
        rng_state = 1;
    }
    snprintf(crashname, sizeof(crashname),
        "extractor_fuzz_crash_mode%d.bin", FUZZ_MODE);
    crash_fd = open(crashname, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    install_handlers();
    start = time(NULL);
    while (fuzz_stop == 0 && (seconds <= 0 ||
            difftime(time(NULL), start) < (double)seconds)) {
        size_t len = mutate(fuzz_work, FUZZ_MAX_INPUT, seeds, slens, nseeds);
#if FUZZ_MODE == 1
        repair_tar(fuzz_work, len);
#endif
        run_one(fuzz_work, len);
        count++;
        if (count % 50000 == 0) {
            fprintf(stderr, "mode %d: %llu execs, %lld exec/s\n",
                FUZZ_MODE, count,
                (long long)(count / (difftime(time(NULL), start) + 1.0)));
        }
    }
    {
        size_t i;
        for (i = 0; i < nseeds; i++) {
            free(seeds[i]);
        }
    }
    free(seeds);
    free(slens);
    fprintf(stderr, "mode %d done: %llu execs\n", FUZZ_MODE, count);
    return 0;
}

#endif /* !_WIN32 */
