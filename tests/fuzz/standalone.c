/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Drives LLVMFuzzerTestOneInput() of fuzz_parsers.c without libFuzzer, so
 * that the parsers are fuzzed where there is only gcc:
 *
 *   make fuzz-gcc FUZZ_RUNS=2000000 FUZZ_SEED=1
 *
 * The same seed gives the same inputs, so what fails once fails again.
 * There is no coverage to steer by; instead the inputs start from the
 * seed files and from the fragments below, which are the words the
 * parsers look for. An input that breaks a parser is left in
 * fuzz-crash-<run>, which `make fuzz`'s binary or this one, given it as
 * the only argument, runs again.
 */

#include <dirent.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX 4096
#define SEEDS 256

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Called by the sanitizers before they end the process. */
void __sanitizer_set_death_callback(void (*callback)(void));

static const char *const words[] = {
        "{", "}", "[", "]", "\"", ":", ",", "null", "true", "false", "0", "-1", "4294967295", "4294967296",
        "18446744073709551615", "18446744073709551616", "1e999", "0.5", "\\u0000", "\\ud83d\\ude00", "\\udc00",
        "\\\"", "\xc3\xa9", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xff", "\n", "\\\n", " ", "\t", "#", "=", "~",
        "{\"parameters\":{\"Id\":\"c1\",\"RuntimePath\":\"/run/user/1\",\"UID\":1,\"Seat\":\"seat0\",\"VTNr\":1}}",
        "{\"error\":\"org.varlink.service.InvalidParameter\",\"parameters\":{\"parameter\":\"Class\"}}",
        "\"error\":", "\"parameters\":", "\"continues\":", "\"Id\":", "\"RuntimePath\":", "\"UID\":", "\"Seat\":",
        "\"VTNr\":", "{\"userName\":\"alice\",", "\"uid\":", "\"umask\":", "\"environment\":[\"A=b\"]",
        "\"perMachine\":[{\"matchHostname\":\"box\",", "\"resourceLimits\":{\"RLIMIT_CORE\":{\"cur\":0,\"max\":null}}",
        "\"capabilityBoundingSet\":[\"CAP_CHOWN\"]", "\"additionalLanguages\":[\"C\",\"C\"]", "\"timeZone\":\"UTC\"",
        "\"defaultArea\":\"work\"", "session optional pam_elogind.so\n", "-session [success=ok default=ignore] ",
        "@include ", "AcceptEnv ", "CAP_SYS_ADMIN", "default-capability-bounding-set=~", "infinity", "1h 30min",
        "1.5G", "50%", "idle", "class=", "area=",
        "\n00required", "\n30requisite", "\n30optional", "\n00sufficient", "\n50x\n02", "\n40",
        "success=1 ", "default=2 ", "default=reset ", "default=die ", "default=done ", "user_unknown=ok ",
};

static uint64_t state;
static uint8_t input[MAX];
static size_t input_len;
static unsigned long run;

/* splitmix64 */
static uint64_t next(void)
{
        uint64_t z = state += UINT64_C(0x9e3779b97f4a7c15);

        z = (z ^ z >> 30) * UINT64_C(0xbf58476d1ce4e5b9);
        z = (z ^ z >> 27) * UINT64_C(0x94d049bb133111eb);
        return z ^ z >> 31;
}

static size_t below(size_t n)
{
        return (size_t) (next() % n);
}

static void keep_input(void)
{
        char name[64];
        FILE *f;

        snprintf(name, sizeof(name), "fuzz-crash-%lu", run);
        f = fopen(name, "wb");
        if (f == NULL)
                return;
        fwrite(input, 1, input_len, f);
        fclose(f);
        fprintf(stderr, "the input is in %s\n", name);
}

/* A broken CHECK() in the harness; returning lets abort() finish. */
static void aborted(int sig)
{
        (void) sig;
        keep_input();
}

static void insert(size_t at, const void *s, size_t n)
{
        if (n > MAX - input_len)
                n = MAX - input_len;
        memmove(input + at + n, input + at, input_len - at);
        memcpy(input + at, s, n);
        input_len += n;
}

/* One change to input[1..]; its first byte picks the parser and is set by the caller. */
static void mutate(void)
{
        uint8_t copy[64];
        size_t at = 1 + below(input_len), n;

        switch (below(6)) {
        case 0:
                if (at < input_len)
                        input[at] ^= (uint8_t) (1u << below(8));
                break;
        case 1:
                if (at < input_len)
                        input[at] = (uint8_t) next();
                break;
        case 2:         /* drop a piece, or everything from here on */
                n = below(4) == 0 ? input_len - at : below(16);
                if (n > input_len - at)
                        n = input_len - at;
                memmove(input + at, input + at + n, input_len - at - n);
                input_len -= n;
                break;
        case 3:         /* a piece again: a key twice, a level deeper */
                n = 1 + below(sizeof(copy));
                if (n > input_len - at)
                        n = input_len - at;
                memcpy(copy, input + at, n);
                insert(1 + below(input_len), copy, n);
                break;
        default: {
                const char *w = words[below(sizeof(words) / sizeof(words[0]))];

                insert(at, w, strlen(w));
        }
        }
}

static size_t read_file(const char *path, uint8_t *buf)
{
        FILE *f = fopen(path, "rb");
        size_t n;

        if (f == NULL)
                return 0;
        n = fread(buf, 1, MAX, f);
        fclose(f);
        return n;
}

static int compare(const struct dirent **a, const struct dirent **b)
{
        return strcmp((*a)->d_name, (*b)->d_name);
}

int main(int argc, char **argv)
{
        static uint8_t seeds[SEEDS][MAX];
        static size_t lens[SEEDS];
        struct dirent **names;
        size_t n_seeds = 0;
        unsigned long runs;
        int n;

        if (argc == 2) {
                input_len = read_file(argv[1], input);
                LLVMFuzzerTestOneInput(input, input_len);
                return 0;
        }
        if (argc != 4) {
                fprintf(stderr, "usage: %s SEED-DIRECTORY RUNS SEED | INPUT-FILE\n", argv[0]);
                return 2;
        }
        runs = strtoul(argv[2], NULL, 10);
        state = strtoull(argv[3], NULL, 10);
        /* Sorted: readdir's order is the filesystem's, and the inputs must not be. */
        n = scandir(argv[1], &names, NULL, compare);
        for (int i = 0; i < n; i++) {
                char path[4096];

                snprintf(path, sizeof(path), "%s/%s", argv[1], names[i]->d_name);
                if (names[i]->d_name[0] != '.' && n_seeds < SEEDS &&
                    (lens[n_seeds] = read_file(path, seeds[n_seeds])) > 0)
                        n_seeds++;
                free(names[i]);
        }
        if (n >= 0)
                free(names);
        if (n_seeds == 0) {
                fprintf(stderr, "%s: no seeds\n", argv[1]);
                return 2;
        }
        __sanitizer_set_death_callback(keep_input);
        signal(SIGABRT, aborted);
        for (run = 0; run < runs; run++) {
                size_t s = below(n_seeds);

                memcpy(input, seeds[s], lens[s]);
                input_len = lens[s];
                for (size_t k = below(12); k > 0; k--)
                        mutate();
                /* A third go to the parsers of files and replies, which share one number. */
                if (below(3) == 0)
                        input[0] = 5;
                else if (below(8) == 0)
                        input[0] = (uint8_t) next();
                LLVMFuzzerTestOneInput(input, input_len);
        }
        printf("ok: %lu inputs from %zu seeds, seed %s\n", runs, n_seeds, argv[3]);
        return 0;
}
