/* SPDX-License-Identifier: Apache-2.0 */

/*
 * libFuzzer harness for every parser in the module that takes a string
 * from outside: a pam.d line's arguments, a capability list, the resource
 * limits another module hands over, the PAM items and XDG_* variables a
 * session is described from, /proc/<pid>/stat, and the OSC escaping of
 * strings the user chose.
 *
 * The first byte picks the parser; the rest is its input. Besides "does
 * not crash under ASan and UBSan", each target checks the promises its
 * header makes — a permyriad is at most 10000, a parse that fails leaves
 * its output alone, an escaped value carries no byte that could end the
 * sequence — and aborts when one is broken, so the fuzzer reports it.
 *
 *   make fuzz FUZZ_SECONDS=60
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "area.h"
#include "caps.h"
#include "context.h"
#include "options.h"
#include "osc.h"
#include "resources.h"
#include "../../tools/migrate.h"
#include "../../tools/pamconf.h"
#include "../../tools/sshconf.h"

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "broken: %s\n", #cond); abort(); } } while (0)

static void ignore3(void *u, const char *a, const char *b)
{
        (void) u;
        (void) a;
        (void) b;
}

static void ignore2(void *u, const char *a)
{
        (void) u;
        (void) a;
}

/* Splits s at NUL bytes into at most max strings. */
static int split(char *s, size_t len, const char **out, int max)
{
        int n = 0;
        size_t i = 0;

        while (i <= len && n < max) {
                out[n++] = s + i;
                i += strlen(s + i) + 1;
        }
        return n;
}

static void fuzz_options(char *s, size_t len)
{
        const char *argv[32];
        int argc = split(s, len, argv, 32);
        struct slpam_options o;

        slpam_options_parse(&o, argc, argv, (UINT64_C(1) << 41) - 1, ignore3, NULL);
        /* Every string the parser kept points into argv. */
        const char *const kept[] = { o.session_class, o.type, o.desktop, o.area, o.inhibit,
                                     o.inhibit_why };
        for (size_t i = 0; i < sizeof(kept) / sizeof(kept[0]); i++)
                CHECK(kept[i] == NULL || (kept[i] >= s && kept[i] <= s + len));
        CHECK(o.capability_bounding_set == SLPAM_CAPS_UNSET || o.capability_bounding_set >> 63 == 0);
}

static void fuzz_caps(char *s, size_t len)
{
        uint64_t all = (UINT64_C(1) << 41) - 1, c = SLPAM_CAPS_UNSET;

        (void) len;
        slpam_caps_parse(s, all, &c, ignore2, NULL);
        CHECK(c == SLPAM_CAPS_UNSET || c >> 63 == 0);
        int n = slpam_cap_from_name(s);
        CHECK(n >= -1 && n <= SLPAM_CAP_LIMIT);
}

static void fuzz_resources(char *s, size_t len)
{
        uint64_t v = 42;
        int r;

        (void) len;
        r = slpam_parse_size(s, &v);
        CHECK(r == 0 || v == 42);
        v = 42;
        r = slpam_parse_sec(s, &v);
        CHECK(r == 0 || v == 42);
        r = slpam_parse_permyriad(s);
        CHECK(r <= 10000);
        v = 42;
        r = slpam_parse_weight(s, s[0] & 1, &v);
        CHECK(r != 0 ? v == 42 : (v <= 10000));

        struct slpam_limits l = { s, s, s, s, s };
        struct slpam_property p[SLPAM_LIMITS_MAX];
        size_t n = slpam_limits_properties(&l, p, ignore3, NULL);
        CHECK(n <= SLPAM_LIMITS_MAX);
        for (size_t i = 0; i < n; i++)
                CHECK(p[i].type == 't' || (p[i].type == 'u' && p[i].value <= UINT32_MAX));
}

static void fuzz_context(char *s, size_t len)
{
        const char *f[8] = { 0 };
        struct slpam_context c;

        split(s, len, f, 8);
        c = (struct slpam_context) {
                .service = f[0], .type = f[1], .session_class = f[2], .seat = f[3],
                .tty = f[4], .display = f[5], .remote_host = f[6], .vtnr = slpam_parse_vtnr(f[7]),
        };
        slpam_context_settle(&c);
        CHECK(c.type != NULL && c.session_class != NULL);
        CHECK(c.vtnr == 0 || c.seat == NULL || *c.seat == '\0' || strcmp(c.seat, "seat0") == 0);
        CHECK(slpam_vtnr_from_stat(s) <= 63);
        (void) slpam_is_localhost(s);
        (void) slpam_area_name_ok(s);

        /* Incomplete: only user becomes user-incomplete, and says so. */
        c = (struct slpam_context) { .type = f[1], .session_class = f[2], .tty = f[4],
                                     .incomplete = len % 2 == 0 };
        slpam_context_settle(&c);
        CHECK(!c.incomplete || slpam_context_incomplete_ignored(&c) ==
                               (strcmp(c.session_class, "user-incomplete") != 0));

        /* What the daemon accepts: a safe desktop has no byte that ends a record line. */
        (void) slpam_session_type_known(f[1]);
        (void) slpam_session_class_known(f[2]);
        if (f[3] != NULL && slpam_desktop_safe(f[3]))
                CHECK(strpbrk(f[3], "\n\r\"'\\") == NULL);

        /* A bus address: a name that fits, NUL-terminated, never with '%'. */
        {
                char out[108];
                bool abstract;

                if (slpam_bus_unix_socket(f[0], out, sizeof(out), &abstract))
                        CHECK(strlen(out) > 0 && strlen(out) < sizeof(out) && strchr(out, '%') == NULL);
        }
}

static void fuzz_osc(char *s, size_t len)
{
        static const uint8_t id[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        const char *f[6] = { 0 };
        struct slpam_osc_identity who;
        char *seq;

        split(s, len, f, 6);
        who = (struct slpam_osc_identity) {
                .user = f[0], .hostname = f[1], .machine_id = f[2], .boot_id = f[3],
                .comm = f[4], .target_user = f[5], .pid = 1, .session_id = f[0],
        };
        seq = slpam_osc_open(id, &who);
        if (seq != NULL) {
                /* ESC ] 3008 ; ... ESC \ : one ESC to open, one to close, none between. */
                size_t n = strlen(seq), escs = 0;

                CHECK(n >= 4 && seq[0] == '\033' && seq[n - 2] == '\033' && seq[n - 1] == '\\');
                for (size_t i = 0; i < n; i++) {
                        unsigned char ch = (unsigned char) seq[i];

                        escs += ch == '\033';
                        CHECK(ch >= 0x20 || ch == '\033');
                        CHECK(ch < 0x7f);
                }
                CHECK(escs == 2);
                free(seq);
        }
}

/*
 * libpam's own line reading and tokenising, as ported for slpam-audit:
 * every logical line it hands out fits the buffer, and every token lies
 * inside it.
 */
static void fuzz_pamconf(const char *data, size_t len)
{
        char buf[PAM_BUF_SIZE];
        int phys = 0, first = 0, split = 0, x, lines = 0;
        FILE *f = fmemopen((void *) data, len, "r");

        if (f == NULL)
                return;
        while ((x = pam_assemble_line(f, buf, sizeof(buf), &phys, &first, &split)) > 0 && lines++ < 10000) {
                char *next = NULL, *t;

                CHECK(x < PAM_BUF_SIZE);
                CHECK(strlen(buf) < sizeof(buf));
                for (t = pam_strtok(buf, &next); t != NULL; t = pam_strtok(NULL, &next))
                        CHECK(t >= buf && t < buf + sizeof(buf));
        }
        fclose(f);
}

/* sshd's line reading, as ported: keyword, arguments, and both matchers. */
static void fuzz_sshconf(char *s, size_t len)
{
        static const char *const names[] = { "XDG_SEAT", "XDG_VTNR", "XDG_SESSION_CLASS" };
        char *str = s, *keyword, **av = NULL;
        int ac = 0;

        (void) len;
        keyword = sshconf_strdelim(&str);
        CHECK(keyword == NULL || (keyword >= s && keyword <= s + len));
        if (str == NULL)
                return;
        if (sshconf_argv_split(str, &ac, &av, 1) != 0)
                return;
        CHECK(ac >= 0 && (ac == 0 || av != NULL));
        for (int i = 0; i < ac; i++) {
                CHECK(av[i] != NULL && strlen(av[i]) <= len);
                for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
                        int m = sshconf_match_pattern_list(names[k], av[i], 0);

                        CHECK(m >= -1 && m <= 1);
                        (void) sshconf_match_pattern(names[k], av[i]);
                }
        }
        sshconf_argv_free(av, ac);
}

/*
 * slpam-audit --migrate on each line: a rewrite changes the module's
 * basename and nothing else (one byte shorter, the same before it), and a
 * rewritten line is not rewritten again.
 */
static void fuzz_migrate(const char *data, size_t len)
{
        char *copy = malloc(len + 1), *line, *save = NULL;

        if (copy == NULL)
                return;
        memcpy(copy, data, len);
        copy[len] = '\0';
        for (line = strtok_r(copy, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
                char *out = NULL, *again = NULL;
                int r = slpam_migrate_line(line, &out);
                size_t n = strlen(line);
                bool ok = false;

                CHECK(r >= -2 && r <= 1);
                if (r != 1) {
                        CHECK(out == NULL);
                        continue;
                }
                CHECK(strlen(out) == n - 1);
                /* line = before + old basename + after, out = before + pam_slinit.so + after. */
                for (size_t k = 0; !ok && k + 14 <= n; k++)
                        ok = (strncmp(line + k, "pam_elogind.so", 14) == 0 ||
                              strncmp(line + k, "pam_systemd.so", 14) == 0) &&
                             memcmp(out, line, k) == 0 && strncmp(out + k, "pam_slinit.so", 13) == 0 &&
                             strcmp(out + k + 13, line + k + 14) == 0;
                CHECK(ok);
                CHECK(slpam_migrate_line(out, &again) == 0);
                free(out);
        }
        free(copy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
        char *s;

        if (size < 1 || size > 4096)
                return 0;
        s = malloc(size);
        if (s == NULL)
                return 0;
        memcpy(s, data + 1, size - 1);
        s[size - 1] = '\0';
        switch (data[0] % 7) {
        case 0:
                fuzz_options(s, size - 1);
                break;
        case 1:
                fuzz_caps(s, size - 1);
                break;
        case 2:
                fuzz_resources(s, size - 1);
                break;
        case 3:
                fuzz_context(s, size - 1);
                break;
        case 4:
                fuzz_osc(s, size - 1);
                break;
        case 5:
                /* Raw bytes, NULs and all: a pam.d file is not a C string. */
                fuzz_pamconf((const char *) data + 1, size - 1);
                fuzz_migrate((const char *) data + 1, size - 1);
                break;
        default:
                fuzz_sshconf(s, size - 1);
                break;
        }
        free(s);
        return 0;
}
