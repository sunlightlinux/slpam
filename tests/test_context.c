/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include "area.h"
#include "caps.h"
#include "context.h"
#include "../tools/migrate.h"
#include "userrecord.h"
#include "caps.h"
#include "options.h"
#include "osc.h"
#include "resources.h"

static int failures;

#define SLPAM_TEST_N(a) (sizeof(a) / sizeof((a)[0]))

static const char *show(const char *s)
{
        return s != NULL ? s : "(null)";
}

static void expect_str(const char *name, const char *field, const char *got, const char *want)
{
        if ((got == NULL) != (want == NULL) || (got != NULL && strcmp(got, want) != 0)) {
                printf("FAIL %s: %s = %s, want %s\n", name, field, show(got), show(want));
                failures++;
        }
}

struct tcase {
        const char *name;
        struct slpam_context in;
        const char *type, *session_class, *tty, *display;
        unsigned vtnr;
        int remote;
};

static void expect_seq(const char *name, char *got, const char *want)
{
        if (got == NULL || strcmp(got, want) != 0) {
                printf("FAIL %s:\n  got  ", name);
                for (const char *p = got != NULL ? got : "(null)"; *p != '\0'; p++)
                        printf(*p == '\033' ? "<ESC>" : "%c", *p);
                printf("\n");
                failures++;
        }
        free(got);
}

static void expect_int(const char *name, long got, long want)
{
        if (got != want) {
                printf("FAIL %s: %ld, want %ld\n", name, got, want);
                failures++;
        }
}

struct warned {
        int n;
        char last[128];
};

static void count_warning(void *userdata, const char *arg, const char *why)
{
        struct warned *w = userdata;

        w->n++;
        snprintf(w->last, sizeof(w->last), "%s: %s", why, arg);
}

static void test_options(void)
{
        static const char *const bools_yes[] = { "1", "yes", "Y", "TRUE", "t", "On" };
        static const char *const bools_no[] = { "0", "no", "N", "false", "F", "OFF" };
        static const char *const bools_bad[] = { "", "2", "yess", "enable", " yes" };

        for (size_t i = 0; i < sizeof(bools_yes) / sizeof(bools_yes[0]); i++)
                expect_int(bools_yes[i], slpam_parse_bool(bools_yes[i]), 1);
        for (size_t i = 0; i < sizeof(bools_no) / sizeof(bools_no[0]); i++)
                expect_int(bools_no[i], slpam_parse_bool(bools_no[i]), 0);
        for (size_t i = 0; i < sizeof(bools_bad) / sizeof(bools_bad[0]); i++)
                expect_int(bools_bad[i], slpam_parse_bool(bools_bad[i]), -1);
        expect_int("parse_bool(NULL)", slpam_parse_bool(NULL), -1);

        {
                const char *argv[] = { "class=greeter", "type=wayland", "desktop=GNOME", "area=work",
                                       "inhibit=sleep", "inhibit-why=backup", "debug" };
                struct slpam_options o = { 0 };
                struct warned w = { 0 };

                slpam_options_parse(&o, 7, argv, 0, count_warning, &w);
                expect_str("options", "class", o.session_class, "greeter");
                expect_str("options", "type", o.type, "wayland");
                expect_str("options", "desktop", o.desktop, "GNOME");
                expect_str("options", "area", o.area, "work");
                expect_str("options", "inhibit", o.inhibit, "sleep");
                expect_str("options", "inhibit-why", o.inhibit_why, "backup");
                expect_int("options debug", o.debug, 1);
                expect_int("options warnings", w.n, 0);
        }
        {
                /* A prefix is not the option, and an unknown one does not stop the rest. */
                const char *argv[] = { "classy=x", "class", "inhibitx=y", "bogus", "debug=maybe",
                                       "type=tty", NULL };
                struct slpam_options o = { 0 };
                struct warned w = { 0 };

                slpam_options_parse(&o, 7, argv, 0, count_warning, &w);
                expect_str("options unknown", "class", o.session_class, NULL);
                expect_str("options unknown", "inhibit", o.inhibit, NULL);
                expect_str("options unknown", "type", o.type, "tty");
                expect_int("options unknown debug", o.debug, 0);
                expect_int("options unknown warnings", w.n, 5);
                expect_str("options unknown", "last warning", w.last, "cannot parse: debug=maybe");
        }
        {
                /* An area that cannot be one is no answer; an empty one is. */
                const char *argv[] = { "area=work", "area=../etc", "area=.." };
                const char *empty[] = { "area=work", "area=" };
                struct slpam_options o = { 0 };
                struct warned w = { 0 };

                slpam_options_parse(&o, 3, argv, 0, count_warning, &w);
                expect_str("options bad area", "area", o.area, "work");
                expect_int("options bad area warnings", w.n, 2);
                slpam_options_parse(&o, 1, argv + 1, 0, NULL, NULL);
                expect_str("options bad area alone", "area", o.area, NULL);
                slpam_options_parse(&o, 2, empty, 0, count_warning, &w);
                expect_str("options empty area", "area", o.area, "");
                expect_int("options empty area warnings", w.n, 2);
        }
        {
                /* Later wins; debug=no turns off an earlier debug; empty is a value. */
                const char *argv[] = { "debug", "class=user", "debug=no", "class=", "desktop=a",
                                       "desktop=b" };
                struct slpam_options o = { 0 };

                slpam_options_parse(&o, 6, argv, 0, NULL, NULL);
                expect_int("options later debug", o.debug, 0);
                expect_str("options later", "class", o.session_class, "");
                expect_str("options later", "desktop", o.desktop, "b");
        }
}

static void count_cap_warning(void *userdata, const char *word)
{
        struct warned *w = userdata;

        w->n++;
        snprintf(w->last, sizeof(w->last), "%s", word);
}

static void expect_mask(const char *name, uint64_t got, uint64_t want)
{
        if (got != want) {
                printf("FAIL %s: %#llx, want %#llx\n", name, (unsigned long long) got,
                       (unsigned long long) want);
                failures++;
        }
}

#define BIT(n) (UINT64_C(1) << (n))

static void test_caps(void)
{
        const uint64_t all = (UINT64_C(1) << 41) - 1;

        /* Every capability this kernel has a bit for in the bounding set, set or not, and no other. */
        for (int i = 0; i < 64; i++)
                expect_int("caps all", slpam_caps_all() >> i & 1, prctl(PR_CAPBSET_READ, (unsigned long) i, 0, 0, 0) >= 0);

        expect_int("cap CAP_CHOWN", slpam_cap_from_name("CAP_CHOWN"), 0);
        expect_int("cap cap_wake_alarm", slpam_cap_from_name("cap_wake_alarm"), 35);
        expect_int("cap Cap_Checkpoint_Restore", slpam_cap_from_name("Cap_Checkpoint_Restore"), 40);
        expect_int("cap 62", slpam_cap_from_name("62"), 62);
        expect_int("cap 63", slpam_cap_from_name("63"), -1);
        expect_int("cap 99999999999999999999", slpam_cap_from_name("99999999999999999999"), -1);
        expect_int("cap WAKE_ALARM", slpam_cap_from_name("WAKE_ALARM"), -1);
        expect_int("cap -1", slpam_cap_from_name("-1"), -1);
        expect_int("cap 010", slpam_cap_from_name("010"), -1);
        expect_int("cap 0", slpam_cap_from_name("0"), 0);
        expect_int("cap 0x15", slpam_cap_from_name("0x15"), -1);
        expect_int("cap empty", slpam_cap_from_name(""), -1);
        expect_str("cap name 35", "name", slpam_cap_to_name(35), "CAP_WAKE_ALARM");
        expect_str("cap name 41", "name", slpam_cap_to_name(41), NULL);
        for (int i = 0; i <= 40; i++)
                expect_int(slpam_cap_to_name(i), slpam_cap_from_name(slpam_cap_to_name(i)), i);

        {
                uint64_t c = SLPAM_CAPS_UNSET;
                struct warned w = { 0 };

                slpam_caps_parse("CAP_WAKE_ALARM,CAP_BLOCK_SUSPEND", all, &c, count_cap_warning, &w);
                expect_mask("caps add", c, BIT(35) | BIT(36));
                expect_int("caps add warnings", w.n, 0);
                /* A later argument works on the earlier result. */
                slpam_caps_parse("~CAP_WAKE_ALARM", all, &c, count_cap_warning, &w);
                expect_mask("caps then subtract", c, BIT(36));
        }
        {
                uint64_t c = SLPAM_CAPS_UNSET;

                slpam_caps_parse("~CAP_SYS_ADMIN,cap_sys_module", all, &c, NULL, NULL);
                expect_mask("caps subtract from all", c, all & ~BIT(21) & ~BIT(16));
        }
        {
                uint64_t c = SLPAM_CAPS_UNSET;
                struct warned w = { 0 };

                /* Nothing known: still unset, which is not the empty set. */
                slpam_caps_parse("CAP_NOPE,,~x,", all, &c, count_cap_warning, &w);
                expect_mask("caps unknown", c, SLPAM_CAPS_UNSET);
                expect_int("caps unknown warnings", w.n, 2);
                expect_str("caps unknown", "last warning", w.last, "~x");
                slpam_caps_parse("", all, &c, count_cap_warning, &w);
                slpam_caps_parse("~", all, &c, count_cap_warning, &w);
                expect_mask("caps empty", c, SLPAM_CAPS_UNSET);
        }
        {
                uint64_t c = SLPAM_CAPS_UNSET;
                struct warned w = { 0 };
                char longword[200];

                memset(longword, 'A', sizeof(longword) - 1);
                longword[sizeof(longword) - 1] = '\0';
                slpam_caps_parse(longword, all, &c, count_cap_warning, &w);
                expect_int("caps long word warned", w.n, 1);
                expect_mask("caps long word", c, SLPAM_CAPS_UNSET);
                /* At the size of the buffer it is copied to, and around it. */
                for (size_t n = 62; n <= 66; n++) {
                        longword[n] = '\0';
                        w.n = 0;
                        slpam_caps_parse(longword, all, &c, count_cap_warning, &w);
                        expect_int("caps long word warned", w.n, 1);
                        expect_int("caps long word cut", (long) strlen(w.last), n < 64 ? (long) n : 63);
                        longword[n] = 'A';
                }
        }
        {
                const char *argv[] = { "default-capability-ambient-set=CAP_WAKE_ALARM",
                                       "default-capability-bounding-set=~CAP_SYS_ADMIN,CAP_FOO",
                                       "default-capability-ambient-set=CAP_BPF" };
                struct slpam_options o;
                struct warned w = { 0 };

                slpam_options_parse(&o, 3, argv, all, count_warning, &w);
                expect_mask("options ambient", o.capability_ambient_set, BIT(35) | BIT(39));
                expect_mask("options bounding", o.capability_bounding_set, all & ~BIT(21));
                expect_int("options caps warnings", w.n, 1);
                expect_str("options caps", "warning", w.last, "unknown capability: CAP_FOO");
        }
        {
                struct slpam_options o;

                slpam_options_parse(&o, 0, NULL, all, NULL, NULL);
                expect_mask("options no caps ambient", o.capability_ambient_set, SLPAM_CAPS_UNSET);
                expect_mask("options no caps bounding", o.capability_bounding_set, SLPAM_CAPS_UNSET);
        }

        static const struct { unsigned uid; int regular; } uids[] = {
                { 0, 0 }, { 1, 0 }, { 999, 0 }, { 1000, 1 }, { 60000, 1 }, { 60577, 1 },
                { 60578, 0 }, { 60705, 0 }, { 60706, 1 }, { 61184, 0 }, { 65519, 0 },
                { 65520, 1 }, { 65534, 0 }, { 65535, 0 }, { 65536, 1 }, { 0x80000, 0 },
                { 0x6FFFFFFF, 0 }, { 0x70000000, 1 }, { 0x7FFE0000, 0 }, { 0x7FFEFFFF, 0 },
                { 0x7FFF0000, 1 }, { 0x80000000u, 0 }, { 0xFFFFFFFFu, 0 },
        };
        for (size_t i = 0; i < sizeof(uids) / sizeof(uids[0]); i++)
                if (slpam_uid_is_regular((uid_t) uids[i].uid) != (uids[i].regular != 0)) {
                        printf("FAIL uid_is_regular(%u), want %d\n", uids[i].uid, uids[i].regular);
                        failures++;
                }
}

static void count_limit_warning(void *userdata, const char *key, const char *value)
{
        struct warned *w = userdata;

        w->n++;
        snprintf(w->last, sizeof(w->last), "%s=%s", key, value);
}

/*
 * The kernel's side of src/caps.c, for sets no test process has: the rules
 * of capabilities(7), PR_CAPBSET_* and PR_CAP_AMBIENT for one process.
 */
static struct {
        bool on, no_capset;             /* a security module or a filter that refuses capset() */
        uint64_t bounding, effective, permitted, inheritable, ambient;
} kernel;

#define SETPCAP 8

int prctl(int op, ...)
{
        unsigned long a[4];
        va_list ap;

        va_start(ap, op);
        for (int i = 0; i < 4; i++)
                a[i] = va_arg(ap, unsigned long);
        va_end(ap);
        if (kernel.on && (op == PR_CAPBSET_READ || op == PR_CAPBSET_DROP || op == PR_CAP_AMBIENT)) {
                unsigned long c = op == PR_CAP_AMBIENT ? a[1] : a[0];

                if (c > 63 || !(slpam_caps_all() & BIT(c))) {
                        errno = EINVAL;
                        return -1;
                }
                if (op == PR_CAPBSET_READ)
                        return (kernel.bounding & BIT(c)) != 0;
                if (op == PR_CAP_AMBIENT && a[0] == PR_CAP_AMBIENT_IS_SET)
                        return (kernel.ambient & BIT(c)) != 0;
                if (op == PR_CAPBSET_DROP ? !(kernel.effective & BIT(SETPCAP))
                                          : a[0] == PR_CAP_AMBIENT_RAISE &&
                                            !(kernel.permitted & kernel.inheritable & BIT(c))) {
                        errno = EPERM;
                        return -1;
                }
                if (op == PR_CAPBSET_DROP)
                        kernel.bounding &= ~BIT(c);
                else if (a[0] == PR_CAP_AMBIENT_RAISE)
                        kernel.ambient |= BIT(c);
                else
                        kernel.ambient &= ~BIT(c);
                return 0;
        }
        return ((int (*)(int, ...)) dlsym(RTLD_NEXT, "prctl"))(op, a[0], a[1], a[2], a[3]);
}

long syscall(long nr, ...)
{
        long a[6];
        va_list ap;

        va_start(ap, nr);
        for (int i = 0; i < 6; i++)
                a[i] = va_arg(ap, long);
        va_end(ap);
        if (kernel.on && nr == SYS_capget) {
                uint32_t *d = (uint32_t *) a[1];

                for (int i = 0; i < 2; i++) {
                        d[3 * i] = (uint32_t) (kernel.effective >> 32 * i);
                        d[3 * i + 1] = (uint32_t) (kernel.permitted >> 32 * i);
                        d[3 * i + 2] = (uint32_t) (kernel.inheritable >> 32 * i);
                }
                return 0;
        }
        if (kernel.on && nr == SYS_capset) {
                const uint32_t *d = (const uint32_t *) a[1];
                uint64_t effective = d[0] | (uint64_t) d[3] << 32, permitted = d[1] | (uint64_t) d[4] << 32;
                uint64_t inheritable = d[2] | (uint64_t) d[5] << 32;

                if (kernel.no_capset || (permitted & ~kernel.permitted) != 0 || (effective & ~permitted) != 0 ||
                    (inheritable & ~(kernel.inheritable | kernel.bounding)) != 0 ||
                    (!(kernel.effective & BIT(SETPCAP)) &&
                     (inheritable & ~(kernel.inheritable | kernel.permitted)) != 0)) {
                        errno = EPERM;
                        return -1;
                }
                kernel.effective = effective;
                kernel.permitted = permitted;
                kernel.inheritable = inheritable;
                kernel.ambient &= permitted & inheritable;
                return 0;
        }
        return ((long (*)(long, ...)) dlsym(RTLD_NEXT, "syscall"))(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

static void test_caps_applied(void)
{
        const uint64_t all = slpam_caps_all(), last = all ^ all >> 1;
        const uint64_t setpcap = BIT(SETPCAP);

        kernel.on = true;

        /* The last capability the kernel knows is dropped, raised and lowered as any other. */
        kernel.bounding = kernel.effective = kernel.permitted = all;
        kernel.inheritable = kernel.ambient = 0;
        expect_int("caps ambient", slpam_caps_apply_ambient(last | BIT(5)), 0);
        expect_mask("caps ambient", kernel.ambient, last | BIT(5));
        expect_mask("caps ambient read", slpam_caps_ambient(), last | BIT(5));
        expect_int("caps ambient lowered", slpam_caps_apply_ambient(BIT(5)), 0);
        expect_mask("caps ambient lowered", kernel.ambient, BIT(5));
        kernel.inheritable |= last;
        expect_int("caps drop", slpam_caps_drop_bounding(all & ~(last | BIT(5))), 0);
        expect_mask("caps drop", kernel.bounding, all & ~(last | BIT(5)));
        expect_mask("caps drop, inheritable", kernel.inheritable, 0);
        expect_mask("caps drop, ambient", kernel.ambient, 0);
        expect_mask("caps drop, permitted", kernel.permitted, all);
        expect_mask("caps drop, effective", kernel.effective, all);

        /* What is not in the bounding set is left out, and does not cost the rest. */
        kernel.effective = kernel.permitted = all & ~setpcap;
        kernel.bounding = all & ~BIT(3);
        expect_int("caps ambient, one not in the bounding set", slpam_caps_apply_ambient(BIT(3) | BIT(5)), 0);
        expect_mask("caps ambient, one not in the bounding set", kernel.ambient, BIT(5));

        /* CAP_SETPCAP that is only permitted is borrowed, and given back. */
        kernel.bounding = kernel.permitted = all;
        kernel.effective = BIT(5);
        expect_int("caps drop, borrowed", slpam_caps_drop_bounding(all & ~BIT(3)), 0);
        expect_mask("caps drop, borrowed", kernel.bounding, all & ~BIT(3));
        expect_mask("caps drop, borrowed, effective", kernel.effective, BIT(5));

        /* Not permitted either: a refusal is told, but not for what was not there. */
        kernel.effective = kernel.permitted = BIT(5);
        expect_int("caps drop, gone already", slpam_caps_drop_bounding(all & ~BIT(3)), 0);
        expect_int("caps drop, refused", slpam_caps_drop_bounding(all & ~BIT(4)), -EPERM);
        expect_mask("caps drop, refused", kernel.bounding, all & ~BIT(3));

        /* Out of the bounding set, but still inheritable. */
        kernel.effective = kernel.permitted = kernel.bounding = kernel.inheritable = all;
        kernel.no_capset = true;
        expect_int("caps drop, inheritable refused", slpam_caps_drop_bounding(all & ~BIT(3)), -EPERM);
        expect_mask("caps drop, inheritable refused", kernel.bounding, all & ~BIT(3));

        kernel.on = false;
}

static void test_resources(void)
{
        static const struct { const char *in; int ok; uint64_t want; } sizes[] = {
                { "111", 1, 111 }, { "111.4", 1, 111 }, { " 112 B", 1, 112 }, { " 112.6 B", 1, 112 },
                { "3.5K", 1, 3 * 1024 + 512 }, { "3. K", 1, 3 * 1024 }, { "3.0 K", 1, 3 * 1024 },
                { "3. 0 K", 0, 0 }, { " 4 M 11.5K", 1, 4 * 1024 * 1024 + 11 * 1024 + 512 },
                { "3B3.5G", 0, 0 }, { "3.5G3B", 1, 3ULL * 1024 * 1024 * 1024 + 512ULL * 1024 * 1024 + 3 },
                { "3.5G 4B", 1, 3ULL * 1024 * 1024 * 1024 + 512ULL * 1024 * 1024 + 4 },
                { "3B3G4T", 0, 0 }, { "4T3G3B", 1, (4ULL << 40) + (3ULL << 30) + 3 },
                { " 4 T 3 G 3 B", 1, (4ULL << 40) + (3ULL << 30) + 3 }, { "12P", 1, 12ULL << 50 },
                { "12P12P", 0, 0 }, { "3E 2P", 1, (3ULL << 60) + (2ULL << 50) },
                { "12X", 0, 0 }, { "12.5X", 0, 0 }, { "12.5e3", 0, 0 },
                { "1024E", 0, 0 }, { "-1", 0, 0 }, { "-1024E", 0, 0 }, { "-1024P", 0, 0 },
                { "-10B 20K", 0, 0 }, { "", 0, 0 }, { "1.5G", 1, 3ULL << 29 },
                { "18446744073709551615", 1, UINT64_MAX }, { "18446744073709551616", 0, 0 },
                { "16E", 0, 0 }, { "15.99999E", 0, 0 }, { "15E", 1, 15ULL << 60 },
                { "+5M", 1, 5ULL << 20 }, { "+-5M", 0, 0 },
                { "18446744073709551615.5K", 0, 0 }, { "18446744073709551615.5", 0, 0 },
                { "15E 1023P", 1, (15ULL << 60) + (1023ULL << 50) }, { "15E 1024P", 0, 0 }, { "3 4", 0, 0 },
                { "17179869183.5G", 0, 0 }, { "17179869182.5G", 1, (17179869182ULL << 30) + (1ULL << 29) },
        };
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                uint64_t v = 12345;
                int r = slpam_parse_size(sizes[i].in, &v);

                if ((r == 0) != sizes[i].ok || (r == 0 && sizes[i].want != 0 && v != sizes[i].want) ||
                    (r != 0 && v != 12345)) {
                        printf("FAIL parse_size(\"%s\") = %d, %llu\n", sizes[i].in, r, (unsigned long long) v);
                        failures++;
                }
        }

        static const struct { const char *in; int want; } pm[] = {
                { "0%", 0 }, { "55%", 5500 }, { "55.5%", 5550 }, { "55.50%", 5550 }, { "55.53%", 5553 },
                { "100%", 10000 }, { "100.1%", -ERANGE }, { "1000%", -ERANGE }, { "0.01%", 1 },
                { "55.531%", -EINVAL }, { "55.%", -EINVAL }, { ".5%", -EINVAL }, { "05%", -EINVAL },
                { "-5%", -EINVAL }, { "+5%", -EINVAL }, { "5", -EINVAL }, { "%", -EINVAL },
                { "5 %", -EINVAL }, { " 50%", 5000 }, { " 05%", -EINVAL }, { "55.5\xe2\x80\xb0", 555 }, { "55\xe2\x80\xb0", 550 },
                { "55.55\xe2\x80\xb0", -EINVAL }, { "1000\xe2\x80\xb0", 10000 },
                { "1001\xe2\x80\xb0", -ERANGE }, { "5555\xe2\x80\xb1", 5555 },
                { "5.5\xe2\x80\xb1", -EINVAL }, { "10000\xe2\x80\xb1", 10000 },
                { "10001\xe2\x80\xb1", -ERANGE }, { "100.01%", -ERANGE },
                /* 1 and 0.04 in 32 bits. */
                { "4294967297%", -ERANGE }, { "42949673%", -ERANGE },
        };
        for (size_t i = 0; i < sizeof(pm) / sizeof(pm[0]); i++)
                expect_int(pm[i].in, slpam_parse_permyriad(pm[i].in), pm[i].want);

        static const struct { const char *in; int ok; uint64_t want; } secs[] = {
                { "5s", 1, 5000000 }, { "5", 1, 5000000 }, { " 5 s ", 1, 5000000 },
                { "1h 30min", 1, 5400000000ULL }, { "1h30m", 1, 5400000000ULL },
                { "2.5s", 1, 2500000 }, { ".5s", 1, 500000 }, { "3.", 0, 0 }, { "3.sec", 0, 0 },
                { "12.34.56", 0, 0 }, { "12.34 .56", 1, 12900000 }, { "12.34s.56", 1, 12900000 },
                { "1M", 1, 2629800000000ULL }, { "1y", 1, 31557600000000ULL }, { "5ms", 1, 5000 },
                { "5us", 1, 5 }, { "5\xc2\xb5s", 1, 5 }, { "1w", 1, 604800000000ULL },
                { "infinity", 1, UINT64_MAX }, { " infinity ", 1, UINT64_MAX }, { "infinityx", 0, 0 },
                { "-5s", 0, 0 }, { "+5", 1, 5000000 }, { "+-5", 0, 0 }, { "", 0, 0 }, { " ", 0, 0 }, { "5x", 0, 0 },
                { "18446744073709551615", 0, 0 }, { "100000000000y", 0, 0 },
                { "9223372036854775807us", 1, INT64_MAX }, { "9223372036854775808us", 0, 0 },
                { "584541y", 1, 584541 * 31557600000000ULL }, { "584542y", 0, 0 }, { "584541y 2y", 0, 0 },
                { "584541y 1y .01y", 1, 58454201 * 315576000000ULL }, { "584541y 1y .9y", 0, 0 },
        };
        for (size_t i = 0; i < sizeof(secs) / sizeof(secs[0]); i++) {
                uint64_t v = 7;
                int r = slpam_parse_sec(secs[i].in, &v);

                if ((r == 0) != secs[i].ok || (r == 0 && v != secs[i].want) || (r != 0 && v != 7)) {
                        printf("FAIL parse_sec(\"%s\") = %d, %llu\n", secs[i].in, r, (unsigned long long) v);
                        failures++;
                }
        }

        {
                uint64_t v = 9;

                expect_int("weight idle cpu", slpam_parse_weight("idle", 1, &v), 0);
                expect_mask("weight idle cpu value", v, 0);
                expect_int("weight idle io", slpam_parse_weight("idle", 0, &v), -EINVAL);
                expect_int("weight 0", slpam_parse_weight("0", 0, &v), -ERANGE);
                expect_int("weight 10001", slpam_parse_weight("10001", 1, &v), -ERANGE);
                expect_int("weight 1", slpam_parse_weight("1", 0, &v), 0);
                expect_int("weight 10000", slpam_parse_weight("10000", 0, &v), 0);
                expect_int("weight 100x", slpam_parse_weight("100x", 0, &v), -EINVAL);
                expect_int("u64 +5", slpam_parse_u64("+5", &v), 0);
                expect_mask("u64 +5 value", v, 5);
                expect_int("u64 ' 5'", slpam_parse_u64(" 5", &v), 0);
                expect_int("u64 0", slpam_parse_u64("0", &v), 0);
                expect_mask("u64 0 value", v, 0);
                /* Octal and hex to systemd: refused rather than read as decimal. */
                expect_int("u64 010", slpam_parse_u64("010", &v), -EINVAL);
                expect_int("u64 0x10", slpam_parse_u64("0x10", &v), -EINVAL);
                expect_int("u64 0b1", slpam_parse_u64("0b1", &v), -EINVAL);
                expect_int("u64 -0", slpam_parse_u64("-0", &v), -EINVAL);
                expect_int("u64 5 ", slpam_parse_u64("5 ", &v), -EINVAL);
                expect_int("weight 0100", slpam_parse_weight("0100", 0, &v), -EINVAL);
        }

        {
                const struct slpam_limits l = { .memory_max = "200M", .tasks_max = "50",
                                                .cpu_weight = "idle", .io_weight = "340",
                                                .runtime_max_sec = "1h" };
                struct slpam_property p[SLPAM_LIMITS_MAX];
                struct warned w = { 0 };
                size_t n = slpam_limits_properties(&l, p, count_limit_warning, &w);

                expect_int("limits all n", (long) n, 5);
                expect_int("limits all warnings", w.n, 0);
                if (n == 5) {
                        expect_str("limits", "0", p[0].name, "MemoryMax");
                        expect_mask("limits MemoryMax", p[0].value, 200ULL << 20);
                        expect_str("limits", "1", p[1].name, "RuntimeMaxUSec");
                        expect_mask("limits RuntimeMaxUSec", p[1].value, 3600000000ULL);
                        expect_str("limits", "2", p[2].name, "TasksMax");
                        expect_mask("limits TasksMax", p[2].value, 50);
                        expect_str("limits", "3", p[3].name, "CPUWeight");
                        expect_mask("limits CPUWeight", p[3].value, 0);
                        expect_str("limits", "4", p[4].name, "IOWeight");
                        expect_mask("limits IOWeight", p[4].value, 340);
                }
        }
        {
                const struct slpam_limits l = { .memory_max = "50%", .tasks_max = "infinity",
                                                .runtime_max_sec = "infinity", .cpu_weight = "" };
                struct slpam_property p[SLPAM_LIMITS_MAX];
                size_t n = slpam_limits_properties(&l, p, NULL, NULL);

                expect_int("limits scale n", (long) n, 1);
                if (n == 1) {
                        expect_str("limits", "scale", p[0].name, "MemoryMaxScale");
                        expect_int("limits scale type", p[0].type, 'u');
                        expect_mask("limits scale value", p[0].value, 2147483648ULL);
                }
        }
        {
                const struct slpam_limits l = { .memory_max = "infinity" };
                struct slpam_property p[SLPAM_LIMITS_MAX];
                size_t n = slpam_limits_properties(&l, p, NULL, NULL);

                expect_int("limits infinity n", (long) n, 1);
                if (n == 1)
                        expect_mask("limits infinity", p[0].value, UINT64_MAX);
        }
        {
                const struct slpam_limits l = { .memory_max = "lots", .tasks_max = "-1",
                                                .cpu_weight = "0", .io_weight = "idle",
                                                .runtime_max_sec = "soon" };
                struct slpam_property p[SLPAM_LIMITS_MAX];
                struct warned w = { 0 };
                size_t n = slpam_limits_properties(&l, p, count_limit_warning, &w);

                expect_int("limits bad n", (long) n, 0);
                expect_int("limits bad warnings", w.n, 5);
        }
}

static void test_osc(void)
{
        static const uint8_t id[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0xff };
        struct slpam_osc_identity who = {
                .user = "root", .hostname = "sun;light", .pid = 42,
                .machine_id = "0123456789abcdef0123456789abcdef\n",
                .boot_id = "01234567-89ab-cdef-0123-456789abcdef",
                .has_pidfd_id = true, .pidfd_id = 7, .comm = "login",
                .target_user = "io\\nut", .session_id = "c3",
        };
        struct slpam_osc_identity bare = { .pid = 1, .machine_id = "not-an-id", .boot_id = "" };

        expect_seq("osc open", slpam_osc_open(id, &who),
                   "\033]3008;start=000102030405060708090a0b0c0d0eff;user=root;hostname=sun\\x3blight"
                   ";machineid=0123456789abcdef0123456789abcdef"
                   ";bootid=0123456789abcdef0123456789abcdef;pid=42;pidfdid=7;comm=login"
                   ";targetuser=io\\x5cnut;sessionid=c3;type=session\033\\");
        expect_seq("osc open, nothing known", slpam_osc_open(id, &bare),
                   "\033]3008;start=000102030405060708090a0b0c0d0eff;pid=1;type=session\033\\");
        expect_seq("osc close", slpam_osc_close(id),
                   "\033]3008;end=000102030405060708090a0b0c0d0eff\033\\");

        /* An escape in a name must not reach the terminal as one. */
        who = (struct slpam_osc_identity) { .pid = 1, .hostname = "a\033\\b\a\x7f" };
        expect_seq("osc control characters", slpam_osc_open(id, &who),
                   "\033]3008;start=000102030405060708090a0b0c0d0eff;hostname=a\\x1b\\x5cb\\x07\\x7f"
                   ";pid=1;type=session\033\\");
}

/*
 * area.c draws a random name between looking for a directory and making it:
 * where another login can get in between.
 */
static const char *made_meanwhile;
static struct stat meanwhile;

ssize_t getrandom(void *buf, size_t len, unsigned flags)
{
        if (made_meanwhile != NULL) {
                if (mkdir(made_meanwhile, 0750) < 0 || stat(made_meanwhile, &meanwhile) < 0)
                        printf("FAIL cannot make %s: %s\n", made_meanwhile, strerror(errno)), failures++;
                made_meanwhile = NULL;
        }
        return syscall(SYS_getrandom, buf, len, flags);
}

/* A name that is taken when a directory is renamed to it, and never there when it is looked for. */
static const char *never_there;
static int looks;

int openat(int dir, const char *path, int flags, ...)
{
        va_list ap;
        mode_t mode;

        va_start(ap, flags);
        mode = (flags & O_CREAT) != 0 ? va_arg(ap, mode_t) : 0;
        va_end(ap);
        if (never_there != NULL && strcmp(path, never_there) == 0) {
                looks++;
                errno = ENOENT;
                return -1;
        }
        return (int) syscall(SYS_openat, dir, path, flags, mode);
}

/* Directories a user could have put there, two logins at once, and one that cannot be handed over. */
static void test_area_runtime(void)
{
        char dir[] = "/tmp/slpam-areas-XXXXXX", *got = NULL;
        const uid_t other = geteuid() == 0 ? 65534 : geteuid();
        struct stat st;
        int r;

        if (mkdtemp(dir) == NULL || chdir(dir) < 0) {
                printf("FAIL no directory for areas: %s\n", strerror(errno));
                failures++;
                return;
        }
        expect_int("fixture", system("mkdir -p a/there b/Areas/there c d && ln -s there a/Areas &&"
                                     " ln -s there b/Areas/work && touch b/Areas/file"), 0);
        expect_int("Areas is a symlink to a directory", slpam_area_runtime("a", "work", getuid(), getgid(), &got),
                   -ENOTDIR);
        expect_int("an area is a symlink to a directory", slpam_area_runtime("b", "work", getuid(), getgid(), &got),
                   -ENOTDIR);
        expect_int("an area is a file", slpam_area_runtime("b", "file", getuid(), getgid(), &got), -ENOTDIR);
        expect_int("no runtime directory", slpam_area_runtime("nope", "work", getuid(), getgid(), &got), -ENOENT);
        expect_int("nothing made through the symlinks", rmdir("a/there") == 0 && rmdir("b/Areas/there") == 0, 1);

        made_meanwhile = "c/Areas";
        expect_int("another login makes Areas", slpam_area_runtime("c", "work", getuid(), getgid(), &got), 0);
        free(got);
        got = NULL;
        expect_int("the other's is the one used", stat("c/Areas", &st) == 0 && st.st_ino == meanwhile.st_ino &&
                                                 (st.st_mode & 07777) == 0750, 1);

        never_there = "Areas";
        alarm(10);
        expect_int("Areas comes and goes", slpam_area_runtime("c", "work", getuid(), getgid(), &got), -EEXIST);
        alarm(0);
        never_there = NULL;
        expect_int("a name that comes and goes is given up", looks > 1 && looks < 20, 1);

        expect_int("a runtime directory's owner", slpam_area_runtime("d", "work", other, getgid(), &got), 0);
        free(got);
        got = NULL;
        expect_int("Areas is theirs", stat("d/Areas", &st) == 0 && st.st_uid == other && (st.st_mode & 07777) == 0755,
                   1);
        expect_int("the area is theirs", stat("d/Areas/work", &st) == 0 && st.st_uid == other &&
                                         (st.st_mode & 07777) == 0755, 1);

        /* Without root a directory cannot be given away. */
        expect_int("fixture", geteuid() != 0 || (chmod(".", 0777) == 0 && seteuid(65534) == 0), 1);
        expect_int("fixture", mkdir("e", 0755), 0);
        /* EINVAL is the kernel's answer in a user namespace where that
         * uid has no mapping, as in a package build. */
        r = slpam_area_runtime("e", "work", 65533, getgid(), &got);
        expect_int("a directory that cannot be handed over", r == -EPERM || r == -EINVAL, 1);
        expect_int("fixture", seteuid(getuid()), 0);
        (void) prctl(PR_SET_DUMPABLE, 1);
        expect_int("nothing left of it, nor of any", system("test -z \"$(ls -A e; find . -name '.#*')\""), 0);
        expect_int("the directory", chdir("/"), 0);
        {
                char cmd[64];

                snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
                expect_int("the directory", system(cmd), 0);
        }
}

static void test_area(void)
{
        static const struct { const char *in; bool want; } names[] = {
                { "work", true }, { "a b", true }, { ".hidden", true }, { "", false },
                { NULL, false }, { ".", false }, { "..", false }, { "a/b", false }, { "/", false },
        };
        char tmpl[] = "/tmp/slpam-test-XXXXXX", path[512], *got = NULL;
        struct stat st;
        char longname[300];

        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        expect_int("area name longer than NAME_MAX", slpam_area_name_ok(longname), false);
        longname[256] = '\0';
        expect_int("area name of 256 bytes", slpam_area_name_ok(longname), false);
        longname[255] = '\0';
        expect_int("area name of 255 bytes", slpam_area_name_ok(longname), true);
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
                expect_int(names[i].in != NULL ? names[i].in : "area name (null)",
                           slpam_area_name_ok(names[i].in), names[i].want);

        if (mkdtemp(tmpl) == NULL) {
                printf("FAIL mkdtemp\n");
                failures++;
                return;
        }
        /* home/Areas/work is real, home/Areas/link points at it, home/Areas/file is a file. */
        snprintf(path, sizeof(path), "mkdir -p %s/home/Areas/work %s/run && ln -s work %s/home/Areas/link"
                 " && touch %s/home/Areas/file && ln -s /nonexistent %s/run/Areas", tmpl, tmpl, tmpl, tmpl, tmpl);
        expect_int("fixture", system(path), 0);

        snprintf(path, sizeof(path), "%s/home", tmpl);
        expect_int("area home", slpam_area_home(path, "work", getuid(), &got), 0);
        if (got != NULL && strstr(got, "/home/Areas/work") == NULL) {
                printf("FAIL area home resolved to %s\n", got);
                failures++;
        }
        free(got);
        got = NULL;
        expect_int("area home through a symlink", slpam_area_home(path, "link", getuid(), &got), 0);
        if (got != NULL && strstr(got, "/home/Areas/work") == NULL) {
                printf("FAIL area symlink resolved to %s\n", got);
                failures++;
        }
        free(got);
        got = NULL;
        expect_int("area home owned by someone else", slpam_area_home(path, "work", getuid() + 1, &got), -1 /* EPERM */);
        expect_int("area home missing", slpam_area_home(path, "nope", getuid(), &got) < 0, 1);
        expect_int("area home that is a file", slpam_area_home(path, "file", getuid(), &got) < 0, 1);

        /* run/Areas is a symlink planted by the user: it must not be followed. */
        snprintf(path, sizeof(path), "%s/run", tmpl);
        expect_int("runtime Areas is a symlink", slpam_area_runtime(path, "work", getuid(), getgid(), &got) < 0, 1);
        snprintf(path, sizeof(path), "%s/run/Areas", tmpl);
        expect_int("unlink", unlink(path), 0);
        snprintf(path, sizeof(path), "%s/run", tmpl);
        expect_int("area runtime", slpam_area_runtime(path, "work", getuid(), getgid(), &got), 0);
        if (got == NULL || stat(got, &st) < 0 || !S_ISDIR(st.st_mode) || (st.st_mode & 07777) != 0755 ||
            st.st_uid != getuid()) {
                printf("FAIL area runtime directory %s is not a 0755 directory of ours\n", got != NULL ? got : "(null)");
                failures++;
        }
        free(got);
        got = NULL;
        expect_int("area runtime, already there", slpam_area_runtime(path, "work", getuid(), getgid(), &got), 0);
        free(got);
        /* Nothing temporary left behind. */
        snprintf(path, sizeof(path), "test -z \"$(find %s/run -name '.#*')\" && rm -rf %s", tmpl, tmpl);
        expect_int("no temporary directories left", system(path), 0);
}

static void test_daemon_accepts(void)
{
        static const char *const types_ok[] = { NULL, "", "tty", "x11", "wayland", "mir", "web", "unspecified" };
        static const char *const types_bad[] = { "TTY", "xorg", "tty ", "web\n" };
        static const char *const classes_ok[] = { NULL, "", "user", "user-incomplete", "greeter", "lock-screen",
                                                   "background", "background-light", "manager-early", "none" };
        static const char *const classes_bad[] = { "User", "admin", "user\n", "greeter-" };
        static const char *const desktops_ok[] = { NULL, "", "GNOME", "KDE:*?[", "Plasma 6", "\xc3\xa9t\xc3\xa9" };
        static const char *const desktops_bad[] = { "a\"b", "a'b", "a\\b", "a\nUID=0", "a\tb", "a\x7f" };

        static const char *const inhibits_ok[] = { "sleep", "shutdown:sleep", "idle:handle-lid-switch",
                                                    ("handle-power-key:handle-suspend-key:handle-hibernate-key:"
                                                     "handle-reboot-key") };
        static const char *const inhibits_bad[] = { NULL, "", "suspend", "sleep:", ":sleep", "sleep::idle",
                                                     "shutdown,sleep", "handle", "Sleep", "sleep " };

        for (size_t i = 0; i < SLPAM_TEST_N(inhibits_ok); i++)
                if (!slpam_inhibit_known(inhibits_ok[i]))
                        printf("FAIL inhibit %s refused\n", show(inhibits_ok[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(inhibits_bad); i++)
                if (slpam_inhibit_known(inhibits_bad[i]))
                        printf("FAIL inhibit %s accepted\n", show(inhibits_bad[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(types_ok); i++)
                if (!slpam_session_type_known(types_ok[i]))
                        printf("FAIL type %s refused\n", show(types_ok[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(types_bad); i++)
                if (slpam_session_type_known(types_bad[i]))
                        printf("FAIL type %s accepted\n", show(types_bad[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(classes_ok); i++)
                if (!slpam_session_class_known(classes_ok[i]))
                        printf("FAIL class %s refused\n", show(classes_ok[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(classes_bad); i++)
                if (slpam_session_class_known(classes_bad[i]))
                        printf("FAIL class %s accepted\n", show(classes_bad[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(desktops_ok); i++)
                if (!slpam_desktop_safe(desktops_ok[i]))
                        printf("FAIL desktop %s refused\n", show(desktops_ok[i])), failures++;
        for (size_t i = 0; i < SLPAM_TEST_N(desktops_bad); i++)
                if (slpam_desktop_safe(desktops_bad[i]))
                        printf("FAIL desktop %s accepted\n", show(desktops_bad[i])), failures++;
}

static void test_escape(void)
{
        static const struct { const char *in, *want; } cases[] = {
                { "", "" },
                { "c-3", "c-3" },
                { "c7\nx\\", "c7\\x0ax\\x5c" },
                { "\x7f\xc3\xa9", "\\x7f\\xc3\\xa9" },
                { "123456789012345678901234567890", "1234567890123..." },
                { "\n\n\n\n\n\n", "\\x0a\\x0a\\x0a\\x0a..." },
        };

        for (size_t i = 0; i < SLPAM_TEST_N(cases); i++) {
                char out[20];

                slpam_escape(out, sizeof(out), cases[i].in);
                if (strcmp(out, cases[i].want) != 0)
                        printf("FAIL escape = %s, want %s\n", out, cases[i].want), failures++;
        }
}

static void test_bus_unix_socket(void)
{
        static const struct { const char *in, *want; bool abstract; } cases[] = {
                { "unix:path=/run/dbus/system_bus_socket", "/run/dbus/system_bus_socket", false },
                { "unix:path=/run/dbus/s,guid=0123", "/run/dbus/s", false },
                { "unix:abstract=/tmp/dbus-x", "/tmp/dbus-x", true },
                /* Left to libdbus: */
                { "unix:path=/a;unix:path=/b", NULL, false },
                { "unix:path=/run/a%20b", NULL, false },
                { "unix:path=", NULL, false },
                { "tcp:host=localhost,port=1", NULL, false },
                { "unixexec:path=/bin/sh", NULL, false },
                { "vsock:path=/run/s", NULL, false },
                { "unixpath=/run/s", NULL, false },
                { "tcpx:path=/run/s", NULL, false },
                { "unix:runtime=yes", NULL, false },
                { NULL, NULL, false },
        };
        char out[108], tiny[4], name[5], address[32];
        bool abstract = false;

        for (size_t i = 0; i < SLPAM_TEST_N(cases); i++) {
                bool ok = slpam_bus_unix_socket(cases[i].in, out, sizeof(out), &abstract);

                if (ok != (cases[i].want != NULL))
                        printf("FAIL bus_unix_socket(%s) = %d\n", show(cases[i].in), ok), failures++;
                else if (ok && (strcmp(out, cases[i].want) != 0 || abstract != cases[i].abstract))
                        printf("FAIL bus_unix_socket(%s) = %s/%d\n", show(cases[i].in), out, abstract),
                                failures++;
        }
        if (slpam_bus_unix_socket("unix:path=/long", tiny, sizeof(tiny), &abstract))
                printf("FAIL a name that does not fit was accepted\n"), failures++;
        memset(name, 'n', sizeof(tiny));
        name[sizeof(tiny)] = '\0';
        snprintf(address, sizeof(address), "unix:path=%s", name);
        if (slpam_bus_unix_socket(address, tiny, sizeof(tiny), &abstract))
                printf("FAIL a name with no room for its NUL was accepted\n"), failures++;
        address[strlen(address) - 1] = '\0';
        if (!slpam_bus_unix_socket(address, tiny, sizeof(tiny), &abstract) || strlen(tiny) != sizeof(tiny) - 1)
                printf("FAIL a name that just fits was refused\n"), failures++;
}

static int record_warnings;

static void count_record_warning(void *userdata, const char *field, const char *why)
{
        (void) userdata;
        (void) field;
        (void) why;
        record_warnings++;
}

static int parse_record(const char *json, const char *machine_id, const char *hostname,
                        struct slpam_user_record *r)
{
        char err[128];

        record_warnings = 0;
        return slpam_user_record_parse(json, strlen(json), "alice", machine_id, hostname, r, count_record_warning,
                                       NULL, err, sizeof(err));
}

#define EXPECT(name, cond) do { if (!(cond)) { printf("FAIL user record %s: %s\n", name, #cond); failures++; } } while (0)

static void test_user_record(void)
{
        static const char *const id = "0123456789abcdef0123456789abcdef";
        struct slpam_user_record r;

        /* The least a record is. */
        EXPECT("minimal", parse_record("{\"userName\":\"alice\"}", NULL, NULL, &r) == 0);
        EXPECT("minimal", !r.have_uid && !r.have_umask && !r.have_nice && r.environment == NULL &&
                          r.capability_bounding_set == SLPAM_CAPS_UNSET && r.disposition == SLPAM_USER_UNKNOWN);
        slpam_user_record_free(&r);

        /* Every field pam_systemd reads. */
        EXPECT("full", parse_record(
                "{\"userName\":\"alice\",\"uid\":1000,\"disposition\":\"regular\",\"umask\":63,"
                "\"environment\":[\"EDITOR=vi\",\"PAGER=less -R\"],\"emailAddress\":\"a@example.org\","
                "\"timeZone\":\"Europe/Bucharest\",\"preferredLanguage\":\"ro_RO.UTF-8\","
                "\"additionalLanguages\":[\"en_US.UTF-8\",\"ro_RO.UTF-8\"],\"niceLevel\":5,"
                "\"resourceLimits\":{\"RLIMIT_NOFILE\":{\"cur\":1024,\"max\":4096},"
                "\"RLIMIT_CORE\":{\"cur\":0,\"max\":null}},"
                "\"capabilityBoundingSet\":[\"CAP_NET_RAW\",\"cap_chown\"],\"capabilityAmbientSet\":[],"
                "\"defaultArea\":\"work\"}", NULL, NULL, &r) == 0);
        EXPECT("full", record_warnings == 0);
        EXPECT("full uid", r.have_uid && r.uid == 1000 && r.disposition == SLPAM_USER_REGULAR);
        EXPECT("full umask", r.have_umask && r.umask == 077);
        EXPECT("full env", r.environment != NULL && strcmp(r.environment[1], "PAGER=less -R") == 0 &&
                           r.environment[2] == NULL);
        EXPECT("full email", r.email_address != NULL && strcmp(r.email_address, "a@example.org") == 0);
        EXPECT("full tz", r.time_zone != NULL && strcmp(r.time_zone, "Europe/Bucharest") == 0);
        EXPECT("full languages, preferred first, no repeat",
               r.languages != NULL && strcmp(r.languages[0], "ro_RO.UTF-8") == 0 &&
               strcmp(r.languages[1], "en_US.UTF-8") == 0 && r.languages[2] == NULL);
        EXPECT("full nice", r.have_nice && r.nice_level == 5);
        EXPECT("full nofile", r.have_rlimit[6] && r.rlimit[6].rlim_cur == 1024 && r.rlimit[6].rlim_max == 4096);
        EXPECT("full core, null is infinity", r.have_rlimit[4] && r.rlimit[4].rlim_cur == 0 &&
                                              r.rlimit[4].rlim_max == RLIM_INFINITY);
        EXPECT("full caps", r.capability_bounding_set == ((UINT64_C(1) << 13) | (UINT64_C(1) << 0)) &&
                            r.capability_ambient_set == 0);
        EXPECT("full area", r.default_area != NULL && strcmp(r.default_area, "work") == 0);
        slpam_user_record_free(&r);

        /* Not this user's, or not a record at all: refused whole. */
        EXPECT("another user", parse_record("{\"userName\":\"bob\",\"umask\":0}", NULL, NULL, &r) == -EINVAL);
        EXPECT("no name", parse_record("{\"umask\":0}", NULL, NULL, &r) == -EINVAL);
        EXPECT("not an object", parse_record("[\"alice\"]", NULL, NULL, &r) == -EINVAL);
        /* An alias, and a realm: the same user, if the uid says so. */
        {
                static const struct { const char *json; bool want; } names[] = {
                        { "{\"userName\":\"bob\",\"aliases\":[\"al\",\"alice\"],\"uid\":1000}", true },
                        { "{\"userName\":\"bob\",\"aliases\":[\"al\",\"alice\"]}", false },
                        { "{\"userName\":\"bob\",\"aliases\":[\"alice2\",\"ali\",7],\"uid\":1000}", false },
                        { "{\"userName\":\"bob\",\"aliases\":\"alice\",\"uid\":1000}", false },
                        { "{\"aliases\":[\"alice\"],\"uid\":1000}", false },
                };
                static const struct { const char *json; bool want; } realms[] = {
                        { "{\"userName\":\"alice\",\"realm\":\"example.org\",\"uid\":1000}", true },
                        { "{\"userName\":\"bob\",\"aliases\":[\"alice\"],\"realm\":\"example.org\",\"uid\":1000}", true },
                        { "{\"userName\":\"alice@example.org\"}", true },
                        { "{\"userName\":\"alice\",\"realm\":\"example.org\"}", false },
                        { "{\"userName\":\"alice\",\"realm\":\"example.com\",\"uid\":1000}", false },
                        { "{\"userName\":\"alice\",\"uid\":1000}", false },
                };

                for (size_t i = 0; i < SLPAM_TEST_N(names); i++) {
                        int e = slpam_user_record_parse(names[i].json, strlen(names[i].json), "alice", NULL, NULL, &r,
                                                    NULL, NULL, NULL, 0);
                        EXPECT(names[i].json, e == (names[i].want ? 0 : -EINVAL));
                        if (e == 0)
                                slpam_user_record_free(&r);
                }
                for (size_t i = 0; i < SLPAM_TEST_N(realms); i++) {
                        int e = slpam_user_record_parse(realms[i].json, strlen(realms[i].json), "alice@example.org",
                                                    NULL, NULL, &r, NULL, NULL, NULL, 0);
                        EXPECT(realms[i].json, e == (realms[i].want ? 0 : -EINVAL));
                        if (e == 0)
                                slpam_user_record_free(&r);
                }
        }
        EXPECT("not JSON", parse_record("{\"userName\":\"alice\",}", NULL, NULL, &r) == -EINVAL);
        EXPECT("secrets", parse_record("{\"userName\":\"alice\",\"secret\":{\"password\":[\"x\"]}}", NULL, NULL,
                                       &r) == -EINVAL);

        /* A field that is wrong goes, with a warning; the rest stays. */
        EXPECT("bad fields", parse_record(
                "{\"userName\":\"alice\",\"umask\":4096,\"niceLevel\":20,"
                "\"environment\":[\"OK=1\",\"=x\",\"1A=x\",\"NL=a\\nb\",7],"
                "\"timeZone\":\"../etc/shadow\",\"preferredLanguage\":\"a/b\",\"defaultArea\":\"..\","
                "\"resourceLimits\":{\"RLIMIT_NOPE\":{\"cur\":1,\"max\":1},\"RLIMIT_NPROC\":{\"cur\":5,\"max\":2},"
                "\"RLIMIT_AS\":{\"cur\":18446744073709551615,\"max\":null},\"RLIMIT_STACK\":{\"cur\":1}},"
                "\"capabilityAmbientSet\":[\"CAP_NOPE\",\"CAP_WAKE_ALARM\"],\"disposition\":\"other\","
                "\"emailAddress\":\"a\\\"b\"}", NULL, NULL, &r) == 0);
        EXPECT("bad fields left out", !r.have_umask && !r.have_nice && r.time_zone == NULL &&
                                      r.languages == NULL && r.default_area == NULL && r.email_address == NULL &&
                                      r.disposition == SLPAM_USER_UNKNOWN);
        EXPECT("bad env entries left out", r.environment != NULL && strcmp(r.environment[0], "OK=1") == 0 &&
                                           r.environment[1] == NULL);
        EXPECT("bad rlimits left out", !r.have_rlimit[8] && !r.have_rlimit[7] && !r.have_rlimit[3]);
        EXPECT("an unknown capability left out, the known kept",
               r.capability_ambient_set == (UINT64_C(1) << 35));
        EXPECT("each bad thing warned about", record_warnings == 16);
        slpam_user_record_free(&r);

        /* perMachine: this machine's sections override, in order; others do not. */
        EXPECT("per machine", parse_record(
                "{\"userName\":\"alice\",\"umask\":18,\"niceLevel\":1,\"perMachine\":["
                "{\"matchMachineId\":\"0123456789ABCDEF0123456789ABCDEF\",\"umask\":63},"
                "{\"matchMachineId\":[\"ffffffffffffffffffffffffffffffff\"],\"niceLevel\":9},"
                "{\"matchHostname\":[\"other\",\"box\"],\"timeZone\":\"UTC\"},"
                "{\"matchNotHostname\":\"box\",\"defaultArea\":\"x\"},"
                "{\"matchNotMachineId\":\"ffffffffffffffffffffffffffffffff\",\"environment\":[\"A=1\"]},"
                "7]}", id, "box", &r) == 0);
        EXPECT("per machine: id match, case-insensitive", r.umask == 63);
        EXPECT("per machine: another id does not apply", r.nice_level == 1);
        EXPECT("per machine: hostname in an array", r.time_zone != NULL && strcmp(r.time_zone, "UTC") == 0);
        EXPECT("per machine: matchNotHostname of this host does not apply", r.default_area == NULL);
        EXPECT("per machine: matchNotMachineId of another applies",
               r.environment != NULL && strcmp(r.environment[0], "A=1") == 0);
        EXPECT("per machine: a non-object entry warned about", record_warnings == 1);
        slpam_user_record_free(&r);
        /* status: what is under this machine's id, and no other's. */
        EXPECT("status", parse_record(
                "{\"userName\":\"alice\",\"uid\":1000,\"defaultArea\":\"a\","
                "\"perMachine\":[{\"matchHostname\":\"box\",\"defaultArea\":\"b\"}],"
                "\"status\":{\"0123456789abcdef0123456789abcdef\":{\"defaultArea\":\"c\"}}}", id, "box", &r) == 0);
        EXPECT("status: the default area here", r.default_area != NULL && strcmp(r.default_area, "c") == 0);
        slpam_user_record_free(&r);
        EXPECT("status of another machine", parse_record(
                "{\"userName\":\"alice\",\"defaultArea\":\"a\","
                "\"status\":{\"ffffffffffffffffffffffffffffffff\":{\"defaultArea\":\"c\"}}}", id, "box", &r) == 0);
        EXPECT("status of another machine", strcmp(show(r.default_area), "a") == 0);
        slpam_user_record_free(&r);
        EXPECT("binding and status that are not objects", parse_record(
                "{\"userName\":\"alice\",\"uid\":5,\"binding\":[1],"
                "\"status\":{\"0123456789abcdef0123456789abcdef\":7}}", id, NULL, &r) == 0);
        EXPECT("binding that is not an object", r.have_uid && r.uid == 5);
        slpam_user_record_free(&r);
        EXPECT("status: an alias here", parse_record(
                "{\"userName\":\"bob\",\"binding\":{\"0123456789abcdef0123456789abcdef\":{\"uid\":60100}},"
                "\"status\":{\"0123456789abcdef0123456789abcdef\":{\"aliases\":[\"alice\"]}}}", id, NULL, &r) == 0);
        slpam_user_record_free(&r);
        EXPECT("status: an alias elsewhere", parse_record(
                "{\"userName\":\"bob\",\"uid\":1000,"
                "\"status\":{\"ffffffffffffffffffffffffffffffff\":{\"aliases\":[\"alice\"]}}}", id, NULL, &r) == -EINVAL);
        EXPECT("per machine, no machine id known",
               parse_record("{\"userName\":\"alice\",\"perMachine\":[{\"matchMachineId\":\"0123456789abcdef0123456789abcdef\","
                            "\"umask\":63},{\"matchNotMachineId\":\"0123456789abcdef0123456789abcdef\",\"niceLevel\":3}]}",
                            NULL, NULL, &r) == 0 && !r.have_umask && !r.have_nice);
        slpam_user_record_free(&r);

        /* A umask may be a string, which is octal, as in systemd; the bound is one for both forms. */
        {
                static const struct {
                        const char *json;
                        long want; /* -1: left out, with a warning */
                } modes[] = {
                        { "\"027\"", 027 }, { "\"27\"", 027 }, { "\"0\"", 0 }, { "\"0077\"", 077 }, { "\"7777\"", 07777 },
                        { "4095", 07777 }, { "4096", -1 }, { "511", 0777 }, { "\"0777\"", 0777 },
                        { "27", 27 }, { "\"\"", -1 }, { "\"028\"", -1 }, { "\"0x1f\"", -1 }, { "\" 27\"", -1 },
                        { "\"+27\"", -1 }, { "\"-27\"", -1 }, { "\"10000\"", -1 },
                        { "\"2000000000000000000022\"", -1 }, { "true", -1 }, { "[23]", -1 },
                };
                char json[128];

                for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
                        snprintf(json, sizeof(json), "{\"userName\":\"alice\",\"umask\":%s}", modes[i].json);
                        EXPECT(modes[i].json, parse_record(json, NULL, NULL, &r) == 0);
                        EXPECT(modes[i].json, modes[i].want < 0 ? !r.have_umask && record_warnings == 1 :
                                              r.have_umask && r.umask == (mode_t) modes[i].want &&
                                              record_warnings == 0);
                        slpam_user_record_free(&r);
                }
        }

        /* One capability without the brackets is a list of one; systemd leaves the field out. */
        EXPECT("one capability", parse_record(
                "{\"userName\":\"alice\",\"capabilityBoundingSet\":\"CAP_NET_RAW\","
                "\"capabilityAmbientSet\":\"CAP_NOPE\"}", NULL, NULL, &r) == 0);
        EXPECT("one capability: the bounding set is that one", r.capability_bounding_set == UINT64_C(1) << 13);
        EXPECT("one unknown capability: none, with a warning",
               r.capability_ambient_set == 0 && record_warnings == 1);
        slpam_user_record_free(&r);

        /*
         * The uid ties the record to the account (alice's is 1000 here). One
         * that is not a uid, or is another's only by what is said of this
         * machine, leaves of the record what it restricts; the top level's
         * own mismatch leaves nothing, as it always has.
         */
        {
#define HERE "\"0123456789abcdef0123456789abcdef\""
#define SECTION(uid) "\"perMachine\":[{\"matchHostname\":\"box\",\"uid\":" uid "}]"
#define BINDING(uid) "\"binding\":{" HERE ":{\"uid\":" uid "}}"
                static const struct {
                        const char *fields;
                        enum slpam_record_use want;
                } uses[] = {
                        { "\"x\":1", SLPAM_RECORD_APPLIES },
                        { "\"uid\":1000", SLPAM_RECORD_APPLIES },
                        { "\"uid\":null", SLPAM_RECORD_APPLIES },
                        { "\"uid\":\"1000\"", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":\"1001\"", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":-1", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":4294967295", SLPAM_RECORD_RESTRICTS },
                        /* 1000 in the low 32 bits. */
                        { "\"uid\":4294968296", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":65535", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1e3", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":[1000]", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":true", SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1001", SLPAM_RECORD_NOT_USED },
                        { SECTION("1000"), SLPAM_RECORD_APPLIES },
                        { SECTION("1001"), SLPAM_RECORD_RESTRICTS },
                        { SECTION("\"1000\""), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1000," SECTION("1001"), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1000," SECTION("\"1000\""), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1001," SECTION("1000"), SLPAM_RECORD_APPLIES },
                        { "\"uid\":1001," SECTION("1002"), SLPAM_RECORD_NOT_USED },
                        { "\"uid\":1001," SECTION("null"), SLPAM_RECORD_NOT_USED },
                        { "\"uid\":1001," SECTION("-1"), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":\"1000\"," SECTION("1000"), SLPAM_RECORD_APPLIES },
                        { "\"uid\":\"1000\"," SECTION("null"), SLPAM_RECORD_APPLIES },
                        { "\"uid\":\"1000\"," SECTION("1001"), SLPAM_RECORD_RESTRICTS },
                        { BINDING("1000"), SLPAM_RECORD_APPLIES },
                        { BINDING("1001"), SLPAM_RECORD_RESTRICTS },
                        { BINDING("\"1000\""), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1000," BINDING("1001"), SLPAM_RECORD_RESTRICTS },
                        { "\"uid\":1001," BINDING("1001"), SLPAM_RECORD_NOT_USED },
                        { SECTION("\"1000\"") "," BINDING("1000"), SLPAM_RECORD_APPLIES },
                        { "\"binding\":{\"ffffffffffffffffffffffffffffffff\":{\"uid\":\"1\"}}", SLPAM_RECORD_APPLIES },
                };
                char json[256];

                for (size_t i = 0; i < SLPAM_TEST_N(uses); i++) {
                        snprintf(json, sizeof(json), "{\"userName\":\"alice\",%s}", uses[i].fields);
                        EXPECT(uses[i].fields, parse_record(json, id, "box", &r) == 0 && record_warnings == 0);
                        EXPECT(uses[i].fields, slpam_user_record_use(&r, 1000) == uses[i].want);
                        slpam_user_record_free(&r);
                }
        }
        /* The user by an alias alone: only with the uid, and nothing of the record without it. */
        EXPECT("alias, a uid that is not one", parse_record(
                "{\"userName\":\"bob\",\"aliases\":[\"alice\"],\"uid\":\"1000\"}", NULL, NULL, &r) == -EINVAL);
        EXPECT("alias, another uid", parse_record(
                "{\"userName\":\"bob\",\"aliases\":[\"alice\"],\"uid\":1000," BINDING("1001") "}", id, NULL, &r) == 0);
        EXPECT("alias, another uid: not used", slpam_user_record_use(&r, 1000) == SLPAM_RECORD_NOT_USED);
        slpam_user_record_free(&r);

        /* What is left of a record that only restricts. */
        EXPECT("restrictions", parse_record(
                "{\"userName\":\"alice\",\"uid\":\"1000\",\"disposition\":\"system\",\"umask\":63,"
                "\"environment\":[\"A=1\"],\"emailAddress\":\"a@b\",\"timeZone\":\"UTC\","
                "\"preferredLanguage\":\"C\",\"additionalLanguages\":[\"POSIX\"],\"niceLevel\":5,"
                "\"resourceLimits\":{\"RLIMIT_NOFILE\":{\"cur\":1,\"max\":2}},\"defaultArea\":\"w\","
                "\"capabilityBoundingSet\":[],\"capabilityAmbientSet\":[\"CAP_NET_RAW\"]}", NULL, NULL, &r) == 0);
        slpam_user_record_keep_restrictions(&r);
        EXPECT("restrictions: kept", r.restrict_only && r.have_umask && r.umask == 077 && r.have_nice &&
                                     r.nice_level == 5 && r.have_rlimit[6] && r.rlimit[6].rlim_cur == 1 &&
                                     r.rlimit[6].rlim_max == 2 && r.capability_bounding_set == 0 &&
                                     r.capability_ambient_set == UINT64_C(1) << 13);
        EXPECT("restrictions: the rest gone", r.environment == NULL && r.email_address == NULL &&
                                              r.time_zone == NULL && r.languages == NULL &&
                                              r.preferred_language == NULL && r.additional_languages == NULL &&
                                              r.default_area == NULL && r.disposition == SLPAM_USER_UNKNOWN);
        slpam_user_record_free(&r);
        EXPECT("restrictions: a nice level that raises", parse_record(
                "{\"userName\":\"alice\",\"niceLevel\":-5}", NULL, NULL, &r) == 0);
        slpam_user_record_keep_restrictions(&r);
        EXPECT("restrictions: a nice level that raises is gone, sets not given stay so",
               !r.have_nice && r.capability_bounding_set == SLPAM_CAPS_UNSET &&
               r.capability_ambient_set == SLPAM_CAPS_UNSET);
        slpam_user_record_free(&r);
#undef HERE
#undef SECTION
#undef BINDING
        EXPECT("null uid and disposition", parse_record(
                "{\"userName\":\"alice\",\"uid\":null,\"disposition\":null}", NULL, NULL, &r) == 0);
        EXPECT("null uid and disposition: not given, no warning", !r.have_uid && record_warnings == 0);
        slpam_user_record_free(&r);
        EXPECT("uid per machine", parse_record(
                "{\"userName\":\"alice\",\"uid\":1000,\"perMachine\":["
                "{\"matchHostname\":\"box\",\"uid\":2000},{\"matchHostname\":\"other\",\"uid\":3000}]}",
                id, "box", &r) == 0);
        EXPECT("uid per machine: the matching section's", r.have_uid && r.uid == 2000);
        slpam_user_record_free(&r);
        EXPECT("uid from the binding", parse_record(
                "{\"userName\":\"alice\",\"perMachine\":[{\"matchHostname\":\"box\",\"uid\":2000}],"
                "\"binding\":{\"ffffffffffffffffffffffffffffffff\":{\"uid\":60002},"
                "\"0123456789abcdef0123456789abcdef\":{\"uid\":60001}}}", id, "box", &r) == 0);
        EXPECT("uid from the binding: this machine's, over perMachine", r.have_uid && r.uid == 60001);
        slpam_user_record_free(&r);

        /* A machine ID may be written as a UUID, in every form systemd takes. */
        EXPECT("machine id as a UUID", parse_record(
                "{\"userName\":\"alice\",\"perMachine\":["
                "{\"matchMachineId\":\"01234567-89AB-cdef-0123-456789abcdef\",\"umask\":63},"
                "{\"matchMachineId\":[\"urn:uuid:01234567-89ab-cdef-0123-456789abcdef\"],\"timeZone\":\"UTC\"},"
                "{\"matchNotMachineId\":\"01234567-89ab-cdef-0123-456789abcdef\",\"niceLevel\":3}]}",
                id, "box", &r) == 0);
        EXPECT("machine id as a UUID: matches", r.have_umask && r.umask == 63);
        EXPECT("machine id as a UUID: after urn:uuid:", r.time_zone != NULL);
        EXPECT("machine id as a UUID: matchNotMachineId of this machine does not apply", !r.have_nice);
        slpam_user_record_free(&r);
        EXPECT("not quite a UUID", parse_record(
                "{\"userName\":\"alice\",\"perMachine\":["
                "{\"matchMachineId\":\"0123456-789ab-cdef-0123-456789abcdef\",\"umask\":63},"
                "{\"matchMachineId\":\"urn:uuid:0123456789abcdef0123456789abcdef\",\"umask\":63},"
                "{\"matchMachineId\":\"urn:uuid:\",\"umask\":63},"
                "{\"matchMachineId\":\"01234567-89ab-cdef-0123-456789abcdeg\",\"umask\":63}]}",
                id, "box", &r) == 0 && !r.have_umask);
        slpam_user_record_free(&r);

        /* perMachine replaces each language field, as systemd does; joined at the end. */
        EXPECT("languages replaced", parse_record(
                "{\"userName\":\"alice\",\"preferredLanguage\":\"de_DE\",\"additionalLanguages\":[\"fr_FR\"],"
                "\"perMachine\":[{\"matchHostname\":\"box\",\"additionalLanguages\":[\"it_IT\"]}]}",
                id, "box", &r) == 0);
        EXPECT("languages replaced: de_DE:it_IT", r.languages != NULL && strcmp(r.languages[0], "de_DE") == 0 &&
                                                  strcmp(r.languages[1], "it_IT") == 0 && r.languages[2] == NULL);
        slpam_user_record_free(&r);
        EXPECT("preferred replaced", parse_record(
                "{\"userName\":\"alice\",\"preferredLanguage\":\"de_DE\",\"additionalLanguages\":[\"fr_FR\"],"
                "\"perMachine\":[{\"matchHostname\":\"box\",\"preferredLanguage\":\"en_US\"}]}",
                id, "box", &r) == 0);
        EXPECT("preferred replaced: en_US:fr_FR", r.languages != NULL && strcmp(r.languages[0], "en_US") == 0 &&
                                                  strcmp(r.languages[1], "fr_FR") == 0 && r.languages[2] == NULL);
        slpam_user_record_free(&r);

        /* Only what a locale's name is made of: the rest would go into $LANGUAGE unlooked at. */
        {
                char json[512], name[129];

                EXPECT("languages that are not", parse_record(
                        "{\"userName\":\"alice\",\"preferredLanguage\":\"C UTF-8\",\"additionalLanguages\":["
                        "\"sr_RS.UTF-8@latin\",\"fr_FR:de_DE\",\"$(id)\",\"it_IT;x\",\"caf\\u00e9\",\"zh-Hans\"]}",
                        NULL, NULL, &r) == 0);
                EXPECT("languages that are not: left out, each with a warning",
                       record_warnings == 5 && r.languages != NULL &&
                       strcmp(r.languages[0], "sr_RS.UTF-8@latin") == 0 && r.languages[1] != NULL &&
                       strcmp(r.languages[1], "zh-Hans") == 0 && r.languages[2] == NULL);
                slpam_user_record_free(&r);
                for (size_t n = 127; n <= 128; n++) {
                        memset(name, 'a', n);
                        name[n] = '\0';
                        snprintf(json, sizeof(json), "{\"userName\":\"alice\",\"preferredLanguage\":\"%s\"}", name);
                        EXPECT("a long language", parse_record(json, NULL, NULL, &r) == 0);
                        EXPECT("a long language: under 128 characters", (r.languages != NULL) == (n == 127));
                        slpam_user_record_free(&r);
                }
        }

        /* null clears a field, so a section can take back what the top level set. */
        EXPECT("null clears", parse_record(
                "{\"userName\":\"alice\",\"umask\":18,\"environment\":[\"A=1\"],\"timeZone\":\"UTC\","
                "\"preferredLanguage\":\"de_DE\",\"defaultArea\":\"w\",\"emailAddress\":\"a@b\","
                "\"perMachine\":[{\"matchHostname\":\"box\",\"umask\":null,\"environment\":null,"
                "\"timeZone\":null,\"preferredLanguage\":null,\"defaultArea\":null}]}", id, "box", &r) == 0);
        EXPECT("null clears", !r.have_umask && r.environment == NULL && r.time_zone == NULL &&
                              r.languages == NULL && r.default_area == NULL && record_warnings == 0);
        EXPECT("emailAddress is not a perMachine field", r.email_address != NULL);
        slpam_user_record_free(&r);

        /*
         * A record with a hundred thousand languages parses in well under a
         * second: the lists are built in one pass and repeats found sorted
         * (it took 16 s at 1 MiB when each append counted the list).
         */
        {
                size_t n = 100000, cap = n * 12 + 128, len;
                char *big = malloc(cap);
                struct timespec t0, t1;
                double secs;

                if (big != NULL) {
                        len = (size_t) snprintf(big, cap, "{\"userName\":\"alice\",\"additionalLanguages\":[");
                        for (size_t i = 0; i < n; i++)
                                len += (size_t) snprintf(big + len, cap - len, "%s\"l%zu\"", i ? "," : "", i % 50000);
                        len += (size_t) snprintf(big + len, cap - len, "]}");
                        clock_gettime(CLOCK_MONOTONIC, &t0);
                        EXPECT("big", slpam_user_record_parse(big, len, "alice", NULL, NULL, &r, NULL, NULL, NULL, 0) == 0);
                        clock_gettime(CLOCK_MONOTONIC, &t1);
                        secs = (double) (t1.tv_sec - t0.tv_sec) + (double) (t1.tv_nsec - t0.tv_nsec) / 1e9;
                        EXPECT("big: each language once", r.languages != NULL && r.languages[49999] != NULL &&
                                                         r.languages[50000] == NULL &&
                                                         strcmp(r.languages[1], "l1") == 0);
                        EXPECT("big: in well under the time it took", secs < 5.0);
                        slpam_user_record_free(&r);
                        free(big);
                }
        }

        /* The names the drop-ins are found by. */
        EXPECT("rlimit names", strcmp(slpam_rlimit_name(6), "RLIMIT_NOFILE") == 0 &&
                               slpam_rlimit_resource(6) == RLIMIT_NOFILE && slpam_rlimit_name(16) == NULL);
        EXPECT("C is installed", slpam_locale_installed("C") && !slpam_locale_installed("../x"));
        EXPECT("a zone name that leaves the tree", !slpam_time_zone_installed("../../etc/passwd"));
}

/* One field at a time, at the edges of what is taken: kept without a warning, or left out with one. */
static void test_user_record_fields(void)
{
        enum { UMASK = 1, ENV = 2, EMAIL = 4, ZONE = 8, LANG = 16, NICE = 32, LIMITS = 64, CAPS = 128 };
        static const struct {
                const char *field;
                int given;
                int warnings;
        } fields[] = {
                { "\"emailAddress\":\"a b\"", EMAIL, 0 },
                { "\"emailAddress\":\"\"", 0, 1 },
                { "\"emailAddress\":\"a\\u001fb\"", 0, 1 },
                { "\"emailAddress\":\"a\\u007fb\"", 0, 1 },
                { "\"emailAddress\":\"a'b\"", 0, 1 },
                { "\"emailAddress\":\"a\\\\b\"", 0, 1 },
                { "\"perMachine\":[{\"matchHostname\":\"box\",\"emailAddress\":\"a@b\"}]", 0, 0 },
                { "\"timeZone\":\"Etc/GMT+1\"", ZONE, 0 },
                { "\"timeZone\":\"a_b-c.d/...\"", ZONE, 0 },
                { "\"timeZone\":\"\"", 0, 1 },
                { "\"timeZone\":\"/UTC\"", 0, 1 },
                { "\"timeZone\":\"Etc//UTC\"", 0, 1 },
                { "\"timeZone\":\"Etc/\"", 0, 1 },
                { "\"timeZone\":\"./UTC\"", 0, 1 },
                { "\"timeZone\":\"Etc/../UTC\"", 0, 1 },
                { "\"timeZone\":\"Etc/UTC:\"", 0, 1 },
                { "\"timeZone\":\"Etc/U C\"", 0, 1 },
                { "\"environment\":[\"a_Z9=\\tx\"]", ENV, 0 },
                { "\"environment\":[\"A=\\u001f\"]", ENV, 1 },
                { "\"environment\":[\"A=\\u007f\"]", ENV, 1 },
                { "\"environment\":[\"A-B=x\"]", ENV, 1 },
                { "\"environment\":[\"A B=x\"]", ENV, 1 },
                { "\"environment\":\"A=x\"", 0, 1 },
                { "\"preferredLanguage\":\"...\"", LANG, 0 },
                { "\"preferredLanguage\":\".\"", 0, 1 },
                { "\"preferredLanguage\":\"..\"", 0, 1 },
                { "\"preferredLanguage\":\"\"", 0, 1 },
                { "\"niceLevel\":-20", NICE, 0 },
                { "\"niceLevel\":19", NICE, 0 },
                { "\"niceLevel\":-21", 0, 1 },
                { "\"niceLevel\":20", 0, 1 },
                { "\"resourceLimits\":{\"RLIMIT_CPU\":{\"cur\":7,\"max\":7}}", LIMITS, 0 },
                { "\"resourceLimits\":{\"RLIMIT_CPU\":{\"cur\":null,\"max\":null}}", LIMITS, 0 },
                { "\"resourceLimits\":{\"RLIMIT_CPU\":{\"cur\":8,\"max\":7}}", 0, 1 },
                { "\"resourceLimits\":{\"RLIMIT_CPU\":{\"cur\":null,\"max\":7}}", 0, 1 },
                { "\"resourceLimits\":{\"RLIMIT_CPU\":7}", 0, 1 },
                { "\"resourceLimits\":7", 0, 1 },
                { "\"resourceLimits\":[{\"cur\":7,\"max\":7}]", 0, 1 },
                { "\"capabilityBoundingSet\":{\"0\":\"CAP_CHOWN\"}", 0, 1 },
                { "\"capabilityBoundingSet\":7", 0, 1 },
                { "\"capabilityBoundingSet\":[\"62\"]", CAPS, 0 },
                { "\"capabilityBoundingSet\":[\"63\"]", CAPS, 1 },
                /* A section can take back these as well. */
                { "\"capabilityBoundingSet\":[]," "\"resourceLimits\":{\"RLIMIT_CPU\":{\"cur\":7,\"max\":7}},"
                  "\"niceLevel\":5,\"perMachine\":[{\"matchHostname\":\"box\",\"capabilityBoundingSet\":null,"
                  "\"resourceLimits\":null,\"niceLevel\":null}]", 0, 0 },
                /* What may match is a string, or one in an array. */
                { "\"perMachine\":[{\"matchHostname\":{\"x\":\"box\"},\"umask\":63}]", 0, 0 },
                { "\"perMachine\":[{\"matchHostname\":[[\"box\"]],\"umask\":63}]", 0, 0 },
                { "\"perMachine\":[{\"matchHostname\":\"BOX\",\"umask\":63}]", 0, 0 },
                { "\"perMachine\":[{\"umask\":63}]", 0, 0 },
                { "\"perMachine\":{\"matchHostname\":\"box\",\"umask\":63}", 0, 1 },
                /* An ID that differs in its last digit, or goes on after it. */
                { "\"perMachine\":[{\"matchMachineId\":\"0123456789abcdef0123456789abcdee\",\"umask\":63}]", 0, 0 },
                { "\"perMachine\":[{\"matchMachineId\":\"0123456789abcdef0123456789abcdef0\",\"umask\":63}]", 0, 0 },
        };
        struct slpam_user_record r;
        char json[512], zone[257];

        for (size_t i = 0; i < SLPAM_TEST_N(fields); i++) {
                int given;

                snprintf(json, sizeof(json), "{\"userName\":\"alice\",%s}", fields[i].field);
                if (parse_record(json, "0123456789abcdef0123456789abcdef", "box", &r) != 0) {
                        EXPECT(fields[i].field, false);
                        continue;
                }
                given = (r.have_umask ? UMASK : 0) | (r.environment != NULL ? ENV : 0) |
                        (r.email_address != NULL ? EMAIL : 0) | (r.time_zone != NULL ? ZONE : 0) |
                        (r.languages != NULL ? LANG : 0) | (r.have_nice ? NICE : 0) |
                        (r.capability_bounding_set != SLPAM_CAPS_UNSET ? CAPS : 0);
                for (int k = 0; k < SLPAM_RLIMIT_COUNT; k++)
                        given |= r.have_rlimit[k] ? LIMITS : 0;
                EXPECT(fields[i].field, given == fields[i].given && record_warnings == fields[i].warnings);
                if (given == ENV)
                        EXPECT(fields[i].field, (r.environment[0] == NULL) == (fields[i].warnings == 1));
                slpam_user_record_free(&r);
        }
        for (size_t n = 255; n <= 256; n++) {
                memset(zone, 'a', n);
                zone[n] = '\0';
                snprintf(json, sizeof(json), "{\"userName\":\"alice\",\"timeZone\":\"%s\"}", zone);
                EXPECT("a long time zone", parse_record(json, NULL, NULL, &r) == 0);
                EXPECT("a long time zone: 255 bytes at most", (r.time_zone != NULL) == (n == 255));
                slpam_user_record_free(&r);
        }
        /* No host name: that it is not another's is not known. */
        EXPECT("no host name", parse_record(
                "{\"userName\":\"alice\",\"perMachine\":[{\"matchNotHostname\":\"other\",\"umask\":63},"
                "{\"matchHostname\":\"box\",\"umask\":63}]}", NULL, NULL, &r) == 0 && !r.have_umask);
        slpam_user_record_free(&r);
}

/* userName and realm against the name PAM has. */
static void test_user_record_names(void)
{
        static const struct { const char *user, *json; bool want; } names[] = {
                { "alice@example.org", "{\"userName\":\"alice\",\"realm\":\"example.org\",\"uid\":1000}", true },
                { "alice.example.org", "{\"userName\":\"alice\",\"realm\":\"example.org\",\"uid\":1000}", false },
                { "alice@example.org2", "{\"userName\":\"alice\",\"realm\":\"example.org\",\"uid\":1000}", false },
                { "alice2", "{\"userName\":\"alice\",\"realm\":\"example.org\",\"uid\":1000}", false },
                { "alice@", "{\"userName\":\"alice\",\"realm\":\"\",\"uid\":1000}", false },
                { "alice@", "{\"userName\":\"alice\",\"uid\":1000}", false },
                { "@example.org", "{\"userName\":\"\",\"realm\":\"example.org\",\"uid\":1000}", false },
                { "alice", "{\"userName\":\"Alice\",\"uid\":1000}", false },
        };

        for (size_t i = 0; i < SLPAM_TEST_N(names); i++) {
                struct slpam_user_record r;
                int e = slpam_user_record_parse(names[i].json, strlen(names[i].json), names[i].user, NULL, NULL, &r,
                                                NULL, NULL, NULL, 0);

                EXPECT(names[i].user, e == (names[i].want ? 0 : -EINVAL));
                if (e == 0)
                        slpam_user_record_free(&r);
        }
}

/* The file a record or the machine ID is in: `size` bytes, the text and then spaces. */
static void put_file(const char *path, const char *text, size_t size, mode_t mode)
{
        FILE *f = fopen(path, "w");
        size_t n = strlen(text);

        if (f == NULL || (size > n ? fprintf(f, "%s%*s", text, (int) (size - n), "") : fputs(text, f)) < 0 ||
            fclose(f) != 0 || chmod(path, mode) < 0) {
                printf("FAIL cannot write %s: %s\n", path, strerror(errno));
                failures++;
        }
}

static int load_record(const char *user, struct slpam_user_record *r)
{
        char *path = NULL;
        int e;

        alarm(10);      /* a FIFO opened to wait for its writer would hold a login */
        e = slpam_user_record_load(user, r, &path, NULL, NULL, NULL, 0);
        alarm(0);
        EXPECT("load: the path is told of any file there is", (path != NULL) == (e != -ENOENT));
        free(path);
        return e;
}

static bool loads(const char *user, int want, bool with_umask)
{
        struct slpam_user_record r;
        int e = load_record(user, &r);
        bool ok = e == want && (e != 0 || r.have_umask == with_umask);

        if (e == 0)
                slpam_user_record_free(&r);
        return ok;
}

/* The files themselves: the tests' root for them is the working directory. */
static void test_user_record_files(void)
{
#define ALICE "{\"userName\":\"alice\",\"umask\":63}"
#define FIRST "etc/userdb/alice.user"
#define LAST "usr/lib/userdb/alice.user"
        static const char *const dirs[] = { "etc", "etc/userdb", "usr", "usr/lib", "usr/lib/userdb" };
        static const char *const left[] = { "outside.user", LAST, "etc/machine-id" };
        char dir[] = "/tmp/slpam-userdb-XXXXXX", name[300], file[320], json[400];
        const char *whole = "0123456789abcdef0123456789abcdef\n";

        if (mkdtemp(dir) == NULL || chdir(dir) < 0) {
                printf("FAIL no directory for records: %s\n", strerror(errno));
                failures++;
                return;
        }
        for (size_t i = 0; i < SLPAM_TEST_N(dirs); i++)
                EXPECT(dirs[i], mkdir(dirs[i], 0755) == 0);
        EXPECT("load: none", loads("alice", -ENOENT, false));
        put_file(LAST, ALICE, 0, 0644);
        EXPECT("load: the last directory", loads("alice", 0, true));

        /* Whose the file is, and who else may write it. */
        put_file(FIRST, ALICE, 0, 0644);
        EXPECT("load: ours", loads("alice", 0, true));
        for (mode_t bit = 1; bit <= 04000; bit <<= 1) {
                put_file(FIRST, ALICE, 0, 0600 | bit);
                EXPECT("load: writable by the group or by others",
                       loads("alice", bit == 020 || bit == 02 ? -EPERM : 0, true));
        }
        if (geteuid() == 0) {
                EXPECT("load", chown(FIRST, 65534, 0) == 0 && chmod(FIRST, 0644) == 0);
                EXPECT("load: another user's", loads("alice", -EPERM, false));
                EXPECT("load", chown(FIRST, 0, 0) == 0 && chmod(dir, 0755) == 0 && seteuid(65534) == 0);
                EXPECT("load: root's, read by a user", loads("alice", 0, true));
                /* Changing the user takes the second away, and LeakSanitizer needs it. */
                EXPECT("load", seteuid(0) == 0 && prctl(PR_SET_DUMPABLE, 1) == 0);
        }

        put_file(FIRST, ALICE, 1 << 20, 0644);
        EXPECT("load: 1 MiB", loads("alice", 0, true));
        put_file(FIRST, ALICE, (1 << 20) + 1, 0644);
        EXPECT("load: more than 1 MiB", loads("alice", -E2BIG, false));
        /* Not read to find that out: it would not fit in memory. */
        EXPECT("load: a very large file", truncate(FIRST, (off_t) 1 << 40) < 0 || loads("alice", -E2BIG, false));
        /* One that is there and cannot be used hides those further down: they are not its fallback. */
        EXPECT("load", unlink(FIRST) == 0 && mkfifo(FIRST, 0644) == 0);
        EXPECT("load: a FIFO", loads("alice", -EINVAL, false));
        EXPECT("load", unlink(FIRST) == 0 && mkdir(FIRST, 0755) == 0);
        EXPECT("load: a directory", loads("alice", -EINVAL, false));
        EXPECT("load", rmdir(FIRST) == 0 && symlink("alice.user", FIRST) == 0);
        EXPECT("load: a link to itself", loads("alice", -ELOOP, false));
        EXPECT("load", unlink(FIRST) == 0);

        /* A user name is a file name, or there is no record. */
        put_file("outside.user", "{\"userName\":\"../../outside\"}", 0, 0644);
        EXPECT("load: a name with a slash", loads("../../outside", -ENOENT, false));
        for (size_t n = 250; n <= 251; n++) {
                memset(name, 'a', n);
                name[n] = '\0';
                snprintf(file, sizeof(file), "etc/userdb/%s.user", name);
                snprintf(json, sizeof(json), "{\"userName\":\"%s\"}", name);
                if (n == 250)
                        put_file(file, json, 0, 0644);
                EXPECT("load: a long name", loads(name, n == 250 ? 0 : -ENOENT, false));
                (void) unlink(file);
        }

        /* Which machine this is. */
        put_file(LAST, "{\"userName\":\"alice\",\"perMachine\":[{\"matchMachineId\":"
                       "\"0123456789abcdef0123456789abcdef\",\"umask\":63}]}", 0, 0644);
        EXPECT("machine id: none", loads("alice", 0, false));
        put_file("etc/machine-id", whole, 0, 0644);
        EXPECT("machine id", loads("alice", 0, true));
        /* Cut short. */
        put_file("etc/machine-id", "0123456789abcdef0123456789abcde", 0, 0644);
        EXPECT("machine id: a digit short", loads("alice", 0, false));
        put_file(LAST, "{\"userName\":\"alice\",\"perMachine\":[{\"matchNotMachineId\":"
                       "\"0123456789abcdef0123456789abcdef\",\"umask\":63}]}", 0, 0644);
        put_file("etc/machine-id", "fedcba9876543210fedcba9876543210\n", 0, 0644);
        EXPECT("machine id: another", loads("alice", 0, true));
        put_file("etc/machine-id", "uninitialized, says the installer\n", 0, 0644);
        EXPECT("machine id: words", loads("alice", 0, false));

        for (size_t i = 0; i < SLPAM_TEST_N(left); i++)
                EXPECT(left[i], unlink(left[i]) == 0);
        for (size_t i = SLPAM_TEST_N(dirs); i > 0; i--)
                EXPECT(dirs[i - 1], rmdir(dirs[i - 1]) == 0);
        EXPECT("the directory", chdir("/") == 0 && rmdir(dir) == 0);
#undef ALICE
#undef FIRST
#undef LAST
}

/* What $TZ and $LANG are only set to when it is installed. */
static void test_installed(void)
{
        EXPECT("no locale", !slpam_locale_installed(NULL) && !slpam_locale_installed(""));
#ifdef __GLIBC__ /* musl takes any name for a locale it has. */
        EXPECT("not a locale here", !slpam_locale_installed("xx_XX.UTF-8"));
#endif
        EXPECT("no zone", !slpam_time_zone_installed(NULL) && !slpam_time_zone_installed("Not/There"));
        if (access("/usr/share/zoneinfo/UTC", R_OK) == 0) {
                EXPECT("UTC", slpam_time_zone_installed("UTC"));
                EXPECT("UTC, the long way", !slpam_time_zone_installed("../zoneinfo/UTC"));
        }
        /* In the same directory, and not a zone. */
        EXPECT("a list of zones", !slpam_time_zone_installed("zone.tab") &&
                                  !slpam_time_zone_installed("iso3166.tab") &&
                                  !slpam_time_zone_installed("tzdata.zi"));
        EXPECT("a directory of zones", !slpam_time_zone_installed("Europe"));
}

static void test_class_fallback(void)
{
        static const struct { const char *in, *want; } cases[] = {
                { "user-early", "user" }, { "user-light", "user" }, { "user-early-light", "user" },
                { "user-incomplete", "user" }, { "background-light", "background" },
                { "user", NULL }, { "greeter", NULL }, { "background", NULL }, { NULL, NULL },
                { "manager", "background" }, { "manager-early", "background" },
        };

        for (size_t i = 0; i < SLPAM_TEST_N(cases); i++) {
                const char *got = slpam_class_fallback(cases[i].in);

                if ((got == NULL) != (cases[i].want == NULL) || (got != NULL && strcmp(got, cases[i].want) != 0)) {
                        printf("FAIL class_fallback(%s) = %s\n", show(cases[i].in), show(got));
                        failures++;
                }
        }
}

static void test_migrate(void)
{
        static const struct { const char *in, *want; int rc; } cases[] = {
                { "session optional pam_elogind.so", "session optional pam_slinit.so", 1 },
                { "-session\toptional\tpam_systemd.so ", "-session\toptional\tpam_slinit.so ", 1 },
                { "Session required /lib/security/pam_elogind.so class=greeter # pam_systemd.so",
                  "Session required /lib/security/pam_slinit.so class=greeter # pam_systemd.so", 1 },
                { "session [success=1 default=ignore] pam_systemd.so debug",
                  "session [success=1 default=ignore] pam_slinit.so debug", 1 },
                { "session [a \\] b] pam_elogind.so", "session [a \\] b] pam_slinit.so", 1 },
                /* Not ours: another type, an include, a comment, a lookalike, already done. */
                { "auth optional pam_elogind.so", NULL, 0 },
                { "session include pam_elogind.so", NULL, 0 },
                { "# session optional pam_elogind.so", NULL, 0 },
                { "session optional # pam_elogind.so", NULL, 0 },
                { "session optional pam_elogind.so.bak", NULL, 0 },
                { "session optional pam_slinit.so", NULL, 0 },
                { "", NULL, 0 },
                /* The module is on the next line: a person's job. */
                { "session optional \\", NULL, -1 },
                { "session optional # \\", NULL, 0 },
                /* A bracketed module token: libpam reads it shifted; left to a person. */
                { "session optional [x\\]y/pam_systemd.so", NULL, -1 },
        };

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                char *out = NULL;
                int rc = slpam_migrate_line(cases[i].in, &out);

                if (rc != cases[i].rc) {
                        printf("FAIL migrate(%s) = %d, want %d\n", cases[i].in, rc, cases[i].rc);
                        failures++;
                } else if (rc == 1)
                        expect_str(cases[i].in, "migrated", out, cases[i].want);
                else if (out != NULL) {
                        printf("FAIL migrate(%s) set out without a rewrite\n", cases[i].in);
                        failures++;
                }
                free(out);
        }
}

int main(void)
{
        static const struct tcase cases[] = {
                { "console login on tty1", { .tty = "tty1" },
                  "tty", "user", "tty1", NULL, 0, 0 },
                { "/dev/ prefix dropped", { .tty = "/dev/tty2" },
                  "tty", "user", "tty2", NULL, 0, 0 },
                { "X display in PAM_TTY", { .tty = ":0" },
                  "x11", "user", NULL, ":0", 0, 0 },
                { "X display item wins", { .tty = ":1", .display = ":0" },
                  "x11", "user", NULL, ":0", 0, 0 },
                { "cron", { .tty = "cron" },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                { "cron keeps a given class", { .tty = "cron", .session_class = "user" },
                  "unspecified", "user", NULL, NULL, 0, 0 },
                { "sshd before its pty", { .tty = "ssh", .remote_host = "10.0.0.5" },
                  "tty", "user", NULL, NULL, 0, 1 },
                { "nothing at all", { 0 },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                { "greeter by environment", { .tty = "tty7", .session_class = "greeter" },
                  "tty", "greeter", "tty7", NULL, 0, 0 },
                { "wayland type kept", { .tty = "tty2", .type = "wayland" },
                  "wayland", "user", "tty2", NULL, 0, 0 },
                { "vtnr dropped off seat0", { .seat = "seat1", .vtnr = 3 },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                { "vtnr kept on seat0", { .seat = "seat0", .vtnr = 3, .tty = "tty3" },
                  "tty", "user", "tty3", NULL, 3, 0 },
                { "localhost is not remote", { .tty = "pts/0", .remote_host = "LOCALHOST" },
                  "tty", "user", "pts/0", NULL, 0, 0 },
                { "::1 is remote: it may be a tunnel", { .remote_host = "::1" },
                  "unspecified", "background", NULL, NULL, 0, 1 },
                { "127.0.0.1 is remote too", { .tty = "ssh", .remote_host = "127.0.0.1" },
                  "tty", "user", NULL, NULL, 0, 1 },
                { "incomplete user", { .tty = "tty1", .incomplete = true },
                  "tty", "user-incomplete", "tty1", NULL, 0, 0 },
                { "incomplete, class left to the module", { .tty = ":0", .incomplete = true },
                  "x11", "user-incomplete", NULL, ":0", 0, 0 },
                { "incomplete greeter stays a greeter",
                  { .tty = "tty7", .session_class = "greeter", .incomplete = true },
                  "tty", "greeter", "tty7", NULL, 0, 0 },
                { "incomplete background stays background", { .incomplete = true },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                /* The class pam_systemd picks when none was asked for. */
                { "root on a console", { .tty = "tty1", .uid = 0, .disposition = SLPAM_USER_INTRINSIC },
                  "tty", "user-early", "tty1", NULL, 0, 0 },
                { "a system user on a console", { .tty = "tty1", .uid = 120, .disposition = SLPAM_USER_SYSTEM },
                  "tty", "user-light", "tty1", NULL, 0, 0 },
                { "a system user's graphical session",
                  { .tty = "tty1", .type = "wayland", .uid = 120, .disposition = SLPAM_USER_SYSTEM },
                  "wayland", "user", "tty1", NULL, 0, 0 },
                { "root's X session is early too", { .tty = ":0", .uid = 0, .disposition = SLPAM_USER_INTRINSIC },
                  "x11", "user-early", NULL, ":0", 0, 0 },
                { "nobody is intrinsic, not root", { .tty = "tty1", .uid = 65534, .disposition = SLPAM_USER_INTRINSIC },
                  "tty", "user-light", "tty1", NULL, 0, 0 },
                { "a system user in the background", { .uid = 120, .disposition = SLPAM_USER_SYSTEM },
                  "unspecified", "background-light", NULL, NULL, 0, 0 },
                { "a dynamic user", { .tty = "pts/1", .uid = 61200, .disposition = SLPAM_USER_DYNAMIC },
                  "tty", "user-light", "pts/1", NULL, 0, 0 },
                { "a regular user", { .tty = "tty2", .uid = 1000, .disposition = SLPAM_USER_REGULAR },
                  "tty", "user", "tty2", NULL, 0, 0 },
                { "a regular user into an area",
                  { .tty = "tty2", .uid = 1000, .disposition = SLPAM_USER_REGULAR, .area = "work" },
                  "tty", "user-light", "tty2", NULL, 0, 0 },
                { "a regular user's background job in an area",
                  { .uid = 1000, .disposition = SLPAM_USER_REGULAR, .area = "work" },
                  "unspecified", "background-light", NULL, NULL, 0, 0 },
                { "root over ssh keeps the class ssh sets",
                  { .tty = "ssh", .remote_host = "10.0.0.5", .uid = 0, .disposition = SLPAM_USER_INTRINSIC },
                  "tty", "user", NULL, NULL, 0, 1 },
                { "root's cron job keeps background",
                  { .tty = "cron", .uid = 0, .disposition = SLPAM_USER_INTRINSIC },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                { "a class asked for is kept",
                  { .tty = "tty1", .session_class = "user", .uid = 0, .disposition = SLPAM_USER_INTRINSIC },
                  "tty", "user", "tty1", NULL, 0, 0 },
                { "a container user is left alone",
                  { .tty = "tty1", .uid = 600000, .disposition = SLPAM_USER_CONTAINER },
                  "tty", "user", "tty1", NULL, 0, 0 },
                /* The PAM stack a user's service manager is started through. */
                { "a user's service manager",
                  { .service = "systemd-user", .uid = 1000, .disposition = SLPAM_USER_REGULAR },
                  "unspecified", "manager", NULL, NULL, 0, 0 },
                { "root's service manager, with a tty and a type left in the environment",
                  { .service = "systemd-user", .tty = "tty1", .type = "wayland", .uid = 0,
                    .disposition = SLPAM_USER_INTRINSIC },
                  "unspecified", "manager-early", NULL, NULL, 0, 0 },
                { "a system user's service manager",
                  { .service = "systemd-user", .uid = 120, .disposition = SLPAM_USER_SYSTEM },
                  "unspecified", "manager-early", NULL, NULL, 0, 0 },
                { "a service manager's stack with a class asked for",
                  { .service = "systemd-user", .session_class = "background", .uid = 1000,
                    .disposition = SLPAM_USER_REGULAR },
                  "unspecified", "background", NULL, NULL, 0, 0 },
                { "root, incomplete: early, not incomplete",
                  { .tty = "tty1", .uid = 0, .disposition = SLPAM_USER_INTRINSIC, .incomplete = true },
                  "tty", "user-early", "tty1", NULL, 0, 0 },
        };

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                const struct tcase *t = &cases[i];
                struct slpam_context c = t->in;

                slpam_context_settle(&c);
                expect_str(t->name, "type", c.type, t->type);
                expect_str(t->name, "class", c.session_class, t->session_class);
                expect_str(t->name, "tty", c.tty, t->tty);
                expect_str(t->name, "display", c.display, t->display);
                if (c.vtnr != t->vtnr) {
                        printf("FAIL %s: vtnr = %u, want %u\n", t->name, (unsigned) c.vtnr, t->vtnr);
                        failures++;
                }
                if ((int) c.remote != t->remote) {
                        printf("FAIL %s: remote = %d, want %d\n", t->name, c.remote, t->remote);
                        failures++;
                }
        }

        {
                struct slpam_context c = { .tty = "tty1", .incomplete = true };

                slpam_context_settle(&c);
                if (slpam_context_incomplete_ignored(&c)) {
                        printf("FAIL incomplete user reported as ignored\n");
                        failures++;
                }
                c = (struct slpam_context) { .session_class = "greeter", .incomplete = true };
                slpam_context_settle(&c);
                if (!slpam_context_incomplete_ignored(&c)) {
                        printf("FAIL incomplete greeter not reported as ignored\n");
                        failures++;
                }
                c = (struct slpam_context) { .tty = "tty1" };
                slpam_context_settle(&c);
                if (slpam_context_incomplete_ignored(&c)) {
                        printf("FAIL a complete session reported as ignored\n");
                        failures++;
                }
        }

        static const struct { uint32_t uid; enum slpam_disposition want; } dispositions[] = {
                { 0, SLPAM_USER_INTRINSIC }, { 65534, SLPAM_USER_INTRINSIC }, { 1, SLPAM_USER_SYSTEM },
                { 999, SLPAM_USER_SYSTEM }, { 1000, SLPAM_USER_REGULAR }, { 60577, SLPAM_USER_REGULAR },
                { 60578, SLPAM_USER_DYNAMIC }, { 60705, SLPAM_USER_DYNAMIC }, { 60706, SLPAM_USER_REGULAR },
                { 61183, SLPAM_USER_REGULAR }, { 61184, SLPAM_USER_DYNAMIC }, { 65519, SLPAM_USER_DYNAMIC },
                { 65520, SLPAM_USER_REGULAR }, { 524287, SLPAM_USER_REGULAR }, { 524288, SLPAM_USER_CONTAINER },
                { 1879048191, SLPAM_USER_CONTAINER }, { 1879048192, SLPAM_USER_REGULAR },
                { 2147352576, SLPAM_USER_FOREIGN }, { 2147418111, SLPAM_USER_FOREIGN },
                { 2147418112, SLPAM_USER_REGULAR }, { 2147483648u, SLPAM_USER_RESERVED },
        };
        for (size_t i = 0; i < SLPAM_TEST_N(dispositions); i++)
                if (slpam_disposition_from_uid(dispositions[i].uid) != dispositions[i].want) {
                        printf("FAIL disposition(%u) = %d, want %d\n", (unsigned) dispositions[i].uid,
                               (int) slpam_disposition_from_uid(dispositions[i].uid), (int) dispositions[i].want);
                        failures++;
                }

        static const struct { const char *in; uint32_t want; } vtnrs[] = {
                { "1", 1 }, { "63", 63 }, { "", 0 }, { NULL, 0 }, { "3abc", 0 },
                { "-1", 0 }, { " 2", 0 }, { "4294967295", 4294967295u }, { "4294967296", 0 },
                { "4294967297", 0 }, { "18446744073709551617", 0 }, { "1:", 0 },
        };
        for (size_t i = 0; i < sizeof(vtnrs) / sizeof(vtnrs[0]); i++)
                if (slpam_parse_vtnr(vtnrs[i].in) != vtnrs[i].want) {
                        printf("FAIL parse_vtnr(%s) = %u, want %u\n", show(vtnrs[i].in),
                               (unsigned) slpam_parse_vtnr(vtnrs[i].in), (unsigned) vtnrs[i].want);
                        failures++;
                }

        static const struct { const char *in; bool want; } hosts[] = {
                { "localhost", true }, { "LocalHost.", true }, { "localhost.localdomain", true },
                { "localhost.LOCALDOMAIN.", true }, { "box.localhost", true }, { "box.localhost.", true },
                { "box.localhost.localdomain", true }, { "box.localhost.localdomain.", true },
                { "127.0.0.1", false }, { "::1", false }, { "localhost6", false }, { "", false },
                { NULL, false }, { ".", false }, { "localdomain", false }, { ".localdomain", false },
                { "notlocalhost", false }, { "localhost.example.org", false }, { "localhost..", false },
                { "localhost.localdomain.localdomain", false },
        };
        for (size_t i = 0; i < SLPAM_TEST_N(hosts); i++)
                if (slpam_is_localhost(hosts[i].in) != hosts[i].want) {
                        printf("FAIL is_localhost(%s), want %d\n", show(hosts[i].in), (int) hosts[i].want);
                        failures++;
                }

        static const struct { const char *name, *in; uint32_t want; } stats[] = {
                { "Xorg on tty7", "812 (Xorg) S 790 812 812 1031 812 4194560 1 0", 7 },
                { "comm with ') '", "9 (a) b) c) S 1 9 9 1026 9 0", 2 },
                { "no controlling tty", "5 (Xorg) S 1 5 5 0 -1 0", 0 },
                { "a pty is not a VT", "5 (Xvnc) S 1 5 5 34816 5 0", 0 },
                { "nor is the fourth", "5 (Xvnc) S 1 5 5 34819 5 0", 0 },
                { "tty0 is not a VT number", "5 (X) S 1 5 5 1024 5 0", 0 },
                { "ttyS0 is not a VT", "5 (X) S 1 5 5 1088 5 0", 0 },
                { "truncated", "5 (X) S 1", 0 },
                { "empty", "", 0 },
                { "null", NULL, 0 },
        };
        for (size_t i = 0; i < sizeof(stats) / sizeof(stats[0]); i++)
                if (slpam_vtnr_from_stat(stats[i].in) != stats[i].want) {
                        printf("FAIL vtnr_from_stat %s = %u, want %u\n", stats[i].name,
                               (unsigned) slpam_vtnr_from_stat(stats[i].in), (unsigned) stats[i].want);
                        failures++;
                }

        test_options();
        test_caps();
        test_caps_applied();
        test_resources();
        test_osc();
        test_area();
        test_area_runtime();
        test_migrate();
        test_daemon_accepts();
        test_user_record();
        test_user_record_fields();
        test_user_record_names();
        test_user_record_files();
        test_installed();
        test_class_fallback();
        test_bus_unix_socket();
        test_escape();

        if (failures == 0)
                printf("ok: %zu table cases, options, capabilities, resources, osc, area and migrate\n", sizeof(cases) / sizeof(cases[0]) +
                       sizeof(vtnrs) / sizeof(vtnrs[0]) + sizeof(stats) / sizeof(stats[0]));
        return failures != 0;
}
