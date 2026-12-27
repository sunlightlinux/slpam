/* SPDX-License-Identifier: Apache-2.0 */

/*
 * libFuzzer harness for every parser in the module that takes a string
 * from outside: a pam.d line's arguments, a capability list, the resource
 * limits another module hands over, the PAM items and XDG_* variables a
 * session is described from, /proc/<pid>/stat, the OSC escaping of
 * strings the user chose, JSON user records, and the login daemon's
 * Varlink replies.
 *
 * The first byte picks the parser; the rest is its input. Besides "does
 * not crash under ASan and UBSan", each target checks the promises its
 * header makes — a permyriad is at most 10000, a parse that fails leaves
 * its output alone, an escaped value carries no byte that could end the
 * sequence — and aborts when one is broken, so the fuzzer reports it.
 *
 *   make fuzz FUZZ_SECONDS=60
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "area.h"
#include "caps.h"
#include "context.h"
#include "json.h"
#include "options.h"
#include "osc.h"
#include "resources.h"
#include "userrecord.h"
#include "varlinkmsg.h"
#include "../../tools/migrate.h"
#include "../../tools/pamconf.h"
#include "../../tools/pammod.h"
#include "../../tools/pamstack.h"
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
 * libpam's own line reading and tokenising, as ported for slpam-audit, the
 * older and the newer: every logical line has something in it and starts on
 * one of the physical lines read since the last, the older's fits its
 * buffer, and every token lies inside the line.
 */
static void fuzz_pamconf(const char *data, size_t len)
{
        for (int whole = 0; whole < 2; whole++) {
                struct pam_reader r = { .f = fmemopen((void *) data, len, "r"), .whole_lines = whole };
                int lines = 0, before = 0;

                if (r.f == NULL)
                        return;
                while (pam_read_line(&r) > 0 && lines++ < 10000) {
                        char *next = NULL, *t;
                        size_t n = strlen(r.line);

                        CHECK(n > 0 && (whole ? n <= len : n < PAM_BUF_SIZE));
                        CHECK(!whole || (r.first > before && r.first <= r.phys && r.split == 0));
                        before = r.phys;
                        for (t = pam_strtok(r.line, &next); t != NULL; t = pam_strtok(NULL, &next))
                                CHECK(t >= r.line && t <= r.line + n);
                }
                pam_reader_free(&r);
                fclose(r.f);
        }
}

/*
 * A shared object, as slpam-audit takes modules and libpam from a disk it
 * did not write. In a block of its own size, so that a read past it shows.
 */
static void fuzz_pammod(const char *data, size_t len)
{
        char *copy = malloc(len > 0 ? len : 1);
        struct elf_file f;
        const char *str;
        size_t at = 0, was = 0;

        if (copy == NULL)
                return;
        memcpy(copy, data, len);
        if (elf_open(&f, copy, len)) {
                int r = elf_defines(&f, "pam_sm_open_session");

                CHECK(r >= -1 && r <= 1);
                CHECK(elf_same_kind(&f, &f));
                elf_problem(&f, len);
                elf_problem(&f, (uint64_t) len + 1000);
                while ((str = elf_next_needed(&f, &at)) != NULL)
                        CHECK(str + strlen(str) < copy + len);
                at = 0;
                while ((str = elf_next_string(&f, &at)) != NULL) {
                        CHECK(at > was && at <= len && *str != '\0' && str + strlen(str) + 1 == copy + at);
                        was = at;
                }
        }
        free(copy);
}

/*
 * slpam-audit's walk of a stack. Each line is a handler: the first
 * character its kind, the second whether it is a level up or down from the
 * one before, the rest its control. What a run allows more answers in can
 * only let more logins in, and get to more lines.
 */
static void fuzz_pamstack(const char *data, size_t len)
{
        static struct pam_handler h[4096];
        unsigned char usual[4096] = { 0 }, any[4096] = { 0 };
        char *copy = malloc(len + 1), *line, *save = NULL;
        enum pam_verdict v, w;
        size_t n = 0;

        if (copy == NULL)
                return;
        memcpy(copy, data, len);
        copy[len] = '\0';
        for (line = strtok_r(copy, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
                int level = n > 0 ? h[n - 1].level : 0;

                if (strlen(line) < 2)
                        continue;
                memset(&h[n], 0, sizeof(h[n]));
                h[n].kind = (enum pam_handler_kind) ((unsigned char) line[0] % (HANDLER_SUBSTACK + 1));
                h[n].answer = h[n].kind == HANDLER_MISSING ? ANSWER_MODULE_UNKNOWN :
                              h[n].kind == HANDLER_MUST_FAIL ? ANSWER_PERM_DENIED :
                              h[n].kind == HANDLER_DENY ? ANSWER_AUTH_ERR :
                              h[n].kind == HANDLER_IGNORE ? ANSWER_IGNORE : ANSWER_SUCCESS;
                h[n].no_setcred = h[n].kind == HANDLER_MODULE && (line[1] & 16) != 0;
                if (n > 0 && h[n - 1].kind == HANDLER_SUBSTACK && level < PAM_LEVELS - 1 && line[1] % 4 != 0)
                        level++;
                else if (level > 0 && line[1] % 4 == 1)
                        level--;
                h[n].level = level;
                h[n].unread = !pam_read_control(line + 2, (line[1] & 32) != 0, h[n].actions);
                for (int i = 0; i < PAM_ANSWERS; i++)
                        CHECK(h[n].actions[i] != ACTION_UNSET && (!h[n].unread || h[n].actions[i] == ACTION_BAD));
                n++;
        }
        free(copy);
        for (int call = 0; call < 3; call++) {
                struct pam_run run = { .setcred = call > 0, .jump_is_ok = call > 1 };

                v = pam_stack_run(h, n, &run, usual);
                run.any_installed = true;
                w = pam_stack_run(h, n, &run, any);
                CHECK(v != STACK_LETS_IN || w != STACK_REFUSES);
                for (size_t i = 0; v != STACK_TOO_LARGE && w != STACK_TOO_LARGE && i < n; i++)
                        CHECK((usual[i] & ~any[i]) == 0);
                run.any_broken = run.any_denied = true;
                v = pam_stack_run(h, n, &run, NULL);
                CHECK(w != STACK_LETS_IN || v != STACK_REFUSES);
                run.one_fails = true;
                run.which = n / 2;
                (void) pam_stack_run(h, n, &run, NULL);
        }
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

/*
 * Valid UTF-8 without NUL, decoded the long way round rather than by
 * json.c's range table, so that the two would have to be wrong alike.
 */
static bool utf8_ok(const char *s)
{
        const unsigned char *p = (const unsigned char *) s;

        while (*p != '\0') {
                uint32_t cp, min;
                int more;

                if (*p < 0x80) {
                        p++;
                        continue;
                } else if ((*p & 0xe0) == 0xc0) {
                        cp = *p & 0x1f, more = 1, min = 0x80;
                } else if ((*p & 0xf0) == 0xe0) {
                        cp = *p & 0x0f, more = 2, min = 0x800;
                } else if ((*p & 0xf8) == 0xf0) {
                        cp = *p & 0x07, more = 3, min = 0x10000;
                } else
                        return false;
                p++;
                for (int i = 0; i < more; i++, p++) {
                        if ((*p & 0xc0) != 0x80)
                                return false;
                        cp = cp << 6 | (*p & 0x3f);
                }
                if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
                        return false;
        }
        return true;
}

/*
 * Every node of a parsed tree, through every getter: the walk ends (it
 * cannot nest deeper than the limit or hold more values than there were
 * bytes), strings and keys are valid UTF-8 with no NUL, and since keys are
 * unique, looking a key up finds its own member.
 */
static void json_walk(const struct slpam_json *v, unsigned depth, size_t *nodes, size_t size)
{
        enum slpam_json_type t = slpam_json_type(v);
        size_t n = slpam_json_length(v);
        uint64_t u;
        int64_t i64;
        bool b;
        int ru = slpam_json_uint64(v, &u), ri = slpam_json_int64(v, &i64);

        CHECK(v != NULL && t <= SLPAM_JSON_OBJECT);
        CHECK(depth <= SLPAM_JSON_MAX_DEPTH);
        CHECK(++*nodes <= size);
        CHECK((slpam_json_string(v) != NULL) == (t == SLPAM_JSON_STRING));
        CHECK(slpam_json_string(v) == NULL || utf8_ok(slpam_json_string(v)));
        CHECK((slpam_json_bool(v, &b) == 0) == (t == SLPAM_JSON_BOOL));
        CHECK(ru == 0 || ru == -EINVAL || ru == -ERANGE);
        CHECK(ri == 0 || ri == -EINVAL || ri == -ERANGE);
        CHECK(t == SLPAM_JSON_NUMBER || (ru == -EINVAL && ri == -EINVAL));
        /* Both fit: the same value. A uint64 too big for int64 is the only way they differ. */
        if (ru == 0 && ri == 0)
                CHECK(i64 >= 0 && (uint64_t) i64 == u);
        if (ru == 0 && ri != 0)
                CHECK(ri == -ERANGE && u > INT64_MAX);
        CHECK(n == 0 || t == SLPAM_JSON_ARRAY || t == SLPAM_JSON_OBJECT);
        CHECK(slpam_json_at(v, n) == NULL && slpam_json_key_at(v, n) == NULL);
        CHECK(t == SLPAM_JSON_OBJECT || slpam_json_get(v, "") == NULL);
        for (size_t i = 0; i < n; i++) {
                const struct slpam_json *c = slpam_json_at(v, i);
                const char *k = slpam_json_key_at(v, i);

                CHECK(c != NULL);
                CHECK((k != NULL) == (t == SLPAM_JSON_OBJECT));
                if (k != NULL) {
                        CHECK(utf8_ok(k));
                        /* A linear lookup each: enough of them to see a duplicate, not n squared. */
                        if (i < 64 || i == n - 1)
                                CHECK(slpam_json_get(v, k) == c);
                }
                json_walk(c, depth + 1, nodes, size);
        }
}

/* Two trees from the same input are the same tree. */
static void json_same(const struct slpam_json *a, const struct slpam_json *b)
{
        enum slpam_json_type t = slpam_json_type(a);
        uint64_t ua = 1, ub = 2;
        int64_t ia = 1, ib = 2;
        bool ba = false, bb = true;

        CHECK(a != b && t == slpam_json_type(b));
        CHECK(slpam_json_length(a) == slpam_json_length(b));
        if (t == SLPAM_JSON_STRING)
                CHECK(strcmp(slpam_json_string(a), slpam_json_string(b)) == 0);
        if (t == SLPAM_JSON_BOOL)
                CHECK(slpam_json_bool(a, &ba) == 0 && slpam_json_bool(b, &bb) == 0 && ba == bb);
        if (t == SLPAM_JSON_NUMBER) {
                int r = slpam_json_uint64(a, &ua);

                CHECK(r == slpam_json_uint64(b, &ub) && (r != 0 || ua == ub));
                r = slpam_json_int64(a, &ia);
                CHECK(r == slpam_json_int64(b, &ib) && (r != 0 || ia == ib));
        }
        for (size_t i = 0; i < slpam_json_length(a); i++) {
                const char *ka = slpam_json_key_at(a, i), *kb = slpam_json_key_at(b, i);

                CHECK((ka == NULL) == (kb == NULL) && (ka == NULL || strcmp(ka, kb) == 0));
                json_same(slpam_json_at(a, i), slpam_json_at(b, i));
        }
}

/*
 * The JSON reader on raw bytes: a failed parse leaves *out alone and says
 * where, a successful one gives a tree json_walk can take apart, and the
 * same input parses the same way twice. The error buffer's size comes
 * from the input, so that a short one is truncated rather than overrun.
 */
static void fuzz_json(const char *data, size_t len)
{
        struct slpam_json *sentinel = (struct slpam_json *) &sentinel, *a = sentinel, *b = sentinel;
        char erra[128], errb[128];
        size_t errlen = len > 0 ? (unsigned char) data[len - 1] % (sizeof(erra) + 1) : sizeof(erra);
        int ra, rb;

        memset(erra, 'x', sizeof(erra));
        memset(errb, 'x', sizeof(errb));
        ra = slpam_json_parse(data, len, &a, erra, errlen);
        rb = slpam_json_parse(data, len, &b, errb, errlen);
        CHECK(ra == 0 || ra == -EINVAL || ra == -E2BIG || ra == -ENOMEM);
        CHECK(ra == rb || ra == -ENOMEM || rb == -ENOMEM);
        if (ra != 0) {
                CHECK(a == sentinel);
                CHECK(errlen == 0 ? erra[0] == 'x' : memchr(erra, '\0', errlen) != NULL);
                CHECK(errlen <= sizeof(erra) - 1 ? erra[errlen] == 'x' : 1);
        } else {
                size_t nodes = 0;

                CHECK(a != sentinel && a != NULL);
                json_walk(a, 0, &nodes, len);
        }
        if (ra == 0 && rb == 0) {
                json_same(a, b);
        } else if (ra == rb && errlen > 0)
                CHECK(strcmp(erra, errb) == 0);
        if (ra == 0)
                slpam_json_free(a);
        if (rb == 0)
                slpam_json_free(b);
        else
                CHECK(b == sentinel);
}

/*
 * A user record from the same bytes: whatever it parses to stays inside
 * the ranges the module applies (umask, nice level, rlimit cur <= max,
 * NAME=value environment, the user named), and is freed cleanly.
 */
static void fuzz_userrecord(const char *data, size_t len)
{
        struct slpam_user_record r;

        if (slpam_user_record_parse(data, len, "alice", "0123456789abcdef0123456789abcdef", "box", &r, NULL,
                                    NULL, NULL, 0) != 0)
                return;
        /* Another name is one that has alice as an alias, and gives a uid. */
        CHECK(r.user_name != NULL && r.by_name == (strcmp(r.user_name, "alice") == 0));
        CHECK(r.by_name || r.have_uid);
        CHECK(!r.have_umask || r.umask <= 07777);
        CHECK(!r.have_nice || (r.nice_level >= -20 && r.nice_level <= 19));
        for (int i = 0; i < SLPAM_RLIMIT_COUNT; i++)
                CHECK(!r.have_rlimit[i] || r.rlimit[i].rlim_max == RLIM_INFINITY ||
                      r.rlimit[i].rlim_cur <= r.rlimit[i].rlim_max);
        for (char **e = r.environment; e != NULL && *e != NULL; e++)
                CHECK(strchr(*e, '=') != NULL && strchr(*e, '\n') == NULL);
        for (char **l = r.languages; l != NULL && *l != NULL; l++)
                CHECK(strchr(*l, '/') == NULL);
        CHECK(r.time_zone == NULL || (r.time_zone[0] != '/' && strstr(r.time_zone, "..") == NULL));
        CHECK(r.default_area == NULL || strchr(r.default_area, '/') == NULL);
        CHECK(!r.uid_unreadable || slpam_user_record_use(&r, 1000) == SLPAM_RECORD_RESTRICTS);
        slpam_user_record_keep_restrictions(&r);
        CHECK(r.environment == NULL && r.languages == NULL && r.time_zone == NULL && r.default_area == NULL);
        CHECK(!r.have_nice || r.nice_level > 0);
        slpam_user_record_free(&r);
}

/*
 * A Varlink reply from the same bytes, read as CreateSession's and as
 * ReleaseSession's: what is accepted carries what varlinkmsg.h promises,
 * and what is refused leaves nothing behind.
 */
static void fuzz_varlink(const char *data, size_t len)
{
        for (int session = 0; session < 2; session++) {
                struct slpam_varlink_reply r;
                int e = slpam_varlink_parse_reply(data, len, session, &r, NULL, 0);

                CHECK(e == 0 || e == -EINVAL || e == -E2BIG || e == -ENOMEM);
                if (e < 0) {
                        CHECK(r.error == NULL && r.id == NULL && r.runtime == NULL && r.seat == NULL &&
                              r.parameter == NULL);
                        CHECK(r.lost == NULL || (session && e == -EINVAL));
                        slpam_varlink_reply_clear(&r);
                        continue;
                }
                CHECK(r.lost == NULL);
                CHECK(r.error == NULL || r.error[0] != '\0');
                if (r.error == NULL && session) {
                        CHECK(slpam_varlink_session_id_ok(r.id));
                        CHECK(r.runtime != NULL && r.runtime[0] == '/');
                        CHECK(r.uid != UINT32_MAX);
                        CHECK(r.seat == NULL || (r.seat[0] != '\0' && strchr(r.seat, '\n') == NULL));
                } else
                        CHECK(r.id == NULL && r.runtime == NULL && r.seat == NULL);
                CHECK(r.parameter == NULL || r.error != NULL);
                slpam_varlink_reply_clear(&r);
        }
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
                /* Raw bytes, NULs and all: neither a pam.d file nor a JSON record is a C string. */
                fuzz_pamconf((const char *) data + 1, size - 1);
                fuzz_pamstack((const char *) data + 1, size - 1);
                fuzz_pammod((const char *) data + 1, size - 1);
                fuzz_migrate((const char *) data + 1, size - 1);
                fuzz_json((const char *) data + 1, size - 1);
                fuzz_userrecord((const char *) data + 1, size - 1);
                fuzz_varlink((const char *) data + 1, size - 1);
                break;
        default:
                fuzz_sshconf(s, size - 1);
                break;
        }
        free(s);
        return 0;
}
