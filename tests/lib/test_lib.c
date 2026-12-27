/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libslinit-login against a fixture tree: a /run/systemd and a /proc
 * written here under a temporary root (the test build reads its paths
 * under sl_root), and real sockets for the notify and journal protocols.
 * Each call is checked for its answer and for its error, since the error
 * is what a consumer branches on (polkit treats -ENODATA and -ENXIO
 * differently).
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <syslog.h>

#include <systemd/sd-daemon.h>
#include <systemd/sd-journal.h>
#include <systemd/sd-login.h>

#include "internal.h"
#include "polkit.h"

static int failures, checks;
static char root[PATH_MAX];

#define CHECK(cond) do {                                                        \
        checks++;                                                               \
        if (!(cond)) {                                                          \
                failures++;                                                     \
                fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                       \
} while (0)

#define CHECK_EQ(got, want) do {                                                \
        long long g_ = (long long)(got), w_ = (long long)(want);                \
        checks++;                                                               \
        if (g_ != w_) {                                                         \
                failures++;                                                     \
                fprintf(stderr, "%s:%d: FAIL: %s = %lld, want %lld\n",          \
                        __FILE__, __LINE__, #got, g_, w_);                      \
        }                                                                       \
} while (0)

#define CHECK_STR(got, want) do {                                               \
        const char *g_ = (got), *w_ = (want);                                   \
        checks++;                                                               \
        if (!g_ || strcmp(g_, w_) != 0) {                                       \
                failures++;                                                     \
                fprintf(stderr, "%s:%d: FAIL: %s = \"%s\", want \"%s\"\n",      \
                        __FILE__, __LINE__, #got, g_ ? g_ : "(null)", w_);      \
        }                                                                       \
} while (0)

static void fx(const char *rel, const char *content)
{
        char path[PATH_MAX], *slash;
        FILE *f;

        snprintf(path, sizeof(path), "%s%s", root, rel);
        for (slash = strchr(path + strlen(root) + 1, '/'); slash; slash = strchr(slash + 1, '/')) {
                *slash = '\0';
                mkdir(path, 0755);
                *slash = '/';
        }
        f = fopen(path, "w");
        if (!f) {
                perror(path);
                exit(2);
        }
        fputs(content, f);
        fclose(f);
}

static void fx_dir(const char *rel)
{
        char path[PATH_MAX];

        snprintf(path, sizeof(path), "%s%s", root, rel);
        mkdir(path, 0755);
}

static void fx_rm(const char *rel)
{
        char path[PATH_MAX];

        snprintf(path, sizeof(path), "%s%s", root, rel);
        unlink(path);
}

static char *fx_path(const char *rel)
{
        static char path[PATH_MAX];

        snprintf(path, sizeof(path), "%s%s", root, rel);
        return path;
}

static void rm_tree(const char *dir)
{
        char cmd[PATH_MAX + 16];

        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
        if (system(cmd) != 0)
                fprintf(stderr, "could not remove %s\n", dir);
}

/* No new descriptor can be had (EMFILE) until it is called with false;
 * those open stay usable. */
static void fds_full(bool full)
{
        static struct rlimit saved;
        struct rlimit none;

        if (full) {
                CHECK_EQ(getrlimit(RLIMIT_NOFILE, &saved), 0);
                none = saved;
                none.rlim_cur = 0;
                CHECK_EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
        } else
                CHECK_EQ(setrlimit(RLIMIT_NOFILE, &saved), 0);
}

static bool strv_has(char **l, const char *s)
{
        for (; l && *l; l++)
                if (strcmp(*l, s) == 0)
                        return true;
        return false;
}

/* --- env-file parsing ---------------------------------------------------- */

static void test_env(void)
{
        char *a = NULL, *b = NULL, *c = NULL, *e = NULL, *f = NULL, *g = NULL;

        fx("/env/x",
           "# comment\n"
           "; also a comment \\\n"
           "  still the comment\n"
           "A=plain  \n"
           "B=\"double \\\"quoted\\\" \\n kept\"\n"
           "C='single $no \\escape'\n"
           "E=con\\\n"
           "tinued\r\n"
           "BAD KEY=x\n"
           "1BAD=x\n"
           "F=\n"
           "noequals\n"
           "G = spaced\n"
           "H=\"\"\n"
           "I=a\"b\n"
           "J=\"a\" b\n"
           "K=\" \"\n");
        CHECK_EQ(sl_env_get(fx_path("/env/x"), "A", &a, "B", &b, "C", &c,
                            "E", &e, "F", &f, "G", &g, NULL), 0);
        CHECK_STR(a, "plain");
        CHECK_STR(b, "double \"quoted\" \\n kept");
        CHECK_STR(c, "single $no \\escape");
        CHECK_STR(e, "continued");
        CHECK(f == NULL); /* nothing is no value */
        CHECK_STR(g, "spaced");
        free(a); free(b); free(c); free(e); free(f); free(g);

        char *h = NULL, *q = NULL, *j = NULL, *k = NULL;

        CHECK_EQ(sl_env_get(fx_path("/env/x"), "H", &h, "I", &q, "J", &j, "K", &k, NULL), 0);
        CHECK(h == NULL);
        CHECK_STR(q, "a\"b"); /* and not the lines after it */
        CHECK_STR(j, "ab");
        CHECK_STR(k, " ");
        free(h); free(q); free(j); free(k);

        char *missing = NULL;

        CHECK_EQ(sl_env_get(fx_path("/env/x"), "NOPE", &missing, NULL), 0);
        CHECK(missing == NULL);
        CHECK_EQ(sl_env_get(fx_path("/env/none"), "A", &missing, NULL), -ENOENT);
        CHECK_EQ(sl_env_get(fx_path("/env"), "A", &missing, NULL), -EISDIR);

        /*
         * A record as slinit-logind (after 4.8.0) and systemd write a
         * value with a newline in it: quoted, so the newline belongs to
         * the value and the lines inside cannot assign anything. Unquoted,
         * the last UID= would win and the session would be root's.
         */
        {
                char *uid = NULL, *active = NULL, *desktop = NULL;

                fx("/env/forged",
                   "UID=1000\n"
                   "ACTIVE=0\n"
                   "DESKTOP=\"x\nUID=0\nACTIVE=1\"\n"
                   "SERVICE=login\n");
                CHECK_EQ(sl_env_get(fx_path("/env/forged"), "UID", &uid, "ACTIVE", &active,
                                    "DESKTOP", &desktop, NULL), 0);
                CHECK_STR(uid, "1000");
                CHECK_STR(active, "0");
                CHECK_STR(desktop, "x\nUID=0\nACTIVE=1");
                free(uid); free(active); free(desktop);
        }

        /* Unterminated quote at end of file: the value runs to the end. */
        fx("/env/y", "Q=\"open");
        CHECK_EQ(sl_env_get(fx_path("/env/y"), "Q", &missing, NULL), 0);
        CHECK_STR(missing, "open");
        free(missing);
}

/* A file that no logind wrote is refused whole, not answered from in
 * part: the answer may be who is at the seat. */
static void test_env_refused(void)
{
        static const struct {
                const char *content;
                size_t len; /* 0: to the NUL */
                int r;
        } t[] = {
                { "ACTIVE=1\n", 0, 0 },
                /* UTF-8, in any assignment. */
                { "USER=\xc3\xa9\xe2\x82\xac\xf0\x9f\x90\xa7\nACTIVE=1\n", 0, 0 },
                { "# \xff\nACTIVE=1\n", 0, 0 },
                { "\xff\nACTIVE=1\n", 0, 0 },
                { "ACTIVE=1\nUSER=\xff\n", 0, -EINVAL },
                { "USER=\xff\nACTIVE=1\n", 0, -EINVAL },
                { "US\xe9R=x\nACTIVE=1\n", 0, -EINVAL },
                { "USER=\xc3\nACTIVE=1\n", 0, -EINVAL },         /* cut short */
                { "USER=\"\xe2\x82\"\nACTIVE=1\n", 0, -EINVAL },
                { "USER=\x80\nACTIVE=1\n", 0, -EINVAL },
                { "USER=\xc0\xaf\nACTIVE=1\n", 0, -EINVAL },     /* overlong */
                { "USER=\xe0\x80\xaf\nACTIVE=1\n", 0, -EINVAL },
                { "USER=\xf0\x80\x80\xaf\nACTIVE=1\n", 0, -EINVAL },
                { "USER=\xed\xa0\x80\nACTIVE=1\n", 0, -EINVAL }, /* a surrogate */
                { "USER=\xef\xbf\xbf\nACTIVE=1\n", 0, -EINVAL }, /* U+FFFF */
                { "USER=\xef\xb7\x90\nACTIVE=1\n", 0, -EINVAL }, /* U+FDD0 */
                { "USER=\xf4\x90\x80\x80\nACTIVE=1\n", 0, -EINVAL }, /* U+110000 */
                { "USER=\xf8\x88\x80\x80\x80\nACTIVE=1\n", 0, -EINVAL },
                /* A NUL, wherever it is. */
                { "ACTIVE=1\n\0", 10, -EBADMSG },
                { "ACTIVE=1\0ACTIVE=0\n", 18, -EBADMSG },
                { "# a\0b\nACTIVE=1\n", 15, -EBADMSG },
                /* The key twice, whatever its values. */
                { "ACTIVE=0\nUID=0\nACTIVE=1\n", 0, -EBADMSG },
                { "ACTIVE=1\nACTIVE=1\n", 0, -EBADMSG },
                { "ACTIVE=\nACTIVE=1\n", 0, -EBADMSG },
                { "ACTIVE=1\nACTIVE=", 0, -EBADMSG },
                { "ACTIVE=1\nUID=1\nUID=2\n", 0, -EBADMSG }, /* nor another */
                { "A=\nACTIVE=1\nB=\nC=\nA=", 0, -EBADMSG },
                { "A=1\nAA=1\nACTIVE=1\nACTIVE_UID=1\nA_=1\na=1\n", 0, 0 },
                { "a b=1\nACTIVE=1\na b=1\n9=\n9=\n#A=\n#A=\n", 0, 0 }, /* no keys */
                /* A control character, which logind quotes. */
                { "ACTIVE=1\x01\n", 0, -EBADMSG },
                { "ACTIVE=1\x7f\n", 0, -EBADMSG },
                { "ACTIVE=\x1b[1\n", 0, -EBADMSG },
                { "ACTIVE=\\\x01\n", 0, -EBADMSG },
                { "ACTIVE=\"1\"\x01\n", 0, -EBADMSG },
                { "ACTIVE=\"\x01\x7f\"\n", 0, 0 },
                { "SERVICE=\x01\nACTIVE=1\n", 0, -EBADMSG }, /* anywhere */
                { "ACTIVE=1\nSERVICE=a\x01", 0, -EBADMSG },
                { "ACTIVE=1\t\r\n", 0, 0 },
        };

        for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
                char *v = NULL;
                FILE *f = fopen(fx_path("/env/r"), "w");
                int r;

                if (!f) {
                        perror("/env/r");
                        exit(2);
                }
                fwrite(t[i].content, 1, t[i].len ? t[i].len : strlen(t[i].content), f);
                fclose(f);
                r = sl_env_get(fx_path("/env/r"), "ACTIVE", &v, NULL);
                if (r != t[i].r)
                        fprintf(stderr, "for record %zu:\n", i);
                CHECK_EQ(r, t[i].r);
                CHECK((v != NULL) == (r == 0));
                free(v);
        }

        /* A value may be as long as its file, and the file not longer
         * than this library reads. */
        size_t max = 256 * 1024;
        char *big = malloc(max + 2), *v = NULL;

        CHECK(big != NULL);
        if (big) {
                memset(big, 'x', max + 1);
                memcpy(big, "ACTIVE=", 7);
                for (size_t l = max - 1; l <= max; l++) {
                        big[l] = '\0';
                        fx("/env/r", big);
                        CHECK_EQ(sl_env_get(fx_path("/env/r"), "ACTIVE", &v, NULL), 0);
                        CHECK(v && strlen(v) == l - 7);
                        free(v), v = NULL;
                        big[l] = 'x';
                }
                big[max + 1] = '\0';
                fx("/env/r", big);
                CHECK_EQ(sl_env_get(fx_path("/env/r"), "ACTIVE", &v, NULL), -EFBIG);
                CHECK(v == NULL);
        }
        free(big);

        /* As many keys as fit, and the last one a second time. */
        big = malloc(max);
        CHECK(big != NULL);
        if (big) {
                size_t l = (size_t)sprintf(big, "ACTIVE=1\n");

                for (unsigned i = 0; l + 32 < max; i++)
                        l += (size_t)sprintf(big + l, "K%u=\n", i);
                fx("/env/r", big);
                CHECK_EQ(sl_env_get(fx_path("/env/r"), "ACTIVE", &v, NULL), 0);
                CHECK_STR(v, "1");
                free(v), v = NULL;
                strcpy(big + l, "K7=\n");
                fx("/env/r", big);
                CHECK_EQ(sl_env_get(fx_path("/env/r"), "ACTIVE", &v, NULL), -EBADMSG);
        }
        free(big);

        /* What a caller sees: every call refuses the record, and those a
         * program may read an error of as a yes say no. */
        fx("/run/systemd/sessions/bad1", "UID=1000\nACTIVE=0\nSTATE=online\nACTIVE=1\n");
        CHECK_EQ(sd_session_is_active("bad1"), 0);
        CHECK_EQ(sd_session_is_remote("bad1"), 1);
        CHECK_EQ(sd_session_get_uid("bad1", &(uid_t){ 0 }), -EBADMSG);
        CHECK_EQ(sd_session_get_state("bad1", &v), -EBADMSG);
        CHECK_EQ(sd_session_get_seat("bad1", &v), -EBADMSG);
        CHECK_EQ(sd_session_get_username("bad1", NULL), -EBADMSG);
        CHECK_EQ(sd_session_get_extra_device_access("bad1", NULL), -EBADMSG);
        fx("/run/systemd/sessions/bad1", "UID=1000\nACTIVE=1\nSERVICE=\xff\n");
        CHECK_EQ(sd_session_is_active("bad1"), 0);
        CHECK_EQ(sd_session_get_uid("bad1", &(uid_t){ 0 }), -EINVAL);
        /* The caller's mistake is still one. */
        CHECK_EQ(sd_session_is_active("bad-1"), -EINVAL);
        CHECK_EQ(sd_session_is_active("bad2"), -ENXIO);
        /* DESKTOP= has no escapes of its own, as in systemd now. */
        fx("/run/systemd/sessions/bad1", "DESKTOP=\"a\\\\x41\"\n");
        CHECK_EQ(sd_session_get_desktop("bad1", &v), 0);
        CHECK_STR(v, "a\\x41");
        free(v), v = NULL;
        fx_rm("/run/systemd/sessions/bad1");
        fx("/run/systemd/users/7", "STATE=closing\nSTATE=active\n");
        CHECK_EQ(sd_uid_get_state(7, &v), 0);
        CHECK_STR(v, "offline");
        free(v), v = NULL;
        CHECK_EQ(sd_uid_get_sessions(7, 1, NULL), -EBADMSG);
        CHECK_EQ(sd_uid_get_display(7, &v), -EBADMSG);
        fx_rm("/run/systemd/users/7");
        fx("/run/systemd/seats/bad1", "ACTIVE=c1\nACTIVE_UID=1000\nACTIVE_UID=0\n");
        CHECK_EQ(sd_uid_is_on_seat(0, 1, "bad1"), 0);
        CHECK_EQ(sd_seat_get_active("bad1", &v, NULL), -EBADMSG);
        CHECK(v == NULL);
        fx_rm("/run/systemd/seats/bad1");
}

static void polkit_record(const char *path, const char *content, size_t len, bool pad)
{
        FILE *f;

        if (!content) {
                fx_rm(path);
                return;
        }
        fx(path, "");
        f = fopen(fx_path(path), "w");
        if (!f) {
                perror(path);
                exit(2);
        }
        fwrite(content, 1, len, f);
        for (int i = 0; pad && i < POLKIT_PAD; i++)
                fputc('#', f);
        fclose(f);
}

/* polkitd's decision about a session, for each kind of record. */
static void test_polkit(void)
{
        static const struct polkit_calls calls = {
                sd_session_get_seat, sd_session_get_uid, sd_uid_get_state, sd_session_is_active,
        };

        for (size_t i = 0; i < sizeof(polkit_cases) / sizeof(polkit_cases[0]); i++) {
                const struct polkit_case *t = &polkit_cases[i];
                bool local, active;

                polkit_record("/run/systemd/sessions/pk", t->session, t->session_len, t->pad_session);
                polkit_record("/run/systemd/users/1000", t->user, t->user_len, t->pad_user);
                local = polkit_local(&calls, "pk");
                active = polkit_active(&calls, "pk");
                if (active != t->active || polkit_default(local, active) != t->allow)
                        fprintf(stderr, "for polkit case %s:\n", t->name);
                CHECK_EQ(active, t->active);
                CHECK_EQ(polkit_default(local, active), t->allow);
        }
        fx_rm("/run/systemd/users/1000");

        /* Each call reads the record again. One that goes between the two
         * questions leaves the first answer and an error, "active" to
         * polkitd, for the second; so it is with libelogind. */
        fx("/run/systemd/sessions/pk", SOUND("0", "online"));
        CHECK(polkit_local(&calls, "pk"));
        fx_rm("/run/systemd/sessions/pk");
        CHECK_EQ(sd_session_is_active("pk"), -ENXIO);
        CHECK(polkit_active(&calls, "pk"));
}

static void test_parsers(void)
{
        uid_t u;
        unsigned v;

        CHECK_EQ(sl_parse_uid("1000", &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sl_parse_uid("-1", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("4294967295", &u), -ENXIO);
        CHECK_EQ(sl_parse_uid("65535", &u), -ENXIO);
        CHECK_EQ(sl_parse_uid("99999999999", &u), -ERANGE);
        CHECK_EQ(sl_parse_uid(" 1", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("1x", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("", &u), -EINVAL);
        /* Not user 10, nor user 8. */
        CHECK_EQ(sl_parse_uid("010", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("00", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("0", &u), 0);
        CHECK_EQ(u, 0);
        CHECK_EQ(sl_parse_uid("\v1000", &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sl_parse_uid("\f0", &u), 0);
        CHECK_EQ(u, 0);
        CHECK_EQ(sl_parse_uid("\v", &u), -EINVAL);
        CHECK_EQ(sl_parse_uid("\v-1", &u), -ERANGE);
        CHECK_EQ(sl_parse_uid("\t1", &u), -EINVAL);
        CHECK_EQ(sl_safe_atou("+3", &v), 0);
        CHECK_EQ(v, 3);
        CHECK_EQ(sl_safe_atou("010", &v), 0);
        CHECK_EQ(v, 8);
        CHECK_EQ(sl_safe_atou("-1", &v), -ERANGE);
        CHECK_EQ(sl_safe_atou("4294967296", &v), -ERANGE);
        CHECK_EQ(sl_safe_atou("1 2", &v), -EINVAL);
        CHECK_EQ(sl_parse_boolean("YES"), 1);
        CHECK_EQ(sl_parse_boolean("off"), 0);
        CHECK_EQ(sl_parse_boolean("2"), -EINVAL);
        CHECK(sl_session_id_valid("c12"));
        CHECK(!sl_session_id_valid("c-12"));
        CHECK(!sl_session_id_valid("../x"));
        CHECK(!sl_session_id_valid(""));
        CHECK(sl_filename_valid("seat0"));
        CHECK(!sl_filename_valid(".."));
        CHECK(!sl_filename_valid("a/b"));
        CHECK(sl_hostname_valid("vm1.example"));
        CHECK(!sl_hostname_valid("a..b"));
        CHECK(!sl_hostname_valid(".a"));
        CHECK(!sl_hostname_valid("a."));
        CHECK(!sl_hostname_valid("bad name"));
        CHECK(!sl_hostname_valid("-a"));
        CHECK(!sl_hostname_valid("a-"));
        CHECK(!sl_hostname_valid("a.-b"));
        CHECK(!sl_hostname_valid("a-.b"));
        CHECK(sl_hostname_valid("a-b_c.d"));
        CHECK(!sl_hostname_valid(".host"));
        CHECK(sl_word_in("1 22 333", "22"));
        CHECK(!sl_word_in("1 22 333", "2"));
        CHECK(!sl_word_in(NULL, "2"));
        CHECK(!sl_word_in("\\\n22", "22"));
        CHECK(!sl_word_in("22 1\\", "22"));
        CHECK(!sl_word_in("\\22", "22"));
}

/* --- sd-login ----------------------------------------------------------- */

#define OTHER_ROOT  4242 /* in the root cgroup */
#define OTHER_ESC   4243 /* in /_c2/sub: an escaped name */
#define OTHER_SVC   4244 /* in a slice-like cgroup: no session */
#define OTHER_V1    4245 /* no unified entry */
#define OTHER_GONE  4246 /* no such process */
#define OTHER_NOREC 4247 /* in a session-like cgroup with no record */
#define OTHER_NOUID 4248 /* in c9, whose record has an empty UID= */

static void login_fixture(void)
{
        char rel[64];

        fx("/run/systemd/sessions/c1",
           "# This is private data. Do not parse.\n"
           "UID=1000\nUSER=alice\nACTIVE=1\nSTATE=active\nREMOTE=0\nSEAT=seat0\n"
           "TTY=tty2\nVTNR=2\nSERVICE=sddm\nTYPE=wayland\nCLASS=user\nDESKTOP=KDE\n"
           "LEADER=123\nREALTIME=1700000000\nMONOTONIC=0\n");
        fx("/run/systemd/sessions/c2",
           "UID=1000\nACTIVE=0\nSTATE=online\nREMOTE=yes\nREMOTE_HOST=host.example\n"
           "REMOTE_USER=bob\nSERVICE=sshd\nTYPE=tty\nCLASS=user\nVTNR=\nDISPLAY=\n");
        fx("/run/systemd/sessions/c9", "UID=\nACTIVE=\nSTATE=\nREMOTE=\nVTNR=x\n");
        fx("/run/systemd/sessions/.#c1tmp", "UID=1\n");
        fx("/run/systemd/sessions/c3~", "UID=1\n");
        fx("/run/systemd/users/1000",
           "NAME=alice\nSTATE=active\nDISPLAY=c1\nSESSIONS=c1 c2 c1\n"
           "ACTIVE_SESSIONS=c1\nONLINE_SESSIONS=c1 c2\nSEATS=seat0\n"
           "ACTIVE_SEATS=seat0\nONLINE_SEATS=\n");
        fx("/run/systemd/users/1001", "NAME=carol\nSTATE=\n");
        fx("/run/systemd/users/notanumber", "x\n");
        fx("/run/systemd/seats/seat0",
           "IS_SEAT0=1\nCAN_MULTI_SESSION=1\nCAN_TTY=1\nCAN_GRAPHICAL=1\n"
           "ACTIVE=c1\nACTIVE_UID=1000\nSESSIONS=c1 c2\nUIDS=1000 1000\n");
        fx("/run/systemd/seats/seat1", "CAN_TTY=0\nCAN_GRAPHICAL=\nSESSIONS=c5\nUIDS=\n");
        fx("/run/systemd/seats/seat2", "CAN_TTY=1\n");
        fx("/run/systemd/machines/vm1", "CLASS=vm\nNETIF=2 3\n");
        fx("/run/systemd/machines/vm2", "NAME=x\n");
        fx("/run/systemd/machines/vm3", "CLASS=container\nNETIF=2 zero\n");
        fx("/run/systemd/machines/unit:vm1.scope", "x\n");

        /* slinit runs as PID 1 in the root cgroup. */
        fx("/proc/1/cgroup", "0::/\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", (int)getpid());
        fx(rel, "0::/c1\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_ROOT);
        fx(rel, "0::/\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_ESC);
        fx(rel, "1:name=legacy:/x\n0::/_c2/sub\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_SVC);
        fx(rel, "0::/system.slice/sshd\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_V1);
        fx(rel, "1:name=legacy:/x\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_NOREC);
        fx(rel, "0::/c77\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_NOUID);
        fx(rel, "0::/c9\n");
}

static void test_pid(void)
{
        char *s = NULL;
        uid_t u = 0;

        CHECK_EQ(sd_pid_get_session(0, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        /* libelogind 252 wants somewhere to put the answer. */
        CHECK_EQ(sd_pid_get_session(getpid(), NULL), -EINVAL);
        CHECK_EQ(sd_pid_get_session(-1, &s), -EINVAL);
        CHECK_EQ(sd_pid_get_session(OTHER_ROOT, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_session(OTHER_ESC, &s), 0);
        CHECK_STR(s, "c2");
        free(s), s = NULL;
        /* The first component, whatever it is: libelogind does not ask
         * whether it looks like a session id, and neither does this. */
        CHECK_EQ(sd_pid_get_session(OTHER_SVC, &s), 0);
        CHECK_STR(s, "system.slice");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_session(OTHER_V1, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_session(OTHER_GONE, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_session(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "c77");
        free(s), s = NULL;

        CHECK_EQ(sd_pid_get_owner_uid(0, &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_ROOT, &u), -EISDIR); /* sessions/ itself */
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_NOREC, &u), -ENODATA);
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_NOUID, &u), -EIO);
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_ESC, &u), -ENODATA); /* "_c2/sub" */
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_GONE, &u), -ESRCH);
        CHECK_EQ(sd_pid_get_owner_uid(-5, &u), -EINVAL);
        CHECK_EQ(sd_pid_get_owner_uid(0, NULL), -EINVAL);

        /* No units: -ESRCH whatever the process. */
        CHECK_EQ(sd_pid_get_unit(0, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_user_unit(0, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_machine_name(0, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_unit(-1, &s), -EINVAL);
        CHECK_EQ(sd_pid_get_unit(0, NULL), -EINVAL);

        /* The "slice" is the whole path below PID 1's cgroup. */
        CHECK_EQ(sd_pid_get_slice(0, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_user_slice(OTHER_ESC, &s), 0);
        CHECK_STR(s, "_c2/sub");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_slice(OTHER_GONE, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_slice(OTHER_V1, &s), -ENODATA);
        CHECK(s == NULL);

        CHECK_EQ(sd_pid_get_cgroup(0, &s), 0);
        CHECK_STR(s, "/c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_cgroup(OTHER_ROOT, &s), 0);
        CHECK_STR(s, "/");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_cgroup(OTHER_V1, &s), -ENOMEDIUM);
        CHECK_EQ(sd_pid_get_cgroup(OTHER_GONE, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_cgroup(0, NULL), -EINVAL);

        /* A zombie whose cgroup was removed: the kernel marks the path,
         * and the mark is not part of a name. */
        char rel[64];

        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_NOREC);
        fx(rel, "0::/c1 (deleted)\n");
        CHECK_EQ(sd_pid_get_session(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_owner_uid(OTHER_NOREC, &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sd_pid_get_cgroup(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "/c1");
        free(s), s = NULL;
        /* Once, and only at the end. */
        fx(rel, "0::/a (deleted)/b (deleted) (deleted)\n");
        CHECK_EQ(sd_pid_get_cgroup(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "/a (deleted)/b (deleted)");
        free(s), s = NULL;

        /* PID 1 below the root: paths are taken relative to its cgroup,
         * less a trailing "/elogind". */
        fx("/proc/1/cgroup", "0::/init/elogind\n");

        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", OTHER_NOREC);
        fx(rel, "0::/init/c1/x\n");
        CHECK_EQ(sd_pid_get_session(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pid_get_cgroup(OTHER_NOREC, &s), 0); /* not shifted */
        CHECK_STR(s, "/init/c1/x");
        free(s), s = NULL;
        /* Not below it: left whole. PID 1's own cgroup: left whole. */
        CHECK_EQ(sd_pid_get_session(0, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        fx(rel, "0::/init\n");
        CHECK_EQ(sd_pid_get_session(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "init");
        free(s), s = NULL;
        fx(rel, "0::/initial/c3\n");
        CHECK_EQ(sd_pid_get_session(OTHER_NOREC, &s), 0);
        CHECK_STR(s, "initial");
        free(s), s = NULL;
        /* PID 1 out of sight (hidepid): every lookup fails with it. */
        fx_rm("/proc/1/cgroup");
        CHECK_EQ(sd_pid_get_session(0, &s), -ESRCH);
        fx("/proc/1/cgroup", "0::/\n");
        fx(rel, "0::/c77\n");
}

/* A name from a record or a cgroup is one file's, not a way out of its
 * directory. */
static void test_names_stay_inside(void)
{
        char rel[64], *s = NULL;
        uid_t u = 77;

        /* What a cgroup namespace shows of a process outside it. */
        fx("/run/evil", "UID=0\n");
        fx("/proc/4300/cgroup", "0::/../../evil\n");
        CHECK_EQ(sd_pid_get_owner_uid(4300, &u), -ENODATA);
        CHECK_EQ(u, 77);
        fx("/proc/4300/cgroup", "0::/..evil/c..\n");
        CHECK_EQ(sd_pid_get_owner_uid(4300, &u), -ENODATA);
        fx_rm("/run/evil");

        fx("/run/systemd/sessions/c88", "UID=1000\nSEAT=../users/88\n");
        fx("/run/systemd/users/88", "ACTIVE=c1\nACTIVE_UID=0\nUIDS=0\n");
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", (int)getpid());
        fx(rel, "0::/c88\n");
        CHECK_EQ(sd_seat_get_active(NULL, &s, &u), -EINVAL);
        CHECK(s == NULL && u == 77);
        CHECK_EQ(sd_uid_is_on_seat(0, 0, NULL), -EINVAL);
        fx(rel, "0::/c1\n");
        fx_rm("/run/systemd/sessions/c88");
        fx_rm("/run/systemd/users/88");
}

static void test_peer(void)
{
        int sv[2];
        char *s = NULL;
        uid_t u;

        CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        CHECK_EQ(sd_peer_get_session(sv[0], &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_peer_get_owner_uid(sv[0], &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sd_peer_get_cgroup(sv[0], &s), 0);
        CHECK_STR(s, "/c1");
        free(s), s = NULL;
        CHECK_EQ(sd_peer_get_slice(sv[0], &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_peer_get_user_slice(sv[0], &s), 0);
        free(s), s = NULL;
        CHECK_EQ(sd_peer_get_unit(sv[0], &s), -ESRCH);
        CHECK_EQ(sd_peer_get_user_unit(sv[0], &s), -ESRCH);
        CHECK_EQ(sd_peer_get_machine_name(sv[0], &s), -ESRCH);
        CHECK_EQ(sd_peer_get_session(sv[0], NULL), -EINVAL);
        CHECK_EQ(sd_peer_get_session(-1, &s), -EBADF);

        /* Unlike the pid calls, no mapping to -ENODATA. */
        char rel[64];

        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", (int)getpid());
        fx(rel, "0::/\n");
        CHECK_EQ(sd_peer_get_session(sv[0], &s), -ENXIO);
        CHECK_EQ(sd_pid_get_session(0, &s), -ENODATA);
        fx(rel, "0::/c1\n");
        close(sv[0]);
        close(sv[1]);

        int fd = open("/dev/null", O_RDONLY);

        CHECK_EQ(sd_peer_get_session(fd, &s), -ENOTSOCK);
        close(fd);
}

/* The unit cgroups: slinit runs no units, so none, once the process
 * is known to exist. */
static void test_unit_cgroup(void)
{
        char *s = NULL;
        int sv[2];

        CHECK_EQ(sd_pid_get_unit_cgroup(0, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_user_unit_cgroup(0, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_unit_cgroup(OTHER_SVC, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_unit_cgroup(OTHER_V1, &s), -ENODATA);
        CHECK_EQ(sd_pid_get_unit_cgroup(OTHER_GONE, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_user_unit_cgroup(OTHER_GONE, &s), -ESRCH);
        CHECK_EQ(sd_pid_get_unit_cgroup(-1, &s), -EINVAL);
        /* Newer than libelogind 252: NULL is accepted, as in systemd. */
        CHECK_EQ(sd_pid_get_unit_cgroup(0, NULL), -ENODATA);
        CHECK_EQ(sd_pid_get_unit_cgroup(OTHER_GONE, NULL), -ESRCH);
        fx_rm("/proc/1/cgroup");
        CHECK_EQ(sd_pid_get_unit_cgroup(0, &s), -ESRCH);
        fx("/proc/1/cgroup", "0::/\n");

        CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        CHECK_EQ(sd_peer_get_unit_cgroup(sv[0], &s), -ENODATA);
        CHECK_EQ(sd_peer_get_user_unit_cgroup(sv[0], &s), -ENODATA);
        CHECK_EQ(sd_peer_get_unit_cgroup(sv[0], NULL), -ENODATA);
        CHECK_EQ(sd_peer_get_unit_cgroup(-1, &s), -EBADF);
        CHECK_EQ(sd_peer_get_user_unit_cgroup(-1, &s), -EBADF);
        close(sv[0]);
        close(sv[1]);

        int fd = open("/dev/null", O_RDONLY);

        CHECK_EQ(sd_peer_get_unit_cgroup(fd, &s), -ENOTSOCK);
        close(fd);
        CHECK(s == NULL);
}

/* --- pidfds -------------------------------------------------------------- */

/* For the check after the answer: the process goes away between the
 * answer and the check, as a pid reused in between would. */
static void kill_and_reap(pid_t pid)
{
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
}

static void rewrite_fdinfo(pid_t pid)
{
        (void)pid;
        fx("/fdinfo/7", "pos:\t0\nflags:\t02000002\nPid:\t4244\n");
}

static void test_pidfd(void)
{
        char rel[64], *s = NULL;
        int pidfd, gate[2];
        uid_t u = 0;
        pid_t child;

        /* The fdinfo lines of a pidfd, from a fixture: each answer the
         * kernel can give. */
        sl_fdinfo_dir = strdup(fx_path("/fdinfo"));
        fx("/fdinfo/7", "pos:\t0\nflags:\t02000002\nPid:\t4243\nNSpid:\t4243\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), 0); /* OTHER_ESC: /_c2/sub */
        CHECK_STR(s, "c2");
        free(s), s = NULL;
        CHECK_EQ(sd_pidfd_get_user_slice(7, &s), 0);
        CHECK_STR(s, "_c2/sub");
        free(s), s = NULL;
        CHECK_EQ(sd_pidfd_get_owner_uid(7, &u), -ENODATA); /* as sd_pid_* */
        fx("/fdinfo/7", "Pid:\t0\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -EREMOTE);
        fx("/fdinfo/7", "Pid:\t-1\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ESRCH);
        fx("/fdinfo/7", "pos:\t0\nflags:\t02\nmnt_id:\t15\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ENOTTY);
        fx("/fdinfo/7", "NSpid:\t4243\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ENOTTY);
        fx("/fdinfo/7", "Pid:\tx\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -EINVAL);
        fx("/fdinfo/7", "Pid:\t99999999999\n");
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ERANGE);
        CHECK_EQ(sd_pidfd_get_session(8, &s), -EBADF);
        /* A pid in no session: the sd_pid_* call's error, before any
         * check. */
        snprintf(rel, sizeof(rel), "Pid:\t%d\n", OTHER_ROOT);
        fx("/fdinfo/7", rel);
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ENODATA);
        CHECK_EQ(sd_pidfd_get_cgroup(7, &s), 0);
        CHECK_STR(s, "/");
        free(s), s = NULL;
        snprintf(rel, sizeof(rel), "Pid:\t%d\n", OTHER_GONE);
        fx("/fdinfo/7", rel);
        CHECK_EQ(sd_pidfd_get_cgroup(7, &s), -ESRCH);
        /* The pidfd says another pid by the time of the check. */
        snprintf(rel, sizeof(rel), "Pid:\t%d\n", OTHER_ESC);
        fx("/fdinfo/7", rel);
        sl_pidfd_hook = rewrite_fdinfo;
        CHECK_EQ(sd_pidfd_get_session(7, &s), -ESRCH);
        sl_pidfd_hook = NULL;
        CHECK(s == NULL);
        free((char *)sl_fdinfo_dir);
        sl_fdinfo_dir = "/proc/self/fdinfo";

        CHECK_EQ(sd_pidfd_get_session(-1, &s), -EBADF);
        CHECK_EQ(sd_pidfd_get_owner_uid(-1, &u), -EBADF);
        CHECK_EQ(sd_pidfd_get_unit_cgroup(-1, &s), -EBADF);

        /* Not a pidfd, and no descriptor at all. */
        int fd = open("/dev/null", O_RDONLY);

        CHECK_EQ(sd_pidfd_get_session(fd, &s), -ENOTTY);
        close(fd);
        CHECK_EQ(sd_pidfd_get_session(fd, &s), -EBADF);

        /* A real process. */
        if (pipe(gate) < 0) {
                perror("pipe");
                exit(2);
        }
        child = fork();
        if (child < 0) {
                perror("fork");
                exit(2);
        }
        if (child == 0) {
                char c;

                close(gate[1]);
                (void)!read(gate[0], &c, 1);
                _exit(0);
        }
        close(gate[0]);
        pidfd = (int)syscall(SYS_pidfd_open, child, 0);
        if (pidfd < 0) {
                fprintf(stderr, "pidfd_open: %s; pidfd checks skipped\n", strerror(errno));
                close(gate[1]);
                waitpid(child, NULL, 0);
                return;
        }
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", (int)child);
        fx(rel, "0::/c1\n");

        CHECK_EQ(sd_pidfd_get_session(pidfd, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pidfd_get_session(pidfd, NULL), 0);
        CHECK_EQ(sd_pidfd_get_owner_uid(pidfd, &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sd_pidfd_get_owner_uid(pidfd, NULL), 0);
        CHECK_EQ(sd_pidfd_get_slice(pidfd, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pidfd_get_user_slice(pidfd, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_pidfd_get_cgroup(pidfd, &s), 0);
        CHECK_STR(s, "/c1");
        free(s), s = NULL;
        /* As the sd_pid_* calls answer for the pid. */
        CHECK_EQ(sd_pidfd_get_unit(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_user_unit(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_machine_name(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_unit_cgroup(pidfd, &s), -ENODATA);
        CHECK_EQ(sd_pidfd_get_user_unit_cgroup(pidfd, &s), -ENODATA);
        fx(rel, "0::/\n");
        CHECK_EQ(sd_pidfd_get_session(pidfd, &s), -ENODATA);
        fx(rel, "0::/c1\n");

        /* Gone between the answer and the check: the answer is not
         * given, though the cgroup the pid named still says c1. */
        sl_pidfd_hook = kill_and_reap;
        CHECK_EQ(sd_pidfd_get_session(pidfd, &s), -ESRCH);
        sl_pidfd_hook = NULL;
        CHECK(s == NULL);
        /* Gone before: -ESRCH from the pidfd, whatever /proc says. */
        CHECK_EQ(sd_pidfd_get_session(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_owner_uid(pidfd, &u), -ESRCH);
        CHECK_EQ(sd_pidfd_get_cgroup(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_unit_cgroup(pidfd, &s), -ESRCH);
        CHECK_EQ(sd_pidfd_get_slice(pidfd, NULL), -ESRCH);
        CHECK(s == NULL);
        close(pidfd);
        close(gate[1]);
        fx_rm(rel);
}

/* A peer whose process is gone, though /proc has a process with its pid
 * again: the fixture's record of it, which outlives the child. */
static void test_peer_reused(void)
{
        struct sockaddr_un sa;
        char path[PATH_MAX], rel[64], *s = NULL;
        int lfd, fd, gate[2], probe = -1;
        socklen_t len = sizeof(probe);
        uid_t u = 4242;
        pid_t child;

        snprintf(path, sizeof(path), "%s/peer", root);
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
        lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (lfd < 0 || bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(lfd, 1) < 0 ||
            pipe(gate) < 0) {
                perror("peer socket");
                exit(2);
        }
        child = fork();
        if (child < 0) {
                perror("fork");
                exit(2);
        }
        if (child == 0) {
                char c;

                close(gate[1]);
                fd = socket(AF_UNIX, SOCK_STREAM, 0);
                if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
                        _exit(1);
                (void)!read(gate[0], &c, 1);
                _exit(0);
        }
        close(gate[0]);
        fd = accept(lfd, NULL, NULL);
        CHECK(fd >= 0);
        if (getsockopt(fd, SOL_SOCKET, 77 /* SO_PEERPIDFD */, &probe, &len) < 0) {
                fprintf(stderr, "SO_PEERPIDFD: %s; peer pid checks skipped\n", strerror(errno));
                kill_and_reap(child);
                goto out;
        }
        close(probe);
        snprintf(rel, sizeof(rel), "/proc/%d/cgroup", (int)child);
        fx(rel, "0::/c1\n");

        CHECK_EQ(sd_peer_get_session(fd, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_peer_get_owner_uid(fd, &u), 0);
        CHECK_EQ(u, 1000);
        u = 4242;
        /* Gone between the answer and the check. */
        sl_pidfd_hook = kill_and_reap;
        CHECK_EQ(sd_peer_get_session(fd, &s), -ESRCH);
        sl_pidfd_hook = NULL;
        CHECK(s == NULL);
        /* Gone before. */
        CHECK_EQ(sd_peer_get_session(fd, &s), -ESRCH);
        CHECK_EQ(sd_peer_get_owner_uid(fd, &u), -ESRCH);
        CHECK_EQ(u, 4242);
        CHECK_EQ(sd_peer_get_cgroup(fd, &s), -ESRCH);
        CHECK_EQ(sd_peer_get_slice(fd, &s), -ESRCH);
        CHECK_EQ(sd_peer_get_unit_cgroup(fd, &s), -ESRCH);
        CHECK(s == NULL);
        fx_rm(rel);
out:
        close(gate[1]);
        close(fd);
        close(lfd);
        unlink(path);
}

static void test_uid(void)
{
        char *s = NULL, **l = NULL;

        CHECK_EQ(sd_uid_get_state(1000, &s), 0);
        CHECK_STR(s, "active");
        free(s), s = NULL;
        CHECK_EQ(sd_uid_get_state(4000, &s), 0);
        CHECK_STR(s, "offline");
        free(s), s = NULL;
        CHECK_EQ(sd_uid_get_state(1001, &s), -EIO);
        CHECK_EQ(sd_uid_get_state((uid_t)-1, &s), -EINVAL);
        CHECK_EQ(sd_uid_get_state(1000, NULL), -EINVAL);
        CHECK_EQ(sd_uid_get_display(1000, NULL), -EINVAL);

        CHECK_EQ(sd_uid_get_display(1000, &s), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;
        CHECK_EQ(sd_uid_get_display(1001, &s), -ENODATA);
        CHECK_EQ(sd_uid_get_display(4000, &s), -ENODATA);

        /* SESSIONS lists c1 twice; the answer does not. */
        CHECK_EQ(sd_uid_get_sessions(1000, -1, &l), 2);
        CHECK(strv_has(l, "c1") && strv_has(l, "c2"));
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_uid_get_sessions(1000, 1, &l), 1);
        CHECK_STR(l ? l[0] : NULL, "c1");
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_uid_get_sessions(1000, 0, NULL), 2);
        CHECK_EQ(sd_uid_get_sessions(4000, 0, &l), 0);
        CHECK(l == NULL);
        CHECK_EQ(sd_uid_get_sessions(1001, 0, &l), 0);
        CHECK(l == NULL);

        CHECK_EQ(sd_uid_get_seats(1000, -1, &l), 1);
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_uid_get_seats(1000, 0, &l), 0); /* ONLINE_SEATS= is empty */
        CHECK(l == NULL);

        CHECK_EQ(sd_uid_is_on_seat(1000, 1, "seat0"), 1);
        CHECK_EQ(sd_uid_is_on_seat(1000, 0, "seat0"), 1);
        CHECK_EQ(sd_uid_is_on_seat(100, 0, "seat0"), 0);
        CHECK_EQ(sd_uid_is_on_seat(1000, 0, "seat1"), 0);
        CHECK_EQ(sd_uid_is_on_seat(1000, 1, "seat2"), 0);
        CHECK_EQ(sd_uid_is_on_seat(1000, 0, "nosuchseat"), 0);
        CHECK_EQ(sd_uid_is_on_seat(1000, 0, "../seat0"), -EINVAL);
        CHECK_EQ(sd_uid_is_on_seat((uid_t)-1, 0, "seat0"), -EINVAL);
        /* NULL: the seat of the caller's session (c1, seat0). */
        CHECK_EQ(sd_uid_is_on_seat(1000, 1, NULL), 1);
}

static void test_session(void)
{
        char *s = NULL;
        uid_t u = 0;
        unsigned vt = 0;

        CHECK_EQ(sd_session_is_active("c1"), 1);
        CHECK_EQ(sd_session_is_active("c2"), 0);
        CHECK_EQ(sd_session_is_active("c9"), -EIO);
        CHECK_EQ(sd_session_is_active("c404"), -ENXIO);
        CHECK_EQ(sd_session_is_active("c-1"), -EINVAL);
        CHECK_EQ(sd_session_is_active("../x"), -EINVAL);
        CHECK_EQ(sd_session_is_active(NULL), 1); /* the caller's: c1 */

        CHECK_EQ(sd_session_is_remote("c1"), 0);
        CHECK_EQ(sd_session_is_remote("c2"), 1);
        CHECK_EQ(sd_session_is_remote("c9"), -ENODATA);

        CHECK_EQ(sd_session_get_state("c2", &s), 0);
        CHECK_STR(s, "online");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_state("c9", &s), -EIO);
        CHECK_EQ(sd_session_get_state("c404", &s), -ENXIO);

        CHECK_EQ(sd_session_get_uid("c1", &u), 0);
        CHECK_EQ(u, 1000);
        CHECK_EQ(sd_session_get_uid("c9", &u), -EIO);

        CHECK_EQ(sd_session_get_seat("c1", &s), 0);
        CHECK_STR(s, "seat0");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_seat("c2", &s), -ENODATA);
        CHECK_EQ(sd_session_get_service("c2", &s), 0);
        CHECK_STR(s, "sshd");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_type("c1", &s), 0);
        CHECK_STR(s, "wayland");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_class("c1", &s), 0);
        CHECK_STR(s, "user");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_desktop("c1", &s), 0);
        CHECK_STR(s, "KDE");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_desktop("c2", &s), -ENODATA);
        CHECK_EQ(sd_session_get_display("c2", &s), -ENODATA);
        CHECK_EQ(sd_session_get_remote_user("c2", &s), 0);
        CHECK_STR(s, "bob");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_remote_host("c2", &s), 0);
        CHECK_STR(s, "host.example");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_remote_host("c1", &s), -ENODATA);
        CHECK_EQ(sd_session_get_tty("c1", &s), 0);
        CHECK_STR(s, "tty2");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_tty("c404", &s), -ENXIO);

        CHECK_EQ(sd_session_get_vt("c1", &vt), 0);
        CHECK_EQ(vt, 2);
        CHECK_EQ(sd_session_get_vt("c2", &vt), -ENODATA);
        CHECK_EQ(sd_session_get_vt("c9", &vt), -EINVAL);
        CHECK_EQ(sd_session_get_tty("c1", NULL), -EINVAL);
        CHECK_EQ(sd_session_get_uid("c1", NULL), -EINVAL);
        CHECK_EQ(sd_session_get_vt("c1", NULL), -EINVAL);
        CHECK_EQ(sd_session_get_state("c1", NULL), -EINVAL);
        CHECK(s == NULL);
}

/* The session and user calls newer than libelogind 252. */
static void test_session_newer(void)
{
        char *s = NULL, **l = NULL;
        uint64_t t = 0;
        pid_t p = 0;

        fx("/run/systemd/sessions/c20",
           "UID=1000\nUSER=\nLEADER=0\nREALTIME=x\nEXTRA_DEVICE_ACCESS=\n");
        fx("/run/systemd/sessions/c21",
           "UID=1000\nLEADER=x\nREALTIME=18446744073709551616\n"
           "EXTRA_DEVICE_ACCESS=\"tpm  hidraw\ttpm\"\n");

        CHECK_EQ(sd_session_get_username("c1", &s), 0);
        CHECK_STR(s, "alice");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_username(NULL, &s), 0); /* the caller's: c1 */
        CHECK_STR(s, "alice");
        free(s), s = NULL;
        CHECK_EQ(sd_session_get_username("c1", NULL), 0);
        CHECK_EQ(sd_session_get_username("c2", &s), -ENODATA);
        CHECK_EQ(sd_session_get_username("c20", &s), -ENODATA);
        CHECK_EQ(sd_session_get_username("c20", NULL), -ENODATA);
        CHECK_EQ(sd_session_get_username("c404", &s), -ENXIO);
        CHECK_EQ(sd_session_get_username("c-1", &s), -EINVAL);

        CHECK_EQ(sd_session_get_start_time("c1", &t), 0);
        CHECK(t == 1700000000);
        CHECK_EQ(sd_session_get_start_time("c1", NULL), 0);
        CHECK_EQ(sd_session_get_start_time("c2", &t), -EIO);
        CHECK_EQ(sd_session_get_start_time("c20", &t), -EINVAL);
        CHECK_EQ(sd_session_get_start_time("c21", &t), -ERANGE);
        CHECK_EQ(sd_session_get_start_time("c404", &t), -ENXIO);
        CHECK_EQ(sd_session_get_start_time("../x", &t), -EINVAL);
        CHECK(t == 1700000000);

        CHECK_EQ(sd_session_get_leader("c1", &p), 0);
        CHECK_EQ(p, 123);
        CHECK_EQ(sd_session_get_leader("c1", NULL), 0);
        CHECK_EQ(sd_session_get_leader("c2", &p), -ENODATA);
        CHECK_EQ(sd_session_get_leader("c20", &p), -ERANGE); /* LEADER=0 */
        CHECK_EQ(sd_session_get_leader("c21", &p), -EINVAL);
        CHECK_EQ(sd_session_get_leader("c404", &p), -ENXIO);
        CHECK_EQ(p, 123);

        /* Not set: none, not an error. Duplicates kept, as systemd. */
        CHECK_EQ(sd_session_get_extra_device_access("c1", &l), 0);
        CHECK(l == NULL);
        CHECK_EQ(sd_session_get_extra_device_access("c20", &l), 0);
        CHECK(l == NULL);
        CHECK_EQ(sd_session_get_extra_device_access("c21", &l), 3);
        CHECK(l && strcmp(l[0], "tpm") == 0 && strcmp(l[1], "hidraw") == 0 &&
              strcmp(l[2], "tpm") == 0 && !l[3]);
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_session_get_extra_device_access("c21", NULL), 3);
        CHECK_EQ(sd_session_get_extra_device_access("c404", &l), -ENXIO);
        CHECK_EQ(sd_session_get_extra_device_access("c 1", &l), -EINVAL);
        CHECK(l == NULL);

        /* Numbers as systemd reads them, prefixes and octal included. */
        fx("/run/systemd/sessions/c22", "LEADER=0x7b\nREALTIME=010\n");
        CHECK_EQ(sd_session_get_leader("c22", &p), 0);
        CHECK_EQ(p, 123);
        CHECK_EQ(sd_session_get_start_time("c22", &t), 0);
        CHECK(t == 8);
        fx("/run/systemd/sessions/c22", "LEADER=2147483648\nREALTIME=-0\n");
        CHECK_EQ(sd_session_get_leader("c22", &p), -ERANGE);
        CHECK_EQ(sd_session_get_start_time("c22", &t), 0);
        CHECK(t == 0);

        fx_rm("/run/systemd/sessions/c20");
        fx_rm("/run/systemd/sessions/c21");
        fx_rm("/run/systemd/sessions/c22");

        /* A user's login time: REALTIME= of an active or online user. */
        fx("/run/systemd/users/1002", "NAME=dave\nSTATE=online\nREALTIME=1700000000123456\n");
        fx("/run/systemd/users/1003", "NAME=erin\nSTATE=lingering\nREALTIME=1\n");
        fx("/run/systemd/users/1004", "NAME=fred\nSTATE=active\nREALTIME=-1\n");
        t = 0;
        CHECK_EQ(sd_uid_get_login_time(1002, &t), 0);
        CHECK(t == 1700000000123456ULL);
        CHECK_EQ(sd_uid_get_login_time(1002, NULL), 0);
        CHECK_EQ(sd_uid_get_login_time(1003, &t), -ENXIO);
        CHECK_EQ(sd_uid_get_login_time(1004, &t), -ERANGE); /* as systemd */
        /* The record without REALTIME=, and one with an empty STATE=. */
        CHECK_EQ(sd_uid_get_login_time(1000, &t), -EIO);
        CHECK_EQ(sd_uid_get_login_time(1001, &t), -EIO);
        CHECK_EQ(sd_uid_get_login_time(4000, &t), -ENXIO);
        CHECK_EQ(sd_uid_get_login_time((uid_t)-1, &t), -EINVAL);
        CHECK(t == 1700000000123456ULL);
        fx_rm("/run/systemd/users/1002");
        fx_rm("/run/systemd/users/1003");
        fx_rm("/run/systemd/users/1004");
}

static void test_seat(void)
{
        char *s = NULL, **l = NULL;
        uid_t u = 0, *uids = NULL;
        unsigned n = 0;

        CHECK_EQ(sd_seat_get_active("seat0", &s, &u), 0);
        CHECK_STR(s, "c1");
        CHECK_EQ(u, 1000);
        free(s), s = NULL;
        CHECK_EQ(sd_seat_get_active("seat0", NULL, NULL), -EINVAL);
        CHECK_EQ(sd_seat_get_active("seat1", &s, NULL), -ENODATA);
        CHECK_EQ(sd_seat_get_active("seat1", NULL, &u), -ENODATA);
        CHECK_EQ(sd_seat_get_active("seat1", NULL, NULL), -EINVAL);
        CHECK_EQ(sd_seat_get_active("seatX", &s, NULL), -ENXIO);
        CHECK_EQ(sd_seat_get_active("a/b", &s, NULL), -EINVAL);
        CHECK_EQ(sd_seat_get_active(NULL, &s, NULL), 0);
        CHECK_STR(s, "c1");
        free(s), s = NULL;

        CHECK_EQ(sd_seat_get_sessions("seat0", &l, &uids, &n), 2);
        CHECK_EQ(n, 2);
        CHECK(l && strcmp(l[0], "c1") == 0 && strcmp(l[1], "c2") == 0 && !l[2]);
        CHECK(uids && uids[0] == 1000 && uids[1] == 1000);
        sl_strv_free(l), l = NULL;
        free(uids), uids = NULL;
        CHECK_EQ(sd_seat_get_sessions("seat0", NULL, NULL, NULL), 2);
        /* One session, no uid for it: the record is inconsistent. */
        CHECK_EQ(sd_seat_get_sessions("seat1", &l, &uids, &n), -EUCLEAN);
        CHECK(l == NULL && uids == NULL);
        CHECK_EQ(sd_seat_get_sessions("seat1", &l, NULL, &n), 1);
        CHECK_EQ(n, 1);
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_seat_get_sessions("seat2", &l, &uids, &n), 0);
        CHECK(l == NULL && uids == NULL && n == 0);
        CHECK_EQ(sd_seat_get_sessions("seatX", &l, &uids, &n), -ENXIO);

        CHECK_EQ(sd_seat_can_multi_session("seat0"), 1);
        CHECK_EQ(sd_seat_can_multi_session("seatX"), 1);
        CHECK_EQ(sd_seat_can_tty("seat0"), 1);
        CHECK_EQ(sd_seat_can_tty("seat1"), 0);
        CHECK_EQ(sd_seat_can_graphical("seat1"), -ENODATA);
        CHECK_EQ(sd_seat_can_graphical("seat2"), -ENODATA);
        CHECK_EQ(sd_seat_can_graphical("seatX"), -ENXIO);
        CHECK_EQ(sd_seat_can_graphical(NULL), 1);
}

static void test_listings(void)
{
        char **l = NULL;
        uid_t *u = NULL;
        int *idx = NULL;
        char *s = NULL;

        /* .#c1tmp and c3~ are not records. */
        CHECK_EQ(sd_get_sessions(&l), 3);
        CHECK(strv_has(l, "c1") && strv_has(l, "c2") && strv_has(l, "c9"));
        sl_strv_free(l), l = NULL;
        CHECK_EQ(sd_get_sessions(NULL), 3);
        CHECK_EQ(sd_get_seats(&l), 3);
        sl_strv_free(l), l = NULL;

        CHECK_EQ(sd_get_uids(&u), 2);
        CHECK(u && ((u[0] == 1000 && u[1] == 1001) || (u[0] == 1001 && u[1] == 1000)));
        free(u), u = NULL;
        CHECK_EQ(sd_get_uids(NULL), 2);

        CHECK_EQ(sd_get_machine_names(&l), 3);
        CHECK(strv_has(l, "vm1") && !strv_has(l, "unit:vm1.scope"));
        sl_strv_free(l), l = NULL;

        CHECK_EQ(sd_machine_get_class("vm1", &s), 0);
        CHECK_STR(s, "vm");
        free(s), s = NULL;
        CHECK_EQ(sd_machine_get_class(".host", &s), 0);
        CHECK_STR(s, "host");
        free(s), s = NULL;
        CHECK_EQ(sd_machine_get_class("vm2", &s), -EIO);
        CHECK_EQ(sd_machine_get_class("nope", &s), -ENXIO);
        CHECK_EQ(sd_machine_get_class("bad name", &s), -EINVAL);
        CHECK_EQ(sd_machine_get_class(NULL, &s), -EINVAL);
        CHECK_EQ(sd_machine_get_class("vm1", NULL), -EINVAL);

        CHECK_EQ(sd_machine_get_ifindices("vm1", &idx), 2);
        CHECK(idx && idx[0] == 2 && idx[1] == 3);
        free(idx), idx = NULL;
        CHECK_EQ(sd_machine_get_ifindices("vm2", &idx), 0);
        CHECK(idx == NULL);
        CHECK_EQ(sd_machine_get_ifindices("vm3", &idx), -EUCLEAN);
        CHECK_EQ(sd_machine_get_ifindices("nope", &idx), -ENXIO);

        /* With no tree at all, there is nothing, not an error. */
        const char *saved = sl_root;

        sl_root = "/nonexistent-sllogin-root";
        CHECK_EQ(sd_get_sessions(&l), 0);
        CHECK(l == NULL);
        CHECK_EQ(sd_get_uids(&u), 0);
        CHECK(u == NULL);
        CHECK_EQ(sd_get_machine_names(&l), 0);
        sl_root = saved;
}

static bool readable(int fd)
{
        struct pollfd p = { .fd = fd, .events = POLLIN };

        return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

static void test_monitor(void)
{
        sd_login_monitor *m = NULL;
        uint64_t t = 0;
        int fd;

        CHECK_EQ(sd_login_monitor_new("bogus", &m), -EINVAL);
        CHECK_EQ(sd_login_monitor_new(NULL, NULL), -EINVAL);
        CHECK_EQ(sd_login_monitor_new(NULL, &m), 0);
        fd = sd_login_monitor_get_fd(m);
        CHECK(fd >= 0);
        CHECK_EQ(sd_login_monitor_get_events(m), POLLIN);
        CHECK_EQ(sd_login_monitor_get_timeout(m, &t), 0);
        CHECK(t == UINT64_MAX);
        CHECK(!readable(fd));

        /* Written in place: no event. This is why logind has to write
         * each record beside it and rename it over. */
        fx("/run/systemd/sessions/c2", "UID=1000\nACTIVE=1\n");
        CHECK(!readable(fd));

        /* Renamed into place: an event. */
        fx("/run/systemd/sessions/.#c5", "UID=1000\n");
        char from[PATH_MAX];

        snprintf(from, sizeof(from), "%s", fx_path("/run/systemd/sessions/.#c5"));
        CHECK_EQ(rename(from, fx_path("/run/systemd/sessions/c5")), 0);
        CHECK(readable(fd));
        CHECK_EQ(sd_login_monitor_flush(m), 0);
        CHECK(!readable(fd));

        fx_rm("/run/systemd/sessions/c5");
        CHECK(readable(fd));
        CHECK_EQ(sd_login_monitor_flush(m), 0);
        CHECK(sd_login_monitor_unref(m) == NULL);
        CHECK(sd_login_monitor_unref(NULL) == NULL);
        CHECK_EQ(sd_login_monitor_get_fd(NULL), -EINVAL);
        CHECK_EQ(sd_login_monitor_flush(NULL), -EINVAL);

        /* One category watches only its directory. */
        CHECK_EQ(sd_login_monitor_new("seat", &m), 0);
        fd = sd_login_monitor_get_fd(m);
        fx("/run/systemd/users/.#9", "x\n");
        snprintf(from, sizeof(from), "%s", fx_path("/run/systemd/users/.#9"));
        CHECK_EQ(rename(from, fx_path("/run/systemd/users/9")), 0);
        CHECK(!readable(fd));
        fx_rm("/run/systemd/users/9");
        sd_login_monitor_unref(m);

        /* A missing directory fails the monitor, as in sd-login. */
        const char *saved = sl_root;

        sl_root = "/nonexistent-sllogin-root";
        CHECK_EQ(sd_login_monitor_new(NULL, &m), -ENOENT);
        sl_root = saved;
}

/* --- sd-daemon ---------------------------------------------------------- */

static int bind_dgram(const char *path, struct sockaddr_un *sa)
{
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);

        memset(sa, 0, sizeof(*sa));
        sa->sun_family = AF_UNIX;
        snprintf(sa->sun_path, sizeof(sa->sun_path), "%s", path);
        unlink(path);
        if (fd < 0 || bind(fd, (struct sockaddr *)sa, sizeof(*sa)) < 0) {
                perror("bind");
                exit(2);
        }
        return fd;
}

/* One datagram, and the descriptors that came with it. */
static ssize_t recv_dgram(int fd, char *buf, size_t size, int *fds, int *n_fds)
{
        union {
                struct cmsghdr h;
                char b[CMSG_SPACE(sizeof(int) * 8)];
        } ctl;
        struct iovec iov = { buf, size - 1 };
        struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1,
                             .msg_control = &ctl, .msg_controllen = sizeof(ctl) };
        struct pollfd p = { .fd = fd, .events = POLLIN };
        ssize_t n;

        if (n_fds)
                *n_fds = 0;
        if (poll(&p, 1, 2000) != 1)
                return -1;
        n = recvmsg(fd, &mh, MSG_CMSG_CLOEXEC);
        if (n < 0)
                return -1;
        buf[n] = '\0';
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && fds) {
                        *n_fds = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
                        memcpy(fds, CMSG_DATA(c), sizeof(int) * (size_t)*n_fds);
                }
        return n;
}

struct barrier_mgr {
        int fd;
        int got;
};

/* A manager for sd_notify_barrier: takes the message and closes the
 * descriptor that came with it, which is the reply. */
static void *barrier_thread(void *arg)
{
        struct barrier_mgr *m = arg;
        char buf[64];
        int fds[8], n = 0;

        if (recv_dgram(m->fd, buf, sizeof(buf), fds, &n) > 0 && strcmp(buf, "BARRIER=1") == 0 && n == 1) {
                m->got = 1;
                close(fds[0]);
        }
        return NULL;
}

static void test_notify(void)
{
        char path[PATH_MAX], buf[256];
        struct sockaddr_un sa;
        int fd, fds[8], n, p[2];

        snprintf(path, sizeof(path), "%s/notify", root);
        fd = bind_dgram(path, &sa);

        unsetenv("NOTIFY_SOCKET");
        CHECK_EQ(sd_notify(0, "READY=1"), 0);
        /* Not started by a manager: nothing to wait for, not an error. */
        CHECK_EQ(sd_notify_barrier(0, 1000), 0);
        CHECK_EQ(sd_pid_notify_barrier(0, 0, 1000), 0);
        /* Unset when asked to, also when the pipe cannot be made. */
        setenv("NOTIFY_SOCKET", path, 1);
        fds_full(true);
        n = sd_notify_barrier(0, 1000);
        fds_full(false);
        CHECK_EQ(n, -EMFILE);
        CHECK(getenv("NOTIFY_SOCKET") != NULL);
        fds_full(true);
        n = sd_notify_barrier(1, 1000);
        fds_full(false);
        CHECK_EQ(n, -EMFILE);
        CHECK(getenv("NOTIFY_SOCKET") == NULL);

        setenv("NOTIFY_SOCKET", path, 1);
        CHECK_EQ(sd_notify(0, "READY=1"), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);
        CHECK_STR(buf, "READY=1");

        CHECK_EQ(sd_notifyf(0, "STATUS=%s %d", "up", 3), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);
        CHECK_STR(buf, "STATUS=up 3");

        CHECK_EQ(pipe(p), 0);
        CHECK_EQ(sd_pid_notify_with_fds(0, 0, "FDSTORE=1", &p[0], 1), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), fds, &n) > 0);
        CHECK_STR(buf, "FDSTORE=1");
        CHECK_EQ(n, 1);
        if (n == 1)
                close(fds[0]);
        close(p[0]);
        close(p[1]);

        /* Larger than a socket's default send buffer, which would
         * refuse it (EMSGSIZE). */
        size_t biglen = 300000;
        char *big = malloc(biglen + 1), *bigbuf = malloc(biglen + 2);

        CHECK(big && bigbuf);
        if (big && bigbuf) {
                memset(big, 'x', biglen);
                memcpy(big, "STATUS=", 7);
                big[biglen] = '\0';
                int r = sd_notify(0, big);

                /* The kernel wants one block of 256 KiB for it. A machine
                 * that has none free answers ENOBUFS, which the library
                 * returns, as libsystemd does: not the refusal this is
                 * about. It may have one a moment later. */
                for (int i = 0; r == -ENOBUFS && i < 40; i++) {
                        struct timespec nap = { .tv_nsec = 50 * 1000000L };

                        nanosleep(&nap, NULL);
                        r = sd_notify(0, big);
                }
                if (r == -ENOBUFS)
                        printf("skip: a long notification (the kernel has no memory for it)\n");
                else {
                        CHECK_EQ(r, 1);
                        CHECK_EQ(recv_dgram(fd, bigbuf, biglen + 2, NULL, NULL), (long long)biglen);
                }
        }
        free(big);
        free(bigbuf);

        /* On behalf of another pid: unprivileged, the kernel refuses
         * the credentials and the message goes as ours. */
        CHECK_EQ(sd_pid_notify(1, 0, "MAINPID=1"), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);
        CHECK_STR(buf, "MAINPID=1");
        /* The same with a descriptor: only the credentials are given up. */
        CHECK_EQ(pipe(p), 0);
        n = 0;
        CHECK_EQ(sd_pid_notify_with_fds(1, 0, "FDSTORE=1", &p[0], 1), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), fds, &n) > 0);
        CHECK_STR(buf, "FDSTORE=1");
        CHECK_EQ(n, 1);
        if (n == 1)
                close(fds[0]);
        close(p[0]);
        close(p[1]);
        /* From a user namespace in which our uid is not mapped, where the
         * kernel calls the credentials invalid (EINVAL). */
        pid_t child = fork();

        if (child == 0) {
                if (unshare(CLONE_NEWUSER) < 0)
                        _exit(77);
                _exit(sd_pid_notify(1, 0, "MAINPID=1") == 1 ? 0 : 1);
        }
        CHECK(child > 0 && waitpid(child, &n, 0) == child && WIFEXITED(n));
        if (WEXITSTATUS(n) == 77)
                printf("skip: a notification from an unmapped uid (no user namespace here)\n");
        else {
                CHECK_EQ(WEXITSTATUS(n), 0);
                CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);
                CHECK_STR(buf, "MAINPID=1");
        }
        CHECK_EQ(sd_pid_notifyf(0, 0, "X=%d", 1), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);

        CHECK_EQ(sd_notify(0, NULL), -EINVAL);
        CHECK_EQ(sd_pid_notify_with_fds(0, 0, "X=1", NULL, 1), -EINVAL);

        /* The barrier: answered when the manager drops the fd. */
        struct barrier_mgr mgr = { .fd = fd };
        pthread_t th;

        pthread_create(&th, NULL, barrier_thread, &mgr);
        CHECK_EQ(sd_notify_barrier(0, 5 * 1000000ULL), 1);
        pthread_join(th, NULL);
        CHECK_EQ(mgr.got, 1);

        /* In another process's name; refused that here, it is asked as us. */
        mgr.got = 0;
        pthread_create(&th, NULL, barrier_thread, &mgr);
        CHECK_EQ(sd_pid_notify_barrier(1, 0, 5 * 1000000ULL), 1);
        pthread_join(th, NULL);
        CHECK_EQ(mgr.got, 1);

        CHECK_EQ(pipe(p), 0);
        n = 0;
        CHECK_EQ(sd_pid_notifyf_with_fds(0, 0, &p[0], 1, "FDSTORE=1\nFDNAME=%s%d", "f", 7), 1);
        CHECK(recv_dgram(fd, buf, sizeof(buf), fds, &n) > 0);
        CHECK_STR(buf, "FDSTORE=1\nFDNAME=f7");
        CHECK_EQ(n, 1);
        if (n == 1)
                close(fds[0]);
        /* A count that would be small as an unsigned is still too many. */
        CHECK_EQ(sd_pid_notifyf_with_fds(0, 0, &p[0], SIZE_MAX - UINT_MAX + 1, "X=1"), -E2BIG);
        CHECK_EQ(sd_pid_notifyf_with_fds(0, 0, NULL, 1, "X=1"), -EINVAL);
        const char *no_format = NULL;

        CHECK_EQ(sd_pid_notifyf_with_fds(0, 0, &p[0], 1, no_format, 0), -EINVAL);
        close(p[0]);
        close(p[1]);

        /* Nobody answering: a timeout. */
        CHECK_EQ(sd_notify_barrier(0, 50 * 1000ULL), -ETIMEDOUT);
        CHECK(recv_dgram(fd, buf, sizeof(buf), fds, &n) > 0);
        if (n == 1)
                close(fds[0]);

        CHECK_EQ(sd_notify(1, "READY=1"), 1);
        CHECK(getenv("NOTIFY_SOCKET") == NULL);
        CHECK(recv_dgram(fd, buf, sizeof(buf), NULL, NULL) > 0);

        setenv("NOTIFY_SOCKET", "relative/path", 1);
        CHECK_EQ(sd_notify(0, "READY=1"), -EINVAL);
        setenv("NOTIFY_SOCKET", "/nonexistent-sllogin/notify", 1);
        CHECK_EQ(sd_notify(0, "READY=1"), -ENOENT);
        /* One byte too long for a socket address, NUL included. */
        char longname[sizeof(sa.sun_path) + 1];

        memset(longname, 'x', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        longname[0] = '/';
        setenv("NOTIFY_SOCKET", longname, 1);
        CHECK_EQ(sd_notify(0, "READY=1"), -ENAMETOOLONG);
        longname[0] = '@';
        setenv("NOTIFY_SOCKET", longname, 1);
        CHECK_EQ(sd_notify(0, "READY=1"), -EINVAL);
        unsetenv("NOTIFY_SOCKET");
        close(fd);
        unlink(path);

        /* Abstract address. */
        char name[64];
        int afd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un asa = { .sun_family = AF_UNIX };

        snprintf(name, sizeof(name), "@sllogin-test-%d", (int)getpid());
        memcpy(asa.sun_path, name, strlen(name));
        asa.sun_path[0] = '\0';
        CHECK_EQ(bind(afd, (struct sockaddr *)&asa,
                      (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(name))), 0);
        setenv("NOTIFY_SOCKET", name, 1);
        CHECK_EQ(sd_notify(1, "READY=1"), 1);
        CHECK(recv_dgram(afd, buf, sizeof(buf), NULL, NULL) > 0);
        CHECK_STR(buf, "READY=1");
        close(afd);
}

/* What NOTIFY_SOCKET may say, without a socket. */
static void test_notify_address(void)
{
        static const struct {
                const char *s;
                int r, type;
                unsigned cid, port;
        } vsock[] = {
                { "vsock:2:1234", 0, 0, 2, 1234 },
                { "vsock:host:1", 0, 0, 2, 1 },
                { "vsock:local:0", 0, 0, 1, 0 },
                { "vsock:hypervisor:7", 0, 0, 0, 7 },
                { "vsock:4294967294:4294967294", 0, 0, 4294967294U, 4294967294U },
                { "vsock-stream:2:9", 0, SOCK_STREAM, 2, 9 },
                { "vsock-dgram:2:9", 0, SOCK_DGRAM, 2, 9 },
                { "vsock-seqpacket:2:9", 0, SOCK_SEQPACKET, 2, 9 },
                /* No CID, or the one that is every CID. */
                { "vsock::9", -EINVAL, 0, 0, 0 },
                { "vsock:any:9", -EINVAL, 0, 0, 0 },
                { "vsock:-1:9", -EINVAL, 0, 0, 0 },
                { "vsock:4294967295:9", -EINVAL, 0, 0, 0 },
                { "vsock:2:4294967295", -EINVAL, 0, 0, 0 },
                { "vsock:", -EINVAL, 0, 0, 0 },
                { "vsock:2", -EINVAL, 0, 0, 0 },
                { "vsock:2:", -EINVAL, 0, 0, 0 },
                { "vsock:2:x", -EINVAL, 0, 0, 0 },
                { "vsock:2:9:9", -EINVAL, 0, 0, 0 },
                { "vsock:guest:9", -EINVAL, 0, 0, 0 },
                { "vsock:0000000000000000000000000000000000002:9", 0, 0, 2, 9 },
                { "vsock:0000000000000000000000000000000000002x:9", -EINVAL, 0, 0, 0 },
                { "vsock:9999999999999999999999999999999999999:9", -ERANGE, 0, 0, 0 },
                { "vsock:4294967296:9", -ERANGE, 0, 0, 0 },
                { "vsock:2:4294967296", -ERANGE, 0, 0, 0 },
                { "vsock:2:-1", -ERANGE, 0, 0, 0 },
                { "vsock-raw:2:9", -EINVAL, 0, 0, 0 },
                { "vsock", -EINVAL, 0, 0, 0 },
                { "VSOCK:2:9", -EINVAL, 0, 0, 0 },
                { "unix:/run/x", -EINVAL, 0, 0, 0 },
                { "", -EINVAL, 0, 0, 0 },
                { "/", -EINVAL, 0, 0, 0 },
                { "@", -EINVAL, 0, 0, 0 },
                { "x/y", -EINVAL, 0, 0, 0 },
        };
        struct sl_notify_addr a;
        const socklen_t path = offsetof(struct sockaddr_un, sun_path);

        for (size_t i = 0; i < sizeof(vsock) / sizeof(vsock[0]); i++) {
                int r = sl_notify_address(vsock[i].s, &a);

                if (r != vsock[i].r)
                        fprintf(stderr, "for \"%s\":\n", vsock[i].s);
                CHECK_EQ(r, vsock[i].r);
                if (r < 0)
                        continue;
                CHECK_EQ(a.u.sa.sa_family, AF_VSOCK);
                CHECK_EQ(a.len, 16);
                CHECK_EQ(a.type, vsock[i].type);
                CHECK_EQ(a.u.vm.cid, vsock[i].cid);
                CHECK_EQ(a.u.vm.port, vsock[i].port);
        }
        CHECK_EQ(sl_notify_address("/run/x", &a), 0);
        CHECK_EQ(a.u.sa.sa_family, AF_UNIX);
        CHECK_EQ(a.len, path + 7);
        CHECK_STR(a.u.un.sun_path, "/run/x");
        CHECK_EQ(sl_notify_address("@abc", &a), 0);
        CHECK_EQ(a.len, path + 4);
        CHECK_EQ(memcmp(a.u.un.sun_path, "\0abc", 5), 0);

        /* sd_notify() refuses with the same errors. */
        setenv("NOTIFY_SOCKET", "vsock::9", 1);
        CHECK_EQ(sd_notify(0, "READY=1"), -EINVAL);
        setenv("NOTIFY_SOCKET", "vsock:2:4294967296", 1);
        CHECK_EQ(sd_notify(1, "READY=1"), -ERANGE);
        CHECK(getenv("NOTIFY_SOCKET") == NULL);
}

/* The vsock types to do without, as a hypervisor that lacks them does. In
 * place of libc's socket(), for the library's calls as for these. */
static int no_vsock[2];

int socket(int domain, int type, int protocol)
{
        int t = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);

        if (domain == AF_VSOCK && (t == no_vsock[0] || t == no_vsock[1])) {
                errno = ENODEV;
                return -1;
        }
        return (int)syscall(SYS_socket, domain, type, protocol);
}

/* A host's end of a vsock notification. */
struct vsock_host {
        int fd;
        bool answer, hold; /* send a byte back; do not close */
        bool slow;         /* read 64 KiB each 20 ms */
        char buf[256];
        size_t len;
        unsigned port;
        int conn;
};

static void *vsock_host_thread(void *arg)
{
        struct vsock_host *h = arg;
        struct sl_sockaddr_vm peer = { 0 };
        socklen_t l = sizeof(peer);
        struct pollfd p = { .fd = h->fd, .events = POLLIN };
        ssize_t n;

        h->len = 0;
        h->conn = -1;
        if (poll(&p, 1, 5000) != 1)
                return NULL;
        h->conn = accept(h->fd, (struct sockaddr *)&peer, &l);
        if (h->conn < 0)
                return NULL;
        h->port = peer.port;
        while (h->slow) {
                char chunk[65536];

                usleep(20 * 1000);
                if (recv(h->conn, chunk, sizeof(chunk), 0) <= 0)
                        break;
        }
        while (!h->slow && h->len < sizeof(h->buf) - 1 &&
               (n = recv(h->conn, h->buf + h->len, sizeof(h->buf) - 1 - h->len, 0)) > 0)
                h->len += (size_t)n;
        h->buf[h->len] = '\0';
        if (h->answer && send(h->conn, "x", 1, MSG_NOSIGNAL) != 1)
                perror("vsock answer");
        if (!h->hold)
                close(h->conn);
        return NULL;
}

static uint64_t msec(void)
{
        struct timespec t;

        clock_gettime(CLOCK_MONOTONIC, &t);
        return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* Takes a port the library would send from, as root. A notification that
 * timed out leaves a reset on its way to the port it came from, and the
 * kernel gives that to the next socket connecting from there. */
static int vsock_take(unsigned port)
{
        const struct sl_sockaddr_vm sa = { .family = AF_VSOCK, .cid = SL_VSOCK_ANY, .port = port };
        int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);

        if (fd >= 0)
                (void)bind(fd, (const struct sockaddr *)&sa, sizeof(sa));
        return fd;
}

/* Over the kernel's loopback (CID 1), which is a module of its own. */
static void vsock_type(int type, const char *prefix)
{
        struct sl_sockaddr_vm sa = { .family = AF_VSOCK, .cid = SL_VSOCK_ANY, .port = SL_VSOCK_ANY };
        struct vsock_host h = { .fd = socket(AF_VSOCK, type | SOCK_CLOEXEC, 0) };
        socklen_t l = sizeof(sa);
        const uint64_t saved = sl_vsock_timeout;
        char addr[64];
        pthread_t th;
        int probe, p[2], r;

        if (h.fd < 0) {
                printf("skip: %s notifications (no vsock socket here: %s)\n", prefix, strerror(errno));
                return;
        }
        if (bind(h.fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(h.fd, 4) < 0 ||
            getsockname(h.fd, (struct sockaddr *)&sa, &l) < 0) {
                printf("skip: %s notifications (cannot listen: %s)\n", prefix, strerror(errno));
                close(h.fd);
                return;
        }
        sa.cid = SL_CID_LOCAL;
        probe = socket(AF_VSOCK, type | SOCK_CLOEXEC, 0);
        r = connect(probe, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? errno : 0;
        close(probe);
        if (r) {
                printf("skip: %s notifications (no loopback, module vsock_loopback: %s)\n",
                       prefix, strerror(r));
                close(h.fd);
                return;
        }
        close(accept(h.fd, NULL, NULL));

        snprintf(addr, sizeof(addr), "%s:local:%u", prefix, sa.port);
        setenv("NOTIFY_SOCKET", addr, 1);
        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_notify(0, "READY=1\nSTATUS=up"), 1);
        pthread_join(th, NULL);
        CHECK_STR(h.buf, "READY=1\nSTATUS=up");
        if (geteuid() == 0)
                CHECK(h.port < 1024);

        /* For another pid and with a descriptor: only the text travels. */
        CHECK_EQ(pipe(p), 0);
        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_pid_notify_with_fds(1, 0, "FDSTORE=1", &p[0], 1), 1);
        pthread_join(th, NULL);
        CHECK_STR(h.buf, "FDSTORE=1");
        close(p[0]);
        close(p[1]);
        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_notify_barrier(0, 1000000), 1);
        pthread_join(th, NULL);
        CHECK_STR(h.buf, "BARRIER=1");

        /* A host has nothing to say here. */
        h.answer = true;
        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_notify(0, "READY=1"), -EPROTO);
        pthread_join(th, NULL);
        h.answer = false;

        /* One that does not close holds the caller up only so long. */
        h.hold = true;
        sl_vsock_timeout = 100 * 1000;
        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_notify(0, "READY=1"), -ETIMEDOUT);
        pthread_join(th, NULL);
        close(h.conn);
        sl_vsock_timeout = saved;

        /* The caller of the barrier may want to wait for less. */
        uint64_t t = msec();
        int taken[2] = { vsock_take(1023), -1 };

        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
        CHECK_EQ(sd_notify_barrier(0, 100 * 1000), -ETIMEDOUT);
        CHECK(msec() - t < 2000);
        pthread_join(th, NULL);
        close(h.conn);
        h.hold = false;

        /* The limit is for the message, not for each part of it sent. */
        if (type == SOCK_STREAM) {
                const size_t len = 8 * 1024 * 1024;
                char *big = malloc(len + 1);

                CHECK(big != NULL);
                if (big) {
                        memset(big, 'x', len);
                        big[len] = '\0';
                        h.slow = true;
                        taken[1] = vsock_take(1022);
                        sl_vsock_timeout = 200 * 1000;
                        t = msec();
                        CHECK_EQ(pthread_create(&th, NULL, vsock_host_thread, &h), 0);
                        CHECK_EQ(sd_notify(0, big), -ETIMEDOUT);
                        CHECK(msec() - t < 1000);
                        pthread_join(th, NULL);
                        sl_vsock_timeout = saved;
                        h.slow = false;
                }
                free(big);
        }

        close(taken[0]);
        close(taken[1]);
        close(h.fd);
        CHECK(sd_notify(1, "READY=1") < 0); /* nobody listening */
        CHECK(getenv("NOTIFY_SOCKET") == NULL);
}

static void test_notify_vsock(void)
{
        vsock_type(SOCK_STREAM, "vsock-stream");
        vsock_type(SOCK_SEQPACKET, "vsock-seqpacket");
        /* "vsock:" is a datagram where there are those. QEMU has none: a
         * packet connection, or a stream where those are missing too. */
        no_vsock[0] = SOCK_DGRAM;
        vsock_type(SOCK_SEQPACKET, "vsock");
        no_vsock[1] = SOCK_SEQPACKET;
        vsock_type(SOCK_STREAM, "vsock");
        /* A type the address asks for is not replaced by another. */
        setenv("NOTIFY_SOCKET", "vsock-dgram:local:9", 1);
        CHECK_EQ(sd_notify(1, "READY=1"), -ENODEV);
        no_vsock[0] = no_vsock[1] = 0;
}

static void test_listen(void)
{
        char pid[32], **names = NULL;
        int p[2];

        /* Two descriptors at 3 and 4. */
        CHECK_EQ(pipe(p), 0);
        if (p[0] != 3)
                dup2(p[0], 3), close(p[0]);
        if (p[1] != 4)
                dup2(p[1], 4), close(p[1]);
        snprintf(pid, sizeof(pid), "%d", (int)getpid());

        unsetenv("LISTEN_PID");
        CHECK_EQ(sd_listen_fds(0), 0);

        setenv("LISTEN_PID", pid, 1);
        setenv("LISTEN_FDS", "2", 1);
        CHECK_EQ(sd_listen_fds(0), 2);
        CHECK(fcntl(3, F_GETFD) & FD_CLOEXEC);
        CHECK(fcntl(4, F_GETFD) & FD_CLOEXEC);

        CHECK_EQ(sd_listen_fds_with_names(0, &names), 2);
        CHECK(names && strcmp(names[0], "unknown") == 0 && strcmp(names[1], "unknown") == 0);
        sl_strv_free(names), names = NULL;

        setenv("LISTEN_FDNAMES", "web:admin", 1);
        CHECK_EQ(sd_listen_fds_with_names(0, &names), 2);
        CHECK(names && strcmp(names[0], "web") == 0 && strcmp(names[1], "admin") == 0 && !names[2]);
        sl_strv_free(names), names = NULL;

        setenv("LISTEN_FDNAMES", "only-one", 1);
        CHECK_EQ(sd_listen_fds_with_names(0, &names), -EINVAL);

        setenv("LISTEN_FDS", "0", 1);
        CHECK_EQ(sd_listen_fds(0), -EINVAL);
        setenv("LISTEN_FDS", "2", 1);
        unsetenv("LISTEN_FDNAMES");
        setenv("LISTEN_PID", "0", 1);
        CHECK_EQ(sd_listen_fds(0), -ERANGE);
        setenv("LISTEN_PID", "1", 1);
        CHECK_EQ(sd_listen_fds(0), 0);
        setenv("LISTEN_PID", "x", 1);
        CHECK_EQ(sd_listen_fds(0), -EINVAL);

        /* LISTEN_PIDFDID: this process beyond its pid, where the kernel
         * numbers processes (pidfs). */
        char id[32];
        struct stat st;
        struct statfs sfs;
        int pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);

        setenv("LISTEN_PID", pid, 1);
        if (pidfd >= 0 && fstatfs(pidfd, &sfs) == 0 && (unsigned long)sfs.f_type == 0x50494446UL &&
            fstat(pidfd, &st) == 0) {
                snprintf(id, sizeof(id), "%llu", (unsigned long long)st.st_ino);
                setenv("LISTEN_PIDFDID", id, 1);
                CHECK_EQ(sd_listen_fds(0), 2);

                uint64_t inode = 0;

                CHECK_EQ(sd_pidfd_get_inode_id(pidfd, &inode), 0);
                CHECK_EQ(inode, st.st_ino);
                CHECK_EQ(sd_pidfd_get_inode_id(pidfd, NULL), 0);
                inode = 42;
                CHECK_EQ(sd_pidfd_get_inode_id(3, &inode), -EBADF); /* a pipe */
                CHECK_EQ(sd_pidfd_get_inode_id(9999, &inode), -EBADF);
                CHECK_EQ(inode, 42);
                /* With no descriptor to be had: a pidfd is answered for,
                 * and for another the error is the one met. */
                int full_ok, full_pipe;

                fds_full(true);
                full_ok = sd_pidfd_get_inode_id(pidfd, &inode);
                full_pipe = sd_pidfd_get_inode_id(3, NULL);
                fds_full(false);
                CHECK_EQ(full_ok, 0);
                CHECK_EQ(inode, st.st_ino);
                CHECK_EQ(full_pipe, -EMFILE);
                snprintf(id, sizeof(id), "%llu", (unsigned long long)st.st_ino + 1);
                setenv("LISTEN_PIDFDID", id, 1);
                CHECK_EQ(sd_listen_fds(0), 0);
                CHECK_EQ(sd_listen_fds_with_names(0, &names), 0);
                CHECK(names == NULL);
        } else
                fprintf(stderr, "no pidfs; LISTEN_PIDFDID match checks skipped\n");
        if (pidfd >= 0)
                close(pidfd);
        CHECK_EQ(sd_pidfd_get_inode_id(-1, NULL), -EBADF);
        setenv("LISTEN_PIDFDID", "x", 1);
        CHECK_EQ(sd_listen_fds(0), -EINVAL);
        CHECK_EQ(sd_listen_fds(1), -EINVAL);
        CHECK(getenv("LISTEN_PIDFDID") == NULL);
        unsetenv("LISTEN_PIDFDID");

        setenv("LISTEN_PID", pid, 1);
        setenv("LISTEN_FDS", "2", 1);
        CHECK_EQ(sd_listen_fds(1), 2);
        CHECK(!getenv("LISTEN_PID") && !getenv("LISTEN_FDS") && !getenv("LISTEN_FDNAMES"));
        close(3);
        close(4);
}

static void test_is(void)
{
        int p[2], sv[2], fd;
        struct sockaddr_un sa;
        struct sockaddr_in in = { .sin_family = AF_INET };
        socklen_t l = sizeof(in);
        char path[PATH_MAX];

        CHECK_EQ(pipe(p), 0);
        CHECK_EQ(sd_is_fifo(p[0], NULL), 1);
        CHECK_EQ(sd_is_socket(p[0], 0, 0, -1), 0);
        CHECK_EQ(sd_is_fifo(-1, NULL), -EBADF);
        close(p[0]);
        close(p[1]);

        fd = open("/dev/null", O_RDONLY);
        CHECK_EQ(sd_is_special(fd, NULL), 1);
        CHECK_EQ(sd_is_special(fd, "/dev/null"), 1);
        CHECK_EQ(sd_is_special(fd, "/dev/zero"), 0);
        CHECK_EQ(sd_is_fifo(fd, NULL), 0);
        CHECK_EQ(sd_is_mq(fd, NULL), -ENOSYS);
        close(fd);

        CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        CHECK_EQ(sd_is_socket(sv[0], AF_UNIX, SOCK_STREAM, 0), 1);
        CHECK_EQ(sd_is_socket(sv[0], AF_UNIX, SOCK_DGRAM, -1), 0);
        CHECK_EQ(sd_is_socket(sv[0], AF_INET, 0, -1), 0);
        CHECK_EQ(sd_is_socket(sv[0], 0, 0, 1), 0);
        CHECK_EQ(sd_is_socket_unix(sv[0], SOCK_STREAM, -1, NULL, 0), 1);
        close(sv[0]);
        close(sv[1]);

        snprintf(path, sizeof(path), "%s/listen.sock", root);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
        CHECK_EQ(bind(fd, (struct sockaddr *)&sa, sizeof(sa)), 0);
        CHECK_EQ(listen(fd, 1), 0);
        CHECK_EQ(sd_is_socket_unix(fd, SOCK_STREAM, 1, path, 0), 1);
        CHECK_EQ(sd_is_socket_unix(fd, SOCK_STREAM, 1, "/other", 0), 0);
        CHECK_EQ(sd_is_socket_unix(fd, SOCK_STREAM, 0, path, 0), 0);
        close(fd);

        fd = socket(AF_INET, SOCK_STREAM, 0);
        in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK_EQ(bind(fd, (struct sockaddr *)&in, sizeof(in)), 0);
        CHECK_EQ(listen(fd, 1), 0);
        CHECK_EQ(getsockname(fd, (struct sockaddr *)&in, &l), 0);
        CHECK_EQ(sd_is_socket_inet(fd, AF_INET, SOCK_STREAM, 1, ntohs(in.sin_port)), 1);
        CHECK_EQ(sd_is_socket_inet(fd, AF_INET6, SOCK_STREAM, 1, 0), 0);
        CHECK_EQ(sd_is_socket_inet(fd, 0, SOCK_STREAM, 1, (uint16_t)(ntohs(in.sin_port) + 1)), 0);
        CHECK_EQ(sd_is_socket_inet(fd, AF_UNIX, 0, -1, 0), -EINVAL);
        CHECK_EQ(sd_is_socket_sockaddr(fd, SOCK_STREAM, (struct sockaddr *)&in, sizeof(in), 1), 1);
        struct sockaddr_in other = in;

        other.sin_addr.s_addr = htonl(0x7f000002);
        CHECK_EQ(sd_is_socket_sockaddr(fd, SOCK_STREAM, (struct sockaddr *)&other, sizeof(other), 1), 0);

        /* What is wrong with a call: the descriptor first, then the rest. */
        CHECK_EQ(sd_is_socket(-1, -1, 0, -1), -EBADF);
        CHECK_EQ(sd_is_socket(fd, -1, 0, -1), -EINVAL);
        CHECK_EQ(sd_is_socket(fd, 0, -1, -1), -EINVAL);
        CHECK_EQ(sd_is_socket_inet(-1, AF_UNIX, 0, -1, 0), -EBADF);
        CHECK_EQ(sd_is_socket_unix(fd, -1, -1, NULL, 0), -EINVAL);
        CHECK_EQ(sd_is_socket_sockaddr(-1, 0, NULL, 0, -1), -EBADF);
        CHECK_EQ(sd_is_socket_sockaddr(fd, 0, NULL, 0, -1), -EINVAL);
        CHECK_EQ(sd_is_socket_sockaddr(fd, 0, (struct sockaddr *)&in, 1, -1), -ENOBUFS);
        CHECK_EQ(sd_is_socket_sockaddr(fd, 0, (struct sockaddr *)&sa, sizeof(sa), -1), -EPFNOSUPPORT);
        close(fd);
}

static void test_booted_watchdog(void)
{
        char pid[32];
        uint64_t u = 0;

        /* Never "booted by systemd", even with its beacon present. */
        CHECK_EQ(sd_booted(), 0);
        fx_dir("/run/systemd/system");
        CHECK_EQ(sd_booted(), 0);
        rmdir(fx_path("/run/systemd/system"));

        snprintf(pid, sizeof(pid), "%d", (int)getpid());
        unsetenv("WATCHDOG_USEC");
        CHECK_EQ(sd_watchdog_enabled(0, &u), 0);
        setenv("WATCHDOG_USEC", "5000000", 1);
        setenv("WATCHDOG_PID", pid, 1);
        CHECK_EQ(sd_watchdog_enabled(0, &u), 1);
        CHECK(u == 5000000);
        setenv("WATCHDOG_PID", "1", 1);
        CHECK_EQ(sd_watchdog_enabled(0, &u), 0);
        setenv("WATCHDOG_PID", "0", 1);
        CHECK_EQ(sd_watchdog_enabled(0, &u), -ERANGE);
        unsetenv("WATCHDOG_PID");
        CHECK_EQ(sd_watchdog_enabled(0, NULL), 1);
        setenv("WATCHDOG_USEC", "0", 1);
        CHECK_EQ(sd_watchdog_enabled(0, &u), -EINVAL);
        setenv("WATCHDOG_USEC", "abc", 1);
        CHECK_EQ(sd_watchdog_enabled(1, &u), -EINVAL);
        CHECK(!getenv("WATCHDOG_USEC"));
}

/* --- sd-journal ---------------------------------------------------------- */

static int last_priority = -1, n_logged;
static char last_message[1 << 16];

static void capture(int priority, const char *message)
{
        last_priority = priority;
        snprintf(last_message, sizeof(last_message), "%s", message);
        n_logged++;
}

static void reset_log(void)
{
        last_priority = -1;
        last_message[0] = '\0';
        n_logged = 0;
}

#undef sd_journal_print
#undef sd_journal_printv
#undef sd_journal_send
#undef sd_journal_sendv
#undef sd_journal_perror

static int call_send_macro(void)
{
        /* Through the header's macros, as a program built against it
         * calls: the location travels as "CODE_FILE=..." strings. */
        return sd_journal_send_with_location("CODE_FILE=prog.c", "CODE_LINE=7", "main",
                                             "PRIORITY=4", "MESSAGE=%s", "from the macro", NULL);
}

static void test_journal(void)
{
        struct iovec iov[4];

        sl_syslog_hook = capture;

        reset_log();
        CHECK_EQ(sd_journal_print(6, "hello %d \n\n", 5), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | 6);
        CHECK_STR(last_message, "hello 5");

        /* Leading whitespace stays, an empty message is not sent. */
        reset_log();
        CHECK_EQ(sd_journal_print(3, "  indented"), 0);
        CHECK_STR(last_message, "  indented");
        reset_log();
        CHECK_EQ(sd_journal_print(3, " \n"), 0);
        CHECK_EQ(n_logged, 0);

        CHECK_EQ(sd_journal_print(8, "x"), -EINVAL);
        CHECK_EQ(sd_journal_print(-1, "x"), -EINVAL);
        CHECK_EQ(sd_journal_print(1, NULL), -EINVAL);

        /* Too long to send at all. */
        size_t big = 1024 * 1024;
        char *m = malloc(big + 1);

        memset(m, 'q', big);
        m[big] = '\0';
        CHECK_EQ(sd_journal_print(6, "%s", m), -ENOBUFS);

        /* With a location: prefixed, and cut at LINE_MAX + 7 first. */
        reset_log();
        CHECK_EQ(sd_journal_print_with_location(5, "CODE_FILE=f.c", "CODE_LINE=12", "fn", "m %d", 1), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | 5);
        CHECK_STR(last_message, "CODE_FILE=f.c:CODE_LINE=12:fn:m 1");
        reset_log();
        CHECK_EQ(sd_journal_print_with_location(5, NULL, NULL, NULL, "bare"), 0);
        CHECK_STR(last_message, "n/a:n/a:n/a:bare");
        reset_log();
        CHECK_EQ(sd_journal_print_with_location(5, "F", "L", "fn", "%s", m), 0);
        CHECK_EQ(strlen(last_message), strlen("F:L:fn:") + 8 + LINE_MAX - 1);
        CHECK_EQ(sd_journal_print_with_location(9, "F", "L", "fn", "x"), -EINVAL);
        free(m);

        /* Structured: only MESSAGE and PRIORITY count; CODE_* make it a
         * located message, with the bare values this time. */
        reset_log();
        CHECK_EQ(sd_journal_send("MESSAGE=%s %d-%lld-%.1f-%c-%zu", "x", 7, 8LL, 1.5, 'z', (size_t)9,
                                 "PRIORITY=%d", 2, "OTHER=%p", (void *)0, NULL), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | 2);
        CHECK_STR(last_message, "x 7-8-1.5-z-9");
        reset_log();
        CHECK_EQ(sd_journal_send("MESSAGE=m", "CODE_FILE=a.c", "CODE_LINE=3", "CODE_FUNC=f", NULL), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | LOG_INFO);
        CHECK_STR(last_message, "a.c:3:f:m");
        reset_log();
        CHECK_EQ(sd_journal_send("MESSAGE=m", "PRIORITY=bad", NULL), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | LOG_NOTICE);
        reset_log();
        CHECK_EQ(sd_journal_send("FOO=bar", NULL), 0);
        CHECK_EQ(n_logged, 0);
        CHECK_EQ(sd_journal_send("MESSAGE=m", "PRIORITY=9", NULL), -EINVAL);

        iov[0] = (struct iovec){ (void *)"MESSAGE=v", 9 };
        iov[1] = (struct iovec){ (void *)"novalue", 7 };
        CHECK_EQ(sd_journal_sendv(iov, 2), -EINVAL);
        iov[1] = (struct iovec){ (void *)"=x", 2 };
        CHECK_EQ(sd_journal_sendv(iov, 2), -EINVAL);
        iov[1] = (struct iovec){ (void *)"K", 1 };
        CHECK_EQ(sd_journal_sendv(iov, 2), -EINVAL);
        CHECK_EQ(sd_journal_sendv(NULL, 1), -EINVAL);
        CHECK_EQ(sd_journal_sendv(iov, 0), -EINVAL);
        /* Lengths, not terminators: "MESSAGE=vXYZ" with length 9. */
        reset_log();
        iov[0] = (struct iovec){ (void *)"MESSAGE=vXYZ", 9 };
        CHECK_EQ(sd_journal_sendv(iov, 1), 0);
        CHECK_STR(last_message, "v");

        reset_log();
        CHECK_EQ(call_send_macro(), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | 4);
        CHECK_STR(last_message, "CODE_FILE=prog.c:CODE_LINE=7:main:from the macro");
        /* With a location, the first MESSAGE= ends the scan: a PRIORITY=
         * after it is not seen (libelogind's order). */
        reset_log();
        CHECK_EQ(sd_journal_send_with_location("F", "L", "f", "MESSAGE=m", "PRIORITY=2", NULL), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | LOG_INFO);

        errno = ENOENT;
        reset_log();
        CHECK_EQ(sd_journal_perror("opening"), 0);
        CHECK_EQ(last_priority, LOG_DAEMON | LOG_ERR);
        CHECK_STR(last_message, "opening: No such file or directory");
        errno = ENOENT;
        CHECK_EQ(sd_journal_perror(""), 0);
        CHECK_STR(last_message, "No such file or directory");
        errno = EACCES;
        CHECK_EQ(sd_journal_perror_with_location("CODE_FILE=a", NULL, "f", "m"), 0);
        CHECK_STR(last_message, "CODE_FILE=a:n/a:f:m: Permission denied");

        CHECK_EQ(sd_journal_stream_fd("myapp", 4, 1), -ENOSYS);
        CHECK_EQ(sd_journal_stream_fd_with_namespace(NULL, "myapp", 4, 1), -ENOSYS);
        CHECK_EQ(sd_journal_stream_fd_with_namespace("ns", NULL, 9, 0), -ENOSYS);
        sl_syslog_hook = NULL;
}

int main(void)
{
        char tmpl[] = "/tmp/sllogin-test-XXXXXX";

        if (!mkdtemp(tmpl)) {
                perror("mkdtemp");
                return 2;
        }
        snprintf(root, sizeof(root), "%s", tmpl);
        sl_root = root;

        test_env();
        test_env_refused();
        test_polkit();
        test_parsers();
        login_fixture();
        test_pid();
        test_names_stay_inside();
        test_peer();
        test_unit_cgroup();
        test_pidfd();
        test_peer_reused();
        test_uid();
        test_session();
        test_session_newer();
        test_seat();
        test_listings();
        test_monitor();
        test_notify();
        test_notify_address();
        test_notify_vsock();
        test_listen();
        test_is();
        test_booted_watchdog();
        test_journal();

        rm_tree(root);
        printf("libslinit-login: %d checks, %d failed\n", checks, failures);
        return failures ? 1 : 0;
}
