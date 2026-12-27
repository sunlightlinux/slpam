/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Asks one sd-login library every question and prints every answer, so
 * that two libraries can be compared line by line:
 *
 *   differential /usr/lib/libelogind.so.0 > a
 *   differential lib/libslinit-login.so.0 > b
 *   diff a b
 *
 * The questions cover every session, user, seat and machine the library
 * lists, names that do not exist or are not valid, the caller's own
 * session (NULL), and, with -p, every process in /proc. Run it on a
 * system where slinit-logind writes the records, or against a fixture
 * tree mounted over /run/systemd (tests/lib/differential.sh does that).
 *
 * Only the answers are printed, never where they came from, and list
 * answers whose order sd-login does not promise are sorted.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>

#include "polkit.h"

static void *lib;

static void *sym(const char *name)
{
        void *f = dlsym(lib, name);

        if (!f) {
                fprintf(stderr, "%s: %s\n", name, dlerror());
                exit(2);
        }
        return f;
}

static int cmp(const void *a, const void *b)
{
        return strcmp(*(char *const *)a, *(char *const *)b);
}

static void print_strv(char **l, int n, bool sorted)
{
        if (!l) {
                printf(" (null)");
                return;
        }
        if (sorted && n > 1)
                qsort(l, (size_t)n, sizeof(char *), cmp);
        printf(" [");
        for (int i = 0; l[i]; i++) {
                printf("%s%s", i ? " " : "", l[i]);
                free(l[i]);
        }
        printf("]");
        free(l);
}

#define Q(x) ((x) ? (x) : "NULL")

typedef int (*str_fn)(const char *, char **);
typedef int (*int_fn)(const char *);

static void ask_str(const char *fn, const char *arg)
{
        char *s = NULL;
        int r = ((str_fn)sym(fn))(arg, &s);

        printf("%s(%s) = %d", fn, Q(arg), r);
        if (r >= 0)
                printf(" \"%s\"", s ? s : "(null)");
        printf("\n");
        free(s);
}

static void ask_int(const char *fn, const char *arg)
{
        printf("%s(%s) = %d\n", fn, Q(arg), ((int_fn)sym(fn))(arg));
}

static void ask_session(const char *id)
{
        static const char *const strs[] = {
                "sd_session_get_state", "sd_session_get_seat", "sd_session_get_service",
                "sd_session_get_type", "sd_session_get_class", "sd_session_get_desktop",
                "sd_session_get_display", "sd_session_get_remote_user",
                "sd_session_get_remote_host", "sd_session_get_tty",
        };
        uid_t u = 0;
        unsigned vt = 0;
        int r;

        ask_int("sd_session_is_active", id);
        ask_int("sd_session_is_remote", id);
        for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++)
                ask_str(strs[i], id);
        r = ((int (*)(const char *, uid_t *))sym("sd_session_get_uid"))(id, &u);
        printf("sd_session_get_uid(%s) = %d", Q(id), r);
        if (r >= 0)
                printf(" %u", (unsigned)u);
        printf("\n");
        r = ((int (*)(const char *, unsigned *))sym("sd_session_get_vt"))(id, &vt);
        printf("sd_session_get_vt(%s) = %d", Q(id), r);
        if (r >= 0)
                printf(" %u", vt);
        printf("\n");
}

static void ask_seat(const char *seat)
{
        char *s = NULL, **l = NULL;
        uid_t u = 0, *uids = NULL;
        unsigned n = 0;
        int r;

        r = ((int (*)(const char *, char **, uid_t *))sym("sd_seat_get_active"))(seat, &s, &u);
        printf("sd_seat_get_active(%s) = %d", Q(seat), r);
        if (r >= 0)
                printf(" %s %u", s ? s : "(null)", (unsigned)u);
        printf("\n");
        free(s), s = NULL;
        r = ((int (*)(const char *, char **, uid_t *))sym("sd_seat_get_active"))(seat, &s, NULL);
        printf("sd_seat_get_active(%s, session only) = %d\n", Q(seat), r);
        free(s);
        r = ((int (*)(const char *, char ***, uid_t **, unsigned *))sym("sd_seat_get_sessions"))(
                seat, &l, &uids, &n);
        printf("sd_seat_get_sessions(%s) = %d n=%u", Q(seat), r, r >= 0 ? n : 0);
        if (r >= 0) {
                print_strv(l, r, false);
                printf(" uids");
                for (unsigned i = 0; uids && i < n; i++)
                        printf(" %u", (unsigned)uids[i]);
        }
        printf("\n");
        free(uids);
        r = ((int (*)(const char *, char ***, uid_t **, unsigned *))sym("sd_seat_get_sessions"))(
                seat, &l, NULL, NULL);
        printf("sd_seat_get_sessions(%s, no uids) = %d", Q(seat), r);
        if (r >= 0)
                print_strv(l, r, false);
        printf("\n");
        ask_int("sd_seat_can_multi_session", seat);
        ask_int("sd_seat_can_tty", seat);
        ask_int("sd_seat_can_graphical", seat);
}

static void ask_uid(uid_t uid, char **seats)
{
        typedef int (*arr_fn)(uid_t, int, char ***);
        static const char *const arrs[] = { "sd_uid_get_sessions", "sd_uid_get_seats" };
        char *s = NULL, **l = NULL;
        int r;

        r = ((int (*)(uid_t, char **))sym("sd_uid_get_state"))(uid, &s);
        printf("sd_uid_get_state(%u) = %d %s\n", (unsigned)uid, r, r >= 0 && s ? s : "");
        free(s), s = NULL;
        r = ((int (*)(uid_t, char **))sym("sd_uid_get_display"))(uid, &s);
        printf("sd_uid_get_display(%u) = %d %s\n", (unsigned)uid, r, r >= 0 && s ? s : "");
        free(s);
        for (size_t i = 0; i < 2; i++)
                for (int a = -1; a <= 1; a++) {
                        r = ((arr_fn)sym(arrs[i]))(uid, a, &l);
                        printf("%s(%u, %d) = %d", arrs[i], (unsigned)uid, a, r);
                        if (r >= 0)
                                print_strv(l, r, false);
                        printf("\n");
                }
        for (int a = 0; a <= 1; a++) {
                r = ((int (*)(uid_t, int, const char *))sym("sd_uid_is_on_seat"))(uid, a, NULL);
                printf("sd_uid_is_on_seat(%u, %d, NULL) = %d\n", (unsigned)uid, a, r);
                for (size_t i = 0; seats && seats[i]; i++) {
                        r = ((int (*)(uid_t, int, const char *))sym("sd_uid_is_on_seat"))(uid, a, seats[i]);
                        printf("sd_uid_is_on_seat(%u, %d, %s) = %d\n", (unsigned)uid, a, seats[i], r);
                }
        }
}

static void ask_machine(const char *m)
{
        int *idx = NULL, r;

        ask_str("sd_machine_get_class", m);
        r = ((int (*)(const char *, int **))sym("sd_machine_get_ifindices"))(m, &idx);
        printf("sd_machine_get_ifindices(%s) = %d", Q(m), r);
        for (int i = 0; r > 0 && i < r; i++)
                printf(" %d", idx[i]);
        printf("\n");
        free(idx);
}

static void ask_pid(pid_t pid)
{
        static const char *const strs[] = {
                "sd_pid_get_session", "sd_pid_get_unit", "sd_pid_get_user_unit",
                "sd_pid_get_slice", "sd_pid_get_user_slice", "sd_pid_get_machine_name",
                "sd_pid_get_cgroup",
        };
        uid_t u = 0;
        int r;

        for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++) {
                char *s = NULL;

                r = ((int (*)(pid_t, char **))sym(strs[i]))(pid, &s);
                printf("%s(%d) = %d %s\n", strs[i], (int)pid, r, r >= 0 && s ? s : "");
                free(s);
        }
        r = ((int (*)(pid_t, uid_t *))sym("sd_pid_get_owner_uid"))(pid, &u);
        printf("sd_pid_get_owner_uid(%d) = %d", (int)pid, r);
        if (r >= 0)
                printf(" %u", (unsigned)u);
        printf("\n");
}

/* --- -j: the journal writer and sd-daemon ------------------------------ */

static int log_fd = -1, notify_fd = -1;

static int bind_dgram(const char *path)
{
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);

        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
        unlink(path);
        if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
                perror(path);
                exit(2);
        }
        return fd;
}

/* What arrived on fd since the last call, one line per datagram. For
 * syslog the timestamp goes ("<pri>Mmm dd hh:mm:ss rest" -> "<pri>rest"). */
static void drain(int fd, const char *label, bool syslog_form)
{
        char buf[16384];
        struct pollfd p = { .fd = fd, .events = POLLIN };

        while (poll(&p, 1, 50) == 1) {
                ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
                char *m = buf, *gt;

                if (n < 0)
                        break;
                buf[n] = '\0';
                if (syslog_form && buf[0] == '<' && (gt = strchr(buf, '>')) && strlen(gt + 1) > 16) {
                        printf("  %s: %.*s%s\n", label, (int)(gt + 1 - buf), buf, gt + 1 + 16);
                        continue;
                }
                printf("  %s: %s\n", label, m);
        }
}

#define J(call) do {                                    \
        int r_ = (call);                                \
        printf("%s = %d\n", #call, r_);                \
        drain(log_fd, "syslog", true);                  \
        drain(notify_fd, "notify", false);              \
} while (0)

static void journal_and_daemon(const char *dir)
{
        char path[PATH_MAX], devlog[PATH_MAX];
        struct iovec iov[3];
        char big[5000];

        /* Our own /dev/log, so that what the library logs can be read. */
        snprintf(path, sizeof(path), "%s/log", dir);
        log_fd = bind_dgram(path);
        /* A container may have no /dev/log at all: then there is
         * nothing to hide, and an empty file to mount over will do. */
        if (access("/dev/log", F_OK) < 0 && errno == ENOENT) {
                int fd = open("/dev/log", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);

                if (fd >= 0)
                        close(fd);
        }
        if (!realpath("/dev/log", devlog) || mount(path, devlog, NULL, MS_BIND, NULL) < 0) {
                perror("bind /dev/log");
                exit(2);
        }
        snprintf(path, sizeof(path), "%s/notify", dir);
        notify_fd = bind_dgram(path);

        typedef int (*print_fn)(int, const char *, ...);
        typedef int (*printl_fn)(int, const char *, const char *, const char *, const char *, ...);
        typedef int (*send_fn)(const char *, ...);
        typedef int (*sendl_fn)(const char *, const char *, const char *, const char *, ...);
        typedef int (*sendv_fn)(const struct iovec *, int);
        typedef int (*sendvl_fn)(const char *, const char *, const char *, const struct iovec *, int);
        print_fn print = (print_fn)sym("sd_journal_print");
        printl_fn printl = (printl_fn)sym("sd_journal_print_with_location");
        send_fn send_ = (send_fn)sym("sd_journal_send");
        sendl_fn sendl = (sendl_fn)sym("sd_journal_send_with_location");
        sendv_fn sendv = (sendv_fn)sym("sd_journal_sendv");
        sendvl_fn sendvl = (sendvl_fn)sym("sd_journal_sendv_with_location");
        int (*perr)(const char *) = (int (*)(const char *))sym("sd_journal_perror");
        int (*perrl)(const char *, const char *, const char *, const char *) =
                (int (*)(const char *, const char *, const char *, const char *))sym("sd_journal_perror_with_location");
        int (*stream)(const char *, int, int) = (int (*)(const char *, int, int))sym("sd_journal_stream_fd");

        J(print(6, "hello %d \n", 5));
        J(print(3, "  indented"));
        J(print(3, " \n"));
        J(print(8, "x"));
        J(print(2, "two\nlines"));
        memset(big, 'q', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        J(print(6, "%s", big));
        J(printl(5, "CODE_FILE=f.c", "CODE_LINE=12", "fn", "m %d", 1));
        J(printl(5, NULL, NULL, NULL, "bare"));
        J(printl(5, "F", "L", "fn", "%s", big));
        J(printl(9, "F", "L", "fn", "x"));
        J(send_("MESSAGE=%s %d-%lld-%.1f-%c", "x", 7, 8LL, 1.5, 'z', "PRIORITY=%d", 2, "O=%p", (void *)0, NULL));
        J(send_("MESSAGE=m", "CODE_FILE=a.c", "CODE_LINE=3", "CODE_FUNC=f", NULL));
        J(send_("MESSAGE=m", "PRIORITY=bad", NULL));
        J(send_("MESSAGE=m  ", "PRIORITY= 3", NULL));
        J(send_("FOO=bar", NULL));
        J(send_("MESSAGE=m", "PRIORITY=9", NULL));
        J(sendl("CODE_FILE=p.c", "CODE_LINE=7", "main", "PRIORITY=4", "MESSAGE=%s", "macro", NULL));
        J(sendl("F", "L", "f", "MESSAGE=m", "PRIORITY=2", NULL));
        J(sendl("F", "L", "f", "OTHER=1", NULL));
        iov[0] = (struct iovec){ (void *)"MESSAGE=v", 9 };
        iov[1] = (struct iovec){ (void *)"novalue", 8 };
        J(sendv(iov, 2));
        iov[1] = (struct iovec){ (void *)"=x", 3 };
        J(sendv(iov, 2));
        iov[1] = (struct iovec){ (void *)"K", 2 };
        J(sendv(iov, 2));
        J(sendv(iov, 0));
        iov[1] = (struct iovec){ (void *)"PRIORITY=1", 11 };
        J(sendv(iov, 2));
        J(sendvl("F", "L", "f", iov, 2));
        errno = ENOENT;
        J(perr("opening"));
        errno = ENOENT;
        J(perr(""));
        errno = EACCES;
        J(perrl("CODE_FILE=a", NULL, "f", "m"));
        errno = EACCES;
        J(perrl(NULL, NULL, NULL, NULL));
        J(stream("id", 4, 1));

        int (*notify)(int, const char *) = (int (*)(int, const char *))sym("sd_notify");
        int (*pnotify)(pid_t, int, const char *) = (int (*)(pid_t, int, const char *))sym("sd_pid_notify");
        int (*barrier)(int, uint64_t) = (int (*)(int, uint64_t))sym("sd_notify_barrier");
        int (*listen_fds)(int) = (int (*)(int))sym("sd_listen_fds");
        int (*listen_names)(int, char ***) = (int (*)(int, char ***))sym("sd_listen_fds_with_names");
        int (*wd)(int, uint64_t *) = (int (*)(int, uint64_t *))sym("sd_watchdog_enabled");
        int (*booted)(void) = (int (*)(void))sym("sd_booted");
        int (*is_mq)(int, const char *) = (int (*)(int, const char *))sym("sd_is_mq");
        int (*is_fifo)(int, const char *) = (int (*)(int, const char *))sym("sd_is_fifo");
        int (*is_socket)(int, int, int, int) = (int (*)(int, int, int, int))sym("sd_is_socket");
        int (*is_inet)(int, int, int, int, uint16_t) =
                (int (*)(int, int, int, int, uint16_t))sym("sd_is_socket_inet");
        int (*is_unix)(int, int, int, const char *, size_t) =
                (int (*)(int, int, int, const char *, size_t))sym("sd_is_socket_unix");
        int (*is_sockaddr)(int, int, const struct sockaddr *, unsigned, int) =
                (int (*)(int, int, const struct sockaddr *, unsigned, int))sym("sd_is_socket_sockaddr");
        struct sockaddr in = { .sa_family = AF_INET };
        int inet_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        char pid[32], **names = NULL;
        uint64_t u = 0;

        J(booted());
        J(is_mq(0, NULL));
        J(is_fifo(-1, NULL));
        J(is_socket(log_fd, AF_UNIX, SOCK_DGRAM, -1));
        J(is_socket(log_fd, AF_UNIX, SOCK_STREAM, -1));
        J(is_socket(log_fd, AF_UNIX, -1, -1));
        J(is_socket(-1, -1, 0, -1));
        J(is_socket(log_fd, -1, 0, -1));
        J(is_inet(-1, AF_UNIX, 0, -1, 0));
        J(is_inet(log_fd, AF_UNIX, 0, -1, 0));
        J(is_inet(log_fd, 0, 0, -1, 0));
        J(is_unix(-1, -1, -1, NULL, 0));
        J(is_unix(log_fd, -1, -1, NULL, 0));
        J(is_unix(log_fd, 0, -1, "", 0));
        J(is_unix(log_fd, SOCK_DGRAM, 0, "/x", 0));
        J(is_sockaddr(-1, 0, NULL, 0, -1));
        J(is_sockaddr(log_fd, 0, NULL, 0, -1));
        J(is_sockaddr(log_fd, 0, &in, 1, -1));
        J(is_sockaddr(log_fd, 0, &in, sizeof(in), -1));
        J(is_sockaddr(inet_fd, 0, &in, sizeof(sa_family_t), -1));
        J(is_sockaddr(inet_fd, -1, &in, sizeof(in), -1));
        J(is_sockaddr(inet_fd, SOCK_DGRAM, &in, sizeof(in), 0));
        in.sa_family = AF_UNIX;
        J(is_sockaddr(-1, 0, &in, sizeof(in), -1));
        J(is_sockaddr(inet_fd, 0, &in, sizeof(in), -1));
        close(inet_fd);
        unsetenv("NOTIFY_SOCKET");
        J(notify(0, "READY=1"));
        J(barrier(0, 1000));
        setenv("NOTIFY_SOCKET", path, 1);
        J(notify(0, "READY=1"));
        J(pnotify(1, 0, "MAINPID=1"));
        J(notify(0, NULL));
        J(notify(1, "STATUS=bye"));
        printf("NOTIFY_SOCKET %s\n", getenv("NOTIFY_SOCKET") ? "kept" : "unset");
        setenv("NOTIFY_SOCKET", "relative", 1);
        J(notify(0, "READY=1"));
        setenv("NOTIFY_SOCKET", "/nonexistent-dir/x", 1);
        J(notify(0, "READY=1"));
        char longname[109];

        memset(longname, 'x', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        longname[0] = '/';
        setenv("NOTIFY_SOCKET", longname, 1);
        J(notify(0, "READY=1"));
        longname[0] = '@';
        setenv("NOTIFY_SOCKET", longname, 1);
        J(notify(0, "READY=1"));
        unsetenv("NOTIFY_SOCKET");

        snprintf(pid, sizeof(pid), "%d", (int)getpid());
        static const char *const listen_cases[][3] = {
                { NULL, NULL, NULL }, { "PID", "1", NULL }, { "PID", "0", "1" }, { "PID", "x", "1" },
                { "PID", "self", "0" }, { "PID", "self", "-1" }, { "PID", "self", "abc" },
                { "PID", "self", "2147483648" }, { "PID", "self", "4294967297" }, { "PID", "self", "0x0" },
                { "PID", " 1", "1" }, { "PID", "0x1", "1" }, { "PID", "4294967297", "1" }, { "PID", "-1", "1" },
                { "PID", "self", "1" },
        };
        for (size_t i = 0; i < sizeof(listen_cases) / sizeof(listen_cases[0]); i++) {
                unsetenv("LISTEN_PID");
                unsetenv("LISTEN_FDS");
                if (listen_cases[i][0]) {
                        setenv("LISTEN_PID", strcmp(listen_cases[i][1], "self") == 0 ? pid : listen_cases[i][1], 1);
                        if (listen_cases[i][2])
                                setenv("LISTEN_FDS", listen_cases[i][2], 1);
                }
                printf("listen PID=%s FDS=%s: ", listen_cases[i][1] ? listen_cases[i][1] : "-",
                       listen_cases[i][2] ? listen_cases[i][2] : "-");
                J(listen_fds(0));
        }
        setenv("LISTEN_PID", pid, 1);
        setenv("LISTEN_FDS", "1", 1);
        setenv("LISTEN_FDNAMES", "a:b", 1);
        J(listen_names(0, &names));
        setenv("LISTEN_FDNAMES", "web", 1);
        J(listen_names(0, &names));
        printf("names: %s\n", names && names[0] ? names[0] : "(none)");
        J(listen_fds(1));
        printf("LISTEN_PID %s\n", getenv("LISTEN_PID") ? "kept" : "unset");

        static const char *const wd_cases[][2] = {
                { NULL, NULL }, { "5000000", NULL }, { "5000000", "self" }, { "5000000", "1" },
                { "5000000", "0" }, { "0", NULL }, { "abc", NULL }, { "18446744073709551615", NULL },
                { " 5", NULL }, { "+5", NULL }, { "-5", NULL }, { "0x10", NULL }, { "010", NULL },
                { "08", NULL }, { "0b101", NULL }, { "18446744073709551616", NULL }, { "5 ", NULL },
                { "5", "4294967297" }, { "5", "0x1" }, { "5", "-1" },
        };
        for (size_t i = 0; i < sizeof(wd_cases) / sizeof(wd_cases[0]); i++) {
                unsetenv("WATCHDOG_USEC");
                unsetenv("WATCHDOG_PID");
                if (wd_cases[i][0])
                        setenv("WATCHDOG_USEC", wd_cases[i][0], 1);
                if (wd_cases[i][1])
                        setenv("WATCHDOG_PID", strcmp(wd_cases[i][1], "self") == 0 ? pid : wd_cases[i][1], 1);
                u = 0;
                printf("watchdog USEC=%s PID=%s: ", wd_cases[i][0] ? wd_cases[i][0] : "-",
                       wd_cases[i][1] ? wd_cases[i][1] : "-");
                int r = wd(0, &u);

                printf("%d %llu\n", r, (unsigned long long)u);
        }
}

static void put_record(const char *path, const char *content, size_t len, bool pad)
{
        FILE *f;

        unlink(path);
        if (!content)
                return;
        f = fopen(path, "w");
        if (!f) {
                perror(path);
                exit(2);
        }
        fwrite(content, 1, len, f);
        for (int i = 0; pad && i < POLKIT_PAD; i++)
                fputc('#', f);
        fclose(f);
}

/* One line for each case of polkit.h: its name, subject.active, and how
 * much the default allows. Writes the records in /run/systemd. */
static void polkit_table(void)
{
        const struct polkit_calls calls = {
                (int (*)(const char *, char **))sym("sd_session_get_seat"),
                (int (*)(const char *, uid_t *))sym("sd_session_get_uid"),
                (int (*)(uid_t, char **))sym("sd_uid_get_state"),
                (int (*)(const char *))sym("sd_session_is_active"),
        };

        for (size_t i = 0; i < sizeof(polkit_cases) / sizeof(polkit_cases[0]); i++) {
                const struct polkit_case *t = &polkit_cases[i];
                bool local, active;

                put_record("/run/systemd/sessions/pk", t->session, t->session_len, t->pad_session);
                put_record("/run/systemd/users/1000", t->user, t->user_len, t->pad_user);
                local = polkit_local(&calls, "pk");
                active = polkit_active(&calls, "pk");
                printf("%s %d %d\n", t->name, active, polkit_default(local, active));
        }
}

int main(int argc, char **argv)
{
        bool polkit = false;
        char **sessions = NULL, **seats = NULL, **machines = NULL;
        uid_t *uids = NULL;
        bool pids = false;
        int ns, nseat, nu, nm, a = 1;

        const char *jdir = NULL;

        if (argc > 1 && strcmp(argv[1], "-p") == 0) {
                pids = true;
                a++;
        } else if (argc > 2 && strcmp(argv[1], "-j") == 0) {
                jdir = argv[2];
                a += 2;
        }
        if (argc > 1 && strcmp(argv[1], "-k") == 0) {
                polkit = true;
                a++;
        }
        if (argc != a + 1) {
                fprintf(stderr, "usage: differential [-p | -j DIR | -k] LIBRARY\n");
                return 2;
        }
        lib = dlopen(argv[a], RTLD_NOW | RTLD_LOCAL);
        if (!lib) {
                fprintf(stderr, "%s\n", dlerror());
                return 2;
        }

        if (polkit) {
                polkit_table();
                return 0;
        }
        if (jdir) {
                journal_and_daemon(jdir);
                return 0;
        }

        ns = ((int (*)(char ***))sym("sd_get_sessions"))(&sessions);
        nseat = ((int (*)(char ***))sym("sd_get_seats"))(&seats);
        nu = ((int (*)(uid_t **))sym("sd_get_uids"))(&uids);
        nm = ((int (*)(char ***))sym("sd_get_machine_names"))(&machines);

        /* Printed sorted; the copies below are what gets asked about. */
        char **ps = NULL, **pseat = NULL, **pm = NULL;

        if (ns > 0) {
                ps = calloc((size_t)ns + 1, sizeof(char *));
                for (int i = 0; i < ns; i++)
                        ps[i] = strdup(sessions[i]);
        }
        if (nseat > 0) {
                pseat = calloc((size_t)nseat + 1, sizeof(char *));
                for (int i = 0; i < nseat; i++)
                        pseat[i] = strdup(seats[i]);
        }
        if (nm > 0) {
                pm = calloc((size_t)nm + 1, sizeof(char *));
                for (int i = 0; i < nm; i++)
                        pm[i] = strdup(machines[i]);
        }
        printf("sd_get_sessions = %d", ns);
        print_strv(ps, ns, true);
        printf("\nsd_get_seats = %d", nseat);
        print_strv(pseat, nseat, true);
        printf("\nsd_get_machine_names = %d", nm);
        print_strv(pm, nm, true);
        printf("\nsd_get_uids = %d\n", nu);

        for (int i = 0; i < ns; i++)
                ask_session(sessions[i]);
        static const char *const bad_sessions[] = { "c99999", "x-y", "../c1", "", NULL };

        for (size_t i = 0; bad_sessions[i]; i++)
                ask_session(bad_sessions[i]);
        ask_session(NULL);

        for (int i = 0; i < nseat; i++)
                ask_seat(seats[i]);
        static const char *const bad_seats[] = { "seat404", "a/b", "..", NULL };

        for (size_t i = 0; bad_seats[i]; i++)
                ask_seat(bad_seats[i]);
        ask_seat(NULL);

        /* Sorted so the order of the directory does not matter. */
        for (int i = 0; i + 1 < nu; i++)
                for (int j = i + 1; j < nu; j++)
                        if (uids[j] < uids[i]) {
                                uid_t t = uids[i];

                                uids[i] = uids[j];
                                uids[j] = t;
                        }
        for (int i = 0; i < nu; i++)
                ask_uid(uids[i], seats);
        ask_uid(0, seats);
        ask_uid(54321, seats);
        ask_uid((uid_t)-1, seats);

        for (int i = 0; i < nm; i++)
                ask_machine(machines[i]);
        ask_machine(".host");
        ask_machine("no-such-machine");
        ask_machine("bad name");

        if (pids) {
                DIR *d = opendir("/proc");
                struct dirent *de;

                while (d && (de = readdir(d))) {
                        char *end;
                        long p = strtol(de->d_name, &end, 10);

                        if (*end == '\0' && p > 0)
                                ask_pid((pid_t)p);
                }
                if (d)
                        closedir(d);
                ask_pid(0);
                ask_pid(-1);
        }
        return 0;
}
