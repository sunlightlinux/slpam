/* SPDX-License-Identifier: Apache-2.0 */

/*
 * src/unixsock.c against the running kernel: a file descriptor sent to a
 * socket it made does not arrive, and what is sent without one does. Then
 * src/varlink.c itself, with a daemon that attaches descriptors to its
 * replies: the calls succeed and no descriptor stays in this process. And
 * with daemons that misbehave: how long each is waited for, whom the client
 * talks to, and what it says the daemon may have done with the call.
 *
 * The refusal needs Linux 6.16 (SO_PASSRIGHTS). On an older kernel that
 * part says it is skipped and the rest runs, over the older behaviour: the
 * descriptors are queued, and closed when the reply is read.
 *
 * It is a program of its own, with no libdbus in it, so that it can be
 * linked with -static and run on a machine with another kernel
 * (docs/TESTING.md).
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <security/pam_appl.h>
#include <security/pam_ext.h>

#include "unixsock.h"
#include "varlink.h"
#include "varlinkmsg.h"

#ifndef SO_PASSRIGHTS
#define SO_PASSRIGHTS 83
#endif

static int failures, checks, warnings;
static bool expect_warnings;

#define EXPECT(cond, ...) do { \
        checks++; \
        if (!(cond)) { \
                printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                printf(__VA_ARGS__); \
                printf("\n"); \
                failures++; \
        } \
} while (0)

/* What varlink.c needs of the module and of libpam, without either. */
void pam_syslog(const pam_handle_t *handle, int priority, const char *format, ...)
{
        va_list ap;

        (void) handle;
        if (priority > LOG_WARNING)
                return;
        warnings++;
        if (expect_warnings)
                return;
        va_start(ap, format);
        printf("logged: ");
        vprintf(format, ap);
        printf("\n");
        va_end(ap);
}

/* No memory for the seat of a reply without one, when set. */
static bool no_seat;

char *strdup(const char *s)
{
        const size_t size = strlen(s) + 1;
        char *copy = no_seat && size == 1 ? NULL : malloc(size);

        return copy != NULL ? memcpy(copy, s, size) : NULL;
}

/*
 * The client's clock and poll(): a wait with nothing to end it is over at
 * once and the clock has moved on by all of it. So the deadlines can be
 * looked at to the millisecond, and 25 seconds take none.
 */
#define NOTHING_COMES_MS 200

static long long skipped_ms;
static bool no_peercred, no_pidfs;
static const char *boot_id_text;

int clock_gettime(clockid_t id, struct timespec *ts)
{
        int r = (int) syscall(SYS_clock_gettime, id, ts);

        ts->tv_sec += (time_t) (skipped_ms / 1000);
        ts->tv_nsec += (long) (skipped_ms % 1000) * 1000000;
        if (ts->tv_nsec >= 1000000000) {
                ts->tv_nsec -= 1000000000;
                ts->tv_sec++;
        }
        return r;
}

int poll(struct pollfd *fds, nfds_t n, int timeout)
{
        /* No end to it: a login that never comes back. */
        if (timeout < 0) {
                printf("FAIL %s:%d: poll() for ever\n", __FILE__, __LINE__);
                fflush(stdout);
                _exit(1);
        }

        const int real = timeout < NOTHING_COMES_MS ? timeout : NOTHING_COMES_MS;
        const struct timespec ts = { .tv_nsec = real * 1000000L };
        int r = ppoll(fds, n, &ts, NULL);

        if (r == 0)
                skipped_ms += timeout - real;
        return r;
}

int fstatfs(int fd, struct statfs *st)
{
        int r = (int) syscall(SYS_fstatfs, fd, st);

        if (no_pidfs && r == 0)
                st->f_type = 0x09041934;        /* anon_inodefs, where a pidfd was before */
        return r;
}

int open(const char *path, int flags, ...)
{
        va_list ap;
        mode_t mode;

        va_start(ap, flags);
        mode = (flags & O_CREAT) != 0 ? va_arg(ap, mode_t) : 0;
        va_end(ap);
        if (boot_id_text != NULL && strcmp(path, "/proc/sys/kernel/random/boot_id") == 0) {
                int fd = memfd_create("boot_id", MFD_CLOEXEC);

                if (fd < 0 || write(fd, boot_id_text, strlen(boot_id_text)) < 0 || lseek(fd, 0, SEEK_SET) < 0)
                        return -1;
                return fd;
        }
        return (int) syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

/* What poll() is in a build with _FORTIFY_SOURCE. */
int __poll_chk(struct pollfd *fds, nfds_t n, int timeout, size_t size);
int __poll_chk(struct pollfd *fds, nfds_t n, int timeout, size_t size)
{
        (void) size;
        return poll(fds, n, timeout);
}

int getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
        if (no_peercred && level == SOL_SOCKET && name == SO_PEERCRED) {
                errno = ENOPROTOOPT;
                return -1;
        }
        return (int) syscall(SYS_getsockopt, fd, level, name, value, len);
}

static long long now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void die(const char *what)
{
        printf("cannot set the test up: %s: %s\n", what, strerror(errno));
        exit(2);
}

/* Sends text with n copies of descriptor 0 attached. 0, or the errno. */
static int send_with_fds(int sock, const char *text, size_t len, unsigned n)
{
        union {
                struct cmsghdr align;
                char raw[CMSG_SPACE(sizeof(int) * 3)];
        } ctl;
        struct iovec iov = { .iov_base = (void *) text, .iov_len = len };
        struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.raw,
                             .msg_controllen = CMSG_SPACE(sizeof(int) * n) };
        const int fds[3] = { 0, 0, 0 };
        struct cmsghdr *c;

        memset(&ctl, 0, sizeof(ctl));
        c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * n);
        memcpy(CMSG_DATA(c), fds, sizeof(int) * n);
        return sendmsg(sock, &mh, MSG_NOSIGNAL) < 0 ? errno : 0;
}

/*
 * One byte, with room for a descriptor: what recvmsg() returned (-1 with
 * errno), and in *got how many descriptors came, closed again.
 */
static ssize_t receive(int sock, char *byte, int *got)
{
        union {
                struct cmsghdr align;
                char raw[CMSG_SPACE(sizeof(int))];
        } ctl;
        struct iovec iov = { .iov_base = byte, .iov_len = 1 };
        struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.raw,
                             .msg_controllen = sizeof(ctl.raw) };
        ssize_t n = recvmsg(sock, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);

        *got = 0;
        if (n < 0)
                return n;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c != NULL; c = CMSG_NXTHDR(&mh, c))
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                        int fd;

                        memcpy(&fd, CMSG_DATA(c), sizeof(fd));
                        close(fd);
                        ++*got;
                }
        return n;
}

/* Connects client to a listener of its own; the accepted end. */
static int peer_of(int client)
{
        /* Bound to no name: the kernel picks an abstract one. */
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        socklen_t len = sizeof(sa);
        int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), peer;

        if (l < 0 || bind(l, (struct sockaddr *) &sa, sizeof(sa.sun_family)) < 0 || listen(l, 1) < 0 ||
            getsockname(l, (struct sockaddr *) &sa, &len) < 0)
                die("listen");
        if (connect(client, (struct sockaddr *) &sa, len) < 0)
                die("connect");
        peer = accept4(l, NULL, NULL, SOCK_CLOEXEC);
        if (peer < 0)
                die("accept");
        close(l);
        return peer;
}

static bool kernel_can_refuse(void)
{
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), on = -1;
        socklen_t len = sizeof(on);
        bool can;

        if (fd < 0)
                die("socket");
        can = getsockopt(fd, SOL_SOCKET, SO_PASSRIGHTS, &on, &len) == 0;
        if (!can && errno != ENOPROTOOPT)
                die("getsockopt(SO_PASSRIGHTS)");
        if (can)
                EXPECT(on == 1, "a new socket has SO_PASSRIGHTS %d, not 1: is it that option?", on);
        close(fd);
        return can;
}

static void test_flags(void)
{
        int fd = slpam_unix_socket(0), nb = slpam_unix_socket(SOCK_NONBLOCK);

        EXPECT(fd >= 0 && nb >= 0, "no socket: %s", strerror(errno));
        EXPECT((fcntl(fd, F_GETFD) & FD_CLOEXEC) && (fcntl(nb, F_GETFD) & FD_CLOEXEC), "not close-on-exec");
        EXPECT(!(fcntl(fd, F_GETFL) & O_NONBLOCK), "non-blocking without being asked");
        EXPECT(fcntl(nb, F_GETFL) & O_NONBLOCK, "blocking, though asked not to be");
        close(fd);
        close(nb);
}

static void test_refusal(void)
{
        int plain = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), fd = slpam_unix_socket(0);
        int plain_peer = peer_of(plain), peer = peer_of(fd), got, e;
        char byte = 0;
        ssize_t n;

        /* An ordinary socket gets it: the sender does send one. */
        e = send_with_fds(plain_peer, "a", 1, 1);
        n = receive(plain, &byte, &got);
        EXPECT(e == 0 && n == 1 && got == 1, "an ordinary socket: send %s, %zd bytes, %d descriptors",
               strerror(e), n, got);

        e = send_with_fds(peer, "a", 1, 1);
        EXPECT(e == EPERM, "sending a descriptor to the module's socket: %s, not EPERM", strerror(e));
        errno = 0;
        n = receive(fd, &byte, &got);
        EXPECT(n < 0 && errno == EAGAIN && got == 0, "%zd bytes and %d descriptors arrived", n, got);

        /* The connection goes on. */
        EXPECT(send(peer, "b", 1, MSG_NOSIGNAL) == 1, "send: %s", strerror(errno));
        n = receive(fd, &byte, &got);
        EXPECT(n == 1 && byte == 'b' && got == 0, "without a descriptor: %zd bytes, %d descriptors", n, got);
        close(plain);
        close(plain_peer);
        close(fd);
        close(peer);
}

static int open_fds(void)
{
        DIR *d = opendir("/proc/self/fd");
        int n = 0;

        if (d == NULL)
                die("/proc/self/fd");
        while (readdir(d) != NULL)
                n++;
        closedir(d);
        return n;
}

/*
 * The daemon: takes one call, answers it with reply (its NUL included) and
 * three descriptors, and without them if the kernel refuses those. Exits
 * with the errno of the first try.
 */
static pid_t serve(const char *reply, size_t len)
{
        struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = SLPAM_VARLINK_LOGIN_ADDRESS };
        int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        pid_t pid;

        (void) unlink(SLPAM_VARLINK_LOGIN_ADDRESS);
        if (l < 0 || bind(l, (struct sockaddr *) &sa, sizeof(sa)) < 0 || listen(l, 1) < 0)
                die("listen on " SLPAM_VARLINK_LOGIN_ADDRESS);
        fflush(stdout);
        pid = fork();
        if (pid < 0)
                die("fork");
        if (pid == 0) {
                char buf[4096];
                ssize_t n;
                int c, e;

                alarm(20);
                c = accept(l, NULL, NULL);
                do
                        n = read(c, buf, sizeof(buf));
                while (n > 0 && buf[n - 1] != '\0');
                e = send_with_fds(c, reply, len, 3);
                if (e == EPERM && send(c, reply, len, MSG_NOSIGNAL) != (ssize_t) len)
                        e = EIO;
                _exit(e);
        }
        close(l);
        return pid;
}

static void check_daemon(pid_t pid, int want, const char *call)
{
        int st;

        if (waitpid(pid, &st, 0) != pid)
                die("waitpid");
        EXPECT(WIFEXITED(st), "the daemon was killed by signal %d", WTERMSIG(st));
        if (WIFEXITED(st))
                EXPECT(WEXITSTATUS(st) == want, "%s: attaching descriptors to the reply: %s, not %s", call,
                       strerror(WEXITSTATUS(st)), strerror(want));
}

static void test_varlink(bool refuses)
{
        static const char created[] = "{\"parameters\":{\"Id\":\"c9\",\"RuntimePath\":\"/run/user/0\",\"UID\":0}}";
        static const char released[] = "{}";
        const int want = refuses ? EPERM : 0;
        struct slpam_context c = { .service = "svc", .type = "tty", .session_class = "user", .tty = "tty3" };
        struct slpam_varlink_lost lost = { 0 };
        struct slpam_session s;
        int before = open_fds(), r;
        pid_t pid;

        memset(&s, 0, sizeof(s));
        s.fifo_fd = -1;
        pid = serve(created, sizeof(created));
        r = slpam_varlink_create_session(NULL, false, &c, 0, NULL, &lost, &s);
        EXPECT(r == SLPAM_CREATE_OK && s.id != NULL && strcmp(s.id, "c9") == 0, "CreateSession: %d, id %s", r,
               s.id != NULL ? s.id : "none");
        check_daemon(pid, want, "CreateSession");
        EXPECT(open_fds() == before, "CreateSession: %d descriptors open, %d before", open_fds(), before);
        free(s.id);
        free(s.runtime);
        free(s.seat);

        pid = serve(released, sizeof(released));
        r = slpam_varlink_release_session(NULL, false, "c9");
        EXPECT(r == PAM_SUCCESS, "ReleaseSession: %d", r);
        check_daemon(pid, want, "ReleaseSession");
        EXPECT(open_fds() == before, "ReleaseSession: %d descriptors open, %d before", open_fds(), before);

        EXPECT(warnings == 0, "%d warnings logged", warnings);

        /* A session made for a login that cannot use it: the caller gets its id, to release it. */
        no_seat = true;
        pid = serve(created, sizeof(created));
        r = slpam_varlink_create_session(NULL, false, &c, 0, NULL, &lost, &s);
        no_seat = false;
        EXPECT(r == SLPAM_CREATE_FAILED, "CreateSession without memory: %d", r);
        EXPECT(s.id != NULL && strcmp(s.id, "c9") == 0, "CreateSession without memory: id %s",
               s.id != NULL ? s.id : "none");
        EXPECT(s.runtime == NULL && s.seat == NULL, "CreateSession without memory: more than the id is left");
        check_daemon(pid, want, "CreateSession without memory");
        free(s.id);
        (void) unlink(SLPAM_VARLINK_LOGIN_ADDRESS);
}

/* What the daemon does with one connection. */
enum action {
        END,            /* no more connections are taken */
        ANSWER,         /* reads the call, then sends text and its NUL */
        FILL,           /* reads the call, then sends as much as is refused, and no NUL */
        HOLD,           /* leaves the call unread and the connection open */
        DROP,           /* closes it with the call unread */
        DROP_AFTER,     /* the same, having sent text first, without a NUL */
        HANG_UP,        /* reads the call and closes the connection */
        SILENT,         /* reads the call and does nothing */
};

struct step {
        enum action what;
        const char *text;
};

/* Shared with the daemon: how many calls it read to the end. */
static volatile int *calls_read;
/* And the start of the last one. */
static char *call_text;
#define CALL_TEXT_MAX 4096

static void read_call(int c)
{
        char buf[4096];
        ssize_t n;
        size_t kept = 0;

        do {
                n = read(c, buf, sizeof(buf));
                for (ssize_t i = 0; i < n && kept < CALL_TEXT_MAX - 1; i++)
                        call_text[kept++] = buf[i];
        } while (n > 0 && buf[n - 1] != '\0');
        call_text[kept] = '\0';
        if (n > 0)
                ++*calls_read;
}

static void do_step(int c, const struct step *s)
{
        struct pollfd p = { .fd = c, .events = POLLIN };
        char *fill;

        switch (s->what) {
        case ANSWER:
                read_call(c);
                (void) !write(c, s->text, strlen(s->text) + 1);
                break;
        case FILL:
                read_call(c);
                fill = malloc(SLPAM_VARLINK_MAX_REPLY + 1);
                if (fill == NULL)
                        _exit(3);
                memset(fill, ' ', SLPAM_VARLINK_MAX_REPLY + 1);
                (void) !write(c, fill, SLPAM_VARLINK_MAX_REPLY + 1);
                pause();
                break;
        case SILENT:
                read_call(c);
                pause();
                break;
        case HANG_UP:
                read_call(c);
                break;
        case HOLD:
                pause();
                break;
        case DROP_AFTER:
                (void) !write(c, s->text, strlen(s->text));
                /* fall through */
        case DROP:
                /* The call, or as much of it as fits, is there, and stays there. */
                (void) ppoll(&p, 1, NULL, NULL);
                break;
        case END:
                break;
        }
}

/* A daemon run by uid that takes a connection for each step. */
static pid_t misbehave(const struct step *steps, uid_t uid)
{
        struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = SLPAM_VARLINK_LOGIN_ADDRESS };
        int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        pid_t pid;

        (void) unlink(SLPAM_VARLINK_LOGIN_ADDRESS);
        if (l < 0 || bind(l, (struct sockaddr *) &sa, sizeof(sa)) < 0 ||
            chmod(SLPAM_VARLINK_LOGIN_ADDRESS, 0777) < 0)
                die("bind to " SLPAM_VARLINK_LOGIN_ADDRESS);
        /* SO_PEERCRED names whoever called listen(). */
        if ((uid != geteuid() && seteuid(uid) < 0) || listen(l, 4) < 0 ||
            (geteuid() != getuid() && seteuid(getuid()) < 0))
                die("listen as another user");
        *calls_read = 0;
        fflush(stdout);
        pid = fork();
        if (pid < 0)
                die("fork");
        if (pid == 0) {
                alarm(30);
                for (const struct step *s = steps; s->what != END; s++) {
                        int c = accept(l, NULL, NULL);

                        if (c < 0)
                                _exit(3);
                        do_step(c, s);
                        close(c);
                }
                _exit(0);
        }
        close(l);
        return pid;
}

static void stop(pid_t pid)
{
        (void) kill(pid, SIGKILL);
        if (waitpid(pid, NULL, 0) != pid)
                die("waitpid");
}

#define CREATED "{\"parameters\":{\"Id\":\"c9\",\"RuntimePath\":\"/run/user/0\",\"UID\":0}}"
#define REFUSED(error, parameter) "{\"error\":\"" error "\",\"parameters\":{\"parameter\":\"" parameter "\"}}"

/*
 * CreateSession, made as the first call or, with left, as one made again
 * with that much of the first one's time to go.
 */
static void test_create_outcomes(void)
{
        static const struct {
                const char *name;
                struct step steps[4];
                bool big;               /* a call that does not fit in the socket's buffer */
                int left;
                int want;
                int read;               /* the calls the daemon read */
                int waits;              /* milliseconds */
        } cases[] = {
                { "answered", { { ANSWER, CREATED } }, false, 0, SLPAM_CREATE_OK, 1, 0 },
                { "a big call", { { ANSWER, CREATED } }, true, 0, SLPAM_CREATE_OK, 1, 0 },
                /* The daemon has the call: it may have made a session. */
                { "no answer", { { SILENT, NULL } }, false, 0, SLPAM_CREATE_FAILED, 1, SLPAM_CALL_TIMEOUT_MS },
                { "no end of the answer", { { FILL, NULL } }, false, 0, SLPAM_CREATE_FAILED, 1, 0 },
                { "hung up", { { HANG_UP, NULL } }, false, 0, SLPAM_CREATE_FAILED, 1, 0 },
                { "dropped after a byte of an answer", { { DROP_AFTER, " " } }, false, 0, SLPAM_CREATE_FAILED, 0, 0 },
                /* It has not all of it, or never looked at it. */
                { "a big call not taken", { { HOLD, NULL } }, true, 0, SLPAM_CREATE_NO_VARLINK, 0,
                  SLPAM_CONNECT_TIMEOUT_MS },
                { "dropped", { { DROP, NULL } }, false, 0, SLPAM_CREATE_UNREAD, 0, 0 },
                { "a big call dropped", { { DROP, NULL } }, true, 0, SLPAM_CREATE_UNREAD, 0, 0 },
                /* Made again: what is left of the first one's time, and no less than the least. */
                { "again", { { ANSWER, CREATED } }, false, 6000, SLPAM_CREATE_OK, 1, 0 },
                { "again, no answer", { { SILENT, NULL } }, false, 6000, SLPAM_CREATE_FAILED, 1, 6000 },
                { "again, a big call not taken", { { HOLD, NULL } }, true, 6000, SLPAM_CREATE_NO_VARLINK, 0, 6000 },
                { "again, dropped", { { DROP, NULL } }, false, 6000, SLPAM_CREATE_UNREAD, 0, 0 },
                { "again, too late", { { ANSWER, CREATED } }, false, SLPAM_REPEAT_MIN_MS - 1, SLPAM_CREATE_NO_VARLINK,
                  0, 0 },
                /* Refusals: only these two are answered with another call, each for its own parameter. */
                { "class, then devices",
                  { { ANSWER, REFUSED(SLPAM_VARLINK_INVALID_PARAMETER, "Class") },
                    { ANSWER, REFUSED(SLPAM_VARLINK_INVALID_PARAMETER, "ExtraDeviceAccess") },
                    { ANSWER, CREATED } }, false, 0, SLPAM_CREATE_OK, 3, 0 },
                { "another parameter",
                  { { ANSWER, REFUSED(SLPAM_VARLINK_INVALID_PARAMETER, "Service") }, { ANSWER, CREATED } },
                  false, 0, SLPAM_CREATE_FAILED, 1, 0 },
                { "another error, the class named",
                  { { ANSWER, REFUSED("org.varlink.service.PermissionDenied", "Class") }, { ANSWER, CREATED } },
                  false, 0, SLPAM_CREATE_FAILED, 1, 0 },
                { "another error, the devices named",
                  { { ANSWER, REFUSED("org.varlink.service.PermissionDenied", "ExtraDeviceAccess") },
                    { ANSWER, CREATED } }, false, 0, SLPAM_CREATE_FAILED, 1, 0 },
                { "no such method", { { ANSWER, REFUSED(SLPAM_VARLINK_METHOD_NOT_FOUND, "") } }, false, 0,
                  SLPAM_CREATE_NO_VARLINK, 1, 0 },
                { "no such interface", { { ANSWER, REFUSED(SLPAM_VARLINK_INTERFACE_NOT_FOUND, "") } }, false, 0,
                  SLPAM_CREATE_NO_VARLINK, 1, 0 },
        };
        const size_t big = 1 << 20;
        char *devices = malloc(big + 1);

        if (devices == NULL)
                die("malloc");
        memset(devices, 'd', big);
        devices[big] = '\0';
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                struct slpam_context c = { .service = "svc", .type = "tty", .session_class = "user-early" };
                struct slpam_varlink_lost lost = { 0 };
                struct slpam_session s;
                const char *name = cases[i].name;
                int before = open_fds(), r;
                pid_t pid = misbehave(cases[i].steps, geteuid());
                long long started = now_ms(), waited, first;

                if (cases[i].left > 0)
                        lost.deadline = started + cases[i].left;
                first = lost.deadline;
                r = slpam_varlink_create_session(NULL, false, &c, 0, cases[i].big ? devices : "video", &lost, &s);
                waited = now_ms() - started;
                EXPECT(r == cases[i].want, "%s: %d, not %d", name, r, cases[i].want);
                EXPECT(*calls_read == cases[i].read, "%s: the daemon read %d calls, not %d", name, *calls_read,
                       cases[i].read);
                /* Never sooner: the daemon may be about to answer. */
                EXPECT(waited >= cases[i].waits && waited < cases[i].waits + 900, "%s: waited %lld ms, not %d", name,
                       waited, cases[i].waits);
                if (r == SLPAM_CREATE_UNREAD) {
                        EXPECT(lost.server == getpid(), "%s: the listener was %d, not %d", name, (int) lost.server,
                               (int) getpid());
                        if (first != 0)
                                EXPECT(lost.deadline == first, "%s: the deadline moved by %lld ms", name,
                                       lost.deadline - first);
                        else
                                EXPECT(lost.deadline >= started + SLPAM_CALL_TIMEOUT_MS &&
                                       lost.deadline <= started + waited + SLPAM_CALL_TIMEOUT_MS,
                                       "%s: a deadline %lld ms away", name, lost.deadline - started);
                }
                if (r == SLPAM_CREATE_OK) {
                        free(s.id);
                        free(s.runtime);
                        free(s.seat);
                }
                stop(pid);
                EXPECT(open_fds() == before, "%s: %d descriptors open, %d before", name, open_fds(), before);
        }
        free(devices);
}

/* The leader by its pidfd's inode only where that is a name, and with the boot it is one of. */
static void test_leader(void)
{
        static const struct step created[] = { { ANSWER, CREATED }, { END, NULL } };
        static const struct {
                const char *name, *boot_id;
                bool no_pidfs;
        } cases[] = {
                { "no pidfs", NULL, true },
                { "no boot id", "", false },
                { "a boot id that is not one", "0123abcd-89ab-cdef-0123-456789abcdeX\n", false },
        };
        struct slpam_context c = { .service = "svc", .type = "tty", .session_class = "user" };
        struct slpam_session s;
        struct statfs st;
        int pidfd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        const bool pidfs = pidfd >= 0 && fstatfs(pidfd, &st) == 0 && st.f_type == 0x50494446;

        if (pidfd >= 0)
                close(pidfd);
        for (size_t i = 0; i <= sizeof(cases) / sizeof(cases[0]); i++) {
                const bool plain = i == sizeof(cases) / sizeof(cases[0]);
                const char *name = plain ? "leader" : cases[i].name;
                struct slpam_varlink_lost lost = { 0 };
                pid_t pid = misbehave(created, geteuid());
                int r;

                no_pidfs = !plain && cases[i].no_pidfs;
                boot_id_text = plain ? NULL : cases[i].boot_id;
                r = slpam_varlink_create_session(NULL, false, &c, 0, NULL, &lost, &s);
                no_pidfs = false;
                boot_id_text = NULL;
                stop(pid);
                EXPECT(r == SLPAM_CREATE_OK, "%s: %d", name, r);
                if (r != SLPAM_CREATE_OK)
                        continue;
                free(s.id);
                free(s.runtime);
                free(s.seat);
                EXPECT(strstr(call_text, "\"PID\":{\"pid\":") != NULL, "%s: no pid in %s", name, call_text);
                EXPECT((strstr(call_text, "pidfdId") != NULL) == (plain && pidfs) &&
                       (strstr(call_text, "bootId") != NULL) == (plain && pidfs), "%s: %s", name, call_text);
        }
}

static void test_release_outcomes(void)
{
        static const struct {
                const char *name;
                struct step steps[2];
                int want;
        } cases[] = {
                { "released", { { ANSWER, "{}" } }, PAM_SUCCESS },
                { "refused", { { ANSWER, "{\"error\":\"io.systemd.Login.NoSuchSession\"}" } }, PAM_SESSION_ERR },
                /* It may have been released: not once more over D-Bus. */
                { "no answer", { { SILENT, NULL } }, PAM_SESSION_ERR },
                { "hung up", { { HANG_UP, NULL } }, PAM_SESSION_ERR },
                { "dropped", { { DROP, NULL } }, SLPAM_RELEASE_NO_VARLINK },
                { "no such method", { { ANSWER, REFUSED(SLPAM_VARLINK_METHOD_NOT_FOUND, "") } }, SLPAM_RELEASE_NO_VARLINK },
        };

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                pid_t pid = misbehave(cases[i].steps, geteuid());
                int r = slpam_varlink_release_session(NULL, false, "c9");

                EXPECT(r == cases[i].want, "release, %s: %d, not %d", cases[i].name, r, cases[i].want);
                stop(pid);
        }
}

/* Who may listen: root, and the user this process is; nobody whose name cannot be told. */
static void test_peers(void)
{
        static const struct step answer[] = { { ANSWER, "{}" }, { END, NULL } };
        static const struct {
                const char *name;
                uid_t listens, asks;
                bool untold;
                int want;
        } cases[] = {
                { "root asks root", 0, 0, false, PAM_SUCCESS },
                { "a user asks root", 0, 65534, false, PAM_SUCCESS },
                { "a user asks their own", 65534, 65534, false, PAM_SUCCESS },
                { "root asks a user", 65534, 0, false, SLPAM_RELEASE_NO_VARLINK },
                { "a user asks another", 65533, 65534, false, SLPAM_RELEASE_NO_VARLINK },
                { "root asks nobody knows whom", 0, 0, true, SLPAM_RELEASE_NO_VARLINK },
        };

        if (getuid() != 0) {
                printf("who listens: skipped: needs root\n");
                return;
        }
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                int before = open_fds(), r;
                pid_t pid = misbehave(answer, cases[i].listens);

                if (cases[i].asks != 0 && seteuid(cases[i].asks) < 0)
                        die("seteuid");
                no_peercred = cases[i].untold;
                r = slpam_varlink_release_session(NULL, false, "c9");
                no_peercred = false;
                if (cases[i].asks != 0 && seteuid(0) < 0)
                        die("seteuid(0)");
                /* Changing the user takes this away, and LeakSanitizer needs it. */
                (void) prctl(PR_SET_DUMPABLE, 1);
                EXPECT(r == cases[i].want, "%s: %d, not %d", cases[i].name, r, cases[i].want);
                EXPECT(*calls_read == (cases[i].want == PAM_SUCCESS), "%s: the daemon read %d calls", cases[i].name,
                       *calls_read);
                stop(pid);
                EXPECT(open_fds() == before, "%s: %d descriptors open, %d before", cases[i].name, open_fds(), before);
        }
}

int main(void)
{
        const char *tmp = getenv("TMPDIR");
        char dir[256];
        struct utsname u;
        bool can;

        /* SLPAM_VARLINK_LOGIN_ADDRESS is a relative path in this build. */
        snprintf(dir, sizeof(dir), "%s/slpam-unixsock-XXXXXX", tmp != NULL ? tmp : "/tmp");
        if (mkdtemp(dir) == NULL || chdir(dir) < 0)
                die(dir);
        uname(&u);
        can = kernel_can_refuse();
        test_flags();
        if (can)
                test_refusal();
        else
                printf("refusing descriptors: skipped: kernel has no SO_PASSRIGHTS (%s)\n", u.release);
        test_varlink(can);
        /* For the cases that ask as another user. */
        calls_read = mmap(NULL, sizeof(int) + CALL_TEXT_MAX, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (calls_read == MAP_FAILED || chmod(".", 0711) < 0)
                die(dir);
        call_text = (char *) (calls_read + 1);
        expect_warnings = true;
        test_create_outcomes();
        test_leader();
        test_release_outcomes();
        test_peers();
        (void) unlink(SLPAM_VARLINK_LOGIN_ADDRESS);
        if (chdir("/") < 0 || rmdir(dir) < 0)
                die(dir);

        if (failures == 0)
                printf("ok: %d socket checks, descriptors %s (%s)\n", checks,
                       can ? "refused by the kernel" : "closed when read", u.release);
        else
                printf("%d of %d socket checks failed (%s)\n", failures, checks, u.release);
        return failures != 0;
}
