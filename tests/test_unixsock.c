/* SPDX-License-Identifier: Apache-2.0 */

/*
 * src/unixsock.c against the running kernel: a file descriptor sent to a
 * socket it made does not arrive, and what is sent without one does. Then
 * src/varlink.c itself, with a daemon that attaches descriptors to its
 * replies: the calls succeed and no descriptor stays in this process.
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
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <security/pam_appl.h>
#include <security/pam_ext.h>

#include "unixsock.h"
#include "varlink.h"

#ifndef SO_PASSRIGHTS
#define SO_PASSRIGHTS 83
#endif

static int failures, checks, warnings;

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
        if (chdir("/") < 0 || rmdir(dir) < 0)
                die(dir);

        if (failures == 0)
                printf("ok: %d socket checks, descriptors %s (%s)\n", checks,
                       can ? "refused by the kernel" : "closed when read", u.release);
        else
                printf("%d of %d socket checks failed (%s)\n", failures, checks, u.release);
        return failures != 0;
}
