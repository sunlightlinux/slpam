/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Test only, loaded with LD_PRELOAD: the user's home directory is wherever
 * FAKE_HOME says. The area tests need a home they can put ~/Areas in, and
 * must not touch the real one of whoever runs them. With GETPW_TIMES=N the
 * user is found N times and then no more. And what the module
 * logs goes to the file SLPAM_SYSLOG names, if it names one. SLPAM_SOCKETS
 * names a file for the unix sockets it connects: a line for each connect(),
 * "refuses" if SO_PASSRIGHTS was turned off on the socket before it and
 * "accepts" if not, then the path, an abstract one with '@' for its NUL.
 * It is the call that is seen, so an older kernel's refusal does not matter.
 * SLPAM_OPENS names one for the files it opens with open(), and SLPAM_CALLS
 * one for its D-Bus calls: the method, and how many milliseconds libdbus is
 * to wait for the answer. With SLPAM_CONNECT_PAUSE=N a unix socket that has
 * connected is N milliseconds old when the module goes on: time for the
 * other end to close it. SLPAM_NO_PIDFD makes pidfd_open() unknown.
 * SLPAM_STOPPED=sent:METHOD or polled:METHOD is a login process that was
 * stopped for a minute and more in that D-Bus call, just after it was sent or
 * just after poll() said that there is something to read, while the reply
 * came. Over Varlink, interrupted:METHOD is one that was stopped while it
 * waited, and whose poll() a signal then ended; unsent:METHOD the same for a
 * call the socket had no room for. With SLPAM_THIEF=METHOD another thread, as it were, takes every
 * descriptor there is to have whenever that call waits.
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

int getpwnam_r(const char *name, struct passwd *pw, char *buf, size_t len, struct passwd **res)
{
        static int (*real)(const char *, struct passwd *, char *, size_t, struct passwd **);
        const char *home = getenv("FAKE_HOME"), *times = getenv("GETPW_TIMES");
        static int found;
        int r;

        if (real == NULL)
                real = dlsym(RTLD_NEXT, "getpwnam_r");
        r = real(name, pw, buf, len, res);
        if (r == 0 && *res != NULL && home != NULL)
                pw->pw_dir = (char *) home;
        if (r == 0 && *res != NULL && times != NULL && found++ >= atoi(times))
                *res = NULL;
        return r;
}

int open(const char *file, int flags, ...);
int open(const char *file, int flags, ...)
{
        static int (*real)(const char *, int, ...);
        const char *path = getenv("SLPAM_OPENS");
        FILE *f = path != NULL ? fopen(path, "ae") : NULL;
        unsigned mode;
        va_list ap;

        if (real == NULL)
                real = dlsym(RTLD_NEXT, "open");
        if (f != NULL) {
                fprintf(f, "%s\n", file);
                fclose(f);
        }
        /* Read whether or not there is one, as libc's own passes it on. */
        va_start(ap, flags);
        mode = va_arg(ap, unsigned);
        va_end(ap);
        return real(file, flags, mode);
}

static void append(const char *format, va_list ap)
{
        const char *path = getenv("SLPAM_SYSLOG");
        FILE *f = path != NULL ? fopen(path, "ae") : NULL;

        if (f == NULL)
                return;
        vfprintf(f, format, ap);
        fputc('\n', f);
        fclose(f);
}

void syslog(int priority, const char *format, ...)
{
        va_list ap;

        (void) priority;
        va_start(ap, format);
        append(format, ap);
        va_end(ap);
}

/* What a libpam built with _FORTIFY_SOURCE calls. */
void __syslog_chk(int priority, int flag, const char *format, ...);
void __syslog_chk(int priority, int flag, const char *format, ...)
{
        va_list ap;

        (void) priority;
        (void) flag;
        va_start(ap, format);
        append(format, ap);
        va_end(ap);
}

#define PASSRIGHTS 83   /* SO_PASSRIGHTS, which older libc headers lack */

static bool refuses[1024];

int socket(int domain, int type, int protocol)
{
        static int (*real)(int, int, int);
        int fd;

        if (real == NULL)
                real = dlsym(RTLD_NEXT, "socket");
        fd = real(domain, type, protocol);
        if (fd >= 0 && fd < 1024)
                refuses[fd] = false;
        return fd;
}

int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
        static int (*real)(int, int, int, const void *, socklen_t);

        if (real == NULL)
                real = dlsym(RTLD_NEXT, "setsockopt");
        if (fd >= 0 && fd < 1024 && level == SOL_SOCKET && name == PASSRIGHTS && len == sizeof(int))
                refuses[fd] = *(const int *) value == 0;
        return real(fd, level, name, value, len);
}

/*
 * With SLPAM_CLOCK=PATH and SLPAM_CLOCK_STOP=N, time stops for the process
 * when it first calls nanosleep(), as the module does between two looks
 * for a daemon that went away, and from then on passes only by what it
 * sleeps, at once. It sleeps first when PATH.gone exists. N milliseconds
 * later PATH.now is created, and it goes on when PATH.up exists. So what
 * the module does at which moment does not depend on how busy the
 * machine is.
 */
static struct {
        bool stopped, told;
        long long now, start;           /* nanoseconds */
        long long lost;                 /* what it did not see pass: SLPAM_STOPPED */
} its_clock;

/*
 * Looked up before main(): the address sanitizer reads the clock while it
 * starts, when a dlsym() would call its malloc(). It is told 0 then.
 */
static int (*real_clock_gettime)(clockid_t, struct timespec *);

__attribute__((constructor)) static void find_clock(void)
{
        real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
}

static int real_nanosleep(const struct timespec *t, struct timespec *left)
{
        return ((int (*)(const struct timespec *, struct timespec *)) dlsym(RTLD_NEXT, "nanosleep"))(t, left);
}

static void wait_for(const char *path, const char *suffix)
{
        const struct timespec nap = { .tv_nsec = 5 * 1000000L };
        char file[512];

        snprintf(file, sizeof(file), "%s%s", path, suffix);
        while (access(file, F_OK) < 0)
                (void) real_nanosleep(&nap, NULL);
}

int clock_gettime(clockid_t id, struct timespec *t)
{
        int r;

        if (real_clock_gettime == NULL) {
                t->tv_sec = 0;
                t->tv_nsec = 0;
                return 0;
        }
        if (id == CLOCK_MONOTONIC && its_clock.stopped) {
                t->tv_sec = (time_t) (its_clock.now / 1000000000);
                t->tv_nsec = (long) (its_clock.now % 1000000000);
                return 0;
        }
        r = real_clock_gettime(id, t);
        if (r == 0 && id == CLOCK_MONOTONIC)
                t->tv_sec += (time_t) (its_clock.lost / 1000000000);
        if (r == 0 && id == CLOCK_MONOTONIC)
                its_clock.now = t->tv_sec * 1000000000LL + t->tv_nsec;
        return r;
}

int nanosleep(const struct timespec *t, struct timespec *left)
{
        const char *path = getenv("SLPAM_CLOCK"), *stop = getenv("SLPAM_CLOCK_STOP");

        if (path == NULL || stop == NULL)
                return real_nanosleep(t, left);
        if (!its_clock.stopped) {
                wait_for(path, ".gone");
                its_clock.stopped = true;
                its_clock.start = its_clock.now;
        }
        its_clock.now += t->tv_sec * 1000000000LL + t->tv_nsec;
        if (!its_clock.told && its_clock.now - its_clock.start >= atoll(stop) * 1000000LL) {
                char file[512];

                its_clock.told = true;
                snprintf(file, sizeof(file), "%s.now", path);
                fclose(fopen(file, "we"));
                wait_for(path, ".up");
        }
        return 0;
}

/*
 * With SLPAM_SECURE, what a set-user-ID program would get: nothing. A real
 * one would not have this library preloaded.
 */
char *secure_getenv(const char *name)
{
        return getenv("SLPAM_SECURE") == NULL ? getenv(name) : NULL;
}

/* SLPAM_LIMITS names a file for the limits the module asks for: the resource, soft and hard. */
#ifdef __GLIBC__
int setrlimit(__rlimit_resource_t resource, const struct rlimit *l)
#else
int setrlimit(int resource, const struct rlimit *l)
#endif
{
        int (*real)(int, const struct rlimit *) = dlsym(RTLD_NEXT, __func__);
        const char *path = getenv("SLPAM_LIMITS");
        FILE *f = path != NULL ? fopen(path, "ae") : NULL;

        if (f != NULL) {
                fprintf(f, "%d %llu %llu\n", (int) resource, (unsigned long long) l->rlim_cur,
                        (unsigned long long) l->rlim_max);
                fclose(f);
        }
        return real((int) resource, l);
}

/* A kernel before 5.3, with SLPAM_NO_PIDFD. */
long syscall(long number, ...)
{
        long (*real)(long, ...) = dlsym(RTLD_NEXT, "syscall");
        long a[6];
        va_list ap;

        if (number == SYS_pidfd_open && getenv("SLPAM_NO_PIDFD") != NULL) {
                errno = ENOSYS;
                return -1;
        }
        va_start(ap, number);
        for (size_t i = 0; i < 6; i++)
                a[i] = va_arg(ap, long);
        va_end(ap);
        return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* libdbus comes with the module, out of the reach of RTLD_NEXT. */
static void *libdbus(const char *symbol)
{
        void *lib = dlopen("libdbus-1.so.3", RTLD_LAZY | RTLD_NOLOAD);
        void *address = dlsym(lib, symbol);

        dlclose(lib);
        return address;
}

/* One call of the module's, for the first of the two below: it may use the other. */
static int in_call;

static void log_call(void *message, int timeout_ms)
{
        const char *(*member)(void *) = libdbus("dbus_message_get_member");
        const char *path = getenv("SLPAM_CALLS");
        FILE *f = path != NULL && !in_call ? fopen(path, "ae") : NULL;

        if (f != NULL) {
                fprintf(f, "%s %d\n", member(message), timeout_ms);
                fclose(f);
        }
}

void *dbus_connection_send_with_reply_and_block(void *conn, void *message, int timeout_ms, void *error);
void *dbus_connection_send_with_reply_and_block(void *conn, void *message, int timeout_ms, void *error)
{
        void *(*real)(void *, void *, int, void *) = libdbus(__func__);
        void *reply;

        log_call(message, timeout_ms);
        in_call = 1;
        reply = real(conn, message, timeout_ms, error);
        in_call = 0;
        return reply;
}

/* The call that is waited for on a socket of its own, and what SLPAM_STOPPED and SLPAM_THIEF do to it. */
static struct {
        int sock;
        bool stops, thief;
        bool varlink, unsent;
        int taken[64];
        size_t n;
} waits = { .sock = -1 };

static int real_poll(struct pollfd *p, nfds_t n, int ms)
{
        return ((int (*)(struct pollfd *, nfds_t, int)) dlsym(RTLD_NEXT, "poll"))(p, n, ms);
}

/* The number at p in a message, in this machine's order, as libdbus on the same machine writes it. */
static size_t number_at(const char *p)
{
        uint32_t n;

        memcpy(&n, p, sizeof(n));
        return n;
}

/*
 * Until a method return or an error is there to be read, and then a minute
 * passes. What comes first may be a signal. Nothing is taken from the socket.
 */
static void stop_until_replied(int sock)
{
        const struct timespec nap = { .tv_nsec = 5 * 1000000L };
        char buf[4096];

        for (;;) {
                ssize_t n = recv(sock, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT);

                /* The type, and the lengths of the body and of the header's fields. */
                for (size_t at = 0; n > 0 && at + 16 <= (size_t) n;
                     at += 16 + ((number_at(buf + at + 12) + 7) & ~(size_t) 7) + number_at(buf + at + 4))
                        if (buf[at + 1] == 2 || buf[at + 1] == 3) {
                                its_clock.lost += 60 * 1000000000LL;
                                return;
                        }
                (void) real_nanosleep(&nap, NULL);
        }
}

/* The same for a Varlink reply, which ends with a NUL. */
static void stop_until_replied_varlink(int sock)
{
        const struct timespec nap = { .tv_nsec = 5 * 1000000L };
        char buf[4096];

        for (;;) {
                ssize_t n = recv(sock, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT);

                if (n > 0 && memchr(buf, '\0', (size_t) n) != NULL)
                        break;
                (void) real_nanosleep(&nap, NULL);
        }
        its_clock.lost += 60 * 1000000000LL;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
        ssize_t (*real)(int, const void *, size_t, int) = dlsym(RTLD_NEXT, "send");
        const char *stopped = getenv("SLPAM_STOPPED");
        const char *method = stopped != NULL ? strchr(stopped, ':') : NULL;
        static bool done;

        /* The method's name with its interface, which no D-Bus message has in it. */
        if (method == NULL || done || strncmp(method + 1, "io.systemd.", 11) != 0 ||
            memmem(buf, len, method + 1, strlen(method + 1)) == NULL)
                return real(fd, buf, len, flags);
        done = true;
        waits.sock = fd;
        waits.stops = waits.varlink = true;
        waits.unsent = strncmp(stopped, "unsent:", 7) == 0;
        if (!waits.unsent)
                return real(fd, buf, len, flags);
        errno = EAGAIN;
        return -1;
}

/* By another name: libc declares that poll() only writes to p, and gcc warns of reading it. */
int its_poll(struct pollfd *p, nfds_t n, int ms) __asm__("poll");
int its_poll(struct pollfd *p, nfds_t n, int ms)
{
        const bool ours = n == 1 && waits.sock >= 0 && p->fd == waits.sock;
        int r;

        /* Not when libdbus polls, just before it reads, with no time to wait. */
        while (ours && ms > 0 && waits.thief && waits.n < 64) {
                int fd = fcntl(waits.sock, F_DUPFD_CLOEXEC, 3);

                if (fd < 0)
                        break;
                waits.taken[waits.n++] = fd;
        }
        if (ours && waits.stops && waits.varlink) {
                waits.stops = waits.varlink = false;
                if (waits.unsent)
                        its_clock.lost += 60 * 1000000000LL;
                else
                        stop_until_replied_varlink(waits.sock);
                errno = EINTR;
                return -1;
        }
        r = real_poll(p, n, ms);
        if (ours && waits.stops && r > 0) {
                waits.stops = false;
                stop_until_replied(waits.sock);
        }
        return r;
}

unsigned int dbus_connection_send_with_reply(void *conn, void *message, void **pending, int timeout_ms);
unsigned int dbus_connection_send_with_reply(void *conn, void *message, void **pending, int timeout_ms)
{
        unsigned int (*real)(void *, void *, void **, int) = libdbus(__func__);
        unsigned int (*get_fd)(void *, int *) = libdbus("dbus_connection_get_unix_fd");
        const char *(*member)(void *) = libdbus("dbus_message_get_member");
        const char *stopped = getenv("SLPAM_STOPPED"), *thief = getenv("SLPAM_THIEF");
        const char *method = stopped != NULL ? strchr(stopped, ':') : NULL;
        unsigned int r;

        log_call(message, timeout_ms);
        r = real(conn, message, pending, timeout_ms);
        if (in_call || !r)
                return r;
        waits.sock = -1;
        waits.stops = method != NULL && strcmp(method + 1, member(message)) == 0;
        waits.thief = thief != NULL && strcmp(thief, member(message)) == 0;
        if (waits.stops || waits.thief)
                (void) get_fd(conn, &waits.sock);
        if (waits.stops && strncmp(stopped, "sent:", 5) == 0) {
                waits.stops = false;
                stop_until_replied(waits.sock);
        }
        return r;
}

/* The reply is here: the other thread lets go of what it took. */
void *dbus_pending_call_steal_reply(void *pending);
void *dbus_pending_call_steal_reply(void *pending)
{
        void *(*real)(void *) = libdbus(__func__);

        while (waits.n > 0)
                close(waits.taken[--waits.n]);
        waits.sock = -1;
        return real(pending);
}

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
        static int (*real)(int, const struct sockaddr *, socklen_t);
        const char *log = getenv("SLPAM_SOCKETS"), *pause_ms = getenv("SLPAM_CONNECT_PAUSE");
        const size_t base = offsetof(struct sockaddr_un, sun_path);
        int r;

        if (real == NULL)
                real = dlsym(RTLD_NEXT, "connect");
        if (log != NULL && fd >= 0 && fd < 1024 && sa->sa_family == AF_UNIX && len > base + 1) {
                const char *path = ((const struct sockaddr_un *) sa)->sun_path;
                bool abstract = path[0] == '\0';
                FILE *f = fopen(log, "ae");

                if (f != NULL) {
                        fprintf(f, "%s %s%.*s\n", refuses[fd] ? "refuses" : "accepts", abstract ? "@" : "",
                                (int) (len - base - abstract), path + abstract);
                        fclose(f);
                }
        }
        r = real(fd, sa, len);
        if (r == 0 && pause_ms != NULL && sa->sa_family == AF_UNIX)
                usleep((useconds_t) atoi(pause_ms) * 1000);
        return r;
}
