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
 * SLPAM_OPENS names one for the files it opens with open().
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/un.h>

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

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
        static int (*real)(int, const struct sockaddr *, socklen_t);
        const char *log = getenv("SLPAM_SOCKETS");
        const size_t base = offsetof(struct sockaddr_un, sun_path);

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
        return real(fd, sa, len);
}
