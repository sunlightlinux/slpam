/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Test only, loaded with LD_PRELOAD: the user's home directory is wherever
 * FAKE_HOME says. The area tests need a home they can put ~/Areas in, and
 * must not touch the real one of whoever runs them. With GETPW_TIMES=N the
 * user is found N times and then no more. And what the module
 * logs goes to the file SLPAM_SYSLOG names, if it names one.
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>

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
