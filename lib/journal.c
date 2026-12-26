/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The sd-journal writer, as libelogind 252 does it: through syslog(3),
 * not journald's own protocol. On Sunlight slinit serves /dev/log, so
 * these messages reach the journal as they did with libelogind; speaking
 * journald's native protocol instead would send them to a socket nobody
 * listens on.
 *
 * What libelogind does, kept here because programs and the logs they
 * produce depend on it:
 *  - each message goes to syslog with facility LOG_DAEMON and the
 *    given priority, after trailing whitespace is stripped; an empty
 *    one is not sent;
 *  - only MESSAGE= and PRIORITY= of a structured entry are kept;
 *  - a message with a location is prefixed "file:line:func:", each the
 *    string the caller gave ("CODE_FILE=x.c" from the header's macros),
 *    or "n/a";
 *  - sd_journal_stream_fd() is not supported (-ENOSYS), and so neither
 *    is systemd's newer sd_journal_stream_fd_with_namespace().
 */

#define _GNU_SOURCE

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/uio.h>

#define SD_JOURNAL_SUPPRESS_LOCATION
#include <systemd/sd-journal.h>

#include "internal.h"

#ifndef LINE_MAX
#define LINE_MAX 2048
#endif
/* libelogind refuses a message this long rather than allocate for it. */
#define LONG_LINE_MAX (1024 * 1024)

#ifdef SLLOGIN_TESTING
void (*sl_syslog_hook)(int priority, const char *message);
static void emit(int priority, const char *message)
{
        if (sl_syslog_hook)
                sl_syslog_hook(priority, message);
        else
                syslog(priority, "%s", message);
}
#else
static void emit(int priority, const char *message)
{
        syslog(priority, "%s", message);
}
#endif

static void strip_trailing(char *s)
{
        size_t n = strlen(s);

        while (n > 0 && strchr(" \t\n\r", s[n - 1]))
                s[--n] = '\0';
}

static const char *na(const char *s)
{
        return s ? s : "n/a";
}

SL_PUBLIC int sd_journal_printv(int priority, const char *format, va_list ap)
{
        char *msg = NULL;
        int len;

        if (priority < 0 || priority > 7 || !format)
                return -EINVAL;
        len = vasprintf(&msg, format, ap);
        if (len < 0)
                return -ENOMEM;
        if (len >= LONG_LINE_MAX - 8) {
                free(msg);
                return -ENOBUFS;
        }
        strip_trailing(msg);
        if (*msg)
                emit(LOG_DAEMON | priority, msg);
        free(msg);
        return 0;
}

SL_PUBLIC int sd_journal_print(int priority, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = sd_journal_printv(priority, format, ap);
        va_end(ap);
        return r;
}

SL_PUBLIC int sd_journal_printv_with_location(int priority, const char *file, const char *line,
                                              const char *func, const char *format, va_list ap)
{
        /* libelogind formats into a fixed buffer, so a longer message
         * is cut there, and then prefixes the location. */
        char buf[8 + LINE_MAX];

        if (priority < 0 || priority > 7 || !format)
                return -EINVAL;
        vsnprintf(buf, sizeof(buf), format, ap);
        strip_trailing(buf);
        if (!*buf)
                return 0;
        return sd_journal_print(priority, "%s:%s:%s:%s", na(file), na(line), na(func), buf);
}

SL_PUBLIC int sd_journal_print_with_location(int priority, const char *file, const char *line,
                                             const char *func, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = sd_journal_printv_with_location(priority, file, line, func, format, ap);
        va_end(ap);
        return r;
}

/* The value of iov when it is "<key>...", NUL-terminated and malloc'd;
 * NULL when it is not, or on allocation failure (*oom set). */
static char *field_value(const struct iovec *iov, const char *key, bool *oom)
{
        size_t kl = strlen(key);
        char *v;

        if (iov->iov_len < kl || memcmp(iov->iov_base, key, kl) != 0)
                return NULL;
        v = strndup((const char *)iov->iov_base + kl, iov->iov_len - kl);
        if (!v)
                *oom = true;
        return v;
}

/* "PRIORITY=%i", as sscanf reads it; false when it does not parse. */
static bool parse_priority(const char *v, int *ret)
{
        return sscanf(v, "%i", ret) == 1;
}

SL_PUBLIC int sd_journal_sendv(const struct iovec *iov, int n)
{
        char *file = NULL, *func = NULL, *line = NULL, *message = NULL, *v;
        int priority = LOG_INFO, r = 0, saved = errno;
        bool oom = false;

        if (!iov || n <= 0)
                return -EINVAL;
        for (int i = 0; i < n; i++) {
                const char *b = iov[i].iov_base;
                const char *eq;

                if (!b || iov[i].iov_len <= 1) {
                        r = -EINVAL;
                        goto out;
                }
                eq = memchr(b, '=', iov[i].iov_len);
                if (!eq || eq == b) {
                        r = -EINVAL;
                        goto out;
                }
                if ((v = field_value(&iov[i], "PRIORITY=", &oom))) {
                        if (!parse_priority(v, &priority))
                                priority = LOG_NOTICE;
                        free(v);
                } else if ((v = field_value(&iov[i], "CODE_FILE=", &oom))) {
                        free(file);
                        file = v;
                } else if ((v = field_value(&iov[i], "CODE_FUNC=", &oom))) {
                        free(func);
                        func = v;
                } else if ((v = field_value(&iov[i], "CODE_LINE=", &oom))) {
                        free(line);
                        line = v;
                } else if ((v = field_value(&iov[i], "MESSAGE=", &oom))) {
                        free(message);
                        message = v;
                }
                if (oom) {
                        r = -ENOMEM;
                        goto out;
                }
        }
        if (message) {
                if (file || func || line)
                        r = sd_journal_print_with_location(priority, file, line, func, "%s", message);
                else
                        r = sd_journal_print(priority, "%s", message);
        }
out:
        free(file);
        free(func);
        free(line);
        free(message);
        errno = saved;
        return r;
}

SL_PUBLIC int sd_journal_sendv_with_location(const char *file, const char *line, const char *func,
                                             const struct iovec *iov, int n)
{
        char *message = NULL;
        int priority = LOG_INFO, r = 0;
        bool oom = false;

        if (!iov || n <= 0)
                return -EINVAL;
        /* The first MESSAGE= wins here; a PRIORITY= that parses before
         * it sets the priority. */
        for (int i = 0; i < n && !message && !oom; i++) {
                char *v;

                if (!iov[i].iov_base)
                        continue;
                if ((v = field_value(&iov[i], "PRIORITY=", &oom))) {
                        int p;

                        if (parse_priority(v, &p))
                                priority = p;
                        free(v);
                        continue;
                }
                message = field_value(&iov[i], "MESSAGE=", &oom);
        }
        if (oom) {
                free(message);
                return -ENOMEM;
        }
        if (message)
                r = sd_journal_print_with_location(priority, file, line, func, "%s", message);
        free(message);
        return r;
}

/*
 * Moves ap past the arguments format consumes, so that the next format
 * in sd_journal_send's list finds its own. A small printf parser of our
 * own rather than glibc's parse_printf_format(), which musl lacks.
 * Positional arguments ("%1$s") are refused: which of them a format uses
 * last cannot be told from the format alone.
 */
static int skip_args(const char *format, va_list *ap)
{
        for (const char *p = format; *p; p++) {
                enum { NONE, HH, H, L, LL, LD, J, Z, T } len = NONE;

                if (*p != '%')
                        continue;
                p++;
                if (*p == '%')
                        continue;
                while (*p && strchr("-+ #0'I", *p))
                        p++;
                if (*p == '*') {
                        (void)va_arg(*ap, int);
                        p++;
                } else
                        while (*p >= '0' && *p <= '9')
                                p++;
                if (*p == '$')
                        return -EINVAL;
                if (*p == '.') {
                        p++;
                        if (*p == '*') {
                                (void)va_arg(*ap, int);
                                p++;
                        } else
                                while (*p >= '0' && *p <= '9')
                                        p++;
                }
                switch (*p) {
                case 'h':
                        len = p[1] == 'h' ? (p++, HH) : H;
                        p++;
                        break;
                case 'l':
                        len = p[1] == 'l' ? (p++, LL) : L;
                        p++;
                        break;
                case 'q':
                        len = LL;
                        p++;
                        break;
                case 'L':
                        len = LD;
                        p++;
                        break;
                case 'j':
                        len = J;
                        p++;
                        break;
                case 'z':
                        len = Z;
                        p++;
                        break;
                case 't':
                        len = T;
                        p++;
                        break;
                }
                switch (*p) {
                case 'd': case 'i': case 'o': case 'u': case 'x': case 'X':
                        if (len == LL || len == LD)
                                (void)va_arg(*ap, long long);
                        else if (len == L)
                                (void)va_arg(*ap, long);
                        else if (len == J)
                                (void)va_arg(*ap, intmax_t);
                        else if (len == Z)
                                (void)va_arg(*ap, size_t);
                        else if (len == T)
                                (void)va_arg(*ap, ptrdiff_t);
                        else
                                (void)va_arg(*ap, int);
                        break;
                case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A':
                        if (len == LD)
                                (void)va_arg(*ap, long double);
                        else
                                (void)va_arg(*ap, double);
                        break;
                case 'c':
                case 'C':
                        (void)va_arg(*ap, int);
                        break;
                case 's': case 'S': case 'p': case 'n':
                        (void)va_arg(*ap, void *);
                        break;
                case 'm':
                        break;
                default:
                        return -EINVAL;
                }
        }
        return 0;
}

/* Formats each "FIELD=..." of a sd_journal_send() list, trailing
 * whitespace stripped. The count, or -errno. */
static int format_fields(const char *format, va_list ap_in, struct iovec **ret)
{
        struct iovec *iov = NULL;
        int n = 0, r = 0;
        va_list ap;

        /* A va_list parameter is a pointer in disguise on some ABIs;
         * skip_args needs the address of a real one. */
        va_copy(ap, ap_in);
        for (const char *f = format; f; f = va_arg(ap, const char *)) {
                struct iovec *ni;
                char *s = NULL;
                va_list aq;

                ni = realloc(iov, ((size_t)n + 1) * sizeof(*iov));
                if (!ni) {
                        r = -ENOMEM;
                        break;
                }
                iov = ni;
                va_copy(aq, ap);
                /* Each format comes from the caller's list, so none is a
                 * literal here; the header's sentinel attribute is all
                 * the checking sd_journal_send() gets, as in systemd. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
                int n_ = vasprintf(&s, f, aq);
#pragma GCC diagnostic pop
                va_end(aq);
                if (n_ < 0) {
                        r = -ENOMEM;
                        break;
                }
                strip_trailing(s);
                iov[n].iov_base = s;
                iov[n].iov_len = strlen(s);
                n++;
                r = skip_args(f, &ap);
                if (r < 0)
                        break;
        }
        va_end(ap);
        if (r < 0) {
                for (int i = 0; i < n; i++)
                        free(iov[i].iov_base);
                free(iov);
                return r;
        }
        *ret = iov;
        return n;
}

static void free_fields(struct iovec *iov, int n)
{
        for (int i = 0; i < n; i++)
                free(iov[i].iov_base);
        free(iov);
}

SL_PUBLIC int sd_journal_send(const char *format, ...)
{
        struct iovec *iov = NULL;
        va_list ap;
        int n, r;

        va_start(ap, format);
        n = format_fields(format, ap, &iov);
        va_end(ap);
        if (n < 0)
                return n;
        r = sd_journal_sendv(iov, n);
        free_fields(iov, n);
        return r;
}

SL_PUBLIC int sd_journal_send_with_location(const char *file, const char *line, const char *func,
                                            const char *format, ...)
{
        struct iovec *iov = NULL;
        va_list ap;
        int n, r;

        va_start(ap, format);
        n = format_fields(format, ap, &iov);
        va_end(ap);
        if (n < 0)
                return n;
        r = sd_journal_sendv_with_location(file, line, func, iov, n);
        free_fields(iov, n);
        return r;
}

SL_PUBLIC int sd_journal_perror(const char *message)
{
        const char *e = strerror(errno);

        if (message && *message)
                return sd_journal_print(LOG_ERR, "%s: %s", message, e);
        return sd_journal_print(LOG_ERR, "%s", e);
}

SL_PUBLIC int sd_journal_perror_with_location(const char *file, const char *line, const char *func,
                                              const char *message)
{
        const char *e = strerror(errno);

        if (message && *message)
                return sd_journal_print(LOG_ERR, "%s:%s:%s:%s: %s", na(file), na(line), na(func),
                                        message, e);
        return sd_journal_print(LOG_ERR, "%s:%s:%s:%s", na(file), na(line), na(func), e);
}

SL_PUBLIC int sd_journal_stream_fd(const char *identifier, int priority, int level_prefix)
{
        (void)identifier;
        (void)priority;
        (void)level_prefix;
        return -ENOSYS;
}

/* There are no journal namespaces either: the same answer for each one,
 * and for NULL, which is sd_journal_stream_fd() by definition. */
SL_PUBLIC int sd_journal_stream_fd_with_namespace(const char *name_space, const char *identifier,
                                                  int priority, int level_prefix)
{
        (void)name_space;
        return sd_journal_stream_fd(identifier, priority, level_prefix);
}
