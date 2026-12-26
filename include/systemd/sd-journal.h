/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The writing half of sd-journal, as libslinit-login provides it. The
 * reading half (sd_journal_open and the rest) is not here: nothing on
 * Sunlight that linked libelogind used it.
 */
#ifndef SLINIT_SD_JOURNAL_H
#define SLINIT_SD_JOURNAL_H

#include <stdarg.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

int sd_journal_print(int priority, const char *format, ...)
        __attribute__((format(printf, 2, 3)));
int sd_journal_printv(int priority, const char *format, va_list ap)
        __attribute__((format(printf, 2, 0)));
int sd_journal_send(const char *format, ...) __attribute__((sentinel));
int sd_journal_sendv(const struct iovec *iov, int n);
int sd_journal_perror(const char *message);

int sd_journal_print_with_location(int priority, const char *file, const char *line,
                                   const char *func, const char *format, ...)
        __attribute__((format(printf, 5, 6)));
int sd_journal_printv_with_location(int priority, const char *file, const char *line,
                                    const char *func, const char *format, va_list ap)
        __attribute__((format(printf, 5, 0)));
int sd_journal_send_with_location(const char *file, const char *line, const char *func,
                                  const char *format, ...) __attribute__((sentinel));
int sd_journal_sendv_with_location(const char *file, const char *line, const char *func,
                                   const struct iovec *iov, int n);
int sd_journal_perror_with_location(const char *file, const char *line, const char *func,
                                    const char *message);

int sd_journal_stream_fd(const char *identifier, int priority, int level_prefix);
/* Newer than libelogind 252, as in systemd; -ENOSYS too. */
int sd_journal_stream_fd_with_namespace(const char *name_space, const char *identifier,
                                        int priority, int level_prefix);

/* As in systemd: a call names where it was made, unless the program asks
 * not to. A program built against this header therefore calls the
 * _with_location functions, as one built against libelogind's does. */
#ifndef SD_JOURNAL_SUPPRESS_LOCATION
#define _SD_JOURNAL_STR2(x) #x
#define _SD_JOURNAL_STR(x) _SD_JOURNAL_STR2(x)
#define _SD_JOURNAL_FILE "CODE_FILE=" __FILE__
#define _SD_JOURNAL_LINE "CODE_LINE=" _SD_JOURNAL_STR(__LINE__)
#define sd_journal_print(priority, ...) \
        sd_journal_print_with_location(priority, _SD_JOURNAL_FILE, _SD_JOURNAL_LINE, \
                                       __func__, __VA_ARGS__)
#define sd_journal_printv(priority, format, ap) \
        sd_journal_printv_with_location(priority, _SD_JOURNAL_FILE, _SD_JOURNAL_LINE, \
                                        __func__, format, ap)
#define sd_journal_send(...) \
        sd_journal_send_with_location(_SD_JOURNAL_FILE, _SD_JOURNAL_LINE, __func__, \
                                      __VA_ARGS__)
#define sd_journal_sendv(iovec, n) \
        sd_journal_sendv_with_location(_SD_JOURNAL_FILE, _SD_JOURNAL_LINE, __func__, iovec, n)
#define sd_journal_perror(message) \
        sd_journal_perror_with_location(_SD_JOURNAL_FILE, _SD_JOURNAL_LINE, __func__, message)
#endif

#ifdef __cplusplus
}
#endif

#endif
