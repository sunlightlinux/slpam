/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libslinit-login: what the library's files share.
 *
 * The library answers sd-login, sd-daemon and the sd-journal writer calls
 * for programs built against libelogind or libsystemd, from what
 * slinit-logind writes under /run/systemd and from /proc/<pid>/cgroup.
 * docs/LIBSLINIT-LOGIN.md says what it answers and where it differs.
 */
#ifndef SLLOGIN_INTERNAL_H
#define SLLOGIN_INTERNAL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define SL_PUBLIC __attribute__((visibility("default")))

/*
 * Every path the library reads starts with sl_root. It is "" in the
 * library that ships, a constant, so nothing at run time can point a
 * setuid program that links it (polkit's agent helper does) at files
 * of the caller's choosing. Only the test build makes it a variable.
 */
#ifdef SLLOGIN_TESTING
extern const char *sl_root;
/* Where journal.c's syslog(3) calls go instead, when set. */
extern void (*sl_syslog_hook)(int priority, const char *message);
#else
#define sl_root ""
#endif

/* "<sl_root><fmt...>" into buf; -ENAMETOOLONG when it does not fit. */
int sl_path(char *buf, size_t size, const char *fmt, ...)
        __attribute__((format(printf, 3, 4)));

/*
 * Reads the KEY=VALUE file at path and stores a malloc'd copy of each
 * requested key's value: pairs of (const char *key, char **value),
 * ended by NULL. A key the file does not set leaves *value NULL. The
 * syntax is the env-file one logind's records use: comments, quotes,
 * backslash escapes, the last assignment winning.
 * 0, -ENOENT for a missing file, or another -errno; on error nothing
 * is stored.
 */
int sl_env_get(const char *path, ...);

/* Split on whitespace: a NULL-terminated array, or NULL for no words
 * (*ret_n 0). -ENOMEM. */
int sl_strv_split(const char *s, char ***ret, size_t *ret_n);
/* Drops later duplicates in place; the new length. */
size_t sl_strv_uniq(char **l);
void sl_strv_free(char **l);
bool sl_word_in(const char *list, const char *word);

bool sl_session_id_valid(const char *id);
bool sl_filename_valid(const char *name);
bool sl_hostname_valid(const char *name);
bool sl_uid_valid(uid_t uid);

int sl_parse_uid(const char *s, uid_t *ret);
int sl_parse_boolean(const char *s);
int sl_safe_atou(const char *s, unsigned *ret);
int sl_safe_atou64(const char *s, unsigned long long *ret);

/* /proc/<pid>/cgroup's unified ("0::") path for pid (0 = the caller),
 * malloc'd: "/" for the root. -ESRCH, -ENOMEDIUM without a unified
 * entry, -errno. */
int sl_pid_cgroup(pid_t pid, char **ret);

/* Sets *ret to a malloc'd copy of s; -ENOMEM. */
int sl_strdup_to(char **ret, const char *s);

#endif
