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
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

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
/* Where a pidfd's fdinfo is read: /proc/self/fdinfo, or a fixture. */
extern const char *sl_fdinfo_dir;
/* Called by the sd_pidfd_* calls between answering for the pid and
 * checking that the pidfd still refers to it, when set. */
extern void (*sl_pidfd_hook)(pid_t pid);
/* How long a notification to a vsock peer may take, in microseconds. */
extern uint64_t sl_vsock_timeout;
#else
#define sl_root ""
#define sl_fdinfo_dir "/proc/self/fdinfo"
#endif

/* "<sl_root><fmt...>" into buf; -ENAMETOOLONG when it does not fit. */
int sl_path(char *buf, size_t size, const char *fmt, ...)
        __attribute__((format(printf, 3, 4)));

/*
 * Reads the KEY=VALUE file at path and stores a malloc'd copy of each
 * requested key's value: pairs of (const char *key, char **value),
 * ended by NULL. A key the file does not set, or sets to nothing (KEY=
 * or KEY=""), leaves *value NULL. The syntax is the env-file one logind's
 * records use: comments, quotes, backslash escapes.
 * The file is refused as a whole, whatever was asked for: -EINVAL when it
 * is not UTF-8; -EBADMSG when it has a NUL in it, sets any key twice, or
 * has a control character outside quotes in any value, which no logind
 * writes; -EFBIG when it is larger than this library reads. To answer from
 * the fields that look sound would mix them with the error for the others.
 * 0, -ENOENT for a missing file, or another -errno; on error nothing
 * is stored.
 */
int sl_env_get(const char *path, ...);
/* Whether an answer of sl_env_get() is one of those three. */
bool sl_env_refused(int r);

/* Split on whitespace: a NULL-terminated array, an empty one when s has
 * no words in it. -ENOMEM. */
int sl_strv_split(const char *s, char ***ret, size_t *ret_n);
/* Drops later duplicates in place; the new length. */
size_t sl_strv_uniq(char **l);
void sl_strv_free(char **l);
/* Whether word is one of list's, split on whitespace. A list with a
 * backslash has none: libelogind takes the escapes out, so that one before
 * a blank joins two words, and no logind writes any. */
bool sl_word_in(const char *list, const char *word);

bool sl_session_id_valid(const char *id);
bool sl_filename_valid(const char *name);
bool sl_hostname_valid(const char *name);
bool sl_uid_valid(uid_t uid);

/* Strict, as systemd and libelogind are for a uid: digits only, no
 * leading zero, but for one that begins with a vertical tab or form feed,
 * which strtoull() reads as it does any number. -EINVAL, -ERANGE, -ENXIO for a number that is no uid's. */
int sl_parse_uid(const char *s, uid_t *ret);
/*
 * Every other number, as systemd's safe_atou64() and libelogind's read
 * one: leading whitespace, a sign, "0x", "0b", "0o" and a leading-zero
 * octal are accepted; -EINVAL, -ERANGE (also for a negative number).
 */
int sl_atou64_sd(const char *s, unsigned long long *ret);
/* A pid, as systemd's parse_pid (by sl_atou64_sd): -EINVAL, or -ERANGE
 * for 0 and beyond a pid_t. */
int sl_parse_pid(const char *s, pid_t *ret);
int sl_parse_boolean(const char *s);
int sl_safe_atou(const char *s, unsigned *ret);
int sl_safe_atoi(const char *s, int *ret);

/* /proc/<pid>/cgroup's unified ("0::") path for pid (0 = the caller),
 * malloc'd: "/" for the root. -ESRCH, -ENOMEDIUM without a unified
 * entry, -errno. */
int sl_pid_cgroup(pid_t pid, char **ret);

/* The first word after "key:" on a line of a /proc file such as
 * /proc/self/fdinfo/<fd>, malloc'd. -ENODATA without the line; -ENOENT
 * without the file, or -ENOSYS when /proc is not procfs; -errno. The
 * path is taken as given, not under sl_root. */
int sl_proc_field(const char *path, const char *key, char **ret);

/* The kernel's struct sockaddr_vm, whose header musl systems need not
 * have installed. */
struct sl_sockaddr_vm {
        sa_family_t family;
        uint16_t reserved;
        uint32_t port, cid;
        uint8_t flags, zero[3];
};

#define SL_CID_HYPERVISOR 0U
#define SL_CID_LOCAL      1U
#define SL_CID_HOST       2U
#define SL_VSOCK_ANY      UINT32_MAX /* any CID, any port */
/* SO_VM_SOCKETS_CONNECT_TIMEOUT, whose number goes by the size of the
 * struct timeval it takes, as in <linux/vm_sockets.h>. */
#define SL_VSOCK_CONNECT_TIMEOUT (sizeof(time_t) > sizeof(long) ? 8 : 6)

struct sl_notify_addr {
        union {
                struct sockaddr sa;
                struct sockaddr_un un;
                struct sl_sockaddr_vm vm;
        } u;
        socklen_t len;
        int type; /* the SOCK_* the address asks for, 0 when it does not */
};

/*
 * The address a NOTIFY_SOCKET names, opening nothing: "/path", "@name" for
 * an abstract socket, or vsock:CID:PORT, where vsock-stream, vsock-dgram
 * and vsock-seqpacket ask for that type. -EINVAL for anything else and for
 * a vsock address without a CID; -ERANGE for a CID or port beyond 32 bits;
 * -ENAMETOOLONG for a path that does not fit.
 */
int sl_notify_address(const char *s, struct sl_notify_addr *ret);

/* Sets *ret to a malloc'd copy of s; -ENOMEM. */
int sl_strdup_to(char **ret, const char *s);

#endif
