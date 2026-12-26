/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sd-daemon, as libslinit-login provides it: the readiness and
 * socket-passing calls libelogind 252 exports, and three newer ones of
 * systemd's. slinit speaks the same NOTIFY_SOCKET and LISTEN_FDS
 * protocols, so these work under it.
 */
#ifndef SLINIT_SD_DAEMON_H
#define SLINIT_SD_DAEMON_H

#include <inttypes.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SD_LISTEN_FDS_START 3

#define SD_EMERG   "<0>"
#define SD_ALERT   "<1>"
#define SD_CRIT    "<2>"
#define SD_ERR     "<3>"
#define SD_WARNING "<4>"
#define SD_NOTICE  "<5>"
#define SD_INFO    "<6>"
#define SD_DEBUG   "<7>"

int sd_listen_fds(int unset_environment);
int sd_listen_fds_with_names(int unset_environment, char ***names);

int sd_is_fifo(int fd, const char *path);
int sd_is_special(int fd, const char *path);
int sd_is_socket(int fd, int family, int type, int listening);
int sd_is_socket_inet(int fd, int family, int type, int listening, uint16_t port);
int sd_is_socket_sockaddr(int fd, int type, const struct sockaddr *addr,
                          unsigned addr_len, int listening);
int sd_is_socket_unix(int fd, int type, int listening, const char *path, size_t length);
int sd_is_mq(int fd, const char *path);

int sd_notify(int unset_environment, const char *state);
int sd_notifyf(int unset_environment, const char *format, ...)
        __attribute__((format(printf, 2, 3)));
int sd_pid_notify(pid_t pid, int unset_environment, const char *state);
int sd_pid_notifyf(pid_t pid, int unset_environment, const char *format, ...)
        __attribute__((format(printf, 3, 4)));
int sd_pid_notify_with_fds(pid_t pid, int unset_environment, const char *state,
                           const int *fds, unsigned n_fds);
int sd_notify_barrier(int unset_environment, uint64_t timeout);

/* Newer than libelogind 252, as in systemd: the two calls above for a
 * pid, with a format and descriptors, and the number that names a pidfd's
 * process until the next boot (-EOPNOTSUPP before Linux 6.9, -EBADF for
 * one that is not a pidfd). */
int sd_pid_notifyf_with_fds(pid_t pid, int unset_environment, const int *fds, size_t n_fds,
                            const char *format, ...)
        __attribute__((format(printf, 5, 6)));
int sd_pid_notify_barrier(pid_t pid, int unset_environment, uint64_t timeout);
int sd_pidfd_get_inode_id(int pidfd, uint64_t *ret);

int sd_booted(void);
int sd_watchdog_enabled(int unset_environment, uint64_t *usec);

#ifdef __cplusplus
}
#endif

#endif
