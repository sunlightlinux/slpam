/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sd-daemon: the protocols between a service and the init that started
 * it. slinit speaks them (NOTIFY_SOCKET for readiness, LISTEN_FDS for
 * passed sockets, WATCHDOG_USEC), so a program that calls these under
 * slinit gets what it would under systemd.
 *
 * The environment is read with secure_getenv: this library is linked
 * into setuid programs, and a NOTIFY_SOCKET the invoking user set is not
 * one such a program should write to.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>

#include <systemd/sd-daemon.h>

#include "internal.h"

static void unset_listen_env(void)
{
        unsetenv("LISTEN_PID");
        unsetenv("LISTEN_PIDFDID");
        unsetenv("LISTEN_FDS");
        unsetenv("LISTEN_FDNAMES");
}

/* A pid in the environment: -ERANGE for 0 or one too large, as
 * sd-daemon's parse_pid() answers. */
static int env_pid(const char *s, pid_t *ret)
{
        unsigned long long v;
        int r = sl_safe_atou64(s, &v);

        if (r < 0)
                return r;
        if (v == 0 || v > INT_MAX)
                return -ERANGE;
        *ret = (pid_t)v;
        return 0;
}

#ifndef PID_FS_MAGIC
#define PID_FS_MAGIC 0x50494446
#endif

/*
 * The number a pidfd's process has on pidfs (Linux 6.9), which unlike its
 * pid no other process gets until the next boot. -EBADF for a descriptor
 * that is not on pidfs, -EOPNOTSUPP where ino_t is too small for it.
 */
static int pidfd_id(int fd, uint64_t *ret)
{
        struct statfs sfs;
        struct stat st;

        if (sizeof(long) < 8 || sizeof(ino_t) < 8)
                return -EOPNOTSUPP;
        if (fstatfs(fd, &sfs) < 0)
                return -errno;
        if (sfs.f_type != PID_FS_MAGIC)
                return -EBADF;
        if (fstat(fd, &st) < 0)
                return -errno;
        if (ret)
                *ret = st.st_ino;
        return 0;
}

/* This process's; -EOPNOTSUPP when the kernel's pidfds have none. */
static int own_pidfd_id(uint64_t *ret)
{
        int fd, r;

        fd = (int)syscall(SYS_pidfd_open, getpid(), 0);
        if (fd < 0)
                return errno == ENOSYS ? -EOPNOTSUPP : -errno;
        r = pidfd_id(fd, ret);
        close(fd);
        return r == -EBADF ? -EOPNOTSUPP : r;
}

SL_PUBLIC int sd_pidfd_get_inode_id(int pidfd, uint64_t *ret)
{
        int r;

        if (pidfd < 0)
                return -EBADF;
        r = pidfd_id(pidfd, ret);
        if (r != -EBADF)
                return r;
        /* Not a pidfd, or a kernel without pidfs, where a pidfd looks no
         * different: one of our own tells which. */
        r = own_pidfd_id(NULL);
        return r < 0 ? r : -EBADF;
}

/* LISTEN_PID must name this process, or the descriptors were meant for
 * another one (a parent that forgot to unset them). */
static int listen_count(void)
{
        const char *e;
        unsigned long long v;
        pid_t pid;
        int r;

        e = secure_getenv("LISTEN_PID");
        if (!e)
                return 0;
        r = env_pid(e, &pid);
        if (r < 0)
                return r;
        if (pid != getpid())
                return 0;
        /* The same, for a pid that was reused or repeats in another
         * namespace; slinit and systemd 259 set it where the kernel has
         * pidfs, and it says nothing where this kernel does not. */
        e = secure_getenv("LISTEN_PIDFDID");
        if (e) {
                /* 0 is no process's: a number that was never filled in
                 * matches nobody's descriptors. */
                uint64_t own = 0;

                r = sl_atou64_sd(e, &v);
                if (r < 0)
                        return r;
                if (own_pidfd_id(&own) >= 0 && own != v)
                        return 0;
        }
        e = secure_getenv("LISTEN_FDS");
        if (!e)
                return 0;
        r = sl_safe_atou64(e, &v);
        if (r < 0)
                return r;
        /* Set but naming none is an error, as in sd-daemon. */
        if (v == 0 || v > (unsigned long long)(INT_MAX - SD_LISTEN_FDS_START))
                return -EINVAL;
        return (int)v;
}

SL_PUBLIC int sd_listen_fds(int unset_environment)
{
        int n = listen_count();

        if (n > 0) {
                for (int fd = SD_LISTEN_FDS_START; fd < SD_LISTEN_FDS_START + n; fd++) {
                        int flags = fcntl(fd, F_GETFD);

                        if (flags < 0 ||
                            (!(flags & FD_CLOEXEC) && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0)) {
                                n = -errno;
                                break;
                        }
                }
        }
        if (unset_environment)
                unset_listen_env();
        return n;
}

SL_PUBLIC int sd_listen_fds_with_names(int unset_environment, char ***names)
{
        const char *e = secure_getenv("LISTEN_FDNAMES");
        char **l = NULL;
        size_t got = 0;
        int n, r;

        if (!names)
                return sd_listen_fds(unset_environment);

        if (e) {
                /* Colon-separated, one per descriptor, empty ones too. */
                const char *p = e;
                size_t want = 1;

                for (const char *q = e; *q; q++)
                        want += *q == ':';
                l = calloc(want + 1, sizeof(char *));
                if (!l) {
                        r = -ENOMEM;
                        goto fail;
                }
                while (got < want) {
                        size_t len = strcspn(p, ":");

                        l[got] = strndup(p, len);
                        if (!l[got]) {
                                r = -ENOMEM;
                                goto fail;
                        }
                        got++;
                        p += len + (p[len] ? 1 : 0);
                }
        }

        n = sd_listen_fds(unset_environment);
        if (n <= 0) {
                sl_strv_free(l);
                *names = NULL;
                return n;
        }
        if (e) {
                if (got != (size_t)n) {
                        sl_strv_free(l);
                        return -EINVAL;
                }
        } else {
                /* No names given: each is "unknown", as in sd-daemon. */
                l = calloc((size_t)n + 1, sizeof(char *));
                if (!l)
                        return -ENOMEM;
                for (int i = 0; i < n; i++) {
                        l[i] = strdup("unknown");
                        if (!l[i]) {
                                sl_strv_free(l);
                                return -ENOMEM;
                        }
                }
        }
        *names = l;
        return n;
fail:
        sl_strv_free(l);
        if (unset_environment)
                unset_listen_env();
        return r;
}

/* --- what a descriptor is --------------------------------------------- */

static int is_type(int fd, mode_t type, const char *path)
{
        struct stat a, b;

        if (fd < 0)
                return -EBADF;
        if (fstat(fd, &a) < 0)
                return -errno;
        if ((a.st_mode & S_IFMT) != type)
                return 0;
        if (path) {
                if (stat(path, &b) < 0) {
                        if (errno == ENOENT || errno == ENOTDIR)
                                return 0;
                        return -errno;
                }
                return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
        }
        return 1;
}

SL_PUBLIC int sd_is_fifo(int fd, const char *path)
{
        return is_type(fd, S_IFIFO, path);
}

SL_PUBLIC int sd_is_special(int fd, const char *path)
{
        struct stat a, b;

        if (fd < 0)
                return -EBADF;
        if (fstat(fd, &a) < 0)
                return -errno;
        if (!S_ISREG(a.st_mode) && !S_ISCHR(a.st_mode))
                return 0;
        if (path) {
                if (stat(path, &b) < 0) {
                        if (errno == ENOENT || errno == ENOTDIR)
                                return 0;
                        return -errno;
                }
                if (S_ISREG(a.st_mode) && S_ISREG(b.st_mode))
                        return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
                if (S_ISCHR(a.st_mode) && S_ISCHR(b.st_mode))
                        return a.st_rdev == b.st_rdev;
                return 0;
        }
        return 1;
}

/* The socket checks common to all of them: is fd a socket of this type
 * (0 = any), listening or not (<0 = either)? */
static int socket_common(int fd, int type, int listening)
{
        int v;
        socklen_t l;
        int r = is_type(fd, S_IFSOCK, NULL);

        if (r <= 0)
                return r;
        if (type != 0) {
                l = sizeof(v);
                if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &l) < 0)
                        return -errno;
                if (l != sizeof(v))
                        return -EINVAL;
                if (v != type)
                        return 0;
        }
        if (listening >= 0) {
                l = sizeof(v);
                if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &l) < 0)
                        return -errno;
                if (l != sizeof(v))
                        return -EINVAL;
                if (!v != !listening)
                        return 0;
        }
        return 1;
}

SL_PUBLIC int sd_is_socket(int fd, int family, int type, int listening)
{
        struct sockaddr_storage sa;
        socklen_t l = sizeof(sa);
        int r;

        if (family < 0)
                return -EINVAL;
        r = socket_common(fd, type, listening);
        if (r <= 0 || family == 0)
                return r;
        memset(&sa, 0, sizeof(sa));
        if (getsockname(fd, (struct sockaddr *)&sa, &l) < 0)
                return -errno;
        if (l < sizeof(sa_family_t))
                return -EINVAL;
        return sa.ss_family == family;
}

SL_PUBLIC int sd_is_socket_inet(int fd, int family, int type, int listening, uint16_t port)
{
        struct sockaddr_storage sa;
        socklen_t l = sizeof(sa);
        int r;

        if (family != 0 && family != AF_INET && family != AF_INET6)
                return -EINVAL;
        r = socket_common(fd, type, listening);
        if (r <= 0)
                return r;
        memset(&sa, 0, sizeof(sa));
        if (getsockname(fd, (struct sockaddr *)&sa, &l) < 0)
                return -errno;
        if (l < sizeof(sa_family_t))
                return -EINVAL;
        if (sa.ss_family != AF_INET && sa.ss_family != AF_INET6)
                return 0;
        if (family != 0 && sa.ss_family != family)
                return 0;
        if (port > 0) {
                uint16_t p = sa.ss_family == AF_INET ?
                        ((struct sockaddr_in *)&sa)->sin_port :
                        ((struct sockaddr_in6 *)&sa)->sin6_port;

                return ntohs(p) == port;
        }
        return 1;
}

SL_PUBLIC int sd_is_socket_sockaddr(int fd, int type, const struct sockaddr *addr,
                                    unsigned addr_len, int listening)
{
        struct sockaddr_storage sa;
        socklen_t l = sizeof(sa);
        int r;

        if (!addr || addr_len < sizeof(sa_family_t))
                return -EINVAL;
        if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6)
                return -EPFNOSUPPORT;
        r = socket_common(fd, type, listening);
        if (r <= 0)
                return r;
        memset(&sa, 0, sizeof(sa));
        if (getsockname(fd, (struct sockaddr *)&sa, &l) < 0)
                return -errno;
        if (sa.ss_family != addr->sa_family)
                return 0;
        if (sa.ss_family == AF_INET) {
                const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
                const struct sockaddr_in *got = (const struct sockaddr_in *)&sa;

                if (l < sizeof(*got) || addr_len < sizeof(*in))
                        return -EINVAL;
                if (in->sin_port != 0 && in->sin_port != got->sin_port)
                        return 0;
                return in->sin_addr.s_addr == got->sin_addr.s_addr;
        } else {
                const struct sockaddr_in6 *in = (const struct sockaddr_in6 *)addr;
                const struct sockaddr_in6 *got = (const struct sockaddr_in6 *)&sa;

                if (l < sizeof(*got) || addr_len < sizeof(*in))
                        return -EINVAL;
                if (in->sin6_port != 0 && in->sin6_port != got->sin6_port)
                        return 0;
                if (in->sin6_flowinfo != 0 && in->sin6_flowinfo != got->sin6_flowinfo)
                        return 0;
                if (in->sin6_scope_id != 0 && in->sin6_scope_id != got->sin6_scope_id)
                        return 0;
                return memcmp(&in->sin6_addr, &got->sin6_addr, sizeof(in->sin6_addr)) == 0;
        }
}

SL_PUBLIC int sd_is_socket_unix(int fd, int type, int listening, const char *path, size_t length)
{
        struct sockaddr_un sa;
        socklen_t l = sizeof(sa);
        size_t plen;
        int r;

        r = socket_common(fd, type, listening);
        if (r <= 0)
                return r;
        memset(&sa, 0, sizeof(sa));
        if (getsockname(fd, (struct sockaddr *)&sa, &l) < 0)
                return -errno;
        if (l < sizeof(sa_family_t))
                return -EINVAL;
        if (sa.sun_family != AF_UNIX)
                return 0;
        if (!path)
                return 1;
        plen = l - offsetof(struct sockaddr_un, sun_path);
        if (length == 0)
                length = strlen(path);
        if (length == 0)
                return plen == 0; /* unnamed */
        if (path[0])
                /* A path: the kernel may or may not count the NUL. */
                return (plen == length || (plen == length + 1 && sa.sun_path[length] == '\0')) &&
                       memcmp(path, sa.sun_path, length) == 0;
        /* Abstract: the whole name, leading NUL included. */
        return plen == length && memcmp(path, sa.sun_path, length) == 0;
}

SL_PUBLIC int sd_is_mq(int fd, const char *path)
{
        /* libelogind does not support POSIX message queues here. */
        (void)fd;
        (void)path;
        return -ENOSYS;
}

/* --- notify ----------------------------------------------------------- */

/* What libelogind asks for, so that a long state is not refused where it
 * was sent before. Unprivileged, the kernel caps it (net.core.wmem_max). */
#define NOTIFY_SNDBUF (8 * 1024 * 1024)

/* The address NOTIFY_SOCKET names: a path, or "@name" for an abstract
 * socket. 0 and nothing when it is unset. */
static int notify_address(struct sockaddr_un *sa, socklen_t *len)
{
        const char *e = secure_getenv("NOTIFY_SOCKET");
        size_t l;

        if (!e)
                return 0;
        l = strlen(e);
        if ((e[0] != '/' && e[0] != '@') || l < 2)
                return -EINVAL;
        if (l >= sizeof(sa->sun_path))
                return e[0] == '@' ? -EINVAL : -ENAMETOOLONG;
        memset(sa, 0, sizeof(*sa));
        sa->sun_family = AF_UNIX;
        memcpy(sa->sun_path, e, l);
        if (e[0] == '@') {
                sa->sun_path[0] = '\0';
                *len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + l);
        } else
                *len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + l + 1);
        return 1;
}

SL_PUBLIC int sd_pid_notify_with_fds(pid_t pid, int unset_environment, const char *state,
                                     const int *fds, unsigned n_fds)
{
        struct sockaddr_un sa;
        socklen_t salen = 0;
        struct iovec iov;
        struct msghdr mh;
        char *ctl = NULL;
        size_t ctl_len = 0;
        int fd = -1, r;

        if (!state) {
                r = -EINVAL;
                goto out;
        }
        if (n_fds > 0 && !fds) {
                r = -EINVAL;
                goto out;
        }
        if (n_fds > 253) { /* SCM_MAX_FD */
                r = -E2BIG;
                goto out;
        }
        r = notify_address(&sa, &salen);
        if (r <= 0)
                goto out;

        fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
                r = -errno;
                goto out;
        }
        int sndbuf = NOTIFY_SNDBUF;

        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf, sizeof(sndbuf)) < 0)
                (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

        iov.iov_base = (void *)state;
        iov.iov_len = strlen(state);
        memset(&mh, 0, sizeof(mh));
        mh.msg_name = &sa;
        mh.msg_namelen = salen;
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;

        /* Sending on behalf of another process (a forking daemon's
         * parent reporting for its child) needs its credentials. */
        bool creds = pid != 0 && pid != getpid();

        ctl_len = (n_fds > 0 ? CMSG_SPACE(sizeof(int) * n_fds) : 0) +
                  (creds ? CMSG_SPACE(sizeof(struct ucred)) : 0);
        if (ctl_len > 0) {
                struct cmsghdr *c;

                ctl = calloc(1, ctl_len);
                if (!ctl) {
                        r = -ENOMEM;
                        goto out;
                }
                mh.msg_control = ctl;
                mh.msg_controllen = ctl_len;
                c = CMSG_FIRSTHDR(&mh);
                if (!c) {
                        r = -EINVAL;
                        goto out;
                }
                if (n_fds > 0) {
                        c->cmsg_level = SOL_SOCKET;
                        c->cmsg_type = SCM_RIGHTS;
                        c->cmsg_len = CMSG_LEN(sizeof(int) * n_fds);
                        memcpy(CMSG_DATA(c), fds, sizeof(int) * n_fds);
                        if (creds) {
                                c = CMSG_NXTHDR(&mh, c);
                                if (!c) {
                                        r = -EINVAL;
                                        goto out;
                                }
                        }
                }
                if (creds) {
                        struct ucred uc = { .pid = pid, .uid = getuid(), .gid = getgid() };

                        c->cmsg_level = SOL_SOCKET;
                        c->cmsg_type = SCM_CREDENTIALS;
                        c->cmsg_len = CMSG_LEN(sizeof(uc));
                        memcpy(CMSG_DATA(c), &uc, sizeof(uc));
                }
        }

        if (sendmsg(fd, &mh, MSG_NOSIGNAL) >= 0) {
                r = 1;
                goto out;
        }
        /* Not allowed to claim that pid: send as ourselves instead. The
         * descriptors come first in the control data and stay. */
        if (creds && (errno == EPERM || errno == ESRCH)) {
                mh.msg_controllen -= CMSG_SPACE(sizeof(struct ucred));
                if (mh.msg_controllen == 0)
                        mh.msg_control = NULL;
                if (sendmsg(fd, &mh, MSG_NOSIGNAL) >= 0) {
                        r = 1;
                        goto out;
                }
        }
        r = -errno;
out:
        if (fd >= 0)
                close(fd);
        free(ctl);
        if (unset_environment)
                unsetenv("NOTIFY_SOCKET");
        return r;
}

SL_PUBLIC int sd_pid_notify(pid_t pid, int unset_environment, const char *state)
{
        return sd_pid_notify_with_fds(pid, unset_environment, state, NULL, 0);
}

SL_PUBLIC int sd_notify(int unset_environment, const char *state)
{
        return sd_pid_notify_with_fds(0, unset_environment, state, NULL, 0);
}

__attribute__((format(printf, 5, 0)))
static int vnotify(pid_t pid, int unset_environment, const int *fds, size_t n_fds,
                   const char *format, va_list ap)
{
        char *s = NULL;
        int r;

        if (!format) {
                if (unset_environment)
                        unsetenv("NOTIFY_SOCKET");
                return -EINVAL;
        }
        if (vasprintf(&s, format, ap) < 0) {
                if (unset_environment)
                        unsetenv("NOTIFY_SOCKET");
                return -ENOMEM;
        }
        r = sd_pid_notify_with_fds(pid, unset_environment, s, fds,
                                   n_fds > UINT_MAX ? UINT_MAX : (unsigned)n_fds);
        free(s);
        return r;
}

SL_PUBLIC int sd_notifyf(int unset_environment, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = vnotify(0, unset_environment, NULL, 0, format, ap);
        va_end(ap);
        return r;
}

SL_PUBLIC int sd_pid_notifyf(pid_t pid, int unset_environment, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = vnotify(pid, unset_environment, NULL, 0, format, ap);
        va_end(ap);
        return r;
}

SL_PUBLIC int sd_pid_notifyf_with_fds(pid_t pid, int unset_environment, const int *fds,
                                      size_t n_fds, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = vnotify(pid, unset_environment, fds, n_fds, format, ap);
        va_end(ap);
        return r;
}

SL_PUBLIC int sd_pid_notify_barrier(pid_t pid, int unset_environment, uint64_t timeout)
{
        struct pollfd p;
        int pipefd[2], r;

        /* The manager closes its copy of the write end once it has
         * processed everything sent before it; the read end then hangs
         * up. */
        if (pipe2(pipefd, O_CLOEXEC) < 0) {
                r = -errno;
                if (unset_environment)
                        unsetenv("NOTIFY_SOCKET");
                return r;
        }
        r = sd_pid_notify_with_fds(pid, unset_environment, "BARRIER=1", &pipefd[1], 1);
        close(pipefd[1]);
        if (r <= 0) {
                close(pipefd[0]);
                return r; /* 0: no manager, so nothing to wait for */
        }
        p.fd = pipefd[0];
        p.events = 0;
        /* A deadline, so an interrupted poll waits only for what is left. */
        struct timespec now;
        uint64_t deadline = UINT64_MAX;

        if (timeout != UINT64_MAX && clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
                uint64_t t = (uint64_t) now.tv_sec * 1000000 + (uint64_t) now.tv_nsec / 1000;

                deadline = timeout > UINT64_MAX - 1 - t ? UINT64_MAX - 1 : t + timeout;
        }
        for (;;) {
                uint64_t left = timeout;
                int ms, n;

                if (deadline != UINT64_MAX && clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
                        uint64_t t = (uint64_t) now.tv_sec * 1000000 + (uint64_t) now.tv_nsec / 1000;

                        left = deadline > t ? deadline - t : 0;
                }
                /* Rounded up to whole milliseconds; capped where poll's int ends. */
                ms = left == UINT64_MAX ? -1 :
                     left / 1000 >= (uint64_t) INT_MAX ? INT_MAX : (int) ((left + 999) / 1000);
                n = poll(&p, 1, ms);
                if (n < 0 && errno == EINTR)
                        continue;
                r = n < 0 ? -errno : n == 0 ? -ETIMEDOUT : (p.revents & POLLHUP) ? 1 : -EIO;
                break;
        }
        close(pipefd[0]);
        return r;
}

SL_PUBLIC int sd_notify_barrier(int unset_environment, uint64_t timeout)
{
        return sd_pid_notify_barrier(0, unset_environment, timeout);
}

/* --- the rest ---------------------------------------------------------- */

SL_PUBLIC int sd_booted(void)
{
        /* Not booted by systemd, whatever /run/systemd/system says:
         * libelogind answers so, and a program that took the "under
         * systemd" path here would wait for a user manager slinit does
         * not run (gnome-session would start no shell). */
        return 0;
}

SL_PUBLIC int sd_watchdog_enabled(int unset_environment, uint64_t *usec)
{
        unsigned long long u;
        const char *e;
        int r;

        e = secure_getenv("WATCHDOG_USEC");
        if (!e) {
                r = 0;
                goto out;
        }
        r = sl_safe_atou64(e, &u);
        if (r < 0)
                goto out;
        if (u == 0 || u == UINT64_MAX) {
                r = -EINVAL;
                goto out;
        }
        e = secure_getenv("WATCHDOG_PID");
        if (e) {
                pid_t pid;

                r = env_pid(e, &pid);
                if (r < 0)
                        goto out;
                if (pid != getpid()) {
                        r = 0;
                        goto out;
                }
        }
        if (usec)
                *usec = u;
        r = 1;
out:
        if (unset_environment) {
                unsetenv("WATCHDOG_USEC");
                unsetenv("WATCHDOG_PID");
        }
        return r;
}
