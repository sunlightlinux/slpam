/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sd-login over slinit-logind's records.
 *
 * Where the answer comes from:
 *   /run/systemd/sessions/<id>   one session (UID, STATE, SEAT, TYPE, ...)
 *   /run/systemd/users/<uid>     the user's session and seat lists
 *   /run/systemd/seats/<seat>    the seat's sessions and the active one
 *   /run/systemd/machines/<name> nothing writes these on Sunlight yet
 *   /proc/<pid>/cgroup           which session a process is in
 *
 * The answers are libelogind 252's, error codes and oddities included,
 * since this library replaces it under programs that were tested against
 * it; tests/lib/differential.sh compares the two on the same records.
 * docs/LIBSLINIT-LOGIN.md lists the oddities. The ones that matter most:
 *
 *  - slinit-logind puts each session's processes in a cgroup named after
 *    the session at the top of the hierarchy (/sys/fs/cgroup/<id>), the
 *    flat layout elogind uses. A process's "session" is the first
 *    component of its cgroup path, whatever it is: a process in
 *    /system/sshd is in session "system", which has no record, so the
 *    session calls that follow answer -ENXIO.
 *  - Paths are taken relative to PID 1's cgroup, as elogind does.
 *  - There are no units: the unit and machine calls answer -ESRCH. The
 *    "slice" of a process is its whole cgroup path.
 *
 * The calls newer than libelogind 252 (the sd_pidfd_* calls, the unit
 * cgroups, a session's leader, user name and start time, a user's login
 * time) have no libelogind answer to match; they answer as systemd's
 * sd-login does, on the same records, and take NULL for the answer's
 * pointer as it does.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/socket.h>

#include <systemd/sd-login.h>

#include "internal.h"

/* --- processes -------------------------------------------------------- */

/*
 * The cgroup of pid relative to PID 1's, as elogind computes it: PID 1's
 * path, less a trailing "/elogind", is the root, and a path below it
 * loses it (keeping its leading '/'). A path not below it, or the root
 * itself, is left whole.
 */
static int pid_cgroup_shifted(pid_t pid, char **ret)
{
        char *cg = NULL, *root = NULL;
        size_t rl;
        int r;

        r = sl_pid_cgroup(pid, &cg);
        if (r < 0)
                return r;
        r = sl_pid_cgroup(1, &root);
        if (r < 0) {
                free(cg);
                return r;
        }
        rl = strlen(root);
        if (rl >= 8 && strcmp(root + rl - 8, "/elogind") == 0)
                root[rl -= 8] = '\0';
        while (rl > 0 && root[rl - 1] == '/')
                root[--rl] = '\0';

        /* cg is below root when it starts with root and then a '/'
         * (the kernel writes no doubled or trailing slashes). */
        if (rl > 0 && strncmp(cg, root, rl) == 0 && cg[rl] == '/') {
                char *s = strdup(cg + rl);

                free(cg);
                free(root);
                if (!s)
                        return -ENOMEM;
                *ret = s;
                return 0;
        }
        free(root);
        *ret = cg;
        return 0;
}

/* The session a cgroup path names: its first component, less a leading
 * '_' (the escape a cgroup name gets when it would collide with a kernel
 * file). -ENXIO when there is none. Not checked further: libelogind
 * does not. */
static int cgroup_session(const char *path, char **ret)
{
        const char *p = path[0] == '/' ? path + 1 : path;
        size_t len = strcspn(p, "/");
        char *id;

        if (len == 0)
                return -ENXIO;
        if (p[0] == '_') {
                p++;
                len--;
                if (len == 0)
                        return -ENXIO;
        }
        id = strndup(p, len);
        if (!id)
                return -ENOMEM;
        *ret = id;
        return 0;
}

static int cg_session(pid_t pid, char **ret)
{
        char *cg = NULL;
        int r;

        r = pid_cgroup_shifted(pid, &cg);
        if (r < 0)
                return r;
        r = cgroup_session(cg, ret);
        free(cg);
        return r;
}

/* elogind's "slice": the shifted path without its leading '/'. */
static int cg_slice(pid_t pid, char **ret)
{
        char *cg = NULL;
        int r;

        r = pid_cgroup_shifted(pid, &cg);
        if (r < 0)
                return r;
        r = sl_strdup_to(ret, cg[0] == '/' ? cg + 1 : cg);
        free(cg);
        return r;
}

/* Whether a path has a ".." in it. The kernel writes one for a cgroup
 * outside this process's cgroup namespace ("/../c1"). */
static bool path_climbs(const char *p)
{
        while (*p) {
                size_t len;

                p += strspn(p, "/");
                len = strcspn(p, "/");
                if (len == 2 && p[0] == '.' && p[1] == '.')
                        return true;
                p += len;
        }
        return false;
}

/* The owner of a process: the UID of the session record its slice
 * names (a nested path names a file below a record, which fails). */
static int cg_owner_uid(pid_t pid, uid_t *ret)
{
        char path[PATH_MAX], *slice = NULL, *s = NULL;
        int r;

        r = cg_slice(pid, &slice);
        if (r < 0)
                return r;
        /* That would name a file outside sessions/, which is no record. */
        r = path_climbs(slice) ? -ENXIO :
                sl_path(path, sizeof(path), "/run/systemd/sessions/%s", slice);
        free(slice);
        if (r < 0)
                return r;
        r = sl_env_get(path, "UID", &s, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (!s || !*s)
                r = -EIO;
        else if (sl_parse_uid(s, ret) < 0)
                r = -ENXIO;
        free(s);
        return r;
}

/* sd-login reports "not in one" as -ENODATA. */
static int no_data(int r)
{
        return r == -ENXIO || r == -ENOMEDIUM ? -ENODATA : r;
}

SL_PUBLIC int sd_pid_get_session(pid_t pid, char **session)
{
        if (pid < 0 || !session)
                return -EINVAL;
        return no_data(cg_session(pid, session));
}

SL_PUBLIC int sd_pid_get_owner_uid(pid_t pid, uid_t *uid)
{
        if (pid < 0 || !uid)
                return -EINVAL;
        return no_data(cg_owner_uid(pid, uid));
}

SL_PUBLIC int sd_pid_get_slice(pid_t pid, char **slice)
{
        if (pid < 0 || !slice)
                return -EINVAL;
        return no_data(cg_slice(pid, slice));
}

SL_PUBLIC int sd_pid_get_user_slice(pid_t pid, char **slice)
{
        if (pid < 0 || !slice)
                return -EINVAL;
        return no_data(cg_slice(pid, slice));
}

/* No units: -ESRCH, as libelogind answers, for any process. */
static int no_unit(pid_t pid, char **ret)
{
        if (pid < 0 || !ret)
                return -EINVAL;
        return -ESRCH;
}

SL_PUBLIC int sd_pid_get_unit(pid_t pid, char **unit)
{
        return no_unit(pid, unit);
}

SL_PUBLIC int sd_pid_get_user_unit(pid_t pid, char **unit)
{
        return no_unit(pid, unit);
}

SL_PUBLIC int sd_pid_get_machine_name(pid_t pid, char **machine)
{
        return no_unit(pid, machine);
}

SL_PUBLIC int sd_pid_get_cgroup(pid_t pid, char **cgroup)
{
        if (pid < 0 || !cgroup)
                return -EINVAL;
        /* Not shifted: the whole path, as libelogind gives it. */
        return sl_pid_cgroup(pid, cgroup);
}

/*
 * A unit's cgroup. slinit runs no systemd units, so a process is never in
 * one: -ENODATA, systemd's answer for a process outside any unit, once
 * the process's cgroup has been read (-ESRCH for one that does not exist,
 * as there). Not libelogind's -ESRCH for sd_pid_get_unit(), which has no
 * libelogind counterpart here to match and would say the process is gone.
 */
static int no_unit_cgroup(pid_t pid, char **ret)
{
        char *cg = NULL;
        int r;

        (void)ret;
        r = pid_cgroup_shifted(pid, &cg);
        if (r < 0)
                return no_data(r);
        free(cg);
        return -ENODATA;
}

SL_PUBLIC int sd_pid_get_unit_cgroup(pid_t pid, char **cgroup)
{
        if (pid < 0)
                return -EINVAL;
        return no_unit_cgroup(pid, cgroup);
}

SL_PUBLIC int sd_pid_get_user_unit_cgroup(pid_t pid, char **cgroup)
{
        if (pid < 0)
                return -EINVAL;
        return no_unit_cgroup(pid, cgroup);
}

/* --- pidfds ----------------------------------------------------------- */

#ifdef SLLOGIN_TESTING
const char *sl_fdinfo_dir = "/proc/self/fdinfo";
void (*sl_pidfd_hook)(pid_t pid);
#define PIDFD_HOOK(pid) do { if (sl_pidfd_hook) sl_pidfd_hook(pid); } while (0)
#else
#define PIDFD_HOOK(pid) do { } while (0)
#endif

/*
 * The pid a pidfd refers to, from the "Pid:" line of its fdinfo, with
 * the errors systemd's pidfd_get_pid() gives on that path: -EBADF for
 * no such descriptor, -ENOTTY for one that is not a pidfd, -ESRCH once
 * the process has been reaped ("-1"), -EREMOTE when it is in a pid
 * namespace this one cannot see ("0"), -ENOSYS without /proc.
 */
static int pidfd_pid(int fd, pid_t *ret)
{
        char path[PATH_MAX], *v = NULL;
        int n, r;

        n = snprintf(path, sizeof(path), "%s/%d", sl_fdinfo_dir, fd);
        if (n < 0 || (size_t)n >= sizeof(path))
                return -ENAMETOOLONG;
        r = sl_proc_field(path, "Pid", &v);
        if (r == -ENOENT)
                return -EBADF;
        if (r == -ENODATA)
                return -ENOTTY;
        if (r < 0)
                return r;
        if (strcmp(v, "0") == 0)
                r = -EREMOTE;
        else if (strcmp(v, "-1") == 0)
                r = -ESRCH;
        else
                r = sl_parse_pid(v, ret);
        free(v);
        return r;
}

/* After the answer: the pidfd still refers to the process the answer is
 * about, so a pid that was reused meanwhile is not answered for. */
static int pidfd_verify(int fd, pid_t pid)
{
        pid_t now = 0;
        int r;

        PIDFD_HOOK(pid);
        r = pidfd_pid(fd, &now);
        if (r < 0)
                return r;
        return now != pid ? -ESRCH : 0;
}

/* --- peers ------------------------------------------------------------ */

static int peer_pid(int fd, pid_t *ret)
{
        struct ucred uc = { .pid = 0 };
        socklen_t len = sizeof(uc);

        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &len) < 0)
                return errno ? -errno : -EIO;
        if (len != sizeof(uc))
                return -EIO;
        if (uc.pid <= 0)
                return -ENODATA;
        *ret = uc.pid;
        return 0;
}

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77 /* Linux 6.5; the generic number */
#endif

/*
 * The peer's pid, and a pidfd for the peer in *ret_pidfd, which the
 * caller closes: SO_PEERCRED keeps the pid of a peer that has exited, and
 * by now it may be another process's. -1 where the kernel has no
 * SO_PEERPIDFD, which leaves the pid unchecked, as in libelogind and in
 * systemd there.
 */
static int peer_pin(int fd, pid_t *ret_pid, int *ret_pidfd)
{
        int pidfd = -1, r;
        socklen_t len = sizeof(pidfd);

        r = peer_pid(fd, ret_pid);
        if (r < 0)
                return r;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &len) < 0) {
                /* A reaped peer is EINVAL before Linux 6.10 or so. */
                if (errno == EINVAL)
                        return -ESRCH;
                if (errno != ENOPROTOOPT && errno != EOPNOTSUPP && errno != ENOSYS)
                        return -errno;
                pidfd = -1;
        }
        *ret_pidfd = pidfd;
        return 0;
}

/* After the answer or error r: while the pidfd still names the pid, the
 * peer has not been reaped and the pid was its own all along. */
static int peer_check(int pidfd, pid_t pid, int r)
{
        int k;

        if (pidfd < 0)
                return r;
        k = pidfd_verify(pidfd, pid);
        close(pidfd);
        return k < 0 ? k : r;
}

static int peer_string(int fd, int (*call)(pid_t, char **), char **ret)
{
        char *s = NULL;
        pid_t pid = 0;
        int pidfd = -1, r;

        r = peer_pin(fd, &pid, &pidfd);
        if (r < 0)
                return r;
        r = peer_check(pidfd, pid, call(pid, &s));
        if (r < 0) {
                free(s);
                return r;
        }
        *ret = s;
        return r;
}

/* The peer calls answer what the cgroup says, without the pid calls'
 * mapping to -ENODATA: libelogind's do not map either. */
#define PEER(name, call)                                        \
        SL_PUBLIC int sd_peer_get_##name(int fd, char **ret)    \
        {                                                       \
                if (fd < 0)                                     \
                        return -EBADF;                          \
                if (!ret)                                       \
                        return -EINVAL;                         \
                return peer_string(fd, call, ret);              \
        }

static int peer_no_unit(pid_t pid, char **ret)
{
        (void)pid;
        (void)ret;
        return -ESRCH;
}

PEER(session, cg_session)
PEER(unit, peer_no_unit)
PEER(user_unit, peer_no_unit)
PEER(slice, cg_slice)
PEER(user_slice, cg_slice)
PEER(machine_name, peer_no_unit)
PEER(cgroup, sd_pid_get_cgroup)

SL_PUBLIC int sd_peer_get_owner_uid(int fd, uid_t *ret)
{
        uid_t uid = 0;
        pid_t pid = 0;
        int pidfd = -1, r;

        if (fd < 0)
                return -EBADF;
        if (!ret)
                return -EINVAL;
        r = peer_pin(fd, &pid, &pidfd);
        if (r < 0)
                return r;
        r = peer_check(pidfd, pid, cg_owner_uid(pid, &uid));
        if (r < 0)
                return r;
        *ret = uid;
        return r;
}

/* Newer than libelogind 252: as systemd, the answer's pointer may be
 * NULL. There is never an answer to store. */
SL_PUBLIC int sd_peer_get_unit_cgroup(int fd, char **cgroup)
{
        char *s = NULL;

        (void)cgroup;
        if (fd < 0)
                return -EBADF;
        return peer_string(fd, no_unit_cgroup, &s);
}

SL_PUBLIC int sd_peer_get_user_unit_cgroup(int fd, char **cgroup)
{
        return sd_peer_get_unit_cgroup(fd, cgroup);
}

/* systemd's order: the pid, the sd_pid_* answer for it, the check, and
 * only then the answer stored. */
#define PIDFD_STRING(name)                                                      \
        SL_PUBLIC int sd_pidfd_get_##name(int pidfd, char **ret)                \
        {                                                                       \
                char *s = NULL;                                                 \
                pid_t pid = 0;                                                  \
                int r;                                                          \
                if (pidfd < 0)                                                  \
                        return -EBADF;                                          \
                r = pidfd_pid(pidfd, &pid);                                     \
                if (r < 0)                                                      \
                        return r;                                               \
                r = sd_pid_get_##name(pid, &s);                                 \
                if (r < 0)                                                      \
                        return r;                                               \
                r = pidfd_verify(pidfd, pid);                                   \
                if (r < 0) {                                                    \
                        free(s);                                                \
                        return r;                                               \
                }                                                               \
                if (ret)                                                        \
                        *ret = s;                                               \
                else                                                            \
                        free(s);                                                \
                return 0;                                                       \
        }

PIDFD_STRING(session)
PIDFD_STRING(unit)
PIDFD_STRING(user_unit)
PIDFD_STRING(slice)
PIDFD_STRING(user_slice)
PIDFD_STRING(machine_name)
PIDFD_STRING(cgroup)
PIDFD_STRING(unit_cgroup)
PIDFD_STRING(user_unit_cgroup)

SL_PUBLIC int sd_pidfd_get_owner_uid(int pidfd, uid_t *ret)
{
        uid_t uid = 0;
        pid_t pid = 0;
        int r;

        if (pidfd < 0)
                return -EBADF;
        r = pidfd_pid(pidfd, &pid);
        if (r < 0)
                return r;
        r = sd_pid_get_owner_uid(pid, &uid);
        if (r < 0)
                return r;
        r = pidfd_verify(pidfd, pid);
        if (r < 0)
                return r;
        if (ret)
                *ret = uid;
        return 0;
}

/* --- users ------------------------------------------------------------ */

static int user_file(uid_t uid, char *buf, size_t size)
{
        if (!sl_uid_valid(uid))
                return -EINVAL;
        return sl_path(buf, size, "/run/systemd/users/%u", (unsigned)uid);
}

SL_PUBLIC int sd_uid_get_state(uid_t uid, char **state)
{
        char path[PATH_MAX], *s = NULL;
        int r;

        if (!state)
                return -EINVAL;
        r = user_file(uid, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "STATE", &s, NULL);
        if (r == -ENOENT || sl_env_refused(r)) {
                /* No record: the user is not logged in. One that is refused
                 * is no proof that the user is; an error would make polkitd
                 * go by the session's ACTIVE= instead. */
                free(s);
                s = strdup("offline");
                r = s ? 0 : -ENOMEM;
        }
        if (r < 0)
                return r;
        if (!s || !*s) {
                free(s);
                return -EIO;
        }
        *state = s;
        return 0;
}

SL_PUBLIC int sd_uid_get_display(uid_t uid, char **session)
{
        char path[PATH_MAX], *s = NULL;
        int r;

        if (!session)
                return -EINVAL;
        r = user_file(uid, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "DISPLAY", &s, NULL);
        if (r == -ENOENT)
                return -ENODATA;
        if (r < 0)
                return r;
        if (!s || !*s) {
                free(s);
                return -ENODATA;
        }
        *session = s;
        return 0;
}

/*
 * When the user logged in: REALTIME= of the user's record, if the user
 * is "active" or "online". As systemd: -ENXIO without a record or in
 * another state, -EIO when either field is unset or empty.
 */
SL_PUBLIC int sd_uid_get_login_time(uid_t uid, uint64_t *usec)
{
        char path[PATH_MAX], *s = NULL, *rt = NULL;
        unsigned long long v = 0;
        int r;

        r = user_file(uid, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "STATE", &s, "REALTIME", &rt, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (!s || !*s || !rt || !*rt)
                r = -EIO;
        else if (strcmp(s, "active") != 0 && strcmp(s, "online") != 0)
                r = -ENXIO;
        else
                r = sl_atou64_sd(rt, &v);
        free(s);
        free(rt);
        if (r < 0)
                return r;
        if (usec)
                *usec = v;
        return 0;
}

static int uid_array(uid_t uid, const char *key, char ***ret)
{
        char path[PATH_MAX], *s = NULL, **l = NULL;
        size_t n;
        int r;

        r = user_file(uid, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, key, &s, NULL);
        if (r == -ENOENT || (r >= 0 && (!s || !*s))) {
                free(s);
                if (ret)
                        *ret = NULL;
                return 0;
        }
        if (r < 0)
                return r;
        r = sl_strv_split(s, &l, &n);
        free(s);
        if (r < 0)
                return r;
        n = sl_strv_uniq(l);
        if (n > INT_MAX) {
                sl_strv_free(l);
                return -EOVERFLOW;
        }
        if (ret)
                *ret = l;
        else
                sl_strv_free(l);
        return (int)n;
}

SL_PUBLIC int sd_uid_get_sessions(uid_t uid, int require_active, char ***sessions)
{
        return uid_array(uid,
                         require_active == 0 ? "ONLINE_SESSIONS" :
                         require_active > 0  ? "ACTIVE_SESSIONS" : "SESSIONS",
                         sessions);
}

SL_PUBLIC int sd_uid_get_seats(uid_t uid, int require_active, char ***seats)
{
        return uid_array(uid,
                         require_active == 0 ? "ONLINE_SEATS" :
                         require_active > 0  ? "ACTIVE_SEATS" : "SEATS",
                         seats);
}

/* --- sessions --------------------------------------------------------- */

/* The record of session, or of the caller's own when session is NULL. */
static int session_file(const char *session, char *buf, size_t size)
{
        char *own = NULL;
        int r;

        if (session) {
                if (!sl_session_id_valid(session))
                        return -EINVAL;
                return sl_path(buf, size, "/run/systemd/sessions/%s", session);
        }
        r = sd_pid_get_session(0, &own);
        if (r < 0)
                return r;
        r = sl_path(buf, size, "/run/systemd/sessions/%s", own);
        free(own);
        return r;
}

/* One field of a session record. -ENXIO without the record; when the
 * field is unset or empty, empty_error. */
static int session_field(const char *session, const char *key, int empty_error, char **ret)
{
        char path[PATH_MAX], *s = NULL;
        int r;

        if (!ret)
                return -EINVAL;
        r = session_file(session, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, key, &s, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (!s || !*s) {
                free(s);
                return empty_error;
        }
        *ret = s;
        return 0;
}

/* refused: the answer for a record that is refused, the one that allows
 * the less. An error does not: polkitd takes one for "active", since it is
 * not 0, and gdm one for "not remote". */
static int session_bool(const char *session, const char *key, int empty_error, int refused)
{
        char path[PATH_MAX], *s = NULL;
        int r;

        r = session_file(session, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, key, &s, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (sl_env_refused(r))
                return refused;
        if (r < 0)
                return r;
        r = s && *s ? sl_parse_boolean(s) : empty_error;
        free(s);
        return r;
}

SL_PUBLIC int sd_session_is_active(const char *session)
{
        return session_bool(session, "ACTIVE", -EIO, 0);
}

SL_PUBLIC int sd_session_is_remote(const char *session)
{
        return session_bool(session, "REMOTE", -ENODATA, 1);
}

SL_PUBLIC int sd_session_get_state(const char *session, char **state)
{
        return session_field(session, "STATE", -EIO, state);
}

SL_PUBLIC int sd_session_get_uid(const char *session, uid_t *uid)
{
        char *s = NULL;
        int r;

        if (!uid)
                return -EINVAL;
        r = session_field(session, "UID", -EIO, &s);

        if (r < 0)
                return r;
        r = sl_parse_uid(s, uid);
        free(s);
        return r;
}

#define SESSION_STRING(name, key)                                               \
        SL_PUBLIC int sd_session_get_##name(const char *session, char **ret)    \
        {                                                                       \
                return session_field(session, key, -ENODATA, ret);              \
        }

SESSION_STRING(seat, "SEAT")
SESSION_STRING(service, "SERVICE")
SESSION_STRING(type, "TYPE")
SESSION_STRING(class, "CLASS")
SESSION_STRING(desktop, "DESKTOP")
SESSION_STRING(display, "DISPLAY")
SESSION_STRING(remote_user, "REMOTE_USER")
SESSION_STRING(remote_host, "REMOTE_HOST")
SESSION_STRING(tty, "TTY")

SL_PUBLIC int sd_session_get_vt(const char *session, unsigned *vtnr)
{
        char *s = NULL;
        int r;

        if (!vtnr)
                return -EINVAL;
        r = session_field(session, "VTNR", -ENODATA, &s);

        if (r < 0)
                return r;
        r = sl_safe_atou(s, vtnr);
        free(s);
        return r;
}

/* session_field for the calls newer than libelogind 252, whose answer's
 * pointer may be NULL: the record is read and checked all the same. */
static int session_field_opt(const char *session, const char *key, int empty_error, char **ret)
{
        char *s = NULL;
        int r = session_field(session, key, empty_error, &s);

        if (r < 0)
                return r;
        if (ret)
                *ret = s;
        else
                free(s);
        return 0;
}

SL_PUBLIC int sd_session_get_username(const char *session, char **username)
{
        return session_field_opt(session, "USER", -ENODATA, username);
}

/* REALTIME=, which systemd writes in microseconds since the epoch. */
SL_PUBLIC int sd_session_get_start_time(const char *session, uint64_t *usec)
{
        unsigned long long v = 0;
        char *s = NULL;
        int r;

        r = session_field(session, "REALTIME", -EIO, &s);
        if (r < 0)
                return r;
        r = sl_atou64_sd(s, &v);
        free(s);
        if (r < 0)
                return r;
        if (usec)
                *usec = v;
        return 0;
}

SL_PUBLIC int sd_session_get_leader(const char *session, pid_t *leader)
{
        char *s = NULL;
        int r;

        r = session_field(session, "LEADER", -ENODATA, &s);
        if (r < 0)
                return r;
        r = sl_parse_pid(s, leader);
        free(s);
        return r;
}

/*
 * The ids of the extra devices the session may use: EXTRA_DEVICE_ACCESS=,
 * split on whitespace, and how many. As systemd: none (0, *ids NULL)
 * when the record does not set it, -ENXIO without the record.
 */
SL_PUBLIC int sd_session_get_extra_device_access(const char *session, char ***ids)
{
        char path[PATH_MAX], *s = NULL, **l = NULL;
        size_t n = 0;
        int r;

        r = session_file(session, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "EXTRA_DEVICE_ACCESS", &s, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (s && *s) {
                r = sl_strv_split(s, &l, &n);
                if (r < 0) {
                        free(s);
                        return r;
                }
        }
        free(s);
        if (n > INT_MAX) {
                sl_strv_free(l);
                return -EOVERFLOW;
        }
        if (ids)
                *ids = l;
        else
                sl_strv_free(l);
        return (int)n;
}

/* --- seats ------------------------------------------------------------ */

/* The record of seat, or of the seat of the caller's session when NULL. */
static int seat_file(const char *seat, char *buf, size_t size)
{
        char *own = NULL;
        int r;

        if (seat) {
                if (!sl_filename_valid(seat))
                        return -EINVAL;
                return sl_path(buf, size, "/run/systemd/seats/%s", seat);
        }
        r = sd_session_get_seat(NULL, &own);
        if (r < 0)
                return r;
        r = sl_filename_valid(own) ?
                sl_path(buf, size, "/run/systemd/seats/%s", own) : -EINVAL;
        free(own);
        return r;
}

SL_PUBLIC int sd_uid_is_on_seat(uid_t uid, int require_active, const char *seat)
{
        char path[PATH_MAX], word[16], *s = NULL;
        int r;

        if (!sl_uid_valid(uid))
                return -EINVAL;
        r = seat_file(seat, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, require_active ? "ACTIVE_UID" : "UIDS", &s, NULL);
        /* A record that is refused puts nobody on the seat. */
        if (r == -ENOENT || sl_env_refused(r))
                return 0;
        if (r < 0)
                return r;
        snprintf(word, sizeof(word), "%u", (unsigned)uid);
        r = sl_word_in(s, word);
        free(s);
        return r;
}

SL_PUBLIC int sd_seat_get_active(const char *seat, char **session, uid_t *uid)
{
        char path[PATH_MAX], *s = NULL, *t = NULL;
        int r;

        if (!session && !uid)
                return -EINVAL;
        r = seat_file(seat, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "ACTIVE", &s, "ACTIVE_UID", &t, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if ((session && !s) || (uid && !t)) {
                r = -ENODATA;
                goto out;
        }
        if (uid && t) {
                r = sl_parse_uid(t, uid);
                if (r < 0)
                        goto out;
        }
        if (session) {
                *session = s;
                s = NULL;
        }
        r = 0;
out:
        free(s);
        free(t);
        return r;
}

SL_PUBLIC int sd_seat_get_sessions(const char *seat, char ***sessions, uid_t **uids, unsigned *n_uids)
{
        char path[PATH_MAX], *sl = NULL, *ul = NULL, **ids = NULL, **uw = NULL;
        uid_t *u = NULL;
        size_t n = 0, nu = 0;
        int r;

        r = seat_file(seat, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, "SESSIONS", &sl, "UIDS", &ul, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (sl) {
                r = sl_strv_split(sl, &ids, &n);
                if (r < 0)
                        goto out;
        }
        if (n > INT_MAX) {
                r = -EOVERFLOW;
                goto out;
        }
        if (uids && (ul || n > 0)) {
                r = ul ? sl_strv_split(ul, &uw, &nu) : 0;
                if (r < 0)
                        goto out;
                if (nu > 0) {
                        u = calloc(nu, sizeof(uid_t));
                        if (!u) {
                                r = -ENOMEM;
                                goto out;
                        }
                }
                /* Each uid must be one, and then there must be one per
                 * session; in that order, as libelogind checks. */
                for (size_t i = 0; i < nu; i++) {
                        r = sl_parse_uid(uw[i], &u[i]);
                        if (r < 0)
                                goto out;
                }
                if (nu != n) {
                        r = -EUCLEAN;
                        goto out;
                }
        }
        if (sessions) {
                *sessions = ids;
                ids = NULL;
        }
        if (uids) {
                *uids = u;
                u = NULL;
        }
        if (n_uids)
                *n_uids = (unsigned)n;
        r = (int)n;
out:
        free(sl);
        free(ul);
        sl_strv_free(ids);
        sl_strv_free(uw);
        free(u);
        return r;
}

SL_PUBLIC int sd_seat_can_multi_session(const char *seat)
{
        /* Every seat can, since systemd 246; libelogind 252 says so
         * without reading anything, and so does this. */
        (void)seat;
        return 1;
}

static int seat_can(const char *seat, const char *key)
{
        char path[PATH_MAX], *s = NULL;
        int r;

        r = seat_file(seat, path, sizeof(path));
        if (r < 0)
                return r;
        r = sl_env_get(path, key, &s, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (!s || !*s) {
                free(s);
                return -ENODATA;
        }
        r = sl_parse_boolean(s);
        free(s);
        return r;
}

SL_PUBLIC int sd_seat_can_tty(const char *seat)
{
        return seat_can(seat, "CAN_TTY");
}

SL_PUBLIC int sd_seat_can_graphical(const char *seat)
{
        return seat_can(seat, "CAN_GRAPHICAL");
}

/* --- listings --------------------------------------------------------- */

/* A temporary or backup file next to a record is not a record. */
static bool hidden_or_backup(const char *name)
{
        static const char *const suffixes[] = {
                "~", ".rpmnew", ".rpmsave", ".rpmorig", ".dpkg-old", ".dpkg-new",
                ".dpkg-tmp", ".dpkg-dist", ".dpkg-bak", ".dpkg-backup", ".dpkg-remove",
                ".ucf-new", ".ucf-old", ".ucf-dist", ".swp", ".bak", ".old", ".new",
        };
        size_t len = strlen(name);

        if (name[0] == '.')
                return true;
        for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
                size_t sl = strlen(suffixes[i]);

                if (len > sl && strcmp(name + len - sl, suffixes[i]) == 0)
                        return true;
        }
        return false;
}

static bool dirent_is_file(const struct dirent *de)
{
        if (de->d_type != DT_REG && de->d_type != DT_LNK && de->d_type != DT_UNKNOWN)
                return false;
        return !hidden_or_backup(de->d_name);
}

/* The record names in dir; 0 and NULL when dir does not exist. Read
 * twice, counting and then copying, so that the array is allocated once;
 * a record that appears between the passes is left for the next call. */
static int list_dir(const char *rel, char ***ret)
{
        char path[PATH_MAX], **l = NULL;
        struct dirent *de;
        size_t n = 0, i = 0;
        DIR *d;
        int r;

        r = sl_path(path, sizeof(path), "%s", rel);
        if (r < 0)
                return r;
        d = opendir(path);
        if (!d) {
                if (errno != ENOENT)
                        return -errno;
                if (ret)
                        *ret = NULL;
                return 0;
        }
        for (errno = 0; (de = readdir(d)); errno = 0)
                if (dirent_is_file(de))
                        n++;
        if (errno || n > INT_MAX) {
                r = errno ? -errno : -EOVERFLOW;
                closedir(d);
                return r;
        }
        if (n == 0 || !ret) {
                closedir(d);
                if (ret)
                        *ret = NULL;
                return (int)n;
        }
        l = calloc(n + 1, sizeof(char *));
        if (!l) {
                closedir(d);
                return -ENOMEM;
        }
        rewinddir(d);
        for (errno = 0; i < n && (de = readdir(d)); errno = 0) {
                if (!dirent_is_file(de))
                        continue;
                l[i] = strdup(de->d_name);
                if (!l[i]) {
                        sl_strv_free(l);
                        closedir(d);
                        return -ENOMEM;
                }
                i++;
        }
        r = errno ? -errno : 0;
        closedir(d);
        if (r < 0) {
                sl_strv_free(l);
                return r;
        }
        if (i == 0) {
                free(l);
                l = NULL;
        }
        *ret = l;
        return (int)i;
}

SL_PUBLIC int sd_get_seats(char ***seats)
{
        return list_dir("/run/systemd/seats/", seats);
}

SL_PUBLIC int sd_get_sessions(char ***sessions)
{
        return list_dir("/run/systemd/sessions/", sessions);
}

SL_PUBLIC int sd_get_uids(uid_t **users)
{
        char **names = NULL;
        uid_t *u = NULL;
        size_t n = 0;
        int r;

        r = list_dir("/run/systemd/users/", &names);
        if (r < 0)
                return r;
        if (names && users) {
                u = malloc(((size_t)r + 1) * sizeof(uid_t));
                if (!u) {
                        sl_strv_free(names);
                        return -ENOMEM;
                }
        }
        for (size_t i = 0; names && names[i]; i++) {
                uid_t uid;

                if (sl_parse_uid(names[i], &uid) < 0)
                        continue;
                if (u)
                        u[n] = uid;
                n++;
        }
        sl_strv_free(names);
        if (users) {
                if (n == 0) {
                        free(u);
                        u = NULL;
                }
                *users = u;
        }
        return (int)n;
}

SL_PUBLIC int sd_get_machine_names(char ***machines)
{
        char **l = NULL;
        size_t n = 0;
        int r;

        r = list_dir("/run/systemd/machines/", &l);
        if (r <= 0 || !l) {
                if (machines)
                        *machines = l;
                return r;
        }
        /* "unit:<name>" entries point at a machine's unit, not at one. */
        for (size_t i = 0; l[i]; i++) {
                if (strncmp(l[i], "unit:", 5) == 0 || !sl_hostname_valid(l[i]))
                        free(l[i]);
                else
                        l[n++] = l[i];
        }
        l[n] = NULL;
        if (machines)
                *machines = l;
        else
                sl_strv_free(l);
        return (int)n;
}

/* --- machines --------------------------------------------------------- */

SL_PUBLIC int sd_machine_get_class(const char *machine, char **clazz)
{
        char path[PATH_MAX], *c = NULL;
        int r;

        if (!clazz)
                return -EINVAL;
        if (machine && strcmp(machine, ".host") == 0) {
                r = sl_strdup_to(&c, "host");
                if (r < 0)
                        return r;
        } else {
                if (!sl_hostname_valid(machine))
                        return -EINVAL;
                r = sl_path(path, sizeof(path), "/run/systemd/machines/%s", machine);
                if (r < 0)
                        return r;
                r = sl_env_get(path, "CLASS", &c, NULL);
                if (r == -ENOENT)
                        return -ENXIO;
                if (r < 0)
                        return r;
                if (!c)
                        return -EIO;
        }
        *clazz = c;
        return 0;
}

SL_PUBLIC int sd_machine_get_ifindices(const char *machine, int **ifindices)
{
        char path[PATH_MAX], *line = NULL, **w = NULL;
        int *idx = NULL;
        size_t n = 0;
        int r;

        if (!sl_hostname_valid(machine))
                return -EINVAL;
        r = sl_path(path, sizeof(path), "/run/systemd/machines/%s", machine);
        if (r < 0)
                return r;
        r = sl_env_get(path, "NETIF", &line, NULL);
        if (r == -ENOENT)
                return -ENXIO;
        if (r < 0)
                return r;
        if (!line) {
                if (ifindices)
                        *ifindices = NULL;
                return 0;
        }
        r = sl_strv_split(line, &w, &n);
        free(line);
        if (r < 0)
                return r;
        if (n > INT_MAX) {
                sl_strv_free(w);
                return -EOVERFLOW;
        }
        if (ifindices && n > 0) {
                idx = calloc(n, sizeof(int));
                if (!idx) {
                        sl_strv_free(w);
                        return -ENOMEM;
                }
        }
        for (size_t i = 0; i < n; i++) {
                int v = 0;

                r = sl_safe_atoi(w[i], &v);
                if (r < 0 || v <= 0) {
                        free(idx);
                        sl_strv_free(w);
                        /* Not an argument error: the record is wrong. */
                        return r == -ERANGE ? r : -EUCLEAN;
                }
                if (idx)
                        idx[i] = v;
        }
        sl_strv_free(w);
        if (ifindices)
                *ifindices = idx;
        return (int)n;
}

/* --- monitor ---------------------------------------------------------- */

/*
 * A monitor is an inotify descriptor, handed out as the pointer
 * fd + 1 so that fd 0 is not NULL, as in sd-login. It wakes when a
 * record is renamed into place or removed: logind writes each one to a
 * temporary file and renames it over the old, so a rename is how a
 * change shows.
 */
static int monitor_fd(sd_login_monitor *m)
{
        return (int)((unsigned long)m - 1);
}

SL_PUBLIC int sd_login_monitor_new(const char *category, sd_login_monitor **ret)
{
        static const struct {
                const char *name, *dir;
        } cats[] = {
                { "seat",    "/run/systemd/seats/" },
                { "session", "/run/systemd/sessions/" },
                { "uid",     "/run/systemd/users/" },
                { "machine", "/run/systemd/machines/" },
        };
        bool any = false;
        int fd;

        if (!ret)
                return -EINVAL;
        fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd < 0)
                return -errno;
        for (size_t i = 0; i < sizeof(cats) / sizeof(cats[0]); i++) {
                char path[PATH_MAX];
                int r;

                if (category && strcmp(category, cats[i].name) != 0)
                        continue;
                r = sl_path(path, sizeof(path), "%s", cats[i].dir);
                if (r >= 0 && inotify_add_watch(fd, path, IN_MOVED_TO | IN_DELETE) < 0)
                        r = -errno;
                if (r < 0) {
                        close(fd);
                        return r;
                }
                any = true;
        }
        if (!any) {
                close(fd);
                return -EINVAL;
        }
        *ret = (sd_login_monitor *)(unsigned long)(fd + 1);
        return 0;
}

SL_PUBLIC sd_login_monitor *sd_login_monitor_unref(sd_login_monitor *m)
{
        if (m)
                close(monitor_fd(m));
        return NULL;
}

SL_PUBLIC int sd_login_monitor_flush(sd_login_monitor *m)
{
        char buf[4096];

        if (!m)
                return -EINVAL;
        for (;;) {
                ssize_t n = read(monitor_fd(m), buf, sizeof(buf));

                if (n > 0)
                        continue;
                if (n < 0 && errno == EINTR)
                        continue;
                if (n < 0 && errno != EAGAIN)
                        return -errno;
                return 0;
        }
}

SL_PUBLIC int sd_login_monitor_get_fd(sd_login_monitor *m)
{
        if (!m)
                return -EINVAL;
        return monitor_fd(m);
}

SL_PUBLIC int sd_login_monitor_get_events(sd_login_monitor *m)
{
        if (!m)
                return -EINVAL;
        return POLLIN;
}

SL_PUBLIC int sd_login_monitor_get_timeout(sd_login_monitor *m, uint64_t *timeout_usec)
{
        if (!m || !timeout_usec)
                return -EINVAL;
        *timeout_usec = UINT64_MAX;
        return 0;
}
