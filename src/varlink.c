/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>

#include <security/pam_ext.h>

#include "unixsock.h"
#include "varlink.h"
#include "varlinkmsg.h"

/*
 * Where io.systemd.Login is. Fixed when the module is built and never
 * read from the environment, like the bus address (login1.c).
 */
#ifndef SLPAM_VARLINK_LOGIN_ADDRESS
#define SLPAM_VARLINK_LOGIN_ADDRESS "/run/systemd/io.systemd.Login"
#endif

/* pidfs's f_type: a pidfd's inode number names its process only there. */
#define SLPAM_PIDFS_MAGIC 0x50494446

enum {
        CALL_OK,        /* a reply, which may be an error */
        CALL_ABSENT,    /* the daemon cannot have acted on it: use D-Bus */
        CALL_UNREAD,    /* as CALL_ABSENT, and there was a daemon, which has gone */
        CALL_FAILED,    /* logged; the daemon may have acted on it */
};

static long long now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * Waits for events on fd until deadline. 1 ready, 0 the deadline passed,
 * -1 with errno for anything else. When the deadline has passed it still
 * looks, without waiting: a process that was stopped, and whose poll() a
 * signal ended, may have the reply here, with the id of a session in it.
 * What is read or sent after that is bounded by the size of the message.
 */
static int wait_for(int fd, short events, long long deadline)
{
        for (;;) {
                struct pollfd p = { .fd = fd, .events = events };
                long long left = deadline - now_ms();
                int r;

                if (left <= 0)
                        return poll(&p, 1, 0) > 0;
                r = poll(&p, 1, left > 60000 ? 60000 : (int) left);
                if (r > 0)
                        return 1;
                if (r < 0 && errno != EINTR)
                        return -1;
        }
}

/*
 * The connection, or -1 when there is nothing to talk to (logged at
 * debug when that is simply because no Varlink service is there, as a
 * warning when something is there and will not take a connection).
 * Without blocking: a daemon whose listen queue is full gets EAGAIN at
 * once, as bus_accepting() in login1.c gets it from dbus-daemon. quiet
 * logs nothing: for a caller that asks again and again.
 */
static int open_socket(pam_handle_t *handle, bool debug, bool quiet)
{
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        int fd, r;

        if (strlen(SLPAM_VARLINK_LOGIN_ADDRESS) >= sizeof(sa.sun_path)) {
                pam_syslog(handle, LOG_WARNING, "the Varlink address %s is too long, using D-Bus",
                           SLPAM_VARLINK_LOGIN_ADDRESS);
                return -1;
        }
        strcpy(sa.sun_path, SLPAM_VARLINK_LOGIN_ADDRESS);
        fd = slpam_unix_socket(SOCK_NONBLOCK);
        if (fd < 0) {
                pam_syslog(handle, LOG_WARNING, "cannot make a Varlink socket, using D-Bus: %s",
                           strerror(errno));
                return -1;
        }
        do
                r = connect(fd, (struct sockaddr *) &sa, sizeof(sa));
        while (r < 0 && errno == EINTR);
        if (r == 0)
                return fd;
        if (quiet) {
                close(fd);
                return -1;
        }
        switch (errno) {
        case ENOENT:
        case ECONNREFUSED:
        case ENOTSOCK:
        case ENOTDIR:
                /* No Varlink login service here: slinit-logind before it had one, or elogind. */
                if (debug)
                        pam_syslog(handle, LOG_DEBUG, "no Varlink login service at %s (%s), using D-Bus",
                                   SLPAM_VARLINK_LOGIN_ADDRESS, strerror(errno));
                break;
        case EAGAIN:
                pam_syslog(handle, LOG_WARNING,
                           "the login daemon's Varlink socket %s is not accepting connections "
                           "(its listen queue is full), using D-Bus", SLPAM_VARLINK_LOGIN_ADDRESS);
                break;
        default:
                pam_syslog(handle, LOG_WARNING, "cannot connect to %s, using D-Bus: %s",
                           SLPAM_VARLINK_LOGIN_ADDRESS, strerror(errno));
        }
        close(fd);
        return -1;
}

/*
 * Sends msg (len bytes, its NUL included) and reads one reply into *rep,
 * zeroed unless CALL_OK, but for rep->lost with CALL_FAILED.
 * The daemon acts on a call only once it has its NUL, so until the last
 * byte has gone out a failure is CALL_ABSENT; after that it is
 * CALL_FAILED, unless the kernel says the call was never read.
 *
 * lost, or NULL, remembers such a call: which process it was sent to, and
 * until when its reply would have been waited for. With a deadline in it
 * already this call is that one made again, quietly, and has no more time
 * than the first had; with less than SLPAM_REPEAT_MIN_MS of it left, it is
 * not made.
 */
static int call(pam_handle_t *handle, bool debug, const char *method, const char *msg, size_t len,
                bool session, struct slpam_varlink_lost *lost, struct slpam_varlink_reply *rep)
{
        const bool again = lost != NULL && lost->deadline > 0;
        struct ucred peer;
        socklen_t peer_len = sizeof(peer);
        long long deadline;
        char *buf = NULL;
        size_t off = 0, got = 0, end = 0;
        char err[128];
        int fd, r = CALL_FAILED, e;

        memset(rep, 0, sizeof(*rep));
        if (again && lost->deadline - now_ms() < SLPAM_REPEAT_MIN_MS)
                return CALL_ABSENT;
        fd = open_socket(handle, debug, again);
        if (fd < 0)
                return CALL_ABSENT;
        /*
         * Who was listening when this connected; the pid is 0 if it cannot
         * be told from here. Only root can put a socket in /run/systemd, so
         * another user there means that something is wrong with the
         * directory, and what this user answers would become the login's
         * session, seat and VT. This process's own user is one it has
         * nothing to fear from: a test build not run by root.
         */
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) < 0) {
                peer.pid = 0;
                peer.uid = (uid_t) -1;
        }
        if (peer.uid != 0 && peer.uid != geteuid()) {
                if (!again)
                        pam_syslog(handle, LOG_WARNING, "%s is served by uid %u, not by root, using D-Bus",
                                   SLPAM_VARLINK_LOGIN_ADDRESS, (unsigned) peer.uid);
                close(fd);
                return CALL_ABSENT;
        }

        /*
         * One byte over the limit, to tell a reply that fits from one that
         * does not. Before the call goes out: without it the answer, and
         * the session's id with it, could not be read.
         */
        buf = malloc(SLPAM_VARLINK_MAX_REPLY + 1);
        if (buf == NULL) {
                pam_syslog(handle, LOG_WARNING, "out of memory for the %s reply, using D-Bus", method);
                close(fd);
                return CALL_ABSENT;
        }

        deadline = now_ms() + SLPAM_CONNECT_TIMEOUT_MS;
        if (again && lost->deadline < deadline)
                deadline = lost->deadline;
        while (off < len) {
                ssize_t n = send(fd, msg + off, len - off, MSG_NOSIGNAL);

                if (n > 0) {
                        off += (size_t) n;
                        continue;
                }
                if (n < 0 && errno == EINTR)
                        continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        int w = wait_for(fd, POLLOUT, deadline);

                        if (w > 0)
                                continue;
                        if (w == 0) {
                                pam_syslog(handle, LOG_WARNING,
                                           "the login daemon did not take %s over Varlink within %d ms, "
                                           "using D-Bus", method, SLPAM_CONNECT_TIMEOUT_MS);
                                r = CALL_ABSENT;
                                goto out;
                        }
                }
                /* Closed between the connect and here: no more read than below. */
                if (n < 0 && (errno == EPIPE || errno == ECONNRESET)) {
                        deadline = now_ms() + SLPAM_CALL_TIMEOUT_MS;
                        goto unread;
                }
                pam_syslog(handle, LOG_WARNING, "cannot send %s over Varlink, using D-Bus: %s", method,
                           n < 0 ? strerror(errno) : "nothing written");
                r = CALL_ABSENT;
                goto out;
        }

        deadline = now_ms() + SLPAM_CALL_TIMEOUT_MS;
        if (again && lost->deadline < deadline)
                deadline = lost->deadline;
        for (;;) {
                char *nul;
                ssize_t n;
                int w;

                if (got > SLPAM_VARLINK_MAX_REPLY) {
                        pam_syslog(handle, LOG_ERR, "the %s reply is larger than %zu bytes", method,
                                   SLPAM_VARLINK_MAX_REPLY);
                        goto out;
                }
                n = recv(fd, buf + got, SLPAM_VARLINK_MAX_REPLY + 1 - got, 0);
                if (n > 0) {
                        nul = memchr(buf + got, '\0', (size_t) n);
                        got += (size_t) n;
                        if (nul != NULL) {
                                end = (size_t) (nul - buf);
                                break;
                        }
                        continue;
                }
                if (n == 0) {
                        pam_syslog(handle, LOG_ERR, "the login daemon closed the Varlink connection "
                                                    "without answering %s", method);
                        goto out;
                }
                if (errno == EINTR)
                        continue;
                /*
                 * What a unix socket answers when the other end closed it
                 * with data still unread, or closed its listening socket
                 * before accepting it: a login daemon restarted while this
                 * login waited in its queue. One call goes out on a
                 * connection, so what was left unread ends with its NUL,
                 * and the daemon cannot have acted on it. An end of file
                 * above says the opposite: it read it all.
                 */
                if (errno == ECONNRESET && got == 0)
                        goto unread;
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        pam_syslog(handle, LOG_ERR, "cannot read the %s reply: %s", method, strerror(errno));
                        goto out;
                }
                w = wait_for(fd, POLLIN, deadline);
                if (w == 0) {
                        pam_syslog(handle, LOG_ERR, "the login daemon did not answer %s over Varlink "
                                                    "within %d ms", method, SLPAM_CALL_TIMEOUT_MS);
                        goto out;
                }
                if (w < 0) {
                        pam_syslog(handle, LOG_ERR, "cannot read the %s reply: %s", method, strerror(errno));
                        goto out;
                }
        }

        err[0] = '\0';
        e = slpam_varlink_parse_reply(buf, end, session, rep, err, sizeof(err));
        /*
         * Once more, with what the first reading took free again: the reply
         * is all there is to know a session by that may have been made.
         */
        if (e == -ENOMEM)
                e = slpam_varlink_parse_reply(buf, end, session, rep, err, sizeof(err));
        if (e == -ENOMEM)
                pam_syslog(handle, LOG_ERR, "out of memory reading the %s reply", method);
        else if (e < 0)
                pam_syslog(handle, LOG_ERR, "cannot read the %s reply: %s", method,
                           e == -E2BIG ? "too large" : err);
        else {
                if (debug)
                        pam_syslog(handle, LOG_DEBUG, "%s answered over Varlink%s%s", method,
                                   rep->error != NULL ? " with " : "", rep->error != NULL ? rep->error : "");
                r = CALL_OK;
        }
        goto out;

unread:
        if (!again)
                pam_syslog(handle, LOG_WARNING, "the login daemon closed the Varlink connection "
                                                "without reading %s", method);
        r = CALL_UNREAD;
        if (lost != NULL) {
                lost->server = peer.pid;
                if (!again)
                        lost->deadline = deadline;
        }
out:
        free(buf);
        close(fd);
        return r;
}

/*
 * The inode number of a pidfd for this process, as systemd names a
 * process to another: only on pidfs, where it is unique for the boot. A
 * file handle (Linux 6.14) gives it in 64 bits everywhere; fstat gives
 * the same number where ino_t has 64 bits. 0 when neither can.
 */
static uint64_t self_pidfd_id(void)
{
        int fd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        union {
                struct file_handle fh;
                unsigned char raw[sizeof(struct file_handle) + sizeof(uint64_t)];
        } h;
        struct statfs sfs;
        struct stat st;
        uint64_t id = 0;
        int mnt;

        if (fd < 0)
                return 0;
        if (fstatfs(fd, &sfs) < 0 || (unsigned long) sfs.f_type != SLPAM_PIDFS_MAGIC)
                goto out;
        memset(&h, 0, sizeof(h));
        h.fh.handle_bytes = sizeof(uint64_t);
        if (name_to_handle_at(fd, "", &h.fh, &mnt, AT_EMPTY_PATH) == 0 && h.fh.handle_bytes == sizeof(id))
                memcpy(&id, h.fh.f_handle, sizeof(id));
        else if (sizeof(st.st_ino) == sizeof(id) && fstat(fd, &st) == 0)
                id = (uint64_t) st.st_ino;
out:
        close(fd);
        return id;
}

/* This process, as the session's leader, named as pam_systemd names it. */
static void self_pid(struct slpam_varlink_pid *pid)
{
        char text[64];
        ssize_t n;
        int fd;

        memset(pid, 0, sizeof(*pid));
        pid->pid = getpid();
        pid->pidfd_id = self_pidfd_id();
        if (pid->pidfd_id == 0)
                return;
        /* The id only means something with the boot it belongs to. */
        fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOCTTY);
        if (fd < 0) {
                pid->pidfd_id = 0;
                return;
        }
        n = read(fd, text, sizeof(text) - 1);
        close(fd);
        if (n <= 0) {
                pid->pidfd_id = 0;
                return;
        }
        text[n] = '\0';
        if (!slpam_varlink_boot_id(text, pid->boot_id))
                pid->pidfd_id = 0;
}

static bool error_is(const struct slpam_varlink_reply *rep, const char *name)
{
        return rep->error != NULL && strcmp(rep->error, name) == 0;
}

static bool no_such_method(const struct slpam_varlink_reply *rep)
{
        return error_is(rep, SLPAM_VARLINK_METHOD_NOT_FOUND) || error_is(rep, SLPAM_VARLINK_INTERFACE_NOT_FOUND);
}

int slpam_varlink_create_session(pam_handle_t *handle, bool debug, struct slpam_context *c, uid_t uid,
                                 const char *extra, struct slpam_varlink_lost *lost,
                                 struct slpam_session *out)
{
        struct slpam_varlink_pid pid;
        const char *devices = extra;

        memset(out, 0, sizeof(*out));
        out->fifo_fd = -1;
        self_pid(&pid);

        /*
         * At most: the call, the call as the class the first one falls
         * back to, and the call without the extra devices.
         */
        for (int attempt = 0; attempt < 3; attempt++) {
                struct slpam_varlink_reply rep;
                const char *fallback;
                size_t len;
                char *msg = slpam_varlink_create_request(c, uid, &pid, devices, &len);
                int r;

                if (msg == NULL) {
                        pam_syslog(handle, LOG_ERR, "out of memory building CreateSession");
                        return SLPAM_CREATE_FAILED;
                }
                if (debug && lost->deadline == 0)
                        pam_syslog(handle, LOG_DEBUG, "CreateSession over Varlink at %s%s",
                                   SLPAM_VARLINK_LOGIN_ADDRESS, pid.pidfd_id > 0 ? "" : ", leader by pid only");
                r = call(handle, debug, "CreateSession", msg, len, true, lost, &rep);
                free(msg);
                if (r == CALL_ABSENT)
                        return SLPAM_CREATE_NO_VARLINK;
                if (r == CALL_UNREAD)
                        return SLPAM_CREATE_UNREAD;
                if (r == CALL_FAILED) {
                        /* A reply that names a session, and is no use otherwise: nobody else knows of it. */
                        if (rep.lost != NULL) {
                                const bool release = slpam_session_id_releasable(rep.lost);
                                char esc[128];

                                pam_syslog(handle, LOG_ERR, "the login cannot use session '%s', %sreleasing it",
                                           slpam_escape(esc, sizeof(esc), rep.lost), release ? "" : "not ");
                                if (release) {
                                        out->id = rep.lost;
                                        rep.lost = NULL;
                                }
                                slpam_varlink_reply_clear(&rep);
                        }
                        return SLPAM_CREATE_FAILED;
                }

                if (rep.error == NULL) {
                        out->id = rep.id;
                        out->runtime = rep.runtime;
                        out->seat = rep.seat != NULL ? rep.seat : strdup("");
                        out->uid = rep.uid;
                        out->vtnr = rep.vtnr;
                        rep.id = rep.runtime = rep.seat = NULL;
                        slpam_varlink_reply_clear(&rep);
                        if (out->seat == NULL) {
                                pam_syslog(handle, LOG_ERR, "out of memory reading the CreateSession reply");
                                free(out->runtime);
                                out->runtime = NULL;
                                return SLPAM_CREATE_FAILED;
                        }
                        return SLPAM_CREATE_OK;
                }
                /*
                 * The two that D-Bus calls SessionBusy: su and sudo, inside a
                 * session already, and a VT another session holds.
                 */
                if (error_is(&rep, SLPAM_VARLINK_ALREADY_MEMBER) || error_is(&rep, SLPAM_VARLINK_VT_TAKEN)) {
                        pam_syslog(handle, LOG_NOTICE, "not creating a session: %s", rep.error);
                        slpam_varlink_reply_clear(&rep);
                        return SLPAM_CREATE_BUSY;
                }
                /* A daemon with a Varlink socket and no io.systemd.Login on it. */
                if (no_such_method(&rep)) {
                        if (debug)
                                pam_syslog(handle, LOG_DEBUG, "the Varlink service at %s answered %s, "
                                                              "using D-Bus", SLPAM_VARLINK_LOGIN_ADDRESS, rep.error);
                        slpam_varlink_reply_clear(&rep);
                        return SLPAM_CREATE_NO_VARLINK;
                }
                /* A class this daemon does not know: as over D-Bus (login1.c, call_create). */
                fallback = slpam_class_fallback(c->session_class);
                if (fallback != NULL && error_is(&rep, SLPAM_VARLINK_INVALID_PARAMETER) &&
                    rep.parameter != NULL && strcmp(rep.parameter, "Class") == 0) {
                        pam_syslog(handle, LOG_WARNING,
                                   "the login daemon does not know class %s (%s), "
                                   "registering the session as class %s", c->session_class, rep.error,
                                   fallback);
                        c->session_class = fallback;
                        slpam_varlink_reply_clear(&rep);
                        continue;
                }
                /*
                 * An id the daemon will not take in
                 * XDG_SESSION_EXTRA_DEVICE_ACCESS, which may come from a
                 * lax stack: pam_systemd fails the login here. The access
                 * is an extra; the session is worth more than it, as its
                 * resource limits are over D-Bus (login1.c).
                 */
                if (devices != NULL && error_is(&rep, SLPAM_VARLINK_INVALID_PARAMETER) &&
                    rep.parameter != NULL && strcmp(rep.parameter, "ExtraDeviceAccess") == 0) {
                        pam_syslog(handle, LOG_WARNING,
                                   "the login daemon refused the extra device access list (%s), "
                                   "registering the session without it", devices);
                        devices = NULL;
                        slpam_varlink_reply_clear(&rep);
                        continue;
                }
                pam_syslog(handle, LOG_ERR, "CreateSession failed: %s%s%s", rep.error,
                           rep.parameter != NULL ? ", parameter " : "", rep.parameter != NULL ? rep.parameter : "");
                slpam_varlink_reply_clear(&rep);
                return SLPAM_CREATE_FAILED;
        }
        return SLPAM_CREATE_FAILED;
}

int slpam_varlink_release_session(pam_handle_t *handle, bool debug, const char *id)
{
        struct slpam_varlink_reply rep;
        size_t len;
        char *msg = slpam_varlink_release_request(id, &len);
        int r;

        if (msg == NULL) {
                pam_syslog(handle, LOG_WARNING, "out of memory building ReleaseSession, using D-Bus");
                return SLPAM_RELEASE_NO_VARLINK;
        }
        r = call(handle, debug, "ReleaseSession", msg, len, false, NULL, &rep);
        free(msg);
        if (r == CALL_ABSENT || r == CALL_UNREAD)
                return SLPAM_RELEASE_NO_VARLINK;
        if (r == CALL_FAILED)
                return PAM_SESSION_ERR;
        if (no_such_method(&rep)) {
                slpam_varlink_reply_clear(&rep);
                return SLPAM_RELEASE_NO_VARLINK;
        }
        r = PAM_SUCCESS;
        if (rep.error != NULL) {
                char esc[128];

                pam_syslog(handle, LOG_ERR, "ReleaseSession %s failed: %s", slpam_escape(esc, sizeof(esc), id),
                           rep.error);
                r = PAM_SESSION_ERR;
        }
        slpam_varlink_reply_clear(&rep);
        return r;
}
