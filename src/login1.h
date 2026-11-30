/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_LOGIN1_H
#define SLPAM_LOGIN1_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include <security/pam_modules.h>

#include <dbus/dbus.h>

#include "context.h"
#include "resources.h"

/*
 * The client side of org.freedesktop.login1.Manager, as much of it as a
 * login needs: CreateSession, ReleaseSession and Inhibit. libdbus-1, not
 * sd-bus; README.md, "Decisions", says why.
 *
 * Every call is synchronous and bounded by SLPAM_CALL_TIMEOUT_MS. Every
 * failure is logged here, through the handle, with the daemon's own
 * message; the caller only decides what the failure means for the login.
 */

#define SLPAM_LOGIN1_DEST "org.freedesktop.login1"
#define SLPAM_LOGIN1_PATH "/org/freedesktop/login1"
#define SLPAM_LOGIN1_IFACE "org.freedesktop.login1.Manager"
#define SLPAM_LOGIN1_SESSION_BUSY "org.freedesktop.login1.SessionBusy"

/* How long a login waits for slinit-logind before giving up. */
#define SLPAM_CALL_TIMEOUT_MS 25000

/*
 * How long connecting to the bus may take, authentication and Hello
 * together. A healthy dbus-daemon answers in milliseconds; this bounds a
 * wedged one, which libdbus on its own would wait on for ever.
 */
#define SLPAM_CONNECT_TIMEOUT_MS 10000

/*
 * A private connection to the system bus at the compiled-in address, or
 * NULL (logged). The address is never read from the environment: see
 * login1.c. Private, not shared: the login process may use the bus for
 * something else, and closing a shared connection here would close it
 * under them.
 */
DBusConnection *slpam_bus_open(pam_handle_t *handle);
void slpam_bus_close(DBusConnection *conn);

/* What CreateSession answered. Every string is malloc'd. */
struct slpam_session {
        char *id;
        char *path;
        char *runtime;
        char *seat;
        uint32_t uid;
        uint32_t vtnr;
        bool existing;
        /*
         * The reply's fd when it is a FIFO, -1 otherwise. A logind older
         * than systemd v258 — elogind among them — ends the session when
         * that FIFO is closed, so it must outlive the login; since v258,
         * and slinit-logind 3.16, the fd is a placeholder and is closed.
         */
        int fifo_fd;
};

void slpam_session_clear(struct slpam_session *s);

enum {
        SLPAM_CREATE_FAILED = -1,
        SLPAM_CREATE_OK = 0,
        /* SessionBusy: the caller is in a session already, nothing opened. */
        SLPAM_CREATE_BUSY = 1,
};

/*
 * Registers a session for uid, described by c, with this process as its
 * leader. CreateSessionWithPIDFD names the leader by a pidfd, so a pid
 * recycled between here and slinit-logind cannot make another process the
 * leader; slinit-logind before 3.16 does not have it, and the call then
 * falls back to CreateSession with the pid, as pam_systemd does against an
 * older logind.
 *
 * The fd in the reply is closed here unless it is a FIFO (see fifo_fd):
 * since systemd v258 and slinit-logind 3.16 a session ends with its
 * leader, and the fd is a placeholder.
 *
 * props are the session's properties (resources.h), n_props of them.
 *
 * SLPAM_CREATE_OK fills *out; anything else leaves it zeroed.
 *
 * c->session_class may change: a daemon that does not know one of the
 * classes systemd v256 added (elogind 252, systemd-logind before v256)
 * refuses it, and the session is then registered, and its class
 * exported, as the class it falls back to (slpam_class_fallback()).
 */
int slpam_login1_create_session(pam_handle_t *handle, DBusConnection *conn,
                                struct slpam_context *c, uid_t uid,
                                const struct slpam_property *props, size_t n_props,
                                struct slpam_session *out);

/* ReleaseSession(id). A PAM error code. */
int slpam_login1_release_session(pam_handle_t *handle, DBusConnection *conn, const char *id);

/*
 * Inhibit(what, who, why, mode). The lock is the fd returned in *fd, held
 * until it is closed. 0, or -1 (logged as a warning: a lock the login
 * cannot get does not stop the login).
 */
int slpam_login1_inhibit(pam_handle_t *handle, DBusConnection *conn, const char *what,
                         const char *who, const char *why, const char *mode, int *fd);

#endif
