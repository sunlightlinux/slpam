/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_VARLINK_H
#define SLPAM_VARLINK_H

#include <stdbool.h>
#include <sys/types.h>

#include <security/pam_modules.h>

#include "context.h"
#include "login1.h"

/*
 * The client side of io.systemd.Login, the Varlink interface of the login
 * daemon: CreateSession and ReleaseSession, which pam_systemd tries before
 * D-Bus. It needs no dbus-daemon, so a login does not wait on one that is
 * wedged or has a full queue, and it is the only way the list in
 * XDG_SESSION_EXTRA_DEVICE_ACCESS reaches the daemon.
 *
 * The socket's path is compiled in (SLPAM_VARLINK_LOGIN_ADDRESS, by
 * default /run/systemd/io.systemd.Login) and never read from the
 * environment, as the bus address is not.
 *
 * Each call has a connection of its own, connected without blocking. The
 * request must be written within SLPAM_CONNECT_TIMEOUT_MS and the reply
 * must arrive within SLPAM_CALL_TIMEOUT_MS after it, at most
 * SLPAM_VARLINK_MAX_REPLY bytes.
 *
 * When the daemon cannot have acted on the call — there is no socket,
 * nothing listens on it, or not root, its queue is full, the request did
 * not go out whole, or the daemon answers that it has no such method or interface —
 * the call returns SLPAM_CREATE_NO_VARLINK (or SLPAM_RELEASE_NO_VARLINK)
 * and the caller uses D-Bus. SLPAM_CREATE_UNREAD is the same with one
 * thing more known: there was a daemon, and it went away with the call
 * unread (ECONNRESET), so another one may be on its way. Once the whole
 * request has gone out, the daemon may have created the session, so
 * anything that goes wrong after that (no answer in time, a connection
 * closed, a reply that is not JSON, too large or missing what it must
 * carry) fails the call, logged, as a D-Bus call that times out does:
 * retrying over D-Bus could register a second session for one login.
 */

/* CreateSession's outcomes, besides login1.h's SLPAM_CREATE_*: use D-Bus. */
#define SLPAM_CREATE_NO_VARLINK 2
/* It went away without reading the call; *lost says which, and until when. */
#define SLPAM_CREATE_UNREAD 3

/*
 * A call that was never read. All zero for the first call; passed again
 * as it was left, the call is the same one made again: nothing is logged
 * for a daemon that is still not there, and the reply is waited for no
 * longer than the first call's would have been. With less than
 * SLPAM_REPEAT_MIN_MS of that left the call is not made at all, and the
 * answer is SLPAM_CREATE_NO_VARLINK.
 */
struct slpam_varlink_lost {
        pid_t server;           /* the process that was listening, 0 if unknown */
        long long deadline;     /* CLOCK_MONOTONIC, in milliseconds */
};

/*
 * As slpam_login1_create_session(), over Varlink: SLPAM_CREATE_OK with
 * *out filled (path NULL, fifo_fd -1, existing false: a caller that is in
 * a session already is told so, AlreadySessionMember, which is
 * SLPAM_CREATE_BUSY), SLPAM_CREATE_BUSY, SLPAM_CREATE_FAILED (logged),
 * SLPAM_CREATE_NO_VARLINK or SLPAM_CREATE_UNREAD. After
 * SLPAM_CREATE_FAILED out->id, if not NULL, is a session that was made and
 * that this login cannot use: the caller releases it, as any other, and
 * frees it. Nothing else is left in *out then. A class the daemon
 * refuses (org.varlink.service.InvalidParameter, parameter Class) is retried as
 * the class it falls back to, as over D-Bus, and c->session_class
 * changed. extra is XDG_SESSION_EXTRA_DEVICE_ACCESS, or NULL: udev
 * xaccess ids, sent as given (the daemon decides what an id may be); a
 * list the daemon refuses (InvalidParameter, ExtraDeviceAccess) is
 * dropped and the call retried, logged, where pam_systemd fails it.
 *
 * Resource limits cannot be sent: io.systemd.Login has no properties.
 * The caller uses D-Bus when there are any, as pam_systemd does.
 */
int slpam_varlink_create_session(pam_handle_t *handle, bool debug, struct slpam_context *c, uid_t uid,
                                 const char *extra, struct slpam_varlink_lost *lost,
                                 struct slpam_session *out);

/* ReleaseSession's outcomes: a PAM code, or use D-Bus. */
#define SLPAM_RELEASE_NO_VARLINK (-1)

/*
 * ReleaseSession(id) over Varlink: PAM_SUCCESS, PAM_SESSION_ERR (logged),
 * or SLPAM_RELEASE_NO_VARLINK when the daemon cannot have received it, for
 * want of memory too.
 */
int slpam_varlink_release_session(pam_handle_t *handle, bool debug, const char *id);

#endif
