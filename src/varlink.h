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
 * nothing listens on it, its queue is full, the request did not go out
 * whole, or the daemon answers that it has no such method or interface —
 * the call returns SLPAM_CREATE_NO_VARLINK (or SLPAM_RELEASE_NO_VARLINK)
 * and the caller uses D-Bus. Once the whole request has gone out, the
 * daemon may have created the session, so anything that goes wrong after
 * that (no answer in time, a connection closed, a reply that is not JSON,
 * too large or missing what it must carry) fails the call, logged, as a
 * D-Bus call that times out does: retrying over D-Bus could register a
 * second session for one login.
 */

/* CreateSession's outcomes, besides login1.h's SLPAM_CREATE_*: use D-Bus. */
#define SLPAM_CREATE_NO_VARLINK 2

/*
 * As slpam_login1_create_session(), over Varlink: SLPAM_CREATE_OK with
 * *out filled (path NULL, fifo_fd -1, existing false: a caller that is in
 * a session already is told so, AlreadySessionMember, which is
 * SLPAM_CREATE_BUSY), SLPAM_CREATE_BUSY, SLPAM_CREATE_FAILED (logged), or
 * SLPAM_CREATE_NO_VARLINK. A class the daemon refuses
 * (org.varlink.service.InvalidParameter, parameter Class) is retried as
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
                                 const char *extra, struct slpam_session *out);

/* ReleaseSession's outcomes: a PAM code, or use D-Bus. */
#define SLPAM_RELEASE_NO_VARLINK (-1)

/*
 * ReleaseSession(id) over Varlink: PAM_SUCCESS, PAM_SESSION_ERR (logged),
 * or SLPAM_RELEASE_NO_VARLINK when the daemon cannot have received it.
 */
int slpam_varlink_release_session(pam_handle_t *handle, bool debug, const char *id);

#endif
