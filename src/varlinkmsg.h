/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_VARLINKMSG_H
#define SLPAM_VARLINKMSG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "context.h"

/*
 * The messages of io.systemd.Login, the Varlink interface systemd-logind
 * serves on /run/systemd/io.systemd.Login and pam_systemd registers a
 * session through before it tries D-Bus: building the two calls the
 * module makes and reading their replies. Written for this module from
 * the interface's description (systemd's varlink-io.systemd.Login.c) and
 * pam_systemd's behaviour; nothing here is taken from systemd.
 *
 * Pure: no PAM, no socket. varlink.c sends what is built here and hands
 * back what it received; `make test` checks both directions.
 *
 * A Varlink message is one JSON object followed by a NUL byte. The
 * builders return the whole message, NUL included, so the length they
 * report is what goes on the wire.
 */

/* io.systemd.Login and the generic org.varlink.service errors the module tells apart. */
#define SLPAM_VARLINK_ALREADY_MEMBER "io.systemd.Login.AlreadySessionMember"
#define SLPAM_VARLINK_VT_TAKEN "io.systemd.Login.VirtualTerminalAlreadyTaken"
#define SLPAM_VARLINK_METHOD_NOT_FOUND "org.varlink.service.MethodNotFound"
#define SLPAM_VARLINK_INTERFACE_NOT_FOUND "org.varlink.service.InterfaceNotFound"
#define SLPAM_VARLINK_INVALID_PARAMETER "org.varlink.service.InvalidParameter"

/* A reply larger than this is refused unread: logind's is a few hundred bytes. */
#define SLPAM_VARLINK_MAX_REPLY ((size_t) 64 * 1024)

/*
 * The session leader, as systemd names a process over Varlink: its pid,
 * and, when the kernel has pidfs, the inode number of a pidfd for it with
 * the boot it belongs to, which together cannot be recycled the way a pid
 * can. pidfd_id 0 leaves both out, as pam_systemd does without pidfs.
 */
struct slpam_varlink_pid {
        pid_t pid;
        uint64_t pidfd_id;
        char boot_id[33];       /* 32 lowercase hex digits, or "" */
};

/*
 * /proc/sys/kernel/random/boot_id ("8-4-4-4-12" hex, a newline after it)
 * as systemd writes a boot id in JSON: 32 lowercase hex digits, no dashes.
 * False, out untouched, for anything else.
 */
bool slpam_varlink_boot_id(const char *text, char out[33]);

/*
 * io.systemd.Login.CreateSession for uid, described by c, led by pid.
 * Strings are sent only when non-empty and VTNr only when non-zero, as
 * pam_systemd sends them; Type and Class are enums, with '_' for '-'
 * (user-early is user_early). extra is XDG_SESSION_EXTRA_DEVICE_ACCESS
 * (udev xaccess ids, not paths), split on ':' as pam_systemd splits it,
 * empty elements dropped, nothing else checked; it is
 * sent as ExtraDeviceAccess only when something is left. Every string is
 * escaped. The message, malloc'd, NUL-terminated, with *len counting the
 * NUL; NULL when out of memory.
 */
char *slpam_varlink_create_request(const struct slpam_context *c, uid_t uid,
                                   const struct slpam_varlink_pid *pid, const char *extra, size_t *len);

/* io.systemd.Login.ReleaseSession for id; as above. */
char *slpam_varlink_release_request(const char *id, size_t *len);

/* What a reply said. Every string is malloc'd. */
struct slpam_varlink_reply {
        char *error;            /* the error's name, NULL for a reply */
        char *parameter;        /* org.varlink.service.InvalidParameter's "parameter", if given */
        /* CreateSession's reply, when parsed as one and error is NULL. */
        char *id;
        char *runtime;
        char *seat;             /* NULL when the session has none */
        uint32_t uid;
        uint32_t vtnr;
        /*
         * The one field a refused reply may leave, with -EINVAL: the Id of a
         * session that was made and that this login cannot use, for the
         * caller to log and, if slpam_session_id_releasable(), release.
         */
        char *lost;
};

void slpam_varlink_reply_clear(struct slpam_varlink_reply *r);

/*
 * Reads one reply: text[0..len), without its NUL. 0 with *out filled, or
 * -EINVAL (err says why), -E2BIG, -ENOMEM with *out zeroed but for lost.
 *
 * The reply must be an object; "error", when present, a string;
 * "parameters", when present and not null, an object. A reply that sets
 * "continues" is refused: no call here asks for more than one.
 *
 * With session, a reply that is not an error must carry what
 * pam_systemd requires of CreateSession's, checked as strictly as the
 * D-Bus path checks its own: Id a session id (letters and digits, as
 * systemd's session_id_valid(), at most 64 of them), RuntimePath an
 * absolute path, UID a uid (not -1); Seat, when not null, a string and
 * VTNr, when not null, a number that fits 32 bits. No string may hold a
 * control character: each one ends up in the PAM environment. Members
 * this does not know are ignored, as pam_systemd ignores them.
 */
int slpam_varlink_parse_reply(const char *text, size_t len, bool session,
                              struct slpam_varlink_reply *out, char *err, size_t errlen);

/*
 * A session id as systemd-logind makes them: 1 to 64 ASCII letters and
 * digits, and not self or auto, which a logind reads as the caller's own
 * session and as its user's.
 */
bool slpam_varlink_session_id_ok(const char *id);

/*
 * Whether ReleaseSession may be sent an id that is not one, to end the
 * session a daemon has just made under it. The daemon gets back what it
 * sent, and one that does not know it says so. Not when it is empty, self
 * or auto: that names another session than the one meant. Not over 255
 * bytes either, which is no id but a daemon gone wrong.
 */
bool slpam_session_id_releasable(const char *id);

#endif
