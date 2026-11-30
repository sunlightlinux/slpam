/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_CONTEXT_H
#define SLPAM_CONTEXT_H

#include <stdbool.h>
#include <stdint.h>

/*
 * What a session is registered as. Filled from the PAM items, then the
 * module arguments and the XDG_* environment, then completed by
 * slpam_context_settle(), which is pure so it can be tested without PAM
 * or a bus.
 *
 * Strings point into storage owned by the caller (the PAM handle, argv,
 * the environment, or literals); the struct owns nothing.
 */
struct slpam_context {
        const char *service;
        const char *type;
        const char *session_class;
        const char *desktop;
        const char *seat;
        uint32_t vtnr;
        const char *tty;
        const char *display;
        const char *remote_user;
        const char *remote_host;
        bool remote;
        /*
         * XDG_SESSION_INCOMPLETE: the display manager has not finished
         * setting the session up (a password change, a first-login
         * wizard). settle() turns class user into user-incomplete, which
         * the session's owner later upgrades with Session.SetClass("user").
         */
        bool incomplete;
};

/*
 * Applies the rules pam_systemd applies before CreateSession, so that a
 * session looks the same to slinit-logind whichever module registered it:
 *
 *   - a tty containing ':' is an X display put there for utmp: it moves
 *     to display and the tty is dropped;
 *   - cron sets PAM_TTY to "cron" without a terminal: no tty, type
 *     unspecified, class background unless given;
 *   - sshd sets PAM_TTY to "ssh" before it knows whether it will allocate
 *     a pty: no tty, type tty, class user unless given;
 *   - a "/dev/" prefix is dropped;
 *   - a VT number only means something on seat0;
 *   - type defaults to x11 with a display, tty with a tty, else
 *     unspecified; class to background for unspecified, else user;
 *   - remote means a remote host was given and it is not this machine;
 *   - an incomplete session of class user becomes user-incomplete; of
 *     any other class it stays as it is, and the caller says so
 *     (slpam_context_incomplete_ignored()).
 *
 * Seat and VT are not derived from the tty here: slinit-logind does that
 * on CreateSession, as systemd-logind does.
 */
void slpam_context_settle(struct slpam_context *c);

/*
 * After settle(): true when XDG_SESSION_INCOMPLETE was asked for and the
 * class is not one that can be incomplete, which pam_systemd logs and
 * ignores.
 */
bool slpam_context_incomplete_ignored(const struct slpam_context *c);

/*
 * What systemd-logind accepts in CreateSession, and slinit-logind after
 * 4.8.0 with it (manager_create_session_by_bus): a type from its table, a
 * class from its table other than "none" (which the module handles
 * itself, by registering nothing), and a desktop that passes
 * string_is_safe() with globs allowed: no control character, quote or
 * backslash. Empty is accepted by all three. For slpam-audit, which
 * warns about a pam.d line the daemon would refuse.
 */
bool slpam_session_type_known(const char *type);
bool slpam_session_class_known(const char *session_class);
bool slpam_desktop_safe(const char *desktop);

/*
 * The socket a D-Bus address names, when it is one plain unix:path= or
 * unix:abstract= address: the name into out (n bytes), *abstract set, and
 * true. False for anything else (another transport, several addresses,
 * a %-escaped value, a name that does not fit), which the caller then
 * leaves to libdbus alone.
 */
bool slpam_bus_unix_socket(const char *address, char *out, size_t n, bool *abstract);

/* True for the names a remote host takes when it is in fact this machine. */
bool slpam_is_localhost(const char *host);

/*
 * XDG_VTNR as a number: decimal digits and nothing else, or 0. "3abc" and
 * "-1" are not VT numbers, and strtoul would have accepted both.
 */
uint32_t slpam_parse_vtnr(const char *s);

/*
 * The virtual terminal a process has as its controlling tty, read from
 * the contents of its /proc/<pid>/stat, or 0 when it has none or the tty
 * is not a virtual console. Used to place an X display on a VT.
 */
uint32_t slpam_vtnr_from_stat(const char *stat);

#endif
