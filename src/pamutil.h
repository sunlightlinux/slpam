/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_PAMUTIL_H
#define SLPAM_PAMUTIL_H

#include <stdbool.h>
#include <stdint.h>

#include <security/pam_modules.h>

/*
 * The small things every part of the module does with a PAM handle:
 * reading items and variables, exporting variables, and keeping data in
 * the handle between open_session and close_session.
 */

/*
 * The names under which the module keeps data in the handle. "slinit."
 * so they cannot collide with pam_systemd's "systemd." ones in a stack
 * that, during a migration, loads both.
 */
#define SLPAM_DATA_SESSION_ID "slinit.session-id"   /* the session this handle created */
#define SLPAM_DATA_INHIBIT_FD "slinit.inhibit-fd"   /* the inhibitor lock */
#define SLPAM_DATA_SESSION_FD "slinit.session-fd"   /* an old logind's session FIFO */
#define SLPAM_DATA_SESSION_VARLINK "slinit.session-varlink" /* set: it was created over Varlink */
#define SLPAM_DATA_APPLIED "slinit.applied"         /* the line that applied the user record's umask and limits */
#define SLPAM_DATA_NICE "slinit.nice"               /* set: the user record's nice level was applied */
#define SLPAM_DATA_OSC_FD "slinit.osc-context-fd"   /* the terminal the start marker went to */
#define SLPAM_DATA_OSC_ID "slinit.osc-context-id"   /* and the id it carried */

/* pam_set_data takes a pointer; an fd is stored off by one so 0 is not NULL. */
#define SLPAM_FD_TO_PTR(fd) ((void *) (intptr_t) ((fd) + 1))
#define SLPAM_PTR_TO_FD(p) ((int) (intptr_t) (p) - 1)

#define SLPAM_ELEMENTSOF(a) (sizeof(a) / sizeof((a)[0]))

/*
 * The module is built -fvisibility=hidden so nothing internal escapes,
 * and PAM_EXTERN is only `extern` — it carries no visibility of its
 * own. Without this attribute the two service functions are compiled
 * STV_HIDDEN and the version script cannot un-hide them: the object
 * loads and exports nothing, so dlopen succeeds and PAM then cannot
 * find a single entry point. `make check` exists because that failure
 * is silent at build time. systemd and elogind carry the same
 * attribute as their `_public_` macro.
 */
#define SLPAM_PUBLIC __attribute__((visibility("default")))

/* "" for NULL, for a D-Bus string argument or a log line. */
static inline const char *slpam_nz(const char *s)
{
        return s != NULL ? s : "";
}

static inline bool slpam_empty(const char *s)
{
        return s == NULL || *s == '\0';
}

/*
 * The PAM environment first, then the process's own, then fallback (a
 * module argument, at every caller). Empty counts as unset. A service
 * started with XDG_SESSION_CLASS=greeter in its environment gets a
 * greeter session without its PAM stack being rewritten; secure_getenv
 * because the module runs inside su and sudo.
 *
 * With debug, says which of the three the value came from, as
 * pam_systemd does since v263-rc1: "why is this session a greeter" is the
 * question it answers.
 */
const char *slpam_env(pam_handle_t *handle, bool debug, const char *key, const char *fallback);

/* A string PAM item, or NULL. */
const char *slpam_item(pam_handle_t *handle, int type);

/*
 * s if it can go into a D-Bus message, else NULL, logged with `what`.
 * D-Bus strings are UTF-8, and libdbus does not return an error for one
 * that is not: it calls abort(), in whatever process loaded this module. A
 * host name from reverse DNS or a variable somebody set is enough to get
 * there, so everything that came from outside passes through here first.
 */
const char *slpam_utf8(pam_handle_t *handle, const char *what, const char *s);
/*
 * The same function refuses a control character too (a newline, a tab,
 * DEL), logged the same way. None belongs in a session's description, and
 * a daemon that writes these strings into an env-file record unquoted (as
 * slinit-logind did up to 4.8.0) would read a newline as the start of a
 * line of its own, which could forge the record's UID= or ACTIVE=.
 */

/*
 * Sets key in the PAM environment, or with no value removes it: a
 * variable left over from an earlier module must not describe a session
 * this one did not give it. A PAM error code.
 */
int slpam_put(pam_handle_t *handle, const char *key, const char *value);

/*
 * pam_set_data cleanups: free(3) the data, or close the fd stored in it.
 * The fd is left alone at a pam_end() with PAM_DATA_SILENT, which asks to
 * free memory only: see there.
 */
void slpam_cleanup_free(pam_handle_t *handle, void *data, int status);
void slpam_cleanup_close(pam_handle_t *handle, void *data, int status);

/*
 * Stores a copy of fd, above stdio and close-on-exec, in the handle under
 * name; the caller keeps its own. A PAM error code.
 */
int slpam_keep_fd(pam_handle_t *handle, const char *name, int fd);

#endif
