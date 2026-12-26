/* SPDX-License-Identifier: Apache-2.0 */

/*
 * pam_slinit.so — opens and closes slinit-logind sessions.
 *
 * Replaces pam_elogind.so on a Sunlight Linux system. slinit-logind owns
 * org.freedesktop.login1; this module is the login hook that registers a
 * session on the way in and releases it on the way out.
 *
 * C, not Go, and libdbus-1, not sd-bus. README.md records why, with the
 * measurements behind both. docs/ARCHITECTURE.md maps the source files.
 *
 * This file is the order of things: what open_session does, in what
 * order, and what is undone when a step fails. The steps themselves live
 * in their own files.
 *
 * Only two symbols leave this object; see pam_slinit.sym.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <security/pam_modutil.h>

#include "area.h"
#include "caps.h"
#include "context.h"
#include "display.h"
#include "environment.h"
#include "resources.h"
#include "userrecord.h"
#include "login1.h"
#include "varlink.h"
#include "marker.h"
#include "options.h"
#include "pamutil.h"

static void warn_option(void *userdata, const char *arg, const char *why)
{
        pam_syslog(userdata, LOG_WARNING, "%s: %s, ignoring", why, arg);
}

/* apply_caps: whether the capability sets will be used, or only read past, as at close. */
static void parse_args(pam_handle_t *handle, int argc, const char **argv, bool apply_caps,
                       struct slpam_options *o)
{
        uint64_t all = 0;

        /* /proc is read only for a line that has a capability list on it. */
        for (int i = 0; apply_caps && i < argc; i++)
                if (argv[i] != NULL && strncmp(argv[i], "default-capability-", 19) == 0) {
                        all = slpam_caps_all();
                        break;
                }
        slpam_options_parse(o, argc, argv, all, warn_option, handle);
}

/*
 * default-capability-ambient-set= and default-capability-bounding-set=,
 * applied to the login process so that the session inherits them, in the
 * order pam_systemd applies them. A failure is logged and the login goes
 * on, as there.
 *
 * Unlike pam_systemd there is no default: pam_systemd gives a regular
 * user on a seat CAP_WAKE_ALARM in the ambient set, which only survives
 * into the session where the service manager keeps capabilities across
 * the switch to the user (systemd's user@.service does; login, sshd and
 * a display manager's worker do not), and which replaces whatever pam_cap
 * put in the inheritable set. Sunlight has no user@.service, so the
 * default would be a no-op at best.
 *
 * SLPAM_CAPS_UNSET leaves a set as it is; an empty ambient set lowers
 * whatever is ambient.
 */
static void apply_capabilities(pam_handle_t *handle, const struct slpam_options *o, uint64_t ambient,
                               uint64_t bounding)
{
        /* 0, which every set covers, when there is none to apply. */
        const uint64_t all = bounding != SLPAM_CAPS_UNSET ? slpam_caps_all() : 0;
        int e;

        if (ambient != SLPAM_CAPS_UNSET) {
                ambient &= bounding;
                e = slpam_caps_apply_ambient(ambient);
                if (e < 0)
                        pam_syslog(handle, LOG_ERR, "cannot set the ambient capabilities, ignoring: %s",
                                   strerror(-e));
                else if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "ambient capabilities set to %#llx",
                                   (unsigned long long) ambient);
        }
        if ((bounding & all) != all) {
                e = slpam_caps_drop_bounding(bounding);
                if (e < 0)
                        pam_syslog(handle, LOG_ERR, "cannot set the bounding capabilities, ignoring: %s",
                                   strerror(-e));
                else if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "bounding capabilities limited to %#llx",
                                   (unsigned long long) bounding);
        }
}

/* --- the user record ---------------------------------------------------- */

struct record_where {
        pam_handle_t *handle;
        const char *where;
};

static void record_warn(void *userdata, const char *field, const char *why)
{
        const struct record_where *w = userdata;

        pam_syslog(w->handle, LOG_WARNING, "user record %s: %s: %s, left out", w->where, field, why);
}

/*
 * The user's systemd user record, as pam_systemd finds it: PAM data another
 * module left under "systemd-user-record-<user>" (pam_systemd_homed does),
 * else a drop-in in /etc/userdb and the directories after it. True with
 * *rec filled when there is one that applies.
 *
 * Where pam_systemd fails the login when the record cannot be had, this
 * module logs why and logs the user in without it: on Sunlight the record
 * is a file an administrator wrote, and a typo in it is not worth a locked
 * console. A record whose uid is not the user's is not this user's and is
 * not used; one whose uid cannot be checked keeps what it restricts
 * (slpam_user_record_use()).
 */
static bool load_user_record(pam_handle_t *handle, const struct slpam_options *o, const char *user,
                             const struct passwd *pw, struct slpam_user_record *rec)
{
        struct record_where w = { handle, "" };
        char key[300], err[256] = "", *path = NULL;
        const void *data = NULL;
        int e;

        snprintf(key, sizeof(key), "systemd-user-record-%s", user);
        if (pam_get_data(handle, key, &data) == PAM_SUCCESS && data != NULL) {
                w.where = "from PAM data";
                e = slpam_user_record_parse_here(data, strlen(data), user, rec, record_warn, &w, err,
                                                 sizeof(err));
        } else {
                w.where = user;
                e = slpam_user_record_load(user, rec, &path, record_warn, &w, err, sizeof(err));
                if (path != NULL)
                        w.where = path;
        }
        if (e == -ENOENT) {
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "no user record for %s", user);
                free(path);
                return false;
        }
        if (e < 0) {
                pam_syslog(handle, LOG_WARNING, "user record %s cannot be used (%s), logging in without it",
                           w.where, err[0] != '\0' ? err : strerror(-e));
                free(path);
                return false;
        }
        switch (slpam_user_record_use(rec, pw->pw_uid)) {
        case SLPAM_RECORD_APPLIES:
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "user record %s applies", w.where);
                break;
        case SLPAM_RECORD_RESTRICTS:
                if (rec->uid_unreadable)
                        pam_syslog(handle, LOG_WARNING, "user record %s: its uid is not a uid: only what it "
                                                        "restricts is applied", w.where);
                else
                        pam_syslog(handle, LOG_WARNING, "user record %s gives uid %u on this machine, the user is %u: "
                                                        "only what it restricts is applied",
                                   w.where, (unsigned) rec->uid, (unsigned) pw->pw_uid);
                slpam_user_record_keep_restrictions(rec);
                break;
        case SLPAM_RECORD_NOT_USED:
        default:
                pam_syslog(handle, LOG_WARNING, "user record %s gives uid %u, the user is %u: not used",
                           w.where, (unsigned) (rec->have_uid ? rec->uid : rec->top_uid), (unsigned) pw->pw_uid);
                slpam_user_record_free(rec);
                free(path);
                return false;
        }
        free(path);
        return true;
}

/*
 * systemd's setrlimit_closest(): a hard limit above the one in force needs
 * CAP_SYS_RESOURCE; without it, set the closest the process may.
 */
static int setrlimit_closest(int resource, const struct rlimit *want)
{
        struct rlimit cur, fixed;

        if (setrlimit(resource, want) == 0)
                return 0;
        if (errno != EPERM)
                return -errno;
        if (getrlimit(resource, &cur) < 0)
                return -errno;
        fixed.rlim_max = want->rlim_max == RLIM_INFINITY || want->rlim_max > cur.rlim_max ?
                         cur.rlim_max : want->rlim_max;
        fixed.rlim_cur = want->rlim_cur == RLIM_INFINITY || want->rlim_cur > fixed.rlim_max ?
                         fixed.rlim_max : want->rlim_cur;
        return setrlimit(resource, &fixed) == 0 ? 0 : -errno;
}

static int put_and_log(pam_handle_t *handle, const struct slpam_options *o, const char *assignment)
{
        int r = pam_putenv(handle, assignment);

        if (r != PAM_SUCCESS)
                pam_syslog(handle, LOG_ERR, "cannot set %s: %s", assignment, pam_strerror(handle, r));
        else if (o->debug)
                pam_syslog(handle, LOG_DEBUG, "%s from the user record", assignment);
        return r;
}

/*
 * What pam_systemd's apply_user_record_settings() does is in two halves
 * here. This one is the variables, in its order: the record's
 * environment, $EMAIL, $TZ (an installed zone only), $LANG and $LANGUAGE
 * (an installed locale only). One that cannot be set fails the login, as
 * there.
 */
static int apply_record_environment(pam_handle_t *handle, const struct slpam_options *o,
                                    const struct slpam_user_record *rec)
{
        char *s;
        int r;

        if (rec != NULL) {
                for (char **e = rec->environment; e != NULL && *e != NULL; e++)
                        if ((r = put_and_log(handle, o, *e)) != PAM_SUCCESS)
                                return r;
                if (rec->email_address != NULL) {
                        if (asprintf(&s, "EMAIL=%s", rec->email_address) < 0)
                                return PAM_BUF_ERR;
                        r = put_and_log(handle, o, s);
                        free(s);
                        if (r != PAM_SUCCESS)
                                return r;
                }
                if (rec->time_zone != NULL) {
                        if (!slpam_time_zone_installed(rec->time_zone)) {
                                if (o->debug)
                                        pam_syslog(handle, LOG_DEBUG,
                                                   "time zone %s is not installed, not setting TZ",
                                                   rec->time_zone);
                        } else {
                                if (asprintf(&s, "TZ=:%s", rec->time_zone) < 0)
                                        return PAM_BUF_ERR;
                                r = put_and_log(handle, o, s);
                                free(s);
                                if (r != PAM_SUCCESS)
                                        return r;
                        }
                }
                if (rec->languages != NULL && rec->languages[0] != NULL) {
                        if (!slpam_locale_installed(rec->languages[0])) {
                                if (o->debug)
                                        pam_syslog(handle, LOG_DEBUG,
                                                   "locale %s is not installed, not setting LANG",
                                                   rec->languages[0]);
                        } else {
                                if (asprintf(&s, "LANG=%s", rec->languages[0]) < 0)
                                        return PAM_BUF_ERR;
                                r = put_and_log(handle, o, s);
                                free(s);
                                if (r != PAM_SUCCESS)
                                        return r;
                                if (rec->languages[1] != NULL) {
                                        size_t n = sizeof("LANGUAGE=");
                                        char *p;

                                        for (char **l = rec->languages; *l != NULL; l++)
                                                n += strlen(*l) + 1;
                                        s = malloc(n);
                                        if (s == NULL)
                                                return PAM_BUF_ERR;
                                        p = stpcpy(s, "LANGUAGE=");
                                        for (char **l = rec->languages; *l != NULL; l++) {
                                                if (l != rec->languages)
                                                        *p++ = ':';
                                                p = stpcpy(p, *l);
                                        }
                                        r = put_and_log(handle, o, s);
                                        free(s);
                                        if (r != PAM_SUCCESS)
                                                return r;
                                }
                        }
                }
        }
        return PAM_SUCCESS;
}

/*
 * Whether the record's umask and limits may only tighten what is in force
 * on this line, rather than replace it. A second line of the module must
 * not undo what pam_umask or pam_limits restricted after the first; an
 * application that opens the session again, after a close or a failed open,
 * has run those once more, and the record must apply after them again.
 * libpam does not tell a module which of the two it is seeing. Where that is
 * not certain, the stricter of the record and what is in force is wrong for
 * neither.
 *
 * A close forgets the mark. For the rest, the mark is the argv of the line
 * that applied first: libpam parses the stack once for a handle and hands a
 * line the same array each time, a line of its own to each, whatever the
 * arguments say. A line runs at most once in an open, so that line running
 * again is a new open. Another array is a later line, or the same one after
 * the application set PAM_SERVICE, which has libpam parse the stack anew.
 * All lines without arguments get NULL: that may be either too.
 */
static bool record_only_tightens(pam_handle_t *handle, int argc, const char **argv, bool session_open)
{
        static const char no_arguments = 0;
        const void *line = argc > 0 && argv != NULL ? (const void *) argv : &no_arguments, *mark = NULL;

        if (pam_get_data(handle, SLPAM_DATA_APPLIED, &mark) != PAM_SUCCESS || mark == NULL) {
                /* An address to compare with, never read through. */
                (void) pam_set_data(handle, SLPAM_DATA_APPLIED, (void *) (uintptr_t) line, NULL);
                /* The session is open and the record was not there then: it is no longer the first. */
                return session_open;
        }
        return mark != line || line == &no_arguments;
}

/*
 * The record's umask and resource limits; tighten: never more than is
 * allowed now. A line that may not be the first of its open asks for that,
 * and so does a restrict_only record.
 */
static void apply_record_limits(pam_handle_t *handle, const struct slpam_options *o,
                                const struct slpam_user_record *rec, bool tighten)
{
        if (rec->have_umask) {
                mode_t mask = rec->umask & 07777, old = umask(mask);

                if (tighten)
                        umask(mask |= old);
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "umask %04o from the user record", (unsigned) mask);
        }
        for (int i = 0; i < SLPAM_RLIMIT_COUNT; i++) {
                struct rlimit want = rec->rlimit[i], now;
                int e;

                if (!rec->have_rlimit[i])
                        continue;
                /* RLIM_INFINITY is the largest rlim_t. */
                if (tighten && getrlimit(slpam_rlimit_resource(i), &now) == 0) {
                        if (now.rlim_max < want.rlim_max)
                                want.rlim_max = now.rlim_max;
                        if (now.rlim_cur < want.rlim_cur)
                                want.rlim_cur = now.rlim_cur;
                }
                e = setrlimit_closest(slpam_rlimit_resource(i), &want);
                if (e < 0)
                        pam_syslog(handle, LOG_ERR, "cannot set %s, ignoring: %s", slpam_rlimit_name(i),
                                   strerror(-e));
                else if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "%s from the user record", slpam_rlimit_name(i));
        }
}

/*
 * The other half, the process itself: umask, the nice level, the resource
 * limits, then the capability sets, the record's over the module's
 * arguments. Nothing here fails the login, and nothing that fails the
 * login may skip it: with `optional` on the module's line, the usual
 * control, such a login goes on, and what the administrator took from the
 * user must not come back with it.
 *
 * The capability sets apply on every line of this module. The record's
 * umask and limits do too, a later line's only where they are stricter
 * (record_only_tightens()), and its nice level once for a handle: nice()
 * adds, and a session closed and opened again has it already.
 *
 * A restrict_only record is combined with what is in force, the module's
 * arguments included, and never replaces it: the login has nothing it would
 * not have without the record.
 *
 * argv is what libpam gave this line; session_open is for a line that finds
 * the session opened before it.
 */
static void apply_process_settings(pam_handle_t *handle, const struct slpam_options *o,
                                   const struct slpam_user_record *rec, int argc, const char **argv,
                                   bool session_open)
{
        uint64_t ambient = o->capability_ambient_set, bounding = o->capability_bounding_set;

        if (rec != NULL) {
                const bool tighten = record_only_tightens(handle, argc, argv, session_open);
                const void *niced = NULL;

                apply_record_limits(handle, o, rec, tighten || rec->restrict_only);
                if (rec->have_nice && !session_open && pam_get_data(handle, SLPAM_DATA_NICE, &niced) != PAM_SUCCESS) {
                        (void) pam_set_data(handle, SLPAM_DATA_NICE, (void *) "nice", NULL);
                        errno = 0;
                        if (nice(rec->nice_level) == -1 && errno != 0)
                                pam_syslog(handle, LOG_WARNING, "cannot set the nice level to %d, ignoring: %s",
                                           rec->nice_level, strerror(errno));
                        else if (o->debug)
                                pam_syslog(handle, LOG_DEBUG, "nice level %d from the user record",
                                           rec->nice_level);
                }
                if (!rec->restrict_only) {
                        if (rec->capability_ambient_set != SLPAM_CAPS_UNSET)
                                ambient = rec->capability_ambient_set;
                        if (rec->capability_bounding_set != SLPAM_CAPS_UNSET)
                                bounding = rec->capability_bounding_set;
                }
        }
        /* An empty ambient set is none given, as in pam_systemd: what is ambient stays. */
        if (ambient == 0)
                ambient = SLPAM_CAPS_UNSET;
        if (rec != NULL && rec->restrict_only) {
                /* SLPAM_CAPS_UNSET is every bit: a set not given takes nothing from the other. */
                bounding &= rec->capability_bounding_set;
                /*
                 * Out of what the login has without the record: the line's
                 * set, or what pam_cap or the application made ambient.
                 * Nothing left of it is an empty set to apply, not none.
                 */
                if (rec->capability_ambient_set != SLPAM_CAPS_UNSET) {
                        if (ambient == SLPAM_CAPS_UNSET)
                                ambient = slpam_caps_ambient();
                        ambient &= rec->capability_ambient_set;
                }
        }
        apply_capabilities(handle, o, ambient, bounding);
}

/*
 * Closes an old logind's session FIFO, after the release: to that logind
 * the close is the end of the session, which is what the release asked
 * for too, and if the release failed it still ends.
 */
static void close_session_fifo(pam_handle_t *handle)
{
        const void *p = NULL;

        if (pam_get_data(handle, SLPAM_DATA_SESSION_FD, &p) == PAM_SUCCESS && p != NULL) {
                close(SLPAM_PTR_TO_FD(p));
                (void) pam_set_data(handle, SLPAM_DATA_SESSION_FD, NULL, NULL);
        }
}

/*
 * Releases the session this handle created, if it created one, and
 * forgets it. Used at close, and at open when the login fails after the
 * session exists: left alone it would stay registered, with its seat and
 * VT, for as long as the process that failed to log anyone in lives.
 */
/*
 * ReleaseSession(id), the way the session was created: a session created
 * over Varlink is released over Varlink, by its leader, as pam_systemd
 * releases it, and over D-Bus when the Varlink service has gone since; one
 * created over D-Bus, over D-Bus.
 */
static int release_session(pam_handle_t *handle, const struct slpam_options *o, const char *id,
                           bool varlink)
{
        DBusConnection *conn;
        int r;

        if (varlink) {
                r = slpam_varlink_release_session(handle, o->debug, id);
                if (r != SLPAM_RELEASE_NO_VARLINK)
                        return r;
                if (o->debug) {
                        char esc[128];

                        pam_syslog(handle, LOG_DEBUG, "releasing session %s over D-Bus",
                                   slpam_escape(esc, sizeof(esc), id));
                }
        }
        conn = slpam_bus_open(handle, SLPAM_CONNECT_TIMEOUT_MS, false);
        if (conn == NULL)
                return PAM_SESSION_ERR;
        r = slpam_login1_release_session(handle, conn, id);
        slpam_bus_close(conn);
        return r;
}

/*
 * Releases a session of a login that fails before the handle remembers it.
 * Nobody tries again, so the log says when it may still be there.
 */
static void release_unused(pam_handle_t *handle, const struct slpam_options *o, const char *id,
                           bool varlink)
{
        char esc[128];

        if (release_session(handle, o, id, varlink) != PAM_SUCCESS)
                pam_syslog(handle, LOG_ERR, "session '%s' was not released, it may last until this process ends",
                           slpam_escape(esc, sizeof(esc), id));
}

static int release_created(pam_handle_t *handle, const struct slpam_options *o)
{
        const void *data = NULL, *varlink = NULL;
        int r;

        if (pam_get_data(handle, SLPAM_DATA_SESSION_ID, &data) != PAM_SUCCESS || data == NULL)
                return PAM_SUCCESS; /* nothing this handle created */
        if (pam_get_data(handle, SLPAM_DATA_SESSION_VARLINK, &varlink) != PAM_SUCCESS)
                varlink = NULL;
        r = release_session(handle, o, data, varlink != NULL);
        if (r == PAM_SUCCESS && o->debug)
                pam_syslog(handle, LOG_DEBUG, "released session %s", (const char *) data);
        /* Replacing the entry frees the id; a second close finds nothing. */
        (void) pam_set_data(handle, SLPAM_DATA_SESSION_ID, NULL, NULL);
        (void) pam_set_data(handle, SLPAM_DATA_SESSION_VARLINK, NULL, NULL);
        return r;
}

static void warn_limit(void *userdata, const char *key, const char *value)
{
        pam_syslog(userdata, LOG_WARNING, "cannot parse %s, ignoring: %s", key, value);
}

/* A string another module left with pam_set_data(), or NULL. */
static const char *data_string(pam_handle_t *handle, const char *name)
{
        const void *v = NULL;

        return pam_get_data(handle, name, &v) == PAM_SUCCESS ? v : NULL;
}

/*
 * The session's resource limits, from the PAM data pam_systemd reads them
 * from ("systemd.memory_max" and its siblings), so a module written to
 * set them for pam_systemd sets them for this one too.
 */
static size_t session_properties(pam_handle_t *handle, const struct slpam_options *o,
                                 struct slpam_property *props)
{
        const struct slpam_limits l = {
                .memory_max = data_string(handle, "systemd.memory_max"),
                .tasks_max = data_string(handle, "systemd.tasks_max"),
                .cpu_weight = data_string(handle, "systemd.cpu_weight"),
                .io_weight = data_string(handle, "systemd.io_weight"),
                .runtime_max_sec = data_string(handle, "systemd.runtime_max_sec"),
        };
        size_t n = slpam_limits_properties(&l, props, warn_limit, handle);

        if (o->debug)
                for (size_t i = 0; i < n; i++)
                        pam_syslog(handle, LOG_DEBUG, "session property %s=%llu", props[i].name,
                                   (unsigned long long) props[i].value);
        return n;
}

static long long now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * Whether a login daemon is on D-Bus to take a call that the one at
 * lost->server left unread `waited` ms ago; the connection to use if so.
 * Otherwise the connection is closed again: see SLPAM_BUS_LOOK_MS.
 *
 * The old process may hold the bus name for a moment after its socket, and
 * a call sent to it then is lost with it. So it does not count as an owner
 * of the name until it has had the time to go.
 */
static DBusConnection *look_on_bus(pam_handle_t *handle, const struct slpam_varlink_lost *lost,
                                   long long waited, int timeout_ms)
{
        const long long until = now_ms() + timeout_ms;
        DBusConnection *conn = slpam_bus_open(handle, timeout_ms, true);
        long long left = until - now_ms();
        pid_t owner;

        if (conn == NULL)
                return NULL;
        owner = left > 0 ? slpam_login1_pid(conn, (int) left) : 0;
        if (owner > 0 && ((lost->server > 0 && owner != lost->server) || waited >= SLPAM_SAME_OWNER_MS))
                return conn;
        slpam_bus_close(conn);
        return NULL;
}

/*
 * CreateSession again, after the login daemon went away without reading
 * it: killed, as a rule, with this login in its queue. The same process
 * owned the bus name, so D-Bus has nobody to ask either until the next
 * daemon is up. It is waited for, SLPAM_RESTART_TIMEOUT_MS at most and
 * within the time the first call had; the call is made again only because
 * it was not read, and a call that may have been read ends the wait
 * whatever came of it.
 *
 * The Varlink socket is tried all the time, which costs the daemon
 * nothing while it is not there. D-Bus is looked at now and then, for a
 * daemon with no such socket, at a moment that differs from one login to
 * the next.
 *
 * A process that leaves the call unread twice has not gone: it is refusing
 * connections (it is at its limit of them), and D-Bus is asked at once.
 *
 * SLPAM_CREATE_NO_VARLINK: use D-Bus, over *conn if it is not NULL.
 */
static int create_after_restart(pam_handle_t *handle, const struct slpam_options *o, struct slpam_context *c,
                                uid_t uid, const char *extra, struct slpam_varlink_lost *lost,
                                DBusConnection **conn, struct slpam_session *s)
{
        const struct timespec nap = { .tv_nsec = 50 * 1000000L };
        const long long started = now_ms();
        const long long last = lost->deadline - SLPAM_REPEAT_MIN_MS;
        const long long until = started + SLPAM_RESTART_TIMEOUT_MS < last ? started + SLPAM_RESTART_TIMEOUT_MS : last;
        /* 617 and 1000 have no common factor: neighbouring pids look at different times. */
        const long long apart = getpid() * 617LL % SLPAM_BUS_LOOK_MS;
        /* One just before the end too, or a daemon that came in the last second is missed. */
        const long long last_look = until - SLPAM_LAST_LOOK_MS - apart * SLPAM_LAST_LOOK_MS / SLPAM_BUS_LOOK_MS;
        long long look = started + SLPAM_BUS_LOOK_MS + apart;

        if (look > last_look)
                look = last_look;
        for (;;) {
                const pid_t gone = lost->server;
                long long now;
                int r;

                (void) nanosleep(&nap, NULL);
                if (now_ms() >= until)
                        break;
                r = slpam_varlink_create_session(handle, o->debug, c, uid, extra, lost, s);
                if (r != SLPAM_CREATE_NO_VARLINK && r != SLPAM_CREATE_UNREAD)
                        return r;
                if (r == SLPAM_CREATE_UNREAD && lost->server == gone)
                        return SLPAM_CREATE_NO_VARLINK;
                now = now_ms();
                if (now < look || now >= until)
                        continue;
                *conn = look_on_bus(handle, lost, now - started,
                                    (int) (until - now < SLPAM_BUS_LOOK_MS ? until - now : SLPAM_BUS_LOOK_MS));
                if (*conn != NULL) {
                        if (o->debug)
                                pam_syslog(handle, LOG_DEBUG, "a login daemon is on D-Bus, %lld ms after the "
                                                              "call was left unread", now_ms() - started);
                        return SLPAM_CREATE_NO_VARLINK;
                }
                look = now_ms() + SLPAM_BUS_LOOK_MS;
                if (now < last_look && look > last_look)
                        look = last_look;
        }
        if (last < started + SLPAM_RESTART_TIMEOUT_MS)
                pam_syslog(handle, LOG_ERR, "CreateSession failed: the login daemon went away only after %lld ms, "
                                            "too late to wait long enough for another one",
                           started - (lost->deadline - SLPAM_CALL_TIMEOUT_MS));
        else
                pam_syslog(handle, LOG_ERR, "CreateSession failed: no login daemon took the call again within %lld ms",
                           now_ms() - started);
        return SLPAM_CREATE_FAILED;
}

/*
 * Registers the session and exports what describes it. *runtime comes back
 * malloc'd when the session has a runtime directory this user may be
 * pointed at, NULL otherwise; *session_id likewise when a session was
 * opened or joined. Not registering at all is a success: class none, or
 * slinit-logind answering that the caller is in a session already.
 *
 * Over Varlink (io.systemd.Login) first, as pam_systemd registers it, and
 * over D-Bus when there is no Varlink service or there are resource
 * limits to send, which io.systemd.Login has no way to carry. extra is
 * XDG_SESSION_EXTRA_DEVICE_ACCESS, which only Varlink carries.
 *
 * *conn is the bus connection it was registered over, for the caller to use
 * and close, whatever is returned; NULL when none was needed.
 */
static int register_session(pam_handle_t *handle, const struct slpam_options *o,
                            struct slpam_context *c, const struct passwd *pw, const char *extra,
                            char **runtime_out, char **session_id, DBusConnection **conn)
{
        struct slpam_property props[SLPAM_LIMITS_MAX];
        struct slpam_session s;
        struct slpam_varlink_lost lost = { 0 };
        bool via_varlink = false;
        size_t n_props;
        char vtbuf[16];
        int r;

        /*
         * class=none is pam_systemd's way to say "do not register this
         * one": a PAM stack shared by a service that must stay out of
         * logind.
         */
        if (strcmp(c->session_class, "none") == 0) {
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "session class none, not registering");
                return PAM_SUCCESS;
        }

        if (o->debug)
                pam_syslog(handle, LOG_DEBUG,
                           "CreateSession uid=%u service=%s type=%s class=%s desktop=%s seat=%s "
                           "vtnr=%u tty=%s display=%s remote=%s ruser=%s rhost=%s",
                           (unsigned) pw->pw_uid, slpam_nz(c->service), c->type, c->session_class,
                           slpam_nz(c->desktop), slpam_nz(c->seat), (unsigned) c->vtnr,
                           slpam_nz(c->tty), slpam_nz(c->display), c->remote ? "yes" : "no",
                           slpam_nz(c->remote_user), slpam_nz(c->remote_host));

        n_props = session_properties(handle, o, props);
        r = SLPAM_CREATE_NO_VARLINK;
        if (n_props == 0)
                r = slpam_varlink_create_session(handle, o->debug, c, pw->pw_uid, extra, &lost, &s);
        else if (o->debug)
                pam_syslog(handle, LOG_DEBUG, "registering over D-Bus, which alone carries resource limits");
        if (r == SLPAM_CREATE_UNREAD)
                r = create_after_restart(handle, o, c, pw->pw_uid, extra, &lost, conn, &s);
        if (r == SLPAM_CREATE_NO_VARLINK) {
                if (*conn == NULL)
                        *conn = slpam_bus_open(handle, SLPAM_CONNECT_TIMEOUT_MS, false);
                if (*conn == NULL)
                        return PAM_SESSION_ERR;
                r = slpam_login1_create_session(handle, *conn, c, pw->pw_uid, props, n_props, &s);
        } else
                via_varlink = true;
        switch (r) {
        case SLPAM_CREATE_OK:
                break;
        case SLPAM_CREATE_BUSY:
                return PAM_SUCCESS;
        default:
                /* One made by a reply that cannot be used. */
                if (s.id != NULL)
                        release_unused(handle, o, s.id, via_varlink);
                slpam_session_clear(&s);
                return PAM_SESSION_ERR;
        }

        if (o->debug)
                pam_syslog(handle, LOG_DEBUG, "session %s path=%s runtime=%s seat=%s vtnr=%u existing=%s via=%s",
                           s.id, slpam_nz(s.path), s.runtime, s.seat, (unsigned) s.vtnr,
                           s.existing ? "yes" : "no", via_varlink ? "varlink" : "dbus");

        /*
         * Remembered before anything else can fail, so that whatever does
         * fail from here on, the caller can release what was just created.
         * Only a session this handle created: an existing one belongs to
         * whoever created it, and releasing it would end their session.
         */
        if (!s.existing) {
                char *copy = strdup(s.id);

                r = copy != NULL ? pam_set_data(handle, SLPAM_DATA_SESSION_ID, copy, slpam_cleanup_free)
                                 : PAM_BUF_ERR;
                if (r != PAM_SUCCESS) {
                        free(copy); /* PAM took no ownership */
                        release_unused(handle, o, s.id, via_varlink);
                        slpam_session_clear(&s);
                        return PAM_SESSION_ERR;
                }
                /*
                 * Remembered so that close releases it the same way. Lost,
                 * the release goes over D-Bus, which reaches the same daemon.
                 */
                if (via_varlink)
                        (void) pam_set_data(handle, SLPAM_DATA_SESSION_VARLINK, (void *) "varlink", NULL);
        }

        /*
         * An old logind's FIFO: closing it ends the session, so it stays
         * open until close_session, after ReleaseSession. No cleanup at
         * pam_end: an application that ends the handle while the session
         * goes on (a child that execs the shell) must not end it with the
         * handle; the process exiting does, as with pam_systemd.
         */
        r = PAM_SUCCESS;
        if (s.fifo_fd >= 0) {
                /* One a second open on this handle left: it has no cleanup to run. */
                close_session_fifo(handle);
                r = pam_set_data(handle, SLPAM_DATA_SESSION_FD, SLPAM_FD_TO_PTR(s.fifo_fd), NULL);
                if (r == PAM_SUCCESS)
                        s.fifo_fd = -1;
                else
                        pam_syslog(handle, LOG_ERR, "cannot keep the session FIFO: %s",
                                   pam_strerror(handle, r));
        }

        if (r == PAM_SUCCESS)
                r = slpam_put(handle, "XDG_SESSION_ID", s.id);
        if (r == PAM_SUCCESS)
                r = slpam_put(handle, "XDG_SESSION_TYPE", c->type);
        if (r == PAM_SUCCESS)
                r = slpam_put(handle, "XDG_SESSION_CLASS", c->session_class);
        if (r == PAM_SUCCESS)
                r = slpam_put(handle, "XDG_SESSION_DESKTOP", c->desktop);
        if (r == PAM_SUCCESS)
                r = slpam_put(handle, "XDG_SEAT", s.seat);
        /*
         * Removed when the session has no VT, as XDG_SEAT is when it has
         * no seat: a VT the caller asked for and the daemon did not give
         * stayed behind, a session on a VT with no seat.
         */
        if (r == PAM_SUCCESS) {
                if (s.vtnr > 0)
                        snprintf(vtbuf, sizeof(vtbuf), "%u", (unsigned) s.vtnr);
                r = slpam_put(handle, "XDG_VTNR", s.vtnr > 0 ? vtbuf : NULL);
        }

        /*
         * Only when the session belongs to the user being logged in. An
         * existing session comes back with its original owner's uid, and
         * pointing another user at that runtime directory would have them
         * clobber it; pam_systemd draws the line at the same place.
         */
        if (r == PAM_SUCCESS && s.uid == pw->pw_uid) {
                if (!slpam_runtime_dir_ok(s.runtime, pw->pw_uid))
                        pam_syslog(handle, LOG_WARNING,
                                   "not setting XDG_RUNTIME_DIR: %s is not a directory owned by uid %u",
                                   s.runtime, (unsigned) pw->pw_uid);
                else {
                        *runtime_out = s.runtime;
                        s.runtime = NULL;
                }
        }
        if (r == PAM_SUCCESS) {
                *session_id = s.id;
                s.id = NULL;
        }
        slpam_session_clear(&s);
        return r == PAM_SUCCESS ? PAM_SUCCESS : PAM_SESSION_ERR;
}

/*
 * inhibit=shutdown:sleep, or XDG_SESSION_INHIBIT: a block-mode inhibitor
 * held for as long as the session is open, for a login that must not be
 * cut short by a suspend. The lock is the fd; it is dropped at close, or
 * with the process. A failure is logged and the login goes on.
 *
 * Over conn, the connection the session was registered on, or one of its own
 * if that is NULL: the lock does not depend on the connection staying open.
 */
static void acquire_inhibit_lock(pam_handle_t *handle, const struct slpam_options *o,
                                 DBusConnection *conn, const char *what, const char *why,
                                 const char *service)
{
        const char *who = !slpam_empty(service) ? service : "pam_slinit";
        DBusConnection *own = NULL;
        int fd;

        if (slpam_empty(why))
                why = "Active PAM session";
        if (conn == NULL)
                conn = own = slpam_bus_open(handle, SLPAM_CONNECT_TIMEOUT_MS, false);
        if (conn == NULL)
                return;
        if (slpam_login1_inhibit(handle, conn, what, who, why, "block", &fd) == 0) {
                if (slpam_keep_fd(handle, SLPAM_DATA_INHIBIT_FD, fd) != PAM_SUCCESS)
                        pam_syslog(handle, LOG_WARNING, "cannot keep the inhibit lock");
                else if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "acquired inhibit lock for '%s'", what);
                close(fd);
        }
        if (own != NULL)
                slpam_bus_close(own);
}

/*
 * A second open on a handle that already has a session: an application
 * bug, or a second line of this module in the stack, but one whose cost
 * lands here. Registering again would overwrite the id this handle
 * remembers, and the first session would then never be released. The
 * session that is open is the answer to both calls, whatever goes wrong
 * here. What this line takes from the user is not: its capability sets
 * apply, or the record's where it has them, whether or not a line before
 * it opened the session. False when no session is open.
 */
static bool open_again(pam_handle_t *handle, const struct slpam_options *o, int argc, const char **argv)
{
        struct slpam_user_record record = { 0 };
        const struct passwd *pw = NULL;
        const char *user = NULL;
        const void *id = NULL;
        bool have_record;

        if (pam_get_data(handle, SLPAM_DATA_SESSION_ID, &id) != PAM_SUCCESS || id == NULL)
                return false;
        pam_syslog(handle, LOG_WARNING, "session %s is already open on this handle, not opening another",
                   (const char *) id);
        if (pam_get_user(handle, &user, NULL) == PAM_SUCCESS && !slpam_empty(user))
                pw = pam_modutil_getpwnam(handle, user);
        have_record = pw != NULL && load_user_record(handle, o, user, pw, &record);
        apply_process_settings(handle, o, have_record ? &record : NULL, argc, argv, true);
        slpam_user_record_free(&record);
        return true;
}

SLPAM_PUBLIC PAM_EXTERN int pam_sm_open_session(pam_handle_t *handle, int flags,
                                                 int argc, const char **argv)
{
        struct slpam_options o = { 0 };
        struct slpam_context c = { 0 };
        const char *user = NULL, *inhibit, *inhibit_why, *extra_env, *area_name;
        bool class_asked;
        const struct passwd *pw;
        char *area = NULL, *runtime = NULL, *session_id = NULL, *extra = NULL;
        bool on_tty, environment_set = false, have_record = false, record_tried = false;
        struct slpam_user_record record = { 0 };
        DBusConnection *conn = NULL;
        int r;

        parse_args(handle, argc, argv, true, &o);

        if (open_again(handle, &o, argc, argv))
                return PAM_SUCCESS;

        if (pam_get_user(handle, &user, NULL) != PAM_SUCCESS || slpam_empty(user)) {
                pam_syslog(handle, LOG_ERR, "no user name");
                /* As below, at out: with `optional` the login may go on. */
                apply_process_settings(handle, &o, NULL, argc, argv, false);
                return PAM_SESSION_ERR;
        }
        /* libpam sizes the buffer and keeps the entry for the handle's life. */
        pw = pam_modutil_getpwnam(handle, user);
        if (pw == NULL) {
                pam_syslog(handle, LOG_ERR, "no such user: %s", user);
                apply_process_settings(handle, &o, NULL, argc, argv, false);
                return PAM_USER_UNKNOWN;
        }

        have_record = load_user_record(handle, &o, user, pw, &record);

        c.service = slpam_utf8(handle, "the service name", slpam_item(handle, PAM_SERVICE));
        c.tty = slpam_utf8(handle, "the tty", slpam_item(handle, PAM_TTY));
        c.display = slpam_utf8(handle, "the display", slpam_item(handle, PAM_XDISPLAY));
        c.remote_user = slpam_item(handle, PAM_RUSER);
        c.remote_host = slpam_item(handle, PAM_RHOST);
        c.seat = slpam_utf8(handle, "XDG_SEAT", slpam_env(handle, o.debug, "XDG_SEAT", NULL));
        {
                const char *v = slpam_env(handle, o.debug, "XDG_VTNR", NULL);

                c.vtnr = slpam_parse_vtnr(v);
                /* 0 is what it gives for no number; "0" itself is one, for no VT. */
                if (c.vtnr == 0 && v != NULL && v[strspn(v, "0")] != '\0')
                        pam_syslog(handle, LOG_WARNING, "XDG_VTNR is not a VT number, ignoring it");
        }
        c.type = slpam_utf8(handle, "the session type", slpam_env(handle, o.debug, "XDG_SESSION_TYPE", o.type));
        c.session_class = slpam_utf8(handle, "the session class",
                                     slpam_env(handle, o.debug, "XDG_SESSION_CLASS", o.session_class));
        c.desktop = slpam_utf8(handle, "the session desktop",
                               slpam_env(handle, o.debug, "XDG_SESSION_DESKTOP", o.desktop));
        /*
         * systemd-logind, and slinit-logind after 4.8.0, refuse the whole
         * session for a desktop with a quote or a backslash in it. The
         * desktop only describes the session; it is left out instead, as
         * a string that is not UTF-8 is.
         */
        if (!slpam_desktop_safe(c.desktop)) {
                pam_syslog(handle, LOG_WARNING,
                           "the session desktop has a quote or a backslash in it, ignoring it");
                c.desktop = NULL;
        }
        inhibit = slpam_utf8(handle, "the inhibit list", slpam_env(handle, o.debug, "XDG_SESSION_INHIBIT", o.inhibit));
        inhibit_why = slpam_utf8(handle, "the inhibit reason",
                                 slpam_env(handle, o.debug, "XDG_SESSION_INHIBIT_WHY", o.inhibit_why));
        {
                const char *v = slpam_env(handle, o.debug, "XDG_SESSION_INCOMPLETE", NULL);
                int b = v != NULL ? slpam_parse_bool(v) : 0;

                if (b < 0)
                        pam_syslog(handle, LOG_WARNING,
                                   "XDG_SESSION_INCOMPLETE=%s is not yes or no, taking no", v);
                c.incomplete = b > 0;
        }
        /*
         * For the class settle() picks when none was asked for, as
         * pam_systemd picks it: who the user is, and whether the login goes
         * into an area (a name that cannot be one counts as none, here as
         * below).
         */
        c.uid = pw->pw_uid;
        c.disposition = have_record && record.disposition != SLPAM_USER_UNKNOWN ?
                        record.disposition : slpam_disposition_from_uid(pw->pw_uid);
        area_name = slpam_env(handle, o.debug, "XDG_AREA", o.area);
        /* The record's default area, when the login names none, as pam_systemd takes it. */
        if (area_name == NULL && have_record)
                area_name = record.default_area;
        c.area = area_name != NULL && slpam_area_name_ok(area_name) ? area_name : NULL;
        /* cron and ssh set their class themselves, in settle(); only the rest is picked. */
        class_asked = !slpam_empty(c.session_class) ||
                      (c.tty != NULL && (strcmp(c.tty, "cron") == 0 || strcmp(c.tty, "ssh") == 0));
        slpam_context_settle(&c);
        if (o.debug && !class_asked)
                pam_syslog(handle, LOG_DEBUG, "session class %s picked for uid %u", c.session_class,
                           (unsigned) pw->pw_uid);
        if (slpam_context_incomplete_ignored(&c))
                pam_syslog(handle, LOG_WARNING,
                           "a session of class %s cannot be incomplete, XDG_SESSION_INCOMPLETE ignored",
                           c.session_class);
        /*
         * After settle, not before: a host name that cannot be sent still
         * says the login came from somewhere else, and `remote` must go on
         * saying so.
         */
        c.remote_user = slpam_utf8(handle, "the remote user", c.remote_user);
        c.remote_host = slpam_utf8(handle, "the remote host", c.remote_host);

        /*
         * An X display with no VT given: ask the X server which one it is on.
         * Not for class none: there is no session to put on it, and the
         * server may take two seconds not to answer.
         */
        if (strcmp(c.session_class, "none") != 0 && !slpam_empty(c.display) && c.vtnr == 0 &&
            (slpam_empty(c.seat) || strcmp(c.seat, "seat0") == 0)) {
                c.vtnr = slpam_vtnr_from_display(c.display, pw->pw_uid);
                if (c.vtnr > 0)
                        c.seat = "seat0";
        }

        /*
         * What is needed past this point is copied or decided now: these
         * strings may live in the PAM environment, which the exports
         * below rewrite under them.
         */
        on_tty = strcmp(c.type, "tty") == 0;
        /* Empty, as in `area=`, asks for no area, over the record's default one. */
        if (!slpam_empty(area_name)) {
                area = strdup(area_name);
                if (area == NULL) {
                        r = PAM_BUF_ERR;
                        goto out;
                }
                if (!slpam_area_name_ok(area)) {
                        pam_syslog(handle, LOG_WARNING, "area '%s' is not a valid file name, ignoring", area);
                        free(area);
                        area = NULL;
                }
        }

        /*
         * Carried into the session as it was given, and sent to the daemon
         * as ExtraDeviceAccess when the session is registered over
         * Varlink, the only interface that takes the list itself.
         */
        extra_env = slpam_env(handle, o.debug, "XDG_SESSION_EXTRA_DEVICE_ACCESS", NULL);
        if (extra_env != NULL) {
                extra = strdup(extra_env);
                if (extra == NULL) {
                        r = PAM_BUF_ERR;
                        goto out;
                }
        }

        r = register_session(handle, &o, &c, pw, slpam_utf8(handle, "XDG_SESSION_EXTRA_DEVICE_ACCESS", extra),
                             &runtime, &session_id, &conn);
        if (r == PAM_SUCCESS && !slpam_empty(inhibit))
                acquire_inhibit_lock(handle, &o, conn, inhibit, inhibit_why, c.service);
        if (conn != NULL)
                slpam_bus_close(conn);
        if (r != PAM_SUCCESS)
                goto out;

        /* The variable is what reaches a compositor, whichever way the session was registered. */
        if (extra != NULL && pam_getenv(handle, "XDG_SESSION_EXTRA_DEVICE_ACCESS") == NULL)
                r = slpam_put(handle, "XDG_SESSION_EXTRA_DEVICE_ACCESS", extra);
        if (r == PAM_SUCCESS)
                r = slpam_import_shell_credentials(handle, &o);
        if (r == PAM_SUCCESS) {
                environment_set = true;
                r = slpam_setup_environment(handle, flags, &o, pw, runtime, area);
        }
        if (r == PAM_SUCCESS) {
                record_tried = true;
                r = apply_record_environment(handle, &o, have_record ? &record : NULL);
        }
        if (r == PAM_SUCCESS) {
                apply_process_settings(handle, &o, have_record ? &record : NULL, argc, argv, false);
                if (on_tty)
                        slpam_marker_open(handle, &o, pw, session_id);
        }
out:
        if (r != PAM_SUCCESS) {
                static const char *const of_the_session[] = {
                        "XDG_SESSION_ID", "XDG_SEAT", "XDG_VTNR",
                        "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
                };
                const void *created = NULL;

                /*
                 * A login that fails leaves nothing behind: no session, no
                 * lock, and none of the variables that named the session
                 * and where it lives. Only when this handle created one;
                 * otherwise they are somebody else's and stay. Type, class
                 * and desktop stay too: they describe what was asked for,
                 * and a display manager sets them before the module runs.
                 */
                if (pam_get_data(handle, SLPAM_DATA_SESSION_ID, &created) == PAM_SUCCESS && created != NULL) {
                        for (size_t i = 0; i < SLPAM_ELEMENTSOF(of_the_session); i++)
                                (void) slpam_put(handle, of_the_session[i], NULL);
                }
                /*
                 * An area this login chose, whoever created the session: back
                 * to the home it would otherwise have.
                 */
                if (area != NULL && environment_set) {
                        (void) slpam_put(handle, "XDG_AREA", NULL);
                        (void) slpam_put(handle, "HOME", pw->pw_dir);
                }
                (void) release_created(handle, &o);
                close_session_fifo(handle);
                (void) pam_set_data(handle, SLPAM_DATA_INHIBIT_FD, NULL, NULL);
                /*
                 * Last, so that no limit stands in the way of the release.
                 * The login may well go on (`optional`), and the user can
                 * bring the failure about: the directory an area's runtime
                 * directory is made in is theirs.
                 */
                if (!record_tried)
                        (void) apply_record_environment(handle, &o, have_record ? &record : NULL);
                apply_process_settings(handle, &o, have_record ? &record : NULL, argc, argv, false);
        }
        free(area);
        free(extra);
        free(runtime);
        free(session_id);
        slpam_user_record_free(&record);
        return r == PAM_SUCCESS ? PAM_SUCCESS : PAM_SESSION_ERR;
}

/*
 * ReleaseSession ends the session now rather than when its leader exits,
 * which matters when the leader outlives the login: a display manager's
 * worker, or a session that left a process running. slinit-logind accepts
 * it from inside the session (this process is its leader) or from root.
 */
SLPAM_PUBLIC PAM_EXTERN int pam_sm_close_session(pam_handle_t *handle, int flags,
                                                  int argc, const char **argv)
{
        struct slpam_options o = { 0 };
        int r;

        (void) flags;
        parse_args(handle, argc, argv, false, &o);

        /* The next open on this handle is a new one: the user record applies to it. */
        (void) pam_set_data(handle, SLPAM_DATA_APPLIED, NULL, NULL);
        slpam_marker_close(handle, &o);
        /* Replacing the entry runs its cleanup, which closes the lock. */
        (void) pam_set_data(handle, SLPAM_DATA_INHIBIT_FD, NULL, NULL);
        r = release_created(handle, &o);
        /*
         * After the release, and whoever created the session: a FIFO an
         * old logind handed out for a session that already existed is
         * this handle's to close too. If the release could not reach the
         * daemon, closing it is what still ends a session this handle
         * created.
         */
        close_session_fifo(handle);
        return r;
}
