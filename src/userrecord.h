/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_USERRECORD_H
#define SLPAM_USERRECORD_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/types.h>

#include "context.h"

/*
 * systemd's JSON user records, the part pam_systemd reads at login: what
 * it applies to the login process (umask, nice level, resource limits,
 * capabilities), the variables it exports ($EMAIL, $TZ, $LANG, $LANGUAGE
 * and the record's own environment), and what decides the session (the
 * user's disposition and default area).
 *
 * A record comes from a drop-in file, /etc/userdb/<user>.user and the
 * directories systemd searches after it, or from PAM data another module
 * left under "systemd-user-record-<user>", as pam_systemd_homed leaves it.
 * Sunlight has no userdbd; the drop-ins are the records.
 *
 * slpam_user_record_parse() is pure: text in, record out, so the rules can
 * be tested and fuzzed without a tree. slpam_user_record_load() finds and
 * checks the file. Applying the record is the module's (pam_slinit.c).
 */

/* RLIMIT_CPU .. RLIMIT_RTTIME, the ones systemd names. */
#define SLPAM_RLIMIT_COUNT 16

struct slpam_user_record {
        char *user_name;
        bool by_name;                       /* the user is userName itself, not an alias or name@realm */
        bool have_uid;                      /* the uid in effect here: "binding" over perMachine over top */
        uint32_t uid;
        bool uid_unreadable;                /* the uid in effect here is given and is not a uid */
        bool have_top_uid;                  /* the top level's own, whatever goes over it */
        uint32_t top_uid;
        bool restrict_only;                 /* slpam_user_record_keep_restrictions() made it */
        enum slpam_disposition disposition; /* SLPAM_USER_UNKNOWN when not given */
        bool have_umask;
        mode_t umask;
        char **environment;                 /* NAME=value, NULL-terminated, or NULL */
        char *email_address;
        char *time_zone;
        char **languages;                   /* preferred first, then additional, no repeats */
        char *preferred_language;           /* the two fields as given, which build languages */
        char **additional_languages;
        bool have_nice;
        int nice_level;
        bool have_rlimit[SLPAM_RLIMIT_COUNT];
        struct rlimit rlimit[SLPAM_RLIMIT_COUNT];
        uint64_t capability_bounding_set;   /* SLPAM_CAPS_UNSET (caps.h) when not given */
        uint64_t capability_ambient_set;
        char *default_area;
};

/* Told about each field that is ignored, and why; the caller logs it. */
typedef void (*slpam_user_record_warn_fn)(void *userdata, const char *field, const char *why);

/*
 * Reads a JSON user record for `user`. machine_id (32 lowercase hex
 * digits, or NULL) and hostname (or NULL) decide which "perMachine"
 * sections apply; theirs override the top level, in order. After them come
 * what "binding" and "status" have under machine_id: the uid, and the
 * default area and more aliases.
 *
 * A record is for the user in "userName" and for each of its "aliases", and
 * for either with "@" and the "realm" after it; for any but "userName"
 * itself it must give a uid.
 *
 * Returns 0 and fills *out; -EINVAL when the text is not a record for this
 * user (not JSON, not an object, another user's, or a "secret" section,
 * which a file that is not secret must not carry), with a reason in err;
 * -ENOMEM; -E2BIG. A field with a wrong type or a value out of range is left
 * out and reported to warn, as systemd's permissive loading leaves it out:
 * the rest of the record still applies. The uid is the exception: it is for
 * slpam_user_record_use() to say what the record is good for.
 */
int slpam_user_record_parse(const char *text, size_t len, const char *user, const char *machine_id,
                            const char *hostname, struct slpam_user_record *out,
                            slpam_user_record_warn_fn warn, void *userdata, char *err, size_t errlen);

void slpam_user_record_free(struct slpam_user_record *r);

/*
 * What a record is good for when the user's uid is `uid`:
 *
 *  - APPLIES: the uid in effect here is that one, or none is given and the
 *    record is the user's by its userName.
 *  - RESTRICTS: the uid in effect here is not a uid, or is another one while
 *    the top level gives no other. The record cannot be tied to the account,
 *    so it must grant nothing; it may be the account's all the same, so what
 *    it takes away must not come back.
 *  - NOT_USED: the top level itself gives another uid, and nothing said of
 *    this machine corrects it: a record of another account of that name. So
 *    is one that has the user as an alias or name@realm without the uid.
 */
enum slpam_record_use {
        SLPAM_RECORD_NOT_USED,
        SLPAM_RECORD_RESTRICTS,
        SLPAM_RECORD_APPLIES,
};

enum slpam_record_use slpam_user_record_use(const struct slpam_user_record *r, uint32_t uid);

/*
 * Leaves in the record what can only take from a login: the umask, a nice
 * level above 0, the resource limits and the capability sets, and marks it
 * restrict_only. Whoever applies it must combine these with what is in
 * force and take the stricter: umask bits are added, limits only lowered,
 * capabilities only removed.
 */
void slpam_user_record_keep_restrictions(struct slpam_user_record *r);

/*
 * slpam_user_record_parse() with this machine's machine-id and hostname:
 * for a record another module handed over as PAM data.
 */
int slpam_user_record_parse_here(const char *text, size_t len, const char *user,
                                 struct slpam_user_record *out, slpam_user_record_warn_fn warn,
                                 void *userdata, char *err, size_t errlen);

/*
 * Finds <user>.user in /etc/userdb, /run/userdb, /run/host/userdb,
 * /usr/local/lib/userdb and /usr/lib/userdb, first found wins, as systemd
 * searches them, and parses it. The file must be a regular file owned by
 * root (or by the user the module runs as, outside a privileged process)
 * and writable by nobody else: a record grants capabilities and limits.
 *
 * 0 with *out filled; -ENOENT when there is no record (the usual case);
 * another negative errno, with a reason in err, when there is one that
 * cannot be used. *path_out, if not NULL, gets the file's path (malloc'd)
 * on 0 and on errors past finding it.
 */
int slpam_user_record_load(const char *user, struct slpam_user_record *out, char **path_out,
                           slpam_user_record_warn_fn warn, void *userdata, char *err, size_t errlen);

/* RLIMIT_<NAME> for index i, and the resource number, or NULL / -1. */
const char *slpam_rlimit_name(int i);
int slpam_rlimit_resource(int i);

/*
 * Whether a time zone is installed: a name systemd accepts and a TZif file
 * under /usr/share/zoneinfo. Whether a locale is installed: newlocale()
 * takes it (C, POSIX and C.UTF-8 always are). As pam_systemd checks both
 * before it exports $TZ or $LANG.
 */
bool slpam_time_zone_installed(const char *tz);
bool slpam_locale_installed(const char *locale);

#endif
