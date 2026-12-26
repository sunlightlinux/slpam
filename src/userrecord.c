/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "area.h"
#include "caps.h"
#include "json.h"
#include "userrecord.h"

/*
 * Where the drop-ins are looked for: systemd's USERDB_DROPIN_DIR_NULSTR,
 * in its order. A test build puts them under a directory of its own
 * (SLPAM_USERDB_ROOT); the shipped module never has one.
 */
#ifndef SLPAM_USERDB_ROOT
#define SLPAM_USERDB_ROOT ""
#endif

static const char *const dropin_dirs[] = {
        "/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb",
};

/* systemd's rlimit_from_string() names, in RLIMIT_* order. */
static const struct {
        const char *name;
        int resource;
} rlimits[SLPAM_RLIMIT_COUNT] = {
        { "RLIMIT_CPU", RLIMIT_CPU },           { "RLIMIT_FSIZE", RLIMIT_FSIZE },
        { "RLIMIT_DATA", RLIMIT_DATA },         { "RLIMIT_STACK", RLIMIT_STACK },
        { "RLIMIT_CORE", RLIMIT_CORE },         { "RLIMIT_RSS", RLIMIT_RSS },
        { "RLIMIT_NOFILE", RLIMIT_NOFILE },     { "RLIMIT_AS", RLIMIT_AS },
        { "RLIMIT_NPROC", RLIMIT_NPROC },       { "RLIMIT_MEMLOCK", RLIMIT_MEMLOCK },
        { "RLIMIT_LOCKS", RLIMIT_LOCKS },       { "RLIMIT_SIGPENDING", RLIMIT_SIGPENDING },
        { "RLIMIT_MSGQUEUE", RLIMIT_MSGQUEUE }, { "RLIMIT_NICE", RLIMIT_NICE },
        { "RLIMIT_RTPRIO", RLIMIT_RTPRIO },     { "RLIMIT_RTTIME", RLIMIT_RTTIME },
};

const char *slpam_rlimit_name(int i)
{
        return i >= 0 && i < SLPAM_RLIMIT_COUNT ? rlimits[i].name : NULL;
}

int slpam_rlimit_resource(int i)
{
        return i >= 0 && i < SLPAM_RLIMIT_COUNT ? rlimits[i].resource : -1;
}

static void set_err(char *err, size_t errlen, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

static void set_err(char *err, size_t errlen, const char *fmt, ...)
{
        va_list ap;

        if (err == NULL || errlen == 0)
                return;
        va_start(ap, fmt);
        vsnprintf(err, errlen, fmt, ap);
        va_end(ap);
}

static void warn(slpam_user_record_warn_fn fn, void *userdata, const char *field, const char *why)
{
        if (fn != NULL)
                fn(userdata, field, why);
}

/* No control character, no quote, no backslash: what systemd's string_is_safe() asks. */
static bool string_safe(const char *s)
{
        for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; p++)
                if (*p < ' ' || *p == 0x7f || *p == '"' || *p == '\'' || *p == '\\')
                        return false;
        return true;
}

/* A single path component: what systemd's filename_is_valid() accepts. */
static bool filename_ok(const char *s, size_t max)
{
        size_t n = strlen(s);

        return n > 0 && n <= max && strchr(s, '/') == NULL && strcmp(s, ".") != 0 && strcmp(s, "..") != 0;
}

/*
 * systemd's locale_is_valid(): a file name of fewer than 128 characters,
 * ll_CC.ENC@variant's own. Only the first language is looked for on the
 * system; the rest go into $LANGUAGE, a list with ':' between them, as they
 * are.
 */
static bool locale_ok(const char *s)
{
        return filename_ok(s, 127) &&
               s[strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-@")] == '\0';
}

/*
 * systemd's timezone_is_valid() syntax: letters, digits and "_+-./", no
 * leading '/', no empty or ".." component.
 */
static bool time_zone_name_ok(const char *tz)
{
        const char *p, *start = tz;

        if (*tz == '\0' || *tz == '/' || strlen(tz) > 255)
                return false;
        for (p = tz;; p++) {
                if (*p == '/' || *p == '\0') {
                        size_t n = (size_t) (p - start);

                        if (n == 0 || (n == 2 && start[0] == '.' && start[1] == '.') ||
                            (n == 1 && start[0] == '.'))
                                return false;
                        if (*p == '\0')
                                return true;
                        start = p + 1;
                        continue;
                }
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
                      strchr("_+-.", *p) != NULL))
                        return false;
        }
}

/* NAME=value: a variable name, and a value without control characters but tab. */
static bool environment_ok(const char *s)
{
        const char *eq = strchr(s, '=');

        if (eq == NULL || eq == s || (*s >= '0' && *s <= '9'))
                return false;
        for (const char *p = s; p < eq; p++)
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
                      *p == '_'))
                        return false;
        for (const unsigned char *p = (const unsigned char *) eq + 1; *p != '\0'; p++)
                if ((*p < ' ' && *p != '\t') || *p == 0x7f)
                        return false;
        return true;
}

static void strv_free(char **v)
{
        if (v == NULL)
                return;
        for (char **p = v; *p != NULL; p++)
                free(*p);
        free(v);
}

/*
 * The strings of JSON array v that ok() accepts, as a NULL-terminated list,
 * in one pass: the array's length bounds it. A string that is refused is
 * reported to warn and left out. -ENOMEM on failure.
 */
static int strv_from_array(const struct slpam_json *v, bool (*ok)(const char *), const char *field,
                           const char *why, char ***out, slpam_user_record_warn_fn wfn, void *ud)
{
        size_t n = slpam_json_length(v), k = 0;
        char **l = calloc(n + 1, sizeof(*l));

        if (l == NULL)
                return -ENOMEM;
        for (size_t i = 0; i < n; i++) {
                const char *s = slpam_json_string(slpam_json_at(v, i));

                if (s == NULL || !ok(s)) {
                        if (wfn != NULL)
                                wfn(ud, field, why);
                        continue;
                }
                if ((l[k] = strdup(s)) == NULL) {
                        strv_free(l);
                        return -ENOMEM;
                }
                k++;
        }
        *out = l;
        return 0;
}

/* Pointers into one array, by the string they point to, then by place. */
static int compare_entries(const void *a, const void *b)
{
        const char *const *x = *(const char *const *const *) a, *const *y = *(const char *const *const *) b;
        int r = strcmp(*x, *y);

        return r != 0 ? r : (x < y ? -1 : x > y);
}

/*
 * systemd's user_record_languages(): the preferred language, then the
 * additional ones, each once, in that order. Repeats are found on a sorted
 * index, so a list of a hundred thousand costs n log n, not n squared.
 */
static int join_languages(struct slpam_user_record *r)
{
        size_t n = 0, k = 0;
        const char **all = NULL, ***idx = NULL;
        bool *drop = NULL;
        char **out = NULL;
        int e = -ENOMEM;

        if (r->preferred_language != NULL)
                n++;
        for (char **p = r->additional_languages; p != NULL && *p != NULL; p++)
                n++;
        strv_free(r->languages);
        r->languages = NULL;
        if (n == 0)
                return 0;
        all = calloc(n, sizeof(*all));
        idx = calloc(n, sizeof(*idx));
        drop = calloc(n, sizeof(*drop));
        out = calloc(n + 1, sizeof(*out));
        if (all == NULL || idx == NULL || drop == NULL || out == NULL)
                goto done;
        if (r->preferred_language != NULL)
                all[k++] = r->preferred_language;
        for (char **p = r->additional_languages; p != NULL && *p != NULL; p++)
                all[k++] = *p;
        for (size_t i = 0; i < n; i++)
                idx[i] = &all[i];
        qsort(idx, n, sizeof(*idx), compare_entries);
        /* Each repeat sorts after the first of its kind: it is the one to drop. */
        for (size_t i = 1; i < n; i++)
                if (strcmp(*idx[i], *idx[i - 1]) == 0)
                        drop[idx[i] - all] = true;
        k = 0;
        for (size_t i = 0; i < n; i++)
                if (!drop[i] && (out[k++] = strdup(all[i])) == NULL)
                        goto done;
        r->languages = out;
        out = NULL;
        e = 0;
done:
        free(all);
        free(idx);
        free(drop);
        strv_free(out);
        return e;
}

static int replace_string(char **dst, const char *s)
{
        char *c = strdup(s);

        if (c == NULL)
                return -ENOMEM;
        free(*dst);
        *dst = c;
        return 0;
}

static bool is_hex(char c)
{
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool is_hex_id(const char *s)
{
        size_t n = 0;

        for (; s[n] != '\0'; n++)
                if (!is_hex(s[n]))
                        return false;
        return n == 32;
}

/*
 * Whether s names the machine ID `want` (32 hex digits), in any spelling
 * systemd's sd_id128_from_string() takes: 32 hex digits, or a UUID with its
 * dashes, with or without "urn:uuid:" before it. In either case of letters.
 */
static bool same_id(const char *s, const char *want)
{
        bool uuid = strncasecmp(s, "urn:uuid:", 9) == 0;
        char plain[33];
        size_t n = 0;

        if (uuid)
                s += 9;
        if (uuid || strlen(s) == 36) {
                if (strlen(s) != 36)
                        return false;
                for (size_t i = 0; i < 36; i++) {
                        if (i == 8 || i == 13 || i == 18 || i == 23) {
                                if (s[i] != '-')
                                        return false;
                        } else if (is_hex(s[i]))
                                plain[n++] = s[i];
                        else
                                return false;
                }
                plain[n] = '\0';
                s = plain;
        }
        return is_hex_id(s) && strcasecmp(s, want) == 0;
}

/* Whether v (a string or an array of strings) names `want`; IDs case-insensitively. */
static bool match_any(const struct slpam_json *v, const char *want, bool id)
{
        if (want == NULL || v == NULL)
                return false;
        if (slpam_json_type(v) == SLPAM_JSON_STRING) {
                const char *s = slpam_json_string(v);

                return id ? same_id(s, want) : strcmp(s, want) == 0;
        }
        if (slpam_json_type(v) != SLPAM_JSON_ARRAY)
                return false;
        for (size_t i = 0; i < slpam_json_length(v); i++) {
                const struct slpam_json *e = slpam_json_at(v, i);

                if (slpam_json_type(e) == SLPAM_JSON_STRING && match_any(e, want, id))
                        return true;
        }
        return false;
}

/*
 * systemd's per_machine_match(): an entry applies when any of its
 * conditions holds: matchMachineId names this machine, matchNotMachineId
 * does not, matchHostname names this host, matchNotHostname does not.
 */
static bool per_machine_applies(const struct slpam_json *e, const char *machine_id, const char *hostname)
{
        const struct slpam_json *m;

        if ((m = slpam_json_get(e, "matchMachineId")) != NULL && match_any(m, machine_id, true))
                return true;
        if ((m = slpam_json_get(e, "matchNotMachineId")) != NULL && machine_id != NULL &&
            !match_any(m, machine_id, true))
                return true;
        if ((m = slpam_json_get(e, "matchHostname")) != NULL && match_any(m, hostname, false))
                return true;
        if ((m = slpam_json_get(e, "matchNotHostname")) != NULL && hostname != NULL &&
            !match_any(m, hostname, false))
                return true;
        return false;
}

/* rlimit value: an unsigned integer below infinity, or null for infinity. */
static bool rlimit_value(const struct slpam_json *v, rlim_t *out)
{
        uint64_t w;

        if (v == NULL)
                return false;
        if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                *out = RLIM_INFINITY;
                return true;
        }
        if (slpam_json_uint64(v, &w) < 0 || w == UINT64_MAX || (rlim_t) w != w || (rlim_t) w == RLIM_INFINITY)
                return false;
        *out = (rlim_t) w;
        return true;
}

static int dispatch_rlimits(const struct slpam_json *v, struct slpam_user_record *r,
                            slpam_user_record_warn_fn wfn, void *ud)
{
        if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                memset(r->have_rlimit, 0, sizeof(r->have_rlimit));
                return 0;
        }
        if (slpam_json_type(v) != SLPAM_JSON_OBJECT) {
                warn(wfn, ud, "resourceLimits", "not an object");
                return 0;
        }
        for (size_t i = 0; i < slpam_json_length(v); i++) {
                const char *key = slpam_json_key_at(v, i);
                const struct slpam_json *val = slpam_json_at(v, i);
                struct rlimit rl;
                int k = -1;

                for (int j = 0; j < SLPAM_RLIMIT_COUNT; j++)
                        if (strcmp(key, rlimits[j].name) == 0)
                                k = j;
                if (k < 0) {
                        warn(wfn, ud, "resourceLimits", "a limit systemd does not know");
                        continue;
                }
                if (slpam_json_type(val) != SLPAM_JSON_OBJECT ||
                    !rlimit_value(slpam_json_get(val, "cur"), &rl.rlim_cur) ||
                    !rlimit_value(slpam_json_get(val, "max"), &rl.rlim_max) ||
                    (rl.rlim_max != RLIM_INFINITY && (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > rl.rlim_max))) {
                        warn(wfn, ud, rlimits[k].name, "not a {\"cur\", \"max\"} pair with cur <= max");
                        continue;
                }
                r->have_rlimit[k] = true;
                r->rlimit[k] = rl;
        }
        return 0;
}

static int dispatch_caps(const struct slpam_json *v, const char *field, uint64_t *out,
                         slpam_user_record_warn_fn wfn, void *ud)
{
        uint64_t mask = 0;
        bool one;

        if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                *out = SLPAM_CAPS_UNSET;
                return 0;
        }
        /*
         * One name alone is a list of one. Not in systemd: its user record
         * wants an array, leaves a string out, and the user keeps every
         * capability because of the missing brackets.
         */
        one = slpam_json_type(v) == SLPAM_JSON_STRING;
        if (!one && slpam_json_type(v) != SLPAM_JSON_ARRAY) {
                warn(wfn, ud, field, "not an array of capability names");
                return 0;
        }
        for (size_t i = 0; i < (one ? 1 : slpam_json_length(v)); i++) {
                const char *name = slpam_json_string(one ? v : slpam_json_at(v, i));
                int n = name != NULL ? slpam_cap_from_name(name) : -1;

                if (n < 0 || n > SLPAM_CAP_LIMIT) {
                        warn(wfn, ud, field, "a capability this kernel does not know");
                        continue;
                }
                mask |= UINT64_C(1) << n;
        }
        *out = mask;
        return 0;
}

static enum slpam_disposition disposition_from_name(const char *s)
{
        static const char *const names[] = {
                [SLPAM_USER_INTRINSIC] = "intrinsic", [SLPAM_USER_SYSTEM] = "system",
                [SLPAM_USER_DYNAMIC] = "dynamic",     [SLPAM_USER_REGULAR] = "regular",
                [SLPAM_USER_CONTAINER] = "container", [SLPAM_USER_FOREIGN] = "foreign",
                [SLPAM_USER_RESERVED] = "reserved",
        };

        for (size_t i = 1; s != NULL && i < sizeof(names) / sizeof(names[0]); i++)
                if (names[i] != NULL && strcmp(s, names[i]) == 0)
                        return (enum slpam_disposition) i;
        return SLPAM_USER_UNKNOWN;
}

static int dispatch_default_area(const struct slpam_json *section, struct slpam_user_record *r,
                                 slpam_user_record_warn_fn wfn, void *ud)
{
        const struct slpam_json *v = slpam_json_get(section, "defaultArea");
        const char *s = slpam_json_string(v);

        if (v == NULL)
                return 0;
        if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                free(r->default_area);
                r->default_area = NULL;
        } else if (s == NULL || !slpam_area_name_ok(s))
                warn(wfn, ud, "defaultArea", "not an area name");
        else
                return replace_string(&r->default_area, s);
        return 0;
}

/*
 * An access mode, 0 to 07777: a number, or a string of octal digits, which
 * systemd takes too and is how a umask is written everywhere but in JSON.
 * systemd's bound for a umask is 0777, for both. Here it is higher, for both:
 * the kernel ignores the bits above, and leaving the umask out for them would
 * drop the ones that restrict.
 */
static bool access_mode(const struct slpam_json *v, mode_t *out)
{
        const char *s = slpam_json_string(v);
        uint64_t u = 0;

        if (s != NULL) {
                if (*s == '\0')
                        return false;
                for (; *s != '\0'; s++) {
                        if (*s < '0' || *s > '7')
                                return false;
                        u = u << 3 | (uint64_t) (*s - '0');
                        if (u > 07777)
                                return false;
                }
        } else if (slpam_json_uint64(v, &u) < 0 || u > 07777)
                return false;
        *out = (mode_t) u;
        return true;
}

/*
 * The uid the record is for: the top level's, a matching perMachine
 * section's over it, this machine's binding over both, as in systemd. It is
 * no setting but what ties the record to the account: one that is not a uid
 * is remembered as such, over a good one it follows too, and
 * slpam_user_record_use() decides.
 */
static void dispatch_uid(const struct slpam_json *o, struct slpam_user_record *r)
{
        const struct slpam_json *v = slpam_json_get(o, "uid");
        uint64_t u;

        if (v == NULL)
                return;
        r->have_uid = r->uid_unreadable = false;
        if (slpam_json_type(v) == SLPAM_JSON_NULL)
                return;
        /* 65535 and 4294967295 are (uid_t) -1, in 16 bits and in 32: nobody's. */
        if (slpam_json_uint64(v, &u) < 0 || u >= UINT32_MAX || u == 65535) {
                r->uid_unreadable = true;
                return;
        }
        r->have_uid = true;
        r->uid = (uint32_t) u;
}

/*
 * What systemd-homed notes about the user on this machine: "binding" and
 * "status" are objects with a member for each machine, named by its ID.
 */
static const struct slpam_json *on_this_machine(const struct slpam_json *section, const char *machine_id)
{
        for (size_t i = 0; machine_id != NULL && i < slpam_json_length(section); i++) {
                const char *key = slpam_json_key_at(section, i);

                if (key != NULL && strcasecmp(key, machine_id) == 0)
                        return slpam_json_at(section, i);
        }
        return NULL;
}

/*
 * The fields a "perMachine" section may set too. Each wrong one is left
 * out with a warning; only allocation failures stop the record.
 */
static int dispatch_section(const struct slpam_json *o, struct slpam_user_record *r, bool top,
                            slpam_user_record_warn_fn wfn, void *ud)
{
        const struct slpam_json *v;
        const char *s;
        int64_t n;
        int e;

        /*
         * A field given as null clears it, as systemd's dispatchers do: a
         * perMachine section can take back what the top level set.
         */
        if ((v = slpam_json_get(o, "umask")) != NULL) {
                if (slpam_json_type(v) == SLPAM_JSON_NULL)
                        r->have_umask = false;
                else if (!access_mode(v, &r->umask))
                        warn(wfn, ud, "umask", "not an access mode, 0 to 07777");
                else
                        r->have_umask = true;
        }
        if ((v = slpam_json_get(o, "environment")) != NULL) {
                if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                        strv_free(r->environment);
                        r->environment = NULL;
                } else if (slpam_json_type(v) != SLPAM_JSON_ARRAY)
                        warn(wfn, ud, "environment", "not an array of NAME=value strings");
                else {
                        char **env;

                        if ((e = strv_from_array(v, environment_ok, "environment", "an entry that is not NAME=value",
                                                 &env, wfn, ud)) < 0)
                                return e;
                        strv_free(r->environment);
                        r->environment = env;
                }
        }
        if (top && (v = slpam_json_get(o, "emailAddress")) != NULL) {
                s = slpam_json_string(v);
                if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                        free(r->email_address);
                        r->email_address = NULL;
                } else if (s == NULL || *s == '\0' || !string_safe(s))
                        warn(wfn, ud, "emailAddress", "not a plain string");
                else if ((e = replace_string(&r->email_address, s)) < 0)
                        return e;
        }
        if ((v = slpam_json_get(o, "timeZone")) != NULL) {
                s = slpam_json_string(v);
                if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                        free(r->time_zone);
                        r->time_zone = NULL;
                } else if (s == NULL || !time_zone_name_ok(s))
                        warn(wfn, ud, "timeZone", "not a time zone name");
                else if ((e = replace_string(&r->time_zone, s)) < 0)
                        return e;
        }
        /* The two language fields replace what came before, each on its own; joined at the end. */
        if ((v = slpam_json_get(o, "preferredLanguage")) != NULL) {
                s = slpam_json_string(v);
                if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                        free(r->preferred_language);
                        r->preferred_language = NULL;
                } else if (s == NULL || !locale_ok(s))
                        warn(wfn, ud, "preferredLanguage", "not a locale name");
                else if ((e = replace_string(&r->preferred_language, s)) < 0)
                        return e;
        }
        if ((v = slpam_json_get(o, "additionalLanguages")) != NULL) {
                if (slpam_json_type(v) == SLPAM_JSON_NULL) {
                        strv_free(r->additional_languages);
                        r->additional_languages = NULL;
                } else if (slpam_json_type(v) != SLPAM_JSON_ARRAY)
                        warn(wfn, ud, "additionalLanguages", "not an array of locale names");
                else {
                        char **langs;

                        if ((e = strv_from_array(v, locale_ok, "additionalLanguages", "an entry that is not a locale",
                                                 &langs, wfn, ud)) < 0)
                                return e;
                        strv_free(r->additional_languages);
                        r->additional_languages = langs;
                }
        }
        if ((v = slpam_json_get(o, "niceLevel")) != NULL) {
                if (slpam_json_type(v) == SLPAM_JSON_NULL)
                        r->have_nice = false;
                else if (slpam_json_int64(v, &n) < 0 || n < -20 || n > 19)
                        warn(wfn, ud, "niceLevel", "not a nice level, -20 to 19");
                else {
                        r->have_nice = true;
                        r->nice_level = (int) n;
                }
        }
        if ((v = slpam_json_get(o, "resourceLimits")) != NULL && (e = dispatch_rlimits(v, r, wfn, ud)) < 0)
                return e;
        if ((v = slpam_json_get(o, "capabilityBoundingSet")) != NULL &&
            (e = dispatch_caps(v, "capabilityBoundingSet", &r->capability_bounding_set, wfn, ud)) < 0)
                return e;
        if ((v = slpam_json_get(o, "capabilityAmbientSet")) != NULL &&
            (e = dispatch_caps(v, "capabilityAmbientSet", &r->capability_ambient_set, wfn, ud)) < 0)
                return e;
        return dispatch_default_area(o, r, wfn, ud);
}

/* Whether user is name, or name@realm when the record has a realm. */
static bool names_user(const char *name, const char *realm, const char *user)
{
        size_t n;

        if (name == NULL || *name == '\0')
                return false;
        n = strlen(name);
        if (strncmp(user, name, n) != 0)
                return false;
        return user[n] == '\0' ||
               (realm != NULL && *realm != '\0' && user[n] == '@' && strcmp(user + n + 1, realm) == 0);
}

static bool in_aliases(const struct slpam_json *section, const char *realm, const char *user)
{
        const struct slpam_json *aliases = slpam_json_get(section, "aliases");

        if (aliases == NULL || slpam_json_type(aliases) != SLPAM_JSON_ARRAY)
                return false;
        for (size_t i = 0; i < slpam_json_length(aliases); i++)
                if (names_user(slpam_json_string(slpam_json_at(aliases, i)), realm, user))
                        return true;
        return false;
}

/*
 * systemd's user_record_matches_user_name(): a record is for the user it
 * names, for each of its aliases, and for either with @ and the record's
 * realm after it. *by_name says it was userName itself.
 */
static bool record_is_for(const struct slpam_json *root, const struct slpam_json *status, const char *user,
                          bool *by_name)
{
        const char *name = slpam_json_string(slpam_json_get(root, "userName"));
        const char *realm = slpam_json_string(slpam_json_get(root, "realm"));

        *by_name = name != NULL && strcmp(name, user) == 0;
        return *by_name || names_user(name, realm, user) || in_aliases(root, realm, user) ||
               in_aliases(status, realm, user);
}

void slpam_user_record_free(struct slpam_user_record *r)
{
        if (r == NULL)
                return;
        free(r->user_name);
        strv_free(r->environment);
        free(r->email_address);
        free(r->time_zone);
        strv_free(r->languages);
        free(r->preferred_language);
        strv_free(r->additional_languages);
        free(r->default_area);
        memset(r, 0, sizeof(*r));
        r->capability_bounding_set = r->capability_ambient_set = SLPAM_CAPS_UNSET;
}

enum slpam_record_use slpam_user_record_use(const struct slpam_user_record *r, uint32_t uid)
{
        if (r->have_uid && r->uid == uid)
                return SLPAM_RECORD_APPLIES;
        if (!r->by_name)
                return SLPAM_RECORD_NOT_USED;
        if (r->uid_unreadable)
                return SLPAM_RECORD_RESTRICTS;
        if (r->have_top_uid && r->top_uid != uid)
                return SLPAM_RECORD_NOT_USED;
        return r->have_uid ? SLPAM_RECORD_RESTRICTS : SLPAM_RECORD_APPLIES;
}

void slpam_user_record_keep_restrictions(struct slpam_user_record *r)
{
        /* What is kept is listed, not what goes: a field added later grants nothing by being forgotten. */
        struct slpam_user_record k = {
                .user_name = r->user_name,
                .by_name = r->by_name,
                .have_uid = r->have_uid,
                .uid = r->uid,
                .uid_unreadable = r->uid_unreadable,
                .have_top_uid = r->have_top_uid,
                .top_uid = r->top_uid,
                .restrict_only = true,
                .have_umask = r->have_umask,
                .umask = r->umask,
                .have_nice = r->have_nice && r->nice_level > 0,
                .nice_level = r->nice_level,
                .capability_bounding_set = r->capability_bounding_set,
                .capability_ambient_set = r->capability_ambient_set,
        };

        memcpy(k.have_rlimit, r->have_rlimit, sizeof(k.have_rlimit));
        memcpy(k.rlimit, r->rlimit, sizeof(k.rlimit));
        r->user_name = NULL; /* k's now */
        slpam_user_record_free(r);
        *r = k;
}

int slpam_user_record_parse(const char *text, size_t len, const char *user, const char *machine_id,
                            const char *hostname, struct slpam_user_record *out,
                            slpam_user_record_warn_fn wfn, void *ud, char *err, size_t errlen)
{
        struct slpam_user_record r = { 0 };
        struct slpam_json *root = NULL;
        const struct slpam_json *v, *status;
        char jerr[128] = "";
        const char *name;
        int e;

        r.capability_bounding_set = r.capability_ambient_set = SLPAM_CAPS_UNSET;
        e = slpam_json_parse(text, len, &root, jerr, sizeof(jerr));
        if (e < 0) {
                set_err(err, errlen, "not JSON: %s", jerr[0] != '\0' ? jerr : strerror(-e));
                return e == -ENOMEM ? -ENOMEM : e == -E2BIG ? -E2BIG : -EINVAL;
        }
        if (slpam_json_type(root) != SLPAM_JSON_OBJECT) {
                set_err(err, errlen, "not a JSON object");
                e = -EINVAL;
                goto fail;
        }
        name = slpam_json_string(slpam_json_get(root, "userName"));
        status = on_this_machine(slpam_json_get(root, "status"), machine_id);
        if (name == NULL || !record_is_for(root, status, user, &r.by_name)) {
                set_err(err, errlen, name == NULL ? "no userName" : "a record for another user");
                e = -EINVAL;
                goto fail;
        }
        /*
         * pam_systemd refuses a record with secrets in it
         * (USER_RECORD_REFUSE_SECRET). A drop-in carries them only by
         * mistake, and the mistake is the administrator's to see.
         */
        if (slpam_json_get(root, "secret") != NULL) {
                set_err(err, errlen, "it carries a \"secret\" section");
                e = -EINVAL;
                goto fail;
        }
        if ((r.user_name = strdup(name)) == NULL) {
                e = -ENOMEM;
                goto fail;
        }
        dispatch_uid(root, &r);
        r.have_top_uid = r.have_uid;
        r.top_uid = r.uid;
        if ((v = slpam_json_get(root, "disposition")) != NULL) {
                r.disposition = disposition_from_name(slpam_json_string(v));
                if (r.disposition == SLPAM_USER_UNKNOWN && slpam_json_type(v) != SLPAM_JSON_NULL)
                        warn(wfn, ud, "disposition", "not one systemd knows");
        }
        if ((e = dispatch_section(root, &r, true, wfn, ud)) < 0)
                goto fail;
        if ((v = slpam_json_get(root, "perMachine")) != NULL) {
                if (slpam_json_type(v) != SLPAM_JSON_ARRAY)
                        warn(wfn, ud, "perMachine", "not an array of objects");
                else
                        for (size_t i = 0; i < slpam_json_length(v); i++) {
                                const struct slpam_json *m = slpam_json_at(v, i);

                                if (slpam_json_type(m) != SLPAM_JSON_OBJECT) {
                                        warn(wfn, ud, "perMachine", "an entry that is not an object");
                                        continue;
                                }
                                if (!per_machine_applies(m, machine_id, hostname))
                                        continue;
                                dispatch_uid(m, &r);
                                if ((e = dispatch_section(m, &r, false, wfn, ud)) < 0)
                                        goto fail;
                        }
        }
        dispatch_uid(on_this_machine(slpam_json_get(root, "binding"), machine_id), &r);
        /*
         * An alias and the user are the same account only if they have the
         * same uid, which the caller compares: there has to be one.
         */
        if (!r.by_name && !r.have_uid) {
                set_err(err, errlen, "it names the user as an alias or with a realm, and gives no uid%s",
                        r.uid_unreadable ? " that is one" : "");
                e = -EINVAL;
                goto fail;
        }
        if ((e = dispatch_default_area(status, &r, wfn, ud)) < 0)
                goto fail;
        if ((e = join_languages(&r)) < 0)
                goto fail;
        slpam_json_free(root);
        *out = r;
        return 0;
fail:
        slpam_json_free(root);
        slpam_user_record_free(&r);
        return e;
}

/* /etc/machine-id: 32 hex digits and a newline, lowercased; false if not. */
static bool read_machine_id(char out[33])
{
        char buf[64];
        ssize_t n;
        int fd = open(SLPAM_USERDB_ROOT "/etc/machine-id", O_RDONLY | O_CLOEXEC | O_NOCTTY);

        if (fd < 0)
                return false;
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n < 32)
                return false;
        buf[32] = '\0';
        if (!is_hex_id(buf))
                return false;
        for (int i = 0; i < 32; i++)
                out[i] = buf[i] >= 'A' && buf[i] <= 'F' ? (char) (buf[i] - 'A' + 'a') : buf[i];
        out[32] = '\0';
        return true;
}

int slpam_user_record_parse_here(const char *text, size_t len, const char *user,
                                 struct slpam_user_record *out, slpam_user_record_warn_fn wfn, void *ud,
                                 char *err, size_t errlen)
{
        char machine_id[33], hostname[256];
        bool have_id = read_machine_id(machine_id);
        bool have_host = gethostname(hostname, sizeof(hostname)) == 0;

        hostname[sizeof(hostname) - 1] = '\0';
        return slpam_user_record_parse(text, len, user, have_id ? machine_id : NULL,
                                       have_host && hostname[0] != '\0' ? hostname : NULL, out, wfn, ud,
                                       err, errlen);
}

#define RECORD_MAX (1u << 20)

int slpam_user_record_load(const char *user, struct slpam_user_record *out, char **path_out,
                           slpam_user_record_warn_fn wfn, void *ud, char *err, size_t errlen)
{
        char *path = NULL, *buf = NULL;
        struct stat st;
        size_t len = 0;
        int fd = -1, e;

        if (path_out != NULL)
                *path_out = NULL;
        /* A name that cannot be a file name is not a drop-in, as in systemd. */
        if (user == NULL || !filename_ok(user, 255 - 5))
                return -ENOENT;
        int open_errno = ENOENT;

        for (size_t i = 0; i < sizeof(dropin_dirs) / sizeof(dropin_dirs[0]); i++) {
                free(path);
                if (asprintf(&path, "%s%s/%s.user", SLPAM_USERDB_ROOT, dropin_dirs[i], user) < 0)
                        return -ENOMEM;
                fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
                open_errno = errno;
                if (fd >= 0 || open_errno != ENOENT)
                        break;
        }
        if (fd < 0) {
                e = -open_errno;
                if (e != -ENOENT)
                        set_err(err, errlen, "cannot open it: %s", strerror(-e));
                goto out;
        }
        if (fstat(fd, &st) < 0) {
                e = -errno;
                set_err(err, errlen, "cannot stat it: %s", strerror(-e));
                goto out;
        }
        /*
         * The record decides a login's capabilities, limits and environment.
         * The directories are root's; the file must be too, and nobody else
         * may write it: a regular file, so not a FIFO to hang on either.
         */
        if (!S_ISREG(st.st_mode)) {
                e = -EINVAL;
                set_err(err, errlen, "not a regular file");
                goto out;
        }
        if ((st.st_uid != 0 && st.st_uid != geteuid()) || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                e = -EPERM;
                set_err(err, errlen, "owned by uid %u or writable by others; a record must be root's alone",
                        (unsigned) st.st_uid);
                goto out;
        }
        if (st.st_size > (off_t) RECORD_MAX) {
                e = -E2BIG;
                set_err(err, errlen, "larger than %u bytes", RECORD_MAX);
                goto out;
        }
        buf = malloc((size_t) st.st_size + 1);
        if (buf == NULL) {
                e = -ENOMEM;
                goto out;
        }
        while (len < (size_t) st.st_size) {
                ssize_t n = read(fd, buf + len, (size_t) st.st_size - len);

                if (n < 0 && errno == EINTR)
                        continue;
                if (n < 0) {
                        e = -errno;
                        set_err(err, errlen, "cannot read it: %s", strerror(-e));
                        goto out;
                }
                if (n == 0)
                        break;
                len += (size_t) n;
        }
        e = slpam_user_record_parse_here(buf, len, user, out, wfn, ud, err, errlen);
out:
        if (fd >= 0)
                close(fd);
        free(buf);
        if (path_out != NULL && e != -ENOENT) {
                *path_out = path;
                path = NULL;
        }
        free(path);
        return e;
}

bool slpam_time_zone_installed(const char *tz)
{
        char *path, magic[4];
        struct stat st;
        bool ok = false;
        int fd;

        if (tz == NULL || !time_zone_name_ok(tz))
                return false;
        if (asprintf(&path, "/usr/share/zoneinfo/%s", tz) < 0)
                return false;
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        free(path);
        if (fd < 0)
                return false;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && read(fd, magic, 4) == 4 &&
            memcmp(magic, "TZif", 4) == 0)
                ok = true;
        close(fd);
        return ok;
}

bool slpam_locale_installed(const char *locale)
{
        locale_t l;

        if (locale == NULL || !locale_ok(locale))
                return false;
        if (strcmp(locale, "C") == 0 || strcmp(locale, "POSIX") == 0 || strcmp(locale, "C.UTF-8") == 0)
                return true;
        l = newlocale(LC_ALL_MASK, locale, (locale_t) 0);
        if (l == (locale_t) 0)
                return false;
        freelocale(l);
        return true;
}
