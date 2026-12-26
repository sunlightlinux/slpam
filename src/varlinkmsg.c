/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "varlinkmsg.h"

/* A growing string; a failed allocation sticks, and is reported once, at the end. */
struct jbuf {
        char *p;
        size_t n, cap;
        bool oom;
        bool first;     /* no member yet in the object being written */
};

static void put(struct jbuf *b, const char *s, size_t n)
{
        if (b->oom)
                return;
        if (b->n + n + 1 > b->cap) {
                size_t cap = b->cap != 0 ? b->cap : 256;
                char *p;

                while (b->n + n + 1 > cap) {
                        if (cap > SIZE_MAX / 2) {
                                b->oom = true;
                                return;
                        }
                        cap *= 2;
                }
                p = realloc(b->p, cap);
                if (p == NULL) {
                        b->oom = true;
                        return;
                }
                b->p = p;
                b->cap = cap;
        }
        memcpy(b->p + b->n, s, n);
        b->n += n;
        b->p[b->n] = '\0';
}

static void puts_(struct jbuf *b, const char *s)
{
        put(b, s, strlen(s));
}

/*
 * A JSON string. Every string the module sends has passed slpam_utf8()
 * (valid UTF-8, no control character), so the escapes below should
 * never be needed; they are here so that a string that slipped past it
 * is still one string on the wire and cannot end the object or the
 * message early.
 */
static void put_string(struct jbuf *b, const char *s)
{
        put(b, "\"", 1);
        for (const unsigned char *c = (const unsigned char *) s; *c != '\0'; c++) {
                char esc[8];

                if (*c == '"' || *c == '\\') {
                        esc[0] = '\\';
                        esc[1] = (char) *c;
                        put(b, esc, 2);
                } else if (*c < 0x20 || *c == 0x7f) {
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned) *c);
                        put(b, esc, 6);
                } else
                        put(b, (const char *) c, 1);
        }
        put(b, "\"", 1);
}

/* The enum spelling of a value: '_' for '-', as io.systemd.Login spells user-early. */
static void put_enum(struct jbuf *b, const char *s)
{
        char *copy = strdup(s);

        if (copy == NULL) {
                b->oom = true;
                return;
        }
        for (char *p = copy; *p != '\0'; p++)
                if (*p == '-')
                        *p = '_';
        put_string(b, copy);
        free(copy);
}

static void key(struct jbuf *b, const char *k)
{
        if (!b->first)
                put(b, ",", 1);
        b->first = false;
        put_string(b, k);
        put(b, ":", 1);
}

static void member_string(struct jbuf *b, const char *k, const char *v)
{
        if (v == NULL || *v == '\0')
                return;
        key(b, k);
        put_string(b, v);
}

static void member_uint(struct jbuf *b, const char *k, uint64_t v)
{
        char num[24];

        key(b, k);
        snprintf(num, sizeof(num), "%" PRIu64, v);
        puts_(b, num);
}

/* The message's NUL is the string's own: the length counts it. */
static char *finish(struct jbuf *b, size_t *len)
{
        if (b->oom) {
                free(b->p);
                return NULL;
        }
        *len = b->n + 1;
        return b->p;
}

bool slpam_varlink_boot_id(const char *text, char out[33])
{
        char id[33];
        size_t n = 0;
        const char *p = text;

        /* 8-4-4-4-12, the dashes exactly there. */
        for (int i = 0; i < 36; i++, p++) {
                bool dash = i == 8 || i == 13 || i == 18 || i == 23;

                if (dash) {
                        if (*p != '-')
                                return false;
                        continue;
                }
                if (*p >= '0' && *p <= '9')
                        id[n++] = *p;
                else if (*p >= 'a' && *p <= 'f')
                        id[n++] = *p;
                else if (*p >= 'A' && *p <= 'F')
                        id[n++] = (char) (*p - 'A' + 'a');
                else
                        return false;
        }
        if (*p == '\n')
                p++;
        if (*p != '\0')
                return false;
        id[n] = '\0';
        memcpy(out, id, sizeof(id));
        return true;
}

char *slpam_varlink_create_request(const struct slpam_context *c, uid_t uid,
                                   const struct slpam_varlink_pid *pid, const char *extra, size_t *len)
{
        struct jbuf b = { .first = true };

        puts_(&b, "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{");
        member_uint(&b, "UID", (uint64_t) uid);

        key(&b, "PID");
        b.first = true;
        put(&b, "{", 1);
        member_uint(&b, "pid", (uint64_t) pid->pid);
        if (pid->pidfd_id > 0) {
                member_uint(&b, "pidfdId", pid->pidfd_id);
                member_string(&b, "bootId", pid->boot_id);
        }
        put(&b, "}", 1);
        b.first = false;

        member_string(&b, "Service", c->service);
        if (c->type != NULL && *c->type != '\0') {
                key(&b, "Type");
                put_enum(&b, c->type);
        }
        if (c->session_class != NULL && *c->session_class != '\0') {
                key(&b, "Class");
                put_enum(&b, c->session_class);
        }
        member_string(&b, "Desktop", c->desktop);
        member_string(&b, "Seat", c->seat);
        if (c->vtnr > 0)
                member_uint(&b, "VTNr", c->vtnr);
        member_string(&b, "TTY", c->tty);
        member_string(&b, "Display", c->display);
        key(&b, "Remote");
        puts_(&b, c->remote ? "true" : "false");
        member_string(&b, "RemoteUser", c->remote_user);
        member_string(&b, "RemoteHost", c->remote_host);

        /* XDG_SESSION_EXTRA_DEVICE_ACCESS: ':'-separated, as pam_systemd reads it. */
        if (extra != NULL) {
                bool any = false;

                for (const char *p = extra; *p != '\0';) {
                        size_t n = strcspn(p, ":");

                        if (n > 0) {
                                char *one = strndup(p, n);

                                if (one == NULL) {
                                        b.oom = true;
                                        break;
                                }
                                if (!any) {
                                        key(&b, "ExtraDeviceAccess");
                                        put(&b, "[", 1);
                                } else
                                        put(&b, ",", 1);
                                any = true;
                                put_string(&b, one);
                                free(one);
                        }
                        p += n;
                        if (*p == ':')
                                p++;
                }
                if (any)
                        put(&b, "]", 1);
        }
        puts_(&b, "}}");
        return finish(&b, len);
}

char *slpam_varlink_release_request(const char *id, size_t *len)
{
        struct jbuf b = { .first = true };

        puts_(&b, "{\"method\":\"io.systemd.Login.ReleaseSession\",\"parameters\":{");
        key(&b, "Id");
        put_string(&b, id);
        puts_(&b, "}}");
        return finish(&b, len);
}

void slpam_varlink_reply_clear(struct slpam_varlink_reply *r)
{
        free(r->error);
        free(r->parameter);
        free(r->id);
        free(r->runtime);
        free(r->seat);
        free(r->lost);
        memset(r, 0, sizeof(*r));
}

bool slpam_session_id_releasable(const char *id)
{
        return id != NULL && *id != '\0' && strcmp(id, "self") != 0 && strcmp(id, "auto") != 0 &&
               strlen(id) <= 255;
}

bool slpam_varlink_session_id_ok(const char *id)
{
        size_t n = 0;

        if (!slpam_session_id_releasable(id))
                return false;
        for (const char *p = id; *p != '\0'; p++, n++)
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9')))
                        return false;
        return n > 0 && n <= 64;
}

static bool has_control(const char *s)
{
        for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; p++)
                if (*p < 0x20 || *p == 0x7f)
                        return true;
        return false;
}

static int fail(char *err, size_t errlen, const char *why)
{
        if (err != NULL && errlen > 0)
                snprintf(err, errlen, "%s", why);
        return -EINVAL;
}

static int dup_into(char **dst, const char *src)
{
        *dst = strdup(src);
        return *dst != NULL ? 0 : -ENOMEM;
}

/* The CreateSession reply's parameters, into r. */
static int parse_session(const struct slpam_json *params, struct slpam_varlink_reply *r, char *err,
                         size_t errlen)
{
        const struct slpam_json *v;
        const char *s;
        uint64_t u;

        s = slpam_json_string(slpam_json_get(params, "Id"));
        if (!slpam_varlink_session_id_ok(s))
                return fail(err, errlen, s == NULL ? "no session id" : "the session id is not valid");
        s = slpam_json_string(slpam_json_get(params, "RuntimePath"));
        if (s == NULL || s[0] != '/' || has_control(s))
                return fail(err, errlen, s == NULL ? "no runtime path" : "the runtime path is not absolute");
        if (slpam_json_uint64(slpam_json_get(params, "UID"), &u) < 0 || u >= UINT32_MAX)
                return fail(err, errlen, "no valid UID");
        r->uid = (uint32_t) u;

        v = slpam_json_get(params, "Seat");
        if (slpam_json_type(v) != SLPAM_JSON_NULL) {
                s = slpam_json_string(v);
                if (s == NULL || has_control(s))
                        return fail(err, errlen, "the seat is not a valid string");
        }
        v = slpam_json_get(params, "VTNr");
        if (slpam_json_type(v) != SLPAM_JSON_NULL) {
                if (slpam_json_uint64(v, &u) < 0 || u > UINT32_MAX)
                        return fail(err, errlen, "the VT number is not valid");
                r->vtnr = (uint32_t) u;
        }

        if (dup_into(&r->id, slpam_json_string(slpam_json_get(params, "Id"))) < 0 ||
            dup_into(&r->runtime, slpam_json_string(slpam_json_get(params, "RuntimePath"))) < 0)
                return -ENOMEM;
        s = slpam_json_string(slpam_json_get(params, "Seat"));
        if (s != NULL && *s != '\0' && dup_into(&r->seat, s) < 0)
                return -ENOMEM;
        return 0;
}

int slpam_varlink_parse_reply(const char *text, size_t len, bool session,
                              struct slpam_varlink_reply *out, char *err, size_t errlen)
{
        struct slpam_varlink_reply r = { 0 };
        struct slpam_json *root = NULL;
        const struct slpam_json *v, *params;
        char *lost = NULL;
        bool b;
        int e;

        memset(out, 0, sizeof(*out));
        if (len > SLPAM_VARLINK_MAX_REPLY)
                return -E2BIG;
        e = slpam_json_parse(text, len, &root, err, errlen);
        if (e < 0)
                return e;
        e = -EINVAL;
        if (slpam_json_type(root) != SLPAM_JSON_OBJECT) {
                fail(err, errlen, "the reply is not an object");
                goto out;
        }
        v = slpam_json_get(root, "continues");
        if (slpam_json_type(v) != SLPAM_JSON_NULL && (slpam_json_bool(v, &b) < 0 || b)) {
                fail(err, errlen, "the reply continues, and none was asked for");
                goto out;
        }
        params = slpam_json_get(root, "parameters");
        if (slpam_json_type(params) != SLPAM_JSON_NULL && slpam_json_type(params) != SLPAM_JSON_OBJECT) {
                fail(err, errlen, "the parameters are not an object");
                goto out;
        }
        v = slpam_json_get(root, "error");
        if (slpam_json_type(v) != SLPAM_JSON_NULL) {
                const char *name = slpam_json_string(v), *p;

                if (name == NULL || *name == '\0' || has_control(name)) {
                        fail(err, errlen, "the error is not a name");
                        goto out;
                }
                e = -ENOMEM;
                if (dup_into(&r.error, name) < 0)
                        goto out;
                p = slpam_json_string(slpam_json_get(params, "parameter"));
                if (p != NULL && !has_control(p) && dup_into(&r.parameter, p) < 0)
                        goto out;
                e = 0;
                goto out;
        }
        e = session ? parse_session(params, &r, err, errlen) : 0;
        if (e == -EINVAL) {
                const char *id = slpam_json_string(slpam_json_get(params, "Id"));

                /* Out of memory, it is only not released: its leader's end ends it. */
                lost = id != NULL ? strdup(id) : NULL;
        }
out:
        slpam_json_free(root);
        if (e < 0) {
                slpam_varlink_reply_clear(&r);
                out->lost = lost;
        } else
                *out = r;
        return e;
}
