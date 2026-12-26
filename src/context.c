/* SPDX-License-Identifier: Apache-2.0 */

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "context.h"

static bool empty(const char *s)
{
        return s == NULL || *s == '\0';
}

bool slpam_session_type_known(const char *type)
{
        static const char *const types[] = { "unspecified", "tty", "x11", "wayland", "mir", "web" };

        if (empty(type))
                return true;
        for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
                if (strcmp(type, types[i]) == 0)
                        return true;
        return false;
}

bool slpam_session_class_known(const char *session_class)
{
        static const char *const classes[] = {
                "user", "user-early", "user-incomplete", "user-light", "user-early-light", "greeter",
                "lock-screen", "background", "background-light", "manager", "manager-early", "none",
        };

        if (empty(session_class))
                return true;
        for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++)
                if (strcmp(session_class, classes[i]) == 0)
                        return true;
        return false;
}

bool slpam_desktop_safe(const char *desktop)
{
        if (empty(desktop))
                return true;
        /* UTF-8 validity is the module's to check (slpam_utf8), not this. */
        for (const unsigned char *p = (const unsigned char *) desktop; *p != '\0'; p++)
                if (*p < ' ' || *p == 0x7f || *p == '\\' || *p == '"' || *p == '\'')
                        return false;
        return true;
}

bool slpam_inhibit_known(const char *what)
{
        static const char *const known[] = {
                "shutdown", "sleep", "idle", "handle-power-key", "handle-suspend-key",
                "handle-hibernate-key", "handle-lid-switch", "handle-reboot-key",
        };

        if (what == NULL)
                return false;
        for (;;) {
                size_t len = strcspn(what, ":"), i;

                for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
                        if (strlen(known[i]) == len && strncmp(what, known[i], len) == 0)
                                break;
                if (i == sizeof(known) / sizeof(known[0]))
                        return false;
                if (what[len] == '\0')
                        return true;
                what += len + 1;
        }
}

bool slpam_bus_unix_socket(const char *address, char *out, size_t n, bool *abstract)
{
        const char *v, *end;
        size_t len;

        if (address == NULL || strchr(address, ';') != NULL || strncmp(address, "unix:", 5) != 0)
                return false;
        address += 5;
        /* The key is the first one; a guid= or other key may follow. */
        if (strncmp(address, "path=", 5) == 0) {
                *abstract = false;
                v = address + 5;
        } else if (strncmp(address, "abstract=", 9) == 0) {
                *abstract = true;
                v = address + 9;
        } else
                return false;
        end = strchr(v, ',');
        len = end != NULL ? (size_t) (end - v) : strlen(v);
        if (len == 0 || len >= n || memchr(v, '%', len) != NULL)
                return false;
        memcpy(out, v, len);
        out[len] = '\0';
        return true;
}

const char *slpam_class_fallback(const char *session_class)
{
        static const char *const to_user[] = { "user-early", "user-light", "user-early-light", "user-incomplete" };
        static const char *const to_background[] = { "background-light", "manager", "manager-early" };

        if (session_class == NULL)
                return NULL;
        for (size_t i = 0; i < sizeof(to_user) / sizeof(to_user[0]); i++)
                if (strcmp(session_class, to_user[i]) == 0)
                        return "user";
        for (size_t i = 0; i < sizeof(to_background) / sizeof(to_background[0]); i++)
                if (strcmp(session_class, to_background[i]) == 0)
                        return "background";
        return NULL;
}

/* host[0..n) ends in suffix, in any case. */
static bool ends_with(const char *host, size_t n, const char *suffix)
{
        size_t k = strlen(suffix);

        return n >= k && strncasecmp(host + n - k, suffix, k) == 0;
}

bool slpam_is_localhost(const char *host)
{
        static const char name[] = "localhost", domain[] = ".localdomain";
        size_t n;

        if (empty(host))
                return false;
        n = strlen(host);
        if (host[n - 1] == '.')
                n--;
        if (ends_with(host, n, domain))
                n -= strlen(domain);
        return ends_with(host, n, name) && (n == strlen(name) || host[n - strlen(name) - 1] == '.');
}

uint32_t slpam_parse_vtnr(const char *s)
{
        uint64_t v = 0;

        if (empty(s))
                return 0;
        for (; *s != '\0'; s++) {
                if (*s < '0' || *s > '9')
                        return 0;
                v = v * 10 + (uint64_t) (*s - '0');
                if (v > UINT32_MAX)
                        return 0;
        }
        return (uint32_t) v;
}

uint32_t slpam_vtnr_from_stat(const char *stat)
{
        const char *p;
        unsigned tty_nr, major, minor;

        /* The command name may itself contain ')' and spaces: skip to the last. */
        p = stat != NULL ? strrchr(stat, ')') : NULL;
        if (p == NULL)
                return 0;
        /* state ppid pgrp session tty_nr */
        if (sscanf(p + 1, " %*c %*d %*d %*d %u", &tty_nr) != 1)
                return 0;
        major = (tty_nr >> 8) & 0xfff;
        minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
        /* Major 4, minors 1-63 are tty1-tty63; minor 0 is "the current VT". */
        return major == 4 && minor >= 1 && minor <= 63 ? minor : 0;
}

enum slpam_disposition slpam_disposition_from_uid(uint32_t uid)
{
        if (uid == 0 || uid == 65534)
                return SLPAM_USER_INTRINSIC;
        if (uid <= 999)
                return SLPAM_USER_SYSTEM;
        if ((uid >= 60578 && uid <= 60705) || (uid >= 61184 && uid <= 65519))
                return SLPAM_USER_DYNAMIC;
        if (uid >= 0x80000u && uid <= 0x6FFF0000u + 0xFFFFu)
                return SLPAM_USER_CONTAINER;
        if (uid >= 0x7FFE0000u && uid <= 0x7FFE0000u + 0xFFFFu)
                return SLPAM_USER_FOREIGN;
        if (uid > INT32_MAX)
                return SLPAM_USER_RESERVED;
        return SLPAM_USER_REGULAR;
}

/* pam_systemd's choice of class, made only when none was asked for. */
static const char *pick_class(const struct slpam_context *c)
{
        bool background = strcmp(c->type, "unspecified") == 0;
        bool graphical = strcmp(c->type, "x11") == 0 || strcmp(c->type, "wayland") == 0 ||
                         strcmp(c->type, "mir") == 0;

        switch (c->disposition) {
        case SLPAM_USER_INTRINSIC:
        case SLPAM_USER_SYSTEM:
        case SLPAM_USER_DYNAMIC:
                if (background)
                        return "background-light";
                return c->uid == 0 ? "user-early" : graphical ? "user" : "user-light";
        case SLPAM_USER_REGULAR:
                if (!empty(c->area))
                        return background ? "background-light" : "user-light";
                break;
        default:
                break;
        }
        return background ? "background" : "user";
}

void slpam_context_settle(struct slpam_context *c)
{
        if (c->service != NULL && strcmp(c->service, "systemd-user") == 0) {
                c->type = "unspecified";
                if (empty(c->session_class))
                        c->session_class = c->disposition == SLPAM_USER_INTRINSIC ||
                                           c->disposition == SLPAM_USER_SYSTEM ||
                                           c->disposition == SLPAM_USER_DYNAMIC ? "manager-early" : "manager";
                c->tty = NULL;
        } else if (!empty(c->tty) && strchr(c->tty, ':') != NULL) {
                if (empty(c->display))
                        c->display = c->tty;
                c->tty = NULL;
        } else if (c->tty != NULL && strcmp(c->tty, "cron") == 0) {
                c->type = "unspecified";
                if (empty(c->session_class))
                        c->session_class = "background";
                c->tty = NULL;
        } else if (c->tty != NULL && strcmp(c->tty, "ssh") == 0) {
                c->type = "tty";
                if (empty(c->session_class))
                        c->session_class = "user";
                c->tty = NULL;
        } else if (c->tty != NULL && strncmp(c->tty, "/dev/", 5) == 0) {
                c->tty += 5;
        }

        if (!empty(c->seat) && strcmp(c->seat, "seat0") != 0)
                c->vtnr = 0;

        if (empty(c->type))
                c->type = !empty(c->display) ? "x11" :
                          !empty(c->tty) ? "tty" : "unspecified";
        if (empty(c->session_class))
                c->session_class = pick_class(c);
        /* After the default, as pam_systemd does: a class left to the
         * module is as incomplete as one the display manager named. */
        if (c->incomplete && strcmp(c->session_class, "user") == 0)
                c->session_class = "user-incomplete";

        c->remote = !empty(c->remote_host) && !slpam_is_localhost(c->remote_host);
}

bool slpam_context_incomplete_ignored(const struct slpam_context *c)
{
        return c->incomplete && strcmp(c->session_class, "user-incomplete") != 0;
}

const char *slpam_escape(char *buf, size_t size, const char *s)
{
        size_t n = 0;

        for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; p++) {
                /* Room for one more escape, "..." and the NUL. */
                if (n + 4 + 3 + 1 > size) {
                        strcpy(buf + n, "...");
                        return buf;
                }
                if (*p < ' ' || *p >= 0x7f || *p == '\\')
                        n += (size_t) sprintf(buf + n, "\\x%02x", *p);
                else
                        buf[n++] = (char) *p;
        }
        buf[n] = '\0';
        return buf;
}
