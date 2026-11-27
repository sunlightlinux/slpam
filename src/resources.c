/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>

#include "resources.h"

#define WHITESPACE " \t\n\r"
#define USEC_PER_SEC UINT64_C(1000000)
#define USEC_INFINITY UINT64_MAX

static bool is_digit(char c)
{
        return c >= '0' && c <= '9';
}

static bool empty(const char *s)
{
        return s == NULL || *s == '\0';
}

/* Leading digits of p as a number, or -ERANGE past UINT64_MAX; *end after them. */
static int digits(const char *p, uint64_t *ret, const char **end)
{
        uint64_t v = 0;

        if (!is_digit(*p))
                return -EINVAL;
        for (; is_digit(*p); p++) {
                unsigned d = (unsigned) (*p - '0');

                if (v > (UINT64_MAX - d) / 10)
                        return -ERANGE;
                v = v * 10 + d;
        }
        *ret = v;
        *end = p;
        return 0;
}

int slpam_parse_u64(const char *s, uint64_t *ret)
{
        const char *end;
        uint64_t v;
        int r;

        if (s == NULL)
                return -EINVAL;
        /* systemd's safe_atou64 skips leading space and takes a '+'. */
        s += strspn(s, WHITESPACE);
        if (*s == '+')
                s++;
        /*
         * And reads "010" as octal 8 and "0x10" as 16, where an
         * administrator reading the pam.d line sees ten. Rather than
         * pick one, both spellings are refused, with a warning.
         */
        if (s[0] == '0' && s[1] != '\0')
                return -EINVAL;
        r = digits(s, &v, &end);
        if (r < 0)
                return r;
        if (*end != '\0')
                return -EINVAL;
        *ret = v;
        return 0;
}

int slpam_parse_size(const char *s, uint64_t *ret)
{
        static const struct {
                const char *suffix;
                uint64_t factor;
        } iec[] = {
                { "E", UINT64_C(1) << 60 }, { "P", UINT64_C(1) << 50 }, { "T", UINT64_C(1) << 40 },
                { "G", UINT64_C(1) << 30 }, { "M", UINT64_C(1) << 20 }, { "K", UINT64_C(1) << 10 },
                { "B", 1 },                 { "", 1 },
        };
        const size_t n_iec = sizeof(iec) / sizeof(iec[0]);
        const char *p = s;
        uint64_t total = 0;
        size_t start = 0;

        if (s == NULL)
                return -EINVAL;
        /* Components in falling order, as systemd's parse_size: "1G 512M". */
        do {
                uint64_t whole, part;
                double frac = 0;
                const char *e;
                size_t i;
                int r;

                p += strspn(p, WHITESPACE);
                if (*p == '-')
                        return -ERANGE;
                /* strtoull, which systemd uses, takes a '+'. */
                if (*p == '+')
                        p++;
                r = digits(p, &whole, &e);
                if (r < 0)
                        return r;
                if (*e == '.') {
                        e++;
                        /* As systemd: the places as a number, then scaled down; "10." is 10. */
                        if (is_digit(*e)) {
                                const char *f = e;
                                uint64_t places;

                                r = digits(f, &places, &e);
                                if (r < 0)
                                        return r;
                                frac = (double) places;
                                for (; f < e; f++)
                                        frac /= 10;
                        }
                }
                e += strspn(e, WHITESPACE);
                for (i = start; i < n_iec; i++)
                        if (strncmp(e, iec[i].suffix, strlen(iec[i].suffix)) == 0)
                                break;
                if (i >= n_iec)
                        return -EINVAL;
                /*
                 * whole * factor, plus less than one factor for the fraction,
                 * must fit. Written so that whole + 1 cannot wrap, which
                 * systemd's "l + (frac > 0)" does for a whole of UINT64_MAX.
                 */
                if (whole > UINT64_MAX / iec[i].factor ||
                    (frac > 0 && whole >= UINT64_MAX / iec[i].factor))
                        return -ERANGE;
                part = whole * iec[i].factor + (uint64_t) (frac * (double) iec[i].factor);
                if (part > UINT64_MAX - total)
                        return -ERANGE;
                total += part;
                p = e + strlen(iec[i].suffix);
                start = i + 1;
        } while (*p != '\0');
        *ret = total;
        return 0;
}

/* A plain non-negative decimal int: no sign, no leading zero (but "0"). */
static int parts_integer(const char *p, size_t len)
{
        int v = 0;

        /* safe_atou_full skips leading space before refusing a sign. */
        while (len > 0 && strchr(WHITESPACE, *p) != NULL) {
                p++;
                len--;
        }

        if (len == 0 || (len > 1 && p[0] == '0'))
                return -EINVAL;
        for (size_t i = 0; i < len; i++) {
                if (!is_digit(p[i]))
                        return -EINVAL;
                if (v > (INT_MAX - (p[i] - '0')) / 10)
                        return -ERANGE;
                v = v * 10 + (p[i] - '0');
        }
        return v;
}

/* "<int>[.<places digits>]<symbol>", scaled by 10^places. */
static int parts_value(const char *s, const char *symbol, int places)
{
        size_t len = strlen(s), sl = strlen(symbol);
        const char *dot;
        int v, q = 0, scale = 1, got = 0;

        if (len < sl || strcmp(s + len - sl, symbol) != 0)
                return -EINVAL;
        len -= sl;
        for (int i = 0; i < places; i++)
                scale *= 10;
        dot = memchr(s, '.', len);
        if (dot != NULL) {
                const char *f = dot + 1;
                size_t flen = len - (size_t) (f - s);

                /* One place or `places` places; none, or more, is refused. */
                if (flen == 0 || flen > (size_t) places)
                        return -EINVAL;
                for (size_t i = 0; i < flen; i++) {
                        if (!is_digit(f[i]))
                                return -EINVAL;
                        q = q * 10 + (f[i] - '0');
                        got++;
                }
                for (; got < places; got++)
                        q *= 10;
                len = (size_t) (dot - s);
        }
        v = parts_integer(s, len);
        if (v < 0)
                return v;
        if (v > (INT_MAX - q) / scale)
                return -ERANGE;
        return v * scale + q;
}

int slpam_parse_permyriad(const char *s)
{
        size_t len;
        int v;

        if (s == NULL)
                return -EINVAL;
        len = strlen(s);
        if (len >= 3 && strcmp(s + len - 3, "\xe2\x80\xb1") == 0)        /* ‱ */
                v = parts_value(s, "\xe2\x80\xb1", 0);
        else if (len >= 3 && strcmp(s + len - 3, "\xe2\x80\xb0") == 0)   /* ‰ */
                v = parts_value(s, "\xe2\x80\xb0", 1);
        else
                v = parts_value(s, "%", 2);
        if (v > 10000)
                return -ERANGE;
        return v;
}

static const char *multiplier(const char *p, uint64_t *usec)
{
        static const struct {
                const char *suffix;
                uint64_t usec;
        } table[] = {
                /* Longest first where one is a prefix of another, as in systemd. */
                { "seconds", USEC_PER_SEC },          { "second", USEC_PER_SEC },
                { "sec", USEC_PER_SEC },              { "s", USEC_PER_SEC },
                { "minutes", 60 * USEC_PER_SEC },     { "minute", 60 * USEC_PER_SEC },
                { "min", 60 * USEC_PER_SEC },         { "months", 2629800 * USEC_PER_SEC },
                { "month", 2629800 * USEC_PER_SEC },  { "M", 2629800 * USEC_PER_SEC },
                { "msec", 1000 },                     { "ms", 1000 },
                { "m", 60 * USEC_PER_SEC },           { "hours", 3600 * USEC_PER_SEC },
                { "hour", 3600 * USEC_PER_SEC },      { "hr", 3600 * USEC_PER_SEC },
                { "h", 3600 * USEC_PER_SEC },         { "days", 86400 * USEC_PER_SEC },
                { "day", 86400 * USEC_PER_SEC },      { "d", 86400 * USEC_PER_SEC },
                { "weeks", 604800 * USEC_PER_SEC },   { "week", 604800 * USEC_PER_SEC },
                { "w", 604800 * USEC_PER_SEC },       { "years", 31557600 * USEC_PER_SEC },
                { "year", 31557600 * USEC_PER_SEC },  { "y", 31557600 * USEC_PER_SEC },
                { "usec", 1 },                        { "us", 1 },
                { "\xce\xbcs", 1 },                   { "\xc2\xb5s", 1 },
        };

        for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
                size_t n = strlen(table[i].suffix);

                if (strncmp(p, table[i].suffix, n) == 0) {
                        *usec = table[i].usec;
                        return p + n;
                }
        }
        return p;
}

int slpam_parse_sec(const char *s, uint64_t *ret)
{
        const char *p;
        uint64_t usec = 0;
        bool something = false;

        if (s == NULL)
                return -EINVAL;
        p = s + strspn(s, WHITESPACE);
        if (strncmp(p, "infinity", 8) == 0) {
                if (p[8 + strspn(p + 8, WHITESPACE)] != '\0')
                        return -EINVAL;
                *ret = USEC_INFINITY;
                return 0;
        }
        for (;;) {
                uint64_t mult = USEC_PER_SEC, l, k;
                const char *e, *after;
                int r;

                p += strspn(p, WHITESPACE);
                if (*p == '\0') {
                        if (!something)
                                return -EINVAL;
                        break;
                }
                if (*p == '-')
                        return -ERANGE;
                /* strtoll, which systemd uses, takes a '+'. */
                if (*p == '+')
                        p++;
                if (*p == '.') {
                        l = 0;
                        e = p;
                } else {
                        r = digits(p, &l, &e);
                        if (r < 0)
                                return r;
                        if (l > (uint64_t) LLONG_MAX)
                                return -ERANGE;
                }
                if (*e == '.') {
                        p = e + 1;
                        p += strspn(p, "0123456789");
                } else
                        p = e;
                after = multiplier(p + strspn(p, WHITESPACE), &mult);
                /* Not "12.34.56", but "12.34 .56" and "12.34s.56" are fine. */
                if (after == p && *after != '\0')
                        return -EINVAL;
                p = after;
                if (l >= USEC_INFINITY / mult)
                        return -ERANGE;
                k = l * mult;
                if (k >= USEC_INFINITY - usec)
                        return -ERANGE;
                usec += k;
                something = true;
                if (*e == '.') {
                        uint64_t m = mult / 10;
                        const char *b;

                        for (b = e + 1; is_digit(*b); b++, m /= 10) {
                                k = (uint64_t) (*b - '0') * m;
                                if (k >= USEC_INFINITY - usec)
                                        return -ERANGE;
                                usec += k;
                        }
                        /* Not "3." or "3.sec". */
                        if (b == e + 1)
                                return -EINVAL;
                }
        }
        *ret = usec;
        return 0;
}

int slpam_parse_weight(const char *s, int cpu, uint64_t *ret)
{
        uint64_t v;
        int r;

        if (cpu && s != NULL && strcmp(s, "idle") == 0) {
                *ret = 0;
                return 0;
        }
        r = slpam_parse_u64(s, &v);
        if (r < 0)
                return r;
        if (v < 1 || v > 10000)
                return -ERANGE;
        *ret = v;
        return 0;
}

size_t slpam_limits_properties(const struct slpam_limits *l, struct slpam_property *out,
                               slpam_limits_warn_fn warn, void *userdata)
{
        size_t n = 0;
        uint64_t v;
        int r;

#define WARN(key, value) do { if (warn != NULL) warn(userdata, key, value); } while (0)
#define ADD(n_, t_, v_) do { out[n].name = (n_); out[n].type = (t_); out[n].value = (v_); n++; } while (0)

        if (!empty(l->memory_max)) {
                if (strcmp(l->memory_max, "infinity") == 0)
                        ADD("MemoryMax", 't', UINT64_MAX);
                else if ((r = slpam_parse_permyriad(l->memory_max)) >= 0)
                        ADD("MemoryMaxScale", 'u',
                            ((uint64_t) r * UINT32_MAX + 5000) / 10000);
                else if (slpam_parse_size(l->memory_max, &v) == 0)
                        ADD("MemoryMax", 't', v);
                else
                        WARN("systemd.memory_max", l->memory_max);
        }
        if (!empty(l->runtime_max_sec) && strcmp(l->runtime_max_sec, "infinity") != 0) {
                if (slpam_parse_sec(l->runtime_max_sec, &v) == 0)
                        ADD("RuntimeMaxUSec", 't', v);
                else
                        WARN("systemd.runtime_max_sec", l->runtime_max_sec);
        }
        if (!empty(l->tasks_max) && strcmp(l->tasks_max, "infinity") != 0) {
                if (slpam_parse_u64(l->tasks_max, &v) == 0)
                        ADD("TasksMax", 't', v);
                else
                        WARN("systemd.tasks_max", l->tasks_max);
        }
        if (!empty(l->cpu_weight)) {
                if (slpam_parse_weight(l->cpu_weight, 1, &v) == 0)
                        ADD("CPUWeight", 't', v);
                else
                        WARN("systemd.cpu_weight", l->cpu_weight);
        }
        if (!empty(l->io_weight)) {
                if (slpam_parse_weight(l->io_weight, 0, &v) == 0)
                        ADD("IOWeight", 't', v);
                else
                        WARN("systemd.io_weight", l->io_weight);
        }
#undef ADD
#undef WARN
        return n;
}
