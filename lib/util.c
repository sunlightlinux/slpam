/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/vfs.h>

#include "internal.h"

#ifdef SLLOGIN_TESTING
const char *sl_root = "";
#endif

#define WHITESPACE " \t\n\r"

/* logind's records are a few hundred bytes; anything this large is not
 * one, and reading it whole into a process like polkitd is not free. */
#define ENV_FILE_MAX (256 * 1024)

int sl_path(char *buf, size_t size, const char *fmt, ...)
{
        va_list ap;
        int n, m;

        n = snprintf(buf, size, "%s", sl_root);
        if (n < 0 || (size_t)n >= size)
                return -ENAMETOOLONG;
        va_start(ap, fmt);
        m = vsnprintf(buf + n, size - (size_t)n, fmt, ap);
        va_end(ap);
        if (m < 0 || (size_t)m >= size - (size_t)n)
                return -ENAMETOOLONG;
        return 0;
}

int sl_strdup_to(char **ret, const char *s)
{
        char *c = strdup(s);

        if (!c)
                return -ENOMEM;
        *ret = c;
        return 0;
}

static int read_small_file(const char *path, char **ret, size_t *ret_len)
{
        struct stat st;
        char *buf;
        size_t len = 0, cap;
        int fd, r;

        fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
        if (fd < 0)
                return -errno;
        if (fstat(fd, &st) < 0) {
                r = -errno;
                close(fd);
                return r;
        }
        if (!S_ISREG(st.st_mode)) {
                close(fd);
                return S_ISDIR(st.st_mode) ? -EISDIR : -EBADMSG;
        }
        cap = st.st_size > 0 && st.st_size < ENV_FILE_MAX ? (size_t)st.st_size + 1 : 4096;
        buf = malloc(cap + 1);
        if (!buf) {
                close(fd);
                return -ENOMEM;
        }
        for (;;) {
                ssize_t n;

                if (len == cap) {
                        char *nb;

                        if (cap > ENV_FILE_MAX) {
                                free(buf);
                                close(fd);
                                return -EFBIG;
                        }
                        /* One byte over the limit, to tell a file of just
                         * that size from a larger one. */
                        cap = cap * 2 > ENV_FILE_MAX ? ENV_FILE_MAX + 1 : cap * 2;
                        nb = realloc(buf, cap + 1);
                        if (!nb) {
                                free(buf);
                                close(fd);
                                return -ENOMEM;
                        }
                        buf = nb;
                }
                n = read(fd, buf + len, cap - len);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        r = -errno;
                        free(buf);
                        close(fd);
                        return r;
                }
                if (n == 0)
                        break;
                len += (size_t)n;
        }
        close(fd);
        buf[len] = '\0';
        *ret = buf;
        *ret_len = len;
        return 0;
}

/* A growing string. */
struct sb {
        char *s;
        size_t len, cap;
};

static int sb_put(struct sb *b, char c)
{
        if (b->len + 2 > b->cap) {
                size_t cap = b->cap ? b->cap * 2 : 64;
                char *n = realloc(b->s, cap);

                if (!n)
                        return -ENOMEM;
                b->s = n;
                b->cap = cap;
        }
        b->s[b->len++] = c;
        b->s[b->len] = '\0';
        return 0;
}

static void sb_reset(struct sb *b)
{
        b->len = 0;
        if (b->s)
                b->s[0] = '\0';
}

static bool env_name_valid(const char *s)
{
        if (!s || !*s || isdigit((unsigned char)*s))
                return false;
        for (; *s; s++)
                if (!isalnum((unsigned char)*s) && *s != '_')
                        return false;
        return true;
}

/* As systemd's utf8_is_valid(): no overlong form, surrogate or
 * noncharacter. */
static bool utf8_valid(const char *s)
{
        const unsigned char *p = (const unsigned char *)s;

        while (*p) {
                unsigned long c = *p++;
                int more;

                if (c < 0x80)
                        continue;
                if (c >= 0xc2 && c <= 0xdf)
                        more = 1, c &= 0x1f;
                else if (c >= 0xe0 && c <= 0xef)
                        more = 2, c &= 0x0f;
                else if (c >= 0xf0 && c <= 0xf4)
                        more = 3, c &= 0x07;
                else
                        return false;
                for (int i = 0; i < more; i++, p++) {
                        if ((*p & 0xc0) != 0x80)
                                return false;
                        c = c << 6 | (*p & 0x3f);
                }
                if ((more == 2 && c < 0x800) || (more == 3 && c < 0x10000) || c > 0x10ffff ||
                    (c & ~0x7ffUL) == 0xd800 || (c >= 0xfdd0 && c <= 0xfdef) || (c & 0xfffe) == 0xfffe)
                        return false;
        }
        return true;
}

struct want {
        const char *key;
        char **value;
};

/* The names assigned so far, each with its NUL. */
struct names {
        struct sb list;
        size_t n;
};

static int names_add(struct names *k, const char *name)
{
        int r;

        do {
                r = sb_put(&k->list, *name);
        } while (r >= 0 && *name++);
        k->n++;
        return r;
}

static int name_cmp(const void *a, const void *b)
{
        return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Whether a name was assigned twice: 1, 0 or -ENOMEM. Sorted, since a file
 * of this size has room for tens of thousands. */
static int names_repeat(const struct names *k)
{
        const char **v, *p = k->list.s;
        int r = 0;

        if (k->n < 2)
                return 0;
        v = calloc(k->n, sizeof(*v));
        if (!v)
                return -ENOMEM;
        for (size_t i = 0; i < k->n; i++, p += strlen(p) + 1)
                v[i] = p;
        qsort(v, k->n, sizeof(*v), name_cmp);
        for (size_t i = 1; i < k->n && r == 0; i++)
                r = strcmp(v[i - 1], v[i]) == 0;
        free(v);
        return r;
}

/*
 * The assignment just read, keep bytes of whose value count. One with no
 * value at all (KEY= or KEY="") is stored as NULL, like one never made.
 *
 * -EINVAL when it is not UTF-8, whatever its key, as in libelogind.
 * -EBADMSG, whatever its key too, when the value has a control character
 * (raw) outside quotes: no logind writes one, so the file is not its
 * record, or a value in it has run into the next line. A name assigned
 * twice says the same; parse_env() looks for those at the end.
 */
static int assign(struct want *w, size_t n, struct names *names, struct sb *key, struct sb *val,
                  size_t keep, bool raw)
{
        size_t i;
        int r;

        if (val->len > 0)
                val->s[keep] = '\0';
        while (key->len > 0 && strchr(WHITESPACE, key->s[key->len - 1]))
                key->s[--key->len] = '\0';
        if (!utf8_valid(key->s) || (val->len > 0 && !utf8_valid(val->s)))
                return -EINVAL;
        if (!env_name_valid(key->s))
                return 0;
        if (raw)
                return -EBADMSG;
        r = names_add(names, key->s);
        if (r < 0)
                return r;
        for (i = 0; i < n; i++) {
                char *c = NULL;

                if (strcmp(w[i].key, key->s) != 0)
                        continue;
                if (val->len > 0) {
                        c = strdup(val->s);
                        if (!c)
                                return -ENOMEM;
                }
                free(*w[i].value);
                *w[i].value = c;
        }
        return 0;
}

enum state {
        PRE_KEY, KEY, PRE_VALUE, VALUE, VALUE_ESCAPE,
        SQUOTE, DQUOTE, DQUOTE_ESCAPE, COMMENT, COMMENT_ESCAPE,
};

/*
 * The states are libelogind's, for the same answers. What is not the
 * shell's syntax: a quote opens only where a value or a part of it may
 * begin (at the '=' or after a closing quote), so the one in TTY=a"b is
 * itself and does not run on into the lines after it; and blanks after a
 * closing quote are dropped ("a" b is ab).
 */
static int parse_env(const char *p, size_t len, struct want *w, size_t n)
{
        struct sb key = {0}, val = {0};
        struct names names = {0};
        enum state st = PRE_KEY;
        size_t keep = 0; /* length of val less its unquoted trailing blanks */
        bool raw = false; /* val has a control character outside quotes */
        int r = 0;

        for (size_t i = 0; i < len && r >= 0; i++) {
                char c = p[i];

                if ((st == PRE_VALUE || st == VALUE || st == VALUE_ESCAPE) &&
                    ((unsigned char)c < ' ' || c == 0x7f) && !strchr(WHITESPACE, c))
                        raw = true;
                switch (st) {
                case PRE_KEY:
                        if (c == '#' || c == ';')
                                st = COMMENT;
                        else if (!strchr(WHITESPACE, c)) {
                                st = KEY;
                                sb_reset(&key);
                                r = sb_put(&key, c);
                        }
                        break;
                case KEY:
                        if (c == '\n' || c == '\r') {
                                st = PRE_KEY; /* no '=': not an assignment */
                        } else if (c == '=') {
                                st = PRE_VALUE;
                                sb_reset(&val);
                                keep = 0;
                                raw = false;
                        } else
                                r = sb_put(&key, c);
                        break;
                case PRE_VALUE:
                        if (c == '\n' || c == '\r') {
                                r = assign(w, n, &names, &key, &val, val.len, raw);
                                st = PRE_KEY;
                        } else if (c == '\'')
                                st = SQUOTE;
                        else if (c == '"')
                                st = DQUOTE;
                        else if (c == '\\')
                                st = VALUE_ESCAPE;
                        else if (!strchr(WHITESPACE, c)) {
                                st = VALUE;
                                r = sb_put(&val, c);
                                keep = val.len;
                        }
                        break;
                case VALUE:
                        if (c == '\n' || c == '\r') {
                                r = assign(w, n, &names, &key, &val, keep, raw);
                                st = PRE_KEY;
                        } else if (c == '\\') {
                                /* Blanks before an escape are not trailing. */
                                st = VALUE_ESCAPE;
                                keep = val.len;
                        } else {
                                r = sb_put(&val, c);
                                if (!strchr(WHITESPACE, c))
                                        keep = val.len;
                        }
                        break;
                case VALUE_ESCAPE:
                        st = VALUE;
                        if (c != '\n' && c != '\r')
                                r = sb_put(&val, c);
                        keep = val.len;
                        break;
                case SQUOTE:
                        if (c == '\'')
                                st = PRE_VALUE;
                        else
                                r = sb_put(&val, c);
                        break;
                case DQUOTE:
                        if (c == '"')
                                st = PRE_VALUE;
                        else if (c == '\\')
                                st = DQUOTE_ESCAPE;
                        else
                                r = sb_put(&val, c);
                        break;
                case DQUOTE_ESCAPE:
                        st = DQUOTE;
                        if (c == '\n')
                                break;
                        if (!strchr("\"\\`$", c))
                                r = sb_put(&val, '\\');
                        if (r >= 0)
                                r = sb_put(&val, c);
                        break;
                case COMMENT:
                        if (c == '\\')
                                st = COMMENT_ESCAPE;
                        else if (c == '\n' || c == '\r')
                                st = PRE_KEY;
                        break;
                case COMMENT_ESCAPE:
                        st = COMMENT;
                        break;
                }
        }
        if (r >= 0 && st != PRE_KEY && st != KEY && st != COMMENT && st != COMMENT_ESCAPE)
                r = assign(w, n, &names, &key, &val, st == VALUE ? keep : val.len, raw);
        if (r >= 0) {
                r = names_repeat(&names);
                if (r > 0)
                        r = -EBADMSG;
        }
        free(names.list.s);
        free(key.s);
        free(val.s);
        return r;
}

bool sl_env_refused(int r)
{
        return r == -EBADMSG || r == -EINVAL || r == -EFBIG;
}

int sl_env_get(const char *path, ...)
{
        struct want w[16];
        size_t n = 0, len;
        char *buf;
        va_list ap;
        int r;

        va_start(ap, path);
        for (;;) {
                const char *k = va_arg(ap, const char *);

                if (!k)
                        break;
                if (n == sizeof(w) / sizeof(w[0])) {
                        va_end(ap);
                        return -E2BIG;
                }
                w[n].key = k;
                w[n].value = va_arg(ap, char **);
                n++;
        }
        va_end(ap);

        buf = NULL;
        len = 0;
        r = read_small_file(path, &buf, &len);
        if (r < 0)
                return r;

        /* Into scratch slots first, so a failure stores nothing. */
        char *got[16] = {0};
        struct want tmp[16];

        for (size_t i = 0; i < n; i++) {
                tmp[i].key = w[i].key;
                tmp[i].value = &got[i];
        }
        /* A NUL would end the file early for libelogind, which refuses it. */
        r = len > 0 && memchr(buf, '\0', len) ? -EBADMSG : parse_env(buf, len, tmp, n);
        free(buf);
        if (r < 0) {
                for (size_t i = 0; i < n; i++)
                        free(got[i]);
                return r;
        }
        for (size_t i = 0; i < n; i++) {
                free(*w[i].value);
                *w[i].value = got[i];
        }
        return 0;
}

void sl_strv_free(char **l)
{
        if (!l)
                return;
        for (char **p = l; *p; p++)
                free(*p);
        free(l);
}

/* The number of whitespace-separated words in s. */
static size_t count_words(const char *s)
{
        size_t n = 0;

        while (s && *s) {
                s += strspn(s, WHITESPACE);
                if (!*s)
                        break;
                s += strcspn(s, WHITESPACE);
                n++;
        }
        return n;
}

int sl_strv_split(const char *s, char ***ret, size_t *ret_n)
{
        size_t n = count_words(s), i = 0;
        char **l;

        /* Counted first and zeroed, so it is NULL-terminated at every
         * step and sl_strv_free() can take it whole on failure. */
        l = calloc(n + 1, sizeof(char *));
        if (!l)
                return -ENOMEM;
        while (i < n) {
                size_t w;

                s += strspn(s, WHITESPACE);
                w = strcspn(s, WHITESPACE);
                l[i] = strndup(s, w);
                if (!l[i]) {
                        sl_strv_free(l);
                        return -ENOMEM;
                }
                i++;
                s += w;
        }
        *ret = l;
        if (ret_n)
                *ret_n = n;
        return 0;
}

size_t sl_strv_uniq(char **l)
{
        size_t n = 0;

        if (!l)
                return 0;
        for (size_t i = 0; l[i]; i++) {
                bool dup = false;

                for (size_t j = 0; j < n; j++)
                        if (strcmp(l[j], l[i]) == 0) {
                                dup = true;
                                break;
                        }
                if (dup)
                        free(l[i]);
                else
                        l[n++] = l[i];
        }
        l[n] = NULL;
        return n;
}

bool sl_word_in(const char *list, const char *word)
{
        size_t wl = strlen(word);

        if (!list || wl == 0 || strchr(list, '\\'))
                return false;
        for (const char *p = list; *p;) {
                size_t len;

                p += strspn(p, WHITESPACE);
                len = strcspn(p, WHITESPACE);
                if (len == wl && strncmp(p, word, wl) == 0)
                        return true;
                p += len;
        }
        return false;
}

bool sl_session_id_valid(const char *id)
{
        if (!id || !*id)
                return false;
        for (const char *p = id; *p; p++)
                if (!isascii((unsigned char)*p) || !isalnum((unsigned char)*p))
                        return false;
        return true;
}

bool sl_filename_valid(const char *name)
{
        if (!name || !*name || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
                return false;
        if (strchr(name, '/'))
                return false;
        return strlen(name) <= NAME_MAX;
}

bool sl_hostname_valid(const char *name)
{
        /* systemd's hostname_is_valid() with no flags: letters, digits,
         * '-' and '_' in dot-separated labels, no label empty or starting
         * or ending with '-', no trailing dot, at most 64 bytes. ".host"
         * is the container logic's name for the host, not a hostname. */
        bool dot = true, hyphen = true;
        size_t len = 0;

        if (!name || !*name || strcmp(name, ".host") == 0)
                return false;
        for (const char *p = name; *p; p++, len++) {
                if (*p == '.') {
                        if (dot || hyphen)
                                return false;
                        dot = true;
                        hyphen = false;
                } else if (*p == '-') {
                        if (dot)
                                return false;
                        dot = false;
                        hyphen = true;
                } else if (isascii((unsigned char)*p) && (isalnum((unsigned char)*p) || *p == '_')) {
                        dot = false;
                        hyphen = false;
                } else
                        return false;
        }
        return !dot && !hyphen && len <= 64;
}

bool sl_uid_valid(uid_t uid)
{
        /* (uid_t) -1 is "none", and 65535 the 16-bit "none" some
         * interfaces still use; neither names a user. */
        return uid != (uid_t)-1 && uid != (uid_t)0xFFFF;
}

int sl_parse_uid(const char *s, uid_t *ret)
{
        unsigned long long v;
        char *end;

        /* libelogind does not look for the two blanks its own list lacks,
         * and strtoull() goes past them. To refuse what it reads would
         * have polkitd ask for the session's ACTIVE= in place of the
         * user's state. */
        if (!s || (!isdigit((unsigned char)*s) && *s != '\v' && *s != '\f') || (s[0] == '0' && s[1]))
                return -EINVAL;
        errno = 0;
        v = strtoull(s, &end, 10);
        if (errno == ERANGE)
                return -ERANGE;
        if (*end)
                return -EINVAL;
        if (v > UINT32_MAX)
                return -ERANGE;
        if (!sl_uid_valid((uid_t)v))
                return -ENXIO;
        if (ret)
                *ret = (uid_t)v;
        return 0;
}

/* Past leading whitespace and a "0b" or "0o", which strtoull does not
 * know; *base is what to read the rest in. */
static const char *number_start(const char *s, int *base)
{
        *base = 0;
        s += strspn(s, WHITESPACE);
        if (s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
                *base = 2;
                s += 2;
        } else if (s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) {
                *base = 8;
                s += 2;
        }
        return s;
}

int sl_atou64_sd(const char *s, unsigned long long *ret)
{
        unsigned long long v;
        char *end;
        int base;

        if (!s)
                return -EINVAL;
        s = number_start(s, &base);
        errno = 0;
        v = strtoull(s, &end, base);
        if (errno > 0)
                return -errno;
        if (end == s || *end)
                return -EINVAL;
        if (v != 0 && s[0] == '-')
                return -ERANGE;
        if (ret)
                *ret = v;
        return 0;
}

int sl_safe_atou(const char *s, unsigned *ret)
{
        unsigned long long v;
        int r = sl_atou64_sd(s, &v);

        if (r < 0)
                return r;
        if (v > UINT_MAX)
                return -ERANGE;
        if (ret)
                *ret = (unsigned)v;
        return 0;
}

int sl_safe_atoi(const char *s, int *ret)
{
        char *end;
        long long v;
        int base;

        if (!s)
                return -EINVAL;
        s = number_start(s, &base);
        errno = 0;
        v = strtoll(s, &end, base);
        if (errno > 0)
                return -errno;
        if (end == s || *end)
                return -EINVAL;
        if (v < INT_MIN || v > INT_MAX)
                return -ERANGE;
        if (ret)
                *ret = (int)v;
        return 0;
}

int sl_parse_pid(const char *s, pid_t *ret)
{
        unsigned long long v;
        int r = sl_atou64_sd(s, &v);

        if (r < 0)
                return r;
        if (v == 0 || v > INT_MAX)
                return -ERANGE;
        if (ret)
                *ret = (pid_t)v;
        return 0;
}

int sl_parse_boolean(const char *s)
{
        static const char *const yes[] = { "1", "yes", "y", "true", "t", "on" };
        static const char *const no[] = { "0", "no", "n", "false", "f", "off" };

        for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++)
                if (strcasecmp(s, yes[i]) == 0)
                        return 1;
        for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
                if (strcasecmp(s, no[i]) == 0)
                        return 0;
        return -EINVAL;
}

int sl_pid_cgroup(pid_t pid, char **ret)
{
        char path[PATH_MAX], *buf = NULL, *line, *save = NULL;
        size_t len = 0;
        int r;

        if (pid < 0)
                return -EINVAL;
        r = sl_path(path, sizeof(path), "/proc/%d/cgroup", pid == 0 ? (int)getpid() : (int)pid);
        if (r < 0)
                return r;
        r = read_small_file(path, &buf, &len);
        if (r == -ENOENT)
                return -ESRCH;
        if (r < 0)
                return r;
        for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
                if (strncmp(line, "0::", 3) != 0)
                        continue;
                static const char gone[] = " (deleted)";
                char *p = line + 3;
                size_t n = strlen(p), gl = sizeof(gone) - 1;

                /* The kernel's mark on a zombie whose cgroup has been
                 * removed; the rest is still the cgroup it was in. */
                if (n > gl && strcmp(p + n - gl, gone) == 0)
                        p[n - gl] = '\0';
                r = sl_strdup_to(ret, p);
                free(buf);
                return r;
        }
        free(buf);
        return -ENOMEDIUM;
}

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0
#endif

int sl_proc_field(const char *path, const char *key, char **ret)
{
        char *buf = NULL, *line, *save = NULL;
        size_t len = 0, kl = strlen(key);
        int r;

        r = read_small_file(path, &buf, &len);
        if (r == -ENOENT) {
                struct statfs sfs;

                /* /proc not mounted: missing, or something else there. */
                if (statfs("/proc/", &sfs) < 0 ? errno == ENOENT : sfs.f_type != PROC_SUPER_MAGIC)
                        return -ENOSYS;
                return -ENOENT;
        }
        if (r < 0)
                return r;
        for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
                const char *v;

                if (strncmp(line, key, kl) != 0 || line[kl] != ':')
                        continue;
                v = line + kl + 1;
                v += strspn(v, " \t");
                r = 0;
                if (ret) {
                        char *c = strndup(v, strcspn(v, WHITESPACE));

                        if (c)
                                *ret = c;
                        else
                                r = -ENOMEM;
                }
                free(buf);
                return r;
        }
        free(buf);
        return -ENODATA;
}
