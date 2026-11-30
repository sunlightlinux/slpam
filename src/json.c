/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"

/*
 * Every string and number literal lives in one copy of the input, owned
 * by the root: a string is unescaped where it stands, which never makes it
 * longer, and a literal is ended by writing a NUL over the byte after it.
 * So a value costs a node and no allocation of its own, and freeing a tree
 * is one free per array or object plus one.
 */
struct slpam_json {
        const char *key;                /* in an object: the member's key, else NULL */
        union {
                const char *text;       /* string or number literal, NUL-terminated */
                struct slpam_json *items;
        } u;
        size_t n;                       /* items, or the text's length */
        enum slpam_json_type type;
        bool boolean;
};

/* The root node comes first, so the pointer handed out is the allocation's. */
struct document {
        struct slpam_json root;
        char buf[];
};

struct parser {
        const char *in;
        size_t len, pos;
        char *buf;
        char *err;
        size_t errlen;
};

static int fail(struct parser *p, int r, const char *why, size_t at)
{
        if (p->err != NULL && p->errlen > 0)
                snprintf(p->err, p->errlen, "%s at byte %zu", why, at);
        return r;
}

static void free_items(struct slpam_json *v)
{
        if (v->type != SLPAM_JSON_ARRAY && v->type != SLPAM_JSON_OBJECT)
                return;
        for (size_t i = 0; i < v->n; i++)
                free_items(&v->u.items[i]);
        free(v->u.items);
        v->u.items = NULL;
        v->n = 0;
}

static void skip_whitespace(struct parser *p)
{
        while (p->pos < p->len) {
                char c = p->in[p->pos];

                if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
                        break;
                p->pos++;
        }
}

static bool is_digit(char c)
{
        return c >= '0' && c <= '9';
}

static int hex_value(char c)
{
        if (c >= '0' && c <= '9')
                return c - '0';
        if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
        return -1;
}

/* The four hex digits at s, or -1. */
static long hex4(const char *s)
{
        long v = 0;

        for (int i = 0; i < 4; i++) {
                int h = hex_value(s[i]);

                if (h < 0)
                        return -1;
                v = v << 4 | h;
        }
        return v;
}

/*
 * The length of the UTF-8 sequence at s, at most n bytes long, that starts
 * with a byte of 0x80 or above; 0 if it is not one RFC 3629 allows. The
 * second byte's range is what rules out overlong forms (E0, F0),
 * surrogates (ED) and anything past U+10FFFF (F4); C0, C1 and F5-FF never
 * start a sequence.
 */
static size_t utf8_sequence(const unsigned char *s, size_t n)
{
        unsigned char lo = 0x80, hi = 0xbf;
        size_t need;

        if (s[0] >= 0xc2 && s[0] <= 0xdf)
                need = 2;
        else if (s[0] >= 0xe0 && s[0] <= 0xef) {
                need = 3;
                if (s[0] == 0xe0)
                        lo = 0xa0;
                else if (s[0] == 0xed)
                        hi = 0x9f;
        } else if (s[0] >= 0xf0 && s[0] <= 0xf4) {
                need = 4;
                if (s[0] == 0xf0)
                        lo = 0x90;
                else if (s[0] == 0xf4)
                        hi = 0x8f;
        } else
                return 0;
        if (n < need || s[1] < lo || s[1] > hi)
                return 0;
        for (size_t i = 2; i < need; i++)
                if (s[i] < 0x80 || s[i] > 0xbf)
                        return 0;
        return need;
}

static size_t utf8_encode(char *w, unsigned long cp)
{
        if (cp < 0x80) {
                w[0] = (char) cp;
                return 1;
        }
        if (cp < 0x800) {
                w[0] = (char) (0xc0 | cp >> 6);
                w[1] = (char) (0x80 | (cp & 0x3f));
                return 2;
        }
        if (cp < 0x10000) {
                w[0] = (char) (0xe0 | cp >> 12);
                w[1] = (char) (0x80 | (cp >> 6 & 0x3f));
                w[2] = (char) (0x80 | (cp & 0x3f));
                return 3;
        }
        w[0] = (char) (0xf0 | cp >> 18);
        w[1] = (char) (0x80 | (cp >> 12 & 0x3f));
        w[2] = (char) (0x80 | (cp >> 6 & 0x3f));
        w[3] = (char) (0x80 | (cp & 0x3f));
        return 4;
}

/*
 * The \u escape at in[pos] (the backslash), and the low half after it if
 * this is a high surrogate. Sets *cp and *used (6 or 12 bytes).
 */
static int unicode_escape(struct parser *p, size_t pos, unsigned long *cp, size_t *used)
{
        long hi, lo;

        if (p->len - pos < 6 || (hi = hex4(p->in + pos + 2)) < 0)
                return fail(p, -EINVAL, "bad \\u escape", pos);
        if (hi == 0)
                return fail(p, -EINVAL, "\\u0000 in string", pos);
        if (hi >= 0xdc00 && hi <= 0xdfff)
                return fail(p, -EINVAL, "unpaired surrogate", pos);
        if (hi < 0xd800 || hi > 0xdbff) {
                *cp = (unsigned long) hi;
                *used = 6;
                return 0;
        }
        if (p->len - pos < 12 || p->in[pos + 6] != '\\' || p->in[pos + 7] != 'u' ||
            (lo = hex4(p->in + pos + 8)) < 0xdc00 || lo > 0xdfff)
                return fail(p, -EINVAL, "unpaired surrogate", pos);
        *cp = 0x10000 + ((unsigned long) (hi - 0xd800) << 10) + (unsigned long) (lo - 0xdc00);
        *used = 12;
        return 0;
}

/* The string whose opening quote is at in[pos], unescaped into buf at the same offset. */
static int parse_string(struct parser *p, const char **ret, size_t *retlen)
{
        size_t start = ++p->pos;
        char *w = p->buf + start;

        for (;;) {
                unsigned char c;

                if (p->pos >= p->len)
                        return fail(p, -EINVAL, "unterminated string", start - 1);
                c = (unsigned char) p->in[p->pos];
                if (c == '"') {
                        *w = '\0';
                        *ret = p->buf + start;
                        *retlen = (size_t) (w - (p->buf + start));
                        p->pos++;
                        return 0;
                }
                if (c < 0x20)
                        return fail(p, -EINVAL, "control character in string", p->pos);
                if (c < 0x80 && c != '\\') {
                        *w++ = (char) c;
                        p->pos++;
                        continue;
                }
                if (c >= 0x80) {
                        size_t n = utf8_sequence((const unsigned char *) p->in + p->pos, p->len - p->pos);

                        if (n == 0)
                                return fail(p, -EINVAL, "invalid UTF-8", p->pos);
                        memcpy(w, p->in + p->pos, n);
                        w += n;
                        p->pos += n;
                        continue;
                }
                if (p->pos + 1 >= p->len)
                        return fail(p, -EINVAL, "unterminated string", start - 1);
                switch (p->in[p->pos + 1]) {
                case '"':  *w++ = '"';  break;
                case '\\': *w++ = '\\'; break;
                case '/':  *w++ = '/';  break;
                case 'b':  *w++ = '\b'; break;
                case 'f':  *w++ = '\f'; break;
                case 'n':  *w++ = '\n'; break;
                case 'r':  *w++ = '\r'; break;
                case 't':  *w++ = '\t'; break;
                case 'u': {
                        unsigned long cp = 0;
                        size_t used = 0;
                        int r = unicode_escape(p, p->pos, &cp, &used);

                        if (r < 0)
                                return r;
                        /* 6 bytes become at most 3, 12 at most 4: w stays behind pos. */
                        w += utf8_encode(w, cp);
                        p->pos += used;
                        continue;
                }
                default:
                        return fail(p, -EINVAL, "bad escape", p->pos);
                }
                p->pos += 2;
        }
}

static int parse_number(struct parser *p, struct slpam_json *v)
{
        size_t start = p->pos;

        if (p->pos < p->len && p->in[p->pos] == '-')
                p->pos++;
        if (p->pos >= p->len || !is_digit(p->in[p->pos]))
                return fail(p, -EINVAL, "bad number", start);
        if (p->in[p->pos] == '0') {
                p->pos++;
                if (p->pos < p->len && is_digit(p->in[p->pos]))
                        return fail(p, -EINVAL, "leading zero", start);
        } else
                while (p->pos < p->len && is_digit(p->in[p->pos]))
                        p->pos++;
        if (p->pos < p->len && p->in[p->pos] == '.') {
                p->pos++;
                if (p->pos >= p->len || !is_digit(p->in[p->pos]))
                        return fail(p, -EINVAL, "bad fraction", p->pos);
                while (p->pos < p->len && is_digit(p->in[p->pos]))
                        p->pos++;
        }
        if (p->pos < p->len && (p->in[p->pos] == 'e' || p->in[p->pos] == 'E')) {
                p->pos++;
                if (p->pos < p->len && (p->in[p->pos] == '+' || p->in[p->pos] == '-'))
                        p->pos++;
                if (p->pos >= p->len || !is_digit(p->in[p->pos]))
                        return fail(p, -EINVAL, "bad exponent", p->pos);
                while (p->pos < p->len && is_digit(p->in[p->pos]))
                        p->pos++;
        }
        /* The byte after it is a delimiter, or the spare byte past the end. */
        p->buf[p->pos] = '\0';
        v->type = SLPAM_JSON_NUMBER;
        v->u.text = p->buf + start;
        v->n = p->pos - start;
        return 0;
}

static int compare_keys(const void *a, const void *b)
{
        const struct slpam_json *x = *(const struct slpam_json *const *) a;
        const struct slpam_json *y = *(const struct slpam_json *const *) b;

        return strcmp(x->key, y->key);
}

/*
 * Sorted, so that an object of n members costs n log n comparisons rather
 * than n squared: 1 MiB of one-letter keys is some 100000 members.
 */
static int check_duplicates(struct parser *p, const struct slpam_json *obj)
{
        const struct slpam_json **sorted;
        int r = 0;

        if (obj->n < 2)
                return 0;
        sorted = malloc(obj->n * sizeof(*sorted));
        if (sorted == NULL)
                return fail(p, -ENOMEM, "out of memory", p->pos);
        for (size_t i = 0; i < obj->n; i++)
                sorted[i] = &obj->u.items[i];
        qsort(sorted, obj->n, sizeof(*sorted), compare_keys);
        for (size_t i = 1; i < obj->n; i++)
                if (strcmp(sorted[i - 1]->key, sorted[i]->key) == 0) {
                        /* The later of the two, at its opening quote. */
                        const char *k = sorted[i - 1] > sorted[i] ? sorted[i - 1]->key : sorted[i]->key;

                        r = fail(p, -EINVAL, "duplicate key", (size_t) (k - p->buf) - 1);
                        break;
                }
        free(sorted);
        return r;
}

static int parse_value(struct parser *p, struct slpam_json *v, unsigned depth);

/*
 * An array or object. Each child is counted in v->n before it is parsed,
 * so that whatever it holds when parsing fails is freed with v.
 */
static int parse_container(struct parser *p, struct slpam_json *v, unsigned depth)
{
        bool object = p->in[p->pos] == '{';
        char close = object ? '}' : ']';
        size_t cap = 0;

        if (depth >= SLPAM_JSON_MAX_DEPTH)
                return fail(p, -E2BIG, "nested too deep", p->pos);
        v->type = object ? SLPAM_JSON_OBJECT : SLPAM_JSON_ARRAY;
        p->pos++;
        skip_whitespace(p);
        if (p->pos < p->len && p->in[p->pos] == close) {
                p->pos++;
                return 0;
        }
        for (;;) {
                struct slpam_json *child;
                int r;

                if (v->n == cap) {
                        /*
                         * Fewer values than input bytes: cap * sizeof never
                         * overflows. From 1, because the shrink below cannot
                         * give back a small chunk's tail: starting at 4 made
                         * 1 MiB of nested one-element arrays 75 MiB, not 25.
                         */
                        size_t ncap = cap == 0 ? 1 : cap * 2;
                        struct slpam_json *grown = realloc(v->u.items, ncap * sizeof(*grown));

                        if (grown == NULL)
                                return fail(p, -ENOMEM, "out of memory", p->pos);
                        v->u.items = grown;
                        cap = ncap;
                }
                child = &v->u.items[v->n++];
                *child = (struct slpam_json) { 0 };

                skip_whitespace(p);
                if (object) {
                        size_t keylen;

                        if (p->pos >= p->len || p->in[p->pos] != '"')
                                return fail(p, -EINVAL, "expected a key", p->pos);
                        r = parse_string(p, &child->key, &keylen);
                        if (r < 0)
                                return r;
                        skip_whitespace(p);
                        if (p->pos >= p->len || p->in[p->pos] != ':')
                                return fail(p, -EINVAL, "expected ':'", p->pos);
                        p->pos++;
                }
                r = parse_value(p, child, depth + 1);
                if (r < 0)
                        return r;

                skip_whitespace(p);
                if (p->pos >= p->len)
                        return fail(p, -EINVAL, "unexpected end of input", p->pos);
                if (p->in[p->pos] == ',') {
                        p->pos++;
                        continue;
                }
                if (p->in[p->pos] != close)
                        return fail(p, -EINVAL, object ? "expected ',' or '}'" : "expected ',' or ']'",
                                    p->pos);
                p->pos++;
                break;
        }
        if (v->n < cap) {
                struct slpam_json *fit = realloc(v->u.items, v->n * sizeof(*fit));

                if (fit != NULL)
                        v->u.items = fit;
        }
        return object ? check_duplicates(p, v) : 0;
}

static int parse_literal(struct parser *p, const char *word)
{
        size_t n = strlen(word);

        if (p->len - p->pos < n || memcmp(p->in + p->pos, word, n) != 0)
                return fail(p, -EINVAL, "unexpected character", p->pos);
        p->pos += n;
        return 0;
}

static int parse_value(struct parser *p, struct slpam_json *v, unsigned depth)
{
        int r;

        skip_whitespace(p);
        if (p->pos >= p->len)
                return fail(p, -EINVAL, "unexpected end of input", p->pos);
        switch (p->in[p->pos]) {
        case '{':
        case '[':
                return parse_container(p, v, depth);
        case '"':
                r = parse_string(p, &v->u.text, &v->n);
                if (r == 0)
                        v->type = SLPAM_JSON_STRING;
                return r;
        case 't':
                v->type = SLPAM_JSON_BOOL;
                v->boolean = true;
                return parse_literal(p, "true");
        case 'f':
                v->type = SLPAM_JSON_BOOL;
                return parse_literal(p, "false");
        case 'n':
                return parse_literal(p, "null");
        default:
                if (p->in[p->pos] == '-' || is_digit(p->in[p->pos]))
                        return parse_number(p, v);
                return fail(p, -EINVAL, "unexpected character", p->pos);
        }
}

int slpam_json_parse(const char *text, size_t len, struct slpam_json **out, char *err, size_t errlen)
{
        struct parser p = { .in = text, .len = len, .err = err, .errlen = errlen };
        struct document *d;
        int r;

        if (text == NULL || out == NULL)
                return fail(&p, -EINVAL, "no input", 0);
        if (len > SLPAM_JSON_MAX_SIZE)
                return fail(&p, -E2BIG, "input too large", SLPAM_JSON_MAX_SIZE);
        /* One spare byte, for the NUL after a number that ends the input. */
        d = malloc(sizeof(*d) + len + 1);
        if (d == NULL)
                return fail(&p, -ENOMEM, "out of memory", 0);
        d->root = (struct slpam_json) { 0 };
        memcpy(d->buf, text, len);
        d->buf[len] = '\0';
        p.buf = d->buf;

        r = parse_value(&p, &d->root, 0);
        if (r == 0) {
                skip_whitespace(&p);
                if (p.pos != p.len)
                        r = fail(&p, -EINVAL, "trailing characters", p.pos);
        }
        if (r < 0) {
                free_items(&d->root);
                free(d);
                return r;
        }
        *out = &d->root;
        return 0;
}

void slpam_json_free(struct slpam_json *v)
{
        if (v == NULL)
                return;
        free_items(v);
        free(v);
}

enum slpam_json_type slpam_json_type(const struct slpam_json *v)
{
        return v != NULL ? v->type : SLPAM_JSON_NULL;
}

const struct slpam_json *slpam_json_get(const struct slpam_json *obj, const char *key)
{
        if (obj == NULL || obj->type != SLPAM_JSON_OBJECT || key == NULL)
                return NULL;
        for (size_t i = 0; i < obj->n; i++)
                if (strcmp(obj->u.items[i].key, key) == 0)
                        return &obj->u.items[i];
        return NULL;
}

size_t slpam_json_length(const struct slpam_json *v)
{
        if (v == NULL || (v->type != SLPAM_JSON_ARRAY && v->type != SLPAM_JSON_OBJECT))
                return 0;
        return v->n;
}

const struct slpam_json *slpam_json_at(const struct slpam_json *v, size_t i)
{
        return i < slpam_json_length(v) ? &v->u.items[i] : NULL;
}

const char *slpam_json_key_at(const struct slpam_json *obj, size_t i)
{
        if (obj == NULL || obj->type != SLPAM_JSON_OBJECT || i >= obj->n)
                return NULL;
        return obj->u.items[i].key;
}

const char *slpam_json_string(const struct slpam_json *v)
{
        return v != NULL && v->type == SLPAM_JSON_STRING ? v->u.text : NULL;
}

int slpam_json_bool(const struct slpam_json *v, bool *out)
{
        if (v == NULL || v->type != SLPAM_JSON_BOOL)
                return -EINVAL;
        *out = v->boolean;
        return 0;
}

/* The magnitude of an integer literal's digits, at most max; -EINVAL for a fraction or exponent. */
static int magnitude(const char *s, uint64_t max, uint64_t *ret)
{
        uint64_t v = 0;

        if (*s == '\0')
                return -EINVAL;
        for (; *s != '\0'; s++) {
                unsigned d;

                if (!is_digit(*s))
                        return -EINVAL;
                d = (unsigned) (*s - '0');
                if (v > (max - d) / 10)
                        return -ERANGE;
                v = v * 10 + d;
        }
        *ret = v;
        return 0;
}

int slpam_json_uint64(const struct slpam_json *v, uint64_t *out)
{
        uint64_t m;
        int r;

        if (v == NULL || v->type != SLPAM_JSON_NUMBER)
                return -EINVAL;
        /*
         * An out-of-range value is -ERANGE only once the whole literal is
         * known to be an integer: "1e999999" is not an integer at all.
         */
        if (strspn(v->u.text, "0123456789") != v->n)
                return -EINVAL;
        r = magnitude(v->u.text, UINT64_MAX, &m);
        if (r < 0)
                return r;
        *out = m;
        return 0;
}

int slpam_json_int64(const struct slpam_json *v, int64_t *out)
{
        const char *s;
        bool negative;
        uint64_t m;
        int r;

        if (v == NULL || v->type != SLPAM_JSON_NUMBER)
                return -EINVAL;
        s = v->u.text;
        negative = *s == '-';
        s += negative;
        if (strspn(s, "0123456789") != v->n - negative)
                return -EINVAL;
        r = magnitude(s, negative ? (uint64_t) INT64_MAX + 1 : (uint64_t) INT64_MAX, &m);
        if (r < 0)
                return r;
        /* -(INT64_MAX + 1) without overflowing on the way. */
        *out = negative ? (m == 0 ? 0 : -(int64_t) (m - 1) - 1) : (int64_t) m;
        return 0;
}
