/* SPDX-License-Identifier: Apache-2.0 */

/*
 * src/json.c: what it accepts, what it refuses and why, and what the
 * getters make of what it accepted. Each refusal in json.h has at least
 * one case here that is otherwise valid JSON, so that loosening a rule
 * fails a test rather than nothing.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"

static int failures, checks;

#define N(a) (sizeof(a) / sizeof((a)[0]))

#define EXPECT(cond, ...) do { \
        checks++; \
        if (!(cond)) { \
                printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                printf(__VA_ARGS__); \
                printf("\n"); \
                failures++; \
        } \
} while (0)

/* Parses a NUL-terminated case; the length is strlen unless given. */
static int parse(const char *s, size_t len, struct slpam_json **out, char *err, size_t errlen)
{
        return slpam_json_parse(s, len != 0 ? len : strlen(s), out, err, errlen);
}

struct valid {
        const char *in;
        size_t len;             /* 0: strlen(in) */
        enum slpam_json_type type;
};

static void test_valid(void)
{
        static const struct valid cases[] = {
                { "null", 0, SLPAM_JSON_NULL },
                { "true", 0, SLPAM_JSON_BOOL },
                { "false", 0, SLPAM_JSON_BOOL },
                { "0", 0, SLPAM_JSON_NUMBER },
                { "-0", 0, SLPAM_JSON_NUMBER },
                { "123", 0, SLPAM_JSON_NUMBER },
                { "-123", 0, SLPAM_JSON_NUMBER },
                { "1.5", 0, SLPAM_JSON_NUMBER },
                { "-0.25", 0, SLPAM_JSON_NUMBER },
                { "1e10", 0, SLPAM_JSON_NUMBER },
                { "1E+10", 0, SLPAM_JSON_NUMBER },
                { "2.5e-3", 0, SLPAM_JSON_NUMBER },
                { "0e0", 0, SLPAM_JSON_NUMBER },
                { "123456789012345678901234567890", 0, SLPAM_JSON_NUMBER },
                { "\"\"", 0, SLPAM_JSON_STRING },
                { "\"plain\"", 0, SLPAM_JSON_STRING },
                { "[]", 0, SLPAM_JSON_ARRAY },
                { "{}", 0, SLPAM_JSON_OBJECT },
                { " \t\r\n[ \t\r\n] \t\r\n", 0, SLPAM_JSON_ARRAY },
                { "[1,[2,[3,{}]],{\"a\":[]}]", 0, SLPAM_JSON_ARRAY },
                { "{\"a\":{\"b\":{\"c\":null}},\"d\":[true,false]}", 0, SLPAM_JSON_OBJECT },
                { "\"\\u00e9\\u20ac\\ud83d\\ude00\"", 0, SLPAM_JSON_STRING },
                { "\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\xf4\x8f\xbf\xbf\"", 0, SLPAM_JSON_STRING },
                { "\"\xed\x9f\xbf\xee\x80\x80\"", 0, SLPAM_JSON_STRING },   /* U+D7FF, U+E000 */
                { "\"\x7f\"", 0, SLPAM_JSON_STRING },                       /* DEL is not a control character in JSON */
                { "\"\\uDBFF\\uDFFF\"", 0, SLPAM_JSON_STRING },
                /* Different keys, though one is a prefix of the other. */
                { "{\"a\":1,\"ab\":2,\"b\":3}", 0, SLPAM_JSON_OBJECT },
        };

        for (size_t i = 0; i < N(cases); i++) {
                struct slpam_json *v = NULL;
                char err[128] = "";
                int r = parse(cases[i].in, cases[i].len, &v, err, sizeof(err));

                EXPECT(r == 0, "valid %s: %d (%s)", cases[i].in, r, err);
                EXPECT(r != 0 || slpam_json_type(v) == cases[i].type, "valid %s: type %d, want %d",
                       cases[i].in, (int) slpam_json_type(v), (int) cases[i].type);
                slpam_json_free(v);
        }
}

struct invalid {
        const char *name, *in;
        size_t len;             /* 0: strlen(in) */
        int r;
};

static void test_invalid(void)
{
        static const struct invalid cases[] = {
                /* Grammar. */
                { "empty", "", 0, -EINVAL },
                { "whitespace only", " \n", 0, -EINVAL },
                { "two values", "1 2", 0, -EINVAL },
                { "garbage after", "{} x", 0, -EINVAL },
                { "NUL after", "{}\0", 3, -EINVAL },
                { "comment //", "// c\n1", 0, -EINVAL },
                { "comment block", "[1 /* c */]", 0, -EINVAL },
                { "trailing comma array", "[1,]", 0, -EINVAL },
                { "trailing comma object", "{\"a\":1,}", 0, -EINVAL },
                { "leading comma", "[,1]", 0, -EINVAL },
                { "double comma", "[1,,2]", 0, -EINVAL },
                { "missing comma", "[1 2]", 0, -EINVAL },
                { "single quotes", "'a'", 0, -EINVAL },
                { "single-quoted key", "{'a':1}", 0, -EINVAL },
                { "bare key", "{a:1}", 0, -EINVAL },
                { "number key", "{1:1}", 0, -EINVAL },
                { "missing colon", "{\"a\" 1}", 0, -EINVAL },
                { "missing value", "{\"a\":}", 0, -EINVAL },
                { "unclosed array", "[1", 0, -EINVAL },
                { "unclosed object", "{\"a\":1", 0, -EINVAL },
                { "mismatched close", "[1}", 0, -EINVAL },
                { "close only", "]", 0, -EINVAL },
                { "True", "True", 0, -EINVAL },
                { "tru", "tru", 0, -EINVAL },
                { "truex", "truex", 0, -EINVAL },
                { "nul", "nul", 0, -EINVAL },
                { "NaN", "NaN", 0, -EINVAL },
                { "Infinity", "Infinity", 0, -EINVAL },
                { "-Infinity", "-Infinity", 0, -EINVAL },
                /* Whitespace beyond the four. */
                { "vertical tab", "\v1", 0, -EINVAL },
                { "form feed", "1\f", 0, -EINVAL },
                { "NBSP", "\xc2\xa0" "1", 0, -EINVAL },
                { "BOM", "\xef\xbb\xbf{}", 0, -EINVAL },
                /* Numbers. */
                { "leading plus", "+1", 0, -EINVAL },
                { "leading zero", "01", 0, -EINVAL },
                { "leading zero negative", "-01", 0, -EINVAL },
                { "leading zeros", "00", 0, -EINVAL },
                { "minus alone", "-", 0, -EINVAL },
                { "dot first", ".5", 0, -EINVAL },
                { "dot last", "1.", 0, -EINVAL },
                { "dot then exponent", "1.e5", 0, -EINVAL },
                { "exponent empty", "1e", 0, -EINVAL },
                { "exponent sign only", "1e+", 0, -EINVAL },
                { "hex", "0x10", 0, -EINVAL },
                { "minus space", "- 1", 0, -EINVAL },
                /* Strings: escapes. */
                { "unterminated", "\"abc", 0, -EINVAL },
                { "backslash at end", "\"\\", 0, -EINVAL },
                { "bad escape", "\"\\a\"", 0, -EINVAL },
                { "escaped single quote", "\"\\'\"", 0, -EINVAL },
                { "escaped newline", "\"\\\n\"", 0, -EINVAL },
                { "\\x escape", "\"\\x41\"", 0, -EINVAL },
                { "short \\u", "\"\\u12\"", 0, -EINVAL },
                { "\\u non-hex", "\"\\u12g4\"", 0, -EINVAL },
                { "\\u at end", "\"\\u00", 0, -EINVAL },
                { "\\u0000", "\"a\\u0000b\"", 0, -EINVAL },
                { "lone high surrogate", "\"\\ud800\"", 0, -EINVAL },
                { "high surrogate then char", "\"\\ud800x\"", 0, -EINVAL },
                { "high then high", "\"\\ud800\\ud800\"", 0, -EINVAL },
                { "high then BMP escape", "\"\\ud800\\u0041\"", 0, -EINVAL },
                { "high then other escape", "\"\\ud800\\n\"", 0, -EINVAL },
                { "lone low surrogate", "\"\\udc00\"", 0, -EINVAL },
                { "low then high", "\"\\udc00\\ud800\"", 0, -EINVAL },
                { "surrogate in key", "{\"\\udfff\":1}", 0, -EINVAL },
                /* Strings: raw bytes. */
                { "raw NUL", "\"a\0b\"", 5, -EINVAL },
                { "raw newline", "\"a\nb\"", 0, -EINVAL },
                { "raw tab", "\"a\tb\"", 0, -EINVAL },
                { "raw 0x1f", "\"\x1f\"", 0, -EINVAL },
                { "raw ESC", "\"\x1b[0m\"", 0, -EINVAL },
                { "lone continuation", "\"\x80\"", 0, -EINVAL },
                { "overlong C0", "\"\xc0\xaf\"", 0, -EINVAL },
                { "overlong C1", "\"\xc1\xbf\"", 0, -EINVAL },
                { "overlong E0", "\"\xe0\x80\xaf\"", 0, -EINVAL },
                { "overlong E0 9F", "\"\xe0\x9f\xbf\"", 0, -EINVAL },
                { "overlong F0", "\"\xf0\x80\x80\xaf\"", 0, -EINVAL },
                { "overlong F0 8F", "\"\xf0\x8f\xbf\xbf\"", 0, -EINVAL },
                { "surrogate D800 raw", "\"\xed\xa0\x80\"", 0, -EINVAL },
                { "surrogate DFFF raw", "\"\xed\xbf\xbf\"", 0, -EINVAL },
                { "above U+10FFFF", "\"\xf4\x90\x80\x80\"", 0, -EINVAL },
                { "F5", "\"\xf5\x80\x80\x80\"", 0, -EINVAL },
                { "FF", "\"\xff\"", 0, -EINVAL },
                { "truncated 2", "\"\xc3\"", 0, -EINVAL },
                { "truncated 3", "\"\xe2\x82\"", 0, -EINVAL },
                { "truncated 4", "\"\xf0\x9f\x98\"", 0, -EINVAL },
                { "truncated at end", "\"\xe2\x82", 0, -EINVAL },
                { "bad continuation", "\"\xe2\x28\xa1\"", 0, -EINVAL },
                { "bad last continuation", "\"\xf0\x9f\x98\x28\"", 0, -EINVAL },
                { "invalid UTF-8 in key", "{\"\xff\":1}", 0, -EINVAL },
                /* Duplicate keys, however spelt. */
                { "duplicate", "{\"a\":1,\"a\":2}", 0, -EINVAL },
                { "duplicate apart", "{\"a\":1,\"b\":2,\"c\":3,\"a\":4}", 0, -EINVAL },
                { "duplicate escaped", "{\"a\":1,\"\\u0061\":2}", 0, -EINVAL },
                { "duplicate nested", "[{\"x\":{\"k\":1,\"k\":1}}]", 0, -EINVAL },
                { "duplicate empty key", "{\"\":1,\"\":2}", 0, -EINVAL },
                /* Size and depth. */
                { "65 deep", "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["
                             "]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]", 0, -E2BIG },
        };

        for (size_t i = 0; i < N(cases); i++) {
                struct slpam_json *sentinel = (struct slpam_json *) &failures, *v = sentinel;
                char err[128] = "";
                int r = parse(cases[i].in, cases[i].len, &v, err, sizeof(err));

                EXPECT(r == cases[i].r, "invalid '%s': %d, want %d", cases[i].name, r, cases[i].r);
                EXPECT(v == sentinel, "invalid '%s': *out changed", cases[i].name);
                EXPECT(r == 0 || strstr(err, " at byte ") != NULL, "invalid '%s': err '%s'", cases[i].name, err);
                if (r == 0 && v != sentinel)
                        slpam_json_free(v);
        }
}

/* Depth 64 is allowed and 65 is not, for objects as for arrays. */
static void test_depth(void)
{
        char doc[512];
        size_t n = 0;
        struct slpam_json *v = NULL;

        for (int i = 0; i < SLPAM_JSON_MAX_DEPTH; i++)
                doc[n++] = '[';
        for (int i = 0; i < SLPAM_JSON_MAX_DEPTH; i++)
                doc[n++] = ']';
        EXPECT(slpam_json_parse(doc, n, &v, NULL, 0) == 0, "depth 64 arrays refused");
        slpam_json_free(v);
        v = NULL;

        n = 0;
        for (int i = 0; i < SLPAM_JSON_MAX_DEPTH; i++) {
                memcpy(doc + n, "{\"\":", 4);
                n += 4;
        }
        doc[n++] = '1';
        for (int i = 0; i < SLPAM_JSON_MAX_DEPTH; i++)
                doc[n++] = '}';
        EXPECT(slpam_json_parse(doc, n, &v, NULL, 0) == 0, "depth 64 objects refused");
        slpam_json_free(v);
        v = NULL;

        /* One more: the 65th '{' is at 64 * 4. */
        memmove(doc + 4, doc, n);
        memcpy(doc, "{\"\":", 4);
        doc[n + 4] = '}';
        {
                char err[64];
                int r = slpam_json_parse(doc, n + 5, &v, err, sizeof(err));

                EXPECT(r == -E2BIG, "depth 65 objects: %d", r);
                EXPECT(strcmp(err, "nested too deep at byte 256") == 0, "depth 65 objects: err '%s'", err);
        }
}

static void test_size(void)
{
        size_t len = SLPAM_JSON_MAX_SIZE + 1;
        char *doc = malloc(len);
        struct slpam_json *v = NULL;

        if (doc == NULL) {
                EXPECT(0, "out of memory");
                return;
        }
        /* A string of exactly the limit is fine, one byte more is not. */
        memset(doc, 'a', len);
        doc[0] = '"';
        doc[len - 2] = '"';
        EXPECT(slpam_json_parse(doc, len - 1, &v, NULL, 0) == 0, "1 MiB string refused");
        EXPECT(strlen(slpam_json_string(v)) == len - 3, "1 MiB string length");
        slpam_json_free(v);
        v = NULL;
        doc[len - 2] = ' ';
        doc[len - 1] = '"';
        EXPECT(slpam_json_parse(doc, len, &v, NULL, 0) == -E2BIG, "1 MiB + 1 accepted");
        EXPECT(v == NULL, "1 MiB + 1: *out set");
        free(doc);
}

static void test_errors(void)
{
        static const struct { const char *in, *err; } cases[] = {
                { "[1,]", "unexpected character at byte 3" },
                { "{\"a\":1,\"b\":2,\"a\":3}", "duplicate key at byte 13" },
                { "\"\\ud800\"", "unpaired surrogate at byte 1" },
                { "\"ab\xc0\xaf\"", "invalid UTF-8 at byte 3" },
                { "01", "leading zero at byte 0" },
                { "[1] 2", "trailing characters at byte 4" },
                { "\"abc", "unterminated string at byte 0" },
        };
        char small[8];
        struct slpam_json *v = NULL;

        for (size_t i = 0; i < N(cases); i++) {
                char err[128] = "";

                (void) parse(cases[i].in, 0, &v, err, sizeof(err));
                EXPECT(strcmp(err, cases[i].err) == 0, "error for %s: '%s', want '%s'", cases[i].in, err,
                       cases[i].err);
        }
        /* Cut to errlen and still terminated; NULL and 0 are fine. */
        memset(small, 'x', sizeof(small));
        (void) parse("[1,]", 0, &v, small, sizeof(small));
        EXPECT(memcmp(small, "unexpec", 8) == 0, "truncated error '%.8s'", small);
        EXPECT(parse("[1,]", 0, &v, NULL, 100) == -EINVAL, "NULL err");
        memset(small, 'x', sizeof(small));
        EXPECT(parse("[1,]", 0, &v, small, 0) == -EINVAL && small[0] == 'x', "errlen 0 wrote");
        EXPECT(slpam_json_parse(NULL, 0, &v, NULL, 0) == -EINVAL, "NULL text");
        EXPECT(slpam_json_parse("1", 1, NULL, NULL, 0) == -EINVAL, "NULL out");
        EXPECT(v == NULL, "*out set by a failed parse");
}

static void test_tree(void)
{
        static const char doc[] =
                "{\"userName\":\"jane\",\"uid\":60100,\"disposition\":\"regular\","
                "\"memberOf\":[\"wheel\",\"video\"],\"locked\":false,\"realName\":\"J\\u00f6rg \\\"J\\\" \\\\ \\/\","
                "\"privileged\":{\"hashedPassword\":[]},\"x\":null,\"emoji\":\"\\uD83D\\uDE00\","
                "\"ctl\":\"\\b\\f\\n\\r\\t\"}";
        struct slpam_json *v = NULL;
        const struct slpam_json *m;
        bool b = true;
        uint64_t u = 0;

        if (slpam_json_parse(doc, sizeof(doc) - 1, &v, NULL, 0) != 0) {
                EXPECT(0, "tree document refused");
                return;
        }
        EXPECT(slpam_json_type(v) == SLPAM_JSON_OBJECT, "root type");
        EXPECT(slpam_json_length(v) == 10, "members %zu", slpam_json_length(v));
        /* Document order. */
        {
                static const char *const keys[] = { "userName", "uid", "disposition", "memberOf", "locked",
                                                    "realName", "privileged", "x", "emoji", "ctl" };

                for (size_t i = 0; i < N(keys); i++) {
                        const char *k = slpam_json_key_at(v, i);

                        EXPECT(k != NULL && strcmp(k, keys[i]) == 0, "key %zu: %s", i, k ? k : "(null)");
                        EXPECT(slpam_json_at(v, i) == slpam_json_get(v, keys[i]), "at/get %s", keys[i]);
                }
        }
        EXPECT(slpam_json_key_at(v, 10) == NULL, "key_at past the end");
        EXPECT(slpam_json_at(v, 10) == NULL, "at past the end");
        EXPECT(strcmp(slpam_json_string(slpam_json_get(v, "userName")), "jane") == 0, "userName");
        EXPECT(slpam_json_uint64(slpam_json_get(v, "uid"), &u) == 0 && u == 60100, "uid");
        EXPECT(slpam_json_bool(slpam_json_get(v, "locked"), &b) == 0 && !b, "locked");
        EXPECT(strcmp(slpam_json_string(slpam_json_get(v, "realName")), "J\xc3\xb6rg \"J\" \\ /") == 0,
               "realName '%s'", slpam_json_string(slpam_json_get(v, "realName")));
        EXPECT(strcmp(slpam_json_string(slpam_json_get(v, "emoji")), "\xf0\x9f\x98\x80") == 0, "emoji");
        EXPECT(strcmp(slpam_json_string(slpam_json_get(v, "ctl")), "\b\f\n\r\t") == 0, "ctl");

        m = slpam_json_get(v, "memberOf");
        EXPECT(slpam_json_type(m) == SLPAM_JSON_ARRAY && slpam_json_length(m) == 2, "memberOf");
        EXPECT(strcmp(slpam_json_string(slpam_json_at(m, 1)), "video") == 0, "memberOf[1]");
        EXPECT(slpam_json_at(m, 2) == NULL, "memberOf[2]");
        EXPECT(slpam_json_key_at(m, 0) == NULL, "key_at on an array");
        EXPECT(slpam_json_get(m, "wheel") == NULL, "get on an array");

        m = slpam_json_get(slpam_json_get(v, "privileged"), "hashedPassword");
        EXPECT(slpam_json_type(m) == SLPAM_JSON_ARRAY && slpam_json_length(m) == 0, "hashedPassword");

        /* null and absent read alike; nothing else does. */
        EXPECT(slpam_json_get(v, "x") != NULL && slpam_json_type(slpam_json_get(v, "x")) == SLPAM_JSON_NULL, "x");
        EXPECT(slpam_json_get(v, "absent") == NULL, "absent");
        EXPECT(slpam_json_type(NULL) == SLPAM_JSON_NULL, "type(NULL)");
        EXPECT(slpam_json_get(v, "USERNAME") == NULL, "get is case-sensitive");
        EXPECT(slpam_json_get(v, NULL) == NULL, "get(NULL key)");
        EXPECT(slpam_json_length(NULL) == 0 && slpam_json_at(NULL, 0) == NULL, "NULL container");
        EXPECT(slpam_json_length(slpam_json_get(v, "userName")) == 0, "length of a string");

        /* Wrong types. */
        EXPECT(slpam_json_string(slpam_json_get(v, "uid")) == NULL, "string of a number");
        EXPECT(slpam_json_bool(slpam_json_get(v, "x"), &b) == -EINVAL, "bool of null");
        EXPECT(slpam_json_bool(NULL, &b) == -EINVAL, "bool of NULL");
        EXPECT(slpam_json_uint64(slpam_json_get(v, "userName"), &u) == -EINVAL, "uint64 of a string");
        EXPECT(slpam_json_uint64(NULL, &u) == -EINVAL, "uint64 of NULL");
        slpam_json_free(v);
        slpam_json_free(NULL);

        /* A scalar at the top, and a number that ends the input. */
        v = NULL;
        EXPECT(slpam_json_parse("42", 2, &v, NULL, 0) == 0 && slpam_json_uint64(v, &u) == 0 && u == 42, "42");
        slpam_json_free(v);
        v = NULL;
        EXPECT(slpam_json_parse("[7]", 2, &v, NULL, 0) == -EINVAL, "len is respected");
        EXPECT(slpam_json_parse("7]", 1, &v, NULL, 0) == 0 && slpam_json_uint64(v, &u) == 0 && u == 7, "len cuts");
        slpam_json_free(v);
}

struct number {
        const char *in;
        int ru;                 /* slpam_json_uint64's return */
        uint64_t u;
        int ri;                 /* slpam_json_int64's return */
        int64_t i;
};

static void test_numbers(void)
{
        static const struct number cases[] = {
                { "0", 0, 0, 0, 0 },
                { "-0", -EINVAL, 0, 0, 0 },
                { "1", 0, 1, 0, 1 },
                { "-1", -EINVAL, 0, 0, -1 },
                { "60100", 0, 60100, 0, 60100 },
                { "4294967295", 0, UINT32_MAX, 0, UINT32_MAX },
                { "9223372036854775807", 0, INT64_MAX, 0, INT64_MAX },
                { "9223372036854775808", 0, (uint64_t) INT64_MAX + 1, -ERANGE, 0 },
                { "-9223372036854775808", -EINVAL, 0, 0, INT64_MIN },
                { "-9223372036854775809", -EINVAL, 0, -ERANGE, 0 },
                { "18446744073709551615", 0, UINT64_MAX, -ERANGE, 0 },
                { "18446744073709551616", -ERANGE, 0, -ERANGE, 0 },
                { "99999999999999999999999", -ERANGE, 0, -ERANGE, 0 },
                { "1.0", -EINVAL, 0, -EINVAL, 0 },
                { "1e3", -EINVAL, 0, -EINVAL, 0 },
                { "1E3", -EINVAL, 0, -EINVAL, 0 },
                { "-1.5", -EINVAL, 0, -EINVAL, 0 },
                { "0.0", -EINVAL, 0, -EINVAL, 0 },
                /* Not an integer however large: -EINVAL, not -ERANGE. */
                { "99999999999999999999999e1", -EINVAL, 0, -EINVAL, 0 },
                { "-99999999999999999999999.5", -EINVAL, 0, -EINVAL, 0 },
        };

        for (size_t k = 0; k < N(cases); k++) {
                struct slpam_json *v = NULL;
                uint64_t u = 12345;
                int64_t i = 12345;
                int r;

                if (parse(cases[k].in, 0, &v, NULL, 0) != 0) {
                        EXPECT(0, "number %s refused", cases[k].in);
                        continue;
                }
                r = slpam_json_uint64(v, &u);
                EXPECT(r == cases[k].ru, "uint64(%s) = %d, want %d", cases[k].in, r, cases[k].ru);
                EXPECT(r == 0 ? u == cases[k].u : u == 12345, "uint64(%s) value %" PRIu64, cases[k].in, u);
                r = slpam_json_int64(v, &i);
                EXPECT(r == cases[k].ri, "int64(%s) = %d, want %d", cases[k].in, r, cases[k].ri);
                EXPECT(r == 0 ? i == cases[k].i : i == 12345, "int64(%s) value %" PRId64, cases[k].in, i);
                slpam_json_free(v);
        }
}

/* Every refusal is the same whether the bad thing is at the top, in an array or in an object. */
static void test_nesting_does_not_matter(void)
{
        static const char *const bad[] = { "01", "\"\\ud800\"", "\"\xc0\xaf\"", "+1", "'a'", "NaN", "\"\\u0000\"" };

        for (size_t i = 0; i < N(bad); i++) {
                char doc[64];
                struct slpam_json *v = NULL;

                snprintf(doc, sizeof(doc), "[true,%s]", bad[i]);
                EXPECT(parse(doc, 0, &v, NULL, 0) == -EINVAL, "%s in an array", doc);
                snprintf(doc, sizeof(doc), "{\"k\":%s}", bad[i]);
                EXPECT(parse(doc, 0, &v, NULL, 0) == -EINVAL, "%s in an object", doc);
                EXPECT(v == NULL, "*out set");
        }
}

int main(void)
{
        test_valid();
        test_invalid();
        test_depth();
        test_size();
        test_errors();
        test_tree();
        test_numbers();
        test_nesting_does_not_matter();

        if (failures == 0)
                printf("ok: %d json checks\n", checks);
        else
                printf("%d of %d json checks failed\n", failures, checks);
        return failures != 0;
}
