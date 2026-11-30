/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_JSON_H
#define SLPAM_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * A strict JSON reader for systemd's JSON user records (/etc/userdb/<user>.user),
 * which the module reads as root inside login, sshd and display managers.
 * Written for this module; nothing here is taken from systemd, cJSON or
 * jsmn. No PAM here; the functions return -errno.
 *
 * It takes RFC 8259 and nothing beyond it. A record grants a user things,
 * so a document two readers could understand differently is refused rather
 * than read one way:
 *
 *  - No comments, trailing commas, single quotes, NaN or Infinity, leading
 *    '+' or leading zeros ("01"). Whitespace is space, tab, CR and LF only.
 *    Exactly one value, of any type, with only whitespace after it.
 *  - Strings are valid UTF-8: no overlong forms, no surrogates encoded
 *    directly, nothing above U+10FFFF, no truncated sequence, and no raw
 *    U+0000-U+001F. Escapes are the eight of RFC 8259 and \uXXXX; a
 *    surrogate must be half of a pair. \u0000 is refused, because a string
 *    is handed out as a C string and a NUL would cut it short unseen.
 *  - A key twice in one object is refused. RFC 8259 leaves what that means
 *    to the reader, and readers disagree (first wins, last wins, both).
 *    Keys are compared after unescaping: "a" and "a" are the same key.
 *  - A number's grammar is checked when parsing; its literal is kept and
 *    converted only by the getters, which refuse what they cannot represent
 *    exactly rather than round it.
 *
 * Bounds: the input is at most SLPAM_JSON_MAX_SIZE bytes and nests at most
 * SLPAM_JSON_MAX_DEPTH arrays and objects deep, which also bounds the
 * parser's recursion. There is no separate cap on members or elements:
 * the tree costs at most a fixed amount per input byte (a copy of the input,
 * which strings and number literals live in, and one 32-byte node per value;
 * the smallest value, "0,", is two bytes), and each object's duplicate-key
 * check sorts its keys, O(n log n). The worst 1 MiB found, one-element
 * arrays nested 63 deep side by side, peaks at 28 MiB of RSS and takes
 * 14 ms; 110000 members in one object take 5 ms.
 */

/* systemd's userdb drop-ins are a few kilobytes. */
#define SLPAM_JSON_MAX_SIZE ((size_t) 1 << 20)
#define SLPAM_JSON_MAX_DEPTH 64

enum slpam_json_type {
        SLPAM_JSON_NULL,
        SLPAM_JSON_BOOL,
        SLPAM_JSON_NUMBER,
        SLPAM_JSON_STRING,
        SLPAM_JSON_ARRAY,
        SLPAM_JSON_OBJECT,
};

struct slpam_json;

/*
 * Parses exactly one JSON value from text[0..len); text need not be
 * NUL-terminated and is not referred to afterwards. 0 with *out set, to be
 * freed with slpam_json_free(). -EINVAL for any syntax or validity error,
 * -E2BIG when len exceeds SLPAM_JSON_MAX_SIZE or nesting exceeds
 * SLPAM_JSON_MAX_DEPTH, -ENOMEM. On failure *out is untouched and, if err is
 * not NULL, it gets "<reason> at byte <offset>", NUL-terminated and cut to
 * errlen.
 */
int slpam_json_parse(const char *text, size_t len, struct slpam_json **out, char *err, size_t errlen);

/* Frees what slpam_json_parse() returned, and nothing else. NULL is fine. */
void slpam_json_free(struct slpam_json *v);

/*
 * The getters take any node of a tree, or NULL. A NULL node is of type
 * SLPAM_JSON_NULL, so an absent member reads as a null one, which is what
 * a user record means by either.
 */
enum slpam_json_type slpam_json_type(const struct slpam_json *v);

/* The member's value; NULL if absent or obj is not an object. A linear scan. */
const struct slpam_json *slpam_json_get(const struct slpam_json *obj, const char *key);

/* Elements of an array or members of an object, else 0. */
size_t slpam_json_length(const struct slpam_json *v);

/* The i-th element of an array or member value of an object, in document order; NULL out of range. */
const struct slpam_json *slpam_json_at(const struct slpam_json *v, size_t i);

/* The i-th member's key; NULL if obj is not an object or i is out of range. */
const char *slpam_json_key_at(const struct slpam_json *obj, size_t i);

/* A string's value: valid UTF-8 without NUL. NULL if v is not a string. */
const char *slpam_json_string(const struct slpam_json *v);

/* 0, or -EINVAL if v is not true or false. */
int slpam_json_bool(const struct slpam_json *v, bool *out);

/*
 * An integer literal: digits only, and for int64 an optional '-'. A
 * fraction or exponent ("1.0", "1e3") is -EINVAL even when the value is
 * whole, as is "-1" for uint64; -ERANGE when it does not fit. *out is set
 * only on success.
 */
int slpam_json_uint64(const struct slpam_json *v, uint64_t *out);
int slpam_json_int64(const struct slpam_json *v, int64_t *out);

#endif
