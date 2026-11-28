/* SPDX-License-Identifier: ISC AND BSD-2-Clause AND SSH-short */

/*
 * How sshd reads sshd_config, for slpam-audit: five functions ported from
 * OpenSSH 9.6p1, and so under their licences, not this repository's
 * Apache-2.0. This is a derived version, marked as such: the functions
 * are renamed sshconf_*, take no part in any protocol, and lost only
 * OpenSSH's allocation wrappers.
 *
 * sshconf_strdelim() and sshconf_argv_split() are strdelim_internal()
 * and argv_split() from misc.c:
 *
 * Copyright (c) 2000 Markus Friedl.  All rights reserved.
 * Copyright (c) 2005-2020 Damien Miller.  All rights reserved.
 * Copyright (c) 2004 Henning Brauer <henning@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * sshconf_line_keyword() is the start of process_server_config_line_depth()
 * from servconf.c, and sshconf_match_pattern() and
 * sshconf_match_pattern_list() are match_pattern() and match_pattern_list()
 * from match.c. servconf.c carries the first of the two notices below,
 * match.c both:
 *
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Simple pattern matching, with '*' and '?' as wildcards.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
 * Copyright (c) 2000 Markus Friedl.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "sshconf.h"

#define QUOTE "\""

char *sshconf_strdelim(char **s)
{
        char *old;
        int wspace = 0;

        if (*s == NULL)
                return NULL;
        old = *s;
        *s = strpbrk(*s, SSHCONF_WHITESPACE QUOTE "=");
        if (*s == NULL)
                return old;
        if (*s[0] == '\"') {
                memmove(*s, *s + 1, strlen(*s)); /* move nul too */
                /* Find matching quote */
                if ((*s = strpbrk(*s, QUOTE)) == NULL)
                        return NULL; /* no matching quote */
                *s[0] = '\0';
                *s += strspn(*s + 1, SSHCONF_WHITESPACE) + 1;
                return old;
        }
        /* Allow only one '=' to be skipped */
        if (*s[0] == '=')
                wspace = 1;
        *s[0] = '\0';
        /* Skip any extra whitespace after first token */
        *s += strspn(*s + 1, SSHCONF_WHITESPACE) + 1;
        if (*s[0] == '=' && !wspace)
                *s += strspn(*s + 1, SSHCONF_WHITESPACE) + 1;
        return old;
}

char *sshconf_line_keyword(char *line, char **rest)
{
        char *str, *keyword;
        size_t len;

        *rest = NULL;
        /* Strip trailing whitespace. Allow \f (form feed) at EOL only */
        if ((len = strlen(line)) == 0)
                return NULL;
        for (len--; len > 0; len--) {
                if (strchr(SSHCONF_WHITESPACE "\f", line[len]) == NULL)
                        break;
                line[len] = '\0';
        }
        str = line;
        if ((keyword = sshconf_strdelim(&str)) == NULL)
                return NULL;
        /* Ignore leading whitespace */
        if (*keyword == '\0')
                keyword = sshconf_strdelim(&str);
        if (!keyword || !*keyword || *keyword == '#')
                return NULL;
        if (str == NULL || *str == '\0')
                return NULL;    /* sshd: no argument after keyword, a fatal error */
        *rest = str;
        return keyword;
}

void sshconf_argv_free(char **argv, int argc)
{
        for (int i = 0; i < argc; i++)
                free(argv[i]);
        free(argv);
}

int sshconf_argv_split(const char *s, int *argcp, char ***argvp, int terminate_on_comment)
{
        int argc = 0, quote, i, j;
        char *arg, **argv = calloc(1, sizeof(*argv)), **grown;

        *argvp = NULL;
        *argcp = 0;
        if (argv == NULL)
                return -1;
        for (i = 0; s[i] != '\0'; i++) {
                /* Skip leading whitespace */
                if (s[i] == ' ' || s[i] == '\t')
                        continue;
                if (terminate_on_comment && s[i] == '#')
                        break;
                /* Start of a token */
                quote = 0;
                grown = realloc(argv, (size_t) (argc + 2) * sizeof(*argv));
                if (grown == NULL)
                        goto fail;
                argv = grown;
                arg = argv[argc++] = calloc(1, strlen(s + i) + 1);
                argv[argc] = NULL;
                if (arg == NULL) {
                        argc--;
                        goto fail;
                }
                /* Copy the token in, removing escapes */
                for (j = 0; s[i] != '\0'; i++) {
                        if (s[i] == '\\') {
                                if (s[i + 1] == '\'' || s[i + 1] == '\"' || s[i + 1] == '\\' ||
                                    (quote == 0 && s[i + 1] == ' ')) {
                                        i++; /* Skip '\' */
                                        arg[j++] = s[i];
                                } else {
                                        /* Unrecognised escape */
                                        arg[j++] = s[i];
                                }
                        } else if (quote == 0 && (s[i] == ' ' || s[i] == '\t'))
                                break; /* done */
                        else if (quote == 0 && (s[i] == '\"' || s[i] == '\''))
                                quote = s[i]; /* quote start */
                        else if (quote != 0 && s[i] == quote)
                                quote = 0; /* quote end */
                        else
                                arg[j++] = s[i];
                }
                if (s[i] == '\0') {
                        if (quote != 0)
                                goto fail; /* ran out of string looking for close quote */
                        break;
                }
        }
        *argcp = argc;
        *argvp = argv;
        return 0;
fail:
        sshconf_argv_free(argv, argc);
        return -1;
}

int sshconf_match_pattern(const char *s, const char *pattern)
{
        for (;;) {
                /* If at end of pattern, accept if also at end of string. */
                if (!*pattern)
                        return !*s;
                if (*pattern == '*') {
                        /* Skip this and any consecutive asterisks. */
                        while (*pattern == '*')
                                pattern++;
                        /* If at end of pattern, accept immediately. */
                        if (!*pattern)
                                return 1;
                        /* If next character in pattern is known, optimize. */
                        if (*pattern != '?' && *pattern != '*') {
                                for (; *s; s++)
                                        if (*s == *pattern && sshconf_match_pattern(s + 1, pattern + 1))
                                                return 1;
                                return 0;
                        }
                        /* Move ahead one character at a time and try to match at each position. */
                        for (; *s; s++)
                                if (sshconf_match_pattern(s, pattern))
                                        return 1;
                        return 0;
                }
                /* There must be at least one more character in the string. */
                if (!*s)
                        return 0;
                /* Check if the next character of the string is acceptable. */
                if (*pattern != '?' && *pattern != *s)
                        return 0;
                s++;
                pattern++;
        }
}

int sshconf_match_pattern_list(const char *string, const char *pattern, int dolower)
{
        char sub[1024];
        int negated, got_positive = 0;
        size_t i, subi, len = strlen(pattern);

        for (i = 0; i < len;) {
                /* Check if the subpattern is negated. */
                if (pattern[i] == '!') {
                        negated = 1;
                        i++;
                } else
                        negated = 0;
                /* Extract the subpattern up to a comma or end, lowercased if asked. */
                for (subi = 0; i < len && subi < sizeof(sub) - 1 && pattern[i] != ','; subi++, i++)
                        sub[subi] = dolower && isupper((unsigned char) pattern[i])
                                            ? (char) tolower((unsigned char) pattern[i])
                                            : pattern[i];
                /* If subpattern too long, return failure (no match). */
                if (subi >= sizeof(sub) - 1)
                        return 0;
                /* If the subpattern was terminated by a comma, then skip it. */
                if (i < len && pattern[i] == ',')
                        i++;
                sub[subi] = '\0';
                if (sshconf_match_pattern(string, sub)) {
                        if (negated)
                                return -1; /* Negative */
                        got_positive = 1; /* Positive */
                }
        }
        return got_positive;
}
