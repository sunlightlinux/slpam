/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-or-later */

/*
 * How libpam reads a configuration file, for slpam-audit: two functions
 * ported from Linux-PAM 1.5.3, and so under its licence, not this
 * repository's Apache-2.0. The rest of slpam is not derived from
 * Linux-PAM.
 *
 * _pam_assemble_line() from libpam/pam_handlers.c — pam_handlers.c was
 * created by Marc Ewing and is maintained by Andrew G. Morgan
 * <morgan@kernel.org> — and _pam_StrTok() from libpam/pam_misc.c:
 *
 * Copyright (c) Andrew G. Morgan <morgan@kernel.org> 2000-2003
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms of Linux-PAM, with
 * or without modification, are permitted provided that the following
 * conditions are met:
 *
 * 1. Redistributions of source code must retain any existing copyright
 *    notice, and this entire permission notice in its entirety,
 *    including the disclaimer of warranties.
 *
 * 2. Redistributions in binary form must reproduce all prior and current
 *    copyright notices, this list of conditions, and the following
 *    disclaimer in the documentation and/or other materials provided
 *    with the distribution.
 *
 * 3. The name of any author may not be used to endorse or promote
 *    products derived from this software without their specific prior
 *    written permission.
 *
 * ALTERNATIVELY, this product may be distributed under the terms of the
 * GNU General Public License, in which case the provisions of the GNU
 * GPL are required INSTEAD OF the above restrictions.  (This clause is
 * necessary due to a potential conflict between the GNU GPL and the
 * restrictions contained in a BSD-style copyright.)
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#include <stdio.h>
#include <string.h>

#include "pamconf.h"

/*
 * How libpam reads its configuration, ported from Linux-PAM 1.5.3 rather
 * than imitated: an imitation was wrong in a dozen ways a differential
 * test against libpam found, each of which hid a line libpam reads.
 *
 * pam_assemble_line is _pam_assemble_line (libpam/pam_handlers.c): lines
 * read with fgets into one buffer of PAM_BUF_SIZE, so a physical line
 * longer than that comes back as two; a line that is blank or starts with
 * '#' is skipped even in the middle of a continuation; on a line with
 * content, everything from the first '#' goes and ends the logical line,
 * a backslash before it included; otherwise a trailing backslash (after
 * trailing blanks) becomes a blank and the next line joins. -1 when the
 * buffer fills or the file ends inside a continuation, where libpam
 * stops reading the file.
 *
 * *first is the physical line the logical one started on, for reports.
 */
int pam_assemble_line(FILE *f, char *buffer, int buf_len, int *phys, int *first, int *split)
{
        char *p = buffer, *endp = buffer + buf_len, *s, *os;
        int used = 0;

        for (;;) {
                int this_line = *phys + 1;

                if (p >= endp)
                        return -1;
                /*
                 * With one byte left, fgets() reads nothing. glibc's plain
                 * fgets() then returns the empty string and libpam's loop
                 * would spin for ever; the fortified __fgets_chk() that
                 * distributions build libpam with (Void, Sunlight, Ubuntu)
                 * returns NULL, and libpam gives up on the file. This
                 * follows the fortified build. (Linux-PAM 1.7 reads such a
                 * line in full; Void and Sunlight ship 1.5.3.)
                 */
                if (endp - p == 1 || fgets(p, (int) (endp - p), f) == NULL)
                        return used ? -1 : 0;
                if (strchr(p, '\n') != NULL)
                        (*phys)++;
                /* The buffer filled with no newline: libpam reads on as a new line. */
                else if (strlen(p) == (size_t) (endp - p - 1) && *split == 0)
                        *split = this_line;
                s = p + strspn(p, " \n\t");
                if (*s && *s != '#') {
                        if (used == 0)
                                *first = this_line;
                        os = s;
                        while (*s && *s != '#')
                                ++s;
                        if (*s == '#') {
                                *s = '\0';
                                used += (int) strlen(os);
                                break;
                        }
                        s = os;
                        s += strlen(s);
                        while (s > os && ((*--s == ' ') || (*s == '\t') || (*s == '\n')))
                                ;
                        if (*s == '\\') {
                                *s++ = ' ';
                                *s = '\0';
                                used += (int) strlen(os);
                                p = s;
                        } else {
                                used += (int) strlen(os);
                                break;
                        }
                }
        }
        return used;
}

/*
 * _pam_StrTok (libpam/pam_misc.c): the next token of *next, separated by
 * blanks and newlines, where a token that starts with '[' runs to the
 * first ']' — which ends it whatever follows — loses its brackets, and has
 * "\]" inside turned into "]". NULL at the end.
 */
char *pam_strtok(char *from, char **next)
{
        char *end;

        if (from == NULL && (from = *next) == NULL)
                return NULL;
        from += strspn(from, " \n\t");
        if (*from == '[') {
                char *to;

                for (to = end = ++from; *end && *end != ']'; ++to, ++end) {
                        if (*end == '\\' && end[1] == ']')
                                ++end;
                        if (to != end)
                                *to = *end;
                }
                if (to != end)
                        *to = '\0';
        } else if (*from) {
                end = from + strcspn(from, " \n\t");
        } else
                return (*next = NULL);
        if (*end)
                *end++ = '\0';
        *next = *end ? end : NULL;
        return from;
}
