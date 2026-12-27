/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-or-later */

/*
 * How libpam reads a configuration file, for slpam-audit: three functions
 * ported from Linux-PAM, and so under its licence, not this repository's
 * Apache-2.0. The rest of slpam is not derived from Linux-PAM.
 *
 * From 1.5.3, _pam_assemble_line() from libpam/pam_handlers.c —
 * pam_handlers.c was created by Marc Ewing and is maintained by Andrew G.
 * Morgan <morgan@kernel.org> — and _pam_StrTok() from libpam/pam_misc.c.
 * From 1.7.4, _pam_line_assemble() from libpam_internal/pam_line.c, by
 * Tobias Stoeckmann:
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

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pamconf.h"

/*
 * How libpam reads its configuration, ported from Linux-PAM rather than
 * imitated: an imitation was wrong in a dozen ways a differential
 * test against libpam found, each of which hid a line libpam reads.
 *
 * assemble_line is 1.5.3's _pam_assemble_line (libpam/pam_handlers.c): lines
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
static int assemble_line(FILE *f, char *buffer, int buf_len, int *phys, int *first, int *split)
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
                 * follows the fortified build.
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

/* n bytes at s after what there is of the line. libpam grows it to the byte, which costs more. */
static bool join(struct pam_reader *r, const char *s, size_t n)
{
        if (r->len + n + 1 > r->size) {
                size_t size = (r->len + n + 1) * 2;
                char *p = realloc(r->joined, size);

                if (p == NULL)
                        return false;
                r->joined = p;
                r->size = size;
        }
        memcpy(r->joined + r->len, s, n);
        r->len += n;
        r->joined[r->len] = '\0';
        return true;
}

/*
 * _pam_line_assemble (libpam_internal/pam_line.c), since Linux-PAM 1.6:
 * lines of any length, read with getline. A trailing backslash (after
 * trailing blanks) becomes a blank and the next line joins, whatever it is:
 * one that is blank or a comment ends the logical line, where the older
 * libpam skips it. Only before there is anything of a line are those
 * skipped. A NUL ends what is seen of the logical line, and not only of the
 * physical one. -1 when the file ends inside a continuation, or without
 * memory, where libpam stops reading the file.
 */
static int assemble_whole_line(struct pam_reader *r)
{
        bool inside = false;

        r->len = 0;
        for (;;) {
                ssize_t n = getline(&r->chunk, &r->chunk_size, r->f);
                char *start = r->chunk, *end, *p;
                bool more = false;

                if (n < 0)
                        return inside ? -1 : 0;
                r->phys++;
                p = end = start + n;
                while (p > start && (*--p == ' ' || *p == '\t' || *p == '\n'))
                        ;
                if (*p == '\\') {
                        *p++ = ' ';
                        *p = '\0';
                        end = p;
                        more = strchr(start, '#') == NULL;
                }
                start += strspn(start, " \t");
                start[strcspn(start, "#")] = '\0';
                if (r->len == 0)
                        r->first = r->phys;
                if (r->len > 0 || more || (*start != '\0' && *start != '\n'))
                        if (!join(r, start, (size_t) (end - start)))
                                return -1;
                if (!more && r->len > 0 && r->joined[0] != '\0')
                        return 1;
                inside = more;
                if (!more)
                        r->len = 0;
        }
}

int pam_read_line(struct pam_reader *r)
{
        int x;

        if (r->whole_lines) {
                x = assemble_whole_line(r);
                r->line = r->joined;
        } else {
                x = assemble_line(r->f, r->buffer, sizeof(r->buffer), &r->phys, &r->first, &r->split);
                r->line = r->buffer;
        }
        return x;
}

void pam_reader_free(struct pam_reader *r)
{
        free(r->chunk);
        free(r->joined);
        r->chunk = r->joined = r->line = NULL;
        r->chunk_size = r->size = r->len = 0;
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
