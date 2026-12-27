/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-or-later */

#ifndef SLPAM_PAMCONF_H
#define SLPAM_PAMCONF_H

#include <stdbool.h>
#include <stdio.h>

/*
 * libpam's configuration-file reading, ported from Linux-PAM for
 * slpam-audit; pamconf.c has the licence and what each function does.
 */

/* BUF_SIZE, before Linux-PAM 1.6: one logical line, continuations included. */
#define PAM_BUF_SIZE 1024

/* A file being read. All zero but for the first two. */
struct pam_reader {
        FILE *f;
        bool whole_lines;       /* as since Linux-PAM 1.6, and not through a buffer */
        char *line;             /* the logical line read last, good until the next one */
        int phys;               /* physical lines read */
        int first;              /* the one the logical line started on */
        int split;              /* the first one longer than the buffer, 0 if none */
        char buffer[PAM_BUF_SIZE];
        char *chunk, *joined;
        size_t chunk_size, size, len;
};

/*
 * The next logical line: > 0, 0 at the end, -1 where libpam stops reading
 * the file. There feof() is true if it ends inside a continuation; if not,
 * the line fills the buffer or, for whole lines, there is no memory for it.
 */
int pam_read_line(struct pam_reader *r);

/* What the reader holds, but not its file. */
void pam_reader_free(struct pam_reader *r);

/* The next token, from `from`, or from *next when from is NULL; NULL at the end. */
char *pam_strtok(char *from, char **next);

#endif
