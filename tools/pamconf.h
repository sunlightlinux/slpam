/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-or-later */

#ifndef SLPAM_PAMCONF_H
#define SLPAM_PAMCONF_H

#include <stdio.h>

/*
 * libpam's configuration-file reading, ported from Linux-PAM 1.5.3 for
 * slpam-audit; pamconf.c has the licence and what each function does.
 */

/* libpam's BUF_SIZE: one logical line, continuations included. */
#define PAM_BUF_SIZE 1024

/*
 * The next logical line into buffer: > 0 its length, 0 at the end, -1
 * where libpam stops reading the file. *phys counts physical lines read,
 * *first is set to the one the logical line started on, *split to the
 * first physical line longer than the buffer (left alone if none).
 */
int pam_assemble_line(FILE *f, char *buffer, int buf_len, int *phys, int *first, int *split);

/* The next token, from `from`, or from *next when from is NULL; NULL at the end. */
char *pam_strtok(char *from, char **next);

#endif
