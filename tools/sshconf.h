/* SPDX-License-Identifier: ISC AND BSD-2-Clause AND SSH-short */

#ifndef SLPAM_SSHCONF_H
#define SLPAM_SSHCONF_H

/*
 * sshd's configuration reading, ported from OpenSSH 9.6p1 for
 * slpam-audit; sshconf.c has the licences.
 */

/* misc.c's WHITESPACE. */
#define SSHCONF_WHITESPACE " \t\r\n"

/*
 * A line's keyword, with *rest at its arguments, as servconf.c finds
 * them: trailing whitespace and form feeds stripped, NULL for a blank or
 * comment line or a keyword with no argument (which sshd refuses).
 */
char *sshconf_line_keyword(char *line, char **rest);

/* The keyword at *s, split at blanks or one '=' (strdelim()); NULL at the end or on an open quote. */
char *sshconf_strdelim(char **s);

/*
 * The arguments of a line, with sshd's quoting (single and double quotes,
 * anywhere in a word), escapes and, if asked, '#' starting a comment at
 * the start of a word (argv_split()). 0, or -1 on an unmatched quote or
 * out of memory. *argvp is freed with sshconf_argv_free().
 */
int sshconf_argv_split(const char *s, int *argcp, char ***argvp, int terminate_on_comment);
void sshconf_argv_free(char **argv, int argc);

/* Whether s matches pattern, with only '*' and '?' special (match_pattern()). */
int sshconf_match_pattern(const char *s, const char *pattern);

/* 1 matched, 0 not, -1 matched a "!" entry (match_pattern_list()). */
int sshconf_match_pattern_list(const char *string, const char *pattern, int dolower);

#endif
