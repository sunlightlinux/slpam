/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_MIGRATE_H
#define SLPAM_MIGRATE_H

/*
 * slpam-audit --migrate: the one change a pam.d line needs to register
 * sessions through pam_slinit.so instead of pam_elogind.so or
 * pam_systemd.so. Pure, so it can be tested and fuzzed without a tree.
 */

/*
 * `line` is one physical line of a pam.d file, without its newline. When
 * it is a session line whose module, on this line, is pam_elogind.so or
 * pam_systemd.so (by basename, any directory), *out is set to the same
 * line with only that basename replaced by pam_slinit.so: the leading
 * '-', the control, the arguments, a comment and every blank stay as they
 * were. The tokens are read as libpam reads them (pam_strtok), so a
 * bracketed control such as [success=1 default=ignore] is one token.
 *
 * Returns 1 and a malloc'd *out on a rewrite; 0 when the line is not such
 * a line; -1 when it would be but its module is not on this physical line
 * (a continuation), which only a person should edit; -2 out of memory.
 * *out is left alone unless 1 is returned.
 */
int slpam_migrate_line(const char *line, char **out);

#endif
