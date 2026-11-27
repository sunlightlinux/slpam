/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_OPTIONS_H
#define SLPAM_OPTIONS_H

#include <stdbool.h>

/*
 * The module's arguments, as they appear on its line in /etc/pam.d. No
 * PAM here, so the parser can be tested and fuzzed on its own: what is
 * wrong with an argument is reported through a callback and the caller
 * logs it.
 *
 * Strings point into argv, which libpam keeps for the life of the handle.
 */
struct slpam_options {
        bool debug;
        const char *session_class;
        const char *type;
        const char *desktop;
        const char *area;
        const char *inhibit;
        const char *inhibit_why;
};

/*
 * Told about each argument that is ignored: `arg` is the argument as
 * given, `why` a short reason ("unknown option", "cannot parse").
 */
typedef void (*slpam_options_warn_fn)(void *userdata, const char *arg, const char *why);

/*
 * Fills o from argv. Nothing here fails: an argument that cannot be used
 * is reported to warn (which may be NULL) and ignored, so a pam.d line
 * written for a newer module does not lock anybody out. Later arguments
 * win over earlier ones.
 */
void slpam_options_parse(struct slpam_options *o, int argc, const char *const *argv,
                         slpam_options_warn_fn warn, void *userdata);

/*
 * yes/no in the spellings pam_systemd and pam_elogind take — 1, yes, y,
 * true, t, on and their opposites, in any case — so a pam.d line carries
 * over. 1, 0, or -1 when v is neither.
 */
int slpam_parse_bool(const char *v);

#endif
