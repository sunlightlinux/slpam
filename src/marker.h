/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_MARKER_H
#define SLPAM_MARKER_H

#include <pwd.h>

#include <security/pam_modules.h>

#include "options.h"

/*
 * The terminal side of the OSC 3008 session markers: which terminal they
 * go to, and remembering it between open and close. The sequences
 * themselves are built in osc.c, which has no terminal and no PAM.
 *
 * Neither function fails the login. pam_systemd does fail it when the
 * write does; a marker for the terminal's benefit is not worth a refused
 * login.
 */

/*
 * For a tty session with a terminal on stdout and TERM not "dumb": writes
 * the session-start sequence and keeps what the end sequence will need.
 * Straight to stdout: the PAM conversation would add a newline to what is
 * not a message. The terminal is remembered by an O_PATH fd, which does
 * not hold it open, so the end can still be sent at close after login
 * has shut 0, 1 and 2.
 */
void slpam_marker_open(pam_handle_t *handle, const struct slpam_options *o,
                       const struct passwd *pw, const char *session_id);

/* The session-end sequence, if a start went out. Non-blocking. */
void slpam_marker_close(pam_handle_t *handle, const struct slpam_options *o);

#endif
