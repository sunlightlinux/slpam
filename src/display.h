/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_DISPLAY_H
#define SLPAM_DISPLAY_H

#include <stdint.h>
#include <sys/types.h>

/* How long a login waits for an X server to accept a connection. */
#define SLPAM_DISPLAY_TIMEOUT_SEC 2

/*
 * The VT a local X display (":N") runs on, or 0 when that cannot be told
 * with confidence. It connects to the display's socket, asks the kernel
 * who is on the other end and reads that process's controlling tty.
 *
 * A display manager that sets XDG_SEAT and XDG_VTNR never gets here; xdm
 * and its kind set neither, and slinit-logind derives a seat from a tty
 * only, so without this their sessions have no seat and are never the
 * active one. pam_elogind does the same (get_seat_from_display).
 *
 * Two things it does not take on trust. The abstract socket name is free
 * for any user to bind when no X server holds it, so the peer must be
 * root or `uid`, the user being logged in: nobody else gets to say which
 * VT this session is on. And the connect is bounded by
 * SLPAM_DISPLAY_TIMEOUT_SEC, since a server that has stopped accepting
 * would otherwise hold the login for good.
 *
 * The peer is named by a pid, and a pid can be reused between learning it
 * and reading /proc. Where the kernel hands out a pidfd for the peer (6.5
 * on), the answer counts only if that process is still alive after the
 * read: then the pid was its own throughout. On an older kernel the
 * window stays, as it does in pam_systemd.
 */
uint32_t slpam_vtnr_from_display(const char *display, uid_t uid);

#endif
