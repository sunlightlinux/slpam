/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

#include "context.h"
#include "display.h"

/* Linux 6.5; older libc headers do not have it. */
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

uint32_t slpam_vtnr_from_display(const char *display, uid_t uid)
{
        const struct timeval patience = { .tv_sec = SLPAM_DISPLAY_TIMEOUT_SEC };
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        const socklen_t base = offsetof(struct sockaddr_un, sun_path);
        struct ucred cred;
        socklen_t len = sizeof(cred);
        char path[64], stat[512];
        uint32_t vtnr = 0;
        ssize_t got;
        int n, fd, peer = -1;
        socklen_t peer_len = sizeof(peer);

        if (display == NULL || display[0] != ':' || !isdigit((unsigned char) display[1]))
                return 0;
        /* sun_path[0] stays 0: the abstract socket first, then the file. */
        n = snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1, "/tmp/.X11-unix/X%.*s",
                     (int) strspn(display + 1, "0123456789"), display + 1);
        if (n < 0 || (size_t) n >= sizeof(sa.sun_path) - 1)
                return 0;
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
                return 0;
        /* A unix connect() waits for room in the backlog for the send timeout. */
        if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof(patience)) < 0)
                goto out;
        if (connect(fd, (struct sockaddr *) &sa, base + 1 + (socklen_t) n) < 0) {
                if (errno != ECONNREFUSED)
                        goto out;
                memmove(sa.sun_path, sa.sun_path + 1, (size_t) n + 1);
                if (connect(fd, (struct sockaddr *) &sa, base + (socklen_t) n + 1) < 0)
                        goto out;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0 || cred.pid <= 0)
                goto out;
        if (cred.uid != 0 && cred.uid != uid)
                goto out;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &peer, &peer_len) < 0)
                peer = -1; /* an older kernel */
        close(fd);

        snprintf(path, sizeof(path), "/proc/%ld/stat", (long) cred.pid);
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
        if (fd < 0)
                goto out;
        got = read(fd, stat, sizeof(stat) - 1);
        if (got > 0) {
                stat[got] = '\0';
                vtnr = slpam_vtnr_from_stat(stat);
        }
        /* A pidfd turns readable when its process exits. */
        if (peer >= 0) {
                struct pollfd gone = { .fd = peer, .events = POLLIN };

                if (poll(&gone, 1, 0) != 0)
                        vtnr = 0;
        }
out:
        if (fd >= 0)
                close(fd);
        if (peer >= 0)
                close(peer);
        return vtnr;
}
