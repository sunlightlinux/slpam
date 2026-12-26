/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <sys/socket.h>

#include "unixsock.h"

/* Linux 6.16; older libc headers do not have it. */
#ifndef SO_PASSRIGHTS
#if defined(__hppa__)
#define SO_PASSRIGHTS 0x4051
#elif defined(__sparc__)
#define SO_PASSRIGHTS 0x005c
#else
#define SO_PASSRIGHTS 83
#endif
#endif

int slpam_unix_socket(int flags)
{
        const int off = 0;
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | flags, 0);

        /*
         * An older kernel answers ENOPROTOOPT. Any other failure is ignored
         * as well: no descriptor gets past recv() either way, and a login
         * is not to be refused for want of a second guard.
         */
        if (fd >= 0)
                (void) setsockopt(fd, SOL_SOCKET, SO_PASSRIGHTS, &off, sizeof(off));
        return fd;
}
