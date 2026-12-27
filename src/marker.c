/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>

#include <security/pam_ext.h>
#include <security/pam_modutil.h>

#include "marker.h"
#include "osc.h"
#include "pamutil.h"

/* pidfs, where a pidfd's inode number identifies its process. */
#define PIDFS_MAGIC 0x50494446

static char *read_line(const char *path, char *buf, size_t size)
{
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
        ssize_t n;

        if (fd < 0)
                return NULL;
        n = read(fd, buf, size - 1);
        close(fd);
        if (n <= 0)
                return NULL;
        buf[n] = '\0';
        buf[strcspn(buf, "\n")] = '\0';
        return buf;
}

static int write_all(int fd, const char *s)
{
        size_t left = strlen(s);

        while (left > 0) {
                ssize_t n = write(fd, s, left);

                if (n < 0 && errno == EINTR)
                        continue;
                if (n <= 0)
                        return -1;
                s += n;
                left -= (size_t) n;
        }
        return 0;
}

void slpam_marker_open(pam_handle_t *handle, const struct slpam_options *o,
                       const struct passwd *pw, const char *session_id)
{
        struct slpam_osc_identity who = { .pid = (long) getpid(), .target_user = pw->pw_name,
                                          .session_id = session_id };
        char host[256], machine[64], boot[64], link[64];
        const struct passwd *self;
        const void *pinned = NULL;
        const char *term;
        uint8_t *id;
        char *seq;
        int pidfd, tty;

        /*
         * A second line of the module, with no session opened by the first
         * (su inside a session): the start is out already, and there is one
         * end for it.
         */
        if (pam_get_data(handle, SLPAM_DATA_OSC_FD, &pinned) == PAM_SUCCESS && SLPAM_PTR_TO_FD(pinned) >= 0)
                return;

        term = pam_getenv(handle, "TERM");
        if (term == NULL)
                term = getenv("TERM");
        if (term != NULL && strcmp(term, "dumb") == 0)
                return;
        if (!isatty(STDOUT_FILENO))
                return;

        id = malloc(16);
        if (id == NULL)
                return;
        if (getrandom(id, 16, 0) != 16) {
                free(id);
                return;
        }

        self = pam_modutil_getpwuid(handle, getuid());
        if (self != NULL)
                who.user = self->pw_name;
        if (gethostname(host, sizeof(host)) == 0) {
                host[sizeof(host) - 1] = '\0';
                who.hostname = host;
        }
        who.machine_id = read_line("/etc/machine-id", machine, sizeof(machine));
        who.boot_id = read_line("/proc/sys/kernel/random/boot_id", boot, sizeof(boot));
        who.comm = program_invocation_short_name;
        /* A pidfd's inode identifies the process only where pidfds live on pidfs. */
        pidfd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        if (pidfd >= 0) {
                struct statfs sfs;
                struct stat st;

                if (fstatfs(pidfd, &sfs) == 0 && sfs.f_type == PIDFS_MAGIC && fstat(pidfd, &st) == 0) {
                        who.has_pidfd_id = true;
                        who.pidfd_id = st.st_ino;
                }
                close(pidfd);
        }

        seq = slpam_osc_open(id, &who);
        if (seq == NULL) {
                free(id);
                return;
        }
        snprintf(link, sizeof(link), "/proc/self/fd/%d", STDOUT_FILENO);
        tty = open(link, O_PATH | O_CLOEXEC);
        if (write_all(STDOUT_FILENO, seq) < 0) {
                pam_syslog(handle, LOG_WARNING, "cannot write the session-start sequence: %s", strerror(errno));
                free(seq);
                free(id);
                if (tty >= 0)
                        close(tty);
                return;
        }
        free(seq);

        /* Without both the id and the terminal there is no end to write later. */
        if (pam_set_data(handle, SLPAM_DATA_OSC_ID, id, slpam_cleanup_free) != PAM_SUCCESS)
                free(id);
        else if (tty < 0 || slpam_keep_fd(handle, SLPAM_DATA_OSC_FD, tty) != PAM_SUCCESS) {
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "cannot pin the terminal, no session-end sequence");
        }
        if (tty >= 0)
                close(tty);
}

void slpam_marker_close(pam_handle_t *handle, const struct slpam_options *o)
{
        const void *p = NULL;
        const uint8_t *id;
        char link[64];
        char *seq;
        int fd;

        if (pam_get_data(handle, SLPAM_DATA_OSC_FD, &p) != PAM_SUCCESS || SLPAM_PTR_TO_FD(p) < 0)
                return;
        snprintf(link, sizeof(link), "/proc/self/fd/%d", SLPAM_PTR_TO_FD(p));
        p = NULL;
        if (pam_get_data(handle, SLPAM_DATA_OSC_ID, &p) != PAM_SUCCESS || p == NULL)
                return;
        id = p;

        /* Non-blocking: a terminal that has gone away must not hang a logout. */
        fd = open(link, O_WRONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        if (fd < 0) {
                if (o->debug)
                        pam_syslog(handle, LOG_DEBUG, "cannot reopen the terminal: %s", strerror(errno));
        } else if (isatty(fd)) {
                seq = slpam_osc_close(id);
                if (seq != NULL) {
                        if (write_all(fd, seq) < 0 && o->debug)
                                pam_syslog(handle, LOG_DEBUG, "cannot write the session-end sequence: %s",
                                           strerror(errno));
                        free(seq);
                }
        }
        if (fd >= 0)
                close(fd);
        /* One end per start: a second close (or a second module line) writes nothing. Closes the pinned fd. */
        (void) pam_set_data(handle, SLPAM_DATA_OSC_FD, NULL, NULL);
        (void) pam_set_data(handle, SLPAM_DATA_OSC_ID, NULL, NULL);
}
