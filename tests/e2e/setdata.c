/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM module for the end-to-end tests that does what a module earlier in
 * the stack does to give a session resource limits: pam_set_data() with
 * the names pam_systemd reads. Each argument is NAME=VALUE. Three names stand
 * for pam_umask, pam_limits and pam_cap: umask=OCTAL, nofile=N, the soft
 * limit, and ambient=N, a capability to make inheritable and ambient. Two
 * more make the process one the kernel refuses things: unpermit=N takes a
 * capability out of its permitted, effective and inheritable sets, and
 * securebits=N sets those (64 is SECBIT_NO_CAP_AMBIENT_RAISE).
 * flaw=KIND is a fault of this module's own, which a run that watches the
 * memory of the login process has to find (run.py, MemoryCheck).
 */

#define _GNU_SOURCE

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <security/pam_modules.h>

/* <linux/capability.h>'s v3 ABI, as in src/caps.c. */
static int change_cap(unsigned long c, int ambient)
{
        struct { uint32_t version; int pid; } h = { 0x20080522, 0 };
        struct { uint32_t effective, permitted, inheritable; } d[2];
        uint32_t bit = UINT32_C(1) << c % 32;

        if (c > 63 || syscall(SYS_capget, &h, d) < 0)
                return -1;
        if (ambient) {
                d[c / 32].inheritable |= bit;
        } else {
                d[c / 32].effective &= ~bit;
                d[c / 32].permitted &= ~bit;
                d[c / 32].inheritable &= ~bit;
        }
        if (syscall(SYS_capset, &h, d) < 0)
                return -1;
        return !ambient ? 0 : prctl(47 /* PR_CAP_AMBIENT */, 2 /* RAISE */, c, 0, 0);
}

/* volatile, so that the compiler neither sees the fault nor drops it. */
static int flaw(const char *kind)
{
        volatile int sink = 0;

        if (strcmp(kind, "freed") == 0) {
                char *volatile p = calloc(1, 24);

                if (p == NULL)
                        return -1;
                free(p);
                sink = p[3];
        } else if (strcmp(kind, "leak") == 0) {
                char *volatile p = malloc(24);

                if (p == NULL)
                        return -1;
                p = NULL;
        } else if (strcmp(kind, "undefined") == 0) {
                volatile int n = INT_MAX;

                sink = n + 1;
        } else if (strcmp(kind, "fd") == 0) {
                return dup(STDIN_FILENO) < 0 ? -1 : 0;
        } else {
                return -1;
        }
        return sink == 0 ? 0 : 1;
}

static void cleanup(pam_handle_t *handle, void *data, int status)
{
        (void) handle;
        (void) status;
        free(data);
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *handle, int flags, int argc, const char **argv)
{
        (void) flags;
        for (int i = 0; i < argc; i++) {
                const char *eq = strchr(argv[i], '=');
                char *name, *value;

                if (eq == NULL)
                        return PAM_SESSION_ERR;
                if (strncmp(argv[i], "umask=", 6) == 0) {
                        umask((mode_t) strtoul(eq + 1, NULL, 8));
                        continue;
                }
                if (strncmp(argv[i], "nofile=", 7) == 0) {
                        struct rlimit rl;

                        if (getrlimit(RLIMIT_NOFILE, &rl) < 0)
                                return PAM_SESSION_ERR;
                        rl.rlim_cur = strtoul(eq + 1, NULL, 10);
                        if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
                                return PAM_SESSION_ERR;
                        continue;
                }
                if (strncmp(argv[i], "ambient=", 8) == 0) {
                        if (change_cap(strtoul(eq + 1, NULL, 10), 1) < 0)
                                return PAM_SESSION_ERR;
                        continue;
                }
                if (strncmp(argv[i], "unpermit=", 9) == 0) {
                        if (change_cap(strtoul(eq + 1, NULL, 10), 0) < 0)
                                return PAM_SESSION_ERR;
                        continue;
                }
                if (strncmp(argv[i], "securebits=", 11) == 0) {
                        if (prctl(28 /* PR_SET_SECUREBITS */, strtoul(eq + 1, NULL, 10), 0, 0, 0) < 0)
                                return PAM_SESSION_ERR;
                        continue;
                }
                if (strncmp(argv[i], "flaw=", 5) == 0) {
                        if (flaw(eq + 1) < 0)
                                return PAM_SESSION_ERR;
                        continue;
                }
                name = strndup(argv[i], (size_t) (eq - argv[i]));
                value = strdup(eq + 1);
                if (name == NULL || value == NULL ||
                    pam_set_data(handle, name, value, cleanup) != PAM_SUCCESS) {
                        free(name);
                        free(value);
                        return PAM_SESSION_ERR;
                }
                /* libpam copies the name. */
                free(name);
        }
        return PAM_SUCCESS;
}

/* onclose=PATH: a file opened here, and left open. */
PAM_EXTERN int pam_sm_close_session(pam_handle_t *handle, int flags, int argc, const char **argv)
{
        (void) handle;
        (void) flags;
        for (int i = 0; i < argc; i++)
                if (strncmp(argv[i], "onclose=", 8) == 0 && open(argv[i] + 8, O_RDONLY) < 0)
                        return PAM_SESSION_ERR;
        return PAM_SUCCESS;
}
