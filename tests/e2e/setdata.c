/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM module for the end-to-end tests that does what a module earlier in
 * the stack does to give a session resource limits: pam_set_data() with
 * the names pam_systemd reads. Each argument is NAME=VALUE. Two names stand
 * for pam_umask and pam_limits: umask=OCTAL, and nofile=N, the soft limit.
 */

#define _GNU_SOURCE

#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <security/pam_modules.h>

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

PAM_EXTERN int pam_sm_close_session(pam_handle_t *handle, int flags, int argc, const char **argv)
{
        (void) handle;
        (void) flags;
        (void) argc;
        (void) argv;
        return PAM_SUCCESS;
}
