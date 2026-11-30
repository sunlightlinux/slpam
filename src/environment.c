/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/stat.h>

#include <security/pam_ext.h>

#include <dbus/dbus.h>

#include "area.h"
#include "environment.h"
#include "pamutil.h"

/* A credential is a line of prompt, not a file to slurp. */
#define CREDENTIAL_MAX 65536

bool slpam_runtime_dir_ok(const char *path, uid_t uid)
{
        struct stat st;

        return path != NULL && *path == '/' && lstat(path, &st) == 0 &&
               S_ISDIR(st.st_mode) && st.st_uid == uid;
}

/*
 * DBUS_SESSION_BUS_ADDRESS, only when a user bus is in fact listening in
 * the runtime directory. Clients that do not look there by themselves
 * otherwise autolaunch a second bus. pam_elogind sets the same value.
 *
 * lstat and a socket, where pam_systemd has access(): the directory is the
 * user's, and a `bus` symlink in it would otherwise have root report, by
 * whether the variable appears, if any path of the user's choosing exists.
 */
static int put_user_bus(pam_handle_t *handle, const char *runtime)
{
        char *sock, *addr;
        struct stat st;
        int r = PAM_SUCCESS;

        if (asprintf(&sock, "%s/bus", runtime) < 0)
                return PAM_BUF_ERR;
        if (lstat(sock, &st) == 0 && S_ISSOCK(st.st_mode)) {
                /*
                 * Escaped as a D-Bus address value: an area name may hold
                 * ';', ',' or '=', which would otherwise end the path and
                 * start another address or key.
                 */
                char *escaped = dbus_address_escape_value(sock);

                if (escaped == NULL || asprintf(&addr, "unix:path=%s", escaped) < 0)
                        r = PAM_BUF_ERR;
                else {
                        r = slpam_put(handle, "DBUS_SESSION_BUS_ADDRESS", addr);
                        free(addr);
                }
                dbus_free(escaped);
        }
        free(sock);
        return r;
}

int slpam_import_shell_credentials(pam_handle_t *handle, const struct slpam_options *o)
{
        static const char *const names[][2] = {
                { "shell.prompt.prefix", "SHELL_PROMPT_PREFIX" },
                { "shell.prompt.suffix", "SHELL_PROMPT_SUFFIX" },
                { "shell.welcome", "SHELL_WELCOME" },
        };
        const char *dir = secure_getenv("CREDENTIALS_DIRECTORY");
        int dirfd, r = PAM_SUCCESS;

        if (dir == NULL || dir[0] != '/')
                return PAM_SUCCESS;
        dirfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0)
                return PAM_SUCCESS;
        for (size_t i = 0; r == PAM_SUCCESS && i < SLPAM_ELEMENTSOF(names); i++) {
                /*
                 * Non-blocking and a regular file only: a FIFO left in the
                 * directory would otherwise hold the login at open() for as
                 * long as nobody writes to it.
                 */
                int fd = openat(dirfd, names[i][0],
                                O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK);
                struct stat st;
                char *value;
                ssize_t n = 0, got;

                if (fd < 0)
                        continue;
                if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
                        close(fd);
                        if (o->debug)
                                pam_syslog(handle, LOG_DEBUG, "ignoring credential %s: not a file",
                                           names[i][0]);
                        continue;
                }
                value = malloc(CREDENTIAL_MAX + 1);
                if (value == NULL) {
                        close(fd);
                        r = PAM_BUF_ERR;
                        break;
                }
                while (n < CREDENTIAL_MAX && (got = read(fd, value + n, (size_t) (CREDENTIAL_MAX - n))) > 0)
                        n += got;
                close(fd);
                value[n] = '\0';
                /* An environment variable cannot carry a NUL; nor an empty one a prompt. */
                if (n == 0 || strlen(value) != (size_t) n) {
                        if (o->debug)
                                pam_syslog(handle, LOG_DEBUG, "ignoring credential %s", names[i][0]);
                } else
                        r = slpam_put(handle, names[i][1], value);
                free(value);
        }
        close(dirfd);
        return r;
}

int slpam_setup_environment(pam_handle_t *handle, int flags, const struct slpam_options *o,
                            const struct passwd *pw, const char *runtime, const char *area)
{
        const char *home = pw->pw_dir;
        char *area_home = NULL, *area_runtime = NULL;
        int r, e;

        if (slpam_empty(area))
                area = NULL;
        if (area != NULL) {
                e = slpam_area_home(home, area, pw->pw_uid, &area_home);
                if (e < 0) {
                        const char *why = e == -EPERM ? "is not owned by the user" : "is not accessible";

                        pam_syslog(handle, LOG_WARNING, "area '%s' under %s %s (%s), using the home directory",
                                   area, home, why, strerror(-e));
                        /*
                         * PAM_SILENT: the application asked for no messages.
                         * One message whatever the reason: root opened the
                         * path through the user's own symlinks, and "not
                         * owned" against "not accessible" would tell the
                         * user, one login at a time, whether a path they
                         * cannot read exists as a directory. pam_systemd
                         * tells them; the log above keeps the reason.
                         */
                        if (!(flags & PAM_SILENT))
                                pam_info(handle, "Area '%s' cannot be used, reverting to regular home "
                                         "directory.", area);
                        area = NULL;
                } else {
                        if (o->debug)
                                pam_syslog(handle, LOG_DEBUG, "area '%s' selected, HOME is %s", area, area_home);
                        home = area_home;
                }
        }

        r = slpam_put(handle, "XDG_AREA", area);
        if (r == PAM_SUCCESS && !slpam_empty(home))
                r = slpam_put(handle, "HOME", home);
        if (r != PAM_SUCCESS)
                goto out;

        if (runtime == NULL) {
                /* An area without a runtime directory must not inherit the main one. */
                if (area != NULL)
                        r = slpam_put(handle, "XDG_RUNTIME_DIR", NULL);
                goto out;
        }
        if (area != NULL) {
                e = slpam_area_runtime(runtime, area, pw->pw_uid, pw->pw_gid, &area_runtime);
                if (e < 0) {
                        pam_syslog(handle, LOG_ERR, "cannot create %s/Areas/%s: %s", runtime, area,
                                   strerror(-e));
                        r = PAM_SESSION_ERR;
                        goto out;
                }
                runtime = area_runtime;
        }
        r = slpam_put(handle, "XDG_RUNTIME_DIR", runtime);
        if (r == PAM_SUCCESS)
                r = put_user_bus(handle, runtime);
out:
        free(area_home);
        free(area_runtime);
        return r;
}
