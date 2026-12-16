/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_ext.h>

#include <dbus/dbus.h>

#include "pamutil.h"

const char *slpam_env(pam_handle_t *handle, bool debug, const char *key, const char *fallback)
{
        const char *v = pam_getenv(handle, key);

        if (!slpam_empty(v)) {
                if (debug)
                        pam_syslog(handle, LOG_DEBUG, "%s='%s' from the PAM environment", key, v);
                return v;
        }
        v = secure_getenv(key);
        if (!slpam_empty(v)) {
                if (debug)
                        pam_syslog(handle, LOG_DEBUG, "%s='%s' from the process environment", key, v);
                return v;
        }
        if (debug && fallback != NULL)
                pam_syslog(handle, LOG_DEBUG, "%s unset, '%s' from the module's arguments", key, fallback);
        return fallback;
}

const char *slpam_item(pam_handle_t *handle, int type)
{
        const void *v = NULL;

        if (pam_get_item(handle, type, &v) != PAM_SUCCESS)
                return NULL;
        return v;
}

const char *slpam_utf8(pam_handle_t *handle, const char *what, const char *s)
{
        if (s == NULL)
                return s;
        if (!dbus_validate_utf8(s, NULL)) {
                pam_syslog(handle, LOG_WARNING, "%s is not valid UTF-8, ignoring it", what);
                return NULL;
        }
        for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; p++)
                if (*p < ' ' || *p == 0x7f) {
                        pam_syslog(handle, LOG_WARNING, "%s has a control character in it, ignoring it",
                                   what);
                        return NULL;
                }
        return s;
}

int slpam_put(pam_handle_t *handle, const char *key, const char *value)
{
        char *kv;
        int r;

        if (slpam_empty(value)) {
                /* pam_putenv logs when asked to remove what is not there. */
                if (pam_getenv(handle, key) == NULL)
                        return PAM_SUCCESS;
                r = pam_putenv(handle, key);
                return r == PAM_BAD_ITEM ? PAM_SUCCESS : r;
        }
        if (asprintf(&kv, "%s=%s", key, value) < 0)
                return PAM_BUF_ERR;
        r = pam_putenv(handle, kv);
        free(kv);
        if (r != PAM_SUCCESS)
                pam_syslog(handle, LOG_ERR, "cannot set %s: %s", key, pam_strerror(handle, r));
        return r;
}

void slpam_cleanup_free(pam_handle_t *handle, void *data, int status)
{
        (void) handle;
        (void) status;
        free(data);
}

void slpam_cleanup_close(pam_handle_t *handle, void *data, int status)
{
        (void) handle;
        /*
         * PAM_DATA_SILENT: free memory, and leave alone what another
         * process may still be using. login and su pass it in the child
         * that is about to exec the shell; the fd is close-on-exec there,
         * and the lock is the parent's to drop. Nothing known closes its
         * fds before that call, but for one that did, the number stored
         * here could be another file's by now. sudo passes it in the
         * process that stays, after pam_close_session(), which has
         * dropped these fds itself. systemd's pam_cleanup_close() too.
         */
        if (status & PAM_DATA_SILENT)
                return;
        if (SLPAM_PTR_TO_FD(data) >= 0)
                close(SLPAM_PTR_TO_FD(data));
}

int slpam_keep_fd(pam_handle_t *handle, const char *name, int fd)
{
        int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        int r;

        if (copy < 0)
                return PAM_SYSTEM_ERR;
        r = pam_set_data(handle, name, SLPAM_FD_TO_PTR(copy), slpam_cleanup_close);
        if (r != PAM_SUCCESS)
                close(copy);
        return r;
}
