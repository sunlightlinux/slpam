/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Test only, linked into a copy of the module with -Wl,--wrap for every
 * __wrap_ function here (run.py, build_faulty): the calls that can fail for
 * want of memory or of a file descriptor, and that seldom do. The calls the
 * module makes are counted, and nobody else's: not libpam's, not libdbus's.
 * FAULT_AT=N fails the Nth, or with FAULT_ON=1 that one and all after it;
 * with FAULT_CALL=NAME only calls of that name count. The name of each call
 * that failed goes to the file FAULT_LOG names, which is how a test knows
 * that there was an Nth.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include <dbus/dbus.h>
#include <security/pam_modules.h>

static bool fails(const char *name)
{
        const char *at = getenv("FAULT_AT"), *call = getenv("FAULT_CALL"), *log = getenv("FAULT_LOG");
        static int calls;
        int fd;

        if (at == NULL || log == NULL || (call != NULL && strcmp(call, name) != 0))
                return false;
        calls++;
        if (calls < atoi(at) || (calls > atoi(at) && getenv("FAULT_ON") == NULL))
                return false;
        fd = openat(AT_FDCWD, log, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd >= 0) {
                dprintf(fd, "%s\n", name);
                close(fd);
        }
        errno = ENOMEM;
        return true;
}

#define WRAP(type, name, params, args, failure) \
        type __real_##name params; \
        type __wrap_##name params; \
        type __wrap_##name params \
        { \
                return fails(#name) ? (failure) : __real_##name args; \
        }

WRAP(void *, malloc, (size_t n), (n), NULL)
WRAP(void *, calloc, (size_t n, size_t size), (n, size), NULL)
WRAP(void *, realloc, (void *p, size_t n), (p, n), NULL)
WRAP(char *, strdup, (const char *s), (s), NULL)
WRAP(char *, strndup, (const char *s, size_t n), (s, n), NULL)
WRAP(FILE *, open_memstream, (char **p, size_t *n), (p, n), NULL)
WRAP(int, socket, (int domain, int type, int protocol), (domain, type, protocol), -1)
WRAP(int, fcntl, (int fd, int cmd, long arg), (fd, cmd, arg), -1)

/* The module creates no file this way, so there is no mode to pass on. */
int __real_open(const char *path, int flags, ...);
int __wrap_open(const char *path, int flags, ...);
int __wrap_open(const char *path, int flags, ...)
{
        return fails("open") ? -1 : __real_open(path, flags);
}

/* The pointer is undefined after a failure, and here not one to free. */
static int format_into(char **p, const char *format, va_list ap)
{
        if (fails("asprintf")) {
                *p = (char *) 1;
                return -1;
        }
        return vasprintf(p, format, ap);
}

int __wrap_asprintf(char **p, const char *format, ...);
int __wrap_asprintf(char **p, const char *format, ...)
{
        va_list ap;
        int r;

        va_start(ap, format);
        r = format_into(p, format, ap);
        va_end(ap);
        return r;
}

/* What asprintf() is with _FORTIFY_SOURCE. */
int __wrap___asprintf_chk(char **p, int flag, const char *format, ...);
int __wrap___asprintf_chk(char **p, int flag, const char *format, ...)
{
        va_list ap;
        int r;

        (void) flag;
        va_start(ap, format);
        r = format_into(p, format, ap);
        va_end(ap);
        return r;
}

/* NULL, with the error set. */
static void *no_memory(DBusError *err)
{
        dbus_set_error_const(err, DBUS_ERROR_NO_MEMORY, "a fault of faults.c");
        return NULL;
}

WRAP(char *, dbus_address_escape_value, (const char *s), (s), NULL)
WRAP(dbus_bool_t, dbus_bus_set_unique_name, (DBusConnection *c, const char *s), (c, s), FALSE)
WRAP(DBusConnection *, dbus_connection_open_private, (const char *a, DBusError *e), (a, e), no_memory(e))
/* Before it is sent: a call that went out may have been acted on. */
WRAP(DBusMessage *, dbus_connection_send_with_reply_and_block,
     (DBusConnection *c, DBusMessage *m, int t, DBusError *e), (c, m, t, e), no_memory(e))
WRAP(dbus_bool_t, dbus_connection_send_with_reply,
     (DBusConnection *c, DBusMessage *m, DBusPendingCall **p, int t), (c, m, p, t), FALSE)
WRAP(DBusMessage *, dbus_message_new_method_call,
     (const char *d, const char *p, const char *i, const char *m), (d, p, i, m), NULL)
WRAP(dbus_bool_t, dbus_message_iter_append_basic, (DBusMessageIter *i, int t, const void *v), (i, t, v), FALSE)
WRAP(dbus_bool_t, dbus_message_iter_open_container,
     (DBusMessageIter *i, int t, const char *s, DBusMessageIter *sub), (i, t, s, sub), FALSE)

/* libdbus is done with the inner iterator whether or not it had the memory. */
dbus_bool_t __real_dbus_message_iter_close_container(DBusMessageIter *i, DBusMessageIter *sub);
dbus_bool_t __wrap_dbus_message_iter_close_container(DBusMessageIter *i, DBusMessageIter *sub);
dbus_bool_t __wrap_dbus_message_iter_close_container(DBusMessageIter *i, DBusMessageIter *sub)
{
        bool failed = fails("dbus_message_iter_close_container");

        return __real_dbus_message_iter_close_container(i, sub) && !failed;
}

dbus_bool_t __wrap_dbus_message_append_args(DBusMessage *m, int type, ...);
dbus_bool_t __wrap_dbus_message_append_args(DBusMessage *m, int type, ...)
{
        dbus_bool_t r;
        va_list ap;

        if (fails("dbus_message_append_args"))
                return FALSE;
        va_start(ap, type);
        r = dbus_message_append_args_valist(m, type, ap);
        va_end(ap);
        return r;
}

/* It duplicates the file descriptors, and fails when there are no more to be had. */
dbus_bool_t __wrap_dbus_message_get_args(DBusMessage *m, DBusError *e, int type, ...);
dbus_bool_t __wrap_dbus_message_get_args(DBusMessage *m, DBusError *e, int type, ...)
{
        dbus_bool_t r;
        va_list ap;

        if (fails("dbus_message_get_args")) {
                no_memory(e);
                return FALSE;
        }
        va_start(ap, type);
        r = dbus_message_get_args_valist(m, e, type, ap);
        va_end(ap);
        return r;
}

WRAP(int, pam_putenv, (pam_handle_t *h, const char *s), (h, s), PAM_BUF_ERR)

/* Clearing an entry that is there takes no memory. */
int __real_pam_set_data(pam_handle_t *h, const char *name, void *data, void (*cleanup)(pam_handle_t *, void *, int));
int __wrap_pam_set_data(pam_handle_t *h, const char *name, void *data, void (*cleanup)(pam_handle_t *, void *, int));
int __wrap_pam_set_data(pam_handle_t *h, const char *name, void *data, void (*cleanup)(pam_handle_t *, void *, int))
{
        return data != NULL && fails("pam_set_data") ? PAM_BUF_ERR : __real_pam_set_data(h, name, data, cleanup);
}
