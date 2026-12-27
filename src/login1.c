/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/syscall.h>

#include <security/pam_ext.h>

#include "context.h"
#include "login1.h"
#include "pamutil.h"
#include "unixsock.h"
#include "varlinkmsg.h"

/*
 * Where the system bus is. Fixed when the module is built, from what
 * dbus itself was built with, and never read from the environment: see
 * slpam_bus_open().
 */
#ifndef SLPAM_SYSTEM_BUS_ADDRESS
#define SLPAM_SYSTEM_BUS_ADDRESS "unix:path=/run/dbus/system_bus_socket"
#endif

static long long now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* An error from the bus, unless quiet: the caller is only looking whether it is there. */
static void __attribute__((format(printf, 3, 4))) bus_error(pam_handle_t *handle, bool quiet,
                                                            const char *format, ...)
{
        va_list ap;

        if (quiet)
                return;
        va_start(ap, format);
        pam_vsyslog(handle, LOG_ERR, format, ap);
        va_end(ap);
}

/*
 * Authentication and Hello, until deadline, by hand. timeout_ms is what
 * the deadline was made from, for the log.
 *
 * dbus_bus_register() would do both, but libdbus arms the timeout of a
 * call only once the message has gone out, and nothing goes out before
 * the SASL handshake is done: against a bus that accepted the connection
 * and then stopped answering — a dbus-daemon that is stopped, wedged or
 * swapped out — it polls with no timeout at all. Every login on the
 * machine would then wait for ever, `optional` or not, the root console
 * included. So the handshake is driven here, one bounded
 * dbus_connection_read_write() at a time, and Hello is an ordinary call
 * with what is left of the deadline.
 *
 * *no_memory is set when that is why it failed.
 */
static bool bus_register(pam_handle_t *handle, DBusConnection *conn, long long deadline, int timeout_ms,
                         bool quiet, bool *no_memory)
{
        DBusMessage *m, *reply;
        DBusError err;
        const char *name;
        long long left;

        while (!dbus_connection_get_is_authenticated(conn)) {
                left = deadline - now_ms();
                if (!dbus_connection_get_is_connected(conn)) {
                        bus_error(handle, quiet, "the system bus closed the connection before "
                                                 "authenticating it");
                        return false;
                }
                if (left <= 0) {
                        bus_error(handle, quiet, "the system bus did not complete authentication "
                                                 "within %d ms", timeout_ms);
                        return false;
                }
                (void) dbus_connection_read_write(conn, (int) left);
        }

        left = deadline - now_ms();
        if (left <= 0)
                left = 1;
        m = dbus_message_new_method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "Hello");
        if (m == NULL) {
                *no_memory = true;
                bus_error(handle, quiet, "out of memory registering on the system bus");
                return false;
        }
        dbus_error_init(&err);
        reply = dbus_connection_send_with_reply_and_block(conn, m, (int) left, &err);
        dbus_message_unref(m);
        if (reply == NULL || !dbus_message_get_args(reply, &err, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID)) {
                *no_memory = !dbus_error_is_set(&err) || dbus_error_has_name(&err, DBUS_ERROR_NO_MEMORY);
                bus_error(handle, quiet, "cannot register on the system bus: %s",
                          dbus_error_is_set(&err) ? err.message : "out of memory");
                dbus_error_free(&err);
                if (reply != NULL)
                        dbus_message_unref(reply);
                return false;
        }
        /* libdbus copies it; the connection now knows who it is, as after dbus_bus_register(). */
        if (!dbus_bus_set_unique_name(conn, name)) {
                *no_memory = true;
                bus_error(handle, quiet, "out of memory registering on the system bus");
                dbus_message_unref(reply);
                return false;
        }
        dbus_message_unref(reply);
        return true;
}

/*
 * The address is a constant, not dbus_bus_get_private(DBUS_BUS_SYSTEM).
 * That call takes the address from DBUS_SYSTEM_BUS_ADDRESS, and an address
 * may be "unixexec:path=...", which is a program to run. libdbus ignores
 * the variable in a setuid process, but it decides what that is by
 * comparing the real, effective and saved ids — not by how the process
 * was started. A program that is setuid, has made all three root, and
 * still carries its caller's environment when it opens the session would
 * run the caller's program as root. sd-bus reads the variable with
 * secure_getenv(); this module does not read it at all.
 */
/*
 * Whether the bus answers on fd, a connection of the probe's own: false
 * when it has said nothing by deadline. "AUTH" with no mechanism asks a
 * server which ones it has, before any authentication, and every one must
 * answer. A connection that failed is an answer too: libdbus's will say
 * how.
 */
static bool bus_answers(int fd, long long deadline)
{
        /* The NUL is the byte every client starts with. */
        static const char hello[] = "\0AUTH\r\n";
        char reply[64];

        /* Seven bytes into an empty socket buffer: whole, or not at all. */
        if (send(fd, hello, sizeof(hello) - 1, MSG_NOSIGNAL) < 0)
                return true;
        for (;;) {
                struct pollfd p = { .fd = fd, .events = POLLIN };
                long long left = deadline - now_ms();

                if (recv(fd, reply, sizeof(reply), 0) >= 0 || (errno != EAGAIN && errno != EINTR))
                        return true;
                if (left <= 0)
                        return false;
                (void) poll(&p, 1, (int) left);
        }
}

/*
 * Whether the bus takes connections, by deadline. libdbus connects with a
 * blocking connect() and bounds nothing until after it: when dbus-daemon
 * has stopped accepting and its listen queue is full, that connect() waits
 * for ever, before the ten-second handshake bound (bus_register) can
 * start, and every login waits with it. A non-blocking connect() to a unix
 * socket with a full queue fails at once with EAGAIN instead.
 *
 * That it succeeds is not enough. A place in the queue is taken until the
 * connection is accepted, closed or not, so the probe may have had the
 * last one, and libdbus's connect() would be the one to wait. So the probe
 * waits for an answer: then it has been accepted, and by a bus that is
 * running. libdbus cannot be handed this socket, so the probe is closed
 * and libdbus connects on its own; a bus that stops between the two, with
 * its queue filled by others, is what remains.
 *
 * false, logged, when the queue is full or no answer came; anything else
 * is left for libdbus to report.
 */
static bool bus_accepting(pam_handle_t *handle, long long deadline, int timeout_ms, bool quiet)
{
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        bool abstract = false, ok = true;
        socklen_t len;
        int fd, r;

        if (!slpam_bus_unix_socket(SLPAM_SYSTEM_BUS_ADDRESS, sa.sun_path + 1, sizeof(sa.sun_path) - 1,
                                   &abstract))
                return true;
        if (!abstract)
                memmove(sa.sun_path, sa.sun_path + 1, sizeof(sa.sun_path) - 1);
        len = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + (abstract ? 1 : 0) +
                           strlen(sa.sun_path + (abstract ? 1 : 0)) + (abstract ? 0 : 1));
        fd = slpam_unix_socket(SOCK_NONBLOCK);
        if (fd < 0)
                return true;
        do
                r = connect(fd, (struct sockaddr *) &sa, len);
        while (r < 0 && errno == EINTR);
        if (r < 0 && errno == EAGAIN) {
                bus_error(handle, quiet, "the system bus is not accepting connections (its listen "
                                         "queue is full); not waiting for it");
                ok = false;
        } else if (r == 0 && !bus_answers(fd, deadline)) {
                bus_error(handle, quiet, "the system bus did not complete authentication within %d ms",
                          timeout_ms);
                ok = false;
        }
        close(fd);
        return ok;
}

static DBusConnection *bus_connect(pam_handle_t *handle, long long deadline, int timeout_ms, bool quiet,
                                   bool *no_memory)
{
        DBusError err;
        DBusConnection *conn;

        if (!bus_accepting(handle, deadline, timeout_ms, quiet))
                return NULL;
        dbus_error_init(&err);
        conn = dbus_connection_open_private(SLPAM_SYSTEM_BUS_ADDRESS, &err);
        if (conn == NULL) {
                *no_memory = dbus_error_has_name(&err, DBUS_ERROR_NO_MEMORY);
                bus_error(handle, quiet, "cannot connect to the system bus: %s", err.message);
                dbus_error_free(&err);
                return NULL;
        }
        /* libdbus's default is to _exit() the process on disconnect. */
        dbus_connection_set_exit_on_disconnect(conn, FALSE);
        if (!bus_register(handle, conn, deadline, timeout_ms, quiet, no_memory)) {
                dbus_connection_close(conn);
                dbus_connection_unref(conn);
                return NULL;
        }
        return conn;
}

DBusConnection *slpam_bus_open(pam_handle_t *handle, int timeout_ms, bool quiet)
{
        const long long deadline = now_ms() + timeout_ms;
        bool no_memory = false;
        DBusConnection *conn = bus_connect(handle, deadline, timeout_ms, quiet, &no_memory);

        /* By the same deadline: a session a logout does not release lasts as long as the process. */
        if (conn == NULL && no_memory)
                conn = bus_connect(handle, deadline, timeout_ms, quiet, &no_memory);
        return conn;
}

void slpam_bus_close(DBusConnection *conn)
{
        dbus_connection_close(conn);
        dbus_connection_unref(conn);
}

pid_t slpam_login1_pid(DBusConnection *conn, int timeout_ms)
{
        const char *name = SLPAM_LOGIN1_DEST;
        DBusMessage *m, *reply = NULL;
        dbus_uint32_t pid = 0;

        m = dbus_message_new_method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS,
                                         "GetConnectionUnixProcessID");
        if (m != NULL && dbus_message_append_args(m, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID))
                reply = dbus_connection_send_with_reply_and_block(conn, m, timeout_ms, NULL);
        if (m != NULL)
                dbus_message_unref(m);
        if (reply != NULL) {
                if (!dbus_message_get_args(reply, NULL, DBUS_TYPE_UINT32, &pid, DBUS_TYPE_INVALID))
                        pid = 0;
                dbus_message_unref(reply);
        }
        return (pid_t) pid;
}

void slpam_session_clear(struct slpam_session *s)
{
        free(s->id);
        free(s->path);
        free(s->runtime);
        free(s->seat);
        if (s->fifo_fd >= 0)
                close(s->fifo_fd);
        memset(s, 0, sizeof(*s));
        s->fifo_fd = -1;
}

/* One (sv) entry of the properties array. */
static bool append_property(DBusMessageIter *array, const struct slpam_property *p)
{
        DBusMessageIter entry, variant;
        dbus_uint64_t t = p->value;
        dbus_uint32_t u = (dbus_uint32_t) p->value;
        const char sig[2] = { p->type, '\0' };

        if (!dbus_message_iter_open_container(array, DBUS_TYPE_STRUCT, NULL, &entry))
                return false;
        if (!dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &p->name) ||
            !dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, sig, &variant)) {
                dbus_message_iter_abandon_container(array, &entry);
                return false;
        }
        if (!(p->type == 'u' ? dbus_message_iter_append_basic(&variant, DBUS_TYPE_UINT32, &u)
                             : dbus_message_iter_append_basic(&variant, DBUS_TYPE_UINT64, &t)) ||
            !dbus_message_iter_close_container(&entry, &variant)) {
                /* A failed close has already invalidated the sub-iterator. */
                dbus_message_iter_abandon_container_if_open(&entry, &variant);
                dbus_message_iter_abandon_container_if_open(array, &entry);
                return false;
        }
        return dbus_message_iter_close_container(array, &entry);
}

static bool append_create_args(DBusMessage *m, const struct slpam_context *c, uid_t uid,
                               bool with_pidfd, int pidfd,
                               const struct slpam_property *properties, size_t n_properties)
{
        DBusMessageIter it, props;
        dbus_uint32_t u32 = uid, vt = c->vtnr, pid = (dbus_uint32_t) getpid();
        dbus_bool_t remote = c->remote;
        dbus_uint64_t flags = 0;
        const char *strs1[] = { slpam_nz(c->service), slpam_nz(c->type), slpam_nz(c->session_class),
                                slpam_nz(c->desktop), slpam_nz(c->seat) };
        const char *strs2[] = { slpam_nz(c->tty), slpam_nz(c->display) };
        const char *strs3[] = { slpam_nz(c->remote_user), slpam_nz(c->remote_host) };

        dbus_message_iter_init_append(m, &it);
        if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &u32))
                return false;
        if (with_pidfd ? !dbus_message_iter_append_basic(&it, DBUS_TYPE_UNIX_FD, &pidfd)
                       : !dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &pid))
                return false;
        for (size_t i = 0; i < SLPAM_ELEMENTSOF(strs1); i++)
                if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &strs1[i]))
                        return false;
        if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &vt))
                return false;
        for (size_t i = 0; i < SLPAM_ELEMENTSOF(strs2); i++)
                if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &strs2[i]))
                        return false;
        if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_BOOLEAN, &remote))
                return false;
        for (size_t i = 0; i < SLPAM_ELEMENTSOF(strs3); i++)
                if (!dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &strs3[i]))
                        return false;
        if (with_pidfd && !dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT64, &flags))
                return false;
        if (!dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(sv)", &props))
                return false;
        for (size_t i = 0; i < n_properties; i++)
                if (!append_property(&props, &properties[i])) {
                        dbus_message_iter_abandon_container(&it, &props);
                        return false;
                }
        return dbus_message_iter_close_container(&it, &props);
}

/* An answer that no change of arguments can turn into a session. */
static bool refusal_is_final(const DBusError *err)
{
        static const char *const final[] = {
                SLPAM_LOGIN1_SESSION_BUSY, DBUS_ERROR_ACCESS_DENIED, DBUS_ERROR_NO_REPLY,
                DBUS_ERROR_TIMEOUT, DBUS_ERROR_DISCONNECTED, DBUS_ERROR_SERVICE_UNKNOWN,
                DBUS_ERROR_NAME_HAS_NO_OWNER, DBUS_ERROR_NO_MEMORY,
        };

        for (size_t i = 0; i < SLPAM_ELEMENTSOF(final); i++)
                if (dbus_error_has_name(err, final[i]))
                        return true;
        return false;
}

/*
 * dbus_connection_send_with_reply_and_block(), but for two things. *sent
 * tells a failure of this side, with nothing sent, from an answer of the
 * daemon's, which may have the same name.
 *
 * And with fd_in_reply it does not send a call whose answer could not be
 * received: libdbus closes the connection when a message comes with a
 * descriptor and the process can have no more, and the id of the session
 * just made goes with it. So one is held from before the call until there
 * is something to read, and given up only then. What remains is another
 * thread that takes the last one between that close() and the recvmsg()
 * after it.
 */
static DBusMessage *call_login1(DBusConnection *conn, DBusMessage *m, bool fd_in_reply, bool *sent,
                                DBusError *err)
{
        const long long deadline = now_ms() + SLPAM_CALL_TIMEOUT_MS;
        DBusPendingCall *pending = NULL;
        DBusMessage *reply = NULL;
        int sock = -1, spare = -1;
        bool late = false;

        *sent = false;
        if (!dbus_connection_get_unix_fd(conn, &sock)) {
                dbus_set_error_const(err, DBUS_ERROR_DISCONNECTED, "the bus closed the connection");
                return NULL;
        }
        if (fd_in_reply) {
                spare = fcntl(sock, F_DUPFD_CLOEXEC, 3);
                if (spare < 0) {
                        dbus_set_error(err, DBUS_ERROR_LIMITS_EXCEEDED, "no file descriptor for the reply: %s",
                                       strerror(errno));
                        return NULL;
                }
        }
        if (!dbus_connection_send_with_reply(conn, m, &pending, SLPAM_CALL_TIMEOUT_MS))
                dbus_set_error_const(err, DBUS_ERROR_NO_MEMORY, "out of memory");
        else if (pending == NULL)
                dbus_set_error_const(err, DBUS_ERROR_DISCONNECTED, "the bus closed the connection");
        else
                *sent = true;

        while (*sent && !dbus_pending_call_get_completed(pending)) {
                struct pollfd p = { .fd = sock, .events = POLLIN };
                DBusDispatchStatus status = dbus_connection_get_dispatch_status(conn);
                long long left;

                /* Only this completes the call, so the time is looked at after it. */
                if (status == DBUS_DISPATCH_DATA_REMAINS) {
                        status = dbus_connection_dispatch(conn);
                        if (status != DBUS_DISPATCH_NEED_MEMORY)
                                continue;
                }
                if (late || !dbus_connection_get_is_connected(conn))
                        break;
                /*
                 * A process that was stopped can find the time gone and the
                 * reply here, with the id of a session: one last look, that
                 * does not wait. Nothing else adds to what is dispatched
                 * above, so that comes to an end.
                 */
                left = deadline - now_ms();
                if (left <= 0) {
                        late = true;
                        left = 0;
                }
                /* It is here, and there was no memory to take it in. */
                if (status == DBUS_DISPATCH_NEED_MEMORY && left > 10)
                        left = 10;
                if (dbus_connection_has_messages_to_send(conn))
                        p.events |= POLLOUT;
                /* What came last was not the reply. */
                if (fd_in_reply && spare < 0)
                        spare = fcntl(sock, F_DUPFD_CLOEXEC, 3);
                if (poll(&p, 1, (int) left) <= 0)
                        continue;
                if (spare >= 0)
                        close(spare);
                spare = -1;
                (void) dbus_connection_read_write(conn, 0);
        }
        if (spare >= 0)
                close(spare);
        if (pending != NULL) {
                /* Asked of a call that is not completed, libdbus ends the process. */
                if (dbus_pending_call_get_completed(pending))
                        reply = dbus_pending_call_steal_reply(pending);
                if (reply == NULL) {
                        dbus_pending_call_cancel(pending);
                        if (dbus_connection_get_is_connected(conn))
                                dbus_set_error(err, DBUS_ERROR_NO_REPLY, "no reply within %d ms",
                                               SLPAM_CALL_TIMEOUT_MS);
                        else
                                dbus_set_error_const(err, DBUS_ERROR_DISCONNECTED,
                                                     "the bus closed the connection before a reply came");
                } else if (dbus_set_error_from_message(err, reply)) {
                        dbus_message_unref(reply);
                        reply = NULL;
                }
                dbus_pending_call_unref(pending);
        }
        return reply;
}

static DBusMessage *call_create(pam_handle_t *handle, DBusConnection *conn,
                                struct slpam_context *c, uid_t uid,
                                const struct slpam_property *props, size_t n_props, bool *busy)
{
        int pidfd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        bool with_pidfd = pidfd >= 0 && dbus_connection_can_send_type(conn, DBUS_TYPE_UNIX_FD);
        DBusMessage *reply = NULL;

        /*
         * At most: the pidfd call, the pid call, the call as class user,
         * and the call without properties.
         */
        for (int attempt = 0; attempt < 4; attempt++) {
                const char *fallback;
                DBusError err;
                bool sent;
                DBusMessage *m = dbus_message_new_method_call(SLPAM_LOGIN1_DEST, SLPAM_LOGIN1_PATH,
                                                              SLPAM_LOGIN1_IFACE,
                                                              with_pidfd ? "CreateSessionWithPIDFD"
                                                                         : "CreateSession");

                if (m == NULL || !append_create_args(m, c, uid, with_pidfd, pidfd, props, n_props)) {
                        if (m != NULL)
                                dbus_message_unref(m);
                        pam_syslog(handle, LOG_ERR, "out of memory building CreateSession");
                        break;
                }
                dbus_error_init(&err);
                reply = call_login1(conn, m, true, &sent, &err);
                dbus_message_unref(m);
                if (reply != NULL)
                        break;
                if (!sent) {
                        /* Whatever is wrong is on this side, and no session was made. */
                        pam_syslog(handle, LOG_ERR, "CreateSession failed, nothing was sent: %s", err.message);
                        dbus_error_free(&err);
                        break;
                }
                if (with_pidfd && dbus_error_has_name(&err, DBUS_ERROR_UNKNOWN_METHOD)) {
                        dbus_error_free(&err);
                        with_pidfd = false;
                        continue;
                }
                /*
                 * user-early, user-light, background-light and
                 * user-incomplete are systemd v256's; elogind 252, which a
                 * half-migrated system still runs, answers "Invalid
                 * session class user-early" and the like. The session is
                 * then registered as the class it falls back to, what
                 * the module sent before it picked classes as pam_systemd
                 * does. Before the properties' retry, which would
                 * otherwise drop the limits for a refusal that is not
                 * theirs.
                 */
                fallback = slpam_class_fallback(c->session_class);
                if (fallback != NULL && dbus_error_has_name(&err, DBUS_ERROR_INVALID_ARGS) &&
                    err.message != NULL && strstr(err.message, c->session_class) != NULL) {
                        pam_syslog(handle, LOG_WARNING,
                                   "the login daemon does not know class %s (%s), "
                                   "registering the session as class %s", c->session_class, err.message,
                                   fallback);
                        dbus_error_free(&err);
                        c->session_class = fallback;
                        continue;
                }
                /*
                 * A daemon that will not take the properties: elogind, for
                 * one, answers any non-empty array with EBUSY, having
                 * compiled out what would apply them; slinit-logind
                 * refuses a property it does not know or a value out of
                 * systemd's range. A login is worth more than its limits:
                 * it goes through without them, and says so. Not for
                 * answers that a retry cannot change.
                 */
                if (n_props > 0 && !refusal_is_final(&err)) {
                        pam_syslog(handle, LOG_WARNING,
                                   "CreateSession with resource limits failed (%s), "
                                   "registering the session without them", err.message);
                        dbus_error_free(&err);
                        n_props = 0;
                        continue;
                }
                /*
                 * "Already in a session": what systemd-logind answers when
                 * the caller sits inside one, su and sudo above all. Not a
                 * failure; there is simply nothing to open. Logged without
                 * debug, with the daemon's reason: a login on a VT someone
                 * else holds goes through this way, and should be visible.
                 */
                if (dbus_error_has_name(&err, SLPAM_LOGIN1_SESSION_BUSY)) {
                        *busy = true;
                        pam_syslog(handle, LOG_NOTICE, "not creating a session: %s", err.message);
                } else
                        pam_syslog(handle, LOG_ERR, "CreateSession failed: %s", err.message);
                dbus_error_free(&err);
                break;
        }
        if (pidfd >= 0)
                close(pidfd);
        return reply;
}

/*
 * The id in a CreateSession reply, and whether the session existed before,
 * without the file descriptor between them: that is the one thing
 * dbus_message_get_args() makes a copy of, and so can fail for. NULL when it
 * is not such a reply.
 */
static const char *reply_session_id(DBusMessage *reply, dbus_bool_t *existing)
{
        const char *id = NULL;
        DBusMessageIter it;
        int type;

        if (!dbus_message_has_signature(reply, "soshusub"))
                return NULL;
        dbus_message_iter_init(reply, &it);
        dbus_message_iter_get_basic(&it, &id);
        while ((type = dbus_message_iter_get_arg_type(&it)) != DBUS_TYPE_INVALID) {
                if (type == DBUS_TYPE_BOOLEAN)
                        dbus_message_iter_get_basic(&it, existing);
                dbus_message_iter_next(&it);
        }
        return id;
}

int slpam_login1_create_session(pam_handle_t *handle, DBusConnection *conn,
                                struct slpam_context *c, uid_t uid,
                                const struct slpam_property *props, size_t n_props,
                                struct slpam_session *out)
{
        DBusMessage *reply;
        DBusError err;
        const char *id, *path, *runtime, *seat;
        dbus_uint32_t uid_out, vtnr;
        dbus_bool_t existing;
        bool busy = false;
        int fd = -1;

        memset(out, 0, sizeof(*out));
        out->fifo_fd = -1;
        reply = call_create(handle, conn, c, uid, props, n_props, &busy);
        if (reply == NULL)
                return busy ? SLPAM_CREATE_BUSY : SLPAM_CREATE_FAILED;

        dbus_error_init(&err);
        if (!dbus_message_get_args(reply, &err,
                                   DBUS_TYPE_STRING, &id,
                                   DBUS_TYPE_OBJECT_PATH, &path,
                                   DBUS_TYPE_STRING, &runtime,
                                   DBUS_TYPE_UNIX_FD, &fd,
                                   DBUS_TYPE_UINT32, &uid_out,
                                   DBUS_TYPE_STRING, &seat,
                                   DBUS_TYPE_UINT32, &vtnr,
                                   DBUS_TYPE_BOOLEAN, &existing,
                                   DBUS_TYPE_INVALID)) {
                pam_syslog(handle, LOG_ERR, "cannot parse the CreateSession reply: %s", err.message);
                dbus_error_free(&err);
                /* Nobody else knows the session exists: release it now. */
                existing = false;
                id = reply_session_id(reply, &existing);
                if (!existing && slpam_session_id_releasable(id))
                        (void) slpam_login1_release_session(handle, conn, id);
                dbus_message_unref(reply);
                return SLPAM_CREATE_FAILED;
        }
        /*
         * A placeholder (an eventfd from slinit-logind 3.16 and systemd
         * v258) is closed. A FIFO (the write end of one) is what a logind
         * before v258 hands out —
         * elogind, or systemd-logind not yet restarted after an upgrade —
         * and that logind ends the session the moment it is closed, so it
         * is kept, above stdio and close-on-exec, as pam_systemd has kept
         * it again since its fix for exactly this (49f7149947). Earlier
         * slinit-logind returned a FIFO it never watched; keeping it costs
         * one fd.
         */
        if (fd >= 0) {
                struct stat st;

                if (fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode)) {
                        out->fifo_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
                        if (out->fifo_fd < 0)
                                pam_syslog(handle, LOG_WARNING,
                                           "cannot keep the session FIFO, an old logind will end "
                                           "the session now: %s", strerror(errno));
                }
                close(fd);
        }

        /*
         * As over Varlink: the id goes into the environment, the terminal's
         * marker and, at close, ReleaseSession, where a logind takes an empty
         * one for the caller's own session.
         */
        if (!slpam_varlink_session_id_ok(id)) {
                /* Nobody else knows the session exists: release it now, if its id can be sent. */
                const bool release = !existing && slpam_session_id_releasable(id);
                char esc[128];

                pam_syslog(handle, LOG_ERR, "cannot read the CreateSession reply: the session id is not valid");
                pam_syslog(handle, LOG_ERR, "the login cannot use session '%s', %sreleasing it",
                           slpam_escape(esc, sizeof(esc), id), release ? "" : "not ");
                if (release)
                        (void) slpam_login1_release_session(handle, conn, id);
                slpam_session_clear(out);
                dbus_message_unref(reply);
                return SLPAM_CREATE_FAILED;
        }

        out->id = strdup(id);
        out->path = strdup(path);
        out->runtime = strdup(runtime);
        out->seat = strdup(seat);
        out->uid = uid_out;
        out->vtnr = vtnr;
        out->existing = existing;
        if (out->id == NULL || out->path == NULL || out->runtime == NULL || out->seat == NULL) {
                pam_syslog(handle, LOG_ERR, "out of memory reading the CreateSession reply");
                /* Nobody else knows the session exists: release it now. */
                if (!existing)
                        (void) slpam_login1_release_session(handle, conn, id);
                slpam_session_clear(out);
                dbus_message_unref(reply);
                return SLPAM_CREATE_FAILED;
        }
        dbus_message_unref(reply);
        return SLPAM_CREATE_OK;
}

int slpam_login1_release_session(pam_handle_t *handle, DBusConnection *conn, const char *id)
{
        DBusMessage *m, *reply = NULL;
        DBusError err;
        bool sent = false;

        dbus_error_init(&err);
        /*
         * Once more when memory ran out before it was sent: a session not
         * released here lasts as long as this process. Not when the daemon
         * answers that it has none: that took its time, and it may have
         * released the session.
         */
        for (int attempt = 0; attempt < 2; attempt++) {
                dbus_error_free(&err);
                m = dbus_message_new_method_call(SLPAM_LOGIN1_DEST, SLPAM_LOGIN1_PATH, SLPAM_LOGIN1_IFACE,
                                                 "ReleaseSession");
                if (m != NULL && dbus_message_append_args(m, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID))
                        reply = call_login1(conn, m, false, &sent, &err);
                else
                        dbus_set_error_const(&err, DBUS_ERROR_NO_MEMORY, "out of memory");
                if (m != NULL)
                        dbus_message_unref(m);
                if (sent || !dbus_error_has_name(&err, DBUS_ERROR_NO_MEMORY))
                        break;
        }
        if (reply == NULL) {
                char esc[128];

                pam_syslog(handle, LOG_ERR, "ReleaseSession %s failed: %s", slpam_escape(esc, sizeof(esc), id),
                           err.message);
                dbus_error_free(&err);
                return PAM_SESSION_ERR;
        }
        dbus_message_unref(reply);
        return PAM_SUCCESS;
}

int slpam_login1_inhibit(pam_handle_t *handle, DBusConnection *conn, const char *what,
                         const char *who, const char *why, const char *mode, int *fd)
{
        DBusMessage *m, *reply = NULL;
        DBusError err;
        int r = -1;

        *fd = -1;
        dbus_error_init(&err);
        m = dbus_message_new_method_call(SLPAM_LOGIN1_DEST, SLPAM_LOGIN1_PATH, SLPAM_LOGIN1_IFACE,
                                         "Inhibit");
        if (m != NULL && dbus_message_append_args(m, DBUS_TYPE_STRING, &what, DBUS_TYPE_STRING, &who,
                                                  DBUS_TYPE_STRING, &why, DBUS_TYPE_STRING, &mode,
                                                  DBUS_TYPE_INVALID))
                reply = dbus_connection_send_with_reply_and_block(conn, m, SLPAM_CALL_TIMEOUT_MS, &err);
        if (m != NULL)
                dbus_message_unref(m);
        if (reply == NULL) {
                pam_syslog(handle, LOG_WARNING, "cannot acquire inhibit lock for '%s': %s", what,
                           dbus_error_is_set(&err) ? err.message : "out of memory");
                dbus_error_free(&err);
                return -1;
        }
        if (!dbus_message_get_args(reply, &err, DBUS_TYPE_UNIX_FD, fd, DBUS_TYPE_INVALID)) {
                pam_syslog(handle, LOG_WARNING, "cannot parse the Inhibit reply: %s", err.message);
                dbus_error_free(&err);
                *fd = -1;
        } else
                r = 0;
        dbus_message_unref(reply);
        return r;
}
