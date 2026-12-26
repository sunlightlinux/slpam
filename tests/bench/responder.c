/* SPDX-License-Identifier: Apache-2.0 */

/*
 * The login daemon of the benchmark: answers CreateSession, ReleaseSession
 * and Inhibit at once, with constants, and records nothing. Python's mock
 * (tests/e2e/mock_login1.py) starts a thread and writes a log line for
 * each call, which takes longer than the module does.
 *
 *   responder BUS_ADDRESS UID RUNTIME_DIR [VARLINK_SOCKET]
 *
 * With VARLINK_SOCKET a second process serves io.systemd.Login there, one
 * connection at a time. "ready" on stdout when both can be called.
 */

#define _GNU_SOURCE

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <dbus/dbus.h>

static const char *runtime;
static dbus_uint32_t uid;

static void die(const char *what)
{
        perror(what);
        exit(1);
}

static DBusHandlerResult on_message(DBusConnection *conn, DBusMessage *m, void *data)
{
        const char *id = "c7", *path = "/org/freedesktop/login1/session/c7", *seat = "";
        dbus_uint32_t vtnr = 0;
        dbus_bool_t existing = FALSE, ok = TRUE;
        DBusMessage *reply;
        int fd = -1;

        (void) data;
        if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
                return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        reply = dbus_message_new_method_return(m);
        if (reply == NULL)
                return DBUS_HANDLER_RESULT_NEED_MEMORY;
        if (dbus_message_has_member(m, "CreateSessionWithPIDFD")) {
                fd = eventfd(0, EFD_CLOEXEC);
                ok = dbus_message_append_args(reply, DBUS_TYPE_STRING, &id, DBUS_TYPE_OBJECT_PATH, &path,
                                              DBUS_TYPE_STRING, &runtime, DBUS_TYPE_UNIX_FD, &fd,
                                              DBUS_TYPE_UINT32, &uid, DBUS_TYPE_STRING, &seat,
                                              DBUS_TYPE_UINT32, &vtnr, DBUS_TYPE_BOOLEAN, &existing,
                                              DBUS_TYPE_INVALID);
        } else if (dbus_message_has_member(m, "Inhibit")) {
                fd = eventfd(0, EFD_CLOEXEC);
                ok = dbus_message_append_args(reply, DBUS_TYPE_UNIX_FD, &fd, DBUS_TYPE_INVALID);
        }
        if (fd >= 0)
                close(fd);
        if (!ok || !dbus_connection_send(conn, reply, NULL))
                exit(1);
        dbus_message_unref(reply);
        return DBUS_HANDLER_RESULT_HANDLED;
}

static void serve_varlink(int server)
{
        static char call[65536], created[1024];
        static const char released[] = "{}";
        int n = snprintf(created, sizeof(created),
                         "{\"parameters\":{\"Id\":\"c9\",\"RuntimePath\":\"%s\",\"UID\":%u}}", runtime,
                         (unsigned) uid);

        for (;;) {
                int fd = accept4(server, NULL, NULL, SOCK_CLOEXEC);
                size_t got = 0;
                ssize_t r;

                if (fd < 0)
                        die("accept");
                while ((r = recv(fd, call + got, sizeof(call) - 1 - got, 0)) > 0) {
                        got += (size_t) r;
                        if (call[got - 1] == '\0')
                                break;
                }
                call[got] = '\0';
                /* Both with the NUL that ends a Varlink message. */
                if (strstr(call, "io.systemd.Login.CreateSession") != NULL)
                        (void) !send(fd, created, (size_t) n + 1, MSG_NOSIGNAL);
                else if (got > 0)
                        (void) !send(fd, released, sizeof(released), MSG_NOSIGNAL);
                close(fd);
        }
}

int main(int argc, char **argv)
{
        DBusConnection *conn;

        if (argc < 4)
                return 2;
        uid = (dbus_uint32_t) strtoul(argv[2], NULL, 10);
        runtime = argv[3];
        prctl(PR_SET_PDEATHSIG, SIGTERM);

        if (argc > 4) {
                struct sockaddr_un sa = { .sun_family = AF_UNIX };
                int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

                if (server < 0 || strlen(argv[4]) >= sizeof(sa.sun_path))
                        die("socket");
                strcpy(sa.sun_path, argv[4]);
                if (bind(server, (struct sockaddr *) &sa, sizeof(sa)) < 0 || listen(server, 64) < 0)
                        die(argv[4]);
                switch (fork()) {
                case -1:
                        die("fork");
                        break;
                case 0:
                        prctl(PR_SET_PDEATHSIG, SIGTERM);
                        serve_varlink(server);
                }
                close(server);
        }

        conn = dbus_connection_open_private(argv[1], NULL);
        if (conn == NULL || !dbus_bus_register(conn, NULL) ||
            dbus_bus_request_name(conn, "org.freedesktop.login1", 0, NULL) != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER ||
            !dbus_connection_add_filter(conn, on_message, NULL, NULL)) {
                fprintf(stderr, "cannot own org.freedesktop.login1 on %s\n", argv[1]);
                return 1;
        }
        puts("ready");
        fflush(stdout);
        while (dbus_connection_read_write_dispatch(conn, -1))
                ;
        return 0;
}
