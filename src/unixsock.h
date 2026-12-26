/* SPDX-License-Identifier: Apache-2.0 */
#ifndef SLPAM_UNIXSOCK_H
#define SLPAM_UNIXSOCK_H

/*
 * A unix stream socket, close-on-exec, for a connection on which the
 * module never expects a file descriptor. flags is SOCK_NONBLOCK or 0.
 * -1 with errno when socket() fails.
 *
 * Where the kernel can (SO_PASSRIGHTS, Linux 6.16), it refuses
 * descriptors sent to the socket: the sender's sendmsg() fails with EPERM
 * and nothing of that message arrives. On an older kernel they are queued
 * with the message, and closed by the kernel when it is read without room
 * for them, as recv() reads it, or when the socket is closed. So every
 * reader of these sockets uses recv(), and a kernel without the option is
 * neither an error nor worth a log line.
 *
 * Not for the D-Bus connection: libdbus makes that socket itself, and
 * CreateSession's reply carries the session fd over it.
 */
int slpam_unix_socket(int flags);

#endif
