/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sd-login, as libslinit-login provides it: the calls libelogind 252
 * exports, and the newer ones systemd's sd-login has added since that
 * a program may prefer (the sd_pidfd_* calls, the unit cgroups, a
 * session's leader, user name and start time, a user's login time),
 * with the same signatures and meanings. Strings and arrays returned
 * through a pointer are malloc'd and the caller's to free(); a function
 * that fails returns a negative errno and stores nothing. The newer
 * calls accept NULL for the answer's pointer, as systemd's do; the
 * libelogind 252 ones answer -EINVAL for it, as libelogind does.
 */
#ifndef SLINIT_SD_LOGIN_H
#define SLINIT_SD_LOGIN_H

#include <inttypes.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

int sd_pid_get_session(pid_t pid, char **session);
int sd_pid_get_owner_uid(pid_t pid, uid_t *uid);
int sd_pid_get_unit(pid_t pid, char **unit);
int sd_pid_get_user_unit(pid_t pid, char **unit);
int sd_pid_get_slice(pid_t pid, char **slice);
int sd_pid_get_user_slice(pid_t pid, char **slice);
int sd_pid_get_machine_name(pid_t pid, char **machine);
int sd_pid_get_cgroup(pid_t pid, char **cgroup);
/* The cgroup of the system or user service (unit) the process is in;
 * -ENODATA for a process in none. */
int sd_pid_get_unit_cgroup(pid_t pid, char **cgroup);
int sd_pid_get_user_unit_cgroup(pid_t pid, char **cgroup);

/* As the sd_pid_* calls, for the process a pidfd refers to: the answer
 * is given only if the pidfd still refers to that process after it was
 * found, so a pid reused in between is not answered for (-ESRCH). */
int sd_pidfd_get_session(int pidfd, char **session);
int sd_pidfd_get_owner_uid(int pidfd, uid_t *uid);
int sd_pidfd_get_unit(int pidfd, char **unit);
int sd_pidfd_get_user_unit(int pidfd, char **unit);
int sd_pidfd_get_slice(int pidfd, char **slice);
int sd_pidfd_get_user_slice(int pidfd, char **slice);
int sd_pidfd_get_machine_name(int pidfd, char **machine);
int sd_pidfd_get_cgroup(int pidfd, char **cgroup);
int sd_pidfd_get_unit_cgroup(int pidfd, char **cgroup);
int sd_pidfd_get_user_unit_cgroup(int pidfd, char **cgroup);

int sd_peer_get_session(int fd, char **session);
int sd_peer_get_owner_uid(int fd, uid_t *uid);
int sd_peer_get_unit(int fd, char **unit);
int sd_peer_get_user_unit(int fd, char **unit);
int sd_peer_get_slice(int fd, char **slice);
int sd_peer_get_user_slice(int fd, char **slice);
int sd_peer_get_machine_name(int fd, char **machine);
int sd_peer_get_cgroup(int fd, char **cgroup);
int sd_peer_get_unit_cgroup(int fd, char **cgroup);
int sd_peer_get_user_unit_cgroup(int fd, char **cgroup);

int sd_uid_get_state(uid_t uid, char **state);
int sd_uid_get_display(uid_t uid, char **session);
/* When the user logged in, in microseconds since the epoch. */
int sd_uid_get_login_time(uid_t uid, uint64_t *usec);
int sd_uid_is_on_seat(uid_t uid, int require_active, const char *seat);
int sd_uid_get_sessions(uid_t uid, int require_active, char ***sessions);
int sd_uid_get_seats(uid_t uid, int require_active, char ***seats);

int sd_session_is_active(const char *session);
int sd_session_is_remote(const char *session);
int sd_session_get_state(const char *session, char **state);
int sd_session_get_uid(const char *session, uid_t *uid);
int sd_session_get_username(const char *session, char **username);
/* When the session started, in microseconds since the epoch. */
int sd_session_get_start_time(const char *session, uint64_t *usec);
int sd_session_get_leader(const char *session, pid_t *leader);
/* The ids of the extra devices the session is given access to (udev's
 * "xaccess-<id>" tags); the number of them. */
int sd_session_get_extra_device_access(const char *session, char ***ids);
int sd_session_get_seat(const char *session, char **seat);
int sd_session_get_service(const char *session, char **service);
int sd_session_get_type(const char *session, char **type);
int sd_session_get_class(const char *session, char **clazz);
int sd_session_get_desktop(const char *session, char **desktop);
int sd_session_get_display(const char *session, char **display);
int sd_session_get_remote_user(const char *session, char **remote_user);
int sd_session_get_remote_host(const char *session, char **remote_host);
int sd_session_get_tty(const char *session, char **tty);
int sd_session_get_vt(const char *session, unsigned *vtnr);

int sd_seat_get_active(const char *seat, char **session, uid_t *uid);
int sd_seat_get_sessions(const char *seat, char ***sessions, uid_t **uid, unsigned *n_uids);
int sd_seat_can_multi_session(const char *seat);
int sd_seat_can_tty(const char *seat);
int sd_seat_can_graphical(const char *seat);

int sd_machine_get_class(const char *machine, char **clazz);
int sd_machine_get_ifindices(const char *machine, int **ifindices);

int sd_get_seats(char ***seats);
int sd_get_sessions(char ***sessions);
int sd_get_uids(uid_t **users);
int sd_get_machine_names(char ***machines);

typedef struct sd_login_monitor sd_login_monitor;

int sd_login_monitor_new(const char *category, sd_login_monitor **ret);
sd_login_monitor *sd_login_monitor_unref(sd_login_monitor *m);
int sd_login_monitor_flush(sd_login_monitor *m);
int sd_login_monitor_get_fd(sd_login_monitor *m);
int sd_login_monitor_get_events(sd_login_monitor *m);
int sd_login_monitor_get_timeout(sd_login_monitor *m, uint64_t *timeout_usec);

#ifdef __cplusplus
}
#endif

#endif
