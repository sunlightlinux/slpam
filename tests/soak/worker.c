/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A login process for tests/soak/run.py: one that lives on, as a display
 * manager does, and logs in as often as it is told. It reads one command a
 * line on stdin and answers each with one line on stdout.
 *
 *   worker CONFDIR
 *
 *   run N HOW SERVICE TTY USER[,USER...] [K=V...]
 *       N logins, each user in turn, K=V in the PAM environment. HOW:
 *         here    open and close in this process, a handle for each
 *         reopen  open and close in this process, all on one handle
 *         nested  a second handle opened inside the first, which gets no
 *                 session; the first is closed first
 *         child   a process for each, which opens and closes
 *         leave   a process for each, which opens and exits
 *         kill    a process for each, which opens and is killed (SIGKILL)
 *       "run SESSION NONE REFUSED": how many opens gave a session, how many
 *       succeeded without one, how many failed.
 *   open SERVICE TTY USER [K=V...]
 *   close
 *       one login, held between the two: "open RC ID", "close RC".
 *   library N
 *       N rounds of libslinit-login's calls: "library N".
 *   stat
 *       "stat FDS HEAP RSS ENV LEFT PAMENV HANDLE": open descriptors, bytes
 *       malloc has handed out, resident kB, variables in this process's
 *       environment, PAM data of the module's found after a close
 *       (probe.c), variables in the PAM environment after the last close on
 *       one handle beyond those after the first, and the bytes each open and
 *       close added to that handle, which pam_end() frees.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <malloc.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <security/pam_appl.h>

#include "systemd/sd-login.h"

enum { SESSION, NONE, REFUSED };

struct login {
        const char *service, *tty, *user;
        char **env;     /* NULL-terminated K=V */
};

static const char *confdir;
static long left, pamenv_growth, handle_growth;

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
        (void) msg;
        (void) data;
        *resp = calloc((size_t) n, sizeof(**resp));
        return *resp != NULL ? PAM_SUCCESS : PAM_BUF_ERR;
}

static pam_handle_t *start(const struct login *l)
{
        static const struct pam_conv c = { conv, NULL };
        pam_handle_t *h = NULL;

        if (pam_start_confdir(l->service, l->user, &c, confdir, &h) != PAM_SUCCESS) {
                fprintf(stderr, "pam_start failed\n");
                exit(2);
        }
        pam_set_item(h, PAM_TTY, l->tty);
        for (char **e = l->env; *e != NULL; e++)
                pam_putenv(h, *e);
        return h;
}

static int open_session(pam_handle_t *h)
{
        if (pam_open_session(h, 0) != PAM_SUCCESS)
                return REFUSED;
        return pam_getenv(h, "XDG_SESSION_ID") != NULL ? SESSION : NONE;
}

/* As an application does it: no close for a session that did not open. */
static int close_session(pam_handle_t *h, int how)
{
        const char *found;
        int r = PAM_SUCCESS;

        if (how != REFUSED)
                r = pam_close_session(h, 0);
        found = pam_getenv(h, "SOAK_LEFT");
        if (found != NULL) {
                fprintf(stderr, "PAM data left after a close: %s\n", found);
                left++;
        }
        return r;
}

static int one_login(const struct login *l, const char *how)
{
        pam_handle_t *h = start(l), *inner = NULL;
        int r = open_session(h);

        if (strcmp(how, "kill") == 0 || strcmp(how, "leave") == 0)
                return r;       /* in a child, which ends with it */
        if (strcmp(how, "nested") == 0) {
                inner = start(l);
                if (open_session(inner) != NONE) {
                        fprintf(stderr, "a login inside a session was given one\n");
                        exit(2);
                }
        }
        close_session(h, r);
        pam_end(h, PAM_SUCCESS);
        if (inner != NULL) {
                close_session(inner, NONE);
                pam_end(inner, PAM_SUCCESS);
        }
        return r;
}

static int child_login(const struct login *l, const char *how)
{
        int p[2], status;
        char r = REFUSED;
        pid_t pid;

        if (pipe(p) < 0 || (pid = fork()) < 0) {
                perror("fork");
                exit(2);
        }
        if (pid == 0) {
                r = (char) one_login(l, how);
                if (write(p[1], &r, 1) != 1)
                        _exit(2);
                if (strcmp(how, "kill") == 0)
                        kill(getpid(), SIGKILL);
                _exit(left > 0 ? 3 : 0);
        }
        close(p[1]);
        if (read(p[0], &r, 1) != 1) {
                fprintf(stderr, "a login process died\n");
                exit(2);
        }
        close(p[0]);
        waitpid(pid, &status, 0);
        left += WIFEXITED(status) && WEXITSTATUS(status) == 3;
        return r;
}

static long variables(char **env)
{
        long n = 0;

        while (env != NULL && env[n] != NULL)
                n++;
        return n;
}

static long pam_variables(pam_handle_t *h)
{
        char **env = pam_getenvlist(h);
        long n = variables(env);

        for (long i = 0; i < n; i++)
                free(env[i]);
        free(env);
        return n;
}

static void run(long n, const char *how, struct login *l, char *users)
{
        const char *names[1024];
        size_t n_names = 0;
        long count[3] = { 0 }, first = 0, last = 0;
        const bool here = strcmp(how, "here") == 0 || strcmp(how, "nested") == 0;
        pam_handle_t *h = NULL;
        size_t heap = 0;

        for (char *s = strtok(users, ","); s != NULL && n_names < 1024; s = strtok(NULL, ","))
                names[n_names++] = s;
        l->user = names[0];
        if (strcmp(how, "reopen") == 0)
                h = start(l);
        for (long i = 0; i < n; i++) {
                int r;

                l->user = names[(size_t) i % n_names];
                if (h != NULL) {
                        r = open_session(h);
                        close_session(h, r);
                        last = pam_variables(h);
                        if (i == 0)
                                first = last;
                        if (i == n / 2)
                                heap = mallinfo2().uordblks;
                } else
                        r = here ? one_login(l, how) : child_login(l, how);
                count[r]++;
        }
        if (h != NULL) {
                if (n - 1 > n / 2)
                        handle_growth = (long) (mallinfo2().uordblks - heap) / (n - 1 - n / 2);
                pam_end(h, PAM_SUCCESS);
        }
        pamenv_growth = last - first;
        printf("run %ld %ld %ld\n", count[SESSION], count[NONE], count[REFUSED]);
}

static void free_strings(char **s)
{
        for (char **p = s; p != NULL && *p != NULL; p++)
                free(*p);
        free(s);
}

/* The calls a desktop makes, over whatever sessions there are now. */
static void library(long n)
{
        for (long i = 0; i < n; i++) {
                char **sessions = NULL, **seats = NULL, *s = NULL;
                sd_login_monitor *m = NULL;
                uid_t *uids = NULL;
                int k;

                if (sd_login_monitor_new(NULL, &m) >= 0) {
                        struct pollfd p = { sd_login_monitor_get_fd(m), POLLIN, 0 };

                        (void) poll(&p, 1, 1);
                        sd_login_monitor_flush(m);
                }
                (void) sd_get_sessions(&sessions);
                for (char **id = sessions; id != NULL && *id != NULL; id++) {
                        static int (*const get[])(const char *, char **) = {
                                sd_session_get_state, sd_session_get_seat, sd_session_get_type,
                                sd_session_get_class, sd_session_get_tty, sd_session_get_service,
                                sd_session_get_username, sd_session_get_remote_host,
                        };

                        for (size_t j = 0; j < sizeof(get) / sizeof(get[0]); j++) {
                                s = NULL;
                                if (get[j](*id, &s) >= 0)
                                        free(s);
                        }
                        (void) sd_session_is_active(*id);
                }
                free_strings(sessions);
                k = sd_get_uids(&uids);
                for (int j = 0; j < k; j++) {
                        char **of = NULL;

                        s = NULL;
                        if (sd_uid_get_state(uids[j], &s) >= 0)
                                free(s);
                        if (sd_uid_get_sessions(uids[j], 0, &of) >= 0)
                                free_strings(of);
                }
                free(uids);
                if (sd_get_seats(&seats) >= 0)
                        free_strings(seats);
                s = NULL;
                if (sd_seat_get_active("seat0", &s, NULL) >= 0)
                        free(s);
                s = NULL;
                if (sd_pid_get_session(0, &s) >= 0)
                        free(s);
                sd_login_monitor_unref(m);
        }
        printf("library %ld\n", n);
}

static void stat_line(void)
{
        DIR *d = opendir("/proc/self/fd");
        FILE *f;
        long fds = -3, rss = 0;         /* ".", ".." and the directory itself */

        while (d != NULL && readdir(d) != NULL)
                fds++;
        if (d != NULL)
                closedir(d);
        f = fopen("/proc/self/statm", "r");
        if (f != NULL) {
                if (fscanf(f, "%*d %ld", &rss) != 1)
                        rss = 0;
                fclose(f);
        }
        printf("stat %ld %zu %ld %ld %ld %ld %ld\n", fds, mallinfo2().uordblks,
               rss * (sysconf(_SC_PAGESIZE) / 1024), variables(environ), left, pamenv_growth, handle_growth);
}

int main(int argc, char **argv)
{
        static char line[65536];
        pam_handle_t *held = NULL;
        int how = REFUSED;

        if (argc != 2)
                return 2;
        confdir = argv[1];
        setvbuf(stdout, NULL, _IOLBF, 0);
        while (fgets(line, sizeof(line), stdin) != NULL) {
                char *word[64], *save = NULL;
                int n = 0;

                line[strcspn(line, "\n")] = '\0';
                for (char *s = strtok_r(line, " ", &save); s != NULL && n < 63; s = strtok_r(NULL, " ", &save))
                        word[n++] = s;
                word[n] = NULL;
                if (n >= 6 && strcmp(word[0], "run") == 0) {
                        struct login l = { word[3], word[4], NULL, word + 6 };

                        run(atol(word[1]), word[2], &l, word[5]);
                } else if (n >= 4 && strcmp(word[0], "open") == 0 && held == NULL) {
                        struct login l = { word[1], word[2], word[3], word + 4 };
                        const char *id;

                        held = start(&l);
                        how = open_session(held);
                        id = pam_getenv(held, "XDG_SESSION_ID");
                        printf("open %d %s\n", how, id != NULL ? id : "-");
                } else if (n == 1 && strcmp(word[0], "close") == 0 && held != NULL) {
                        int r = close_session(held, how);

                        pam_end(held, r);
                        held = NULL;
                        printf("close %d\n", r);
                } else if (n == 2 && strcmp(word[0], "library") == 0)
                        library(atol(word[1]));
                else if (n == 1 && strcmp(word[0], "stat") == 0)
                        stat_line();
                else {
                        fprintf(stderr, "worker: what is \"%s\"?\n", n > 0 ? word[0] : "");
                        return 2;
                }
        }
        return 0;
}
