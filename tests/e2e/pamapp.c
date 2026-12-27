/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM application for the end-to-end tests: the part login, sshd or a
 * display manager plays. It opens a session and closes it, and writes what
 * it saw to a report file — not to stdout, which belongs to the module's
 * terminal sequences when the test gives it a pty.
 *
 *   pamapp USER CONFDIR REPORT [--tty T] [--rhost H] [--ruser U]
 *          [--display D] [--env K=V]... [--cycles N] [--flags F] [--opens N]
 *          [--leave 1] [--child R] [--linger 1] [--pause 1] [--setcred 1]
 *          [--endchild 1] [--service S] [--reopen 1] [--retry N]
 *          [--reparse 1] [--bench N]
 *
 * --service is the PAM service to start, instead of "svc".
 * --flags is passed to pam_open_session (PAM_SILENT is 0x8000); --opens
 * calls it that many times on the one handle, as a buggy application
 * would, before the one close. --leave 1 exits without closing, so the
 * session can only end with its leader. --child R forks, after the open,
 * a child that logs in again from inside the session (as su would) and
 * reports to R. --linger 1 waits, after the close, for a line on stdin
 * before exiting, so a test can look at the daemon while the session's
 * leader is still alive. --pause 1 does the same after the open, before
 * anything else, so a test can look at the session while it is open.
 * --setcred 1 calls pam_setcred() first, as login does after
 * authenticating: that is where the auth stack's pam_env runs.
 * --endchild 1 forks, after the open, the child that would become the
 * user's shell, which ends the handle with PAM_DATA_SILENT as login's and
 * su's do. This one has first closed every fd above stdio and opened others
 * of its own, which those do not do, but an application may; "endchild N"
 * is how many of its own it lost by that. --reopen 1 closes the session
 * after the open and opens it again on the same handle, before anything is
 * reported; --retry N calls pam_open_session() up to N times more while it
 * fails. --reparse 1 sets PAM_SERVICE, to what it is, before each of those,
 * which makes libpam read the stack again.
 *
 * --bench N forks N processes one after the other, as sshd and su do for a
 * login, and each logs in once: "time" and the nanoseconds of wall and of
 * CPU time its pam_start, open and close took (tests/bench/run.py).
 *
 * Arguments are passed through byte for byte, so a test can hand the
 * module a string that is not UTF-8.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <security/pam_appl.h>

#ifdef __GLIBC__
#include <malloc.h>
#endif

static FILE *report;

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
        (void) data;
        for (int i = 0; i < n; i++)
                fprintf(report, "conv %s\n", msg[i]->msg);
        *resp = calloc((size_t) n, sizeof(**resp));
        return *resp != NULL ? PAM_SUCCESS : PAM_BUF_ERR;
}

/* The capability lines of /proc/self/status, as the session would inherit them. */
static void report_caps(void)
{
        FILE *f = fopen("/proc/self/status", "r");
        char line[256];

        if (f == NULL)
                return;
        while (fgets(line, sizeof(line), f) != NULL)
                if (strncmp(line, "Cap", 3) == 0) {
                        line[strcspn(line, "\n")] = '\0';
                        fprintf(report, "cap %s\n", line);
                }
        fclose(f);
}

/* What a user record changes in the process: umask, nice level, two rlimits. */
static void report_process(void)
{
        mode_t m = umask(0);
        struct rlimit rl;

        umask(m);
        fprintf(report, "umask %04o\n", (unsigned) m);
        errno = 0;
        fprintf(report, "nice %d\n", getpriority(PRIO_PROCESS, 0));
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0)
                fprintf(report, "rlimit NOFILE %llu %llu\n", (unsigned long long) rl.rlim_cur,
                        (unsigned long long) rl.rlim_max);
        if (getrlimit(RLIMIT_CORE, &rl) == 0)
                fprintf(report, "rlimit CORE %llu %llu\n", (unsigned long long) rl.rlim_cur,
                        (unsigned long long) rl.rlim_max);
}

/*
 * Whether writing to a broken pipe would still end this process, as it
 * must end the programs the session starts: an ignored signal stays
 * ignored across exec.
 */
static void report_sigpipe(void)
{
        struct sigaction sa;

        if (sigaction(SIGPIPE, NULL, &sa) == 0)
                fprintf(report, "sigpipe %s\n", sa.sa_handler == SIG_DFL ? "default" :
                        sa.sa_handler == SIG_IGN ? "ignored" : "handled");
}

/* The process that execs the user's shell, up to its pam_end(). How many of its own fds that closed. */
static int end_in_child(pam_handle_t *h)
{
        enum { FIRST = 3, LAST = 63 };
        int status;
        pid_t pid;

        fflush(report);
        pid = fork();
        if (pid == 0) {
                int lost = 0;

                for (int fd = FIRST; fd <= LAST; fd++)
                        close(fd);
                for (int fd = FIRST; fd <= LAST; fd++)
                        if (open("/dev/null", O_RDONLY) != fd)
                                _exit(200);
                pam_end(h, PAM_SUCCESS | PAM_DATA_SILENT);
                /* Closed: what is open at the end is what valgrind reports. */
                for (int fd = FIRST; fd <= LAST; fd++)
                        lost += close(fd) < 0;
                _exit(lost);
        }
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
                return -1;
        return WEXITSTATUS(status);
}

static int open_fds(void)
{
        DIR *d = opendir("/proc/self/fd");
        int n = 0;

        if (d == NULL)
                return -1;
        while (readdir(d) != NULL)
                n++;
        closedir(d);
        return n;
}

/* The descriptors a program run from here would get. */
static int inheritable_fds(void)
{
        int n = 0;

        for (int fd = 0; fd < 1024; fd++) {
                int flags = fcntl(fd, F_GETFD);

                if (flags >= 0 && (flags & FD_CLOEXEC) == 0)
                        n++;
        }
        return n;
}

struct args {
        const char *user, *confdir, *tty, *rhost, *ruser, *display, *child, *service;
        int leave, linger, pause, setcred, endchild, bench;
        const char *env[32];
        int n_env, cycles, flags, opens, reopen, retry, reparse;
};

struct stamp {
        long long wall, cpu;
};

static struct stamp stamp_now(void)
{
        struct timespec w, c;

        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c);
        clock_gettime(CLOCK_MONOTONIC, &w);
        return (struct stamp) { w.tv_sec * 1000000000LL + w.tv_nsec, c.tv_sec * 1000000000LL + c.tv_nsec };
}

/* One login in this process, timed; only the libpam calls are inside the times. */
static int timed_login(const struct args *a)
{
        struct pam_conv c = { conv, NULL };
        struct stamp t[6];
        pam_handle_t *h;
        int r;

        t[0] = stamp_now();
        r = pam_start_confdir(a->service != NULL ? a->service : "svc", a->user, &c, a->confdir, &h);
        t[1] = stamp_now();
        if (r != PAM_SUCCESS)
                return r;
        if (a->tty != NULL)
                pam_set_item(h, PAM_TTY, a->tty);
        for (int i = 0; i < a->n_env; i++)
                pam_putenv(h, a->env[i]);
        t[2] = stamp_now();
        r = pam_open_session(h, a->flags);
        t[3] = stamp_now();
        if (r == PAM_SUCCESS) {
                t[4] = stamp_now();
                r = pam_close_session(h, 0);
                t[5] = stamp_now();
        }
        pam_end(h, r);
        if (r == PAM_SUCCESS) {
                fprintf(report, "time");
                for (int i = 0; i < 6; i += 2)
                        fprintf(report, " %lld %lld", t[i + 1].wall - t[i].wall, t[i + 1].cpu - t[i].cpu);
                fprintf(report, "\n");
        }
        return r;
}

static int bench(const struct args *a)
{
        for (int i = 0; i < a->bench; i++) {
                int status;
                pid_t pid;

                fflush(report);
                pid = fork();
                if (pid == 0) {
                        int r = timed_login(a);

                        fflush(report);
                        _exit(r == PAM_SUCCESS ? 0 : 1);
                }
                if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) {
                        fprintf(report, "login %d failed\n", i);
                        return 1;
                }
        }
        return 0;
}

static int one_login(const struct args *a, int verbose)
{
        struct pam_conv c = { conv, NULL };
        pam_handle_t *h;
        int r, before, opened, passed_on;

        r = pam_start_confdir(a->service != NULL ? a->service : "svc", a->user, &c, a->confdir, &h);
        if (r != PAM_SUCCESS) {
                fprintf(report, "start %d\n", r);
                return r;
        }
        if (a->tty != NULL)
                pam_set_item(h, PAM_TTY, a->tty);
        if (a->rhost != NULL)
                pam_set_item(h, PAM_RHOST, a->rhost);
        if (a->ruser != NULL)
                pam_set_item(h, PAM_RUSER, a->ruser);
        if (a->display != NULL)
                pam_set_item(h, PAM_XDISPLAY, a->display);
        for (int i = 0; i < a->n_env; i++)
                pam_putenv(h, a->env[i]);

        if (a->setcred)
                fprintf(report, "setcred %d\n", pam_setcred(h, PAM_ESTABLISH_CRED));
        before = open_fds();
        passed_on = inheritable_fds();
        r = pam_open_session(h, a->flags);
        for (int i = 1; r == PAM_SUCCESS && i < a->opens; i++)
                r = pam_open_session(h, a->flags);
        for (int i = 0; r != PAM_SUCCESS && i < a->retry; i++) {
                if (a->reparse)
                        pam_set_item(h, PAM_SERVICE, a->service != NULL ? a->service : "svc");
                r = pam_open_session(h, a->flags);
        }
        if (r == PAM_SUCCESS && a->reopen) {
                r = pam_close_session(h, 0);
                if (r == PAM_SUCCESS)
                        r = pam_open_session(h, a->flags);
        }
        opened = open_fds();
        passed_on = inheritable_fds() - passed_on;
        if (verbose) {
                char **env = pam_getenvlist(h);

                fprintf(report, "open %d\n", r);
                report_caps();
                report_process();
                report_sigpipe();
                for (char **p = env; p != NULL && *p != NULL; p++) {
                        fprintf(report, "env %s\n", *p);
                        free(*p);
                }
                free(env);
        }
        if (r == PAM_SUCCESS && a->pause) {
                char line[8];

                fprintf(report, "paused\n");
                fflush(report);
                if (fgets(line, sizeof(line), stdin) == NULL)
                        line[0] = '\0';
        }
        if (r == PAM_SUCCESS && a->child != NULL) {
                struct args b = *a;
                pid_t pid;

                b.child = NULL;
                fflush(report);
                pid = fork();
                if (pid == 0) {
                        report = fopen(a->child, "w");
                        if (report == NULL)
                                _exit(2);
                        one_login(&b, 1);
                        fclose(report);
                        _exit(0);
                }
                if (pid > 0)
                        waitpid(pid, NULL, 0);
        }
        if (r == PAM_SUCCESS && a->endchild)
                fprintf(report, "endchild %d\n", end_in_child(h));
        if (a->leave) {
                fflush(report);
                _exit(0);
        }
        /* An application does not close a session it failed to open. */
        if (r == PAM_SUCCESS) {
                int rc = pam_close_session(h, 0);

                if (verbose) {
                        fprintf(report, "close %d\n", rc);
                        report_sigpipe();
                }
                if (rc != PAM_SUCCESS)
                        r = rc;
        }
        if (verbose)
                fprintf(report, "fds %d %d %d\npassed-on %d\n", before, opened, open_fds(), passed_on);
        if (a->linger) {
                char line[8];

                fprintf(report, "lingering\n");
                fflush(report);
                if (fgets(line, sizeof(line), stdin) == NULL)
                        line[0] = '\0';
        }
        pam_end(h, r);
        return r;
}

int main(int argc, char **argv)
{
        struct args a = { .cycles = 0, .opens = 1 };
        int r = 0;

        if (argc < 4)
                return 2;
        a.user = argv[1];
        a.confdir = argv[2];
        report = fopen(argv[3], "w");
        if (report == NULL)
                return 2;
        for (int i = 4; i + 1 < argc; i += 2) {
                if (strcmp(argv[i], "--tty") == 0)
                        a.tty = argv[i + 1];
                else if (strcmp(argv[i], "--rhost") == 0)
                        a.rhost = argv[i + 1];
                else if (strcmp(argv[i], "--ruser") == 0)
                        a.ruser = argv[i + 1];
                else if (strcmp(argv[i], "--display") == 0)
                        a.display = argv[i + 1];
                else if (strcmp(argv[i], "--service") == 0)
                        a.service = argv[i + 1];
                else if (strcmp(argv[i], "--env") == 0 && a.n_env < 32)
                        a.env[a.n_env++] = argv[i + 1];
                else if (strcmp(argv[i], "--flags") == 0)
                        a.flags = (int) strtol(argv[i + 1], NULL, 0);
                else if (strcmp(argv[i], "--child") == 0)
                        a.child = argv[i + 1];
                else if (strcmp(argv[i], "--setcred") == 0)
                        a.setcred = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--endchild") == 0)
                        a.endchild = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--pause") == 0)
                        a.pause = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--linger") == 0)
                        a.linger = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--leave") == 0)
                        a.leave = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--bench") == 0)
                        a.bench = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--opens") == 0)
                        a.opens = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--reopen") == 0)
                        a.reopen = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--retry") == 0)
                        a.retry = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--reparse") == 0)
                        a.reparse = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--cycles") == 0)
                        a.cycles = atoi(argv[i + 1]);
                else
                        return 2;
        }

        if (a.bench > 0) {
                r = bench(&a);
                fclose(report);
                return r;
        }
        if (a.cycles == 0)
                r = one_login(&a, 1);
        for (int i = 0; i <= a.cycles && a.cycles > 0; i++) {
                r = one_login(&a, 0);
                if (r != PAM_SUCCESS) {
                        fprintf(report, "cycle %d failed %d\n", i, r);
                        break;
                }
#ifdef __GLIBC__
                if (i % 100 == 0) {
                        struct mallinfo2 mi = mallinfo2();

                        fprintf(report, "heap %d %zu\n", i, mi.uordblks);
                }
#endif
        }
        fclose(report);
        /* Reaching here at all is part of the result: the module must not end the process. */
        return 0;
}
