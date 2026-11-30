/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM application for the end-to-end tests: the part login, sshd or a
 * display manager plays. It opens a session and closes it, and writes what
 * it saw to a report file — not to stdout, which belongs to the module's
 * terminal sequences when the test gives it a pty.
 *
 *   pamapp USER CONFDIR REPORT [--tty T] [--rhost H] [--ruser U]
 *          [--display D] [--env K=V]... [--cycles N] [--flags F] [--opens N]
 *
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
 *
 * Arguments are passed through byte for byte, so a test can hand the
 * module a string that is not UTF-8.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

struct args {
        const char *user, *confdir, *tty, *rhost, *ruser, *display, *child;
        int leave, linger, pause, setcred;
        const char *env[32];
        int n_env, cycles, flags, opens;
};

static int one_login(const struct args *a, int verbose)
{
        struct pam_conv c = { conv, NULL };
        pam_handle_t *h;
        int r, before, opened;

        r = pam_start_confdir("svc", a->user, &c, a->confdir, &h);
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
        r = pam_open_session(h, a->flags);
        for (int i = 1; r == PAM_SUCCESS && i < a->opens; i++)
                r = pam_open_session(h, a->flags);
        opened = open_fds();
        if (verbose) {
                char **env = pam_getenvlist(h);

                fprintf(report, "open %d\n", r);
                report_caps();
                report_process();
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
        if (a->leave) {
                fflush(report);
                _exit(0);
        }
        /* An application does not close a session it failed to open. */
        if (r == PAM_SUCCESS) {
                int rc = pam_close_session(h, 0);

                if (verbose)
                        fprintf(report, "close %d\n", rc);
                if (rc != PAM_SUCCESS)
                        r = rc;
        }
        if (verbose)
                fprintf(report, "fds %d %d %d\n", before, opened, open_fds());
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
                else if (strcmp(argv[i], "--env") == 0 && a.n_env < 32)
                        a.env[a.n_env++] = argv[i + 1];
                else if (strcmp(argv[i], "--flags") == 0)
                        a.flags = (int) strtol(argv[i + 1], NULL, 0);
                else if (strcmp(argv[i], "--child") == 0)
                        a.child = argv[i + 1];
                else if (strcmp(argv[i], "--setcred") == 0)
                        a.setcred = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--pause") == 0)
                        a.pause = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--linger") == 0)
                        a.linger = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--leave") == 0)
                        a.leave = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--opens") == 0)
                        a.opens = atoi(argv[i + 1]);
                else if (strcmp(argv[i], "--cycles") == 0)
                        a.cycles = atoi(argv[i + 1]);
                else
                        return 2;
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
