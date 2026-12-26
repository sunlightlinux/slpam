/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Asks libpam whether a login gets through a service: pam_authenticate(),
 * pam_acct_mgmt(), pam_setcred() and pam_open_session(), as login(1) calls
 * them.
 *
 *   stackapp [CONFDIR] < queries
 *
 * Without a CONFDIR libpam looks for the service where it always does.
 *
 * A query is a line: the service, "auth" when its modules are in the auth
 * stack or "-", then for each pam_answers.so in it, by number, what it may
 * return, "0" or "0,7,25,10". Every combination is tried; with "auth",
 * pam_setcred() gets each of the first three answers on its own, too. The
 * reply is a line: the service, "in" when some
 * combination lets the login through, else "out", and the numbers of the
 * modules that were called in any of them ("-" for none).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <security/pam_appl.h>

#define MODULES 16
#define CHOICES 8

static char answers[MODULES * 8], creds[MODULES * 8], reached[MODULES + 1];

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
        (void) msg;
        (void) data;
        *resp = calloc((size_t) n, sizeof(**resp));
        return *resp != NULL ? PAM_SUCCESS : PAM_BUF_ERR;
}

static int login(const char *service, const char *confdir)
{
        struct pam_conv c = { conv, NULL };
        pam_handle_t *h = NULL;
        int r = pam_start_confdir(service, "root", &c, confdir, &h);

        if (r != PAM_SUCCESS)
                return 0;
        if ((r = pam_authenticate(h, 0)) == PAM_SUCCESS && (r = pam_acct_mgmt(h, 0)) == PAM_SUCCESS &&
            (r = pam_setcred(h, PAM_ESTABLISH_CRED)) == PAM_SUCCESS)
                r = pam_open_session(h, 0);
        pam_end(h, r);
        return r == PAM_SUCCESS;
}

int main(int argc, char **argv)
{
        static char line[4096], mark[sizeof("REACHED=") + MODULES];

        if (argc > 2)
                return 2;
        while (fgets(line, sizeof(line), stdin) != NULL) {
                int choice[MODULES][CHOICES], n_choices[MODULES], at[2 * MODULES] = { 0 }, n = 0, in = 0, k;
                char *service = strtok(line, " \n"), *word = strtok(NULL, " \n");
                int auth;

                if (word == NULL)
                        continue;
                auth = strcmp(word, "auth") == 0;
                while ((word = strtok(NULL, " \n")) != NULL && n < MODULES) {
                        n_choices[n] = 0;
                        for (char *p = word; *p != '\0' && n_choices[n] < CHOICES; p += *p == ',')
                                choice[n][n_choices[n]++] = (int) strtol(p, &p, 10);
                        n++;
                }
                memset(reached, '-', MODULES);
                do {
                        char *a = answers, *c = creds;

                        *a = *c = '\0';
                        for (int i = 0; i < n; i++) {
                                a += sprintf(a, "%d ", choice[i][at[i]]);
                                c += sprintf(c, "%d ", choice[i][at[n + i]]);
                        }
                        if (setenv("ANSWERS", answers, 1) != 0 || setenv("CREDS", creds, 1) != 0)
                                return 2;
                        /* putenv(), so that the module writes into `mark` itself. */
                        snprintf(mark, sizeof(mark), "REACHED=%.*s", MODULES, reached);
                        if (putenv(mark) != 0)
                                return 2;
                        in |= login(service, argc > 1 ? argv[1] : NULL);
                        memcpy(reached, mark + strlen("REACHED="), MODULES);
                        for (k = 0; k < 2 * n; k++) {
                                int most = n_choices[k % n];

                                if (k >= n && most > (auth ? 3 : 1))
                                        most = auth ? 3 : 1;
                                if (++at[k] < most)
                                        break;
                                at[k] = 0;
                        }
                } while (k < 2 * n);
                printf("%s %s", service, in ? "in" : "out");
                k = 0;
                for (int i = 0; i < n; i++)
                        if (reached[i] == 'x')
                                printf(" %d", (k = 1, i));
                puts(k ? "" : " -");
        }
        return 0;
}
