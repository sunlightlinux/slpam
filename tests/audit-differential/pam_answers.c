/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM module that answers what the test asks for: `pam_answers.so N`
 * returns the N-th number of $ANSWERS, or of $CREDS for pam_setcred(), and
 * leaves a mark in $REACHED that it was called. For stackapp.c.
 */

#include <stdlib.h>

#include <security/pam_modules.h>

static int answer(const char *variable, int argc, const char **argv)
{
        const char *answers = getenv(variable), *reached = getenv("REACHED");
        int n = argc > 0 ? atoi(argv[0]) : 0;

        if (answers == NULL || reached == NULL)
                return PAM_SYSTEM_ERR;
        /* The program's own buffer: it reads the mark there. */
        ((char *) reached)[n] = 'x';
        for (char *end; n >= 0; n--, answers = end) {
                long v = strtol(answers, &end, 10);

                if (end == answers)
                        break;
                if (n == 0)
                        return (int) v;
        }
        return PAM_SYSTEM_ERR;
}

#define CALL(name, variable) \
        int name(pam_handle_t *h, int flags, int argc, const char **argv) \
        { \
                (void) h; \
                (void) flags; \
                return answer(variable, argc, argv); \
        }

CALL(pam_sm_authenticate, "ANSWERS")
CALL(pam_sm_setcred, "CREDS")
CALL(pam_sm_acct_mgmt, "ANSWERS")
CALL(pam_sm_open_session, "ANSWERS")
CALL(pam_sm_close_session, "ANSWERS")
