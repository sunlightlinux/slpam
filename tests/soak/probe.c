/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A PAM module for the soak, on the line after pam_slinit.so: an
 * application cannot read PAM data, a module can. After a close it puts the
 * names of what pam_slinit.so still keeps in the handle into SOAK_LEFT.
 * SLPAM_DATA_NICE is not among them: it is kept until pam_end() on purpose.
 */

#include <string.h>

#include "pamutil.h"

PAM_EXTERN int pam_sm_open_session(pam_handle_t *handle, int flags, int argc, const char **argv)
{
        (void) handle;
        (void) flags;
        (void) argc;
        (void) argv;
        return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *handle, int flags, int argc, const char **argv)
{
        static const char *const names[] = {
                SLPAM_DATA_SESSION_ID, SLPAM_DATA_INHIBIT_FD, SLPAM_DATA_SESSION_FD,
                SLPAM_DATA_SESSION_VARLINK, SLPAM_DATA_APPLIED, SLPAM_DATA_OSC_FD, SLPAM_DATA_OSC_ID,
        };
        char found[512] = "SOAK_LEFT=";
        const size_t none = strlen(found);

        (void) flags;
        (void) argc;
        (void) argv;
        for (size_t i = 0; i < SLPAM_ELEMENTSOF(names); i++) {
                const void *data = NULL;

                if (pam_get_data(handle, names[i], &data) == PAM_SUCCESS && data != NULL) {
                        strcat(found, names[i]);
                        strcat(found, " ");
                }
        }
        if (strlen(found) > none)
                pam_putenv(handle, found);
        return PAM_SUCCESS;
}
