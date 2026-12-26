/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Runs a command where openat2() is not there, as on a kernel before 5.6 or
 * in a sandbox whose filter does not know it: no_openat2 COMMAND [ARG...].
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>

/* linux/filter.h and linux/seccomp.h, which a build machine need not have. */
struct instruction {
        uint16_t code;
        uint8_t if_true, if_false;
        uint32_t k;
};
struct program {
        unsigned short length;
        struct instruction *filter;
};
#define LOAD_WORD 0x20
#define JUMP_IF_EQUAL 0x15
#define RETURN 0x06
#define SECCOMP_FAIL_WITH 0x00050000u
#define SECCOMP_ALLOW 0x7fff0000u
#define FILTER_MODE 2

int main(int argc, char **argv)
{
        struct instruction filter[] = {
                { LOAD_WORD, 0, 0, 0 },                 /* seccomp_data.nr */
                { JUMP_IF_EQUAL, 0, 1, 437 },           /* openat2 */
                { RETURN, 0, 0, SECCOMP_FAIL_WITH | ENOSYS },
                { RETURN, 0, 0, SECCOMP_ALLOW },
        };
        struct program program = { sizeof(filter) / sizeof(filter[0]), filter };

        if (argc < 2)
                return 100;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            prctl(PR_SET_SECCOMP, FILTER_MODE, &program) != 0) {
                perror("no_openat2: seccomp");
                return 100;
        }
        execv(argv[1], argv + 1);
        perror(argv[1]);
        return 100;
}
