/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_PAMSTACK_H
#define SLPAM_PAMSTACK_H

#include <stdbool.h>
#include <stddef.h>

/*
 * What libpam makes of a whole stack, for slpam-audit: whether a login
 * gets through it, given what its modules answer. A line's control alone
 * does not say: an earlier line may end the stack or jump over it, and a
 * stack in which nothing succeeds is refused with no line having failed
 * it. tests/audit-differential/ compares this with libpam.
 *
 * Pure: handlers in, a verdict out.
 */

/* libpam's return values, PAM_SUCCESS (0) to PAM_INCOMPLETE (31). */
#define PAM_ANSWERS 32

/* The ones the audit needs by name; security/_pam_types.h has them all. */
enum {
        ANSWER_SUCCESS = 0,
        ANSWER_PERM_DENIED = 6,
        ANSWER_AUTH_ERR = 7,
        ANSWER_SESSION_ERR = 14,
        ANSWER_IGNORE = 25,
        ANSWER_MODULE_UNKNOWN = 28,
        ANSWER_INCOMPLETE = 31,
};

/* What a control does with an answer; a value above 0 is a jump over that many lines. */
enum {
        ACTION_IGNORE = 0,
        ACTION_OK = -1,
        ACTION_DONE = -2,
        ACTION_BAD = -3,
        ACTION_DIE = -4,
        ACTION_RESET = -5,
        ACTION_UNSET = -6,
};

/* Substacks nest to this level in libpam (PAM_SUBSTACK_MAX_LEVEL). */
#define PAM_LEVELS 16

enum pam_handler_kind {
        HANDLER_MODULE,         /* an installed module */
        HANDLER_GATE,           /* one that asks something of the user, and proves nothing: pam_succeed_if.so */
        HANDLER_PERMIT,         /* one that always succeeds: pam_permit.so */
        HANDLER_IGNORE,         /* one that has no opinion: pam_warn.so */
        HANDLER_DENY,           /* one that never does: pam_deny.so */
        HANDLER_MISSING,        /* a module that is not installed */
        HANDLER_MUST_FAIL,      /* a line libpam cannot use */
        HANDLER_SUBSTACK,       /* the line that opens a substack, one level up */
};

struct pam_handler {
        enum pam_handler_kind kind;
        int answer;             /* what the line returns as things stand, ANSWER_SUCCESS if it may succeed */
        int level;              /* substacks around the line, 0 to PAM_LEVELS - 1 */
        bool no_setcred;        /* a module with pam_sm_authenticate() and no pam_sm_setcred() */
        bool unread;            /* libpam cannot read the control: every answer is bad */
        int actions[PAM_ANSWERS];
};

/*
 * The action a control has for each answer. False, and every action
 * ACTION_BAD, for one libpam cannot read. Not for include and substack.
 * `wraps`: as before Linux-PAM 1.6, a jump too large for an int is another
 * number, or another action, and not an error.
 */
bool pam_read_control(const char *control, bool wraps, int actions[PAM_ANSWERS]);

/* A line that is broken as the system stands. */
bool pam_handler_broken(const struct pam_handler *h);

struct pam_run {
        bool any_installed;     /* installed modules answer anything; otherwise they succeed */
        bool any_gate;          /* those that are gates do, the others succeed */
        bool any_broken;        /* broken lines answer anything, as if repaired */
        bool any_denied;        /* pam_deny.so answers anything, as if another module stood there */
        bool setcred;           /* pam_setcred(), which takes the way the answers to
                                 * pam_authenticate() led and may get others itself */
        bool jump_is_ok;        /* and which, but for Debian's patch, takes a jump for an "ok" too */
        bool one_fails;         /* the handler at `which` answers PAM_SESSION_ERR */
        size_t which;
};

enum pam_verdict {
        STACK_REFUSES,          /* no way through */
        STACK_LETS_IN,          /* with some of the answers the run allows, a login gets through */
        STACK_TOO_LARGE,        /* gave up, or out of memory */
};

/* For each handler, over every way through the stack that the run allows. */
#define LINE_REACHED 1
#define LINE_FAILS 2            /* a broken line, or pam_deny.so, whose control fails the stack over it */

/* The steps all walks have taken. */
extern unsigned long pam_stack_steps;

/* `lines`, of n elements or NULL, has the LINE_ bits added. */
enum pam_verdict pam_stack_run(const struct pam_handler *h, size_t n, const struct pam_run *run,
                               unsigned char *lines);

#endif
