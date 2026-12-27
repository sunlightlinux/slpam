/* SPDX-License-Identifier: Apache-2.0 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "pamstack.h"

/* --- controls ------------------------------------------------------------ */

/* What a control calls each answer, in libpam's order, then "default". */
static const char *const answer_names[PAM_ANSWERS + 1] = {
        "success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied",
        "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries",
        "new_authtok_reqd", "acct_expired", "session_err", "cred_unavail", "cred_expired", "cred_err",
        "no_module_data", "conv_err", "authtok_err", "authtok_recover_err", "authtok_lock_busy",
        "authtok_disable_aging", "try_again", "ignore", "abort", "authtok_expired", "module_unknown",
        "bad_item", "conv_again", "incomplete", "default",
};

/* And each action: the name at i is action -i. */
static const char *const action_names[] = { "ignore", "ok", "done", "bad", "die", "reset" };

#define NEW_AUTHTOK_REQD 12
#define BLANKS " \t\n\v\f\r"

static void set_all(int actions[PAM_ANSWERS], int action)
{
        for (int i = 0; i < PAM_ANSWERS; i++)
                actions[i] = action;
}

/* "default" is for what no earlier pair set, so the first default is the one that counts. */
static void set_rest(int actions[PAM_ANSWERS], int action)
{
        for (int i = 0; i < PAM_ANSWERS; i++)
                if (actions[i] == ACTION_UNSET)
                        actions[i] = action;
}

/* The first name that *p starts with, *p moved past it; -1 for none. */
static int take_name(const char **p, const char *const *names, size_t n)
{
        for (size_t i = 0; i < n; i++) {
                size_t len = strlen(names[i]);

                if (strncmp(*p, names[i], len) == 0) {
                        *p += len;
                        return (int) i;
                }
        }
        return -1;
}

/*
 * How many lines to jump over. Before Linux-PAM 1.6 libpam counts in an int,
 * which wraps: 4294967296 is 0, 4294967295 is "ok". Since, a number an int
 * does not hold is one it cannot read. False for that, and for 0.
 */
static bool read_jump(const char **p, bool wraps, int *action)
{
        uint32_t jump = 0;

        for (; **p >= '0' && **p <= '9'; ++*p) {
                uint32_t digit = (uint32_t) (**p - '0');

                if (!wraps && jump > (INT32_MAX - digit) / 10)
                        return false;
                jump = jump * 10 + digit;
        }
        *action = jump <= INT32_MAX ? (int) jump : -(int) (UINT32_MAX - jump) - 1;
        return jump != 0;
}

/* The value=action pairs of a bracketed control. */
static bool read_pairs(const char *p, bool wraps, int actions[PAM_ANSWERS])
{
        for (p += strspn(p, BLANKS); *p != '\0'; p += strspn(p, BLANKS)) {
                int answer = take_name(&p, answer_names, PAM_ANSWERS + 1), action;

                if (answer < 0)
                        return false;
                p += strspn(p, BLANKS);
                if (*p++ != '=')
                        return false;
                p += strspn(p, BLANKS);
                action = take_name(&p, action_names, sizeof(action_names) / sizeof(action_names[0]));
                if (action >= 0)
                        action = -action;
                else if (!read_jump(&p, wraps, &action))
                        return false;
                if (answer < PAM_ANSWERS)
                        actions[answer] = action;
                else
                        set_rest(actions, action);
        }
        return true;
}

bool pam_read_control(const char *control, bool wraps, int actions[PAM_ANSWERS])
{
        static const struct {
                const char *name;
                int success, ignore, rest;
        } words[] = {
                { "required", ACTION_OK, ACTION_IGNORE, ACTION_BAD },
                { "requisite", ACTION_OK, ACTION_IGNORE, ACTION_DIE },
                { "optional", ACTION_OK, ACTION_IGNORE, ACTION_IGNORE },
                { "sufficient", ACTION_DONE, ACTION_IGNORE, ACTION_IGNORE },
        };

        for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++)
                if (strcasecmp(control, words[i].name) == 0) {
                        set_all(actions, words[i].rest);
                        actions[ANSWER_SUCCESS] = actions[NEW_AUTHTOK_REQD] = words[i].success;
                        actions[ANSWER_IGNORE] = words[i].ignore;
                        return true;
                }
        set_all(actions, ACTION_UNSET);
        /* "[]" is read, and sets nothing: every answer is bad there too. */
        if (control[strspn(control, BLANKS)] == '\0' || !read_pairs(control, wraps, actions)) {
                set_all(actions, ACTION_BAD);
                return false;
        }
        set_rest(actions, ACTION_BAD);
        return true;
}

/* --- stacks -------------------------------------------------------------- */

/*
 * What libpam knows of the login so far. Its two variables, an impression
 * and a status, come to four cases: a stack is let through only in GOOD,
 * and GOOD is only left for a failure or by "reset".
 */
enum { UNDECIDED, GOOD, SPOILT, FAILED };

/* What a module returned, as far as the walk cares: IGNORED only matters to pam_setcred(). */
enum result { SUCCEEDED, ERRED, IGNORED };

/*
 * A login part-way through: the case above in the two low bits, then two
 * bits for each level of substack around it, the case when that substack
 * was entered, which is what "reset" goes back to. Level 0 starts
 * UNDECIDED, and so its "reset" is to that.
 */
typedef uint32_t state;

#define LEVEL_BITS(level) (2U * (unsigned) (level))

static unsigned saved(state s, int level)
{
        return level == 0 ? UNDECIDED : s >> LEVEL_BITS(level) & 3U;
}

/* The states a login can be in when it gets to one line. */
struct states {
        state *v;
        unsigned n, cap;
};

#define MAX_STATES 1024          /* at one line: a real stack has a handful */
#define MAX_WORK 50000000UL      /* steps for one stack */
#define MAX_HANDLERS (1U << 20)  /* lines of one: ten times what slpam-audit reads */

struct walk {
        const struct pam_handler *h;
        size_t n;
        const struct pam_run *run;
        unsigned char *lines;
        struct states *at;      /* n + 1: the last is the end of the stack */
        size_t *unit;           /* the next line at this level or below */
        size_t *end;            /* the next line below this level */
        unsigned long work;
        bool gave_up;
};

static void arrive(struct walk *w, size_t from, size_t to, state s, unsigned now)
{
        struct states *set = &w->at[to];
        int level = to < w->n ? w->h[to].level : 0;

        s = (s & ~3U) | now;
        /* Into a substack: remember what it began with. Out of one: forget. */
        if (level > w->h[from].level)
                s |= now << LEVEL_BITS(level);
        else if (level < PAM_LEVELS - 1)
                s &= (1U << LEVEL_BITS(level + 1)) - 1;
        for (unsigned i = 0; i < set->n; i++, w->work++)
                if (set->v[i] == s)
                        return;
        if (set->n == set->cap) {
                unsigned cap = set->cap > 0 ? set->cap * 2 : 4;
                state *v = cap <= MAX_STATES ? realloc(set->v, cap * sizeof(*v)) : NULL;

                if (v == NULL) {
                        w->gave_up = true;
                        return;
                }
                set->v = v;
                set->cap = cap;
        }
        set->v[set->n++] = s;
}

/* The line at i, reached in state s, answers so that `action` applies and the call returned `r`. */
static void take(struct walk *w, size_t i, state s, int action, enum result r)
{
        unsigned now = s & 3U;
        size_t next = i + 1;
        bool counts = action == ACTION_OK || action == ACTION_DONE || (action > 0 && w->run->jump_is_ok);
        bool fails = counts && r != SUCCEEDED;

        /* The action is for pam_sm_authenticate()'s answer, the result PAM_MODULE_UNKNOWN. */
        if (w->run->setcred && w->h[i].no_setcred && !w->run->any_broken) {
                r = ERRED;
                fails = counts;
        }
        w->work++;
        if (counts && r != IGNORED && (now == UNDECIDED || now == GOOD))
                now = r == SUCCEEDED ? GOOD : SPOILT;
        if (action == ACTION_DONE) {
                if (now == GOOD || now == SPOILT)
                        next = w->end[i];
        } else if (action == ACTION_RESET) {
                now = saved(s, w->h[i].level);
        } else if (action > 0) {
                size_t j = i;

                while (action > 0 && w->unit[j] < w->end[i] && w->work < MAX_WORK) {
                        j = w->unit[j];
                        action--;
                        w->work++;
                }
                next = w->unit[j];
                /* Past the end of the stack, or of the substack. */
                if (action > 0) {
                        now = FAILED;
                        fails = true;
                }
        } else if (action != ACTION_IGNORE && action != ACTION_OK) {
                now = FAILED;
                fails = true;
                if (action == ACTION_DIE)
                        next = w->end[i];
        }
        if (w->lines != NULL)
                w->lines[i] |= (unsigned char) (LINE_REACHED |
                                                (fails && (pam_handler_broken(&w->h[i]) ||
                                                          w->h[i].kind == HANDLER_DENY) ? LINE_FAILS : 0));
        arrive(w, i, next, s, now);
}

/* A module that may answer anything; PAM_INCOMPLETE is not an answer but a call to be made again. */
static void take_any(struct walk *w, size_t i, state s, const int actions[PAM_ANSWERS])
{
        for (int a = 0; a < ANSWER_INCOMPLETE; a++) {
                bool again = false;

                /* Each action once for success and once for the rest. */
                for (int b = 1; b < a && !again; b++)
                        again = actions[b] == actions[a];
                if (again)
                        continue;
                if (!w->run->setcred) {
                        take(w, i, s, actions[a], a == ANSWER_SUCCESS ? SUCCEEDED : ERRED);
                        continue;
                }
                /* The action is for what pam_authenticate() got; pam_setcred() may get another answer. */
                take(w, i, s, actions[a], SUCCEEDED);
                take(w, i, s, actions[a], ERRED);
                take(w, i, s, actions[a], IGNORED);
        }
}

bool pam_handler_broken(const struct pam_handler *h)
{
        return h->kind == HANDLER_MISSING || h->kind == HANDLER_MUST_FAIL || h->unread || h->no_setcred;
}

static void visit(struct walk *w, size_t i, state s)
{
        const struct pam_handler *h = &w->h[i];

        if (h->kind == HANDLER_SUBSTACK) {
                if (w->lines != NULL)
                        w->lines[i] |= LINE_REACHED;
                arrive(w, i, i + 1, s, s & 3U);
                return;
        }
        if (w->run->one_fails && w->run->which == i) {
                take(w, i, s, h->actions[ANSWER_SESSION_ERR], ERRED);
                return;
        }
        if (w->run->any_broken && pam_handler_broken(h)) {
                int repaired[PAM_ANSWERS];

                if (h->unread)
                        pam_read_control("required", false, repaired);
                take_any(w, i, s, h->unread ? repaired : h->actions);
                return;
        }
        if (((w->run->any_installed || w->run->any_gate) && h->kind == HANDLER_GATE) ||
            (w->run->any_installed && h->kind == HANDLER_MODULE) ||
            (w->run->any_denied && h->kind == HANDLER_DENY)) {
                take_any(w, i, s, h->actions);
                return;
        }
        take(w, i, s, h->actions[h->answer], h->answer == ANSWER_SUCCESS ? SUCCEEDED : ERRED);
}

unsigned long pam_stack_steps;

enum pam_verdict pam_stack_run(const struct pam_handler *h, size_t n, const struct pam_run *run,
                               unsigned char *lines)
{
        struct walk w = { .h = h, .n = n, .run = run, .lines = lines };
        enum pam_verdict verdict = STACK_REFUSES;

        if (n > MAX_HANDLERS)
                return STACK_TOO_LARGE;
        w.at = calloc(n + 1, sizeof(*w.at));
        w.unit = calloc(n + 1, sizeof(*w.unit));
        w.end = calloc(n + 1, sizeof(*w.end));
        w.gave_up = w.at == NULL || w.unit == NULL || w.end == NULL;
        /* From the last line back. */
        for (size_t done = 0; !w.gave_up && done < n; done++) {
                size_t i = n - 1 - done, to = i + 1;

                while (to < n && h[to].level > h[i].level)
                        to = w.end[to];
                w.unit[i] = to;
                w.end[i] = to < n && h[to].level == h[i].level ? w.end[to] : to;
        }
        if (!w.gave_up && n > 0) {
                /* The stack starts at level 0, where nothing is decided. */
                w.at[0].v = calloc(1, sizeof(state));
                w.at[0].n = w.at[0].cap = 1;
                w.gave_up = w.at[0].v == NULL;
        }
        /* Every way on is forward, so a line's states are complete when its turn comes. */
        for (size_t i = 0; i < n && !w.gave_up; i++) {
                for (unsigned k = 0; k < w.at[i].n && !w.gave_up; k++) {
                        visit(&w, i, w.at[i].v[k]);
                        w.gave_up = w.gave_up || w.work >= MAX_WORK;
                }
        }
        pam_stack_steps += n + w.work;
        if (w.gave_up)
                verdict = STACK_TOO_LARGE;
        else
                for (unsigned k = 0; k < w.at[n].n; k++)
                        if ((w.at[n].v[k] & 3U) == GOOD)
                                verdict = STACK_LETS_IN;
        for (size_t i = 0; w.at != NULL && i <= n; i++)
                free(w.at[i].v);
        free(w.at);
        free(w.unit);
        free(w.end);
        return verdict;
}
