/* SPDX-License-Identifier: Apache-2.0 */
/*
 * What polkitd makes of a session record, for test_lib.c and
 * differential.c.
 *
 * An action has three defaults: allow_active for a session on a seat whose
 * user is active, allow_inactive for another session on a seat, allow_any
 * for the rest. polkitd (126, and its main branch of December 2026) picks
 * one with four sd-login calls, in this order:
 *
 *   on a seat  sd_session_get_seat() is 0
 *   active     sd_session_get_uid(), then sd_uid_get_state() of that uid,
 *              is "active"; when either call fails, sd_session_is_active()
 *              is not 0, so that an error of this one means active
 *
 * A rule sees the two answers as subject.local and subject.active.
 */

#ifndef TESTS_LIB_POLKIT_H
#define TESTS_LIB_POLKIT_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

struct polkit_calls {
        int (*get_seat)(const char *, char **);
        int (*get_uid)(const char *, uid_t *);
        int (*get_state)(uid_t, char **);
        int (*is_active)(const char *);
};

static bool polkit_local(const struct polkit_calls *c, const char *id)
{
        char *seat = NULL;
        bool local = c->get_seat(id, &seat) == 0;

        free(seat);
        return local;
}

static bool polkit_active(const struct polkit_calls *c, const char *id)
{
        char *state = NULL;
        bool active;
        uid_t uid;

        if (c->get_uid(id, &uid) < 0 || c->get_state(uid, &state) < 0)
                return c->is_active(id) != 0;
        active = strcmp(state, "active") == 0;
        free(state);
        return active;
}

/* The more, the more is allowed. */
enum { ALLOW_ANY, ALLOW_INACTIVE, ALLOW_ACTIVE };

static int polkit_default(bool local, bool active)
{
        return !local ? ALLOW_ANY : active ? ALLOW_ACTIVE : ALLOW_INACTIVE;
}

#define BYTES(s) s, sizeof(s) - 1
#define NONE     NULL, 0
/* A record past what the library reads, by a comment at its end. */
#define POLKIT_PAD (256 * 1024)

#define SOUND(active, state) \
        "UID=1000\nUSER=u\nACTIVE=" active "\nSTATE=" state "\nREMOTE=0\nSEAT=seat0\nDESKTOP=x\n"

/* The record of a session of user 1000, that user's, and what this
 * library must lead polkitd to: subject.active, and the default. */
static const struct polkit_case {
        const char *name;
        const char *session;
        size_t session_len;
        const char *user;
        size_t user_len;
        bool pad_session, pad_user;
        bool active;
        int allow;
} polkit_cases[] = {
        { "active", BYTES(SOUND("1", "active")), BYTES("STATE=active\n"), 0, 0, 1, ALLOW_ACTIVE },
        { "inactive", BYTES(SOUND("0", "online")), BYTES("STATE=online\n"), 0, 0, 0, ALLOW_INACTIVE },
        { "active-elsewhere", BYTES(SOUND("0", "online")), BYTES("STATE=active\n"), 0, 0, 1, ALLOW_ACTIVE },
        { "user-not-active", BYTES(SOUND("1", "active")), BYTES("STATE=online\n"), 0, 0, 0, ALLOW_INACTIVE },
        { "no-user", BYTES(SOUND("1", "active")), NONE, 0, 0, 0, ALLOW_INACTIVE },
        { "no-seat", BYTES("UID=1000\nACTIVE=1\nSTATE=active\nREMOTE=1\n"), BYTES("STATE=active\n"),
          0, 0, 1, ALLOW_ANY },
        { "quoted", BYTES(SOUND("0", "online") "SERVICE=\"\x01\nACTIVE=1\"\n"), BYTES("STATE=online\n"),
          0, 0, 0, ALLOW_INACTIVE },
        /* A uid libelogind reads: the user's state decides, not ACTIVE=. */
        { "uid-after-tab", BYTES("UID=\"\v1000\"\nACTIVE=1\nSEAT=seat0\n"), BYTES("STATE=online\n"),
          0, 0, 0, ALLOW_INACTIVE },
        /* No session: is_active() is an error, as from libelogind. */
        { "missing", NONE, BYTES("STATE=active\n"), 0, 0, 1, ALLOW_ANY },
        { "missing-both", NONE, NONE, 0, 0, 1, ALLOW_ANY },

        /* Session records that are refused. */
        { "uid-active-twice", BYTES(SOUND("0", "online") "UID=1000\nACTIVE=0\n"), BYTES("STATE=online\n"),
          0, 0, 0, ALLOW_ANY },
        { "uid-active-twice-other", BYTES(SOUND("0", "online") "UID=65535\nACTIVE=1\n"),
          BYTES("STATE=online\n"), 0, 0, 0, ALLOW_ANY },
        { "uid-active-control", BYTES("UID=1000\x01\nUSER=u\nACTIVE=0\x01\nSTATE=online\nSEAT=seat0\n"),
          BYTES("STATE=online\n"), 0, 0, 0, ALLOW_ANY },
        { "other-not-utf8", BYTES(SOUND("0", "online") "SERVICE=\xff\n"), BYTES("STATE=online\n"),
          0, 0, 0, ALLOW_ANY },
        { "uid-twice", BYTES(SOUND("0", "online") "UID=1000\n"), BYTES("STATE=active\n"),
          0, 0, 0, ALLOW_ANY },
        { "active-twice", BYTES(SOUND("0", "online") "ACTIVE=1\n"), BYTES("STATE=active\n"),
          0, 0, 0, ALLOW_ANY },
        { "seat-twice", BYTES("UID=1000\nACTIVE=1\nSEAT=\nSEAT=seat0\n"), BYTES("STATE=active\n"),
          0, 0, 0, ALLOW_ANY },
        { "other-twice", BYTES(SOUND("1", "active") "DESKTOP=y\n"), BYTES("STATE=active\n"),
          0, 0, 0, ALLOW_ANY },
        { "other-control", BYTES(SOUND("1", "active") "SERVICE=\x1b[1m\n"), BYTES("STATE=active\n"),
          0, 0, 0, ALLOW_ANY },
        { "nul", BYTES(SOUND("0", "online") "SERVICE=a\0b\n"), BYTES("STATE=online\n"), 0, 0, 0, ALLOW_ANY },
        { "too-large", BYTES(SOUND("0", "online")), BYTES("STATE=online\n"), 1, 0, 0, ALLOW_ANY },

        /* User records that are: the session's ACTIVE= does not decide. */
        { "user-twice", BYTES(SOUND("1", "active")), BYTES("STATE=online\nSTATE=online\n"),
          0, 0, 0, ALLOW_INACTIVE },
        { "user-other-twice", BYTES(SOUND("1", "active")), BYTES("NAME=a\nSTATE=active\nNAME=b\n"),
          0, 0, 0, ALLOW_INACTIVE },
        { "user-control", BYTES(SOUND("1", "active")), BYTES("STATE=online\x01\n"), 0, 0, 0, ALLOW_INACTIVE },
        { "user-not-utf8", BYTES(SOUND("1", "active")), BYTES("NAME=\xff\nSTATE=online\n"),
          0, 0, 0, ALLOW_INACTIVE },
        { "user-nul", BYTES(SOUND("1", "active")), BYTES("STATE=online\n\0"), 0, 0, 0, ALLOW_INACTIVE },
        { "user-too-large", BYTES(SOUND("1", "active")), BYTES("STATE=online\n"), 0, 1, 0, ALLOW_INACTIVE },
};

#endif
