/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_CAPS_H
#define SLPAM_CAPS_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * Process capabilities for the session, as pam_systemd's
 * default-capability-bounding-set= and default-capability-ambient-set=
 * set them. No libcap: the module needs a name table, capget/capset and
 * three prctl()s, and a fourth library in `make check` for that would be
 * a poor trade.
 *
 * A set is a 64-bit mask, bit n for capability n; SLPAM_CAPS_UNSET means
 * "not configured", which is not the same as the empty set.
 */

#define SLPAM_CAPS_UNSET UINT64_MAX

/* The highest capability number a mask may carry: bit 63 is the UNSET marker. */
#define SLPAM_CAP_LIMIT 62

/*
 * A capability by name — "CAP_WAKE_ALARM", in any case — or by number,
 * 0 to SLPAM_CAP_LIMIT, in decimal without a leading zero (systemd would
 * read "010" as octal; this refuses it). -1 when it is neither. Names
 * are those the kernel knew when this file was written (up to
 * CAP_CHECKPOINT_RESTORE, 40); a newer one can still be given by number.
 */
int slpam_cap_from_name(const char *name);

/* The name of capability n, or NULL past the table. */
const char *slpam_cap_to_name(int n);

/* Told about each word in a list that names no capability. */
typedef void (*slpam_caps_warn_fn)(void *userdata, const char *word);

/*
 * A comma-separated list ("CAP_WAKE_ALARM,CAP_BLOCK_SUSPEND"; commas
 * because a PAM argument cannot hold a space), applied to *caps exactly as
 * pam_systemd's parse_caps() does:
 *
 *   - a leading '~' removes the listed capabilities instead of adding them;
 *   - the first capability applied to an UNSET mask starts it from the
 *     empty set, or from `all` for a '~' list;
 *   - a later argument works on the result of an earlier one;
 *   - an unknown word is reported to warn and skipped, and a list with no
 *     known word leaves *caps as it was, UNSET included.
 *
 * Empty words (",,") are skipped without a warning.
 */
void slpam_caps_parse(const char *value, uint64_t all, uint64_t *caps,
                      slpam_caps_warn_fn warn, void *userdata);

/*
 * Whether uid belongs to a regular user in systemd's classification
 * (user_record_disposition() with no user record): not root or nobody,
 * above SLPAM_SYSTEM_UID_MAX, and outside the greeter, dynamic, container
 * and foreign ranges.
 */
bool slpam_uid_is_regular(uid_t uid);

/* Every capability the running kernel knows, as a mask. */
uint64_t slpam_caps_all(void);

/* The capabilities that are ambient now. */
uint64_t slpam_caps_ambient(void);

/*
 * Makes `set` the ambient set, as systemd's capability_ambient_set_apply():
 * capabilities not in the bounding set are left out, the rest are added
 * to the inheritable set (which ambient requires) and raised, and every
 * other ambient capability is lowered. Unlike systemd the inheritable set
 * is added to, not replaced, so what pam_cap put there earlier in the
 * stack survives. One the kernel will not raise (not permitted, or
 * SECBIT_NO_CAP_AMBIENT_RAISE) changes nothing for the others. 0 or the
 * first failure's -errno.
 */
int slpam_caps_apply_ambient(uint64_t set);

/*
 * Drops every capability not in `keep` from the bounding set, and from the
 * inheritable set, as systemd's capability_bounding_set_drop(keep, false).
 * CAP_SETPCAP is raised in the effective set for the duration if it is
 * permitted, and the process's own sets are otherwise left alone. What the
 * kernel will not drop from the bounding set still leaves the inheritable
 * set, and with it the ambient one. 0 or the first failure's -errno.
 */
int slpam_caps_drop_bounding(uint64_t keep);

#endif
