/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_RESOURCES_H
#define SLPAM_RESOURCES_H

#include <stddef.h>
#include <stdint.h>

/*
 * Session resource limits, as pam_systemd takes them: strings that a
 * module earlier in the stack stores with pam_set_data() under
 * "systemd.memory_max", "systemd.tasks_max", "systemd.cpu_weight",
 * "systemd.io_weight" and "systemd.runtime_max_sec", turned into the
 * properties CreateSession carries (MemoryMax, MemoryMaxScale, TasksMax,
 * CPUWeight, IOWeight, RuntimeMaxUSec).
 *
 * The parsers accept what systemd's do (parse_size with base 1024,
 * parse_permyriad, parse_sec, cg_weight_parse) and nothing more: a value
 * the daemon would read differently from the administrator is worse than
 * one that is refused. Each returns 0 or -errno and touches its output
 * only on success. No PAM, no bus.
 */

/* "1G", "1.5G", "512M 256K", "1024": IEC suffixes (K = 1024) B K M G T P E. */
int slpam_parse_size(const char *s, uint64_t *ret);

/* "50%", "12.5%", "12.34%", "125‰", "1250‱": 0 to 10000 permyriad. */
int slpam_parse_permyriad(const char *s);

/* "3600", "1h 30min", "2.5s", "infinity": microseconds, UINT64_MAX for infinity. */
int slpam_parse_sec(const char *s, uint64_t *usec);

/*
 * Decimal digits, after optional leading space and '+'. A leading zero
 * (other than "0" itself) is refused: systemd would read "010" as octal
 * and "0x10" as hex, and refusing is better than disagreeing silently.
 */
int slpam_parse_u64(const char *s, uint64_t *ret);

/* 1 to 10000; for the CPU weight also "idle", which is 0. */
int slpam_parse_weight(const char *s, int cpu, uint64_t *ret);

/* The five values as given; NULL or "" for one not given. */
struct slpam_limits {
        const char *memory_max;
        const char *tasks_max;
        const char *cpu_weight;
        const char *io_weight;
        const char *runtime_max_sec;
};

/* One CreateSession property: a name and a value of D-Bus type 't' or 'u'. */
struct slpam_property {
        const char *name;
        char type;
        uint64_t value;
};

#define SLPAM_LIMITS_MAX 5

/* Told about each value that cannot be parsed: `key` is its PAM data name. */
typedef void (*slpam_limits_warn_fn)(void *userdata, const char *key, const char *value);

/*
 * The properties for l, in pam_systemd's order, into out (room for
 * SLPAM_LIMITS_MAX). A value that cannot be parsed is reported and left
 * out; "infinity" is sent for memory and left out for tasks and runtime,
 * as pam_systemd does (the daemon's default is no limit). Returns how many.
 */
size_t slpam_limits_properties(const struct slpam_limits *l, struct slpam_property *out,
                               slpam_limits_warn_fn warn, void *userdata);

#endif
