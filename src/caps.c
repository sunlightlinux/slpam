/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include "caps.h"

/*
 * The UID ranges systemd classifies users by (its meson defaults), so a
 * user counts as regular here exactly when it would there. SYSTEM_UID_MAX
 * follows login.defs's SYS_UID_MAX; override it when building for a
 * distribution that moved the line.
 */
#ifndef SLPAM_SYSTEM_UID_MAX
#define SLPAM_SYSTEM_UID_MAX 999
#endif
#define GREETER_UID_MIN 0x0000ECA2u
#define GREETER_UID_MAX 0x0000ED21u
#define DYNAMIC_UID_MIN 0x0000EF00u
#define DYNAMIC_UID_MAX 0x0000FFEFu
#define CONTAINER_UID_MIN 0x00080000u
#define CONTAINER_UID_MAX (0x6FFF0000u + 0xFFFFu)
#define FOREIGN_UID_MIN 0x7FFE0000u
#define FOREIGN_UID_MAX (0x7FFE0000u + 0xFFFFu)
#define NOBODY_UID 65534u

/* <linux/capability.h>'s v3 ABI, spelled out: musl has no <sys/capability.h>. */
#define CAP_V3 0x20080522
#define CAP_SETPCAP_BIT 8

struct cap_header {
        uint32_t version;
        int pid;
};

struct cap_data {
        uint32_t effective;
        uint32_t permitted;
        uint32_t inheritable;
};

struct cap_sets {
        uint64_t effective, permitted, inheritable;
};

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_IS_SET 1
#define PR_CAP_AMBIENT_RAISE 2
#define PR_CAP_AMBIENT_LOWER 3
#endif

static const char *const names[] = {
        "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
        "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
        "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST",
        "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
        "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
        "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE",
        "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
        "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
        "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
        "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
};

int slpam_cap_from_name(const char *name)
{
        if (name == NULL || *name == '\0')
                return -1;
        if (name[strspn(name, "0123456789")] == '\0') {
                long n = 0;

                /*
                 * systemd reads "010" as octal: CAP_SETPCAP, where the
                 * line says ten. Refused, as in resources.c, rather than
                 * read differently.
                 */
                if (name[0] == '0' && name[1] != '\0')
                        return -1;

                for (const char *p = name; *p != '\0'; p++) {
                        n = n * 10 + (*p - '0');
                        if (n > SLPAM_CAP_LIMIT)
                                return -1;
                }
                return (int) n;
        }
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
                if (strcasecmp(name, names[i]) == 0)
                        return (int) i;
        return -1;
}

const char *slpam_cap_to_name(int n)
{
        return n >= 0 && (size_t) n < sizeof(names) / sizeof(names[0]) ? names[n] : NULL;
}

void slpam_caps_parse(const char *value, uint64_t all, uint64_t *caps,
                      slpam_caps_warn_fn warn, void *userdata)
{
        bool subtract = false;
        char word[64];

        if (value == NULL)
                return;
        if (*value == '~') {
                subtract = true;
                value++;
        }
        while (*value != '\0') {
                size_t len = strcspn(value, ",");
                int c;

                if (len > 0) {
                        /* Longer than any name: unknown, but say which. */
                        size_t n = len < sizeof(word) ? len : sizeof(word) - 1;

                        memcpy(word, value, n);
                        word[n] = '\0';
                        c = len < sizeof(word) ? slpam_cap_from_name(word) : -1;
                        if (c < 0) {
                                if (warn != NULL)
                                        warn(userdata, word);
                        } else {
                                uint64_t base = *caps == SLPAM_CAPS_UNSET ? (subtract ? all : 0) : *caps;
                                uint64_t bit = UINT64_C(1) << c;

                                *caps = subtract ? base & ~bit : base | bit;
                        }
                }
                value += len;
                if (*value == ',')
                        value++;
        }
}

bool slpam_uid_is_regular(uid_t uid)
{
        uint32_t u = (uint32_t) uid;

        if (u == 0 || u == NOBODY_UID || u == 65535u || u == UINT32_MAX)
                return false;
        if (u <= SLPAM_SYSTEM_UID_MAX)
                return false;
        if ((u >= GREETER_UID_MIN && u <= GREETER_UID_MAX) || (u >= DYNAMIC_UID_MIN && u <= DYNAMIC_UID_MAX))
                return false;
        if (u >= CONTAINER_UID_MIN && u <= CONTAINER_UID_MAX)
                return false;
        if (u >= FOREIGN_UID_MIN && u <= FOREIGN_UID_MAX)
                return false;
        return u <= INT32_MAX;
}

static int last_cap(void)
{
        char buf[16];
        ssize_t n;
        int fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC | O_NOCTTY);

        if (fd >= 0) {
                n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) {
                        long v;
                        char *end;

                        buf[n] = '\0';
                        v = strtol(buf, &end, 10);
                        if (end != buf && v >= 0)
                                return v > SLPAM_CAP_LIMIT ? SLPAM_CAP_LIMIT : (int) v;
                }
        }
        /* No /proc: the highest number the bounding set answers for. */
        for (int c = SLPAM_CAP_LIMIT; c > 0; c--)
                if (prctl(PR_CAPBSET_READ, (unsigned long) c, 0, 0, 0) >= 0)
                        return c;
        return 0;
}

uint64_t slpam_caps_all(void)
{
        int last = last_cap();

        return last >= 63 ? UINT64_MAX : (UINT64_C(1) << (last + 1)) - 1;
}

static int caps_get(struct cap_sets *s)
{
        struct cap_header h = { .version = CAP_V3, .pid = 0 };
        struct cap_data d[2];

        memset(d, 0, sizeof(d));
        if (syscall(SYS_capget, &h, d) < 0)
                return -errno;
        s->effective = d[0].effective | (uint64_t) d[1].effective << 32;
        s->permitted = d[0].permitted | (uint64_t) d[1].permitted << 32;
        s->inheritable = d[0].inheritable | (uint64_t) d[1].inheritable << 32;
        return 0;
}

static int caps_set(const struct cap_sets *s)
{
        struct cap_header h = { .version = CAP_V3, .pid = 0 };
        struct cap_data d[2] = {
                { (uint32_t) s->effective, (uint32_t) s->permitted, (uint32_t) s->inheritable },
                { (uint32_t) (s->effective >> 32), (uint32_t) (s->permitted >> 32),
                  (uint32_t) (s->inheritable >> 32) },
        };

        if (syscall(SYS_capset, &h, d) < 0)
                return -errno;
        return 0;
}

uint64_t slpam_caps_ambient(void)
{
        uint64_t set = 0;
        int last = last_cap();

        for (int c = 0; c <= last; c++)
                if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, (unsigned long) c, 0, 0) == 1)
                        set |= UINT64_C(1) << c;
        return set;
}

int slpam_caps_apply_ambient(uint64_t set)
{
        const uint64_t ambient = slpam_caps_ambient();
        int last = last_cap(), e = 0, r;
        struct cap_sets s = { 0 };
        uint64_t raise;

        for (int c = 0; c <= last; c++)
                if ((set >> c & 1) && prctl(PR_CAPBSET_READ, (unsigned long) c, 0, 0, 0) != 1)
                        set &= ~(UINT64_C(1) << c);

        /* Lowering takes no privilege, so it comes first: no refusal below can undo it. */
        for (int c = 0; c <= last; c++)
                if ((ambient & ~set) >> c & 1)
                        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, (unsigned long) c, 0, 0) < 0 && e == 0)
                                e = -errno;

        /* SECBIT_NO_CAP_AMBIENT_RAISE refuses one that is ambient already, too. */
        raise = set & ~ambient;
        if (raise == 0)
                return e;
        r = caps_get(&s);
        if (r < 0)
                return e != 0 ? e : r;
        /*
         * Ambient needs permitted. Without CAP_SETPCAP one that is not
         * would have the kernel refuse the whole inheritable set, the
         * others with it; with it the kernel takes any the bounding set
         * has, but one that cannot be ambient is of no use there.
         */
        if ((raise & ~s.permitted) != 0 && e == 0)
                e = -EPERM;
        raise &= s.permitted;
        if ((s.inheritable & raise) != raise) {
                s.inheritable |= raise;
                r = caps_set(&s);
                if (r < 0 && e == 0)
                        e = r;
        }
        for (int c = 0; c <= last; c++)
                if (raise >> c & 1)
                        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (unsigned long) c, 0, 0) < 0 && e == 0)
                                e = -errno;
        return e;
}

int slpam_caps_drop_bounding(uint64_t keep)
{
        const uint64_t setpcap = UINT64_C(1) << CAP_SETPCAP_BIT;
        int last = last_cap(), r = 0, k;
        struct cap_sets saved = { 0 }, s;

        k = caps_get(&saved);
        if (k < 0)
                return k;
        s = saved;
        /* PR_CAPBSET_DROP needs CAP_SETPCAP effective; borrow it if permitted. */
        if (!(saved.effective & setpcap) && (saved.permitted & setpcap)) {
                struct cap_sets with = saved;

                with.effective |= setpcap;
                (void) caps_set(&with);
        }
        for (int c = 0; c <= last; c++) {
                if (keep >> c & 1)
                        continue;
                if (prctl(PR_CAPBSET_DROP, (unsigned long) c, 0, 0, 0) < 0) {
                        int e = errno;

                        /* Not having it in the first place is as good as dropping it. */
                        if (prctl(PR_CAPBSET_READ, (unsigned long) c, 0, 0, 0) != 0 && r == 0)
                                r = -e;
                }
        }
        /* This takes no privilege, and takes them from the ambient set too. */
        s.inheritable &= keep;
        /* Restores the effective set too, CAP_SETPCAP included. */
        k = caps_set(&s);
        if (k < 0 && memcmp(&s, &saved, sizeof(s)) != 0 && r == 0)
                r = k;
        return r;
}
