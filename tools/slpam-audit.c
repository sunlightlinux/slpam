/* SPDX-License-Identifier: Apache-2.0 */

/*
 * slpam-audit — checks a system's PAM and sshd configuration for what
 * makes pam_slinit.so unsafe or ineffective, before or after it is wired
 * in. README.md, "The environment is input", gives the reasons; this
 * program checks them so nobody has to read every file in /etc/pam.d by
 * hand.
 *
 *   slpam-audit [--root DIR] [--strict] [--quiet]
 *   slpam-audit [--root DIR] --migrate
 *
 * Findings are printed as FILE:LINE: LEVEL: MESSAGE, the way a compiler
 * prints them, so an editor can jump to each. Exit status: 0 when there is
 * no error, 1 when there is one (or, with --strict, a warning), 2 when the
 * configuration could not be read at all.
 *
 * It reads; it never writes. It runs no PAM module and opens no bus, so it
 * is safe on a mounted target from an installer (--root /mnt). --migrate
 * does not write either: it prints the change that moves every stack from
 * pam_elogind.so or pam_systemd.so to pam_slinit.so as a unified diff, for
 * the administrator to read and apply with patch(1).
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <search.h>
#include <fnmatch.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include "../src/area.h"
#include "../src/context.h"
#include "../src/options.h"
#include "../src/userrecord.h"
#include "migrate.h"
#include "pamconf.h"
#include "pammod.h"
#include "pamstack.h"
#include "sshconf.h"

#define MAX_DEPTH 16        /* sshd's Include nesting, its own limit */
#define PAM_DEPTH 100       /* include nesting, for a libpam whose only limit is what the process may use */
#define MAX_LINES 100000    /* lines read for one stack, includes and all */
#define MAX_FILE (64 << 20)  /* bytes of a file; a larger one is no configuration, and no module either */
#define HEAD (64 << 10)     /* bytes looked at of a larger shared object */
#define MAX_NEEDS 100       /* libraries one shared object may name */
#define MAX_LIBRARIES 200   /* and all of those, with what they need */
#define MAX_EFFORT 10000000 /* units of work for the whole run, some tenths of a microsecond to a few: spend() */
#define MAX_TOKENS 256      /* words on one line; more is reported, not dropped silently */

enum level { NOTE, WARNING, ERROR };

static const char *const level_names[] = { "note", "warning", "error" };

/* --- findings ------------------------------------------------------------ */

struct finding {
        char *where;    /* file:line, relative to the root */
        enum level level;
        char *message;
        char *services; /* the services it was reached from, a '/' after each: no name has one */
        size_t n_services, cap_services;        /* bytes */
};

static unsigned budget;   /* lines left for the stack being loaded */
static bool budget_spent; /* and whether they ran out, reported once */
static struct finding **findings;
static void *findings_seen; /* the same, as a tree */
static size_t n_findings, cap_findings;
static const char *root = "/";
static bool oom;
static bool muted;        /* a stack is read for one thing, and its other mistakes are not a login's */

/*
 * A small file can ask for work without end: includes that fan out, a
 * library named a thousand times, a file with a hole of gigabytes. Each
 * thing the audit does counts towards one limit, far past any real system,
 * and beyond it there is no report rather than half of one.
 */
static void spend(unsigned long units)
{
        static unsigned long effort;

        effort += units;
        if (effort > MAX_EFFORT) {
                fprintf(stderr, "slpam-audit: reading this configuration would take too long: stopped, with no "
                                "report\n");
                exit(2);
        }
}

/*
 * Room for n + 1 elements in *array, growing it if needed. On failure the
 * array is left as it was, the report marked incomplete, and false returned:
 * the caller drops the element rather than the program losing what it has.
 */
static bool grow(void *array, size_t *cap, size_t n, size_t size)
{
        void **p = array;
        size_t want;
        void *q;

        if (n < *cap)
                return true;
        want = *cap > 0 ? *cap * 2 : 16;
        if (want > SIZE_MAX / size || (q = realloc(*p, want * size)) == NULL) {
                oom = true;
                return false;
        }
        *p = q;
        *cap = want;
        return true;
}

static char *xstrdup(const char *s)
{
        char *d = strdup(s);

        if (d == NULL) {
                fprintf(stderr, "slpam-audit: out of memory\n");
                exit(2);
        }
        return d;
}

/* The path as the administrator knows it: without the --root prefix. */
static const char *shown(const char *path)
{
        size_t n = strlen(root);

        if (strcmp(root, "/") != 0 && strncmp(path, root, n) == 0 && path[n] == '/')
                return path + n;
        return path;
}

/* Services are audited one after another, so one that has the finding already is the last on its list. */
static void add_service(struct finding *f, const char *service)
{
        size_t n = strlen(service);

        if (f->n_services > n && f->services[f->n_services - n - 2] == '/' &&
            strncmp(f->services + f->n_services - n - 1, service, n) == 0)
                return;
        while (f->cap_services < f->n_services + n + 2)
                if (!grow(&f->services, &f->cap_services, f->cap_services, 1))
                        return;
        /* One '/' in front too, so that the comparison above has an end. */
        if (f->n_services == 0)
                f->services[f->n_services++] = '/';
        memcpy(f->services + f->n_services, service, n);
        f->n_services += n;
        f->services[f->n_services++] = '/';
}

static int same_finding(const void *a, const void *b)
{
        const struct finding *x = a, *y = b;
        int r = strcmp(x->where, y->where);

        return r != 0 ? r : strcmp(x->message, y->message);
}

static void report(const char *file, int line, const char *service, enum level level,
                   const char *fmt, ...) __attribute__((format(printf, 5, 6)));

static void report(const char *file, int line, const char *service, enum level level,
                   const char *fmt, ...)
{
        char where[4096], *message;
        struct finding new, *f, **seen;
        va_list ap;

        if (muted)
                return;
        snprintf(where, sizeof(where), "%s:%d", shown(file), line);
        va_start(ap, fmt);
        if (vasprintf(&message, fmt, ap) < 0) {
                va_end(ap);
                oom = true;
                return;
        }
        va_end(ap);

        /* One line in a shared file is one finding, however many services reach it. */
        new = (struct finding) { .where = where, .message = message };
        seen = tfind(&new, &findings_seen, same_finding);
        if (seen != NULL) {
                f = *seen;
                free(message);
                /* An error for one of them is an error. */
                if (f->level < level)
                        f->level = level;
        } else {
                if (!grow(&findings, &cap_findings, n_findings, sizeof(*findings)) ||
                    (f = calloc(1, sizeof(*f))) == NULL) {
                        oom = true;
                        free(message);
                        return;
                }
                *f = (struct finding) { .where = xstrdup(where), .level = level, .message = message };
                findings[n_findings++] = f;
                if (tsearch(f, &findings_seen, same_finding) == NULL)
                        oom = true;
        }
        if (service != NULL)
                add_service(f, service);
}

/* Length of the valid UTF-8 sequence at s, or 0. */
static size_t utf8_len(const unsigned char *s)
{
        if (s[0] < 0x80)
                return 1;
        if (s[0] >= 0xc2 && s[0] <= 0xdf)
                return (s[1] & 0xc0) == 0x80 ? 2 : 0;
        if (s[0] >= 0xe0 && s[0] <= 0xef) {
                if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80 || (s[0] == 0xe0 && s[1] < 0xa0) ||
                    (s[0] == 0xed && s[1] > 0x9f))
                        return 0;
                return 3;
        }
        if (s[0] >= 0xf0 && s[0] <= 0xf4) {
                if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80 || (s[3] & 0xc0) != 0x80 ||
                    (s[0] == 0xf0 && s[1] < 0x90) || (s[0] == 0xf4 && s[1] > 0x8f))
                        return 0;
                return 4;
        }
        return 0;
}

/*
 * n bytes that come from the audited system, such as a file's name: what
 * a terminal would act on rather than show, and a newline, which would
 * start a finding of its own, as \\x and two digits. So is a byte that is
 * no UTF-8.
 */
static void put_text(FILE *f, const char *s, size_t n)
{
        const unsigned char *p = (const unsigned char *) s, *end = p + n;

        while (p < end) {
                const unsigned char *plain = p;
                size_t k;

                while (p < end && *p >= 0x20 && *p < 0x7f)
                        p++;
                fwrite(plain, 1, (size_t) (p - plain), f);
                if (p == end)
                        break;
                k = utf8_len(p);
                if (k == 0 || (size_t) (end - p) < k || *p < 0x20 || *p == 0x7f) {
                        fprintf(f, "\\x%02x", *p++);
                        continue;
                }
                /* U+0080 to U+009F are controls as well. */
                if (*p == 0xc2 && p[1] < 0xa0)
                        fprintf(f, "\\x%02x\\x%02x", p[0], p[1]);
                else
                        fwrite(p, 1, k, f);
                p += k;
        }
}

/* What ends the audit, about a path. */
static void die_over(const char *path, const char *why) __attribute__((noreturn));

static void die_over(const char *path, const char *why)
{
        fputs("slpam-audit: ", stderr);
        put_text(stderr, path, strlen(path));
        fprintf(stderr, ": %s\n", why);
        exit(2);
}

/* --- files under the root ------------------------------------------------ */

/*
 * Every path the audit builds is the root followed by an absolute path on
 * the audited system. With --root, an absolute symlink there — Debian's
 * /etc/pam.d is full of alternatives — must resolve inside the root, not
 * on the machine running the audit, or the audit reads the host's files
 * and reports on the wrong system. openat2(RESOLVE_IN_ROOT) does exactly
 * that. Where there is none (a kernel before 5.6, a sandbox that does not
 * know the call) the audit of another root is refused: see main().
 *
 * EAGAIN is not about the file: the kernel gives up on a path with ".." in
 * it when anything on the machine was renamed or mounted meanwhile, since
 * it cannot tell whether that led out of the root (openat2(2)). Asked
 * again it answers, within ten times on a machine where eight processes do
 * nothing but rename. Should it never, the file is not missing but unseen,
 * and there is no report to trust.
 */
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#define RESOLVE_NO_MAGICLINKS_ 0x02
#define RESOLVE_IN_ROOT_ 0x10

struct open_how_ {
        uint64_t flags;
        uint64_t mode;
        uint64_t resolve;
};

static int root_fd = -1;

static int open_in_root(const char *path, int flags)
{
        size_t n = strlen(root);
        struct open_how_ how = {
                .flags = (uint64_t) (flags | O_CLOEXEC),
                .resolve = RESOLVE_IN_ROOT_ | RESOLVE_NO_MAGICLINKS_,
        };
        int fd, tries = 0;

        spend(2);
        if (root_fd < 0 || strncmp(path, root, n) != 0 || (path[n] != '/' && path[n] != '\0'))
                fd = open(path, flags | O_CLOEXEC);
        else do
                fd = (int) syscall(SYS_openat2, root_fd, path[n] == '\0' ? "/" : path + n, &how, sizeof(how));
        while (fd < 0 && errno == EAGAIN && ++tries < 1000);
        if (fd < 0 && errno == EAGAIN)
                die_over(path, "the kernel cannot look it up while files are being renamed");
        /* Nor is a file that this process has no room for one that is not there. */
        if (fd < 0 && (errno == ENOMEM || errno == EMFILE || errno == ENFILE))
                die_over(path, strerror(errno));
        return fd;
}

static int stat_in_root(const char *path, struct stat *st)
{
        int fd = open_in_root(path, O_PATH), r, saved;

        if (fd < 0)
                return -1;
        r = fstat(fd, st);
        /* close() may set errno, and the caller asks for fstat()'s. */
        saved = errno;
        close(fd);
        errno = saved;
        return r;
}

/*
 * A regular file, open for reading. What it is is asked before it is
 * opened: opening a device or a FIFO is already an act, that starts a
 * watchdog or lets a writer go on, and a tree from elsewhere may have
 * either where a file belongs. EINVAL when it is something else.
 */
static int open_regular(const char *path, struct stat *st)
{
        int seen = open_in_root(path, O_PATH), fd, saved;
        char proc[64];

        if (seen < 0)
                return -1;
        if (fstat(seen, st) < 0 || !S_ISREG(st->st_mode)) {
                close(seen);
                errno = EINVAL;
                return -1;
        }
        /* The same file, whatever has the name by now. */
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", seen);
        fd = open(proc, O_RDONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0 && errno == ENOENT)          /* no /proc here */
                fd = open_in_root(path, O_RDONLY | O_NOCTTY | O_NONBLOCK);
        saved = errno;
        close(seen);
        if (fd >= 0 && (fstat(fd, st) < 0 || !S_ISREG(st->st_mode))) {
                close(fd);
                fd = -1;
                saved = EINVAL;
        }
        errno = saved;
        return fd;
}

static FILE *fopen_in_root(const char *path)
{
        struct stat st;
        int fd = open_regular(path, &st);
        FILE *f;

        if (fd < 0)
                return NULL;
        if (st.st_size > MAX_FILE) {
                close(fd);
                errno = EFBIG;
                return NULL;
        }
        spend((unsigned long) st.st_size / 128);
        f = fdopen(fd, "r");
        if (f == NULL) {
                /* close() may set errno, and the caller reports fdopen()'s. */
                int saved = errno;

                close(fd);
                oom = oom || saved == ENOMEM;
                errno = saved;
        }
        return f;
}

static DIR *opendir_in_root(const char *path)
{
        int fd = open_in_root(path, O_RDONLY | O_DIRECTORY);
        DIR *d;

        if (fd < 0)
                return NULL;
        d = fdopendir(fd);
        if (d == NULL) {
                int saved = errno;

                close(fd);
                oom = oom || saved == ENOMEM;
                errno = saved;
        }
        return d;
}

/* --- PAM configuration --------------------------------------------------- */

struct pamline {
        char *file;
        int lineno;
        bool dash;      /* "-session": no complaint if the module is missing */
        char *control;
        char *module;   /* the basename */
        char *path;     /* the module as the line names it */
        size_t handler; /* its place in the stack's handlers */
        char **args;
        int nargs;
};

/* Where a handler comes from and, for a line libpam fails, what is wrong with it. */
struct origin {
        char *file;
        int lineno;
        char *problem;  /* NULL when nothing is, or when it was reported where it was found */
        bool slinit;    /* pam_slinit.so itself */
};

struct stack {
        struct pamline *lines;          /* what registers and conflicts: no "-" line without its module */
        size_t n, cap;
        struct pam_handler *handlers;   /* what libpam runs, all of it */
        size_t n_handlers, cap_handlers;
        struct origin *origins;         /* one for each handler */
        size_t n_origins, cap_origins;
        bool login;                     /* the service's own lines name what a login goes through */
        bool names_slinit;              /* and pam_slinit.so, a module it replaces, or a misspelling of one */
        bool fell;                      /* they have none of this type: the stack is that of "other" */
        bool unusable;                  /* libpam gives up on the service, or the audit did on the
                                         * stack; reported where it happened */
};

static void stack_free(struct stack *s)
{
        for (size_t i = 0; i < s->n; i++) {
                free(s->lines[i].file);
                free(s->lines[i].control);
                free(s->lines[i].module);
                free(s->lines[i].path);
                for (int k = 0; k < s->lines[i].nargs; k++)
                        free(s->lines[i].args[k]);
                free(s->lines[i].args);
        }
        free(s->lines);
        for (size_t i = 0; i < s->n_origins; i++) {
                free(s->origins[i].file);
                free(s->origins[i].problem);
        }
        free(s->origins);
        free(s->handlers);
        *s = (struct stack) { 0 };
}

/* path, an absolute one on the audited system, under the root. The caller frees it. */
static char *rooted(const char *path)
{
        char *p;

        if (asprintf(&p, "%s%s", strcmp(root, "/") == 0 ? "" : root, path) < 0) {
                oom = true;
                return NULL;
        }
        return p;
}

static const char *basename_of(const char *path)
{
        const char *slash = strrchr(path, '/');

        return slash != NULL ? slash + 1 : path;
}

/*
 * Where the audited system keeps libraries, and modules in security/
 * there: Debian's directories for one kind of machine each, whichever it
 * has, then the ones the others use. In that order the dynamic linkers of
 * both look.
 */
#define MAX_LIB_DIRS 64
static char *lib_dirs[MAX_LIB_DIRS];
static size_t n_lib_dirs;

static int compare_names(const void *a, const void *b)
{
        return strcmp(*(char *const *) a, *(char *const *) b);
}

static void find_lib_dirs(void)
{
        static const char *const usual[] = { "/usr/lib64", "/lib64", "/usr/lib", "/lib" };
        const size_t n_usual = sizeof(usual) / sizeof(usual[0]);

        /* "x86_64-linux-gnu"; Debian before /usr was merged has them in /lib too. */
        for (size_t i = 2; i < n_usual; i++) {
                char *path = rooted(usual[i]);
                DIR *dh = path != NULL ? opendir_in_root(path) : NULL;
                struct dirent *e;

                free(path);
                while (dh != NULL && (e = readdir(dh)) != NULL && n_lib_dirs < MAX_LIB_DIRS - n_usual) {
                        const int fd = dirfd(dh);
                        struct stat st;

                        if (fd < 0 || strstr(e->d_name, "-linux-") == NULL)
                                continue;
                        /* Not the dynamic linker, ld-linux-x86-64.so.2, where it is in /usr/lib;
                         * a link is followed under the root, when something is looked for in it. */
                        if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 ||
                            (!S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)))
                                continue;
                        if (asprintf(&path, "%s/%s", usual[i], e->d_name) < 0) {
                                oom = true;
                                break;
                        }
                        lib_dirs[n_lib_dirs++] = path;
                }
                if (dh != NULL)
                        closedir(dh);
        }
        qsort(lib_dirs, n_lib_dirs, sizeof(*lib_dirs), compare_names);
        for (size_t i = 0; i < n_usual; i++)
                lib_dirs[n_lib_dirs++] = xstrdup(usual[i]);
}

/*
 * What the audited system's libpam was built with. Each build looks for
 * modules in the one directory it was configured with, and Debian's in a
 * second; each has its own list of pam.d directories; and only Debian's
 * knows "@include" and leaves pam_setcred() alone when a control jumps
 * (031_pam_include, 045_pam_dispatch_jump_is_ignore). All but the last is
 * in the strings of the library, and the last goes with "@include".
 *
 * Where there is no libpam to ask, as in a tree that holds only
 * configuration: the usual directories, and Debian's where there is an /etc/debian_version.
 *
 * Linux-PAM 1.6.0 changed how libpam reads its files. Which way this one
 * does is in the library too, and not taken from a version, which it does
 * not have in it and a distribution's patches would belie.
 */
enum since_1_6 { UNKNOWN, NO, YES };

static struct {
        struct elf_file elf;    /* its kind, an order of 0 when there is none; the data is gone */
        bool debian;
        bool at_include;
        char *modules[MAX_LIB_DIRS + 1];
        size_t n_modules;
        char *isa;              /* what "$ISA" in a module's path stands for */
        char *conf[4];
        size_t n_conf;
        enum since_1_6 counts_includes; /* they nest to PAM_LEVELS, as substacks do; before, without end */
        enum since_1_6 bounds_jumps;    /* one too large for an int is an error; before, it wrapped */
        enum since_1_6 whole_lines;     /* of any length, and see tools/pamconf.c */
} libpam;

/*
 * What is UNKNOWN is taken for NO, and in a second reading of each service
 * for YES. The findings of the two are put together, so that what either
 * libpam refuses is an error.
 */
static bool second_reading;

static bool since_1_6(enum since_1_6 known)
{
        return known == YES || (known == UNKNOWN && second_reading);
}

/* Who does what libpam did before, in a finding. */
static const char *older(enum since_1_6 known)
{
        return known == NO ? "libpam" : "Linux-PAM before 1.6, if that is what is used,";
}

/*
 * The file a service or an include names: the first that libpam can open,
 * in /etc/pam.d, then the directories a package installs to. That may be a
 * directory or /dev/null, which it opens and reads nothing from. A name
 * that starts with a '/' is a path, under the root.
 */
static char *service_path(const char *name, struct stat *st)
{
        for (size_t i = 0; i < (name[0] == '/' ? 1 : libpam.n_conf); i++) {
                char *path;

                if (asprintf(&path, "%s%s%s%s", strcmp(root, "/") == 0 ? "" : root,
                             name[0] == '/' ? "" : libpam.conf[i], name[0] == '/' ? "" : "/", name) < 0) {
                        oom = true;
                        return NULL;
                }
                if (stat_in_root(path, st) == 0)
                        return path;
                free(path);
        }
        return NULL;
}

/* Opened, and nothing read from it. */
static bool reads_empty(const struct stat *st)
{
        return S_ISDIR(st->st_mode) || S_ISCHR(st->st_mode);
}

/*
 * The bytes of a regular file, all of them or, past MAX_FILE, no more than
 * the first `most`; NULL, with errno, when it cannot be read.
 */
static unsigned char *read_object(const char *path, size_t most, size_t *len, struct stat *st)
{
        int fd = open_regular(path, st), saved;
        unsigned char *data = NULL;
        size_t want;
        ssize_t n = 0;

        *len = 0;
        if (fd < 0)
                return NULL;
        want = st->st_size > MAX_FILE ? most : (size_t) st->st_size;
        spend(want / 512);
        if (st->st_size > MAX_FILE && most == 0)
                errno = EFBIG;
        else if ((data = malloc(want + 1)) == NULL)
                oom = true;
        else {
                while (*len < want && (n = read(fd, data + *len, want - *len)) > 0)
                        *len += (size_t) n;
                if (n < 0) {
                        saved = errno;
                        free(data);
                        data = NULL;
                        errno = saved;
                }
        }
        saved = errno;
        close(fd);
        errno = saved;
        return data;
}

static bool ends_with(const char *s, const char *end)
{
        size_t n = strlen(s), k = strlen(end);

        return n >= k && strcmp(s + n - k, end) == 0;
}

/* The strings libpam was built with. False when it does not say where its modules are. */
static bool read_libpam(const struct elf_file *f)
{
        const char *str, *base;
        char *dir;
        size_t at = 0;

        while ((str = elf_next_string(f, &at)) != NULL) {
                if (strcmp(str, "@include") == 0)
                        libpam.debian = libpam.at_include = true;
                /* What it logs at the limit. */
                else if (strcmp(str, "maximum level of inclusions reached") == 0)
                        libpam.counts_includes = YES;
                else if (strcmp(str, "maximum level of substacks reached") == 0)
                        libpam.counts_includes = NO;
                /* And of a control; the second is in both. */
                else if (strcmp(str, "expecting smaller jump number") == 0)
                        libpam.bounds_jumps = YES;
                else if (strcmp(str, "expecting jump number") == 0 && libpam.bounds_jumps == UNKNOWN)
                        libpam.bounds_jumps = NO;
                /* What it calls to read a line. The older one has getline() too, for /etc/passwd. */
                else if (strcmp(str, "fgets") == 0 || strcmp(str, "__fgets_chk") == 0)
                        libpam.whole_lines = NO;
                else if ((strcmp(str, "getline") == 0 || strcmp(str, "__getdelim") == 0) &&
                         libpam.whole_lines == UNKNOWN)
                        libpam.whole_lines = YES;
                else if (str[0] == '/' && ends_with(str, "/security/") && libpam.n_modules == 0) {
                        libpam.modules[libpam.n_modules++] = xstrdup(str);
                        libpam.modules[0][strlen(str) - 1] = '\0';
                } else if (str[0] == '/' && ends_with(str, "/security") && libpam.isa == NULL)
                        libpam.isa = xstrdup(str);
                else if (str[0] == '/' && ends_with(str, "/pam.d/%s") && strcmp(str, "/etc/pam.d/%s") != 0 &&
                         strcmp(str, "/usr/lib/pam.d/%s") != 0 &&
                         libpam.n_conf < sizeof(libpam.conf) / sizeof(libpam.conf[0])) {
                        /* --enable-vendordir: after the other two. */
                        dir = xstrdup(str);
                        dir[strlen(dir) - 3] = '\0';
                        libpam.conf[libpam.n_conf++] = dir;
                }
        }
        if (libpam.n_modules == 0)
                return false;
        if (libpam.isa != NULL) {
                /* lib_security_multiarch_compat: a module not found in the first is looked for here. */
                if (libpam.debian)
                        libpam.modules[libpam.n_modules++] = xstrdup(libpam.isa);
                return true;
        }
        /* configure.ac makes it of the last part of libdir. */
        dir = xstrdup(libpam.modules[0]);
        dir[strlen(dir) - strlen("/security")] = '\0';
        base = basename_of(dir);
        if (asprintf(&libpam.isa, "../../%s/security", base) < 0) {
                libpam.isa = NULL;
                oom = true;
        }
        free(dir);
        return true;
}

/* Whether path, on the audited system, exists. */
static bool exists(const char *path, bool directory)
{
        char *p = rooted(path);
        struct stat st;
        bool r = p != NULL && stat_in_root(p, &st) == 0 && (!directory || S_ISDIR(st.st_mode));

        free(p);
        return r;
}

/* The kind of the programs people log in with, or of the shell: an order of 0 when there is none. */
static struct elf_file kind_of_programs(void)
{
        static const char *const programs[] = {
                "/usr/bin/login", "/bin/login", "/usr/bin/su", "/bin/su", "/usr/sbin/sshd", "/usr/bin/sudo", "/bin/sh",
        };
        struct elf_file f = { 0 };

        for (size_t i = 0; f.order == 0 && i < sizeof(programs) / sizeof(programs[0]); i++) {
                char *path = rooted(programs[i]);
                unsigned char *d;
                struct stat st;
                size_t len;

                d = path != NULL ? read_object(path, HEAD, &len, &st) : NULL;
                /* False for a program that is no shared object, which will do here. */
                if (d != NULL)
                        elf_open(&f, d, len);
                free(d);
                free(path);
        }
        f.data = NULL;
        return f;
}

/* Something has the name path, if only a link that leads nowhere. */
static bool named(const char *path)
{
        int fd = open_in_root(path, O_PATH | O_NOFOLLOW);

        if (fd >= 0)
                close(fd);
        return fd >= 0;
}

/*
 * The libpam that the programs of the audited system load: of several, one
 * of their kind, in the first directory; where there is no program to go
 * by, the 64-bit one. What the audit assumes where that cannot be told is
 * said, since it decides which modules count as installed.
 */
static void find_libpam(void)
{
        struct elf_file programs;
        unsigned char *data = NULL;
        char *bad = NULL, *at = NULL, *etc = rooted("/etc/pam.d");
        const char *problem = NULL;
        bool found = false, kinds = false;

        libpam.conf[libpam.n_conf++] = xstrdup("/etc/pam.d");
        libpam.conf[libpam.n_conf++] = xstrdup("/usr/lib/pam.d");
        find_lib_dirs();
        programs = kind_of_programs();
        for (size_t i = 0; i < n_lib_dirs; i++) {
                const char *why = NULL;
                struct elf_file f;
                unsigned char *d;
                struct stat st;
                size_t len;
                char *path;
                bool better;

                if (asprintf(&path, "%s%s/libpam.so.0", strcmp(root, "/") == 0 ? "" : root, lib_dirs[i]) < 0) {
                        oom = true;
                        break;
                }
                d = read_object(path, 0, &len, &st);
                if (d == NULL)
                        /* ENOTDIR: a link named like a directory of libraries leads to a file. */
                        why = errno == EINVAL ? "is not a regular file" : errno == ENOTDIR ? "" :
                              errno != ENOENT ? "cannot be read" : named(path) ? "is a link that leads nowhere" : "";
                else if (!elf_open(&f, d, len))
                        why = "is not a shared object";
                else
                        why = elf_problem(&f, len);
                if (why != NULL) {
                        if (*why != '\0' && bad == NULL) {
                                bad = path;
                                path = NULL;
                                problem = why;
                        }
                        free(path);
                        free(d);
                        continue;
                }
                kinds = kinds || (data != NULL && !elf_same_kind(&f, &libpam.elf));
                better = data == NULL ||
                         (programs.order != 0 ? elf_same_kind(&f, &programs) && !elf_same_kind(&libpam.elf, &programs) :
                                                f.class > libpam.elf.class);
                if (better) {
                        free(data);
                        free(at);
                        data = d;
                        at = path;
                        libpam.elf = f;
                } else {
                        free(d);
                        free(path);
                }
        }
        if (data != NULL)
                found = read_libpam(&libpam.elf);
        free(data);
        libpam.elf.data = NULL;
        /* Beside one that is in order; without one, below. */
        if (found && bad != NULL)
                report(bad, 0, NULL,
                       programs.order != 0 && !elf_same_kind(&libpam.elf, &programs) ? ERROR : WARNING,
                       "libpam %s: a program that gets this one does not start", problem);
        if (found && programs.order != 0 && !elf_same_kind(&libpam.elf, &programs))
                report(at, 0, NULL, WARNING,
                       "this libpam is for another kind of machine than the programs here, and none in order is "
                       "for theirs: modules were looked for where this one does");
        else if (found && programs.order == 0 && kinds)
                report(at, 0, NULL, NOTE,
                       "of the libpams here, for more than one kind of machine, this one was taken: there is no "
                       "program to tell which is used");
        if (!found) {
                libpam.elf = (struct elf_file) { 0 };
                libpam.debian = exists("/etc/debian_version", false);
                /* With neither, nothing says whose libpam will read these files. */
                libpam.at_include = libpam.debian || !exists("/etc/os-release", false);
                for (size_t i = 0; i < n_lib_dirs; i++) {
                        char *dir;

                        if (asprintf(&dir, "%s/security", lib_dirs[i]) < 0) {
                                oom = true;
                                break;
                        }
                        if (exists(dir, true))
                                libpam.modules[libpam.n_modules++] = dir;
                        else
                                free(dir);
                }
                free(libpam.isa);
                libpam.isa = xstrdup(libpam.debian ? "/usr/lib/security" :
                                     exists("/usr/lib64/security", true) ? "../../lib64/security" :
                                                                           "../../lib/security");
                if (at != NULL)
                        report(at, 0, NULL, WARNING, "this libpam does not say where it looks for modules: %s",
                               libpam.n_modules > 0 ? "they were looked for in every usual directory" :
                                                      "they were not checked");
                else if (bad != NULL)
                        report(bad, 0, NULL, strcmp(problem, "cannot be read") == 0 ? WARNING : ERROR,
                               "libpam %s%s; modules were %s", problem,
                               strcmp(problem, "cannot be read") == 0 ? "" : ": no program that uses it starts",
                               libpam.n_modules > 0 ? "looked for in every usual directory" : "not checked");
                else if (etc != NULL)
                        report(etc, 0, NULL, libpam.n_modules > 0 || programs.order != 0 ? WARNING : NOTE,
                               "no libpam.so.0 was found under the root: modules were %s",
                               libpam.n_modules > 0 ? "looked for in every usual directory" : "not checked");
        }
        free(at);
        free(bad);
        free(etc);
}

static void forget_libpam(void)
{
        for (size_t i = 0; i < libpam.n_modules; i++)
                free(libpam.modules[i]);
        for (size_t i = 0; i < libpam.n_conf; i++)
                free(libpam.conf[i]);
        free(libpam.isa);
        for (size_t i = 0; i < n_lib_dirs; i++)
                free(lib_dirs[i]);
}

/* --- modules ------------------------------------------------------------- */

/* What libpam looks up in a module; auth lines use the first two. */
static const char *const functions[] = {
        "pam_sm_authenticate", "pam_sm_setcred", "pam_sm_acct_mgmt", "pam_sm_open_session",
};
enum { AUTHENTICATE, SETCRED, ACCT_MGMT, OPEN_SESSION, N_FUNCTIONS };

/* A shared object, module or library, looked into once whatever its names. */
struct object {
        dev_t dev;
        ino_t ino;
        const char *unusable;           /* why libpam cannot load it */
        const char *unseen;             /* why the audit does not know */
        struct elf_file elf;            /* its kind; the data is gone */
        int has[N_FUNCTIONS];           /* 1, 0, or -1: cannot tell */
        char **needs;
        size_t n_needs;
        bool needs_more;                /* than the audit looks at */
        unsigned long search;           /* the last search that came by */
};

/* A file a line may name as its module. */
struct module {
        char *path;
        bool there;
        const char *unusable, *unseen;
        int has[N_FUNCTIONS];           /* it, or a library it needs */
};

/* A library by the name others need it by, and for which kind of them. */
struct library {
        char *name;
        struct object *object;          /* NULL when there is none */
};

static void *objects, *modules, *libraries;

static int same_object(const void *a, const void *b)
{
        const struct object *x = a, *y = b;

        if (x->dev != y->dev)
                return x->dev < y->dev ? -1 : 1;
        return x->ino == y->ino ? 0 : x->ino < y->ino ? -1 : 1;
}

/* Both start with their name. */
static int same_name(const void *a, const void *b)
{
        return strcmp(*(char *const *) a, *(char *const *) b);
}

/* What the bytes of an object say. */
static void look_into(struct object *o, const char *path)
{
        unsigned char *data;
        const char *name;
        size_t len, at = 0, cap = 0;
        struct stat st;

        data = read_object(path, HEAD, &len, &st);
        if (data == NULL) {
                o->unseen = "cannot be read";
                return;
        }
        if (!elf_open(&o->elf, data, len))
                o->unusable = "is not a shared object";
        else if ((o->unusable = elf_problem(&o->elf, (uint64_t) st.st_size)) != NULL)
                ;
        else if (st.st_size > MAX_FILE)
                o->unseen = "is larger than 64 MiB";
        else {
                for (int i = 0; i < N_FUNCTIONS; i++)
                        o->has[i] = elf_defines(&o->elf, functions[i]);
                while (!o->needs_more && (name = elf_next_needed(&o->elf, &at)) != NULL)
                        if (o->n_needs == MAX_NEEDS)
                                o->needs_more = true;
                        else if (grow(&o->needs, &cap, o->n_needs, sizeof(*o->needs)))
                                o->needs[o->n_needs++] = xstrdup(name);
        }
        o->elf.data = NULL;
        free(data);
}

/* The object at path, under the root. NULL when nothing is there, or when out of memory. */
static struct object *object_at(const char *path)
{
        struct object key, *o, **seen;
        struct stat st;

        if (stat_in_root(path, &st) < 0)
                return NULL;
        key.dev = st.st_dev;
        key.ino = st.st_ino;
        seen = tfind(&key, &objects, same_object);
        if (seen != NULL)
                return *seen;
        o = calloc(1, sizeof(*o));
        if (o == NULL) {
                oom = true;
                return NULL;
        }
        o->dev = st.st_dev;
        o->ino = st.st_ino;
        if (tsearch(o, &objects, same_object) == NULL) {
                oom = true;
                free(o);
                return NULL;
        }
        for (int i = 0; i < N_FUNCTIONS; i++)
                o->has[i] = -1;
        if (S_ISDIR(st.st_mode))
                o->unusable = "is a directory";
        else if (!S_ISREG(st.st_mode))
                o->unusable = "is not a regular file";
        else if (st.st_size == 0)
                o->unusable = "is an empty file";
        else
                look_into(o, path);
        return o;
}

/* The library `name` that an object of f's kind gets, where distributions keep them. */
static struct object *find_library(const char *name, const struct elf_file *f)
{
        struct library key, *l, **seen;

        if (asprintf(&key.name, "%u %u %u %s", f->class, f->order, f->machine, name) < 0) {
                oom = true;
                return NULL;
        }
        seen = tfind(&key, &libraries, same_name);
        if (seen != NULL) {
                free(key.name);
                return (*seen)->object;
        }
        l = calloc(1, sizeof(*l));
        if (l != NULL)
                l->name = key.name;
        if (l == NULL || tsearch(l, &libraries, same_name) == NULL) {
                oom = true;
                free(key.name);
                free(l);
                return NULL;
        }
        for (size_t d = 0; l->object == NULL && d < n_lib_dirs && strchr(name, '/') == NULL; d++) {
                struct object *o;
                char *path;

                if (asprintf(&path, "%s%s/%s", strcmp(root, "/") == 0 ? "" : root, lib_dirs[d], name) < 0) {
                        oom = true;
                        break;
                }
                o = object_at(path);
                free(path);
                if (o != NULL && o->unusable == NULL && elf_same_kind(&o->elf, f))
                        l->object = o;
        }
        return l->object;
}

/*
 * Whether dlsym() finds the function in o: it looks in the libraries o
 * needs as well, and in what those need. -1 when one cannot be looked into.
 */
static int defines(struct object *o, int function)
{
        static unsigned long search;
        struct object *queue[MAX_LIBRARIES] = { o };
        bool unknown = false;
        size_t n = 1;

        o->search = ++search;
        for (size_t i = 0; i < n; i++) {
                if (queue[i]->has[function] == 1)
                        return 1;
                unknown = unknown || queue[i]->has[function] < 0 || queue[i]->needs_more;
                for (size_t k = 0; k < queue[i]->n_needs; k++) {
                        const char *name = queue[i]->needs[k];
                        struct object *lib;

                        spend(1);
                        /* These have none, and every module needs them. */
                        if (strcmp(name, "libc.so.6") == 0 || strcmp(name, "libpam.so.0") == 0 ||
                            strncmp(name, "ld-linux", 8) == 0 || strncmp(name, "libc.musl-", 10) == 0)
                                continue;
                        lib = find_library(name, &o->elf);
                        if (lib == NULL || (lib->search != search && n == MAX_LIBRARIES))
                                unknown = true;
                        else if (lib->search != search) {
                                lib->search = search;
                                queue[n++] = lib;
                        }
                }
        }
        return unknown ? -1 : 0;
}

/* The module at path, on the audited system. NULL when out of memory. */
static const struct module *look_at(const char *path)
{
        struct module key = { .path = (char *) path }, *m, **seen;
        struct object *o;
        char *p;

        seen = tfind(&key, &modules, same_name);
        if (seen != NULL)
                return *seen;
        p = rooted(path);
        m = p != NULL ? calloc(1, sizeof(*m)) : NULL;
        if (m == NULL) {
                oom = true;
                free(p);
                return NULL;
        }
        m->path = xstrdup(path);
        if (tsearch(m, &modules, same_name) == NULL) {
                oom = true;
                free(m->path);
                free(m);
                free(p);
                return NULL;
        }
        o = object_at(p);
        free(p);
        m->there = o != NULL;
        m->unseen = o != NULL ? o->unseen : NULL;
        for (int i = 0; i < N_FUNCTIONS; i++)
                m->has[i] = -1;
        if (o == NULL)
                m->unusable = "is not installed";
        else if (o->unusable != NULL)
                m->unusable = o->unusable;
        /* An order of 0 is one that was not looked into. */
        else if (o->elf.order != 0) {
                if (libpam.elf.order != 0 && !elf_same_kind(&o->elf, &libpam.elf))
                        m->unusable = "is built for another kind of machine than libpam";
                else
                        for (int i = 0; i < N_FUNCTIONS; i++)
                                m->has[i] = defines(o, i);
        }
        return m;
}

static void forget_object(void *p)
{
        struct object *o = p;

        for (size_t i = 0; i < o->n_needs; i++)
                free(o->needs[i]);
        free(o->needs);
        free(o);
}

/* A struct module or library. */
static void forget_named(void *p)
{
        free(*(char **) p);
        free(p);
}

static void forget_nothing(void *p)
{
        (void) p;
}

static void forget_modules(void)
{
        tdestroy(modules, forget_named);
        tdestroy(libraries, forget_named);
        tdestroy(objects, forget_object);
}

/*
 * The module libpam loads for a line that names `module`, or, when there is
 * none it can load, one that says why. NULL when that cannot be told: no
 * module directory under the root at all, as in a tree that holds only
 * configuration.
 */
static const struct module *find_module(const char *module)
{
        const char *at = strstr(module, "$ISA");
        const struct module *best = NULL;
        size_t dirs = module[0] == '/' ? 1 : libpam.n_modules;

        /* Again with "$ISA" replaced, where the path as written leads nowhere. */
        for (int replaced = 0; replaced < (at != NULL ? 2 : 1); replaced++)
                for (size_t i = 0; i < dirs; i++) {
                        const struct module *m;
                        char *path;

                        if (asprintf(&path, "%s%s%.*s%s%s", module[0] == '/' ? "" : libpam.modules[i],
                                     module[0] == '/' ? "" : "/",
                                     replaced ? (int) (at - module) : (int) strlen(module), module,
                                     replaced && libpam.isa != NULL ? libpam.isa : "", replaced ? at + 4 : "") < 0) {
                                oom = true;
                                return NULL;
                        }
                        m = look_at(path);
                        free(path);
                        if (m == NULL || m->unusable == NULL)
                                return m;
                        if (best == NULL || (m->there && !best->there))
                                best = m;
                }
        return libpam.n_modules > 0 ? best : NULL;
}

static void add_line(struct stack *out, const char *file, int lineno, bool dash, const char *control,
                     const char *module, char **args, int nargs)
{
        struct pamline *l;

        if (!grow(&out->lines, &out->cap, out->n, sizeof(*out->lines)))
                return;
        l = &out->lines[out->n++];
        memset(l, 0, sizeof(*l));
        l->file = xstrdup(file);
        l->lineno = lineno;
        l->dash = dash;
        l->control = xstrdup(control);
        l->module = xstrdup(basename_of(module));
        l->path = xstrdup(module);
        l->handler = out->n_handlers - 1;
        if (nargs > 0 && (l->args = calloc((size_t) nargs, sizeof(*l->args))) == NULL)
                oom = true;
        for (int k = 0; l->args != NULL && k < nargs; k++)
                l->args[l->nargs++] = xstrdup(args[k]);
}

/* A line libpam runs. The problem, if any, is printf-formatted. */
static void add_handler(struct stack *out, const char *file, int lineno, const struct pam_handler *h,
                        const char *fmt, ...) __attribute__((format(printf, 5, 6)));

static void add_handler(struct stack *out, const char *file, int lineno, const struct pam_handler *h,
                        const char *fmt, ...)
{
        char *problem = NULL;
        va_list ap;

        if (!grow(&out->handlers, &out->cap_handlers, out->n_handlers, sizeof(*out->handlers)) ||
            !grow(&out->origins, &out->cap_origins, out->n_origins, sizeof(*out->origins)))
                return;
        if (fmt != NULL) {
                va_start(ap, fmt);
                if (vasprintf(&problem, fmt, ap) < 0) {
                        problem = NULL;
                        oom = true;
                }
                va_end(ap);
        }
        out->handlers[out->n_handlers++] = *h;
        out->origins[out->n_origins++] = (struct origin) { .file = xstrdup(file), .lineno = lineno,
                                                           .problem = problem };
}

/* A line that fails whatever the control says: an include that led nowhere, a line cut short. */
static struct pam_handler broken_line(int level)
{
        struct pam_handler h = { .kind = HANDLER_MUST_FAIL, .answer = ANSWER_PERM_DENIED, .level = level,
                                 .unread = true };

        for (int i = 0; i < PAM_ANSWERS; i++)
                h.actions[i] = ACTION_BAD;
        return h;
}

/*
 * libpam gives up on the whole configuration over a module it can make no
 * name of: nothing between the last '/' and the last '.', or "?".
 */
static bool nameless(const char *module)
{
        const char *name = basename_of(module), *dot = strrchr(name, '.');
        size_t n = dot != NULL ? (size_t) (dot - name) : strlen(name);

        return n == 0 || (n == 1 && *name == '?');
}

static bool replaced_by_slinit(const char *module)
{
        return strcmp(module, "pam_elogind.so") == 0 || strcmp(module, "pam_systemd.so") == 0;
}

/*
 * How many letters module is from the one called name, whatever the case
 * and with or without ".so"; 99 for far.
 */
static unsigned distance(const char *module, const char *name)
{
        size_t n = strlen(module), k = strlen(name);
        unsigned row[32];

        n -= n > 3 && strcasecmp(module + n - 3, ".so") == 0 ? 3 : 0;
        if (k >= sizeof(row) / sizeof(row[0]) || n > k + 2)
                return 99;
        for (size_t j = 0; j <= k; j++)
                row[j] = (unsigned) j;
        for (size_t i = 1; i <= n; i++) {
                unsigned corner = row[0];

                row[0] = (unsigned) i;
                for (size_t j = 1; j <= k; j++) {
                        unsigned best = corner + (tolower((unsigned char) module[i - 1]) != name[j - 1]);

                        corner = row[j];
                        if (row[j] + 1 < best)
                                best = row[j] + 1;
                        if (row[j - 1] + 1 < best)
                                best = row[j - 1] + 1;
                        row[j] = best;
                }
        }
        return row[k];
}

/*
 * pam_slinit.so, or a module it replaces, or what was meant to be one, two
 * letters away at most: "pam_slnit.so", "pam_slinit", "pam_slinit.so" and a
 * carriage return. No module of Linux-PAM or of a distribution is that
 * close to one of the three, but "pam_limit.so" was meant for another.
 */
static bool names_registrar(const char *module)
{
        const char *name = basename_of(module);
        unsigned n = distance(name, "pam_slinit");

        return (n <= 2 && n <= distance(name, "pam_limits")) || distance(name, "pam_elogind") <= 2 ||
               distance(name, "pam_systemd") <= 2;
}

/* The stacks Void and Sunlight log people in through, which the services there include. */
static bool login_include(const char *name)
{
        name = basename_of(name);
        return strcmp(name, "system-login") == 0 || strcmp(name, "system-local-login") == 0 ||
               strcmp(name, "system-remote-login") == 0;
}

/* Modules that say something of the user or the service, and may as well say no. */
static bool is_gate(const char *name)
{
        static const char *const gates[] = {
                "pam_succeed_if.so", "pam_usertype.so", "pam_localuser.so", "pam_rootok.so", "pam_listfile.so",
                "pam_wheel.so",
        };

        for (size_t i = 0; i < sizeof(gates) / sizeof(gates[0]); i++)
                if (strcmp(name, gates[i]) == 0)
                        return true;
        return false;
}

/* The line was cut out of a file with DOS line ends, which is reported once for the file. */
static bool dos(const char *word)
{
        return word != NULL && strchr(word, '\r') != NULL;
}

/* A line, its newline still on it, whose last word ends in a carriage return. */
static bool ends_in_cr(const char *line)
{
        size_t n = strlen(line);

        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == ' ' || line[n - 1] == '\t'))
                n--;
        return n > 0 && line[n - 1] == '\r';
}

/* A file being read: which stack is wanted, for whom, and how deep in includes. */
struct loading {
        const char *type;
        const char *service;
        struct stack *out;
        bool any;       /* libpam takes lines of every type here: the service's own file, and what
                         * that takes in with @include */
        int depth;      /* files */
        int level;      /* substacks */
        const char *path;               /* the file that includes this one, and so on outwards */
        const struct loading *outer;
};

/*
 * Whether reading path here is a loop. libpam loads all of a service's
 * files in pam_start(), before any control counts, and before 1.6 follows
 * the loop until the process has no more open files, which fails that
 * include, or no more stack, which kills it: which one comes first is up to
 * the limits the login program runs with. A substack in the loop ends it at
 * PAM_LEVELS. Since 1.6 so does an include, and only the last line fails.
 */
static bool loops(const struct loading *l, const char *path)
{
        for (const struct loading *o = l; o != NULL; o = o->outer)
                if (o->outer != NULL && o->outer->level == l->level && strcmp(o->path, path) == 0)
                        return true;
        return false;
}

/* pam_read_line() and pam_strtok(): tools/pamconf.c, ported from libpam. */

/*
 * The lines of l->type in service `name`, in the order PAM runs them, with
 * `include` and `substack` (and Debian's `@include`) followed. A loop or
 * a missing file is reported where it is named. False where libpam stops
 * reading the file.
 */
static bool load_file(const char *name, const struct loading *l, const char *from, int from_line)
{
        struct pam_reader lines = { .whole_lines = since_1_6(libpam.whole_lines) };
        char *path;
        int first = 0, x;
        struct stack *out = l->out;
        bool ok = true, crlf = false;
        struct stat st;
        FILE *f;

        if (l->depth > PAM_DEPTH) {
                report(from, from_line, l->service, ERROR, "includes nest deeper than %d: not checked further",
                       PAM_DEPTH);
                out->unusable = true;
                return true;
        }
        /* Nesting is bounded above; a file that includes itself many times is bounded here. */
        if (l->depth == 0) {
                budget = MAX_LINES;
                budget_spent = false;
        }
        if (budget_spent)
                return true;
        path = service_path(name, &st);
        if (path == NULL)       /* the callers looked */
                return true;
        if (reads_empty(&st)) {
                free(path);
                return true;
        }
        if (libpam.counts_includes != YES && loops(l, path)) {
                bool was = muted;

                muted = false;
                report(from, from_line, l->service, ERROR,
                       "an include loop: %s follows it, before any login, until the program has no more open "
                       "files, and then fails this line, or crashes it",
                       older(libpam.counts_includes));
                muted = was;
                out->unusable = true;
                free(path);
                return true;
        }
        f = fopen_in_root(path);
        if (f == NULL) {
                struct pam_handler unseen = { .kind = HANDLER_MODULE, .level = l->level };

                /* Something is there, and nothing is known of it: it is not blamed for anything. */
                pam_read_control("required", false, unseen.actions);
                report(path, 0, l->service, ERROR, "cannot read: %s; it was not checked", strerror(errno));
                add_handler(out, path, 0, &unseen, NULL);
                free(path);
                return true;
        }
        lines.f = f;
        while (ok && (x = pam_read_line(&lines)) > 0) {
                char *next = NULL, *t, *control, *module, *target, *args[MAX_TOKENS];
                struct pam_handler h = { .kind = HANDLER_MODULE, .level = l->level };
                bool dash = false, at_include, typo = false, substack, slinit, absent = false;
                const struct module *m;
                int nargs = 0, function;

                if (budget == 0) {
                        if (!budget_spent)
                                report(path, first, l->service, ERROR,
                                       "includes expand past %d lines: not checked further", MAX_LINES);
                        budget_spent = true;
                        out->unusable = true;
                        break;
                }
                budget--;
                spend(1);
                first = lines.first;

                /* Not a blank to libpam: it is part of the last word, most often the module's name. */
                if (!crlf && ends_in_cr(lines.line)) {
                        crlf = true;
                        report(path, first, l->service, ERROR,
                               "the line ends in a carriage return, which libpam takes as part of its last "
                               "word: write the file with Unix line ends");
                }

                /* _pam_parse_conf_file: type, control, module, arguments. */
                t = pam_strtok(lines.line, &next);
                if (t == NULL)
                        continue;
                if (t[0] == '-') {
                        dash = true;
                        t++;
                }
                /* Debian's 031_pam_include: "@include FILE" is a type, in any case. */
                at_include = libpam.at_include && strcasecmp(t, "@include") == 0;
                if (!at_include && strcasecmp(t, l->type) != 0) {
                        /*
                         * A type libpam does not know is one it takes the line into: the one it was
                         * asked for, or auth in a file read for every type.
                         */
                        typo = strcasecmp(t, "auth") != 0 && strcasecmp(t, "account") != 0 &&
                               strcasecmp(t, "password") != 0 && strcasecmp(t, "session") != 0 &&
                               (!l->any || strcmp(l->type, "auth") == 0);
                        if (!typo) {
                                /* Of the service's own lines libpam reads every one, whatever is asked of it. */
                                control = l->any ? pam_strtok(NULL, &next) : NULL;
                                module = control != NULL && strcasecmp(control, "include") != 0 ?
                                         pam_strtok(NULL, &next) : NULL;
                                if (module != NULL && nameless(module)) {
                                        report(path, first, l->service, ERROR,
                                               "'%s' is no module name: libpam gives up on the file, and every "
                                               "login fails", module);
                                        ok = false;
                                }
                                continue;
                        }
                }
                control = at_include ? t : pam_strtok(NULL, &next);
                if (control == NULL) {
                        h = broken_line(l->level);
                        add_handler(out, path, first, &h, dos(t) ? NULL : "no control and no module");
                        continue;
                }
                substack = strcasecmp(control, "substack") == 0;
                if (at_include || substack || strcasecmp(control, "include") == 0) {
                        struct loading inner = *l;
                        char *found = NULL;
                        bool deep;

                        inner.path = path;
                        inner.outer = l;

                        target = pam_strtok(NULL, &next);
                        if (target != NULL && login_include(target))
                                out->login = true;
                        if (typo)
                                report(path, first, l->service, WARNING,
                                       "libpam knows no type '%s', and takes this for a line of type %s",
                                       t, l->type);
                        if (substack) {
                                struct pam_handler opens = { .kind = HANDLER_SUBSTACK, .level = l->level };

                                if (target != NULL && nameless(target)) {
                                        report(path, first, l->service, ERROR,
                                               "libpam gives up on a file with 'substack %s', and every "
                                               "login fails", target);
                                        ok = false;
                                        continue;
                                }
                                add_handler(out, path, first, &opens, NULL);
                                inner.level++;
                        }
                        inner.any = l->any && at_include;
                        inner.depth++;
                        deep = since_1_6(libpam.counts_includes) && inner.depth >= PAM_LEVELS;
                        if (target != NULL && inner.level < PAM_LEVELS && !deep)
                                found = service_path(target, &st);
                        if (found != NULL && load_file(target, &inner, path, first)) {
                                free(found);
                                continue;
                        }
                        if (inner.any) {
                                /* It belongs to no type, and libpam gives up on the service. */
                                if (target == NULL)
                                        report(path, first, l->service, ERROR,
                                               "@include names no file: every login fails");
                                else if (deep)
                                        report(path, first, l->service, ERROR,
                                               "includes nest deeper than %d, the limit since Linux-PAM 1.6: "
                                               "every login fails", PAM_LEVELS - 1);
                                else if (found == NULL && !dos(target))
                                        report(path, first, l->service, ERROR,
                                               "includes '%s', which does not exist: every login fails",
                                               target);
                                ok = false;
                        } else {
                                h = broken_line(l->level);
                                if (target == NULL)
                                        add_handler(out, path, first, &h, "%s names no file", control);
                                else if (inner.level >= PAM_LEVELS)
                                        add_handler(out, path, first, &h, "substacks nest deeper than %d",
                                                    PAM_LEVELS - 1);
                                else if (deep)
                                        add_handler(out, path, first, &h, "includes nest deeper than %d, the "
                                                    "limit since Linux-PAM 1.6", PAM_LEVELS - 1);
                                else if (found == NULL && !dos(target))
                                        add_handler(out, path, first, &h, "includes '%s', which does not exist",
                                                    target);
                                else    /* reported where the file broke off, or for its line ends */
                                        add_handler(out, path, first, &h, NULL);
                        }
                        free(found);
                        continue;
                }
                h.unread = !pam_read_control(control, !since_1_6(libpam.bounds_jumps), h.actions);
                module = pam_strtok(NULL, &next);
                if (module != NULL && nameless(module)) {
                        report(path, first, l->service, ERROR,
                               "'%s' is no module name: libpam gives up on the file, and every login fails",
                               module);
                        ok = false;
                        continue;
                }
                if (module != NULL && names_registrar(module))
                        out->login = out->names_slinit = true;
                if (typo || module == NULL) {
                        h.kind = HANDLER_MUST_FAIL;
                        h.answer = ANSWER_PERM_DENIED;
                        if (dos(t) || dos(control))
                                add_handler(out, path, first, &h, NULL);
                        else if (typo && strcasecmp(t, "@include") == 0)
                                add_handler(out, path, first, &h, "this libpam knows no @include, which is Debian's");
                        else if (typo)
                                add_handler(out, path, first, &h, "libpam knows no type '%s'", t);
                        else if (h.unread)
                                add_handler(out, path, first, &h, "no module, and libpam cannot read the "
                                                                  "control '%s'", control);
                        else
                                add_handler(out, path, first, &h, "no module");
                        continue;
                }
                while (nargs < MAX_TOKENS && (args[nargs] = pam_strtok(NULL, &next)) != NULL)
                        nargs++;
                if (next != NULL && pam_strtok(NULL, &next) != NULL)
                        report(path, first, l->service, WARNING,
                               "more than %d arguments on one line; the rest were not checked", MAX_TOKENS);
                m = dos(module) ? NULL : find_module(module);
                if (m != NULL && m->unusable == NULL && m->unseen != NULL)
                        report(path, first, l->service, NOTE, "%s %s: whether libpam can use it was not checked",
                               basename_of(module), m->unseen);
                function = strcmp(l->type, "auth") == 0 ? AUTHENTICATE :
                           strcmp(l->type, "account") == 0 ? ACCT_MGMT : OPEN_SESSION;
                absent = dos(module) || (m != NULL && (m->unusable != NULL || m->has[function] == 0));
                if (absent) {
                        h.kind = HANDLER_MISSING;
                        h.answer = ANSWER_MODULE_UNKNOWN;
                } else if (strcmp(basename_of(module), "pam_permit.so") == 0)
                        h.kind = HANDLER_PERMIT;
                else if (strcmp(basename_of(module), "pam_deny.so") == 0) {
                        h.kind = HANDLER_DENY;
                        h.answer = strcmp(l->type, "session") == 0 ? ANSWER_SESSION_ERR : ANSWER_AUTH_ERR;
                } else if (strcmp(basename_of(module), "pam_warn.so") == 0) {
                        h.kind = HANDLER_IGNORE;
                        h.answer = ANSWER_IGNORE;
                } else if (is_gate(basename_of(module)))
                        h.kind = HANDLER_GATE;
                h.no_setcred = !absent && function == AUTHENTICATE && m != NULL && m->has[SETCRED] == 0;
                if (h.unread)
                        add_handler(out, path, first, &h, "libpam cannot read the control '%s'%s%s%s%s", control,
                                    absent && m != NULL ? ", and " : "", absent && m != NULL ? basename_of(module) : "",
                                    absent && m != NULL ? " " : "",
                                    !absent || m == NULL ? "" : m->unusable != NULL ? m->unusable :
                                                                "cannot be used in this stack");
                else if (absent && m == NULL)   /* reported for its line ends */
                        add_handler(out, path, first, &h, NULL);
                else if (absent && m->unusable != NULL)
                        add_handler(out, path, first, &h, "%s %s%s", basename_of(module), m->unusable,
                                    dash && !m->there ? " (the '-' only silences the log message)" : "");
                else if (absent || h.no_setcred)
                        add_handler(out, path, first, &h, "%s has no %s()", basename_of(module),
                                    functions[absent ? function : SETCRED]);
                else
                        add_handler(out, path, first, &h, NULL);
                slinit = strcmp(basename_of(module), "pam_slinit.so") == 0;
                if (out->n_origins > 0)
                        out->origins[out->n_origins - 1].slinit = slinit;
                /* "-session optional pam_systemd.so" on a system without it: a no-op. */
                if (!dash || !absent)
                        add_line(out, path, first, dash, control, module, args, nargs);
        }
        if (lines.split > 0)
                report(path, lines.split, l->service, WARNING,
                       "a line longer than %d bytes: %s reads what follows as a line of its own",
                       PAM_BUF_SIZE - 1, older(libpam.whole_lines));
        if (ok && x < 0) {
                ok = false;
                if (feof(f))
                        report(path, lines.first, l->service, ERROR,
                               "the file ends inside a continuation: libpam stops reading it here and the "
                               "stack fails");
                else if (!lines.whole_lines)
                        report(path, lines.first, l->service, ERROR,
                               "a line here runs past a %d-byte buffer: %s stops reading the file here and "
                               "the stack fails", PAM_BUF_SIZE, older(libpam.whole_lines));
                else if (!ferror(f))
                        oom = true;
        }
        pam_reader_free(&lines);
        if (ferror(f))
                report(path, 0, l->service, ERROR, "cannot read all of it: %s; the rest was not checked",
                       strerror(errno));
        fclose(f);
        free(path);
        return ok;
}

/* The stack of `type` that libpam runs for a service. */
static void load(const char *type, const char *service, struct stack *out)
{
        struct loading l = { .type = type, .service = service, .out = out, .any = true };

        bool login, names_slinit;

        if (!load_file(service, &l, NULL, 0))
                out->unusable = true;
        login = out->login;
        names_slinit = out->names_slinit;
        /*
         * "other"'s stack for a type the service's own file does not
         * define (pam_dispatch.c): a service with only an auth line gets
         * other's session stack, pam_slinit.so and all.
         */
        out->fell = out->n_handlers == 0 && !out->unusable && strcmp(service, "other") != 0;
        if (out->fell && !load_file("other", &l, NULL, 0))
                out->unusable = true;
        out->login = login;
        out->names_slinit = names_slinit;
}

/* The value of the last key=... argument: modules apply them in order, so the last wins. */
static const char *arg_value(const struct pamline *l, const char *key)
{
        size_t n = strlen(key);
        const char *v = NULL;

        for (int i = 0; i < l->nargs; i++)
                if (strncmp(l->args[i], key, n) == 0 && l->args[i][n] == '=')
                        v = l->args[i] + n + 1;
        return v;
}

static bool is_module(const struct pamline *l, const char *module)
{
        return strcmp(l->module, module) == 0;
}

/* --- --migrate: what to change ------------------------------------------ */

/* A line that registers sessions through the module pam_slinit.so replaces. */
struct target {
        char *path;     /* the file, resolved: what patch(1) will open */
        int lineno;
        char *module;
        bool missing;   /* pam_slinit.so is not installed where the line would look for it */
};

static bool migrating;
static struct target **targets;
static void *targets_seen;       /* the same, as a tree */
static size_t n_targets, cap_targets;
static bool locks_out;  /* the change would leave a service that refuses every login */

/*
 * The file path names, with every symlink resolved, inside the root: patch
 * refuses to change a symlink, and two services that reach one file
 * through different names must change it once. NULL when it cannot be
 * resolved.
 */
static char *resolved(const char *path)
{
        char proc[64], buf[4096], *real_root = NULL, *r = NULL;
        int fd = open_in_root(path, O_PATH);
        ssize_t n;

        if (fd < 0)
                return NULL;
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        n = readlink(proc, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0 || buf[0] != '/')
                return NULL;
        buf[n] = '\0';
        if (strcmp(root, "/") == 0)
                return xstrdup(buf);
        /* Back to the form the other paths take: root, then the path on the target. */
        real_root = realpath(root, NULL);
        if (real_root != NULL) {
                size_t k = strlen(real_root);

                if (strncmp(buf, real_root, k) == 0 && buf[k] == '/' &&
                    asprintf(&r, "%s%s", root, buf + k) < 0)
                        r = NULL;
        }
        free(real_root);
        return r;
}

static int same_target(const void *a, const void *b)
{
        const struct target *x = a, *y = b;
        int r = strcmp(x->path, y->path);

        return r != 0 ? r : x->lineno - y->lineno;
}

static void add_target(const struct pamline *l, bool missing)
{
        static char *last, *last_path;  /* most lines are in the file of the one before */
        struct target key, *t, **seen;
        char *path;

        /* For each line there is a finding to print and a hunk or a part of one. */
        spend(5);
        if (last == NULL || strcmp(last, l->file) != 0) {
                free(last);
                free(last_path);
                last = xstrdup(l->file);
                last_path = resolved(l->file);
        }
        path = last_path != NULL ? xstrdup(last_path) : NULL;
        if (path == NULL) {
                report(l->file, l->lineno, NULL, WARNING,
                       "cannot tell which file this is; change %s here by hand", l->module);
                return;
        }
        key = (struct target) { .path = path, .lineno = l->lineno };
        seen = tfind(&key, &targets_seen, same_target);
        t = seen == NULL ? malloc(sizeof(*t)) : NULL;
        if (t != NULL && grow(&targets, &cap_targets, n_targets, sizeof(*targets))) {
                *t = (struct target) { path, l->lineno, xstrdup(l->module), missing };
                if (tsearch(t, &targets_seen, same_target) == NULL)
                        oom = true;
                targets[n_targets++] = t;
                return;
        }
        if (seen == NULL)
                oom = true;
        free(t);
        free(path);
}

/* --- what the stacks do to a login --------------------------------------- */

/*
 * Whether a stack lets a login through. For auth that is two calls:
 * pam_setcred() walks the stack again, and there libpam takes a jump for an
 * "ok" as well, so that a module that is missing fails it even where the
 * control jumps over the failure. Debian patches that out
 * (045_pam_dispatch_jump_is_ignore). The two are judged one after the
 * other: when modules answer anything, "lets in" may be with answers that
 * no single login would get from both.
 */
static enum pam_verdict run_stack(const struct stack *s, bool auth, struct pam_run run, unsigned char *lines)
{
        unsigned long before = pam_stack_steps;
        enum pam_verdict v = pam_stack_run(s->handlers, s->n_handlers, &run, lines);

        if (v == STACK_LETS_IN && auth) {
                run.setcred = true;
                run.jump_is_ok = !libpam.debian;
                v = pam_stack_run(s->handlers, s->n_handlers, &run, lines);
        }
        spend((pam_stack_steps - before) / 128);
        return v;
}

/* Whether the stack lets nobody in when the line of handler `which` fails with PAM_SESSION_ERR. */
static bool refuses_without(const struct stack *s, size_t which)
{
        return !s->unusable && run_stack(s, false, (struct pam_run) { .one_fails = true, .which = which }, NULL) ==
               STACK_REFUSES;
}

/* --- services, and files that only services include ----------------------- */

/* What a file has lines of, and a service is asked for. */
#define HAS_AUTH 1U
#define HAS_ACCOUNT 2U
#define HAS_SESSION 4U
#define HAS_PASSWORD 8U
#define HAS_LOGIN (HAS_AUTH | HAS_ACCOUNT | HAS_SESSION)
#define HAS_ALL (HAS_LOGIN | HAS_PASSWORD)

static unsigned type_bit(const char *type)
{
        return strcasecmp(type, "auth") == 0 ? HAS_AUTH :
               strcasecmp(type, "account") == 0 ? HAS_ACCOUNT :
               strcasecmp(type, "session") == 0 ? HAS_SESSION :
               strcasecmp(type, "password") == 0 ? HAS_PASSWORD : 0;
}

/*
 * The services people log in, or change user, through. One of these that
 * lets nobody in is an error whatever its file says: a file with a
 * mistake in it is no evidence of what it is for.
 */
static const struct login_service {
        const char *name;
        unsigned unasked;       /* the types its program can do without */
} login_services[] = {
        { "login", 0 }, { "remote", 0 }, { "su", 0 }, { "su-l", 0 }, { "sudo", 0 }, { "sudo-i", 0 }, { "doas", 0 },
        { "sshd", HAS_AUTH },   /* a key needs none */
        { "runuser", HAS_AUTH | HAS_ACCOUNT }, { "runuser-l", HAS_AUTH | HAS_ACCOUNT },
        { "greetd", 0 }, { "sddm", 0 }, { "sddm-autologin", 0 }, { "sddm-greeter", 0 }, { "plasmalogin", 0 },
        { "plasmalogin-autologin", 0 }, { "plasmalogin-greeter", 0 }, { "gdm", 0 }, { "gdm-password", 0 },
        { "gdm-autologin", 0 }, { "gdm-launch-environment", 0 }, { "lightdm", 0 }, { "lightdm-autologin", 0 },
        { "lightdm-greeter", 0 }, { "xdm", 0 }, { "lxdm", 0 }, { "slim", 0 }, { "ly", 0 }, { "emptty", 0 },
        { "lemurs", 0 },
        { "qingy", 0 }, { "nodm", 0 }, { "wdm", 0 }, { "cosmic-greeter", 0 }, { "cockpit", 0 },
        { "xrdp-sesman", 0 }, { "tigervnc", 0 },
};

static const struct login_service *login_service(const char *service)
{
        for (size_t i = 0; i < sizeof(login_services) / sizeof(login_services[0]); i++)
                if (strcmp(service, login_services[i].name) == 0)
                        return &login_services[i];
        return NULL;
}

/* A file in pam.d, or one that such a file includes. */
struct node {
        char *name;
        unsigned has;           /* HAS_: types it has lines of */
        unsigned reached;       /* HAS_: types some service reads it for */
        bool listed;            /* in a pam.d directory, under a name that is not a leftover's */
        bool included;
        bool fragment;          /* only ever a part of others */
};

/* File `from` includes file `to` for these types. */
struct edge {
        size_t from, to;
        unsigned types;
};

/* Where in nodes a name is. */
struct place {
        char *name;
        size_t at;
};

static void *places;
static struct node *nodes;
static struct edge *edges;
static size_t n_nodes, cap_nodes, n_edges, cap_edges;

/* The node of a name, made when there is none; n_nodes when out of memory. */
static size_t node_of(const char *name)
{
        struct place key, *place, **seen;
        struct stat st, named_so;

        /* The same file by a path: "/etc/pam.d/common", "../pam.d/common". */
        if (strchr(name, '/') != NULL) {
                const char *base = basename_of(name);
                char *by_path = service_path(name, &st), *by_name = service_path(base, &named_so);

                if (by_path != NULL && by_name != NULL && st.st_dev == named_so.st_dev && st.st_ino == named_so.st_ino)
                        name = base;
                free(by_path);
                free(by_name);
        }
        key.name = (char *) name;
        seen = tfind(&key, &places, same_name);
        if (seen != NULL)
                return (*seen)->at;
        if (!grow(&nodes, &cap_nodes, n_nodes, sizeof(*nodes)))
                return n_nodes;
        place = malloc(sizeof(*place));
        if (place == NULL) {
                oom = true;
                return n_nodes;
        }
        *place = (struct place) { xstrdup(name), n_nodes };
        if (tsearch(place, &places, same_name) == NULL) {
                oom = true;
                forget_named(place);
                return n_nodes;
        }
        nodes[n_nodes] = (struct node) { .name = place->name };
        return n_nodes++;
}

/* What file i has lines of, and what it includes. */
static void read_includes(size_t i)
{
        struct pam_reader lines = { .whole_lines = since_1_6(libpam.whole_lines) };
        struct stat st;
        char *path;
        FILE *f;

        path = service_path(nodes[i].name, &st);
        f = path != NULL && !reads_empty(&st) ? fopen_in_root(path) : NULL;
        free(path);
        if (f == NULL)
                return;
        lines.f = f;
        while (pam_read_line(&lines) > 0) {
                spend(1);
                char *next = NULL, *t = pam_strtok(lines.line, &next), *control, *target;
                unsigned types;
                size_t to;

                if (t == NULL)
                        continue;
                t += t[0] == '-';
                types = type_bit(t);
                nodes[i].has |= types;
                if (libpam.at_include && strcasecmp(t, "@include") == 0)
                        types = HAS_ALL;
                else if (types == 0 || (control = pam_strtok(NULL, &next)) == NULL ||
                         (strcasecmp(control, "include") != 0 && strcasecmp(control, "substack") != 0))
                        continue;
                target = pam_strtok(NULL, &next);
                if (target == NULL || (to = node_of(target)) == n_nodes || to == i ||
                    !grow(&edges, &cap_edges, n_edges, sizeof(*edges)))
                        continue;
                nodes[to].included = true;
                edges[n_edges++] = (struct edge) { i, to, types };
        }
        pam_reader_free(&lines);
        fclose(f);
}

/* libpam lower-cases the name an application gives, and no file's. */
static bool never_opened(const char *name)
{
        for (; *name != '\0'; name++)
                if (*name >= 'A' && *name <= 'Z')
                        return true;
        return false;
}

/*
 * Which files are not services. libpam opens whatever name an application
 * passes, so nothing says it for certain. A file is taken for a part of
 * others when another includes it, no login service has its name, and it
 * has no line of one of the types a login asks for: a service would leave
 * those to "other". It is judged in the stacks it is a part of, and
 * nowhere else, as long as those take in all of it.
 */
static void find_fragments(char *const *names, size_t n)
{
        bool more = true;

        for (size_t i = 0; i < n; i++) {
                size_t k = node_of(names[i]);

                if (k < n_nodes)
                        nodes[k].listed = true;
        }
        /* node_of() adds what they include to the end. */
        for (size_t i = 0; i < n_nodes; i++)
                read_includes(i);
        for (size_t i = 0; i < n_nodes; i++) {
                struct node *f = &nodes[i];

                f->fragment = f->included && login_service(f->name) == NULL && strcmp(f->name, "other") != 0 &&
                              ((f->has & HAS_LOGIN) != HAS_LOGIN || never_opened(f->name));
                f->reached = f->listed && !f->fragment && !never_opened(f->name) ? HAS_ALL : 0;
        }
        while (more) {
                more = false;
                spend(n_edges / 256);
                for (size_t i = 0; i < n_edges; i++) {
                        unsigned types = edges[i].types & nodes[edges[i].from].reached;

                        more = more || (types & ~nodes[edges[i].to].reached) != 0;
                        nodes[edges[i].to].reached |= types;
                }
        }
        /* Files that include each other and are in no service, or are read for some of their lines only. */
        for (size_t i = 0; i < n_nodes; i++)
                nodes[i].fragment = nodes[i].fragment && nodes[i].reached != 0 &&
                                    (nodes[i].has & HAS_LOGIN & ~nodes[i].reached) == 0;
}

static void forget_nodes(void)
{
        tdestroy(places, forget_named);
        free(nodes);
        free(edges);
}

/* How long `name` is without "-fingerprint" or "-smartcard" at its end; 0 for a name without. */
static size_t method_of(const char *name)
{
        return ends_with(name, "-fingerprint") ? strlen(name) - strlen("-fingerprint") :
               ends_with(name, "-smartcard") ? strlen(name) - strlen("-smartcard") : 0;
}

/*
 * A service for one way of proving who one is, which a display manager or
 * a screen locker runs beside the one that asks for a password:
 * gdm-fingerprint and gdm-smartcard beside gdm-password, kde-fingerprint
 * beside kde. Installed whether or not the hardware's module is; without
 * it that way is not offered and the others work. So there has to be
 * another. fingerprint-auth and smartcard-auth are what authselect has
 * them include.
 */
static bool optional_method(const char *service)
{
        size_t n = method_of(service);

        if (strcmp(service, "fingerprint-auth") == 0 || strcmp(service, "smartcard-auth") == 0)
                return true;
        spend(n_nodes / 256);
        for (size_t i = 0; n > 0 && i < n_nodes; i++) {
                const char *other = nodes[i].name;

                if (nodes[i].listed && strncmp(other, service, n) == 0 && (other[n] == '\0' || other[n] == '-') &&
                    method_of(other) == 0)
                        return true;
        }
        return false;
}

/* --- the verdict on a service's stacks ----------------------------------- */

/*
 * What a stack does to a login. An error when it refuses one in which
 * every installed module succeeds, and would not if its broken lines —
 * modules that cannot be used, lines libpam cannot read — were in order;
 * a warning when only some ways through the stack get to such a line and
 * fail over it. An error, too, when nothing its modules could answer would
 * let a login through, unless they all lead to pam_deny.so; and a warning
 * when success does and failure does not.
 *
 * `level` is what a stack that refuses the login comes to over a module
 * that is not there or a way its controls go. A line libpam cannot use is
 * a mistake in any service.
 */
static void judge(const struct stack *s, const char *type, const char *service, enum level level)
{
        bool auth = strcmp(type, "auth") == 0, refused, always, ours = false, denied = false, hopeless = false;
        bool on_deny = false;   /* pam_deny.so failed it */
        bool silent = true;     /* no broken line failed the stack: then it is that none succeeded */
        enum pam_verdict v, w;
        unsigned char *usual, *any;

        if (s->n_handlers == 0 || s->unusable)
                return;
        usual = calloc(s->n_handlers, 1);
        any = calloc(s->n_handlers, 1);
        if (usual == NULL || any == NULL) {
                oom = true;
                goto out;
        }
        v = run_stack(s, auth, (struct pam_run) { 0 }, usual);
        w = run_stack(s, auth, (struct pam_run) { .any_installed = true }, any);
        if (v == STACK_TOO_LARGE || w == STACK_TOO_LARGE) {
                report(s->origins[0].file, 0, service, WARNING,
                       "too many ways through the %s stack: what it does to a login was not checked", type);
                goto out;
        }
        refused = v == STACK_REFUSES;
        always = w == STACK_REFUSES;
        if (refused) {
                struct pam_run run = { .any_broken = true };

                ours = run_stack(s, auth, run, NULL) == STACK_LETS_IN;
                run.any_installed = true;
                if (always && !ours && run_stack(s, auth, run, NULL) == STACK_REFUSES) {
                        run.any_denied = true;
                        hopeless = run_stack(s, auth, run, NULL) == STACK_REFUSES;
                        denied = !hopeless;
                }
                for (size_t i = 0; i < s->n_handlers; i++)
                        silent = silent && !(pam_handler_broken(&s->handlers[i]) && (usual[i] & LINE_FAILS));
        }
        if (hopeless)
                report(s->origins[0].file, s->origins[0].lineno, service, level,
                       "libpam refuses every login: the %s stack that starts here lets none through, whatever "
                       "its modules answer", type);
        for (size_t i = 0; i < s->n_handlers; i++)
                on_deny = on_deny || (s->handlers[i].kind == HANDLER_DENY && (usual[i] & LINE_FAILS));
        /*
         * Refused, and not over a broken line. A stack that ends in
         * pam_deny.so whatever happens is meant to; so is one that lets in
         * those of whom pam_succeed_if.so and its like say no.
         */
        if (refused && !ours && !hopeless && !(always && on_deny) &&
            run_stack(s, auth, (struct pam_run) { .any_gate = true }, NULL) == STACK_REFUSES) {
                for (size_t i = 0; on_deny && i < s->n_handlers; i++)
                        if (s->handlers[i].kind == HANDLER_DENY && (usual[i] & LINE_FAILS))
                                report(s->origins[i].file, s->origins[i].lineno, service, WARNING,
                                       "a login in which every installed module succeeds gets to this "
                                       "pam_deny.so, and libpam refuses it");
                if (!on_deny)
                        report(s->origins[0].file, s->origins[0].lineno, service, always ? level : WARNING,
                               "libpam refuses %s: no line of the %s stack that starts here counts as a success "
                               "for it", always ? "every login" : "a login in which every installed module succeeds",
                               type);
        }
        for (size_t i = 0; i < s->n_handlers; i++) {
                const struct pam_handler *h = &s->handlers[i];
                const struct origin *o = &s->origins[i];
                bool missing = (h->kind == HANDLER_MISSING || h->no_setcred) && !h->unread;

                if (!pam_handler_broken(h) || o->problem == NULL)
                        continue;
                if (ours && (usual[i] & (silent ? LINE_REACHED : LINE_FAILS)))
                        report(o->file, o->lineno, service, missing ? level : ERROR, "%s%s: libpam refuses %s",
                               o->problem, silent ? ", and no other line of the stack counts as a success" : "",
                               always ? "every login" : "a login in which every installed module succeeds");
                else if ((any[i] & LINE_FAILS) && !denied && !hopeless)
                        report(o->file, o->lineno, service, WARNING,
                               "%s: libpam fails a login that gets to this line, which depends on what the "
                               "lines before it return", o->problem);
                else if (missing) {
                        if (o->slinit && !refused && (any[i] & LINE_REACHED))
                                report(o->file, o->lineno, service, WARNING,
                                       "%s: logins go on without a session",
                                       strstr(o->problem, "is not installed") != NULL ?
                                       "pam_slinit.so is not installed" : o->problem);
                } else if (h->unread || strncmp(o->problem, "no module", 9) != 0)
                        report(o->file, o->lineno, service, WARNING, "%s: the line fails, %s", o->problem,
                               !(any[i] & LINE_REACHED) ? "but no login gets to it" :
                               denied || hopeless ? "and the stack refuses every login without it too" :
                               "and its control lets the login go on");
        }
out:
        free(usual);
        free(any);
}

/*
 * --migrate: whether the session stack would refuse every login once the
 * lines that name pam_elogind.so or pam_systemd.so named pam_slinit.so,
 * where that is not installed.
 */
static void check_change(struct stack *session)
{
        struct stack after = { 0 };
        bool missing = false;

        after.n_handlers = session->n_handlers;
        if (session->n_handlers == 0)
                return;
        after.handlers = malloc(session->n_handlers * sizeof(*after.handlers));
        if (after.handlers == NULL) {
                oom = true;
                return;
        }
        memcpy(after.handlers, session->handlers, session->n_handlers * sizeof(*after.handlers));
        for (size_t i = 0; i < session->n; i++) {
                const struct pamline *l = &session->lines[i];
                const struct module *m;
                char *path;
                bool gone;

                if (!replaced_by_slinit(l->module))
                        continue;
                if (asprintf(&path, "%.*spam_slinit.so", (int) (strlen(l->path) - strlen(l->module)),
                             l->path) < 0) {
                        oom = true;
                        break;
                }
                m = find_module(path);
                gone = m != NULL && (m->unusable != NULL || m->has[OPEN_SESSION] == 0);
                free(path);
                add_target(l, gone);
                if (gone) {
                        after.handlers[l->handler].kind = HANDLER_MISSING;
                        after.handlers[l->handler].answer = ANSWER_MODULE_UNKNOWN;
                        missing = true;
                }
        }
        if (missing && !session->unusable &&
            run_stack(&after, false, (struct pam_run) { 0 }, NULL) != STACK_LETS_IN &&
            run_stack(&after, false, (struct pam_run) { .any_broken = true }, NULL) != STACK_REFUSES)
                locks_out = true;
        free(after.handlers);
}

/*
 * A service whose own lines leave out a type its program asks for: libpam
 * takes the stack of "other", and with none of that either, refuses. Said
 * of the services people log in through; many others never ask.
 */
static void judge_absent(const struct stack *s, const char *type, const char *service, const char *path)
{
        const struct login_service *known = login_service(service);
        enum level level = known != NULL ? ERROR : WARNING;

        if (!s->fell || s->unusable || path == NULL)
                return;
        if (known != NULL && (known->unasked & type_bit(type)))
                level = WARNING;
        if (s->n_handlers == 0)
                report(path, 0, service, level, "no %s line, and none in 'other' to use in its place: libpam "
                                                "refuses the login", type);
        else if (run_stack(s, strcmp(type, "auth") == 0,
                           (struct pam_run) { .any_installed = true, .any_broken = true }, NULL) == STACK_REFUSES)
                report(path, 0, service, level, "no %s line: libpam uses those of 'other', which refuse every login",
                       type);
}

/* --- the checks ---------------------------------------------------------- */

/* The sshd PAM service opens its sessions through pam_slinit.so. */
static bool sshd_stack_slinit;

struct option_warning {
        const struct pamline *line;
        const char *service;
};

static void warn_option(void *userdata, const char *arg, const char *why)
{
        const struct option_warning *w = userdata;

        /* audit_service() says this one, with what it means for the login. */
        if (strncmp(arg, "area=", 5) == 0)
                return;
        report(w->line->file, w->line->lineno, w->service, WARNING,
               "pam_slinit.so: %s '%s', which the module ignores", why, arg);
}

/* pam_env reads ~/.pam_environment, which the user writes, when this is nonzero. */
static bool reads_user_env(const struct pamline *l)
{
        const char *v = arg_value(l, "user_readenv");

        return is_module(l, "pam_env.so") && v != NULL && atoi(v) != 0;
}

/*
 * Anything that lets the user being logged in put XDG_* into the PAM
 * environment before the module at index `at` reads it. pam_env runs in the
 * auth stack too (pam_setcred), which comes first.
 */
static void check_user_env(const struct stack *auth, const struct stack *session, size_t at,
                           const char *service, enum level level, const char *who)
{
        for (size_t i = 0; i < auth->n; i++)
                if (reads_user_env(&auth->lines[i]))
                        report(auth->lines[i].file, auth->lines[i].lineno, service, level,
                               "pam_env.so user_readenv=1 lets the user set XDG_SEAT, XDG_VTNR, "
                               "XDG_SESSION_CLASS and XDG_SESSION_EXTRA_DEVICE_ACCESS before %s reads them", who);
        for (size_t i = 0; i < at; i++)
                if (reads_user_env(&session->lines[i]))
                        report(session->lines[i].file, session->lines[i].lineno, service, level,
                               "pam_env.so user_readenv=1 before %s lets the user set XDG_SEAT, "
                               "XDG_VTNR, XDG_SESSION_CLASS and XDG_SESSION_EXTRA_DEVICE_ACCESS", who);
}

/*
 * A service whose file is in a pam.d directory by name and cannot be
 * opened: a link to nothing, or to itself. The path of that, for the
 * caller to free; NULL when it is not there at all.
 */
static char *unopened(const char *service)
{
        for (size_t i = 0; i < libpam.n_conf; i++) {
                struct stat st;
                char *path;

                if (asprintf(&path, "%s%s/%s", strcmp(root, "/") == 0 ? "" : root, libpam.conf[i], service) < 0) {
                        oom = true;
                        return NULL;
                }
                if (named(path)) {
                        if (stat_in_root(path, &st) < 0 && errno != ENOENT && errno != ENOTDIR && errno != ELOOP)
                                report(path, 0, service, ERROR, "cannot read: %s; it was not checked",
                                       strerror(errno));
                        else
                                report(path, 0, service, WARNING,
                                       "a link that leads nowhere: libpam uses 'other' for everything");
                        return path;
                }
                free(path);
        }
        return NULL;
}

/* Whether path, the first file of that name, is in front of one a package installed. */
static bool hides_another(const char *path, const char *service)
{
        for (size_t i = 1; i < libpam.n_conf; i++) {
                char *vendor;
                struct stat st;
                bool r;

                if (asprintf(&vendor, "%s%s/%s", strcmp(root, "/") == 0 ? "" : root, libpam.conf[i], service) < 0) {
                        oom = true;
                        return false;
                }
                r = strcmp(vendor, path) != 0 && stat_in_root(vendor, &st) == 0 && S_ISREG(st.st_mode);
                free(vendor);
                if (r)
                        return true;
        }
        return false;
}

static void read_service(const char *service, unsigned *checked, unsigned *candidates)
{
        struct stack session = { 0 }, auth = { 0 }, account = { 0 }, password = { 0 };
        const struct pamline *slinit = NULL;
        bool has_area, login;
        enum level level;
        struct stat st;
        const char *area;
        char *path;
        size_t at = 0;

        load("session", service, &session);
        load("auth", service, &auth);
        /* Read for what fails the login; nothing else is asked of it. */
        load("account", service, &account);
        /* No login asks for this one, but libpam loads it all the same. */
        muted = true;
        load("password", service, &password);
        muted = false;
        stack_free(&password);
        /*
         * Refused logins are an error in a service people log in through:
         * one known by its name, one that goes through system-login, and one
         * that registers a session, or tries to. What else has a file in
         * pam.d may well be for a package that is not installed.
         */
        login = login_service(service) != NULL || strcmp(service, "other") == 0 || session.login || auth.login ||
                account.login;
        level = login ? ERROR : WARNING;
        judge(&session, "session", service, level);
        judge(&account, "account", service, level);
        judge(&auth, "auth", service, optional_method(service) ? WARNING : level);
        path = service_path(service, &st);
        if (path == NULL)
                path = unopened(service);
        else if (reads_empty(&st) && strcmp(service, "other") != 0 && hides_another(path, service))
                report(path, 0, service, WARNING,
                       "not a file with lines: libpam reads nothing here, nor the file of this name that a package "
                       "installed, and uses 'other' for everything");
        if (login_service(service) != NULL || session.names_slinit || auth.names_slinit) {
                judge_absent(&session, "session", service, path);
                judge_absent(&account, "account", service, path);
                /* The user manager asks for no proof of who one is. */
                if (strcmp(service, "systemd-user") != 0)
                        judge_absent(&auth, "auth", service, path);
        }
        free(path);
        stack_free(&account);
        if (migrating)
                check_change(&session);
        for (size_t i = 0; i < session.n; i++)
                if (is_module(&session.lines[i], "pam_slinit.so")) {
                        slinit = &session.lines[i];
                        at = i;
                        break;
                }

        if (slinit == NULL) {
                /*
                 * Not migrated yet. What pam_slinit.so would meet in its
                 * place is checked now, as a warning: the time to find out
                 * is before the line is changed, not after.
                 */
                for (size_t i = 0; i < session.n; i++) {
                        const struct pamline *l = &session.lines[i];
                        char who[64];

                        if (!replaced_by_slinit(l->module))
                                continue;
                        report(l->file, l->lineno, service, NOTE,
                               "%s registers this service's sessions; pam_slinit.so replaces it",
                               l->module);
                        snprintf(who, sizeof(who), "pam_slinit.so (in place of %s)", l->module);
                        check_user_env(&auth, &session, i, service, WARNING, who);
                        (*candidates)++;
                        break;
                }
                stack_free(&auth);
                stack_free(&session);
                return;
        }
        (*checked)++;
        if (strcmp(service, "sshd") == 0)
                sshd_stack_slinit = true;
        check_user_env(&auth, &session, at, service, ERROR, "pam_slinit.so");
        area = arg_value(slinit, "area");
        has_area = slpam_area_name_ok(area);

        for (size_t i = 0; i < session.n; i++) {
                const struct pamline *l = &session.lines[i];

                /* The same line reached twice is a loop, reported where it is. */
                if (i != at && is_module(l, "pam_slinit.so") &&
                    (l->lineno != slinit->lineno || strcmp(l->file, slinit->file) != 0))
                        report(l->file, l->lineno, service, WARNING,
                               "pam_slinit.so a second time in one stack: the second finds a "
                               "session open and adds only its capability sets");
                else if (replaced_by_slinit(l->module))
                        report(l->file, l->lineno, service, WARNING,
                               "%s and pam_slinit.so both register sessions; keep one", l->module);
                /*
                 * pam_dumb_runtime_dir sets XDG_RUNTIME_DIR=/run/user/<uid>
                 * with no regard for what is there (it never calls
                 * pam_getenv). After pam_slinit.so that undoes an area's
                 * runtime directory; before it, nothing.
                 */
                else if (is_module(l, "pam_dumb_runtime_dir.so") && i > at)
                        report(l->file, l->lineno, service, has_area ? WARNING : NOTE,
                               "pam_dumb_runtime_dir.so after pam_slinit.so sets XDG_RUNTIME_DIR to "
                               "/run/user/<uid> unconditionally, undoing an area login's runtime "
                               "directory%s; slinit-logind creates /run/user/<uid> itself, so the "
                               "line can go, or move above pam_slinit.so",
                               has_area ? " (this stack logs into one)" : "");
                else if (is_module(l, "pam_turnstile.so") && i > at)
                        report(l->file, l->lineno, service, NOTE,
                               "pam_turnstile.so also manages XDG_RUNTIME_DIR, after pam_slinit.so; "
                               "check that the two agree");
        }

        {
                struct option_warning w = { slinit, service };
                struct slpam_options o = { 0 };
                bool fatal = refuses_without(&session, slinit->handler);
                const char *outcome = fatal ? "every login through this line fails" :
                                                  "logins through this line go on without a session";

                slpam_options_parse(&o, slinit->nargs, (const char *const *) slinit->args, 0,
                                    warn_option, &w);
                /*
                 * The daemon refuses these, as systemd-logind does, and the
                 * module cannot help it: a typo here is a refused session
                 * at every login.
                 */
                if (!slpam_session_class_known(o.session_class))
                        report(slinit->file, slinit->lineno, service, fatal ? ERROR : WARNING,
                               "pam_slinit.so: class=%s is not a session class systemd-logind and slinit-logind accept "
                               "(user, greeter, lock-screen, background, ...): CreateSession is refused, "
                               "so %s", o.session_class, outcome);
                if (!slpam_session_type_known(o.type))
                        report(slinit->file, slinit->lineno, service, fatal ? ERROR : WARNING,
                               "pam_slinit.so: type=%s is not a session type systemd-logind and slinit-logind accept "
                               "(tty, x11, wayland, mir, web, unspecified): CreateSession is refused, "
                               "so %s", o.type, outcome);
                /* The module leaves such a desktop out rather than send it. */
                if (!slpam_desktop_safe(o.desktop))
                        report(slinit->file, slinit->lineno, service, WARNING,
                               "pam_slinit.so: desktop= has a quote, a backslash or a control "
                               "character, which systemd-logind and slinit-logind refuse; the module "
                               "leaves it out and the session has no desktop");
                /* Empty is no area, on purpose: it turns off a user record's defaultArea. */
                if (area != NULL && *area != '\0' && !has_area)
                        report(slinit->file, slinit->lineno, service, WARNING,
                               "pam_slinit.so: area=%s is not the name of a directory in ~/Areas; "
                               "the module ignores it and logs into the home directory, or the area the user record names", area);
                if (o.inhibit != NULL && *o.inhibit != '\0' && !slpam_inhibit_known(o.inhibit))
                        report(slinit->file, slinit->lineno, service, WARNING,
                               "pam_slinit.so: inhibit=%s is not a ':'-separated list of what can be "
                               "inhibited (shutdown, sleep, idle, handle-power-key, ...): the lock is "
                               "refused, and logins go on without it", o.inhibit);
        }
        /* Without it, but not with it: a stack that refuses everyone anyway was reported above. */
        if (refuses_without(&session, slinit->handler) && !session.unusable &&
            run_stack(&session, false, (struct pam_run) { 0 }, NULL) == STACK_LETS_IN) {
                if (session.handlers[slinit->handler].actions[ANSWER_SESSION_ERR] == ACTION_IGNORE)
                        report(slinit->file, slinit->lineno, service, NOTE,
                               "no line but pam_slinit.so counts as a success in this stack: when "
                               "slinit-logind cannot be reached nobody logs in through '%s'; "
                               "'session required pam_permit.so' lets the login go on unregistered", service);
                else
                        report(slinit->file, slinit->lineno, service, NOTE,
                               "pam_slinit.so is %s: when slinit-logind cannot be reached nobody logs in "
                               "through '%s'; 'optional' lets the login go on unregistered",
                               slinit->control, service);
        }

        stack_free(&auth);
        stack_free(&session);
}

/* As the libpam of the system reads it or, where it is not known how that does, in both ways. */
static void audit_service(const char *service, unsigned *checked, unsigned *candidates)
{
        unsigned again = 0;

        read_service(service, checked, candidates);
        if (libpam.counts_includes != UNKNOWN && libpam.bounds_jumps != UNKNOWN && libpam.whole_lines != UNKNOWN)
                return;
        second_reading = true;
        read_service(service, &again, &again);
        second_reading = false;
}

/* --- sshd ---------------------------------------------------------------- */

/* The variables whose value decides what a session is and may do. */
static const char *const guarded[] = {
        "XDG_SESSION_CLASS", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_SEAT", "XDG_VTNR",
        "XDG_AREA", "XDG_SESSION_INHIBIT", "XDG_SESSION_INHIBIT_WHY", "XDG_SESSION_EXTRA_DEVICE_ACCESS",
};

static void sshd_file(const char *path, int depth);

/* The files an Include pattern names. */
struct matches {
        char **paths;
        size_t n, cap;
        bool unread;    /* a directory of the pattern could not be read */
};

static void add_match(struct matches *m, const char *path)
{
        spend(10 + strlen(path));       /* all of them are held at once */
        if (grow(&m->paths, &m->cap, m->n, sizeof(*m->paths)))
                m->paths[m->n++] = xstrdup(path);
}

/*
 * glob(3) as sshd calls it, with its directories opened under the root:
 * libc's follows their symlinks on the machine the audit runs on. dir is
 * what is matched so far and ends in no slash, rest the pattern after it.
 */
static void expand(const char *dir, const char *rest, struct matches *m)
{
        size_t n;
        char *part, *path;
        struct dirent *e;
        struct stat st;
        DIR *dh;

        rest += strspn(rest, "/");
        n = strcspn(rest, "/");
        part = strndup(rest, n);
        if (part == NULL) {
                oom = true;
                return;
        }
        rest += n;
        if (strpbrk(part, "*?[\\") == NULL) {
                if (asprintf(&path, "%s/%s", dir, part) < 0)
                        oom = true;
                else {
                        if (*rest != '\0')
                                expand(path, rest, m);
                        else if (stat_in_root(path, &st) == 0)
                                add_match(m, path);
                        free(path);
                }
                free(part);
                return;
        }
        dh = opendir_in_root(dir);
        /* One that is not there matches nothing. */
        if (dh == NULL && errno != ENOENT && errno != ENOTDIR)
                m->unread = true;
        while (dh != NULL && (e = readdir(dh)) != NULL) {
                if (fnmatch(part, e->d_name, FNM_PERIOD) != 0)
                        continue;
                if (asprintf(&path, "%s/%s", dir, e->d_name) < 0) {
                        oom = true;
                        break;
                }
                if (*rest != '\0')
                        expand(path, rest, m);
                else
                        add_match(m, path);
                free(path);
        }
        if (dh != NULL)
                closedir(dh);
        free(part);
}

/* PermitUserEnvironment: sshd keeps the first value it reads (servconf.c). */
static bool pue_seen;
/* UsePAM, likewise the first: whether it is yes, and whether any line set it. */
static bool use_pam, use_pam_seen;
static char *use_pam_file;
static int use_pam_line;
/* Set where sshd would stop parsing with a fatal error. */
static bool sshd_aborted;

/*
 * One line, as process_server_config_line_depth() takes it: trailing
 * whitespace and form feeds go, the keyword comes from strdelim(), the
 * arguments from argv_split() with '#' starting a comment only at the
 * start of a word. Keywords in any case. Match blocks are treated as if
 * they always applied (the manual says so).
 */
static void sshd_line(const char *path, int lineno, char *line, int depth)
{
        char *str, *keyword, **av = NULL;
        int ac = 0;

        if (sshd_aborted || (keyword = sshconf_line_keyword(line, &str)) == NULL)
                return;
        if (sshconf_argv_split(str, &ac, &av, 1) != 0) {
                report(path, lineno, NULL, WARNING, "unmatched quote: sshd refuses to start with this file");
                return;
        }

        if (strcasecmp(keyword, "Include") == 0) {
                for (int i = 0; i < ac && !sshd_aborted; i++) {
                        struct matches m = { 0 };
                        char *pattern;

                        if (av[i][0] == '\0')
                                continue;
                        if (av[i][0] == '~') {
                                report(path, lineno, NULL, WARNING,
                                       "Include %s is resolved against sshd's working directory; not followed",
                                       av[i]);
                                continue;
                        }
                        /* Relative to SSHDIR, as sshd does, under the root. */
                        if (asprintf(&pattern, "%s%s", av[i][0] == '/' ? "" : "/etc/ssh/", av[i]) < 0) {
                                oom = true;
                                break;
                        }
                        /* A longer path names no file. */
                        if (strlen(pattern) < PATH_MAX)
                                expand(strcmp(root, "/") == 0 ? "" : root, pattern, &m);
                        free(pattern);
                        if (m.unread)
                                report(path, lineno, NULL, ERROR,
                                       "cannot read the directory of Include %s; what it includes was not "
                                       "checked", av[i]);
                        if (m.n > 0)
                                qsort(m.paths, m.n, sizeof(*m.paths), compare_names);
                        for (size_t k = 0; k < m.n; k++) {
                                sshd_file(m.paths[k], depth + 1);
                                free(m.paths[k]);
                        }
                        free(m.paths);
                }
        } else if (strcasecmp(keyword, "AcceptEnv") == 0) {
                /* session.c: each name the client sends, against each pattern with match_pattern(). */
                for (int i = 0; i < ac; i++)
                        for (size_t k = 0; k < sizeof(guarded) / sizeof(guarded[0]); k++)
                                if (av[i][0] != '\0' && strchr(av[i], '=') == NULL &&
                                    sshconf_match_pattern(guarded[k], av[i])) {
                                        report(path, lineno, NULL, ERROR, "AcceptEnv %s lets a client send %s%s",
                                               av[i], guarded[k],
                                               strcmp(av[i], guarded[k]) == 0 ? "" : " and others");
                                        break;
                                }
        } else if (strcasecmp(keyword, "UsePAM") == 0 && ac >= 1 && !use_pam_seen) {
                use_pam_seen = true;
                use_pam = strcasecmp(av[0], "yes") == 0;
                use_pam_file = xstrdup(path);
                use_pam_line = lineno;
        } else if (strcasecmp(keyword, "PermitUserEnvironment") == 0 && ac >= 1 && !pue_seen) {
                /*
                 * The first value sshd reads is the one it keeps. "yes" and
                 * "no" compared exactly; anything else is an allowlist that
                 * session.c checks with match_pattern_list().
                 */
                bool any = strcmp(av[0], "yes") == 0;

                pue_seen = true;
                if (!any && strcmp(av[0], "no") != 0)
                        for (size_t k = 0; !any && k < sizeof(guarded) / sizeof(guarded[0]); k++)
                                any = sshconf_match_pattern_list(guarded[k], av[0], 0) == 1;
                if (any)
                        report(path, lineno, NULL, ERROR,
                               "PermitUserEnvironment %s lets ~/.ssh/environment set XDG_* variables",
                               av[0]);
        }
        sshconf_argv_free(av, ac);
}

/*
 * A file as load_server_config() reads it — each line with leading
 * " \t\r" removed and cut at its first NUL (which drops its newline, so
 * the next line joins it) — then split at newlines.
 */
static void sshd_file(const char *path, int depth)
{
        char *all, *cursor, *line;
        size_t len, used = 0;
        struct stat st;
        int lineno = 0;

        if (sshd_aborted)
                return;
        /*
         * sshd stops the whole parse here ("Too many recursive configuration
         * includes", fatal); so does the audit, rather than carry on past
         * one level and walk an Include fan-out exponentially.
         */
        if (depth > MAX_DEPTH) {
                report(path, 0, NULL, WARNING, "Include nests deeper than %d: sshd refuses to start "
                                               "with this configuration", MAX_DEPTH);
                sshd_aborted = true;
                return;
        }
        all = (char *) read_object(path, 0, &len, &st);
        if (all == NULL) {
                /* No sshd_config is no sshd; anything else is a file sshd reads and the audit did not. */
                if (errno != ENOENT)
                        report(path, 0, NULL, ERROR, "cannot read: %s; it was not checked", strerror(errno));
                return;
        }
        /* In place: what is kept of a line is no longer than it. */
        for (size_t at = 0, end; at < len; at = end) {
                char *newline = memchr(all + at, '\n', len - at);
                size_t n;

                end = newline != NULL ? (size_t) (newline - all) + 1 : len;
                while (at < end && (all[at] == ' ' || all[at] == '\t' || all[at] == '\r'))
                        at++;
                n = strnlen(all + at, end - at);
                memmove(all + used, all + at, n);
                used += n;
        }
        all[used] = '\0';
        cursor = all;
        while ((line = strsep(&cursor, "\n")) != NULL) {
                spend(1);
                sshd_line(path, ++lineno, line, depth);
        }
        free(all);
}

/* --- --migrate: the diff ------------------------------------------------- */

#define MIGRATE_MAX_FILE (4 << 20) /* far past any pam.d file; a bound, not a guess */
#define CONTEXT 3

static int compare_targets(const void *a, const void *b)
{
        return same_target(*(struct target *const *) a, *(struct target *const *) b);
}

/* The whole file, its lines split in place; NULL when it cannot be read. */
static char *read_lines(const char *path, char ***lines, size_t *n, bool *final_newline)
{
        FILE *f = fopen_in_root(path);
        char *data = NULL, **v = NULL;
        size_t len = 0, cap = 0, count = 0, vcap = 0;

        if (f == NULL)
                return NULL;
        for (;;) {
                size_t got;

                if (len + 4096 + 1 > cap) {
                        char *q;

                        if (cap >= MIGRATE_MAX_FILE || (q = realloc(data, cap + 65536)) == NULL) {
                                free(data);
                                fclose(f);
                                errno = EFBIG;
                                return NULL;
                        }
                        data = q;
                        cap += 65536;
                }
                got = fread(data + len, 1, 4096, f);
                len += got;
                if (got < 4096)
                        break;
        }
        if (ferror(f)) {
                free(data);
                fclose(f);
                errno = EIO;
                return NULL;
        }
        fclose(f);
        data[len] = '\0';
        *final_newline = len == 0 || data[len - 1] == '\n';
        for (char *p = data; p < data + len;) {
                char *nl = memchr(p, '\n', (size_t) (data + len - p));

                if (!grow(&v, &vcap, count, sizeof(*v))) {
                        free(v);
                        free(data);
                        errno = ENOMEM;
                        return NULL;
                }
                v[count++] = p;
                if (nl == NULL)
                        break;
                *nl = '\0';
                p = nl + 1;
        }
        *lines = v;
        *n = count;
        return data;
}

static void diff_line(char mark, const char *text, bool last, bool final_newline)
{
        printf("%c%s\n", mark, text);
        if (last && !final_newline)
                puts("\\ No newline at end of file");
}

/*
 * One file's changes, targets[from, to), as a unified diff patch -p1
 * applies from the root. Returns the lines left for a person to change.
 */
static unsigned migrate_file(size_t from, size_t to, unsigned *changed)
{
        const char *path = targets[from]->path, *name = shown(path);
        char *data, **lines = NULL, **repl;
        size_t n = 0;
        bool final_newline = true;
        unsigned by_hand = 0;

        /* Its name would be part of the diff's syntax. */
        for (const char *p = name; *p != '\0'; p++)
                if ((unsigned char) *p < 0x20 || *p == 0x7f) {
                        fputs("slpam-audit: ", stderr);
                        put_text(stderr, name, strlen(name));
                        fputs(": no diff can name this file; change it to pam_slinit.so by hand\n", stderr);
                        return (unsigned) (to - from);
                }
        data = read_lines(path, &lines, &n, &final_newline);
        if (data == NULL) {
                fprintf(stderr, "slpam-audit: %s: %s; not changed\n", name, strerror(errno));
                return (unsigned) (to - from);
        }
        repl = calloc(n > 0 ? n : 1, sizeof(*repl));
        if (repl == NULL) {
                oom = true;
                free(lines);
                free(data);
                return (unsigned) (to - from);
        }
        for (size_t t = from; t < to; t++) {
                size_t i = (size_t) targets[t]->lineno - 1;
                int r = targets[t]->lineno >= 1 && i < n ? slpam_migrate_line(lines[i], &repl[i]) : 0;

                if (r == -2)
                        oom = true;
                if (r != 1) {
                        fprintf(stderr, "%s:%d: %s: change it to pam_slinit.so by hand\n", name,
                                targets[t]->lineno,
                                r == -1 ? "the module is on a continuation line" :
                                "the file changed since it was read, or the line is not one --migrate can rewrite");
                        by_hand++;
                }
        }

        /* Hunks: changes closer than twice the context share one. */
        for (size_t i = 0, header = 0; i < n; i++) {
                size_t first, last, start, end;

                if (repl[i] == NULL)
                        continue;
                if (header++ == 0)
                        printf("--- a%s\n+++ b%s\n", name, name);
                first = last = i;
                for (size_t j = i + 1; j < n && j <= last + 2 * CONTEXT; j++)
                        if (repl[j] != NULL)
                                last = j;
                start = first > CONTEXT ? first - CONTEXT : 0;
                end = last + CONTEXT + 1 < n ? last + CONTEXT + 1 : n;
                printf("@@ -%zu,%zu +%zu,%zu @@\n", start + 1, end - start, start + 1, end - start);
                for (size_t k = start; k < end; k++) {
                        bool at_end = k == n - 1;

                        if (repl[k] == NULL) {
                                diff_line(' ', lines[k], at_end, final_newline);
                                continue;
                        }
                        diff_line('-', lines[k], at_end, final_newline);
                        diff_line('+', repl[k], at_end, final_newline);
                        (*changed)++;
                }
                i = last;
        }

        for (size_t i = 0; i < n; i++)
                free(repl[i]);
        free(repl);
        free(lines);
        free(data);
        return by_hand;
}

static void forget_targets(void)
{
        tdestroy(targets_seen, forget_nothing);
        targets_seen = NULL;
        for (size_t i = 0; i < n_targets; i++) {
                free(targets[i]->path);
                free(targets[i]->module);
                free(targets[i]);
        }
        free(targets);
        targets = NULL;
        n_targets = 0;
}

/* Every target, file by file. Returns the lines left for a person. */
static unsigned migrate(unsigned *changed, unsigned *files)
{
        unsigned by_hand = 0;

        if (n_targets > 0)
                qsort(targets, n_targets, sizeof(*targets), compare_targets);
        for (size_t from = 0, to; from < n_targets; from = to) {
                unsigned before = *changed;

                for (to = from + 1; to < n_targets && strcmp(targets[to]->path, targets[from]->path) == 0; to++)
                        ;
                by_hand += migrate_file(from, to, changed);
                if (*changed > before)
                        (*files)++;
        }
        return by_hand;
}

/* --- user records ------------------------------------------------------- */

/*
 * systemd's JSON user records, which pam_slinit.so applies at login
 * (src/userrecord.c): what the module would refuse, and what it would
 * leave out, said before anybody logs in. The directories in systemd's
 * order; a record in a later one is shadowed by the same user's earlier.
 */
static const char *const userdb_dirs[] = {
        "/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb",
};

struct record_report {
        const char *path;
};

static void record_field_warning(void *userdata, const char *field, const char *why)
{
        const struct record_report *w = userdata;

        report(w->path, 0, NULL, WARNING, "user record: %s: %s; pam_slinit.so leaves it out", field, why);
}

/* A user in the audited system's /etc/passwd. */
struct user {
        char *name;
        long uid;
};

/* All of them, the first of a name. */
static void *read_passwd(void)
{
        char *path = rooted("/etc/passwd"), line[1024];
        FILE *f = path != NULL ? fopen_in_root(path) : NULL;
        void *users = NULL;
        bool whole = true;

        if (f == NULL && path != NULL && errno != ENOENT)
                report(path, 0, NULL, ERROR, "cannot read: %s; no user record was checked against it",
                       strerror(errno));
        while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
                char *colon = strchr(line, ':'), *uid;
                bool start = whole;
                struct user *u;

                whole = strchr(line, '\n') != NULL;
                if (!start || colon == NULL)
                        continue;
                spend(1);
                *colon = '\0';
                /* name:password:uid: */
                uid = strchr(colon + 1, ':');
                u = malloc(sizeof(*u));
                if (u == NULL) {
                        oom = true;
                        break;
                }
                *u = (struct user) { xstrdup(line), uid != NULL ? strtol(uid + 1, NULL, 10) : -1 };
                if (tfind(u, &users, same_name) != NULL)
                        forget_named(u);
                else if (tsearch(u, &users, same_name) == NULL) {
                        oom = true;
                        forget_named(u);
                }
        }
        if (f != NULL)
                fclose(f);
        free(path);
        return users;
}

static long passwd_uid(void *const *users, const char *name)
{
        struct user key = { .name = (char *) name }, **u = tfind(&key, users, same_name);

        return u != NULL ? (*u)->uid : -1;
}

/* A small file under the root, trimmed at the first newline, or "". */
static void read_small(const char *rel, char *out, size_t n)
{
        char *path;
        FILE *f;

        out[0] = '\0';
        if (asprintf(&path, "%s%s", strcmp(root, "/") == 0 ? "" : root, rel) < 0)
                return;
        f = fopen_in_root(path);
        free(path);
        if (f == NULL)
                return;
        if (fgets(out, (int) n, f) == NULL)
                out[0] = '\0';
        out[strcspn(out, "\n")] = '\0';
        fclose(f);
}

static void audit_record(const char *path, const char *user, uid_t owner, const char *machine_id,
                         const char *hostname, void *const *users)
{
        struct record_report w = { path };
        struct slpam_user_record r;
        char err[256] = "", *buf = NULL;
        size_t len = 0;
        struct stat st;
        long uid;
        int fd, e;

        fd = open_regular(path, &st);
        if (fd < 0) {
                if (errno == EINVAL)
                        report(path, 0, NULL, ERROR,
                               "user record: not a regular file; pam_slinit.so does not use it");
                else
                        report(path, 0, NULL, WARNING, "user record: cannot read: %s", strerror(errno));
                return;
        }
        if (st.st_uid != owner || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                report(path, 0, NULL, ERROR,
                       "user record: %s; pam_slinit.so uses only a record that is root's alone",
                       st.st_uid != owner ? "not owned by root" : "writable by others");
                close(fd);
                return;
        }
        if (st.st_size > 0 && st.st_size <= (1 << 20) && (buf = malloc((size_t) st.st_size)) == NULL)
                oom = true;
        if (buf != NULL) {
                ssize_t n;

                while (len < (size_t) st.st_size && (n = read(fd, buf + len, (size_t) st.st_size - len)) > 0)
                        len += (size_t) n;
        }
        close(fd);
        e = slpam_user_record_parse(buf != NULL ? buf : "", len, user, machine_id[0] != '\0' ? machine_id : NULL,
                                    hostname[0] != '\0' ? hostname : NULL, &r, record_field_warning, &w, err,
                                    sizeof(err));
        free(buf);
        if (e < 0) {
                report(path, 0, NULL, ERROR, "user record: %s; pam_slinit.so does not use it",
                       err[0] != '\0' ? err : strerror(-e));
                return;
        }
        uid = passwd_uid(users, user);
        if (uid < 0)
                report(path, 0, NULL, NOTE, "user record for '%s', who is not in /etc/passwd", user);
        else {
                switch (slpam_user_record_use(&r, (uint32_t) uid)) {
                case SLPAM_RECORD_APPLIES:
                        break;
                case SLPAM_RECORD_RESTRICTS:
                        if (r.uid_unreadable)
                                report(path, 0, NULL, ERROR,
                                       "user record: its uid is not a uid; pam_slinit.so applies only what it "
                                       "restricts");
                        else
                                report(path, 0, NULL, ERROR,
                                       "user record gives uid %u on this machine, /etc/passwd %ld; pam_slinit.so "
                                       "applies only what it restricts",
                                       (unsigned) r.uid, uid);
                        slpam_user_record_keep_restrictions(&r);
                        break;
                case SLPAM_RECORD_NOT_USED:
                default:
                        report(path, 0, NULL, ERROR,
                               "user record gives uid %u, /etc/passwd %ld; pam_slinit.so does not use it",
                               (unsigned) (r.have_uid ? r.uid : r.top_uid), uid);
                }
        }
        if (r.time_zone != NULL) {
                char *tz;
                struct stat zst;

                if (asprintf(&tz, "%s/usr/share/zoneinfo/%s", strcmp(root, "/") == 0 ? "" : root, r.time_zone) >= 0) {
                        if (stat_in_root(tz, &zst) < 0 || !S_ISREG(zst.st_mode))
                                report(path, 0, NULL, WARNING,
                                       "user record: timeZone %s is not installed; pam_slinit.so does not set TZ",
                                       r.time_zone);
                        free(tz);
                }
        }
        slpam_user_record_free(&r);
}

static void audit_userdb(void)
{
        const char *prefix = strcmp(root, "/") == 0 ? "" : root;
        char machine_id[64], hostname[256], *etc;
        void *seen = NULL, *users = NULL;
        bool have_users = false;
        struct stat st;
        uid_t owner = 0;

        /* "Root's" in the audited tree: whoever owns its /etc (root, on a system). */
        if (asprintf(&etc, "%s/etc", prefix) >= 0) {
                if (stat_in_root(etc, &st) == 0)
                        owner = st.st_uid;
                free(etc);
        }
        read_small("/etc/machine-id", machine_id, sizeof(machine_id));
        read_small("/etc/hostname", hostname, sizeof(hostname));
        for (size_t d = 0; d < sizeof(userdb_dirs) / sizeof(userdb_dirs[0]); d++) {
                char *dir;
                DIR *dh;
                struct dirent *e;

                if (asprintf(&dir, "%s%s", prefix, userdb_dirs[d]) < 0)
                        break;
                dh = opendir_in_root(dir);
                if (dh == NULL) {
                        free(dir);
                        continue;
                }
                while ((e = readdir(dh)) != NULL) {
                        size_t len = strlen(e->d_name);
                        char *user, *path;
                        struct user *u;

                        if (len <= 5 || strcmp(e->d_name + len - 5, ".user") != 0 || e->d_name[0] == '.')
                                continue;
                        user = strndup(e->d_name, len - 5);
                        if (user == NULL || asprintf(&path, "%s/%s", dir, e->d_name) < 0) {
                                free(user);
                                oom = true;
                                continue;
                        }
                        /* <uid>.user is systemd's link for lookups by uid, to the
                         * <name>.user beside it; an all-digit name is never a user
                         * name there (valid_user_group_name). The module looks
                         * records up by name and does not read it. */
                        if (user[strspn(user, "0123456789")] == '\0') {
                                report(path, 0, NULL, NOTE,
                                       "user record named by uid (systemd's lookup by uid); pam_slinit.so reads "
                                       "records by user name and does not use this one");
                                free(path);
                                free(user);
                                continue;
                        }
                        if (tfind(&user, &seen, same_name) != NULL)
                                report(path, 0, NULL, NOTE,
                                       "user record for '%s' is shadowed by one earlier in the search path", user);
                        else {
                                if (!have_users)
                                        users = read_passwd();
                                have_users = true;
                                audit_record(path, user, owner, machine_id, hostname, &users);
                                u = calloc(1, sizeof(*u));
                                if (u != NULL)
                                        u->name = xstrdup(user);
                                if (u == NULL || tsearch(u, &seen, same_name) == NULL)
                                        oom = true;
                        }
                        free(path);
                        free(user);
                }
                closedir(dh);
                free(dir);
        }
        tdestroy(seen, forget_named);
        tdestroy(users, forget_named);
}

/* --- --json --------------------------------------------------------------- */

/*
 * s as a JSON string: quotes, backslashes and control characters escaped,
 * and a byte that is not part of valid UTF-8 (a file name may have one) as
 * U+FFFD, so that what is printed always parses.
 */
static void json_string(FILE *f, const char *s, size_t n)
{
        const unsigned char *p = (const unsigned char *) s, *end = p + n;

        fputc('"', f);
        while (p < end) {
                size_t k;

                if (*p == '"' || *p == '\\') {
                        fputc('\\', f);
                        fputc(*p++, f);
                } else if (*p < 0x20 || *p == 0x7f) {
                        fprintf(f, "\\u%04x", *p++);
                } else if ((k = utf8_len(p)) == 0 || (size_t) (end - p) < k) {
                        fputs("\\ufffd", f);
                        p++;
                } else {
                        fwrite(p, 1, k, f);
                        p += k;
                }
        }
        fputc('"', f);
}

/* The length of the service that starts at `at` in a finding's list. */
static size_t service_length(const struct finding *f, size_t at)
{
        return (size_t) ((char *) memchr(f->services + at, '/', f->n_services - at) - (f->services + at));
}

static void json_findings(FILE *f, bool quiet, size_t n_services, unsigned checked, const size_t counts[3])
{
        bool first = true;

        fputs("{\"root\":", f);
        json_string(f, root, strlen(root));
        fprintf(f, ",\"services\":%zu,\"with_pam_slinit\":%u,\"errors\":%zu,\"warnings\":%zu,\"notes\":%zu,"
                   "\"findings\":[", n_services, checked, counts[ERROR], counts[WARNING], counts[NOTE]);
        for (size_t i = 0; i < n_findings; i++) {
                const struct finding *fd = findings[i];
                const char *colon = strrchr(fd->where, ':');

                if (quiet && fd->level == NOTE)
                        continue;
                fputs(first ? "\n{" : ",\n{", f);
                first = false;
                fputs("\"file\":", f);
                json_string(f, fd->where, colon != NULL ? (size_t) (colon - fd->where) : strlen(fd->where));
                fprintf(f, ",\"line\":%d,\"level\":\"%s\",\"message\":", colon != NULL ? atoi(colon + 1) : 0,
                        level_names[fd->level]);
                json_string(f, fd->message, strlen(fd->message));
                fputs(",\"services\":[", f);
                for (size_t at = 1, len; at < fd->n_services; at += len + 1) {
                        len = service_length(fd, at);
                        if (at > 1)
                                fputc(',', f);
                        json_string(f, fd->services + at, len);
                }
                fputs("]}", f);
        }
        fputs(first ? "]}\n" : "\n]}\n", f);
}

/* --- main ---------------------------------------------------------------- */

/* Findings in file order, then line order, so a file reads top to bottom. */
static int compare_findings(const void *a, const void *b)
{
        const struct finding *x = *(struct finding *const *) a, *y = *(struct finding *const *) b;
        const char *cx = strrchr(x->where, ':'), *cy = strrchr(y->where, ':');
        size_t lx = (size_t) (cx - x->where), ly = (size_t) (cy - y->where);
        int r = strncmp(x->where, y->where, lx < ly ? lx : ly);

        if (r != 0 || lx != ly)
                return r != 0 ? r : (lx < ly ? -1 : 1);
        r = atoi(cx + 1) - atoi(cy + 1);
        if (r != 0)
                return r;
        return strcmp(x->message, y->message);
}

/*
 * What a package manager, patch or an editor leaves beside a file it did
 * not want to overwrite: "sshd.new-9.9p1_1" (xbps), "sshd.rpmnew". libpam
 * opens whatever service an application names, and none names these. A file
 * that includes one still has it read.
 */
static bool leftover(const char *name)
{
        static const char *const suffixes[] = {
                ".rpmnew", ".rpmsave", ".rpmorig", ".dpkg-dist", ".dpkg-old", ".dpkg-new", ".pacnew",
                ".pacsave", ".orig", ".bak",
        };
        size_t n = strlen(name);

        if (name[0] == '.' || strchr(name, '~') != NULL || strstr(name, ".new-") != NULL)
                return true;
        for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
                size_t k = strlen(suffixes[i]);

                if (n > k && strcmp(name + n - k, suffixes[i]) == 0)
                        return true;
        }
        return false;
}

/* Every service name in the PAM directories, /etc first, each once. */
static char **services(size_t *count)
{
        char **names = NULL;
        size_t n = 0, cap = 0, kept = 0;

        for (size_t d = 0; d < libpam.n_conf; d++) {
                char *dir;
                DIR *dh;
                struct dirent *e;

                if (asprintf(&dir, "%s%s", strcmp(root, "/") == 0 ? "" : root, libpam.conf[d]) < 0)
                        break;
                dh = opendir_in_root(dir);
                free(dir);
                if (dh == NULL)
                        continue;
                while ((e = readdir(dh)) != NULL) {
                        if (leftover(e->d_name))
                                continue;
                        if (!grow(&names, &cap, n, sizeof(*names)))
                                break;
                        names[n++] = xstrdup(e->d_name);
                }
                closedir(dh);
        }
        if (n > 0)
                qsort(names, n, sizeof(*names), compare_names);
        for (size_t i = 0; i < n; i++)
                if (kept > 0 && strcmp(names[kept - 1], names[i]) == 0)
                        free(names[i]);
                else
                        names[kept++] = names[i];
        *count = kept;
        return names;
}

/*
 * Whether all that was printed went out: a full disk or a closed pipe is
 * told of here, and a report that nobody got is not one that says all is
 * well. Closed from the start is fine when there was nothing to print.
 */
static bool written(void)
{
        bool failed = fflush(stdout) != 0 || ferror(stdout);

        if (!failed && fclose(stdout) != 0 && errno != EBADF)
                failed = true;
        if (failed)
                fprintf(stderr, "slpam-audit: cannot write the output: %s\n", strerror(errno));
        return !failed;
}

static void usage(FILE *f)
{
        fputs("Usage: slpam-audit [--root DIR] [--strict] [--quiet] [--json]\n"
              "       slpam-audit [--root DIR] --migrate\n"
              "\n"
              "Checks the PAM stacks in /etc/pam.d and sshd_config for what makes\n"
              "pam_slinit.so unsafe or ineffective. Reads only.\n"
              "\n"
              "  -r, --root DIR  audit the system mounted at DIR (an installer's target)\n"
              "  -s, --strict    exit 1 on a warning too, not only on an error\n"
              "  -q, --quiet     print errors and warnings, not notes or the summary\n"
              "  -j, --json      print the findings and the counts as one JSON object\n"
              "  -m, --migrate   print, as a diff for patch -p1, the change from\n"
              "                  pam_elogind.so or pam_systemd.so to pam_slinit.so;\n"
              "                  findings go to standard error\n"
              "  -h, --help      this text\n"
              "\n"
              "A stack that refuses the login is an error in every service people log\n"
              "in through: login, sshd, su, sudo, doas and the display managers by\n"
              "name, 'other', and any that includes system-login or names\n"
              "pam_slinit.so, pam_elogind.so or pam_systemd.so. Over a module that is\n"
              "missing it is a warning in other services, in the auth stack of\n"
              "NAME-fingerprint and NAME-smartcard beside another NAME service, and\n"
              "where it depends on what other modules return.\n"
              "\n"
              "Exit status: 0 nothing wrong, 1 something to fix, 2 nothing to audit\n"
              "or a usage error.\n"
              "With --migrate, 1 also when a line has to be changed by hand.\n", f);
}

int main(int argc, char **argv)
{
        static const struct option longopts[] = {
                { "root", required_argument, NULL, 'r' },
                { "strict", no_argument, NULL, 's' },
                { "quiet", no_argument, NULL, 'q' },
                { "migrate", no_argument, NULL, 'm' },
                { "json", no_argument, NULL, 'j' },
                { "help", no_argument, NULL, 'h' },
                { 0 },
        };
        bool strict = false, quiet = false;
        size_t n_services, audited = 0, counts[3] = { 0 };
        struct stat st;
        unsigned checked = 0, candidates = 0, changed = 0, files = 0, by_hand = 0;
        FILE *out = stdout;
        bool json = false;
        char **names, *sshd;
        int c, asked;

        while ((c = getopt_long(argc, argv, "r:sqmjh", longopts, NULL)) != -1) {
                switch (c) {
                case 'r':
                        root = optarg;
                        break;
                case 's':
                        strict = true;
                        break;
                case 'q':
                        quiet = true;
                        break;
                case 'm':
                        migrating = true;
                        break;
                case 'j':
                        json = true;
                        break;
                case 'h':
                        usage(stdout);
                        return written() ? 0 : 2;
                default:
                        usage(stderr);
                        return 2;
                }
        }
        if (optind != argc || (migrating && (strict || quiet || json))) {
                usage(stderr);
                return 2;
        }
        /* The diff is what goes to standard output; what to know about it, the other way. */
        if (migrating) {
                out = stderr;
                quiet = true;
                /*
                 * It is unbuffered, and a report is many small pieces. exit() writes what is left.
                 * The buffer is ours, since musl makes none.
                 */
                static char buffer[1 << 16];

                setvbuf(stderr, buffer, _IOFBF, sizeof(buffer));
        }

        if (strcmp(root, "/") != 0) {
                root_fd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
                if (root_fd < 0) {
                        fprintf(stderr, "slpam-audit: %s: %s\n", root, strerror(errno));
                        return 2;
                }
                /* Without it a link there would lead to this machine's files, and their words into the report. */
                asked = open_in_root(root, O_PATH);
                if (asked < 0) {
                        fprintf(stderr, "slpam-audit: cannot keep to the files under %s: openat2: %s (it takes "
                                "Linux 5.6, and a sandbox that lets it through)\n", root, strerror(errno));
                        return 2;
                }
                close(asked);
        }
        find_libpam();
        names = services(&n_services);
        if (n_services == 0) {
                fprintf(stderr, "slpam-audit: no PAM services under %s/etc/pam.d\n",
                        strcmp(root, "/") == 0 ? "" : root);
                return 2;
        }
        find_fragments(names, n_services);
        for (size_t i = 0; i < n_services; i++) {
                size_t k = node_of(names[i]);

                if (k < n_nodes && nodes[k].fragment)
                        continue;
                audited++;
                if (!never_opened(names[i])) {
                        audit_service(names[i], &checked, &candidates);
                        continue;
                }
                sshd = service_path(names[i], &st);
                if (sshd != NULL)
                        report(sshd, 0, NULL, WARNING, "libpam looks for services in lower case, and never opens "
                                                       "this file as one: it was not checked");
                free(sshd);
        }

        if (asprintf(&sshd, "%s/etc/ssh/sshd_config", strcmp(root, "/") == 0 ? "" : root) >= 0) {
                sshd_file(sshd, 0);
                /* Without PAM sshd runs no session module: the default. */
                if (sshd_stack_slinit && !use_pam && !sshd_aborted && stat_in_root(sshd, &st) == 0)
                        report(use_pam_seen ? use_pam_file : sshd, use_pam_seen ? use_pam_line : 0, "sshd",
                               WARNING,
                               "UsePAM is %s: sshd opens no PAM session, so ssh logins never reach "
                               "pam_slinit.so", use_pam_seen ? "not yes" : "not set, and defaults to no");
                free(use_pam_file);
                free(sshd);
        }
        audit_userdb();

        if (n_findings > 0)
                qsort(findings, n_findings, sizeof(*findings), compare_findings);
        for (size_t i = 0; i < n_findings; i++) {
                const struct finding *f = findings[i];

                counts[f->level]++;
                if ((quiet && f->level == NOTE) || json)
                        continue;
                put_text(out, f->where, strlen(f->where));
                fprintf(out, ": %s: ", level_names[f->level]);
                put_text(out, f->message, strlen(f->message));
                for (size_t at = 1, len; at < f->n_services; at += len + 1) {
                        len = service_length(f, at);
                        fputs(at == 1 ? " [" : ", ", out);
                        put_text(out, f->services + at, len);
                }
                fputs(f->n_services > 0 ? "]\n" : "\n", out);
        }
        if (migrating) {
                bool refused = locks_out, missing = false;

                for (size_t i = 0; i < n_targets; i++)
                        missing = missing || targets[i]->missing;
                /* A patch that would leave no one able to log in is not printed. */
                if (missing) {
                        fprintf(stderr, "slpam-audit: pam_slinit.so is not installed; %s\n",
                                refused ? "a session stack changed to it would refuse every login, so no "
                                          "diff is printed: install it first" :
                                          "install it before applying the diff, or logins get no session");
                }
                if (refused)
                        forget_targets();
                by_hand = migrate(&changed, &files);
                forget_targets();
                if (refused)
                        by_hand = 1;
                else if (changed == 0 && by_hand == 0)
                        fprintf(stderr, "slpam-audit: nothing to migrate: no session stack names "
                                "pam_elogind.so or pam_systemd.so\n");
                else if (changed > 0)
                        fprintf(stderr, "slpam-audit: %u line%s in %u file%s; review, then apply with\n"
                                "  slpam-audit%s%s --migrate | patch -d %s -p1\n"
                                "and run slpam-audit%s%s again\n",
                                changed, changed == 1 ? "" : "s", files, files == 1 ? "" : "s",
                                strcmp(root, "/") == 0 ? "" : " --root ", strcmp(root, "/") == 0 ? "" : root,
                                root,
                                strcmp(root, "/") == 0 ? "" : " --root ", strcmp(root, "/") == 0 ? "" : root);
        }
        if (json)
                json_findings(stdout, quiet, audited, checked, counts);
        else if (!quiet) {
                printf("slpam-audit: %zu service%s, %u with pam_slinit.so: %zu error%s, %zu warning%s, "
                       "%zu note%s\n", audited, audited == 1 ? "" : "s", checked,
                       counts[ERROR], counts[ERROR] == 1 ? "" : "s", counts[WARNING],
                       counts[WARNING] == 1 ? "" : "s", counts[NOTE], counts[NOTE] == 1 ? "" : "s");
                if (checked == 0 && candidates > 0)
                        printf("slpam-audit: no service loads pam_slinit.so yet; %u would, in place of "
                               "pam_elogind.so or pam_systemd.so, and were checked for that\n", candidates);
        }

        tdestroy(findings_seen, forget_nothing);
        for (size_t i = 0; i < n_findings; i++) {
                free(findings[i]->where);
                free(findings[i]->message);
                free(findings[i]->services);
                free(findings[i]);
        }
        free(findings);
        for (size_t i = 0; i < n_services; i++)
                free(names[i]);
        free(names);
        forget_nodes();
        forget_modules();
        forget_libpam();
        if (oom) {
                fprintf(stderr, "slpam-audit: out of memory, the report is incomplete\n");
                return 2;
        }
        if (!written())
                return 2;
        return counts[ERROR] > 0 || (strict && counts[WARNING] > 0) || by_hand > 0 ? 1 : 0;
}
