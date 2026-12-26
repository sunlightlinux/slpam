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

#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <glob.h>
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
#include "sshconf.h"

#define MAX_DEPTH 16       /* include nesting, as Linux-PAM's own limit is about */
#define MAX_LINES 100000    /* lines read for one stack, includes and all */
#define MAX_TOKENS 256      /* words on one line; more is reported, not dropped silently */

enum level { NOTE, WARNING, ERROR };

static const char *const level_names[] = { "note", "warning", "error" };

/* --- findings ------------------------------------------------------------ */

struct finding {
        char *where;    /* file:line, relative to the root */
        enum level level;
        char *message;
        char *services; /* the services it was reached from, comma-separated */
};

static unsigned budget;   /* lines left for the stack being loaded */
static bool budget_spent; /* and whether they ran out, reported once */
static struct finding *findings;
static size_t n_findings, cap_findings;
static const char *root = "/";
static bool oom;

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

/* Whether name is one of the entries of a ", "-separated list. */
static bool listed(const char *list, const char *name)
{
        size_t n = strlen(name);

        for (const char *p = list; *p != '\0';) {
                size_t len = strcspn(p, ",");

                if (len == n && strncmp(p, name, n) == 0)
                        return true;
                p += len;
                p += strspn(p, ", ");
        }
        return false;
}

static void report(const char *file, int line, const char *service, enum level level,
                   const char *fmt, ...) __attribute__((format(printf, 5, 6)));

static void report(const char *file, int line, const char *service, enum level level,
                   const char *fmt, ...)
{
        char where[4096], *message;
        va_list ap;

        snprintf(where, sizeof(where), "%s:%d", shown(file), line);
        va_start(ap, fmt);
        if (vasprintf(&message, fmt, ap) < 0) {
                va_end(ap);
                oom = true;
                return;
        }
        va_end(ap);

        /* One line in a shared file is one finding, however many services reach it. */
        for (size_t i = 0; i < n_findings; i++) {
                struct finding *f = &findings[i];

                if (strcmp(f->where, where) == 0 && strcmp(f->message, message) == 0) {
                        char *more;

                        free(message);
                        if (service == NULL || listed(f->services, service))
                                return;
                        if (asprintf(&more, "%s, %s", f->services, service) < 0) {
                                oom = true;
                                return;
                        }
                        free(f->services);
                        f->services = more;
                        return;
                }
        }
        if (!grow(&findings, &cap_findings, n_findings, sizeof(*findings))) {
                free(message);
                return;
        }
        findings[n_findings++] = (struct finding) {
                .where = xstrdup(where),
                .level = level,
                .message = message,
                .services = xstrdup(service != NULL ? service : ""),
        };
}

/* --- files under the root ------------------------------------------------ */

/*
 * Every path the audit builds is the root followed by an absolute path on
 * the audited system. With --root, an absolute symlink there — Debian's
 * /etc/pam.d is full of alternatives — must resolve inside the root, not
 * on the machine running the audit, or the audit reads the host's files
 * and reports on the wrong system. openat2(RESOLVE_IN_ROOT) does exactly
 * that; on a kernel without it (before 5.6) the plain path is used.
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
        int fd;

        if (root_fd < 0 || strncmp(path, root, n) != 0 || path[n] != '/')
                return open(path, flags | O_CLOEXEC);
        fd = (int) syscall(SYS_openat2, root_fd, path + n, &how, sizeof(how));
        if (fd < 0 && errno == ENOSYS)
                return open(path, flags | O_CLOEXEC);
        return fd;
}

static int stat_in_root(const char *path, struct stat *st)
{
        int fd = open_in_root(path, O_PATH), r;

        if (fd < 0)
                return -1;
        r = fstat(fd, st);
        close(fd);
        return r;
}

static FILE *fopen_in_root(const char *path)
{
        int fd = open_in_root(path, O_RDONLY | O_NOCTTY | O_NONBLOCK);
        struct stat st;
        FILE *f;

        if (fd < 0)
                return NULL;
        /* A configuration file, not a FIFO or a device to hang on. */
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
                close(fd);
                errno = EINVAL;
                return NULL;
        }
        f = fdopen(fd, "r");
        if (f == NULL)
                close(fd);
        return f;
}

static DIR *opendir_in_root(const char *path)
{
        int fd = open_in_root(path, O_RDONLY | O_DIRECTORY);
        DIR *d;

        if (fd < 0)
                return NULL;
        d = fdopendir(fd);
        if (d == NULL)
                close(fd);
        return d;
}

/* --- PAM configuration --------------------------------------------------- */

struct pamline {
        char *file;
        int lineno;
        bool dash;      /* "-session": no complaint if the module is missing */
        char *control;
        char *module;   /* the basename */
        char *args[MAX_TOKENS];
        int nargs;
};

struct stack {
        struct pamline *lines;
        size_t n, cap;
        size_t seen;    /* lines of the type read, skipped "-" lines included */
};

static void stack_free(struct stack *s)
{
        for (size_t i = 0; i < s->n; i++) {
                free(s->lines[i].file);
                free(s->lines[i].control);
                free(s->lines[i].module);
                for (int k = 0; k < s->lines[i].nargs; k++)
                        free(s->lines[i].args[k]);
        }
        free(s->lines);
        s->lines = NULL;
        s->n = s->cap = s->seen = 0;
}

/*
 * The file a service or an include names: /etc/pam.d first, then the
 * vendor directory Linux-PAM falls back to. A name with a '/' is taken as
 * a path, under the root.
 */
static char *service_path(const char *name)
{
        static const char *const dirs[] = { "/etc/pam.d", "/usr/lib/pam.d", "/usr/share/pam.d" };
        char *path;
        struct stat st;

        for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
                if (name[0] == '/') {
                        if (asprintf(&path, "%s%s", strcmp(root, "/") == 0 ? "" : root, name) < 0)
                                return NULL;
                } else if (asprintf(&path, "%s%s/%s", strcmp(root, "/") == 0 ? "" : root, dirs[i],
                                    name) < 0)
                        return NULL;
                if (stat_in_root(path, &st) == 0 && S_ISREG(st.st_mode))
                        return path;
                free(path);
                if (name[0] == '/')
                        break;
        }
        return NULL;
}

static const char *basename_of(const char *path)
{
        const char *slash = strrchr(path, '/');

        return slash != NULL ? slash + 1 : path;
}

static void load(const char *name, const char *type, const char *service, int depth,
                 struct stack *out, const char *from, int from_line);

/* libpam's names for what a module can return, in its order (_pam_token_returns). */
static const char *const pam_returns[] = {
        "success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied",
        "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries",
        "new_authtok_reqd", "acct_expired", "session_err", "cred_unavail", "cred_expired", "cred_err",
        "no_module_data", "conv_err", "authtok_err", "authtok_recover_err", "authtok_lock_busy",
        "authtok_disable_aging", "try_again", "ignore", "abort", "authtok_expired", "module_unknown",
        "bad_item", "conv_again", "incomplete", "default",
};

/*
 * What a line with this control does to its stack when it returns `result`,
 * as _pam_parse_control and the dispatcher have it: the four keywords, or
 * value=action pairs, where "ignore", "reset" and a jump count do not fail
 * and an unset value does. 1 fails the stack, 0 does not, -1 a control
 * libpam cannot parse, whose line fails whatever the module returns.
 */
static int control_verdict(const char *control, const char *result)
{
        enum { UNSET = -1, IGNORED, FAILS };
        int action = UNSET, fallback = UNSET, pairs = 0;
        const char *p = control;

        if (strcasecmp(control, "required") == 0 || strcasecmp(control, "requisite") == 0)
                return strcmp(result, "success") != 0;
        if (strcasecmp(control, "optional") == 0 || strcasecmp(control, "sufficient") == 0)
                return false;
        for (;;) {
                static const struct {
                        const char *name;
                        int effect;
                } actions[] = { { "ignore", IGNORED }, { "ok", FAILS }, { "done", FAILS },
                                { "bad", FAILS }, { "die", FAILS }, { "reset", IGNORED } };
                const char *value = NULL;
                int effect = UNSET;

                p += strspn(p, " \t\n\v\f\r");
                if (*p == '\0') {
                        /* "[]" sets nothing, so every value is bad. */
                        if (pairs == 0)
                                return -1;
                        break;
                }
                pairs++;
                for (size_t i = 0; i < sizeof(pam_returns) / sizeof(pam_returns[0]) && value == NULL; i++)
                        if (strncmp(p, pam_returns[i], strlen(pam_returns[i])) == 0)
                                value = pam_returns[i];
                if (value == NULL)
                        return -1;
                p += strlen(value);
                p += strspn(p, " \t\n\v\f\r");
                if (*p++ != '=')
                        return -1;
                p += strspn(p, " \t\n\v\f\r");
                for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]) && effect == UNSET; i++)
                        if (strncmp(p, actions[i].name, strlen(actions[i].name)) == 0) {
                                effect = actions[i].effect;
                                p += strlen(actions[i].name);
                        }
                if (effect == UNSET) {
                        size_t digits = strspn(p, "0123456789");

                        /* A jump of 0 is refused. */
                        if (digits == 0 || strspn(p, "0") == digits)
                                return -1;
                        p += digits;
                        effect = IGNORED;
                }
                if (strcmp(value, result) == 0)
                        action = effect;
                else if (strcmp(value, "default") == 0)
                        fallback = effect;
        }
        if (action == UNSET)
                action = fallback;
        return action != IGNORED;
}

/* Whether such a line fails the login over `result`. */
static bool control_fails(const char *control, const char *result)
{
        return control_verdict(control, result) != 0;
}

/*
 * Whether a module is installed on the audited system: 1 yes, 0 no, -1
 * cannot tell (no module directory under the root at all, as in a tree
 * that holds only configuration). A missing module registers nothing, and
 * its line returns PAM_MODULE_UNKNOWN to the control: the "-" of "-type"
 * only keeps libpam from logging that.
 */
static int module_installed(const char *module)
{
        static const char *const dirs[] = {
                "/usr/lib/security", "/lib/security", "/usr/lib64/security", "/lib64/security",
                "/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
                "/usr/lib/i386-linux-gnu/security", "/usr/lib/arm-linux-gnueabihf/security",
                "/usr/lib/arm-linux-gnueabi/security", "/usr/lib/riscv64-linux-gnu/security",
                "/usr/lib/powerpc64le-linux-gnu/security", "/usr/lib/s390x-linux-gnu/security",
        };
        const char *prefix = strcmp(root, "/") == 0 ? "" : root;
        bool any_dir = false;
        struct stat st;
        char *path;

        if (module[0] == '/') {
                char *slash;
                int r = -1;

                if (asprintf(&path, "%s%s", prefix, module) < 0)
                        return -1;
                if (stat_in_root(path, &st) == 0)
                        r = 1;
                else if ((slash = strrchr(path, '/')) != NULL) {
                        /* Missing from a directory that exists: missing. Otherwise unknown. */
                        *slash = '\0';
                        if (stat_in_root(path, &st) == 0 && S_ISDIR(st.st_mode))
                                r = 0;
                }
                free(path);
                return r;
        }
        for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
                if (asprintf(&path, "%s%s", prefix, dirs[i]) < 0)
                        return -1;
                if (stat_in_root(path, &st) == 0 && S_ISDIR(st.st_mode)) {
                        any_dir = true;
                        free(path);
                        if (asprintf(&path, "%s%s/%s", prefix, dirs[i], module) < 0)
                                return -1;
                        if (stat_in_root(path, &st) == 0) {
                                free(path);
                                return 1;
                        }
                }
                free(path);
        }
        return any_dir ? 0 : -1;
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
        for (int k = 0; k < nargs && l->nargs < MAX_TOKENS; k++)
                l->args[l->nargs++] = xstrdup(args[k]);
}

/*
 * The lines of `type` in service `name`, in the order PAM runs them, with
 * `include` and `substack` (and Debian's `@include`) followed. A loop or
 * a missing file is reported where it is named.
 */
/* PAM_BUF_SIZE, pam_assemble_line() and pam_strtok(): tools/pamconf.c, ported from libpam. */

static void load(const char *name, const char *type, const char *service, int depth,
                 struct stack *out, const char *from, int from_line)
{
        char buf[PAM_BUF_SIZE], *path;
        int phys = 0, first = 0, split = 0, x;
        FILE *f;

        if (depth > MAX_DEPTH) {
                report(from, from_line, service, ERROR, "includes nest deeper than %d: a loop?", MAX_DEPTH);
                return;
        }
        /* Nesting is bounded above; a file that includes itself many times is bounded here. */
        if (depth == 0) {
                budget = MAX_LINES;
                budget_spent = false;
        }
        if (budget_spent)
                return;
        path = service_path(name);
        if (path == NULL) {
                if (from != NULL) {
                        report(from, from_line, service, ERROR,
                               "includes '%s', which does not exist: libpam fails the login", name);
                        out->seen++;
                }
                return;
        }
        f = fopen_in_root(path);
        if (f == NULL) {
                report(path, 0, service, ERROR, "cannot read: %s; it was not checked", strerror(errno));
                free(path);
                return;
        }
        while ((x = pam_assemble_line(f, buf, sizeof(buf), &phys, &first, &split)) > 0) {
                char *next = NULL, *t, *control, *module, *args[MAX_TOKENS];
                bool dash = false;
                int nargs = 0, installed;

                if (budget == 0) {
                        if (!budget_spent)
                                report(path, first, service, ERROR,
                                       "includes expand past %d lines: a loop?", MAX_LINES);
                        budget_spent = true;
                        break;
                }
                budget--;

                /* _pam_parse_conf_file: type, control, module, arguments. */
                t = pam_strtok(buf, &next);
                if (t == NULL)
                        continue;
                if (t[0] == '-') {
                        dash = true;
                        t++;
                }
                /* Debian's 031_pam_include: "@include FILE" is a type, in any case. */
                if (strcasecmp(t, "@include") == 0) {
                        char *target = pam_strtok(NULL, &next);

                        if (target != NULL)
                                load(target, type, service, depth + 1, out, path, first);
                        else
                                report(path, first, service, ERROR,
                                       "@include names no file: libpam fails the login");
                        continue;
                }
                if (strcasecmp(t, type) != 0) {
                        if (strcasecmp(t, "auth") != 0 && strcasecmp(t, "account") != 0 &&
                            strcasecmp(t, "password") != 0 && strcasecmp(t, "session") != 0) {
                                /* libpam puts it in a stack as a line that always fails. */
                                control = pam_strtok(NULL, &next);
                                report(path, first, service,
                                       control == NULL || control_fails(control, "perm_denied") ? ERROR :
                                                                                                WARNING,
                                       "libpam knows no type '%s': the line fails, whatever its module "
                                       "would have done", t);
                        }
                        continue;
                }
                control = pam_strtok(NULL, &next);
                if (control == NULL) {
                        report(path, first, service, ERROR, "no control and no module: libpam fails the login");
                        out->seen++;
                        continue;
                }
                if (strcasecmp(control, "include") == 0 || strcasecmp(control, "substack") == 0) {
                        char *target = pam_strtok(NULL, &next);

                        if (target != NULL)
                                load(target, type, service, depth + 1, out, path, first);
                        else
                                report(path, first, service, ERROR,
                                       "%s names no file: libpam fails the login", control);
                        continue;
                }
                if (control_verdict(control, "success") < 0)
                        report(path, first, service, ERROR,
                               "libpam cannot read the control '%s' and fails this line whatever its "
                               "module returns: every login through it fails", control);
                module = pam_strtok(NULL, &next);
                if (module == NULL) {
                        if (control_verdict(control, "perm_denied") > 0)
                                report(path, first, service, ERROR,
                                       "no module: libpam fails the login over this line");
                        out->seen++;
                        continue;
                }
                out->seen++;
                while (nargs < MAX_TOKENS && (args[nargs] = pam_strtok(NULL, &next)) != NULL)
                        nargs++;
                if (next != NULL && pam_strtok(NULL, &next) != NULL)
                        report(path, first, service, WARNING,
                               "more than %d arguments on one line; the rest were not checked", MAX_TOKENS);
                /* "-session optional pam_systemd.so" on a system without it: a no-op. */
                installed = module_installed(module);
                if (installed == 0 && control_fails(control, "module_unknown"))
                        report(path, first, service, ERROR,
                               "%s is not installed, and libpam fails this line%s: every login "
                               "through it fails", basename_of(module),
                               dash ? " (the '-' only silences the log message)" : "");
                else if (installed == 0 && strcmp(basename_of(module), "pam_slinit.so") == 0)
                        report(path, first, service, WARNING,
                               "pam_slinit.so is not installed: logins go on without a session");
                /* "-session optional pam_systemd.so" on a system without it: a no-op. */
                if (!dash || installed != 0)
                        add_line(out, path, first, dash, control, module, args, nargs);
        }
        if (split > 0)
                report(path, split, service, WARNING,
                       "a line longer than %d bytes: libpam reads what follows as a line of its own",
                       PAM_BUF_SIZE - 1);
        if (x < 0)
                report(path, first, service, ERROR,
                       "a line here runs past libpam's %d-byte buffer, or the file ends inside a "
                       "continuation: libpam stops reading the file here and the stack fails",
                       PAM_BUF_SIZE);
        fclose(f);
        free(path);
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
        bool locks_out; /* its control fails the login when the module is missing */
};

static bool migrating;
static struct target *targets;
static size_t n_targets, cap_targets;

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

static void add_target(const struct pamline *l)
{
        char *path = resolved(l->file);

        if (path == NULL) {
                report(l->file, l->lineno, NULL, WARNING,
                       "cannot tell which file this is; change %s here by hand", l->module);
                return;
        }
        for (size_t i = 0; i < n_targets; i++)
                if (targets[i].lineno == l->lineno && strcmp(targets[i].path, path) == 0) {
                        free(path);
                        return;
                }
        if (!grow(&targets, &cap_targets, n_targets, sizeof(*targets))) {
                free(path);
                return;
        }
        targets[n_targets++] = (struct target) { path, l->lineno, xstrdup(l->module),
                                                 control_fails(l->control, "module_unknown") };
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

static void audit_service(const char *service, unsigned *checked, unsigned *candidates)
{
        struct stack session = { 0 }, auth = { 0 }, account = { 0 };
        const struct pamline *slinit = NULL;
        const char *area;
        bool has_area;
        size_t at = 0;

        load(service, "session", service, 0, &session, NULL, 0);
        load(service, "auth", service, 0, &auth, NULL, 0);
        /* Read for what fails the login; nothing else is asked of it. */
        load(service, "account", service, 0, &account, NULL, 0);
        /*
         * libpam runs "other"'s stack for a type the service's own file
         * does not define (pam_dispatch.c): a service with only an auth
         * line gets other's session stack, pam_slinit.so and all.
         */
        if (strcmp(service, "other") != 0) {
                if (session.seen == 0)
                        load("other", "session", service, 0, &session, NULL, 0);
                if (auth.seen == 0)
                        load("other", "auth", service, 0, &auth, NULL, 0);
                if (account.seen == 0)
                        load("other", "account", service, 0, &account, NULL, 0);
        }
        stack_free(&account);
        if (migrating)
                for (size_t i = 0; i < session.n; i++)
                        if (is_module(&session.lines[i], "pam_elogind.so") ||
                            is_module(&session.lines[i], "pam_systemd.so"))
                                add_target(&session.lines[i]);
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

                        if (!is_module(l, "pam_elogind.so") && !is_module(l, "pam_systemd.so"))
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
                else if (is_module(l, "pam_elogind.so") || is_module(l, "pam_systemd.so"))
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
                bool locks_out = control_fails(slinit->control, "session_err");
                const char *outcome = locks_out ? "every login through this line fails" :
                                                  "logins through this line go on without a session";

                slpam_options_parse(&o, slinit->nargs, (const char *const *) slinit->args, 0,
                                    warn_option, &w);
                /*
                 * The daemon refuses these, as systemd-logind does, and the
                 * module cannot help it: a typo here is a refused session
                 * at every login.
                 */
                if (!slpam_session_class_known(o.session_class))
                        report(slinit->file, slinit->lineno, service, locks_out ? ERROR : WARNING,
                               "pam_slinit.so: class=%s is not a session class systemd-logind and slinit-logind accept "
                               "(user, greeter, lock-screen, background, ...): CreateSession is refused, "
                               "so %s", o.session_class, outcome);
                if (!slpam_session_type_known(o.type))
                        report(slinit->file, slinit->lineno, service, locks_out ? ERROR : WARNING,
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
        if (control_verdict(slinit->control, "session_err") > 0)
                report(slinit->file, slinit->lineno, service, NOTE,
                       "pam_slinit.so is %s: when slinit-logind cannot be reached nobody logs in "
                       "through '%s'; 'optional' lets the login go on unregistered",
                       slinit->control, service);

        stack_free(&auth);
        stack_free(&session);
}

/* --- sshd ---------------------------------------------------------------- */

/* The variables whose value decides what a session is and may do. */
static const char *const guarded[] = {
        "XDG_SESSION_CLASS", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_SEAT", "XDG_VTNR",
        "XDG_AREA", "XDG_SESSION_INHIBIT", "XDG_SESSION_INHIBIT_WHY", "XDG_SESSION_EXTRA_DEVICE_ACCESS",
};

static void sshd_file(const char *path, int depth);

/* For glob(): a directory that is not there matches nothing; one that cannot be read is told. */
static int glob_failed(const char *path, int error)
{
        (void) path;
        return error != ENOENT;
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
                        char *pattern;
                        glob_t g;
                        int r;

                        if (av[i][0] == '\0')
                                continue;
                        if (av[i][0] == '~') {
                                report(path, lineno, NULL, WARNING,
                                       "Include %s is resolved against sshd's working directory; not followed",
                                       av[i]);
                                continue;
                        }
                        /* Relative to SSHDIR, as sshd does, under the root. */
                        if (asprintf(&pattern, "%s%s%s", strcmp(root, "/") == 0 ? "" : root,
                                     av[i][0] == '/' ? "" : "/etc/ssh/", av[i]) < 0) {
                                oom = true;
                                break;
                        }
                        r = glob(pattern, 0, glob_failed, &g);
                        if (r == 0)
                                for (size_t k = 0; k < g.gl_pathc; k++)
                                        sshd_file(g.gl_pathv[k], depth + 1);
                        else if (r == GLOB_ABORTED)
                                report(path, lineno, NULL, ERROR,
                                       "cannot read the directory of Include %s; what it includes was not "
                                       "checked", av[i]);
                        else if (r != GLOB_NOMATCH) {
                                report(path, lineno, NULL, WARNING, "Include %s cannot be read: sshd "
                                                                    "refuses to start with this configuration",
                                       av[i]);
                                sshd_aborted = true;
                        }
                        globfree(&g);
                        free(pattern);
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
        char *buf = NULL, *all = NULL, *cursor, *line;
        size_t cap = 0, used = 0, room = 0;
        int lineno = 0;
        FILE *f;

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
        f = fopen_in_root(path);
        if (f == NULL) {
                /* No sshd_config is no sshd; anything else is a file sshd reads and the audit did not. */
                if (errno != ENOENT)
                        report(path, 0, NULL, ERROR, "cannot read: %s; it was not checked", strerror(errno));
                return;
        }
        while (getline(&buf, &cap, f) >= 0) {
                char *cp = buf + strspn(buf, " \t\r");
                size_t n = strlen(cp);

                if (used + n + 1 > room) {
                        size_t want = (used + n + 1) * 2;
                        char *grown = realloc(all, want);

                        if (grown == NULL) {
                                oom = true;
                                break;
                        }
                        all = grown;
                        room = want;
                }
                if (all == NULL)        /* not reachable: the first line grows it; for the analyser */
                        break;
                memcpy(all + used, cp, n);
                used += n;
        }
        free(buf);
        fclose(f);
        if (all == NULL)
                return;
        all[used] = '\0';
        cursor = all;
        while ((line = strsep(&cursor, "\n")) != NULL)
                sshd_line(path, ++lineno, line, depth);
        free(all);
}

/* --- --migrate: the diff ------------------------------------------------- */

#define MIGRATE_MAX_FILE (4 << 20) /* far past any pam.d file; a bound, not a guess */
#define CONTEXT 3

static int compare_targets(const void *a, const void *b)
{
        const struct target *x = a, *y = b;
        int r = strcmp(x->path, y->path);

        return r != 0 ? r : x->lineno - y->lineno;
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
        const char *path = targets[from].path, *name = shown(path);
        char *data, **lines = NULL, **repl;
        size_t n = 0;
        bool final_newline = true;
        unsigned by_hand = 0;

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
                size_t i = (size_t) targets[t].lineno - 1;
                int r = targets[t].lineno >= 1 && i < n ? slpam_migrate_line(lines[i], &repl[i]) : 0;

                if (r == -2)
                        oom = true;
                if (r != 1) {
                        fprintf(stderr, "%s:%d: %s: change it to pam_slinit.so by hand\n", name,
                                targets[t].lineno,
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

/* Every target, file by file. Returns the lines left for a person. */
static unsigned migrate(unsigned *changed, unsigned *files)
{
        unsigned by_hand = 0;

        if (n_targets > 0)
                qsort(targets, n_targets, sizeof(*targets), compare_targets);
        for (size_t from = 0, to; from < n_targets; from = to) {
                unsigned before = *changed;

                for (to = from + 1; to < n_targets && strcmp(targets[to].path, targets[from].path) == 0; to++)
                        ;
                by_hand += migrate_file(from, to, changed);
                if (*changed > before)
                        (*files)++;
        }
        for (size_t i = 0; i < n_targets; i++) {
                free(targets[i].path);
                free(targets[i].module);
        }
        free(targets);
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

/* The uid of `user` in the audited system's /etc/passwd, or -1. */
static long passwd_uid(const char *user)
{
        char *path, line[1024];
        long uid = -1;
        FILE *f;

        if (asprintf(&path, "%s/etc/passwd", strcmp(root, "/") == 0 ? "" : root) < 0)
                return -1;
        f = fopen_in_root(path);
        free(path);
        if (f == NULL)
                return -1;
        while (fgets(line, sizeof(line), f) != NULL) {
                char *colon = strchr(line, ':'), *u;

                if (colon == NULL)
                        continue;
                *colon = '\0';
                if (strcmp(line, user) != 0)
                        continue;
                /* name:password:uid: */
                u = strchr(colon + 1, ':');
                if (u != NULL)
                        uid = strtol(u + 1, NULL, 10);
                break;
        }
        fclose(f);
        return uid;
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
                         const char *hostname)
{
        struct record_report w = { path };
        struct slpam_user_record r;
        char err[256] = "", *buf = NULL;
        size_t len = 0;
        struct stat st;
        long uid;
        int fd, e;

        fd = open_in_root(path, O_RDONLY | O_NOCTTY | O_NONBLOCK);
        if (fd < 0 || fstat(fd, &st) < 0) {
                report(path, 0, NULL, WARNING, "user record: cannot read: %s", strerror(errno));
                if (fd >= 0)
                        close(fd);
                return;
        }
        if (!S_ISREG(st.st_mode)) {
                report(path, 0, NULL, ERROR, "user record: not a regular file; pam_slinit.so does not use it");
                close(fd);
                return;
        }
        if (st.st_uid != owner || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                report(path, 0, NULL, ERROR,
                       "user record: %s; pam_slinit.so uses only a record that is root's alone",
                       st.st_uid != owner ? "not owned by root" : "writable by others");
                close(fd);
                return;
        }
        if (st.st_size > 0 && st.st_size <= (1 << 20) && (buf = malloc((size_t) st.st_size)) != NULL) {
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
        uid = passwd_uid(user);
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
        char machine_id[64], hostname[256], *etc, **seen = NULL;
        size_t n_seen = 0, cap_seen = 0;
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
                        bool shadowed = false;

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
                        for (size_t i = 0; i < n_seen && !shadowed; i++)
                                shadowed = strcmp(seen[i], user) == 0;
                        if (shadowed)
                                report(path, 0, NULL, NOTE,
                                       "user record for '%s' is shadowed by one earlier in the search path", user);
                        else {
                                audit_record(path, user, owner, machine_id, hostname);
                                if (grow(&seen, &cap_seen, n_seen, sizeof(*seen)))
                                        seen[n_seen++] = xstrdup(user);
                        }
                        free(path);
                        free(user);
                }
                closedir(dh);
                free(dir);
        }
        for (size_t i = 0; i < n_seen; i++)
                free(seen[i]);
        free(seen);
}

/* --- --json --------------------------------------------------------------- */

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

static void json_findings(FILE *f, bool quiet, size_t n_services, unsigned checked, const size_t counts[3])
{
        bool first = true;

        fputs("{\"root\":", f);
        json_string(f, root, strlen(root));
        fprintf(f, ",\"services\":%zu,\"with_pam_slinit\":%u,\"errors\":%zu,\"warnings\":%zu,\"notes\":%zu,"
                   "\"findings\":[", n_services, checked, counts[ERROR], counts[WARNING], counts[NOTE]);
        for (size_t i = 0; i < n_findings; i++) {
                const struct finding *fd = &findings[i];
                const char *colon = strrchr(fd->where, ':'), *s;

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
                for (s = fd->services; *s != '\0';) {
                        size_t len = strcspn(s, ",");

                        if (s != fd->services)
                                fputc(',', f);
                        json_string(f, s, len);
                        s += len;
                        s += strspn(s, ", ");
                }
                fputs("]}", f);
        }
        fputs(first ? "]}\n" : "\n]}\n", f);
}

/* --- main ---------------------------------------------------------------- */

/* Findings in file order, then line order, so a file reads top to bottom. */
static int compare_findings(const void *a, const void *b)
{
        const struct finding *x = a, *y = b;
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

static int compare_names(const void *a, const void *b)
{
        return strcmp(*(char *const *) a, *(char *const *) b);
}

/* Every service name in the PAM directories, /etc first, each once. */
static char **services(size_t *count)
{
        static const char *const dirs[] = { "/etc/pam.d", "/usr/lib/pam.d", "/usr/share/pam.d" };
        char **names = NULL;
        size_t n = 0, cap = 0;

        for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
                char *dir;
                DIR *dh;
                struct dirent *e;

                if (asprintf(&dir, "%s%s", strcmp(root, "/") == 0 ? "" : root, dirs[d]) < 0)
                        break;
                dh = opendir_in_root(dir);
                free(dir);
                if (dh == NULL)
                        continue;
                while ((e = readdir(dh)) != NULL) {
                        bool seen = false;

                        if (e->d_name[0] == '.' || strchr(e->d_name, '~') != NULL)
                                continue;
                        for (size_t i = 0; i < n && !seen; i++)
                                seen = strcmp(names[i], e->d_name) == 0;
                        if (seen)
                                continue;
                        if (!grow(&names, &cap, n, sizeof(*names)))
                                break;
                        names[n++] = xstrdup(e->d_name);
                }
                closedir(dh);
        }
        if (n > 0)
                qsort(names, n, sizeof(*names), compare_names);
        *count = n;
        return names;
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
        size_t n_services, counts[3] = { 0 };
        unsigned checked = 0, candidates = 0, changed = 0, files = 0, by_hand = 0;
        FILE *out = stdout;
        bool json = false;
        char **names, *sshd;
        int c;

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
                        return 0;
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
        }

        if (strcmp(root, "/") != 0) {
                root_fd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
                if (root_fd < 0) {
                        fprintf(stderr, "slpam-audit: %s: %s\n", root, strerror(errno));
                        return 2;
                }
        }
        names = services(&n_services);
        if (n_services == 0) {
                fprintf(stderr, "slpam-audit: no PAM services under %s/etc/pam.d\n",
                        strcmp(root, "/") == 0 ? "" : root);
                return 2;
        }
        for (size_t i = 0; i < n_services; i++)
                audit_service(names[i], &checked, &candidates);

        if (asprintf(&sshd, "%s/etc/ssh/sshd_config", strcmp(root, "/") == 0 ? "" : root) >= 0) {
                struct stat st;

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
                const struct finding *f = &findings[i];

                counts[f->level]++;
                if ((quiet && f->level == NOTE) || json)
                        continue;
                fprintf(out, "%s: %s: %s", f->where, level_names[f->level], f->message);
                if (*f->services != '\0')
                        fprintf(out, " [%s]", f->services);
                fputc('\n', out);
        }
        if (migrating) {
                bool refused = false;

                /* A patch that would leave no one able to log in is not printed. */
                if (n_targets > 0 && module_installed("pam_slinit.so") == 0) {
                        for (size_t i = 0; i < n_targets; i++)
                                refused = refused || targets[i].locks_out;
                        fprintf(stderr, "slpam-audit: pam_slinit.so is not installed; %s\n",
                                refused ? "a line that needs it would fail every login, so no diff is "
                                          "printed: install it first" :
                                          "install it before applying the diff, or logins get no session");
                }
                if (refused) {
                        for (size_t i = 0; i < n_targets; i++) {
                                free(targets[i].path);
                                free(targets[i].module);
                        }
                        free(targets);
                        targets = NULL;
                        n_targets = 0;
                }
                by_hand = migrate(&changed, &files);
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
                json_findings(stdout, quiet, n_services, checked, counts);
        else if (!quiet) {
                printf("slpam-audit: %zu service%s, %u with pam_slinit.so: %zu error%s, %zu warning%s, "
                       "%zu note%s\n", n_services, n_services == 1 ? "" : "s", checked,
                       counts[ERROR], counts[ERROR] == 1 ? "" : "s", counts[WARNING],
                       counts[WARNING] == 1 ? "" : "s", counts[NOTE], counts[NOTE] == 1 ? "" : "s");
                if (checked == 0 && candidates > 0)
                        printf("slpam-audit: no service loads pam_slinit.so yet; %u would, in place of "
                               "pam_elogind.so or pam_systemd.so, and were checked for that\n", candidates);
        }

        for (size_t i = 0; i < n_findings; i++) {
                free(findings[i].where);
                free(findings[i].message);
                free(findings[i].services);
        }
        free(findings);
        for (size_t i = 0; i < n_services; i++)
                free(names[i]);
        free(names);
        if (oom) {
                fprintf(stderr, "slpam-audit: out of memory, the report is incomplete\n");
                return 2;
        }
        return counts[ERROR] > 0 || (strict && counts[WARNING] > 0) || by_hand > 0 ? 1 : 0;
}
