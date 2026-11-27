/* SPDX-License-Identifier: Apache-2.0 */

/*
 * slpam-audit — checks a system's PAM and sshd configuration for what
 * makes pam_slinit.so unsafe or ineffective, before or after it is wired
 * in. README.md, "The environment is input", gives the reasons; this
 * program checks them so nobody has to read every file in /etc/pam.d by
 * hand.
 *
 *   slpam-audit [--root DIR] [--strict] [--quiet]
 *
 * Findings are printed as FILE:LINE: LEVEL: MESSAGE, the way a compiler
 * prints them, so an editor can jump to each. Exit status: 0 when there is
 * no error, 1 when there is one (or, with --strict, a warning), 2 when the
 * configuration could not be read at all.
 *
 * It reads; it never writes. It runs no PAM module and opens no bus, so it
 * is safe on a mounted target from an installer (--root /mnt).
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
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

#include "../src/options.h"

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
        s->n = s->cap = 0;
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

/*
 * Splits a logical line into tokens. A token that starts with '[' runs to
 * the matching ']', spaces and all, as Linux-PAM reads a control or an
 * argument in brackets; "\]" inside one is a literal ']'.
 */
static int tokenize(char *s, char **tok, int max, bool *more)
{
        int n = 0;

        *more = false;
        for (;;) {
                s += strspn(s, " \t");
                if (*s == '\0')
                        break;
                if (n == max) {
                        *more = true;
                        break;
                }
                tok[n++] = s;
                if (*s == '[') {
                        char *p = s + 1;

                        while (*p != '\0' && !(*p == ']' && p[-1] != '\\'))
                                p++;
                        if (*p == ']')
                                p++;
                        s = p;
                } else
                        s += strcspn(s, " \t");
                if (*s != '\0')
                        *s++ = '\0';
        }
        return n;
}

/*
 * A module argument as Linux-PAM hands it to the module: "[...]" loses its
 * brackets and "\]" inside becomes "]". pam_env reads "[user_readenv=1]"
 * exactly as it reads "user_readenv=1", so the audit must too.
 */
static char *pam_argument(const char *tok)
{
        size_t len = strlen(tok);
        char *a, *w;

        if (len < 2 || tok[0] != '[' || tok[len - 1] != ']')
                return xstrdup(tok);
        a = xstrdup(tok + 1);
        a[len - 2] = '\0';
        for (char *r = w = a; *r != '\0'; r++) {
                if (r[0] == '\\' && r[1] == ']')
                        r++;
                *w++ = *r;
        }
        *w = '\0';
        return a;
}

static const char *basename_of(const char *path)
{
        const char *slash = strrchr(path, '/');

        return slash != NULL ? slash + 1 : path;
}

static void load(const char *name, const char *type, const char *service, int depth,
                 struct stack *out, const char *from, int from_line);

/*
 * Whether a module is installed on the audited system: 1 yes, 0 no, -1
 * cannot tell (no module directory under the root at all, as in a tree
 * that holds only configuration). Linux-PAM skips a "-type" line whose
 * module is missing, so such a line registers nothing and conflicts with
 * nothing.
 */
static int module_installed(const char *module)
{
        static const char *const dirs[] = {
                "/usr/lib/security", "/lib/security", "/usr/lib64/security", "/lib64/security",
                "/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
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

static void add_line(struct stack *out, const char *file, int lineno, bool dash, char **tok, int n)
{
        struct pamline *l;

        if (!grow(&out->lines, &out->cap, out->n, sizeof(*out->lines)))
                return;
        l = &out->lines[out->n++];
        memset(l, 0, sizeof(*l));
        l->file = xstrdup(file);
        l->lineno = lineno;
        l->dash = dash;
        l->control = xstrdup(tok[1]);
        l->module = xstrdup(basename_of(tok[2]));
        for (int k = 3; k < n && l->nargs < MAX_TOKENS; k++)
                l->args[l->nargs++] = pam_argument(tok[k]);
}

/*
 * The lines of `type` in service `name`, in the order PAM runs them, with
 * `include` and `substack` (and Debian's `@include`) followed. A loop or
 * a missing file is reported where it is named.
 */
static void load(const char *name, const char *type, const char *service, int depth,
                 struct stack *out, const char *from, int from_line)
{
        char *path, *buf = NULL, *logical = NULL;
        size_t cap = 0, lcap = 0;
        int lineno = 0, start = 0;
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
                if (from != NULL)
                        report(from, from_line, service, WARNING, "includes '%s', which does not exist", name);
                return;
        }
        f = fopen_in_root(path);
        if (f == NULL) {
                report(path, 0, service, WARNING, "cannot read: %s", strerror(errno));
                free(path);
                return;
        }
        while (getline(&buf, &cap, f) >= 0) {
                size_t len;
                char *tok[MAX_TOKENS], *hash;
                bool dash = false, more;
                int n;

                lineno++;
                if (budget == 0) {
                        if (!budget_spent)
                                report(path, lineno, service, ERROR,
                                       "includes expand past %d lines: a loop?", MAX_LINES);
                        budget_spent = true;
                        break;
                }
                budget--;
                buf[strcspn(buf, "\n")] = '\0';
                /*
                 * As libpam reads a line: the comment goes first, from each
                 * physical line, so a backslash inside a comment continues
                 * nothing; then trailing blanks; then a trailing backslash
                 * joins the next line.
                 */
                hash = strchr(buf, '#');
                if (hash != NULL)
                        *hash = '\0';
                len = strlen(buf);
                while (len > 0 && (buf[len - 1] == ' ' || buf[len - 1] == '\t'))
                        buf[--len] = '\0';
                if (logical == NULL || *logical == '\0')
                        start = lineno;
                if (logical == NULL || lcap < strlen(logical) + len + 2) {
                        size_t want = (logical != NULL ? strlen(logical) : 0) + len + 2;
                        char *grown = realloc(logical, want);

                        if (grown == NULL) {
                                oom = true;
                                break;
                        }
                        if (logical == NULL)
                                grown[0] = '\0';
                        logical = grown;
                        lcap = want;
                }
                if (len > 0 && buf[len - 1] == '\\') {
                        buf[len - 1] = ' ';
                        strcat(logical, buf);
                        continue;
                }
                strcat(logical, buf);
                n = tokenize(logical, tok, MAX_TOKENS, &more);
                if (more)
                        report(path, start, service, WARNING,
                               "more than %d words on one line; the rest was not checked", MAX_TOKENS);
                if (n == 0) {
                        logical[0] = '\0';
                        continue;
                }
                if (strcmp(tok[0], "@include") == 0) {
                        if (n >= 2)
                                load(tok[1], type, service, depth + 1, out, path, start);
                        logical[0] = '\0';
                        continue;
                }
                if (tok[0][0] == '-') {
                        dash = true;
                        tok[0]++;
                }
                if (strcasecmp(tok[0], type) != 0 || n < 3) {
                        logical[0] = '\0';
                        continue;
                }
                /* libpam takes these in any case. */
                if (strcasecmp(tok[1], "include") == 0 || strcasecmp(tok[1], "substack") == 0)
                        load(tok[2], type, service, depth + 1, out, path, start);
                /* "-session optional pam_systemd.so" on a system without it: a no-op. */
                else if (!dash || module_installed(tok[2]) != 0)
                        add_line(out, path, start, dash, tok, n);
                logical[0] = '\0';
        }
        free(logical);
        free(buf);
        fclose(f);
        free(path);
}

static const char *arg_value(const struct pamline *l, const char *key)
{
        size_t n = strlen(key);

        for (int i = 0; i < l->nargs; i++)
                if (strncmp(l->args[i], key, n) == 0 && l->args[i][n] == '=')
                        return l->args[i] + n + 1;
        return NULL;
}

static bool is_module(const struct pamline *l, const char *module)
{
        return strcmp(l->module, module) == 0;
}

/* --- the checks ---------------------------------------------------------- */

struct option_warning {
        const struct pamline *line;
        const char *service;
};

static void warn_option(void *userdata, const char *arg, const char *why)
{
        const struct option_warning *w = userdata;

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
                               "pam_env.so user_readenv=1 lets the user set XDG_SEAT, XDG_VTNR and "
                               "XDG_SESSION_CLASS before %s reads them", who);
        for (size_t i = 0; i < at; i++)
                if (reads_user_env(&session->lines[i]))
                        report(session->lines[i].file, session->lines[i].lineno, service, level,
                               "pam_env.so user_readenv=1 before %s lets the user set XDG_SEAT, "
                               "XDG_VTNR and XDG_SESSION_CLASS", who);
}

static void audit_service(const char *service, unsigned *checked, unsigned *candidates)
{
        struct stack session = { 0 }, auth = { 0 };
        const struct pamline *slinit = NULL;
        bool has_area = false;
        size_t at = 0;

        load(service, "session", service, 0, &session, NULL, 0);
        load(service, "auth", service, 0, &auth, NULL, 0);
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
        check_user_env(&auth, &session, at, service, ERROR, "pam_slinit.so");
        has_area = arg_value(slinit, "area") != NULL;

        for (size_t i = 0; i < session.n; i++) {
                const struct pamline *l = &session.lines[i];

                /* The same line reached twice is a loop, reported where it is. */
                if (i != at && is_module(l, "pam_slinit.so") &&
                    (l->lineno != slinit->lineno || strcmp(l->file, slinit->file) != 0))
                        report(l->file, l->lineno, service, WARNING,
                               "pam_slinit.so a second time in one stack: the second finds a "
                               "session open and registers nothing");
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

                slpam_options_parse(&(struct slpam_options){ 0 }, slinit->nargs,
                                           (const char *const *) slinit->args, 0, warn_option, &w);
        }
        if (strcmp(slinit->control, "required") == 0 || strcmp(slinit->control, "requisite") == 0)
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
        "XDG_AREA", "XDG_SESSION_INHIBIT", "XDG_SESSION_INHIBIT_WHY",
};

static void sshd_file(const char *path, int depth);

static void sshd_line(const char *path, int lineno, char *line, int depth)
{
        char *tok[MAX_TOKENS];
        bool more;
        int n;

        n = tokenize(line, tok, MAX_TOKENS - 1, &more);
        if (more)
                report(path, lineno, NULL, WARNING,
                       "more than %d words on one line; the rest was not checked", MAX_TOKENS - 1);
        if (n == 0)
                return;
        /* A quoted argument: the quotes are not part of the pattern. */
        for (int i = 0; i < n; i++) {
                size_t len = strlen(tok[i]);

                if (len >= 2 && tok[i][0] == '"' && tok[i][len - 1] == '"') {
                        tok[i][len - 1] = '\0';
                        tok[i]++;
                }
        }
        /*
         * sshd takes the keyword and its value separated by blanks and at
         * most one '=' ("Key=v", "Key = v", "Key =v", "Key= v"): bring all
         * of them to "Key v".
         */
        if (strchr(tok[0], '=') != NULL) {
                char *eq = strchr(tok[0], '=');

                *eq = '\0';
                if (eq[1] != '\0') {
                        memmove(&tok[2], &tok[1], (size_t) (n - 1) * sizeof(tok[0]));
                        tok[1] = eq + 1;
                        n++;
                }
        } else if (n >= 2 && tok[1][0] == '=') {
                if (tok[1][1] != '\0')
                        tok[1]++;
                else {
                        memmove(&tok[1], &tok[2], (size_t) (n - 2) * sizeof(tok[0]));
                        n--;
                }
        }
        if (n < 2)
                return;
        if (strcasecmp(tok[0], "Include") == 0) {
                for (int i = 1; i < n; i++) {
                        char *pattern;
                        glob_t g;

                        if (asprintf(&pattern, "%s%s%s", strcmp(root, "/") == 0 ? "" : root,
                                     tok[i][0] == '/' ? "" : "/etc/ssh/", tok[i]) < 0) {
                                oom = true;
                                return;
                        }
                        if (glob(pattern, 0, NULL, &g) == 0) {
                                for (size_t k = 0; k < g.gl_pathc; k++)
                                        sshd_file(g.gl_pathv[k], depth + 1);
                                globfree(&g);
                        }
                        free(pattern);
                }
        } else if (strcasecmp(tok[0], "AcceptEnv") == 0) {
                for (int i = 1; i < n; i++)
                        for (size_t k = 0; k < sizeof(guarded) / sizeof(guarded[0]); k++)
                                if (fnmatch(tok[i], guarded[k], 0) == 0) {
                                        report(path, lineno, NULL, ERROR,
                                               "AcceptEnv %s lets a client send %s%s", tok[i], guarded[k],
                                               strcmp(tok[i], guarded[k]) == 0 ? "" : " and others");
                                        break;
                                }
        } else if (strcasecmp(tok[0], "PermitUserEnvironment") == 0 && n >= 2 &&
                   strcasecmp(tok[1], "no") != 0) {
                bool any = strcasecmp(tok[1], "yes") == 0;
                char *list = xstrdup(tok[1]), *save = NULL;

                /* Otherwise a comma-separated list of patterns (OpenSSH 7.8). */
                for (char *pat = strtok_r(list, ",", &save); !any && pat != NULL;
                     pat = strtok_r(NULL, ",", &save))
                        for (size_t k = 0; !any && k < sizeof(guarded) / sizeof(guarded[0]); k++)
                                any = fnmatch(pat, guarded[k], 0) == 0;
                free(list);
                if (any)
                        report(path, lineno, NULL, ERROR,
                               "PermitUserEnvironment %s lets ~/.ssh/environment set XDG_* variables",
                               tok[1]);
        }
}

static void sshd_file(const char *path, int depth)
{
        char *buf = NULL;
        size_t cap = 0;
        int lineno = 0;
        FILE *f;

        if (depth > MAX_DEPTH)
                return;
        f = fopen_in_root(path);
        if (f == NULL)
                return;
        while (getline(&buf, &cap, f) >= 0) {
                char *hash;

                lineno++;
                buf[strcspn(buf, "\r\n")] = '\0';
                hash = strchr(buf, '#');
                if (hash != NULL)
                        *hash = '\0';
                sshd_line(path, lineno, buf, depth);
        }
        free(buf);
        fclose(f);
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
        fputs("Usage: slpam-audit [--root DIR] [--strict] [--quiet]\n"
              "\n"
              "Checks the PAM stacks in /etc/pam.d and sshd_config for what makes\n"
              "pam_slinit.so unsafe or ineffective. Reads only.\n"
              "\n"
              "  --root DIR   audit the system mounted at DIR (an installer's target)\n"
              "  --strict     exit 1 on a warning too, not only on an error\n"
              "  --quiet      print errors and warnings, not notes or the summary\n"
              "  --help       this text\n"
              "\n"
              "Exit status: 0 nothing wrong, 1 something to fix, 2 nothing to audit.\n", f);
}

int main(int argc, char **argv)
{
        static const struct option longopts[] = {
                { "root", required_argument, NULL, 'r' },
                { "strict", no_argument, NULL, 's' },
                { "quiet", no_argument, NULL, 'q' },
                { "help", no_argument, NULL, 'h' },
                { 0 },
        };
        bool strict = false, quiet = false;
        size_t n_services, counts[3] = { 0 };
        unsigned checked = 0, candidates = 0;
        char **names, *sshd;
        int c;

        while ((c = getopt_long(argc, argv, "r:sqh", longopts, NULL)) != -1) {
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
                case 'h':
                        usage(stdout);
                        return 0;
                default:
                        usage(stderr);
                        return 2;
                }
        }
        if (optind != argc) {
                usage(stderr);
                return 2;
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
                sshd_file(sshd, 0);
                free(sshd);
        }

        if (n_findings > 0)
                qsort(findings, n_findings, sizeof(*findings), compare_findings);
        for (size_t i = 0; i < n_findings; i++) {
                const struct finding *f = &findings[i];

                counts[f->level]++;
                if (quiet && f->level == NOTE)
                        continue;
                printf("%s: %s: %s", f->where, level_names[f->level], f->message);
                if (*f->services != '\0')
                        printf(" [%s]", f->services);
                putchar('\n');
        }
        if (!quiet) {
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
        return counts[ERROR] > 0 || (strict && counts[WARNING] > 0) ? 1 : 0;
}
