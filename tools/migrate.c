/* SPDX-License-Identifier: Apache-2.0 */

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "migrate.h"
#include "pamconf.h"

static const char *const replaced[] = { "pam_elogind.so", "pam_systemd.so" };
static const char replacement[] = "pam_slinit.so";

int slpam_migrate_line(const char *line, char **out)
{
        size_t len = strlen(line), off, base, blen, cut;
        char *copy, *next = NULL, *type, *control, *module, *slash, *r;
        bool known = false, continued = false, commented;

        copy = strdup(line);
        if (copy == NULL)
                return -2;
        /*
         * As pam_assemble_line reads it: everything from the first '#' is
         * a comment, and a trailing backslash (after blanks) joins the
         * next line, so it is a blank here.
         */
        cut = strcspn(copy, "#");
        commented = copy[cut] == '#';
        copy[cut] = '\0';
        while (cut > 0 && (copy[cut - 1] == ' ' || copy[cut - 1] == '\t'))
                copy[--cut] = '\0';
        if (cut > 0 && copy[cut - 1] == '\\' && !commented) {
                copy[--cut] = '\0';
                continued = true;
        }

        /*
         * pam_strtok rewrites a bracketed token in place but never moves
         * what follows it, so an offset into the copy is an offset into
         * the line: for the tokens after a bracketed one. A module token
         * that is itself bracketed moves inside itself; that is checked
         * below, against the line.
         */
        type = pam_strtok(copy, &next);
        if (type == NULL) {
                free(copy);
                return 0;
        }
        if (type[0] == '-')
                type++;
        if (strcasecmp(type, "session") != 0) {
                free(copy);
                return 0;
        }
        control = pam_strtok(NULL, &next);
        if (control != NULL &&
            (strcasecmp(control, "include") == 0 || strcasecmp(control, "substack") == 0)) {
                free(copy);
                return 0;
        }
        module = control != NULL ? pam_strtok(NULL, &next) : NULL;
        if (module == NULL) {
                /* Whether it is ours to rewrite is on the next line. */
                free(copy);
                return continued ? -1 : 0;
        }
        slash = strrchr(module, '/');
        base = (size_t) ((slash != NULL ? slash + 1 : module) - copy);
        blen = strlen(copy + base);
        for (size_t i = 0; i < sizeof(replaced) / sizeof(replaced[0]); i++)
                known = known || strcmp(copy + base, replaced[i]) == 0;
        off = base;
        /*
         * The module's name must stand in the line where it stands in the
         * copy, byte for byte. Not so when the module token is bracketed
         * (libpam would load no such module, but its basename can still
         * read pam_systemd.so): a person's to change, not this rewrite's.
         */
        if (known && (off + blen > len || memcmp(line + off, copy + base, blen) != 0)) {
                free(copy);
                return -1;
        }
        free(copy);
        if (!known)
                return 0;

        r = malloc(len - blen + sizeof(replacement));
        if (r == NULL)
                return -2;
        memcpy(r, line, off);
        memcpy(r + off, replacement, sizeof(replacement) - 1);
        memcpy(r + off + sizeof(replacement) - 1, line + off + blen, len - off - blen + 1);
        *out = r;
        return 1;
}
