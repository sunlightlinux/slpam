/* SPDX-License-Identifier: Apache-2.0 */

#include <stddef.h>
#include <string.h>
#include <strings.h>

#include "area.h"
#include "caps.h"
#include "options.h"

int slpam_parse_bool(const char *v)
{
        static const char *const yes[] = { "1", "yes", "y", "true", "t", "on" };
        static const char *const no[] = { "0", "no", "n", "false", "f", "off" };

        if (v == NULL)
                return -1;
        for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++)
                if (strcasecmp(v, yes[i]) == 0)
                        return 1;
        for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
                if (strcasecmp(v, no[i]) == 0)
                        return 0;
        return -1;
}

/* The value of "<name>=<value>", or NULL when arg is not that option. */
static const char *value_of(const char *arg, const char *name)
{
        size_t n = strlen(name);

        return strncmp(arg, name, n) == 0 && arg[n] == '=' ? arg + n + 1 : NULL;
}

struct cap_warning {
        slpam_options_warn_fn warn;
        void *userdata;
};

static void warn_capability(void *userdata, const char *word)
{
        const struct cap_warning *w = userdata;

        if (w->warn != NULL)
                w->warn(w->userdata, word, "unknown capability");
}

void slpam_options_parse(struct slpam_options *o, int argc, const char *const *argv,
                         uint64_t all_caps, slpam_options_warn_fn warn, void *userdata)
{
        struct cap_warning cw = { warn, userdata };

        static const struct {
                const char *name;
                size_t offset;
        } strings[] = {
                { "class", offsetof(struct slpam_options, session_class) },
                { "type", offsetof(struct slpam_options, type) },
                { "desktop", offsetof(struct slpam_options, desktop) },
                { "area", offsetof(struct slpam_options, area) },
                { "inhibit", offsetof(struct slpam_options, inhibit) },
                { "inhibit-why", offsetof(struct slpam_options, inhibit_why) },
        };

        memset(o, 0, sizeof(*o));
        o->capability_bounding_set = SLPAM_CAPS_UNSET;
        o->capability_ambient_set = SLPAM_CAPS_UNSET;

        for (int i = 0; i < argc; i++) {
                const char *arg = argv[i], *v;
                bool known = false;

                if (arg == NULL)
                        continue;
                if (strcmp(arg, "debug") == 0) {
                        o->debug = true;
                        continue;
                }
                if ((v = value_of(arg, "debug")) != NULL) {
                        int b = slpam_parse_bool(v);

                        if (b < 0) {
                                if (warn != NULL)
                                        warn(userdata, arg, "cannot parse");
                        } else
                                o->debug = b;
                        continue;
                }
                if ((v = value_of(arg, "default-capability-bounding-set")) != NULL) {
                        slpam_caps_parse(v, all_caps, &o->capability_bounding_set, warn_capability, &cw);
                        continue;
                }
                if ((v = value_of(arg, "default-capability-ambient-set")) != NULL) {
                        slpam_caps_parse(v, all_caps, &o->capability_ambient_set, warn_capability, &cw);
                        continue;
                }
                /* Empty says no area. Another that cannot be one says nothing: the user record may. */
                if ((v = value_of(arg, "area")) != NULL && *v != '\0' && !slpam_area_name_ok(v)) {
                        if (warn != NULL)
                                warn(userdata, arg, "not a valid area name");
                        continue;
                }
                for (size_t k = 0; k < sizeof(strings) / sizeof(strings[0]); k++)
                        if ((v = value_of(arg, strings[k].name)) != NULL) {
                                *(const char **) ((char *) o + strings[k].offset) = v;
                                known = true;
                                break;
                        }
                if (!known && warn != NULL)
                        warn(userdata, arg, "unknown option");
        }
}
