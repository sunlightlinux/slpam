/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_ENVIRONMENT_H
#define SLPAM_ENVIRONMENT_H

#include <stdbool.h>
#include <pwd.h>

#include <security/pam_modules.h>

#include "options.h"

/*
 * What the module exports into the PAM environment about where the user
 * lives, as opposed to what describes the session (pam_slinit.c): HOME,
 * XDG_AREA, XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS, and the shell
 * credentials. Each returns a PAM error code.
 */

/*
 * Whether path may be exported as uid's XDG_RUNTIME_DIR: an absolute
 * directory, not a symlink, owned by uid. A session pointed at somebody
 * else's runtime directory hands their sockets to the wrong user.
 */
bool slpam_runtime_dir_ok(const char *path, uid_t uid);

/*
 * shell.prompt.prefix, shell.prompt.suffix and shell.welcome, when the
 * service was started with credentials ($CREDENTIALS_DIRECTORY): how a
 * container manager or a unit file labels the shells opened inside it.
 * They become SHELL_PROMPT_PREFIX, SHELL_PROMPT_SUFFIX and SHELL_WELCOME.
 * No credentials directory, the usual case, and this does nothing.
 */
int slpam_import_shell_credentials(pam_handle_t *handle, const struct slpam_options *o);

/*
 * HOME, XDG_AREA and XDG_RUNTIME_DIR (plus DBUS_SESSION_BUS_ADDRESS when a
 * user bus listens there). runtime is the session's runtime directory,
 * already checked with slpam_runtime_dir_ok, or NULL; area an area name
 * already checked with slpam_area_name_ok, or NULL.
 *
 * An area the user cannot be given — missing, or not theirs — is not an
 * error: they are told (unless flags has PAM_SILENT), and get their
 * ordinary home.
 */
int slpam_setup_environment(pam_handle_t *handle, int flags, const struct slpam_options *o,
                            const struct passwd *pw, const char *runtime, const char *area);

#endif
