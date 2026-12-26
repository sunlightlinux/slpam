/* SPDX-License-Identifier: Apache-2.0 */

#ifndef SLPAM_PAMMOD_H
#define SLPAM_PAMMOD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * What slpam-audit reads out of shared objects without loading them: which
 * functions a module has, and what a libpam was built with. Pure: the
 * file's bytes in, answers out. Nothing here trusts the file.
 */

struct elf_file {
        const unsigned char *data;
        size_t len;
        unsigned char class, order;     /* e_ident[EI_CLASS], [EI_DATA] */
        unsigned machine;
};

/* False unless the bytes start as an ELF shared object does. */
bool elf_open(struct elf_file *f, const void *data, size_t len);

/*
 * What keeps the dynamic linker from loading f, whose file is `size` bytes
 * long and whose data may be only the start of it; NULL for nothing found.
 * A file cut short, or with zeroes where its end was, is what a full disk
 * or an interrupted copy leaves; it can crash the process that loads it.
 */
const char *elf_problem(const struct elf_file *f, uint64_t size);

/* A process that loaded one of them could load the other. */
bool elf_same_kind(const struct elf_file *a, const struct elf_file *b);

/*
 * Whether f defines the function `name` for others to find: 1, 0, or -1
 * when its symbols cannot be read (no section table, another byte order).
 */
int elf_defines(const struct elf_file *f, const char *name);

/*
 * The next library f needs, inside its data, from the entry *at of its
 * dynamic section, *at moved past it; NULL after the last.
 */
const char *elf_next_needed(const struct elf_file *f, size_t *at);

/*
 * The next string of printable characters at or after *at, NUL-terminated
 * in the data, *at moved past it; NULL at the end.
 */
const char *elf_next_string(const struct elf_file *f, size_t *at);

#endif
