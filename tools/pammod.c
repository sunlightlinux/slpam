/* SPDX-License-Identifier: Apache-2.0 */

#include <elf.h>
#include <stdint.h>
#include <string.h>

#include "pammod.h"

bool elf_open(struct elf_file *f, const void *data, size_t len)
{
        const unsigned char *p = data;
        uint16_t half;

        memset(f, 0, sizeof(*f));
        if (len < sizeof(Elf32_Ehdr) || memcmp(p, ELFMAG, SELFMAG) != 0 ||
            (p[EI_CLASS] != ELFCLASS32 && p[EI_CLASS] != ELFCLASS64) ||
            (p[EI_CLASS] == ELFCLASS64 && len < sizeof(Elf64_Ehdr)) ||
            (p[EI_DATA] != ELFDATA2LSB && p[EI_DATA] != ELFDATA2MSB))
                return false;
        f->data = p;
        f->len = len;
        f->class = p[EI_CLASS];
        f->order = p[EI_DATA];
        /* e_type and e_machine are at the same place in both classes. */
        f->machine = f->order == ELFDATA2LSB ? p[18] | (unsigned) p[19] << 8 : p[19] | (unsigned) p[18] << 8;
        half = (uint16_t) (f->order == ELFDATA2LSB ? p[16] | p[17] << 8 : p[17] | p[16] << 8);
        return half == ET_DYN;
}

bool elf_same_kind(const struct elf_file *a, const struct elf_file *b)
{
        return a->class == b->class && a->order == b->order && a->machine == b->machine;
}

/* A section, of either class. */
struct section {
        uint32_t type, link;
        uint64_t offset, size;
};

static bool native(const struct elf_file *f)
{
        const uint16_t one = 1;

        return f->order == (*(const unsigned char *) &one == 1 ? ELFDATA2LSB : ELFDATA2MSB);
}

/* A program header, of either class. */
struct segment {
        uint32_t type;
        uint64_t offset, size;
};

/* Whether the dynamic segment, as far as it is in the data, has what the linker cannot do without. */
static bool dynamic_in_order(const struct elf_file *f, const struct segment *s)
{
        size_t size = f->class == ELFCLASS64 ? sizeof(Elf64_Dyn) : sizeof(Elf32_Dyn);
        bool strings = false, symbols = false;

        if (s->offset > f->len || s->size > f->len - s->offset)
                return true;    /* cannot tell */
        for (uint64_t at = 0; s->size - at >= size; at += size) {
                const unsigned char *p = f->data + s->offset + at;
                int64_t tag;

                if (f->class == ELFCLASS64) {
                        Elf64_Dyn d;

                        memcpy(&d, p, sizeof(d));
                        tag = d.d_tag;
                } else {
                        Elf32_Dyn d;

                        memcpy(&d, p, sizeof(d));
                        tag = d.d_tag;
                }
                if (tag == DT_NULL)
                        break;
                strings = strings || tag == DT_STRTAB;
                symbols = symbols || tag == DT_SYMTAB;
        }
        return strings && symbols;
}

const char *elf_problem(const struct elf_file *f, uint64_t size)
{
        bool loads = false, dynamic = false;
        uint64_t at;
        size_t n, entry;

        if (!native(f))
                return NULL;
        if (f->class == ELFCLASS64) {
                Elf64_Ehdr h;

                memcpy(&h, f->data, sizeof(h));
                at = h.e_phoff;
                n = h.e_phnum;
                entry = h.e_phentsize == sizeof(Elf64_Phdr) ? sizeof(Elf64_Phdr) : 0;
        } else {
                Elf32_Ehdr h;

                memcpy(&h, f->data, sizeof(h));
                at = h.e_phoff;
                n = h.e_phnum;
                entry = h.e_phentsize == sizeof(Elf32_Phdr) ? sizeof(Elf32_Phdr) : 0;
        }
        if (entry == 0 || n == 0)
                return "is damaged: it has nothing to load";
        if (at > size || n > (size - at) / entry)
                return "is cut short";
        if (at > f->len || n > (f->len - at) / entry)
                return NULL;
        for (size_t i = 0; i < n; i++) {
                const unsigned char *p = f->data + at + i * entry;
                struct segment s;

                if (f->class == ELFCLASS64) {
                        Elf64_Phdr x;

                        memcpy(&x, p, sizeof(x));
                        s = (struct segment) { x.p_type, x.p_offset, x.p_filesz };
                } else {
                        Elf32_Phdr x;

                        memcpy(&x, p, sizeof(x));
                        s = (struct segment) { x.p_type, x.p_offset, x.p_filesz };
                }
                if (s.type != PT_LOAD && s.type != PT_DYNAMIC)
                        continue;
                if (s.offset > size || s.size > size - s.offset)
                        return "is cut short";
                if (s.type == PT_LOAD)
                        loads = true;
                else if (dynamic_in_order(f, &s))
                        dynamic = true;
                else
                        return "is damaged: its dynamic section has no symbols";
        }
        return !loads || !dynamic ? "is damaged: it has nothing to load" : NULL;
}

static size_t count_sections(const struct elf_file *f)
{
        size_t n, size;
        uint64_t at;

        if (!native(f))
                return 0;
        if (f->class == ELFCLASS64) {
                Elf64_Ehdr h;

                memcpy(&h, f->data, sizeof(h));
                at = h.e_shoff;
                n = h.e_shnum;
                size = h.e_shentsize == sizeof(Elf64_Shdr) ? sizeof(Elf64_Shdr) : 0;
        } else {
                Elf32_Ehdr h;

                memcpy(&h, f->data, sizeof(h));
                at = h.e_shoff;
                n = h.e_shnum;
                size = h.e_shentsize == sizeof(Elf32_Shdr) ? sizeof(Elf32_Shdr) : 0;
        }
        return size > 0 && at > 0 && at < f->len && n <= (f->len - at) / size ? n : 0;
}

/* i is below count_sections(). False for a section that is not all in the file. */
static bool read_section(const struct elf_file *f, size_t i, struct section *s)
{
        if (f->class == ELFCLASS64) {
                Elf64_Ehdr h;
                Elf64_Shdr x;

                memcpy(&h, f->data, sizeof(h));
                memcpy(&x, f->data + h.e_shoff + i * sizeof(x), sizeof(x));
                *s = (struct section) { x.sh_type, x.sh_link, x.sh_offset, x.sh_size };
        } else {
                Elf32_Ehdr h;
                Elf32_Shdr x;

                memcpy(&h, f->data, sizeof(h));
                memcpy(&x, f->data + h.e_shoff + i * sizeof(x), sizeof(x));
                *s = (struct section) { x.sh_type, x.sh_link, x.sh_offset, x.sh_size };
        }
        return s->offset <= f->len && s->size <= f->len - s->offset;
}

/* The first section of this type, and the string table it goes with. */
static bool find_section(const struct elf_file *f, uint32_t type, struct section *s, struct section *strings)
{
        size_t n = count_sections(f);

        for (size_t i = 0; i < n; i++)
                if (read_section(f, i, s) && s->type == type)
                        return s->link < n && read_section(f, s->link, strings) && strings->type == SHT_STRTAB &&
                               strings->size > 0 && f->data[strings->offset + strings->size - 1] == '\0';
        return false;
}

int elf_defines(const struct elf_file *f, const char *name)
{
        struct section symbols, strings;
        size_t size = f->class == ELFCLASS64 ? sizeof(Elf64_Sym) : sizeof(Elf32_Sym);

        if (!find_section(f, SHT_DYNSYM, &symbols, &strings))
                return -1;
        for (uint64_t at = 0; symbols.size - at >= size; at += size) {
                const unsigned char *p = f->data + symbols.offset + at;
                uint32_t offset;
                uint16_t home;
                unsigned char info;

                if (f->class == ELFCLASS64) {
                        Elf64_Sym s;

                        memcpy(&s, p, sizeof(s));
                        offset = s.st_name;
                        home = s.st_shndx;
                        info = s.st_info;
                } else {
                        Elf32_Sym s;

                        memcpy(&s, p, sizeof(s));
                        offset = s.st_name;
                        home = s.st_shndx;
                        info = s.st_info;
                }
                /* The binding is in the same bits for both classes. */
                if (home != SHN_UNDEF && ELF64_ST_BIND(info) != STB_LOCAL && offset < strings.size &&
                    strcmp((const char *) f->data + strings.offset + offset, name) == 0)
                        return 1;
        }
        return 0;
}

const char *elf_next_needed(const struct elf_file *f, size_t *at)
{
        struct section dynamic, strings;
        size_t size = f->class == ELFCLASS64 ? sizeof(Elf64_Dyn) : sizeof(Elf32_Dyn);

        if (!find_section(f, SHT_DYNAMIC, &dynamic, &strings))
                return NULL;
        while (*at < dynamic.size / size) {
                const unsigned char *p = f->data + dynamic.offset + (*at)++ * size;
                uint64_t value;
                int64_t tag;

                if (f->class == ELFCLASS64) {
                        Elf64_Dyn d;

                        memcpy(&d, p, sizeof(d));
                        tag = d.d_tag;
                        value = d.d_un.d_val;
                } else {
                        Elf32_Dyn d;

                        memcpy(&d, p, sizeof(d));
                        tag = d.d_tag;
                        value = d.d_un.d_val;
                }
                if (tag == DT_NULL)
                        break;
                if (tag == DT_NEEDED && value < strings.size)
                        return (const char *) f->data + strings.offset + value;
        }
        return NULL;
}

const char *elf_next_string(const struct elf_file *f, size_t *at)
{
        size_t i = *at;

        while (i < f->len) {
                size_t start = i;

                while (i < f->len && f->data[i] >= 0x20 && f->data[i] < 0x7f)
                        i++;
                if (i < f->len && f->data[i] == '\0' && i > start) {
                        *at = i + 1;
                        return (const char *) f->data + start;
                }
                i++;
        }
        *at = f->len;
        return NULL;
}
