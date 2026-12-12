/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>

#if defined(__linux__) && defined(__GLIBC__)
#ifndef __USE_GNU
#define __USE_GNU
#endif
#endif
#include <link.h>
#include <dlfcn.h>

#include "plthook.h"
#include "mem.h"
#include "platform.h"

struct dl_linkdata {
    ElfW(Addr) baseaddr;
    ElfW(Dyn) *dynaddr;
};

#if defined(__GLIBC__)
GPWN_BKND int get_linkdata_by_handle(void *dlhandle,
    struct dl_linkdata *linkdata);
#endif
GPWN_BKND int get_linkdata_by_libname(char *libname,
    struct dl_linkdata *linkdata);

GPWNAPI plthook_handle *hook_plt(
    const char *libname, const char *symname,
    void *fake, void **original
) {
    ElfW(Addr) baddr = 0;
    ElfW(Dyn) *dyn = 0;
    ElfW(Sym) *symtab = 0;
    char *strtab = 0;
    void *jmprel = 0;
    size_t jmprel_size = 0;
    int jmprel_is_rela = 1;

    if (!symname || !*symname || !fake) {
        GPWN_LOG("hook_plt() failed : bad args\n");
        return 0;
    }

    if(libname && *libname != '\0') {
        // a name was given, so the got we patch must be that library not the main exe
        struct dl_linkdata linkdata;
#if defined(__GLIBC__)
        // glibc has dlinfo. bionic does not, so the link map comes from the phdr walk.
        void *dlhandle = dlopen(libname, RTLD_NOLOAD | RTLD_LAZY);
        if(!dlhandle) {
            GPWN_LOG("hook_plt() failed : no such library"
                "\"%s\" failed\n", libname);
            return 0;
        }
        if(!get_linkdata_by_handle(dlhandle, &linkdata)) {
            GPWN_LOG("hook_plt() failed :"
                " dlinfo() couldn't retrive link_map\n");
            dlclose(dlhandle);
            return 0;
        }
        dlclose(dlhandle);
#else
        if(!get_linkdata_by_libname((char*) libname, &linkdata)) {
            GPWN_LOG("hook_plt() failed : couldn't retrive linkdata\n");
            return 0;
        }
#endif
        baddr = linkdata.baseaddr;
        dyn = linkdata.dynaddr;
    } else {
        // no library means the main executable got, which is the usual plt target
#if defined __linux__ && defined __GLIBC__
        struct link_map *lmap = _r_debug.r_map;
        baddr = lmap->l_addr;
        dyn = lmap->l_ld;
#else
        return 0;
#endif
    }

    // those tables only exist in the dynamic section, not as exported symbols
    for (; dyn->d_tag != DT_NULL; dyn++) {
        if (dyn->d_tag == DT_SYMTAB)
            symtab = (ElfW(Sym) *)dyn->d_un.d_ptr;
        if (dyn->d_tag == DT_STRTAB)
            strtab = (char *)dyn->d_un.d_ptr;
        if (dyn->d_tag == DT_JMPREL)
            jmprel = (void *)dyn->d_un.d_ptr;
        if (dyn->d_tag == DT_PLTRELSZ)
            jmprel_size = dyn->d_un.d_val;
        if (dyn->d_tag == DT_PLTREL)
            jmprel_is_rela = (dyn->d_un.d_val == DT_RELA);
    }
    if(!symtab || !strtab || !jmprel || !jmprel_size) {
        GPWN_LOG("hook_plt() failed :"
            " couldn't retrive .dynamic contents\n");
        return 0;
    }
#ifdef __ANDROID__
    symtab = (ElfW(Sym)*) ((ElfW(Addr)) symtab + (ElfW(Addr)) baddr);
    strtab = (char*) ((ElfW(Addr)) strtab + (ElfW(Addr)) baddr);
    jmprel = (void *)((ElfW(Addr))jmprel + (ElfW(Addr))baddr);
#endif
    GPWN_LOG("symtab\t: %p\n", (void*)symtab);
    GPWN_LOG("strtab\t: %p\n", (void*)strtab);
    GPWN_LOG("jmprel\t: %p %s\n", jmprel, jmprel_is_rela ? "rela" : "rel");
    GPWN_LOG("jmprelsz\t: %zu\n", jmprel_size);

    // the got slot is unnamed. the reloc row is what ties it to the symbol.
    void **r_addr = 0;
    {
        size_t ent = jmprel_is_rela ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel));
        for (size_t i = 0; i + ent <= jmprel_size; i += ent) {
            ElfW(Addr) off;
            uint32_t sym_idx;
            if (jmprel_is_rela) {
                ElfW(Rela) *rel = (ElfW(Rela) *)((uint8_t *)jmprel + i);
                off = rel->r_offset;
#ifdef __LP64__
                sym_idx = ELF64_R_SYM(rel->r_info);
#else
                sym_idx = ELF32_R_SYM(rel->r_info);
#endif
            } else {
                ElfW(Rel) *rel = (ElfW(Rel) *)((uint8_t *)jmprel + i);
                off = rel->r_offset;
#ifdef __LP64__
                sym_idx = ELF64_R_SYM(rel->r_info);
#else
                sym_idx = ELF32_R_SYM(rel->r_info);
#endif
            }
            ElfW(Sym) *sym = &symtab[sym_idx];
            const char *_symname = &strtab[sym->st_name];

            if (strncmp(_symname, symname, strlen(symname)) == 0 &&
                (_symname[strlen(symname)] == '\0' || _symname[strlen(symname)] == '@')
            ) {
                r_addr = (void **)(off + baddr);
                break;
            }
        }
    }
    if(!r_addr) {
        GPWN_LOG("hook_plt() failed : no such symbol as"
                " \"%s\" in \"%s\"\n", symname, libname ? libname : "(main)");
        return 0;
    }
    GPWN_LOG("%s@%s : %p\n", symname, libname ? libname : "(main)", (void*)r_addr);
    plthook_handle *handle = malloc(sizeof(plthook_handle));
    if(!handle) {
        GPWN_LOG("hook_plt() failed : malloc() failed\n");
        return 0;
    }
    handle->addr = r_addr;
    handle->original = pac_strip(*r_addr);

    if(original)
        *original = handle->original;
    // Swap the GOT entry so calls go through the fake function.
    void *fakeaddr = pac_strip(fake);
    if(!write_mem(r_addr, &fakeaddr, sizeof(void*))) {
        GPWN_LOG("hook_plt() failed : write_mem() failed\n");
        free(handle);
        return 0;
    }
    return handle;
}

GPWNAPI void rm_hook_plt(plthook_handle *handle) {
    if(handle) {
        write_mem(handle->addr, &handle->original, sizeof(handle->original));
        free(handle);
    }
}

struct dl_iterate_data {
    char *libname;
    struct dl_linkdata *linkdata;
};

GPWN_BKND int dl_iterate_cb(struct dl_phdr_info *info, size_t size, void *data) {
    struct dl_iterate_data *cb_data = data;
    (void)size;
    if (!info || !info->dlpi_addr || !info->dlpi_name || !cb_data->libname)
        return 0;
    const char *name = info->dlpi_name;
    size_t want = strlen(cb_data->libname);
    size_t have = strlen(name);
    // callers pass either a full path or just libname.so
    int match = 0;
    if (have >= want && strcmp(name + have - want, cb_data->libname) == 0)
        match = 1;
    if (strcmp(name, cb_data->libname) == 0)
        match = 1;
    if (!match)
        return 0;
    // Find the dynamic segment so we can read its tables later.
    for (size_t i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            cb_data->linkdata->baseaddr = info->dlpi_addr;
            cb_data->linkdata->dynaddr =
                (ElfW(Dyn)*) (info->dlpi_phdr[i].p_vaddr + info->dlpi_addr);
            return 1;
        }
    }
    return 0;
}
GPWN_BKND int get_linkdata_by_libname(
    char *libname, struct dl_linkdata *linkdata
) {
    if(!libname || *libname == '\0')
        return 0;
    struct dl_iterate_data cb_data;
    cb_data.libname = libname;
    cb_data.linkdata = linkdata;
    return dl_iterate_phdr(dl_iterate_cb, (void*) &cb_data);
}

#if defined(__GLIBC__)
GPWN_BKND int get_linkdata_by_handle(
    void *dlhandle, struct dl_linkdata *linkdata
) {
    if(!dlhandle)
        return 0;
    struct link_map *lmap = 0;
    if(dlinfo(dlhandle, RTLD_DI_LINKMAP, &lmap)) {
        return 0;
    }
    linkdata->baseaddr = lmap->l_addr;
    linkdata->dynaddr = lmap->l_ld;
    return 1;
}
#endif
