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
#include <string.h>
#include <limits.h>

#if defined(__linux__) && defined(__GLIBC__)
#ifndef __USE_GNU
#define __USE_GNU
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif
#include <link.h>
#include <dlfcn.h>
#include <elf.h>

#define GPWN_MAX_HASH_WORDS (1u << 20)
#define GPWN_MAX_SYMS       (1u << 22)
#define GPWN_MAX_STR        (1u << 24)
#define GPWN_MAX_VER        4096u

struct find_lib_data {
	const char *libname;
	const char *exe_path;
	ElfW(Addr) load_bias;
	ElfW(Dyn) *dynamic;
	size_t dyn_count;
	const ElfW(Phdr) *phdr;
	size_t phnum;
	uintptr_t lo;
	uintptr_t hi;
};

struct module_syms {
	ElfW(Sym) *symtab;
	const char *strtab;
	size_t str_max;
	size_t sym_count;

	const uint32_t *sysv_buckets;
	uint32_t sysv_buckets_cnt;
	const uint32_t *sysv_chains;
	uint32_t sysv_nchain;

	const uint32_t *gnu_buckets;
	uint32_t gnu_buckets_cnt;
	const uint32_t *gnu_chains;
	uint32_t gnu_symoffset;
	uint32_t gnu_chain_limit;
	const ElfW(Addr) *gnu_bloom;
	uint32_t gnu_bloom_cnt;
	uint32_t gnu_shift;

	const ElfW(Half) *versym;
	const ElfW(Verdef) *verdef;
	const ElfW(Verneed) *verneed;
};


GPWN_BKND uint32_t sysv_hash(const uint8_t *name) {
	// Classic System V ELF hash used by DT_HASH buckets.
	uint32_t h = 0, g;
	while (*name) {
		h = (h << 4) + *name++;
		g = h & 0xf0000000;
		h ^= g;
		h ^= g >> 24;
	}
	return h;
}


GPWN_BKND uint32_t gnu_hash(const uint8_t *name) {
	// GNU hash used by DT_GNU_HASH lookups.
	uint32_t h = 5381;
	while (*name) {
		h += (h << 5) + *name++;
	}
	return h;
}


static int name_match(const char *name, const char *want) {
	size_t nl, wl;

	if (!name || !want)
		return 0;
	if (strcmp(name, want) == 0)
		return 1;
	nl = strlen(name);
	wl = strlen(want);
	if (nl <= wl)
		return 0;
	if (strcmp(name + nl - wl, want) != 0)
		return 0;
	return name[nl - wl - 1] == '/';
}


static int in_module(const struct find_lib_data *d, const void *p, size_t len) {
	uintptr_t a = (uintptr_t)p;

	if (!p || a < d->lo || a >= d->hi)
		return 0;
	return len <= d->hi - a;
}


static const void *dyn_ptr(const struct find_lib_data *d, ElfW(Addr) v) {
	uintptr_t cand = (uintptr_t)v;

	if (cand >= d->lo && cand < d->hi)
		return (const void *)cand;
	if (d->load_bias && cand <= UINTPTR_MAX - (uintptr_t)d->load_bias) {
		cand += (uintptr_t)d->load_bias;
		if (cand >= d->lo && cand < d->hi)
			return (const void *)cand;
	}
	return NULL;
}


static uintptr_t segment_end(const struct find_lib_data *d, const void *p) {
	uintptr_t a = (uintptr_t)p;
	size_t i;

	for (i = 0; i < d->phnum; i++) {
		const ElfW(Phdr) *ph = &d->phdr[i];
		uintptr_t start, end;

		if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
			continue;
		start = (uintptr_t)d->load_bias + (uintptr_t)ph->p_vaddr;
		if (a >= start && a - start < (uintptr_t)ph->p_memsz) {
			end = start + (uintptr_t)ph->p_memsz;
			if (end < start)
				return d->hi;
			return end;
		}
	}
	return d->hi;
}


GPWN_BKND int iterate_cb(struct dl_phdr_info *info, size_t size, void *arg) {
	struct find_lib_data *d = (struct find_lib_data *)arg;
	const char *name = info->dlpi_name;
	uintptr_t lo = UINTPTR_MAX;
	uintptr_t hi = 0;
	ElfW(Dyn) *dynamic = NULL;
	size_t dyn_count = 0;
	size_t i;
	(void)size;

	if (!name || !*name) {
		if (!d->exe_path || !name_match(d->exe_path, d->libname))
			return 0;
	} else if (!name_match(name, d->libname)) {
		return 0;
	}

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;

		if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
			continue;
		start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
		if (start < (uintptr_t)info->dlpi_addr)
			continue;
		if ((uintptr_t)ph->p_memsz > UINTPTR_MAX - start)
			end = UINTPTR_MAX;
		else
			end = start + (uintptr_t)ph->p_memsz;
		if (start < lo)
			lo = start;
		if (end > hi)
			hi = end;
	}
	if (hi <= lo)
		return 0;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t p;

		if (ph->p_type != PT_DYNAMIC || ph->p_memsz < sizeof(ElfW(Dyn)))
			continue;
		p = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
		if (p < lo || p >= hi || (uintptr_t)ph->p_memsz > hi - p)
			continue;
		dynamic = (ElfW(Dyn) *)p;
		dyn_count = (size_t)ph->p_memsz / sizeof(ElfW(Dyn));
		break;
	}
	if (!dynamic || dyn_count == 0)
		return 0;

	d->load_bias = info->dlpi_addr;
	d->dynamic = dynamic;
	d->dyn_count = dyn_count;
	d->phdr = info->dlpi_phdr;
	d->phnum = info->dlpi_phnum;
	d->lo = lo;
	d->hi = hi;
	return 1;
}


static int parse_dynamic(const struct find_lib_data *d, struct module_syms *s) {
	ElfW(Dyn) *dyn;
	size_t i;

	memset(s, 0, sizeof(*s));

	for (i = 0, dyn = d->dynamic; i < d->dyn_count; i++, dyn++) {
		const void *p;

		if (dyn->d_tag == DT_NULL)
			break;
		switch (dyn->d_tag) {
		case DT_SYMTAB:
			s->symtab = (ElfW(Sym) *)dyn_ptr(d, dyn->d_un.d_ptr);
			break;
		case DT_STRTAB:
			s->strtab = (const char *)dyn_ptr(d, dyn->d_un.d_ptr);
			break;
		case DT_HASH: {
			const uint32_t *h = (const uint32_t *)dyn_ptr(d, dyn->d_un.d_ptr);
			uint32_t buckets, chains;

			if (!h || !in_module(d, h, sizeof(uint32_t) * 2))
				break;
			buckets = h[0];
			chains = h[1];
			if (buckets == 0 || buckets > GPWN_MAX_SYMS ||
			    chains > GPWN_MAX_SYMS)
				break;
			if (!in_module(d, h, ((size_t)2 + buckets + chains) * sizeof(uint32_t)))
				break;
			s->sysv_buckets_cnt = buckets;
			s->sysv_nchain = chains;
			s->sysv_buckets = &h[2];
			s->sysv_chains = &s->sysv_buckets[buckets];
			break;
		}
		case DT_GNU_HASH: {
			const uint32_t *h = (const uint32_t *)dyn_ptr(d, dyn->d_un.d_ptr);
			uint32_t buckets, symoffset, bloom_cnt, shift;
			size_t bytes;

			if (!h || !in_module(d, h, sizeof(uint32_t) * 4))
				break;
			buckets = h[0];
			symoffset = h[1];
			bloom_cnt = h[2];
			shift = h[3];
			if (buckets == 0 || buckets > GPWN_MAX_HASH_WORDS ||
			    bloom_cnt == 0 || bloom_cnt > GPWN_MAX_HASH_WORDS ||
			    shift > 31)
				break;
			bytes = sizeof(uint32_t) * 4 +
				(size_t)bloom_cnt * sizeof(ElfW(Addr)) +
				(size_t)buckets * sizeof(uint32_t);
			if (!in_module(d, h, bytes))
				break;
			s->gnu_buckets_cnt = buckets;
			s->gnu_symoffset = symoffset;
			s->gnu_bloom_cnt = bloom_cnt;
			s->gnu_shift = shift;
			s->gnu_bloom = (const ElfW(Addr) *)&h[4];
			s->gnu_buckets = (const uint32_t *)&s->gnu_bloom[bloom_cnt];
			s->gnu_chains = (const uint32_t *)&s->gnu_buckets[buckets];
			break;
		}
		case DT_VERSYM:
			p = dyn_ptr(d, dyn->d_un.d_ptr);
			s->versym = (const ElfW(Half) *)p;
			break;
		case DT_VERDEF:
			p = dyn_ptr(d, dyn->d_un.d_ptr);
			if (p && in_module(d, p, sizeof(ElfW(Verdef))))
				s->verdef = (const ElfW(Verdef) *)p;
			break;
		case DT_VERNEED:
			p = dyn_ptr(d, dyn->d_un.d_ptr);
			if (p && in_module(d, p, sizeof(ElfW(Verneed))))
				s->verneed = (const ElfW(Verneed) *)p;
			break;
		default:
			break;
		}
	}

	if (!s->symtab || !s->strtab)
		return 0;
	if (!in_module(d, s->symtab, sizeof(ElfW(Sym))))
		return 0;
	if (!in_module(d, s->strtab, 1))
		return 0;

	s->str_max = segment_end(d, s->strtab) - (uintptr_t)s->strtab;
	if (s->str_max > GPWN_MAX_STR)
		s->str_max = GPWN_MAX_STR;

	s->sym_count = (segment_end(d, s->symtab) - (uintptr_t)s->symtab) /
		sizeof(ElfW(Sym));
	if (s->sysv_nchain > 0 && (size_t)s->sysv_nchain < s->sym_count)
		s->sym_count = s->sysv_nchain;
	if (s->sym_count > GPWN_MAX_SYMS)
		s->sym_count = GPWN_MAX_SYMS;
	if (s->sym_count == 0)
		return 0;

	if (s->versym &&
	    !in_module(d, s->versym, s->sym_count * sizeof(ElfW(Half))))
		s->versym = NULL;

	if (s->gnu_chains) {
		uintptr_t a = (uintptr_t)s->gnu_chains;

		if (a >= d->hi)
			s->gnu_chain_limit = 0;
		else if ((d->hi - a) / sizeof(uint32_t) > GPWN_MAX_HASH_WORDS)
			s->gnu_chain_limit = GPWN_MAX_HASH_WORDS;
		else
			s->gnu_chain_limit = (uint32_t)((d->hi - a) / sizeof(uint32_t));
	}

	return 1;
}


static int symbol_usable(const ElfW(Sym) *sym) {
	unsigned bind = ELF64_ST_BIND(sym->st_info);
	unsigned type = ELF64_ST_TYPE(sym->st_info);

	if (sym->st_shndx == SHN_UNDEF || sym->st_shndx == SHN_COMMON)
		return 0;
	if (bind != STB_GLOBAL && bind != STB_WEAK
#ifdef STB_GNU_UNIQUE
	    && bind != STB_GNU_UNIQUE
#endif
	)
		return 0;
	switch (type) {
	case STT_NOTYPE:
	case STT_OBJECT:
	case STT_FUNC:
	case STT_COMMON:
#ifdef STT_GNU_IFUNC
	case STT_GNU_IFUNC:
#endif
		return 1;
	default:
		return 0;
	}
}


static int version_defined(const struct find_lib_data *d,
	const struct module_syms *s, unsigned ndx) {
	const ElfW(Verdef) *vd;
	const ElfW(Verneed) *vn;
	uint32_t n, m;

	if (!s->verdef && !s->verneed)
		return 1;

	if (s->verdef) {
		vd = s->verdef;
		for (n = 0; n < GPWN_MAX_VER; n++) {
			if (!in_module(d, vd, sizeof(*vd)))
				break;
			if (vd->vd_ndx == ndx)
				return 1;
			if (!vd->vd_next)
				break;
			vd = (const ElfW(Verdef) *)((const char *)vd + vd->vd_next);
		}
	}

	if (s->verneed) {
		vn = s->verneed;
		for (n = 0; n < GPWN_MAX_VER; n++) {
			uint32_t aux = vn->vn_aux;

			if (!in_module(d, vn, sizeof(*vn)))
				break;
			for (m = 0; m < GPWN_MAX_VER && aux; m++) {
				const ElfW(Vernaux) *va =
					(const ElfW(Vernaux) *)((const char *)vn + aux);

				if (!in_module(d, va, sizeof(*va)))
					break;
				if (va->vna_other == ndx)
					return 1;
				if (!va->vna_next)
					break;
				aux += va->vna_next;
			}
			if (!vn->vn_next)
				break;
			vn = (const ElfW(Verneed) *)((const char *)vn + vn->vn_next);
		}
	}

	return 0;
}


struct lookup_ctx {
	const struct find_lib_data *d;
	const struct module_syms *s;
	const char *name;
	ElfW(Sym) *sym;
	unsigned version;
	int ambiguous;
};


static void consider(struct lookup_ctx *lk, uint32_t idx) {
	const struct module_syms *s = lk->s;
	ElfW(Sym) *sym;
	uintptr_t a;
	size_t max, n;
	unsigned raw, ver;

	if (idx >= s->sym_count)
		return;
	sym = s->symtab + idx;
	if (!symbol_usable(sym))
		return;
	if ((size_t)sym->st_name >= s->str_max)
		return;
	a = (uintptr_t)s->strtab + (uintptr_t)sym->st_name;
	if (a < lk->d->lo || a >= lk->d->hi)
		return;
	max = s->str_max - (size_t)sym->st_name;
	if (max > GPWN_MAX_STR)
		max = GPWN_MAX_STR;
	for (n = 0; n < max && ((const char *)a)[n]; n++)
		;
	if (n == max)
		return;
	if (strcmp((const char *)a, lk->name) != 0)
		return;

	raw = s->versym ? (unsigned)s->versym[idx] : 1u;
	ver = raw & 0x7fffu;
	if (raw & 0x8000u)
		return;
	if (ver == 0)
		return;
	if (ver > 1 && s->versym && !version_defined(lk->d, s, ver))
		return;

	if (lk->sym) {
		if (lk->version != ver)
			lk->ambiguous = 1;
		return;
	}
	lk->sym = sym;
	lk->version = ver;
}


static void scan_gnu(struct lookup_ctx *lk) {
	const struct module_syms *s = lk->s;
	uint32_t hash = gnu_hash((const uint8_t *)lk->name);
	size_t bits = sizeof(ElfW(Addr)) * 8;
	size_t word;
	size_t mask;
	uint32_t i;
	uint32_t walked;

	if (s->gnu_bloom_cnt == 0 || s->gnu_buckets_cnt == 0)
		return;
	word = (hash / bits) % s->gnu_bloom_cnt;
	mask = ((size_t)1 << (hash % bits)) |
		((size_t)1 << ((hash >> s->gnu_shift) % bits));
	if ((s->gnu_bloom[word] & mask) != mask)
		return;

	i = s->gnu_buckets[hash % s->gnu_buckets_cnt];
	if (i < s->gnu_symoffset || i >= s->sym_count)
		return;

	for (walked = 0; walked < GPWN_MAX_HASH_WORDS; walked++) {
		uint32_t ci;
		uint32_t ch;

		if (i < s->gnu_symoffset || i >= s->sym_count)
			return;
		ci = i - s->gnu_symoffset;
		if (ci >= s->gnu_chain_limit)
			return;
		ch = s->gnu_chains[ci];
		if ((hash | 1u) == (ch | 1u)) {
			consider(lk, i);
			if (lk->ambiguous)
				return;
		}
		if (ch & 1u)
			return;
		i++;
	}
}


static void scan_sysv(struct lookup_ctx *lk) {
	const struct module_syms *s = lk->s;
	uint32_t hash = sysv_hash((const uint8_t *)lk->name);
	uint32_t i;
	uint32_t walked;

	if (s->sysv_buckets_cnt == 0 || s->sysv_nchain == 0)
		return;
	i = s->sysv_buckets[hash % s->sysv_buckets_cnt];
	for (walked = 0; i != 0 && i < s->sysv_nchain && walked < GPWN_MAX_HASH_WORDS;
	     walked++) {
		consider(lk, i);
		if (lk->ambiguous)
			return;
		i = s->sysv_chains[i];
	}
}


static ElfW(Sym) *lookup_symbol(const struct find_lib_data *d,
	struct module_syms *s, const char *name) {
	struct lookup_ctx lk;

	memset(&lk, 0, sizeof(lk));
	lk.d = d;
	lk.s = s;
	lk.name = name;

	if (s->gnu_buckets)
		scan_gnu(&lk);
	if (!lk.sym && !lk.ambiguous && s->sysv_buckets)
		scan_sysv(&lk);
	if (lk.ambiguous)
		return NULL;
	return lk.sym;
}


static void *symbol_address(const struct find_lib_data *d, const ElfW(Sym) *sym) {
	uintptr_t addr;
	unsigned type = ELF64_ST_TYPE(sym->st_info);

	if (sym->st_shndx == SHN_ABS) {
		addr = (uintptr_t)sym->st_value;
	} else {
		addr = (uintptr_t)d->load_bias + (uintptr_t)sym->st_value;
		if (addr < d->lo || addr >= d->hi)
			return NULL;
	}

#ifdef STT_GNU_IFUNC
	if (type == STT_GNU_IFUNC) {
		void *(*resolver)(void);

		if (!addr)
			return NULL;
		resolver = (void *(*)(void))addr;
		return resolver();
	}
#endif
	return (void *)addr;
}


GPWNAPI void *gpwn_dlsym(const char *libname, const char *symname) {
	char exe[PATH_MAX];
	ssize_t exe_len;
	struct find_lib_data data;
	struct module_syms syms;
	ElfW(Sym) *sym;

	if (!libname || !*libname || !symname || !*symname) {
		GPWN_LOG("gpwn_dlsym: invalid arguments\n");
		return NULL;
	}

	exe_len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (exe_len > 0) {
		exe[exe_len] = '\0';
	} else {
		exe_len = 0;
		exe[0] = '\0';
	}

	memset(&data, 0, sizeof(data));
	data.libname = libname;
	data.exe_path = exe_len > 0 ? exe : NULL;

	if (!dl_iterate_phdr(iterate_cb, &data)) {
		GPWN_LOG("gpwn_dlsym: library not found\n");
		return NULL;
	}

	if (!parse_dynamic(&data, &syms)) {
		GPWN_LOG("gpwn_dlsym: unsupported symbol tables\n");
		return NULL;
	}

	sym = lookup_symbol(&data, &syms, symname);
	if (!sym) {
		GPWN_LOG("gpwn_dlsym: symbol not found or ambiguous\n");
		return NULL;
	}

	GPWN_LOG("gpwn_dlsym: found symbol\n");
	return symbol_address(&data, sym);
}
