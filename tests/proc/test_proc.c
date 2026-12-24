#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "mem.h"
#include "proc.h"
#include "tester/suite.h"

static const char *lib_name(void)
{
	static const char *names[] = {
		"libc", "ld-musl", "libc.musl", "libc.so.6", 0
	};

	for (int i = 0; names[i]; i++) {
		if (get_proc_map_count(names[i]) > 0)
			return names[i];
	}
	return 0;
}

static int test_map_count(void)
{
	unsigned int n = get_proc_map_count(0);
	const char *lib = lib_name();

	TEST_REQUIRE(n > 0, "proc count zero");
	(void)lib;
	return 0;
}

static int test_map_fill(void)
{
	unsigned int n = get_proc_map_count(0);
	proc_map *m;
	unsigned int got;

	m = calloc(n, sizeof(*m));
	TEST_REQUIRE(m != 0, "proc calloc");
	got = get_proc_map(0, m, n);
	free(m);
	TEST_REQUIRE(got > 0, "proc map zero");
	return 0;
}

static int test_prot_and_unmapped(void)
{
	volatile int stacky = 0;
	int p;
	void *un;
	void *mod;
	uintptr_t end;

	p = get_prot((uintptr_t)test_prot_and_unmapped);
	TEST_REQUIRE((p & PROT_READ) && (p & PROT_EXEC), "proc code prot");
	p = get_prot((uintptr_t)&stacky);
	TEST_REQUIRE((p & PROT_READ) && (p & PROT_WRITE), "proc stack prot");
	un = find_unmapped((void *)test_prot_and_unmapped, 4096);
	TEST_REQUIRE(un != 0 && (((uintptr_t)un & 0xfffu) == 0), "proc unmapped");
	mod = get_module_addr(0, 0);
	TEST_REQUIRE(mod != 0, "proc module addr");
	end = get_map_end((uintptr_t)test_prot_and_unmapped);
	TEST_REQUIRE(end > (uintptr_t)test_prot_and_unmapped, "proc map end");
	return 0;
}

static int test_lib_maps(void)
{
	proc_map *maps = 0;
	unsigned int n = 0;
	const char *lib = lib_name();

	if (!lib)
		return 0;
	TEST_REQUIRE(get_lib_maps(lib, &maps, &n) && n > 0 && maps,
		"lib maps libc");
	TEST_REQUIRE(maps[0].end > maps[0].start, "lib maps range");
	return 0;
}

static int test_proc_mem(void)
{
	static const uint32_t mark = 0xA5A5A5A5u;
	uint32_t got = 0;

	TEST_REQUIRE(get_proc_mem((uintptr_t)&mark, &got, sizeof(got))
		&& got == mark, "proc mem read");
	TEST_REQUIRE(!get_proc_mem(0, &got, sizeof(got)), "proc mem null");
	TEST_REQUIRE(!get_proc_mem((uintptr_t)&mark, 0, sizeof(got)),
		"proc mem nodst");
	return 0;
}

static int test_exe_and_protstr(void)
{
	char dir[4096] = {0};
	char exe[1024] = {0};
	size_t dl;

	TEST_REQUIRE(GetExePath(dir, sizeof(dir), exe, sizeof(exe))
		&& dir[0] && exe[0], "exepath");
	dl = strlen(dir);
	TEST_REQUIRE(dir[dl - 1] == '/', "exepath slash");
	TEST_REQUIRE(GetPROTfromStr("rwx") == 7 && GetPROTfromStr("r--") == 1
		&& GetPROTfromStr("r-x") == 5 && GetPROTfromStr("---") == 0
		&& GetPROTfromStr("RWX") == 7 && GetPROTfromStr(0) == 0,
		"protstr");
	TEST_REQUIRE(is_code((uintptr_t)test_exe_and_protstr, 0),
		"is_code");
	return 0;
}

enum { NOTED_PAGES = 256 };

static int noted_pages_match(uintptr_t base, size_t page, const int *want)
{
	for (int i = 0; i < NOTED_PAGES; i++) {
		if (want[i] != PROT_NONE && get_prot(base + i * page) != want[i])
			return 0;
	}
	return 1;
}

static int test_note_and_forget_split_maps(void)
{
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *reg = mmap(0, NOTED_PAGES * page, PROT_NONE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uintptr_t base = (uintptr_t)reg;
	int want[NOTED_PAGES];

	TEST_REQUIRE(reg != MAP_FAILED, "note mmap");
	proc_maps_invalidate();
	TEST_REQUIRE(get_prot(base) == PROT_NONE, "note load");
	proc_maps_note(base, NOTED_PAGES * page, PROT_READ);
	for (int i = 0; i < NOTED_PAGES; i++)
		want[i] = PROT_READ;

	for (int i = 1; i < NOTED_PAGES - 1; i += 2) {
		proc_maps_note(base + i * page, page, PROT_WRITE);
		want[i] = PROT_WRITE;
	}
	TEST_REQUIRE(noted_pages_match(base, page, want), "note splits");

	proc_maps_note(base + 10 * page, 20 * page, PROT_EXEC);
	for (int i = 10; i < 30; i++)
		want[i] = PROT_EXEC;
	proc_maps_forget(base + 15 * page, 30 * page);
	for (int i = 15; i < 45; i++)
		want[i] = PROT_NONE;
	TEST_REQUIRE(noted_pages_match(base, page, want), "note overlaps");

	munmap(reg, NOTED_PAGES * page);
	proc_maps_invalidate();
	return 0;
}

#if !defined(GPWN_TEST_NO_MAPS_RACE)
enum { RACERS = 8, RACE_ROUNDS = 400 };

static void *race_maps(void *arg)
{
	const char *lib = lib_name();
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	uintptr_t code = (uintptr_t)race_maps;
	int slot = (int)(intptr_t)arg;
	intptr_t failures = 0;

	for (int i = 0; i < RACE_ROUNDS; i++) {
		void *near = mmap_near((void *)code, page, PROT_READ | PROT_WRITE);
		uint32_t word;

		if (near == MAP_FAILED)
			return (void *)(intptr_t)1;
		*(volatile int *)near = slot;
		failures += get_prot((uintptr_t)near) != (PROT_READ | PROT_WRITE);
		failures += !(get_prot(code) & PROT_EXEC);
		failures += !read_mem(&word, (void *)code, sizeof(word));
		failures += !get_proc_mem((uintptr_t)near, &word, sizeof(word))
			|| word != (uint32_t)slot;
		failures += !is_code(code, 0) || (lib && is_code(code, lib));
		if (i % 16 == slot)
			proc_maps_invalidate();
		munmap(near, page);
		proc_maps_forget((uintptr_t)near, page);
	}
	return (void *)failures;
}

static int test_threads_share_the_cache(void)
{
	pthread_t threads[RACERS];
	intptr_t failures = 0;

	for (int i = 0; i < RACERS; i++)
		TEST_REQUIRE(pthread_create(&threads[i], 0, race_maps,
			(void *)(intptr_t)i) == 0, "race thread");
	for (int i = 0; i < RACERS; i++) {
		void *result;
		pthread_join(threads[i], &result);
		failures += (intptr_t)result;
	}
	TEST_REQUIRE(failures == 0, "map cache lost a mapping under threads");
	return 0;
}
#else
static int test_threads_share_the_cache(void)
{
	fprintf(stderr, "soft skip maps race under qemu-aarch64\n");
	return 0;
}
#endif

TEST_MAIN("proc",
	TEST_CASE(test_map_count),
	TEST_CASE(test_map_fill),
	TEST_CASE(test_prot_and_unmapped),
	TEST_CASE(test_lib_maps),
	TEST_CASE(test_proc_mem),
	TEST_CASE(test_exe_and_protstr),
	TEST_CASE(test_note_and_forget_split_maps),
	TEST_CASE(test_threads_share_the_cache))
