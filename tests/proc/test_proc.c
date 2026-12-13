#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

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

TEST_MAIN("proc",
	TEST_CASE(test_map_count),
	TEST_CASE(test_map_fill),
	TEST_CASE(test_prot_and_unmapped),
	TEST_CASE(test_lib_maps),
	TEST_CASE(test_proc_mem),
	TEST_CASE(test_exe_and_protstr))
