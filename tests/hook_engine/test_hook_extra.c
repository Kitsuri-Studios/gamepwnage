#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

#include "inlinehook.h"
#include "multihook.h"
#include "victim.h"
#include "tester/suite.h"

static int g_h1;
static int g_h2;
static int (*g_o1)(int, int);
static int (*g_o2)(int, int);

static int fake1(int a, int b)
{
	g_h1++;
	return g_o1(a, b) + 10;
}

static int fake2(int a, int b)
{
	g_h2++;
	return g_o2(a, b) + 100;
}

static int call_add(int a, int b)
{
	int (*volatile v)(int, int) = victim_add;
	return v(a, b);
}

static int test_stale_handle(void)
{
	hook_handle *h;
	int (*o)(int, int) = 0;

	multi_delete_all((void *)victim_add);
	g_o1 = 0;
	h = multi_hook((void *)victim_add, (void *)fake1, (void **)&o, 0);
	TEST_REQUIRE(h && o && multi_is_live(h), "stale install");
	g_o1 = o;
	TEST_REQUIRE(call_add(2, 3) == 15, "stale hooked");
	TEST_REQUIRE(multi_delete(h), "stale first delete");
	TEST_REQUIRE(!multi_is_live(h), "stale still live");
	TEST_REQUIRE(!multi_delete(h), "stale second delete");
	TEST_REQUIRE(!multi_enable(h), "stale enable");
	TEST_REQUIRE(!multi_disable(h), "stale disable");
	TEST_REQUIRE(multi_count(h) == 0, "stale count");
	TEST_REQUIRE(!multi_old_func(h) && !multi_orig_func(h)
		&& !multi_backups(h, 0), "stale getters");
	TEST_REQUIRE(!multi_prev(h) && !multi_next(h), "stale walk");
	TEST_REQUIRE(call_add(2, 3) == 5, "stale restored");
	return 0;
}

static int test_stale_all(void)
{
	hook_handle *h1;
	hook_handle *h2;
	int (*o1)(int, int) = 0;
	int (*o2)(int, int) = 0;

	multi_delete_all((void *)victim_add);
	h1 = multi_hook((void *)victim_add, (void *)fake1, (void **)&o1, 0);
	h2 = multi_hook((void *)victim_add, (void *)fake2, (void **)&o2, 0);
	TEST_REQUIRE(h1 && h2 && o1 && o2, "stale all install");
	multi_delete_all((void *)victim_add);
	TEST_REQUIRE(!multi_is_live(h1) && !multi_is_live(h2), "stale all live");
	TEST_REQUIRE(!multi_delete(h1) && !multi_delete(h2), "stale all delete");
	TEST_REQUIRE(!multi_enable(h1) && !multi_disable(h2), "stale all toggle");
	TEST_REQUIRE(call_add(2, 3) == 5, "stale all restored");
	return 0;
}

static int test_publish_on_failure(void)
{
	int (*o)(int, int) = call_add;
	void *bad = (void *)(uintptr_t)1;
	hook_handle *h = multi_hook(bad, (void *)fake1, (void **)&o, 0);

	TEST_REQUIRE(!h, "failed hook returned handle");
	TEST_REQUIRE(o == call_add, "failed hook published original");
	return 0;
}

static int test_snapshot(void)
{
	hook_handle *h[3];
	hook_handle *out[4];
	int (*o[3])(int, int);
	size_t n;

	multi_delete_all((void *)victim_add);
	for (int i = 0; i < 3; i++) {
		o[i] = 0;
		g_o1 = 0;
		h[i] = multi_hook((void *)victim_add, (void *)fake1,
			(void **)&o[i], 0);
		TEST_REQUIRE(h[i] != 0, "snapshot install");
	}
	n = multi_snapshot((void *)victim_add, out, 4);
	TEST_REQUIRE(n == 3, "snapshot count");
	TEST_REQUIRE(out[0] == h[0] && out[1] == h[1] && out[2] == h[2],
		"snapshot order");
	n = multi_snapshot((void *)victim_add, 0, 0);
	TEST_REQUIRE(n == 3, "snapshot query");
	multi_delete_all((void *)victim_add);
	TEST_REQUIRE(multi_snapshot((void *)victim_add, out, 4) == 0,
		"snapshot empty");
	return 0;
}

#define STRESS_CYCLES 1000
#define STRESS_CALLERS 4

static pthread_mutex_t g_gate = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_stop;
static volatile unsigned long g_calls;
static volatile unsigned long g_bad;
static int (*g_stress_orig)(int, int);

static int stress_base(int a, int b)
{
	return a + b;
}

static int stress_fake(int a, int b)
{
	int (*o)(int, int) = g_stress_orig;
	if (!o)
		o = stress_base;
	return o(a, b) + 10;
}

static void *stress_caller(void *arg)
{
	int (*volatile v)(int, int) = victim_add;
	(void)arg;
	while (!g_stop) {
		pthread_mutex_lock(&g_gate);
		int r = v(1, 2);
		if (r != 3 && r != 13)
			g_bad++;
		g_calls++;
		pthread_mutex_unlock(&g_gate);
	}
	return 0;
}

static int test_stress(void)
{
	pthread_t th[STRESS_CALLERS];
	int made = 0;
	int cycles = 0;
	int bad = 0;

	multi_delete_all((void *)victim_add);
	g_stop = 0;
	g_calls = 0;
	g_bad = 0;
	g_stress_orig = stress_base;
	for (int i = 0; i < STRESS_CALLERS; i++) {
		if (pthread_create(&th[i], 0, stress_caller, 0) != 0)
			break;
		made++;
	}
	TEST_REQUIRE(made == STRESS_CALLERS, "stress thread create");

	for (int i = 0; i < STRESS_CYCLES; i++) {
		int (*o)(int, int) = stress_base;
		pthread_mutex_lock(&g_gate);
		hook_handle *h = multi_hook((void *)victim_add,
			(void *)stress_fake, (void **)&o, 0);
		if (!h) {
			bad++;
			pthread_mutex_unlock(&g_gate);
			break;
		}
		g_stress_orig = o;
		if (call_add(1, 2) != 13 || !multi_disable(h)
			|| call_add(1, 2) != 3 || !multi_enable(h)
			|| call_add(1, 2) != 13 || !multi_delete(h))
			bad++;
		g_stress_orig = stress_base;
		pthread_mutex_unlock(&g_gate);
		cycles++;
	}

	g_stop = 1;
	for (int i = 0; i < made; i++)
		pthread_join(th[i], 0);
	TEST_REQUIRE(cycles == STRESS_CYCLES, "stress cycles");
	TEST_REQUIRE(bad == 0, "stress chain value");
	TEST_REQUIRE(g_bad == 0, "stress caller value");
	TEST_REQUIRE(g_calls > 0, "stress callers idle");
	TEST_REQUIRE(call_add(2, 3) == 5, "stress restored");
	return 0;
}

#if defined(__aarch64__)
#define HAS_SMALL_SHELL 1
static const uint32_t short_code[] = {
	0x528000e0u, 0xd65f03c0u, /* mov w0, #7; ret */
	0x52800120u, 0xd65f03c0u, /* mov w0, #9; ret */
};
enum { NEIGHBOUR_OFF = 8 };
static const uint32_t loop_code[] = {
	0x52800000u, /* mov w0, #0 */
	0x11000400u, /* 1: add w0, w0, #1 */
	0x7100141fu, 0xd503201fu, 0x54ffffabu, /* cmp w0, #5; nop; b.lt 1b */
	0xd65f03c0u,
};
#elif defined(__arm__)
#define HAS_SMALL_SHELL 1
static const uint16_t short_code[] = {
	0x2007, 0x4770, /* movs r0, #7; bx lr */
	0x2009, 0x4770, /* movs r0, #9; bx lr */
};
enum { NEIGHBOUR_OFF = 4 };
static const uint16_t loop_code[] = {
	0x2000, 0xbf00,         /* movs r0, #0; nop */
	0x3001, 0x2805, 0xdbfc, /* 1: adds r0, #1; cmp r0, #5; blt 1b */
	0x4770,
};
#else
#define HAS_SMALL_SHELL 0
static const uint8_t short_code[] = {
	0x6a, 0x07, 0x58, 0xc3,             /* push 7; pop eax; ret */
	0xb8, 0x09, 0x00, 0x00, 0x00, 0xc3, /* mov eax, 9; ret */
};
enum { NEIGHBOUR_OFF = 4 };
static const uint8_t loop_code[] = {
	0x31, 0xc0,                                     /* xor eax, eax */
	0xff, 0xc0, 0x83, 0xf8, 0x05, 0x7c, 0xf9, 0xc3, /* 1: inc; cmp; jl 1b */
};
#endif

typedef int (*int_fn)(void);

static int_fn g_code_orig;

static int fake_code(void)
{
	return g_code_orig() + 100;
}

static int_fn code_at(uint8_t *page, size_t off)
{
#if defined(__arm__)
	off |= 1;
#endif
	return (int_fn)(uintptr_t)(page + off);
}

static uint8_t *map_code(const void *code, size_t len)
{
	uint8_t *page = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED)
		return 0;
	memcpy(page, code, len);
	__builtin___clear_cache((char *)page, (char *)page + len);
	return page;
}

static int check_hooked_code(int_fn fn, int want, int must_hook)
{
	hook_handle *h = multi_hook((void *)fn, (void *)fake_code,
		(void **)&g_code_orig, 0);
	TEST_REQUIRE(h || !must_hook, "code hook refused");
	TEST_REQUIRE(fn() == (h ? want + 100 : want), "hooked code result");
	if (h)
		TEST_REQUIRE(multi_delete(h), "code unhook");
	TEST_REQUIRE(fn() == want, "code not restored");
	return 0;
}

static int test_short_function(void)
{
	uint8_t *page = map_code(short_code, sizeof(short_code));
	int_fn neighbour;
	hook_handle *h;

	TEST_REQUIRE(page, "short mmap");
	neighbour = code_at(page, NEIGHBOUR_OFF);
	h = multi_hook((void *)code_at(page, 0), (void *)fake_code,
		(void **)&g_code_orig, 0);
	TEST_REQUIRE(neighbour() == 9, "hook overwrote the next function");
	TEST_REQUIRE((h != 0) == HAS_SMALL_SHELL, "short function hook");
	if (h)
		TEST_REQUIRE(multi_delete(h), "short unhook");
	TEST_REQUIRE(!check_hooked_code(code_at(page, 0), 7, HAS_SMALL_SHELL),
		"short function");
	munmap(page, 4096);
	return 0;
}

static int test_loop_to_entry(void)
{
	uint8_t *page = map_code(loop_code, sizeof(loop_code));

	TEST_REQUIRE(page, "loop mmap");
	TEST_REQUIRE(!check_hooked_code(code_at(page, 0), 5, HAS_SMALL_SHELL),
		"loop into the overwritten bytes");
	munmap(page, 4096);
	return 0;
}

#if defined(__arm__)
static int test_literal_like_branch(void)
{
	static const uint16_t code[] = {
		0x2007, 0xbf00, 0xbf00, /* movs r0, #7; nop; nop */
		0x4b01, 0x4770, 0xbf00, /* ldr r3, 1f; bx lr; nop */
		0xe7f9, 0xbf00,         /* 1: decodes as a branch to code + 2 */
	};
	uint8_t *page = map_code(code, sizeof(code));

	TEST_REQUIRE(page, "literal mmap");
	TEST_REQUIRE(!check_hooked_code(code_at(page, 0), 7, 1),
		"literal taken for a branch");
	munmap(page, 4096);
	return 0;
}
#endif

TEST_MAIN("hook_engine",
	TEST_CASE(test_stale_handle),
	TEST_CASE(test_stale_all),
	TEST_CASE(test_publish_on_failure),
	TEST_CASE(test_snapshot),
	TEST_CASE(test_short_function),
	TEST_CASE(test_loop_to_entry),
#if defined(__arm__)
	TEST_CASE(test_literal_like_branch),
#endif
	TEST_CASE(test_stress))
