#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "vftable.h"
#include "tester/suite.h"

static int write_text(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	if (!f)
		return 0;
	int ok = fputs(text, f) >= 0;
	if (fclose(f) != 0)
		ok = 0;
	return ok;
}

static int build_so(const char *dir, const char *tag, int hidden,
	char *src, size_t src_cap, char *so, size_t so_cap)
{
	static const char *body =
		"namespace outer { class Inner { public: virtual int f();"
		" virtual ~Inner(); }; int Inner::f() { return 41; }"
		" Inner::~Inner() {} }\n"
		"namespace a { namespace b { class C { public: virtual int f();"
		" virtual ~C(); }; int C::f() { return 43; } C::~C() {} } }\n"
		"class Global { public: virtual int f(); virtual ~Global(); };\n"
		"int Global::f() { return 42; } Global::~Global() {}\n"
		"extern \"C\" __attribute__((visibility(\"default\")))\n"
		"void *inner_vt() { outer::Inner *p = new outer::Inner();"
		" void *v = *(void **)p; delete p; return v; }\n"
		"extern \"C\" __attribute__((visibility(\"default\")))\n"
		"void *global_vt() { Global *p = new Global();"
		" void *v = *(void **)p; delete p; return v; }\n"
		"extern \"C\" __attribute__((visibility(\"default\")))\n"
		"void *c_vt() { a::b::C *p = new a::b::C();"
		" void *v = *(void **)p; delete p; return v; }\n";

	if (snprintf(src, src_cap, "%s/%s.cpp", dir, tag) >= (int)src_cap
		|| snprintf(so, so_cap, "%s/lib%s.so", dir, tag) >= (int)so_cap)
		return 0;
	if (!write_text(src, body))
		return 0;

	const char *cxx = getenv("CXX");
	if (!cxx || !*cxx)
		cxx = "g++";
	char cmd[2048];
	if (snprintf(cmd, sizeof(cmd),
		"%s -std=c++17 -shared -fPIC -O0 %s -o '%s' '%s'",
		cxx, hidden ? "-fvisibility=hidden" : "", so, src)
		>= (int)sizeof(cmd))
		return 0;
	int rc = system(cmd);
	if (rc == -1 || !WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
		return 0;
	return 1;
}

static int check_lib(const char *so, int hidden)
{
	void *dl = dlopen(so, RTLD_NOW | RTLD_LOCAL);
	TEST_REQUIRE(dl != 0, "names dlopen");
	void *(*inner_vt)(void) = (void *(*)(void))dlsym(dl, "inner_vt");
	void *(*global_vt)(void) = (void *(*)(void))dlsym(dl, "global_vt");
	void *(*c_vt)(void) = (void *(*)(void))dlsym(dl, "c_vt");
	TEST_REQUIRE(inner_vt && global_vt && c_vt, "names factories");

	void **inner = get_vftable_ptr(so, "outer::Inner");
	void **global = get_vftable_ptr(so, "Global");
	void **nested = get_vftable_ptr(so, "a::b::C");
	TEST_REQUIRE(inner != 0, "names inner");
	TEST_REQUIRE(global != 0, "names global");
	TEST_REQUIRE(nested != 0, "names nested");
	TEST_REQUIRE((void *)inner == inner_vt(), "names inner vtable");
	TEST_REQUIRE((void *)global == global_vt(), "names global vtable");
	TEST_REQUIRE((void *)nested == c_vt(), "names nested vtable");

	if (!hidden) {
		void *sym = dlsym(dl, "_ZTVN5outer5InnerE");
		TEST_REQUIRE(sym != 0, "names symbol");
		TEST_REQUIRE((void *)inner
			== (void *)((uintptr_t)sym + 2 * sizeof(void *)),
			"names symbol address point");
	}
	TEST_REQUIRE(!get_vftable_ptr(so, "outer::Nope"), "names junk class");
	TEST_REQUIRE(!get_vftable_ptr(so, ""), "names junk name");

	uintptr_t method = (uintptr_t)inner[0];
	uintptr_t slots[8];
	TEST_REQUIRE(vt_slots(method, so, slots, 8) >= 1, "names slots");
	dlclose(dl);
	TEST_REQUIRE(!dlopen(so, RTLD_NOW | RTLD_NOLOAD), "names still loaded");
	TEST_REQUIRE(vt_slots(method, so, slots, 8) == 0,
		"slots outlived their library");
	return 0;
}

static int test_names(void)
{
	char dir[] = "/tmp/gpwn-vft-names-XXXXXX";
	char src[512];
	char so[512];

	TEST_REQUIRE(mkdtemp(dir) != 0, "names mkdtemp");
	TEST_REQUIRE(build_so(dir, "visible", 0, src, sizeof(src),
		so, sizeof(so)), "names build visible");
	TEST_REQUIRE(check_lib(so, 0) == 0, "names visible");
	unlink(so);
	unlink(src);

	TEST_REQUIRE(build_so(dir, "hidden", 1, src, sizeof(src),
		so, sizeof(so)), "names build hidden");
	TEST_REQUIRE(check_lib(so, 1) == 0, "names hidden rtti");
	unlink(so);
	unlink(src);
	rmdir(dir);
	return 0;
}

TEST_MAIN("vftable_names",
	TEST_CASE(test_names))
