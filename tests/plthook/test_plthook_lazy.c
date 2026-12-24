#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "plthook.h"
#include "tester/suite.h"

static int g_hits;
static int g_hits_b;
static int (*g_orig)(int);
static int (*g_orig_b)(int);

static int fake_target(int x)
{
	g_hits++;
	return g_orig(x) + 7;
}

static int fake_target_b(int x)
{
	g_hits_b++;
	return g_orig_b(x) + 11;
}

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


static void cleanup_dir(const char *dir)
{
	static const char *names[] = {
		"target.c", "lazy.c", "glob.c", "versions.c", "caller.c",
		"versions.map", "libversions.so", "libcaller.so",
		"libtarget.so", "liblazy.so", "libglob.so"
	};
	char path[512];
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		if (snprintf(path, sizeof(path), "%s/%s", dir, names[i])
			< (int)sizeof(path))
			unlink(path);
	}
	rmdir(dir);
}

static int run_compiler(const char *dir, const char *tag,
	const char *extra)
{
	const char *cc = getenv("CC");
	if (!cc || !*cc)
		cc = "cc";

	char src[512];
	char so[512];
	if (snprintf(src, sizeof(src), "%s/%s.c", dir, tag) >= (int)sizeof(src)
		|| snprintf(so, sizeof(so), "%s/lib%s.so", dir, tag)
		>= (int)sizeof(so))
		return 0;

	char cmd[2048];
	if (snprintf(cmd, sizeof(cmd),
		"%s -shared -fPIC -O0 %s -Wl,-z,lazy -o '%s' '%s' "
		"-L'%s' -l:libtarget.so -Wl,-rpath,'%s'",
		cc, extra, so, src, dir, dir) >= (int)sizeof(cmd))
		return 0;
	int rc = system(cmd);
	if (rc == -1 || !WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
		return 0;
	return 1;
}

static int build_sources(const char *dir, char *lazy_so, size_t lazy_cap,
	char *glob_so, size_t glob_cap)
{
	static const char *target =
		"int lazy_target(int x) { return x + 1; }\n";
	static const char *lazy_body =
		"extern int lazy_target(int);\n"
		"int lazy_call(int x) { return lazy_target(x) + 1000; }\n";
	static const char *glob_body =
		"extern int lazy_target(int);\n"
		"int (*lazy_addr)(int) = lazy_target;\n"
		"int glob_call(int x) { return lazy_target(x) + 2000; }\n";

	char path[512];
	if (snprintf(path, sizeof(path), "%s/target.c", dir) >= (int)sizeof(path)
		|| !write_text(path, target))
		return 0;
	if (snprintf(path, sizeof(path), "%s/lazy.c", dir) >= (int)sizeof(path)
		|| !write_text(path, lazy_body))
		return 0;
	if (snprintf(path, sizeof(path), "%s/glob.c", dir) >= (int)sizeof(path)
		|| !write_text(path, glob_body))
		return 0;

	if (!run_compiler(dir, "target", ""))
		return 0;
	if (snprintf(lazy_so, lazy_cap, "%s/liblazy.so", dir) >= (int)lazy_cap
		|| snprintf(glob_so, glob_cap, "%s/libglob.so", dir) >= (int)glob_cap)
		return 0;
	// only the caller libs differ; -fno-plt moves the call into GLOB_DAT
	return run_compiler(dir, "lazy", "")
		&& run_compiler(dir, "glob", "-fno-plt");
}

static int test_lazy_slot(void)
{
	char dir[] = "/tmp/gpwn-plt-lazy-XXXXXX";
	char lazy_so[512];
	char glob_so[512];
	plthook_handle *h;
	void *orig = 0;
	void *dl;
	int (*call)(int);
	int (*target)(int);

	TEST_REQUIRE(mkdtemp(dir) != 0, "lazy mkdtemp");
	TEST_REQUIRE(build_sources(dir, lazy_so, sizeof(lazy_so),
		glob_so, sizeof(glob_so)), "lazy build so");
	dl = dlopen(lazy_so, RTLD_LAZY | RTLD_LOCAL);
	TEST_REQUIRE(dl != 0, "lazy dlopen");
	call = (int (*)(int))dlsym(dl, "lazy_call");
	target = (int (*)(int))dlsym(dl, "lazy_target");
	TEST_REQUIRE(call && target, "lazy dlsym");

	// never call through the PLT before hooking: the JUMP_SLOT is still lazy
	g_hits = 0;
	g_orig = 0;
	h = hook_plt(lazy_so, "lazy_target", (void *)fake_target, &orig);
	TEST_REQUIRE(h != 0, "lazy hook");
	TEST_REQUIRE(orig != 0, "lazy no original");
	TEST_REQUIRE(orig == (void *)target, "lazy original unresolved");
	g_orig = (int (*)(int))orig;

	TEST_REQUIRE(call(5) == 1013 && g_hits == 1, "lazy first call");
	TEST_REQUIRE(call(6) == 1014 && g_hits == 2, "lazy second call");
	TEST_REQUIRE(rm_hook_plt_ex(h), "lazy restore");
	TEST_REQUIRE(call(5) == 1006 && g_hits == 2, "lazy after restore");
	dlclose(dl);
	cleanup_dir(dir);
	return 0;
}

static int test_glob_dat(void)
{
	char dir[] = "/tmp/gpwn-plt-lazy-XXXXXX";
	char lazy_so[512];
	char glob_so[512];
	plthook_handle *h;
	void *orig = 0;
	void *dl;
	int (*call)(int);
	int (*target)(int);

	TEST_REQUIRE(mkdtemp(dir) != 0, "glob mkdtemp");
	TEST_REQUIRE(build_sources(dir, lazy_so, sizeof(lazy_so),
		glob_so, sizeof(glob_so)), "glob build so");
	dl = dlopen(glob_so, RTLD_NOW | RTLD_LOCAL);
	TEST_REQUIRE(dl != 0, "glob dlopen");
	call = (int (*)(int))dlsym(dl, "glob_call");
	target = (int (*)(int))dlsym(dl, "lazy_target");
	TEST_REQUIRE(call && target, "glob dlsym");

	g_hits = 0;
	g_orig = 0;
	h = hook_plt(glob_so, "lazy_target", (void *)fake_target, &orig);
	TEST_REQUIRE(h != 0, "glob hook");
	TEST_REQUIRE(h->addr != 0, "glob slot");
	TEST_REQUIRE(orig == (void *)target, "glob original");
	g_orig = (int (*)(int))orig;
	TEST_REQUIRE(call(5) == 2006 + 7 && g_hits == 1, "glob call");
	TEST_REQUIRE(call(6) == 2007 + 7 && g_hits == 2, "glob call 2");
	TEST_REQUIRE(rm_hook_plt_ex(h), "glob restore");
	TEST_REQUIRE(call(5) == 2006 && g_hits == 2, "glob restored");
	dlclose(dl);
	cleanup_dir(dir);
	return 0;
}


static int test_stacked(void)
{
	char dir[] = "/tmp/gpwn-plt-lazy-XXXXXX";
	char lazy_so[512];
	char glob_so[512];
	plthook_handle *h1;
	plthook_handle *h2;
	void *o1 = 0;
	void *o2 = 0;
	void *dl;
	int (*call)(int);
	int (*target)(int);

	TEST_REQUIRE(mkdtemp(dir) != 0, "stack mkdtemp");
	TEST_REQUIRE(build_sources(dir, lazy_so, sizeof(lazy_so),
		glob_so, sizeof(glob_so)), "stack build so");
	dl = dlopen(lazy_so, RTLD_LAZY | RTLD_LOCAL);
	TEST_REQUIRE(dl != 0, "stack dlopen");
	call = (int (*)(int))dlsym(dl, "lazy_call");
	target = (int (*)(int))dlsym(dl, "lazy_target");
	TEST_REQUIRE(call && target, "stack dlsym");

	g_hits = g_hits_b = 0;
	h1 = hook_plt(lazy_so, "lazy_target", (void *)fake_target, &o1);
	TEST_REQUIRE(h1 && o1 == (void *)target, "stack first");
	h2 = hook_plt(lazy_so, "lazy_target", (void *)fake_target_b, &o2);
	TEST_REQUIRE(h2 && o2 == (void *)fake_target, "stack second original");
	g_orig = (int (*)(int))o1;
	g_orig_b = (int (*)(int))o2;
	TEST_REQUIRE(call(5) == 1024 && g_hits == 1 && g_hits_b == 1,
		"stack call");
	TEST_REQUIRE(!rm_hook_plt_ex(h1), "stack clobber guard");
	TEST_REQUIRE(rm_hook_plt_ex(h2), "stack remove top");
	TEST_REQUIRE(rm_hook_plt_ex(h1), "stack remove bottom");
	TEST_REQUIRE(call(5) == 1006 && g_hits == 1 && g_hits_b == 1,
		"stack restored");
	dlclose(dl);
	cleanup_dir(dir);
	return 0;
}

static int write_file_in(const char *dir, const char *name, const char *text)
{
	char path[512];

	return snprintf(path, sizeof(path), "%s/%s", dir, name) < (int)sizeof(path)
		&& write_text(path, text);
}

/* one symbol name in three versions gives the caller three slots */
static int build_versioned(const char *dir)
{
	static const char *versions =
		"int ver_a(int x) { return x + 1; }\n"
		"int ver_b(int x) { return x + 2; }\n"
		"int ver_c(int x) { return x + 3; }\n"
		"__asm__(\".symver ver_a,ver_fn@V1\");\n"
		"__asm__(\".symver ver_b,ver_fn@V2\");\n"
		"__asm__(\".symver ver_c,ver_fn@@V3\");\n";
	static const char *map =
		"V1 { global: ver_fn; };\nV2 { global: ver_fn; } V1;\n"
		"V3 { global: ver_fn; } V2;\n";
	static const char *caller =
		"extern int use_a(int), use_b(int), use_c(int);\n"
		"__asm__(\".symver use_a,ver_fn@V1\");\n"
		"__asm__(\".symver use_b,ver_fn@V2\");\n"
		"__asm__(\".symver use_c,ver_fn@V3\");\n"
		"int call_versions(int x)\n"
		"{ return use_a(x) * 10000 + use_b(x) * 100 + use_c(x); }\n";
	char flags[600];

	if (!write_file_in(dir, "versions.c", versions)
		|| !write_file_in(dir, "versions.map", map)
		|| !write_file_in(dir, "caller.c", caller)
		|| !write_file_in(dir, "target.c", "int unused;\n"))
		return 0;
	snprintf(flags, sizeof(flags), "-Wl,--version-script='%s/versions.map'", dir);
	return run_compiler(dir, "target", "")
		&& run_compiler(dir, "versions", flags)
		&& run_compiler(dir, "caller", "-Wl,--no-as-needed -l:libversions.so");
}

static int fake_versioned(int x)
{
	(void)x;
	return 50;
}

static int test_unhook_restores_every_slot(void)
{
	char dir[] = "/tmp/gpwn-plt-ver-XXXXXX";
	char so[512];
	plthook_handle *h;
	void *orig = 0;
	void *dl;
	int (*call)(int);

	TEST_REQUIRE(mkdtemp(dir) != 0, "versions mkdtemp");
	TEST_REQUIRE(build_versioned(dir), "versions build");
	snprintf(so, sizeof(so), "%s/libcaller.so", dir);
	dl = dlopen(so, RTLD_NOW | RTLD_LOCAL);
	TEST_REQUIRE(dl != 0, "versions dlopen");
	call = (int (*)(int))dlsym(dl, "call_versions");
	TEST_REQUIRE(call && call(0) == 10203, "versions baseline");
	h = hook_plt(so, "ver_fn", (void *)fake_versioned, &orig);
	TEST_REQUIRE(h && orig, "versions hook");
	TEST_REQUIRE(call(0) == 505050, "versions hooked");
	TEST_REQUIRE(rm_hook_plt_ex(h), "versions unhook");
	TEST_REQUIRE(call(0) == 10203, "a slot was left hooked");
	dlclose(dl);
	cleanup_dir(dir);
	return 0;
}

static int test_guards(void)
{
	TEST_REQUIRE(!hook_plt("nope-lib-xyz", "nope-sym-xyz",
		(void *)fake_target, 0), "glob junk lib");
	TEST_REQUIRE(!rm_hook_plt_ex(0), "glob null restore");
	return 0;
}

TEST_MAIN("plthook_lazy",
	TEST_CASE(test_guards),
	TEST_CASE(test_lazy_slot),
	TEST_CASE(test_glob_dat),
	TEST_CASE(test_stacked),
	TEST_CASE(test_unhook_restores_every_slot))
