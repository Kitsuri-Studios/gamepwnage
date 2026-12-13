/*
 hard hook smoke: addr-only, hidden/anon, vft, mmap stub, fat args
*/
#include <cstdio>
#include <cstdint>
#include <cstring>

#include "inlinehook.h"
#include "vftable.h"
#include "tester/assert.h"
#include "victim_hard.hpp"
#include "victim_nasty.hpp"

using namespace gpwn_hard;

static int g_hits;
static int (*g_orig_i2i)(int);
static int64_t (*g_orig_fat)(const FatArgs *);
static int (*g_orig_virt)(IEval *, int);

static int fail(const char *msg)
{
	return test_fail(msg);
}

static int hook_i2i_add10(int x)
{
    g_hits++;
    return g_orig_i2i(x) + 10;
}

static int64_t hook_fat_bump(const FatArgs *f)
{
    g_hits++;
    return g_orig_fat(f) + 100;
}

static int hook_virt_bump(IEval *self, int x)
{
    g_hits++;
    return g_orig_virt(self, x) + 50;
}

static int test_addr_only(const char *name, fn_i2i target)
{
    if (!target)
        return fail("null target");

    g_hits = 0;
    g_orig_i2i = nullptr;
    int base = target(3);

    hook_handle *h = hook_addr(reinterpret_cast<void *>(target),
        reinterpret_cast<void *>(hook_i2i_add10),
        reinterpret_cast<void **>(&g_orig_i2i), 0);
    if (!h)
        return fail(name);

    int v = target(3);
    if (v != base + 10) {
        std::fprintf(stderr, "FAIL: hooked value name=%s base=%d v=%d expect=%d hits=%d\n",
            name, base, v, base + 10, g_hits);
        return 1;
    }
    if (g_hits < 1)
        return fail("hook not entered");
    if (!g_orig_i2i)
        return fail("no tramp");

    if (!rm_hook(h))
        return fail("rm_hook");
    if (target(3) != base)
        return fail("restored");

    std::printf("OK  addr-only %s\n", name); std::fflush(stdout);
    return 0;
}

static int test_stack_heavy()
{
    fn_fat target = get_stack_heavy_ptr();
    FatArgs f{1, 2, 3, 4, 5, 6, 7, 8};
    g_hits = 0;
    g_orig_fat = nullptr;
    int64_t base = target(&f);

    hook_handle *h = hook_addr(reinterpret_cast<void *>(target),
        reinterpret_cast<void *>(hook_fat_bump),
        reinterpret_cast<void **>(&g_orig_fat), 0);
    if (!h)
        return fail("hook stack_heavy");

    if (target(&f) != base + 100)
        return fail("hooked fat");
    if (g_hits < 1)
        return fail("fat hook miss");
    if (!rm_hook(h))
        return fail("rm fat");
    if (target(&f) != base)
        return fail("restore fat");

    std::printf("OK  addr-only stack_heavy\n");
    return 0;
}

static int looks_like_code_ptr(void *p)
{
    uintptr_t a = (uintptr_t)p;
    return a >= 0x1000u;
}

static int find_eval_vft_idx(Boss *b, void **vt)
{
    int base = call_eval(b, 4);
    for (int i = 0; i < 8; i++) {
        if (!looks_like_code_ptr(vt[i]))
            continue;
        g_hits = 0;
        void *saved = vt[i];
        g_orig_virt = reinterpret_cast<int (*)(IEval *, int)>(
            hook_vft(vt, (size_t)i, reinterpret_cast<void *>(hook_virt_bump)));
        if (!g_orig_virt)
            continue;
        int v = call_eval(b, 4);
        hook_vft(vt, (size_t)i, saved);
        if (g_hits >= 1 && v == base + 50)
            return i;
        g_orig_virt = nullptr;
    }
    return -1;
}

static int test_vft()
{
    Boss b(9);
    void **vt = boss_vft(&b);
    if (!vt)
        return fail("no vft");

    int eval_idx = find_eval_vft_idx(&b, vt);
    if (eval_idx < 0)
        return fail("no eval vft slot");

    int base = call_eval(&b, 4);
    g_hits = 0;
    g_orig_virt = reinterpret_cast<int (*)(IEval *, int)>(
        hook_vft(vt, (size_t)eval_idx, reinterpret_cast<void *>(hook_virt_bump)));
    if (!g_orig_virt)
        return fail("hook_vft");

    int v = call_eval(&b, 4);
    if (v != base + 50)
        return fail("vft hooked value");
    if (g_hits < 1)
        return fail("vft not entered");

    if (!hook_vft(vt, (size_t)eval_idx, reinterpret_cast<void *>(g_orig_virt)))
        return fail("vft restore");
    if (call_eval(&b, 4) != base)
        return fail("vft not restored");

    std::printf("OK  vft Boss::eval (idx=%d)\n", eval_idx);
    return 0;
}

static int test_virt_addr_hook()
{
    Boss b(2);
    void **vt = boss_vft(&b);
    if (!vt)
        return fail("no vft");

    int eval_idx = find_eval_vft_idx(&b, vt);
    if (eval_idx < 0)
        return fail("no virt body addr");

    void *code = vt[eval_idx];
    int base = call_eval(&b, 5);
    g_hits = 0;
    g_orig_virt = nullptr;
    hook_handle *h = hook_addr(code,
        reinterpret_cast<void *>(hook_virt_bump),
        reinterpret_cast<void **>(&g_orig_virt), 0);
    if (!h)
        return fail("hook_addr virt body");

    int v = call_eval(&b, 5);
    if (v != base + 50)
        return fail("virt body hooked");
    if (g_hits < 1)
        return fail("virt body miss");
    if (!rm_hook(h))
        return fail("rm virt body");
    if (call_eval(&b, 5) != base)
        return fail("virt body restore");

    std::printf("OK  addr-only virt body\n");
    return 0;
}

static int test_mmap_stub()
{
    fn_i2i stub = get_mmap_stub_ptr();
    if (!stub) {
        std::printf("SKIP mmap stub (arch/mmap)\n");
        return 0;
    }
    int rc = test_addr_only("mmap-stub", stub);
    free_mmap_stub();
    return rc;
}


static float (*g_orig_f)(float);
static double (*g_orig_d)(double);

static float hook_float_bump(float x)
{
    g_hits++;
    return g_orig_f(x) + 1.0f;
}

static double hook_double_bump(double x)
{
    g_hits++;
    return g_orig_d(x) + 1.0;
}

static int nearly_eq_f(float a, float b)
{
    float d = a - b;
    if (d < 0) d = -d;
    return d < 0.001f;
}

static int nearly_eq_d(double a, double b)
{
    double d = a - b;
    if (d < 0) d = -d;
    return d < 0.0001;
}

static int test_floaty()
{
    fn_f2f target = get_floaty_ptr();
    g_hits = 0;
    g_orig_f = nullptr;
    float base = target(2.0f);
    hook_handle *h = hook_addr(reinterpret_cast<void *>(target),
        reinterpret_cast<void *>(hook_float_bump),
        reinterpret_cast<void **>(&g_orig_f), 0);
    if (!h)
        return fail("hook floaty");
    float v = target(2.0f);
    if (!nearly_eq_f(v, base + 1.0f))
        return fail("hooked floaty");
    if (g_hits < 1)
        return fail("floaty miss");
    if (!rm_hook(h))
        return fail("rm floaty");
    if (!nearly_eq_f(target(2.0f), base))
        return fail("restore floaty");
    std::printf("OK  addr-only floaty\n");
    return 0;
}

static int test_doubly()
{
    fn_d2d target = get_doubly_ptr();
    g_hits = 0;
    g_orig_d = nullptr;
    double base = target(2.0);
    hook_handle *h = hook_addr(reinterpret_cast<void *>(target),
        reinterpret_cast<void *>(hook_double_bump),
        reinterpret_cast<void **>(&g_orig_d), 0);
    if (!h)
        return fail("hook doubly");
    double v = target(2.0);
    if (!nearly_eq_d(v, base + 1.0))
        return fail("hooked doubly");
    if (g_hits < 1)
        return fail("doubly miss");
    if (!rm_hook(h))
        return fail("rm doubly");
    if (!nearly_eq_d(target(2.0), base))
        return fail("restore doubly");
    std::printf("OK  addr-only doubly\n");
    return 0;
}


int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    int rc = 0;
    std::printf("gamepwnage hard tests arch="
#if defined(__aarch64__)
        "aarch64"
#elif defined(__arm__)
        "arm"
#elif defined(__x86_64__) || defined(__amd64__)
        "x86_64"
#else
        "other"
#endif
        "\n");

    rc |= test_addr_only("anon_mix", get_anon_mix_ptr());
    rc |= test_addr_only("hidden_twist", get_hidden_twist_ptr());
    rc |= test_addr_only("opt_monster", get_opt_monster_ptr());
    rc |= test_addr_only("switchy", get_switchy_ptr());
    rc |= test_addr_only("bitops", get_bitops_ptr());
    rc |= test_addr_only("many_args_gate", get_many_args_gate_ptr());
    rc |= test_floaty();
    rc |= test_doubly();
    rc |= test_stack_heavy();
    rc |= test_vft();
    rc |= test_virt_addr_hook();
    rc |= test_mmap_stub();
#if defined(__aarch64__)
    rc |= test_addr_only("a64_cbz", get_a64_cbz_ptr());
    rc |= test_addr_only("a64_adrp", get_a64_adrp_ptr());
    rc |= test_addr_only("a64_simd_lit", get_a64_simd_lit_ptr());
    rc |= test_addr_only("a64_ldrsw", get_a64_ldrsw_ptr());
#endif
#if defined(__arm__)
    rc |= test_addr_only("thumb_cbz", get_thumb_cbz_ptr());
    rc |= test_addr_only("thumb_adrw", get_thumb_adrw_ptr());
    rc |= test_addr_only("thumb_ldrw", get_thumb_ldrw_ptr());
#endif

    if (rc)
        std::fprintf(stderr, "SOME HARD TESTS FAILED\n");
    else
        std::printf("ALL HARD OK\n");
    return rc;
}
