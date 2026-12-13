#include "victim_hard.hpp"

#include <cstdint>
#include <cstring>
#include <new>
#include <sys/mman.h>
#include <unistd.h>

namespace gpwn_hard {
namespace {

__attribute__((noinline, optimize("O3")))
int anon_mix(int x)
{
    volatile int acc = x;
    for (int i = 0; i < 8; i++) {
        acc = (acc * 131u + 17u) ^ (acc >> 3);
        acc += (i * i) ^ x;
    }
    switch (acc & 7) {
    case 0: acc += 3; break;
    case 1: acc -= 5; break;
    case 2: acc ^= 0x55; break;
    case 3: acc = ~acc; break;
    default: acc += acc >> 1; break;
    }
    return acc + 1;
}

__attribute__((visibility("hidden"), noinline, optimize("O3")))
int hidden_twist(int x)
{
    uint32_t u = (uint32_t)x * 2654435761u;
    u ^= u >> 16;
    u *= 0x85ebca6bu;
    u ^= u >> 13;
    return (int)(u + 7u);
}

__attribute__((noinline, optimize("O3")))
int64_t stack_heavy(const FatArgs *f)
{
    int64_t s = 0;
    s += f->a * 1;
    s += f->b * 2;
    s += f->c * 3;
    s += f->d * 4;
    s += f->e * 5;
    s += f->f * 6;
    s += f->g * 7;
    s += f->h * 8;
    volatile int64_t sink = s;
    return sink ^ (f->a & 0xff);
}

__attribute__((noinline, optimize("O3")))
int opt_monster(int x)
{
    static const int tab[16] = {
        3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3
    };
    int v = x;
    for (int n = 0; n < 16; n++) {
        v = (v + tab[n & 15]) * 3;
        if (v & 1)
            v ^= tab[(v >> 2) & 15];
        else
            v += tab[(v >> 3) & 15];
    }
    volatile int k = 0x1234567;
    return v + k;
}

#if defined(__aarch64__)
static const uint32_t k_stub[] = { 0x11001c00u, 0xd65f03c0u };
#elif defined(__x86_64__) || defined(__amd64__)
static const uint8_t k_stub[] = { 0x8d, 0x47, 0x07, 0xc3 };
#elif defined(__i386__) || defined(__i686__)
static const uint8_t k_stub[] = { 0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x07, 0xc3 };
#elif defined(__arm__)
/* thumb: adds r0,#7 ; bx lr */
/* thumb adds r0,#7; bx lr; nops pad to 8+ */
static const uint8_t k_stub[] = { 0x07, 0x30, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf };
#else
static const uint8_t k_stub[] = { 0 };
#endif

void *g_stub_page = nullptr;
size_t g_stub_page_sz = 0;

} // namespace

fn_i2i get_anon_mix_ptr() { return &anon_mix; }
fn_i2i get_hidden_twist_ptr() { return &hidden_twist; }
fn_fat get_stack_heavy_ptr() { return &stack_heavy; }
fn_i2i get_opt_monster_ptr() { return &opt_monster; }

fn_i2i get_mmap_stub_ptr()
{
#if defined(__aarch64__) || defined(__x86_64__) || defined(__amd64__) \
    || defined(__i386__) || defined(__i686__) || defined(__arm__)
    if (g_stub_page)
        return reinterpret_cast<fn_i2i>(g_stub_page);

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0)
        ps = 4096;
    g_stub_page_sz = (size_t)ps;
    void *p = mmap(nullptr, g_stub_page_sz,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        g_stub_page = nullptr;
        return nullptr;
    }
    std::memcpy(p, k_stub, sizeof(k_stub));
    __builtin___clear_cache((char *)p, (char *)p + sizeof(k_stub));
    g_stub_page = p;
#if defined(__arm__)
    return reinterpret_cast<fn_i2i>(reinterpret_cast<uintptr_t>(p) | 1u);
#else
    return reinterpret_cast<fn_i2i>(p);
#endif
#else
    return nullptr;
#endif
}

void free_mmap_stub()
{
    if (g_stub_page) {
        munmap(g_stub_page, g_stub_page_sz);
        g_stub_page = nullptr;
        g_stub_page_sz = 0;
    }
}

Boss::Boss(int seed) : seed_(seed) {}
Boss::~Boss() = default;

__attribute__((noinline, optimize("O3")))
int Boss::eval(int x)
{
    int v = x ^ seed_;
    for (int i = 0; i < 4; i++)
        v = (v * 33) + seed_ + i;
    return v;
}

void **boss_vft(Boss *b)
{
    return *reinterpret_cast<void ***>(b);
}

__attribute__((noinline))
int call_eval(IEval *p, int x)
{
    IEval *q = p;
    asm volatile("" : "+r"(q));
    return q->eval(x);
}

} // namespace gpwn_hard
