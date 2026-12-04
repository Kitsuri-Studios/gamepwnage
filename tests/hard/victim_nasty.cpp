#include "victim_nasty.hpp"

#include <cmath>
#include <cstdint>

namespace gpwn_hard {
namespace {

__attribute__((noinline, optimize("O3"), hot))
int switchy(int x)
{
    volatile int v = x;
    switch (v & 15) {
    case 0: v += 11; break;
    case 1: v ^= 0x3c; break;
    case 2: v = (v << 1) ^ 7; break;
    case 3: v -= 9; break;
    case 4: v = ~v; break;
    case 5: v *= 3; break;
    case 6: v += v >> 2; break;
    case 7: v ^= v << 3; break;
    case 8: v = (int)((unsigned)v * 0x9e3779b9u); break;
    case 9: v += 100; break;
    case 10: v -= 100; break;
    case 11: v |= 0xaa; break;
    case 12: v &= ~0x55; break;
    case 13: v = (v >= 0) ? v : -v; break;
    case 14: v += (v & 1) ? 2 : 3; break;
    default: v += 1; break;
    }
    for (int i = 0; i < 5; i++)
        v = (v * 17) ^ (i + x);
    return v;
}

__attribute__((noinline, optimize("O3")))
int bitops(int x)
{
    uint32_t u = (uint32_t)x;
    u = (u >> 16) | (u << 16);
    u *= 0x27d4eb2du;
    u ^= u >> 15;
    u *= 0x85ebca6bu;
    u ^= u >> 13;
    volatile uint32_t sink = u;
    return (int)sink + 1;
}

__attribute__((noinline, optimize("O3")))
float floaty(float x)
{
    float a = x * 1.5f + 2.25f;
    float b = a * a - 3.0f;
    if (b < 0.0f)
        b = -b;
    volatile float s = b + 0.125f;
    return s;
}

__attribute__((noinline, optimize("O3")))
double doubly(double x)
{
    double a = x * 1.25 + 0.5;
    for (int i = 0; i < 4; i++)
        a = a * 1.01 + (double)i * 0.03;
    volatile double s = a;
    return s;
}

__attribute__((noinline, optimize("O3")))
int many_args_core(int a, int b, int c, int d, int e, int f, int g, int h)
{
    volatile int s = a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
    return s ^ (a & 0xff);
}

__attribute__((noinline, optimize("O3")))
int many_args_gate(int x)
{
    return many_args_core(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7);
}

} // namespace

fn_i2i get_switchy_ptr() { return &switchy; }
fn_i2i get_bitops_ptr() { return &bitops; }
fn_f2f get_floaty_ptr() { return &floaty; }
fn_d2d get_doubly_ptr() { return &doubly; }
fn_i2i get_many_args_gate_ptr() { return &many_args_gate; }

} // namespace gpwn_hard
