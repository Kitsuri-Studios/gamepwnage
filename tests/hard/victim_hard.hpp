#pragma once

#include <cstdint>
#include <cstddef>

namespace gpwn_hard {

struct FatArgs {
    int64_t a, b, c, d, e, f, g, h;
};

using fn_i2i = int (*)(int);
using fn_fat = int64_t (*)(const FatArgs *);

fn_i2i get_anon_mix_ptr();
fn_i2i get_hidden_twist_ptr();
fn_fat get_stack_heavy_ptr();
fn_i2i get_opt_monster_ptr();

fn_i2i get_mmap_stub_ptr();
void free_mmap_stub();

struct IEval {
    virtual ~IEval() = default;
    virtual int eval(int x) = 0;
};

class Boss : public IEval {
public:
    explicit Boss(int seed);
    ~Boss() override;
    int eval(int x) override;
    int seed() const { return seed_; }

private:
    int seed_;
};

void **boss_vft(Boss *b);
int call_eval(IEval *p, int x);

} // namespace gpwn_hard
