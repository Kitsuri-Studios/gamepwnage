#include "victim_cf.hpp"

#include <stdint.h>
#include <string.h>

#if defined(__clang__)
#define GPWN_NOINLINE __attribute__((noinline, used))
#define GPWN_OPTNONE
#elif defined(__GNUC__)
#define GPWN_NOINLINE __attribute__((noinline, noclone, used))
#define GPWN_OPTNONE  __attribute__((optimize("O0")))
#else
#define GPWN_NOINLINE
#define GPWN_OPTNONE
#endif

/* only the fill and strike exports are visible. hidden calls stay direct bl. */
#define GPWN_EXPORT __attribute__((visibility("default")))

/* named objects so the linker cannot drop the needles */
extern "C" {
const char banner_alpha[] = RAID_TOKEN_ALPHA;
const char banner_beta[]  = RAID_TOKEN_BETA;
const char banner_gamma[] = RAID_TOKEN_GAMMA;
const char maze_door[]    = RAID_MAZE_DOOR;
const char maze_lair[]    = RAID_MAZE_LAIR;
const char maze_fake[]    = RAID_MAZE_FAKE;
}

static volatile int raid_sink;

static GPWN_NOINLINE void touch_banner(const char *s)
{
	raid_sink ^= (unsigned char)s[0];
	raid_sink ^= (unsigned char)s[4];
}

/* no string here, so a u32 hit cannot be confused with a data xref */
extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_core(int x)
{
	volatile uint32_t m = RAID_CORE_IMM;
	return (int)((uint32_t)x ^ m);
}

/* alpha lives here so data_ref from mid has one owner */
extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_bridge(int x)
{
	touch_banner(banner_alpha);
	return raid_core(x + 1);
}

/* extra callees so a cluster shorter than three is a real miss */
extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_left(int x)
{
	return x * 3 + 7;
}

extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_right(int x)
{
	return x ^ 0x21;
}

/* both banners so str_with can require alpha and beta in one fn */
extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_gate(int x)
{
	touch_banner(banner_alpha);
	touch_banner(banner_beta);
	int a = raid_bridge(x);
	int b = raid_left(a);
	int c = raid_right(b);
	return a + b + c;
}

/* nothing calls this, so a caller search must not report it */
extern "C" GPWN_NOINLINE GPWN_OPTNONE int raid_decoy(int x)
{
	return x - 42;
}

class Boss {
public:
	virtual int tick(int x);
	virtual int idle(int x);
	int seed;
};

/* gamma only here, so the string xref is the virtual tick not a free function */
GPWN_NOINLINE GPWN_OPTNONE int Boss::tick(int x)
{
	touch_banner(banner_gamma);
	return raid_core(x + seed);
}

/* sibling slot with no string, so vt pick has a second distinct fn */
GPWN_NOINLINE GPWN_OPTNONE int Boss::idle(int x)
{
	return x + seed;
}

/* lookalike string is shared on purpose. a short needle must not be treated as unique. */
static GPWN_NOINLINE int maze_decoy_c(int x)
{
	volatile const char *s = maze_fake;
	raid_sink ^= (unsigned char)s[1];
	return x - 3;
}

static GPWN_NOINLINE int maze_decoy_b(int x)
{
	return maze_decoy_c(x) ^ 9;
}

static GPWN_NOINLINE int maze_decoy_a(int x)
{
	volatile const char *s = maze_fake;
	raid_sink ^= (unsigned char)s[2];
	return maze_decoy_b(x) + 1;
}

static GPWN_NOINLINE int boss_lair(int x)
{
	return (x ^ 0xB055) + raid_sink;
}

static GPWN_NOINLINE int maze_vault(int x)
{
	volatile const char *s = maze_lair;
	raid_sink ^= (unsigned char)s[0];
	return boss_lair(x);
}

static GPWN_NOINLINE int maze_stair(int x)
{
	return maze_vault(x + 2);
}

static GPWN_NOINLINE int maze_hall(int x)
{
	int live = maze_stair(x);
	return live + maze_decoy_b(live);
}

static GPWN_NOINLINE int maze_lobby(int x)
{
	volatile const char *s = maze_door;
	raid_sink ^= (unsigned char)s[0];
	int live = maze_hall(x);
	return live + maze_decoy_a(live);
}

static Boss g_boss;

extern "C" GPWN_EXPORT GPWN_NOINLINE int boss_strike(int x)
{
	g_boss.seed = 9;
	return g_boss.tick(x) + g_boss.idle(x);
}

extern "C" GPWN_EXPORT void raid_fill(raid_map *o)
{
	if (!o)
		return;
	memset(o, 0, sizeof(*o));
	o->entry = (void *)raid_gate;
	o->mid = (void *)raid_bridge;
	o->leaf = (void *)raid_core;
	o->ha = (void *)raid_left;
	o->hb = (void *)raid_right;
	o->dead = (void *)raid_decoy;
	o->nano = (void *)raid_stub;
	o->pat = (void *)raid_mark;
	o->u32fn = (void *)raid_imm;
	o->maze = (void *)maze_lobby;
	o->boss = (void *)boss_lair;
	o->base = (uintptr_t)o->entry & ~(uintptr_t)0xfffull;
	void **vt = *reinterpret_cast<void ***>(&g_boss);
	o->vft = vt;
	o->vtick = vt[0];
	o->vidle = vt[1];
}
