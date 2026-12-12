#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* one copy each, so a unique string xref cannot land on a duplicate */
#define RAID_TOKEN_ALPHA "banner_alpha_u9k2"
#define RAID_TOKEN_BETA  "banner_beta_u9k2"
#define RAID_TOKEN_GAMMA "banner_gamma_u9k2"
#define RAID_MAZE_DOOR   "raid_maze_door_7f2c"
#define RAID_MAZE_LAIR   "raid_maze_lair_7f2c"
#define RAID_MAZE_FAKE   "raid_maze_fake_7f2c"

/* odd constant so find_u32 is not hitting a common stack imm */
#define RAID_CORE_IMM 0x9E3779B9u

/* bytes live in .text so a code scan can hit them, not only rodata */
#define RAID_MARK_LEN  16u
/* sig starts at the slack prefix so the scan anchor matches every arch stub */
#define RAID_MARK_SIG \
	"50 58 47 50 57 4E 43 46 50 41 DE AD C0 DE 42 59 54 45"

typedef struct raid_map {
	void *entry;
	void *mid;
	void *leaf;
	void *ha;
	void *hb;
	void *dead;
	void *nano;
	void *pat;
	void *u32fn;
	void *maze;
	void *boss;
	void *vtick;
	void *vidle;
	void **vft;
	uintptr_t base;
} raid_map;

int raid_core(int x);
int raid_bridge(int x);
int raid_left(int x);
int raid_right(int x);
int raid_gate(int x);
int raid_decoy(int x);
int raid_stub(int x);
void raid_mark(void);
void raid_imm(void);

void raid_fill(raid_map *o);
int boss_strike(int x);

#ifdef __cplusplus
}
#endif
