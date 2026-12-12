#include <stdio.h>
#include <gamepwnage/derive.h>

int main(void)
{
	gpwn_slot slots[] = {
		{ "x", 0, GPWN_SLOT_REQ },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_SET,
			.flags = GPWN_DRV_F_REQ,
			.out = "x",
			.rva = 7,
		},
	};
	gpwn_derive_ctx ctx = {0};
	int rc;

	ctx.base = 0x1000;
	rc = derive_run(&ctx, slots, 1, rules, 1, 0);
	if (rc || slots[0].addr != 0x1007)
		return 1;
	printf("consumer ok %lx\n", (unsigned long)slots[0].addr);
	return 0;
}
