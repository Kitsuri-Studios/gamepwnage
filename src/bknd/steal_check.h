/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "arch/decode.h"

/* Whether a hook shell of len bytes fits into the function at site: code behind
 * it must not branch into it and no other function may start inside it. */
bool steal_fits(uintptr_t site, size_t len, gpwn_isa isa);
