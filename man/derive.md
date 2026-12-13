# gpwn_derive(3)

**Name:** `gpwn_derive`, `derive_run`, `slot_find`, `slot_get` - recover addresses from named slots and ordered rules

## Synopsis

```c
#include <gamepwnage/derive.h>

int derive_run(const gpwn_derive_ctx *ctx,
               gpwn_slot *slots, size_t nslots,
               const gpwn_derive_rule *rules, size_t nrules,
               gpwn_derive_report *rep);

gpwn_slot *slot_find(gpwn_slot *slots, size_t n, const char *name);

uintptr_t slot_get(const gpwn_slot *slots, size_t n, const char *name);
```

## Description

`derive` fills named address slots by running a short chain of rules against a loaded module or a hand-seeded site. Games and shared objects rarely export the symbols a hook needs, and rebuilds move those sites between compiler and optimization choices. The point of derive is to express recovery as a small, ordered script so one rule set can survive those layout shifts without baking absolute addresses into the caller.

A run walks `rules` in order. Each rule may read slots, write slots, or both. After the last rule, `derive_run()` fails if any slot marked `GPWN_SLOT_REQ` is still empty. That final check exists so a soft miss mid-chain cannot silently leave a required output unset.

### Context (`gpwn_derive_ctx`)

| Field | Intent |
| --- | --- |
| `lib` | Module path or name used for string and xref lookups. Pass the full path when several maps can share a basename, so the scan pins one object. |
| `isa` | Instruction set used for decode and walk helpers. `GPWN_ISA_HOST` selects the running process ISA. Offline blobs should set the ISA that matches the bytes, not the host. |
| `base` | Optional load base for `GPWN_DRV_SET`. When zero and `lib` is set, the library load address is resolved from maps. |
| `fn_span` | Default forward scan budget for rules that walk code. Prefer values that match the real function body. Optimized code often lacks a following prologue, so sizing only to the next prologue can overshoot into unrelated bytes. Helpers that cap on return or terminator behave better there. |
| `max_back` | Default backward look for prologue or ADR recovery when a rule does not set its own `max_back`. |

### Slots

A `gpwn_slot` holds a name, an address, and flags. Names are the only wiring between rules. Hand-filled slots seed the chain. Derived slots carry the results.

Slot flags describe ownership and outcome. They are not rule controls.

| Flag | Why it exists |
| --- | --- |
| `GPWN_SLOT_HAND` | The address was supplied by the caller. Use this when a site is already known and later rules should walk from it rather than rediscover it. |
| `GPWN_SLOT_DERIVED` | The address was written by a successful rule. Useful for debugging which values came from the chain. |
| `GPWN_SLOT_HIT` | The slot currently holds a usable address. |
| `GPWN_SLOT_MISS` | A required slot stayed empty after the run, or a required rule failed to fill it. |
| `GPWN_SLOT_MULTI` | More than one candidate matched where uniqueness was required. The ambiguity is treated as failure so a rebuild that duplicates a needle cannot pick an arbitrary hit. |
| `GPWN_SLOT_REQ` | The slot must be non-zero when `derive_run()` returns success. Mark outputs that the caller will use immediately. Leave optional probes unmarked so a soft miss does not abort the whole chain. |

### Rule flags

Rule flags change how a single op treats misses and matches. They apply to the rule that carries them, not to every later rule.

| Flag | Why it exists |
| --- | --- |
| `GPWN_DRV_F_REQ` | A miss fails the run. Without this flag, an empty input or empty result is skipped and the chain continues. Required rules are for anchors the rest of the script depends on. Optional rules are for probes that may vanish under inlining or a different ABI. |
| `GPWN_DRV_F_UNIQUE` | More than one match is an error. Use this when the needle is meant to identify one site. Without it, rules that accept an index take `nth` among the matches instead of rejecting multiples. |
| `GPWN_DRV_F_FN` | After finding a code site, walk backward to a function prologue and store that entry instead of the site itself. String xrefs often land mid-function. Hooks and call walks usually want the entry. Do not set this when the mid-function site is the value you need, or when optimized rooms have no prologue and a backward walk would land on an earlier function. |
| `GPWN_DRV_F_PROL` | Require a recognized prologue when matching a callee by shape. Use this to reject thunks and naked stubs that would otherwise pass a byte or size filter. |
| `GPWN_DRV_F_ENTRY` | Require a pattern match at the function entry rather than at an arbitrary offset inside the body. Useful when the same bytes can appear later as noise. |

### Operations

Each op names the recovery step. Fields that an op does not use should stay zero or null.

| Op | Intent |
| --- | --- |
| `GPWN_DRV_SET` | Write `base + rva` into `out`. Prefer an RVA when the module may reload at a new base so the same rule set keeps working across process starts. |
| `GPWN_DRV_COPY` | Copy `in` into `out`. Later rules often need the same address under another name without recomputing it. |
| `GPWN_DRV_STR_XREF` | Find `str` in `lib`, then take the `nth` xref of the selected kinds. With `GPWN_DRV_F_FN`, store the owning function entry. A string can have several xrefs. `nth` and uniqueness control which one is trusted. |
| `GPWN_DRV_FN_START` | From a site in `in`, walk backward within `max_back` to a prologue and store it in `out`. A call site or string load is not the function. |
| `GPWN_DRV_BL_NTH` | Take the `nth` direct call from the function at `in`. When symbols are gone, call order is often the stable identity across rebuilds if the source call sequence is preserved. |
| `GPWN_DRV_NEXT_FN` | Find the next prologue after `in`. Neighboring functions are found by shape, not by a fixed size, because padding and inlining change the gap. |
| `GPWN_DRV_NEXT_TERM` | Find the first return or unconditional exit after `in` that is not also a branch target inside the same function. A mid-function return that something jumps over is not the end of the body. |
| `GPWN_DRV_NANO` | Treat `in` as a short stub and store its single jump or call target. Compilers emit tiny thunks. The real leaf is often the target, not the stub address. |
| `GPWN_DRV_FIND_U32` | Scan forward from `in` for a 32-bit value matching `u32` under `mask`. Immediate encodings vary. A mask lets the stable bits identify the site. Prefer this when you only know raw bits or when the constant may sit in memory rather than in a GPR load. |
| `GPWN_DRV_FIND_IMM` | Scan forward from `in` for an instruction that materializes `imm` into a GPR. `rd` selects the destination (`-1` means any). Use this when the constant is what you care about and the encoding can change across ISAs or compilers (movz versus movn versus literal pool). Partial half-updates such as movk are skipped until a full value is visible. |
| `GPWN_DRV_FIND_BYTES` | Scan for an exact byte pattern in the function body when instruction encoding is not stable enough for a decode-based search. |
| `GPWN_DRV_FIND_MASK` | Like `FIND_BYTES` with `bmask` wildcards for bytes that change between builds. |
| `GPWN_DRV_BYTE_PAT` | Parse a signature string in `str` and scan the module with the memscan helpers. Use this when the caller has an IDA-style pattern rather than a raw buffer. |
| `GPWN_DRV_CALL_CLUSTER` | Collect unique callees from `in`. Duplicate calls to the same target count once so a cluster size stays meaningful when the compiler repeats a call. `outs` and `nouts` fill several slots, or `nth` picks one. |
| `GPWN_DRV_DATA_REF` | Take the `nth` PC-relative data reference from `in`. This recovers loads of rodata, not calls. Architectures that address data through a base register rather than PC-relative loads may not see those sites here. |
| `GPWN_DRV_ADR_BACK_N` | Walk backward from `in` for ADR-style PC-relative materializations and collect targets. On AArch64 and similar ISAs, the literal or ADR often sits before the use site. |
| `GPWN_DRV_BL_WHERE` | Among callees of `in`, keep those that match the predicate fields on the rule and take `nth`. Use this when call order is unstable but callee shape, size, a required data reference, or a materialized immediate is stable. |
| `GPWN_DRV_STR_WITH` | Find a function that references both `str` and `str2`. One string is often not unique. Requiring two needles in the same function tightens the match. |
| `GPWN_DRV_VT_PICK` | From a method pointer or vtable seed in `in`, select a related virtual slot by index or predicate. Slot order can change across ABIs, so treating the seed as identity and picking a sibling is safer than hardcoding a fixed offset alone. |
| `GPWN_DRV_BL_CALLER` | Start from a known callee in `in` and recover a caller that also satisfies the optional constraints on the rule. Use this when the callee is easier to plant or recognize than the caller name. |

### Predicate fields

`BL_WHERE`, `BL_CALLER`, and `VT_PICK` reuse the same shape filters. Set only the fields that tighten the match.

| Field | Intent |
| --- | --- |
| `size_min` / `size_max` | Keep callees whose spanned body length falls in range. |
| `u32` / `mask` | Require a raw 32-bit hit inside the callee (`FIND_U32` style). |
| `pat` / `plen` / `bmask` / `pat_off` / `GPWN_DRV_F_ENTRY` | Require a byte pattern at entry or at a fixed offset. |
| `str` | Require a data reference to that string from the callee. |
| `match_imm` / `rd` / `imm` | Require a decoded GPR immediate load of `imm` into `rd` (`-1` any). Prefer this over `u32`/`mask` when the constant is an option id, packet id, or similar and the encoding is not stable across rebuilds. |

### Report

`gpwn_derive_report` records whether the run succeeded, how many slots were filled or missed, whether uniqueness failed, which rule index failed, and a short message. Pass a report when debugging a chain. It may be null when only the return code matters.

## Return value

`derive_run()` returns 0 on success and non-zero on failure. `slot_find()` returns a pointer to the named slot or null. `slot_get()` returns the address or 0 when the name is missing.

## Notes

C++ helpers `GPWN_RULE`, `GPWN_SLOT`, and the `gpwn` namespace wrappers are available when the header is included from C++. Designated initializers need a C++ dialect that allows them for this aggregate.

Scan lengths that use function size alone can walk past the real body when the next prologue is missing. Prefer span helpers that stop at return or terminator for call and pattern walks under optimization.

### Example (C++)

```cpp
gpwn_derive_rule rules[] = {
    GPWN_RULE(.op = GPWN_DRV_STR_XREF,
        .flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE | GPWN_DRV_F_FN,
        .out = "entry",
        .str = "textures/ui/pointer",
        .xref_kinds = GPWN_XREF_DATA,
        .str_flags = GPWN_STR_NUL | GPWN_STR_RODATA),
    GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
        .out = "mid", .in = "entry", .nth = 0),
};
```

## See also

`gpwn_fnwalk(3)`, `gpwn_xref(3)`, `gpwn_memscan(3)` (when present)

## Files

- `include/gamepwnage/derive.h`
- `src/bknd/derive.c`
- `man3/derive.3`
