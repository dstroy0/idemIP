# Doing eight bytes at a time {#concept_swar}

SWAR: SIMD Within A Register. Ordinary integer operations, used to process every byte of a word at
once, branch-free.

The name and the technique are Randall J. Fisher and Henry G. Dietz, _Compiling for SIMD Within a
Register_, LCPC'98, LNCS 1656:290-304, doi:10.1007/3-540-48319-5_19.

## The idea

A `uint64_t` holds eight bytes. An `AND`, an `XOR` or a subtract on that word operates on all eight
simultaneously, on any CPU, with no vector unit and no intrinsics. The whole technique is to arrange
for the answer you want to fall out of arithmetic that occurs anyway.

Three constants set it up, all derived from the carrier width and not tabulated, and so they are
correct at 16, 32 and 64 bits without a `#if`:

```c
#define MMGR_SWAR_ONES           (((embed_word)~(embed_word)0) / 0xFFu)  /* 0x0101...01 */
#define MMGR_VERBUM_SCRUTOR_HIGH (MMGR_SWAR_ONES * 0x80u)              /* 0x8080...80 */
#define MMGR_SWAR_LOW7           (MMGR_SWAR_ONES * 0x7Fu)              /* 0x7F7F...7F */
```

`ONES` is the broadcast multiplier: multiply a byte by it and you get that byte in every lane.
`HIGH` is where an answer lands. `LOW7` is the room a lane has to carry into before it disturbs the
answer bit.

## Worked example: is any byte zero

`lane.has_zero` answers "does this word contain a zero byte" in five operations, and every predicate
in the module sits on it.

```c
~(((w & MMGR_SWAR_LOW7) + MMGR_SWAR_LOW7) | w) & MMGR_VERBUM_SCRUTOR_HIGH
```

Read it a lane at a time:

- `w & LOW7` drops the top bit of every lane, and so no lane can carry into its neighbor.
- `+ LOW7` adds `0x7F` to each. A lane whose low seven bits contained anything at all carries into bit 7;
  a lane that contained zero in those bits does not.
- `| w` puts the top bits back. So each lane now has bit 7 set exactly when the lane was nonzero.
  Either the add carried, or the byte was `0x80` or above to begin with.
- `~` inverts it, and `& HIGH` retains one bit per lane. The result is the answer: a set bit for
  every lane that contained zero.

No branch, no loop, eight bytes answered. `strlen` over a long string becomes one of these per word
plus a tail.

The test is Alan Mycroft's, posted to comp.arch on 1987-04-27. Sean Eron Anderson's
_Bit Twiddling Hacks_ and Henry S. Warren Jr.'s _Hacker's Delight_ chapter 6 both carry it.

The `mask` table on top of it turns "some lane matched" into "which lane". `lane.count` says how
many, and `lane.first` and `lane.last` say where. `mask.drop_first` and `mask.drop_last` walk them in
order, and `mask.tail` trims the last word to the caller's length. A `find` needs exactly this.

Called through the table:

```c
const embed_word w = EMBED_CALL(verbum.load,     ScrutWordCfg, .at = p);
const embed_word m = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = w);
if (m != 0)
{
    at += EMBED_CALL(lane.first, ScrutLaneCfg, .mask = m);
}
```

**Use `verbum.load_al` in a walk, not `verbum.load`.** `load` takes any address, and it pays for that:
the type it moves carries `EMBED_RAW`, which is `EMBED_ALIGN(1)` and `EMBED_ALIAS`. On a target with
no unaligned word load, the compiler assembles each one out of byte loads and shifts. That is twelve
instructions on Xtensa, eleven on RISC-V and one on ARMv7-M. A walk steps to the first word boundary
once and reads the body through `load_al`, which is a single instruction everywhere.

With `load_al`, `cellul.len` costs 3.055 cycles per byte against 3.788 with `load`. `load` is for the address that
genuinely is arbitrary, for example the check of a candidate mid-haystack.

## The carrier is the machine word

Not a knob. A narrower carrier is never faster. A 16-bit load on a 32-bit machine moves the same
cache line, occupies the same load port, and then answers for half the lanes.

There is no separate lane width to set. The scanner reads `EMBED_WORD_BITS` directly, and so nothing can
desync the carrier from the word: there is no second number to disagree with the first.

What _is_ a knob is `EMBED_WORD_BITS` itself. Set it, and the carrier and the machine word move
together. That is how the `word32` and `word16` environments run a narrow machine's scan path on a
64-bit host. See @ref concept_width.

## No builtins

There are no `__builtin_ctz`, `__builtin_popcount` or intrinsics anywhere in `src/`. That is a
measured decision and not an aesthetic one:

- An open-coded trailing-zero fold measured **3.609 cycles** against **3.680** for
  `__builtin_ctzll`: the builtin was not faster.
- `__builtin_popcountll` compiles to a **call to `__popcountdi2`** on baseline x86-64, because
  `popcnt` is not in the base ISA. A libgcc call in the middle of a branch-free scan is worse than
  the fold it replaced.

Without them there is also no `#ifdef` ladder per compiler in the scan path, the second reason.
Every compiler conditional lives in one file (`embed_compiler_directives.h`), and the scanner may
not add to it.

## What it is worth

Measured on gcc 13.2 `-O2`, x86-64. `cycles_per_byte` is `cycles_per_call / MMGR_SWAR_BYTES`. The
design claim lives in that column. A wider carrier answers for more bytes per register operation,
and so cycles-per-byte should fall as the carrier widens.

| case       | 16-bit | 32-bit | 64-bit | 16 → 64 |
| ---------- | -----: | -----: | -----: | ------: |
| `load`     |   4.70 |   2.03 |   0.89 |    5.3x |
| `has_zero` |   8.80 |   3.32 |   1.36 |    6.5x |
| `le`       |   7.78 |   3.14 |   1.43 |    5.4x |
| `spread`   |   7.74 |   2.89 |   1.33 |    5.8x |
| `eq`       |  10.09 |   4.30 |   2.32 |    4.4x |

It does fall: to about half for each doubled width. `eq` sits about 11% above `has_zero`, the
`movzbl`, `imul` and `xor` it adds. Nothing to explain.

Read these as a comparison **between rows of one build**, never against a number from another
machine. The page @ref ref_performance explains how to run them and how to tell a result from noise.

## Where LTO comes in

Link-time optimization is essential, and this page is blunt about how much. `EMBED_ENTRY` generates
these entries in `verbum_scrutor.c`, and every other module calls them by name, and so no
translation unit can inline them on its own. `mmgr_memor_chr` over 512 bytes measured **610 cycles**
with them as out-of-line calls and **187** when the linker could inline them. On an ESP32-S3,
`cellul.len` measured **26.6 cycles/byte without LTO against 5.0 with it**. That is worse than the
byte-at-a-time ROM `strnlen` it runs against. `MMGR_LTO` defaults to `ON` for that reason.

@warning A toolchain that cannot do link-time optimization does not give a slower build of the same
library; it gives a different one. ESP-IDF appends `-fno-lto` to every link unconditionally. An
IDF project has to take that flag back out. See `test/performance_benching` for how.
