# Memoria operor: the mem* family {#mod_memor_guide}

Bulk memory work, a word at a time.

## When to reach for it

Anywhere you would call `memcpy`, `memmove`, `memcmp`, `memchr` or `memset` and want the SWAR
implementation and a bound you state at the call.

```c
EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = n);
EMBED_CALL(memor.set, MemoriaCfg, .dst = p, .val = 0xFFu, .bytes = n);

if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = a, .other = b, .bytes = n) == 0) { }

const void *hit = EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .val = (uint8_t)'x', .bytes = n);

const size_t leading = EMBED_CALL(memor.run, MemoriaCfg, .src = p, .val = 0u, .bytes = n);
const size_t trailing = EMBED_CALL(memor.run_last, MemoriaCfg, .src = p, .val = 0u, .bytes = n);
```

`run` counts the bytes at the start of a region that equal `val`, and `run_last` counts those at its end. Each
reads a word at a time and stops at the first byte that differs. A byte of 0 counts as any other byte does.

Both forms exist: `mmgr_memor_cpy` is the same function. See @ref concept_ns_idiom.

## Gotchas

**`cpy` does not handle overlap, and there is no single `move`.** There are two, and which one is
safe depends on which way the regions lie: `move_up` when `dst` is above `src`, `move_down` when it
is below. `move_down` is `cpy`: a forward copy is already the safe direction that way, and so the
table points both at the same function.

**There is no `zero` entry.** Use `set` with `.val = 0`.

**LTO matters here.** `mmgr_memor_chr` over 512 bytes measured 610 cycles with the SWAR entries
out-of-line and 187 when the linker could inline them.

## Reference

@ref mod_memor "Generated reference" · @ref guide_string_shim to redirect libc's names here

---

# Cellularum laboro: bounded string work {#mod_cellul_guide}

Every entry takes a read cap and never runs past it.

## When to reach for it

Any string operation on data that came from outside your program: a wire, a file, a user. The cap
is the point: there is no entry here that scans forward until it happens to find a zero.

## Worked example

```c
const size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = MMGR_STR_MAX);

if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = s, .other = "GET ", .cap = n,
              .ci = EMBED_FALSE)) { }

const char *host = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = hay_len,
                             .other = "Host:", .other_cap = 5u, .ci = EMBED_TRUE);

const char *end = NULL;
const embed_iword v = EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = digits, .end = &end);
```

`.ci` is case-insensitivity and not a success flag.

## Gotchas

**`find` returns a pointer and not an offset.** NULL when the needle is not there.

**The parse entries report where they stopped and not whether they succeeded.** `to_long` and the rest
write the first byte they did not consume to `.end`. An `.end` equal to `.src` means the entry parsed nothing.

**`to_long` and `to_ulong` return `embed_iword` and `embed_word`,** so they parse to the target's own
word width. On a 16-bit build `to_ulong` saturates at 65535 and not at 4294967295.

**`span_last` and `span_not_last` count from `src` plus `cap` down.** They trim a text from its end: the spaces
after a word, or the name after the last slash. Here the cap is the length, and a terminator is a byte that no set
holds.

**The cap is a cap instead of a length.** `len` with `.cap = 64` returns at max 64, whether or not it finds a
terminator. If you need to know which happened, compare against the cap.

**`find` anchors on the rarest byte of the needle**, through @ref mod_anchor_guide. For that reason it
is fast on real text, and for that reason the profile matters.

**Except for a needle of one or two bytes**, which a mask chain settles instead. The chain does one
broadcast per needle byte and decides every start position in a word at once, with nothing to verify
afterwards. There is no rare byte to find in two bytes and no rest to prove. An anchor would read its
cost table before it reads a haystack byte.

The chain also costs the same whatever the haystack holds, where an anchor costs more when its byte is common. Against a needle whose first byte turns up
every fifteen bytes, MMgr does not move and ROM `strstr` loses 10%. A find that ignores case always
takes the anchor path; the chain compares raw bytes. See `MMGR_FIND_CHAIN_MAX` in @ref ref_configuration.

## Reference

@ref mod_cellul "Generated reference"

---

# ASCII mask: character classes {#mod_ascii_guide}

Character classes as sixteen-byte bitmaps.

```c
if (EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_NUM, .byte = c)) { }
if (EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_HEX, .byte = c)) { }
```

Available: `MMGR_ASCII_NUM`, `MMGR_ASCII_ALPHA`, `MMGR_ASCII_ALNUM`, `MMGR_ASCII_UPPER`,
`MMGR_ASCII_LOWER`, `MMGR_ASCII_HEX`, `MMGR_ASCII_PUNCT`, `MMGR_ASCII_SPACE`, `MMGR_ASCII_PRINT`,
`MMGR_ASCII_CTRL`.

**Why sixteen bytes and not two `uint64_t`.** Because a `uint64_t` is not available as a single
value on a 16-bit build. Byte-indexed, the same table works at every carrier width, the
constraint that shapes half the decisions in this library.

Header-only, no dispatch table, no state. @ref mod_ascii "Generated reference"

---

# Anchor cost: where a search starts {#mod_anchor_guide}

A byte-frequency cost table. Substring search anchors on the rarest byte of the needle and not
the first.

## Why

A search for `"Content-Length:"` that scans for `'C'` finds a candidate on nearly every line of
English text, and each one costs a full comparison. A scan for `'-'`, or whichever byte is rarest
in the expected input, finds far fewer candidates and rejects them sooner.

The table records how common each byte is, and so the search can pick.

## Profiles

One macro that takes a value, and not a set of defines: `MMGR_ANCORAE_FORMA`. A build sets it on its
command line or in `mmgr_settings.h`, for example to `MMGR_ANCORAE_FORMA_ENGLISH`. Each of the five profile
files compiles its table only under its own value, and so the four not chosen are not in the image. A build
that compiles every source in `src/` thus links one table.

The CMake option of the same name takes the short value: `-DMMGR_ANCORAE_FORMA=english`. It compiles the
one profile file and gives the macro the same profile (`src/impensa_ancorae_acus/CMakeLists.txt`).

| CMake     | macro                        | tuned for             |
| --------- | ---------------------------- | --------------------- |
| `generic` | `MMGR_ANCORAE_FORMA_GENERIC` | generic, the default  |
| `english` | `MMGR_ANCORAE_FORMA_ENGLISH` | English prose         |
| `uri`     | `MMGR_ANCORAE_FORMA_URI`     | URIs and paths        |
| `inet`    | `MMGR_ANCORAE_FORMA_INET`    | network protocol text |
| `route`   | `MMGR_ANCORAE_FORMA_ROUTE`   | routing tables        |

**The wrong one costs speed and never correctness.** The search still finds what is there; it
just tests more candidates on the way. So this knob tunes speed, and it is not a configuration you
have to get right before the code works.

Header-only. @ref mod_anchor "Generated reference"
