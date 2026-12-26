<!-- tools/api_pages.py writes this page from include/embed_lane.h. Edit the header, then run the tool. -->

# embed_lane.h

Source: [`include/embed_lane.h`](https://github.com/dstroy0/embedded_types/blob/main/include/embed_lane.h)

The lane beside the machine word: the widest unit that the target moves and computes in one operation. Also the operations that each bulk pass over memory runs in.

> **Note:** The word, [`embed_word`](embed_types.md#embed_word), is the register, and each count, mask and carry runs in it. The lane is the widest vector register of the target, [`EMBED_LANE_BITS`](#EMBED_LANE_BITS) wide. This header derives its width, as `embed_types`.h derives the width of the word. It is 512 bits under AVX-512, and 256 under AVX2 and on a CUDA device. It is 128 under SSE2 or NEON, and the width of the word where the target has no vector unit.

> **Note:** A bulk operation steps one lane at a time on each target: a copy, a fill, a compare, a blend of pixels. At compile time, the lane takes the width that the target has.

> **Note:** There are two arms, and each defines every operation. The vector arm is the vector type of the compiler: [`EMBED_LANE_U32S`](#EMBED_LANE_U32S) lanes of 32 bits in its widest registers. The plain operators run over it, and the compiler lowers it to the instructions of the target. The portable arm is a struct of the same 32-bit lanes, with one statement for each word in each operation. A CUDA thread holds that struct in registers.

> **Note:** The 32-bit lanes are the unit of the arithmetic. A pixel is one, and the product of two bytes fits in one. The byte masks tell where bytes are equal or zero, with one bit for each byte. The register holds the mask whole, as one integer.

> **Note:** This header includes no header of the C library. A load or a store at any address goes through the raw view of the lane, as for the word.

> **Note:** Each entry has [`EMBED_HOST_DEVICE`](embed_compiler_directives.md#EMBED_HOST_DEVICE). Under nvcc one definition compiles into the host pass and the device pass. The device pass takes the portable arm at 256 bits. So a kernel calls the same functions that a host walk calls.

> _**Warning:**_ Where the build sets [`EMBED_LANE_PORTABLE`](#EMBED_LANE_PORTABLE) to 1, the header takes the portable arm on any target. This header defines both values of each arm flag. Test them with `#if`.

## Types

### `embed_lane` { #embed_lane }

```c
#if EMBED_LANE_VECTOR
typedef embed_u32 embed_lane EMBED_VECTOR(EMBED_LANE_BYTES);
#else
typedef struct
{
    EMBED_ALIGN(EMBED_LANE_BYTES) embed_u32 at[EMBED_LANE_U32S]; /**< The 32-bit lanes, the lowest address first. */
} embed_lane;
#endif
```

The lane, [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) wide. On the vector arm it is [`EMBED_LANE_U32S`](#EMBED_LANE_U32S) 32-bit lanes in the vector type of the compiler. On the portable arm it is a struct with the alignment of the lane.

> **Note:** On both arms lanes in a row arrange as the registers do, each lane at a multiple of its width.

- `at`: The 32-bit lanes, the lowest address first.

### `embed_lane_bytes` { #embed_lane_bytes }

```c
#if EMBED_LANE_VECTOR
typedef embed_u8 embed_lane_bytes EMBED_VECTOR(EMBED_LANE_BYTES);
#endif
```

The view of the lane as its bytes, which the byte masks compare in.

### `embed_lane_chars` { #embed_lane_chars }

```c
#if EMBED_LANE_VECTOR
typedef char embed_lane_chars EMBED_VECTOR(EMBED_LANE_BYTES);
#endif
```

The view of the lane as char, the shape that the byte mask builtin of the compiler reads.

### `embed_lane_raw` { #embed_lane_raw }

```c
#if EMBED_LANE_VECTOR
typedef embed_lane embed_lane_raw EMBED_RAW;
#endif
```

The lane again, readable and writable at an address that is not a multiple of its width, as [`embed_raw_word`](embed_types.md#embed_raw_word) is the word.

> **Note:** [`EMBED_RAW`](embed_compiler_directives.md#EMBED_RAW) lowers the alignment to one and permits access through an alias. A load or a store through this type has a defined result at any address. It is one instruction.

> **Note:** The vector arm alone has this type. A type attribute on a typedef of a struct has no effect after the definition of the struct. The alignment of a struct cannot go below the alignment of its members. So the portable arm reads and writes a lane one [`embed_raw_word`](embed_types.md#embed_raw_word) at a time.

### `embed_lane_mask` { #embed_lane_mask }

```c
#if EMBED_LANE_BYTES <= 32u
typedef embed_u32 embed_lane_mask;
#else
typedef embed_u64 embed_lane_mask;
#endif
```

The byte mask that the byte operations of a lane give, one bit for each byte, the lowest byte at the lowest bit. It is 32 bits wide up to a 32-byte lane, and 64 above it.

### `EmbedLaneMaskFirstCfg` { #EmbedLaneMaskFirstCfg }

```c
typedef struct
{
    const embed_lane_mask mask; /**< A mask with at least one byte set. */
} EmbedLaneMaskFirstCfg;
```

The parameters of [`embed_lane_mask_first`](#embed_lane_mask_first).

- `mask`: A mask with at least one byte set.

### `EmbedLaneMaskBeforeCfg` { #EmbedLaneMaskBeforeCfg }

```c
typedef struct
{
    const embed_lane_mask mask; /**< Bytes that end a walk. */
} EmbedLaneMaskBeforeCfg;
```

The parameters of [`embed_lane_mask_before`](#embed_lane_mask_before).

- `mask`: Bytes that end a walk.

### `embed_lane_words` { #embed_lane_words }

```c
#if EMBED_LANE_PLAIN
typedef union
{
    embed_lane lane;                                         /**< The lane. */
    embed_word words[EMBED_LANE_BYTES / sizeof(embed_word)]; /**< The same bytes as words. */
} embed_lane_words;
#endif
```

The lane and the same bytes as words, for the load and the put of the portable arm.

> **Note:** The portable lane is a struct, and a struct cannot take the raw attributes. So this arm reads the lane one raw word at a time, as for the word. The raw word has both attributes on every compiler that has them. The union gives the lane a view as words, which C defines, so no pointer casts between the two types.

- `lane`: The lane.
- `words`: The same bytes as words.

### `EmbedLaneLoadCfg` { #EmbedLaneLoadCfg }

```c
typedef struct
{
    const void *const at; /**< The address of the EMBED_LANE_BYTES bytes to read, at any alignment. */
} EmbedLaneLoadCfg;
```

The parameters of [`embed_lane_load`](#embed_lane_load).

- `at`: The address of the [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) bytes to read, at any alignment.

### `EmbedLaneLoadAlignedCfg` { #EmbedLaneLoadAlignedCfg }

```c
typedef struct
{
    const void *const at; /**< The address of the EMBED_LANE_BYTES bytes to read, a multiple of EMBED_LANE_BYTES. */
} EmbedLaneLoadAlignedCfg;
```

The parameters of [`embed_lane_load_aligned`](#embed_lane_load_aligned).

- `at`: The address of the [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) bytes to read, a multiple of [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES).

### `EmbedLanePutCfg` { #EmbedLanePutCfg }

```c
typedef struct
{
    void *const destination; /**< The address of the EMBED_LANE_BYTES bytes to write, at any alignment. */
    const embed_lane lane;   /**< The bytes. */
} EmbedLanePutCfg;
```

The parameters of [`embed_lane_put`](#embed_lane_put).

- `destination`: The address of the [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) bytes to write, at any alignment.
- `lane`: The bytes.

### `EmbedLanePutAlignedCfg` { #EmbedLanePutAlignedCfg }

```c
typedef struct
{
    void *const destination; /**< The address of the EMBED_LANE_BYTES bytes to write, a multiple of EMBED_LANE_BYTES. */
    const embed_lane lane;   /**< The bytes. */
} EmbedLanePutAlignedCfg;
```

The parameters of [`embed_lane_put_aligned`](#embed_lane_put_aligned).

- `destination`: The address of the [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) bytes to write, a multiple of [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES).
- `lane`: The bytes.

### `EmbedLaneFillU32Cfg` { #EmbedLaneFillU32Cfg }

```c
typedef struct
{
    const embed_u32 value; /**< The 32-bit value. */
} EmbedLaneFillU32Cfg;
```

The parameters of [`embed_lane_fill_u32`](#embed_lane_fill_u32).

- `value`: The 32-bit value.

### `EmbedLaneFillByteCfg` { #EmbedLaneFillByteCfg }

```c
typedef struct
{
    const embed_u8 byte; /**< The byte. */
} EmbedLaneFillByteCfg;
```

The parameters of [`embed_lane_fill_byte`](#embed_lane_fill_byte).

- `byte`: The byte.

### `EmbedLaneAndCfg` { #EmbedLaneAndCfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneAndCfg;
```

The parameters of [`embed_lane_and`](#embed_lane_and).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneOrCfg` { #EmbedLaneOrCfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneOrCfg;
```

The parameters of [`embed_lane_or`](#embed_lane_or).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneXorCfg` { #EmbedLaneXorCfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneXorCfg;
```

The parameters of [`embed_lane_xor`](#embed_lane_xor).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneAddU32Cfg` { #EmbedLaneAddU32Cfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneAddU32Cfg;
```

The parameters of [`embed_lane_add_u32`](#embed_lane_add_u32).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneSubU32Cfg` { #EmbedLaneSubU32Cfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneSubU32Cfg;
```

The parameters of [`embed_lane_sub_u32`](#embed_lane_sub_u32).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneMulU32Cfg` { #EmbedLaneMulU32Cfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneMulU32Cfg;
```

The parameters of [`embed_lane_mul_u32`](#embed_lane_mul_u32).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneShiftRightU32Cfg` { #EmbedLaneShiftRightU32Cfg }

```c
typedef struct
{
    const embed_lane lane; /**< A lane. */
    const embed_u32 count; /**< The bits, below 32. */
} EmbedLaneShiftRightU32Cfg;
```

The parameters of [`embed_lane_shift_right_u32`](#embed_lane_shift_right_u32).

- `lane`: A lane.
- `count`: The bits, below 32.

### `EmbedLaneShiftLeftU32Cfg` { #EmbedLaneShiftLeftU32Cfg }

```c
typedef struct
{
    const embed_lane lane; /**< A lane. */
    const embed_u32 count; /**< The bits, below 32. */
} EmbedLaneShiftLeftU32Cfg;
```

The parameters of [`embed_lane_shift_left_u32`](#embed_lane_shift_left_u32).

- `lane`: A lane.
- `count`: The bits, below 32.

### `EmbedLaneBytesEqualCfg` { #EmbedLaneBytesEqualCfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< A lane. */
} EmbedLaneBytesEqualCfg;
```

The parameters of [`embed_lane_bytes_equal`](#embed_lane_bytes_equal).

- `one`: A lane.
- `other`: A lane.

### `EmbedLaneBytesZeroCfg` { #EmbedLaneBytesZeroCfg }

```c
typedef struct
{
    const embed_lane lane; /**< A lane. */
} EmbedLaneBytesZeroCfg;
```

The parameters of [`embed_lane_bytes_zero`](#embed_lane_bytes_zero).

- `lane`: A lane.

### `EmbedLaneBytesDifferCfg` { #EmbedLaneBytesDifferCfg }

```c
typedef struct
{
    const embed_lane one;   /**< A lane. */
    const embed_lane other; /**< The lane to compare it with. */
} EmbedLaneBytesDifferCfg;
```

The parameters of [`embed_lane_bytes_differ`](#embed_lane_bytes_differ).

- `one`: A lane.
- `other`: The lane to compare it with.

### `EmbedLaneNs` { #EmbedLaneNs }

```c
typedef struct
{
    embed_u32 (*mask_first)(const EmbedLaneMaskFirstCfg *args);           /**< embed_lane_mask_first. */
    embed_lane_mask (*mask_before)(const EmbedLaneMaskBeforeCfg *args);   /**< embed_lane_mask_before. */
    embed_lane (*load)(const EmbedLaneLoadCfg *args);                     /**< embed_lane_load. */
    embed_lane (*load_aligned)(const EmbedLaneLoadAlignedCfg *args);      /**< embed_lane_load_aligned. */
    void (*put)(const EmbedLanePutCfg *args);                             /**< embed_lane_put. */
    void (*put_aligned)(const EmbedLanePutAlignedCfg *args);              /**< embed_lane_put_aligned. */
    embed_lane (*fill_u32)(const EmbedLaneFillU32Cfg *args);              /**< embed_lane_fill_u32. */
    embed_lane (*fill_byte)(const EmbedLaneFillByteCfg *args);            /**< embed_lane_fill_byte. */
    embed_lane (*bitwise_and)(const EmbedLaneAndCfg *args);               /**< embed_lane_and. */
    embed_lane (*bitwise_or)(const EmbedLaneOrCfg *args);                 /**< embed_lane_or. */
    embed_lane (*bitwise_xor)(const EmbedLaneXorCfg *args);               /**< embed_lane_xor. */
    embed_lane (*add_u32)(const EmbedLaneAddU32Cfg *args);                /**< embed_lane_add_u32. */
    embed_lane (*sub_u32)(const EmbedLaneSubU32Cfg *args);                /**< embed_lane_sub_u32. */
    embed_lane (*mul_u32)(const EmbedLaneMulU32Cfg *args);                /**< embed_lane_mul_u32. */
    embed_lane (*shift_right_u32)(const EmbedLaneShiftRightU32Cfg *args); /**< embed_lane_shift_right_u32. */
    embed_lane (*shift_left_u32)(const EmbedLaneShiftLeftU32Cfg *args);   /**< embed_lane_shift_left_u32. */
    embed_lane_mask (*bytes_equal)(const EmbedLaneBytesEqualCfg *args);   /**< embed_lane_bytes_equal. */
    embed_lane_mask (*bytes_zero)(const EmbedLaneBytesZeroCfg *args);     /**< embed_lane_bytes_zero. */
    embed_lane_mask (*bytes_differ)(const EmbedLaneBytesDifferCfg *args); /**< embed_lane_bytes_differ. */
} EmbedLaneNs;
```

The dispatch table of [`embed_lane`](#embed_lane).h: one member for each public function, in the order of the header.

> **Note:** [`EMBED_TABLE_LAYOUT`](embed_dispatch_layout.md#EMBED_TABLE_LAYOUT) asserts that the members sit at consecutive [`EMBED_FUNCTION_POINTER_BYTES`](embed_dispatch_layout.md#EMBED_FUNCTION_POINTER_BYTES) offsets.

- `args`: [`embed_lane_mask_first`](#embed_lane_mask_first).

## Macros

### `EMBED_LANE_BITS` { #EMBED_LANE_BITS }

```c
#ifndef EMBED_LANE_BITS
#if defined(__CUDA_ARCH__)
#define EMBED_LANE_BITS 256
#elif EMBED_VECTOR_REGISTER_BITS != 0
#define EMBED_LANE_BITS EMBED_VECTOR_REGISTER_BITS
#elif EMBED_WORD_BITS > 32
#define EMBED_LANE_BITS EMBED_WORD_BITS
#else
#define EMBED_LANE_BITS 32
#endif
#endif
```

The lane's width in bits, derived from the target's widest vector register.

> **Note:** [`EMBED_VECTOR_REGISTER_BITS`](embed_compiler_directives.md#EMBED_VECTOR_REGISTER_BITS) comes from the compiler's own instruction set macros. A CUDA device takes 256, a thread's eight 32-bit registers. A target with no vector unit takes the word's width, and 32 where the word is narrower, since a lane holds whole 32-bit lanes.

> **Note:** A build that wants another width defines this macro ahead of this header, as for [`EMBED_WORD_BITS`](embed_types.md#EMBED_WORD_BITS). The assertions below hold any width to whole 32-bit lanes, whole words, and at max 512 bits, the width that the byte mask can hold.

### `EMBED_LANE_BITS_WAS_OVERRIDDEN` { #EMBED_LANE_BITS_WAS_OVERRIDDEN }

```c
#ifndef EMBED_LANE_BITS
#define EMBED_LANE_BITS_WAS_OVERRIDDEN 0
#else
#define EMBED_LANE_BITS_WAS_OVERRIDDEN 1
#endif
```

Set to 0 where this header derives the lane width, 1 where the build defines it.

> **Note:** Both arms define this macro. Test it with `#if`.

Set to 1 where the build defined [`EMBED_LANE_BITS`](#EMBED_LANE_BITS) ahead of this header.

### `EMBED_LANE_BYTES` { #EMBED_LANE_BYTES }

```c
#define EMBED_LANE_BYTES (EMBED_LANE_BITS / 8u)
```

The lane's width in bytes.

### `EMBED_LANE_U32S` { #EMBED_LANE_U32S }

```c
#define EMBED_LANE_U32S (EMBED_LANE_BYTES / 4u)
```

The 32-bit lanes a lane holds.

### `EMBED_LANE_WORDS` { #EMBED_LANE_WORDS }

```c
#if EMBED_LANE_U32S == 1u
#define EMBED_LANE_WORDS(word_) word_(0)
#elif EMBED_LANE_U32S == 2u
#define EMBED_LANE_WORDS(word_) word_(0) word_(1)
#elif EMBED_LANE_U32S == 4u
#define EMBED_LANE_WORDS(word_) word_(0) word_(1) word_(2) word_(3)
#elif EMBED_LANE_U32S == 8u
#define EMBED_LANE_WORDS(word_) word_(0) word_(1) word_(2) word_(3) word_(4) word_(5) word_(6) word_(7)
#elif EMBED_LANE_U32S == 16u
#define EMBED_LANE_WORDS(word_) \
    word_(0) word_(1) word_(2) word_(3) word_(4) word_(5) word_(6) word_(7) word_(8) word_(9) word_(10) word_(11) \
        word_(12) word_(13) word_(14) word_(15)
#endif
```

`word_` expanded one time for each 32-bit lane of the lane, with the place of that lane. So an operation of the portable arm is one statement for each word, with no counted walk.

- `[in]`: `word_` A macro of one parameter, the word's place from 0.

### `EMBED_LANE_PORTABLE` { #EMBED_LANE_PORTABLE }

```c
#ifndef EMBED_LANE_PORTABLE
#define EMBED_LANE_PORTABLE 0
#endif
```

Set to 1 by the build to take the portable arm on any target, else 0.

> **Note:** To check the portable arm on a host with the vector type, build with this macro at 1. Then the host runs the arm that the device takes.

### `EMBED_LANE_VECTOR` { #EMBED_LANE_VECTOR }

```c
#if EMBED_HAS_VECTOR_SIZE && !EMBED_LANE_PORTABLE && !defined(__CUDA_ARCH__)
#define EMBED_LANE_VECTOR 1
#define EMBED_LANE_PLAIN 0
#else
#define EMBED_LANE_VECTOR 0
#define EMBED_LANE_PLAIN 1
#endif
```

The arm the lane takes: [`EMBED_LANE_VECTOR`](#EMBED_LANE_VECTOR) is 1 and [`EMBED_LANE_PLAIN`](#EMBED_LANE_VECTOR) 0, or the other way.

> **Note:** The vector arm needs the vector type of the compiler, [`EMBED_HAS_VECTOR_SIZE`](embed_compiler_directives.md#EMBED_HAS_VECTOR_SIZE). A CUDA device does not take it, because its compiler retains the lanes of a thread in registers from the struct.

### `EMBED_LANE_MASK_ALL` { #EMBED_LANE_MASK_ALL }

```c
#if EMBED_LANE_BYTES >= 64u
#define EMBED_LANE_MASK_ALL ((embed_lane_mask) ~(embed_u64)0u)
#else
#define EMBED_LANE_MASK_ALL ((embed_lane_mask)(((embed_u64)1u << EMBED_LANE_BYTES) - 1u))
#endif
```

The mask with every byte of the lane set.

### `EMBED_LANE_MASK_OF` { #EMBED_LANE_MASK_OF }

```c
#define EMBED_LANE_MASK_OF(bytes_) \
    (((bytes_) >= EMBED_LANE_BYTES) ? EMBED_LANE_MASK_ALL : (embed_lane_mask)(((embed_lane_mask)1u << (bytes_)) - 1u))
```

The mask of the first `bytes_` bytes of a lane.

- `[in]`: `bytes_` The bytes, 0 through [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES).

> **Note:** A count of [`EMBED_LANE_BYTES`](#EMBED_LANE_BYTES) or more gives [`EMBED_LANE_MASK_ALL`](#EMBED_LANE_MASK_ALL). The shift then stays below the width of the mask. The cast widens the one to the mask before the shift.

### `EMBED_LANE_NIBBLE_GATHER` { #EMBED_LANE_NIBBLE_GATHER }

```c
#define EMBED_LANE_NIBBLE_GATHER 0x01020408u
```

The multiplier that gathers the four bytes of a 32-bit lane into one nibble. Each byte holds 1 or 0 in its lowest bit, and the lowest byte goes to the lowest bit.

> **Note:** A multiply puts the four bits at bits 24 to 27 alone. The four powers of two in the multiplier set each bit of the product one time, with no carry between them. The top byte of the product is the nibble.

## Functions

### `embed_lane_mask_first` { #embed_lane_mask_first }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_u32 embed_lane_mask_first(const EmbedLaneMaskFirstCfg *args);
```

The index of the first byte set in a mask.

- `[in]`: args The parameters, as EmbedLaneMaskFirstCfg holds them \[BORROWS\].

\*\*Returns:\*\* The byte, counted from the first.

> **Note:** The device's first set bit on the device. The trailing zero count where the host compiler has it. Else the lowest bit isolated and placed by six masked steps.

### `embed_lane_mask_before` { #embed_lane_mask_before }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane_mask embed_lane_mask_before(const EmbedLaneMaskBeforeCfg *args);
```

The bytes before the first set byte of a mask, or every byte where the mask has no set byte.

- `[in]`: args The parameters, as EmbedLaneMaskBeforeCfg holds them \[BORROWS\].

\*\*Returns:\*\* The bytes ahead of the first one that ends it.

### `embed_lane_load` { #embed_lane_load }

```c
#if EMBED_LANE_PLAIN
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_load(const EmbedLaneLoadCfg *args);
#else
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_load(const EmbedLaneLoadCfg *args);
#endif
```

A lane loaded from any address.

- `[in]`: args The parameters, as EmbedLaneLoadCfg holds them \[BORROWS\].

\*\*Returns:\*\* The bytes as a lane.

### `embed_lane_load_aligned` { #embed_lane_load_aligned }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_load_aligned(const EmbedLaneLoadAlignedCfg *args);
```

A lane loaded from an address aligned to the lane.

- `[in]`: args The parameters, as EmbedLaneLoadAlignedCfg holds them \[BORROWS\].

\*\*Returns:\*\* The bytes as a lane.

> _**Warning:**_ C leaves a load from an address not aligned to the lane undefined here. [`embed_lane_load`](#embed_lane_load) reads from any address.

### `embed_lane_put` { #embed_lane_put }

```c
#if EMBED_LANE_PLAIN
EMBED_HOST_DEVICE EMBED_INLINE void embed_lane_put(const EmbedLanePutCfg *args);
#else
EMBED_HOST_DEVICE EMBED_INLINE void embed_lane_put(const EmbedLanePutCfg *args);
#endif
```

A lane put at any address.

- `[in]`: args The parameters, as EmbedLanePutCfg holds them \[BORROWS\].

### `embed_lane_put_aligned` { #embed_lane_put_aligned }

```c
EMBED_HOST_DEVICE EMBED_INLINE void embed_lane_put_aligned(const EmbedLanePutAlignedCfg *args);
```

A lane put at an address aligned to the lane.

- `[in]`: args The parameters, as EmbedLanePutAlignedCfg holds them \[BORROWS\].

> _**Warning:**_ C leaves a store to an address not aligned to the lane undefined here. [`embed_lane_put`](#embed_lane_put) writes to any address.

### `embed_lane_fill_u32` { #embed_lane_fill_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_fill_u32(const EmbedLaneFillU32Cfg *args);
```

Every 32-bit lane of a lane set to `value`.

- `[in]`: args The parameters, as EmbedLaneFillU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The lane.

> **Note:** On the vector arm a scalar added to the zero vector is the scalar in every lane.

### `embed_lane_fill_byte` { #embed_lane_fill_byte }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_fill_byte(const EmbedLaneFillByteCfg *args);
```

Every byte of a lane set to `byte`.

- `[in]`: args The parameters, as EmbedLaneFillByteCfg holds them \[BORROWS\].

\*\*Returns:\*\* The lane.

### `embed_lane_and` { #embed_lane_and }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_and(const EmbedLaneAndCfg *args);
```

The bitwise and of two lanes.

- `[in]`: args The parameters, as EmbedLaneAndCfg holds them \[BORROWS\].

\*\*Returns:\*\* The and.

### `embed_lane_or` { #embed_lane_or }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_or(const EmbedLaneOrCfg *args);
```

The bitwise or of two lanes.

- `[in]`: args The parameters, as EmbedLaneOrCfg holds them \[BORROWS\].

\*\*Returns:\*\* The or.

### `embed_lane_xor` { #embed_lane_xor }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_xor(const EmbedLaneXorCfg *args);
```

The bitwise exclusive or of two lanes.

- `[in]`: args The parameters, as EmbedLaneXorCfg holds them \[BORROWS\].

\*\*Returns:\*\* The exclusive or.

### `embed_lane_add_u32` { #embed_lane_add_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_add_u32(const EmbedLaneAddU32Cfg *args);
```

The 32-bit lanes of two lanes added, each with wrap around at 32 bits.

- `[in]`: args The parameters, as EmbedLaneAddU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The sums.

### `embed_lane_sub_u32` { #embed_lane_sub_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_sub_u32(const EmbedLaneSubU32Cfg *args);
```

The 32-bit lanes of `other` taken from those of `one`, each with wrap around at 32 bits.

- `[in]`: args The parameters, as EmbedLaneSubU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The differences.

### `embed_lane_mul_u32` { #embed_lane_mul_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_mul_u32(const EmbedLaneMulU32Cfg *args);
```

The 32-bit lanes of two lanes multiplied, the low 32 bits of each product retained.

- `[in]`: args The parameters, as EmbedLaneMulU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The products' low halves.

### `embed_lane_shift_right_u32` { #embed_lane_shift_right_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_shift_right_u32(const EmbedLaneShiftRightU32Cfg *args);
```

The 32-bit lanes of a lane shifted right by `count` bits, zeros shifted in.

- `[in]`: args The parameters, as EmbedLaneShiftRightU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The shifted lanes.

### `embed_lane_shift_left_u32` { #embed_lane_shift_left_u32 }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane embed_lane_shift_left_u32(const EmbedLaneShiftLeftU32Cfg *args);
```

The 32-bit lanes of a lane shifted left by `count` bits, zeros shifted in.

- `[in]`: args The parameters, as EmbedLaneShiftLeftU32Cfg holds them \[BORROWS\].

\*\*Returns:\*\* The shifted lanes.

### `embed_lane_bytes_equal` { #embed_lane_bytes_equal }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane_mask embed_lane_bytes_equal(const EmbedLaneBytesEqualCfg *args);
```

Which bytes of two lanes are equal, one bit a byte, the lowest byte the lowest bit.

- `[in]`: args The parameters, as EmbedLaneBytesEqualCfg holds them \[BORROWS\].

\*\*Returns:\*\* The mask.

> **Note:** On the vector arm, the code compares the bytes as a byte vector, and each equal byte becomes all ones. Where the compiler has the byte mask builtin for the width of the lane, it reads the mask in one instruction. That builtin is [`EMBED_BYTE_MASK_256`](embed_compiler_directives.md#EMBED_BYTE_MASK_256) or [`EMBED_BYTE_MASK_128`](embed_compiler_directives.md#EMBED_BYTE_MASK_128). Otherwise one multiply over the full lane gathers the four bits of each 32-bit lane into a nibble, and the code reads out the nibbles. On the portable arm, each 32-bit lane finds its zero bytes by the carry test of the word, and gathers them the same way.

### `embed_lane_bytes_zero` { #embed_lane_bytes_zero }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane_mask embed_lane_bytes_zero(const EmbedLaneBytesZeroCfg *args);
```

Which bytes of a lane are zero, one bit a byte, the lowest byte the lowest bit.

- `[in]`: args The parameters, as EmbedLaneBytesZeroCfg holds them \[BORROWS\].

\*\*Returns:\*\* The mask.

### `embed_lane_bytes_differ` { #embed_lane_bytes_differ }

```c
EMBED_HOST_DEVICE EMBED_INLINE embed_lane_mask embed_lane_bytes_differ(const EmbedLaneBytesDifferCfg *args);
```

Which bytes two lanes differ in, one bit a byte, the lowest byte the lowest bit.

- `[in]`: args The parameters, as EmbedLaneBytesDifferCfg holds them \[BORROWS\].

\*\*Returns:\*\* The mask.

## Tables

### `embed_lane_table` { #embed_lane_table }

```c
EMBED_TABLE_STORAGE EmbedLaneNs embed_lane_table EMBED_UNUSED = {embed_lane_mask_first,
                                                                 embed_lane_mask_before,
                                                                 embed_lane_load,
                                                                 embed_lane_load_aligned,
                                                                 embed_lane_put,
                                                                 embed_lane_put_aligned,
                                                                 embed_lane_fill_u32,
                                                                 embed_lane_fill_byte,
                                                                 embed_lane_and,
                                                                 embed_lane_or,
                                                                 embed_lane_xor,
                                                                 embed_lane_add_u32,
                                                                 embed_lane_sub_u32,
                                                                 embed_lane_mul_u32,
                                                                 embed_lane_shift_right_u32,
                                                                 embed_lane_shift_left_u32,
                                                                 embed_lane_bytes_equal,
                                                                 embed_lane_bytes_zero,
                                                                 embed_lane_bytes_differ};
```

The table of [`embed_lane`](#embed_lane).h. A call through it folds to a direct call under the optimizer and LTO.

> **Note:** [`EMBED_TABLE_STORAGE`](embed_dispatch_layout.md#EMBED_TABLE_STORAGE) holds the table. Under nvcc each pass gets its own copy, and a kernel calls through it.
