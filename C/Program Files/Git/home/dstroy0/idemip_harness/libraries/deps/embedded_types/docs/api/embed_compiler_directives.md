<!-- tools/api_pages.py writes this page from include/embed_compiler_directives.h. Edit the header, then run the tool. -->

# embed_compiler_directives.h

Source: [`include/embed_compiler_directives.h`](https://github.com/dstroy0/embedded_types/blob/main/include/embed_compiler_directives.h)

Compiler feature checks, attribute wrappers, diagnostic pragmas, an argument count, and target flags.

> **Note:** This header has no `extern "C"` guard of its own, because it defines that guard as [`EMBED_BEGIN_DECLS`](#EMBED_BEGIN_DECLS). Each name here is a macro, and a macro has no linkage to mangle.

> **Note:** If your library uses this one, make aliases of these macros under your own prefix. Do not copy them into your own tree. A copy drifts when this header changes.

## Macros

### `EMBED_GNU_ATTRIBUTES` { #EMBED_GNU_ATTRIBUTES }

```c
#if defined(__GNUC__) || defined(__clang__)
#define EMBED_GNU_ATTRIBUTES 1
#else
#define EMBED_GNU_ATTRIBUTES 0
#endif
```

Set to 1 where the compiler defines `__GNUC__` or `__clang__`, 0 otherwise.

> **Note:** [`EMBED_HAS_ATTRIBUTE`](#EMBED_HAS_ATTRIBUTE) falls back to this value where the compiler has no `__has_attribute`. A compiler too old for `__has_attribute` usually still accepts the GNU attributes, and a 0 here would turn all of them off.

> **Note:** This macro always has a value, 0 or 1. Test it with `#if`. `#ifdef` is true either way.

### `EMBED_HAS_ATTRIBUTE` { #EMBED_HAS_ATTRIBUTE }

```c
#if defined(__has_attribute)
#define EMBED_HAS_ATTRIBUTE(attribute_) __has_attribute(attribute_)
#else
#define EMBED_HAS_ATTRIBUTE(attribute_) EMBED_GNU_ATTRIBUTES
#endif
```

Expands to `__has_attribute(attribute_)` where the compiler has `__has_attribute`.

- `[in]`: `attribute_` Attribute name, as `__has_attribute` takes it.

\*\*Returns:\*\* The value that `__has_attribute` gives for `attribute_`.

> **Note:** Each attribute macro below goes through this one. A question to the compiler about an attribute is more reliable than a test of which compiler it is.

> _**Warning:**_ Expands to [`EMBED_GNU_ATTRIBUTES`](#EMBED_GNU_ATTRIBUTES) where the compiler has no `__has_attribute`, and discards `attribute_`. Then each attribute gets the same answer. A compiler without `__has_attribute` gets all of them or none.

### `EMBED_HAS_BUILTIN` { #EMBED_HAS_BUILTIN }

```c
#if defined(__has_builtin)
#define EMBED_HAS_BUILTIN(builtin_) __has_builtin(builtin_)
#else
#define EMBED_HAS_BUILTIN(builtin_) 0
#endif
```

Expands to `__has_builtin(builtin_)` where the compiler has `__has_builtin`.

- `[in]`: `builtin_` Builtin name, as `__has_builtin` takes it.

\*\*Returns:\*\* The value that `__has_builtin` gives for `builtin_`.

> **Note:** This macro is the builtin form of [`EMBED_HAS_ATTRIBUTE`](#EMBED_HAS_ATTRIBUTE). Use it to gate a builtin as you gate an attribute.

> _**Warning:**_ Without `__has_builtin` this expands to 0 and discards `builtin_`. The fallback is 0, because a builtin that the compiler does not have fails to compile. [`EMBED_HAS_ATTRIBUTE`](#EMBED_HAS_ATTRIBUTE) falls back to a guess instead, because the compiler ignores an attribute that it does not have.

### `EMBED_STATIC_ASSERT` { #EMBED_STATIC_ASSERT }

```c
#if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L)
#elif defined(__cplusplus) || __STDC_VERSION__ >= 202311L
#define EMBED_STATIC_ASSERT(cond_, msg_) static_assert(cond_, msg_)
#else
#define EMBED_STATIC_ASSERT(cond_, msg_) _Static_assert(cond_, msg_)
#endif
```

Expands to a static assertion of two operands.

- `[in]`: `cond_` Constant expression, passed through with no change.
- `[in]`: `msg_` Message operand, passed through with no change.

> **Note:** This macro gives one name for the assertion across C11, C23, and C++. Each file here that claims a width or a layout uses it.

> **Note:** C++ and C23 get `static_assert`, which is a keyword in both. All other revisions get `_Static_assert`, the C11 keyword.

> **Note:** The `__cplusplus` arm is necessary. No C++ compiler defines `__STDC_VERSION__`, and without that arm the `#error` below fires on each C++ build.

> **Note:** Neither arm includes `<assert.h>`. Both names are keywords in the revision that takes them.

> **Note:** The expansion has no semicolon at its end. Write one at the call site.

> _**Warning:**_ `#error` below C11, where neither keyword exists. Without it, the name would parse as a function declaration that returns implicit int. Then each assertion in the build would compile and check nothing.

### `EMBED_BEGIN_DECLS` { #EMBED_BEGIN_DECLS }

```c
#ifdef __cplusplus
#define EMBED_BEGIN_DECLS \
    extern "C" \
    {
#else
#define EMBED_BEGIN_DECLS
#endif
```

Expands to `extern "C" {` where the compiler defines `__cplusplus`.

> **Note:** This library is C. A C++ translation unit that includes these headers needs the guard to reach the symbols by their names without the C++ mangle.

> _**Warning:**_ The expansion leaves a `{` open. [`EMBED_END_DECLS`](#EMBED_END_DECLS) closes it.

> **Note:** Expands to nothing where the compiler does not define `__cplusplus`.

Expands to nothing where the compiler does not define `__cplusplus`. This arm opens no brace.

### `EMBED_END_DECLS` { #EMBED_END_DECLS }

```c
#ifdef __cplusplus
#define EMBED_END_DECLS }
#else
#define EMBED_END_DECLS
#endif
```

Expands to `}` where the compiler defines `__cplusplus`, and closes [`EMBED_BEGIN_DECLS`](#EMBED_BEGIN_DECLS).

Expands to nothing where the compiler does not define `__cplusplus`.

### `EMBED_INLINE` { #EMBED_INLINE }

```c
#ifndef EMBED_INLINE
#if EMBED_HAS_ATTRIBUTE(always_inline)
#define EMBED_INLINE static inline __attribute__((always_inline))
#else
#define EMBED_INLINE static inline
#endif
#endif
```

Expands to `static inline` followed by `__attribute__((always_inline))`.

> **Note:** GCC and clang put the body in line, also where their size heuristic would retain it out of line. A plain `static inline` gives that decision to the compiler.

> **Note:** Expands to `static inline` where `EMBED_HAS_ATTRIBUTE(always_inline)` is 0. The code stays correct. It can run slower.

> _**Warning:**_ This header defines nothing where the build defines [`EMBED_INLINE`](#EMBED_INLINE) first. Define it ahead of this header to set your own policy for the inline expansion.

### `EMBED_FLATTEN` { #EMBED_FLATTEN }

```c
#if EMBED_HAS_ATTRIBUTE(flatten)
#define EMBED_FLATTEN __attribute__((flatten))
#else
#define EMBED_FLATTEN
#endif
```

Expands to `__attribute__((flatten))` where `EMBED_HAS_ATTRIBUTE(flatten)` is not zero.

> **Note:** Put this on a function, and GCC or clang puts each call of that function in line. This includes the bodies that their size heuristic would skip. [`EMBED_INLINE`](#EMBED_INLINE) goes on the callee. This macro goes on the caller.

> **Note:** Each call site of the marked function holds the code put in line. Put it on one hot function.

> _**Warning:**_ The bodies of the calls must be visible. Without link-time optimization this does nothing across translation units.

> _**Warning:**_ Expands to nothing where `EMBED_HAS_ATTRIBUTE(flatten)` is 0. The code stays correct. It can run slower.

### `EMBED_UNROLL` { #EMBED_UNROLL }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_UNROLL(count_) _Pragma(EMBED_DIAGNOSTIC_STRING(unroll count_))
#elif defined(__clang__)
#define EMBED_UNROLL(count_) _Pragma(EMBED_DIAGNOSTIC_STRING(clang loop unroll_count(count_)))
#elif defined(__GNUC__)
#define EMBED_UNROLL(count_) _Pragma(EMBED_DIAGNOSTIC_STRING(GCC unroll count_))
#else
#define EMBED_UNROLL(count_)
#endif
```

Expands to the pragma that unrolls the next loop `count_` times, in the form of each compiler.

- `[in]`: `count_` Integral constant expression: the copies of the body in each pass of the unrolled loop. A template parameter works, because the compiler reads the pragma where the loop is.

> **Note:** Put this on the line before a for, while or do. The device pass of nvcc reads `unroll`, clang reads `clang loop unroll_count`, and GCC reads `GCC unroll`. The pragma changes no result of the loop.

> **Note:** A loop of a fixed count under the hint becomes straight code. GCC and clang can then merge byte loads and shifts into one load of a word. GCC at -O2 does not unroll such a loop of its own accord.

> **Note:** The device pass keys on `__CUDA_ARCH__` and not on `__CUDACC__`. The host pass of nvcc goes to the host compiler, and GCC does not know the plain `unroll` pragma.

> _**Warning:**_ Expands to nothing on a compiler with none of the three. The code stays correct. It can run slower.

### `EMBED_ENUM_BYTE` { #EMBED_ENUM_BYTE }

```c
#if defined(__clang__) && defined(_MSC_VER)
#define EMBED_ENUM_BYTE(name_, ...) \
    typedef enum : unsigned char \
    { \
        __VA_ARGS__ \
    } name_
#elif EMBED_HAS_ATTRIBUTE(packed)
#define EMBED_ENUM_BYTE(name_, ...) \
    typedef enum __attribute__((packed)) \
    { \
        __VA_ARGS__ \
    } name_
#elif defined(__cplusplus)
#define EMBED_ENUM_BYTE(name_, ...) \
    typedef enum : unsigned char \
    { \
        __VA_ARGS__ \
    } name_
#else
#define EMBED_ENUM_BYTE(name_, ...) \
    enum \
    { \
        __VA_ARGS__ \
    }; \
    typedef unsigned char name_
#endif
```

Declares `name_` as a one-byte enumeration of the enumerators given, on each compiler.

- `[in]`: `name_` The name of the type.
- `[in]`: ... The enumerators, as the braces of an enum hold them.

> **Note:** Where the compiler can pin an enum to one byte, `name_` is that enum. Then the compiler still checks a switch on it, or a value of another enum.

> **Note:** Clang on the MSVC ABI and C++ take the fixed type `: unsigned char`. C++11 made that form standard, and clang takes it in C as the C23 form.

> **Note:** Clang on the MSVC ABI also accepts the packed attribute, but it retains the enum as wide as an int, as MSVC does. So that arm takes the fixed type before it looks for the attribute. Each other compiler with the packed attribute takes the attribute.

> **Note:** Where the compiler cannot pin an enum, MSVC's C among them, the enumerators become constants and `name_` is an unsigned char. The width is one byte either way. A struct that holds `name_` has the same layout on each compiler.

> _**Warning:**_ An enumerator above 255 or below 0 fails the build on the arms of the fixed type. It widens the enum on the attribute arm. On the unsigned char arm, a store cuts it to a byte. `embed_types`.h declares a probe and asserts its size. That assertion also finds a compiler that accepts the attribute and ignores it.

### `EMBED_ALIGN` { #EMBED_ALIGN }

```c
#if EMBED_HAS_ATTRIBUTE(aligned)
#define EMBED_ALIGN(bytes_) __attribute__((aligned(bytes_)))
#elif defined(_MSC_VER)
#if defined(__cplusplus)
#define EMBED_ALIGN(bytes_) alignas(bytes_)
#else
#define EMBED_ALIGN(bytes_) _Alignas(bytes_)
#endif
#else
#define EMBED_ALIGN(bytes_)
#endif
```

Expands to `__attribute__((aligned(bytes_)))` where `EMBED_HAS_ATTRIBUTE(aligned)` is not zero.

- `[in]`: `bytes_` The alignment that the attribute takes.

> **Note:** This macro works both ways. It can raise the alignment of an object above its natural alignment, or lower it to 1. [`EMBED_RAW`](#EMBED_RAW) uses the form that lowers it to 1.

> _**Warning:**_ Expands to nothing where `EMBED_HAS_ATTRIBUTE(aligned)` is 0, and discards `bytes_`. Then an object that you mean to align more retains its natural alignment. A type that you mean to drop to alignment 1 also retains its natural alignment, and the code still reads it from any address.

### `EMBED_ALIAS` { #EMBED_ALIAS }

```c
#if EMBED_HAS_ATTRIBUTE(may_alias)
#define EMBED_ALIAS __attribute__((may_alias))
#else
#define EMBED_ALIAS
#endif
```

Expands to `__attribute__((may_alias))` where `EMBED_HAS_ATTRIBUTE(may_alias)` is not zero.

> **Note:** C lets a character type alias any object. A read of an eight-bit array through a word lvalue goes the other way, and C leaves that read undefined. This attribute on the word type gives the read a defined result.

> _**Warning:**_ Expands to nothing where `EMBED_HAS_ATTRIBUTE(may_alias)` is 0. Nothing diagnoses that. The code compiles, and the compiler can assume that the two accesses never touch the same memory.

### `EMBED_RAW` { #EMBED_RAW }

```c
#if EMBED_HAS_ATTRIBUTE(aligned)
#define EMBED_RAW EMBED_ALIGN(1) EMBED_ALIAS
#else
#define EMBED_RAW EMBED_ALIAS
#endif
```

Expands to `EMBED_ALIGN(1)` followed by [`EMBED_ALIAS`](#EMBED_ALIAS).

> **Note:** A read of a word from an address that is not a multiple of its width needs both attributes. `EMBED_ALIGN(1)` stops the compiler from an assumption about the alignment. [`EMBED_ALIAS`](#EMBED_ALIAS) lets the read reach bytes that another type owns. Either one alone leaves the access undefined.

> **Note:** This macro holds both attributes. If each declaration writes out the pair, the two can drift apart at the first edit of one.

> _**Warning:**_ Both warnings above apply here. Nothing diagnoses either failure.

### `EMBED_RAW_TYPE` { #EMBED_RAW_TYPE }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_RAW_TYPE(type_, name_) \
    _Pragma("pack(push, 1)") struct name_##_packed \
    { \
        type_ value; \
        __device__ operator type_() const \
        { \
            return value; \
        } \
        __device__ name_##_packed &operator=(type_ next) \
        { \
            value = next; \
            return *this; \
        } \
    }; \
    _Pragma("pack(pop)") typedef struct name_##_packed name_
#else
#define EMBED_RAW_TYPE(type_, name_) typedef type_ name_ EMBED_RAW
#endif
```

Defines `name_` as a type of `type_` that reads and writes at any address.

- `[in]`: `type_` The value type: an integer or the word.
- `[in]`: `name_` The name of the new type.

> **Note:** In C and in the host pass of nvcc, `name_` is `type_` with [`EMBED_RAW`](#EMBED_RAW).

> **Note:** In the device pass of nvcc, `name_` is a struct packed to 1 that holds one `type_`. The device faults on a word access at an address that is not a multiple of the word. Under cl, [`EMBED_RAW`](#EMBED_RAW) has no attribute there. The device pass reads and writes the packed struct a byte at a time. Its conversion gives the value, and its assignment takes one. So `*(const name_ *)at` and `*(name_ *)at = value` read and write as they do in C.

### `EMBED_HOST_DEVICE` { #EMBED_HOST_DEVICE }

```c
#if defined(__CUDACC__)
#define EMBED_HOST_DEVICE __host__ __device__
#else
#define EMBED_HOST_DEVICE
#endif
```

Expands to `__host__ __device__` under nvcc, and to nothing on other compilers.

> **Note:** A function with this macro compiles into each of the two passes of nvcc from one definition. Other compilers have one pass, and the function compiles into it. Each entry of `embed_atomic`.h and [`embed_lane`](embed_lane.md#embed_lane).h has this macro, so one source runs on the host and on the device.

> **Note:** Both arms define this macro.

### `EMBED_PASS_MEMORY` { #EMBED_PASS_MEMORY }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_PASS_MEMORY __device__
#else
#define EMBED_PASS_MEMORY
#endif
```

Expands to `__device__` in the device pass of nvcc, and to nothing in each other pass and on each other compiler.

> **Note:** An object at file scope with this macro lives in the memory of the pass that compiles it. The host pass gives it host memory, and the device pass gives it device memory. Host code reads the host copy, and a kernel reads the device copy, and each copy starts from the same initializer.

> **Note:** Write it on an object with internal linkage alone, after static. Under nvcc, the presence of a definition with external linkage must not depend on the pass. [`EMBED_PASS_OBJECT`](#EMBED_PASS_OBJECT) gives such an object a twin.

> **Note:** Both arms define this macro.

> _**Warning:**_ The two copies are two objects. A write in a kernel changes the device copy, and the host copy does not see it.

### `EMBED_PASS_NAME` { #EMBED_PASS_NAME }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_PASS_NAME(name_) name_##_device
#else
#define EMBED_PASS_NAME(name_) name_
#endif
```

The name of the twin of `name_` that the pass reads. It is `name_` in the host pass and on each other compiler. In the device pass of nvcc, it is `name_` with `_device` after it.

- `[in]`: `name_` The name of the object as the host reads it.

\*\*Returns:\*\* The name of the copy in the memory of the pass.

> **Note:** [`EMBED_PASS_OBJECT`](#EMBED_PASS_OBJECT) defines the two twins, and [`EMBED_PASS_DECLARE`](#EMBED_PASS_DECLARE) declares them. Each read of the object goes through this macro, and so a kernel reads the device twin.

### `EMBED_PASS_DECLARE` { #EMBED_PASS_DECLARE }

```c
#if defined(__CUDACC__)
#define EMBED_PASS_DECLARE(type_, name_, extent_) \
    extern type_ name_ extent_; \
    extern __device__ type_ name_##_device extent_
#else
#define EMBED_PASS_DECLARE(type_, name_, extent_) extern type_ name_ extent_
#endif
```

Declares an object with external linkage, and under nvcc its device twin with it.

- `[in]`: `type_` The type of the object, its qualifiers with it.
- `[in]`: `name_` The name of the object as the host reads it.
- `[in]`: `extent_` The array extent in brackets, or nothing for an object that is not an array.

> **Note:** Under nvcc the twin is `__device__`, with `_device` after `name_`. Both twins exist in both passes, as nvcc needs of a name with external linkage. Each other compiler declares `name_` alone.

### `EMBED_PASS_OBJECT` { #EMBED_PASS_OBJECT }

```c
#if defined(__CUDACC__)
#define EMBED_PASS_OBJECT(type_, name_, extent_, ...) \
    type_ name_ extent_ = __VA_ARGS__; \
    __device__ type_ name_##_device extent_ = __VA_ARGS__
#else
#define EMBED_PASS_OBJECT(type_, name_, extent_, ...) type_ name_ extent_ = __VA_ARGS__
#endif
```

Defines an object with external linkage from one initializer, and under nvcc its device twin from the same initializer.

- `[in]`: `type_` The type of the object, its qualifiers with it.
- `[in]`: `name_` The name of the object as the host reads it.
- `[in]`: `extent_` The array extent in brackets, or nothing for an object that is not an array.
- `[in]`: ... The initializer.

> **Note:** The initializer appears once at the definition, and so the two twins cannot differ.

> **Note:** Each other compiler defines `name_` alone.

### `EMBED_PASS_LOCAL` { #EMBED_PASS_LOCAL }

```c
#if defined(__CUDACC__)
#define EMBED_PASS_LOCAL(type_, name_, ...) static EMBED_PASS_MEMORY type_ name_ = __VA_ARGS__
#else
#define EMBED_PASS_LOCAL(type_, name_, ...) type_ name_ = __VA_ARGS__
#endif
```

Defines an object at file scope whose initializer names an object of the pass that reads it.

- `[in]`: `type_` The type of the object, its qualifiers with it.
- `[in]`: `name_` The name of the object, which host code and a kernel both read.
- `[in]`: ... The initializer, which names other objects through [`EMBED_PASS_NAME`](#EMBED_PASS_NAME).

> **Note:** Under nvcc the object is static, with [`EMBED_PASS_MEMORY`](#EMBED_PASS_MEMORY), and so each pass has its own copy with its own initializer. Host code and a kernel then read the object by one name.

> **Note:** Each other compiler defines the object with external linkage, as a plain definition does.

> _**Warning:**_ Under nvcc the object is local to its unit, and a declaration of it in another unit names no definition.

### `EMBED_RESTRICT` { #EMBED_RESTRICT }

```c
#if defined(__CUDACC__)
#define EMBED_RESTRICT __restrict__
#elif defined(__cplusplus)
#define EMBED_RESTRICT __restrict
#else
#define EMBED_RESTRICT restrict
#endif
```

Expands to the restrict qualifier of the language: `restrict` in C, `__restrict__` under nvcc, and `__restrict` in other C++.

> **Note:** No revision of C++ has restrict. nvcc reads a bare restrict as a name, and the declaration of the pointer then fails. Each C++ compiler here has its own form of the qualifier, with the effect it has in C.

> **Note:** All three arms define this macro.

> _**Warning:**_ A pointer with this macro must be the only path to the memory that it reaches while it lives. Nothing diagnoses a second path, and the compiler can then reorder the accesses of the two.

### `EMBED_ALIGNOF` { #EMBED_ALIGNOF }

```c
#if defined(__cplusplus)
#define EMBED_ALIGNOF(type_) alignof(type_)
#else
#define EMBED_ALIGNOF(type_) _Alignof(type_)
#endif
```

Expands to the alignment of `type_`: `_Alignof(type_)` in C, and `alignof(type_)` in C++.

- `[in]`: `type_` The type.

\*\*Returns:\*\* The alignment of `type_` in bytes, a constant expression of type `size_t`.

> **Note:** C++ has no `_Alignof`. Its alignof gives the same value.

> **Note:** Both arms define this macro.

### `EMBED_HAS_VECTOR_SIZE` { #EMBED_HAS_VECTOR_SIZE }

```c
#if EMBED_HAS_ATTRIBUTE(vector_size)
#define EMBED_HAS_VECTOR_SIZE 1
#else
#define EMBED_HAS_VECTOR_SIZE 0
#endif
```

Set to 1 where `EMBED_HAS_ATTRIBUTE(vector_size)` is not zero, else 0.

> **Note:** The `vector_size` attribute on a scalar type makes a type that the compiler retains in a vector register. The plain operators then run over each element at once. The lane header takes its vector arm where this macro is 1, and its portable arm where it is 0.

> **Note:** Both arms define this macro. Test it with `#if`.

### `EMBED_VECTOR` { #EMBED_VECTOR }

```c
#if EMBED_HAS_VECTOR_SIZE
#define EMBED_VECTOR(bytes_) __attribute__((vector_size(bytes_)))
#else
#define EMBED_VECTOR(bytes_)
#endif
```

Expands to `__attribute__((vector_size(bytes_)))` where [`EMBED_HAS_VECTOR_SIZE`](#EMBED_HAS_VECTOR_SIZE) is 1.

- `[in]`: `bytes_` The width of the vector in bytes, a power of two and a multiple of the size of the scalar.

> _**Warning:**_ Expands to nothing where [`EMBED_HAS_VECTOR_SIZE`](#EMBED_HAS_VECTOR_SIZE) is 0, and discards `bytes_`: the type is the scalar alone. A declaration that needs the width tests [`EMBED_HAS_VECTOR_SIZE`](#EMBED_HAS_VECTOR_SIZE) first. On the other arm it declares a struct of the elements, as [`embed_lane`](embed_lane.md#embed_lane).h does.

### `EMBED_VECTOR_REGISTER_BITS` { #EMBED_VECTOR_REGISTER_BITS }

```c
#if defined(__AVX512F__)
#define EMBED_VECTOR_REGISTER_BITS 512
#elif defined(__AVX2__)
#define EMBED_VECTOR_REGISTER_BITS 256
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && (_M_IX86_FP >= 2)) || defined(__ARM_NEON) || defined(__aarch64__) || defined(_M_ARM64)
#define EMBED_VECTOR_REGISTER_BITS 128
#else
#define EMBED_VECTOR_REGISTER_BITS 0
#endif
```

The width in bits of the widest vector register that the target compiles for. It is 512 under AVX-512, 256 under AVX2, 128 under SSE2 or NEON, and 0 where the target has none.

> **Note:** The compiler defines a macro for each instruction set that it emits, and this value comes from those macros. The build supplies no width of its own here. A flag that turns on an instruction set changes this value with it. The lane header derives the width of the lane from this value where the build does not define one.

> **Note:** Both arms define this macro. Test it with `#if`.

### `EMBED_TARGET_HOST` { #EMBED_TARGET_HOST }

```c
#define EMBED_TARGET_HOST 1
```

The class of a CPU host.

### `EMBED_TARGET_DEVICE` { #EMBED_TARGET_DEVICE }

```c
#define EMBED_TARGET_DEVICE 2
```

The class of the device pass of CUDA.

### `EMBED_TARGET_EMBEDDED` { #EMBED_TARGET_EMBEDDED }

```c
#define EMBED_TARGET_EMBEDDED 3
```

The class of an embedded target.

### `EMBED_TARGET` { #EMBED_TARGET }

```c
#if !defined(EMBED_TARGET)
#if defined(__CUDA_ARCH__)
#define EMBED_TARGET EMBED_TARGET_DEVICE
#elif EMBED_VECTOR_REGISTER_BITS > 0
#define EMBED_TARGET EMBED_TARGET_HOST
#else
#define EMBED_TARGET EMBED_TARGET_EMBEDDED
#endif
#endif
EMBED_STATIC_ASSERT((EMBED_TARGET == EMBED_TARGET_HOST) || (EMBED_TARGET == EMBED_TARGET_DEVICE) ||
                        (EMBED_TARGET == EMBED_TARGET_EMBEDDED),
                    "EMBED_TARGET must be EMBED_TARGET_HOST, EMBED_TARGET_DEVICE or EMBED_TARGET_EMBEDDED");
```

The class of the target: [`EMBED_TARGET_HOST`](#EMBED_TARGET_HOST), [`EMBED_TARGET_DEVICE`](#EMBED_TARGET_DEVICE) or [`EMBED_TARGET_EMBEDDED`](#EMBED_TARGET_EMBEDDED). A build can set its own class before this header.

> **Note:** [`EMBED_VECTOR_REGISTER_BITS`](#EMBED_VECTOR_REGISTER_BITS) is the boundary. The device pass of CUDA is a device. Each other target with a vector register is a host, and a target with none is an embedded target.

> **Note:** The defaults of the turnstile and the stored form of a 64-bit count come from this class.

> **Note:** Both arms define this macro. Test it with `#if`.

### `EMBED_ATOMIC_ARM` { #EMBED_ATOMIC_ARM }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_ATOMIC_ARM 1
#elif !defined(__cplusplus) && !defined(__STDC_NO_ATOMICS__)
#define EMBED_ATOMIC_ARM 2
#elif EMBED_GNU_ATTRIBUTES
#define EMBED_ATOMIC_ARM 3
#elif defined(_MSC_VER)
#define EMBED_ATOMIC_ARM 4
#else
#define EMBED_ATOMIC_ARM 0
#endif
```

The arm of the atomics, from 0 to 4.

> **Note:** 1 is CUDA's device atomics, 2 is C11 atomics, 3 is the GCC and clang builtins, and 4 is MSVC's interlocked intrinsics. 0 is a target with none of the four.

> **Note:** Each arm defines this macro. Test it with `#if`. Under nvcc the host pass and the device pass each read this header, and each selects its own arm over the same word.

> **Note:** `embed_atomic`.h includes the header of the arm, and stops the build at an `#error` where this macro is 0. Each other header builds on a target with no atomics.

### `EMBED_HAS_BYTE_MASK_256` { #EMBED_HAS_BYTE_MASK_256 }

```c
#if defined(__AVX2__) && EMBED_HAS_BUILTIN(__builtin_ia32_pmovmskb256)
#define EMBED_HAS_BYTE_MASK_256 1
#else
#define EMBED_HAS_BYTE_MASK_256 0
#endif
```

Set to 1 where the target runs AVX2 and the compiler has the builtin for the mask of 32 bytes, else 0. The builtin reads the sign bit of each byte into an integer.

> **Note:** The builtin is the compiler's own name for the instruction, and it needs no vendor header. A byte compare of two vectors of 32 bytes sets each equal byte to all ones. This builtin then reads those bytes into one bit for each byte, in one instruction.

> **Note:** Both arms define this macro. Test it with `#if`.

### `EMBED_BYTE_MASK_256` { #EMBED_BYTE_MASK_256 }

```c
#if EMBED_HAS_BYTE_MASK_256
#define EMBED_BYTE_MASK_256(chars_) __builtin_ia32_pmovmskb256(chars_)
#else
#define EMBED_BYTE_MASK_256(chars_) 0
#endif
```

The sign bits of 32 bytes as an int, bit 0 from the first byte, where [`EMBED_HAS_BYTE_MASK_256`](#EMBED_HAS_BYTE_MASK_256) is 1.

- `[in]`: `chars_` A vector of 32 char.

> _**Warning:**_ Expands to 0 where [`EMBED_HAS_BYTE_MASK_256`](#EMBED_HAS_BYTE_MASK_256) is 0, and discards `chars_`. A use tests the flag first and takes another arm where it is 0, as [`embed_lane`](embed_lane.md#embed_lane).h does.

### `EMBED_HAS_BYTE_MASK_128` { #EMBED_HAS_BYTE_MASK_128 }

```c
#if defined(__SSE2__) && EMBED_HAS_BUILTIN(__builtin_ia32_pmovmskb128)
#define EMBED_HAS_BYTE_MASK_128 1
#else
#define EMBED_HAS_BYTE_MASK_128 0
#endif
```

Set to 1 where the target runs SSE2 and the compiler has the builtin for the mask of 16 bytes, else 0. The builtin reads the sign bit of each byte into an integer.

> **Note:** Both arms define this macro. Test it with `#if`.

### `EMBED_BYTE_MASK_128` { #EMBED_BYTE_MASK_128 }

```c
#if EMBED_HAS_BYTE_MASK_128
#define EMBED_BYTE_MASK_128(chars_) __builtin_ia32_pmovmskb128(chars_)
#else
#define EMBED_BYTE_MASK_128(chars_) 0
#endif
```

The sign bits of 16 bytes as an int, bit 0 from the first byte, where [`EMBED_HAS_BYTE_MASK_128`](#EMBED_HAS_BYTE_MASK_128) is 1.

- `[in]`: `chars_` A vector of 16 char.

> _**Warning:**_ Expands to 0 where [`EMBED_HAS_BYTE_MASK_128`](#EMBED_HAS_BYTE_MASK_128) is 0, and discards `chars_`. A use tests the flag first and takes another arm where it is 0, as [`embed_lane`](embed_lane.md#embed_lane).h does.

### `EMBED_UNUSED` { #EMBED_UNUSED }

```c
#if EMBED_HAS_ATTRIBUTE(unused)
#define EMBED_UNUSED __attribute__((unused))
#else
#define EMBED_UNUSED
#endif
```

Expands to `__attribute__((unused))` where `EMBED_HAS_ATTRIBUTE(unused)` is not zero.

> **Note:** Put this on a definition that the code can leave with no reference. A static definition in a header goes into each translation unit that includes it. A unit that never uses its copy gives a warning.

> _**Warning:**_ Expands to nothing where `EMBED_HAS_ATTRIBUTE(unused)` is 0. Then the warning comes back. The code stays correct.

### `EMBED_WEAK_LINKAGE` { #EMBED_WEAK_LINKAGE }

```c
#if defined(__cplusplus)
#define EMBED_WEAK_LINKAGE extern "C"
#else
#define EMBED_WEAK_LINKAGE
#endif
```

Expands to `extern "C"` where the compiler defines `__cplusplus`, and to nothing in C.

> **Note:** A weak default has the name of C in each language. The alternate name of the MSVC linker is a name of C, and so is the name that a C unit calls. A C++ compiler mangles a name that has no C linkage.

> **Note:** A const object at file scope of C++ has internal linkage where no declaration of it comes first. C linkage gives it external linkage, as C gives it.

> **Note:** Both arms define this macro.

### `EMBED_EXTERN_LINKAGE` { #EMBED_EXTERN_LINKAGE }

```c
#if defined(__cplusplus)
#define EMBED_EXTERN_LINKAGE extern "C"
#else
#define EMBED_EXTERN_LINKAGE extern
#endif
```

Expands to `extern "C"` where the compiler defines `__cplusplus`, and to `extern` in C.

> **Note:** It starts a declaration of an object that is not a definition. A declaration directly in a linkage specification of C++ has the extern specifier, so `extern "C"` alone declares the object.

> **Note:** Both arms define this macro.

### `EMBED_WEAK` { #EMBED_WEAK }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_WEAK EMBED_WEAK_LINKAGE
#elif EMBED_HAS_ATTRIBUTE(weak)
#define EMBED_WEAK EMBED_WEAK_LINKAGE __attribute__((weak))
#else
#define EMBED_WEAK EMBED_WEAK_LINKAGE
#endif
```

Expands to `__attribute__((weak))` where `EMBED_HAS_ATTRIBUTE(weak)` is not zero, with [`EMBED_WEAK_LINKAGE`](#EMBED_WEAK_LINKAGE) ahead of it on each arm.

> **Note:** The linker takes a strong definition of a name before a weak one. With no strong definition, the weak one links. So a default can ship here, and a port can replace it with no edit to this file.

> **Note:** [`EMBED_WEAK_LINKAGE`](#EMBED_WEAK_LINKAGE) gives the default C linkage in C++, the language nvcc compiles. In C it expands to nothing.

> **Note:** Expands to [`EMBED_WEAK_LINKAGE`](#EMBED_WEAK_LINKAGE) alone in the device pass of nvcc. Device code has no weak symbol, and the device linker reads each member of a library. [`EMBED_WEAK_NAME`](#EMBED_WEAK_NAME) gives the default a name of its own there, and a program that reaches the name from a kernel defines it for the device.

> _**Warning:**_ Expands to [`EMBED_WEAK_LINKAGE`](#EMBED_WEAK_LINKAGE) alone where `EMBED_HAS_ATTRIBUTE(weak)` is 0. The default then has ordinary external linkage. A replacement becomes a duplicate symbol, and the link fails.

### `EMBED_WEAK_NAME` { #EMBED_WEAK_NAME }

```c
#if defined(__CUDA_ARCH__) || (!EMBED_HAS_ATTRIBUTE(weak) && defined(_MSC_VER))
#define EMBED_WEAK_NAME(name_) name_##_default
#else
#define EMBED_WEAK_NAME(name_) name_
#endif
```

The name of the definition of a weak default. It is `name_` itself where `EMBED_HAS_ATTRIBUTE(weak)` is not zero, and `name_` with `_default` after it under MSVC without the attribute.

- `[in]`: `name_` The name that callers reach and that a port defines.

\*\*Returns:\*\* The name of the definition of the default.

> **Note:** The MSVC linker has no weak definition. Its /alternatename option gives a second name to a name that no unit defines. So the default is under the second name. A port that defines `name_` then wins, with no duplicate. [`EMBED_WEAK_DEFAULT`](#EMBED_WEAK_DEFAULT) emits that alternate name.

> **Note:** Write both at the default: `EMBED_WEAK_DEFAULT(name_)` at file scope, then the definition with [`EMBED_WEAK`](#EMBED_WEAK) and `EMBED_WEAK_NAME(name_)`.

> **Note:** In the device pass of nvcc the default is `name_` with `_default` after it, on each host compiler. A call by `name_` in device code then reaches the definition of the program alone. A program that calls `name_` from a kernel defines it with [`EMBED_HOST_DEVICE`](#EMBED_HOST_DEVICE), as it defines the hooks of `embed_turnstile`.h. A build with no definition fails at the device link, which names it.

> _**Warning:**_ Under MSVC, a call to the default by `name_` in the unit that defines it goes through the linker, and never in line.

> _**Warning:**_ Where the host compiler of nvcc has the weak attribute, the two passes give the default two names. The host pass names it `name_`, and the device pass names it `name_` with `_default` after it. Under cl, the host compiler of nvcc on Windows, the two passes give the same name.

### `EMBED_WEAK_DEFAULT` { #EMBED_WEAK_DEFAULT }

```c
#if defined(__CUDA_ARCH__)
#define EMBED_WEAK_DEFAULT(name_)
#elif !EMBED_HAS_ATTRIBUTE(weak) && defined(_MSC_VER) && defined(_M_IX86)
#define EMBED_WEAK_DEFAULT(name_) __pragma(comment(linker, "/alternatename:_" #name_ "=_" #name_ "_default"))
#elif !EMBED_HAS_ATTRIBUTE(weak) && defined(_MSC_VER)
#define EMBED_WEAK_DEFAULT(name_) __pragma(comment(linker, "/alternatename:" #name_ "=" #name_ "_default"))
#else
#define EMBED_WEAK_DEFAULT(name_)
#endif
```

Emits the alternate name of the linker for a weak default under MSVC without the weak attribute, and nothing on other compilers.

- `[in]`: `name_` The name that callers reach and that a port defines.

> **Note:** A C symbol on 32-bit x86 has an underscore at its start, and the linker reads the decorated names. So the x86 arm adds one underscore to each side.

> **Note:** Expands to nothing in the device pass of nvcc. The device linker has no alternate name, and the device form of `name_` is the program's to define, as [`EMBED_WEAK_NAME`](#EMBED_WEAK_NAME) states.

### `EMBED_WEAK_ZERO` { #EMBED_WEAK_ZERO }

```c
#if defined(__GNUC__) && !defined(__clang__) && !defined(__cplusplus) && EMBED_HAS_ATTRIBUTE(common)
#define EMBED_WEAK_ZERO(type_, name_) __attribute__((common)) type_ name_;
#else
#define EMBED_WEAK_ZERO(type_, name_) \
    EMBED_WEAK_DEFAULT(name_) \
    EMBED_EXTERN_LINKAGE type_ name_; \
    EMBED_WEAK type_ EMBED_WEAK_NAME(name_) = 0;
#endif
```

Defines an object of C that has zero as its default, and that a definition in another unit replaces.

- `[in]`: `type_` The type of the object.
- `[in]`: `name_` The name that callers read and that a program defines.

> **Note:** GCC does not read a weak const object correctly. At -O2 it folds the default into each read that comes after the definition in its unit, on every target, and g++ does the same. MinGW GCC can also read a wrong address. So under GCC the object of C is a common symbol. The linker gives the common symbol zero, and a definition in another unit replaces it. C++ has no common symbol, so a unit of C++ that reads the object takes its default from a unit of C.

> **Note:** On other compilers the object is a weak default, as [`EMBED_WEAK_DEFAULT`](#EMBED_WEAK_DEFAULT) and [`EMBED_WEAK`](#EMBED_WEAK) give.

> **Note:** On other compilers a declaration of `name_` comes before the default. Under MSVC and in the device pass of nvcc, the default has the name of [`EMBED_WEAK_NAME`](#EMBED_WEAK_NAME). The declaration then lets the unit read `name_`.

> _**Warning:**_ A common symbol has no initializer. The default can only be zero.

### `EMBED_DIAGNOSTIC_STRING` { #EMBED_DIAGNOSTIC_STRING }

```c
#define EMBED_DIAGNOSTIC_STRING(text_) #text_
```

Expands to `#text_`.

- `[in]`: `text_` The tokens to make into a string.

\*\*Returns:\*\* `text_` as a string literal.

> **Note:** [`EMBED_DIAGNOSTIC_IGNORE`](#EMBED_DIAGNOSTIC_IGNORE) and [`EMBED_UNROLL`](#EMBED_UNROLL) call this macro. `_Pragma` takes a string literal, and this macro makes the full pragma line into one.

> **Note:** This macro is above the compiler arms below. A definition in each arm would put two copies in the file, and they would drift at the first edit of one.

### `EMBED_CAT_` { #EMBED_CAT_ }

```c
#define EMBED_CAT_(left_, right_) left_##right_
```

Expands to `left_`#`#right_`.

- `[in]`: `left_` Left operand of ##.
- `[in]`: `right_` Right operand of ##.

\*\*Returns:\*\* The single token that `left_` and `right_` make together.

> **Note:** [`EMBED_CAT`](#EMBED_CAT) calls this macro. ## does not expand its own operands, and [`EMBED_CAT`](#EMBED_CAT) expands them before it gives them to this macro. Call [`EMBED_CAT`](#EMBED_CAT) when either operand is itself a macro.

### `EMBED_CAT` { #EMBED_CAT }

```c
#define EMBED_CAT(left_, right_) EMBED_CAT_(left_, right_)
```

Expands to [`EMBED_CAT_`](#EMBED_CAT_)(`left_`, `right_`).

- `[in]`: `left_` Left operand, forwarded to [`EMBED_CAT_`](#EMBED_CAT_).
- `[in]`: `right_` Right operand, forwarded to [`EMBED_CAT_`](#EMBED_CAT_).

\*\*Returns:\*\* The single token that `left_` and `right_` make together.

> **Note:** This expands its arguments first, then [`EMBED_CAT_`](#EMBED_CAT_) pastes the results. A macro operand reaches [`EMBED_CAT_`](#EMBED_CAT_) as its value.

> **Note:** The types of each word width paste their width onto a stem, as [`embed_word`](embed_types.md#embed_word) does with [`EMBED_WORD_BITS`](embed_types.md#EMBED_WORD_BITS). [`EMBED_TABLE_LAYOUT`](embed_dispatch_layout.md#EMBED_TABLE_LAYOUT) builds an `EMBED_TABLE_SLOTS_`&lt;n&gt; name from the count of [`EMBED_NARG`](embed_dispatch_layout.md#EMBED_NARG).

### `EMBED_DIAGNOSTIC_PUSH` { #EMBED_DIAGNOSTIC_PUSH }

```c
#if defined(__clang__)
#define EMBED_DIAGNOSTIC_PUSH _Pragma("clang diagnostic push")
#elif defined(__GNUC__)
#define EMBED_DIAGNOSTIC_PUSH _Pragma("GCC diagnostic push")
#else
#define EMBED_DIAGNOSTIC_PUSH
#endif
```

Expands to `_Pragma("clang diagnostic push")` where the compiler defines `__clang__`.

> **Note:** This macro saves the current diagnostic state. Without a save ahead of it, an [`EMBED_DIAGNOSTIC_IGNORE`](#EMBED_DIAGNOSTIC_IGNORE) stays in force to the end of the translation unit. Put each [`EMBED_DIAGNOSTIC_IGNORE`](#EMBED_DIAGNOSTIC_IGNORE) between this macro and [`EMBED_DIAGNOSTIC_POP`](#EMBED_DIAGNOSTIC_POP).

Expands to `_Pragma("GCC diagnostic push")` where the compiler defines `__GNUC__` and not `__clang__`.

> **Note:** This macro is the GCC form of the clang push above. See that block for where to put [`EMBED_DIAGNOSTIC_IGNORE`](#EMBED_DIAGNOSTIC_IGNORE).

Expands to nothing where the compiler defines neither `__clang__` nor `__GNUC__`.

> **Note:** A compiler with no diagnostic pragma has no state to save. The code that calls these macros retains the same push, ignore, and pop shape on each compiler, and this arm costs nothing.

### `EMBED_DIAGNOSTIC_POP` { #EMBED_DIAGNOSTIC_POP }

```c
#if defined(__clang__)
#define EMBED_DIAGNOSTIC_POP _Pragma("clang diagnostic pop")
#elif defined(__GNUC__)
#define EMBED_DIAGNOSTIC_POP _Pragma("GCC diagnostic pop")
#else
#define EMBED_DIAGNOSTIC_POP
#endif
```

Expands to `_Pragma("clang diagnostic pop")` where the compiler defines `__clang__`.

> **Note:** This macro restores the state that [`EMBED_DIAGNOSTIC_PUSH`](#EMBED_DIAGNOSTIC_PUSH) saved, and that ends the suppression. Without it, the suppression runs to the end of the translation unit. Nothing reports that, because the suppressed warning is the warning that would report it.

Expands to `_Pragma("GCC diagnostic pop")` where the compiler defines `__GNUC__` and not `__clang__`.

> **Note:** This macro is the GCC form of the clang pop above. See that block for what occurs without it.

Expands to nothing where the compiler defines neither `__clang__` nor `__GNUC__`.

> **Note:** This macro pairs with [`EMBED_DIAGNOSTIC_PUSH`](#EMBED_DIAGNOSTIC_PUSH). That macro also expands to nothing on this arm.

### `EMBED_DIAGNOSTIC_IGNORE` { #EMBED_DIAGNOSTIC_IGNORE }

```c
#if defined(__clang__)
#define EMBED_DIAGNOSTIC_IGNORE(warning_) _Pragma(EMBED_DIAGNOSTIC_STRING(clang diagnostic ignored warning_))
#elif defined(__GNUC__)
#define EMBED_DIAGNOSTIC_IGNORE(warning_) _Pragma(EMBED_DIAGNOSTIC_STRING(GCC diagnostic ignored warning_))
#else
#define EMBED_DIAGNOSTIC_IGNORE(warning_)
#endif
```

Expands to a clang pragma that ignores the named warning.

- `[in]`: `warning_` Warning name as a string literal, such as "`-Wpadded`".

> **Note:** This macro turns off exactly one warning. See [`EMBED_DIAGNOSTIC_PUSH`](#EMBED_DIAGNOSTIC_PUSH) for where to put it.

> **Note:** [`EMBED_DIAGNOSTIC_STRING`](#EMBED_DIAGNOSTIC_STRING) makes the full pragma text into a string, `warning_` with it.

Expands to a GCC pragma that ignores the named warning.

- `[in]`: `warning_` Warning name as a string literal, such as "`-Wpadded`".

> **Note:** The compiler takes this arm where it defines `__GNUC__` and not `__clang__`.

> **Note:** This macro turns off exactly one warning. See [`EMBED_DIAGNOSTIC_PUSH`](#EMBED_DIAGNOSTIC_PUSH) for where to put it.

Expands to nothing where the compiler defines neither `__clang__` nor `__GNUC__`.

- `[in]`: `warning_` Warning name as a string literal, which this arm discards.

> _**Warning:**_ This arm does not stop the warning. A compiler that raises it still reports it. A report is the safe direction.

### `EMBED_BUILD_WARNING` { #EMBED_BUILD_WARNING }

```c
#if defined(__clang__) || defined(__GNUC__)
#define EMBED_BUILD_WARNING(text_) _Pragma(EMBED_DIAGNOSTIC_STRING(GCC warning text_))
#elif defined(_MSC_VER)
#define EMBED_BUILD_WARNING(text_) __pragma(message(text_))
#else
#define EMBED_BUILD_WARNING(text_)
#endif
```

Expands to a pragma that gives `text_` as a warning of the build, where the compiler defines `__clang__` or `__GNUC__`.

- `[in]`: `text_` The warning as a string literal.

> **Note:** A header uses this macro in place of `#warning`. MSVC rejects `#warning` in each group, and a group that the build skips is no exception. A pragma that MSVC does not know is not an error.

Expands to a pragma that gives `text_` as a message of the build, where the compiler is MSVC.

- `[in]`: `text_` The warning as a string literal.

> **Note:** MSVC has no pragma for a warning, and its message pragma writes the text to the output of the build.

Expands to nothing where the compiler is none of clang, GCC and MSVC.

- `[in]`: `text_` The warning as a string literal, which this arm discards.

> _**Warning:**_ The build gives no warning on this arm. The value that the warning names still applies.

### `EMBED_BIG_ENDIAN` { #EMBED_BIG_ENDIAN }

```c
#ifndef EMBED_BIG_ENDIAN
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define EMBED_BIG_ENDIAN 1
#else
#define EMBED_BIG_ENDIAN 0
#endif
#endif
```

Set to 1 where `__BYTE_ORDER__` and `__ORDER_BIG_ENDIAN__` both have a value and the two are equal, 0 otherwise.

> **Note:** A consumer that reads or writes values of more than one byte, one byte at a time, branches on this macro. Nothing in this library reads it.

> _**Warning:**_ This header defines nothing where the build defines [`EMBED_BIG_ENDIAN`](#EMBED_BIG_ENDIAN) first. A compiler that defines neither `__BYTE_ORDER__` nor `__ORDER_BIG_ENDIAN__` falls to 0 here. For a big-endian target with such a compiler, set the macro on the command line.

### `EMBED_FAST_UNALIGNED_LOAD` { #EMBED_FAST_UNALIGNED_LOAD }

```c
#ifndef EMBED_FAST_UNALIGNED_LOAD
#if defined(__ARM_FEATURE_UNALIGNED)
#define EMBED_FAST_UNALIGNED_LOAD 1
#else
#define EMBED_FAST_UNALIGNED_LOAD 0
#endif
#endif
```

Set to 1 where the target loads a word from any address in one instruction, 0 otherwise.

> **Note:** An unaligned load compiles on any target through a type with [`EMBED_RAW`](#EMBED_RAW). This flag is 1 only where the target does that load in one instruction.

> **Note:** GCC and clang define `__ARM_FEATURE_UNALIGNED` on the targets that can do it. The option `-mno-unaligned-access` turns it off.

> **Note:** This macro names no target. The flag falls to 0 wherever that macro is absent, and 0 is the safe answer. A consumer that sees 0 takes the path one byte at a time, which is correct on each target.

> _**Warning:**_ This header defines nothing where the build defines [`EMBED_FAST_UNALIGNED_LOAD`](#EMBED_FAST_UNALIGNED_LOAD) first. Nothing in this library reads this flag.

### `EMBED_NULL` { #EMBED_NULL }

```c
#ifndef EMBED_NULL
#if defined(__cplusplus)
#define EMBED_NULL nullptr
#else
#define EMBED_NULL ((void *)0)
#endif
#endif
```

The null pointer of the platform.

> **Note:** A consumer writes [`EMBED_NULL`](#EMBED_NULL) where it means no address, and so the null pointer is the platform's, as each width here is.

> **Note:** C++ gives a pointer to void to no other pointer type. So the C++ arm, the one nvcc compiles, is nullptr. nullptr converts to each pointer type, as the C arm does in C.

> _**Warning:**_ This header defines nothing where the build defines [`EMBED_NULL`](#EMBED_NULL) first. A port to a part whose null pointer is not the address 0 defines it on the command line, and [`EMBED_NULL_ZERO_BITS`](#EMBED_NULL_ZERO_BITS) with it.

### `EMBED_NULL_ZERO_BITS` { #EMBED_NULL_ZERO_BITS }

```c
#ifndef EMBED_NULL_ZERO_BITS
#define EMBED_NULL_ZERO_BITS 1
#endif
```

Set to 1 where the null pointer is all zero bits, 0 otherwise.

> **Note:** A fill of zero bytes over a pointer leaves it null only where this is 1. A consumer that zeroes a table of pointers with one fill branches on this macro, and writes [`EMBED_NULL`](#EMBED_NULL) to each pointer where it is 0.

> **Note:** Each part that this library builds for has a null pointer of all zero bits.

> **Note:** This macro always has a value, 0 or 1. Test it with `#if`. `#ifdef` is true either way.

> _**Warning:**_ This header defines nothing where the build defines [`EMBED_NULL_ZERO_BITS`](#EMBED_NULL_ZERO_BITS) first.

## Assertions

### `(EMBED_NULL_ZERO_BITS == 0) || (EMBED_NULL_ZERO_BITS == 1)`

```c
EMBED_STATIC_ASSERT((EMBED_NULL_ZERO_BITS == 0) || (EMBED_NULL_ZERO_BITS == 1), "EMBED_NULL_ZERO_BITS must be 0 or 1");
```

Asserts that [`EMBED_NULL_ZERO_BITS`](#EMBED_NULL_ZERO_BITS) is 0 or 1, and so each test of it with `#if` has one of two answers.
