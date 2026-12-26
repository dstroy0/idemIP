# Where a symbol lives {#ref_api_map}

You saw `spat.from` in a diff. This page says which module it came from.

## The naming law

Every public function is:

```
mmgr_<infix>_<tail>
```

`<infix>` is the module's stem, which tells you a symbol's module without a lookup:

| symbol                | infix    | module              |
| --------------------- | -------- | ------------------- |
| `mmgr_spat_from`      | `spat`   | `spatium`           |
| `mmgr_scrut_has_zero` | `scrut`  | `verbum_scrutor`    |
| `mmgr_memor_cmp`      | `memor`  | `memoria_operor`    |
| `mmgr_cellul_len`     | `cellul` | `cellularum_laboro` |

`locus_carcerum` is the exception. Its public entries take their names from what they do and not from
the module, `mmgr_persistent_buf_alloc`, `mmgr_temporary_buf_alloc`, `mmgr_buf_available`. So there is
no `carcer` infix to read a module off. Reach them through a declared region's pools instead
(`prison.work.persistent_buf_alloc`), and that is how the header presents them.

And the dispatch table takes its name from the same stem, and so `spat.from` and `mmgr_spat_from` are the same
function reached two ways. See @ref concept_ns_idiom.

## Stem to module

| stem                                    | module                     | what it does                             |
| --------------------------------------- | -------------------------- | ---------------------------------------- |
| _(none, see above)_                     | `locus_carcerum`           | the double-ended region and its pools    |
| `anularis`                              | `memoria_anularis`         | SPSC ring, segment queue, loculus bitmap |
| `exter`                                 | `memoria_externa`          | DRAM against PSRAM placement             |
| `spat`                                  | `spatium`                  | a bounded view over caller memory        |
| `proxim`                                | `proximus_operor`          | unaligned, aligned and may-alias access  |
| `lane` / `mask` / `verbum`              | `verbum_scrutor`           | SWAR lane primitives                     |
| `memor`                                 | `memoria_operor`           | the `mem*` family                        |
| `cellul`                                | `cellularum_laboro`        | bounded string operations                |
| `verba`                                 | `verba_scribo`             | string and number writing                |
| `numer`                                 | `numeros_scribo`           | field-spec formatter                     |
| `muto`                                  | `transformo`               | decimal to binary scaling                |
| `fract`                                 | `fractio`                  | IEEE-754 field access                    |
| `clz`                                   | `clz`                      | leading zero count                       |
| `bitio`                                 | `bitorum_introitus_exitus` | bit writer                               |
| `byteio`                                | `octetus_introitus_exitus` | byte transfers, big end first            |
| `parva_extremitas` / `magna_extremitas` | `endian`                   | explicit byte order                      |
| `ascii`                                 | `ascii_persona_bitorum`    | character classes as bitmaps             |
| `ancorae`                               | `impensa_ancorae_acus`     | anchor cost tables for search            |
| `praet`                                 | `memoriam_praetereo`       | transfer submission, gated               |

## The exceptions

`verba_scribo/verba_linea.h` has no table. Its `mmgr_line_*` entries take a `VerbaLinea` and the
value as plain arguments, and the header includes `mmgr.h` alone. Therefore a C++ translation unit reaches
them without the designated initializers that the module's tables use.

`proximus_operor` has one table, `proxim`, and retains its three **strategies** apart in the entry
names instead. `load` and `put` do unaligned access, `al_load` and `al_put` do aligned access, and the
may-alias part is in the access types `mmgr_proxim_word_t` and `mmgr_aequus_word_t` inside the `.c`. Each
entry moves an `embed_word`. A merge of them is a miscompile the compiler cannot report, and so the names
retain them apart. `aequus` is a backend prefix inside the `.c`, and not a table that a caller reaches for.

`verbum_scrutor` splits the other way: three tables, `lane`, `mask`, `verbum`, over one module, named
for what each operates on, while every function retains the module's own `scrut` infix.

`pow5` has no stem because it exposes only data: the two tables of powers of five a decimal
conversion needs. See @ref qa_numeric for what it is for.

## Types

| prefix         | is                                                             |
| -------------- | -------------------------------------------------------------- |
| `mmgr_<stem>`  | a data type, `mmgr_span`, `mmgr_bitor`                         |
| `<Pascal>Cfg`  | the argument struct an entry takes, `SpatiumCfg`, `MemoriaCfg` |
| `<Pascal>Ctx`  | the state a module operates on, `CarcerCellBlock`              |
| `<Pascal>Ns`   | a dispatch table type, `SpatiumNs`, `ScrutLaneNs`              |
| `MMGR_<NAME>`  | a macro or a constant this library owns                        |
| `EMBED_<NAME>` | a macro or a constant from `embedded_types`                    |

Every entry takes one `const <Pascal>Cfg *`, built at the call site with `EMBED_CALL`. A module
whose state outlives a call names that state `<Pascal>Ctx` and the caller holds it. The cfg carries
a pointer to it and not the state itself.

## Finding it in the reference

- **API by module** groups every entity under the seven sections in @ref nav_modules.
- **Data Structures** lists every struct and typedef.
- **Files** lists every header with its include path, the path you actually write.

The search box indexes all three.

@note `tools/dev_env/names.tsv` is the machine-readable version of this page: the tools enforce the
law of names from that table.
