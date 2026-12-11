# Tier 1 optimizing passes (engine/dbt-opt) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: engine/dbt-opt"`
>
> Last distilled: 2026-12-11 (HEAD = 2c2bd7fe)
>
> Decisions on engine/dbt-opt made before it was split from engine/dbt keep their `engine/dbt` tags and live in `.agents/decisions/engine/dbt.md`: D6, D18, D26–D28, and the fast-loop parts of D4, D7, D15 and D21.

## Active

### D1: Tier 1 fast loops and hot traces have a dedicated `engine/dbt-opt` module

- **What**: `engine/dbt-opt` owns `core/engine/src/c/dbt_loop.c`, `core/engine/src/c/dbt_trace.c`, `core/engine/tests/dbt_loop.rs`, `core/engine/tests/dbt_trace.rs` and loop/trace-only declarations in `dbt_internal.h`, while single-block translation, code cache, dispatcher, memops, templates, disk images and pooling stay in `engine/dbt`.
- **Why**: Strip-mined fast loops (`dbt_loop.c`, 2,949 lines) and canonical-ABI hot multi-block traces (`dbt_trace.c`, 1,981 lines) form a distinct optimizing layer whose documentation pushed `engine/dbt.md` to 99.0% of one read.
- **Tradeoffs**: Pre-split fast-loop and trace decisions remain in `.agents/decisions/engine/dbt.md`, and changes spanning `dbt.c`/`dbt_cache.c`/`dbt_disk.c`/`dbt_translate.c`/`dbt_group.c` hook seams and `dbt_loop.c` or `dbt_trace.c` now read both `engine/dbt` and `engine/dbt-opt`.
- **Watch out**: Further growth in loop and trace optimization passes could eventually warrant separating `dbt_loop.c` and `dbt_trace.c` once `engine/dbt-opt.md` outgrows its ~50% headroom.
- **Source**: f89d75eb

### D2: Traces hoist multi-window, TLS and invariant `M_REG` bases, prioritize hinted sequential prewarm slots, and fast loops load `nwatch` directly

- **What**: `dbt_trace.c` replaces `reg_plan[32]` with 64-entry 2 KiB multi-window clustering ranked into `TRACE_HOIST_MAX = 6`, adds TLS (`HOIST_BASE_TPIDR = 32`, invalidated by `MSR TPIDR_EL0`) and loop-invariant `M_REG` hoisting (with SP alignment checks), applies zero-offset `_reg` base elision and `tmp_guest[2]` coherence resets across trace boundaries, records retired plain templates on `trace_meta` to emit `RECORD_FLAG_TRACE_HEAD` hints in `.dbt` images, allocates prewarm counter slots sequentially via `d->prewarm_next_slot` (0..511) prioritizing hinted trace heads when present, and loads `nwatch` directly in `dbt_loop.c`.
- **Why**: Single-window `reg_plan[32]` hoisting left multi-window bases, TLS accesses and loop-invariant `M_REG` loads unhoisted, while direct-mapped prewarm profiling slots and unhinted installation could alias or spend trampoline budget on cold loops.
- **Tradeoffs**: Hinted `.dbt` images restrict prewarm trampolines to hinted trace heads (newly hot loops fall back to normal runtime profiling), and sequential prewarm slots cap distinct prewarmed back-edges at 512 per space.
- **Watch out**: Incorrect invariance or `MSR TPIDR_EL0` tracking in `trace_collect_hoist_cands` would hoist a mutated base, and `RECORD_FLAG_TRACE_HEAD` export/merge must preserve `sizeof(struct record) == 48` plus strict mask and mutual-exclusion validation so corrupted cache files cannot install malformed templates.
- **Source**: 2c2bd7fe

## Superseded

- ~~Single-window `reg_plan[32]` trace hoist plan in `engine/dbt` D28 (23948797)~~ → replaced by **D2** in 2c2bd7fe (2026-12-11, cross-module predecessor in `.agents/decisions/engine/dbt.md`)
- ~~Direct-mapped prewarm counter-slot hashing in `engine/dbt` D27 (d5a7dd75)~~ → replaced by **D2** in 2c2bd7fe (2026-12-11, cross-module predecessor in `.agents/decisions/engine/dbt.md`)
