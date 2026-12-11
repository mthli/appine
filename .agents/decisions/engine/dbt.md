# Tier 1 dynamic binary translator (engine/dbt) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: engine/dbt"`
>
> Last distilled: 2026-12-11 (HEAD = 2c2bd7fe)
>
> Decisions on engine/dbt made before it was split from engine keep their `engine` tags and live in `.agents/decisions/engine.md`: D6–D10, D13–D16, D18, D23, D25, D27–D29, and the Tier 1 halves of D2, D5, D17, D20, D22 and D24.

## Constraint index (compressed active decisions)

> Full text of D2–D20: `git show 408a94cd4ca8d1c91fe5bcf3b07b1cec5f7253f2:.agents/decisions/engine/dbt.md`

- **D2** — `docs/dbt-memop-extensions.md` tracks the Tier 1 memop baseline, prioritized directions and profiling checklist and must be re-verified against `.agents/maps/engine/dbt.md` and `loader.rs` before implementing deferred directions (30e42030)
- **D3** — `emit_routines` provides shared in-cache same-page helpers for `memset`, overlap-safe `memcpy`/`memmove` (`n >= 32`), 8-byte `memcmp` (`n >= 8`) and SWAR `memchr` (`n >= 1`, including `SIZE_MAX`) while `exec_memop` scans up to 64 MiB and verifies read/write access before no-copy shortcuts, requiring `emit_routines < MAX_BLOCK_WORDS` and synchronized 4-bit `TO_*` tags and `X0`–`X9` scratch slots across Default and Go register sets (7438389e, 849bf98a)
- **D4** — `docs/llama-cpp-cpu-perf.md` drives `llama.cpp` CPU optimizations from profiling data (verbatim `YIELD`/grouping, split fast-loop phases, elevated 2 MiB STLB), and assumptions from Apple Silicon Linux VM Qwen2.5-0.5B runs should be re-profiled on larger models and mobile cores (9542b3db, f1142ce8, 3098de19, 681b4572)
- **D5** — Tier 1 emits `YIELD` verbatim, raises `MAX_BLOCK_INSNS` to 256 (32 B bitfield blocks, 4096-word / 96 MiB limits unchanged), widens grouping to 8 slots / 32 members with depth-1 affine aliases, stolen-register bases, matching `M_REG` accesses and aligned SP-led groups, requiring strict register-kill, SP-alignment, 24-bit offset and 32-bit `UXTW` wrap guards across Default and Go register sets (011b7445)
- **D6** — Single-block constant-stride self-loops (including cross-4 KiB-page loops with exact page-1 invalidation) compile NZCV-free strip-mined native fast loops (pre-split `engine/dbt-opt`, <=7 roots, <=16 streams, <=6 pinned stolen GPRs, `nwatch == 0`, `KICK_BUDGET = 12,288`); guard alias, NZCV, bound-overflow, borrowed-register, SP-alignment and page-1 invalidation checks and clear `nogroup_count`/`strikes` on unkept `appine_dbt_free` flushes (49585f4e, 669f3edb, 2ce97315)
- **D7** — Leaving 4 KiB inline hits unchanged, `emit_fill` stops at L2 `PTE_SUPER` to fill `stlb` and batch-prefill up to 8 sequential 4 KiB slots, `emit_fast_loop` probes `stlb` for 2 MiB runways with 34-bit reciprocal division and `MUL` register strides, and `memop_check_range`/`exec_memop` step up to 2 MiB; keep `MUL` overflow, reciprocal rounding, TBI, watchpoint and superpage-demotion edges verified across Default and Go register sets (42d49fc0)
- **D8** — Tier 1 C sources are split into flat sibling `dbt*.{c,h}` translation units using `dbt_`-prefixed cross-unit symbols, `static inline` hot helpers in `dbt_internal.h` and `#ifdef DBT_SUPPORTED` guards on helper units so non-ARM64 host builds stay warning-free (cc72b093, b38371ff)
- **D9** — `patch_stub` patches `LINK_AT_ENTRY` stubs lock-free via CAS while conditional-branch relinks queue up to 29 per thread (`pending_relinks`) and drain under `d->lock` with `dbt_sync_all` after checking `retire_gen` and ownership; never lazily publish conditional patches and bump `retire_gen` under `d->lock` on every rewrite or recycle (849bf98a, 99b74cef, b38371ff)
- **D10** — Retire matching parked blocks on insertion and verify no current table entry exists before reviving a block, keeping fallback statistics on the instance so independent translators cannot race (849bf98a)
- **D11** — Search the 64 grouping strike slots by leader on the cold ungroup path, reusing vacant slots before FIFO eviction and testing alternating leaders against one live instance (9163f493, 9951951a)
- **D12** — Memory pressure detaches free and thread instances under the pool lock, releases them outside it, then trims templates (acquiring template shards in ascending order before the arena lock) and unused code views (567ff786, ab417943)
- **D13** — Tier 1 applies arm64 TBI0 via `emit_untag_pc` at `d->lookup` entry, `dbt_run` entry and `exec_memop` returns (not inline jump-cache probes or `d->rs_miss`), leaving untagged hits at zero overhead while keeping tagged `X30` returns intact and popping shadow-stack entries with `untag_pc(c->x[30])` (6a979929, 8a839900, b38371ff)
- **D14** — `emit_fill` probes `cpu->stlb` (`tag_write` on writes; `tag_read` plus branchless `w_mask` derivation on reads) before walking L0–L2, requiring strict `stlb` tag layout, `w_mask` and superpage demotion/flush ordering (a1fe8a19)
- **D15** — Shared routines skip unchanged `msr fpcr` via NZCV-free `eor`+`cbz`, and `reads_rd` plus `static inline simd_dp_operands` elide write-only stolen `Rd` loads (keeping `emit_operands`/`emit_fast_operands` separate, `t2_group = -1` on `nmap == 3`, and `reads_rd = true` on every DP/SIMD op that reads `Rd`) (d2eb8398, e6ba682e)
- **D16** — Blocks touching FP/SIMD emit a 2-word `d->load_fp` check (`dbt_fp_loaded` + `nwatch` sharing the pre-`tlb` slot at `TLB_OFF = 480`) and `dbt_run` probes `t->jc` before `dbt_table_lookup` when `patch_site == NULL`; every FP op must match `insn_uses_fp` and every exit bypassing `d->exit` must clear `dbt_fp_loaded` (051ce718)
- **D17** — Tier 1 eagerly links inline `R_CHAIN`/`R_CHAIN_FWD` stubs, pre-translates up to 2 multithreaded same-page branch targets, shares `d->ret_miss`, widens `GROUP_SPAN` to 2048 B, inlines common sysregs (`DIT`, ID/CTR, masked `FPSR`) and 64/128-bit `LDXP`/`STXP` (keeping `appine_sync_dit` on Tier 0 steps/exits), and fast-paths ARMv8.0 encodings in `dbt_tier0_base_defined` in exact parity with `interp.c` (d0a0c71c)
- **D18** — Strip-mined fast loops cover 32-bit `M_REG` wrap clamps, backward strides, shifted-`ADD` (`sym_pidx`) pointers, `u_bits`-bounded LUTs, up to 4 early exits, `while`/`ADDS`/`TBZ`/`TBNZ` loops, `ADR`/`ADRP`/single-page `M_LITERAL`s and a 4096-iteration `KICK_BUDGET` cap (pre-split `engine/dbt-opt`); guard side-exit alias equality, `ctrl_idx` `CMP` checks, 32-bit wrap and backward upper-page straddles (b19afd83)
- **D19** — Core DBT units share zero-overhead `static inline` helpers (`emit_msr_if_changed`, plain-indexed `emit_jc_probe`, `dbt_is_ldar_stlr`, `dbt_is_ldapr`, `dbt_is_nogpr_ctrl`) in `dbt_internal.h` without altering emitted instructions or `dbt_loop.c` cross-slice contracts (9cb9d455)
- **D20** — In-cache memop helpers add strictly NZCV/FP-free 2 MiB `stlb` fallbacks capped at 4 KiB (`MEMOP_COPY_SUPER_MAX_SHIFT = 12`) for copies/fills and 64 KiB (`MEMOP_SUPER_MAX_SHIFT = 16`) for comparisons/scans and accelerate `strlen`, `strcmp` and `strncmp` (`TO_COUNT = 14 <= 16`, keeping `MEMOP_COPY_SUPER_MAX_SHIFT` synced with `memmove` overlap and SWAR boundary clamping) (fc34ad74)

## Active (full detail)

### D1: Tier 1 dynamic binary translation core has a dedicated module excluding high-level optimizers

- **What**: `engine/dbt` owns the Tier 1 single-block translator core, soft-TLB/grouping, chaining, jump cache, dispatcher, memops, code cache, templates, disk images, pool and `core/engine/tests/dbt{,/disk,/guest}.rs` (clearing the local exclusive reservation on kick and SVC exits, inheriting Tier 0 clearing on interpreter faults and preserving it on code-invalidation exits), while strip-mined fast loops and hot traces belong to `engine/dbt-opt`, Tier 0/CPU state/fault guard to `engine` and the soft-MMU to `kernel/mmu`.
- **Why**: Adding sentinel fast loops, persistent disk caching and canonical-ABI hot traces pushed `engine/dbt.md` to 99.0% of one read (45,636 B), so splitting `dbt_loop.c` and `dbt_trace.c` into `engine/dbt-opt` restored single-read headroom.
- **Tradeoffs**: Pre-split Tier 1 decisions remain in `.agents/decisions/engine.md`, pre-split fast-loop and trace decisions remain here, and shared `dbt_internal.h` declarations plus the 16 `dbt_try_fast_loop`/`dbt_trace_*` hook contracts span `engine/dbt` and `engine/dbt-opt`.
- **Watch out**: Keep `struct appine_cpu` layout, TLB entry format and guarded-run lock registration synced with `engine` and `kernel/mmu`, and track three confirmed source bugs in `engine/dbt.md` (`sync_code_ranges` lacking a peer ISB/CMODX protocol for live `dbt_retire_flush`/`dbt_revive` rewrites, host faults during `dbt_table_lookup`/`emit_lookup` leaving `dbt_lookup_seq` odd on recovery, and `note_written` setting `w->bits` before incrementing `w->pages`).
- **Source**: e4d7bbe5, d1fc9715, f89d75eb

### D21: Strip-mined fast loops add split-page LUTs, `FL_SENTINEL` and forward internal skips while grouping tracks `ADDS`/`SUBS`

- **What**: `dbt_loop.c` emits a live dual-page split body selecting even/odd host pages via VA bit 12 (`TBZ #12`) with natural alignment checks for non-contiguous read-only zero-stride LUTs (plus `UXTB`/`UXTH` bounds), adds `FL_SENTINEL` fast loops with runway clamping and inverted back-edge exits plus conservative forward-only internal `if` skips, and `dbt_group.c` preserves affine tracking across flag-setting `ADDS`/`SUBS` (`rd < 31`).
- **Why**: Non-contiguous `.data`/`.bss` LUT pages held `bench-crc32` at 2.21x, data-dependent sentinel back-edges in `lz` and `sort` missed fast-loop matching, and `ADDS`/`SUBS` dropped affine grouping chains.
- **Tradeoffs**: Emitting both contiguous and split bodies grows code size (bounded by `FAST_LOOP_MAX_WORDS`) and borrows 3 unused non-stolen registers for eligible read-only zero-stride loops to avoid copying guest LUTs onto the host stack.
- **Watch out**: Keep split-load alignment validation, `FL_SENTINEL` exit/epilogue unshifting, header `CMP` snapshotting, stolen-base `LDP` aliasing and same-page template lengths verified across Default and Go register sets.
- **Source**: afe1754c

### D22: Multithreaded block installs unlock icache syncs and indirect branches probe a demand-paged CPU jump-cache tail

- **What**: Tier 1 batches main and pre-translated block staging, runs multithreaded `dbt_sync_all()` outside `d->lock` with acquire/release `inval_seq` and MMU revalidation (retaining a single-lock `alone` fast path), and appends a demand-paged `mmap` jump-cache tail to `appine_cpu_new()` with address-bound ownership markers and direct-register indirect probes.
- **Why**: Holding `d->lock` across up to three full icache barriers per multithreaded install caused heavy lock contention, while indirect branches chased `CTX->dbt_jump_cache`, copied target registers and eagerly faulted 64 KiB per thread.
- **Tradeoffs**: Multithreaded installs take two short `d->lock` holds, lost speculative peer races waste cache words until flush plus one repair sync, and caller-provided ABI-sized `appine_cpu` structs fall back to the guarded Tier 0 interpreter.
- **Watch out**: Keep post-sync `inval_seq`/MMU revalidation and address-bound ownership markers plus tail cookies intact across copied or swapped CPUs.
- **Source**: 3e3e36d4

### D23: Persistent on-disk `"APPDBTC1"` template caches support arena import and fault-guarded bulk prewarming

- **What**: `dbt_disk.c` implements the `"APPDBTC1"` serialized clean-template format with build-time and runtime 128-bit fingerprints, XXH64 checksum, full pre-publication validation, `DbtCacheImage::from_trusted_storage`, `appine_guard_armed()`-gated `appine_guard_run` guest-word verification, exact `in_shared_range` checks for tagged spaces, single-sync bulk staging/linking, monotonic `export_source` and arena-free `DbtCacheImage::merge` without altering `struct template` or hot lookups.
- **Why**: Fresh `appine-run` and `Machine` startups previously began with empty code caches and template arenas, repeating tens of thousands of block translations, icache barriers and chain exits on every cold launch.
- **Tradeoffs**: Adds `dbt_disk.c`, requires an explicit `unsafe` trust boundary for host cache storage, and keys exported images to specific guest mapping ranges.
- **Watch out**: Keep host ABI and codegen changes reflected in `build.rs` and `appine_dbt_cache_fingerprint`, and preserve `inval_seq` and `had_peers` invariants against concurrent publishers.
- **Source**: b661cf60

### D24: Disk-cache source queries batch block counts in one pass and scan page buckets for small mappings

- **What**: `dbt_disk.c` exposes `appine_dbt_source_block_counts` (`DbtSpace::source_block_counts`) to count live shared blocks across multiple sources in one lock/table pass (binary search plus last-source hint when sorted and disjoint, with exact fallback) and `appine_dbt_source_has_blocks` (`DbtSpace::has_source_blocks`, alongside `DbtRegs: Hash` and `<stdbool.h>` in `engine.h`) scanning `d->page_head` buckets for `<= 256`-page live or parked shared sources via `shared_in_source`.
- **Why**: Warm pooled `DbtSpace` instances had all late-mapped `.so` blocks parked (making `source_block_count` return zero and re-triggering disk loads), while per-`.so` counting at `Mm::drop` and linear table scans for small unexecuted `.so`s added lock and scan overhead.
- **Tradeoffs**: Adds two C/Rust FFI query predicates with a sorted-disjoint fast path in `dbt_disk.c` and bumps the engine build fingerprint to retire older pre-carve disk images.
- **Watch out**: Keep `d->page_head` membership and `tag == 0` invariants synchronized across `dbt_table_insert`, `dbt_compact_blocks`, `dbt_invalidate_locked` and `dbt_recheck` so bucket scans always match linear scans for live and parked blocks.
- **Source**: 2405d40e, 3ee1d569

### D25: Disk-cache unit tests execute on isolated guest PCs to avoid concurrent template eviction races

- **What**: `core/engine/tests/dbt/disk.rs` maps an isolated code page at `0x50_0000` for `prewarm_and_sole_runner_publish_each_pc_once` and shifts `merge_images_unions_without_template_arena` to `CODE + 0x1400`/`0x1500` instead of sharing `CODE + 0x100`/`0x200` with unlocked `dbt.rs` tests.
- **Why**: Concurrent unlocked `dbt.rs` tests overwrote `CODE + 0x100` in the global `TEMPLATES_PER_PC = 4` cache, causing `export_source` in disk-cache tests to return `None`.
- **Tradeoffs**: Adds explicit address isolation in disk test fixtures instead of serializing all 86 `dbt.rs` tests behind `POOL_LOCK` or raising `TEMPLATES_PER_PC` in production code.
- **Watch out**: New unlocked DBT tests must avoid `0x50_0000` and `CODE + 0x1400`/`0x1500` or serialize with `lock_pool()` to prevent template-chain eviction flakes.
- **Source**: 16281f69

### D26: Canonical-ABI hot multi-block traces optimize confirmed closed loops without breaking Tier 1 layout

- **What**: `dbt_trace.c` records closed loops (`tb->is_loop`, with `BL`/`RET` inlining, full second-iteration Tier 0 confirmation via `trace_confirm_loop` on indirect guards or internal conditional branches, and rejection of loops stepping into any live `fast_loop` via `trace_has_inner_fast_loop_locked`), compiles them through Tier 1's canonical entry/exit ABI and `struct xlate` pipeline, tracks multi-segment words in side-car `d->traces` (`TRACE_MAX = 1024`, `trace_high`-bounded, indexed by `d->page_head`), and retains tag-0 traces across pool return via `dbt_trace_prepare_pool` and `dbt_recheck` while excluding traces from templates, disk cache and parking.
- **Why**: Single-block translation limited grouping, affine/constant propagation and fall-through layout across hot multi-block loops, while accepting unclosed loops, unstable internal branches or outer traces wrapping inner fast loops regressed real workloads (`bench-sort`, `bench-vm`, `python-loop`, `node-compute`, `go-build`).
- **Tradeoffs**: Traces remain runtime-only within Tier 1's stolen-register ABI (no cross-block register allocator or straight-line unclosed dispatch traces), and loops whose internal branches alternate every iteration stay on plain blocks.
- **Watch out**: Keep `d->traces` synchronized across compaction (`dbt_trace_on_move`), retirement (`dbt_trace_on_retire`), invalidation (`dbt_trace_invalidate_locked`), `drop_private` and `dbt_recheck` (where `block_trusted` and `park` must stay false for `b->trace`).
- **Source**: 285505b0, d3192cb7, d5a7dd75

### D27: Bounded 4-way profiling trampolines and collision-free prewarm trampolines gate trace compilation

- **What**: Runtime trace profiling uses a 1024-slot 4-way `d->prof` table (`TRACE_TRAMP_MAX = 32,768`, 2-way `trace_reject[1024]`, dirty-flagged pool and `t->rs` counter clears) with 64 B `NOP`-bypass self-contained trampolines (`TRACE_HOT_SHIFT = 12` = 4096, `LINK_NO_PROF` excluding `BL` and >8 KiB backward `B`, direct conditional relinking, direct `orig_target` linking past `sites[8]`, skipping private tagged blocks and multithreaded unbatched creation, and batched syncs without cold-eviction branch relinks), while `dbt_disk.c` appends batch-synced prewarm trampolines capped to one target per 512-slot `t->rs` counter via a per-batch `prewarm_used` bitmap at `TRACE_PREWARM_HOT_SHIFT = 14`.
- **Why**: Unbounded/non-recycling profiling slots, 256-hit churn, backward `BL`/far-`B` sync storms, unaligned 52 B trampolines, `sites[8]` overflow double-hops, 512-slot prewarm counter aliasing, multithreaded/JIT sync churn and unconditional 168 KiB pool memsets caused startup, `gcc-compile`, `java-startup`, `sys-spawn` and `bench-vm` regressions.
- **Tradeoffs**: Loops running 256–4095 iterations, private tagged JIT code, back-edges beyond the first 8 recorded sites, and later targets colliding on a prewarm counter slot in large binaries do not trigger profiling, while cold-evicted conditional back-edges keep an extra stub hop until hot relinking.
- **Watch out**: Keep CMODX `tramp[0]` `NOP`-to-`b` bypass and `prof_repatch_sites` (`site` or `pr->tramp`) sound under `d->nthreads <= 1`, and keep `d->prof_tramps` non-zero across pool reuse until `dbt_trace_flush_locked` so `t->rs_prof_dirty` clears stay accurate.
- **Source**: 285505b0, d3192cb7, d54b3f11, 821f5ae8, 58058865, d5a7dd75

### D28: Closed-loop traces hoist loop-invariant base soft-TLB checks into an NZCV-free pre-header

- **What**: `trace_plan_hoist` hoists up to `TRACE_HOIST_MAX = 6` loop-invariant base groups (live-in GPRs, 16 B-aligned SP returning to net-zero affine delta, and compile-time constant `ADR`/`ADRP`/`M_LITERAL` bases) into an NZCV-free pre-header spilling host bases to `cpu->dbt_groups[0..5]` (exiting `R_UNGROUP` at `head_pc` on failure), routes loop-closing edges to an internal kick check at `code + loop_off`, and enables sole-attachment self-link profiling for non-`fast_loop` single-block loops.
- **Why**: Closed-loop traces still repeated inline soft-TLB checks on invariant SP, struct/table and constant bases on every iteration.
- **Tradeoffs**: Hoisted accesses still reload `CTX->dbt_groups[slot]` when `T2` is clobbered, reserve up to 6 of 8 `dbt_groups` slots, and leave strided non-invariant pointers unhoisted.
- **Watch out**: Any missed GPR/SP write in `trace_collect_hoist_cands` would hoist a changing base, speculative pre-header checks rely on `R_UNGROUP` at `head_pc` before guest mutation, and `dbt_retire_flush` must keep patching `code[loop_off]` so retired loops remain immediately exitable.
- **Source**: 23948797

### D29: Warm-pool block retention is decoupled from `.dbt` disk-image block limits

- **What**: `appine_dbt_free` uses `POOL_KEEP_MAX_BLOCKS = 262,144` for warm-pool instance retention while leaving `.dbt` disk-image exports capped at `KEEP_MAX_BLOCKS = 131,072` and `POOL_KEEP_WORDS = 64 MiB` unchanged.
- **Why**: Large prewarmed binaries such as `cc1` (~73k prewarmed plus ~70k–83k runtime blocks) exceeded `KEEP_MAX_BLOCKS = 131,072` and were evicted from the warm pool on every invocation.
- **Tradeoffs**: Larger translation spaces can retain more `blocks[]` and `words[]` metadata in the warm pool (within the 64 MiB code cap and half-pool anti-eviction rule) until `trim_dbt_pool`.
- **Watch out**: Keep `POOL_KEEP_MAX_BLOCKS` independent of the `"APPDBTC1"` disk format's `KEEP_MAX_BLOCKS` limit and verify large pooled spaces still respect `POOL_KEEP_WORDS` eviction.
- **Source**: 58058865

### D30: Tier 1 single-block codegen, grouping, cache layout and disk prewarm apply ABI-preserving optimizations

- **What**: Tier 1 sinks zero-offset `mov T0, base_reg` into cold `emit_refill_stub`, adds an intra-block write-through `tmp_guest[2]` stolen-register cache, chains constant-target `BR`/`BLR` with widened `konst_update`/`affine_update`, emits LSE `CASAL` for `STXR`/`STLXR` and 8 B `STXP` (with LL/SC fallback), drops non-exclusive atomic TBI untags, uses 1-instruction `tbnz #0` 2 B alignment, marks `DC ZVA` `in_granule`, adds `MOVN` and 64-bit `ORR` bitmask immediates to `emit_mov_const`, trims `memchr`/`strlen` spills via `enc_and_80s`, coalesces same-page constant-address accesses in `dbt_group.c`, isolates `struct appine_dbt` cache lines (`_Alignas(64)`) with merged atomic `flush_flags`, expands `dbt_tier0_base_defined` for unconditional ARMv8.0 DP encodings, and vectorizes/unbranches `dbt_disk.c` XXH64 `checksum()` while hoisting empty-space prewarm checks.
- **Why**: Single-block translation, atomic/SWAR lowering, disk-cache checksum/prewarm and multithreaded `struct appine_dbt` access still paid avoidable instruction, spill, decode and false-sharing overhead across hot guest code.
- **Tradeoffs**: Slightly expands `dbt_translate.c`, `dbt_group.c` and `dbt_internal.h` and tightens invariant coupling around `tmp_guest[2]` invalidation boundaries and `_Static_assert`-guarded `struct appine_dbt` field placement.
- **Watch out**: Any missed `tmp_guest[2]` invalidation on a new clobber or control-flow boundary would silently read a stale stolen guest register, and any `dbt_tier0_base_defined` over-approximation would accept an undefined encoding instead of trapping via Tier 0.
- **Source**: 2c2bd7fe

## Superseded

- ~~Initial unprofiled execution order in `docs/llama-cpp-cpu-perf.md` (9542b3db)~~ → replaced by **D4** in f1142ce8 (2026-11-22)
- ~~64-instruction block cap, 4-slot/16-member non-stolen immediate-only grouping and NOP-dropped `YIELD` in `engine` D10 (round 27)~~ → replaced by **D5** in 011b7445 (2026-11-22, cross-module predecessor in `.agents/decisions/engine.md`)
- ~~Keeping 2 MiB superpages deferred to Step 3 behind Phase 2B in 3098de19~~ → replaced by **D4** in 681b4572 (2026-11-23)
- ~~Per-link synchronous conditional-branch relinking under `d->lock` (849bf98a, 99b74cef)~~ → replaced by **D9** in b38371ff (2026-11-27)
- ~~Inline `emit_untag_pc` on `BR`/`BLR`/`RET` jump-cache probes and `d->rs_miss` (6a979929)~~ → replaced by **D13** in b38371ff (2026-11-27)
- ~~XOR-folded `t->jc` indexing (`pc ^ (pc >> 12)`) in d0a0c71c~~ → reverted to plain `ubfx` indexing by untagged revert a332f651 (2026-11-27; no `MODULE:` block, reflected in **D19** via `emit_jc_probe` in 9cb9d455)
- ~~Monotonic 256-slot profiling, 64-hit unclosed trace acceptance, `fast_loop_bloom` and full trace retirement on pool return (285505b0)~~ → replaced by **D26** and **D27** in d3192cb7 (2026-12-03)
- ~~Runtime `TRACE_HOT_SHIFT = 8` (256-hit) threshold and skipping conditional-branch relinking to profiling trampolines (d3192cb7, d54b3f11)~~ → replaced by **D27** in 58058865 (2026-12-03)
- ~~13-word `b +4` profiling trampolines, indirect-only `trace_confirm_indirect` and unconstrained 512-slot prewarm trampoline sharing (285505b0, d3192cb7, d54b3f11)~~ → replaced by **D26** and **D27** in d5a7dd75 (2026-12-03)
- ~~D1 ownership of strip-mined fast loops and hot traces in `engine/dbt` (e4d7bbe5, d1fc9715)~~ → replaced by **D1** and `engine/dbt-opt` **D1** in f89d75eb (2026-12-04)
