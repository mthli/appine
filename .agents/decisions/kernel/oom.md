# Memory accounting and the OOM killer (kernel/oom) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/oom"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Decisions on memory accounting and the OOM killer made before kernel/oom was split from kernel/mm keep their `kernel/mm` tags and live in `.agents/decisions/kernel/mm.md`: D26, D29, D32, D35 and D44.

## Active

### D1: kernel/oom is split out of kernel/mm
- **What**: kernel/oom owns `oom.rs`, the resident-memory measures and `Usage` in `mm.rs`, `Mm::release`, and process_mrelease in `syscall/mem.rs`: resident memory for procfs, rusage and child cgroups, the app-wide and cgroup limits, victim choice and kills, `oom_score` and the release of written code views.
- **Why**: `oom.rs` is the most independent part of mm (only 9 of its 17 commits touched `mm.rs` too), and its consumers are procfs, cgroups and rusage rather than mmap.
- **Tradeoffs**: Measures depend on mm internals, procfs owns views, kernel/cgroup owns cgroup policy, kernel/files triggers immediate memory.max rechecks, and kernel/time owns periodic checks and the idle handshake called from the process run loop.
- **Watch out**: A new kind of mapping that the measures do not classify, now that the classification lives apart from the mapping code.
- **Source**: 44a21b7; cf029f9a; 8a17e4a9; d053be24; 39e55b4b

### D2: OOM scoring accounts for accessible residents, page tables and swap

- **What**: Bound scans by backed ranges, exclude lent pages from exclusive counts, and include table bytes and attributed swap in victim estimates and proc statistics.
- **Why**: RSS alone misranks address spaces with very different page-table and swap costs.
- **Tradeoffs**: Exact attribution requires reading host page state.
- **Watch out**: Avoid double-counting borrowed or unbacked ranges.
- **Source**: 0e02d7cd, 74584914, e6e88b55

### D3: Reap a dying address space only when all remaining users can release it

- **What**: Check every live group sharing the Mm, distinguish thread-only exits and core dumps, and preserve loaned pages whose remap fails.
- **Why**: A dying task can share live memory with another process.
- **Tradeoffs**: Memory release may wait or reclaim only part of the address space.
- **Watch out**: Invalidate page watches for every discarded span.
- **Source**: 2609ab43, 3a90a0ef, 98225432, 3de64361, bb31dbda

### D4: Root and memory.high pressure share DBT reclaim

- **What**: Trim pooled translations and written code views, then resample usage while preserving active code groups.
- **Why**: Reclaiming unused code may relieve pressure without a kill.
- **Tradeoffs**: A failed resample must fall back to the earlier measurement.
- **Watch out**: Keep translations needed by live group members.
- **Source**: 567ff786, ab417943

### D5: OOM swap walks skip `Vma::present_run`, cache shared `Mm` stats, and bound-check `proc_score`

- **What**: Skip per-page `mmu.next_present` FFI probes across contiguous `Vma::present_run` spans in `swappable_nonresident_pages`, cache shared `Mm` stats and `SwapContext::Fallback` candidates in `select_with`, use `was_written()` for resident accounting, and short-circuit `proc_score` when swap bounds cannot alter the rounded score.
- **Why**: Per-4 KiB FFI probes under the BKL and repeated scoring and fallback-swap scans for shared address spaces made OOM scoring and `/proc/<pid>/oom_score` reads unnecessarily expensive.
- **Tradeoffs**: Maintains a monotonic `Vma::present_run` hint (reset on unmap, discard, or split) and a per-pass cache in `select_with`.
- **Watch out**: Failing to shrink or clear `present_run` when unmapping soft PTEs would cause `swappable_nonresident_pages` to skip over unmapped holes.
- **Source**: b38371ff

### D6: Reset root `memory.peak` to the current app footprint

- **What**: `Oom::reset_peak` replaces the root high-water mark with a fresh whole-app measurement, using zero if the sample fails.
- **Why**: A reset must be able to lower the peak that ordinary measurements raise.
- **Tradeoffs**: The cgroup reset path needs a separate OOM operation even though `nsdelegate` denies writes to root `memory.peak`.
- **Watch out**: Periodic checks and `Oom::measure` must continue to grow the peak monotonically from the new baseline.
- **Source**: 26c46ff5

### D7: Reclaim droppable pages in the pressured scope before selecting a victim

- **What**: Reclaim after root DBT trimming or on child `memory.max` pressure, including direct limit reductions, and remeasure after discard before selecting a victim.
- **Why**: Droppable pages can bring usage under the limit and also relieve `memory.high` pressure, where reclaim runs without selecting a victim.
- **Tradeoffs**: Clearing soft PTEs, resetting `present_run`, invalidating executable ranges and flushing guest translations before host discard makes later reads fault back to zero.
- **Watch out**: Reclaim includes sealed mappings, PID 1 and OOM-protected processes, skips backing pinned for I/O writes, and relies on wipe-on-fork to keep droppable pages free of CoW loans.
- **Source**: 6ee31f08

### D8: Memory accounting and `Mm::release` consume coalesced CoW extents directly

- **What**: Track `Cow::borrowed_pages` incrementally for O(1) `resident_split` and `rss_plan`, compute `cow_shared` over `LoanTable::shared_stats` extent spans with normalized page-start bounds, exclude borrowed extents via `own_runs` in `resident_split` and `plan`, and remap leaf chunks in `Mm::release` with per-page fallback on OOM.
- **Why**: Resident-memory, `smaps`, `pagemap`, swap, and `Mm::release` paths read `Cow` and `Loans` directly and needed to stay exact without materializing per-page iterators after CoW switched to coalesced extents.
- **Tradeoffs**: `resident_split` and `plan` consult `touched_windows` plus `own_runs` for small anonymous VMAs that contain borrowed extents.
- **Watch out**: Keep `Cow::borrowed_pages` updated strictly through `Cow::insert_borrowed` and `Cow::remove_borrowed` because any drift from borrowed extents skews RSS and `smaps`.
- **Source**: bfd0c20a

### D9: `process_mrelease` samples peak RSS for all sharing `ThreadGroup`s before releasing `Mm`

- **What**: Collect all `CLONE_VM` `ThreadGroup`s sharing the target `Mm` during `process_mrelease`'s `k.groups` scan and call `sample_rss(&m)` for the target group and every sharer inside `mm.try_borrow_mut()` before `m.release()`.
- **Why**: Sampling `maxrss_kb` only on the pidfd target group caused other `CLONE_VM` `ThreadGroup`s sharing the released address space to underreport `ru_maxrss`.
- **Tradeoffs**: Keeps `process_mrelease` separate from `oom::reap` to preserve distinct `will_free_mem` predicates and `Errno` vs best-effort borrow semantics while avoiding heap allocation when no sharers exist.
- **Watch out**: If `mm.try_borrow_mut()` ever fails during `process_mrelease`, both `sample_rss` and `m.release()` are skipped under the invariant that no thread holds `Mm` borrowed across syscall entry.
- **Source**: 31d9e0b2

### D10: `exact_swap_pages` short-circuits on zero host swap and `resident_split` merges spans with batched `FileResidency`

- **What**: Short-circuit `Mm::exact_swap_pages` when `appine_hal::host_swap_bytes() == Some(0)`, share `sum_merged_spans()` between `exact_swap_pages` and `RssPlan::measure()`, merge contiguous host spans per `(anon, file, shmem)` bucket in `Mm::resident_split()`, and batch `FileResidency` lookups under one `FileResidency::with(now, ...)` session (`MAX = 4096`) across `resident_split()` and `plan()`.
- **Why**: Per-VMA `/proc/self/pagemap` reads on zero-swap hosts, per-VMA `mincore` calls, and per-VMA `FileResidency` mutex locks made `pseudo::pid_status` consume ~5% of BKL samples in Chromium workloads.
- **Tradeoffs**: Enlarges `FileResidency`'s 1 s cache from 1024 to 4096 spans and holds its mutex across the BKL-serialized VMA walk.
- **Watch out**: Non-zero host swap immediately disables the `exact_swap_pages` short-circuit on the next `host_swap_bytes()` read, and the 1 s `FileResidency` TTL can lag newly faulted or evicted file pages in `resident_split`/`resident_pages`.
- **Source**: 363206a6

### D11: `oom::reclaim_dbt_memory` clears native `ExecMemfdCache` under root and `memory.high` pressure

- **What**: Call `crate::native::clear_exec_cache()` inside `oom::reclaim_dbt_memory()` for both root memory-limit pressure and `handle_memory_high` before selecting an OOM victim.
- **Why**: Cached `ExecMemfdCache` shmem pages contribute to host `RssShmem` footprint and should be reclaimed alongside `dbt_pool` and written code views to avoid preventable OOM kills.
- **Tradeoffs**: Subsequent native spawns briefly experience `ExecMemfdCache` misses after a memory-pressure reclaim pass.
- **Watch out**: Keep `EXEC_CACHE` as a leaf mutex that never acquires the BKL so calling `clear_exec_cache()` under the BKL cannot deadlock.
- **Source**: d5d4ff0a

### D12: Direct Arena OOM accounting uses PSS deduplication behind a fast-path hysteresis watermark

- **What**: `app_memory()` prefers `memory_usage_pss()` without double-subtracting `written_code_bytes()` whenever `direct_arena::has_active_arenas()` is true, `oom::check` uses `measure_root_check` with `/proc/self/status` as a fast upper bound consulting `memory_usage_pss()` only when `fast > limit` or `fast > pss_watermark` (stepping by `max(fast / 16, 1 MiB)`), and `swap_context`/`proc_score` read `host_swap_bytes()` directly.
- **Why**: Direct Arena mirror aliases doubled `RssShmem` in `footprint()`, causing false OOM kills on ~2.1 GiB workloads under a ~4.0 GiB limit, while reading `/proc/self/smaps_rollup` unconditionally on every 20 ms OOM poll would be too costly.
- **Tradeoffs**: Steady-state near-limit checks (`3/4` to `1x` of `limit`) can poll at 5 ms `2 us` intervals, and `peak` tracks PSS with up to ~6.25% watermark hysteresis until `reset_peak` or explicit `measure()`.
- **Watch out**: If `/proc/self/smaps_rollup` is unreadable on a target host while Direct Arenas are active, OOM checking falls back to double-counted `RssShmem`.
- **Source**: 5fea3e7d

### D13: Native residency and stack queries use O(1) host `/proc/<pid>/status` and `/proc/<pid>/maps`

- **What**: Route native `Mm::{resident_pages,peak_resident_pages}`, non-PSS `Mm::plan`, `Mm::resident_split`, and `Mm::stack_bytes` to `native::proc_rss_pages`, `native::proc_rss_split_pages`, and `native::proc_maps_vm_layout(pid, self).2` instead of `parse_proc_smaps`.
- **Why**: Running full `smaps` walks on every native `/proc/<pid>/{status,stat,statm}` read and `execve`/`exit` RSS sample stalled multi-process GUI and build workloads under the BKL.
- **Tradeoffs**: Native `/proc/<pid>/status` and `rusage` RSS include the ~1.3 MiB constant helper/SHM baseline rather than subtracting `>= 256 GiB` mappings via `smaps`, while cgroup PSS accounting (`counted.is_some()`) keeps exact guest-only `proc_pss_pages`.
- **Watch out**: Any future test asserting sub-megabyte `VmRSS` equality between idle native and soft-MMU processes will observe the ~1.3 MiB helper/SHM baseline.
- **Source**: fc315e4f

### D14: Root OOM checks and swap accounting aggregate live Tier 3 helper PIDs with PSS hysteresis

- **What**: Collect unique live `ThreadGroup::native_proc` host PIDs from `k.groups` (plus lock-free `zygote_host_pid()` when helpers exist) in root `oom` checks reusing `measure_root_check`'s `/proc/<pid>/status` bound and `/proc/<pid>/smaps_rollup` PSS fallback, read native `VmSwap` via `proc_swap_pages` in `exact_swap_pages`/`swap_pages_for_mm`/`proc_score` (returning `0` from `swappable_nonresident_pages`), and log `mm.resident_split()` in `oom::log_killed`.
- **Why**: Reading only `/proc/self/{status,smaps_rollup}` let Tier 3 helper processes bypass `--memory-limit` and underreported root cgroup usage, native swap, and killed-process RSS.
- **Tradeoffs**: Root cgroup helpers (`oom::measure`, `oom::reset_peak`, `oom::app_memory`) now take `&Kernel`, and near-limit checks with active helpers read `/proc/<pid>/smaps_rollup` per helper past the hysteresis watermark.
- **Watch out**: When `/proc/<pid>/smaps_rollup` is unreadable, per-helper `/proc/<pid>/status` fallback can overcount shared `memfd` `RssShmem` across sibling helpers.
- **Source**: 99145b23

### D15: `oom::check` slows to `1 s` (`IDLE_NATIVE_INTERVAL`) when all non-kernel-sleeping tasks sleep in native helpers

- **What**: Add `all_sleeping_including_native(k)` reusing `NativeProc::is_tid_host_sleeping` so `oom::check` schedules at `IDLE_NATIVE_INTERVAL` (`1 s`) when no memory limit is near or exceeded and every non-kernel-sleeping task is blocked inside a Tier 3 helper syscall.
- **Why**: Helper threads sleeping inside helper-local `SYS_futex` instead of `core/kernel` wait queues prevented `stop_checks` and kept the kernel timers thread waking at 50–74 Hz during Tier 3 idle periods.
- **Tradeoffs**: A long-idle native helper that wakes from a timed local futex and allocates via helper-local `mmap` without an RPC delays OOM detection by up to `1 s` until the next check resumes `20 ms`/`5 ms` polling.
- **Watch out**: Keep `all_sleeping_including_native` gated on active native helpers and `!near` so Tier 1/2 pay zero procfs cost and high-pressure (`> 75%` limit) workloads keep `5 ms` `NEAR_INTERVAL`.
- **Source**: 71622d60
