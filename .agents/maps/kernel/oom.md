# kernel/oom Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/oom.md` for the paired decision history (decisions from before the split are D26, D29, D32, D35 and D44 in `.agents/decisions/kernel/mm.md`).
>
> Verified: 2026-12-31 (full refresh: 14 claims independently verified — 13 confirmed, 1 external_unverifiable)
>
> Maintained: 2027-01-02 (targeted verification only since the full mapping; latest change: reclaim_dbt_memory invokes non-blocking BKL-safe native::drop_zygote_spare_nonblocking)

## Responsibilities

`kernel/oom` measures guest memory across Tiers 0–3 and keeps the host app process (plus Tier 3 native helper processes) under its memory limit (Linux 6.1 `mm/oom_kill.c` and RSS/pagemap accounting of `fs/proc/task_mmu.c`):

- per-address-space resident, page-table, stack, swap, CoW-sharing, and pagemap measures (`status`, `statm`, `stat`, `smaps`, `smaps_rollup`, `pagemap`, `PAGEMAP_SCAN`; `rusage` peaks; OOM logs) and cross-address-space `Usage` for child cgroups;
- app-wide and child cgroup (`memory.max`, `memory.high`) OOM polling, idle backoff, Tier 1 DBT / native `ExecMemfdCache` and `MAP_DROPPABLE` reclaim, victim scoring/swap attribution, `SIGKILL`/`memory.oom.group` kills, `memory.events`, OOM reaping, and `/proc/<pid>/oom_score`;
- `process_mrelease` and `Mm::release` for reclaiming dying address spaces' private memory before all threads exit;
- periodic teardown of Tier 1 code-cache pages dirtied through the writable W^X view.

Root: `core/kernel/src/oom.rs`; in `core/kernel/src/mm.rs`, `resident_in`, `cow_shared`, `pagemap`, `stack_bytes`, `resident_pages`, `peak_resident_pages`, `resident_split`, `pgtables_bytes`, `pgtables_pages`, `exact_swap_pages`, `swappable_nonresident_pages`, `Usage`, `RssPlan`, `FileResidency`, `sum_merged_spans`, and `Mm::{release, reclaim_droppable}`; `process_mrelease` in `core/kernel/src/syscall/mem.rs`.

Outside the module: VMAs, Direct Arena mirroring, `shmem_like` (`kernel/mm`); host backing, `FileMaps`, `HostRegion` flags, `UNMAPPING` (`kernel/hostmem`); CoW extents/loans/returns (`kernel/cow`); soft-MMU tables (`engine/mmu`) and shootdowns/code ranges (`kernel/mmu`); Tier 3 helper procfs/pagemap/madvise/sleep adapters (`kernel/native`); timer thread and idle handshake (`kernel/time`, `kernel/process`); cgroup tree/files (`kernel/cgroup`); procfs formatting (`kernel/procfs`); group exit (`kernel/signal`) and kill reports (`kernel/bug`).

## Key types

- `Oom` (`Kernel::oom`) — app limit (`u64::MAX` disables), root `peak: Cell<u64>`, `pss_watermark: Cell<u64>` (fast-path hysteresis bound for `smaps_rollup` PSS refreshes), `next: Option<Instant>` (`None` initially, after `recheck()`, or when all tasks sleep), `victim: Option<(Weak<RefCell<ThreadGroup>>, Instant)>`, timed-out alive `stuck: Vec<Weak<RefCell<ThreadGroup>>>`, and `code_views: Option<Instant>`.
- `Events` (`oom::Events`) — cgroup `memory.events` / `memory.events.local` counters (`high`, `max`, `oom`, `oom_kill`, `oom_group_kill`).
- `SwapContext` (`oom.rs`, private) — per-pass non-native swap mode: `Exact` (readable `/proc/self/pagemap`), `Zero` (unreadable, host `VmSwap == 0`), or `Fallback { host_swap_pages, total_cand, candidates }` (unreadable, host `VmSwap > 0`, caching `swappable_nonresident_pages()` per unique live `*const Mm`).
- `RssPlan` (`mm.rs`, private) — `fixed` 4 KiB pages known without `mincore` (borrowed pages, `FileResidency` hits, or Tier 3 RSS/PSS) plus sorted host `(addr, len)` `spans` merged via `sum_merged_spans`.
- `FileResidency` (`mm.rs`, private) — `Mutex<Option<HashMap<FilePiece, (u64, Instant)>>>` keyed by `(dev, ino, offset, len)` (1 s TTL, 4096-entry cap cleared wholesale when full), accessed via single-lock `FileResidency::with` (`FileResidencySession`).
- `Usage` (`mm.rs`) — cross-address-space resident 4 KiB page accumulator (`fixed`, `spans`, `counted: HashSet<FilePiece>`).
- Constants (`oom.rs`, `mm.rs`): `INTERVAL` (20 ms), `NEAR_INTERVAL` (5 ms above 3/4 of a limit), `IDLE_NATIVE_INTERVAL` (1 s when all non-kernel-sleeping threads block in Tier 3 helpers), `MEASURE_SHARE` (20), `VICTIM_TIMEOUT` (1 s), `OOM_SCORE_ADJ_MIN` (-1000), `CODE_VIEW_INTERVAL` (1 s), `RssPlan::SMALL` (256 pages = 1 MiB).

## Public entry points

### Resident, swap, and page-table measures

- `Mm::resident_in(addr, len)` — resident 4 KiB pages in a non-native guest range (`smaps`, `smaps_rollup`, non-native `log_killed`).
- `Mm::cow_shared(addr, end)` — `(shared_pages, pss_bytes)` across CoW-lent/borrowed pages with `users > 1` (`smaps`, `smaps_rollup`).
- `Mm::pagemap(addr, pages)` — `/proc/<pid>/pagemap` and `PAGEMAP_SCAN` 64-bit entries (PFN bits cleared).
- `Mm::stack_bytes()` — total bytes of `MAP_GROWSDOWN` VMAs or native `[stack]` ranges (`VmStk`, `vm_layout`).
- `Mm::resident_pages()` — total resident 4 KiB pages (`/proc/<pid>/stat`, `score_pages`, `proc_score`).
- `Mm::resident_split()` — `(anon, file, shmem)` resident 4 KiB pages (`/proc/<pid>/status`, `/proc/<pid>/statm`, native `log_killed`).
- `Mm::peak_resident_pages(fresh)` — peak-RSS sample for `ThreadGroup::sample_rss{,_at_exec,_throttled}` (`ru_maxrss`, `VmHWM`).
- `Mm::pgtables_bytes()` / `Mm::pgtables_pages()` — allocated soft-MMU page-table size (`VmPTE`, OOM badness/log, `memory.stat`).
- `Mm::exact_swap_pages()` — `Option<u64>` swapped 4 KiB pages (`VmSwap`, `SwapContext::Exact`, native OOM scoring).
- `Mm::swappable_nonresident_pages()` — upper-bound private anon non-resident pages for `SwapContext::Fallback` and `proc_score` (`0` for Tier 3).
- `Usage::add(&Mm)` / `Usage::pages()` — deduplicated resident 4 KiB pages across `Mm`s (`cgroup::subtree_rss`).

### OOM killer and code-view release

- `oom::check(k, shared)` / `oom::unmap_code_views(k, shared)` — timer-thread checks under BKL returning next deadline (`None` when stopped).
- `oom::out_of_memory(k, (domain, used, limit))` — droppable reclaim, victim selection, `memory.oom.group` kills, and reaping (also called on child `memory.max` writes).
- `oom::handle_memory_high(k, id)` — increments `high`, trims DBT/native-exec/RO-file caches (`reclaim_dbt_memory` + `Store::clear_ro_file_cache`), and reclaims subtree droppable pages (also called on `memory.high` writes).
- `oom::measure(k)` / `oom::reset_peak(k)` / `Oom::recheck` — grows root peak, resets root peak to current footprint (or 0 on failure) and zeroes `pss_watermark`, or clears `next`.
- `oom::default_limit()` / `oom::app_memory(k)` — half of host RAM (`u64::MAX` if unreadable); whole-tree `MemoryUsage` across host + live Tier 3 helpers (and `--zygote`).
- `oom::proc_score(k, g)` — `/proc/<pid>/oom_score` (`0..=2000`).
- `oom::will_free_mem(k, g)` — shared exiting-process predicate for OOM reaping and `process_mrelease`.

### Memory release

- `Mm::reclaim_droppable()` — discards backed ranges of written `MAP_DROPPABLE` VMAs in a live non-native `Mm`; returns whether any ranges were discarded.
- `syscall::mem::process_mrelease(cx, pidfd, flags)` — `process_mrelease(2)` handler.
- `Mm::release()` — discards private non-exec, non-reserved pages of a dying `Mm`, leaving VMAs intact.

## Data flow / lifecycle

### Resident memory, swap, and pagemap accounting

#### Tier 0–2 (soft-MMU and Direct Arena)

- Queries target host pointers, never guest addresses. `v.host_len()` caps each VMA to `v.len.min(host_available)` so `mremap`-grown shared anon mappings measure only backed pages and `reserved()` yields `0`.
- `Vma::was_written()` gates private anon checks (and `PrivateFile` writes): on eager write-probed anon VMAs (`probe_writes`), `host_write_observed()` checks `appine_hal::memfd_has_data` (`lseek(SEEK_DATA)`) for `memfd`-backed Direct Arena slabs (`true` if `is_memfd()` lacks a backing fd), else reads `/proc/self/pagemap` (bit 62 swapped, or bit 63 present & bit 56 exclusive) to latch `written`/`has_anon_vma` and clear `probe_writes`; pagemap failure conservatively returns `true`.
- `Mm::resident_in` skips `reserved()`, `foreign()` (`[vvar]`), and unwritten private anon VMAs. For private anon `> EAGER_MAX` (1 MiB), it scans `touched_windows(s)` (2 MiB `LEAF_SPAN` runs with present PTEs or CoW entries, merged up to 1 GiB `WINDOW_MAX`), excludes `cow.borrowed` via `own_runs`, and counts `cow.borrowed` on owner-host runs via `mincore`. For `PrivateFile`/`Shared`, `is_memfd()` uses `appine_hal::memfd_resident_pages` (fallback `resident_pages`); else `file_id.is_some()` prefers `appine_hal::touched_pages` (present/swapped bits, avoiding readahead noise) with `mincore` fallback, bypassing `FileResidency`.
- `Mm::resident_pages` (`rss_plan()` -> `plan(None)`) puts `cow.borrowed_pages` in `fixed`, skips `foreign()`, `host_len == 0`, and unwritten private anon VMAs, uses `touched_windows(s)` + `own_runs` for private anon `> EAGER_MAX` or with borrows, caches `FileResidency` (1 s TTL) on unwritten `PrivateFile` and `Shared` VMAs with `file_id.is_some()`, sorts spans, and merges host-contiguous spans via `sum_merged_spans` into `appine_hal::resident_pages` (`mincore`, 4096-page stack buffer or up to 65,536-page heap windows).
- `Mm::resident_split` runs the same rules inside one `FileResidency::with` session: `anon` = `borrowed_pages` + written `Anonymous` + whole written `PrivateFile` (unlike Linux's copied-pages count); `file` = unwritten `PrivateFile` + non-`shmem_like` `Shared`; `shmem` = `shmem_like` `Shared` (`file_id.is_none()`, `shm.is_some()`, or name starting with `/memfd:` or ending with ` (deleted)`), sorting/merging host-contiguous spans per bucket via `RssPlan::measure`.
- `Usage` (`cgroup::subtree_rss`) deduplicates `Mm`s by `Rc::as_ptr` and calls `mm.plan(Some(&mut counted))`: cached `(dev, ino, offset, v.len)` pieces count once per piece (distinct sub-ranges count separately), borrows emit owner-host spans (`borrowed_host_runs`), and `Usage::pages` unions overlapping host spans before `RssPlan::measure` so shared/CoW pages count once per cgroup while resident.
- `Mm::peak_resident_pages(fresh)` feeds `ThreadGroup::maxrss_kb`: `fresh == true` returns `plan.fixed` without `mincore`; else `RssPlan::estimate` counts spans totalling `<= 256` pages (1 MiB) as fully resident under BKL and calls `plan.measure()` above 256. Callers: `sample_rss` at last-thread exit (incl. Tier 3 native), `process_mrelease`, `oom::reap`; `sample_rss_at_exec` (`fresh = !execed && now <= start_ticks + 1`); `sample_rss_throttled` on `getrusage` `RUSAGE_SELF`/`RUSAGE_THREAD` (10 ms throttle; skipped for `RUSAGE_CHILDREN`).
- `Mm::cow_shared` clips guest extents to page starts in `[addr, end)` (`page_up`); `LoanTable::shared_stats` counts host intersections with `users > 1` and sums `pages * (PAGE_SIZE / users)` for `smaps` `Shared_*` and `Pss`, excluding single-borrower orphans.
- `Mm::pagemap` skips `reserved()` (querying `foreign()` `[vvar]` via `page_residency` as `PRESENT | FILE`), sets `PRESENT | EXCLUSIVE` on resident `Anonymous` and `PRESENT | FILE` on other resident VMAs, unconditionally sets `PRESENT` (no `EXCLUSIVE`) on `cow.borrowed`, and clears `EXCLUSIVE` on present `cow.lent`; no swap bit or PFN is emitted.
- `Mm::pgtables_bytes` / `pgtables_pages` read `Mmu::table_bytes` / `table_pages` (root, intermediate, active and retired L3 tables; monotonic until `Mmu` drop).
- `Mm::exact_swap_pages` returns `None` if `!pagemap_readable()`, short-circuits to `Some(0)` if `host_swap_bytes() == Some(0)`, else collects non-reserved non-foreign written `Anonymous` (`touched_windows` if `> EAGER_MAX`, excluding borrows), written `PrivateFile`, and `shmem_like` `Shared` VMAs plus `borrowed_host_runs`, merges host-contiguous spans via `sum_merged_spans`, and sums pagemap bit 62 (`appine_hal::swapped_pages`).
- `Mm::swappable_nonresident_pages` walks written non-reserved non-foreign private anon VMAs (`touched_windows` if `> EAGER_MAX`, excluding borrows via `own_runs`), scans present soft PTEs via `mmu.next_present` fast-forwarding across contiguous `Vma::present_run` spans, and counts non-resident 4 KiB pages via `mincore` plus non-resident `borrowed_host_runs`. Unmapped, reserved, unwritten, file-backed, and `MADV_DONTNEED`-zapped pages are excluded (`Mm::discard_range` zaps soft PTEs, unmirrors Direct Arena, and resets `present_run` on non-vDSO private anon ranges when pagemap is unreadable and soft PTEs or CoW entries exist).

#### Tier 3 (native helper processes)

- When `self.native_pid()` is `Some(pid)`:
  - `resident_pages`, `peak_resident_pages` (ignoring `fresh`), and `plan(None)` call `native::proc_rss_pages(pid)` (O(1) `/proc/<host_pid>/status`, `RssAnon + RssFile + RssShmem`, or `VmRSS` without split fields); `resident_split` calls `native::proc_rss_split_pages(pid)`. Includes the ~1.3 MiB helper/SHM baseline.
  - `plan(Some(_))` (cgroup `Usage`) calls `native::proc_pss_pages(pid, self)`, summing `Pss` strictly across guest mappings `< GUEST_VA_LIMIT` from `/proc/<host_pid>/smaps` so shared/CoW pages across sibling helpers count proportionally and `>= 256 GiB` helper mappings are excluded.
  - `stack_bytes` calls `native::proc_maps_vm_layout(pid, self).2` (single pass over `/proc/<host_pid>/maps`, excising `SIGRET_STUB_VA`, matching `[stack]` labels plus O(1) guest `MAP_GROWSDOWN` size from `/proc/<host_pid>/status` `VmStk` minus high host `[stack]`).
  - `pagemap` calls `native::read_proc_pagemap(pid, addr, pages)` (`/proc/<host_pid>/pagemap` across host pages, zeroing `>= GUEST_VA_LIMIT` and `SIGRET_STUB_VA`, clearing PFN bits `0..=54`, preserving upper flags incl. swap bit 62).
  - `exact_swap_pages` returns `Some(native::proc_swap_pages(pid))` from `/proc/<host_pid>/status` `VmSwap` (works even when `/proc/self/pagemap` is SELinux-blocked); `swappable_nonresident_pages` returns `0`.
  - `smaps`/`smaps_rollup` delegate directly to `native::read_proc_smaps` in `kernel/procfs`, and `oom::log_killed` uses `resident_split()`, bypassing `resident_in`.

### App-wide and cgroup pressure

- Guest faults bypass the kernel layer while non-native processes share one host process (and Tier 3 helpers run as sibling host processes), so `kernel/oom` polls limits to prevent Android LMK killing the app.
- `k.oom.limit` initializes from `MachineOptions.memory_limit`: `None` calls `default_limit()` (half host RAM, or `u64::MAX` if 0); `--memory-limit none` passes `Some(u64::MAX)`. Guests cannot write root `memory.max` (`EPERM` via `nsdelegate`). Failed root measurement or a caught panic in `oom::check` permanently sets `k.oom.limit = u64::MAX` while child limits stay active.
- Root usage (`footprint(k)`) sums `app_memory(k)` (`anon + shmem + swap`, excluding host file cache):
  - Without active Direct Arenas (`!direct_arena::has_active_arenas()`) or live native helpers (`live_native_pids(k)` empty, collecting unique `ThreadGroup::native_proc.host_pid() > 0` plus lock-free `native::zygote_host_pid()` when any helper is live), `fast_self_memory()` reads `/proc/self/status` (`RssAnon + RssShmem - written_code_bytes + VmSwap`, or `VmRSS` with 0 shmem on pre-4.5 hosts).
  - With active Direct Arenas or live native helpers, `app_memory_for` sums `/proc/self/smaps_rollup` (`Pss_Anon + Pss_Shmem + SwapPss` with `Swap` fallback, no `written_code_bytes` subtraction, fallback `fast_self_memory()`) plus each live native PID's `/proc/<pid>/smaps_rollup` (per-PID fallback `/proc/<pid>/status`, skipping gone PIDs), deduplicating Direct Arena mirrors, W^X code views, `NativeShm`, `ExecMemfdCache`, `wl_shm`, and IPC `memfd`s.
- Child cgroups with memory controller and numeric `memory.max`/`memory.high` use `cgroup::measure_memory` (`Usage`, updating `mem_peak`).
- `oom::check` runs under BKL per timer wakeup (followed by `cgroup::notify_changes`):
  1. Returns `None` immediately (without `stop_checks`) if `k.oom.limit == u64::MAX` and no child limits exist; returns `Some(next)` if `k.oom.next` is in the future.
  2. Stops (`k.oom.next = None; return None`) when `shared.stop_checks(|| all_sleeping(k))` succeeds. Tasks set `sleeping = true` (`SeqCst`) in `Cx::wait`, `Cx::unlocked`, and fast `sleep`, clear it (`SeqCst`) on wait return (`Relock::drop`, `fast::sleep`, panic catches, native RPC wakeups), and call `Shared::resume_checks()` at the top of `task.rs` run loop (`!in_guest`) and before native helper RPC waits.
  3. Measures root via `measure_root_check`: without arenas/helpers, runs `measure_root` on `fast_self_memory()`; with arenas/helpers, reads O(1) `fast_app_memory(&native_pids)` (`/proc/<pid>/status` across self + helpers) and consults `app_memory_for(&native_pids)` (`smaps_rollup` PSS) only when `fast > limit` or `fast > pss_watermark` (setting `pss_watermark = fast + max(fast / 16, 1 MiB)` and updating `peak` from PSS; `reset_peak` zeroes `pss_watermark`). If accurate usage exceeds `limit`, runs `reclaim_dbt_memory()` (`trim_dbt_pool()` + `unmap_written_code()` + `native::clear_exec_cache()` + `native::clear_shm_pool()` + `native::drop_zygote_spare_nonblocking()`) and resamples, then `reclaim_over_limit` (droppable reclaim across `ROOT` + resample).
  4. Iterates child `memory.max` limits until `over.is_some()` (root over-limit skips child `memory.max`; at most one OOM scope per round), reclaiming droppable pages and resampling on discard, caching `used` for `memory.high`.
  5. Iterates child `memory.high` limits (reusing cached samples). When `UNMAPPING == 0` and `note_memory_high_state` reports a new crossing or growth (`used > mem_high_last`; resets to 0 when `used <= high`), runs `handle_memory_high` (`high += 1`, `reclaim_dbt_memory`, subtree `reclaim_droppable`; never kills).
  6. Schedules `k.oom.next = Some(now + interval.max(now.elapsed() * 20))`: `5 ms` (`NEAR_INTERVAL`) if `near` (`used > limit / 4 * 3` for root or any checked child limit); `1 s` (`IDLE_NATIVE_INTERVAL`) if `over.is_none()`, any native helper exists (`has_native` or any `g.native_proc.is_some()`), and `all_sleeping_including_native(k)` confirms every non-kernel-sleeping thread is in `SLOT_IDLE` with `/proc/<hpid>/task/<htid>/stat` state `S` or `D`; `20 ms` (`INTERVAL`) otherwise.
  7. If `over` is `Some((domain, used, limit))`, skips when `UNMAPPING != 0` or `waiting_for_victim(k, now)`; else increments `mem_events.max` (hierarchical) and calls `out_of_memory`.
- Direct cgroup writes (`cgroup::write`): child `memory.max` calls `recheck()` and if `used > max` invokes `out_of_memory` directly (without incrementing `max` or checking `UNMAPPING`); child `memory.high` calls `recheck()` (resetting `mem_high_last = 0` on `"max"`) and if `note_memory_high_state` is true calls `handle_memory_high`. For both, `syscall/fs.rs` calls `recheck()` and wakes `shared.timers`.

### Droppable-page reclaim

- `reclaim_droppable` calls `Mm::reclaim_droppable()` once per distinct available `Mm` (`Rc::as_ptr`) in `domain`.
- `Mm::reclaim_droppable` skips non-droppable, non-anonymous, reserved, foreign, and I/O-write-pinned VMAs, freezes eager write probes (`finish_write_probe`, deferring `demote_direct_arena()` after the VMA walk if any Direct Arena downgrade fails), and skips `!was_written()`. It collects `touched_windows(s)` clipped to `host_len()` for VMAs `> EAGER_MAX`, or `(s, end)` if `mmu.next_present(s, end) < end` for smaller VMAs. For each range, `unmap_and_unmirror` unmirrors from any active Direct Arena (via `arena_op_with_relief_parts`), unmaps via `unmap_or_clear_superpages` (unmirroring any widened superpage clear range and expiring page watches), and demotes Direct Arena on unmirror failure; it then clears `present_run`, pushes executable ranges to `code_ranges`, sets `dirty = true`, calls `sync_except(None)`, and calls `discard_region_host` (whole pages `MADV_DONTNEED` or `MADV_REMOVE`/`FALLOC_FL_PUNCH_HOLE` for `memfd`, partial ends zeroed; later reads refault zeros). No-op for Tier 3 helpers (no guest VMAs in `self.vmas`).

### Victim selection, `oom_score`, kill, and reap flow

- `out_of_memory` returns early if `waiting_for_victim(k, now)` (`< 1 s` since last `victim` with live threads). Else it runs `reclaim_over_limit`, returns if `used <= limit`, moves expired live `victim` to `k.oom.stuck`, prunes dead `stuck` entries, and calls `select`.
- `select` / `select_with` scans `k.groups.values()` (ascending `tgid`) in `domain`, skipping `stuck` and ineligible groups (`eligible_mm` `None`: `INIT`, `oom_score_adj == -1000`, zombies without live `k.tasks`, or `vfork` children sharing `Mm` with `parent_thread`).
- `badness_with` scores `rss + swap + pgtables_pages + oom_score_adj * (total / 1000)` (`i64`), where `total` in 4 KiB pages is `host_ram.max(limit) / PAGE_SIZE` for `ROOT` and `limit / PAGE_SIZE` for child cgroups, caching `(mem_pages, rss)` per `*const Mm`. Ties (`points >= best`) pick higher `tgid`. If none is eligible, nothing is killed, logged, or counted.
- `swap_context` builds one pass mode (`Exact`, `Zero`, or `Fallback` scanning every unique live `Mm` incl. `-1000` protected ones, giving `cand` if `total_cand <= host_swap_pages`, else `(cand * host_swap_pages) / total_cand`). Tier 3 helpers bypass `SwapContext` in `swap_pages_for_mm` and `proc_score`, reading `exact_swap_pages()` directly.
- `oom::proc_score` returns `0` if `eligible_mm` is `None`; else scores against `total = (ram_and_swap() / PAGE_SIZE).max(1)` scaled to `((1000 + points * 1000 / total) * 2 / 3).max(0)`. With unreadable pagemap on non-native `Mm`, it skips `fallback_swap_context` when `scaled(host_swap) == scaled(0)` or `scaled(cand.min(host_swap)) == scaled(0)`.
- Kill/reap sequence in `out_of_memory`:
  1. Increments `oom` on `domain` (and ancestors) and sets `k.oom.victim = Some((downgrade, now))`.
  2. If `victim.exiting.is_some()`, calls `reap` and returns without `oom_kill`, logs, or `oom.group` scan.
  3. Logs to stderr, writes three klog lines (`memory: usage ... failcnt ...` using `domain`'s hierarchical `mem_events.max`; `oom-kill:constraint=CONSTRAINT_MEMCG,...`; `Memory cgroup out of memory: Killed process ...` using `resident_split()` for native helpers and `resident_in` over `mm.regions()` otherwise), and records `bug::KillReason::OutOfMemory`.
  4. Calls `kill(k, &victim)` (`signal::group_exit` with `SIGKILL` if `exiting.is_none()`, unconditionally incrementing `oom_kill` on `victim.cgroup`).
  5. If `cgroup::oom_group(k, victim.cgroup, domain)` finds a topmost cgroup with `memory.oom.group == "1"` between `victim.cgroup` and `domain`, increments `oom_group_kill` and kills every live member in its subtree with `tgid != INIT && oom_score_adj != -1000` (including `stuck` and `victim` itself, logging `log_killed` and incrementing `oom_kill` again like Linux `mem_cgroup_scan_tasks`, skipping duplicate `bug::record_kill` for `victim`).
  6. Calls `reap` once per distinct `Mm` across killed groups: verifies `oom::will_free_mem` on the group and every live `Mm` sharer (returning `false` if any group, `task.res`, or `mm` is borrowed), samples `sample_rss` on each, and calls `Mm::release()` if `try_borrow_mut()` succeeds.

### `process_mrelease` and `Mm::release`

- `process_mrelease(pidfd, flags)`: `EINVAL` if `flags != 0`; `EBADF` if not `FileKind::Pidfd` (incl. `/proc/<pid>` dir fds); `ESRCH` if non-leader thread pidfd, reaped, or no live thread; `EINVAL` unless target and all live `Mm` sharers satisfy `syscall::mem::will_free_mem`. Samples `sample_rss` on target and all live sharers inside `mm.try_borrow_mut()`, then calls `m.release()` (repeated calls succeed).
- `oom::will_free_mem(k, g)` requires `g.core.is_none()`, `g.exiting.is_some()`, and `!g.single_exit || (g.leader_exit.is_none() && g.threads.len() == 1) || any(t.killed)`. `syscall::mem::will_free_mem` also accepts `has_fatal_pending(k, g)` (unkillable pid-ns init excluded; live untraced thread has unblocked pending non-coredumping fatal `DEFAULT` signal).
- `Mm::release_with_native` (called by `process_mrelease` and `oom::reap` with the target/sharer `NativeProc`; `#[cfg(test)] Mm::release()` wraps `None`) leaves VMAs intact:
  - Tier 3 native (`native_proc.is_some()` or `native_pid().is_some()`): sets `native_released = true`, runs `NativeProc::release_memory` (`SIGUSR2` + async-signal-safe helper self-`madvise(MADV_DONTNEED)` over `< GUEST_VA_LIMIT` private non-exec non-`PROT_NONE` VMAs, avoiding `CAP_SYS_NICE`; falls back to `native::release_proc_memory(pid)` `SYS_process_madvise` only without a `NativeProc`), and clears `native_ovl_holds`.
  - Non-native: clears `native_maps`, `native_unmap_tombstones`, and `native_ovl_holds`, and skips `prot::EXEC` and `reserved()` VMAs:
    1. Remaps `cow.borrowed` in anon VMAs via `cow_map_shared` in `leaf_chunks` (per-page retry on error; unremapped pages and `cow.lent` stay in `retained`), calls `arena_unmirror(g, n)` and `remove_borrowed`, then `give_back` (one `shootdown()` before returning loans).
    2. For written non-skipped VMAs: `Anonymous` calls `discard_unlent_in` (skips VMA if `has_io_write_pins()`, else invalidates page watches and `discard_region_host`); `PrivateFile` with `!v.cow` caps length to `page_up(contents_len()).unwrap_or(v.len).min(v.len)`, runs `discard_whole_host_pages` (non-`memfd` host file) or `discard_region_host` (anon/`is_memfd()` copy), and invalidates page watches over the discarded range.
    3. Surviving threads read zeros or file contents rather than taking `SIGBUS`.

### Written code-view release

- `oom::unmap_code_views` runs on the timer thread regardless of memory limits (under `bug::catch`). When due (`code_views` `None` or elapsed), if `!idle || code_views.is_some()`, calls `appine_engine::unmap_written_code()` to drop double-counted writable W^X aliases; if all threads sleep and `shared.stop_checks(|| all_sleeping(k))` succeeds, sets `code_views = None` until `resume_checks()`, else schedules `now + 1 s`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/time` (`machine::timers`): `oom::check`, `oom::unmap_code_views`, followed by `cgroup::notify_changes`.
- `kernel/boot` (`Machine::start`): initializes `k.oom.limit` from `MachineOptions.memory_limit` or `oom::default_limit()`.
- `kernel/process`: `Shared::resume_checks()` in run loop; `ThreadGroup::sample_rss*` calls `Mm::peak_resident_pages` at exit, execve, and `getrusage`.
- `kernel/native`: `Shared::resume_checks()` before native helper RPC waits; `ThreadGroup::sample_rss` at last-thread native exit.
- `kernel/procfs`: `Mm::{resident_split, resident_pages, resident_in, cow_shared, pagemap, stack_bytes, pgtables_bytes, exact_swap_pages}`, `oom::proc_score`.
- `kernel/cgroup`: `oom::{measure, reset_peak, app_memory, out_of_memory, handle_memory_high}`, `k.oom.{limit, peak, recheck}`, `oom::Events`, `Usage`, `Mm::pgtables_bytes`.
- `kernel/fileio` (`syscall/fs.rs`): `oom.recheck()` and `timers.signal()` on cgroup `memory.max` and `memory.high` writes.
- `kernel/mm` (`syscall/mem.rs`): dispatches `process_mrelease`.

### Outbound

- `kernel/mm`: VMA table, `Vma::{droppable, was_written, present_run, host_len, contents_len, reserved, foreign}`, `finish_write_probe`, `touched_windows`, `shmem_like`, `regions`, `discard_range`, `direct_arena::has_active_arenas`, `unmap_and_unmirror`, `Mm::{arena_unmirror, demote_direct_arena}`.
- `kernel/cow`: `Cow::{lent, borrowed, borrowed_pages}`, `LoanTable::shared_stats`, `Cow::own_runs`, `cow_map_shared`, `give_back`, `discard_unlent_in`.
- `kernel/hostmem`: `HostRegion::{reserved, foreign, is_memfd, memfd_backing_at, has_io_write_pins}`, `UNMAPPING`, `discard_region_host`, `discard_whole_host_pages`.
- `engine/mmu`: `Mmu::{table_bytes, table_pages, next_present, invalidate_page_watches}`.
- `kernel/mmu`: `unmap_or_clear_superpages`, `Mm::{shootdown, sync_except}`, executable `code_ranges`.
- `kernel/native`: `zygote_host_pid`, `clear_exec_cache`, `clear_shm_pool`, `drop_zygote_spare_nonblocking`, `proc_memory_usage`, `proc_memory_usage_pss`, `proc_rss_pages`, `proc_rss_split_pages`, `proc_pss_pages`, `proc_swap_pages`, `proc_maps_vm_layout`, `read_proc_pagemap`, `release_proc_memory`, `NativeProc::{host_pid, is_tid_host_sleeping}`.
- `kernel/cgroup`: `ROOT`, `memory_limits`, `memory_high_limits`, `measure_memory`, `note_memory_high_state`, `memory_event`, `oom_group`, `Cgroups::{path, is_within, get}`.
- `kernel/signal`: `signal::group_exit`, `klog::printk`; `kernel/bug`: `bug::record_kill`, `KillReason::OutOfMemory`; `kernel/procfs`: `pseudo::comm_str`.
- `hal` (`appine_hal`): `memory_usage`, `memory_usage_pss`, `host_swap_bytes`, `memory_info`, `ram_and_swap`, `resident_pages`, `memfd_resident_pages`, `memfd_has_data`, `page_residency`, `touched_pages`, `swapped_pages`, `pagemap_readable`, `page_size`.
- `engine/dbt` (`appine_engine`): `written_code_bytes`, `unmap_written_code`, `trim_dbt_pool`.

## Invariants and gotchas

- Root OOM checks measure whole-tree anon+shmem+swap (no host file cache); child cgroups and victim scores measure guest VMAs or helper RSS (incl. file pages; shared once per cgroup via `Usage`/`proc_pss_pages`, once per process in scores, swap in scores only; `swap_context`/`proc_score` read `host_swap_bytes()` directly without `smaps_rollup`).
- If `/proc/<pid>/smaps_rollup` is unreadable while Direct Arenas or multiple native helpers run, root accounting falls back to `/proc/<pid>/status` and can double-count shared `memfd` `RssShmem`.
- With active Direct Arenas or native helpers, `measure_root_check` skips `smaps_rollup` and leaves root `peak` unchanged while `fast <= limit && fast <= pss_watermark` (~6.25% hysteresis, min 1 MiB) until `oom::measure` or `reset_peak`.
- `resident_in`, `resident_split`, and `plan` exclude borrowed extents from the borrower's own host scans (`Cow::borrowed_pages` counts in full for RSS, `resident_in` checks owner residency, `Usage` unions host spans).
- `touched_windows` and `swappable_nonresident_pages` require every non-zero private anon page to have a soft-MMU or CoW entry, and `Vma::present_run` to be shrunk or cleared on every unmap, discard, or split.
- Guest faults bypass the kernel and Tier 1 can dirty GB/s, so limits need headroom; `IDLE_NATIVE_INTERVAL` (`1 s`) can delay detecting helper-local allocation after a local futex wakeup without an RPC until the next check resumes `20 ms`/`5 ms` polling. Polling skips `memory.max` kills and `memory.high` events while `UNMAPPING != 0`, whereas direct writes bypass `UNMAPPING`.
- `reclaim_dbt_memory` never flushes live `DbtSpace`s under BKL and relies on `EXEC_CACHE` and `SHM_POOL` remaining leaf mutexes that never acquire BKL and `drop_zygote_spare_nonblocking` using non-blocking `try_lock` + `MSG_DONTWAIT`; `reclaim_droppable` covers sealed VMAs, `INIT`, and `-1000` processes, relying on wipe-on-fork to stay loan-free.
- `failcnt` in OOM klog is `domain`'s hierarchical `mem_events.max`; under `memory.oom.group`, the picked victim is logged and counted twice in `oom_kill` (matching Linux `mem_cgroup_scan_tasks`).
- `Mm::release` and `Mm::reclaim_droppable` skip private anon backing while `HostRegion::has_io_write_pins()` protects an in-flight host write.

## Confirmed bugs / technical debt

- On Android hosts where SELinux blocks `/proc/self/pagemap` and host `VmSwap > 0`, `mincore` cannot distinguish swapped private anon pages from untouched pages inside eager (`<= 1 MiB`) or 2 MiB demand-filled spans; OOM scoring scales non-native candidates against host `VmSwap`, while non-native `/proc/<pid>/status` `VmSwap` reports 0 (Tier 3 helpers still report exact `VmSwap` from `/proc/<host_pid>/status`).

## Open questions

None.

## To verify

- Linux 6.1 behavioral comparisons (`mm/oom_kill.c`, `fs/proc/task_mmu.c`, `mem_cgroup_scan_tasks`, `task_will_free_mem`) were checked from kernel knowledge rather than against an upstream Linux 6.1 source tree.
