# Soft-MMU (kernel/mmu) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/mmu"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Soft-MMU decisions made before kernel/mmu was split from kernel/mm keep their `kernel/mm` tags and live in `.agents/decisions/kernel/mm.md`: D1, D13, D16, D39 and the page-table half of D4.

## Constraint index (compressed active decisions)

> Full text of D1–D21: `git show 2bbb39d207cf149cd87c107cbef785da30bb8380:.agents/decisions/kernel/mmu.md`

- **D1** — `kernel/mmu` was split out of `kernel/mm` to own soft-MMU consistency, PTE population, shootdowns, and code spaces while VMA mutations record what `kernel/mmu` synchronizes (later narrowed by D22) (44a21b7)
- **D2** — Tier 0 computes the candidate host address alongside the shared tag check and uses a fixed-width same-page copy on unwatched scalar hits (pre-split `engine/mmu`), using the candidate only after a hit and checking faults/watchpoints before writeback (16914003)
- **D3** — Tier 1 retains the top byte in data TLB tags/addends, walks the low 48 bits, and requires read+write permission for cached writes (pre-split `engine/mmu`), using untagged addresses for exclusives and icache invalidation (8bc0e63b)
- **D4** — `CodeGroup::memops` tracks admitted shared memops restricted to `group.ranges` separately from per-process `Mm::memops`, setting `memops_dirty` when a sole member leaves and refreshing shared translation sources on final membership drop (9b3b6860, 99b74cef)
- **D5** — `mm.rs` maps the shared in-process SHA-256-verified bundled libc snapshot and registers Tier 1 memop entry points only for executable mappings of that snapshot, invalidating translations on executable mapping changes (6b59a1b4)
- **D6** — Soft page tables support 4 KiB-host-aligned 2 MiB L2 superpages (`PTE_SUPER`) with atomic `demote_l2`, up to 256 retired L3 tables per `appine_mmu`, real table-allocation accounting, and a 1024-entry tail `stlb` bypassed when `nwatch != 0` (pre-split `engine/mmu`) (42d49fc0, e6e88b55)
- **D7** — `Mm::fault_in` fills `FILE_FAULT_SPAN` (16 MiB, clipped to VMA and EOF) for read-only non-FUSE `PrivateFile`/`Shared` mappings while keeping 2 MiB `LEAF_SPAN` for anonymous, writable, and FUSE `Fill` mappings (relying on file mappings staying outside `touched_windows`) (d0945a96)
- **D8** — Eager page-table fills roll back failed new-mapping fills, retain successful entries on existing VMAs, and prefill unwritten anonymous pages read-only until first admitted write (never upgrading CoW pages via the anonymous fast path) (0e02d7cd, 71790fde, 9d0ad1b6)
- **D9** — Shootdowns and membarriers fence quiescence, target global commands by registration across every live address space, capture shared-write baselines before granting writable translations, and complete revocation before host truncation or invalidation (47231a42, 523ae8a9, f495f2cc, b421eac0)
- **D10** — Private file-page detachment records the detached host page on first write and shares that record across split views rather than inferring private status from byte values (11816722)
- **D11** — Weak `PageWatch` handles survive permission changes, expire on backing replacement/move/discard, and pre-demote only partially covered boundary superpages before unmap (pre-split `engine/mmu`), preserving translations and watches on failed preparation (6eb822d7, bb31dbda, d7a28ce2, 33e95609)
- **D12** — Allocation-free `appine_mmu_unmap_noalloc` clears partially covered L2 superpages whole and exact L3 entries elsewhere, expiring `PageWatch`es across the widened range (pre-split `engine/mmu`); never use it to widen over private anonymous VMAs (e9761fd4)
- **D13** — Guest entry writes `in_guest` relaxed, issues one `SeqCst` fence, loads `(tlb, code, space)` relaxed with `Acquire` on TLB change, and non-sleeping fast syscalls staying `InGuest` exit guest mode when `dbt.is_some()` and `generations.code` changed (da5ba1ef)
- **D14** — `Mm::sync_except` and `Mm::shootdown` share `shootdown_users()` (kicking only `in_guest` threads), `Mm::quiesce_except` keeps kicking all users for fork/membarrier, and `syscall::dispatch` gates post-syscall `Mm::sync` on `Mm::needs_sync()` (ff0a4e4c)
- **D15** — Membarrier advertises `MEMBARRIER_CMD_GET_REGISTRATIONS` (bit 9) in `QUERY` and returns the calling `Mm`'s registration mask after rejecting nonzero flags with `EINVAL` (3dbd72b8)
- **D16** — Persistent Tier 1 templates store in pinned `<store_dir>/dbt-cache/` (pre-split `kernel/dbt-cache`; per-VMA keys later unified in `kernel/dbt-cache` D14 and budget raised in D19/D13), loading off-BKL with `accepts_disk_load` revalidation and excluding `FileSource::Ephemeral` (b661cf60)
- **D17** — `enqueue_persist` exports eligible `.dbt` templates in-memory into a bounded `PendingQueue` without retaining `Arc<DbtSpace>` (pre-split `kernel/dbt-cache`), marking prewarmed deltas `require_base = true` for `flock`-serialized merging (f0ee794a)
- **D18** — Warm-pool `.dbt` exports and loads gate on `PendingQueue` known counts and `!space.has_source_blocks` (pre-split `kernel/dbt-cache`), preserving `tracked -> pending` lock ordering and `require_base = true` on delta fallbacks (2405d40e)
- **D19** — DBT disk cache raises budgets (`512 MiB` later raised to `1 GiB` in `kernel/dbt-cache` D13, `1024` files/persisted entries) and stamps `[UTIME_OMIT, UTIME_NOW]` lazily off-BKL in `finish_load` only for `Ok(n) if n > 0` loads older than 24 h (pre-split `kernel/dbt-cache`) (dd20574e)
- **D20** — Carved `.so` segments replace wider same-file pre-carve spans via `DiskSource::{same_file, strictly_covers}`, scale re-export growth to `max(256, known / 4)`, and batch exit block counting through `DbtSpace::source_block_counts` (pre-split `kernel/dbt-cache`) (3ee1d569)
- **D21** — Multi-member `CodeGroup`s (`members > 1`, `prune = false`) skip `DbtDiskCache` locking in `Mm::record_disk_sources` when every live `DiskSource` is already registered in `group.disk_sources` (pre-split `kernel/dbt-cache`) (d5a7dd75)

## Active (full detail)

### D22: `kernel/mmu` narrows to `mm.rs` PTE population, shootdowns, code groups, and `kernel/dbt-cache` hooks after splitting `engine/mmu` and `kernel/dbt-cache`

- **What**: `kernel/mmu` owns `mm.rs` page-table population, shootdowns, quiescing, generations, code-change log, memops, code groups, `CodeSpace` attachment (`code_space_with_arenas`, `remove_user`), and `kernel/dbt-cache` hooks (trimmed in place to `25,119 B` / `54.5%` in `ade1d900` while delegating Direct Arena lifecycle details to `kernel/mm`), moving `core/kernel/src/dbt_cache.rs` to `kernel/dbt-cache` and the C soft-MMU radix page table (`mmu.c`), per-CPU software TLB (`cpu.c`, `interp.c`), `Mmu` wrapper, and `tests/mmu.rs` to `engine/mmu`.
- **Why**: Splitting `kernel/dbt-cache` and `engine/mmu` separated low-co-change C radix/TLB code from `mm.rs`, and `ade1d900`'s full refresh eliminated Direct Arena layout/pool/mirroring duplication that had pushed `kernel/mmu.md` to `38,255 B` (83.0% of one read).
- **Tradeoffs**: Pre-split decisions for `engine/mmu` and `kernel/dbt-cache` remain here, and changes crossing `Mmu`/`PageWatch`, `mm.rs` disk-cache hooks, or end-to-end Tier 2 mirror + shootdown flows read both relevant maps.
- **Watch out**: Keep cross-map references aligned on `engine/mmu` owning `Mmu` and `Cpu::{tlb_flush,translate}`, `kernel/mm` owning Direct Arena lifecycle, and `kernel/mmu` owning shootdowns and code groups without re-duplicating Direct Arena mechanics here.
- **Source**: f89d75eb, f4140be4, ade1d900

### D23: `itlb` flushes sparsely and BKL page-table mutators batch release fences and destination L3 lookups

- **What**: Track occupied Tier 0 `itlb` slots with `itlb_used` for sparse flushing, use relaxed BKL leaf writes fronted by one `__ATOMIC_RELEASE` fence (with relaxed zero stores in `unmap_noalloc`) while keeping acquire/release on readers and table publication, and cache `(dst_leaf_base, target)` across 2 MiB spans in `appine_mmu_move`.
- **Why**: Unconditional 8 KiB `itlb` zeroing on every Tier 1 flush, per-page `LDAR`/`STLR` alternation in BKL-serialized leaf loops, and repeated destination L0–L2 walks in `appine_mmu_move` wasted hot-path CPU time.
- **Tradeoffs**: Mutator code in `mmu.c` must distinguish relaxed BKL leaf updates from release-ordered table-pointer publication and concurrent reader loads.
- **Watch out**: Publishing any newly allocated L2 or L3 table pointer must keep release semantics so lock-free Tier 0 and Tier 1 walkers never read uninitialized entries.
- **Source**: 0dbe5b03

### D24: `Mm::munmap` and `Mm::protect` skip shootdowns when no soft-MMU PTEs exist in the range

- **What**: Mark `dirty` and retain non-reserved `HostRegion`s in `graveyard` only when `Mm::munmap` or `Mm::protect` finds at least one present soft-MMU entry (`next_present`) across the affected range.
- **Why**: Avoiding `generation` bumps and `shootdown_users` kicks on ranges without present PTEs eliminates spurious shootdowns across heavily multithreaded workloads like Firefox.
- **Tradeoffs**: Leaves `HostRegion::drop` to handle off-BKL host `munmap` deferral directly whenever `graveyard` is skipped.
- **Watch out**: Any path that installs soft-MMU entries without maintaining the `next_present` absence invariant before `munmap` or `protect` would skip a required shootdown.
- **Source**: 3a3fe189

### D25: `CodeGroup` demotes bounded conflicting ranges in place and allows re-joinable multi-member leaves

- **What**: Add `CodeGroup::demoted` (disjoint from `ranges` and `claims`) and `admit_or_demote` gated on sharing at least half of member bytes and half of group bytes or matched ranges with cumulative demotions capped at 25% of bytes and 64 intervals (pruning `disk_sources` and `memops` on demotion), replace immediate sticky `unshareable` with `group_leaves < MAX_GROUP_LEAVES` (2), cap open groups per inode at `MAX_GROUPS_PER_KEY` (4), and defer `new_tag()` until admission succeeds.
- **Why**: Single late-`dlopen` `.so` overlaps evicted entire child processes from large shared `CodeGroup`s, and sticky `unshareable` on early `execve` layout divergence stopped processes like Firefox's `forkserver` from founding a shared group for their children.
- **Tradeoffs**: Demoted ranges fall back to per-member private tags without cross-member sharing or memops, and open groups cap at 4 per executable inode with at most 2 multi-member leaves per address space.
- **Watch out**: Workloads with many incompatible layouts for one inode fall back to private spaces past `MAX_GROUPS_PER_KEY`, and VMA mutations must preserve strict disjointness among `ranges`, `claims`, and `demoted`.
- **Source**: 38578d5c

### D26: Anonymous JIT W^X flips update `CodeGroup::claims` incrementally without full sync scans

- **What**: Replace `Mm::exec_changed` with `ExecChanges` (`full` plus incremental `private` range deltas) so `Mm::sync_except` applies private executable additions and removals directly via `CodeGroup::apply_private_changes` and skips `check_code_group` and `record_disk_sources` whenever `!full` and no added range overlaps `group.ranges`.
- **Why**: Frequent anonymous JIT W^X `mprotect` flips previously triggered full multi-thousand-VMA `exec_split`, vDSO verification reads, `admit_strict`, and `DbtDiskCache` re-hashing even though no file-backed executable mapping changed.
- **Tradeoffs**: Adds interval coalescing and splitting in `CodeGroup` plus a reusable `Vec<PrivateExecChange>` on `Mm` to cut post-loader `Mm::sync_except` overhead on JIT workloads while keeping `claims` exact.
- **Watch out**: Any future trusted `exec_source`, persistent `DiskSource`, or memop-eligible mapping outside `Backing::PrivateFile` or `vdso_range()` must be excluded from `ExecChanges::is_private_vma`, and `Mm::needs_sync()` must cover every state cleared by `Mm::sync`.
- **Source**: 0c910c0f

### D27: Tier 1 immutable disk sources require trusted `v.content` with no RWX `PrivateFile` overlap

- **What**: Publish only `Mm::immutable_disk_source` entries (requiring both `Mm::disk_source` and trusted `v.content` outside the 2 s racy `ctime` window, with no `Vma::is_rwx_private_file` overlap) via `DbtSpace::set_immutable_sources` in `record_disk_sources` and `CodeGroup::admit_or_demote`, and call `exec_changes.mark_full()` in `clip_file_mappings` on any truncation of a trusted executable VMA.
- **Why**: Eliding per-block guest-word `memcmp` on mapped `.dbt` hits requires a sound kernel guarantee that the mapped executable bytes still match immutable on-disk content.
- **Tradeoffs**: Recently modified files inside the 2 s racy window and processes with RWX private-file overlaps fall back to per-block `memcmp`, and `members > 1` `record_disk_sources` scans VMAs for `is_rwx_private_file` before taking its fast return.
- **Watch out**: Any VMA mutation that alters a trusted private-file mapping's bytes without clearing `v.content` and re-running `record_disk_sources` or `admit_or_demote` would leave a stale `immutable_sources` entry.
- **Source**: 1195f1fd

### D28: Immutable ELF `.rodata` mappings publish per-`CodeGroup` and prefill via 2 MiB superpages

- **What**: Track `Mm::ro_changed` (included in `needs_sync()`) and `CodeGroup::{ro_ranges, ro_demoted}` to reconcile and publish up to `DbtSpace::RO_SOURCES` (512) immutable read-only `PrivateFile` mappings whose inode also holds an `EXEC` VMA via `sync_ro_sources`, while `prefill_ro_sources` eagerly fills `> EAGER_MAX` `.rodata` spans with read-only 2 MiB `fill_shared` superpages up to `v.eager_len()`.
- **Why**: Tier 1 `.rodata` constant folding needs verified immutable read-only sources kept consistent across VMA mutations and multi-process `CodeGroup` conflicts, and demand-only paging past `EAGER_MAX` (1 MiB) missed nearly all `.rodata` loads during cold translation.
- **Tradeoffs**: Adds a few hundred bytes of L2 superpage PTE metadata per large `.rodata` segment and an extra BKL reconciliation pass when read-only ELF VMAs mutate.
- **Watch out**: Every VMA mutation changing backing, permissions, or `written` state on a `PrivateFile` VMA or overlapping `CodeGroup::ro_ranges` must set `ro_changed = true`, and `prefill_ro_sources` must stay bounded by `v.eager_len()` to preserve `SIGBUS` past EOF.
- **Source**: 80b4f0bd

### D29: `Mm::live_disk_persist_snapshot` exposes live `DbtSpace` and `DiskSource` views without pinning

- **What**: `Mm::live_disk_persist_snapshot()` returns `Option<LiveSpaceSnapshot>` carrying `Weak<DbtSpace>`, `dbt_regs`, and current `CodeGroup::disk_sources` or ungrouped `disk_code_sources()`.
- **Why**: Off-BKL quiescent and pre-trim live `.dbt` persistence needs each active `Mm`'s `DbtSpace` and eligible `DiskSource`s without holding the BKL during export or pinning `DbtSpace` past teardown.
- **Tradeoffs**: Collects a fresh `Vec<DiskSource>` per live space at most once per settled burst or `trim_memory()` call rather than maintaining a parallel cross-thread source registry.
- **Watch out**: Keep `Mm::live_disk_persist_snapshot()` aligned with `Mm::drop` teardown eligibility whenever `CodeGroup::disk_sources` or `Mm::disk_code_sources()` rules change.
- **Source**: 21881b15

### D30: Disk/RO source collection coalesces contiguous same-file VMAs and `UnchangedExec` elides redundant refill invalidation

- **What**: `mm.rs` adds zero-allocation `CoalesceDiskSources<I>` for `disk_code_sources`/`immutable_disk_sources`, coalesces adjacent same-file VMAs in `ro_sources`, generalizes `disk_source_covers`, `CodeGroup::ranges_cover`, and `sync_group_ro_sources` to contiguous multi-VMA spans, and records `UnchangedExec` in `Refill::unchanged_exec` so `apply_refill_flags` drops redundant `(r.start, r.len)` entries from `code_ranges` on identical unmodified immutable executable refills.
- **Why**: V8's `mremap(MREMAP_DONTUNMAP)` left three unmerged adjacent `PrivateFile` VMAs in Renderer that broke unsplit `S_full` coverage checks and tainted `ro_immutable` via redundant `code_ranges` invalidation.
- **Tradeoffs**: Preserves Linux's split-VMA `/proc/self/maps` semantics after `mremap(MREMAP_DONTUNMAP)` at the cost of small contiguous-span checks in `disk_source_covers`, `ranges_cover`, and `sync_group_ro_sources`.
- **Watch out**: `UnchangedExec` must continue requiring `!v.written`, `v.fill.is_none()`, `v.tmpfs().is_none()`, and exact `(file_id, content, disk_content)` plus `prot` equality outside the racy window so mutated backing files never bypass invalidation.
- **Source**: 0aaab611

### D31: `CodeGroup` isolates relocating `GNU_RELRO` members in `private_only` mode and hashes `[256 KiB, 32 MiB]` RELRO VMAs

- **What**: `mm.rs` recognizes trusted `PrivateFile` RELRO VMAs in `[RELRO_MIN_BYTES (256 KiB prod / 4 KiB test), RELRO_MAX_BYTES (32 MiB)]` (`is_relro_ro`), hashes them lazily with 4-lane XXH64 (`Vma::relro_hash`, inherited across `Mm::fork` and cleared on mutations/splits), joins `CodeGroup`/warm-pool spaces immediately with `CodeSpace::private_only = true` while `deferred_relro_spans` remain writable, promotes via `space.retire_tag` and a `space_generation` bump once read-only, and triggers `DbtDiskCache::prewarm_relro_sources` after `mprotect(PROT_READ)`.
- **Why**: Dynamic linkers write `.got`/`.data.rel.ro` before `mprotect(PROT_READ)`, so naive `CodeGroup` sharing during child `execve` either spawned extra 256 MiB caches or retired shared `RELRO_FOLDED` blocks, while small per-process read-only `.data` ranges carry random pointers unsuitable for shared folding.
- **Tradeoffs**: `GNU_RELRO` segments outside `[256 KiB, 32 MiB]` skip RELRO folding, and each `execve` hashes its `GNU_RELRO` bytes once (~1.5 ms for Chromium's 11.2 MiB; `fork` inherits `relro_hash` for free).
- **Watch out**: Every VMA write, discard, split, remap, or truncate path that modifies private file bytes must clear `Vma::relro_hash` and set `ro_changed` so stale folded constants are never served.
- **Source**: 37862f12

### D32: `CodeGroup` indexes sorted ranges with prefix-max search and skips redundant immutable/RO sync work

- **What**: `CodeGroup` keeps `ranges` sorted with a parallel `ranges_max_end` prefix-max `Vec<u64>` (`has_overlapping_range`, `ranges_cover_indexed`) and `intervals_overlap` binary search on sorted `demoted`/`ro_demoted`/`ro_ranges`, computes `has_rwx_file` and `exec_inodes` once per sync, bounds `has_writable_exec_file_overlap` to `vmas.range(first..end)`, gates `record_disk_sources_covered` with `registered.contains(&src)` and `disk_sources_gen`/`imm_published: Cell<Option<u64>>`, adds `Vma::ro_prefilled: Cell<bool>` cleared on every VMA mutation/fork/split, and reads vDSO bytes into an 8 KiB stack buffer.
- **Why**: Unbiased `perf` showed `Mm::sync_except` spending 5.47% of Wave 2 Chromium `WARM_STARTUP` under the BKL across 141 `.so`s due to O(N^2)/O(N*V) scans and redundant `prefill_ro_sources`/`set_immutable_sources` calls.
- **Tradeoffs**: Adds small per-`CodeGroup` index vectors (`<= 256` entries) and a 1-byte `Cell<bool>` per VMA while avoiding interval-tree complexity and leaving `admit_or_demote` demotion logic unchanged.
- **Watch out**: Every VMA mutation, split, or fork path altering backing pages or permissions must clear `Vma::ro_prefilled` alongside `relro_hash`, and every `CodeGroup::ranges`/`disk_sources` mutation must call `rebuild_ranges_index` or bump `disk_sources_gen`.
- **Source**: 0881a88b

### D33: `CodeGroup::admit_or_demote` evaluates its member retention gate strictly on file-backed layout bytes

- **What**: `CodeGroup::admit_or_demote` computes the `>= 50%` member retention check against trusted file-backed `layout` bytes (`Self::ranges_bytes(layout)`) rather than summing anonymous/JIT `private` reservations, while keeping `shares_group_core` and the demotion caps (`<= 64` intervals, `<= 25%` of the shared universe) unchanged.
- **Why**: Large virtual JIT regions such as V8's 253.9 MiB `[anon:v8]` CodeRange outweighed the 194.3 MiB file-backed executable text and caused single-range conflicts to evict 12–14 VS Code processes into separate 256 MiB `DbtSpace` caches.
- **Tradeoffs**: Processes carrying large anonymous JIT reservations stay consolidated inside one shared `CodeGroup` with per-member private tags, relying on the 25% demotion cap and canonical library sharing to prevent arena saturation.
- **Watch out**: Consolidating many heavy Electron/V8 processes into a single 256 MiB `DbtSpace` can still pressure the 240.6 MiB arena ceiling and trigger startup flushes if cross-process `.so`/`.node` duplication returns.
- **Source**: 6488cfa0

### D34: `Mm::code_space` checks code-space emptiness in O(1) via `DbtSpace::has_blocks`

- **What**: `Mm::code_space` computes the `empty` flag passed to `record_disk_sources` via `!self.code_space.as_ref()?.space.has_blocks()` instead of `block_count() == 0`.
- **Why**: Calling `block_count() == 0` under the global BKL on every child attaching to a shared `CodeGroup` stalled guest threads on `BKL + d->lock` while linearly scanning hundreds of thousands of `flushed_items` after a capacity flush.
- **Tradeoffs**: Still acquires `d->lock` briefly in O(1) to inspect `table_count`, `blocks_dead`, and `flushed_live`.
- **Watch out**: Off-BKL callers in `kernel/dbt-cache` that still use `block_count()` for threshold checks continue scanning `flushed_items` whenever `flushed_live > 0`.
- **Source**: a29abb26

### D35: `ensure_arena_mirrored_for` promotes eligible written non-memfd `PrivateFile` VMAs on demand

- **What**: Extend `ensure_arena_mirrored` to `ensure_arena_mirrored_for(&mut self, addr, need, current)` to promote eligible written non-memfd `PrivateFile` VMAs (no `io_write_pins`, quiescing siblings via `quiesce_except(current)` when writable and multi-threaded) via `unshare(s)`, then run `sync_except` and `cpu.tlb_flush()` in `task.rs` when `needs_sync()`.
- **Why**: Writable ELF `PT_LOAD` segments whose initial `mmap` exceeded `WRITABLE_FILE_MEMFD_MAX` due to a large `.bss` tail (e.g. `libscudo.so`'s `512 MiB` `.bss`) skipped eager `memfd` materialization and stayed unmirrorable after `MAP_FIXED` shrinking, causing ~`450k` `SIGSEGV`s/s.
- **Tradeoffs**: Adds one `unshare`, `quiesce_except`, and TLB flush on the first Direct Arena fault to an eligible written non-memfd `PrivateFile` VMA (also mirroring `write_force`-patched RO file pages coherently).
- **Watch out**: Written non-memfd `PrivateFile` VMAs whose shrunk slice still exceeds `WRITABLE_FILE_MEMFD_MAX` (`64 MiB`) stay unmirrorable and fall back to Tier 0 single-stepping.
- **Source**: b3dfd8dd

### D36: `Generations::arena` reloads `(ARENA_BASE, ARENA_MASK)` in place on elastic Direct Arena growth

- **What**: Add `Mm::arena_generation`/`Generations::arena`, create Tier 2 spaces via `DbtSpace::new(exe, self.dbt_regs.with_arena())` while keeping `direct_arenas: Option<Rc<RefCell<ArenaOwners>>>` on `Mm`, publish `arena_generation` (`SeqCst`) before `quiesce_except(None)` in `ensure_arena_covers`, preserve admitted `FilePages` write rights in `arena_mirror_all_vmas()`, and reload `Dbt::set_arena(base, size)` in place in `task.rs`.
- **Why**: Elastic buddy-pool growth needed to relocate `(ARENA_BASE, ARENA_MASK)` across live threads without dropping `CodeSpace` or invalidating Tier 2 JIT translations.
- **Tradeoffs**: Adds one relaxed load (`generations.arena`) to the `!in_guest` header and a brief BKL read on rare (`<= 3` per process) growth transitions, leaving `DbtSpace::new_with_arena` only for engine tests.
- **Watch out**: Every `task::run` attach path (`startup`, `NativeExit::ToDbt`, `now.2 != seen.2`, `Flow::Exec`) must capture `seen.3` (`arena`) inside the same BKL hold as `space_of(&k)` to avoid stale window bounds.
- **Source**: 8351a7f3

### D37: `CodeGroup` partitions by `(exe_inode, regs)` to share Tier 2 code spaces via unified attach/detach

- **What**: Add `regs: DbtRegs` to `CodeGroup`, filter `join_group`/`found_group` by `(key, regs)`, route Tier 1 and Tier 2 through unified `Mm::attach_code_space(groups, self.effective_dbt_regs())` and `Mm::detach_code_space()` (keeping shared tag-0 translations for surviving peers while retiring `private_only` tags), and add `Generations::arena_activity`.
- **Why**: Tier 2 previously bypassed `CodeGroup`, duplicating JIT CPU and W^X memory across multi-process workloads and missing shared `memops` and `GNU_RELRO` folding.
- **Tradeoffs**: Re-attaching after eviction or promotion re-runs `sync_memops`/`sync_ro_sources` once, and `CodeGroup::MAX_GROUPS_PER_KEY` (`4`) applies independently per `(exe_inode, regs)`.
- **Watch out**: Any `Mm` path swapping `direct_arena` or `code_space` without calling `detach_code_space` would leak `CodeGroup::members` or `claims`.
- **Source**: 69b27513

### D38: Lazy fork-child Tier 2 promotion unifies with `try_promote_direct_arena` and preserves RO borrowed mirrors

- **What**: Extend `needs_arena_promotion_check` and `is_ready_for_arena_promotion` for `arena_promotable` spaces (`exits >= FORK_PROMOTE_EXITS` or age `>= 20 ms` with `cpu_ns >= FORK_PROMOTE_CPU_NS`), flip `direct_arena_eligible = true`/`arena_promotable = false` in `try_promote_direct_arena` after `quiesce_except` and `detach_code_space`, clear `arena_promotable` in `release_direct_arena(true)`, and preserve RO borrowed mirrors across `arena_mirror_vma_range`/`arena_protect_vma`.
- **Why**: Promoting a forked child from Tier 1 to Tier 2 must detach its Tier 1 `CodeSpace` and join the parent's Tier 2 `CodeGroup` without racing guest execution or stale TLBs.
- **Tradeoffs**: Each thread of a promoted child takes one `space_generation` reload to switch from Tier 1 `Dbt` to the shared Tier 2 `CodeGroup`.
- **Watch out**: Keep initial Tier 2 lease acquisition in `Mm::code_space_with_arenas` gated on `direct_arena_eligible` (not `arena_promotable`) so short-lived fork children stay on Tier 1.
- **Source**: 8e723fcd

### D39: Tier 2 `DbtSpace` hooks participate in `.dbt` disk caching using `cs.space.regs()`

- **What**: Lift `!regs.uses_arena()` / `!cs.space.uses_arena()` early returns across `Mm::{attach_code_space, persist_after_unlock, live_disk_persist_snapshot, record_disk_sources, found_group, sync_ro_sources}` and pass `cs.space.regs()` uniformly in `detach_code_space`, `live_disk_persist_snapshot`, `take_disk_loads`, and `sync_ro_sources` (`prewarm_relro_sources`).
- **Why**: Temporary Phase 3 guards kept Tier 2 out of persistent `.dbt` templates, and several hooks passed `self.dbt_regs` instead of the attached `CodeSpace`'s actual register profile.
- **Tradeoffs**: Mixed Tier 1/Tier 2 workloads persist distinct `.dbt` files per `DbtRegs` profile in the shared disk-cache budget (suppressed for promotion-pending fork children in D45).
- **Watch out**: Keep Tier 2 canonical `.so` placement stable so monolithic libraries (`libxul.so`, Mesa) do not split `CodeGroup`s or churn `relro.hash` keys.
- **Source**: 96e96267

### D40: `ArenaMirrorStatus::OutOfMemory` cleanly demotes VMA-starved Direct Arena tasks to Tier 1

- **What**: Return `ArenaMirrorStatus::{Mirrored, Skipped, OutOfMemory}` from `arena_mirror_{vma,present,borrowed}_range`, thread `current: Option<&Arc<TaskSync>>` through `release_direct_arena`/`demote_direct_arena_on_enomem`/`install_direct_arena`/`arena_mirror_all_vmas`, centralize `ensure_arena_mirrored_for` teardown in `finish_arena_mirror` (demoting and returning `ArenaMirrorOutcome::NotArena` on `OutOfMemory`), and return `false` from `try_promote_direct_arena` if initial mirroring demotes.
- **Why**: Mirroring, demand fault recovery, and lazy promotion needed to separate persistent host `ENOMEM` from unmirrorable backing so VMA-starved tasks switch cleanly to Tier 1 without trap storms or leaked leases.
- **Tradeoffs**: `&self` `fault_range` callers still perform best-effort relief without `&mut self` demotion, deferring final demotion to `ensure_arena_mirrored_for` or the next guest access.
- **Watch out**: Non-`ENOMEM` host errors on `mirror_fd` still map to `ArenaMirrorStatus::Skipped` (`Unmirrorable`, Tier 0 single-stepping) and should be monitored on Android OEM kernels.
- **Source**: 1c1a8948

### D41: `prefill_ro_sources` walks coalesced sub-VMAs and `move_range` flags `ro_changed` on deferred RELRO moves

- **What**: Walk `self.vmas.range(first..s_end)` in `Mm::prefill_ro_sources` to prefill every non-exec `is_ro_source` sub-VMA when `eager > EAGER_MAX`, `s.len > EAGER_MAX`, or `is_relro_ro`, and set `self.ro_changed = true` in `Mm::move_range` whenever `!self.deferred_relro_spans.is_empty()` and a writable `PrivateFile` VMA moves.
- **Why**: `prefill_ro_sources` previously inspected only the head VMA at `s.start` (skipping trailing coalesced `.rodata` sub-VMAs), and `move_range` missed ungrouped warm-pool `deferred_relro_spans`.
- **Tradeoffs**: Small non-exec `.rodata` sub-VMAs next to `> EAGER_MAX` `.text` run one idempotent `fill_shared` pass before latching `v.ro_prefilled = true`, and moving any writable `PrivateFile` VMA while `deferred_relro_spans` is non-empty triggers one `sync_ro_sources` check.
- **Watch out**: Keep `fill_shared` clamped to `v.eager_len().min(v.len)` so `SIGBUS` past EOF is preserved and existing PTEs stay untouched.
- **Source**: 0ce687d0

### D42: `CodeGroup` isolates `vdso_svc` translations with `VDSO_SVC_ID` and excludes both sentinels via `is_vdso_id`

- **What**: Verify `[vdso]` against `self.vdso_image()` in `Mm::exec_source`, tag `vdso_svc` mappings with `CodeGroup::VDSO_SVC_ID` (differing from `VDSO_ID` in `id[4]` so `same_file` keeps them disjoint), exclude both via `CodeGroup::is_vdso_id` in `file_sources()`, and flag `exec_changes.full = true` in `Mm::vdso_syscalls`.
- **Why**: Processes using `vdso::svc_image()` needed shared vDSO translations in `CodeGroup`s without colliding with host-vDSO spaces or exporting synthetic vDSO entries as file sources.
- **Tradeoffs**: Adds a second synthetic sentinel constant in `CodeGroup` that every file-source filter must exclude.
- **Watch out**: Comparing `id == CodeGroup::VDSO_ID` directly instead of `CodeGroup::is_vdso_id` would misclassify `VDSO_SVC_ID`.
- **Source**: 9fcb60d5

### D43: Non-failable `target_arena_size()` sizes Hybrid Tier 2 leases from accessible non-vDSO VMAs and keeps sparse-high-VA forks promotable

- **What**: Remove `vdso_timens`, `restore_host_vdso()`, and `highest_vma_end()`, make `Mm::target_arena_size() -> u64` size buddy leases from accessible (`prot != 0`) non-foreign/non-`[vdso]` VMAs (returning `MIN_ARENA_SIZE` when `arena_sparse_high_va` holds or any non-vDSO VMA exceeds cap), and keep sparse-high-VA forked children `arena_promotable = true` so they share the parent's Tier 2 `CodeGroup`.
- **Why**: High-VA native `[vdso]` from `execve` and Hybrid Tier 2 retention of past-cap spaces made `restore_host_vdso()` demotion machinery obsolete and let sparse-high-VA fork families stay on Tier 2.
- **Tradeoffs**: Simplifies `release_direct_arena`, `code_space_with_arenas`, and `try_promote_direct_arena` while keeping time-namespace `vdso_syscalls()` intact across fork and demotion.
- **Watch out**: Any future Tier 2-specific vDSO variant must maintain `CodeGroup` `VDSO_ID`/`VDSO_SVC_ID` partitioning.
- **Source**: 475d63cb, 74c92379

### D44: `SpaceAttachment` reloads `Dbt::set_arena_segs` via `arena_generation` and lazily attaches Layer 2 sparse segments

- **What**: Carry `direct_arena_seg_table_ptr()` in `SpaceAttachment`, reload `Dbt::set_arena_segs(segs_ptr)` alongside `(base, size)` in `task::run` on `arena_generation` changes (bumping on first bind and quiescing siblings on slot edits), lazily attach sparse segments via `ensure_sparse_seg_attached` in `ensure_arena_mirrored_for`, and wire `Backing::Shared` `tmpfs` demand mirroring and `punch_tmpfs` unmirroring.
- **Why**: Active Direct Arena threads needed live Layer 2 segment-table attachment without detaching `Dbt` or flushing jump caches, while routing unleased/colliding/unmirrorable high-VA accesses to Layer 1 `STUB_ARENA_TLB`.
- **Tradeoffs**: First-time sparse-segment attachment per segment briefly quiesces sibling threads under the BKL.
- **Watch out**: Any path releasing or swapping `ArenaLease` must bump `arena_generation`/`space_generation` and quiesce siblings before dropping the pinned `Box<ArenaSegTable>`.
- **Source**: ac68970a

### D45: `fault_range` mirrors `Backing::Shared` `tmpfs` directly and `skips_tier1_disk_cache` suppresses transient Tier 1 `.dbt` I/O

- **What**: Call `arena_mirror_vma_range` directly in `Mm::fault_range` for newly admitted `Backing::Shared` `tmpfs` pages when `direct_arena.is_some()`, and skip `record_disk_sources`, `persist_after_unlock`, and `live_disk_persist_snapshot` whenever `skips_tier1_disk_cache(uses_arena)` (`!uses_arena && is_fork_promotion_pending()`) is true.
- **Why**: Shared `tmpfs` faults previously forced `ensure_arena_mirrored_for` to rescan `LEAF_SPAN`, and transient Tier 1 spaces on `arena_promotable` fork children loaded and wrote `48 MiB` of duplicate Tier 1 `.dbt` files before promoting.
- **Tradeoffs**: Short-lived non-exec fork children that never reach promotion translate their few Tier 1 blocks cold without touching `.dbt` disk images.
- **Watch out**: A long-lived forked child stuck permanently below the promotion threshold (`256` exits / `20 ms` CPU) would miss Tier 1 `.dbt` reuse.
- **Source**: 19cfdd87

### D46: `TmpfsFaultSeq` adaptively clusters sequential `Backing::Shared` `tmpfs` faults (`16–512 KiB`) under generous quota

- **What**: Add `TmpfsFaultSeq` to `FilePages::admit` so guest faults (`demand == PAGE_SIZE`) on `Backing::Shared` `tmpfs` stay `4 KiB` for the first four sequential faults (and permanently when `< 1024` free pages), then ramp `16 -> 32 -> 64 -> 128 -> 256 -> 512 KiB` while updating `fill_shared`, `protect_shared`, and `arena_mirror_vma_range` per cluster.
- **Why**: Passing `demand = 4 KiB` on multi-megabyte Wayland SHM and `/dev/shm` Mojo buffers triggered ~`30k` `PageFault`s on VS Code startup and ~`33k` during settle across Tier 1 and Tier 2.
- **Tradeoffs**: On mounts with `>= 4 MiB` free quota, faulting five or more sequential pages of a sparse `MAP_SHARED` file can pre-instantiate up to the next cluster in `st_blocks` and `SEEK_DATA`.
- **Watch out**: Any future test expecting exact single-page granularity after five or more sequential faults on a generous-quota tmpfs mount will observe clustered pages.
- **Source**: e81b64de

### D47: `Mm::promote_anon_to_memfd` prefers `alloc_seg_memfd_at` before falling back to `MEMFD_SLAB_POOL`

- **What**: Route `Mm::promote_anon_to_memfd` through `self.alloc_seg_memfd_at(s, host_len)` before falling back to `direct_arena::alloc_memfd_region_pooled(host_len)`.
- **Why**: On-demand promotion of inherited non-`memfd` anonymous VMAs inside high-VA sparse segments previously drew from `MEMFD_SLAB_POOL` and fragmented unified `SparseSegLease` host VMAs.
- **Tradeoffs**: Incurs no penalty when ineligible, occupied, or at the global cap because `alloc_seg_memfd_at` returns `None` cleanly.
- **Watch out**: Preserves the same `SegMemfd` 1:1 occupancy and `UnifiedSegMap::non_unified` fallback invariants as `new_anonymous_for_mm_at` (`kernel/mm` D90).
- **Source**: 1ce540eb

### D48: `Mm::sync_ro_sources` defers `set_ro_sources` while `still_writable`, checks pooled RELRO spans, refreshes `trust` on promotion, and `sync_memops` publishes empty `gops`

- **What**: Return early during `still_writable` in `Mm::sync_ro_sources` (removing the premature `set_ro_sources` call while keeping `promoted_from_private || *group_ro != ro || ro.is_empty()`), extract `writable_space_relro_spans` for `attach_code_space`/`writable_group_relro_spans`/`sync_ro_sources`, refresh `cs.space.trust(&self.code_sources())` and force `set_ro_sources` upon `private_only` promotion, and publish empty `gops` in `Mm::sync_memops`.
- **Why**: Publishing partial `.rodata` while `deferred_relro_spans` were still writable retired all pooled `GNU_RELRO` and `.so` `ro_folded` blocks on warm `node` startup, and omitting empty `gops` could leave `memop_pool_stale` set.
- **Tradeoffs**: `dbt_recheck` runs right after `GNU_RELRO` seals rather than before `ld-musl` starts.
- **Watch out**: Multi-member groups where member 1 exits while `private_only` rely on `retire_tag` cleaning private blocks while preserving `d->sources` and `d->ro_immutable` for subsequent members.
- **Source**: 7e1ac748, 6926254b

## Superseded

- ~~128 MiB / 256-file DBT disk cache budget (D16 in part, b661cf60)~~ → replaced by **D19** in dd20574e (2026-12-03)
- ~~512-entry persisted LRU cap for warm-pool DBT cache tracking (D18 in part, 2405d40e)~~ → replaced by **D19** in dd20574e (2026-12-03)
- ~~Placing `core/kernel/src/dbt_cache.rs` under `kernel/mmu` (D16 in part, b661cf60)~~ → replaced by **D22** and `kernel/dbt-cache` **D1** in f89d75eb (2026-12-04)
- ~~D22 ownership of the C radix page table (`mmu.c`), per-CPU TLB/STLB/itlb (`cpu.c`, `interp.c`), `Mmu` wrapper, and `tests/mmu.rs` in `kernel/mmu` (f89d75eb)~~ → replaced by **D22** and `engine/mmu` **D1** in f4140be4 (2026-12-16)
- ~~Counting anonymous/JIT `private` executable reservations in `CodeGroup::admit_or_demote`'s `member_total_bytes` retention gate (D25 in part, 38578d5c)~~ → replaced by **D33** in 6488cfa0 (2026-12-21)
- ~~Keeping Tier 2 out of the `.dbt` disk cache until Phase 5 (D37 in part, 69b27513)~~ → replaced by **D39** in 96e96267 (2026-12-27)
- ~~`vdso_timens`, `restore_host_vdso()`, and past-cap demotion in `target_arena_size()` (475d63cb)~~ → replaced by **D43** in 74c92379 (2026-12-28)
- ~~Publishing `.rodata` sources during `still_writable` in `Mm::sync_ro_sources` (D48 in part, 7e1ac748)~~ → replaced by **D48** in 6926254b (2026-12-29)
