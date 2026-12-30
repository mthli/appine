# ARM64 native execution backend (kernel/native) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/native"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)

## Active

### D1: Helper seccomp, VA bounds, deferred Fast-SVC patching, and SHM synchronization enforce strict Tier 3 isolation

- **What**: Enforce `AUDIT_ARCH_AARCH64` in the 6-instruction seccomp BPF filter and `< 256 GiB` VA limits across helper syscalls and host `vm_read*`/`vm_write`, defer Fast-SVC patching/I-cache flush/final `mprotect` to `BOOT_CMD_GO` with island/sigret/brk and `__unmapself` guards, verify multi-threaded `ThreadCtx` lookup via `g_ever_multithreaded` + `SYS_gettid`/`alive_tid`, redirect guest registers via synthetic `k_rt_sigframe` + `SYS_rt_sigreturn` with per-thread `fault_recover_pc`, and coordinate host/helper IPC via `SeqCst` SHM futexes, pre-initialized `slots[0] = SLOT_IDLE`, serialized `NativeProc::ctrl_op`, raw-pointer `SlotRef` accessors, and a persistent `"native-spawner"` thread (`F_DUPFD >= 5`).
- **Why**: Hardening review uncovered seccomp/VA boundary bypasses, eager Fast-SVC and `__unmapself` hazards, spoofable thread-context lookup, ARMv8.3+ SHM futex reordering, Rust aliasing UB, interleaved `SCM_RIGHTS` control sockets, transient `PR_SET_PDEATHSIG` parents, and a fork slot-0 state overwrite deadlock.
- **Tradeoffs**: Adds modest startup and control-path synchronization overhead from deferred `BOOT_CMD_GO` patching, `ctrl_op` serialization on FD-passing/fork RPCs, and a persistent spawner thread.
- **Watch out**: Keep synthetic `k_rt_sigframe` ABI offsets verified by `_Static_assert` against NDK headers and maintain lockstep `ctrl_op`/SHM protocol semantics between `guest.c` and `native.rs`.
- **Source**: 5fbcb237

### D2: Fast-SVC scanning is scoped to core libraries and RPC spinning uses `CNTVCT_EL0` time budgets

- **What**: Exclude `udisksd`, `geoclue`, `fusermount3`, and `*/geoclue-*/.../agent` in `is_auto_eligible`, limit `BOOT_CMD_MAP_SEG` Fast-SVC patching to interpreters, static binaries without `PT_INTERP`, `<= 4 MiB` dynamically linked main segments, and `should_scan_fast_svc_lib` libraries, and replace fixed 2000-yield loops in `rpc_exchange` and `wait_slot_req` with wrap-safe `CNTVCT_EL0` spinning (`40 us` active, `5 us` on blocking syscalls/`RPC_VFORK_WAIT`/post-`FUTEX_WAIT`) preserving `SeqCst` futex ordering.
- **Why**: Startup `.text` scanning and fixed-yield spinning wasted cycles across CPU speeds, while additional idle daemons unnecessarily consumed slots in the bounded native helper pool.
- **Tradeoffs**: Dynamically linked binaries larger than `4 MiB` with inline `svc #0` outside libc fall back to `seccomp-bpf` trapping.
- **Watch out**: Monitor mobile power/thermal impact under the `40 us`/`5 us` spin budgets and keep `spin_ticks_for_rpc` updated when new blocking syscalls are added.
- **Source**: 7bc39396

### D3: `native.rs` and `guest.c` stay single-file modules organized via private phase helpers and `offsetof` asserts

- **What**: Decompose monolithic loops (`run_loop`, `spawn_and_load`, `wait_slot_req`, `handle_rpc_loop_regs`, `guest_helper_main`) into cohesive private phase/action helpers in place while tightening internal visibility, locking `GuestStartRegs`/`FastSvcFrame` ASM layouts with `offsetof` `_Static_assert`s, removing dead fields/macros (`RPC_CLONE_CHILD_READY`, `FastSvcFrame.orig_x0`), and preserving `x17 = g_shm` across the `native_fast_svc_entry` ID-cache fast path.
- **Why**: Stacked feature, hardening, and tuning commits left oversized control loops, duplicated bookkeeping, dead C/ASM definitions, and overly broad `pub(crate)` visibility.
- **Tradeoffs**: Adds small private helper functions without splitting `native.rs` or `guest.c` into additional files.
- **Watch out**: Preserve `SeqCst` futex orderings, `ctrl_op` lock scopes, `SlotRef` raw-pointer access, `tctx->fault_recover_pc`, and `40 us`/`5 us` spin budgets across future refactors.
- **Source**: 9702ecdc

### D4: `vfork_done` uses `Arc<AtomicBool>` and `NativeThread` is compile-time asserted `Send`

- **What**: Replace `Rc<Cell<bool>>` with `Arc<AtomicBool>` (`Release`/`Acquire`) for `TaskState::vfork_done` and `PendingAction::CloneThread::vfork_done`, and add a compile-time `assert_send::<NativeThread>()` check in `native.rs`.
- **Why**: `PendingAction::CloneThread` previously carried a non-atomic `Rc<Cell<bool>>` across off-BKL RPC waits and dropped it outside the BKL while the child held a clone under the BKL.
- **Tradeoffs**: Allocates one atomic `Arc` per `CLONE_VFORK` instead of a non-atomic `Rc`, negligible relative to fork/exec cost.
- **Watch out**: Keep `Release` stores before `signal_later` paired with `Acquire` loads in parent wait loops so vfork completion stays synchronized across DBT and native execution.
- **Source**: eb21c3fe

### D5: `unmap_tx_seq` orders tracked unmaps across native `fork`, and `ZygoteClient` caps stall retries at 8 s

- **What**: Sequence helper tracked unmaps via `NativeShmHeader.unmap_tx_seq` (`slot->aux1`) captured under `g_mem_lock` during `ACT_FORK_PROC` and coordinated on the host with `FORK_BARRIER_PENDING`, `fork_unmap_barrier`, and `UnmapCommitGuard` so pre-fork unmaps commit before `mm.fork_native` while post-fork unmaps wait until `ForkFlightGuard` drops; tighten `ZygoteClient` to 2 s timeouts with 3 retries (8 s max), pass `MSG_NOSIGNAL`/`MAP_LOCKED` consistently, guard `nw == 0` in `build_sealed_exec_memfd`, and factor `exec_memfd_*_in` for isolated tests.
- **Why**: Concurrent tracked unmaps could cross the `execute_fork` snapshot boundary to strip live child mappings or leak stale parent labels, a wedged Zygote could stall spawns for up to 25 s, and parallel tests raced on global `EXEC_CACHE_EPOCH`/`EXEC_CACHE`.
- **Tradeoffs**: Adds one atomic increment per tracked unmap and an off-BKL sequence check while a fork is in flight, leaving non-unmap RPCs at zero overhead.
- **Watch out**: Every helper path that allocates an `unmap_tx_seq` must deliver that tag to `run_loop` so `UnmapCommitGuard` advances `unmap_done_seq` (helper death unblocks waiters via `helper_exited`).
- **Source**: d5d4ff0a

### D6: Startup-cache, `ACT_MAP_FD`, and polling helpers are factored in place with serialized `ACTIVE_PROCS` tests

- **What**: Extract `map_fd_anon_exec_locked`, `finish_direct_fd_map_locked`, and `install_helper_fds` (unifying `publish_deferred_map_locked`) in `guest.c`, tighten `exec_cache_epoch`/`MapAckMode`/`map_fd_ack_mode` to private, factor `wait_until_or_helper_exited`, `dup_or_clear_cloexec`, `alloc_helper_channels`, `MapFdArgs`/`PendingMapFd`/`MapFdLease`, and RAII test fixtures in `native.rs`, and guard `ProcReservation` tests with `ACTIVE_PROCS_TEST_LOCK`.
- **Why**: Stacked startup-cache and hardening commits left duplicated `ACT_MAP_FD`/fd-shuffling blocks, four repeated polling loops, an 18-parameter `handle_pending_map_fd`, overly wide visibility, and an unguarded `ACTIVE_PROCS` unit test.
- **Tradeoffs**: Adds small private helper functions and parameter structs without changing file layout or wire protocols.
- **Watch out**: Preserve async-signal-safe post-`fork()` rules and `g_mem_lock`/`ctrl_op` lock scopes when editing extracted helper functions.
- **Source**: 86095e2b

### D7: `RPC_RELEASE_HOLD` shares the fork unmap barrier, fast-path panics set `in_rpc`, and fault handlers use `SA_NODEFER`

- **What**: Allocate `alloc_unmap_seq_locked()` under `g_mem_lock` when popping `g_released_holds` (passing the tag in `slot->aux1` for `wait_unmap_fork_barrier` and BKL-scoped `UnmapCommitGuard` in `RPC_RELEASE_HOLD`), set `nt.in_rpc = true` before `reply_exit_for_task` in the BKL-free fast-path panic arm, and install `SIGSEGV`/`SIGBUS` handlers with `SA_NODEFER`.
- **Why**: Without sequencing, a concurrent `fork()` could inherit a pre-fork released `OvlWritableMapHold` and disable `OverlayStatCache`, a fast-path panic left the helper blocked in `rpc_exchange`, and masked `SIGSEGV`/`SIGBUS` turned `safe_store_u32_guest` faults during `ACT_EXIT_THREAD` inside `fault_handler` into helper-wide `force_sig_fault` kills.
- **Tradeoffs**: Adds one atomic `unmap_tx_seq` increment per hold release and permits nested `SIGSEGV`/`SIGBUS` inside `fault_handler` (which exits immediately on unexpected helper PCs when `fault_recover_pc == 0`).
- **Watch out**: `drain_released_holds` must deliver every allocated `seq_tag` via `RPC_RELEASE_HOLD` so `unmap_done_seq` advances.
- **Source**: 254f0694

### D8: Inline path/output RPC helpers and buffer limits are shared between `native.rs` and `guest.c`

- **What**: Export `NATIVE_INLINE_PATH_MAX`/`NATIVE_INLINE_OUT_MAX` as `pub(crate)`, delegate `SlotRef::write_inline_resume` to `write_reply`, extract `FastNativeRpc`/`is_inline_path_syscall`/`is_fast_inline_syscall`/`handle_release_hold_rpc`/`try_fast_native_rpc` in `native.rs` and `maybe_fill_inline_path`/`apply_inline_out` in `guest.c`, and skip the redundant `fast.refresh` on `RPC_SYSCALL` `Flow::Continue`.
- **Why**: Inlined `RPC_RELEASE_HOLD`, BKL-free fast-path RPC handling, and inline buffer copies bloated `run_loop` and `handle_rpc_loop_regs`, duplicated `write_reply` fields, and triggered back-to-back `fast.refresh` calls.
- **Tradeoffs**: Adds a small `FastNativeRpc` enum and static C helpers without changing SHM wire layout or protocol semantics.
- **Watch out**: Keep `NATIVE_INLINE_PATH_MAX` and `NATIVE_INLINE_OUT_MAX` synchronized with `protocol.h`'s `_Static_assert` bounds.
- **Source**: f29e6ad7

### D9: Fast-path stat/readlink output-cap pre-probing is single-threaded only and `NativeInlineIo` buffers enforce 64-byte offsets

- **What**: Restrict `fstat`/`newfstatat`/`statx`/`readlinkat` output-cap pre-probing to single-threaded mode (`g_ever_multithreaded == 0`), short-circuit `g_shared_va_cnt == 0` under `g_mem_lock` in multi-threaded probing, mark `NativeInlineIo` `#[repr(C)]` (tightened to `#[repr(C, align(64))]` in D10) with compile-time 64-byte `offset_of!` assertions on `in_buf`/`out_buf`, and use `read_unaligned`/`write_unaligned` on the host-private side when SHM pointers are 8-byte aligned.
- **Why**: Multi-threaded BKL-free stat/readlink calls contended on `g_mem_lock` during output-cap probing, and default `repr(Rust)` layout could misalign `NativeInlineIo` buffers and disable 64-bit volatile SHM copies.
- **Tradeoffs**: Multi-threaded cache misses on `fstat`/`newfstatat`/`statx`/`readlinkat` fall back to `process_vm_writev` instead of staging through `inline_out` while fast-path hits still reply inline lock-free.
- **Watch out**: Preserve 64-byte alignment of `in_buf` and `out_buf` across future `NativeInlineIo` edits (enforced by compile-time `offset_of!` assertions).
- **Source**: ba3a47b7

### D10: Inline I/O staging helpers are split by syscall family and `NativeInlineIo` is 64-byte aligned

- **What**: Move `clear_slot_inline_io` above `fork_child_reinit`, add `ABI_*_SIZE` constants, and split `stage_inline_{sendmsg,recvmsg,ioctl}` in `guest.c`, while tightening `GUEST_VA_MIN`/`NATIVE_INLINE_IN_MAX`/`NATIVE_INLINE_MAX_SLICES` private, marking `NativeInlineIo` `#[repr(C, align(64))]` with an alignment assertion, and adding `NativeInlineSlice::{new,cap,offset_of}`, `is_valid_inline_va`, `clear_task_inline_io`, and shared inline I/O test helpers in `native.rs`.
- **Why**: Stacked PR #52 commits left duplicated inline-slot zeroing, deeply nested staging with magic ABI struct sizes, `#[repr(C)]` without 64-byte struct alignment on `NativeInlineIo`, wide `pub(crate)` constants, and repetitive test boilerplate.
- **Tradeoffs**: Adds small private helpers and 64-byte alignment on heap-allocated `Box<NativeInlineIo>` (~8.4 KiB) with no change to SHM v3 wire layout or behavior.
- **Watch out**: Keep `ABI_*_SIZE` constants aligned with AArch64 Linux ABI structs and retain the compile-time alignment assertion on `NativeInlineIo`.
- **Source**: 62e1521c

### D11: `.agents/maps/kernel/native.md` is fully source-verified and records the compile-time `NativeSlot` size (`9728 B`)

- **What**: `.agents/maps/kernel/native.md` receives a full source-verified refresh covering `ExecMemfdCache`, `--zygote` prewarmed spawning, `OverlayStatCache` fast-stat routing, and 4-slice inline I/O staging, removes the stale `(not yet created)` marker on its `See` line, and records `NativeSlot` as `9728 B` (`152 * 64 B`) matching `protocol.h` and `native.rs` compile-time assertions.
- **Why**: Tier 3 native execution evolved substantially past its earlier map baseline and `.agents/decisions/kernel/native.md` had just been created, while an external prompt cited an outdated `9472 B` slot size that contradicted code assertions.
- **Tradeoffs**: Overrides the `9472 B` figure from the map-refresh prompt so the architecture map reflects authoritative compile-time invariants.
- **Watch out**: Any future change to `NativeSlot`'s `4096 B` inline input/output staging buffers must update both `protocol.h` assertions and `.agents/maps/kernel/native.md`.
- **Source**: a1dc6e27

### D12: Read-only `MAP_SHARED` `memfd` maps enforce `MAP_FD_FLAG_NO_WRITE` and non-`CLONE_VM` `clone` forwards stack/TLS

- **What**: Tag write-sealed and Android read-only `MAP_SHARED` `memfd` mappings with `MAP_FD_FLAG_NO_WRITE` (`VA_FLAG_NO_WRITE` and `g_no_write_va_overflow` in `guest.c`, preserved across `mremap` and blocking `mprotect(PROT_WRITE)` with `-EACCES`) so `dup_for_map` uses `F_DUPFD_CLOEXEC` without `/proc/self/fd` reopens, and forward non-zero `child_stack`/`CLONE_SETTLS` on non-`CLONE_VM` `clone()` via `FORK_RESUME_SET_{SP,TLS}` in `RPC_FORK_DONE`'s `ACT_RESUME` reply.
- **Why**: Android SELinux `untrusted_app` denies `{ open }` on `memfd_file` during `/proc/self/fd` `O_RDONLY` reopens (breaking Wayland keymaps and Firefox SHM), and dropping `child_stack`/`CLONE_SETTLS` on fork-style `clone()` crashed Firefox sandboxed children with `SIGSEGV`.
- **Tradeoffs**: Unsealed read-only `MAP_SHARED` `memfd`s on Android rely on helper `TrackedVa` enforcement (failing closed on `TRACKED_VA_CAP = 4096` overflow via `g_no_write_va_overflow`) rather than a kernel `O_RDONLY` file description, while reusing existing `MAP_SHARED` tracking slots.
- **Watch out**: Any future helper path that changes mapping protections outside `handle_mprotect`/`handle_mremap` must enforce `VA_FLAG_NO_WRITE`, and `MAP_FD_FLAG_NO_WRITE`/`FORK_RESUME_SET_{SP,TLS}` bits must stay synchronized between `protocol.h` and `native.rs`.
- **Source**: 7984a6c4

### D13: Native `< 256 GiB` VA allocation lowers `MMAP_FLOOR` to `32 GiB`, emulates `VA_FLAG_FILE_ANON` `MREMAP_DONTUNMAP`, and shares boot `PT_LOAD` segments

- **What**: Lower `MMAP_FLOOR` to `32 GiB` with two-sided `g_free_va` coalescing, largest-entry retention, natural power-of-2 alignment (raised from `16 GiB` to `32 GiB` in D17), and `scan_proc_self_maps_locked` free-gap fallback, emulate file-backed `MREMAP_DONTUNMAP` on non-Fast-SVC `VA_FLAG_FILE_ANON` mappings, and share isolated unpatched boot `PT_LOAD` segments via `BOOT_MAP_FLAG_{DIRECT,EXEC_MEMFD}` (`EXEC_CACHE_MAX_SEG_BYTES = 384 MiB`, falling back to `pread_all` if SELinux denies `memfd PROT_EXEC`).
- **Why**: Chromium and Electron/VS Code hit Oilpan `CagedHeap` `-ENOMEM`, V8 `mremap(MREMAP_DONTUNMAP)` `SIGTRAP` on anonymous-backed `.text`, and Android `lmkd` kills from duplicated 200+ MiB private anonymous `PT_LOAD` copies.
- **Tradeoffs**: Lowers the `brk` ceiling from `64 GiB` to `32 GiB`, raises the single-segment `ExecMemfdCache` limit from `64 MiB` to `384 MiB` within the `512 MiB` global cap, and copies `VA_FLAG_FILE_ANON` pages into anonymous memory on `MREMAP_DONTUNMAP`.
- **Watch out**: Keep `NATIVE_MMAP_FLOOR` and `BOOT_MAP_FLAG_{DIRECT,EXEC_MEMFD}` aligned between `protocol.h` and `native.rs`, and keep `VA_FLAG_FILE_ANON` duplication rejecting Fast-SVC-patched segments (`overlaps_fast_island_seg_locked`).
- **Source**: 101115cf

### D14: Blocking helper-local syscalls use `interruptible_syscall6` with `NATIVE_KICK_BIT` polling, and `mincore`/`msync` run locally

- **What**: Route blocking local syscalls through `interruptible_syscall6` (`interruptible_sc_{start,svc,kicked}` checking `tctx->pending_kick` at offset `16`) with `sigusr2_handler` redirection to `LOCAL_SC_KICKED`, drain pre-entry/pre-syscall kicks (`clone_child_entry`, `drain_pre_syscall_kick`), poll `wait_slot_req` every `2 ms` with `kick_thread` re-delivery while `native_kick_pending()` is latched (bypassing `try_fast_native_rpc`), and serve `mincore`/`msync` directly in the helper via `validate_guest_mem_range`.
- **Why**: `SIGUSR2` arriving inside helper code or before `host_tid` publication could leave threads sleeping indefinitely in local `futex`/`nanosleep`, and `mincore` falling through to Tier 3's empty `Mm` VMA table broke Mesa EGL Wayland probes.
- **Tradeoffs**: Adds a compact assembly trampoline, a PC-range check in `sigusr2_handler`, and a `2 ms` poll timer only while a kick is latched, keeping uncontended blocking `futex`/`nanosleep` RPC-free.
- **Watch out**: `interruptible_syscall6` hardcodes `offsetof(struct ThreadCtx, pending_kick) == 16` (guarded by `_Static_assert`), and every future blocking helper-local syscall must use `interruptible_syscall6` instead of raw `sc6`.
- **Source**: c3f36461

### D15: Platform `DEFAULT_MAX_NATIVE_PROCS`, `HDR_FLAG_*` routing, `ACT_MLOCK_OP`, altstack teardown barriers, and procfs/CPU helpers complete Gate 1/2 parity

- **What**: Split `DEFAULT_MAX_NATIVE_PROCS` (`16` Android / `2048` Linux) with idempotent `release_proc_slot`, add `exit_thread_releasing_slot` and non-private `CLONE_CHILD_CLEARTID` `FUTEX_WAIT` altstack barriers, enforce single-owner `clear_child_tid` zeroing in `prepare_exit`, add `HDR_FLAG_*` routing (with `kick_idle_threads` on `0 -> 1` transitions), `ACT_MLOCK_OP` (with `scan_proc_self_maps_locked` non-`PROT_NONE` fallback), `execute_clone_thread_sync`, `helper_thread_cpu_ns`, `vm_{read,write}_force`/`vm_read_partial`, and `/proc/<host_pid>/{maps,smaps,pagemap}` helpers.
- **Why**: Gate 1/2 differential and stress suites exposed `ACTIVE_PROCS` exhaustion and release races, altstack-reuse faults, `clear_child_tid` double-zero `SIGSEGV`s, missed mode transitions, and missing `mlock*`, CPU, procfs, and coredump parity.
- **Tradeoffs**: Reads host `/proc/<host_pid>/{smaps,maps,pagemap,mem,task/*/stat}` on procfs/rusage/coredump paths and leaves soft-MMU-only features (`TmpfsMapping` quotas, FUSE `mmap`, `PTRACE_SINGLESTEP`) documented as known residuals.
- **Watch out**: Every `0 -> 1` `HDR_FLAG_*` transition that shifts syscalls from local to kernel must kick idle helper threads, and `MlockRangeCtx` must stay aligned with Linux `mlock` vs `MLOCK_ONFAULT` semantics.
- **Source**: deac282a

### D16: Fast-SVC auto-disables for guest binary translators and advisory `mmap` hints avoid `[32 GiB, 192 GiB)`

- **What**: Auto-disable Fast-SVC in `fast_svc_enabled(envp, exe_path)` for guest binary translators (`is_binary_translator_exe`: Valgrind tools and `qemu-aarch64*`) while gating `ACT_MAP_FD`'s anon-copy rewrite path on `g_fast_svc_enabled`, and protect `[32 GiB, 192 GiB)` (`NATIVE_LARGE_CAGE_TOP`) from advisory `mmap` hints via `should_ignore_advisory_hint` (widened from `< 64 MiB` small-only hints to all non-`MAP_GROWSDOWN` overlapping hints in D17).
- **Why**: Valgrind's LibVEX crashed (`exit 139`) when Fast-SVC patched client `ld-linux-aarch64.so.1` into hidden islands, and V8's random `GetRandomMmapAddr()` advisory hints fragmented `[32 GiB, 220 GiB)` until parallel Node.js 24 Wasm workers hit `-ENOMEM`.
- **Tradeoffs**: Binary translators pay `seccomp-bpf` `SIGSYS` trap overhead instead of Fast-SVC trampolines, and non-`MAP_GROWSDOWN` advisory hints in `[32 GiB, 192 GiB)` pack top-down rather than landing at the requested hint while `MAP_FIXED`/`MAP_FIXED_NOREPLACE` remain honored.
- **Watch out**: Guest binary translators outside the Valgrind/`qemu-aarch64*` matcher would still hit Fast-SVC rewriting if they decode mapped libc/linker instructions directly, and guests expecting advisory hints in `[32 GiB, 192 GiB)` receive packed addresses above `192 GiB`.
- **Source**: d07969e0

### D17: Hot procfs queries use O(1) `/proc/<host_pid>/status` and `/maps`, multi-threaded RPC spin drops to `5–8 us`, and VA cages use `32 GiB` alignment plus a `>= 4 GiB` cursor

- **What**: Replace hot BKL `/proc/<host_pid>/smaps` walks with pure-tested `/proc/<host_pid>/status` and single-pass `/proc/<host_pid>/maps` helpers (`parse_host_status_kb`, `proc_rss*_pages`, `proc_locked_bytes`, `proc_maps_*`), cut multi-threaded RPC spins to `5 us` host / `8 us` guest (`5 us` on sleep/blocking futex), add local `PR_SET_VMA_ANON_NAME` and short relative `nanosleep` (`<= 1 ms`, `rem == NULL`), fix `& g_page_mask`, raise `preferred_mmap_align` to `32 GiB`, widen `should_ignore_advisory_hint` to all non-`MAP_GROWSDOWN` hints overlapping `[32 GiB, 192 GiB)`, and add `g_large_mmap_cursor` (`>= 4 GiB` downward from `192 GiB`) with best-fit `alloc_free_va_locked`.
- **Why**: Gate 4 profiling exposed 15–18 ms BKL stalls from `smaps` walks during status polling, 40 us multi-threaded spin contention and Go `PR_SET_VMA`/`nanosleep` RPC overhead, an inverted `& ~g_page_mask` gap check, and intermittent VS Code Oilpan `CagedHeap` OOMs from `16 GiB` alignment capping and `>= 64 MiB` advisory-hint fragmentation.
- **Tradeoffs**: O(1) `/proc/<host_pid>/status` RSS includes the helper's own ~1.3 MiB footprint (`libappine_native_guest.so` + `NativeShm`), and all non-`MAP_GROWSDOWN` advisory hints overlapping `[32 GiB, 192 GiB)` are ignored in favor of dense top-down packing.
- **Watch out**: Initialize `g_large_mmap_cursor` alongside `g_mmap_cursor` on boot and exec, and preserve `proc_locked_bytes`'s `parse_proc_smaps` fallback when `native_all_locked && vm_lck_kb > 0` so `mlockall` never charges helper mappings `>= 256 GiB`.
- **Source**: fc315e4f

### D18: `execute_fork` permits bounded transient burst headroom above `max_procs` and mirrors the `--zygote` PID atomically

- **What**: Keep steady-state `reserve_for_exec` capped at `max_procs` (falling back to DBT) while allowing `execute_fork` transient burst headroom (`cap + cap.clamp(4, 10)`, capped at `ANDROID_FORK_BURST_CEILING = 26` on Android for `cap <= 26`) with up to `250 ms` off-BKL backoff in `ProcReservation::try_acquire_for_fork`, and expose the active `--zygote` PID via a lock-free `AtomicI32` for BKL-side OOM accounting.
- **Why**: Enforcing steady-state Android `DEFAULT_MAX_NATIVE_PROCS = 16` on `execute_fork` made already-native processes fail `fork()` with `-EAGAIN` under saturation, breaking `fork+execve` workloads before `execve` could fall back to DBT.
- **Tradeoffs**: Sustained non-`execve` fork storms can still return `-EAGAIN` after `250 ms` once all `26` Android burst slots fill, and up to `26` helpers plus `--zygote` and `logcat` (`28` child OS processes) can exist transiently on Android.
- **Watch out**: If other apps on a device hold 5+ phantom processes during a peak 10-slot burst, global `max_phantom_processes = 32` can tighten, so keep burst headroom bounded below `ANDROID_FORK_BURST_CEILING`.
- **Source**: 99145b23

### D19: `wait_slot_req` skips busy-spinning on idle `ETIMEDOUT` and backs off `idle_wait_ms` from `200 ms` to `2 s`

- **What**: Detect `ETIMEDOUT` in `wait_slot_req` when `!need_fast_poll`, skip the `CNTVCT_EL0` spin loop on idle timeouts, and double `idle_wait_ms` from `200 ms` up to `2 s`, resetting to `200 ms` and `5 us` post-wake spin on any non-timeout wakeup or fast-poll condition.
- **Why**: Physical SM-S9110 power profiling showed steady-state 5 Hz per-thread timer wakeups and `5 us` post-timeout busy-spins on idle helper threads inflated Tier 3 idle CPU and context-switch rates.
- **Tradeoffs**: External `SIGKILL` of a long-idle helper process can take up to `2 s` instead of `200 ms` to be noticed by `wait_slot_req`, while active, newly cloned, and kicked threads retain `2 ms`/`200 ms` responsiveness.
- **Watch out**: Keep `need_fast_poll` (`host_tid == 0` or `native_kick_pending()`) bypassing backoff so thread startup and async signal kicks never stall.
- **Source**: 71622d60

## Superseded

- ~~`16 GiB` preferred alignment cap in `preferred_mmap_align` (D13 in part, 101115cf)~~ → replaced by **D17** in fc315e4f (2026-12-30)
- ~~Small-only (`< 64 MiB`) advisory-hint filtering inside `[32 GiB, 192 GiB)` (`NATIVE_SMALL_HINT_THRESH`; D16 in part, d07969e0)~~ → replaced by **D17** in fc315e4f (2026-12-30)
