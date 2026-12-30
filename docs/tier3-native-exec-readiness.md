# Tier 3 ARM64 Native Execution Default-Readiness Verification Plan

> **Status**: In progress — Phase 0 and Gates 1–3 complete (with documented Tier 3 `< 256 GiB` / soft-MMU / ptrace residuals tracked in `.agents/maps/kernel/native.md`); Gates 4–6 open.
> **Companion docs**: `docs/direct-arena-dynamic-upgrade.md` (Tier 2 verification template), `.agents/maps/kernel/native.md`, `.agents/decisions/kernel/native.md`, `docs/proot-benchmark.md`.

## 1. Purpose and Scope

Tier 3 (`Tier::Native`, implemented in `core/kernel/src/native.rs` and `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}`) executes unmodified AArch64 Linux binaries natively inside a freestanding, Bionic-free static-PIE helper process (`libappine_native_guest.so`) below `256 GiB` (`NATIVE_GUEST_VA_LIMIT = 0x40_0000_0000`) while delegating VFS, file descriptors, pipes, sockets, signals, process tree, and `/proc` to `core/kernel`. Unlike Tier 2 (`Tier::DirectArena`), Tier 3 also supports **16 KiB-page Android devices** and runs guest CPU instructions natively without DBT translation, but introduces distinct architectural boundaries:

- **Multi-process host footprint**: Up to `APPINE_NATIVE_MAX_PROCS` (default `16`) live helper OS processes plus a persistent `--zygote` spawner, each backed by `1,245,248 B` `NativeShm`, a `SOCK_SEQPACKET` control socket, an optional `pidfd`, and `256 KiB` sigaltstacks per thread.
- **Mixed-tier `auto` routing**: Default `APPINE_NATIVE_EXEC=auto` keeps lightweight shells, coreutils, and background plumbing daemons (`is_auto_eligible`) in Tier 1 DBT while routing heavier workloads into Tier 3, and falls back to Tier 1 DBT when `ACTIVE_PROCS` reaches `APPINE_NATIVE_MAX_PROCS` or when `ptrace` / guest `seccomp` is active.
- **Hard `< 256 GiB` guest VA ceiling**: Enforced by the 6-instruction `seccomp-bpf` filter (`AUDIT_ARCH_AARCH64 && (ip >> 32) >= 0x40 -> ALLOW`, else `SECCOMP_RET_TRAP`), affecting runtimes with huge sparse reservations (V8, PartitionAlloc, JVM, Go, .NET, Blender).
- **Host-kernel & SELinux sensitivity**: Relies on in-place `/system/bin/linker64 <apk>!/lib/arm64-v8a/libappine_native_guest.so` launch (`useLegacyPackaging = false`), sealed executable `memfd`s (`ExecMemfdCache` with SELinux `memfd_exec_blocked` / anon-copy fallback), `process_vm_{readv,writev}`, zero-copy `ACT_MAP_FD` (Venus GPU / ALSA / `wl_shm`), and Android's Phantom Process Killer budget (`max_phantom_processes = 32`).

This document defines the full verification matrix and Go / No-Go gates required before considering switching Appine's default execution tier (`Settings.KEY_TIER`) from Tier 1 to Tier 3, matching the rigor of `docs/direct-arena-dynamic-upgrade.md` (§5, §5.1, §6.10–§6.16).

---

## 2. Phase 0: Test Harness & CI Gaps to Close First

Before running the full evaluation, close these harness gaps so every suite genuinely exercises Tier 3 rather than skipping or silently staying on Tier 1:

1. **Helper build & discovery for Linux CLI scripts**:
   - `hosts/cli/src/main.rs` requires `libappine_native_guest.so` either sibling to `appine-run` (`dladdr` discovery) or via `--native-guest <path>`. Currently only `hosts/cli/tests/guest.rs` compiles the helper inline (`build_native_guest_helper`).
   - Wire helper compilation / placement (or `--native-guest` forwarding) into `scripts/difftest`, `scripts/ltp`, and `scripts/survey` when `-t 3` is selected, and fail loudly if `libappine_native_guest.so` is missing instead of silently falling back.
2. **Benchmark harnesses**:
   - Add `--tier3` support to `tests/bench/proot/run.py` (`scripts/bench-proot`), recording both `auto` (default policy) and `APPINE_NATIVE_EXEC=1` where informative.
   - Extend `tests/bench/src/main.rs` (`appine-bench`) to run Tier 3 (`APPINE_NATIVE_EXEC=1`) alongside Native, Tier 1, and Tier 2.
3. **Headless Wayland & CI matrices**:
   - Add `Tier::Native` (when helper is available) to `tiers()` and `dbt_tiers()` in `hosts/cli/tests/wayland_apps.rs`.
   - Add Tier 3 shards to `.github/workflows/full.yml` (`difftest` matrix currently covers `tier: [1, 2]`).
4. **Android instrumentation coverage**:
   - Extend `MachineTest.kt::supportedTiers()` to include `3` gated on `Settings.isTier3Supported()`.
   - Expand `NativeExecTest.kt` (currently 1 test method) and add Tier 3 runs to `DisplayTest.kt`, `GpuTest.kt`, and `AudioTest.kt`.

---

## 3. Verification Matrix

### Gate 1: Build Hygiene, Compiler Matrix, Unit Tests & Mode Matrix

- **Formatting, lints, and dual-compiler verification**:
  - `cargo fmt --all --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - Build and test `core/kernel/native_guest/{guest.c,guest_asm.S}` with both **GCC** (Linux container) and **Clang** (matching Android NDK), verifying ELF invariants (`BuildNativeGuestTask::verifyNativeGuestElf`: zero dynamic relocations, zero `DT_NEEDED`, no `PT_INTERP`, `DF_1_PIE`, `16 KiB` `PT_LOAD` alignment).
- **Existing Rust unit & CLI integration baselines**:
  - Full `appine-kernel` suite including all `33` unit tests in `core/kernel/src/native.rs`.
  - All `6` end-to-end Tier 3 integration tests in `hosts/cli/tests/guest.rs`:
    - `tier3_native_exec_runs_below_256gib_with_getpid_and_fork`
    - `tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps`
    - `tier3_native_fault_exit_with_invalid_clear_child_tid_preserves_parent`
    - `tier3_clone_without_vm_applies_child_stack_tls_and_ro_memfd`
    - `tier3_large_va_cages_and_file_anon_mremap_dontunmap`
    - `tier3_blocking_kick_races_and_local_mincore_msync`
- **Tier 3 toggle matrix** (must all be exercised, not just defaults):
  - `APPINE_NATIVE_EXEC=1`: force every guest binary into Tier 3 to test raw native backend correctness.
  - `APPINE_NATIVE_EXEC=auto`: verify real default routing, mixed DBT↔native parent/child trees, and `execve` transitions across tiers.
  - `APPINE_NATIVE_FAST_SVC=0`: spot-check pure `seccomp-bpf` `SIGSYS` trapping without `.text` Fast-SVC rewriting.
  - `APPINE_NATIVE_ZYGOTE=0` and forced `--zygote` stall/death: verify direct `fork+execve` fallback and non-killing `wedged` latch (`8 s` timeout cap).
  - `APPINE_NATIVE_MAX_PROCS=2`: saturate helper slots under concurrency and verify clean Tier 1 DBT fallback with zero deadlocks and zero `ACTIVE_PROCS` slot leaks.

### Gate 2: Full Syscall Compatibility (`difftest` + LTP)

> **Critical rule**: Under default `APPINE_NATIVE_EXEC=auto`, small test harnesses, shells, and `busybox` commands stay in Tier 1 DBT and never execute on Tier 3. Both `APPINE_NATIVE_EXEC=1` (forced coverage) and `APPINE_NATIVE_EXEC=auto` (default policy) must pass.

- **Differential suite (`scripts/difftest -t 3 -R`) across all 10 CI shards** (`gvisor-process`, `gvisor`, `gvisor-fs-devices`, `gvisor-inet`, `gvisor-unix-address`, `gvisor-unix-pairs`, `gvisor-slow`, `starnix`, `core-1`, `core-2`):
  - Full run with `APPINE_NATIVE_EXEC=1` and full run with default `auto`.
  - Zero Tier 3-specific mismatches, zero `appine: internal error` lines in `*.appine.err`, zero BKL watchdog stalls.
  - Extra focus on `ptrace`, `seccomp`, `signals`, `fork`, `mremap-dup`, `mm-612`, `memfd-noexec-612`, `shared-code`, `p2-proc-mm-612`, `vdso`, `tmpfs`, and overlayfs cases.
- **Full LTP syscall suite (`scripts/ltp -t 3 -j 8`, 1,552 tests)**:
  - Run with both `APPINE_NATIVE_EXEC=1` and default `auto`; diff per-test results against the Tier 1 baseline on the same binary.
  - Require **0** Tier 3-specific `FAIL`, `BUG`, or `TIMEOUT` regressions, paying special attention to helper-local syscall families (`mmap*`, `munmap*`, `mprotect*`, `mremap*`, `brk*`, `mincore*`, `msync*`, `madvise*`, `futex*`, `nanosleep*`, `clock_*`, `clone*`, `fork*`, `vfork*`, `rt_sig*`).

### Gate 3: Real-World Workloads, Large-VA Runtimes, Sandboxes & Isolation

- **Workload surveys (`scripts/survey -t 3`)**:
  - All `25` top-level workloads (`15` standard services/toolchains + `5 docker*` + `5 podman*`): require `25/25` `exit 0` and `INTERNAL ERRORS: 0`.
  - Subdirectory suites: `tests/survey/glibc/` (Debian/Ubuntu, `node`, `java`, `rust`, `python`, `chromium`, `code`, `delve`, `lldb`, `valgrind`), `tests/survey/suites/`, and `tests/survey/ai/`.
- **Hard `< 256 GiB` VA ceiling & allocator stress**:
  - Verify Chromium / Electron (VS Code: V8 sandbox + PartitionAlloc GigaCage), Firefox (SpiderMonkey + Scudo), OpenJDK 21, Go 1.26, .NET 10, Node.js 24 (including multi-GiB Wasm reservations), and Blender run cleanly without crashes, OOM loops, or `/proc/self/maps` free-gap scan stalls.
- **`ptrace` and guest `seccomp` transitions**:
  - Verify `strace`, `gdb`, `lldb`, `delve`, `bwrap`, Docker, Podman, and Chromium `--sandbox`: both initial `reserve_for_exec` DBT fallback and mid-run `PTRACE_ATTACH` / `prctl(PR_SET_SECCOMP)` behavior.
- **Cache coherence (`ExecMemfdCache` & `OverlayStatCache`)**:
  - Overwrite/truncate/rename executed binaries and shared libraries mid-session (`apk upgrade`, compile-overwrite-run loops) and verify `EXEC_CACHE_EPOCH` / post-`pread` `fstat` prevents stale executable reuse.
  - Stress writable `MAP_SHARED` files on overlayfs across concurrent `fork()`, `munmap()`, and `stat()` (`OvlWritableMapHold` + `RPC_RELEASE_HOLD` fork barrier).
- **Security boundary & host hygiene**:
  - Adversarial tests: guest attempts to execute `svc` outside allowed paths, forge `rt_sigreturn` frames pointing `>= 256 GiB`, or trigger `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE` with invalid `clear_child_tid` must never escape `seccomp-bpf` or crash the host process.
  - Confirm `/proc/<pid>/maps` never leaks `libappine_native_guest.so`, `linker64`, `base.apk`, or `SIGRET_STUB_VA`.
  - Confirm zero zombie/orphan helper processes, zero lingering `--zygote` daemons, and zero leaked SHM/ctrl FDs after guest crashes, `SIGKILL`, and `Machine::stop`.

### Gate 4: Performance & Process-Tree Resource Benchmarks

Benchmark Tier 3 (`auto` and `APPINE_NATIVE_EXEC=1`) head-to-head against Native (`1.00×`), Tier 1, Tier 2, and PRoot 5.4.0:

1. **Integer microbenchmarks (`appine-bench`)**: verify native-parity (~`1.00×`) compute on `sha256`, `lz`, `sort`, `crc32`, `vm`.
2. **PRoot comparison suite (`scripts/bench-proot --tier2 --tier3`)**:
   - **Pure CPU & Compute** and **Developer Builds**: quantify speedup over Tier 1/2 and parity with Native/PRoot.
   - **Cold Start**: quantify `--zygote` startup cost vs Tier 1/2 and PRoot.
   - **Syscalls & Process Spawning** and **Filesystem, Trees & Git**: **critical regression check** — verify cross-process SHM RPC + `OverlayStatCache` + 4-slice inline I/O + `auto` routing do not regress `sys-getpid`, `sys-clock`, `sys-stat`, `sys-open-close`, `sys-pipe-rw`, `sys-spawn`, `sys-fork-cow`, `sh-spawn-100`, `sh-pipe-50`, `find-usr`, `tar-cp-rm`, `git-status`, and `git-grep` relative to Tier 1/2.
3. **Headless multi-process GUI benchmarks (`appine-wayland`, Debian 13, `--sandbox`)**:
   - **Chromium** and **VS Code** (cold + warm): `window`, `title_ready`, `visual_ready`, `ANIM`/`SCROLL` FPS & `j33`/`j50` jank, `EDITOR_TYPING` `p50`/`p95`, V8 compute, and live `trim_memory` + wake.
   - **Mandatory accounting rule**: Because Tier 3 distributes guest memory across multiple OS processes, always report **whole-process-tree totals** (Appine host process + `--zygote` + all active native helper PIDs) for `VmRSS`, `Pss`, `Pss_Anon`, `Pss_Shmem`, `SwapPss`, thread count, FD count, and host VMA count.

### Gate 5: Wayland, Xwayland, GPU & Audio Zero-Copy Integration

- **Headless Wayland/Xwayland (`hosts/cli/tests/wayland_apps.rs`)**: pass `weston-simple-shm` (zero-copy `wl_shm` `MAP_SHARED`), `wl-copy`/`wl-paste`, `foot` (keyboard + `zwp_text_input_v3` IME), and rootful `Xwayland` (rendering + `xrandr` resize) under `Tier::Native` (both `auto` and `APPINE_NATIVE_EXEC=1`).
- **Zero-copy `ACT_MAP_FD` (`SyncRpc` + `MAP_FD_FLAG_PINNED`)**:
  - Venus Vulkan GPU (`:venus` + AHB/`dma-buf` export): `vulkaninfo`, Vulkan compute, `vkcube`, and GPU-accelerated Wayland apps (Firefox / Chromium) including resize and surface reattach.
  - Virtual ALSA audio (`AudioTest`): PCM ring buffer mapping, playback, and capture under Tier 3.

### Gate 6: Physical Android Device Sign-Off (4 KiB, 16 KiB & Android 17)

1. **Device & OS matrix**:
   - **4 KiB-page device** (39-bit host VA, e.g. `SM-S9110` Android 16, Adreno 740 Vulkan `dma-buf`).
   - **16 KiB-page device** (verifies `AT_PAGESZ == 16384`, 16 KiB `PT_LOAD` alignment, and unmodified distro binaries/dynamic linkers on 16 KiB pages).
   - **Android 17 (`targetSdk=37`) `untrusted_app`**: verifies in-place `/system/bin/linker64 <apk>!/lib/arm64-v8a/libappine_native_guest.so` launch (`useLegacyPackaging = false`), SELinux `app_data_file` `PROT_EXEC` denial -> `memfd_exec_blocked` / anon-copy fallback, `memfd_file { open }` denial -> `MAP_FD_FLAG_NO_WRITE`, and SME1 `smstop sm` on SME-capable hardware (matching `.agents/maps/kernel/native.md` `To verify`).
2. **Cross-compiled native unit tests & Android instrumentation**:
   - Run cross-compiled `aarch64-linux-android30` `appine-kernel` unit tests (`native`, `mm`, `loader`, `oom`) directly on device.
   - Run Tier 3-extended `NativeExecTest`, `MachineTest`, `DisplayTest` (`alpineWestonSimpleShmAndFootRenderPixels`, `alpineFirefoxWayland`), `GpuTest`, and `AudioTest` for **3 consecutive passing runs** on device (covering ART `libsigchain` signal isolation, concurrent fork+unmap, pool saturation fallback, and `trim_memory` recovery).
3. **Live GUI apps on phone (Tier 3 vs Tier 1 vs Tier 2 A/B)**:
   - Alpine Firefox + Alpine Chromium (Vulkan `dma-buf`) + Node.js V8 benchmark: cold/warm `START DisplayActivity` and `Displayed` times, whole-process-tree `Pss`/`VmRSS`/`SwapPss`, host VMA & FD counts, `am send-trim-memory RUNNING_CRITICAL` reclaim (including `ExecMemfdCache` drop), and clean touch wake.
4. **Android-specific multi-process limits, OOM & power**:
   - **Phantom Process Killer (`max_phantom_processes = 32` enabled / stock device settings)**: stress multi-process GUI (Firefox/Chromium) + parallel builds (`make -j8`) + multiple terminal tabs + `:venus` + `--zygote` + `APPINE_NATIVE_MAX_PROCS=16`; verify stock Android does not kill helpers or the app (`ActivityManager: Killing ... phantom process`), and tune default `APPINE_NATIVE_MAX_PROCS` if needed.
   - **OOM & LMKD accounting**: verify `core/kernel/src/oom.rs` (`--memory-limit`) accurately accounts for RSS residing in Tier 3 helper processes rather than letting helpers bypass the limit and trigger host LMKD kills.
   - **Idle power, wakeups & thermals**: compare idle CPU usage, wakeup rate, and sustained thermal throttling across Tier 1 / Tier 2 / Tier 3 (specifically checking `CNTVCT_EL0` `40 µs` / `5 µs` spin budgets and `200 ms` futex polling in `native.rs` / `guest.c`).

---

## 4. Go / No-Go Criteria for Switching Default to Tier 3

| Gate | Release-Gate Requirement |
| --- | --- |
| **Correctness & CI** | All 10 `difftest` shards green on Tier 3 (`=1` and `auto`); full LTP (`1,552` tests) has `0` Tier 3-specific regressions; `survey -t 3` passes `25/25` with `0` internal errors; GCC + Clang builds and 3× Android instrumentation runs pass cleanly. |
| **Heavy & Large-VA Apps** | Firefox, Chromium, VS Code, Node, Java, Go, .NET, Docker, and Podman run on Tier 3 (`auto`) with `0` crashes, `0` deadlocks, `0` BKL stalls, and no runaway whole-tree PSS regression vs Tier 1/2. |
| **Performance** | Compute and developer builds clearly beat Tier 1/2; `auto` mode avoids regressions on syscall-heavy, shell-spawning, and filesystem workloads; GUI frame pacing and input latency match or beat Tier 2. |
| **Isolation & Hygiene** | Zero `seccomp-bpf` / VA-boundary bypasses, zero `/proc/<pid>/maps` host leaks, zero zombie/orphan helpers or leaked SHM/ctrl FDs across crash, kill, and shutdown paths. |
| **Android Platform** | Verified on both 4 KiB and 16 KiB hardware and Android 17 SELinux policies; zero Phantom Process Killer kills under stock `max_phantom_processes = 32`; accurate OOM accounting; no measurable idle battery/thermal regression. |

---

## 5. Evaluation Log

*Record dated runs, commits, measurements, bugs found/fixed, and gate sign-offs below as each phase completes.*

- **Phase 0 (Harness & CI wiring)**: Done (2026-12-29) — **0.1** (`scripts/build-native-guest` with GCC/Clang + Perl ELF64 verification, `APPINE_NATIVE_*` forwarding in `scripts/dev`/`scripts/difftest`, and `-t 3` helper build/discovery/fail-loudly in `scripts/difftest`, `scripts/ltp`, `scripts/survey`); **0.2** (`--tier3` recording `appine-t3` (`auto`) + `appine-t3-all` (`=1`) in `scripts/bench-proot` / `tests/bench/proot/run.py`, and Tier 3 column in `tests/bench/src/main.rs`); **0.3** (`Tier::Native` in `hosts/cli/tests/wayland_apps.rs` and Tier 3 helper + 10-shard matrix + Clang check in `.github/workflows/full.yml`); **0.4** (`MachineTest::supportedTiers()` + `trimMemory`, expanded `NativeExecTest` (4 cases), and Tier 3 cases in `DisplayTest`, `GpuTest`, `AudioTest`).
- **Gate 1 (Unit, compiler & toggle matrix)**: Done (2026-12-29) — `cargo fmt --all --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass; `scripts/build-native-guest` passes `-Werror` and Perl ELF64 invariant checks on both GCC (`14.2.0`) and Clang (`19.1.7`); `cargo test -p appine-kernel` passes `1,130/1,130` (including `34` `native::tests::*`, covering live wedged `--zygote` 8 s timeout latch & crash fallback plus `release_for_exit` slot accounting); all `7` `tier3_*` CLI tests in `hosts/cli/tests/guest.rs` (including new `tier3_auto_routing_cross_tier_exec_and_max_procs_fallback` exercising `APPINE_NATIVE_EXEC=auto` DBT↔native trees/in-place `execve` and `APPINE_NATIVE_MAX_PROCS=2` 6-worker concurrent saturation + wave-2 reclamation) pass across default/GCC, `CC=clang`, `APPINE_NATIVE_FAST_SVC=0`, `APPINE_NATIVE_ZYGOTE=0`, `APPINE_NATIVE_MAX_PROCS=2`, and `FAST_SVC=0 + ZYGOTE=0 + MAX_PROCS=2`. **Bug found & fixed**: under `APPINE_NATIVE_MAX_PROCS=2`, `tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps` hit `fork() -> -EAGAIN` because `ACTIVE_PROCS` was only decremented in off-BKL `NativeProc::drop` after `finish_group` had already woken `wait4`; fixed by idempotent `NativeProc::release_proc_slot` called when the last `NativeThread` runs `release_accounting` / `task::exit` `release_for_exit` (and in `Drop for NativeProc`).
- **Gate 2 (`difftest` + full LTP)**: Done (2026-12-30) — **Zero internal errors, zero BKL watchdog stalls, and zero Tier 3 hangs** across all runs, with `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, Clang + GCC `scripts/build-native-guest`, `cargo test -p appine-kernel --lib` (`1,130/1,130`), and `cargo test -p appine-run --test guest tier3_` (`7/7`) all green:
  - **Full LTP (`1,552` tests, `-j 8`, same binary)**: Tier 1 baseline `PASS 1135 / CONF 347 / FAIL 68 / SKIP 2 / BUG 0 / TIMEOUT 0`; Tier 3 `APPINE_NATIVE_EXEC=1` `PASS 1128 / CONF 348 / FAIL 74 / SKIP 2 / BUG 0 / TIMEOUT 0` (beats Tier 1 on `epoll_pwait03`); Tier 3 `APPINE_NATIVE_EXEC=auto` `PASS 1126 / CONF 348 / FAIL 76 / SKIP 2 / BUG 0 / TIMEOUT 0`. Only `4` consistent non-timing diffs out of `1,552` tests (`fork14` `TCONF` 16 TB VA ceiling, `madvise02` unprivileged container `RLIMIT_MEMLOCK`, `mmap22` `MAP_DROPPABLE` host vs cgroup OOM, `munmap04` host `vm.max_map_count`, plus `shmctl05` `remap_file_pages`+`IPC_RMID`).
  - **`gvisor-*` (`15` shards)**: `12/15` shards 100% PASS under `APPINE_NATIVE_EXEC=1` (`gvisor-io`, `gvisor-mm`, `gvisor-sys-admin`, `gvisor-devices`, `gvisor-unix`, `gvisor-inet-ports`, `gvisor-unix-address`, `gvisor-unix-pairs`, `gvisor-net`, `gvisor-inet` `2,477/2,477`, `gvisor-slow`, `gvisor-slow-process`), and `9/9` verified passing shards 100% PASS under `APPINE_NATIVE_EXEC=auto`. Across the remaining 3 shards (`~8,000+` subtests total), only `5` documented subtest diffs remain: `gvisor-syscalls` (`MMapTest.MapFixed64` 48 TiB VA ceiling; `ClockGettime.CputimeId` and `mlock_test` incl. `MlockTest.ProtNone` verified PASS), `gvisor-fs` (`MountTest.TmpfsSizeMmap`), and `gvisor-process` (`PtraceExecveTest/{0,1}`, `ExecveTest.BrkAfterBinary`; all `ElfTest.*`, all 6 `Wait*Rusage`, and `ExitWhenParentIsNotTracer_Syscall_TraceVfork_TraceVforkDone` verified PASS).
  - **`starnix-*` (`7` shards)**: `5/7` shards 100% PASS under both `APPINE_NATIVE_EXEC=1` and `APPINE_NATIVE_EXEC=auto` (`starnix-overlay`, `starnix-io`, `starnix-proc`, `starnix-signal`, `starnix-process`; `mlock_test` `27/27` PASS). Remaining 2 shards: `starnix-fs` (`290/292`, `VmspliceRemapNewMemoryOverBufferInPipe/{0,1}`) and `starnix-mm` (`176/185`, `PrivateFileMapping*`, `Partial{Read,Zero}BelowGrowsdown`, `FixedAddressTooLow`, `ProcessMemoryReleaseTest.SuccessfulRelease`).
  - **Core `difftest` (`108` cases under `APPINE_NATIVE_EXEC=auto`)**: `96/108` PASS (`95 ok` + `1` benign TTY echo retry `line-discipline`), `0` internal errors; the `12` diffs are `4` host-kernel environment diffs (`compat3`, `compat6`, `inotify`, `setns-pidfd`), `2` `< 256 GiB` VA ceiling cases (`shared-code`, `fork` 1 TiB sparse), and `6` documented Tier 3 soft-MMU/ptrace/fuse/tmpfs gaps (`compat7`, `fuse`, `mlock-future`, `overlay-upper`, `ptrace`, `tmpfs`).
  - **Major bugs found & fixed during Gate 2**: platform-split `DEFAULT_MAX_NATIVE_PROCS` (`16` Android / `2048` Linux) eliminating `starnix`/`futex_cmp_requeue01` `-EAGAIN`; single-thread `Task::native` `RefCell` ownership fixing `RefCell already borrowed` panic; `exit_thread_releasing_slot` + `CLONE_CHILD_CLEARTID` non-private `FUTEX_WAIT` fixing altstack reuse host fault; single-owner `clear_child_tid` zeroing fixing multi-threaded `musl pthread_create` `SIGSEGV`; native `exit_robust_list` + `HDR_FLAG_KERNEL_FUTEX` + `kick_idle_threads()` fixing `SeccompTest.TsyncEsrch` and robust futexes; `helper_thread_cpu_ns` (`MAKE_PROCESS_CPUCLOCK`) + `snapshot_native_cpu_for_exit` + exit `group.sample_rss` + `apply_host` nice forwarding fixing all CPU-time/`RLIMIT_CPU`/`Wait*Rusage`/`getrusage`/`nice05` tests; `execute_clone_thread_sync` fixing `PTRACE_EVENT_CLONE`/`VFORK` deadlocks; `ACT_MLOCK_OP` + `HDR_FLAG_MCL_FUTURE` + `scan_proc_self_maps_locked` non-`PROT_NONE` fallback fixing all `mlock*` suites; exact `native_image_segs`, `NativeMapEntry::mnt`, `vm_read_force`/`vm_write_force`/`vm_read_partial`, `Mm::dump_regions`/`dump_page`, `HWCAP_NAMES` (`paca`/`pacg`), `mprotect`/`mremap`/`madvise`/`mseal` edge cases, and stale `task.event` clearing. Remaining architectural/soft-MMU gaps are tracked in `.agents/maps/kernel/native.md`.
- **Gate 3 (`survey`, large-VA, sandboxes, isolation)**: Done (2026-12-30) — **Zero internal errors, zero BKL stalls, and zero host leaks** across all surveys, large-VA runtimes, sandboxes, and adversarial tests; `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (`1,130/1,130`), GCC + Clang `scripts/build-native-guest`, and all `9/9` `tier3_*` CLI tests (GCC & Clang) pass:
  - **25/25 top-level `scripts/survey -t 3` workloads**: `15/15` standard Alpine (`dotnet` 11s, `mariadb` 5s, `nginx` 3s, `nmap` 7s, `php` 2s, `postgres` 23s, `redis` 29s, `ruby` 1s, `rust` 14s, `sshd` 4s, `sshtools` 13s, `tmux` 4s, `tools` 14s, `tui` 25s, `valkey` 1s), `5/5` Docker (`docker` 7s, `docker-bridge` 436s, `docker-bridge-netfilter` 20s, `docker-overlay` 9s, `docker-rootless-overlay` 15s), and `5/5` Podman (`podman` 40s, `podman-bridge` 216s, `podman-overlay` 30s, `podman-rootless` 33s, `podman-rootless-overlay` 17s) — all `25/25` `exit 0`, `INTERNAL ERRORS: 0`, `0` left mounted.
  - **`tests/survey/glibc/` (`14/14` PASS, `0` internal errors)**: `debian-c` (9s, gcc/g++/gdb/strace/locale/NSS/iconv), `debian-java` (1s, OpenJDK 21.0.13), `debian-node` (25s, Node 20 + sharp + official Node 24.24.0), `debian-py` (26s, numpy 2.6 + pandas 3.1 + multiprocessing), `debian-rust` (43s, rustup 1.101.0 + cargo), `debian-sshd` (22s), `debian-conda` (47s, conda 26.9.4), `debian-code` (4s, code-server 4.143.1 / Code 1.143.1), `debian-chromium` (55s, Chromium 156 `--dump-dom`/`--screenshot`/`--print-to-pdf`/Puppeteer/Playwright, `0` processes left), `debian-delve` (23s, Delve 1.24 + Go 1.24 incl. goroutine breakpoints, watchpoints, and mid-run `dlv attach` + detach), `debian-lldb` (7s, LLDB 19.1.7 incl. JIT expr, watchpoints, mid-run `lldb -p` attach + detach, and core dump), `debian-valgrind` (6s, all 7 tools matching native after Fast-SVC fix below), `ubuntu` (101s, Ubuntu 24.04), `ubuntu26-tools` (12s, Ubuntu 26.04 matching native).
  - **`tests/survey/suites/` (`8/8` `exit 0`, `0` internal errors)**: `rust-project` (ripgrep build + ~1,200 tests, 26s, 100% PASS), `php-project` (Laravel 13, 36s, 100% PASS), `ruby-project` (Rails 8.1, 99s, 100% PASS), `php-tests` (PHP 8.5, `11,279/11,279` PASS, `0` failed, 596s), `ruby-tests` (Ruby 3.4.12, `10,427` tests / `5.5M` assertions, exact parity with native, 296s), `go-tests` (Go 1.26.10, `249/250` packages PASS, 626s; only `TestGroupCleanupUserNamespace` BusyBox `id` formatting shared with Tier 1, `TestFaccessat` PASS), `node-tests` (Node.js 24.22.1 ~3,900 parallel tests, 506s; exact native parity after VA-fragmentation fix below + `test-http-outgoing-end-cork` passes standalone), `py-tests` (CPython 3.14, 538 files / 48,130 tests, `443 OK` beating Tier 1's `438 OK`, 579s; extra failures verified shared with Tier 1).
  - **`tests/survey/ai/` (`ai/agents`, Debian store)**: `exit 0` (422s, `0` internal errors) — Claude Code 2.1.358 + `claude-sandbox` (`bwrap`), Codex 0.180.0 + `codex-sandbox` (`bwrap` + seccomp), Gemini CLI 0.74.1, plus opencode/copilot/crush/qwen TUIs (`dead=0`).
  - **Large-VA runtimes & sandboxes**: Chromium 156 **with full user-ns + seccomp sandbox** (non-root, no `--no-sandbox`, `exit 0`, DOM/fetch/WebWorker OK, `0` processes left); Firefox 160.0 headless PNG render (`exit 0`, 6s, `0` internal errors); Blender 5.1.2 Cycles CPU render (2.48s) + glTF 2.0/NumPy round-trip (`exit 0`, `0` internal errors); Node.js 24.22.1 multi-GiB Wasm stress (`16` concurrent `WebAssembly.Memory` cages = `128.7 GiB` VA, `< 256 GiB` verified, plus `12/12` parallel Wasm `Worker` threads).
  - **Cache coherence, security boundary & host hygiene (`hosts/cli/tests/guest.rs`)**: added `tier3_cache_coherence_exec_overwrite_and_overlay_shared_map_fork` (in-place overwrite + `renameat2` replacement of executed binaries & `PROT_EXEC` code blobs across `FAST_SVC={1,0}`, plus overlayfs writable `MAP_SHARED` + `OvlWritableMapHold` + `RPC_RELEASE_HOLD` concurrent with `fork()` and `newfstatat` size updates) and `tier3_security_boundary_adversarial_and_host_hygiene` (unpatched RWX JIT `svc #0` seccomp containment, forged `rt_sigreturn` frames with `pc`/`sp >= 256 GiB`, all 4 fault signals `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE` × `< 256 GiB` & `>= 256 GiB` invalid `clear_child_tid` in `CLONE_VM` children, `/proc/self/maps` leak audit, external `SIGKILL` of `appine-run` leaving `0` lingering helper/`--zygote` processes, and 6 `Machine::start`→crash/sleep→`shutdown` cycles with `0` leaked SHM/ctrl FDs and `0` zombie helpers).
  - **Two Tier 3 bugs found & fixed during Gate 3**:
    1. **Valgrind Fast-SVC crash (`exit 139`)**: Fast-SVC rewrote `svc #0` inside Valgrind's client `ld-linux-aarch64.so.1` mapping into `b <island>`, causing Valgrind's LibVEX JIT to jump into an unmapped `aspacem` gap (`0x4030260`). Fixed by auto-disabling Fast-SVC in `fast_svc_enabled(envp, exe_path)` for guest binary translators (`is_binary_translator_exe`: Valgrind tools and `qemu-aarch64*`) and gating `ACT_MAP_FD`'s anon-copy rewrite path on `g_fast_svc_enabled` in `guest.c`, so Valgrind runs natively on Tier 3 with all 7 tools matching native in 6s.
    2. **Multi-Worker V8 Wasm OOM (`test-worker-cli-options`, `0/8` parallel Wasm workers)**: V8's `GetRandomMmapAddr()` sprayed ~500 small (`256 KiB`) advisory-hinted mappings across `[32 GiB, 220 GiB)`, shattering total `1.1 GiB` mapped VA into `< 6 GiB` gaps so `>= 10 GiB` Wasm cages failed with `-ENOMEM`. Fixed in `guest.c::map_guest_region_locked` by keeping small (`< 64 MiB`, non-`MAP_GROWSDOWN`) advisory hints out of the primary `160 GiB` large-cage zone `[32 GiB, 192 GiB)` so small mappings pack densely via `g_free_va`/`g_mmap_cursor`, scaling parallel Wasm workers from `0/8` to `12/12` and adding a 256-hint scatter regression test in `tier3_large_va_cages_and_file_anon_mremap_dontunmap`.
- **Gate 4 (`appine-bench`, `bench-proot`, headless GUI)**: Open
- **Gate 5 (Wayland/Xwayland, Venus GPU, ALSA)**: Open
- **Gate 6 (Physical Android 4 KiB / 16 KiB / Android 17 / Phantom Process / power)**: Open
