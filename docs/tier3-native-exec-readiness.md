# Tier 3 ARM64 Native Execution Default-Readiness Verification Plan

> **Status**: Planning & pre-evaluation checklist (no Tier 3 full-gate results recorded yet).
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
- **Gate 1 (Unit, compiler & toggle matrix)**: Open
- **Gate 2 (`difftest` + full LTP)**: Open
- **Gate 3 (`survey`, large-VA, sandboxes, isolation)**: Open
- **Gate 4 (`appine-bench`, `bench-proot`, headless GUI)**: Open
- **Gate 5 (Wayland/Xwayland, Venus GPU, ALSA)**: Open
- **Gate 6 (Physical Android 4 KiB / 16 KiB / Android 17 / Phantom Process / power)**: Open
