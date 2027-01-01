# Tier 3 Native Execution Performance Optimization Directions

> **Date**: 2027-01-01
> **Baseline / Revision**: `develop` (`b5f9aa46`, following Tier 3 Gate 1–6 completion in `docs/tier3-native-exec-readiness.md` and two-tier `classify_auto_exec` routing)
> **Scope**: Concrete performance headroom remaining in Appine's Tier 3 ARM64 native execution backend (`kernel/native`), focused on short-lived process startup and high-frequency syscall/RPC latency without compromising `seccomp-bpf` isolation, Android SELinux compatibility, or `auto` routing discipline
> **Key references**: `docs/proot-benchmark.md`, `docs/tier3-native-exec-readiness.md`, `core/kernel/src/native.rs`, `core/kernel/src/syscall/fast.rs`, `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}`, and `.agents/{maps,decisions}/kernel/native.md`

---

## 1. Current Baseline and Bottleneck Profile

Tier 3 already reaches near-native speed on compute-heavy workloads and cuts whole-process-tree memory on multi-process GUI apps by 34–51% relative to Tier 1/2 (`docs/proot-benchmark.md`, `docs/tier3-native-exec-readiness.md`). Remaining overhead concentrates in **short-lived process launches** and **syscall-dense, low-CPU paths**:

| Workload (Warm Session, ARM64 Linux VM) | Native | Tier 1 | Tier 2 | Tier 3 (`auto`) | Primary Tier 3 Bottleneck |
|---|---:|---:|---:|---:|---|
| `gcc -O2` (`-j1` / `-j4` / `-j8`) | 1.00× | 2.80–2.82× | 2.02–2.29× | **0.99–1.05×** | At ceiling (compute-bound) |
| `lua-loop` / `node-compute` / `python-loop` | 1.00× | 1.94 / 1.88 / 2.97× | 1.53 / 1.67 / 2.52× | **0.99 / 1.13 / 1.18×** | Near ceiling |
| `git-status` (1,023-file repo; 2× `git` spawns) | 2.5 ms | **4.5 ms (1.78×)** | 4.7 ms (1.86×) | **9.3 ms (3.69×)** | Helper spawn + anon `.text` copy/scan + stat RPCs |
| `git-grep` (`git grep -c "fn " \| wc -l`) | 24.9 ms | **33.6 ms (1.35×)** | 48.2 ms (1.93×) | **45.5 ms (1.83×)** | Helper spawn + open/read/pipe RPCs |
| `go-build` (cold `net/http` + `json` + `sha256`) | 3.32 s | 8.80 s (2.65×) | **6.71 s (2.02×)** | **6.97 s (2.10×)** | Cross-process spawn + syscall/pipe traffic |
| `node-startup` / `java-startup` | 27.7 / 23.6 ms | 61.5 / 69.1 ms | 53.9 / 68.5 ms | **39.9 / 32.2 ms (1.44 / 1.36×)** | Bootstrap IPC + dynamic-link `ACT_MAP_FD` + Fast-SVC scan |
| `sys-pipe-rw` (50k 64 B write+read) | 17.9 ms | 10.4 ms (0.58×) | **10.0 ms (0.56×)** | **57.3 ms (3.20×)** | Takes global BKL on every RPC (no `Fast::pipe_io`) |
| `sys-clock` (200k raw `clock_gettime`) | 30.3 ms | **15.4 ms (0.51×)** | 16.0 ms (0.53×) | **41.1 ms (1.36×)** | Full GPR + 512 B NEON save/restore per Fast-SVC call |
| `sys-stat` (50k `fstatat`) | 17.2 ms | **9.0 ms (0.52×)** | 11.5 ms (0.67×) | **17.9 ms (1.04×)** | Fast-SVC frame save/restore + SHM RPC round-trip |
| `sys-open-close` (20k `openat` + `close`) | 16.2 ms | **39.9 ms (2.47×)** | 40.9 ms (2.53×) | **49.6 ms (3.07×)** | Fast-SVC frame save/restore + SHM RPC + BKL |

### Why Blocklisting `git` Is Not the Fix

Adding `git` to `ALWAYS_DBT_EXACT` in `core/kernel/src/native.rs` would save only ~4.8 ms on `git status` while locking CPU-heavy multicall subcommands (`git clone`, `fetch`, `push`, `gc`, `repack`, `fsck`, `blame`, large `diff`) into Tier 1 DBT, where zlib and delta-compression loops run ~1.8–3× slower on mobile cores. Optimizing Tier 3's startup and syscall paths instead reduces latency across `git`, `sqlite3`, `node`, `java`, `go`, and all other short-lived native binaries at once.

---

## 2. Overview of Optimization Directions

| ID | Direction | Target Bottleneck | Primary Files | Workloads Helped | ROI / Risk |
|---|---|---|---|---|---|
| **T1** | Eliminate redundant Fast-SVC anon copies & `.text` scans (`no-svc` cache + optional pre-patched `memfd`) | Per-exec `pread_all` + ELF scan + island patch + `clear_icache` on `<= 4 MiB` mains, `ld-musl`, `libc.so` | `core/kernel/src/native.rs`, `core/kernel/native_guest/guest.c` | `git-status`, `node-startup`, `java-startup`, `sqlite`, `go-build`, multi-process PSS | **High / Low–Med** |
| **T2** | Collapse bootstrap IPC round-trips & pre-map static pages in `--zygote` | 10–12 serial `SOCK_SEQPACKET` round-trips + repeated `[vvar]`/`[vdso]`/`sigret` setup per spawn | `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,protocol.h}` | All native `execve` (`git-status`, `sys-spawn`, `go-build`, `node`/`java`) | **High / Low–Med** |
| **T3** | Pool `NativeShm` (`1.25 MiB` `memfd`) across short-lived helpers | Per-exec `memfd_create` + `ftruncate` + host/helper `mmap` + zero-fault + teardown shootdown | `core/kernel/src/native.rs` | `git-status`, `sys-spawn`, `go-build` | **Medium / Low** |
| **T4** | Lazy NEON save/restore in Fast-SVC (`-mgeneral-regs-only`) & local clock assembly fast path | Unconditional 512 B `q0..q31` + `fpcr`/`fpsr` spill/reload on every Fast-SVC call | `core/kernel/native_guest/{guest_asm.S,guest.c}`, build scripts | `sys-clock`, `sys-stat`, `sys-open-close`, `sys-pipe-rw`, `git-status`, `git-grep` | **High / Medium** |
| **T5** *(Completed)* | Wire BKL-free anonymous pipe I/O (`Fast::pipe_io`) into `try_fast_native_rpc` | Global BKL acquisition + `process_vm_{readv,writev}` on every pipe `read`/`write` RPC *(done: `sys-pipe-rw` `55.8 ms (3.25×)` → **`25.4 ms (1.48×)`**, `-54.5%`)* | `core/kernel/src/{native.rs,pipe.rs,syscall/fast.rs}` | `sys-pipe-rw`, `git-grep`, `go-build`, shell/native pipelines | **Med–High / Low** |

---

## 3. Track I: Short-Lived Process Startup & `execve` Latency

### T1. Eliminate Redundant Fast-SVC Anon Copies and `.text` Scans

#### Current Cost

In `core/kernel/src/native.rs` (`try_direct_boot_segment`, `map_plan_segments`) and `core/kernel/native_guest/guest.c` (`boot_map_seg`, `boot_finalize_segments`):

- `ExecMemfdCache` zero-copy sharing is bypassed whenever `scan_seg` is true (`seg.is_interp || !has_interp || seg.filesz <= 4 * 1024 * 1024`).
- Every dynamically linked executable `<= 4 MiB` (such as `git` and `sqlite3`), every dynamic linker (`ld-musl` / `ld-linux`), and every `libc.so` loaded through `ACT_MAP_FD` falls back to anonymous RAM: `mmap(ANON)` → `pread_all` of the whole segment → ELF section scan for `svc #0` → island allocation and patching → `clear_icache` → `mprotect(RX)`.

#### Proposed Changes

1. **T1-a: Cache `has_svc` per `(inode, EXEC_CACHE_EPOCH)` for dynamically linked mains (low risk)**
   - Nearly all dynamically linked C/C++ main binaries issue syscalls exclusively through `libc.so` / `ld-musl` and contain zero `svc #0` instructions in their own `.text`.
   - Record a lightweight boolean (`svc_present`) keyed by `(dev, ino, size, mtime, exec_cache_epoch)` (or alongside `ExecMemfdCache`). Once a binary's executable `PT_LOAD` is confirmed to contain no `svc #0`, subsequent `execve` calls set `scan_seg = false` and share the segment directly via `ExecMemfdCache` (`BOOT_MAP_FLAG_DIRECT | BOOT_MAP_FLAG_EXEC_MEMFD`).
   - Any rare binary with inline `svc #0` continues to patch as today, and `seccomp-bpf` remains armed as an unconditional fallback.
2. **T1-b: Cache pre-patched sealed `memfd`s for `ld-musl` and `libc.so` (higher complexity)**
   - Because `b stub_i` branches use PC-relative offsets, if the Fast-SVC island is placed at a fixed offset inside the same sealed `memfd` (e.g., immediately after the segment) and reads `native_fast_svc_entry` from a helper-fixed address or a single per-process pointer page, patched `ld-musl` and `libc.so` images can be shared read-only across all Tier 3 helpers without per-process copying, scanning, or I-cache flushing.
   - Must preserve Android SELinux `memfd_exec_blocked` fallback and `EXEC_CACHE_EPOCH` invalidation on library upgrades.

---

### T2. Collapse Bootstrap IPC Round-Trips and Pre-Map Static Pages in `--zygote`

#### Current Cost

In `spawn_and_load` (`core/kernel/src/native.rs`) and `guest_bootstrap_and_run` (`core/kernel/native_guest/guest.c`):

- Each spawn performs a long chain of synchronous `SOCK_SEQPACKET` round-trips: `ZygoteReq`/`ZygoteResp` → `BootHello` → one `BOOT_CMD_MAP_SEG` + ACK per `PT_LOAD` segment (typically 6–8 across main + interpreter) → `[vvar]` + ACK → `[vdso]` + ACK → `BOOT_CMD_MAP_STACK` + ACK → `process_vm_writev` for initial stack → `BOOT_CMD_GO` + ACK.
- That totals **10–12 serial cross-process round-trips** before guest instruction 0 executes, plus redundant `mmap` and `clear_icache` calls for pages (`SIGRET_STUB_VA`, `[vvar]`, `[vdso]`) that never change across processes.

#### Proposed Changes

1. **Pre-map immutable guest infrastructure once in `--zygote`**
   - Map `SIGRET_STUB_VA` (including `memcpy` + `clear_icache` + `mprotect(RX)`), guest `[vvar]`, and guest `[vdso]` (`vdso_svc_memfd`) once during `--zygote` initialization, together with slot 0's `256 KiB` altstack and signal handlers (keeping `install_seccomp_ip_filter()` in the child after segment mapping).
   - Every forked helper inherits these mappings via copy-on-write with zero bootstrap IPC, zero `mmap`, and zero I-cache maintenance.
   - Ensure direct-spawn fallback (`APPINE_NATIVE_ZYGOTE=0` or wedged zygote) retains the explicit setup path.
2. **Batch segment descriptors and deduplicate transferred FDs**
   - Multiple `PT_LOAD` segments of the same ELF share one underlying FD. Send a deduplicated FD list plus a packed array of `BootMsg` entries in a single `sendmsg(SCM_RIGHTS)` (or pipeline without per-segment ACKs, returning a single status at `BOOT_CMD_GO`).
   - For typical initial stacks (`<= 4 KiB`–`16 KiB`), copy the initial stack image into `NativeShm` before `BOOT_CMD_GO` so the helper maps the stack and `memcpy`s locally instead of requiring a separate `BOOT_CMD_MAP_STACK` round-trip plus `process_vm_writev`.

---

### T3. Pool `NativeShm` Across Short-Lived Helpers

#### Current Cost

`ShmMapping::create` (`core/kernel/src/native.rs`) creates a fresh `1,245,248 B` (`NativeShm`) `memfd`, runs `ftruncate`, and `mmap`s it in both host and helper on every `execve`, then unmaps and destroys it on process exit.

#### Proposed Changes

- Keep a small bounded host-side recycle pool (e.g., 4–8 `ShmMapping` instances, drained on `Machine::trim_memory` / OOM reclaim).
- Only return a `ShmMapping` to the pool once `NativeProc` confirms the helper process has exited/been reaped (never while a helper or fork child could still hold a mapping).
- Reset `NativeShmHeader`, `slots[0]` (`SLOT_IDLE`), and any slots touched beyond index 0 (`max_used_slot`) before reuse.
- Preserves the `ShmMapping::create` invariant that `slots[0] == SLOT_IDLE` before the FD is exposed to any child.

---

## 4. Track II: High-Frequency Syscall & RPC Throughput

### T4. Lazy NEON Save/Restore in Fast-SVC and Local Clock Fast Path

#### Current Cost

In `core/kernel/native_guest/guest_asm.S` (`.Lfast_slow` through `.Lfast_ret_normal`):

- Every Fast-SVC syscall outside `172..=178` unconditionally saves and restores all 31 GPRs, `NZCV`, `DIT`, `TPIDR_EL0`, `FPCR`, `FPSR`, and **all 32 128-bit NEON registers (`q0..q31` — 512 bytes written on entry and 512 bytes read on exit)**, even for helper-local syscalls like `clock_gettime` and `sched_yield` or simple RPCs like `fstatat`.
- This is why helper-local `sys-clock` (200k `clock_gettime`) takes `41.1 ms (1.36×)` on Tier 3 versus `30.3 ms` native and `15.4 ms (0.51×)` on Tier 1.

#### Proposed Changes

1. **T4-a: Compile `guest.c` with `-mgeneral-regs-only` and lazily save NEON**
   - `libappine_native_guest.so` performs no floating-point or SIMD computation on the syscall path (the only NEON consumers are `jump_guest_regs` / `rt_sigframe` construction and full register snapshots for signals, `fork`, `clone`, or `ptrace`).
   - Compiling `guest.c` with `-mgeneral-regs-only` guarantees helper C code never touches `v0..v31`, `fpcr`, or `fpsr`.
   - On normal Fast-SVC entry/exit (`.Lfast_ret_normal`), skip saving and restoring `q0..q31`, `fpcr`, `fpsr`, and `tpidr_el0` (save `v0..v31`/`fpcr`/`fpsr` only inside the slow paths that populate `slot->regs` or build a `k_rt_sigframe`, and keep SME `smstop sm` per the Linux AArch64 syscall ABI).
   - Cuts 32 `stp`/`ldp` vector instructions plus system-register overhead from **every** Tier 3 syscall (`sys-clock`, `sys-stat`, `sys-open-close`, `sys-pipe-rw`, `git-status`, `git-grep`).
2. **T4-b: Zero-spill assembly fast path for `clock_gettime`, `gettimeofday`, and `sched_yield`**
   - Mirror the existing `172..=178` ID-cache fast path in `native_fast_svc_entry`: when `(hdr_flags & (HDR_FLAG_NO_LOCAL_SYSCALLS | HDR_FLAG_TIME_NS_OFFSETS)) == 0`, dispatch `SYS_sched_yield` (124) and supported `SYS_clock_gettime` (113) / `SYS_gettimeofday` (169) directly without switching stacks or populating `FastSvcFrame`.
   - Optionally invoke the host kernel's vDSO `__kernel_clock_gettime` (located `>= 256 GiB` and already validated in `BootHello.host_vdso`) for `CLOCK_MONOTONIC`/`CLOCK_REALTIME` to eliminate the host `svc #0` trap as well, bringing `sys-clock` below `1.0×`.

---

### T5. Extend BKL-Free `try_fast_native_rpc` with Anonymous Pipe I/O *(Completed — 2027-01-01)*

#### Current Cost *(Pre-T5 Baseline)*

In `core/kernel/src/native.rs` (`is_fast_inline_syscall`, `try_fast_native_rpc`) and `core/kernel/src/syscall/fast.rs` (`Fast::native_syscall`):

- Tier 3's BKL-free RPC path currently handles only six stat/access/readlink syscalls (`48, 78, 79, 80, 291, 439`).
- Tier 1/2 already have a BKL-free anonymous pipe fast path (`Fast::pipe_io` in `core/kernel/src/syscall/fast.rs`), but Tier 3 `read`/`write` on pipes always fall through to the global BKL, making `sys-pipe-rw` `57.3 ms (3.20×)` vs. `10.4 ms (0.58×)` on Tier 1.

#### Implemented Design & A/B Results

- Added safe host-buffer fast-pipe helpers `FastPipe::{try_fast_read_uninit,try_fast_write_slice}` (`core/kernel/src/pipe.rs`) and `Fast::{can_native_pipe_io,native_pipe_read,native_pipe_write}` (`core/kernel/src/syscall/fast.rs`), sharing `FastPipeGate`, `watch_bit`, and `fd_epoch` validation with `Fast::pipe_io` (and requiring only `fd_epoch`, not global `fast_epoch`, to match).
- Extended `is_fast_inline_syscall` in `core/kernel/src/native.rs` for `SYS_read` (63) and `SYS_write` (64), routing through inline pre-check `try_fast_native_pipe_rpc` → out-of-line `try_fast_native_pipe_rpc_io` with an uninitialized `4096 B` (`PIPE_BUF`) stack scratch buffer so non-pipe `read`/`write` calls bail out before touching SHM or allocating a 4 KiB stack frame.
- Added single-volatile SHM slice validators (`NativeInlineSlice::{is_valid_in,is_valid_out_cap}`, `SlotRef::{read_inline_in_slice,has_inline_out_cap}`): `write` reads guest-staged `inline_in` (both single-threaded and multi-threaded), while `read` requires a guest-probed `inline_out_cap` before consuming pipe bytes (falling back cleanly to the BKL on multi-threaded reads, `MAP_SHARED`/unwritable buffers, empty/full/watched pipes, `SIGPIPE`, or `> 4096 B` transfers).
- **Same-machine A/B (`scripts/bench-proot --tier2 --tier3 --only syscalls_spawn`, ARM64 Linux VM)**:
  - `sys-pipe-rw` (`appine-t3`): `55.8 ms (3.25×)` → **`25.4 ms (1.48×)`** (**`-54.5%` / `2.20×` speedup**, ~254 ns/call; remaining latency is dominated by Fast-SVC 512 B NEON save/restore targeted by **T4-a** + SHM RPC round-trip).
  - `sys-pipe-rw` (`appine-t3-all`): `51.6 ms (3.01×)` → **`25.4 ms (1.48×)`** (**`-50.8%` / `2.03×` speedup**).
  - `syscalls_spawn` category geomean: `appine-t3` `1.25×` → **`1.13×`**; `appine-t3-all` `2.26×` → **`2.12×`**.
  - `developer` group post-T5: `1.30×` geomean (`gcc-compile-j1/j4/j8` `1.02–1.06×`, `go-build` `2.13×`, `node-startup` `1.22×`, `sqlite-mem` `1.18×`, `sqlite-file` `1.59×`, `java-startup` `1.47×`, zero regressions).
- **Verification**: `cargo fmt --check`, `cargo clippy -p appine-kernel --all-targets -- -D warnings`, kernel unit tests (`native::` 40/40, `syscall::fast::` 36/36, `pipe::` 6/6), CLI `tier3_*` (10/10), `difftest -t 3` (13/13 runnable pipe/signal/fork/epoll/wakeups/io/go cases), and `ltp -t 3` (43/43 present `pipe*`/`splice*`/`tee*`/`vmsplice*`/`read0*`/`write0*` tests).

---

## 5. Deliberate Constraints and Diminishing Returns

- **Multi-threaded `SYS_gettid` in `.Lfind_tctx_mt` (`core/kernel/native_guest/guest_asm.S`)**:
  Once `g_ever_multithreaded != 0`, every Fast-SVC call executes a real host `SYS_gettid` (`svc #0`) to look up `ThreadCtx` in `g_tid_hint`. This is an intentional security boundary (`.agents/decisions/kernel/native.md`, D1): because guest code shares the helper's address space and can freely overwrite `sp` and `tpidr_el0`, using an unforgeable kernel TID prevents one thread from spoofing another thread's `ThreadCtx` or racing on its `NativeSlot`. Do not replace this with a `tpidr_el0` lookup unless per-slot atomic ownership guards and full threat-model review prove equivalence.
- **Pure CPU compute & multi-process GUI PSS**:
  Integer/compute workloads (`0.99–1.18×`) and Chromium/VS Code memory footprint (`-34%` to `-51%` PSS) are already near theoretical parity; further tuning effort should prioritize Tracks I and II above.

---

## 6. Recommended Phasing and Verification

| Phase | Items | Expected Effect | Key Regression Checks |
|---|---|---|---|
| **Phase 1 (Quick Wins)** | **T1-a** (`no-svc` cache for mains), **T4-a** (`-mgeneral-regs-only` + lazy NEON), **T5** *(Done)* (`Fast::pipe_io` in `try_fast_native_pipe_rpc`) | Cuts `sys-pipe-rw` (`3.25×` → `1.48×`, done), trims every Fast-SVC call, removes redundant `.text` copy/scan on `git`/`sqlite3`/`python3` | `cargo test -p appine-kernel --lib native::`, `difftest -t 3` (`signals`, `pipe`, `fork`), `ltp -t 3`, GCC + Clang helper `-Werror` build |
| **Phase 2 (Startup Redesign)** | **T2** (`--zygote` pre-map + batched bootstrap + inline stack), **T3** (`NativeShm` pool) | Cuts per-exec helper startup floor by removing ~8–10 IPC round-trips, `memfd_create`, and `[vdso]`/`sigret` setup | `tier3_*` CLI tests (incl. `APPINE_NATIVE_ZYGOTE=0`, wedged zygote, `APPINE_NATIVE_MAX_PROCS=2`), Android 4 KiB & 16 KiB + Android 17 SELinux `Enforcing` |
| **Phase 3 (Advanced)** | **T1-b** (pre-patched sealed `memfd` for `ld-musl`/`libc`), **T4-b** (assembly/vDSO clock fast path) | Eliminates remaining dynamic-linker patch/copy overhead and brings `sys-clock` `<= 1.0×` | `tier3_cache_coherence_*`, time-ns offset tests (`HDR_FLAG_TIME_NS_OFFSETS`), `APPINE_NATIVE_FAST_SVC=0`, physical-device A/B |

Measure every phase A/B with:

```sh
scripts/bench-proot --tier2 --tier3 --only syscalls_spawn
scripts/bench-proot --tier2 --tier3 --only filesystem
scripts/bench-proot --tier2 --tier3 --only developer
```

Verify zero regressions on `difftest -t 3`, `ltp -t 3`, and Android 16/17 SELinux `Enforcing` (`memfd_exec_blocked` fallback and `BuildNativeGuestTask::verifyNativeGuestElf` zero-relocation / 16 KiB alignment checks).
