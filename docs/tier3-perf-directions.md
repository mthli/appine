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
| **T1** *(Completed)* | Eliminate redundant Fast-SVC anon copies & `.text` scans (**T1-a** *Completed*: `no-svc` cache + `PROT_READ` direct boot; **T1-b** *Completed*: pre-patched PIC `memfd` for `ld-musl`/`ld-linux`/`libc.so`/static PIE) | Per-exec `pread_all` + ELF scan + island patch + `clear_icache` on `<= 4 MiB` mains, `ld-musl`, `libc.so` *(T1-a: `git-status` `9.4 ms` → `6.4 ms`, `sys-spawn` `t3-all` `352.5 ms` → `244.5 ms`; T1-b: `sys-spawn` `t3-all` `202.6 ms (8.02×)` → **`109.3 ms (4.40×)`**, `-46.1%`; `sh-spawn-100` `t3-all` `128.5 ms` → **`79.0 ms`**, `-38.5%`; `sh-pipe-50` `t3-all` `107.8 ms` → **`80.5 ms`**, `-25.3%`; `git-status` `6.4 ms (2.72×)` → **`5.8 ms (2.28×)`**, `t3-all` `6.7 ms` → **`5.8 ms`**)* | `core/kernel/src/{native.rs,syscall/mem.rs}`, `core/kernel/native_guest/{guest.c,protocol.h}` | `git-status`, `sys-spawn`, `sh-spawn-100`, `node-startup`, `java-startup`, `sqlite`, `go-build`, multi-process PSS | **High / Low–Med** |
| **T2** *(Completed)* | Collapse bootstrap IPC round-trips & pre-map static pages in `--zygote` | 10–12 serial `SOCK_SEQPACKET` round-trips + repeated `[vvar]`/`[vdso]`/`sigret`/altstack/signal setup per spawn *(done with T3: `sys-spawn` `t3-all` `241.9 ms (9.61×)` → **`198.4 ms (8.10×)`**, `-18.0%`; `sh-spawn-100` `t3-all` `134.5 ms` → **`126.7 ms`**, `-5.8%`; `sh-pipe-50` `t3-all` `114.5 ms` → **`108.1 ms`**, `-5.6%`; `git-status` `t3` ratio `2.63×` → **`2.46×`**)* | `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,protocol.h}` | All native `execve` (`git-status`, `sys-spawn`, `go-build`, `node`/`java`) | **High / Low–Med** |
| **T3** *(Completed)* | Pool `NativeShm` (`1.25 MiB` `memfd`) across short-lived helpers | Per-exec `memfd_create` + `ftruncate` + host/helper `mmap` + zero-fault + teardown shootdown *(done with T2: 8-entry `SHM_POOL` with `pidfd` quarantine, `fstat` clean-tail guard, and `trim_memory`/OOM drain)* | `core/kernel/src/{native,machine,oom}.rs` | `git-status`, `sys-spawn`, `sh-spawn-100`, `go-build` | **Medium / Low** |
| **T4** *(Completed)* | Lazy NEON save/restore in Fast-SVC (**T4-a** *Completed*: `-mgeneral-regs-only` + lazy NEON) & local clock assembly/host-vDSO fast path (**T4-b** *Completed*) | Unconditional 512 B `q0..q31` + `fpcr`/`fpsr`/`tpidr_el0` spill/reload + `FastSvcFrame`/C dispatch + host `svc #0` trap on local clock/yield calls *(T4-a: `sys-clock` `40.4 ms` → `37.9 ms (1.25×)`, `sys-stat` `18.6 ms` → `17.4 ms (1.05×)`, `sys-open-close` `49.0 ms` → `47.0 ms (3.10×)`; T4-b: `sys-clock` `38.1 ms (1.25×)` → **`4.8 ms (0.16×)`**, `-87.4%` / `7.94×` speedup, `syscalls_spawn` geomean `1.16×` → **`0.92×`**)* | `core/kernel/native_guest/{guest_asm.S,guest.c,protocol.h}`, `core/kernel/src/{native,signal,ptrace}.rs`, build scripts | `sys-clock`, `sys-stat`, `sys-open-close`, `sys-pipe-rw`, `git-status`, `git-grep` | **High / Medium** |
| **T5** *(Completed)* | Wire BKL-free anonymous pipe I/O (`Fast::pipe_io`) into `try_fast_native_rpc` | Global BKL acquisition + `process_vm_{readv,writev}` on every pipe `read`/`write` RPC *(done: `sys-pipe-rw` `55.8 ms (3.25×)` → **`25.4 ms (1.48×)`**, `-54.5%`)* | `core/kernel/src/{native.rs,pipe.rs,syscall/fast.rs}` | `sys-pipe-rw`, `git-grep`, `go-build`, shell/native pipelines | **Med–High / Low** |

---

## 3. Track I: Short-Lived Process Startup & `execve` Latency

### T1. Eliminate Redundant Fast-SVC Anon Copies and `.text` Scans

#### Current Cost

In `core/kernel/src/native.rs` (`try_direct_boot_segment`, `map_plan_segments`) and `core/kernel/native_guest/guest.c` (`boot_map_seg`, `boot_finalize_segments`):

- `ExecMemfdCache` zero-copy sharing is bypassed whenever `scan_seg` is true (`seg.is_interp || !has_interp || seg.filesz <= 4 * 1024 * 1024`).
- Every dynamically linked executable `<= 4 MiB` (such as `git` and `sqlite3`), every dynamic linker (`ld-musl` / `ld-linux`), and every `libc.so` loaded through `ACT_MAP_FD` falls back to anonymous RAM: `mmap(ANON)` → `pread_all` of the whole segment → ELF section scan for `svc #0` → island allocation and patching → `clear_icache` → `mprotect(RX)`.

#### Proposed Changes

1. **T1-a: Cache `has_svc` per `(inode, EXEC_CACHE_EPOCH)` for dynamically linked mains *(Completed — 2027-01-01)***
   - Added a `1024`-entry host-side LRU `SvcScanCache` (`core/kernel/src/native.rs`, keyed by `(dev, ino, mtime, ctime, file_size, file_off, filesz, EXEC_CACHE_EPOCH)` and cleared in `clear_exec_cache()`) with `elf_exec_seg_has_patchable_svc` mirroring `guest.c::patch_elf_exec_segment_locked` (including `is_skip_fast_svc_prev` and pre/post-scan `EXEC_CACHE_EPOCH` + `fstat` guards).
   - Restricted `scan_seg` in `map_plan_segments` strictly to `PROT_EXEC` segments (letting isolated `PROT_READ`-only segments share via `BOOT_MAP_FLAG_DIRECT` too) and consulted `SvcScanCache` for dynamically linked mains `<= 4 MiB`: binaries with zero patchable `svc #0` (such as `git`, `sqlite3`, `python3`, `java`) now share directly via sealed `ExecMemfdCache` even on first exec (and skip helper `.text` scanning even when `memfd_exec_blocked()` is latched).
   - **Same-machine A/B (ARM64 Linux VM)**:
     - `git-status` (`appine-t3`): `9.4 ms (3.90×)` → **`6.5 ms (2.65×)`** standalone / **`6.4 ms (2.73×)`** with T4-a (**`-31.9%` / `1.47×` speedup**); `appine-t3-all`: `11.0 ms (4.56×)` → **`7.1 ms (3.02×)`** (**`-35.5%`**).
     - `git-grep` (`appine-t3`): `44.9 ms (1.87×)` → **`41.8 ms (1.74×)`** (**`-6.9%`**).
     - `sys-spawn` (`appine-t3`): `55.0 ms (2.18×)` → **`48.8 ms (1.91×)`** (**`-11.3%`**); `appine-t3-all`: `352.5 ms (13.96×)` → **`244.5 ms (9.56×)`** (**`-30.6%`**); `sh-spawn-100` (`appine-t3-all`): `195.7 ms` → **`140.4 ms`** (**`-28.3%`**); `sh-pipe-50` (`appine-t3-all`): `150.7 ms` → **`115.6 ms`** (**`-23.3%`**).
     - `sqlite-mem` (`appine-t3`): `17.7 ms (1.23×)` → **`16.8 ms (1.15×)`** (`appine-t3-all`: `19.3 ms` → **`17.5 ms`**); `sqlite-file` (`appine-t3-all`): `33.6 ms` → **`29.6 ms`**.
2. **T1-b: Cache pre-patched sealed `memfd`s for `ld-musl`, `ld-linux`, `libc.so`, and Fast-SVC boot segments *(Completed — 2027-01-01)***
   - Extended `ExecMemfdCache` (`core/kernel/src/native.rs`) with `ExecCacheMode::Patched` and `ExecMemfd { fd, island_len }`: scans ELF64 LE AArch64 `SHT_PROGBITS | SHF_EXECINSTR` sections in memory, patches eligible `svc #0` sites (preserving `is_skip_fast_svc_prev` exclusions) to PC-relative `b stub_i` targeting `FAST_SVC_PIC_ISLAND_DELTA = -32 MiB`, and appends a self-describing 64-byte `FastSvcPicIslandHdr` + 14-instruction (56 B) position-independent dispatch + 32-byte red-zone stubs + relative `ret_pc_table` at file offset `seg_len` inside the same sealed `memfd` (returning `island_len == 0` when zero patchable sites exist). `map_sigret_stub()` publishes `&native_fast_svc_entry` at `NATIVE_SIGRET_STUB_VA + 64` (`NATIVE_FAST_SVC_PTR_OFF`, pre-mapped once in `--zygote` and read-only `RX`), so the PIC island contains zero helper-absolute addresses and shares cleanly across processes and mapping bases.
   - Wired both boot (`try_direct_patched_boot_segment` with `BOOT_MAP_FLAG_PATCHED_EXEC` and `island_len` in `BootMsg.aux0 >> 32`, verified clear of all `PT_LOAD` spans, `[brk_start, 32 GiB)`, stack, `[vvar]`/`[vdso]`/`SIGRET_STUB_VA`) and runtime `ACT_MAP_FD` (`MAP_FD_FLAG_PATCHED_EXEC`, `slot->aux5`, allowing bounded `<= 16 MiB` past-EOF `.bss` slack tails for `ld-linux`/`ld-musl` full-span `mmap`s, removing `!should_scan_fast_svc_lib` from `reuse_native_ro` in `core/kernel/src/syscall/mem.rs`, and tracking `NativeProc.fast_svc` so `APPINE_NATIVE_FAST_SVC=0` / Valgrind / `qemu-aarch64*` keep libraries pristine).
   - Preserved full SELinux `memfd_exec_blocked` and `MAP_FIXED_NOREPLACE` island-VA collision recovery: on any direct-map denial or collision, the helper copies `[0..seg_len)` into anonymous RW RAM, reads `FastSvcPicIslandHdr` + `rel_ret_table` from the sealed `memfd`, restores original `svc #0` instructions (`restore_svc0_sites`), and re-patches via `install_fast_svc_island_locked` (`map_near_locked`), with `EXEC_CACHE_EPOCH` + post-read `fstat` guards preventing stale or torn cache entries.
   - **Same-machine A/B (`scripts/bench-proot --tier2 --tier3`, ARM64 Linux VM, post-T1-b vs. pre-T1-b baseline)**:
     - `sys-spawn` (`appine-t3-all`, 200× `posix_spawn` `/bin/true`): `202.6 ms (8.02×)` → **`109.3 ms (4.40×)`** (**`-46.1%` / `1.85×` speedup**, saving `~466 µs`/exec; now faster than `proot` `121.5 ms (4.89×)` and `proot-l` `118.0 ms (4.75×)`; `3.23×` total speedup from `352.5 ms` pre-Phase-1).
     - `sh-spawn-100` (`appine-t3-all`): `128.5 ms (7.92×)` → **`79.0 ms (4.78×)`** (**`-38.5%` / `1.63×` speedup**).
     - `sh-pipe-50` (`appine-t3-all`): `107.8 ms (5.57×)` → **`80.5 ms (4.49×)`** (**`-25.3%`**).
     - `git-status` (`appine-t3`): `6.4 ms (2.72×)` → **`5.8 ms (2.28×)`** (**`-9.4%`**, ratio `-16.2%`; `appine-t3-all`: `6.7 ms (2.83×)` → **`5.8 ms (2.30×)`**, `-13.4%`; `1.62×` / `1.90×` total speedup from `9.4 / 11.0 ms` pre-Phase-1).
     - `node-startup`: ratio `1.29×` → **`1.25×`** (`t3-all` `1.29×` → **`1.23×`**, faster than `proot` `1.31×`); `sqlite-mem`: ratio `1.16×` → **`1.09×`** (`t3-all` `1.20×` → **`1.10×`**); `java-startup` (`t3-all`): ratio `1.47×` → **`1.43×`**.
     - `syscalls_spawn` category geomean: `appine-t3` **`0.93×`** (zero regression on `sys-stat` `17.0 ms / 0.96×`, `sys-clock` `4.8 ms / 0.16×`, `sys-open-close` `47.5 ms / 2.97×`, `sys-pipe-rw` `25.7 ms / 1.45×`); `appine-t3-all` `1.46×` → **`1.29×`** (`developer` `t3-all` `1.29×` → **`1.27×`**).
   - **Verification (T1-b)**: `cargo fmt --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,144/1,144 incl. 46/46 `native::` with new `exec_memfd_cache_patched_builds_pic_island_handles_zero_svc_16k_tail_slack_and_epoch`), all 15/15 `tier3_*` CLI tests (incl. new `tier3_prepatched_exec_memfd_pic_island_and_fallbacks` verifying boot & runtime `ACT_MAP_FD` PIC islands at exact `seg_start - 32 MiB` in `/proc/self/maps`, `+32 KiB` `.bss` slack tails, `NZCV`/GPR/skipped-`svc` invariants, async `SIGALRM` kicks, `fork()` inheritance, `munmap` cleanup, hostile `MAP_FIXED_NOREPLACE` sentinel collision fallback, dirty-file overwrite cache coherence, repeated `execve` reuse, and `APPINE_NATIVE_FAST_SVC=0`), live Alpine `/lib/ld-musl-aarch64.so.1` `/proc/self/maps` audit confirming `37fe000000-37fe005000` (`20 KiB` PIC island), GCC 14 + Clang 19 + Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + zero FP/SIMD outside `save_live_fp_state`), `difftest -t 3` (22/22 runnable cases), and `ltp -t 3` (60 PASS, 3 CONF, 3 pre-existing FAIL `clone08`/`execveat03`/`munmap04`, 0 regressions).

---

### T2. Collapse Bootstrap IPC Round-Trips and Pre-Map Static Pages in `--zygote` *(Completed — 2027-01-01)*

#### Current Cost *(Pre-T2 Baseline)*

In `spawn_and_load` (`core/kernel/src/native.rs`) and `guest_bootstrap_and_run` (`core/kernel/native_guest/guest.c`):

- Each spawn performs a long chain of synchronous `SOCK_SEQPACKET` round-trips: `ZygoteReq`/`ZygoteResp` → `BootHello` → one `BOOT_CMD_MAP_SEG` + ACK per `PT_LOAD` segment (typically 6–8 across main + interpreter) → `[vvar]` + ACK → `[vdso]` + ACK → `BOOT_CMD_MAP_STACK` + ACK → `process_vm_writev` for initial stack → `BOOT_CMD_GO` + ACK.
- That totals **10–12 serial cross-process round-trips** before guest instruction 0 executes, plus redundant `mmap`, `clear_icache`, and 71× `rt_sigaction`/`sigaltstack` syscalls for pages (`SIGRET_STUB_VA`, `[vvar]`, `[vdso]`, slot 0 altstack) that never change across processes.

#### Implemented Design & A/B Results *(T2 + T3)*

1. **Pre-map immutable guest infrastructure once in `--zygote`**
   - `zygote_loop` (`core/kernel/native_guest/guest.c`) now maps `SIGRET_STUB_VA` (`map_sigret_stub` + `clear_icache` + `mprotect(RX)`), allocates and registers slot 0's `256 KiB` altstack (`alloc_altstack_for_slot(0)` + `register_altstack`), and runs `install_signal_handlers()` (eliminating 71 per-exec signal syscalls) once before entering its spawn loop (`g_zygote_prewarmed = 1`), while keeping `PR_SET_PDEATHSIG`, `PR_SET_PTRACER_ANY`, `register_thread_tid`, and `install_seccomp_ip_filter()` in each forked child.
   - Added `ZYGOTE_CMD_PREMAP_VDSO` (`ZygotePremapReq` 48 B / `ZygotePremapResp` 56 B in `protocol.h` and `ZygoteClient::premap_vdso` in `native.rs`): sent once on a freshly started `--zygote` to pre-map `[vvar]` and guest `[vdso]` (`vdso_svc_memfd`, with null-safe `latch_memfd_exec_blocked()` SELinux anon fallback synced back to host `MEMFD_EXEC_BLOCKED`) and return the template `BootHello` (`hwcap`/`hwcap2`/`host_vdso`/`helper_base`). Subsequent Zygote-spawned children skip `BootHello`, `[vvar]`/`[vdso]` IPC, `SIGRET_STUB_VA`, altstack, and signal-handler setup, while direct-spawn fallback (`APPINE_NATIVE_ZYGOTE=0` or wedged/crashed zygote) retains the explicit setup path.
2. **Batch segment descriptors, deduplicate transferred FDs, and inline initial stacks (`<= 8 KiB`)**
   - Added `BootBatchBuilder` (`core/kernel/src/native.rs`) packing up to `BOOT_BATCH_MAX_MSGS = 68` `BootMsg`s and up to `BOOT_BATCH_MAX_FDS = 64` deduplicated `SCM_RIGHTS` FDs (indexed via `BootMsg.aux1` or `BOOT_FD_NONE`, with `320 B` `CmsgBuf` / `recv_ctrl` control buffers and deduplicated `keep_fds[]` closed once after `boot_finalize_segments`) into a single `SOCK_SEQPACKET` datagram + single `go_st` ACK (collapsing bootstrap from ~13–14 serial round-trips to **2**: `ZygoteReq`/`ZygoteResp` + 1 batched bootstrap/`go_st` round-trip).
   - Staged initial stacks `<= BOOT_INLINE_STACK_MAX` (`8192 B`, verified contiguous across `slots[0].inline_in` + `slots[0].inline_out`) via `SlotRef::write_boot_inline_stack` before `BOOT_CMD_MAP_STACK` so the helper copies locally without a stack ACK or `process_vm_writev`; stacks `> 8192 B` retain the explicit `BOOT_CMD_MAP_STACK (aux1 == 0)` ACK + `vm_write` fallback.
3. **Same-machine A/B (ARM64 Linux VM, Phase 2 T2 + T3 vs. post-Phase-1 baseline)**:
   - `sys-spawn` (`appine-t3-all`, 200× `posix_spawn` `/bin/true`): `241.9 ms (9.61×)` → **`198.4 ms (8.10×)`** (**`-18.0%`**, saving `~218 µs`/exec; `appine-t3`: `50.8 ms (2.02×)` → **`49.3 ms (2.01×)`**).
   - `sh-spawn-100` (`appine-t3-all`): `134.5 ms (8.48×)` → **`126.7 ms (7.94×)`** (**`-5.8%`**).
   - `sh-pipe-50` (`appine-t3-all`): `114.5 ms (6.43×)` → **`108.1 ms (6.10×)`** (**`-5.6%`**).
   - `find-usr` (`appine-t3-all`): `28.0 ms (1.44×)` → **`24.3 ms (1.25×)`** (**`-13.2%`**); `git-status` (`appine-t3`): ratio `2.63×` → **`2.46×`** (narrowing gap vs. Tier 1 from `1.61×` to `1.33×`).
   - `node-startup` (`appine-t3-all`): `42.3 ms (1.47×)` → **`38.8 ms (1.30×)`** (**`-8.3%`**); `sqlite-file` (`appine-t3-all`): `34.2 ms (1.62×)` → **`29.8 ms (1.56×)`** (**`-12.9%`**).
   - `syscalls_spawn` category geomean (`appine-t3-all`): `1.87×` → **`1.76–1.82×`**; remaining `~990 µs`/exec floor in `sys-spawn` (`t3-all`) and `git-status` is now dominated by per-exec `ld-musl` anon copy + Fast-SVC scanning/patching targeted by **T1-b**.
4. **Verification (T2 + T3)**: `cargo fmt --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,143/1,143 incl. 45/45 `native::` with new `shm_pool_*`, `boot_batch_builder_*`, `zygote_premap_vdso_*`, and `trim_memory_clears_*`), all 13/13 `tier3_*` CLI tests (incl. new `tier3_phase2_zygote_premap_direct_fallback_large_stack_and_shm_pool` covering Zygote inline, `APPINE_NATIVE_ZYGOTE=0`, `24 KiB` large-stack `vm_write` fallback, `APPINE_NATIVE_FAST_SVC=0`, and `APPINE_NATIVE_MAX_PROCS=2` DBT fallback), GCC 14 + Clang 19 + Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + zero FP/SIMD outside `save_live_fp_state`), `difftest -t 3` (21/21 runnable cases), and `ltp -t 3` (46 PASS, 2 CONF, 0 new failures across `execve*`/`fork0*`/`clone0*`/`rt_sig*`/`sigaltstack*`/`munmap0*`/`mprotect0*`/`brk0*`/`clock_gettime0*`).

---

### T3. Pool `NativeShm` Across Short-Lived Helpers *(Completed — 2027-01-01)*

#### Current Cost *(Pre-T3 Baseline)*

`ShmMapping::create` (`core/kernel/src/native.rs`) creates a fresh `1,245,248 B` (`NativeShm`) `memfd`, runs `ftruncate`, and `mmap`s it in both host and helper on every `execve`, then unmaps and destroys it on process exit.

#### Implemented Design

- Added an 8-entry host-side `SHM_POOL` (`SHM_POOL_CAP = 8`, `SHM_POOL_MAX_SLOT_TO_RETAIN = 8`) in `core/kernel/src/native.rs` with `ShmMapping::acquire()` (used by `alloc_helper_channels` and `execute_fork`) and `clear_shm_pool()` wired into `Machine::trim_memory` (`core/kernel/src/machine.rs`) and `oom::reclaim_dbt_memory` (`core/kernel/src/oom.rs`).
- `NativeProc` tracks `has_forked: AtomicBool` and `max_used_slot: AtomicUsize` (and acquires a race-free `SYS_pidfd_open` in `execute_fork` while the forked child is blocked in `RPC_FORK_DONE`). In `Drop for NativeProc`, `ManuallyDrop<ShmMapping>` is recycled only when `!has_forked`, `max_used_slot <= 8`, and exit is confirmed (`waitpid` for direct children, `pidfd_is_exited` or `owner_pidfd` non-blocking quarantine for Zygote/forked children, or `kill(pid, 0) == ESRCH` when `pidfd` is unavailable).
- On pop, `acquire_shm_from` confirms `owner_pidfd` has exited (`POLLIN`), verifies via `fstat` `st_blocks` (`ShmMapping::has_clean_tail`) that no unexpected pages beyond `slot_watermark` were materialized, and zeroes `NativeShmHeader` + `slots[0..=clear_up_to]` (`reset_for_reuse`) before re-establishing `slots[0].state == SLOT_IDLE` (`Release`).

---

## 4. Track II: High-Frequency Syscall & RPC Throughput

### T4. Lazy NEON Save/Restore in Fast-SVC and Local Clock Fast Path

#### Current Cost

In `core/kernel/native_guest/guest_asm.S` (`.Lfast_slow` through `.Lfast_ret_normal`):

- Every Fast-SVC syscall outside `172..=178` unconditionally saves and restores all 31 GPRs, `NZCV`, `DIT`, `TPIDR_EL0`, `FPCR`, `FPSR`, and **all 32 128-bit NEON registers (`q0..q31` — 512 bytes written on entry and 512 bytes read on exit)**, even for helper-local syscalls like `clock_gettime` and `sched_yield` or simple RPCs like `fstatat`.
- This is why helper-local `sys-clock` (200k `clock_gettime`) takes `41.1 ms (1.36×)` on Tier 3 versus `30.3 ms` native and `15.4 ms (0.51×)` on Tier 1.

#### Proposed Changes

1. **T4-a: Compile `guest.c` with `-mgeneral-regs-only` and lazily save NEON *(Completed — 2027-01-01)***
   - Added `-mgeneral-regs-only` across all helper build sites (`scripts/build-native-guest`, `android/app/build.gradle.kts` `BuildNativeGuestTask`, `hosts/cli/tests/{guest,wayland_apps}.rs`), verified with GCC 14, Clang 19, and Android NDK 29 Clang (`-Wall -Wextra -Werror` + `verifyNativeGuestElf` + `objdump -d` confirming zero FP/SIMD instructions outside `save_live_fp_state`).
   - Removed the unconditional `q0..q31`, `fpcr`, `fpsr`, and `tpidr_el0` save/restore from `native_fast_svc_entry` (`.Lfast_slow` / `.Lfast_ret_normal`) while keeping SME `smstop sm` and isolating `save_live_fp_state` in `guest_asm.S` under `.arch_extension fp` / `.arch_extension simd`.
   - Extended `NativeSlot.regs_valid` with `REGS_VALID_GPRS = 2` so normal Fast-SVC RPCs avoid both hardware NEON capture and 512 B SHM `slot->v` copies on helper and host; `ACT_DELIVER_SIG` (`DELIVER_SIG_KEEP_LIVE_FP`) lazily captures live hardware FP/TPIDR and patches up to 64 guest `k_fpsimd_ctx` frames recorded by `signal::setup_frame`, while `ptrace::stop` and `coredump` materialize FP on demand via `sync_lazy_fp` (`ACT_FETCH_FP` / `RPC_FP_SYNCED`).
   - **Same-machine A/B (ARM64 Linux VM, post-T1a + T4a)**:
     - `sys-clock` (`appine-t3`): `40.4 ms (1.34×)` → **`37.9 ms (1.25×)`** (**`-6.2%`**, remaining `7.7 ms` above native is Fast-SVC GPR/altstack/C dispatch overhead targeted by **T4-b**).
     - `sys-stat` (`appine-t3`): `18.6 ms (1.09×)` → **`17.4 ms (1.05×)`** (**`-6.5%`**).
     - `sys-open-close` (`appine-t3`): `49.0 ms (3.14×)` → **`47.0 ms (3.10×)`** (**`-4.1%`**, `appine-t3-all`: `49.4 ms` → **`46.9 ms`**, `-5.1%`).
     - `syscalls_spawn` category geomean: `appine-t3` `1.16×` → **`1.12×`**; `appine-t3-all` `2.14×` → **`1.90×`**.
   - **Verification (T1-a + T4-a + 3 bug fixes)**: `cargo fmt --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,140/1,140 incl. 42/42 `native::`), all 12/12 `tier3_*` CLI tests (incl. new `tier3_munmap_redzone_and_read_implies_exec_fork_mdwe` and `tier3_lazy_neon_preserved_across_fast_svc_signals_and_fork`), `difftest -t 3` (20/20 runnable signal/fork/pipe/mm/compat9/futex/seccomp/runtime cases), `ltp -t 3` (58 PASS, 2 CONF, 0 regressions across `rt_sig*`/`sigaltstack*`/`pipe*`/`fork0*`/`clone0*`/`brk0*`/`mprotect0*`/`munmap0*`/`clock_gettime0*`/`personality0*`), and Android `:app:buildNativeGuestDebug`.
2. **T4-b: Zero-spill assembly fast path and host-vDSO dispatch for `clock_gettime`, `clock_getres`, `gettimeofday`, and `sched_yield` *(Completed — 2027-01-01)***
   - Added startup ELF64 dynamic symbol resolution & live smoke verification (`resolve_host_vdso` in `core/kernel/native_guest/guest.c`, inherited by `--zygote` children and skipped on SME-capable hosts so host `svc #0` enforces Linux `SVCR.SM` clearing) for host vDSO `__kernel_clock_gettime` and `__kernel_gettimeofday` (`>= 256 GiB`).
   - Extended `native_fast_svc_entry` (`core/kernel/native_guest/guest_asm.S`) with zero-NZCV-clobber range dispatch (`[168..=183]` and `[112..=127]`): serves `SYS_sched_yield` (124), `SYS_clock_getres` (114), `SYS_clock_gettime` (113), and `SYS_gettimeofday` (169) without populating `FastSvcFrame` or entering C `fast_svc_dispatch` (gating on `HDR_FLAG_NO_LOCAL_SYSCALLS` and `HDR_FLAG_TIME_NS_OFFSETS`, clock mask `0x8f3`, and guest VA bounds `[64 KiB, 256 GiB)`). In single-threaded non-SME mode (`g_ever_multithreaded == 0`, `pending_kick == 0`), `clock_gettime` and `gettimeofday` switch onto `g_altstacks[0]` (zero guest stack used, safe even for tiny goroutine/clone stacks), invoke host vDSO into an altstack local buffer, and copy back via exact-PC fault-guarded stores (`fast_vdso_store_{ts,tv,tz}` → `fast_vdso_store_fault` `-EFAULT` in `fault_handler`); multi-threaded/SME/no-vDSO modes and `clock_getres`/`sched_yield` execute zero-spill host `svc #0`.
   - Locked `NativeShmHeader.{id_valid,ids,hdr_flags}` offsets and `HDR_FLAG_{NO_LOCAL_SYSCALLS,TIME_NS_OFFSETS}` bit positions with `_Static_assert` in `core/kernel/native_guest/protocol.h`.
   - **Same-machine A/B (`scripts/bench-proot --tier2 --tier3 --only syscalls_spawn`, ARM64 Linux VM)**:
     - `sys-clock` (`appine-t3`): `38.1 ms (1.25×)` → **`4.8 ms (0.16×)`** (**`-87.4%` / `7.94×` speedup**, ~24 ns/call vs. `30.1 ms` native and `15.3 ms` Tier 1; `appine-t3-all`: `38.2 ms (1.26×)` → **`4.8 ms (0.16×)`**).
     - `syscalls_spawn` category geomean: `appine-t3` `1.16×` → **`0.92×`** (faster than native `1.00×`, Tier 1 `0.99×`, and Tier 2 `1.00×`); `appine-t3-all` `1.82×` → **`1.46×`**.
     - Zero regressions on `sys-getpid` (`0.8 ms / 0.03×`), `sys-stat` (`17.0 ms / 1.01×`), `sys-open-close` (`47.9 ms / 3.10×`), and `sys-pipe-rw` (`25.1 ms / 1.46×`).
   - **Verification (T4-b)**: `cargo fmt --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,143/1,143), all 14/14 `tier3_*` CLI tests (incl. new `tier3_fast_clock_vdso_and_yield_assembly_fast_path` covering all 7 vDSO clocks, `clock_getres`, `gettimeofday`, `sched_yield`, bit-for-bit `x1..x15`/`x18`/`NZCV` preservation, 8 hostile `-EFAULT`/`SIGBUS` pointer classes, `CLONE_NEWTIME` `timens_offsets`, guest `seccomp-bpf` `HDR_FLAG_NO_LOCAL_SYSCALLS`, async `SIGALRM` kicks during tight loops, and multi-threaded `.Lfast_raw_svc` fallback across `--zygote`, `APPINE_NATIVE_ZYGOTE=0`, and `APPINE_NATIVE_FAST_SVC=0`), GCC 14 + Clang 19 + Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + zero FP/SIMD outside `save_live_fp_state`), `difftest -t 3` (19/19 runnable cases incl. `vdso`/`signals`/`seccomp`/`namespaces`/`fork`/`go`/`node`/`python`/`java`), and `ltp -t 3` (34 PASS, 2 CONF, 1 pre-existing musl `clone08` FAIL, 0 regressions across `clock_gettime*`/`clock_getres*`/`gettimeofday*`/`sched_yield*`/`rt_sig*`/`sigaltstack*`/`fork0*`/`clone0*`/`seccomp*`).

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
| **Phase 1 (Quick Wins)** *(Completed)* | **T1-a** *(Done)* (`no-svc` cache for mains), **T4-a** *(Done)* (`-mgeneral-regs-only` + lazy NEON), **T5** *(Done)* (`Fast::pipe_io` in `try_fast_native_pipe_rpc`) | Cuts `sys-pipe-rw` (`3.25×` → `1.48×`), `git-status` (`3.90×` → `2.73×`), `sys-spawn` (`t3-all` `13.96×` → `9.56×`), `sys-clock` (`1.34×` → `1.25×`), `sys-stat` (`1.09×` → `1.05×`), `sys-open-close` (`3.14×` → `3.10×`) | `cargo test -p appine-kernel --lib native::`, `difftest -t 3` (`signals`, `pipe`, `fork`), `ltp -t 3`, GCC + Clang + NDK helper `-Werror` build |
| **Phase 2 (Startup Redesign)** *(Completed)* | **T2** *(Done)* (`--zygote` pre-map + batched bootstrap + 8 KiB inline stack), **T3** *(Done)* (`NativeShm` pool + `pidfd` quarantine) | Cuts `sys-spawn` (`t3-all` `9.61×` → `8.10×`, `-18.0%`), `sh-spawn-100` (`t3-all` `-5.8%`), `sh-pipe-50` (`t3-all` `-5.6%`), `find-usr` (`t3-all` `-13.2%`), `node-startup` (`t3-all` `-8.3%`), `sqlite-file` (`t3-all` `-12.9%`), and `git-status` ratio (`2.63×` → `2.46×`) | `tier3_*` CLI tests (incl. `APPINE_NATIVE_ZYGOTE=0`, `24 KiB` large stack, wedged zygote, `APPINE_NATIVE_MAX_PROCS=2`), `difftest -t 3`, `ltp -t 3`, Android NDK `:app:buildNativeGuestDebug` |
| **Phase 3 (Advanced)** *(Completed)* | **T1-b** *(Done)* (pre-patched PIC sealed `memfd` for `ld-musl`/`ld-linux`/`libc.so`/static PIE), **T4-b** *(Done)* (assembly/vDSO clock & yield fast path) | T1-b cut `sys-spawn` (`t3-all`) `202.6 ms (8.02×)` → **`109.3 ms (4.40×)`** (`-46.1%`), `sh-spawn-100` (`t3-all`) `-38.5%`, `sh-pipe-50` (`t3-all`) `-25.3%`, `git-status` `6.4 ms (2.72×)` → **`5.8 ms (2.28×)`**, and `syscalls_spawn` (`t3-all`) geomean `1.46×` → **`1.29×`**; T4-b cut `sys-clock` `38.1 ms (1.25×)` → **`4.8 ms (0.16×)`** and `syscalls_spawn` (`t3`) geomean `1.16×` → **`0.92–0.93×`** | `tier3_cache_coherence_*`, `tier3_prepatched_exec_memfd_pic_island_and_fallbacks`, `tier3_fast_clock_vdso_and_yield_assembly_fast_path`, `HDR_FLAG_TIME_NS_OFFSETS`, `APPINE_NATIVE_FAST_SVC=0`, physical-device A/B |

Measure every phase A/B with:

```sh
scripts/bench-proot --tier2 --tier3 --only syscalls_spawn
scripts/bench-proot --tier2 --tier3 --only filesystem
scripts/bench-proot --tier2 --tier3 --only developer
```

Verify zero regressions on `difftest -t 3`, `ltp -t 3`, and Android 16/17 SELinux `Enforcing` (`memfd_exec_blocked` fallback and `BuildNativeGuestTask::verifyNativeGuestElf` zero-relocation / 16 KiB alignment checks).
