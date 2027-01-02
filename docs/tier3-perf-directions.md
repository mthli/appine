# Tier 3 Native Execution Performance Optimization Directions

> **Date**: 2027-01-02
> **Baseline / Revision**: `develop` (post-`1553630a`, following Tier 3 Gate 1–6 completion in `docs/tier3-native-exec-readiness.md`, two-tier `classify_auto_exec` routing, and completed Phase 1–5 optimizations T1–T10 incl. T6-b)
> **Scope**: Concrete performance headroom in Appine's Tier 3 ARM64 native execution backend (`kernel/native`), covering completed Phase 1–5 work (T1–T10, including T6-b multi-threaded direct host-vDSO dispatch) and post-Phase-5 Track IV directions (T11–T14) across regular-file I/O concurrency, `openat`/`close` overhead, inline SHM transfer windows, and background `--zygote` pre-forking without compromising `seccomp-bpf` isolation, Android SELinux compatibility, or `auto` routing discipline
> **Key references**: `docs/proot-benchmark.md`, `docs/tier3-native-exec-readiness.md`, `core/kernel/src/{native,fd,kernel}.rs`, `core/kernel/src/syscall/{fast,fs,proc}.rs`, `core/kernel/src/vfs/store.rs`, `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}`, and `.agents/{maps,decisions}/kernel/native.md`

---

## 1. Current Baseline and Bottleneck Profile

Tier 3 already reaches near-native speed on compute-heavy workloads and cuts whole-process-tree memory on multi-process GUI apps by 34–51% relative to Tier 1/2 (`docs/proot-benchmark.md`, `docs/tier3-native-exec-readiness.md`). The table below tracks the pre-Phase-1 (`fc315e4f`/`b5f9aa46`) baseline alongside post-Phase-1–3 (`cc01afa5`) and post-Phase-4 full-suite results from `scripts/bench-proot --tier2 --tier3`:

| Workload (Warm Session, ARM64 Linux VM) | Native | Tier 1 | Tier 2 | Tier 3 Pre-T1–T5 (`fc315e4f`) | Tier 3 Post-Phase-3 (`cc01afa5`) | Tier 3 Post-Phase-5 (T1–T10 + T6-b) | Remaining Tier 3 Bottleneck |
|---|---:|---:|---:|---:|---:|---:|---|
| `gcc -O2` (`-j1` / `-j4` / `-j8`) | 1.00× | 2.70–2.85× | 1.91–2.31× | 0.99–1.05× | 1.02–1.06× | **0.98–1.05×** | At ceiling (compute-bound) |
| `lua-loop` / `python-loop` / `node-compute` | 1.00× | 1.99 / 2.72 / 2.11× | 1.47 / 2.27 / 1.86× | 0.99 / 1.18 / 1.13× | **0.97 / 1.08 / 1.20×** | *(Phase 4–5 focus: dev/fs/sys)* | Near ceiling |
| `git-status` (1,023-file repo; 2× `git` spawns) | 2.6 ms | **4.3 ms (1.65×)** | 4.7 ms (1.79×) | 9.3 ms (3.69×) | 5.9 ms (2.33×) | **5.4 ms (2.07×)** (`=1`: 5.7 ms / 2.18×) | Dynamic-link RPCs + cross-process open/close floor |
| `git-grep` (`git grep -c "fn " \| wc -l`) | 25.8 ms | **33.8 ms (1.31×)** | 48.1 ms (1.87×) | 45.5 ms (1.83×) | 50.5 ms (2.09×) | **42.2 ms (1.64×)** (`=1`: **41.0 ms / 1.59×**) | Open/read/close BKL serialization across workers |
| `go-build` (cold `net/http` + `json` + `sha256`) | 3.37 s | 8.87 s (2.63×) | 6.74 s (2.00×) | 6.97 s (2.10×) | 6.91 s (2.05×) | **4.79 s (1.42×)** (`=1`: **4.78 s / 1.42×**) | Cross-process open/read/write/spawn RPC floor |
| `node-startup` / `java-startup` | 28.3 / 24.7 ms | 61.5 / 71.3 ms | 54.7 / 68.8 ms | 39.9 / 32.2 ms (1.44 / 1.36×) | 37.8 / 33.1 ms (1.28 / 1.49×) | **36.2–36.9 / 29.0 ms (1.28–1.30 / 1.17×)** | Dynamic-link RPCs + file I/O BKL |
| `sqlite-mem` / `sqlite-file` | 14.5 / 21.7 ms | 35.1 / 42.9 ms | 24.3 / 32.8 ms | 17.7 / 33.6 ms | 16.0 / 29.0 ms | **15.8 / 25.7 ms (1.09 / 1.19×)** | File I/O BKL + fsync/SQLite store overhead |
| `sys-pipe-rw` (50k 64 B write+read) | 17.6 ms | **10.2 ms (0.58×)** | 10.1 ms (0.57×) | 57.3 ms (3.20×) | 24.8 ms (1.44×) | **24.7 ms (1.41×)** (`=1`: **25.5 ms / 1.45×**) | Cross-process SHM cache-line bounce (~240 ns/RPC) |
| `sys-clock` (200k raw `clock_gettime`) | 31.4 ms | 18.3 ms (0.58×) | 16.0 ms (0.51×) | 41.1 ms (1.36×) | 4.8 ms (0.16×) | **4.9–5.0 ms (0.16×)** (`[vdso]`: **21 ns ST / 20 ns MT**) | Solved (ST + MT host-vDSO) |
| `sys-stat` (50k `fstatat`) | 17.5 ms | 8.6 ms (0.49×) | 10.0 ms (0.57×) | 17.9 ms (1.04×) | 18.0 ms (1.08×) | **15.1 ms (0.86×)** (`=1`: **16.1 ms / 0.92×**) | Faster than native; cross-process RPC floor (~302 ns) |
| `sys-open-close` (20k `openat` + `close`) | 16.0 ms | **38.6 ms (2.41×)** | 40.5 ms (2.52×) | 49.6 ms (3.07×) | 46.2 ms (2.97×) | **47.7 ms (2.98×)** (`=1`: **46.4 ms / 2.89×**) | Cross-process RPC + BKL VFS lookup/open |
| `sys-spawn` (`=1`, 200× `/bin/true`) | 26.4 ms | **37.8 ms (1.43×)** | 34.9 ms (1.32×) | 402.2 ms (16.55×) | 110.4 ms (4.50×) (`auto`: 48.9 ms) | **88.6 ms (3.35×)** (`auto`: 51.2 ms / 1.94×) | Fixed OS `fork` + SHM `mmap` + `ld-musl` startup |
| `sys-fork-cow` (100× `fork`, 16 MiB dirty) | 7.8 ms | **13.4 ms (1.73×)** | 21.3 ms (2.74×) | 22.1 ms (2.69×) | 29.4 ms (3.80×) (`=1`: 27.4 ms) | **31.3–32.4 ms (4.03–4.18×)** | Fixed Tier 1 `do_clone`/exit (~138 µs) + OS `clone`/exit (~60 µs) + futex/SHM `mmap` |

### Why Blocklisting `git` Is Not the Fix

Adding `git` to `ALWAYS_DBT_EXACT` in `core/kernel/src/native.rs` would save only ~2.0 ms on `git status` (down from ~4.8 ms pre-Phase-1) while locking CPU-heavy multicall subcommands (`git clone`, `fetch`, `push`, `gc`, `repack`, `fsck`, `blame`, large `diff`) into Tier 1 DBT, where zlib and delta-compression loops run ~1.8–3× slower on mobile cores. Optimizing Tier 3's startup and syscall paths instead reduces latency across `git`, `sqlite3`, `node`, `java`, `go`, and all other short-lived native binaries at once.

---

## 2. Overview of Optimization Directions

| ID | Direction | Target Bottleneck | Primary Files | Workloads Helped | ROI / Risk |
|---|---|---|---|---|---|
| **T1** *(Completed)* | Eliminate redundant Fast-SVC anon copies & `.text` scans (**T1-a** *Completed*: `no-svc` cache + `PROT_READ` direct boot; **T1-b** *Completed*: pre-patched PIC `memfd` for `ld-musl`/`ld-linux`/`libc.so`/static PIE) | Per-exec `pread_all` + ELF scan + island patch + `clear_icache` on `<= 4 MiB` mains, `ld-musl`, `libc.so` *(T1-a: `git-status` `9.4 ms` → `6.4 ms`, `sys-spawn` `t3-all` `352.5 ms` → `244.5 ms`; T1-b: `sys-spawn` `t3-all` `202.6 ms (8.02×)` → **`109.3 ms (4.40×)`**, `-46.1%`; `sh-spawn-100` `t3-all` `128.5 ms` → **`79.0 ms`**, `-38.5%`; `sh-pipe-50` `t3-all` `107.8 ms` → **`80.5 ms`**, `-25.3%`; `git-status` `6.4 ms (2.72×)` → **`5.8 ms (2.28×)`**, `t3-all` `6.7 ms` → **`5.8 ms`**)* | `core/kernel/src/{native.rs,syscall/mem.rs}`, `core/kernel/native_guest/{guest.c,protocol.h}` | `git-status`, `sys-spawn`, `sh-spawn-100`, `node-startup`, `java-startup`, `sqlite`, `go-build`, multi-process PSS | **High / Low–Med** |
| **T2** *(Completed)* | Collapse bootstrap IPC round-trips & pre-map static pages in `--zygote` | 10–12 serial `SOCK_SEQPACKET` round-trips + repeated `[vvar]`/`[vdso]`/`sigret`/altstack/signal setup per spawn *(done with T3: `sys-spawn` `t3-all` `241.9 ms (9.61×)` → **`198.4 ms (8.10×)`**, `-18.0%`; `sh-spawn-100` `t3-all` `134.5 ms` → **`126.7 ms`**, `-5.8%`; `sh-pipe-50` `t3-all` `114.5 ms` → **`108.1 ms`**, `-5.6%`; `git-status` `t3` ratio `2.63×` → **`2.46×`**)* | `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,protocol.h}` | All native `execve` (`git-status`, `sys-spawn`, `go-build`, `node`/`java`) | **High / Low–Med** |
| **T3** *(Completed)* | Pool `NativeShm` (`1.25 MiB` `memfd`) across short-lived helpers | Per-exec `memfd_create` + `ftruncate` + host/helper `mmap` + zero-fault + teardown shootdown *(done with T2: 8-entry `SHM_POOL` with `pidfd` quarantine, `fstat` clean-tail guard, and `trim_memory`/OOM drain)* | `core/kernel/src/{native,machine,oom}.rs` | `git-status`, `sys-spawn`, `sh-spawn-100`, `go-build` | **Medium / Low** |
| **T4** *(Completed)* | Lazy NEON save/restore in Fast-SVC (**T4-a** *Completed*: `-mgeneral-regs-only` + lazy NEON) & local clock assembly/host-vDSO fast path (**T4-b** *Completed*) | Unconditional 512 B `q0..q31` + `fpcr`/`fpsr`/`tpidr_el0` spill/reload + `FastSvcFrame`/C dispatch + host `svc #0` trap on local clock/yield calls *(T4-a: `sys-clock` `40.4 ms` → `37.9 ms (1.25×)`, `sys-stat` `18.6 ms` → `17.4 ms (1.05×)`, `sys-open-close` `49.0 ms` → `47.0 ms (3.10×)`; T4-b: `sys-clock` `38.1 ms (1.25×)` → **`4.8 ms (0.16×)`**, `-87.4%` / `7.94×` speedup, `syscalls_spawn` geomean `1.16×` → **`0.92×`**)* | `core/kernel/native_guest/{guest_asm.S,guest.c,protocol.h}`, `core/kernel/src/{native,signal,ptrace}.rs`, build scripts | `sys-clock`, `sys-stat`, `sys-open-close`, `sys-pipe-rw`, `git-status`, `git-grep` | **High / Medium** |
| **T5** *(Completed)* | Wire BKL-free anonymous pipe I/O (`Fast::pipe_io`) into `try_fast_native_rpc` | Global BKL acquisition + `process_vm_{readv,writev}` on every pipe `read`/`write` RPC *(done: `sys-pipe-rw` `55.8 ms (3.25×)` → **`25.4 ms (1.48×)`**, `-54.5%`)* | `core/kernel/src/{native.rs,pipe.rs,syscall/fast.rs}` | `sys-pipe-rw`, `git-grep`, `go-build`, shell/native pipelines | **Med–High / Low** |
| **T6** *(Completed: T6-a & T6-b)* | Fast-SVC patching for guest `[vdso]` clock stubs (**T6-a** *Completed*: PIC Fast-SVC via `SIGRET_STUB_VA` for `__kernel_{clock_gettime,gettimeofday,clock_getres}`; **T6-b** *Completed*: `native_fast_vdso_entry` direct MT host-vDSO call with `>= 512 B` stack check & `fault_handler` guard) | Real programs (Go, glibc/musl, Node, Java, Python, SQLite, Chromium) invoke `[vdso]` (`vdso_svc_memfd`), whose unpatched `svc #0` trapped via `seccomp-bpf` → `SIGSYS` *(T6-a: 100k ST `[vdso]` `clock_gettime` `73.0 ms` → **`2.10 ms` (`21.0 ns/call`, `34.8×`)**, `go-build` `6.91 s` → `5.02 s`; T6-b: 100k MT `[vdso]` `74.3 ms` → **`1.98–2.00 ms` (`19.8–20.0 ns/call`, `37.2×`)**, `go-build` `4.92 s (1.46×)` → **`4.79 s (1.42×)`** / `t3-all` **`4.78 s (1.42×)`**)* | `core/kernel/src/{native,vdso}.rs`, `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}` | `go-build`, `node-startup`, `node-compute`, `java-startup`, `python-loop`, `sqlite-*`, Chromium/VS Code | **High / Low–Med** |
| **T7** *(Completed)* | Cut per-RPC SHM & `run_loop` overhead: lazy GPR transfer (`REGS_VALID_NONE`), deferred `isb/cntvct`, inner fast-path loop, and dropping redundant ST stat `safe_probe_writable` | 248 B GPR write/read (4 dirty cross-core cache lines), 2× `isb; mrs cntvct_el0` pipeline flushes, per-RPC `Arc::clone`/RefCell/`host_tid`/stack zeroing, and LL/SC probe on stateless fast-stat RPCs *(done: `sys-stat` `18.0 ms (1.08×)` → **`15.7 ms (0.90×)`**, now faster than native `17.3 ms`; `git-status` `5.9 ms (2.33×)` → **`5.3 ms (2.19×)`**; `git-grep` `50.5 ms (2.09×)` → **`42.7 ms (1.75×)`** / `t3-all` **`41.4 ms (1.70×)`**; `syscalls_spawn` `t3-all` `1.28–1.30×` → **`1.25×`**)* | `core/kernel/native_guest/{guest.c,protocol.h}`, `core/kernel/src/{native,signal}.rs` | `sys-stat`, `sys-pipe-rw`, `sys-open-close`, `git-status`, `git-grep`, `go-build` | **High / Medium** |
| **T8** *(Completed)* | Optimize native `fork()` path & SHM reuse zeroing (`sys-fork-cow`) | Extra `RPC_FORK_DONE ↔ ACT_RESUME` round-trip + child BKL re-acquisition on plain `fork()`, full 9.7 KiB `NativeSlot` zeroing in `reset_for_reuse`, and full 128-slot/`g_tid_hint` walks in ST `fork_child_reinit` *(done: zero-handshake `FORK_OPT_FAST_RESUME`, 87% smaller `1,280 B` slot zeroing + O(1) `lseek(SEEK_DATA)` tail check, ST `fork_child_reinit`; `sys-fork-cow` `28.4–32.2 ms` / `t3-all` `28.8 ms` — remaining ~290 µs/fork floor is fixed Tier 1 `do_clone`/exit + OS `clone`/exit + futex/SHM `mmap`)* | `core/kernel/src/{native.rs,syscall/proc.rs}`, `core/kernel/native_guest/{guest.c,protocol.h}` | `sys-fork-cow`, fork-heavy shells/services, `SHM_POOL` reuse | **Med–High / Low–Med** |
| **T9** *(Completed)* | Pre-install `seccomp-bpf` once in `--zygote` & pipeline `BootBatch` before `ZygoteReq` | Per-exec `PR_SET_NO_NEW_PRIVS` + `SYS_seccomp` BPF load/verify, 2 serial startup IPC round-trips (`ZygoteReq`/`Resp` then `BootBatch`/`go_st`), duplicate `fstat`, and redundant `close_fds_from(5)` *(done: `sys-spawn` `t3-all` `109.6 ms (4.11×)` → **`94.0 ms (3.65×)`**, `-14.2%`; `sh-spawn-100` `t3-all` `80.7 ms` → **`69.7 ms`**, `-13.6%`; `sh-pipe-50` `t3-all` `81.7 ms` → **`73.6 ms`**, `-9.9%`; `git-status` `5.8 ms (2.43×)` → **`5.1 ms (2.14×)`**, `-12.1%`)* | `core/kernel/src/native.rs`, `core/kernel/native_guest/guest.c` | `sys-spawn` (`t3-all`), `sh-spawn-100`, `git-status`, `go-build`, `node-startup`, `java-startup` | **Medium / Low** |
| **T10** *(Completed)* | Restore MT `inline_out` for non-destructive syscalls, wire remaining `Fast` syscalls (`tty_write`/`tty_writev`/`ppoll`/`getpeername`/`recvfrom`), and trim `openat`/`close` overhead | MT `read`/`pread64`/`getdents64` `process_vm_writev` contention + `> 4 KiB` cap bailout; unwired `Fast` `tty_write{,v}`/`ppoll`/`getpeername`/`recvfrom`; per-`close` `vec![file]` alloc & O(N) `ro_regs` rescan *(done: `git-grep` `1.71×` → **`1.64×`** / `t3-all` `1.69×` → **`1.59×`**, `find-usr` `1.25×` → **`1.19×`** / `t3-all` `1.17×` → **`1.07×`**, `java-startup` `1.30×` → **`1.17×`**, `sqlite-file` `1.28×` → **`1.19×`**, `developer` geomean `1.18×` → **`1.14×`**, `sys-open-close` Tier 1 `2.52×` → **`2.41×`** / Tier 2 `2.68×` → **`2.52×`**)* | `core/kernel/native_guest/{guest.c,protocol.h}`, `core/kernel/src/{native,kernel,fd,unix}.rs`, `core/kernel/src/syscall/{fast,fs,aio}.rs` | `git-grep`, `find-usr`, `go-build`, `java-startup`, `sqlite-file`, `sys-open-close`, interactive TTY/event loops | **Medium / Low–Med** |
| **T11** *(Proposed)* | Off-BKL regular-file I/O (**T11-a**: skip dead `write_regular_zero_copy` on native + fuse `pread+vm_write` / `vm_read+pwrite` off-BKL; **T11-b**: BKL-free read-only regular-file `pread64`/`read` via `Fast.ro_regs`) | Dead `write_regular_zero_copy` probe on native writes; `> 4 KiB` `process_vm_{readv,writev}` executed while holding global BKL; multi-threaded `read`/`pread64` BKL serialization (`git-grep` `1.64×` vs. Tier 1 `1.31×`, `go-build` `1.42×`) | `core/kernel/src/{native,fd,kernel}.rs`, `core/kernel/src/syscall/{fast,fs,inotify}.rs`, `core/kernel/src/vfs/store.rs` | `git-grep`, `go-build`, `node-startup`, `java-startup`, `sqlite-file`, `tar-cp-rm` | **High / Medium** |
| **T12** *(Proposed)* | Clean read-only object `Arc<File>` LRU cache, off-BKL host `close`, lazy `display_path`, and BKL-free `fcntl(F_GETFD/F_GETFL)` (cross-tier + Tier 3) | Host `open_at` and `drop(File)` `close(fd)` inside global BKL on every read-only `openat`/`close` (83% of `sys-open-close`'s `46.4 ms` is cross-tier `core/kernel` time), eager `display_path` `Rc<[u8]>` alloc, and BKL `fcntl` queries | `core/kernel/src/vfs/store.rs`, `core/kernel/src/{fd,native,machine,oom}.rs`, `core/kernel/src/syscall/{fs,fast}.rs` | `sys-open-close` (Tier 1/2/3), `git-grep`, `git-status`, `go-build`, `node-startup`, `java-startup` | **High / Medium** |
| **T13** *(Proposed)* | Expand `NativeSlot` inline I/O & boot stack windows (`4 KiB` → `16–32 KiB`) and trim hot-path RPC slot overhead | `> 4 KiB` `read`/`write`/`getdents64` (8–32 KiB glibc/Go buffers & `git-grep` source files) spilling to `process_vm_{readv,writev}`; `> 8 KiB` env stacks spilling off inline boot; eager `aux0..3` loads and extra `dmb ish` fence audit in `rpc_exchange` | `core/kernel/native_guest/{protocol.h,guest.c}`, `core/kernel/src/{native,kernel}.rs` | `git-grep`, `go-build`, `find-usr`, `sqlite-file`, `node-startup`, `java-startup`, large-env `execve` | **Med–High / Low** |
| **T14** *(Proposed, Optional)* | Background 1-slot warm-spare pre-fork in `--zygote` (non-constrained hosts only) | Synchronous `ZygoteReq` → `SYS_clone` (~60–100 µs) → `ZygoteResp` remaining on `execve` critical path (`sys-spawn` `=1` `88.6 ms / 3.35×`, `git-status` `5.4 ms / 2.07×`) | `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,protocol.h}` | `sys-spawn` (`=1`), `sh-spawn-100` (`=1`), `git-status`, `go-build` tool spawns | **Medium / Medium** |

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

## 5. Track III: Next-Wave Optimization Directions (Post-T1–T5: T6–T10)

With Phase 1–4 (T1–T5, T6-a, T7, T8) complete, full-suite `scripts/bench-proot --tier2 --tier3` places `developer` geomean at **`1.19×`** (`appine-t3-all` **`1.18×`** — `go-build` **`5.02 s / 1.50×`** / `t3-all` **`4.91 s / 1.46×`**, `java-startup` **`27.9 ms / 1.22×`** / `t3-all` **`26.5 ms / 1.16×`**, `node-startup` **`36.9 ms / 1.28×`** / `t3-all` **`36.1 ms / 1.25×`**), `syscalls_spawn` at **`0.93×`** (`appine-t3-all` **`1.25×`** — `sys-stat` **`15.7 ms / 0.90×`**, `sys-clock` **`4.8 ms / 0.16×`**, `sys-pipe-rw` **`24.9 ms / 1.45×`**), and `filesystem` at **`2.07×`** (`appine-t3-all` **`2.01×`** — `git-status` **`5.3 ms / 2.19×`**, `git-grep` **`42.7 ms / 1.75×`** / `t3-all` **`41.4 ms / 1.70×`**). Details of completed Phase 4 items (T6-a, T7, T8) and remaining Phase 5 items (T9, T10, optional T6-b) follow:

### T6. Fast-SVC Patching for Guest `[vdso]` Clock Stubs

#### Current Cost *(Pre-T6-a Baseline)*

- `sys-clock` (`tests/bench/proot/sysbench.c`) invokes raw `syscall(SYS_clock_gettime)`, which executes through musl's Fast-SVC-patched `syscall()` wrapper and reaches T4-b (`4.8 ms / 0.16×`).
- Real-world programs — Go (`runtime.nanotime` / `runtime.walltime`), glibc/musl `clock_gettime()`, Node/V8, OpenJDK, Python, SQLite, and Chromium — instead resolve `AT_SYSINFO_EHDR` (`[vdso]`) and call `__kernel_clock_gettime`, `__kernel_gettimeofday`, or `__kernel_clock_getres`.
- Prior to T6-a, guest `[vdso]` mapped `vdso::svc_image()` (`mov x8, #nr; svc #0; ret`) without Fast-SVC patching, so every vDSO clock call trapped through `seccomp-bpf` (`SECCOMP_RET_TRAP`) → host `SIGSYS` → `sigsys_handler` → `try_local_syscall` → `SYS_rt_sigreturn` (`730 ns/call` measured on 100k ST calls).

#### Implemented Design & A/B Results

1. **T6-a: Pre-patch `[vdso]`'s 3 clock `svc #0` sites into `native_fast_svc_entry` *(Completed — 2027-01-01)***
   - Added `guest_vdso_fast_stubs_start..end` (128 B = 3 × 32 B stubs + 32 B zero-NZCV-clobber `.Lvdso_fast_dispatch`) in `core/kernel/native_guest/guest_asm.S`, copied into the already-mapped `/proc/maps`-excised `SIGRET_STUB_VA` at `+NATIVE_VDSO_STUBS_OFF` (`+0x80`) alongside the 24 B `ret_pc` table at `+NATIVE_VDSO_RET_PCS_OFF` (`+0x100`, populated via `set_vdso_fast_metadata`, zero extra VMAs or `FastIsland` slots, and included in `pc_in_fast_island` for safe `SIGUSR2` kick deferral). Each stub saves `x16/x17/x30` below a 128 B red zone, loads exact `ret_pc = vdso_base + off_i + 8` and `*(SIGRET_STUB_VA + 0x40) = &native_fast_svc_entry`, and returns directly via `ret` on fast return.
   - Added `build_patched_vdso_bytes`, `vdso_svc_patched_memfd`, and `guest_vdso_layout(host_page, fast_svc)` in `core/kernel/src/native.rs`: `--zygote` pre-maps patched `[vdso]` via extended `ZygotePremapReq` (64 B, `ZYGOTE_PREMAP_FLAG_VDSO_PATCHED` + `vdso_clock_offs[3]`), while `!fast_svc` (`APPINE_NATIVE_FAST_SVC=0`, Valgrind, `qemu-aarch64*`) overrides `[vdso]` with pristine unpatched `vdso_svc_memfd` via `MAP_FIXED`.
   - Added `unpatch_moved_vdso_locked` across all 3 `handle_mremap` success paths in `guest.c` so moving `[vdso]` >128 MiB away auto-restores `svc #0` + `VA_FLAG_FILE_ANON | VA_FLAG_VDSO` (preserving both `MADV_DONTNEED` no-op semantics and clock execution).
   - **Measured A/B**:
     - Direct microbenchmark (`tier3_fast_svc_guest_vdso_clocks_and_mremap`, 100k `[vdso]` `__kernel_clock_gettime` calls): `73.04 ms` (`730 ns/call`, `APPINE_NATIVE_FAST_SVC=0`) → **`2.10 ms` (`21.0 ns/call`, `--zygote` fast — `34.8×` speedup / `-97.1%`)**, `2.17 ms` (`APPINE_NATIVE_ZYGOTE=0` fast).
     - Combined Phase 4 (`T6-a + T7 + T8`) `scripts/bench-proot --tier2 --tier3 --only developer`: **`go-build`** `6.91 s (2.05×)` → **`5.02 s (1.50×)`** (`t3-all` **`4.91 s / 1.46×`**, **`-27.3%`**, beating Tier 2 `6.75 s / 2.01×` by 34%); **`java-startup`** `33.1 ms (1.49×)` → **`27.9 ms (1.22×)`** (`t3-all` **`26.5 ms / 1.16×`**, **`-15.7%`**, now faster than PRoot `28.9 ms / 1.26×`); **`node-startup`** `37.8 ms` → **`36.9 ms (1.28×)`** (`t3-all` **`36.1 ms / 1.25×`**); **`developer` category geomean** `1.26×` → **`1.19×`** (`t3-all` **`1.18×`**).
2. **T6-b: Direct multi-threaded host-vDSO dispatch for `[vdso]` entries *(Completed — 2027-01-02)***
   - Published `&native_fast_vdso_entry` at `SIGRET_STUB_VA + NATIVE_FAST_VDSO_PTR_OFF` (`+0x48`, locked by `_Static_assert` in `protocol.h`) and routed `.Lvdso_fast_dispatch` (`guest_asm.S`) to it instead of `native_fast_svc_entry` (falling straight back to `native_fast_svc_entry` for `clock_getres` and sharing `.Lfast_clock_gettime_st`/`.Lfast_gtod_st` in single-threaded mode).
   - Because `[vdso]` `__kernel_clock_gettime` and `__kernel_gettimeofday` follow standard AAPCS64 calling conventions (Go `runtime.vdsoCall`, musl/glibc, OpenJDK, V8, Chromium), multi-threaded non-SME callers (`g_ever_multithreaded != 0`, `g_vdso_* != 0`) validate 16-byte-aligned `sp` in `[128 KiB, 256 GiB)` with a zero-memory-access same-page fast check (`(sp & 0xfff) >= 512`, or a non-destructive `ldxrb`/`stxrb` stack-byte probe at `sp - 512` guarded by `fast_vdso_mt_probe_sp{,_st}` -> `fast_vdso_mt_probe_fault` `.Lfast_raw_svc` fallback), allocate a 48-byte local stack frame, invoke host vDSO into `[sp+0..23]`, and store back to guest `tp`/`tv`/`tz` under exact-PC `fault_handler` recovery (`fast_vdso_mt_store_{ts,tv,tz}` -> `fast_vdso_mt_store_fault` `-EFAULT`).
   - **Measured A/B (post-T6-b vs. pre-T6-b baseline)**:
     - Direct MT microbenchmark (`tier3_fast_svc_guest_vdso_clocks_and_mremap`, 100k MT `[vdso]` `__kernel_clock_gettime` calls from a pthread): `74.3 ms` (`743 ns/call`, `APPINE_NATIVE_FAST_SVC=0`) → **`1.98–2.00 ms` (`19.8–20.0 ns/call`, `37.2×` speedup vs. unpatched and `~8–10×` faster than T6-a's MT `svc #0` fallback)**, passing all 5 hostile MT pointer classes plus a hostile `PROT_NONE` guard-page stack directly below `(sp & 0xfff) < 512`.
     - `scripts/bench-proot --tier2 --tier3 --only developer`: **`go-build`** `4,924.6 ms (1.46×)` → **`4,787.8 ms (1.42×)`** (`t3-all` `4,877.5–4,971.4 ms` → **`4,775.7 ms / 1.42×`**, saving `~137 ms` on cold Go toolchain builds; `-31.3%` below pre-Phase-1 `6.97 s / 2.10×`).
   - **Verification (T6-b)**: GCC + Clang `scripts/build-native-guest`, Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + `objdump` zero FP/SIMD outside `save_live_fp_state`), `cargo fmt --all --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, all 19/19 `tier3_*` CLI tests (incl. extended `tier3_fast_svc_guest_vdso_clocks_and_mremap`), `ltp -t 3` clocks (6 PASS, 1 CONF, 0 FAIL), and `difftest -t 3` (9/9: `vdso`/`go`/`java`/`node`/`python`/`signals`/`seccomp`/`namespaces`/`fork`).

---

### T7. Cut Per-RPC SHM and `run_loop` Latency *(Completed — 2027-01-01)*

#### Current Cost *(Pre-T7 Baseline)*

`sys-stat` (`18.0 ms / 1.08×`), `sys-pipe-rw` (`24.8 ms / 1.44×`), and `sys-open-close` (`46.2 ms / 2.97×`) still incurred 4 avoidable per-RPC costs: (1) unconditional 248 B `slot->x[0..30]` copy across 4 shared cache lines on every Fast-SVC RPC; (2) immediate `isb; mrs cntvct_el0` pipeline flushes on both sides; (3) per-iteration `Arc::clone`, `RefCell` re-borrows, `host_spin_ticks_us` division, `sync_memfd_exec_blocked` SHM header reads, per-spin `refresh_slot_host_tid`, and zero-initialized stack scratch buffers in `run_loop`; and (4) LL/SC `safe_probe_writable` on single-threaded stateless stat/readlink syscalls.

#### Implemented Design & A/B Results

1. **Lazy GPR transfer (`REGS_VALID_NONE`) + Cache line 0 `regs_valid`**: Moved `NativeSlot.regs_valid` to offset `48` (Cache line 0, locked by `_Static_assert` and Rust assertions). Normal Fast-SVC RPCs now call `save_core_to_slot` (`sp`/`pc`/`pstate` + `REGS_VALID_NONE = 0`, skipping 248 B `slot->x` and 512 B `slot->v` copies), while `clone`/`clone3`/`rt_sigreturn`/`kill`/`tkill`/`tgkill`/`rt_*sigqueueinfo`, `RPC_KICK`, and `HDR_FLAG_NO_LOCAL_SYSCALLS` still capture eagerly. Extended `NativeThread` with `LazyRegs::{None, FpOnly, GprsAndFp}`, generalized `ACT_FETCH_FP` / `SlotRef::load_missing_regs_into_cpu` to materialize `x[6..8]`, `x[9..31]`, and FP/TPIDR without clobbering kernel-updated `x[0]`/`x[8]`/`sp`/`pc`/`pstate`, wired `native::sync_lazy_gprs(cx, cpu)` in `signal::deliver` before `setup_frame`, and added fallback `ACT_FETCH_FP` in `reply_cpu_state` for non-`setup_frame` redirects (e.g. unhandled `ERESTARTSYS`/`ERESTART_RESTARTBLOCK`).
2. **Deferred `cntvct_el0` without `isb`**: Removed `isb` from `read_cntvct()` (`guest.c`) and `host_cntvct()` (`native.rs`), cached `(40 us, 5 us, 200 us)` tick budgets in `host_spin_ticks_cached()`, and added a 32-`yield` initial spin burst before reading `cntvct_el0` on both sides.
3. **Inner fast-path loop & reusable scratch buffers in `run_loop`**: Hoisted `(proc, slot_idx, host_tid_known)` and reusable `inline_path_buf` / `fast_out_buf` across consecutive fast-path RPCs, skipped per-spin `refresh_slot_host_tid` once `host_tid > 0` (`poll_slot_fast`), and dropped redundant `sync_memfd_exec_blocked` reads from the hot loop.
4. **Lock-free stateless `inline_out` staging**: Added `push_inline_out_cap_stateless` in `guest.c` (no `safe_probe_writable` LL/SC or `g_mem_lock`) for `fstat`, `newfstatat`, `statx`, `readlinkat`, `getcwd`, `statfs`, and `fstatfs`.
5. **Same-machine A/B (`scripts/bench-proot --tier2 --tier3`)**:
   - `sys-stat`: `18.0 ms (1.08×)` → **`15.7 ms (0.90×)`** (`t3-all` **`15.6 ms / 0.90×`**, **`-12.8%`**, now 10% faster than native Linux `17.3 ms`).
   - `git-status`: `5.9 ms (2.33×)` → **`5.3 ms (2.19×)`** (**`-10.2%`**).
   - `git-grep`: `50.5 ms (2.09×)` → **`42.7 ms (1.75×)`** (`t3-all` **`41.4 ms / 1.70×`**, **`-15.4%`**, beating Tier 2 `45.6 ms / 1.86×` and PRoot `51.6 ms / 2.11×`).
   - `sys-open-close`: `46.2 ms (2.97×)` → **`45.7 ms (2.93×)`** (`t3-all` **`45.3 ms / 2.90×`**); `sys-pipe-rw` (`t3-all`): `25.9 ms` → **`24.1 ms (1.40×)`**; `syscalls_spawn` `t3-all` geomean: `1.28–1.30×` → **`1.25×`**.

---

### T8. Optimize Native `fork()` Path and `SHM_POOL` Reuse *(Completed — 2027-01-01)*

#### Current Cost *(Pre-T8 Baseline)*

`sys-fork-cow` (100× 16 MiB CoW `fork`) stood at `29.4 ms (3.80×)` (`t3-all` `27.4 ms / 3.54×`): `complete_fork_child_handshake` waited for `RPC_FORK_DONE`, re-acquired the global BKL for `proc.set_ids()` + `fast.refresh()`, and sent `ACT_RESUME(0)`; `ShmMapping::reset_for_reuse` zeroed all `9,728 B` per slot; and `fork_child_reinit` scanned 128 `g_altstacks` slots and zeroed `2 KiB` `g_tid_hint` even when single-threaded.

#### Implemented Design & Floor Analysis

1. **Zero-handshake plain `fork()` (`FORK_OPT_FAST_RESUME`)**: Added `ForkChildInit`, `NativeProc::mark_ids_prepopulated`, and `NativeThread::new_fork_child_fast` (`native.rs`) plus `FORK_OPT_FAST_RESUME` (`protocol.h`). `do_clone` (`syscall/proc.rs`) computes `ForkChildInit` and enables `fast_resume` for plain `fork()` (`stack == 0`, no `CLONE_{SETTLS,CHILD_SETTID,PARENT_SETTID,PIDFD,PARENT,PTRACE,NEW_MASK}`, `!frozen`, `!traced`, `set_tid.is_empty()`, `pid_ns.parent.is_none()`), setting `task.sync.set_native_ids(host_pid, host_pid)` immediately. `execute_fork` pre-populates `child_shm.hdr.{hdr_flags, ids, id_valid}` before `ACT_FORK_PROC` and uses a `200 us` synchronous fork spin budget (`host_spin_ticks_cached().2` / `g_spin_fork_ticks`). In `guest.c`, `ACT_FORK_PROC` saves/clears parent `pending_kick` across `SYS_clone` and, when `fast_resume != 0`, sets `regs->x[0] = 0` and `slot->state = SLOT_IDLE` immediately without `RPC_FORK_DONE ↔ ACT_RESUME` or a child BKL lock.
2. **87% smaller `reset_for_reuse` + O(1) `lseek(SEEK_DATA)` tail check**: Trimmed `ShmMapping::reset_for_reuse` from `9,728 B` to `1,280 B` (`0..offset_of!(NativeSlot, inline_path)`) per used slot plus 64 B `NativeShmHeader`, and upgraded `ShmMapping::has_clean_tail` to `lseek(fd, tail_start, SEEK_DATA) == ENXIO` (with `fstat` fallback) so sparse slots still detect dirty tail pages in O(1).
3. **Single-threaded fast path in `fork_child_reinit`**: Nulls `g_shm` before unmapping old SHM, uses a single `SYS_gettid`, reads `tctx->guest_tid` from pre-populated `g_shm->hdr.ids[0]`, and skips the 128-slot `g_altstacks` walk and 2 KiB `g_tid_hint` memset when `was_mt == 0`.
4. **Measured `sys-fork-cow` floor**: Post-Phase-4 `sys-fork-cow` measures `28.4–32.2 ms` (`t3-all` `28.8 ms / 3.86×`). Scaling across dirty working sets (`mb=0/1/16`: `309/294/307 µs/fork` vs. Tier 1 `138/142/165 µs` and native `52.5/59.0/70.6 µs`) confirms the remaining `~290 µs/fork` is fixed per-fork overhead rather than CoW page faults: Tier 1 kernel `do_clone`+`task::pool`+`exit`+`wait4` (~138 µs) + real OS `SYS_clone`+`exit_mm` (~55–70 µs) + cross-process futex wakeups + helper SHM `munmap`/`mmap` (~20 µs), while `/proc/stat`, `/proc/status`, `socketpair`, `pidfd_open`, and `shm_create` combined account for only ~12.9 µs.
5. **Phase 4 Verification (T6-a + T7 + T8)**: `cargo fmt --all --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,145/1,145 incl. 47/47 `native::` with new `vdso_fast_svc_patching_encodes_sigret_stub_branches_and_preserves_sigreturn` and extended `lazy_fp_slot_roundtrip_and_deliver_sig_frame_encoding`), all 17/17 `tier3_*` CLI tests (incl. new `tier3_fast_svc_guest_vdso_clocks_and_mremap` and `tier3_lazy_gprs_signal_restart_and_fast_fork`), GCC 14 + Clang 19 + Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + zero FP/SIMD outside `save_live_fp_state`), `difftest -t 3` (21/21 runnable non-VA-limit cases), and `ltp -t 3` (75 PASS, 10 CONF, 0 regressions).

---

### T9. Pre-Install `seccomp-bpf` in `--zygote` and Pipeline `BootBatch` *(Completed — 2027-01-02)*

#### Current Cost *(Pre-T9 Baseline)*

After Phase 1–4, `sys-spawn` (`t3-all`) stood at `109.6 ms (4.11×)`, `sh-spawn-100` (`t3-all`) at `80.7 ms (4.74×)`, `sh-pipe-50` (`t3-all`) at `81.7 ms (4.57×)`, and `git-status` at `5.8 ms (2.43×)`. Remaining fixed per-spawn work in `guest_bootstrap_and_run` and `spawn_and_load`:

1. `install_seccomp_ip_filter()` (`core/kernel/native_guest/guest.c`) executed `prctl(PR_SET_NO_NEW_PRIVS)` + `SYS_seccomp(SECCOMP_SET_MODE_FILTER, TSYNC, 6 insns)` in every forked child even though the filter only checks `AUDIT_ARCH_AARCH64 && (ip >> 32) >= 0x40` and `--zygote` + `guest_bootstrap_and_run` run strictly at `>= 256 GiB`.
2. `spawn_and_load` (`core/kernel/src/native.rs`) sent `ZygoteReq`, blocked for `ZygoteResp`, and only then built `stack_img`, staged `slots[0]` inline stack, and sent `BootBatch` + waited for `go_st` (two serial cross-process round-trips).
3. `enqueue_plan_segments` issued 3–4 `fstat` calls on the same `host_file` FD across `PT_LOAD` segments (`SvcScanCache`, `ExecMemfdCache`, and direct `PROT_READ` size checks), and Zygote children still executed `close_fds_from(5)` even though single-threaded `--zygote` already closed fds `>= 5` at startup.

#### Implemented Design & A/B Results

1. **Pre-installed `seccomp-bpf` in `zygote_loop` (`guest.c`)**: `zygote_loop` calls `install_seccomp_ip_filter()` once right after `install_signal_handlers()` and before setting `g_zygote_prewarmed = 1u`. Every forked helper child inherits the immutable refcounted kernel BPF filter via `SYS_clone` with zero per-exec `PR_SET_NO_NEW_PRIVS` / `SYS_seccomp` validation (while direct-spawn fallback with `!g_zygote_prewarmed` retains `install_signal_handlers()` + `install_seccomp_ip_filter()` in `guest_bootstrap_and_run`). Both `guest_bootstrap_and_run` (`send_ctrl(&go_st)`) and `boot_map_stack` (`send_ctrl(&ok)`) now check send return values so an orphaned pipelined child whose host closed `host_ctrl` exits immediately before `enter_guest_initial`.
2. **Pipelined `BootBatch` before `ZygoteReq` (`native.rs`)**: Added `ZYGOTE_PREMAP_CACHE`, `ensure_zygote_premap_hello`, `ZygoteClient::start_prewarmed`, `HelperChannels`, `BootSpec`, `ShmMapping::write_initial_ids`, `BootBatchBuilder::try_flush_nonblocking` (`MSG_DONTWAIT`), `recv_boot_ack`, and `finish_large_stack_boot`. When `--zygote` is prewarmed, `spawn_and_load` reads `ZYGOTE_PREMAP_CACHE` without serializing on `ZYGOTE_SPAWNER`, builds `stack_img`, pre-populates `shm.hdr.{ids,id_valid}`, stages inline `<= 8 KiB` stacks into `slots[0]`, and enqueues the single-datagram `BootBatch` onto `channels.host_ctrl` **before** sending `ZygoteReq` so the forked child boots in parallel with `ZygoteResp`. Any `E2BIG` (> 68 msgs / 64 FDs), `EAGAIN`, or Zygote retry/fallback discards the pre-enqueued `HelperChannels` cleanly and falls back to normal post-spawn bootstrap.
3. **Per-file `fstat` deduplication & Zygote child fd hygiene**: Added a 4-entry stack `FdIdentityCache` and `*_with_id` / `key_for_*_identity_with_page_size` helpers in `native.rs` so each distinct `host_file` FD in `enqueue_plan_segments` is `fstat`'d once instead of 3–4× (preserving fresh post-read `fstat` validation on cache misses). Parameterized `install_helper_fds(..., close_extra_fds, fail_code)` in `guest.c` so single-threaded `--zygote` children pass `0` (skipping redundant `close_fds_from(5)`) while `fork_child_reinit` keeps `1`.
4. **Same-machine A/B (`scripts/bench-proot --tier2 --tier3`, ARM64 Linux VM, post-T9 vs. pre-T9 baseline)**:
   - `sys-spawn` (`appine-t3-all`, 200× `posix_spawn` `/bin/true`): `109.6 ms (4.11×)` → **`94.0 ms (3.65×)`** (**`-14.2%`**, saving `~78 µs`/exec; **`4.28×`** total speedup from `402.2 ms` pre-Phase-1, beating PRoot `116.7 ms` by 24%).
   - `sh-spawn-100` (`appine-t3-all`): `80.7 ms (4.74×)` → **`69.7 ms (4.20×)`** (**`-13.6%`**).
   - `sh-pipe-50` (`appine-t3-all`): `81.7 ms (4.57×)` → **`73.6 ms (4.03×)`** (**`-9.9%`**).
   - `git-status` (`appine-t3`): `5.8 ms (2.43×)` → **`5.1 ms (2.14×)`** (**`-12.1%`**; `t3-all`: `5.8 ms (2.44×)` → **`5.5 ms (2.30×)`**).
   - `go-build` (`appine-t3`): **`4.97 s (1.46×)`**; `node-startup`: **`36.2 ms (1.26×)`**; `sqlite-file`: **`26.8 ms (1.34×)`**; `syscalls_spawn` geomean: `0.91×` → **`0.90×`** (`t3-all` `1.23×` → **`1.21×`**); `filesystem` geomean: `2.24×` → **`2.19×`**; `developer` geomean: **`1.19×`**.
5. **Verification (T9)**: `cargo fmt --all --check`, GCC + Clang `scripts/build-native-guest`, Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf`), `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,146/1,146 incl. 48/48 `native::` with new `boot_batch_pipelined_nonblocking_e2big_fd_identity_cache_and_fallback`), all 18/18 `tier3_*` CLI tests (incl. new `tier3_t9_zygote_seccomp_pipelined_boot_and_fd_hygiene` inspecting live `/proc/<pid>/{status,fd}` to confirm `Seccomp: 2`, `NoNewPrivs: 1`, `Seccomp_filters` `zf == af + 1` and `hf == zf`, zero host fds `>= 5`, RWX unpatched `svc #0` seccomp trap, 4-way parallel pipelined `execve`, 24 KiB large-stack pipelined `execve`, `APPINE_NATIVE_FAST_SVC=0` override, and `APPINE_NATIVE_ZYGOTE=0` direct fallback), `difftest -t 3` (22/22 runnable cases), and `ltp -t 3` (35 PASS, 1 CONF, 2 pre-existing FAIL `clone08`/`execveat03`, 0 regressions).

---

### T10. Multi-Threaded Inline Output, Remaining `Fast` Syscalls, and `openat`/`close` Overhead *(Completed — 2027-01-02)*

#### Current Cost *(Pre-T10 Baseline)*

- **Multi-threaded `process_vm_writev` contention & `> 4 KiB` cap bailout (`git-grep`, `find-usr`, `go-build`, `node`, `java`)**: In `guest.c` (`stage_inline_io_for_syscall`), `g_ever_multithreaded != 0` disabled `inline_out` for `pread64`, `getdents64`, and `read`, calls with `count > 4096` (such as glibc/Go 8–32 KiB `read`/`getdents64` buffers on small files/dirs) bailed out instead of clamping to `4096 B`, and `Cx::unlocked` unconditionally cleared `out_cap_cnt = 0` in multi-threaded mode across regular-file `unlocked_io`.
- **Unwired BKL-free syscalls**: `Fast::dispatch` (`core/kernel/src/syscall/fast.rs`) already implemented BKL-free `tty_write` (64), `tty_writev` (66), `ppoll` (73), `getpeername` (205), and `recvfrom` (207), none of which were wired into Tier 3's `is_fast_inline_syscall`.
- **Cross-tier `sys-open-close` overhead**: `core/kernel/src/syscall/fs.rs` (`close`, `dup3`) and `syscall/aio.rs` heap-allocated `vec![file]` for `unix::released`, and `Fast::new`/`Fast::refresh` (`core/kernel/src/syscall/fast.rs`) scanned and reallocated `fds.fast_ro_regs()` on every read-only `openat` and `close` across all tiers even though `ro_regs` is used only by Tier 3 `native_fstat`.

#### Implemented Design & A/B Results

1. **Multi-threaded `inline_out` cap flags, `g_shared_va_ever` lock-free probing, and `Cx::unlocked` preservation**:
   - Repurposed `NativeInlineSlice._pad` (same 16 B ABI) into `flags` with `INLINE_OUT_CAP_{PROBED,STATELESS,MT_NONSTREAM}` (`protocol.h`, `guest.c`, `native.rs`).
   - Added atomic `g_shared_va_ever` in `guest.c` (set with `SeqCst` inside `map_guest_region_locked` before any host `SYS_mmap(..., MAP_SHARED, ...)` and reset on `fork_child_reinit` when `g_shared_va_cnt == 0`) so MT `push_inline_out_cap` probes lock-free while no `MAP_SHARED` mapping exists and acquires `g_mem_lock` only after `MAP_SHARED` is used.
   - Clamped `read`, `pread64`, and `getdents64` output caps to `min(count, 4096)` in both ST and MT modes: single-page `pread64` and `ppoll` `pollfd`s use lock-free `INLINE_OUT_CAP_STATELESS`; MT `read` and cross-page `pread64` use `INLINE_OUT_CAP_MT_NONSTREAM` (rejected by `SlotRef::has_inline_out_cap` / pipe / socket / stream reads so concurrent `mprotect` can never lose stream bytes, and enabled only inside `fs::read_file_inner` for regular/proc/zero/random files via `MtNonstreamInlineGuard` from `Cx::allow_mt_nonstream_inline_out`, skipping redundant `read_regular_zero_copy` on `mm.is_native()`). `Cx::unlocked` now calls `NativeInlineIo::invalidate_unlocked_mt_caps`, preserving `STATELESS` caps and active `MT_NONSTREAM` caps across regular-file `unlocked_io`. Also staged `SYS_writev` (`<= 3` iovecs) and `SYS_ppoll` `timeout` (`16 B`) in `guest.c`.
2. **Wired remaining `Fast` syscalls into Tier 3's BKL-free RPC path**:
   - Extended `is_fast_inline_syscall` (`native.rs`) with `writev` (66), `ppoll` (73), `getpeername` (205), and `recvfrom` (207) alongside `write` (64) PTY slave support, adding `Fast::{can_native_tty_write,can_native_tty_writev,native_tty_write,can_native_ppoll,native_ppoll,native_getpeername,native_recvfrom}` and shared `poll_ready_entries` (`fast.rs`) plus out-of-line `try_fast_native_{tty_write,tty_writev,ppoll,net}_rpc` (`native.rs`, requiring `INLINE_OUT_CAP_PROBED` before `ppoll` `Finite` timeout writeback so read-only `timeout` preserves Linux/Appine's ignore-EFAULT semantics).
3. **Eliminated per-`close` `Vec` allocation and O(N) `ro_regs` rescans**:
   - Added zero-allocation `unix::released_one(k, file)` (`core/kernel/src/unix.rs`) and switched `fs::close`, `fs::dup3`, and `aio::io_cancel` to use it.
   - Added `FdTable::{ro_reg_last_delta, fill_fast_ro_regs}` (`core/kernel/src/fd.rs`) and `Fast::ro_regs_synced` (`core/kernel/src/syscall/fast.rs`): non-native tiers skip `ro_regs` entirely, and Tier 3 `Fast::refresh` applies single-fd `openat`/`close`/`dup3` changes in O(1) without heap allocations or table scans (falling back to in-place `fill_fast_ro_regs` on multi-step or bulk changes).
4. **Same-machine A/B (`scripts/bench-proot --tier2 --tier3`, ARM64 Linux VM, post-T10 vs. pre-T10 `d70311c8` baseline)**:
   - `git-grep`: `appine-t3` ratio `1.71×` → **`1.64×`** (`-4.1%`); `appine-t3-all` `1.69×` → **`1.59×`** (`-5.9%`).
   - `find-usr`: `appine-t3` ratio `1.25×` → **`1.19×`** (`-4.8%`); `appine-t3-all` `1.17×` → **`1.07×`** (`-8.5%`).
   - `java-startup`: `appine-t3` `30.4 ms (1.30×)` → **`29.0 ms (1.17×)`** (`t3-all` `1.32×` → **`1.17×`**, faster than PRoot `1.19×`); `sqlite-file`: `1.28×` → **`1.19×`** (`t3-all` `1.31×` → **`1.25×`**); `developer` geomean: `1.18×` → **`1.14×`** (`t3-all` `1.18×` → **`1.15×`**).
   - `sys-open-close` (cross-tier): Tier 1 `2.52×` → **`2.41×`** (`-4.4%`), Tier 2 `2.68×` → **`2.52×`** (`-6.0%`), `appine-t3-all` `3.04×` → **`2.89×`** (`-4.9%`).
   - `sys-spawn` (`t3-all`): `95.6 ms (3.92×)` → **`88.6 ms (3.35×)`**; `git-status`: `2.10×` → **`2.07×`** (`t3-all` `2.21×` → **`2.18×`**).
5. **Verification (T10)**: GCC + Clang `scripts/build-native-guest`, Android NDK `:app:buildNativeGuestDebug` (`verifyNativeGuestElf` + `objdump` zero FP/SIMD outside `save_live_fp_state`), `cargo fmt --all --check`, `cargo clippy -p appine-kernel -p appine-run --all-targets -- -D warnings`, `cargo test -p appine-kernel --lib` (1,147/1,147 incl. 49/49 `native::` with new `t10_inline_out_cap_flags_fast_tty_ppoll_net_and_ro_regs_delta` and extended `ro_reg_last_delta` multi-bump checks in `fast::`), all 19/19 `tier3_*` CLI tests (incl. new `tier3_t10_mt_inline_out_fast_syscalls_and_ro_regs_delta`), `difftest -t 3` (29/29 runnable cases), and `ltp -t 3` (96 PASS, 3 CONF, 0 regressions).

---

## 6. Track IV: Post-Phase-5 Optimization Directions (T11–T14)

After Phase 1–5 (`1553630a`), compute-bound builds (`gcc` `0.98–1.05×`), `[vdso]` clocks (`20–21 ns`), and `sys-stat` (`0.86×`) are at or ahead of native parity. Remaining measurable Tier 3 headroom concentrates in four concrete areas: **multi-threaded regular-file I/O BKL serialization** (`git-grep` `1.64×` vs. Tier 1 `1.31×`, `go-build` `1.42×`), **cross-tier BKL host `openat`/`close` cost** (`sys-open-close` `46.4–47.7 ms`, 83% inside `core/kernel`), **`> 4 KiB` inline buffer spills** onto `process_vm_{readv,writev}`, and **remaining synchronous `SYS_clone` latency** in `--zygote` spawns (`sys-spawn` `=1` `88.6 ms`, `git-status` `5.4 ms`).

### T11. Off-BKL Regular-File I/O and BKL-Free Read-Only `pread64`/`read`

#### Current Cost

1. **Unnecessary `write_regular_zero_copy` probe on native writes**: While T10 added `!cx.mm().is_native()` before `read_regular_zero_copy` in `read_file_inner` (`core/kernel/src/syscall/fs.rs`), `write_file_inner` still enters `write_regular_zero_copy` on native `Mm`, invokes `pin_user_io` → `cx.mm().pin_io` (which always returns `len == 0, !faulted` for Tier 3), and falls back to the `IoScratch` loop on every non-append regular-file write (`go-build` `.o`/`.a` outputs, `sqlite-file`, `tar-cp-rm`).
2. **BKL-held `process_vm_{readv,writev}` on `> 4 KiB` regular-file I/O**: Whenever a native `read`/`pread64` or `write`/`pwrite64` exceeds `NATIVE_INLINE_{IN,OUT}_MAX` (`4096 B`) or misses inline staging:
   - `read_file_inner` releases the BKL in `unlocked_io` for host `pread`, **re-acquires the global BKL**, and then executes `cx.write_user_partial` → `native::vm_write` (`libc::process_vm_writev`) **while holding the global BKL**.
   - `write_file_inner` executes `cx.read_user` → `native::vm_read` (`libc::process_vm_readv`) **while holding the global BKL** before releasing the BKL for host `pwrite`.
   Under multi-threaded workloads (`git-grep` with 8 worker threads, parallel `go-build` compilers), cross-process memory copies serialize every concurrent worker on the global BKL.
3. **BKL serialization on read-only regular-file `read`/`pread64`**: Even when `<= 4 KiB` fits in `inline_out`, every `read` and `pread64` on a read-only regular file acquires the global BKL twice (on entry and on return from `unlocked_io`), whereas `fstat(80)` on the exact same `Fast.ro_regs` descriptors already runs BKL-free.

#### Proposed Changes

1. **T11-a: Skip `write_regular_zero_copy` on native `Mm` and move `vm_read`/`vm_write` off-BKL**
   - Guard `RegularWriteMode::ZeroCopy` in `write_file_inner` with `!cx.mm().is_native()`, matching `read_file_inner`.
   - For native regular-file transfers exceeding `inline_out` / `inline_in` (`len > NATIVE_INLINE_OUT_MAX` or inline miss, non-sparse store regular files without active `seals`/`O_APPEND`/tmpfs quota), fuse `pread` + `native::vm_write` (and `native::vm_read` + `pwrite`) inside a single `cx.unlocked(...)` call while holding `PosGuard` (`pos_busy`) and the open `File` alive:
     - Capture `host_pid = cx.mm().native_pid()` and the raw host fd under the BKL; perform chunked `pread` into `IoScratch` followed immediately by `native::vm_write` (or `native::vm_read_partial` followed by `pwrite`) while unlocked, then re-acquire the BKL once to advance `file.pos`, update `atime` / `object_modified`, and emit `inotify::IN_ACCESS` / `IN_MODIFY`.
     - Preserve exact Linux partial-copy and `EFAULT` semantics: on partial `vm_write` fault, fall back to page-by-page `vm_write` off-BKL and advance `file.pos` only by bytes actually written to guest memory (returning `EFAULT` if zero bytes copied).
2. **T11-b: BKL-free read-only regular-file `pread64` (67) and `read` (63) via `Fast.ro_regs`**
   - Extend `FastRoReg` (`core/kernel/src/fd.rs`) for non-`O_PATH`, non-ephemeral/non-sparse, read-only `ROOT_MOUNT` regular files to carry a lightweight weak/shared handle (`SyncWeak` or `Arc`) to the host `File` (and an atomic/tiny-locked position state for `read`, while `pread64` needs no position state at all).
   - Add cheap atomic gates checked off-BKL before entering the fast path:
     - No active inotify watchers on regular files (an atomic active-watch counter maintained by `core/kernel/src/syscall/inotify.rs`).
     - `fd_epoch` / `ro_reg_epoch` unchanged, `native_fast_allowed(task)`, and no pending `atime` update required (`O_NOATIME`, `MS_NOATIME`/`MS_RDONLY`, or `Store::relatime_is_fresh` already cached for `ino`).
     - For `read(63)`, fall back to BKL whenever `pos_busy` is contended or `lseek`/concurrent positioned I/O is active on a shared open file description.
   - Wire `SYS_pread64` (67) and regular-file fallback inside `SYS_read` (63) in `is_fast_inline_syscall` (`core/kernel/src/native.rs`):
     - When `len <= NATIVE_INLINE_OUT_MAX` and the slot carries a valid `INLINE_OUT_CAP_{STATELESS,PROBED,MT_NONSTREAM}` capability, `pread` directly into a stack scratch buffer and reply via `slot.write_inline_resume` with **zero BKL acquisitions and zero `process_vm_writev` calls**.
     - When `len > NATIVE_INLINE_OUT_MAX`, run `pread` + `native::vm_write` completely off-BKL in parallel across all host cores.
   - **Expected effect**: Cuts `git-grep` sharply (targeting parity with or beating Tier 1 `33.8 ms / 1.31×`) and trims BKL contention across `go-build`, `node-startup`, `java-startup`, and `sqlite-file`.

---

### T12. Clean Read-Only Object `Arc<File>` LRU Cache and `openat`/`close` Overhead Reduction

#### Current Cost

- `sys-open-close` (20k `openat("/etc/alpine-release", O_RDONLY)` + `close`) takes `46.4–47.7 ms (2.89–2.98×)` on Tier 3 versus `38.6 ms (2.41×)` on Tier 1 and `16.0 ms` native. Only ~`390 ns` per open+close pair (`~8 ms`) is Tier 3's two cross-process RPCs; **~83% (`1,930 ns/pair`) is cross-tier `core/kernel` overhead**.
- In `core/kernel/src/syscall/fs.rs`, `FileKind::Regular` **never relies on the host fd's kernel seek offset** (`appine_hal::read`/`write` are used only for `IoPath::Host`; all regular-file reads and writes use `pread`/`pwrite` with Appine's `OpenFile.pos`). Yet:
  1. `open_store_with` (`fs.rs`) calls `store.open_object(ino, false)` → `appine_hal::open_at(objects_dir, "<obj>", O_RDONLY)` **while holding the global BKL**.
  2. `close` (`fs.rs`) drops `OpenFile` → `std::fs::File` → host `close(fd)` **while holding the global BKL**.
  3. `open_path_with` eagerly allocates `display_path` (`Rc<[u8]>`) on every `openat`, even though short-lived descriptors (`sys-open-close`, `git-grep`, `ld-musl` probes) rarely query `/proc/self/fd/<n>`.
  4. Frequent read-only `fcntl(F_GETFD)` / `fcntl(F_GETFL)` calls from `ld-musl`, Go, Node, OpenJDK, and SQLite always acquire the global BKL.

#### Proposed Changes

1. **Bounded clean read-only `Arc<File>` LRU cache in `Store` (`core/kernel/src/vfs/store.rs`, `fd.rs`)**
   - Change `FileKind::Regular { file }` from owned `std::fs::File` to `Arc<std::fs::File>` (or an enum `Owned(File) | SharedRo(Arc<File>)` so writable/CoW/reopened handles remain uniquely owned).
   - Add a bounded host-FD LRU cache (`clamp(fd_limit() / 16, 16, 128)` entries) keyed by `(ino, object)` for strictly read-only, non-`O_TRUNC`, non-`O_CREAT`, non-ephemeral store opens satisfying `can_reuse_readonly_mapping_fd(ino)` (sole store user, clean non-dirty object, `nlink > 0`, `held.is_none()`, not in `writable_maps`).
   - Evict affected entries immediately on `make_private`, `object_modified`, `object_changed`, `unlink`/rename-over, `Store::drop`, `Machine::trim_memory`, and `oom::reclaim_dbt_memory`. Because `OpenFile` holds an `Arc<File>`, an already-open read-only handle remains valid across eviction, and `prepare_write` / `reback_private_file_memfds` continue to isolate writable opens cleanly.
   - **Bonus**: Repeating `openat` + `close` on clean files becomes `Arc::clone` + `Arc::drop` with **zero host `open_at` / `close` syscalls** across Tier 1, Tier 2, and Tier 3, and naturally feeds T11-b's `FastRoReg` shared read-only `Arc<File>`.
2. **Off-BKL drop of cold host `File` handles on `close`**
   - When `close` / `dup3` drops the final reference to a non-cached `std::fs::File` (or an evicted `Arc<File>`), return or stash the host `File` to drop **after** releasing the BKL (similar to `kernel/hostmem`'s BKL-deferred unmap), keeping host `close(fd)` latency out of the global BKL critical section.
3. **Reduce `openat` `display_path` allocation overhead & wire BKL-free `fcntl(F_GETFD/F_GETFL)`**
   - Audit `display_path` in `open_path_with` (`core/kernel/src/syscall/fs.rs`): for clean canonical `ROOT_MOUNT` paths with `no_links`, cache/intern recently opened immutable path slices (or store `(dir_ino, leaf)` lazily when safe) so tight `openat`/`close` loops avoid repeated heap allocations.
   - Wire `fcntl(F_GETFD)` / `fcntl(F_GETFL)` into `Fast` (`core/kernel/src/syscall/fast.rs`) and `is_fast_inline_syscall` (`core/kernel/src/native.rs`) behind `fd_epoch` validation.
   - **Expected effect**: Cuts `sys-open-close` across all three tiers (Tier 1, Tier 2, Tier 3) and reduces BKL hold time on `git-grep`, `git-status`, `go-build`, `node-startup`, and `java-startup`.

---

### T13. Expand `NativeSlot` Inline I/O & Boot Stack Windows and Trim Hot-Path Slot Overhead

#### Current Cost

- `NATIVE_INLINE_IN_MAX` and `NATIVE_INLINE_OUT_MAX` are currently `4096 B` (`core/kernel/native_guest/protocol.h`), and `BOOT_INLINE_STACK_MAX` is `8192 B` (`inline_in + inline_out`).
- Real workloads routinely issue `8–32 KiB` I/O calls: `git-grep` reads multi-kilobyte source files, Go's `bufio`/`os.ReadFile` and OpenJDK/V8 read `8–32 KiB` chunks, glibc `getdents64` passes a `32 KiB` buffer, and `sqlite-file` reads/writes `4–16 KiB` pages. Every transfer `> 4096 B` spills out of `inline_in`/`inline_out` and pays a host `process_vm_{readv,writev}` syscall.
- In `guest.c`:
  - `handle_rpc_loop_regs` unconditionally loads `slot->aux0..aux3` (touching Cache Lines 1–2) even on simple `ACT_RESUME` replies that only read `action` and `ret` from Cache Line 0.
  - `rpc_exchange` inserts an explicit `__atomic_thread_fence(__ATOMIC_SEQ_CST)` (`dmb ish`) between `__atomic_store_n(&slot->state, ..., __ATOMIC_SEQ_CST)` (`stlr`) and `__atomic_load_n(&slot->host_wait, __ATOMIC_SEQ_CST)` (`ldar`), which may emit a redundant full barrier on ARMv8/v8.3+.

#### Proposed Changes

1. **Expand `NATIVE_INLINE_OUT_MAX` (to `16 KiB` or `32 KiB`) and optionally `NATIVE_INLINE_IN_MAX` (`16 KiB`)**
   - Because T8 narrowed `ShmMapping::reset_for_reuse` to zero only `0..1280 B` per used slot (skipping payload buffers completely) and Linux `memfd` backs unused slots sparsely on demand, raising `NATIVE_INLINE_OUT_MAX` to `16 KiB` (or `32 KiB`) adds **zero** `reset_for_reuse` overhead and faults only `+12–28 KiB` RSS on single-threaded processes (reused across spawns via `SHM_POOL`).
   - `BOOT_INLINE_STACK_MAX` automatically grows to `32–48 KiB`, keeping large-environment `execve` calls (`node`, CI shells, Android envp) on the single-datagram inline boot path without `vm_write`.
   - Keep `NativeInlineIo` lazily heap-allocated on first BKL fallback (as today) and verify total SHM size / Android `SHM_POOL` memory budget on multi-threaded workloads (`128` slots × `32 KiB` = `4 MiB` virtual, sparse; 8 active threads ≈ `256 KiB` RSS). Bump `NATIVE_SHM_VERSION` and keep all `_Static_assert` / Rust `offset_of!` layout checks in lockstep.
2. **Hot-path slot micro-trim in `guest.c`**
   - Defer loading `aux_u32` and `aux0..aux3` in `handle_rpc_loop_regs` until the `action` branch (`ACT_DELIVER_SIG`, `ACT_MAP_FD`, `RPC_FORK_DONE`, etc.) actually needs them, so common `ACT_RESUME` fast returns stay on Cache Line 0 (+ `inline_flags` only when needed).
   - Inspect compiler-generated assembly (`objdump -d`) for `rpc_exchange` and host `wake_guest_slot` / `wait_slot_req` across GCC 14, Clang 19, and Android NDK Clang to verify whether removing the redundant `__atomic_thread_fence(__ATOMIC_SEQ_CST)` between `stlr` and `ldar` preserves ARMv8 Dekker ordering (`STLR` → `LDAR` is ordered on AArch64; verify no `LDAPR` weakening is emitted).

---

### T14. Background 1-Slot Warm-Spare Pre-Fork in `--zygote` *(Optional)*

#### Current Cost

- After T1–T3 and T9, `sys-spawn` (`=1`, 200× `posix_spawn` `/bin/true`) dropped `4.54×` from `402.2 ms` to **`88.6 ms (3.35×)`** (`~443 µs`/exec, beating PRoot by ~25%), and `git-status` dropped to **`5.4 ms (2.07×)`** (only `1.1 ms` behind Tier 1 across two `git` spawns).
- T9 eliminated serial `BootBatch` waiting, but every native `execve` still pays synchronous `ZygoteReq` → `--zygote` `SYS_clone(SIGCHLD | CLONE_PIDFD)` (~60–100 µs) → `ZygoteResp` on the critical path.

#### Proposed Changes

1. **1-slot asynchronous spare child in `zygote_loop` (gated to non-constrained hosts)**
   - Gate strictly on `!android_phantom_restricted()` (and explicit `cap == 0 || cap > 32`) so stock Android's 32-process phantom ceiling is never tightened by an idle spare process.
   - After serving a spawn (or right after `ZYGOTE_CMD_PREMAP_VDSO`), `--zygote` forks **one** warm spare child in the background (waiting on an internal `SOCK_SEQPACKET` handoff channel) and stores its `(spare_pid, spare_pidfd, spare_sock)`.
   - On the next `ZygoteReq`, `--zygote` hands `(shm_fd, ctrl_fd)` directly to the already-forked spare, immediately replies `ZygoteResp(spare_pid, spare_pidfd)` without waiting for `SYS_clone`, and asynchronously forks the replacement spare after replying.
   - Tear down any idle spare cleanly on `--zygote` exit, `Machine::trim_memory`, and `oom::reclaim_dbt_memory` (and fall back cleanly to synchronous `SYS_clone` if the spare died or burst spawns outpace refill).
2. **Priority note**: Lower priority than T11–T13 because T11 + T12 already reduce `git-status` and `go-build` dynamic-link/open/read costs; pursue T14 only if post-T11–T13 `sys-spawn` (`=1`) or `git-status` still warrant the extra `--zygote` state-machine complexity.

---

## 7. Deliberate Constraints and Diminishing Returns

- **Multi-threaded `SYS_gettid` in `.Lfind_tctx_mt` (`core/kernel/native_guest/guest_asm.S`)**:
  Once `g_ever_multithreaded != 0`, every Fast-SVC call executes a real host `SYS_gettid` (`svc #0`) to look up `ThreadCtx` in `g_tid_hint`. This is an intentional security boundary (`.agents/decisions/kernel/native.md`, D1): because guest code shares the helper's address space and can freely overwrite `sp` and `tpidr_el0`, using an unforgeable kernel TID prevents one thread from spoofing another thread's `ThreadCtx` or racing on its `NativeSlot`. Do not replace this with a `tpidr_el0` lookup unless per-slot atomic ownership guards and full threat-model review prove equivalence.
- **Pure CPU compute, `[vdso]` clocks, `sys-stat`, and multi-process GUI PSS**:
  Integer/compute workloads (`0.97–1.08×`), ST/MT `[vdso]` clocks (`20–21 ns`, `0.16×`), `sys-stat` (`0.86×`), and Chromium/VS Code memory footprint (`-34%` to `-51%` PSS) are already at or beyond parity.
- **Empirical architectural floors (`sys-fork-cow`, `sys-pipe-rw`, `fsbench-fsync`)**:
  - `sys-fork-cow` (`31–32 ms` / ~`290 µs/fork`): T8 scaling measurements (`mb=0/1/16`) proved the remaining cost is fixed Tier 1 `do_clone`+exit (~138 µs) + real host `SYS_clone`+`exit_mm` (~60 µs) + futex/SHM `mmap`, not CoW faults or helper bookkeeping.
  - `sys-pipe-rw` (`24.7 ms / 1.41×`, ~`247 ns/RPC`): near the cross-process SHM cache-line bounce floor; bypassing `core/kernel` with direct host pipes would break `epoll`, `inotify`, `SIGPIPE`, and sandbox semantics.
  - `fsbench-fsync` (`307 ms / 2.56×`): cross-tier crash-consistency cost (flushing both backing object and SQLite WAL), not a Tier 3 bottleneck.
- **Benchmark & physical-device refresh**:
  `docs/proot-benchmark.md` still reports Phase 3 (`cc01afa5`) numbers; after completing the next wave (or before cutting a release), refresh the full suite and run physical Android device A/B validation (startup latency, real apps, idle wakeups, and thermal/power behavior).

---

## 8. Recommended Phasing and Verification

| Phase | Items | Expected Effect | Key Regression Checks |
|---|---|---|---|
| **Phase 1 (Quick Wins)** *(Completed)* | **T1-a** *(Done)* (`no-svc` cache for mains), **T4-a** *(Done)* (`-mgeneral-regs-only` + lazy NEON), **T5** *(Done)* (`Fast::pipe_io` in `try_fast_native_pipe_rpc`) | Cuts `sys-pipe-rw` (`3.25×` → `1.48×`), `git-status` (`3.90×` → `2.73×`), `sys-spawn` (`t3-all` `13.96×` → `9.56×`), `sys-clock` (`1.34×` → `1.25×`), `sys-stat` (`1.09×` → `1.05×`), `sys-open-close` (`3.14×` → `3.10×`) | `cargo test -p appine-kernel --lib native::`, `difftest -t 3` (`signals`, `pipe`, `fork`), `ltp -t 3`, GCC + Clang + NDK helper `-Werror` build |
| **Phase 2 (Startup Redesign)** *(Completed)* | **T2** *(Done)* (`--zygote` pre-map + batched bootstrap + 8 KiB inline stack), **T3** *(Done)* (`NativeShm` pool + `pidfd` quarantine) | Cuts `sys-spawn` (`t3-all` `9.61×` → `8.10×`, `-18.0%`), `sh-spawn-100` (`t3-all` `-5.8%`), `sh-pipe-50` (`t3-all` `-5.6%`), `find-usr` (`t3-all` `-13.2%`), `node-startup` (`t3-all` `-8.3%`), `sqlite-file` (`t3-all` `-12.9%`), and `git-status` ratio (`2.63×` → `2.46×`) | `tier3_*` CLI tests (incl. `APPINE_NATIVE_ZYGOTE=0`, `24 KiB` large stack, wedged zygote, `APPINE_NATIVE_MAX_PROCS=2`), `difftest -t 3`, `ltp -t 3`, Android NDK `:app:buildNativeGuestDebug` |
| **Phase 3 (Advanced)** *(Completed)* | **T1-b** *(Done)* (pre-patched PIC sealed `memfd` for `ld-musl`/`ld-linux`/`libc.so`/static PIE), **T4-b** *(Done)* (assembly/vDSO clock & yield fast path) | T1-b cut `sys-spawn` (`t3-all`) `202.6 ms (8.02×)` → **`109.3 ms (4.40×)`** (`-46.1%`), `sh-spawn-100` (`t3-all`) `-38.5%`, `sh-pipe-50` (`t3-all`) `-25.3%`, `git-status` `6.4 ms (2.72×)` → **`5.8 ms (2.28×)`**, and `syscalls_spawn` (`t3-all`) geomean `1.46×` → **`1.29×`**; T4-b cut `sys-clock` `38.1 ms (1.25×)` → **`4.8 ms (0.16×)`** and `syscalls_spawn` (`t3`) geomean `1.16×` → **`0.92–0.93×`** | `tier3_cache_coherence_*`, `tier3_prepatched_exec_memfd_pic_island_and_fallbacks`, `tier3_fast_clock_vdso_and_yield_assembly_fast_path`, `HDR_FLAG_TIME_NS_OFFSETS`, `APPINE_NATIVE_FAST_SVC=0`, physical-device A/B |
| **Phase 4 (vDSO Clocks, RPC & `fork`)** *(Completed)* | **T6-a** *(Done)* (Fast-SVC guest `[vdso]` clocks), **T7** *(Done)* (lazy GPR + deferred `cntvct` + `run_loop` fast path + stateless `inline_out`), **T8** *(Done)* (zero-handshake plain `fork()` + 1.3 KiB SHM reset + ST `fork_child_reinit`) | Cut 100k `[vdso]` `clock_gettime` `73.0 ms` → **`2.10 ms` (`34.8×`)**, `go-build` `6.91 s (2.05×)` → **`5.02 s (1.50×)`** (`t3-all` **`4.91 s / 1.46×`**, `-27.3%`), `java-startup` `33.1 ms (1.49×)` → **`27.9 ms (1.22×)`** (`t3-all` **`26.5 ms / 1.16×`**), `developer` geomean `1.26×` → **`1.19×`** (`t3-all` **`1.18×`**), `sys-stat` `18.0 ms (1.08×)` → **`15.7 ms (0.90×)`** (faster than native), `git-status` `5.9 ms` → **`5.3 ms (2.19×)`**, and `git-grep` `50.5 ms` → **`42.7 ms (1.75×)`** (`t3-all` **`41.4 ms / 1.70×`**) | `tier3_fast_svc_guest_vdso_clocks_and_mremap`, `tier3_lazy_gprs_signal_restart_and_fast_fork`, 1,145 kernel unit tests, 17/17 `tier3_*` CLI tests, GCC 14 + Clang 19 + NDK `:app:buildNativeGuestDebug`, `difftest -t 3` (21/21 runnable), `ltp -t 3` (75 PASS, 0 regressions) |
| **Phase 5 (Startup Pipelining, MT I/O & MT vDSO)** *(Completed)* | **T9** *(Done)* (`--zygote` pre-installed `seccomp-bpf` + pipelined `BootBatch` + per-file `fstat` dedup + Zygote fd hygiene), **T10** *(Done)* (MT `inline_out` cap flags + `g_shared_va_ever` + `Fast` `tty_write{,v}`/`ppoll`/`getpeername`/`recvfrom` + `unix::released_one` + O(1) `ro_regs`), **T6-b** *(Done)* (`native_fast_vdso_entry` MT host-vDSO dispatch) | T9 cut `sys-spawn` (`t3-all`) `109.6 ms` → **`94.0 ms`** (`-14.2%`) and `git-status` `5.8 ms` → **`5.1 ms`**; T10 cut `git-grep` `1.71×` → **`1.64×`** (`t3-all` **`1.59×`**), `find-usr` `1.25×` → **`1.19×`** (`t3-all` **`1.07×`**), `java-startup` `1.30×` → **`1.17×`**, `sqlite-file` `1.28×` → **`1.19×`**, `sys-spawn` (`t3-all`) → **`88.6 ms (3.35×)`**, and `sys-open-close` Tier 1/2 `-4.4%`/`-6.0%`; T6-b cut 100k MT `[vdso]` `clock_gettime` `74.3 ms` → **`1.98–2.00 ms` (`37.2×`)** and `go-build` `4.92 s (1.46×)` → **`4.79 s (1.42×)`** (`t3-all` **`4.78 s / 1.42×`**) | `tier3_t9_*`, `tier3_t10_*`, extended `tier3_fast_svc_guest_vdso_clocks_and_mremap`, 1,147 kernel unit tests, 19/19 `tier3_*` CLI tests, GCC + Clang + NDK `:app:buildNativeGuestDebug`, `difftest -t 3` (29/29), `ltp -t 3` (96+6 PASS, 0 regressions) |
| **Phase 6 (Off-BKL Regular I/O & Wider Inline Window)** *(Proposed)* | **T11-a** (native `write_regular_zero_copy` skip + off-BKL `pread+vm_write`/`vm_read+pwrite`), **T11-b** (BKL-free `FastRoReg` `pread64`/`read`), **T13** (`16–32 KiB` inline I/O & boot stack window + slot micro-trim) | Targets `git-grep` parity with or faster than Tier 1 (`1.64×` → `~1.25–1.35×`), cuts `go-build`, `find-usr`, `node-startup`, `java-startup`, `sqlite-file`, and `tar-cp-rm` | Partial-fault `EFAULT`/`f_pos` rollback, `IN_ACCESS`/`IN_MODIFY`, `relatime`/`O_NOATIME`, `O_APPEND`/seals/sparse `memfd`, MT `mprotect` races, `SHM_POOL` RSS & `NATIVE_SHM_VERSION` assertions, `difftest -t 3` (`io`/`fs`/`inotify`), `ltp -t 3` (`read*`/`pread*`/`write*`/`pwrite*`/`getdents*`) |
| **Phase 7 (`openat`/`close` Cross-Tier Fast Path)** *(Proposed)* | **T12** (clean RO object `Arc<File>` LRU cache, off-BKL cold `File` drop, `display_path` overhead trim, BKL-free `fcntl(F_GETFD/F_GETFL)`) | Cuts `sys-open-close` across Tier 1/2/3 and further lowers BKL hold time on `git-grep`, `git-status`, `go-build`, `node-startup`, `java-startup` | `make_private`/CoW/unlink/rename-over cache invalidation, `trim_memory`/OOM drain, host `RLIMIT_NOFILE` headroom, `/proc/<pid>/fd/<n>` `readlink` parity, `difftest -t 3` (`fs`/`procfs`/`overlay`), `ltp -t 3` (`open*`/`close*`/`fcntl*`) |
| **Phase 8 (`--zygote` Warm Spare, Optional)** *(Proposed)* | **T14** (1-slot background pre-forked helper in `--zygote` on non-constrained hosts) | Shaves `~60–100 µs/exec` off `sys-spawn` (`=1`), `sh-spawn-100` (`=1`), `git-status`, and `go-build` tool spawns | `android_phantom_restricted()` gating, spare death/burst fallback, clean `trim_memory`/OOM/shutdown reap, `tier3_*` CLI tests, `difftest -t 3`, `ltp -t 3` |

Measure every phase A/B with:

```sh
scripts/bench-proot --tier2 --tier3 --only syscalls_spawn
scripts/bench-proot --tier2 --tier3 --only filesystem
scripts/bench-proot --tier2 --tier3 --only developer
```

Verify zero regressions on `difftest -t 3`, `ltp -t 3`, and Android 16/17 SELinux `Enforcing` (`memfd_exec_blocked` fallback and `BuildNativeGuestTask::verifyNativeGuestElf` zero-relocation / 16 KiB alignment checks).
