# Appine vs. PRoot Performance Benchmark (Route A: ARM64 Linux)

> **Date**: 2027-01-01
> **Branch / Appine revision**: `develop` (`cc01afa5`, release build with Tier 1 / Tier 2 Direct Arena / Tier 3 Native Execution following Phase 1–3 Tier 3 optimizations T1–T5)
> **Harness**: `scripts/bench-proot --tier2 --tier3` + `tests/bench/proot/{Dockerfile,run.py,sysbench.c,timed.c}`
> **Raw data**: `target/proot-bench/results.json`

## Executive Summary

Appine supports three execution tiers over the same in-process user-space kernel
and SQLite-backed inode store: **Tier 1** (software-TLB DBT, default), **Tier 2**
(Direct Arena DBT, 4 KiB-page hosts), and **Tier 3** (ARM64 native execution in
sandboxed `seccomp-bpf` helper processes with default `auto` routing that keeps
lightweight shells and coreutils in Tier 1). Comparing all three against PRoot
5.4.0 (native CPU execution + `seccomp mode 2` / `ptrace` syscall interception):

| Workload Category | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | PRoot 5.4.0 (seccomp) | PRoot 5.4.0 (`-l`, link2symlink) | Winner |
|---|---:|---:|---:|---:|---:|---:|---|
| **Pure CPU & Compute** (9 tests, geomean) | 1.00× | 1.68× | 1.38× | 1.14× (**`1.04×`**\*) | 1.08× | 1.08× | **Tier 3 (`=1`: 1.04×) / PRoot (1.08×)** |
| **Syscalls & Process Spawning** (9 tests, geomean) | 1.00× | 1.01× | 1.02× | **0.91×** (`1.28×`\*) | 4.79× | 4.81× | **Appine Tier 3 (0.91×; ~5.3× faster than PRoot)** |
| **Filesystem, Trees & Git** (8 tests, geomean) | 1.00× | **1.92×** | 2.00× | 2.05× (`2.19×`\*) | 7.33× | 8.23× | **Appine (~3.6×–4.3× faster; 9–34× on `git`/`tar`/`find`)** |
| **Compute-Heavy Dev Builds** (7 tests, geomean) | 1.00× | 2.63× | 2.04× | 1.26× (`1.26×`\*) | 1.14× | **1.13×** | **Near parity (`gcc` 1.02–1.06×; PRoot fails `go build`)** |
| **Cold Process Startup** (3 tests, geomean) | 1.00× | 13.62× | 13.70× | 12.21× (`9.04×`\*) | 2.63× | **2.50×** | **PRoot (~4.6–4.9× faster than Tier 3 `auto`)** |

*\*Tier 3 numbers show the default `APPINE_NATIVE_EXEC=auto` mode; values in parentheses (`1.04×` compute, `1.28×` syscalls/spawn, `9.04×` cold start) show `APPINE_NATIVE_EXEC=1` (all binaries forced native).*

**Key takeaways:**
1. **Tier 3 closes the compute and compilation gap with native ARM64 Linux and PRoot**: relative to Tier 1, Tier 3 (`auto`) cuts the Dev Builds geomean from `2.63×` to **`1.26×`** (and Pure CPU from `1.68×` to **`1.14×`**, or **`1.04×`** with `APPINE_NATIVE_EXEC=1`, beating PRoot's `1.08×`). C compilation (`gcc -O2 -j1/-j4/-j8`) drops to **`1.06× / 1.02× / 1.02×`** native (matching PRoot within 1–3%), `lua-loop` sits at **`0.97×`**, `python-loop` drops from `2.72×` to **`1.08×`** (beating PRoot's `1.52×` by **1.41×**), `node-compute` drops from `2.11×` to **`1.20×`** (beating PRoot's `1.24–1.29×`), `node-startup` drops from `2.16×` to **`1.28×`** (beating PRoot's `1.29–1.35×`), `sqlite-mem` drops from `2.40×` to **`1.09×`**, and `java-startup` drops from `3.24×` to **`1.49×`**.
2. **Tier 3 now beats native Linux on the Syscalls & Process Spawning geomean while keeping Appine's decisive lead on file trees**: Tier 3's Fast-SVC immutable ID cache (`sys-getpid` **`0.03×`**), zero-spill host-vDSO clock fast path (`sys-clock` **`0.16×`**, **7.0× faster than PRoot**), BKL-free pipe RPC (`sys-pipe-rw` `1.44×`), and pre-patched PIC `memfd` + `--zygote` startup (`sys-spawn` `=1` **`4.50×`**, faster than PRoot's `4.81–4.88×`) bring the `syscalls_spawn` geomean to **`0.91×`** (**5.3× faster** than PRoot). On Filesystem & Git, Tier 3 runs **3.6×–4.0× faster** than PRoot overall (`find /usr` **32×–34× faster**, `tar + cp -r + rm -rf` **10×–11× faster**, `git status` **9.1×–9.3× faster** at `5.9 ms`, `git grep` **1.14×–1.19× faster**).
3. **Tier 2 (Direct Arena) remains the fastest single-process option**: without spawning helper processes, Tier 2 lowers the Pure CPU geomean from `1.68×` to **`1.38×`** and Dev Builds from `2.63×` to **`2.04×`**, while matching or beating Tier 1 on shell spawning (`sh-spawn-100` `1.26×`, `sh-pipe-50` `1.41×`) and `go build` (`1.99×`).
4. **Tier 3 `auto` trade-offs**:
   - In Alpine, `/bin/gzip` is BusyBox (in the `auto` lightweight list) and `bench-sort` shares its basename with coreutils `sort`, so both run in Tier 1 under `auto` (`1.69×` and `1.49×`) and drop to **`1.13×`** and **`1.00×`** under `APPINE_NATIVE_EXEC=1`.
   - Short-lived native commands such as `git status` (`2.5 ms` native) pay ~2 ms of `--zygote` helper spawn + dynamic linking + stat RPC overhead (`5.9 ms`, `2.33×` vs `3.9 ms` on Tier 1), while remaining **9.1×–9.3× faster** than PRoot (`53.4–54.6 ms`).
   - `go build` (`2.05×`, `6.91 s` vs Tier 1 `9.01 s`, Tier 2 `6.72 s`) is bound more by Go's multi-threaded syscall/spawn/vDSO traffic across processes than by pure CPU, while PRoot 5.4.0 fails `go build` altogether.
5. **Appine beats native Linux on fast-path syscalls**: Tier 3 serves `sys-getpid` at **`0.03×`** native (`0.8 ms` vs `23.9 ms`) and `sys-clock` at **`0.16×`** native (`4.8 ms` vs `30.2 ms`), while Tier 1/2 beat native on `sys-getpid` (`0.36–0.43×`), `sys-clock` (`0.48–0.50×`), `sys-stat` (`0.53–0.66×`), and `sys-pipe-rw` (`0.62–0.63×`) by staying inside a single process without EL0→EL1 transitions.
6. **Compatibility advantages observed**: Upstream PRoot 5.4.0 failed `go build` (Go 1.26.9 `vfork` + `exec` returned `ENOENT` on `compile`/`asm`) and crashed with `SIGBUS` on freestanding ELF binaries containing a `FileSiz=0` `.bss`-only `PT_LOAD` segment; Appine ran both cleanly across Tier 1, Tier 2, and Tier 3.

---

## Testbed & Methodology

- **Host VM**: Linux `6.12.118+deb13-arm64` `aarch64`, 8 vCPUs (Apple Silicon host, `CPU implementer: 0x61`), Docker container with `--privileged --ulimit nice=40:40`.
- **Storage**: Dedicated VM-local Docker volume `appine-proot-bench` (`/bench`, ext4 — not macOS virtiofs).
- **Identical Rootfs**: Exported once from `appine-difftest:latest` (Alpine 3.24 with `gcc`, `musl-dev`, `git`, `python3`, `lua5.4`, `nodejs`, `go 1.26.9`, `openjdk21-jdk`, `sqlite3`, `busybox`) plus `/benchdata` (static benchmark binaries, 15 real C source files from `core/engine/src/c/` excluding `guard.c` totaling 27,757 LOC, a 1,023-file git repository, a 16 MiB semi-compressible binary blob, and benchmark scripts). Imported into `/bench/appine` and extracted to `/bench/rootfs` from the exact same tarball.
- **Measured Configurations**:
  - `native`: `chroot /bench/rootfs` (1.00× baseline on the same kernel and filesystem).
  - `appine`: `target/linux-arm64/release/appine-run --tier 1 --rootfs /bench/appine` (software TLB, default).
  - `appine-t2`: `target/linux-arm64/release/appine-run --tier 2 --rootfs /bench/appine` (Direct Arena, 4 KiB-page hosts).
  - `appine-t3`: `target/linux-arm64/release/appine-run --tier 3 --rootfs /bench/appine` (ARM64 native execution, default `APPINE_NATIVE_EXEC=auto`).
  - `appine-t3-all`: Same as `appine-t3` with `APPINE_NATIVE_EXEC=1` (forces every binary, including BusyBox and shells, into native helpers).
  - `proot`: Static Alpine PRoot `5.4.0` (`process_vm = yes, seccomp_filter = yes`, verified `ptrace acceleration (seccomp mode 2) enabled`), invoked with `-r /bench/rootfs -0 -b /dev -b /proc -b /sys -w /`.
  - `proot-l`: Same as `proot` plus `-l` (`--link2symlink`), reflecting Android/Termux `proot-distro` requirements where hard links are forbidden.
  - `proot-noseccomp`: Same as `proot` with `PROOT_NO_SECCOMP=1` (measured on `sysbench` to quantify the impact of seccomp filtering).
- **Warm vs. Cold**: Group 0 alternates fresh host invocations (`5` runs). Groups 1–4 run inside a single session (`1` warmup + `3` or `5` measured runs) via a static C `CLOCK_MONOTONIC` harness (`/benchdata/bin/timed` or internal clocks in `sysbench`/`fsbench`), verifying byte-for-byte identical stdout hashes against `native`. Medians are reported.

---

## Detailed Results

### Group 0: Cold Start (Fresh Host Process per Run)

| Benchmark | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `cold-true` (`/bin/true`) | 0.6 ms | 15.4 ms (27.39×) | 15.8 ms (28.06×) | 16.3 ms (28.92×) | 9.6 ms (17.00×) | 2.0 ms (3.54×) | **1.9 ms (3.32×)** | PRoot 8.2× faster |
| `cold-sh` (`/bin/sh -c 'echo ok'`) | 0.6 ms | 15.7 ms (27.47×) | 15.9 ms (27.91×) | 16.0 ms (28.01×) | 11.2 ms (19.57×) | 2.2 ms (3.78×) | **2.0 ms (3.46×)** | PRoot 7.4× faster |
| `cold-node` (`node -e 'console.log(1+1)'`) | 30.7 ms | 103.2 ms (3.36×) | 100.8 ms (3.28×) | 69.1 ms (2.25×) | 68.1 ms (2.22×) | **41.8 ms (1.36×)** | 41.9 ms (1.36×) | PRoot 1.7× faster |
| **Geomean** | **1.00×** | **13.62×** | **13.70×** | **12.21×** | **9.04×** | **2.63×** | **2.50×** | **PRoot 4.6× faster** |

*Note*: Appine's ~15–16 ms cold floor is paid once per `appine-run` startup (opening the SQLite store and initializing the kernel and DBT caches; `cold-node` drops by 33% on Tier 3 because Node skips DBT compilation). On Android, the app is a single persistent process, so in-session latency (Groups 1–4) reflects normal usage.

---

### Group 1: Pure CPU & Compute (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `bench-sha256` | 32-bit ALU (`4000` rounds) | 294.3 ms | 304.3 ms (1.03×) | 297.0 ms (1.01×) | **293.9 ms (1.00×)** | 294.1 ms (1.00×) | 294.2 ms (1.00×) | 294.5 ms (1.00×) | Parity (1.00×) |
| `bench-lz` | Loads, stores, branches (`160`) | 244.5 ms | 459.5 ms (1.88×) | 344.5 ms (1.41×) | 248.1 ms (1.01×) | **241.7 ms (0.99×)** | 244.5 ms (1.00×) | 242.3 ms (0.99×) | Parity (1.01×) |
| `bench-sort` | Unpredictable branches (`24`) | 313.6 ms | 465.9 ms (1.49×) | 379.1 ms (1.21×) | 467.2 ms (1.49×)\* | 314.8 ms (1.00×) | **314.2 ms (1.00×)** | 317.1 ms (1.01×) | Parity (`=1`: 1.00×) |
| `bench-crc32` | Table lookups (`2000`) | 307.7 ms | 320.4 ms (1.04×) | **305.7 ms (0.99×)** | 307.2 ms (1.00×) | 308.5 ms (1.00×) | 306.8 ms (1.00×) | 306.2 ms (0.99×) | Parity (1.00×) |
| `bench-vm` | Indirect branches (`8M`) | 287.0 ms | 533.0 ms (1.86×) | 357.4 ms (1.25×) | 286.4 ms (1.00×) | 287.9 ms (1.00×) | **284.2 ms (0.99×)** | 286.8 ms (1.00×) | Parity (1.01×) |
| `gzip-16m` | `busybox gzip -c` (16 MiB) | 114.3 ms | 193.9 ms (1.70×) | 159.0 ms (1.39×) | 192.9 ms (1.69×)\* | 129.2 ms (1.13×) | 116.9 ms (1.02×) | **116.3 ms (1.02×)** | PRoot 1.65× faster (`=1`: 1.11×) |
| `python-loop` | Python 3 sieve + JSON | 25.9 ms | 70.5 ms (2.72×) | 58.8 ms (2.27×) | **27.9 ms (1.08×)** | **27.9 ms (1.08×)** | 39.3 ms (1.52×) | 39.4 ms (1.52×) | **Appine 1.41× faster** |
| `lua-loop` | Lua 5.4 sieve + `table.sort` | 68.7 ms | 136.7 ms (1.99×) | 100.7 ms (1.47×) | 66.5 ms (0.97×) | **65.9 ms (0.96×)** | 70.1 ms (1.02×) | 69.6 ms (1.01×) | **Appine 1.05× faster** |
| `node-compute` | V8 JIT sieve + JSON | 51.1 ms | 107.7 ms (2.11×) | 94.8 ms (1.86×) | **61.5 ms (1.20×)** | 62.4 ms (1.22×) | 63.4 ms (1.24×) | 65.8 ms (1.29×) | **Appine 1.03× faster** (1.07× vs `-l`) |
| **Geomean** | | **1.00×** | **1.68×** | **1.38×** | **1.14×** | **1.04×** | **1.08×** | **1.08×** | **PRoot 1.06× faster (`=1`: Appine 1.04×)** |

*\*In Tier 3 default `auto` mode, `gzip-16m` invokes `/bin/busybox` and `bench-sort` shares its basename with coreutils `sort`, so both remain in Tier 1 DBT; under `APPINE_NATIVE_EXEC=1` they drop to `1.13×` and `1.00×`.*

*Compatibility & microbenchmark note*: The freestanding `bench-*` programs originally failed under PRoot 5.4.0 with `SIGBUS` due to PRoot's ELF loader mishandling a `FileSiz=0` `.bss`-only `PT_LOAD` segment; adding a 4-byte initialized `.data` pad and `-Wl,-z,max-page-size=4096` resolved the PRoot crash without making `.text` writable. Standalone `appine-bench --skip-tier0 --runs 5` at `fc315e4f` measured a **`1.02×`** Tier 3 geometric mean vs. **`1.19×`** Tier 2 and **`1.44×`** Tier 1 across the 5 integer benchmarks (`sha256` `0.99×`, `lz` `1.07×`, `sort` `1.02×`, `crc32` `0.97×`, `vm` `1.07×`).

---

### Group 2: Syscalls & Process Spawning (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | PRoot (no seccomp) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `sys-getpid` | 200k raw `SYS_getpid` | 23.9 ms | 10.2 ms (0.43×) | 8.6 ms (0.36×) | **0.8 ms (0.03×)** | **0.8 ms (0.03×)** | 27.5 ms (1.15×) | 27.6 ms (1.15×) | 7960.6 ms (332.7×) | **Appine 36.2× faster** |
| `sys-clock` | 200k raw `clock_gettime` | 30.2 ms | 14.5 ms (0.48×) | 15.2 ms (0.50×) | **4.8 ms (0.16×)** | **4.8 ms (0.16×)** | 33.9 ms (1.12×) | 33.9 ms (1.12×) | 7813.8 ms (258.3×) | **Appine 7.0× faster** |
| `sys-stat` | 50k `fstatat` | 16.7 ms | **8.9 ms (0.53×)** | 10.9 ms (0.66×) | 18.0 ms (1.08×) | 17.2 ms (1.03×) | 2537.3 ms (152.1×) | 2681.4 ms (160.8×) | 2544.3 ms (152.6×) | **Appine 141× faster** (149× vs `-l`) |
| `sys-open-close` | 20k `openat` + `close` | 15.5 ms | **38.6 ms (2.48×)** | 40.3 ms (2.59×) | 46.2 ms (2.97×) | 47.7 ms (3.07×) | 604.3 ms (38.9×) | 608.9 ms (39.2×) | 1766.8 ms (113.8×) | **Appine 13.1× faster** (13.2× vs `-l`) |
| `sys-pipe-rw` | 50k 64 B pipe write+read | 17.2 ms | 10.8 ms (0.63×) | **10.6 ms (0.62×)** | 24.8 ms (1.44×) | 30.8 ms (1.79×) | 19.0 ms (1.11×) | 18.9 ms (1.10×) | 3984.6 ms (232.1×) | PRoot 1.30× faster (T2 1.79×) |
| `sys-spawn` | 200× `posix_spawn(/bin/true)` | 24.6 ms | 35.7 ms (1.45×) | **34.9 ms (1.42×)** | 48.9 ms (1.99×) | 110.4 ms (4.50×) | 120.0 ms (4.88×) | 118.0 ms (4.81×) | 280.5 ms (11.4×) | **Appine 2.46× faster** (`=1`: 1.09×) |
| `sys-fork-cow` | 100× `fork` (16 MiB dirty) | 7.7 ms | **14.1 ms (1.83×)** | 19.2 ms (2.48×) | 29.4 ms (3.80×) | 27.4 ms (3.54×) | 15.3 ms (1.97×) | 15.2 ms (1.97×) | 41.6 ms (5.4×) | PRoot 1.93× faster (T1 1.09×) |
| `sh-spawn-100` | 100× `/bin/true` in `sh` | 17.4 ms | 24.8 ms (1.42×) | **21.9 ms (1.26×)** | 24.5 ms (1.41×) | 83.4 ms (4.79×) | 70.1 ms (4.03×) | 74.4 ms (4.27×) | — | **Appine 2.86× faster** (3.03× vs `-l`) |
| `sh-pipe-50` | 50× `cat /etc/services \| wc -l` | 18.9 ms | 31.2 ms (1.65×) | **26.6 ms (1.41×)** | 31.2 ms (1.65×) | 80.9 ms (4.29×) | 75.9 ms (4.02×) | 72.4 ms (3.83×) | — | **Appine 2.43× faster** (2.32× vs `-l`) |
| **Geomean** | | **1.00×** | **1.01×** | **1.02×** | **0.91×** | **1.28×** | **4.79×** | **4.81×** | — | **Appine 5.26× faster** (5.29× vs `-l`) |

*Note*: Comparing `appine-t3` (`auto`) against `appine-t3-all` (`=1`) shows both the effect of Phase 1–3 startup optimizations (bringing forced-native `sys-spawn` down from `16.55×` to **`4.50×`**, beating PRoot) and why `auto` keeps shells and coreutils in Tier 1 (`sh-spawn-100` `1.41×`, `sh-pipe-50` `1.65×`).

---

### Group 3: Filesystem, Directory Trees & Git (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `fsbench-create` | Create 500× 4 KiB files | 4.0 ms | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | 15.0 ms (3.75×) | 22.0 ms (5.50×) | **Appine 1.67× faster** (2.4× vs `-l`) |
| `fsbench-replace` | 500× temp write + `rename` | 10.0 ms | 29.0 ms (2.90×) | 30.0 ms (3.00×) | **26.0 ms (2.60×)** | 34.0 ms (3.40×) | 63.0 ms (6.30×) | 63.0 ms (6.30×) | **Appine 2.42× faster** |
| `fsbench-fsync` | 500× write + `fsync` | 120.0 ms | 342.0 ms (2.85×) | 309.0 ms (2.58×) | 307.0 ms (2.56×) | 304.0 ms (2.53×) | 166.0 ms (1.38×) | **142.0 ms (1.18×)** | PRoot 1.85× faster |
| `fsbench-rm` | Unlink 1000 files | 5.0 ms | **8.0 ms (1.60×)** | **8.0 ms (1.60×)** | **8.0 ms (1.60×)** | 9.0 ms (1.80×) | 30.0 ms (6.00×) | 50.0 ms (10.00×) | **Appine 3.75× faster** (6.3× vs `-l`) |
| `find-usr` | `find /usr -type f \| wc -l` | 20.6 ms | 24.8 ms (1.21×) | **23.6 ms (1.15×)** | 24.6 ms (1.19×) | 28.0 ms (1.36×) | 789.2 ms (38.29×) | 828.1 ms (40.18×) | **Appine 32.1× faster** (33.7× vs `-l`) |
| `tar-cp-rm` | `tar cf+xf`, `cp -r`, `rm -rf` (1,023 files) | 147.7 ms | 343.6 ms (2.33×) | 337.6 ms (2.29×) | **328.2 ms (2.22×)** | 374.0 ms (2.53×) | 3260.9 ms (22.07×) | 3498.6 ms (23.68×) | **Appine 9.93× faster** (10.7× vs `-l`) |
| `git-status` | `git status` (1,023-file repo) | 2.5 ms | **3.9 ms (1.54×)** | 4.4 ms (1.75×) | 5.9 ms (2.33×) | 5.6 ms (2.24×) | 53.4 ms (21.16×) | 54.6 ms (21.64×) | **Appine 9.07× faster** (9.3× vs `-l`) |
| `git-grep` | `git grep -c "fn "` (1,023-file repo) | 24.1 ms | **34.1 ms (1.42×)** | 47.3 ms (1.97×) | 50.5 ms (2.09×) | 48.2 ms (2.00×) | 57.4 ms (2.38×) | 59.9 ms (2.49×) | **Appine 1.14× faster** (1.19× vs `-l`) |
| **Geomean** | | **1.00×** | **1.92×** | **2.00×** | **2.05×** | **2.19×** | **7.33×** | **8.23×** | **Appine 3.58× faster** (4.0× vs `-l`) |

*Note on `fsbench-fsync`*: `seccomp` bypasses `fsync`, keeping PRoot at ~1.18–1.38× native, while Appine flushes both the backing object file and the SQLite WAL for crash consistency.

---

### Group 4: Real-World Mixed Developer Workloads (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `gcc-compile-j1` | `gcc -O2 -c` 15 C files (27.8k LOC), serial | 13058.2 ms | 36798.0 ms (2.82×) | 27146.8 ms (2.08×) | 13783.9 ms (1.06×) | 13844.6 ms (1.06×) | 13997.8 ms (1.07×) | **13508.2 ms (1.03×)** | Parity (0.98×) |
| `gcc-compile-j4` | Same, `xargs -P4` | 3721.4 ms | 10619.4 ms (2.85×) | 7846.7 ms (2.11×) | 3792.0 ms (1.02×) | 3819.2 ms (1.03×) | **3760.4 ms (1.01×)** | 3794.1 ms (1.02×) | Parity (1.01×) |
| `gcc-compile-j8` | Same, `xargs -P8` | 2511.8 ms | 7328.9 ms (2.92×) | 5627.2 ms (2.24×) | 2572.6 ms (1.02×) | 2581.0 ms (1.03×) | **2519.4 ms (1.00×)** | 2527.7 ms (1.01×) | Parity (1.02×) |
| `go-build` | Cold `go build` (`net/http`, `json`, `sha256`) | 3376.8 ms | 9006.7 ms (2.67×) | **6720.8 ms (1.99×)** | 6910.0 ms (2.05×) | 6899.5 ms (2.04×) | **ERR** (`ENOENT`) | **ERR** (`ENOENT`) | **Appine only** |
| `node-startup` | `node -e 'console.log(1+1)'` | 29.6 ms | 63.9 ms (2.16×) | 52.6 ms (1.78×) | 37.8 ms (1.28×) | **37.0 ms (1.25×)** | 39.9 ms (1.35×) | 38.2 ms (1.29×) | **Appine 1.06× faster** (1.01× vs `-l`) |
| `sqlite-mem` | SQLite 15k rows + index + queries (`:memory:`) | 14.5 ms | 34.8 ms (2.40×) | 23.2 ms (1.60×) | 15.9 ms (1.09×) | 15.9 ms (1.09×) | **15.7 ms (1.08×)** | **15.7 ms (1.08×)** | Parity (1.01×) |
| `sqlite-file` | Same, file-backed DB | 20.2 ms | 44.7 ms (2.21×) | 33.3 ms (1.65×) | 26.8 ms (1.33×) | 27.0 ms (1.34×) | 24.4 ms (1.21×) | **23.5 ms (1.16×)** | PRoot 1.10× faster |
| `java-startup` | OpenJDK 21 `Hello` | 22.2 ms | 72.0 ms (3.24×) | 74.2 ms (3.34×) | 33.1 ms (1.49×) | 32.8 ms (1.47×) | **28.5 ms (1.28×)** | 30.9 ms (1.39×) | PRoot 1.16× faster |
| **Geomean (excl. `go-build`)** | | **1.00×** | **2.63×** | **2.04×** | **1.26×** | **1.26×** | **1.14×** | **1.13×** | **PRoot 1.11× faster** |

*`go-build` failure analysis*: Under upstream PRoot 5.4.0 (both with and without seccomp), Go 1.26.9's `go build` fails when spawning `/usr/lib/go/pkg/tool/linux_arm64/compile` and `asm` (`no such file or directory`), even though invoking `compile -V` directly under PRoot succeeds. This stems from Go's `vfork` + child stack handling colliding with PRoot's stack-based path rewriting.

---

### Group 5: Host Resource Usage & Attribution (`GNU /usr/bin/time -v`)

| Workload | Metric | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3)\* | PRoot (seccomp) | PRoot (`-l`) |
|---|---|---:|---:|---:|---:|---:|---:|
| `bench-lz` | User / Sys CPU | 0.23s / 0.00s | 0.46s / 0.00s | 0.34s / 0.00s | *host only* | 0.24s / 0.00s | 0.24s / 0.00s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 124 / 19.0 MB | 106 / 19.3 MB | *107 / 9.4 MB* | 45 / 0.8 MB | 45 / 0.8 MB |
| `sys-stat` (50k) | User / Sys CPU | 0.00s / 0.01s | 0.00s / 0.01s | 0.00s / 0.00s | *0.02s / 0.00s* | 0.17s / 1.43s | 0.24s / 1.44s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 91 / 20.1 MB | 95 / 22.1 MB | *96 / 9.7 MB* | **200,040** / 0.8 MB | **200,039** / 0.8 MB |
| `tar-cp-rm` | User / Sys CPU | 0.01s / 0.13s | 0.25s / 0.13s | 0.26s / 0.12s | 0.25s / 0.12s | 0.33s / 1.90s | 0.35s / 2.06s |
| | Voluntary CS / Max RSS\* | 13 / 1.2 MB | 273 / 48.3 MB | 267 / 39.1 MB | 277 / 47.8 MB | **185,313** / 1.1 MB | **199,929** / 1.1 MB |
| `gcc-compile-j4` | User / Sys CPU | 11.84s / 2.04s | 36.19s / 1.97s | 26.62s / 2.27s | *host only* | 11.58s / 2.10s | 11.56s / 2.17s |
| | Voluntary CS / Max RSS\* | 201 / 147.2 MB\* | 16,151 / 547.0 MB\* | 8,486 / 598.3 MB\* | *2,537 / 82.3 MB* | 15,047 / 147.3 MB\* | 15,297 / 147.4 MB\* |
| `git-status` (20×) | User / Sys CPU | 0.03s / 0.01s | 0.07s / 0.02s | 0.07s / 0.03s | *0.08s / 0.03s* | 0.17s / 0.80s | 0.16s / 0.84s |
| | Voluntary CS / Max RSS\* | 75 / 3.5 MB | 446 / 83.0 MB | 317 / 49.9 MB | *939 / 64.5 MB* | **74,730** / 3.4 MB | **74,674** / 3.4 MB |

*\*RSS & Tier 3 accounting caveat*: Linux `getrusage(RUSAGE_CHILDREN)` reports the maximum RSS of the **single largest child process**, not the aggregate across concurrent children. On `gcc-compile-j4`, Appine Tier 1 (`547.0 MB`) and Tier 2 (`598.3 MB`) reflect the **combined** peak RSS of all 4 parallel `gcc` processes plus Appine's code cache, persistent `.dbt` templates, and SQLite store inside one host process, whereas Native (`147.2 MB`) and PRoot (`147.3 MB`) report only one `gcc` worker. On Tier 3, the `--zygote` spawner sets `SIGCHLD = SIG_IGN | SA_NOCLDWAIT`, so `GNU /usr/bin/time -v` only observes the `appine-run` host process and misses detached native helper CPU/RSS (e.g., `res-gcc-j4` shows host-only `0.20s` user / `82.3 MB` RSS). Because Tier 3 skips DBT code caches altogether, true whole-process-tree `Pss` (host + `--zygote` + all active helpers) is substantially **lower** than Tier 1/2 on large multi-process apps — e.g., `-49%` vs Tier 1 / `-41%` vs Tier 2 on headless Debian Chromium (`570.9 MiB` vs `1,129.0` / `963.1 MiB`) and `-40%` vs Tier 1 / `-32%` vs Tier 2 on VS Code (`1,714.6 MiB` vs `2,868.0` / `2,527.1 MiB`); see [tier3-native-exec-readiness.md](tier3-native-exec-readiness.md) for full whole-tree measurements.

**Why each side behaves this way:**
- **PRoot's bottleneck**: Every path-bearing syscall triggers `ptrace` entry/exit stops (`~4` voluntary context switches per `stat()` → `200,040` switches for 50k `stat` calls, burning `1.43s` kernel + `0.17s` tracer user CPU vs `0.00–0.02s` total in Appine). Adding `-l` (`--link2symlink`) adds extra `lstat`/symlink checks on `unlink`/`stat`, worsening `fsbench-rm` from `6.0×` to `10.0×`.
- **Appine Tier 1 vs. Tier 2 vs. Tier 3**: Tier 1 runs translated code with inline soft-MMU TLB checks (`36.19s` user CPU on `gcc-compile-j4`). Tier 2 replaces per-access TLB probes with a masked base-plus-offset load/store against a mirrored host arena window (`26.62s` user CPU, `-26%`). Tier 3 eliminates instruction translation completely for native-eligible binaries via a `< 256 GiB` IP-filtered `seccomp-bpf` sandbox, pre-patched PIC Fast-SVC `.text` trampolines, helper-local memory/futex/vDSO-clock syscalls, and shared-memory RPC to `core/kernel`, reaching native compute speed (`1.02–1.06×` on `gcc`) while cutting whole-tree memory footprint by eliminating DBT code caches.

---

## Implications for Real Android Devices (Route B)

Route A was measured on an Apple Silicon VM (`aarch64` Linux 6.12). On real Android phones, three shifts apply:
1. **Narrower mobile cores (Cortex-A715/A720/X3/X4)** widen Appine's Tier 1/2 DBT compute slowdown slightly compared to Apple Silicon (for example, earlier Tier 1 `appine-bench` measurements were `1.85×` on Apple Silicon vs `2.37×` on Neoverse N2 in `docs/milestones.md`; the current revision measures `1.44×` on Tier 1, `1.19×` on Tier 2, and `1.02×` on Tier 3 on Apple Silicon). Tier 3 avoids DBT translation altogether and supports both **4 KiB and 16 KiB** Android devices (whereas Tier 2 requires 4 KiB host pages). On a physical Galaxy S23 (`SM-S9110`, Android 16, Snapdragon 8 Gen 2), Tier 3 cut Node.js V8 benchmark times by **30–54%**, cut Chromium/Firefox cold launch times by **40–53%**, and cut whole-process-tree `Pss` by **34–51%** relative to Tier 1/2 (see [tier3-native-exec-readiness.md](tier3-native-exec-readiness.md)).
2. **Android kernel & runtime environment** hurts PRoot significantly more than Linux Docker:
   - Mandatory `--link2symlink` and SELinux path checks amplify PRoot's filesystem/package-manager penalty.
   - big.LITTLE scheduling frequently places PRoot's tracer and tracee on different clusters, magnifying every `ptrace` context-switch round trip.
3. **Android's Phantom Process Killer** (default 32 child-process cap) threatens multi-process workloads (`make -j8`, `npm`, `cargo`, Docker/Podman) under PRoot. Appine Tier 1/2 remain a single host process, while Tier 3 caps its helper pool (`APPINE_NATIVE_MAX_PROCS=16` on Android, falling back cleanly to Tier 1 DBT beyond the cap) so combined GUI + parallel `make -j8` workloads stay safely below the 32-process ceiling.

---

## Reproducing

```sh
scripts/dev cargo build --release -p appine-run -p appine-bench
scripts/bench-proot --rebuild --tier2 --tier3  # full Tier 1 + Tier 2 + Tier 3 + PRoot suite
scripts/bench-proot --tier2 --tier3 --quick    # reduced iterations
scripts/bench-proot --tier2 --tier3 --only filesystem  # single category
```
