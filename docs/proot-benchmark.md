# Appine vs. PRoot Performance Benchmark (Route A: ARM64 Linux)

> **Date**: 2027-01-02
> **Branch / Appine revision**: `develop` (`04bca33c`, release build with Tier 1 / Tier 2 Direct Arena / Tier 3 Native Execution following Phase 1–7 Tier 3 optimizations T1–T13 incl. T6-b)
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
| **Pure CPU & Compute** (9 tests, geomean) | 1.00× | 1.67× | 1.36× | 1.13× (**`1.03×`**\*) | 1.07× | 1.07× | **Tier 3 (`=1`: 1.03×) / PRoot (1.07×)** |
| **Syscalls & Process Spawning** (9 tests, geomean) | 1.00× | 0.93× | 0.93× | **0.86×** (`1.13×`\*) | 4.77× | 4.83× | **Appine Tier 3 (0.86×; ~5.6× faster than PRoot)** |
| **Filesystem, Trees & Git** (8 tests, geomean) | 1.00× | **1.91×** | 2.03× | 2.04× (`1.96×`\*) | 7.03× | 8.10× | **Appine (~3.5×–4.2× faster; 9–36× on `git`/`tar`/`find`)** |
| **Compute-Heavy Dev Builds** (7 tests, geomean) | 1.00× | 2.62× | 2.05× | 1.16× (`1.18×`\*) | **1.13×** | 1.16× | **Parity vs PRoot `-l` (`1.16×`; PRoot fails `go build`)** |
| **Cold Process Startup** (3 tests, geomean) | 1.00× | 15.31× | 15.44× | 13.22× (`9.95×`\*) | 2.75× | **2.58×** | **PRoot (~4.8–5.1× faster than Tier 3 `auto`)** |

*\*Tier 3 numbers show the default `APPINE_NATIVE_EXEC=auto` mode; values in parentheses (`1.03×` compute, `1.13×` syscalls/spawn, `1.96×` filesystem, `9.95×` cold start) show `APPINE_NATIVE_EXEC=1` (all binaries forced native).*

**Key takeaways:**
1. **Tier 3 matches PRoot `-l` on Dev Builds while beating PRoot on runtimes and supporting `go build`**: relative to Tier 1, Tier 3 (`auto`) cuts the Dev Builds geomean from `2.62×` to **`1.16×`** — matching PRoot `-l` (`1.16×`) and within 3% of PRoot (`1.13×`) — while Pure CPU drops from `1.67×` to **`1.13×`** (or **`1.03×`** with `APPINE_NATIVE_EXEC=1`, beating PRoot's `1.07×`). C compilation (`gcc -O2 -j1/-j4/-j8`) sits at **`1.01× / 1.04× / 1.06×`** native (`0.99× / 1.03× / 1.06×` under `=1`), `lua-loop` sits at **`0.98×`** (`0.96×` under `=1`), `python-loop` drops from `2.83×` to **`1.06×`** (beating PRoot's `1.52×` by **1.44×**), `node-compute` drops from `1.96×` to **`1.15×`** (`1.09×` under `=1`), `node-startup` drops from `2.19×` to **`1.25×`** (beating PRoot `1.43×` / `-l` `1.49×`), `sqlite-mem` drops from `2.32×` to **`1.04×`** (matching PRoot), `java-startup` drops from `2.98×` to **`1.12×`** (beating PRoot `1.27×` / `-l` `1.49×`), and cold `go build` drops from `2.72×` (`9.28 s`) to **`1.45×`** (`4.95 s`, `1.44×` under `=1`), while PRoot 5.4.0 fails `go build`.
2. **All three Appine tiers beat native Linux on the Syscalls & Process Spawning geomean while keeping a decisive lead on file trees**: Tier 3's Fast-SVC immutable ID cache (`sys-getpid` **`0.03×`**), ST/MT host-vDSO clock fast path (`sys-clock` **`0.16×`**, **7.0× faster than PRoot**), BKL-free stat/pipe/RO-read/fcntl RPCs (`sys-stat` **`0.94×`**, `sys-pipe-rw` **`1.30×`**), clean RO `Arc<File>` cache + off-BKL close (`sys-open-close` **`1.62×`**, **23× faster than PRoot**; Tier 1/2 **`1.30–1.33×`**), and pipelined `--zygote` + pre-patched PIC `memfd` startup (`sys-spawn` `=1` **`3.80×`**, faster than PRoot's `4.69–4.72×`) bring the `syscalls_spawn` geomean to **`0.86×`** (**5.6× faster** than PRoot). On Filesystem & Git, Tier 3 runs **3.5×–4.0× faster** than PRoot overall (`find /usr` **32×–33× faster**, `=1` **36× faster**; `tar + cp -r + rm -rf` **9.0×–9.8× faster**; `git status` **9.4×–9.9× faster** at `5.9 ms`; `git grep` **1.30×–1.36× faster**).
3. **Tier 2 (Direct Arena) remains the fastest single-process option**: without spawning helper processes, Tier 2 lowers the Pure CPU geomean from `1.67×` to **`1.36×`** and Dev Builds from `2.62×` to **`2.05×`**, while matching or beating Tier 1 on shell spawning (`sh-spawn-100` `1.41×`, `sh-pipe-50` `1.42×`) and `go build` (`2.02×`).
4. **Tier 3 `auto` trade-offs**:
   - In Alpine, `/bin/gzip` is BusyBox (in the `auto` lightweight list) and `bench-sort` shares its basename with coreutils `sort`, so both run in Tier 1 under `auto` (`1.69×` and `1.48×`) and drop to **`1.13×`** and **`1.01×`** under `APPINE_NATIVE_EXEC=1`.
   - Short-lived native commands such as `git status` (`2.6 ms` native) pay ~2 ms of `--zygote` helper spawn + dynamic linking + stat RPC overhead (`5.9 ms`, `2.29×` vs `4.0 ms` on Tier 1), while remaining **9.4×–9.9× faster** than PRoot (`55.7–58.2 ms`).
   - `go build` (`1.45×`, `4.95 s` vs Tier 1 `9.28 s`, Tier 2 `6.87 s`) is now largely bounded by cross-process open/read/write/spawn RPC traffic across Go's parallel compiler/linker workers, while PRoot 5.4.0 fails `go build` altogether.
5. **Appine beats native Linux on fast-path syscalls**: Tier 3 serves `sys-getpid` at **`0.03×`** native (`0.8 ms` vs `24.1 ms`), `sys-clock` at **`0.16×`** native (`4.8 ms` vs `30.2 ms`), and `sys-stat` at **`0.94×`** native (`16.1 ms` vs `17.0 ms`), while Tier 1/2 beat native on `sys-getpid` (`0.35–0.37×`), `sys-clock` (`0.51–0.52×`), `sys-stat` (`0.49–0.52×`), and `sys-pipe-rw` (`0.58–0.61×`) by staying inside a single process without EL0→EL1 transitions.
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
- **Warm vs. Cold**: Group 0 alternates fresh host invocations (`5` runs). Groups 1–4 run inside a single session (`1` warmup + `3` or `5` measured runs) via a static C `CLOCK_MONOTONIC` harness (`/benchdata/bin/timed` or internal clocks in `sysbench`/`fsbench`), verifying byte-for-byte identical stdout hashes against `native`. Medians are reported. Group 3 (`filesystem`) was re-run cleanly (`--only filesystem`) on the same `04bca33c` binary after transient host VM writeback pressure spiked `fsbench-replace` during the combined run.

---

## Detailed Results

### Group 0: Cold Start (Fresh Host Process per Run)

| Benchmark | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `cold-true` (`/bin/true`) | 0.6 ms | 16.5 ms (29.58×) | 16.6 ms (29.83×) | 16.5 ms (29.51×) | 10.5 ms (18.88×) | 2.0 ms (3.64×) | **1.8 ms (3.28×)** | PRoot 8.1× faster |
| `cold-sh` (`/bin/sh -c 'echo ok'`) | 0.5 ms | 15.7 ms (29.57×) | 15.4 ms (28.94×) | 15.5 ms (29.19×) | 10.7 ms (20.14×) | 2.1 ms (3.97×) | **1.9 ms (3.51×)** | PRoot 7.4× faster |
| `cold-node` (`node -e 'console.log(1+1)'`) | 28.4 ms | 116.4 ms (4.10×) | 120.9 ms (4.26×) | 76.2 ms (2.68×) | 73.4 ms (2.59×) | **40.9 ms (1.44×)** | 42.5 ms (1.50×) | PRoot 1.9× faster |
| **Geomean** | **1.00×** | **15.31×** | **15.44×** | **13.22×** | **9.95×** | **2.75×** | **2.58×** | **PRoot 4.8× faster** |

*Note*: Appine's ~15–17 ms cold floor is paid once per `appine-run` startup (opening the SQLite store and initializing the kernel and DBT caches; `cold-node` drops by 35% on Tier 3 because Node skips DBT compilation). On Android, the app is a single persistent process, so in-session latency (Groups 1–4) reflects normal usage.

---

### Group 1: Pure CPU & Compute (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `bench-sha256` | 32-bit ALU (`4000` rounds) | 287.8 ms | 299.4 ms (1.04×) | 292.8 ms (1.02×) | 288.3 ms (1.00×) | **287.7 ms (1.00×)** | 287.9 ms (1.00×) | **287.7 ms (1.00×)** | Parity (1.00×) |
| `bench-lz` | Loads, stores, branches (`160`) | 237.9 ms | 447.5 ms (1.88×) | 337.1 ms (1.42×) | 240.0 ms (1.01×) | **238.9 ms (1.00×)** | 240.5 ms (1.01×) | 239.6 ms (1.01×) | Parity (1.00×) |
| `bench-sort` | Unpredictable branches (`24`) | 317.4 ms | 469.6 ms (1.48×) | 378.5 ms (1.19×) | 470.0 ms (1.48×)\* | 321.4 ms (1.01×) | **317.6 ms (1.00×)** | 318.1 ms (1.00×) | Parity (`=1`: 1.01×) |
| `bench-crc32` | Table lookups (`2000`) | 310.4 ms | 320.9 ms (1.03×) | 310.3 ms (1.00×) | 310.3 ms (1.00×) | **309.4 ms (1.00×)** | 310.0 ms (1.00×) | 309.5 ms (1.00×) | Parity (1.00×) |
| `bench-vm` | Indirect branches (`8M`) | 289.0 ms | 527.0 ms (1.82×) | 355.0 ms (1.23×) | 289.9 ms (1.00×) | 290.1 ms (1.00×) | **289.4 ms (1.00×)** | **289.4 ms (1.00×)** | Parity (1.00×) |
| `gzip-16m` | `busybox gzip -c` (16 MiB) | 116.5 ms | 195.4 ms (1.68×) | 160.6 ms (1.38×) | 196.7 ms (1.69×)\* | 131.5 ms (1.13×) | 119.3 ms (1.02×) | **117.9 ms (1.01×)** | PRoot 1.65× faster (`=1`: 1.10×) |
| `python-loop` | Python 3 sieve + JSON | 26.3 ms | 74.5 ms (2.83×) | 60.1 ms (2.28×) | 27.8 ms (1.06×) | **27.4 ms (1.04×)** | 40.1 ms (1.52×) | 39.5 ms (1.50×) | **Appine 1.44× faster** |
| `lua-loop` | Lua 5.4 sieve + `table.sort` | 68.6 ms | 135.5 ms (1.97×) | 99.9 ms (1.46×) | 67.3 ms (0.98×) | **65.8 ms (0.96×)** | 71.7 ms (1.04×) | 69.8 ms (1.02×) | **Appine 1.06× faster** |
| `node-compute` | V8 JIT sieve + JSON | 56.3 ms | 110.2 ms (1.96×) | 94.7 ms (1.68×) | 64.8 ms (1.15×) | **61.5 ms (1.09×)** | 64.1 ms (1.14×) | 65.9 ms (1.17×) | Parity (1.02× vs `-l`, `=1`: 1.04×) |
| **Geomean** | | **1.00×** | **1.67×** | **1.36×** | **1.13×** | **1.03×** | **1.07×** | **1.07×** | **PRoot 1.06× faster (`=1`: Appine 1.04×)** |

*\*In Tier 3 default `auto` mode, `gzip-16m` invokes `/bin/busybox` and `bench-sort` shares its basename with coreutils `sort`, so both remain in Tier 1 DBT; under `APPINE_NATIVE_EXEC=1` they drop to `1.13×` and `1.01×`.*

*Compatibility & microbenchmark note*: The freestanding `bench-*` programs originally failed under PRoot 5.4.0 with `SIGBUS` due to PRoot's ELF loader mishandling a `FileSiz=0` `.bss`-only `PT_LOAD` segment; adding a 4-byte initialized `.data` pad and `-Wl,-z,max-page-size=4096` resolved the PRoot crash without making `.text` writable. Standalone `appine-bench --skip-tier0 --runs 5` at `fc315e4f` measured a **`1.02×`** Tier 3 geometric mean vs. **`1.19×`** Tier 2 and **`1.44×`** Tier 1 across the 5 integer benchmarks (`sha256` `0.99×`, `lz` `1.07×`, `sort` `1.02×`, `crc32` `0.97×`, `vm` `1.07×`).

---

### Group 2: Syscalls & Process Spawning (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | PRoot (no seccomp) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `sys-getpid` | 200k raw `SYS_getpid` | 24.1 ms | 8.8 ms (0.37×) | 8.5 ms (0.35×) | 0.8 ms (0.03×) | **0.7 ms (0.03×)** | 27.7 ms (1.15×) | 27.7 ms (1.15×) | 7889.7 ms (327.63×) | **Appine 36.1× faster** |
| `sys-clock` | 200k raw `clock_gettime` | 30.2 ms | 15.7 ms (0.52×) | 15.5 ms (0.51×) | **4.8 ms (0.16×)** | **4.8 ms (0.16×)** | 34.0 ms (1.12×) | 34.1 ms (1.13×) | 7908.7 ms (261.59×) | **Appine 7.0× faster** |
| `sys-stat` | 50k `fstatat` | 17.0 ms | 8.8 ms (0.52×) | **8.4 ms (0.49×)** | 16.1 ms (0.94×) | 15.6 ms (0.92×) | 2572.6 ms (151.13×) | 2681.8 ms (157.55×) | 2548.0 ms (149.69×) | **Appine 160× faster** (167× vs `-l`) |
| `sys-open-close` | 20k `openat` + `close` | 15.7 ms | **20.4 ms (1.30×)** | 20.8 ms (1.33×) | 25.5 ms (1.62×) | 27.3 ms (1.74×) | 587.6 ms (37.43×) | 597.2 ms (38.04×) | 1786.9 ms (113.83×) | **Appine 23.1× faster** (23.4× vs `-l`) |
| `sys-pipe-rw` | 50k 64 B pipe write+read | 17.2 ms | **10.0 ms (0.58×)** | 10.6 ms (0.61×) | 22.4 ms (1.30×) | 22.7 ms (1.32×) | 19.1 ms (1.11×) | 19.1 ms (1.11×) | 3985.4 ms (231.33×) | PRoot 1.17× faster (T1 1.91×) |
| `sys-spawn` | 200× `posix_spawn(/bin/true)` | 25.1 ms | **35.5 ms (1.41×)** | 36.1 ms (1.44×) | 52.1 ms (2.07×) | 95.5 ms (3.80×) | 118.8 ms (4.72×) | 117.9 ms (4.69×) | 282.2 ms (11.23×) | **Appine 2.28× faster** (`=1`: 1.24×) |
| `sys-fork-cow` | 100× `fork` (16 MiB dirty) | 7.5 ms | **14.4 ms (1.92×)** | 19.6 ms (2.60×) | 31.3 ms (4.16×) | 28.4 ms (3.77×) | 15.3 ms (2.03×) | 16.1 ms (2.13×) | 41.6 ms (5.52×) | PRoot 2.05× faster (T1 1.06×) |
| `sh-spawn-100` | 100× `/bin/true` in `sh` | 16.5 ms | 24.7 ms (1.50×) | **23.2 ms (1.41×)** | 26.3 ms (1.60×) | 75.0 ms (4.55×) | 68.8 ms (4.18×) | 69.0 ms (4.19×) | — | **Appine 2.61× faster** (2.62× vs `-l`) |
| `sh-pipe-50` | 50× `cat /etc/services \| wc -l` | 18.2 ms | 32.5 ms (1.78×) | **25.8 ms (1.42×)** | 34.7 ms (1.90×) | 79.0 ms (4.33×) | 72.2 ms (3.96×) | 72.7 ms (3.99×) | — | **Appine 2.08× faster** (2.10× vs `-l`) |
| **Geomean** | | **1.00×** | **0.93×** | **0.93×** | **0.86×** | **1.13×** | **4.77×** | **4.83×** | — | **Appine 5.55× faster** (5.62× vs `-l`) |

*Note*: Comparing `appine-t3` (`auto`) against `appine-t3-all` (`=1`) shows both the effect of Phase 1–7 startup optimizations (bringing forced-native `sys-spawn` down from `16.55×` to **`3.80×`**, beating PRoot by 1.24×) and why `auto` keeps shells and coreutils in Tier 1 (`sh-spawn-100` `1.60×`, `sh-pipe-50` `1.90×`).

---

### Group 3: Filesystem, Directory Trees & Git (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `fsbench-create` | Create 500× 4 KiB files | 4.0 ms | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | 15.0 ms (3.75×) | 23.0 ms (5.75×) | **Appine 1.67× faster** (2.6× vs `-l`) |
| `fsbench-replace` | 500× temp write + `rename` | 13.0 ms | 30.0 ms (2.31×) | 30.0 ms (2.31×) | 30.0 ms (2.31×) | **26.0 ms (2.00×)** | 64.0 ms (4.92×) | 65.0 ms (5.00×) | **Appine 2.13× faster** (2.2× vs `-l`) |
| `fsbench-fsync` | 500× write + `fsync` | 152.0 ms | 470.0 ms (3.09×) | 432.0 ms (2.84×) | 401.0 ms (2.64×) | 352.0 ms (2.32×) | 191.0 ms (1.26×) | **186.0 ms (1.22×)** | PRoot 2.10× faster |
| `fsbench-rm` | Unlink 1000 files | 5.0 ms | **8.0 ms (1.60×)** | **8.0 ms (1.60×)** | 9.0 ms (1.80×) | 9.0 ms (1.80×) | 30.0 ms (6.00×) | 52.0 ms (10.40×) | **Appine 3.33× faster** (5.8× vs `-l`) |
| `find-usr` | `find /usr -type f \| wc -l` | 19.8 ms | 24.6 ms (1.24×) | 24.9 ms (1.26×) | 25.3 ms (1.27×) | **22.3 ms (1.12×)** | 805.0 ms (40.55×) | 836.0 ms (42.12×) | **Appine 31.8× faster** (33.0× vs `-l`) |
| `tar-cp-rm` | `tar cf+xf`, `cp -r`, `rm -rf` (1,023 files) | 144.3 ms | 365.5 ms (2.53×) | 368.2 ms (2.55×) | **358.4 ms (2.48×)** | 382.8 ms (2.65×) | 3212.0 ms (22.26×) | 3503.0 ms (24.27×) | **Appine 8.96× faster** (9.8× vs `-l`) |
| `git-status` | `git status` (1,023-file repo) | 2.6 ms | **4.0 ms (1.54×)** | 5.0 ms (1.94×) | 5.9 ms (2.29×) | 6.3 ms (2.45×) | 55.7 ms (21.63×) | 58.2 ms (22.59×) | **Appine 9.44× faster** (9.9× vs `-l`) |
| `git-grep` | `git grep -c "fn "` (1,023-file repo) | 24.7 ms | **35.2 ms (1.43×)** | 48.0 ms (1.94×) | 41.6 ms (1.68×) | 39.8 ms (1.61×) | 54.1 ms (2.19×) | 54.3 ms (2.20×) | **Appine 1.30× faster** (`=1`: 1.36×) |
| **Geomean** | | **1.00×** | **1.91×** | **2.03×** | **2.04×** | **1.96×** | **7.03×** | **8.10×** | **Appine 3.45× faster** (4.0× vs `-l`) |

*Note on `fsbench-fsync`*: `seccomp` bypasses `fsync`, keeping PRoot at ~1.22–1.26× native, while Appine flushes both the backing object file and the SQLite WAL for crash consistency.

---

### Group 4: Real-World Mixed Developer Workloads (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `gcc-compile-j1` | `gcc -O2 -c` 15 C files (27.8k LOC), serial | 13219.1 ms | 35579.6 ms (2.69×) | 25426.9 ms (1.92×) | 13390.1 ms (1.01×) | 13075.6 ms (0.99×) | **12905.3 ms (0.98×)** | 12919.1 ms (0.98×) | Parity (1.04×; `=1`: 1.01×) |
| `gcc-compile-j4` | Same, `xargs -P4` | 3674.6 ms | 10584.7 ms (2.88×) | 7997.4 ms (2.18×) | 3810.4 ms (1.04×) | 3788.8 ms (1.03×) | 3730.3 ms (1.02×) | **3718.4 ms (1.01×)** | Parity (1.02×) |
| `gcc-compile-j8` | Same, `xargs -P8` | 2484.5 ms | 7309.1 ms (2.94×) | 5791.0 ms (2.33×) | 2638.7 ms (1.06×) | 2623.4 ms (1.06×) | 2593.0 ms (1.04×) | **2563.0 ms (1.03×)** | Parity (1.02×) |
| `go-build` | Cold `go build` (`net/http`, `json`, `sha256`) | 3406.5 ms | 9282.1 ms (2.72×) | 6870.7 ms (2.02×) | 4949.5 ms (1.45×) | **4910.2 ms (1.44×)** | **ERR** (`ENOENT`) | **ERR** (`ENOENT`) | **Appine only** |
| `node-startup` | `node -e 'console.log(1+1)'` | 28.6 ms | 62.7 ms (2.19×) | 56.8 ms (1.98×) | **35.9 ms (1.25×)** | 38.3 ms (1.34×) | 41.0 ms (1.43×) | 42.7 ms (1.49×) | **Appine 1.14× faster** (1.19× vs `-l`) |
| `sqlite-mem` | SQLite 15k rows + index + queries (`:memory:`) | 15.2 ms | 35.2 ms (2.32×) | 22.9 ms (1.51×) | **15.8 ms (1.04×)** | 15.9 ms (1.05×) | 16.0 ms (1.05×) | **15.8 ms (1.04×)** | Parity (1.01×) |
| `sqlite-file` | Same, file-backed DB | 18.8 ms | 43.7 ms (2.32×) | 33.7 ms (1.79×) | 26.4 ms (1.40×) | 27.2 ms (1.45×) | 22.9 ms (1.22×) | **22.8 ms (1.21×)** | PRoot 1.15× faster |
| `java-startup` | OpenJDK 21 `Hello` | 24.0 ms | 71.6 ms (2.98×) | 71.5 ms (2.98×) | **26.9 ms (1.12×)** | 28.5 ms (1.19×) | 30.5 ms (1.27×) | 35.7 ms (1.49×) | **Appine 1.13× faster** (1.33× vs `-l`) |
| **Geomean (excl. `go-build`)** | | **1.00×** | **2.62×** | **2.05×** | **1.16×** | **1.18×** | **1.13×** | **1.16×** | **Parity vs `-l` (1.00×; PRoot 1.03×)** |

*`go-build` failure analysis*: Under upstream PRoot 5.4.0 (both with and without seccomp), Go 1.26.9's `go build` fails when spawning `/usr/lib/go/pkg/tool/linux_arm64/compile` and `asm` (`no such file or directory`), even though invoking `compile -V` directly under PRoot succeeds. This stems from Go's `vfork` + child stack handling colliding with PRoot's stack-based path rewriting.

---

### Group 5: Host Resource Usage & Attribution (`GNU /usr/bin/time -v`)

| Workload | Metric | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3)\* | PRoot (seccomp) | PRoot (`-l`) |
|---|---|---:|---:|---:|---:|---:|---:|
| `bench-lz` | User / Sys CPU | 0.24s / 0.00s | 0.48s / 0.00s | 0.35s / 0.00s | *host only* | 0.24s / 0.00s | 0.24s / 0.00s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 125 / 18.9 MB | 112 / 21.3 MB | *103 / 9.3 MB* | 45 / 0.8 MB | 45 / 0.8 MB |
| `sys-stat` (50k) | User / Sys CPU | 0.00s / 0.01s | 0.01s / 0.00s | 0.01s / 0.00s | *0.01s / 0.00s* | 0.20s / 1.44s | 0.21s / 1.59s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 90 / 20.2 MB | 93 / 19.8 MB | *95 / 9.6 MB* | **200,040** / 0.8 MB | **200,035** / 0.8 MB |
| `tar-cp-rm` | User / Sys CPU | 0.02s / 0.11s | 0.23s / 0.13s | 0.26s / 0.12s | 0.20s / 0.17s | 0.27s / 1.99s | 0.39s / 2.01s |
| | Voluntary CS / Max RSS\* | 13 / 1.2 MB | 286 / 47.5 MB | 264 / 39.2 MB | 281 / 47.7 MB | **185,296** / 1.1 MB | **199,933** / 1.1 MB |
| `gcc-compile-j4` | User / Sys CPU | 11.82s / 2.08s | 35.47s / 2.11s | 27.02s / 2.28s | *host only* | 11.80s / 2.23s | 11.79s / 2.18s |
| | Voluntary CS / Max RSS\* | 202 / 147.5 MB\* | 13,766 / 542.9 MB\* | 8,740 / 599.9 MB\* | *2,748 / 81.5 MB* | 15,369 / 147.6 MB\* | 15,419 / 147.5 MB\* |
| `git-status` (20×) | User / Sys CPU | 0.03s / 0.01s | 0.08s / 0.01s | 0.08s / 0.02s | *0.08s / 0.02s* | 0.13s / 0.83s | 0.17s / 0.84s |
| | Voluntary CS / Max RSS\* | 78 / 3.6 MB | 322 / 82.3 MB | 310 / 49.1 MB | *678 / 64.4 MB* | **74,669** / 3.4 MB | **74,779** / 3.4 MB |

*\*RSS & Tier 3 accounting caveat*: Linux `getrusage(RUSAGE_CHILDREN)` reports the maximum RSS of the **single largest child process**, not the aggregate across concurrent children. On `gcc-compile-j4`, Appine Tier 1 (`542.9 MB`) and Tier 2 (`599.9 MB`) reflect the **combined** peak RSS of all 4 parallel `gcc` processes plus Appine's code cache, persistent `.dbt` templates, and SQLite store inside one host process, whereas Native (`147.5 MB`) and PRoot (`147.6 MB`) report only one `gcc` worker. On Tier 3, the `--zygote` spawner sets `SIGCHLD = SIG_IGN | SA_NOCLDWAIT`, so `GNU /usr/bin/time -v` only observes the `appine-run` host process and misses detached native helper CPU/RSS (e.g., `res-gcc-j4` shows host-only `0.20s` user / `81.5 MB` RSS). Because Tier 3 skips DBT code caches altogether, true whole-process-tree `Pss` (host + `--zygote` + all active helpers) is substantially **lower** than Tier 1/2 on large multi-process apps — e.g., `-49%` vs Tier 1 / `-41%` vs Tier 2 on headless Debian Chromium (`570.9 MiB` vs `1,129.0` / `963.1 MiB`) and `-40%` vs Tier 1 / `-32%` vs Tier 2 on VS Code (`1,714.6 MiB` vs `2,868.0` / `2,527.1 MiB`); see [tier3-native-exec-readiness.md](tier3-native-exec-readiness.md) for full whole-tree measurements.

**Why each side behaves this way:**
- **PRoot's bottleneck**: Every path-bearing syscall triggers `ptrace` entry/exit stops (`~4` voluntary context switches per `stat()` → `200,040` switches for 50k `stat` calls, burning `1.44s` kernel + `0.20s` tracer user CPU vs `0.01s` total in Appine). Adding `-l` (`--link2symlink`) adds extra `lstat`/symlink checks on `unlink`/`stat`, worsening `fsbench-rm` from `6.0×` to `10.4×`.
- **Appine Tier 1 vs. Tier 2 vs. Tier 3**: Tier 1 runs translated code with inline soft-MMU TLB checks (`35.47s` user CPU on `gcc-compile-j4`). Tier 2 replaces per-access TLB probes with a masked base-plus-offset load/store against a mirrored host arena window (`27.02s` user CPU, `-24%`). Tier 3 eliminates instruction translation completely for native-eligible binaries via a `< 256 GiB` IP-filtered `seccomp-bpf` sandbox, pre-patched PIC Fast-SVC `.text` trampolines, helper-local memory/futex/vDSO-clock syscalls, and shared-memory RPC to `core/kernel`, reaching native compute speed (`1.01–1.06×` on `gcc`) while cutting whole-tree memory footprint by eliminating DBT code caches.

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
