# Appine vs. PRoot Performance Benchmark (Route A: ARM64 Linux)

> **Date**: 2026-12-30
> **Branch / Appine revision**: `develop` (`fc315e4f`, release build with Tier 1 / Tier 2 Direct Arena / Tier 3 Native Execution)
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
| **Pure CPU & Compute** (9 tests, geomean) | 1.00× | 1.67× | 1.39× | 1.15× (`1.05×`\*) | **1.07×** | 1.08× | **Tier 3 (`=1`: 1.05×) / PRoot (1.07×)** |
| **Syscalls & Process Spawning** (9 tests, geomean) | 1.00× | **0.99×** | 1.02× | 1.22× | 4.77× | 4.84× | **Appine (~3.9×–4.9× faster)** |
| **Filesystem, Trees & Git** (8 tests, geomean) | 1.00× | 1.94× | **1.91×** | 2.15× | 6.94× | 7.90× | **Appine (~3.2×–4.1× faster; 6–32× on `git`/`tar`/`find`)** |
| **Compute-Heavy Dev Builds** (7 tests, geomean) | 1.00× | 2.59× | 2.03× | 1.28× | **1.13×** | 1.14× | **Near parity (`gcc` 0.99–1.05×; PRoot fails `go build`)** |
| **Cold Process Startup** (3 tests, geomean) | 1.00× | 14.10× | 14.01× | 12.28× (`9.57×`\*) | 2.67× | **2.43×** | **PRoot (~5.1× faster than Tier 3 `auto`)** |

*\*Tier 3 numbers show the default `APPINE_NATIVE_EXEC=auto` mode; values in parentheses (`1.05×` compute, `9.57×` cold start) show `APPINE_NATIVE_EXEC=1` (all binaries forced native).*

**Key takeaways:**
1. **Tier 3 closes the compute and compilation gap with native ARM64 Linux and PRoot**: relative to Tier 1, Tier 3 (`auto`) cuts the Dev Builds geomean from `2.59×` to **`1.28×`** (and Pure CPU from `1.67×` to **`1.15×`**, or **`1.05×`** with `APPINE_NATIVE_EXEC=1`, beating PRoot's `1.07–1.08×`). C compilation (`gcc -O2 -j1/-j4/-j8`) drops to **`0.99× / 1.02× / 1.05×`** native (matching PRoot within 1–3%), `lua-loop` sits at **`0.99×`**, `node-compute` drops from `1.88×` to **`1.13×`**, `python-loop` drops from `2.97×` to **`1.18×`** (beating PRoot's `1.57–1.63×` by **1.33–1.38×**), `java-startup` drops from `2.92×` to **`1.36×`**, and standalone 5-program `appine-bench` drops to **`1.02×`** native.
2. **Tier 3 keeps Appine's decisive lead on syscalls, shell spawning, and file trees**: Tier 3's default `auto` policy keeps short-lived shells and coreutils in Tier 1 DBT while offloading compilers, language runtimes, and heavy tools to native helpers. As a result, Tier 3 stays **3.9×–4.0× faster** than PRoot on Syscalls & Process Spawning (`sh-spawn-100` `1.52×` vs `3.94×`, `sys-stat` **151×–157× faster**, `sys-open-close` **13× faster**) and **3.2×–3.7× faster** on Filesystem & Git (`find /usr` **30×–32× faster**, `tar + cp -r + rm -rf` **10× faster**, `git status` **6× faster**, `git grep` **1.2× faster**).
3. **Tier 2 (Direct Arena) remains the fastest single-process option**: without spawning helper processes, Tier 2 lowers the Pure CPU geomean from `1.67×` to **`1.39×`** (standalone `appine-bench` `1.19×`) and Dev Builds from `2.59×` to **`2.03×`**, while matching or beating Tier 1 on shell spawning (`sh-spawn-100` `1.38×`, `sh-pipe-50` `1.45×`) and `go build` (`2.02×`).
4. **Tier 3 `auto` trade-offs**:
   - In Alpine, `/bin/gzip` is BusyBox (in the `auto` lightweight list) and `bench-sort` shares its basename with coreutils `sort`, so both run in Tier 1 under `auto` (`1.69×` and `1.48×`) and drop to **`1.17×`** and **`1.01×`** under `APPINE_NATIVE_EXEC=1`.
   - Very short-lived native commands such as `git status` (`2.5 ms` native) pay `--zygote` helper spawn + dynamic linking + cross-process stat RPC overhead (`9.3 ms`, `3.69×` vs `4.5 ms` on Tier 1), though they remain ~6× faster than PRoot (`54.5–56.3 ms`).
   - `go build` (`2.10×`, `6.97 s` vs Tier 1 `8.80 s`, Tier 2 `6.71 s`) is bound more by Go's heavy syscall/spawn traffic across processes than by pure CPU, while PRoot 5.4.0 fails `go build` altogether.
5. **Appine beats native Linux on fast-path syscalls**: Tier 3's Fast-SVC immutable ID cache serves `sys-getpid` at **`0.03×`** native (`0.7 ms` vs `24.7 ms`), while Tier 1/2 beat native on `sys-getpid` (`0.35–0.38×`), `sys-clock` (`0.51–0.53×`), `sys-stat` (`0.52–0.67×`), and `sys-pipe-rw` (`0.56–0.58×`) by staying inside a single process without EL0→EL1 transitions.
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
| `cold-true` (`/bin/true`) | 0.5 ms | 14.6 ms (29.12×) | 14.7 ms (29.30×) | 14.7 ms (29.23×) | 10.4 ms (20.62×) | 1.8 ms (3.63×) | **1.7 ms (3.36×)** | PRoot 8.0× faster |
| `cold-sh` (`/bin/sh -c 'echo ok'`) | 0.6 ms | 16.7 ms (27.36×) | 16.8 ms (27.40×) | 16.5 ms (26.97×) | 11.3 ms (18.51×) | 2.3 ms (3.78×) | **1.9 ms (3.10×)** | PRoot 7.1× faster |
| `cold-node` (`node -e 'console.log(1+1)'`) | 28.4 ms | 99.9 ms (3.52×) | 97.3 ms (3.43×) | 66.8 ms (2.35×) | 65.3 ms (2.30×) | **39.3 ms (1.38×)** | **39.3 ms (1.38×)** | PRoot 1.7× faster |
| **Geomean** | **1.00×** | **14.10×** | **14.01×** | **12.28×** | **9.57×** | **2.67×** | **2.43×** | **PRoot 4.6× faster** |

*Note*: Appine's ~15–17 ms cold floor is paid once per `appine-run` startup (opening the SQLite store and initializing the kernel and DBT caches; `cold-node` drops by 33% on Tier 3 because Node skips DBT compilation). On Android, the app is a single persistent process, so in-session latency (Groups 1–4) reflects normal usage.

---

### Group 1: Pure CPU & Compute (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `bench-sha256` | 32-bit ALU (`4000` rounds) | 293.7 ms | 303.9 ms (1.03×) | 292.9 ms (1.00×) | 295.2 ms (1.01×) | 294.3 ms (1.00×) | 293.9 ms (1.00×) | **288.5 ms (0.98×)** | Parity (1.00×) |
| `bench-lz` | Loads, stores, branches (`160`) | 243.5 ms | 460.8 ms (1.89×) | 347.6 ms (1.43×) | 247.0 ms (1.01×) | **243.6 ms (1.00×)** | 245.7 ms (1.01×) | 245.4 ms (1.01×) | Parity (1.01×) |
| `bench-sort` | Unpredictable branches (`24`) | 322.9 ms | 477.8 ms (1.48×) | 387.1 ms (1.20×) | 477.6 ms (1.48×)\* | 327.2 ms (1.01×) | **323.5 ms (1.00×)** | 329.5 ms (1.02×) | Parity (`=1`: 1.01×) |
| `bench-crc32` | Table lookups (`2000`) | 313.9 ms | 329.4 ms (1.05×) | 318.6 ms (1.01×) | 321.5 ms (1.02×) | 317.2 ms (1.01×) | **315.0 ms (1.00×)** | 320.5 ms (1.02×) | Parity (1.02×) |
| `bench-vm` | Indirect branches (`8M`) | 299.1 ms | 539.8 ms (1.80×) | 361.2 ms (1.21×) | 295.6 ms (0.99×) | 295.6 ms (0.99×) | **295.0 ms (0.99×)** | 300.3 ms (1.00×) | Parity (1.00×) |
| `gzip-16m` | `busybox gzip -c` (16 MiB) | 118.6 ms | 198.6 ms (1.67×) | 165.8 ms (1.40×) | 200.3 ms (1.69×)\* | 139.3 ms (1.17×) | 120.2 ms (1.01×) | **120.1 ms (1.01×)** | PRoot 1.67× faster (`=1`: 1.16×) |
| `python-loop` | Python 3 sieve + JSON | 26.1 ms | 77.5 ms (2.97×) | 65.6 ms (2.52×) | **30.7 ms (1.18×)** | 31.1 ms (1.19×) | 41.0 ms (1.57×) | 42.5 ms (1.63×) | **Appine 1.33× faster** (1.38× vs `-l`) |
| `lua-loop` | Lua 5.4 sieve + `table.sort` | 70.5 ms | 136.5 ms (1.94×) | 107.6 ms (1.53×) | **69.5 ms (0.99×)** | 70.1 ms (1.00×) | 72.7 ms (1.03×) | 73.1 ms (1.04×) | **Appine 1.05× faster** |
| `node-compute` | V8 JIT sieve + JSON | 57.9 ms | 108.9 ms (1.88×) | 96.8 ms (1.67×) | 65.5 ms (1.13×) | 63.2 ms (1.09×) | **63.0 ms (1.09×)** | 63.9 ms (1.10×) | Parity (1.04×; `=1`: 1.00×) |
| **Geomean** | | **1.00×** | **1.67×** | **1.39×** | **1.15×** | **1.05×** | **1.07×** | **1.08×** | **PRoot 1.07× faster (`=1`: Appine 1.02×)** |

*\*In Tier 3 default `auto` mode, `gzip-16m` invokes `/bin/busybox` and `bench-sort` shares its basename with coreutils `sort`, so both remain in Tier 1 DBT; under `APPINE_NATIVE_EXEC=1` they drop to `1.17×` and `1.01×`.*

*Compatibility & microbenchmark note*: The freestanding `bench-*` programs originally failed under PRoot 5.4.0 with `SIGBUS` due to PRoot's ELF loader mishandling a `FileSiz=0` `.bss`-only `PT_LOAD` segment; adding a 4-byte initialized `.data` pad and `-Wl,-z,max-page-size=4096` resolved the PRoot crash without making `.text` writable. Standalone `appine-bench --skip-tier0 --runs 5` at `fc315e4f` measured a **`1.02×`** Tier 3 geometric mean vs. **`1.19×`** Tier 2 and **`1.44×`** Tier 1 across the 5 integer benchmarks (`sha256` `0.99×`, `lz` `1.07×`, `sort` `1.02×`, `crc32` `0.97×`, `vm` `1.07×`).

---

### Group 2: Syscalls & Process Spawning (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | PRoot (no seccomp) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `sys-getpid` | 200k raw `SYS_getpid` | 24.7 ms | 9.4 ms (0.38×) | 8.7 ms (0.35×) | **0.7 ms (0.03×)** | **0.7 ms (0.03×)** | 27.9 ms (1.13×) | 28.0 ms (1.14×) | 7991.5 ms (324.1×) | **Appine 39.4× faster** |
| `sys-clock` | 200k raw `clock_gettime` | 30.3 ms | **15.4 ms (0.51×)** | 16.0 ms (0.53×) | 41.1 ms (1.36×) | 42.0 ms (1.39×) | 35.2 ms (1.16×) | 34.7 ms (1.15×) | 8347.2 ms (275.9×) | PRoot 1.17× faster (T1 2.28×) |
| `sys-stat` | 50k `fstatat` | 17.2 ms | **9.0 ms (0.52×)** | 11.5 ms (0.67×) | 17.9 ms (1.04×) | 19.3 ms (1.12×) | 2698.8 ms (156.5×) | 2809.1 ms (162.9×) | 2664.6 ms (154.5×) | **Appine 151× faster** (157× vs `-l`) |
| `sys-open-close` | 20k `openat` + `close` | 16.2 ms | **39.9 ms (2.47×)** | 40.9 ms (2.53×) | 49.6 ms (3.07×) | 51.0 ms (3.16×) | 629.5 ms (39.0×) | 646.2 ms (40.0×) | 1889.7 ms (116.9×) | **Appine 12.7× faster** (13.0× vs `-l`) |
| `sys-pipe-rw` | 50k 64 B pipe write+read | 17.9 ms | 10.4 ms (0.58×) | **10.0 ms (0.56×)** | 57.3 ms (3.20×) | 51.4 ms (2.87×) | 19.5 ms (1.09×) | 19.5 ms (1.09×) | 4206.1 ms (234.9×) | PRoot 2.94× faster (T2 1.95×) |
| `sys-spawn` | 200× `posix_spawn(/bin/true)` | 24.3 ms | 35.9 ms (1.48×) | **35.8 ms (1.47×)** | 50.2 ms (2.06×) | 402.2 ms (16.55×) | 125.0 ms (5.14×) | 122.7 ms (5.05×) | 287.6 ms (11.8×) | **Appine 2.49× faster** |
| `sys-fork-cow` | 100× `fork` (16 MiB dirty) | 8.2 ms | **13.2 ms (1.61×)** | 19.3 ms (2.34×) | 22.1 ms (2.69×) | 24.5 ms (2.98×) | 15.5 ms (1.89×) | 16.2 ms (1.97×) | 44.5 ms (5.4×) | PRoot 1.42× faster (T1 1.17×) |
| `sh-spawn-100` | 100× `/bin/true` in `sh` | 18.2 ms | 27.6 ms (1.52×) | **25.1 ms (1.38×)** | 27.7 ms (1.52×) | 214.1 ms (11.79×) | 70.5 ms (3.88×) | 71.6 ms (3.94×) | — | **Appine 2.55× faster** (2.59× vs `-l`) |
| `sh-pipe-50` | 50× `cat /etc/services \| wc -l` | 18.6 ms | 34.1 ms (1.83×) | **27.1 ms (1.45×)** | 34.2 ms (1.84×) | 155.0 ms (8.31×) | 73.0 ms (3.91×) | 74.5 ms (4.00×) | — | **Appine 2.13× faster** (2.18× vs `-l`) |
| **Geomean** | | **1.00×** | **0.99×** | **1.02×** | **1.22×** | **2.32×** | **4.77×** | **4.84×** | — | **Appine 3.91× faster** (3.97× vs `-l`) |

*Note*: Comparing `appine-t3` (`auto`) against `appine-t3-all` (`=1`) shows why `auto` keeps shells and coreutils in Tier 1: spawning `/bin/true` or `sh` pipelines in-process stays at `1.52×` / `1.84×`, whereas forcing every `/bin/true` through a native helper process costs `11.79×` / `8.31×`.

---

### Group 3: Filesystem, Directory Trees & Git (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `fsbench-create` | Create 500× 4 KiB files | 4.0 ms | 10.0 ms (2.50×) | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | **9.0 ms (2.25×)** | 14.0 ms (3.50×) | 22.0 ms (5.50×) | **Appine 1.56× faster** (2.4× vs `-l`) |
| `fsbench-replace` | 500× temp write + `rename` | 13.0 ms | 32.0 ms (2.46×) | 28.0 ms (2.15×) | 28.0 ms (2.15×) | **26.0 ms (2.00×)** | 65.0 ms (5.00×) | 66.0 ms (5.08×) | **Appine 2.32× faster** (2.4× vs `-l`) |
| `fsbench-fsync` | 500× write + `fsync` | 132.0 ms | 406.0 ms (3.08×) | 284.0 ms (2.15×) | 340.0 ms (2.58×) | 410.0 ms (3.11×) | 172.0 ms (1.30×) | **142.0 ms (1.08×)** | PRoot 1.98× faster |
| `fsbench-rm` | Unlink 1000 files | 5.0 ms | **8.0 ms (1.60×)** | **8.0 ms (1.60×)** | 9.0 ms (1.80×) | 9.0 ms (1.80×) | 29.0 ms (5.80×) | 51.0 ms (10.20×) | **Appine 3.22× faster** (5.7× vs `-l`) |
| `find-usr` | `find /usr -type f \| wc -l` | 22.5 ms | **25.1 ms (1.11×)** | 27.3 ms (1.21×) | 27.1 ms (1.20×) | 28.5 ms (1.26×) | 814.1 ms (36.11×) | 855.1 ms (37.93×) | **Appine 30.0× faster** (31.6× vs `-l`) |
| `tar-cp-rm` | `tar cf+xf`, `cp -r`, `rm -rf` (1,023 files) | 135.7 ms | 336.4 ms (2.48×) | **330.0 ms (2.43×)** | 334.5 ms (2.46×) | 392.9 ms (2.89×) | 3268.3 ms (24.08×) | 3496.8 ms (25.77×) | **Appine 9.77× faster** (10.5× vs `-l`) |
| `git-status` | `git status` (1,023-file repo) | 2.5 ms | **4.5 ms (1.78×)** | 4.7 ms (1.86×) | 9.3 ms (3.69×) | 12.1 ms (4.80×) | 54.5 ms (21.70×) | 56.3 ms (22.41×) | **Appine 5.89× faster** (6.1× vs `-l`) |
| `git-grep` | `git grep -c "fn "` (1,023-file repo) | 24.9 ms | **33.6 ms (1.35×)** | 48.2 ms (1.93×) | 45.5 ms (1.83×) | 46.2 ms (1.85×) | 53.6 ms (2.15×) | 56.6 ms (2.27×) | **Appine 1.18× faster** (1.24× vs `-l`) |
| **Geomean** | | **1.00×** | **1.94×** | **1.91×** | **2.15×** | **2.31×** | **6.94×** | **7.90×** | **Appine 3.23× faster** (3.7× vs `-l`) |

*Note on `fsbench-fsync`*: `seccomp` bypasses `fsync`, keeping PRoot at ~1.08–1.30× native, while Appine flushes both the backing object file and the SQLite WAL for crash consistency.

---

### Group 4: Real-World Mixed Developer Workloads (Warm Session)

| Benchmark | Workload | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | Tier 3 (`=1`) | PRoot (seccomp) | PRoot (`-l`) | Tier 3 vs. PRoot |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `gcc-compile-j1` | `gcc -O2 -c` 15 C files (27.8k LOC), serial | 13512.5 ms | 37771.1 ms (2.80×) | 27256.3 ms (2.02×) | 13378.8 ms (0.99×) | 13399.2 ms (0.99×) | 13115.8 ms (0.97×) | **13114.6 ms (0.97×)** | Parity (1.02×) |
| `gcc-compile-j4` | Same, `xargs -P4` | 3669.4 ms | 10362.8 ms (2.82×) | 7674.9 ms (2.09×) | 3734.2 ms (1.02×) | 3770.8 ms (1.03×) | **3708.1 ms (1.01×)** | 3715.8 ms (1.01×) | Parity (1.01×) |
| `gcc-compile-j8` | Same, `xargs -P8` | 2457.8 ms | 6889.8 ms (2.80×) | 5619.4 ms (2.29×) | 2576.6 ms (1.05×) | 2583.9 ms (1.05×) | 2509.7 ms (1.02×) | **2498.1 ms (1.02×)** | Parity (1.03×) |
| `go-build` | Cold `go build` (`net/http`, `json`, `sha256`) | 3323.2 ms | 8799.7 ms (2.65×) | **6712.3 ms (2.02×)** | 6968.9 ms (2.10×) | 7004.5 ms (2.11×) | **ERR** (`ENOENT`) | **ERR** (`ENOENT`) | **Appine only** |
| `node-startup` | `node -e 'console.log(1+1)'` | 27.7 ms | 61.5 ms (2.22×) | 53.9 ms (1.95×) | 39.9 ms (1.44×) | 41.2 ms (1.49×) | 39.4 ms (1.42×) | **39.3 ms (1.42×)** | Parity (1.01×) |
| `sqlite-mem` | SQLite 15k rows + index + queries (`:memory:`) | 14.5 ms | 34.5 ms (2.38×) | 23.3 ms (1.61×) | 17.9 ms (1.23×) | 19.7 ms (1.36×) | 16.1 ms (1.11×) | **15.9 ms (1.09×)** | PRoot 1.11× faster |
| `sqlite-file` | Same, file-backed DB | 19.2 ms | 42.5 ms (2.21×) | 31.2 ms (1.62×) | 25.7 ms (1.34×) | 32.2 ms (1.68×) | **22.9 ms (1.19×)** | 23.4 ms (1.22×) | PRoot 1.12× faster |
| `java-startup` | OpenJDK 21 `Hello` | 23.6 ms | 69.1 ms (2.92×) | 68.5 ms (2.90×) | 32.2 ms (1.36×) | 31.2 ms (1.32×) | **29.4 ms (1.24×)** | 30.5 ms (1.29×) | PRoot 1.09× faster |
| **Geomean (excl. `go-build`)** | | **1.00×** | **2.59×** | **2.03×** | **1.28×** | **1.33×** | **1.13×** | **1.14×** | **PRoot 1.13× faster** |

*`go-build` failure analysis*: Under upstream PRoot 5.4.0 (both with and without seccomp), Go 1.26.9's `go build` fails when spawning `/usr/lib/go/pkg/tool/linux_arm64/compile` and `asm` (`no such file or directory`), even though invoking `compile -V` directly under PRoot succeeds. This stems from Go's `vfork` + child stack handling colliding with PRoot's stack-based path rewriting.

---

### Group 5: Host Resource Usage & Attribution (`GNU /usr/bin/time -v`)

| Workload | Metric | Native | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3)\* | PRoot (seccomp) | PRoot (`-l`) |
|---|---|---:|---:|---:|---:|---:|---:|
| `bench-lz` | User / Sys CPU | 0.24s / 0.00s | 0.46s / 0.00s | 0.33s / 0.01s | *host only* | 0.24s / 0.00s | 0.24s / 0.00s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 119 / 19.1 MB | 104 / 21.4 MB | *103 / 9.3 MB* | 45 / 0.8 MB | 45 / 0.8 MB |
| `sys-stat` (50k) | User / Sys CPU | 0.00s / 0.01s | 0.01s / 0.00s | 0.01s / 0.00s | *0.02s / 0.00s* | 0.26s / 1.34s | 0.23s / 1.48s |
| | Voluntary CS / Max RSS\* | 1 / 1.2 MB | 89 / 19.9 MB | 90 / 20.0 MB | *94 / 9.4 MB* | **200,039** / 0.8 MB | **200,038** / 0.8 MB |
| `tar-cp-rm` | User / Sys CPU | 0.01s / 0.11s | 0.23s / 0.13s | 0.25s / 0.11s | 0.23s / 0.13s | 0.44s / 1.80s | 0.36s / 2.05s |
| | Voluntary CS / Max RSS\* | 14 / 1.2 MB | 283 / 48.2 MB | 260 / 37.1 MB | 266 / 48.8 MB | **185,316** / 1.1 MB | **199,936** / 1.1 MB |
| `gcc-compile-j4` | User / Sys CPU | 11.76s / 2.09s | 35.66s / 1.94s | 26.28s / 2.20s | *host only* | 11.48s / 2.35s | 11.66s / 2.33s |
| | Voluntary CS / Max RSS\* | 195 / 147.6 MB\* | 13,624 / 551.8 MB\* | 7,752 / 594.8 MB\* | *2,817 / 80.8 MB* | 15,333 / 147.6 MB\* | 15,389 / 147.5 MB\* |
| `git-status` (20×) | User / Sys CPU | 0.03s / 0.01s | 0.07s / 0.02s | 0.08s / 0.02s | *0.07s / 0.03s* | 0.16s / 0.81s | 0.23s / 0.80s |
| | Voluntary CS / Max RSS\* | 73 / 3.5 MB | 311 / 83.0 MB | 348 / 50.3 MB | *1,101 / 64.5 MB* | **74,934** / 3.4 MB | **75,523** / 3.4 MB |

*\*RSS & Tier 3 accounting caveat*: Linux `getrusage(RUSAGE_CHILDREN)` reports the maximum RSS of the **single largest child process**, not the aggregate across concurrent children. On `gcc-compile-j4`, Appine Tier 1 (`551.8 MB`) and Tier 2 (`594.8 MB`) reflect the **combined** peak RSS of all 4 parallel `gcc` processes plus Appine's code cache, persistent `.dbt` templates, and SQLite store inside one host process, whereas Native (`147.6 MB`) and PRoot (`147.6 MB`) report only one `gcc` worker. On Tier 3, the `--zygote` spawner sets `SIGCHLD = SIG_IGN | SA_NOCLDWAIT`, so `GNU /usr/bin/time -v` only observes the `appine-run` host process and misses detached native helper CPU/RSS (e.g., `res-gcc-j4` shows host-only `0.15s` user / `80.8 MB` RSS). Because Tier 3 skips DBT code caches altogether, true whole-process-tree `Pss` (host + `--zygote` + all active helpers) is substantially **lower** than Tier 1/2 on large multi-process apps — e.g., `-49%` vs Tier 1 / `-41%` vs Tier 2 on headless Debian Chromium (`570.9 MiB` vs `1,129.0` / `963.1 MiB`) and `-40%` vs Tier 1 / `-32%` vs Tier 2 on VS Code (`1,714.6 MiB` vs `2,868.0` / `2,527.1 MiB`); see [tier3-native-exec-readiness.md](tier3-native-exec-readiness.md) for full whole-tree measurements.

**Why each side behaves this way:**
- **PRoot's bottleneck**: Every path-bearing syscall triggers `ptrace` entry/exit stops (`~4` voluntary context switches per `stat()` → `200,039` switches for 50k `stat` calls, burning `1.34s` kernel + `0.26s` tracer user CPU vs `0.01–0.02s` total in Appine). Adding `-l` (`--link2symlink`) adds extra `lstat`/symlink checks on `unlink`/`stat`, worsening `fsbench-rm` from `5.8×` to `10.2×`.
- **Appine Tier 1 vs. Tier 2 vs. Tier 3**: Tier 1 runs translated code with inline soft-MMU TLB checks (`35.66s` user CPU on `gcc-compile-j4`). Tier 2 replaces per-access TLB probes with a masked base-plus-offset load/store against a mirrored host arena window (`26.28s` user CPU, `-26%`). Tier 3 eliminates instruction translation completely for native-eligible binaries via a `< 256 GiB` IP-filtered `seccomp-bpf` sandbox, Fast-SVC `.text` trampolines, helper-local memory/futex/clock syscalls, and shared-memory RPC to `core/kernel`, reaching native compute speed (`0.99–1.05×` on `gcc`) while cutting whole-tree memory footprint by eliminating DBT code caches.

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
