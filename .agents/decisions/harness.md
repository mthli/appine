# Run and test harness (harness) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: harness"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60). D1–D8 were seeded by hand from the design doc §13.3
> and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite commits.

## Constraint index (compressed active decisions)

> Full text of D1, D3–D6, D8, D11, D12, D14–D17, D20, D21: `git show 248d79f637c8f05dadc6ef9fdb0733c568c6a468:.claude/decisions/harness.md`

- **D1** — Each `tests/diff` case must print byte-identical output (stderr merged, exit code appended) in a docker container built from the store's own files and under `appine-run`, itself in a container so both sides share the network setup; behaviour that changes with the host kernel version is not compared, and scripts normalise addresses, pids and random markers themselves (round 09)
- **D3** — `-j` lanes (4 on macOS, 1 on Linux hosts and CI) each run on a copy-on-write clone of the store, slowest cases first, and the clones must be rebuilt with `-r` after packages are added to the main store (round 178)
- **D4** — `scripts/ltp` keeps its store on the VM-local `appine-ltp` volume (`LTP_STORE` overrides it), because eight `appine-run`s committing to one store through virtiofs outwaited SQLite's busy timeout and got `EIO` (round 178)
- **D5** — `appine-run` enables the kernel's `borrow-check` by default, and difftest, LTP and the survey treat `appine: internal error` on stderr as a failed case, a `BUG` or a counted line, so measurements with the default build include the check (`--no-default-features` removes it) (round 89)
- **D6** — Integration tests skip without a rootfs tarball or `musl-gcc` unless `APPINE_REQUIRE_ROOTFS=1` / `APPINE_REQUIRE_MUSL=1`, which CI sets so that a missing one fails (rounds 03, 04)
- **D8** — `tests/crash` checks store durability by dropping writes on a dm-flakey device (or killing the process) against a native control run; it needs root, loop devices and dm-flakey in the VM, so it runs by hand, not in CI (rounds 190, 198)
- **D11** — Where Linux 6.1 differs from the native kernel the differential tests run on (unprivileged TIOCSTI), a `tests/guest` program runs on both tiers through `rootfs_programs` and the differential case keeps only what both kernels share (ef5f836)
- **D12** — difftest counts every requested case without an ok or FAIL line as a failed "no result", fails a group name without a script and starts lanes by the script's absolute path, so a lane printing a malformed report line fails its case (1f93e3d)
- **D14** — Cases check only what Linux guarantees: they count processes with the shell's own glob (`set -- /proc/[0-9]*`) rather than a pipeline that races, accept independent answers (DNS A and AAAA) in either order, wait up to 5 s for asynchronous effects such as a joined thread's `/proc/<tid>` going, and read a pipe written by several commands until EOF (404a804, fe4bb2b, c11c1db, 093cb96)
- **D15** — Test files keep their tests in order with a single-use helper after its test and shared helpers after all tests in run order (tests/bench puts `main` right after the types), and helpers appended above the tests drift from this order (50f9284)
- **D16** — rust-analyzer is a component in rust-toolchain.toml and scripts/dev.Dockerfile installs the same rustup components, so a component added to one list but not the other is downloaded again by every `scripts/dev` call (503022d)
- **D17** — scripts/ltp runs LTP's device tests on tmpfs over loop devices (`LTP_DEV_FS_TYPE=tmpfs`, kernel/vfs D21) and `tests/diff/loop.sh` makes its own nodes and waits for autoclear; each test fallocates a sparse 300 MB file in the store's `/tmp`, and the native side sharing the host's loop devices is flaky (recorded in `docs/milestones.md`) (a26c8b4)
- **D20** — difftest, ltp and survey choose Alpine tarballs with `sort -V` and the rootfs tests with `version_key`, as the APK build does (android/native D12), never by lexical order (b014e84)
- **D21** — `appine-run` rejects an inline value on a flag (`--pty=0`) with exit status 2, while options that take a value still accept one inline (`--tier=0`) (c11c1db)

> Full text of D28: `git show 3ad68857ee83ca9bb227d4d55db8611416ae226b:.agents/decisions/harness.md`

- **D28** — Run appine-run on Linux, using scripts/dev from macOS and retaining APFS for host-side differential lanes (7c5e636)

> Full text of D22 and D35: `git show 44857822d009281d401464f940c755961582312e:.agents/decisions/harness.md`

- **D22** — Android CI runs `cargo ndk --platform 30 clippy` against the app’s minimum API level (android/native D3) (0709982)
- **D35** — The Tier 0 test `console_tells_password_input` uses Alpine’s BusyBox `stty` and `read` on a real console to check that password input is true only in canonical mode with echo off and returns `ENOENT` after close, skipping when the tarball is absent (kernel/tty D23) (2b04a43)

> Full text of D2, D7, D10, D23, D25, D26, D31, D40–D42 and D44–D46: `git show 7d5944a3fc6525b64094b83529fe0a48b340a51e:.agents/decisions/harness.md`

- **D2** — Test cases carry `# docker-run-options:` for native containers (capabilities, AppArmor off, e.g., `AF_UNSPEC` inet bind) and `# appine-options:` for `appine-run`, though colima kernel updates can change which cases need AppArmor off (rounds 105, 208; 0b2c3c8)
- **D7** — `scripts/survey` runs real workloads with `APPINE_LOG=1` for human review (`-n` compares natively), reporting ENOSYS and other kernel `appine: unimplemented` counts separately (round 62; 99b4216)
- **D10** — The Android CI job downloads and sha256-verifies pinned `zig-x86_64-linux-0.17.0`, runs `scripts/fetch-ghostty`, and caches only `target/ghostty` keyed by `fetch-ghostty`'s hash without `~/.cache/zig` (b38d29c, 172be7c)
- **D23** — Script comments name the system Appine while lowercase labels, suffixes, function names, and `appine: internal error` grep strings stay lowercase so difftest's timing parser and saved reports stay compatible (248d79f)
- **D25** — `appine-run` forwards SIGINT, SIGTERM, and SIGHUP through `appine_hal::stop_notifier` and `RunOptions::stop` so the first reaches the guest and a second at least 1 s later terminates all guest processes cleanly (5d23297)
- **D26** — `scripts/ltp` rebuilds `appine-run` (unless `APPINE_RUN` is set) and remakes its store when the LTP/rootfs stamp changes, and `scripts/survey` marks incomplete stores with `<store>.partial` so failed creations are remade (5d23297, dcacfb6)
- **D31** — `starnix-overlay` mounts a tmpfs `TEST_TMPDIR` and runs Starnix's overlay tests via `ONLY` filter in one `run.sh` call (`starnix-fs` skips OverlayFs tests, `gvisor-fs` skips only sysfs overlay, and three overlayfs_test cases fail identically in docker) (4b4af75)
- **D40** — TCP filter fallback combines a both-tier test-hook guest program forcing host refusal with `compat9` checks and unskipped gVisor attach/detach tests (retaining the incomparable capability skip) (52dcc177; 20137e4c; d053be24; 39e55b4b)
- **D41** — Privileged `compat10` compares TCP `MSG_TRUNC`/partial writes, route ioctls, `accept4` reservations/timeouts, and DNS-stub endpoints while `net.c` checks Appine's internal DNS answer cap (watch 200–300 ms and 1.5 s timing margins on slow runners) (211a5867, 29e59fd3, 4e01f78b, 73127176; 20137e4c; d053be24; 39e55b4b)
- **D42** — Standalone Android GPU probes (including `cpu-export-blob` GPU readback) and ARM64 shader/C guest compute fixtures isolate host Vulkan driver limits from guest integration defects (87c7d9db, e94c49df)
- **D44** — Android CI caches `target/virglrenderer` separately via `actions/cache@v6` keyed by `scripts/fetch-virglrenderer` immediately after `rust-cache` so `rust-cache` does not interfere and hits persist until the script changes (87f1094f)
- **D45** — Linux CI configures the runner's unprivileged ping group range before `cargo test` so raw ICMP guest tests can open host ping sockets (e8eb1c70)
- **D46** — The Linux 6.12 upgrade plan records hosted CI evidence at `3bc8bfa3` (all 13 `full.yml` jobs, 130 differential cases, and core shard logs; APK from `435d4d9a`), leaving Android device instrumentation tracked separately (cc8723d9)

> Full text of D13, D18, D19, D27, D29, D30, D32–D34, D36, D38 and D39: `git show 988c6c0c92fe344f1fe9938d526e735b2bb1b5e5:.agents/decisions/harness.md`

- **D13** — Kernel fixes and features add differential cases reproducing their calls (C cases define Linux constants inline, wrap possible hangs in `timeout`, and drop fixed Starnix/gVisor skips), comparing only host-independent contracts (`stale.c` needs waiting threads to start within 0.3 s; watch CI kernel differences, `apparmor_restrict_unprivileged_userns`, and native CPU controller requirements) (96cd8bd, 65c44f6, d8136b6, e020977, ea08993, 68cafce, 0a4712e, f6a82cc, b43ff37, dcacfb6, 5d7b936, 39ea702, 99b4216, 16364c0, d7076fc, edd7f95, 970cf6a, f5c09f7, 9593bae, 27609fe; 45be9fae; 20137e4c; d053be24; 39e55b4b)
- **D18** — `# difftest-files:` packs `tests/diff/<dir>` as a gzipped base64 ustar archive into the script (within the 128 KB `sh -c` limit), running all 83 Starnix PTY line-discipline scenarios against native Linux (2 s generator deadlines leave little Tier 0 margin; keep README commit current on updates) (24ecd25, 8dc166b)
- **D19** — `scripts/build-starnix-tests` and `scripts/build-gvisor-tests` build cached syscall gtest tarballs installed into the difftest store/image by `VERSION`, run per-test via shared `tests/diff/gtest/run.sh` under `timeout -s KILL 60` with stdin `/dev/null` and documented skips (`Pty.SendSignals` hangs under difftest; watch CI kernel diffs and gVisor `BUILD` format changes) (1459292, e03c0cc, 612d238, c11c1db, 70c1bc6, ce8a9ce, 84ff4a7)
- **D27** — `difftest` exports 13 top-level store directories (`appine.export` label, `/tmp` and `/var/tmp` empty) into the native image and recreates `/root` (`700`) and `/tmp` (`1777`) before every case (shared gtest runner also cleans `/tmp/exec-only-*` and restores `/tmp` mode `1777`) (5d23297, f6a82cc, 84ff4a7, 6d9a9e8, f5c09f7)
- **D29** — Only one `difftest` runs at a time (output-dir lock in `harness/diff` plus legacy `target/difftest/.lock` pid symlink checked via `ps -p`), and `run.sh <suite> "$SKIP" <programs>` reports `SKIP` (exit 0) if the tarball is absent and fails if a requested program is missing and not in `SKIPPED.txt` (3c6bf5e, 300d384)
- **D30** — Container engine surveys (`podman-*`, `docker-*` overlay/rootless) isolate storage/run/data roots (overlay on tmpfs natively; rootless docker with `--network none`) and check overlay/network behavior against native Linux (watch recursive `chown` clearing cached Podman file caps and rootless Docker's identical "driver not connecting" build message) (5d7b936, 450fb00, 869de68, 8089088, f7ddba97, bf58b501)
- **D32** — Appine-specific internals native Linux cannot reproduce (`crashlog.c`, `bugs.c`, `stall.c`, `stdinreadv.c`, `reflink.c`, `cowspin.c`) run as `tests/guest` programs under cargo tests rather than differential cases (debug-only hooks for watchdog/spawn-failure; watch slow-runner timeouts and `crashlog` ratelimit skips) (7b7f73b, 99b4216, 64a6107, df6ee70, f51f688, a36860b, 143bb86)
- **D33** — Previously skipped Starnix and gVisor tests are re-run on both sides and unskipped whenever they match natively (narrowing wildcards where needed; tests passing only in isolation stay skipped; watch CI native kernel divergence from colima 6.8) (f713148)
- **D34** — `difftest` installs `fuse3`, `fuse-overlayfs`, `sshfs`, `openssh-sftp-server`, and `rclone` to compare FUSE against native Linux (`--device /dev/fuse`), polling `drop_caches` forget counts up to 5 s (`settle`) in a Python daemon (watch Alpine daemon updates and native kept-node count changes) (c008749, 3957a03, 8f50f11)
- **D36** — Differential cases compare only behavior shared by CI's newer native kernel and colima 6.8 (using relational assertions, explicit `redirect_dir=follow`, ~170 documented suite skips, and `tests/guest/linux61.c` for 6.1-specific checks; known flaky CI failures live in `docs/milestones.md`) (ba6200f)
- **D38** — `scripts/difftest -R` (used by `full.yml`) reruns failed groups once alone on the main store, reporting passes as `flaky <name>` (exit 0) while preserving first-failure outputs in `target/difftest/failed/` (read `flaky` reports so intermittent bugs are not masked) (4083007)
- **D39** — `tests/diff/gtest/run.sh` records the running test in `/tmp/gtest.cur` and a 5 s watcher dumps thread pid/tid/name/state/`syscall` to `hang.out` after 45 s, printed only on exit 137 for the matching test (process-group kills stop the watcher; Yama hides native `syscall` files) (f1212d8)

## Active (full detail)

### D9: Shared host tooling is separate from CLI and differential suites
- **What**: harness owns development containers, CI, benchmarks, LTP, surveys, and crash tools (full-refreshed on `2026-12-12` with 11 verified claims correcting CI cache scope, 25 survey scripts, GPU probe behavior, and `scripts/bench-proot` invariants), while `harness/cli` owns `appine-run`/cargo integration and `harness/diff` owns differential/upstream runners.
- **Why**: Separating independently maintained subsystems makes the oversized parent map practical to read, and 39.0% line drift across 26 commits required replacing its `2026-11-10` baseline with a full source-verified refresh.
- **Tradeoffs**: Cross-boundary work follows child maps while historical decisions keep their original parent tags and stable IDs, and the refreshed map grew to 18,231 B (39.6%).
- **Watch out**: The inherited PTY and competing-waiter limitations were addressed in `harness/cli` and `harness/diff` respectively, while three mobile-GPU device survey bugs remain recorded in `harness.md`.
- **Source**: 16ac7a2 (list since updated by 1f93e3d, 1459292 and ce8a9ce; bug list by 5d23297, 7c5e636, dcacfb6, 6d9a9e8, f5c09f7, d9e1f0c, 300d384 and ca8c583); 8a17e4a9; d053be24; 60790c14; 39e55b4b, 095afd47, 5980ca1d

### D24: CI is split into quick checks, the Android build and nightly full tests
- **What**: ci.yml runs fmt, clippy and cargo test on pushes/PRs outside docs, `.agents`, Markdown or `android/`; android.yml runs on Android/core/script changes or manually; full.yml runs nightly at 02:00 China time (when develop had a commit in 25 hours), on pushes to master and manually, split into `build` (builds release `appine-run` and `libappine_native_guest.so` via `scripts/build-native-guest` as a 7-day `overwrite: true` artifact and populates Starnix/gVisor caches), parallel `checks` (network `--test rootfs`, extended lockstep, clang engine/lockstep and `scripts/build-native-guest` ELF verification, plus Wayland suites in D49) and a 30-job `fail-fast: false` single-lane `difftest` matrix (`tier: [1, 2, 3]` across ten shards running `scripts/difftest -t <tier> -R`, D38, with optional `workflow_dispatch` `native_exec` input, `gvisor-fs-devices` covering filesystem and device groups, and cache conditions derived from `matrix.shard`); quick workflows cancel superseded runs and the performance probe is dropped.
- **Why**: Frequent pushes waited 16–30+ minutes for rarely changing suites, running all differential groups serially took ~35 minutes and forced full re-runs on one intermittent failure, dropping the `_programs` suffix on CLI integration targets required updating `full.yml` to `--test rootfs`, and Tier 1+2-only sharding left Tier 3 without automated full differential regression coverage.
- **Tradeoffs**: Differential regressions surface nightly unless run locally/manually, sharding across Tiers 1–3 expands `ubuntu-24.04-arm` `difftest` jobs from 20 to 30 (~50% more nightly arm64 runner minutes, with each shard initializing its own Alpine store in ~20 s) and passes `appine-run` and `libappine_native_guest.so` via a 7-day artifact, nightly runs use master's copy of `full.yml` until merged, and Tier 1's Neoverse N2 overhead is no longer logged in CI.
- **Watch out**: Scheduled runs read `master`'s `full.yml` until merged (`workflow_dispatch --ref <branch>` uses the branch copy), GitHub Actions concurrency limits may queue part of the 30-job matrix on busy runs, keeping `full.yml` synchronized with `hosts/cli/tests/` target names is required to avoid breaking `checks`, `Re-run failed jobs` fails after the 7-day `appine-run` artifact expires, unbalanced `core-1`/`core-2` slices can skew shard time, CI's newer kernel differs from colima 6.8 (D36), and Android build inputs outside path filters go unbuilt.
- **Source**: 0202f1e, 48dce39; ba6200f (D36); 4083007 (`-R` and manual runs' branch); 36083476; 20137e4c; d053be24; 39e55b4b; 2e6c1894, 231480cb, 47231a42, c12367ff, 5fea3e7d, 53c44809

### D37: CI saves the suite caches by themselves and uploads the differential tests' diagnostics
- **What**: full.yml restores and saves each suite cache right around its build in `build`, restores only the needed suite cache per `difftest` shard (derived from `matrix.shard`), samples `vmstat` every 10 s during differential tests (stopped by a trap), and uploads `*.appine.err`, `failed/` outputs and `vmstat.log` as `difftest-t<tier>-<shard>-attempt-<run_attempt>` regardless of outcome before removing the store (having removed the temporary `sy-sample.log` and `strace`/`gdb` probes after the CI livelock fix in 23e3b01e).
- **Why**: Whole-job caching lost Starnix/gVisor builds on failing runs, CI stalls needed low-overhead host diagnostics, keeping the temporary `strace`/`gdb` install and 30 s sampler added ~15 s per shard after the livelock was fixed, and running Tier 1 and Tier 2 matrices in parallel requires tier-namespaced artifact names.
- **Tradeoffs**: Every shard uploads an artifact, multi-lane `-j` stays off on CI to avoid VM timing flakes, and future non-watchdog host stalls would require re-adding thread-level `strace`/`gdb` probes on demand.
- **Watch out**: Without the temporary probes, a non-BKL host stall leaves only `vmstat.log`'s host `sy`/`cs` anomalies and no per-thread stack dump.
- **Source**: 4b5f458, 2e6c1894, 45495baf, 6e80c7a0, f5220571, 5fea3e7d

### D43: Mobile GPU compute and llama.cpp surveys verify output correctness before throughput

- **What**: Compute and `llama.cpp` surveys in `docs/mobile-gpu.md` run matched multi-run and reversed-order passes (five fresh Tier 1 stores for compute medians/ranges; Q4_0 models at 4 threads, 128 prompt and 32 generated tokens across three repeats with per-invocation restarts on Vulkan failure), show text correctness checks before throughput, and run matched native Android CPU/Vulkan controls to isolate Appine and Venus from vendor drivers.
- **Why**: Completed Vulkan benchmarks can report high throughput while producing wrong text, and guest logs alone cannot separate Appine/Venus bugs from vendor shader or driver defects.
- **Tradeoffs**: Fixed configurations cover specific workload shapes, default-first ordering warms guests for `appine-gpu`, workaround throughput needs separate measurement, and published S25 Ultra Vulkan rates reflect configurations that failed text checks.
- **Watch out**: Warm-up, run order and thermal throttling affect timing comparisons, and the underlying PowerVR and Adreno shader/driver defects remain open.
- **Source**: f968cd03, d6affc8b, 69be5b52, e08e3271, 975ab76b, 9d6e04fe, 1a4b3cd1, 1157df2d

### D47: Appine and PRoot benchmarks start from identical rootfs files

- **What**: On ARM64 VM-local ext4, `scripts/bench-proot` runs chroot and static PRoot 5.4.0 with and without `-l` on a shared rootfs, compares Tier 1 on a store imported from the same tarball, and alternates filesystem timing rounds.
- **Why**: Matching files, storage and timing helpers isolates runtime costs while allowing PRoot to use its seccomp and process-memory acceleration.
- **Tradeoffs**: Sharing the rootfs saves VM space but requires workloads to confine writes to `/tmp` and clean up after each run, and the Apple Silicon VM timings apply only to that host configuration.
- **Watch out**: Keep the four initialized bytes in the freestanding binaries’ data segment to avoid a PRoot 5.4.0 loader `SIGBUS`, and retain package versions alongside timing results.
- **Source**: 70718418, 095afd47

### D48: `README.md` publishes an 8-workload dual-reference performance table backed by `docs/proot-benchmark.md`

- **What**: Publish an 8-workload Native (1.0x) vs. Appine Tier 1, Appine Tier 2 (Direct Arena), and PRoot 5.4.0 (`seccomp`, `-l`) summary table in `README.md` backed by clean `scripts/bench-proot --tier2` runs in `docs/proot-benchmark.md` (with warm-session and mobile-core caveats), and document `--tier2` usage in `docs/development.md`.
- **Why**: Presenting Appine's current architecture trade-offs in `README.md`, `docs/proot-benchmark.md`, and `docs/development.md` required verified Tier 1 + Tier 2 Direct Arena comparisons rather than earlier Tier 1-only measurements.
- **Tradeoffs**: Published numbers remain Route A Apple Silicon ARM64 Linux VM figures (annotated with Route B mobile-core caveats) and drift unless refreshed after major performance changes.
- **Watch out**: Future DBT, kernel, or PRoot benchmark changes can make `README.md` lag behind `docs/proot-benchmark.md` or `HEAD` if not updated together.
- **Source**: 04369f55, 6926254b

### D49: Curated Canonical WLCS conformance and Wayland E2E/fuzz suites run in nightly CI

- **What**: Pin Canonical WLCS v1.8.1 (`2b385328366d`) built in Docker via `scripts/build-wlcs`, bridge `wlcs_server_integration` v2 / pointer v1 / touch v1 to `Compositor` via a zero-new-dep `tests/wlcs/integration/` `cdylib`, enforce 52 non-vacuous tests across 15 groups in `tests/wlcs/wlcs.filters` via `scripts/wlcs` (categorizing all 1,173 exclusions), and wire cached `wayland_apps`, 3-seed 60k-step fuzzing, and `wlcs` into `.github/workflows/full.yml`.
- **Why**: Auditing `appine-wayland` against real upstream `libwayland-client` semantics required an external conformance suite and automated nightly execution of all three Wayland test tiers without floating-WM false failures.
- **Tradeoffs**: Maintaining `wlcs.filters` and the standalone `tests/wlcs/integration/Cargo.lock` adds light upgrade maintenance, and nightly `full.yml` adds ~1–2 minutes on cache hits.
- **Watch out**: Changes to `core/wayland` globals or error semantics intentionally fail `scripts/wlcs` when exact per-group pass counts in `wlcs.filters` change, and upgrading `scripts/build-wlcs` requires verifying bundled glibc/libstdc++ symbol compatibility with `ubuntu-24.04-arm`.
- **Source**: ac392ed7

### D50: Android CI runs host-compiled Venus dma-buf decoder diff tests after fetching virglrenderer

- **What**: Run `hosts/android/gpu/tests/run` as a step in `.github/workflows/android.yml` after `scripts/fetch-virglrenderer`, building the Venus decoder with and without `dmabuf.patch` against `hosts/android/gpu/tests/decoder/fake_host.c` and diffing their execution traces.
- **Why**: Verifying that off-by-default dma-buf emulation matches the unpatched decoder requires the Venus protocol headers and virglrenderer sources that only the Android workflow fetches.
- **Tradeoffs**: The C tests run only when `android.yml` path filters match, require a host C compiler, and model a single Adreno host in `fake_host.c`.
- **Watch out**: Runner `cc` upgrades can introduce warnings under `-Werror`, and virglrenderer updates may require extending `fake_host.c`.
- **Source**: 38b529d4

### D51: Venus PRIME dma-buf sharing is verified by `tests/guest/prime.c` and `worker_test`

- **What**: Exercise guest Venus PRIME dma-buf sharing via `tests/guest/prime.c` and `hosts/cli/tests/gpu.rs` (built on arm64 with `musl-gcc` over `Machine::start_with_devices` and a fake renderer) and extend `hosts/android/gpu/tests/run` to build and run `worker_test`.
- **Why**: `Machine::start_with_devices` lets `hosts/cli` host a fake renderer without production changes, enabling end-to-end guest PRIME coverage alongside host-side worker IPC tests.
- **Tradeoffs**: The compiled guest PRIME test runs only on arm64 hosts.
- **Watch out**: None noted at commit time.
- **Source**: f25b5362

### D52: Android CI runs pure-JVM unit tests via Gradle and labels the Venus dma-buf C test step

- **What**: Run `./gradlew testDebugUnitTest assembleDebug lintDebug --console=plain` in `.github/workflows/android.yml`, rename the host C test step to `Venus dma-buf C tests` with an accurate description, and refresh `.agents/maps/harness.md`.
- **Why**: Pure-JVM Android unit tests such as `GpuDmabufSettingsTest` need automated CI execution, and the Venus C test step description had fallen behind its expanded coverage.
- **Tradeoffs**: Slightly extends the Android CI Gradle step in exchange for catching JVM unit-test regressions automatically.
- **Watch out**: None noted (`testDebugUnitTest` completes locally in under a second).
- **Source**: 9c63d02b

### D53: Standalone `tests/wlcs/integration/` adapter covers `HostFd::DmaBuf` as `unreachable!` and is linted in `ci.yml`

- **What**: Keep `tests/wlcs/integration/` as a standalone Cargo workspace, handle `HostFd::DmaBuf(_)` with `unreachable!` in `unwrap_host_fd`, and check `tests/wlcs/integration/Cargo.toml` in `.github/workflows/ci.yml` with `cargo fmt --check` and `cargo clippy --target-dir target --all-targets --locked -- -D warnings`.
- **Why**: Changes to `appine-kernel` or `appine-wayland` could previously break the standalone `appine-wlcs` adapter silently until nightly `full.yml` ran.
- **Tradeoffs**: `ci.yml` checks compilation, lints, formatting, and lockfile consistency rather than running WLCS tests on every push, and `tests/wlcs/integration/Cargo.lock` stays separate from the root lockfile.
- **Watch out**: Root dependency upgrades fail `ci.yml`'s `--locked` check until `tests/wlcs/integration/Cargo.lock` is updated, and `unwrap_host_fd` will panic if the compositor ever sends `HostFd::DmaBuf` server-to-client.
- **Source**: eefddbaa

### D54: `appine-bench` and `tests/bench/proot/run.py` support Tier 2 benchmarking and current engine C build macros

- **What**: Add an automatic Tier 2 column (on 4 KiB-page Linux aarch64 hosts via `getpagesize()`, opt-out via `--skip-tier2`) to `tests/bench/src/main.rs`, and add `--tier2` plus `-DAPPINE_DBT_BUILD_FP_{LO,HI}=0ULL` and `guard.c` exclusion to `gcc_compile_cmd` in `tests/bench/proot/run.py`.
- **Why**: `appine-bench` needed built-in Tier 2 regression tracking, and `tests/bench/proot/run.py`'s `gcc_compile_cmd` broke after `dbt_disk.c` added build-fingerprint macros and `guard.c` included `<asm/sigcontext.h>`.
- **Tradeoffs**: Running Tier 2 alongside Tier 1 adds roughly 50% to `appine-bench` runtime unless `--skip-tier2` is passed, and `gcc_compile_cmd` compiles 15 engine C files without `guard.c`.
- **Watch out**: Future build-time macros added to `core/engine/build.rs` and referenced by compiled `src/c/*.c` files must also receive defaults in `tests/bench/proot/run.py`.
- **Source**: 9fcb60d5

### D55: `scripts/build-native-guest` centralizes Tier 3 helper builds and ELF64 verification across harness scripts, benchmarks, and CI

- **What**: Centralize freestanding static-PIE `libappine_native_guest.so` compilation and Perl ELF64 invariant verification in `scripts/build-native-guest` (re-execing via `scripts/dev` off Linux aarch64), forward `APPINE_NATIVE_{EXEC,FAST_SVC,ZYGOTE,MAX_PROCS,GUEST}` in `scripts/dev`, wire auto-build/discovery and fail-loudly `--native-guest` checks into `scripts/ltp` and `scripts/survey`, add `--tier3` (`appine-t3`=`auto` and `appine-t3-all`=`1`) to `scripts/bench-proot`/`tests/bench/proot/run.py`, add a Tier 3 (`APPINE_NATIVE_EXEC=1`) column and `--skip-tier3`/`--native-guest` flags to `tests/bench/src/main.rs`, and wire the helper and 30-job `tier: [1, 2, 3]` matrix into `full.yml` (D24).
- **Why**: Linux test scripts, benchmarks, and nightly CI lacked a shared Tier 3 helper build and ELF verification step, dropped `APPINE_NATIVE_*` toggles in containers, and had no Tier 3 coverage across LTP, surveys, benchmarks, or `full.yml`.
- **Tradeoffs**: Running `--tier3` in `scripts/bench-proot` adds two engines (`appine-t3` and `appine-t3-all`) per group, and `full.yml`'s 30-job `difftest` matrix increases nightly arm64 runner minutes by ~50%.
- **Watch out**: Mirror compiler/linker flag changes from `BuildNativeGuestTask` (`android/app/build.gradle.kts`) in `scripts/build-native-guest`, and note that `appine-bench` skips Tier 3 with a stderr hint rather than failing when no explicit helper path is passed and the sibling helper is absent.
- **Source**: 53c44809

## Superseded

- ~~Line-discipline scenarios skipped by group until fixed (24ecd25)~~ → replaced by **D18** in 8dc166b (2026-11-07)
- ~~Each Starnix test captured with `$(timeout 60 …)` (1459292, kept in 612d238)~~ → replaced by **D19** in c11c1db (2026-11-07)
- ~~Starnix cases with their own runner loops, only mmap_test and the waitpid programs, and no CI build (1459292)~~ → replaced by **D19** in 70c1bc6 (2026-11-07)
- ~~A Starnix-only runner at `tests/diff/starnix/run.sh` (70c1bc6)~~ → replaced by **D19** in ce8a9ce (2026-11-07)
- ~~Cases clean up what they leave in the reused lane store's `/tmp` themselves (5d23297, f6a82cc, 84ff4a7)~~ → replaced by **D27** in f5c09f7 (2026-11-09)
- ~~difftest's lock as a directory holding a pid file, checked with `kill -0` (3c6bf5e)~~ → replaced by **D29** in 300d384 (2026-11-10)
- ~~`stale.c` reproduces the stale deadline through an unmapped timeout and prints only the later 3 s wait (9593bae)~~ → replaced by **D13** in 27609fe (2026-11-10, no SUPERSEDES declared)
- ~~CI caches `target/ghostty` and `~/.cache/zig` by fetch-ghostty's hash (D10, b38d29c)~~ → replaced by **D10** in 172be7c (2026-11-11)
- ~~Manual full.yml runs also use master's copy (D24's watch-out, 0202f1e, 48dce39)~~ → replaced by **D24** in 4083007 (2026-11-11)
- ~~The native side's forgets must arrive within the 1 s the case sleeps after `drop_caches` (D34's watch-out, 3957a03)~~ → replaced by **D34** in 8f50f11 (2026-11-11)
- ~~D9 combined ownership of the newly extracted child modules~~ → replaced by **D9** in 60790c14 (2026-11-15; scope only, inherited implementation decisions remain here)
- ~~Single-job serial `full.yml` execution in D24 (0202f1e, 48dce39)~~ → replaced by **D24** in 2e6c1894 (2026-11-22, implicit refinement)
- ~~Temporary 30 s `sy-sample.log` sampler (45495baf) and `strace`/`gdb` deep probes (6e80c7a0) in `full.yml`~~ → removed under **D37** in f5220571 (2026-11-22)
- ~~The five-shard full differential workflow~~ → replaced by **D24** in 231480cb (2026-11-24)
- ~~The nine-shard full differential workflow~~ → replaced by **D24** in 47231a42 (2026-11-24)
- ~~The ten-shard Tier 1-only `difftest` matrix in D24 (47231a42) and un-tiered `difftest-<shard>-attempt-<run_attempt>` artifact naming in D37 (2e6c1894, f5220571)~~ → replaced by **D24 and D37** in 5fea3e7d (2026-12-27, implicit refinement)
- ~~Tier 1-only `README.md` and `docs/proot-benchmark.md` performance tables in D48 (04369f55)~~ → replaced by **D48** in 6926254b (2026-12-29, implicit refinement)
- ~~The 20-job Tier 1+2 `difftest` matrix in `.github/workflows/full.yml` (5fea3e7d, D24)~~ → replaced by **D24 and D55** in 53c44809 (2026-12-29)
