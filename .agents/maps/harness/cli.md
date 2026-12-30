# harness/cli Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/harness/cli.md` for the paired decision history (pre-split decisions D5, D6, D9, D11, D15, D20, D21, D25, D28, D32, D35 and the guest-test portions of D36, D40 and D41 stay in `.agents/decisions/harness.md`).
>
> Verified: 2026-12-27 (full refresh: 12 claims independently verified — 11 confirmed, 1 partial patched, 0 refuted)
>
> Maintained: 2026-12-31 (targeted verification only since the full mapping; latest change: updated guest.rs Tier 3 suite to 10 tests / 61 guest / 151 total covering VA-hint scatter, cache coherence, security/host hygiene, and helper-RSS OOM)

## Responsibilities

Owns `hosts/cli/` and `tests/guest/`: the `appine-run` CLI frontend (option parsing, `--tier 0|1|2|3` and `--native-guest`, `--import`/`--export`, raw PTY/`SIGWINCH`/stop signaling, optional Android interactive-shell DNS preload, exit status mapping, and Tier-1/2/3 `--stats`), 58 guest test sources (`tests/guest/*.{S,c,h}`: 7 `.S`, 50 `.c`, 1 `.h`), and 8 Linux/aarch64 cargo integration suites (`audio`, `bench`, `display`, `gpu`, `guest`, `rootfs`, `wayland`, `wayland_apps`; 151 `#[test]` functions total) plus 1 unit test in `hosts/cli/src/main.rs`.

## Key types

- `RunOptions`, `Terminal`, `RunReport`, `RunError`, `ExitStatus`, `DbtStats`, `Tier` — kernel configuration, lifecycle, exit, and stats types from `appine_kernel` (`Tier::{Interpreter, Dbt, DirectArena, Native}`).
- `RawMode` (`appine_hal`) — RAII terminal guard entered on stdin tty (`fd 0`) and dropped before post-run diagnostics/stats output.
- `Interactive` (`hosts/cli/tests/rootfs.rs`) — PTY-backed `appine-run --pty -- /bin/sh -i` test driver (`appine$ `, 30 s deadlines, kill-on-drop).
- `PacedNullAudioBackend` / `PacedNullStream` / `StreamStats` (`hosts/cli/tests/audio.rs`) — 2 ms wall-clock-paced test `AudioBackend` verifying playback/capture `SharedRing` lifecycle, permission gating, frame counts, and peak amplitude.
- `TestDisplayBackend` / `BackendHandle` / `TestDisplayConn` (`hosts/cli/tests/display.rs`) — scripted `DisplayBackend` testing `HostFd` (`PinnedMemfd`, `Memfd`, `Pipe`) and nonblocking `eventfd` wakes.
- `Live`, `FakeRenderer`, `FakeContext`, `FakeResource`, `FakeBuffer`, `Memory` (`hosts/cli/tests/gpu.rs`) — mock `Renderer`/`Context`/`SharedBuffer`/`Mapping` tracking live resources/buffers across `Machine` teardown.
- `TestSink`, `ConsoleCapture`, `GuestProc`, `WaylandSession` (`hosts/cli/tests/{wayland,wayland_apps}.rs`) — headless `appine_wayland::Compositor` E2E harnesses (`wayland.rs` and `wayland_apps.rs` each define their own `TestSink` mock).

## Public entry points

- Binary `appine-run [options] [--] <program> [args...]`, `appine-run --rootfs <dir> --import <tar.gz>`, `appine-run --rootfs <dir> --export <tar.gz>`:
  - Options: `--tier 0|1|2|3` (selecting `Interpreter`, `Dbt`, `DirectArena`, `Native`), `--native-guest <path>` (valid only with `--tier 3`, non-empty), `--rootfs <dir>`, `--import <tar.gz>`, `--export <tar.gz>`, `--env NAME=VALUE`, `--memory-limit <n>` (`none` or `K`/`M`/`G` binary shifts), `--low-port-offset <n>`, `--init`, `--always-map-low-ports`, `--pty`, `--no-pty`, `--stats`, `-h`/`--help`, `--version` (prints AGPLv3+ notice).
- Tests (`cargo test -p appine-run`): 1 unit test in `hosts/cli/src/main.rs` (`dns_preload_requires_an_interactive_shell`) plus 8 `#[cfg(all(target_os = "linux", target_arch = "aarch64"))]` integration suites (`audio` 5, `bench` 1, `display` 2, `gpu` 2, `guest` 61, `rootfs` 75, `wayland` 1, `wayland_apps` 4).

## Data flow / lifecycle

### CLI execution (`hosts/cli/src/main.rs`)

- Option parsing stops at `--`, non-UTF-8 arg, or non-`-` arg (`--opt=val` splits only on `--`-prefixed options; value-less flags reject `=value` with exit 2). `--import` and `--export` are mutually exclusive, require `--rootfs`, and exit `0`/`1` before checking trailing positional args (`import_rootfs` + `sync_store` mapping `EEXIST`; `export_rootfs` unlinking partial output on error).
- Requires `<program>` (else exit 2), enables PTY via `pty.unwrap_or(isatty(0) && isatty(1))`, enters `RawMode::enter(0)` on tty stdin (warning on error), sets `Terminal` size/resize (`sigwinch_notifier`), sets `stop_notifier`, and on Android spawns `"dns-preload"` (`preload_android_resolver`) for recognized interactive shells (`sh|ash|bash|dash|zsh|ksh|fish` without `-c`/script) unless `APPINE_PRELOAD_ANDROID_DNS=0`.
- Runs `appine_kernel::run`, drops `RawMode`, joins `"dns-preload"` on Android, prints `--stats` (`DbtStats` incl. `fast_loops` and `traces`, labeled `"tier 1"`, `"tier 2"`, or `"tier 3 (dbt fallback)"`) to stderr when `report.dbt_stats` is present, and exits (`Io(NotFound)`/`Exec(ENOENT)` -> 127, `Rootfs` -> 1, other `RunError` -> 126 noting `--native-guest` on `TierUnavailable`, `Exited(c)` -> `c as u8`, `Signaled` -> `(128 + sig) as u8`).

### Cargo integration suites (`hosts/cli/tests/*.rs`)

- `guest.rs` (61 tests; consumes 44 files in `tests/guest/` = 7 `.S`, 36 `.c`, `sockfilter.h`): builds `.S` via `$CC`/`cc -nostdlib -static -no-pie` and `.c` via `musl-gcc -static -O2 -Wall -Wextra -Werror -pthread`, covering CLI/ELF validation (3, incl. `--tier=7`, `--native-guest` pairing, missing helper exit 126, missing program exit 127, hand-crafted doomed ELF exit 126), Tier 3 native execution (10: `tier3_native_exec_runs_below_256gib_with_getpid_and_fork`, `tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps`, `tier3_native_fault_exit_with_invalid_clear_child_tid_preserves_parent`, `tier3_clone_without_vm_applies_child_stack_tls_and_ro_memfd`, `tier3_large_va_cages_and_file_anon_mremap_dontunmap` incl. 256 small advisory hints across `[32 GiB, 160 GiB)` and `MREMAP_DONTUNMAP` overlap `-EINVAL`, `tier3_blocking_kick_races_and_local_mincore_msync`, `tier3_auto_routing_cross_tier_exec_and_max_procs_fallback`, `tier3_cache_coherence_exec_overwrite_and_overlay_shared_map_fork`, `tier3_security_boundary_adversarial_and_host_hygiene`, and `tier3_oom_memory_limit_accounts_for_helper_rss_and_kills_hog`, sharing `TempPaths`, `FREESTANDING_PIE_FLAGS`, `compile_freestanding_pie`, `compile_guest_c`, `build_native_guest_helper`, `create_empty_rootfs_tar`, `init_empty_rootfs_store`, `run_tier3_rootfs_expect_ok`, and `proc_pid_dirs` and testing `APPINE_NATIVE_EXEC={0,1,auto}`, `APPINE_NATIVE_FAST_SVC={0,1}`, `APPINE_NATIVE_ZYGOTE=0`, `APPINE_NATIVE_MAX_PROCS=2`, and `--memory-limit 96M`), `.S` tests (7), host-path C tests (4), custom CLI C tests (9: limits, stack, cowspin, cowprot, posix, jit, stdinreadv, hoststdio, `deleted_held_file_releases_share_on_close`), empty-rootfs regressions (20, incl. `churn`, overlay, ptrace, FUSE, store relatime), direct `Machine` console EOF test (1), and `cfg!(debug_assertions)` fault-injection/watchdog tests (7, incl. self-reexec `APPINE_TEST_HOOKS=1` `Machine` tests).
- `rootfs.rs` (75 tests; 10 `.c` files): shares one `OnceLock` imported Alpine store (`APPINE_ROOTFS_TARBALL` or newest `target/rootfs/alpine-minirootfs-*-aarch64.tar.gz`) covering busybox, `uname` (`6.12.0-appine`), coredumps, syscalls/sysctls/`dmesg`/reflink/crashlog, `Machine` multi-console/password/`--init`/low-ports/OOM/`browse_changing` + `hostclone`, backup `--export`/`--import`, Tier 1 code-cache sharing, PTY `Interactive`, and `APPINE_NETWORK_TESTS=1` (60 Tier 0+1+2 when `direct_arena_supported()`, 3 Tier 0, 9 Tier 1, 1 omitted-`--tier` `--pty`, 2 no-guest; `rlimit_stack_at_execve_sets_the_stack_and_layout` verifies 4 GiB compact layout plus `VDSO_TOP_DIRECT` `[vvar]`/`[vdso]` or `[0xe000_0000, stack_top)` fallback on Tier 2).
- `audio.rs` (5 tests: 4 offline Tier 0+1+2, 1 networked Tier 1), `display.rs` (2 tests, Tier 0+1+2), `gpu.rs` (2 tests, Tier 0+1+2: `dmabuf` switch off/on asserting 0 kills and 0 leaked `Live` resources/buffers), `wayland.rs` (1 test, Tier 0+1+2), `wayland_apps.rs` (4 tests gated on `APPINE_REQUIRE_WAYLAND_APPS=1` sharing `STORE_LOCK`-serialized `.stamp`-cached store with embedded `appine-x11.sh` and `OnceLock`-built `target/wayland-apps/libappine_native_guest.so` or `APPINE_NATIVE_GUEST`: `weston-simple-shm` & `wl-copy`/`wl-paste` Tier 0+1+2+3 via `tiers()`, `foot` & rootful `Xwayland` Tier 1+2+3 via `dbt_tiers()`), and `bench.rs` (1 test comparing native vs Tier 0/1/2 across `appine_bench::PROGRAMS`).

## Dependencies (inbound / outbound)

### Inbound

- `.github/workflows/{ci,full}.yml`, `scripts/{difftest,ltp,survey}`.

### Outbound

- `appine-kernel`, `appine-hal`, `appine-bench` (dev), `appine-wayland` (dev), `core/kernel/native_guest` (`kernel/native`), `android/app/src/main/assets/appine-x11.sh`, `android/setup` (minirootfs), host `cc`/`clang`/`musl-gcc`/`tar`/`script`.

## Invariants and gotchas

- `default = ["borrow-check"]` enables borrow checking in release `appine-run` builds used by difftest/LTP/surveys.
- Missing `musl-gcc` / rootfs skips tests unless `APPINE_REQUIRE_MUSL=1` / `APPINE_REQUIRE_ROOTFS=1` (`audio.rs` network test and `wayland_apps.rs` panic directly if enabled without a tarball); Tier 3 tests skip if no C compiler (`$CC`/`cc`/`clang`) is found; `wayland_apps` requires `APPINE_REQUIRE_WAYLAND_APPS=1`; networked tests require `APPINE_NETWORK_TESTS=1`; debug-hook tests return silently when `!cfg!(debug_assertions)`.
- All 8 cargo integration suites (`audio`, `bench`, `display`, `gpu`, `guest`, `rootfs`, `wayland`, `wayland_apps`) include Tier 2 (`--tier 2` / `Tier::DirectArena`) automatically when `appine_kernel::direct_arena_supported()` is true (4 KiB host pages); Tier 3 (`--tier 3` / `Tier::Native`) is covered by CLI option validation and `tier3_*` tests in `guest.rs`, plus all 4 real-client E2E tests in `wayland_apps.rs` when `APPINE_NATIVE_GUEST` or a C compiler is available.
- `ConsoleCapture::drop` closes the console before joining the reader thread to avoid unwind deadlocks, and parallel guest compilers in `guest.rs`, `audio.rs`, `display.rs`, `gpu.rs`, and `wayland.rs` write to PID+counter temp paths and atomically rename before execution (whereas `rootfs.rs`'s `build_static` compiles directly to `rootfs-<name>` without temp-path rename); `wayland_apps.rs` serializes shared store mutation under `STORE_LOCK`.

## Open questions

- Should `--import` / `--export` install `stop_notifier` handlers or reject trailing positional args?

## To verify

- `always_map = true` IPv6 low-port checks inside `scripts/dev` containers lacking IPv6, and Android-only `"dns-preload"` / `APPINE_PRELOAD_ANDROID_DNS=0` behavior.
