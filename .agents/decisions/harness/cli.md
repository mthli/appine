# Host CLI and integration (harness/cli) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: harness/cli"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Decisions on harness/cli made before it was split from harness keep their `harness` tags and live in `.agents/decisions/harness.md`: D5, D6, D9, D11, D15, D20, D21, D25, D28, D32, D35 and the guest-test portions of D36, D40 and D41.

## Active

### D1: CLI and cargo integration are separate from shared tooling

- **What**: `harness/cli` owns the host CLI and cargo integration checks (full-refreshed in `.agents/maps/harness/cli.md` on `2026-12-27` with 12 claims verified: 11 confirmed, 1 partial patched, `9,023 B`, `65` lines covering Tier 2/3 CLI options, `guest` `tier3_*` tests, and static `rootfs.rs` direct compilation), while shared development tooling remains in `harness`.
- **Why**: The extracted subsystem needs a focused architecture reference with explicit integration boundaries, and Tier 2/3 CLI options (`--tier 0|1|2|3`, `--native-guest`, `--stats`) and integration test counts across `hosts/cli/tests/` had shifted since the `2026-12-16` snapshot.
- **Tradeoffs**: Pre-split decisions remain in the parent snapshot, related changes may require several maps, and the refreshed map records point-in-time test counts that shift as new integration tests are added.
- **Watch out**: Keep CLI flag, terminal bridge, test-harness contracts, and documented test counts aligned across `hosts/cli/` and `tests/guest/` as suites or CLI flags evolve.
- **Source**: 60790c14; 39e55b4b; f4140be4; a1dc6e27

### D2: Interactive Android CLI shells preload DNS on a joined background thread

- **What**: On Android, `appine-run` starts a background DNS preload thread for recognized interactive shells when `options.terminal.is_some()` (covering forced `--pty`), provides an opt-out, and joins the preload `JoinHandle` after restoring the terminal before `main()` returns.
- **Why**: Interactive shells can overlap `libandroid.so` DNS setup with startup and user input, while joining prevents a detached `dlopen` from racing `libc::exit()` on fast exits and relying on `options.terminal` avoids skipping forced `--pty`.
- **Tradeoffs**: Interactive shells may load `libandroid.so` without querying DNS, and fast failures or very short shells wait for an in-flight `dlopen` before exiting.
- **Watch out**: Unrecognized shell launch forms fall back to on-demand loading, and an unexpected hang inside Android's `dlopen` would delay CLI exit.
- **Source**: 86d7523c, 73394ffd

### D3: `appine-run --stats` reports compiled strip-mined fast loops

- **What**: `print_stats` in `hosts/cli/src/main.rs` prints the `fast loops` counter from `DbtStats::fast_loops`.
- **Why**: Profiling and benchmarking runs need visibility into how many strip-mined fast loops Tier 1 compiled.
- **Tradeoffs**: Adds one line to `--stats` stderr output.
- **Watch out**: Scripts that strictly check `--stats` line counts will see one additional line.
- **Source**: 49585f4e

### D4: End-to-end kernel regression suites run as static C binaries in per-test empty rootfs stores

- **What**: `hosts/cli/tests/guest_programs.rs` runs standalone static C regression suites (`stability`, `isolation`, `fs_mm`, `ipc_poll_unix`, `fs_io_regressions`, `sig_ptrace_tty`) across Tier 0 and Tier 1 in per-test empty stores via `run_guest_in_empty_rootfs` (alongside host-driven `doomed_elf_fails_to_spawn` and `sig_ptrace_tty_console_write_after_end`), with `isolation.c` calling `mount()` before `pthread_create()` for its FUSE daemon. Two-tier fixtures also cover auxv, locks, provider-backed mappings and truncation, FUSE faults, syscall copyout, namespace and signal lifetime, mount API pins and relatime, with an optional 10,000-read timing run.
- **Why**: Syscall, mount, VFS, FUSE, memory, signal, ptrace, tty, IPC, and Tier 0/Tier 1 boundaries need end-to-end guest verification beyond Rust unit tests, and starting `isolation.c`'s FUSE thread before `mount()` caused intermittent pre-mount `POLLERR` hangs.
- **Tradeoffs**: Each suite invokes `tar` to build a tiny temporary store and adds roughly 0.4–1 s per suite across both tiers plus dedicated guest C test code.
- **Watch out**: Run each tier against its own store, retain the FUSE and cgroup boot fixtures, and synchronize via pipes, waitpid or kernel state so slow CI runs exercise the intended sequence.
- **Source**: 849bf98a, b51818cf, 0e02d7cd, 15347732, ab694aab, 13dd5ae4, fc3d5c51, 021c7fc2, 523ae8a9, 68b70897, 568b6a48, d10f2973, f495f2cc, 1dab8c16, 4309ef58, f7ddba97, 68130f74, 11816722, 30e5002e, f985c1f8, 865d24c1, 6084b8af, 7a039c93, c5be5c77, 6fcaff37, 300b7146

### D5: Networking guest regressions are self-contained without rootfs or Linux UAPI headers

- **What**: `tests/guest/net_regressions.c` (wired as `guest_programs::net_regressions`) exercises networking fixes across Tier 0 and Tier 1 without a rootfs or external network, embedding self-contained Linux UAPI structs so `musl-gcc` compiles cleanly. The network suite covers full 127/8 loopback, raw ICMP rebinding and receive-buffer sizing, and routing attribute lengths.
- **Why**: Networking fixes across `kernel/net`, `netns`, `netlink`, `rawicmp`, and `nft` need end-to-end Tier 0 and Tier 1 regression coverage without depending on the Alpine rootfs tarball or external connectivity.
- **Tradeoffs**: Duplicating Linux UAPI constants and structs inside `tests/guest/net_regressions.c` adds local boilerplate in exchange for header-free `musl-gcc` builds.
- **Watch out**: The dual-stack `AF_INET6` DNAT test skips gracefully when the host lacks a non-loopback IPv4 interface, whereas `scripts/dev` and CI containers provide `eth0` and run the full path.
- **Source**: a1fd0beb, 11cb85a0

### D6: C guest regression suites share `run_c_guest` and focused C setup and assertion helpers

- **What**: `hosts/cli/tests/guest_programs.rs` shares `run_c_guest` for rootfs-free C suites (`threads`, `net`, `net_regressions`), rejects internal-error stderr for every fixture and imports a fresh empty-rootfs store per tier, while C regression suites pass thread fd arguments by value and share focused assertion, setup and query helpers (`CHECK_ERR`, overlay/FUSE/netlink/nft/ptrace builders, `peek_siginfo`, `set_rlimit`, `check_deadline_eperm`, `tcp_sockstat`) alongside named UAPI fallback constants (`SCHED_DEADLINE`, `SCHED_FLAG_*`, `IPPROTO_MPTCP`).
- **Why**: Repeated build/run checks in `guest_programs.rs`, verbose syscall-error, parsing and protocol boilerplate, stale helper names and stack-lifetime thread arguments obscured test intent and risked lifetime bugs.
- **Tradeoffs**: Individual test cases read through small shared helper wrappers instead of raw inline syscalls.
- **Watch out**: Helper failure macros must continue reporting line numbers and `errno` clearly so regressions stay easy to diagnose.
- **Source**: 3a90a0ef, 300b7146, 8a839900, ee941aed, b15971ac

### D7: Interactive CLI mode reads raw stdin and follows the output terminal's size

- **What**: Set stdin raw and obtain the guest window size from stdout when possible, falling back to stdin.
- **Why**: The input and displayed output can be different terminals.
- **Tradeoffs**: A redirected stdout requires a fallback.
- **Watch out**: Restore the host terminal across exit paths.
- **Source**: aeaffd4b

### D8: The low-port integration test checks the complete listen event

- **What**: The rootfs test checks the guest and host ports, the IPv6 wildcard address, dual-stack mode and an unrestricted interface (index zero) when `nc` listens.
- **Why**: The public event tells host clients which endpoints can reach the mapped port.
- **Tradeoffs**: The fixture depends on the bundled `nc` listener’s default bind behavior.
- **Watch out**: Recheck that default when an `nc` update changes the observed address or interface.
- **Source**: 118e3d96

### D9: Guest fixtures pin the Linux 6.12 ABI on both tiers

- **What**: `linux612.c` checks timerfd/signalfd vectored reads and AIO, `EFAULT` precedence in `epoll_pwait`, and `EINVAL` for unattached FUSE clones and an 8192-byte loop block size.
- **Why**: The 6.12 cutover also requires checking both `legacy_tiocsti` settings, `ESRCH` on new zombie memory-file opens versus EOF on existing fds, and pidfd visibility and sender-PID translation across namespaces.
- **Tradeoffs**: The version-specific expectations are maintained in the guest and rootfs fixtures for both tiers.
- **Watch out**: The expected core filename `core.sh.6.1` encodes signal 6 and dump mode 1.
- **Source**: f4ad3cf3

### D10: Loop rundown tests distinguish clearing the device from its final close

- **What**: After single-opener `LOOP_CLR_FD`, the guest tests expect an unchanged disk sequence and `EBUSY` on unmount, then close and reopen the loop fd before checking release and rebinding.
- **Why**: Linux 6.12 retains the backing file and disk sequence during rundown until the last loop fd closes.
- **Tradeoffs**: Both filesystem fixtures need an extra close and reopen to observe the released device.
- **Watch out**: An fd held across the release checks keeps the device in rundown.
- **Source**: ef32d35f

### D11: Console panic-containment tests park a `read_console_run_state` reader before fault injection

- **What**: `host_calls_survive_kernel_bugs` in `hosts/cli/tests/guest_programs.rs` spawns a scoped thread that parks in `Machine::read_console_run_state` before launching `bugs host-call-then-read`, asserting `Err(Errno::EIO)`, guest `SIGHUP` termination, and subsequent `Err(Errno::ENOENT)`.
- **Why**: Testing only `Machine::read_console` did not deterministically cover a `read_console_run_state` caller already parked when `HOOK_PANIC_IN_HOST` fires.
- **Tradeoffs**: Adds a 20 ms wait per tier in `host_calls_survive_kernel_bugs` so the reader thread reliably parks before spawn.
- **Watch out**: Even if heavy host load outraces the 20 ms wait, `on_console_unlocked` still catches `Trap::HostCall` on entry so the test remains deterministic.
- **Source**: 9e8077b7

### D12: `appine-run --export` exports an inode store directly alongside `--import`

- **What**: `hosts/cli/src/main.rs` adds `--export <tar.gz>` (mutually exclusive with `--import`, backed by `appine_kernel::export_rootfs` and removing partial output files on failure), paired with the `export_and_import_round_trip_runs_guest` integration test in `hosts/cli/tests/rootfs_programs.rs`.
- **Why**: Desktop users and host-side integration tests need a direct CLI path to export an inode store rather than restricting backup export to Android.
- **Tradeoffs**: CLI export passes a fixed `AtomicBool(false)` cancel flag instead of installing a `SIGINT` handler.
- **Watch out**: Interrupting `appine-run --export` with `SIGINT` leaves a truncated archive on disk until manually removed.
- **Source**: 7c8c57c9

### D13: Virtual ALSA guest integration runs through `PacedNullAudioBackend` and self-contained `tests/guest/audio.c`

- **What**: Drive `Machine::start_with_devices` with a wall-clock-paced `PacedNullAudioBackend` in `hosts/cli/tests/audio.rs` (added as `audio_programs.rs`, renamed in D14) and self-contained `tests/guest/audio.c` (compiled once via `OnceLock` with `musl-gcc`) to test Tier 0/1 device absence, ALSA UAPI conformance, gain/mute waveform scaling, and `APPINE_NETWORK_TESTS=1` Alpine `alsa-utils`/`libasound`.
- **Why**: End-to-end virtual ALSA and `libasound` verification needs headless Tier 0 and Tier 1 CI coverage without host audio hardware or physical Android devices.
- **Tradeoffs**: Interactive `appine-run` runs still expose no audio device, and `tests/guest/audio.c` duplicates Linux 6.12 aarch64 ALSA UAPI structs for header-free `musl-gcc` builds.
- **Watch out**: Wall-clock-paced audio timing checks could become sensitive to severe host CPU oversubscription if pause or XRUN margins are tightened.
- **Source**: 93db6c92

### D14: CLI integration test targets omit the `_programs` filename suffix

- **What**: Rename `hosts/cli/tests/{guest,rootfs,bench,audio}_programs.rs` uniformly to `guest.rs`, `rootfs.rs`, `bench.rs`, and `audio.rs` and update active docs, maps, and `tests/diff/protected.sh` while leaving historical records untouched.
- **Why**: The legacy `_programs` suffix no longer reflected the broader CLI, rootfs, PTY, `Machine`, and virtual ALSA integration coverage.
- **Tradeoffs**: Invocations using `cargo test -p appine-run --test *_programs` must switch to the shorter target names while older decisions and frozen records retain the previous names.
- **Watch out**: External automation or unmerged branches still targeting `--test <name>_programs` will fail until updated.
- **Source**: c12367ff

### D15: `tests/guest/jit.c` covers `DC CVAP`/`DC CVADP` access and fault semantics on both tiers

- **What**: Add `check_dc_persist` in `tests/guest/jit.c` (gated on `HWCAP_DCPOP` and `HWCAP2_DCPODP`) to verify cold and cached reads, `PROT_NONE` `SEGV_ACCERR`, and unmapped `SEGV_MAPERR` with exact `si_addr` across Tier 0 and Tier 1.
- **Why**: Moving `DC CVAP`/`DC CVADP` fault checks out of the `c-programs` difftest required preserving end-to-end Tier 1 and kernel signal-delivery coverage.
- **Tradeoffs**: Expands `tests/guest/jit.c` slightly beyond `ic ivau`/`dc cvau` maintenance and skips persistence checks on hosts that do not advertise `DCPOP`/`DCPODP`.
- **Watch out**: Keep the unmapped `gone` region allocated after `pages` in `test_unmapped` so later `mmap` calls cannot reuse its virtual address.
- **Source**: a7eb46ac

### D16: Host-bridged display sockets have a two-tier guest integration suite in `hosts/cli/tests/display.rs`

- **What**: Add `tests/guest/display.c` and `hosts/cli/tests/display.rs` testing disabled-mode socket absence, `/run/appine/wayland-0` permissions, `connect`/`SO_PEERCRED`/`FIONREAD`, bidirectional `SCM_RIGHTS` memfds and `mmap`, external-source guest pipes with pre-registered `epoll`, host-pipe writes and EOF, LT/ET `epoll`, `SIGKILL` disconnect, and off-BKL `DisplayBackend::shutdown()` across Tier 0 and Tier 1.
- **Why**: Kernel unit tests alone do not verify compiled guest binaries exercising the host-bridged `AF_UNIX` endpoint, `SCM_RIGHTS`, `mmap`, and `SIGKILL` teardown across both execution tiers.
- **Tradeoffs**: Adds roughly 0.4 s to `cargo test --workspace` and maintains a small musl C guest binary under `tests/guest/`.
- **Watch out**: The mock backend covers single-client and child-`SIGKILL` flows, leaving multi-client concurrency and real Wayland framing to compositor suites.
- **Source**: 7ed6797e

### D17: `hosts/cli/tests/wayland.rs` verifies `core/wayland` end-to-end with a zero-dependency C SHM client

- **What**: Add `appine-wayland` as a `hosts/cli` dev-dependency and drive standalone `tests/guest/wayland_shm.c` (compiled via `musl-gcc`) in `hosts/cli/tests/wayland.rs` across Tier 0 and Tier 1.
- **Why**: The combined kernel bridge and pure-Rust Wayland compositor need end-to-end guest binary verification in offline CI without installing external guest Wayland libraries.
- **Tradeoffs**: The standalone C client exercises a hand-written wire subset rather than `libwayland-client`'s proxy layer.
- **Watch out**: Shared protocol framing assumptions between the compositor and minimal C client require cross-checking against real `libwayland-client` toolkits (D19).
- **Source**: 2b0c46c8

### D18: CLI Wayland and display tests assert zero-copy `wl_shm` mapping and `HostFd::PinnedMemfd`

- **What**: Update `hosts/cli/tests/display.rs` for `HostFd::PinnedMemfd` and assert `is_zero_copy() == true` and mapped byte length via `try_with_mapped_bytes` in `hosts/cli/tests/wayland.rs`.
- **Why**: Real guest Wayland clients running under Tier 0 and Tier 1 must verify that the kernel-guarded zero-copy `MAP_SHARED` path is active rather than silently falling back to `pread`.
- **Tradeoffs**: Couples `hosts/cli/tests/wayland.rs` lightly to `ShmBuffer`'s zero-copy inspection helpers.
- **Watch out**: Keep these assertions updated if `ShmBuffer` inspection APIs change.
- **Source**: 5c5ec746

### D19: Opt-in headless Alpine Wayland and Xwayland E2E tests run in `hosts/cli/tests/wayland_apps.rs`

- **What**: Add `hosts/cli/tests/wayland_apps.rs` driving `Machine`, `appine_wayland::Compositor`, and `SceneSnapshot::render_rgba` against real Alpine clients (`weston-simple-shm`, `wl-clipboard`, `foot`, rootful `Xwayland`), gated on `APPINE_REQUIRE_WAYLAND_APPS=1` (0.00 s offline skip) with a `STORE_LOCK`-serialized cached store stamped by rootfs tarball and `appine-x11.sh` FNV-1a hash plus panic-safe `ConsoleCapture::drop`.
- **Why**: Real Alpine Wayland and Xwayland application regressions needed repeatable headless Linux CI coverage without slowing down offline `cargo test --workspace`.
- **Tradeoffs**: Cold cache builds require network access and take ~35–48 s (cached runs ~1.6 s), and software RGBA verification does not cover Android's EGL/GLES renderer or `DisplayActivity` lifecycle.
- **Watch out**: Upstream Alpine repository outages or package renames in the pinned release can break cold store builds, while changes to `appine-x11.sh` or `wayland_apps.rs` auto-invalidate the cache stamp.
- **Source**: ac392ed7

### D20: Virtual ALSA capture, `EPOLLET`, and permission denial are covered in `hosts/cli/tests/audio.rs` and `tests/guest/audio.c`

- **What**: Extend `PacedNullAudioBackend` with `capture_access`, `open_capture`, and a 440 Hz capture pacer, add `test_discovery`, `test_pcm_capture`, and `capture_denied` to `tests/guest/audio.c` plus `audio_capture_permission_denied` in `hosts/cli/tests/audio.rs`, and cover `arecord -l` and `snd_pcm_readi` in the networked Alpine check.
- **Why**: Virtual ALSA capture, `EPOLLET` arrivals, pause/drain/drop, and permission denial need end-to-end Tier 0 and Tier 1 verification in compiled aarch64 guest binaries beyond kernel unit tests.
- **Tradeoffs**: Adds roughly 0.5 s to the offline `audio` test target and depends on wall-clock 2 ms pacing for the guest `EPOLLET` check (mitigated with `avail_min = period / 2` and draining prior edges).
- **Watch out**: Severe host CPU starvation could delay the 2 ms capture pacer past the 1 s poll timeout in `test_pcm_capture`.
- **Source**: 4a106a98

### D21: `Drop for Memory` in `hosts/cli/tests/gpu.rs` documents its safety precondition against `FakeContext::create`

- **What**: Update the `SAFETY` comment on `Drop for Memory` in `hosts/cli/tests/gpu.rs` to reference `FakeContext::create` instead of a non-existent `Memory::new`.
- **Why**: A copied safety comment on `Memory::drop` named an outdated constructor absent from the test harness.
- **Tradeoffs**: None.
- **Watch out**: None.
- **Source**: 9c63d02b

### D22: `appine-run --tier 2` exposes Direct Arena (`Tier::DirectArena`) with tier-labeled `--stats` output

- **What**: Accept `--tier 2` mapping to `Tier::DirectArena` in `hosts/cli/src/main.rs` and label `--stats` stderr output as `tier 1` or `tier 2`.
- **Why**: `appine-run`, `scripts/ltp`, and `scripts/survey` already select execution modes via `--tier`, providing one uniform flag for Direct Arena testing and benchmarks.
- **Tradeoffs**: Scripts hardcoding `0..=1` must opt in explicitly to exercise `--tier 2`.
- **Watch out**: Log parsers grepping specifically for `appine-run: tier 1 statistics` will see `appine-run: tier 2 statistics` under `--tier 2`.
- **Source**: 2ef5f4ed

### D23: `appine-run --tier 3` and `--native-guest <path>` expose Tier 3 native execution with strict flag validation

- **What**: Add `--tier 3` and `--native-guest <path>` to `hosts/cli/src/main.rs` (rejecting `--native-guest` on non-Tier-3 runs or empty paths with exit code 2, printing `tier 3 (dbt fallback)` in `--stats`, and documenting host requirements and `RunError::TierUnavailable` context) and verify all invalid flag forms and stderr output in `options_without_a_value_refuse_one`.
- **Why**: Running Tier 3 from the CLI required an explicit tier selector, helper binary flag, accurate `--stats`/error diagnostics, and `MachineOptions::native_guest` test coverage.
- **Tradeoffs**: Passing `--native-guest` without `--tier 3` fails immediately instead of auto-selecting Tier 3.
- **Watch out**: Keep CLI help text, `--stats` labels, and option-validation assertions aligned as execution tiers evolve.
- **Source**: d6b72c7a, 5fbcb237, 9702ecdc

### D24: Live Tier 3 native-guest integration tests in `hosts/cli/tests/guest.rs` share `-Wall -Wextra -Werror` helper builds and freestanding PIE fixtures

- **What**: Exercise the live `libappine_native_guest.so` helper across 10 `tier3_*` tests in `hosts/cli/tests/guest.rs` (covering `< 256 GiB` exec/fork, fork/unmap `/proc/self/maps` races, `SA_NODEFER` `SIGSEGV` fault exits with invalid `clear_child_tid`, `clone` without `CLONE_VM` + write-sealed RO `memfd`, multi-GiB/Electron VA cages + `MREMAP_DONTUNMAP` + 256-hint scatter, blocking `futex`/`nanosleep` kick races + local `mincore`/`msync`, `auto` mixed-tier routing/cross-tier `execve`/`APPINE_NATIVE_MAX_PROCS=2` reclamation, `ExecMemfdCache`/`OverlayStatCache` coherence, adversarial `seccomp`/`rt_sigreturn`/host-FD hygiene, and `--memory-limit 96M` helper-RSS OOM enforcement), sharing `TempPaths`, `compile_freestanding_pie`, `compile_guest_c`, `build_native_guest_helper` (`-Wall -Wextra -Werror`), `create_empty_rootfs_tar`, `init_empty_rootfs_store`, `run_tier3_rootfs_expect_ok`, and `proc_pid_dirs` with `Stdio::Console`.
- **Why**: Rust unit tests alone cannot catch live C-helper regressions across fork/unmap races, signal/fault delivery, VA cage alignment, cache coherence, sandbox boundaries, host process/FD hygiene, multi-tier routing, and `--memory-limit` OOM enforcement.
- **Tradeoffs**: Compiling the helper and freestanding PIE guests plus spawning isolated `appine-run` subprocesses adds a few seconds and ~900 lines to `hosts/cli/tests/guest.rs`, and couples all Tier 3 tests to the production helper warning flags.
- **Watch out**: All `tier3_*` tests require a host C compiler (`cc`/`clang`, skipping when absent), freestanding static-PIE snippets must keep static tables relocation-free (e.g., flat 2D `char[N][M]` arrays), multi-GiB `PROT_NONE | MAP_NORESERVE` reservations assume standard overcommit defaults, `/proc` host-FD checks assume single-test `--zygote` baseline stability, and Android's SELinux-denied unsealed `memfd` path still requires on-device Android testing.
- **Source**: 5fbcb237, 9702ecdc, d5d4ff0a, 86095e2b, 254f0694, 7984a6c4, 101115cf, c3f36461, deac282a, d07969e0, fc315e4f, 99145b23

### D25: `thread_churn_keeps_the_host_heap_intact` runs `churn` inside an empty rootfs store to exercise `Rc<Vfs>` teardown

- **What**: Delegate `thread_churn_keeps_the_host_heap_intact` in `hosts/cli/tests/guest.rs` to `run_guest_in_empty_rootfs("churn")`, keeping `Rc<Vfs>` active during the 5 s multi-process thread churn across Tier 0 and Tier 1 while asserting zero internal errors on stderr.
- **Why**: Running `tests/guest/churn.c` without `--rootfs` left `TaskState::vfs` as `None` and missed the `Rc<Vfs>` off-BKL drop race in `task::exit`.
- **Tradeoffs**: Adds ~0.1 s per tier to import an empty rootfs tarball instead of duplicating a second 10 s churn test.
- **Watch out**: Keep `thread_churn_keeps_the_host_heap_intact` rootfs-backed so host-heap `Rc` teardown coverage stays a strict superset of rootfs-free churn.
- **Source**: eb21c3fe

### D26: All eight CLI cargo integration suites exercise Tier 2 Direct Arena when supported

- **What**: Gate Tier 2 (`Tier::DirectArena`) runs across all eight `hosts/cli/tests/` suites via `appine_kernel::direct_arena_supported()` (`tiers()`/`machine_tiers()`, plus `dbt_tiers()` in `wayland_apps.rs` for `foot_terminal_input_rendering_and_close` and `xwayland_rootful_xsetroot_and_resize`), update `checksums_agree_between_tiers` and `low_ports_bind_the_real_port_or_elsewhere` for three tiers, and validate `[vvar]`+`[vdso]` at `VDSO_TOP_DIRECT` or fallback `[vdso]` below `stack_top` alongside Tier 2's 4 GiB compact layout in `rootfs.rs::rlimit_stack_at_execve_sets_the_stack_and_layout`.
- **Why**: None of the eight CLI integration suites previously exercised Tier 2 in PR or nightly CI, `wayland_apps.rs` left `foot` and `Xwayland` on Tier 1 only, and `rootfs.rs` needed updating after `loader.rs` moved host `[vvar]`+`[vdso]` to `VDSO_TOP_DIRECT`.
- **Tradeoffs**: Adds roughly 30–40% runtime to `cargo test -p appine-run` on 4 KiB-page ARM64 hosts, while `foot` and `Xwayland` skip Tier 0 (`Tier::Interpreter`) to avoid interpreter timeouts.
- **Watch out**: Future tests in `hosts/cli/tests/` assuming 47-bit guest virtual addresses must account for Tier 2's 4 GiB compact layout and `VDSO_TOP_DIRECT` placement.
- **Source**: 5fea3e7d, 7e1ac748

### D27: `files_app_changes_reach_inotify_watchers` synchronizes on `/proc/$p/fdinfo/*` watch registration and per-step output

- **What**: In `hosts/cli/tests/rootfs.rs`, poll `/proc/$p/fdinfo/*` for `^inotify ` (guarded by `kill -0 $p`), disable PTY echo (`stty -echo`), drive all five `browse_changing` edits synchronously from the test thread with cumulative `expect_output`, and send `\n` to unblock `read -t 10 _` before draining via `read_console`.
- **Why**: Issuing `browse::open_write(truncate=true)` and `browse::written()` back-to-back after fixed `sleep` delays allowed slow runners to coalesce consecutive `IN_MODIFY` events in `Inotify::push` and fail the strict output assertion.
- **Tradeoffs**: Depends on `stty -echo`, `/proc/$p/fdinfo/*` `inotify` lines, and BusyBox `read -t` inside the Alpine rootfs, while verifying both distinct `IN_MODIFY` events and cutting test time from ~4 s to ~0.5 s.
- **Watch out**: Future BusyBox or `stty` changes that alter console echo or `inotifyd` buffering will surface immediately as exact byte mismatches in `expect_output`.
- **Source**: 58f74b89

### D28: Headless Wayland and Xwayland E2E tests in `hosts/cli/tests/wayland_apps.rs` cover `Tier::Native`

- **What**: Add `find_c_compiler()` and `OnceLock`-cached `native_guest_helper()` (compiling into `target/wayland-apps/libappine_native_guest.so` via atomic temp-file rename or validating `APPINE_NATIVE_GUEST`) to `hosts/cli/tests/wayland_apps.rs`, pass `MachineOptions::native_guest` for `Tier::Native`, and include `Tier::Native` in both `tiers()` and `dbt_tiers()`.
- **Why**: Real-client Alpine Wayland and Xwayland E2E tests previously covered only Tiers 0–2, leaving zero-copy `wl_shm` and Wayland/Xwayland client integration untested on Tier 3.
- **Tradeoffs**: Adds ~1–2 s to `APPINE_REQUIRE_WAYLAND_APPS=1` runs to compile the helper once and run all four clients on Tier 3, and duplicates the freestanding PIE compiler flags kept in `guest.rs` and `scripts/build-native-guest`.
- **Watch out**: Under default `APPINE_NATIVE_EXEC=auto`, Wayland clients execute natively while wrapper `/bin/sh` stays in DBT, so full forced-native Wayland runs still require `APPINE_NATIVE_EXEC=1`.
- **Source**: 53c44809

## Superseded

- ~~Detached Android DNS preload thread and host `on_tty` shell check in 86d7523c~~ → replaced by **D2** in 73394ffd (2026-11-21, implicit refinement).
- ~~Relying on the inherited `2026-11-15` split-only verification baseline in D1 (60790c14, 39e55b4b)~~ → replaced by **D1**'s full source-verified refresh in f4140be4 (2026-12-16, implicit refinement).
- ~~Relying on the `2026-12-16` map verification baseline in D1 (f4140be4)~~ → replaced by **D1**'s full source-verified refresh in a1dc6e27 (2026-12-27, implicit refinement).
- ~~Asserting legacy `< 4 GiB` `[vdso]` placement on Tier 2 in `rootfs.rs::rlimit_stack_at_execve_sets_the_stack_and_layout` (5fea3e7d)~~ → replaced by **D26** in 7e1ac748 (2026-12-29, implicit refinement).
