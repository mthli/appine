# Machine lifecycle and virtual init (kernel/boot) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/boot"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Decisions made before kernel/boot was split from kernel/process retain their `kernel/process` tags in `.agents/decisions/kernel/process.md`: D9, D35, D53, the host-stop part of D30 and the host-spawn part of D43; D16 retains the process-reaping contract.

## Active

### D1: Boot owns machine startup, host spawn and virtual init

- **What**: kernel/boot owns machine lifecycle types and methods, inittab, INIT and reboot. Installing descriptors 0 through 2 at host launch observes the new group's fd limit.
- **Why**: Startup, host-launched programs and PID 1 policy have a lifecycle separate from general task execution.
- **Tradeoffs**: Shared kernel state, general reaping, waits, statistics and console behavior stay with their existing owners; host CLI launch integration belongs to harness/cli.
- **Watch out**: Keep spawn registration and worker teardown ordered, and retain the inherited Android poweroff question.
- **Source**: 8a17e4a9; d053be24; 60790c14; 39e55b4b, 576501d3

### D2: Startup installs an optional GPU renderer per machine

- **What**: `Machine` accepts an optional GPU renderer at startup and installs it only after the host probe and mapper succeed.
- **Why**: Guest startup must still succeed on hosts without a usable GPU.
- **Tradeoffs**: Hardware probing adds startup work when GPU mode is enabled.
- **Watch out**: Probe stalls or failures can disable GPU acceleration for that boot.
- **Source**: 87c7d9db

### D3: Host spawn reports lookup and mapping failures separately

- **What**: Propagate missing executables and inittab paths as ENOENT and reject a doomed image before starting its task.
- **Why**: A host launch needs an actionable load result.
- **Tradeoffs**: Host spawn reports a load failure at this boundary.
- **Watch out**: Check the loader's doomed flag even on successful return.
- **Source**: 849bf98a, d5b808e8

### D4: Host-launched processes share PID 1’s initial PID namespace

- **What**: During host spawn, assign the new thread group the PID namespace returned by `k.pid_ns_of(INIT)`.
- **Why**: Independent host-launched sessions must see the same namespace-scoped `vm.memfd_noexec` setting.
- **Tradeoffs**: Sharing the existing namespace adds no per-session state.
- **Watch out**: Test helpers that construct a `ThreadGroup` without PID 1 still create a standalone namespace.
- **Source**: c3903020

### D5: `Machine::start_with_devices` attaches optional audio and display backends and tears them down off-BKL in `kill_all`

- **What**: `Machine::start_with_devices(options, gpu, audio, display)` attaches optional host audio and display backends alongside a GPU renderer (keeping `start` and `start_with_renderer` delegating), pins `Kernel::{display, display_listener}` on `Vfs::display_socket_ino()` at kernel start, and tears down `AudioCard::shutdown()` and `DisplayBackend::shutdown()` off-BKL in `Machine::kill_all` after guest threads exit so `shutdown`, `stop` and `Drop` share one teardown path.
- **Why**: Host callers need to attach optional audio and display backends at machine startup and close active audio streams and compositor threads reliably without deadlocking on the BKL.
- **Tradeoffs**: Widens `start_kernel` and `Machine::start_with_devices` to four parameters, which may warrant a `MachineDevices` struct if more optional host backends are added later.
- **Watch out**: Preserve calling `AudioCard::shutdown()` and `DisplayBackend::shutdown()` only after releasing the BKL and exiting guest threads so compositor or audio threads holding connections cannot deadlock on the BKL.
- **Source**: becaa503, 7ed6797e

### D6: `Machine::drop` joins background DBT cache loaders before flushing pending writes

- **What**: `Drop for Machine` invokes `cache.wait_background_loads()` immediately before `cache.flush_pending()`.
- **Why**: In-flight background `"appine-dbt-load"` validation workers must finish their `persisted`/rejection updates and file mappings before shutdown flushes pending writes and syncs the store.
- **Tradeoffs**: Machine teardown waits for any active `.dbt` validation pass before flushing pending writes.
- **Watch out**: Background workers must never hold `Arc<DbtDiskCache>` or acquire the BKL so `wait_background_loads()` in `Drop for Machine` can never deadlock.
- **Source**: 709bd83d

### D7: `Machine::start_kernel` rejects unsupported `Tier::DirectArena` and enables `dbt_cache` for all DBT tiers

- **What**: Reject `Tier::DirectArena` in `Machine::start_kernel` with `RunError::TierUnavailable` when `!direct_arena::is_supported()`, enable `dbt_cache` whenever `options.tier.uses_dbt()`, and forward `k.tier.uses_direct_arena()` when loading host-spawned processes.
- **Why**: Machine startup needs consistent Tier 2 capability gating while keeping persistent `.dbt` caching active for demoted or overflow processes.
- **Tradeoffs**: CLI callers requesting `--tier 2` on 16 KiB or non-aarch64 hosts fail fast instead of silently benchmarking Tier 1.
- **Watch out**: Non-Android hosts embedding `appine_kernel` must check `direct_arena_supported()` if they want automatic fallback.
- **Source**: 2ef5f4ed

### D8: `Machine::start_kernel` validates `Tier::Native` up front and `Machine::spawn_process` spawns native helpers off-BKL with single DBT fallback

- **What**: Resolve `MachineOptions::native_guest` into `Arc<HelperLaunch>` in `Machine::start_kernel` (failing with `RunError::TierUnavailable` if missing), run `native::spawn_and_load` outside the BKL in `Machine::spawn_process` (re-locking only to attach via `Mm::from_native_spawn` and `Task::attach_native_main`, and dropping failed `NativeProc` unlocked), and fall back on failure through a single Tier 1 DBT path matching `exec`.
- **Why**: Host-launched processes needed up-front Tier 3 validation and native initial launch without blocking other guest tasks across helper spawn/`waitpid` or duplicating DBT fallback code.
- **Tradeoffs**: Adds explicit lock scoping around `spawn_and_load`, and a helper startup failure during host spawn falls back to Tier 1 DBT rather than failing `spawn`.
- **Watch out**: Ensure state checked before dropping the BKL for `spawn_and_load` does not rely on invariants that can change before re-acquisition during initial spawn.
- **Source**: d6b72c7a, 5fbcb237, 9702ecdc

### D9: `Machine::spawn_process` scopes its BKL body in an inner closure with a `Relock` unwind guard

- **What**: Execute the BKL-held body of `Machine::spawn_process` inside an immediately invoked closure with `keep_native: Option<Arc<NativeProc>>` declared outside and a `Relock` drop guard around off-BKL `spawn_and_load` so normal returns, early errors (`image.doomed`, `terminal::attach`), and panics all drop BKL-owned `Rc` locals under the BKL while dropping any final `Arc<NativeProc>` unlocked.
- **Why**: Error paths calling explicit `drop(k)` before returning `Err` and panics during off-BKL `spawn_and_load` previously dropped `vfs`, `exe`, `mm`, and `spawned.auxv` `Rc`s outside the BKL.
- **Tradeoffs**: Adds one level of closure nesting inside `spawn_process` to eliminate fragile manual `drop(k)` error paths.
- **Watch out**: Populate `keep_native` immediately after `spawn_and_load` succeeds so `NativeProc` stays alive until after the inner closure releases the BKL.
- **Source**: eb21c3fe

### D10: `MachineOptions::dbt_cache_dir` lets hosts override the persistent `.dbt` cache directory

- **What**: `MachineOptions` adds `dbt_cache_dir: Option<PathBuf>`, and `Machine::start_kernel` resolves `options.dbt_cache_dir.clone().unwrap_or_else(|| vfs.store().dbt_cache_dir())` when initializing `Kernel::dbt_cache`.
- **Why**: Android needs persistent `.dbt` templates stored under `context.cacheDir` while CLI runs and isolated store tests continue defaulting to `<store_dir>/dbt-cache`.
- **Tradeoffs**: Adds one field to `MachineOptions`, requiring struct-literal callers and tests to specify `dbt_cache_dir: None`.
- **Watch out**: Hosts overriding `dbt_cache_dir` are responsible for clearing or isolating that directory when swapping or resetting the backing rootfs store.
- **Source**: 768ab333

### D11: `Machine::spawn` forwards the resolved executable path to `native::fast_svc_enabled`

- **What**: Pass `&exe` into `crate::native::fast_svc_enabled(envp, &exe)` during initial process spawning in `Machine::spawn`.
- **Why**: Binary translators launched directly as PID 2 need the same resolved-path Fast-SVC policy as processes started through `execve`.
- **Tradeoffs**: Couples `native::fast_svc_enabled`'s signature to the resolved executable path at both Tier 3 launch sites (`Machine::spawn` and `execve`).
- **Watch out**: Any future Tier 3 launch path calling `fast_svc_enabled` must pass the resolved executable path rather than `argv[0]`.
- **Source**: d07969e0

## Superseded

- ~~Holding the BKL across native `spawn_and_load` and failed `NativeProc` drops in `Machine::spawn_process` (d6b72c7a)~~ → replaced by **D8** in 5fbcb237 (2026-12-26, no SUPERSEDES declared)
