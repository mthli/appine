# Program execution (kernel/exec) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/exec"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Decisions on execve and the ELF loader made before kernel/exec was split from kernel/process keep their `kernel/process` tags and live in `.agents/decisions/kernel/process.md`: D7, D17, D31, D41, D43, D46 and D51.

## Active

### D1: kernel/exec is split out of kernel/process
- **What**: kernel/exec owns `loader.rs` and the execve section of `syscall/proc.rs`: arguments, targets, `#!` scripts, `ETXTBSY`, the effects of set-id bits and file capabilities, the ELF loader with doomed images, `NativeElfPlan`/`build_native_stack`, Direct Arena loader bounds, the point of no return, `exe_file`, the executable cache and the names of the program's mappings, verified against current source in `.agents/maps/kernel/exec.md` (`f4140be4`, `a1dc6e27`); exec credential computation reads the executing task's `no_new_privs` flag.
- **Why**: execve and the ELF loader are a self-contained path (6.1's `fs/exec.c` and `binfmt_elf.c`) changed often on their own, and the map needed full source-verified refreshes after accumulating drift and Direct Arena / Tier 3 loader additions.
- **Tradeoffs**: Execution spans task teardown in kernel/process, host spawn in kernel/boot and timer clearing in kernel/time, alongside credentials, namespaces, memory, signals and file-related modules; tracing implementation and vDSO construction belong to kernel/ptrace and kernel/vdso.
- **Watch out**: A step added to the point of no return without updating its ordered list in the map, or ELF loader, auxv and `exe_file` drift against `kernel/mm`, `kernel/cred` and `kernel/vdso`.
- **Source**: b320f8e; 8a17e4a9; d053be24; 60790c14; 39e55b4b, 71790fde, f4140be4, a1dc6e27

### D2: Automatic Tier 1 memop discovery is restricted to SHA-256-verified bundled Alpine musl

- **What**: `loader.rs` verifies the bundled Alpine 3.24.3 musl image by SHA-256 (caching `Option<Arc<BundledLibc>>` by `(dev, ino, ctime, size)` up to 256 entries) and discovers `(file_off, kind)` entries via `parse_elf_memops`, validating ELF64 headers/sections/executable `PT_LOAD` containment and matching `STB_GLOBAL`/`STB_WEAK` standard C memop names only.
- **Why**: ELF symbol names alone cannot guarantee implementation semantics against guest-defined or `LD_PRELOAD`-interposed functions, and earlier raw `st_value` scanning broke when `p_vaddr != p_offset`.
- **Tradeoffs**: Static executables, glibc and other libc builds run normal Tier 1 guest code, and cache overflow at 256 entries causes a one-time re-scan.
- **Watch out**: Refresh the SHA-256 fingerprint and size whenever the bundled Alpine musl changes, and future glibc support will need internal IFUNC symbol matching re-added if desired.
- **Source**: f2690b02, dc43dc57, fd91c633, 9b3b6860, 6b59a1b4, c8f01dbf

### D3: Bundled musl verification uses an inline pure-Rust SHA-256 helper

- **What**: `core/kernel/src/loader.rs` implements a self-contained FIPS 180-4 `sha256` function with standard test-vector coverage instead of depending on the `sha2` crate.
- **Why**: Adding `sha2` pulled seven transitive runtime crates into `appine-android`, requiring matching license notices and dependency maintenance for a single one-time file hash.
- **Tradeoffs**: Software SHA-256 is slower than hardware-accelerated `sha2`, though it runs at most once per host process on the 723 KB bundled musl image.
- **Watch out**: Keep this helper scoped to fixed-size file verification in `loader.rs`, not general high-throughput or constant-time cryptographic use.
- **Source**: 6b59a1b4, c8f01dbf, 189c6c98

### D4: `execve` clears `TaskState::restart` at the point of no return

- **What**: `execve` clears `cx.t.restart = None` alongside `altstack` and `saved_sigmask` at the point of no return in `syscall/proc.rs`, paired with clearing it on `EINTR` conversion in `signal::deliver`.
- **Why**: Leaving `TaskState::restart` populated across `execve` allowed a subsequent `restart_syscall` in the new image to resume a stale sleep or futex.
- **Tradeoffs**: None.
- **Watch out**: Keep `execve`'s point-of-no-return state reset synchronized if future per-syscall restart state is added to `TaskState`.
- **Source**: 849bf98a

### D5: `execve` enforces `ETXTBSY` on scripts and `PT_INTERP`, pins mounts, and skips ptrace exec stops on doomed images

- **What**: `execve` checks `open_for_write` on the initial target, every `#!` hop and `PT_INTERP`, propagates `image.doomed` to `exec_done` so doomed images flush hardware debug slots, skip `ptrace::exec`/`ptrace::syscall_exit` and deliver the forced `SIGSEGV` immediately, and pins executable/interpreter mounts on segment VMAs (`label_image`/`interp_label`) and `ExeFile`. Open the main executable and interpreter through shared writer and mount checks, preserve pinned regular backing across rename or unlink, and report main-image reads before opening the interpreter.
- **Why**: `execve` missed `ETXTBSY` on nested `#!` scripts and `PT_INTERP`, reported ptrace exec/syscall-exit stops for doomed images, and left executable/interpreter mounts unpinned for `umount2`.
- **Tradeoffs**: `execve`/`execveat` return `Result<bool, Errno>` instead of `Result<(), Errno>`, and `exec` runs `evict_unlinked_tmpfs` after `close_on_exec`.
- **Watch out**: `LoadError::Interpreter` passes `Errno::ETXTBSY` straight through `load_error`, so future loader error wrapping must keep `ETXTBSY` intact.
- **Source**: 0e02d7cd, 93a9b204, 30e5002e, f985c1f8

### D6: Secure `execve` computes `Args::arg_limit` before clamping the 8 MB stack limit

- **What**: `loader::Args` carries an explicit `arg_limit` computed via `loader::arg_limit(stack_limit)` in `syscall/proc.rs::exec` before clamping `stack_limit` to `STACK_SIZE` (8 MB) for secure execs, and `loader::build_stack` enforces `args.arg_limit`.
- **Why**: Clamping `RLIMIT_STACK` to 8 MB before computing the argument limit capped secure-exec arguments at 2 MB instead of Linux 6.1's up-to-6 MB pre-clamp limit.
- **Tradeoffs**: Adds an explicit `arg_limit` field to `loader::Args` (initialized in `machine.rs` and loader tests) to decouple stack sizing from argument-limit sizing.
- **Watch out**: `Machine::spawn` passes `arg_limit(STACK_SIZE)` directly because host-spawned processes start with the default 8 MB stack limit.
- **Source**: 2609ab43

### D7: Non-leader `execve` takeover clears stale `leader_serial` and `leader_tracer`

- **What**: `kill_other_threads` clears `g.leader_serial = None` and `g.leader_tracer = None` alongside `g.leader_exit = None` when a non-leader thread takes over `tgid` during `execve`.
- **Why**: Replacing the thread-group leader in a non-leader `execve` otherwise left stale `leader_serial` and `leader_tracer` fields on `ThreadGroup`.
- **Tradeoffs**: Adds two reset lines in `syscall/proc.rs` to keep `ThreadGroup` leader-exit invariants self-consistent across exec handover.
- **Watch out**: Keep `kill_other_threads` updated if additional leader-exit fields are added to `ThreadGroup`.
- **Source**: 13dd5ae4

### D8: Exec finishes the old address space before completing image takeover

- **What**: Flush shared FUSE ranges after final release_mm stores, run post-syscall sweeps, leave syscall accounting, then synchronize and complete exec.
- **Why**: Final stores and cleanup must precede the new image becoming active.
- **Tradeoffs**: Successful and doomed exec paths share dispatch cleanup.
- **Watch out**: Preserve the old task identity across non-leader takeover.
- **Source**: b421eac0, e1fbd2ae

### D9: FUSE `execve` fetches `security.capability` lazily on `!nosuid` mounts and pins `FuseExe` on `ExeFile`

- **What**: `file_caps` lazily fetches FUSE `security.capability` via `Query::FileCaps` only on `!nosuid` non-script execs, maps roots through `conn.user_ns()` with `FileCaps::parse_in`, and records `FuseExe` on `ExeFile`.
- **Why**: `execve` previously ignored FUSE mount `nosuid` state, queried only the SQLite store for file capabilities, and left `ExeFile` without FUSE node identity.
- **Tradeoffs**: Non-nosuid FUSE execs incur one additional `FUSE_RETRY` round-trip before caching in thread-local `FILE_CAPS` for the syscall.
- **Watch out**: `ExecOpens` must keep deduplicating open and read notifications across the `Query::FileCaps` retry.
- **Source**: 7b505898

### D10: `STACK_TOP` and `ET_DYN_BASE` keep a 47-bit default map window inside 48-bit `TASK_SIZE`

- **What**: `loader.rs` keeps and documents `STACK_TOP = 1 << 47` and `ET_DYN_BASE = 0x5555_5555_0000` as Appine's 47-bit default map window inside the 48-bit `TASK_SIZE`, mirroring arm64 Linux's `DEFAULT_MAP_WINDOW_64` vs `TASK_SIZE_64` split.
- **Why**: Restricting default stack, PIE, and non-fixed placement to 47 bits preserves compatibility with 47-bit NaN-boxing and pointer-tagging runtimes such as LuaJIT GC64, SpiderMonkey, and JavaScriptCore.
- **Tradeoffs**: Processes receive a 128 TiB default window instead of 256 TiB for initial stack placement and non-fixed mappings.
- **Watch out**: Keep `STACK_TOP` and ELF segment upper-bound checks aligned with `kernel/mm`'s `mmap_top` and `1 << VA_BITS` bounds.
- **Source**: 7e2143cf

### D11: Bundled Alpine musl memop discovery includes `strlen` and `strcmp` under the SHA-256 trust boundary

- **What**: `loader.rs::memop_kind_for` registers `strlen` (`MEMOP_STRLEN`) and `strcmp` (`MEMOP_STRCMP`) alongside the existing length-bounded memops under the `STB_GLOBAL`/`STB_WEAK`, `STT_FUNC`, executable `PT_LOAD`, and SHA-256-verified read-only `memfd` snapshot checks (using 8 of 32 `APPINE_DBT_MEMOPS` slots on Alpine 3.24.3 musl).
- **Why**: Filtering out `strlen` and `strcmp` prevented bundled Alpine musl workloads from using Tier 1's SWAR and `exec_memop` fast paths.
- **Tradeoffs**: Acceleration stays limited to the pinned bundled Alpine musl snapshot while static binaries and unpinned glibc continue running translated guest code.
- **Watch out**: Updating the bundled Alpine musl archive requires re-verifying that `strlen` and `strcmp` stay `STT_FUNC` inside executable `PT_LOAD` and total discovered memops stay within `APPINE_DBT_MEMOPS`.
- **Source**: fc34ad74

### D12: `execve` carries memory merging and inheritable MDWE into the new address space

- **What**: Immediately before installing the new `Mm`, copy `memory_merge` and retain `PR_MDWE_REFUSE_EXEC_GAIN` unless `PR_MDWE_NO_INHERIT` clears it.
- **Why**: Linux 6.12.115 preserves both settings across exec and lets a process opt out of MDWE inheritance.
- **Tradeoffs**: The ELF loader has already mapped the new image when inherited MDWE takes effect.
- **Watch out**: Check each new per-`Mm` policy’s inheritance rules at this handoff.
- **Source**: d72bdef7, 3dbd72b8

### D13: `BundledLibc` stays scoped to exported public memop symbols instead of pinning stripped `ld-musl` linker routines

- **What**: `loader.rs` keeps `BundledLibc` restricted to public `.dynsym` `STB_GLOBAL`/`STB_WEAK` C memop symbols and closes Direction D8-a in `docs/dbt-cold-start-directions.md` without pinning stripped internal `ld-musl` dynamic-linker offsets.
- **Why**: Empirical probing showed stripped internal `ld-musl` symbol lookup and relocation routines offer too narrow a startup win to justify brittle raw byte-offset pinning.
- **Tradeoffs**: Forgoes a theoretical ~15–20 ms Firefox Parent startup ceiling (~1–3 ms on smaller binaries) in `ld-musl` symbol lookup and relocation.
- **Watch out**: Revisit only if a critical-path workload or distro (such as unoptimized glibc or a `> 50k`-relocation binary) spends materially higher CPU in dynamic linking than Alpine musl.
- **Source**: 3a33a3cd

### D14: `loader.rs` extracts `NT_GNU_BUILD_ID` via a shared note pipeline and places `ET_DYN` `PT_INTERP` at canonical slots

- **What**: `loader.rs` unifies ELF `PT_NOTE` iteration (`next_note`) for `has_go_note` and `gnu_build_id`, exposes `canonical_library_key` backed by a 1024-entry `(dev, ino, ctime, mtime, size)` cache over 4 KiB `pread` (requiring executable `ET_DYN` with `map_len == elf_span`), and places `ET_DYN` `PT_INTERP` via `Mm::find_canonical_free` when `addr >= lo` (falling back to `Mm::find_free`).
- **Why**: Shared libraries in `Mm::map` and `ET_DYN` dynamic linkers (`ld-musl`, `ld-linux`) need stable canonical virtual addresses across varying `RLIMIT_STACK` and vDSO sizes.
- **Tradeoffs**: Retains a process-global 1024-entry metadata cache cleared on overflow and hashes `(file_size, head[..4096])` as a fallback for stripped Build-ID-less `.so` files.
- **Watch out**: Non-standard dynamic linkers that map individual `PT_LOAD` segments instead of reserving the full `hi - lo` span in the initial offset-0 `mmap` miss `map_len == elf_span` and fall back to `Mm::find_free`.
- **Source**: 56b0c450

### D15: ELF loading omits `DT_INIT_ARRAY` and `.eh_frame_hdr` pre-compile parsing (Direction D6 closed)

- **What**: `kernel/exec` leaves ELF loading and `Mm::map` free of `PT_DYNAMIC` `DT_INIT_ARRAY` and `PT_GNU_EH_FRAME` pre-compile parsing and records Direction D6 as Pareto-negative in `docs/dbt-cold-start-directions.md`.
- **Why**: Empirical live timelines and static CFG/FDE reachability probes showed only a 16.60 ms pre-`first_exec_hit` window on Firefox Parent and negligible startup recall (0.15%–0.27% on `libxul.so`, 0.02% on `libgtk-3.so.0`).
- **Tradeoffs**: Forgoes pre-compiling `DT_INIT_ARRAY` static constructors on constructor-heavy libraries like `libLLVM.so.22.1` (running off Firefox Parent's critical path in async `glxtest`).
- **Watch out**: Revisit only if a critical-path workload emerges whose cold startup is dominated by large `DT_INIT_ARRAY` constructors with a wide pre-execution window.
- **Source**: e67c9515

### D16: `CanonicalElf` tracks `max_align` for glibc reservation matching and `exec` clears `Task::last_ro_regular_fd`

- **What**: `loader.rs` records power-of-two `PT_LOAD` `max_align` in `CanonicalElf`, factors `canonical_elf` across `canonical_library_key` and `canonical_library_reserve_key` (matching `span + max_align` or `span + max_align - PAGE_SIZE` for `PAGE_SIZE < max_align <= LEAF_SPAN`), and `syscall/proc.rs::exec` clears `Task::last_ro_regular_fd` at the point of no return.
- **Why**: Matching glibc's aligned anonymous library reservation length against a shared library's ELF layout needs `PT_LOAD` alignment metadata without duplicating ELF parsing or leaking pre-exec open hints into the new image.
- **Tradeoffs**: Libraries with `max_align > LEAF_SPAN` (over 2 MiB) are excluded so 2 MiB-aligned canonical slots never require upward realignment by glibc.
- **Watch out**: Non-standard linkers whose alignment slack differs from `+ max_align` or `+ max_align - PAGE_SIZE` miss `canonical_library_reserve_key` and fall back to `find_free`.
- **Source**: 06556564

### D17: Production ELF loaders accept explicit `direct_arena: bool` from the kernel's selected `Tier`

- **What**: Pass `direct_arena: bool` into `loader::load_prepared` from `execve` and host spawns (gating `loader::load` and later `loader::load_with_arena` under `#[cfg(test)]` per D20) instead of checking `enabled_for_envp` globally.
- **Why**: Enabling Direct Arena layouts unconditionally via `enabled_for_envp` altered address-space layouts even when the kernel was configured for Tier 0 or Tier 1.
- **Tradeoffs**: Test callers continue using `load` with `direct_arena = false` while every production loader call must explicitly forward `tier.uses_direct_arena()`.
- **Watch out**: Ensure any new loader entry point forwards `tier.uses_direct_arena()` rather than defaulting to `false`.
- **Source**: 2ef5f4ed

### D18: Uncompressed APK native helpers launch via `/system/bin/linker64` and sanitize inherited state at startup

- **What**: Resolve `<apk>!/...` helper paths in `native.rs` as `HelperLaunch::AndroidLinker` (verifying APK `R_OK` and `/system/bin/linker64` `X_OK`) alongside `HelperLaunch::Direct`, and make `guest.c` close FDs `>= 5`, reset signals `1..64` to `SIG_DFL`, clear signal masks, and unmap `[64 KiB, 256 GiB)` at startup.
- **Why**: With `jniLibs.useLegacyPackaging = false`, `dladdr` resolves `<apk>!/lib/<abi>/libappine.so` rather than an extracted file, and `/system/bin/linker64` installs `debuggerd` handlers and opens `ZipArchiveCache` FDs before `_start`.
- **Tradeoffs**: Adds `/system/bin/linker64` startup overhead per native helper spawn and maintains both `AndroidLinker` and `Direct` launch variants.
- **Watch out**: Monitor Android Bionic `linker64` CLI and SELinux `system_linker_exec` changes across OS releases, relying on `spawn_and_load`'s DBT fallback on launch failure.
- **Source**: b06dc000

### D19: Native execution detects host `AT_PAGESZ` dynamically and rejects incompatible 4 KiB-only ELFs before spawn

- **What**: Read host `AT_PAGESZ` dynamically in `guest.c` (keeping `THREAD_CTX_HEADER_SIZE = 4096` distinct from `g_page_size`), propagate `native::host_page_size()` through `ShmMapping::create`, guest `AT_PAGESZ`, and `/proc/<pid>/maps` `SIGRET_STUB_VA` filtering, and validate `(vaddr ^ offset) % host_page == 0`, non-overlapping differing-protection segments, and `PT_GNU_RELRO` alignment in `Prepared::plan_native_with_page_size`.
- **Why**: Hardcoding 4 KiB pages broke 64 KiB-aligned ELFs on `mmap`/`mprotect`/`brk` and leaked `SIGRET_STUB_VA` on 16 KiB Android kernels.
- **Tradeoffs**: Native guests on 16 KiB hosts observe `AT_PAGESZ = 16384` (unlike DBT's 4096), and 4 KiB-only main/interpreter ELFs fall back to DBT before helper spawn.
- **Watch out**: A 64 KiB-aligned native binary that later `dlopen`s a 4 KiB-aligned third-party `.so` cannot fall back to DBT after `execve`.
- **Source**: f3f7aafe

### D20: Tier 3 helper discovery uses explicit `resolve_helper_launch` gated on `Tier::Native` instead of `APPINE_NATIVE_HELPER`

- **What**: Remove the `APPINE_NATIVE_HELPER` environment variable and process-wide `OnceLock`, resolve explicit `override_path` without `dladdr` fallback in `resolve_helper_launch`, export `native_supported()`, gate `reserve_for_exec` on `Tier::Native`, and mark unused `loader::{ReadInterp, load_with_arena}` `#[cfg(test)]`.
- **Why**: Process-wide `APPINE_NATIVE_HELPER` caching silently fell back to DBT on bad paths and ignored the machine's selected `Tier`.
- **Tradeoffs**: Host tooling must pass `--native-guest` rather than injecting a helper path via `APPINE_NATIVE_HELPER`.
- **Watch out**: External scripts previously relying on `APPINE_NATIVE_HELPER` must migrate to `--tier 3 --native-guest <path>`.
- **Source**: d6b72c7a

### D21: `NativeElfPlan` validates full 16 KiB/overlap/bounds invariants up front and `execve` refreshes IDs and drops `NativeProc` unlocked

- **What**: Harden `NativeElfPlan` checks in `loader.rs` (`relro_start`/`relro_end` allowing standard AArch64 RELRO at `PT_LOAD` start, `ET_EXEC` interpreter overlap, `main_end <= MMAP_FLOOR` (`32 GiB`), and `checked_add`), and update `syscall/proc.rs::exec` to seed IDs from `new_cred`, refresh all six IDs under BKL post-spawn, kick if interrupted, and drop old/failed `NativeProc` inside `cx.unlocked`.
- **Why**: Earlier validation missed misaligned `relro_start`, overflow, overlapping same-protection segments, `ET_EXEC` interpreter overlap, and `MMAP_FLOOR` `brk` bounds, while `execve` seeded stale credentials and dropped `NativeProc` under the BKL.
- **Tradeoffs**: Rejects marginal or non-16 KiB-compatible ELF layouts earlier (falling back to Tier 1 DBT) rather than attempting best-effort native mapping.
- **Watch out**: Monitor `loader::tests` for exotic linker scripts with unusual `PT_GNU_RELRO` or overlapping `PT_LOAD` layouts that may fall back to DBT.
- **Source**: 5fbcb237, 101115cf

### D22: `NativeLoadSeg` carries an explicit `is_interp` flag for Fast-SVC segment filtering

- **What**: Add `is_interp: bool` to `NativeLoadSeg` in `loader.rs` and populate it in `Prepared::plan_native_with_page_size`.
- **Why**: `native::spawn_and_load` needs to distinguish `PT_INTERP` dynamic-linker segments from main executable segments when deciding which segments undergo load-time Fast-SVC scanning.
- **Tradeoffs**: Adds one boolean field to the internal `NativeLoadSeg` plan struct.
- **Watch out**: Keep future segment-push sites in `plan_native_with_page_size` tagging `is_interp` accurately.
- **Source**: 7bc39396

### D23: `loader::build_stack` shares `build_native_stack` serialization and `exec`/`check_native_page_size` factor repeated helpers

- **What**: Have `loader::build_stack` delegate `argv`/`envp`/`auxv` serialization to `build_native_stack` (writing the serialized image in one `mm.write_kernel` call after `map_stack`), precompute `Vec<SegRange>` once in `Elf::check_native_page_size`, share test ELF helpers, and extract `native_ids_for`, `drop_spawned_unlocked`, and `label_range` in `syscall/proc.rs`.
- **Why**: `build_stack` duplicated ~65 lines of stack layout logic from `build_native_stack`, `check_native_page_size` recomputed biased ranges inside nested loops, and `exec`/`label_image` repeated native ID, unlocked-drop, and labeling boilerplate.
- **Tradeoffs**: `build_stack` writes up to 46 B of zero alignment padding onto already-zeroed stack pages in its single `write_kernel` call.
- **Watch out**: Keep `build_native_stack` alignment and auxv invariants valid for both DBT and native execution paths.
- **Source**: 9702ecdc

### D24: Direct Arena initial ELF loads anchor at the `4 GiB` buddy baseline and fall back to 47-bit layout above it

- **What**: `loader::fits_direct_arena` checks executables against `STACK_TOP_DIRECT - STACK_SIZE` (`4 GiB - 64 KiB - 8 MiB`) with `ET_DYN_BASE_DIRECT = 256 MiB`, falling back to the 47-bit layout for binaries exceeding that baseline span.
- **Why**: Ordinary Direct Arena processes need to start inside a `4 GiB` buddy block and expand elastically on demand rather than reserving a larger initial window at `execve`.
- **Tradeoffs**: Rare binaries with an `ET_EXEC` segment or static span exceeding `4 GiB - 64 KiB - 8 MiB` fall back to Tier 1 47-bit layout instead of starting in an 8–32 GiB arena.
- **Watch out**: An `ET_DYN` interpreter pushed above `4 GiB` during loading hits `Elf::map`'s `stack_top() - STACK_SIZE` check and becomes `Image::doomed`.
- **Source**: 8351a7f3

### D25: Direct Arena `execve` maps native host `[vvar]`/`[vdso]` at high VA `VDSO_TOP_DIRECT` using `!vdso::host()`

- **What**: `loader::load_prepared` sets `use_svc_vdso = !crate::vdso::host()`, places `[vvar]` and native host `vdso::image()` via `mm.find_high_vdso_base` under `VDSO_TOP_DIRECT = (1 << 47) - 16 MiB` for Direct Arena loads, and assigns `mm.vdso` before `map_anonymous` so `insert_vma` recognizes the high-VA vDSO without sparse-high-VA locking or `memfd` allocation.
- **Why**: Foreign host `[vvar]` pages could not be mirrored into the arena, and the interim `vdso::svc_image()` workaround (`9fcb60d5`) caused 2.8x–5.5x `exits_svc` on clock-heavy workloads and needed fragile post-demotion patching, whereas Hybrid Tier 2 resolves high-VA `[vvar]` loads through `STUB_ARENA_TLB`.
- **Tradeoffs**: Direct Arena processes place `[vdso]` near `128 TiB` instead of below `4 GiB`, matching standard 48-bit Linux layout while remaining canonical across `CodeGroup` peers.
- **Watch out**: Placement relies on `VDSO_TOP_DIRECT` staying free below `1 << 47` at `execve` time and falls back to `find_free` if occupied.
- **Source**: 9fcb60d5, 74c92379

### D26: Non-`vfork` `execve` records `Mm::note_fork_exec()` to disable parent Tier 2 fork fast-tracking

- **What**: `syscall/proc.rs::exec` invokes `cx.mm().note_fork_exec()` immediately after `g.sample_rss_at_exec(&cx.mm())` whenever `!cx.task.vfork.get()`.
- **Why**: `ForkArenaStats` needs an immediate signal on `fork + exec` parents like `sh` and `make` so short-lived exec children are never fast-tracked into Tier 2 Direct Arenas.
- **Tradeoffs**: `vfork + exec` children intentionally skip incrementing `execed` because they borrow the parent's `Mm` rather than creating a forked `Mm`.
- **Watch out**: Preserve the `!cx.task.vfork.get()` guard so a `vfork` child never marks its parent's own `parent_fork_stats`.
- **Source**: 19cfdd87

### D27: Tier 2 `execve` uses `load_prepared_with_defer` and `is_compact_layout()` for short-lived deferred arenas

- **What**: Add `loader::load_prepared_with_defer`, compute `exec_arena_key` and `defer_arena` (`ArenaOwners::is_short_lived_exec`) pre-unlock in `syscall/proc.rs::exec`, and gate high-VA vDSO placement in `loader.rs` on `is_compact_layout()` rather than `is_direct_arena_eligible()`.
- **Why**: Repeated short-lived Tier 2 `execve` commands need to select the deferred `< 4 GiB` layout off-BKL and record `Mm::exec_arena_key` while keeping compact high-VA vDSO placement decoupled from immediate arena eligibility.
- **Tradeoffs**: Adds one FNV-1a hash of the `argv[0]` basename per Tier 2 `execve`.
- **Watch out**: Keep `load_prepared` forwarding `defer_arena = false` so existing non-`execve` callers preserve their default behavior.
- **Source**: 6926254b

### D28: Native ELF planning normalizes `filesz == 0` anonymous-only `PT_LOAD` segments to `RW[X]`

- **What**: Normalize `filesz == 0` `PT_LOAD` segments to `prot::READ | prot::WRITE | (s.prot & prot::EXEC)` inside `Prepared::plan_native_with_page_size` in `loader.rs`.
- **Why**: ELF binaries with read-only `filesz == 0` anonymous-only `PT_LOAD` segments failed `ElfTest.AnonOnlySegment` under Tier 3 when the helper tried to map and zero-fill them.
- **Tradeoffs**: Applies a localized permission normalization during native ELF planning instead of adding a `filesz == 0` special case in `guest.c` bootstrap.
- **Watch out**: Keep `s.prot & prot::EXEC` masked in so non-executable anonymous-only segments never gain execute permission.
- **Source**: deac282a

### D29: `execve` passes the resolved executable path `&exe` to `native::fast_svc_enabled`

- **What**: Pass the resolved executable path `&exe` alongside `&envp` to `crate::native::fast_svc_enabled(&envp, &exe)` in `core/kernel/src/syscall/proc.rs::exec`.
- **Why**: Guest binary translators launched through `execve` (such as `/usr/libexec/valgrind/memcheck-arm64-linux`) must be identified by resolved path so Tier 3 disables Fast-SVC rewriting before bootstrap.
- **Tradeoffs**: Adds one argument at the `exec` call site with no extra allocations or path lookups.
- **Watch out**: Symlinked or renamed binary translators whose resolved path does not match `kernel/native`'s `/valgrind/` or `qemu-aarch64*` matcher keep Fast-SVC enabled.
- **Source**: d07969e0

## Superseded

- ~~`(st_dev, st_ino)` `st_value` symbol cache and duplicated ELF scanners in f2690b02, dc43dc57 and fd91c633~~ → replaced by **D2** in 9b3b6860 (2026-11-21).
- ~~Scanning arbitrary executables/shared libraries and matching glibc internal IFUNC memop names in f2690b02, dc43dc57 and 9b3b6860~~ → narrowed by **D2** in 6b59a1b4 and c8f01dbf (2026-11-21, implicit refinement).
- ~~Adding the `sha2` crate dependency for bundled musl verification in 6b59a1b4 and c8f01dbf~~ → replaced by **D3** in 189c6c98 (2026-11-21).
- ~~Mapping `vdso::svc_image()` with `mm.vdso_svc = true` for Direct Arena loads in `loader::load_prepared` (9fcb60d5)~~ → replaced by **D25** in 74c92379 (2026-12-28, no SUPERSEDES declared).
