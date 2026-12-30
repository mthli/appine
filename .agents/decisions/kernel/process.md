# Processes and threads (kernel/process) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/process"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60). D1–D13 were seeded by hand from the retired design
> doc §6 and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite
> commits.

## Constraint index (compressed active decisions)

> Full text of D1–D5, D7–D10, D12, D15–D17, D20–D22, D24–D26: `git show 248d79f637c8f05dadc6ef9fdb0733c568c6a468:.claude/decisions/kernel/process.md`

> Full text of D27–D32: `git show 260512d530d136e70f10564e248f7db876f07062:.claude/decisions/kernel/process.md`

> Full text of D33–D37, D39–D46 and D48: `git show 0553229be58764ca5a42f2ea64949373e99d9553:.claude/decisions/kernel/process.md`

- **D1** — Each guest thread is a host pthread scheduled by the host and pooled with its engine CPU state, so every guest thread costs a host thread and an eventfd, and a pooled host thread keeps the previous guest thread's nice, affinity and I/O priority until they are re-applied (rounds 04, 28)
- **D2** — All kernel-layer state sits behind one big kernel lock that guest code runs without and only waits and `Cx::unlocked` release mid-syscall, so kernel objects use non-atomic `Rc`/`RefCell` and nothing may hold them across a release (rounds 04, 29, 36, 38, 109, 189)
- **D3** — Up to half the host CPUs (1 to 4) spin about 30 µs on the BKL before sleeping, reading only its "held" flag and never touching the mutex until the flag reads free (round 188)
- **D4** — Every guest wait is one host `poll()` on the thread's own eventfd plus the host fds it waits on, never a blocking host syscall, and since events are level-triggered waiters must re-check their condition in a loop (design review §6, round 04)
- **D5** — Wakers request channels or objects and only matching waiters are signalled, after the BKL is released, so every file kind must register each object that affects its readiness or its waiters hang (rounds 16, 28, 49)
- **D7** — execve resolves and checks under the BKL but maps segments and builds the stack unlocked, touching only the new address space and self-locked structures (file maps) and re-checking after re-locking whether it was killed (round 28)
- **D8** — `threads-max` (by memory, at most half the host fd limit) binds root too and `RLIMIT_NPROC` defaults to half of it, so a fork bomb cannot exhaust the app's threads and fds, while host-launched processes bypass both by design (round 20)
- **D9** — PID 1 is a built-in init with no guest program that adopts orphans, runs a subset of `/etc/inittab` (no `respawn` or `askfirst`) at boot and shutdown on its own host thread so it never blocks the tabs, and takes root's SIGTERM/SIGUSR1/SIGUSR2 as reboot/halt/poweroff (design review §6, rounds 186, 187)
- **D10** — nice, affinity and I/O priority are per thread and applied to host threads, with raised priority stopping at host nice -4, real-time I/O becoming best-effort and real-time policies only recorded, and they must be re-applied whenever a pooled host thread starts a guest thread (rounds 19, 140)
- **D12** — Kernel pids and credential IDs stay global and pid and user namespaces translate them at every boundary (syscall arguments and results, procfs, siginfo, socket credentials), where a missed translation leaks a global ID into a namespace (rounds 116–123)
- **D15** — Every reader of guest times (`read_timespec`, the fast path, `timer_settime`, `read_itimerval`) goes through `timespec()` in `syscall/mod.rs`, which validates and saturates at KTIME_MAX, and a new reader that bypasses it brings back the `Instant + Duration` overflow panic (96cd8bd, 63b9e59)
- **D16** — A namespace's pid 1 becomes the new parent only while the namespace is not dead, so a dying namespace's orphans fall to the built-in init, which reaps them at once, though a subreaper inside the namespace still takes them first (65c44f6)
- **D17** — execve copies the fd table only above two references (another process sharing it through `CLONE_FILES`), as `unshare_files` does, relying on exiting threads dropping their references under the BKL before `kill_other_threads` returns (68cafce)
- **D20** — A thread leaving a live process hands every shared pending signal to `signal::retarget` once it has left its group, as `exit_signals` does (kernel/signal D16) (22e2b41)
- **D21** — `ThreadGroup::leader_exit` keeps an exited leader's name and CPU time from its exit until reaping, cleared when another thread's execve takes over the tgid, so procfs can show it as a zombie (kernel/procfs D17) (79a60cf)
- **D22** — `RLIMIT_MSGQUEUE` defaults to (819200, 819200) as on Linux, though mq_open does not enforce it (97b1d62)
- **D24** — With `CLONE_PARENT` the child takes the creating thread group's exit signal, while ptrace still picks the fork or clone event from the requested signal, as on Linux (14dede6)
- **D25** — A thread-targeted POSIX timer signal is sent only while its task still exists in the timer's process and is otherwise dropped, though a thread of the same process reusing that number still receives it (d98f60b)
- **D26** — Marking a robust lock owner-died translates its address with copy-on-write broken (or the page faulted in) before the compare-and-swap loop, since a plain translate does not break copy-on-write (kernel/mm's rule for writers through translate) (e4d3386)
- **D27** — `set_policy` follows `__sched_setscheduler`'s checks (reset-on-fork only with a kept policy, clamps against the current ones, `KEEP_PARAMS` validating only, nice only for `SCHED_OTHER` and `SCHED_BATCH`, `EPERM` beyond `RLIMIT_NICE` or for clearing reset-on-fork without `CAP_SYS_NICE`) and `KCMP_IO` compares I/O priority contexts; `sched_setattr` now validates policy before nice and commits only after both succeed (D61) (70c1bc6, dcacfb6)
- **D28** — `Kernel::ucounts` charges a new namespace to (namespace, euid) and each (parent, owner) pair up to the initial namespace, and clone, unshare and open_tree return `ENOSPC` at a `max_*_namespaces` limit before creating anything, so a new namespace kind must be checked and counted where it is created, and dead namespaces leave the counts only at the next check (6d05aa9)
- **D29** — When the first stage of `task::exit` panics, a second `bug::catch` still completes `vfork_done` and calls `remove_user` before the kill, while the rest of the stage is skipped and a salvage over borrowed state is only reported (6d1d9c0)
- **D30** — wait applies one eligibility rule (`__WCLONE` and `__WALL` by exit signal, zombies only for waits taking exits), #! nests five deep, tids wrap to 300 below `PID_MAX`, `appine-run` forwards its first stop signal and kills everything on one at least a second later, and the periodic checks stop through `Shared::stop_checks` with SeqCst on both sides (5d23297)
- **D31** — `loader.rs` reads a host file's `st_dev` and `st_ino` without a cast now that only Linux and Android hosts are built, so a 32-bit or other-libc target would only fail to compile (7c5e636)
- **D32** — Private memory and `FUTEX_PRIVATE_FLAG` operations key futexes by (mm, address) and shared memory by host memory or file, and `uid_map`/`gid_map` writes are checked against their opener as well as the writer, so the no-BKL path and `Mm::futex_key` must agree on which addresses are private and every writable shared mapping must call `note_shared_maps` (f6a82cc)
- **D33** — `FUTEX_WAKE_OP` runs its op on `futex::writable_word` with Linux's comparisons and futex argument rules (left by the fast path to the BKL path), `/proc/stat`'s `processes` counts every task, `PRIO_USER` translates through the caller's user namespace and matches each thread by its own real uid, and `reap_shm` runs at every thread exit and execve, cheap only while no segment is marked for removal (5d7b936, 1be1142)
- **D34** — setpriority and sched_setaffinity accept the same owner (by the target thread's credentials) or `CAP_SYS_NICE` over the target's user namespace, while sched_setscheduler and sched_setattr still require it in the initial namespace, so `syscall/sched.rs`'s two owner checks must stay matched to their syscalls (2aca260, 1be1142)
- **D35** — `MachineOptions::exception_trace` records `debug.exception-trace` before PID 1 exists, the app setting 1 and `appine-run` keeping arm64's default 0, so a new host must choose the value explicitly (7b7f73b)
- **D36** — `Task::vfork` mirrors `vfork_done` for the OOM killer on the timer thread, so every path completing `vfork_done` must clear it too; syscall 448 dispatches to process_mrelease and `FlockHolder` records the taker's tgid (39ea702)
- **D37** — prctl's guarded options given refused arguments return `EINVAL` from an arm of their own so that the prctl and futex default arms count only what is missing (options newer than 6.1 included), and a new guarded prctl arm must join that arm (99b4216)
- **D39** — `Kernel::unsharing` makes files whose shared store object is being copied with the BKL released wait per inode on `wake::LOCK`, and `ExeCache::forget` drops an inode whose data moved to another object (df6ee70)
- **D40** — With nonzero clock offsets, clone, execve and setns put the vDSO's svc stubs back through `Mm::vdso_syscalls`, never undone (an address space shared with a process back in the boot namespace keeps them), the loader maps `[vvar]` below the vDSO, and any new way to enter a time namespace must patch too (16364c0)
- **D41** — execve checks a script for writers (`ETXTBSY`) before looking at its interpreter, though the ELF interpreter and nested scripts are still unchecked, and tells the credential transition when another process shares the fs context, so set-id bits and file capabilities gain nothing then (c3e2f57, 6d9a9e8)
- **D42** — `dispatch()` reruns a syscall on `FUSE_RETRY` (a fresh token per syscall, at most 16384 times, then `EIO`, seen once by ptrace and seccomp) after reading the recorded page or serving the walk queries, so a side effect before a handler's last walk repeats and a handler mapping memory errors to `EFAULT` itself loses the retry (c008749, 3957a03)
- **D43** — The ELF loader follows 6.1's header, `PT_INTERP` and `AT_PHDR` rules, maps segments in order over each other (a shared page takes the later segment's permissions), loads ET_EXEC interpreters at their own addresses and turns late failures into an `Image::doomed` killed with SIGSEGV after the point of no return, while `Machine::spawn` still starts a doomed image at pc 0 (ef68770, 6d9a9e8)
- **D44** — PI futexes keep `PiWaiter`s in the futex queue and the word as the owner record, following `futex_lock_pi_atomic` without priority inheritance or ordering, with the requeue-PI commands `ENOSYS`, no hand-over at execve, and `pi_owners_exited` giving a gone owner's locks to their first waiter with `FUTEX_OWNER_DIED` (edd7f95)
- **D45** — `InSyscall` stamps each BKL syscall's global number on `Task::syscall` from after the entry stop and seccomp until the end-of-syscall sweeps, cleared on every way out of dispatch before stops and signal delivery, so anything waiting inside dispatch after the sweeps must come after the guard is dropped or it holds back the overlay sweep (0d82807)
- **D46** — `ExeFile::ovl` keeps the (mount, node, `Hold`) of a program run through an overlay, so `open_exe_file` can run a removed one from its store inode with the overlay mount's noexec and nosuid, until the overlay instance is gone (`ENOENT`) (9590431)
- **D48** — Each thread carries its own credentials: clone sets the creating thread's, execve sets both of the main thread's copies, and the scheduling, ioprio, `PRIO_USER` and `RLIMIT_NPROC` checks use the target thread's, so code writing `Task.cred` or `ThreadGroup.cred` directly leaves the two apart (1be1142)

> Full text of D50, D51, D56: `git show 3ad68857ee83ca9bb227d4d55db8611416ae226b:.agents/decisions/kernel/process.md`

- **D50** — Mark the vfork parent frozen during the wait and retain the mark through ptrace or error until a still-pending freeze has thawed (b593172)
- **D51** — At the arm64 exec point of no return, clear READ_IMPLIES_EXEC for every program before privileged personality cleanup, and read the brk flag before borrowing the address space (5760479)
- **D56** — Kernel-wide test hook 14 forces TCP filter refusal until the test explicitly disables it, and builds without test hooks always report ordinary host behavior (52dcc177; 20137e4c; d053be24; 39e55b4b)

> Full text of D18, D19, D23, D47, D49, D52–D55, D57–D63: `git show 1ea0c1ef9d686d7126bec2029fc928d4f6fdfc6b:.agents/decisions/kernel/process.md`

- **D18** — Process files read in the order their code runs (global state/BKL/context before waits in `kernel.rs`, lifecycle order in `syscall/proc.rs` and `impl Machine`, dispatch before argument helpers in `syscall/mod.rs`, helpers after callers elsewhere), so new code goes where it runs rather than at file ends (0758e3c; d2b1dc3)
- **D19** — `itimer::Expiry` keeps deadlines as monotonic instants or host wall-clock times (re-derived on every wait pass, never cached across waits), and the timer thread watches the host for clock jumps (hal D11) and wakes all tasks, timerfds (kernel/vfs D23) and message queues (kernel/ipc D3) (63b9e59)
- **D23** — `sched_setattr` resolves keep flags before validation in `sys_sched_setattr` order, records/inherits `uclamp_req` without host effect (`EINVAL` with short structs), and reads short versioned structs into a zeroed full-size buffer (bc44b65, e43c40c)
- **D47** — `cgroup::notify_changes` runs after BKL syscall sweeps, at `task::exit` end, before freezer waits and after timer-thread OOM checks (returning immediately when no observations exist), so membership and freezer changes must be marked before those checkpoints (kernel/procfs D38, kernel/cgroup D2) (affb1e2; 0f5c5132)
- **D49** — `sched_yield` runs on the fast path (D6) by clearing `in_guest` and calling `std::thread::yield_now` (never touching guest memory afterwards) and falls back to yielding inside `Cx::unlocked` on the BKL path (78b3284)
- **D52** — A signal-woken no-BKL timed wait hands its validated deadline to the BKL handler in `TaskState::fast_sleep` (consumed before reading time args and cleared after `dispatch` in `Exit::Svc`), so any new no-BKL wait must record it and hand-overs outliving one dispatch need a separate field (9593bae, 27609fe)
- **D53** — `Machine::spawn` creates the task and starts its host thread before inserting the thread group, init's child and watched slot (detaching the console on failure per kernel/tty D21), and test hook 13 arms `Trap::ThreadStart` (`EAGAIN`) (143bb86)
- **D54** — `Clock::Process` and `Clock::Thread` carry `Task::serial` from a global counter so timers vanish when their target thread exits or process is reaped (zombie clocks stay readable without firing), and all CPU clock decoders must translate pids via `Cx::pid_in`/`Fast::ns_tid` (82433e6)
- **D55** — `TaskSync::KernelEntry` records the syscall number (`u64::MAX` for non-svc), x0–x5, sp and pc on every exit from guest code before the fast path and clears on re-entry for `/proc/<pid>/syscall` (kernel/procfs D40, forgotten on delivery per kernel/signal D27) (f1212d8)
- **D57** — `Machine::cpu_time_ns` saturating-adds exited-thread CPU totals and all live threads' CPU time under the BKL; consumers must compare deltas rather than assume monotonicity because exit-stage panics can skip credit (1e5de64e; 20137e4c; d053be24; 39e55b4b)
- **D58** — The borrow-check guard updates its thread-local count in one TLS access and allows inlining its destructor to reduce overhead when borrow counting is enabled (b65799c8)
- **D59** — `add_stats` in `task.rs` sums `DbtStats::fast_loops` alongside the other Tier 1 counters on thread exit and must be updated whenever new fields are added to `DbtStats` (49585f4e)
- **D60** — `.agents/maps/kernel/process.md` is condensed in place under one read rather than extracting `kernel/sched`, leaving `kernel/sched` as the cleanest next split candidate if scheduling or lifecycle semantics grow back toward 80% (4fcd3e13)
- **D61** — `sched_setattr` validates policy and permissions with `set_policy(..., false)` before running `setpriority`, committing `t.sched` (and `apply_host` when `!keep_params`) only after both succeed, so `setpriority` must stay independent of uncommitted `t.sched` (849bf98a)
- **D62** — `invalidate_code` in `task.rs` accepts guest page 0 directly (restricting the `ivau != 0` sentinel check to the `ivau_page` side-channel merge), so callers must never pass `0` expecting a no-op (0e02d7cd)
- **D63** — `Bkl::drop` wraps `k.flush_wakeups()` in `bug::catch` (waking every waiter directly on panic before unlocking) and `note_wake` ignores unlocked calls instead of writing a process-global fallback, so every production `request_wake*` caller must hold the BKL (15347732)

> Full text of D64–D78: `git show 7d5944a3fc6525b64094b83529fe0a48b340a51e:.agents/decisions/kernel/process.md`

- **D64** — `ThreadGroup::{stop_pending, leader_serial}` and `Task::{stop_pending, exit_started}` coordinate group stops, sibling `PTRACE_EVENT_EXIT` (synchronized so it fires once), skipped-syscall stepping and zombie-leader clocks, clearing `leader_serial` with `leader_exit` (13dd5ae4)
- **D65** — Shared `flock` ownership lives on `Kernel` while waiting, interruption, nonblocking failure, rechecking on wake and interrupted-wait cleanup live in the `flock` syscall (021c7fc2)
- **D66** — Host operations resolve store and overlay sampling under one BKL hold preserving mount expiry, and host truncation acquires machines sharing a store in stable registry order (d5b808e8, f495f2cc)
- **D67** — Syscall completion replays matched executable opens and reads (closing outstanding opens if exec fails), keeps batched receive retries local, and flushes removed mappings at syscall completion and before task removal (93a9b204, 4309ef58, b421eac0)
- **D68** — Descriptor limits read `RLIMIT_NOFILE` from the acting or target thread group and install or reserve descriptors via `Cx` against both process and system bounds (576501d3, 661d5f01)
- **D69** — Child reparenting uses exit signal, disposition and tracer relationship, and wait retains event data across retryable copies (returning `EFAULT` on post-consumption error) so each reportable exit is delivered once (25b0f2a0, 11816722)
- **D70** — Clone inherits sticky per-task `no_new_privs` and `leader_exit` retains the exited leader's value for procfs while live tasks report their own value (71790fde)
- **D71** — Dead IPC namespaces flip a shared kernel death flag swept in a loop at syscall completion until clear, while namespace fds keep IPC resources alive past process exit (124c9c21)
- **D72** — The task loop clears the ARM64 exclusive reservation when a guest software step produces the architectural exception, leaving direct `Cpu::step` semantics intact (d1fc9715)
- **D73** — `set_policy` enforces the target thread group's soft `RLIMIT_RTPRIO` (`rlim > 0` for RT policy changes, `priority <= rlim` to raise), keeps `SCHED_DEADLINE` gated by `CAP_SYS_NICE` and `SCHED_IDLE` exit gated by `RLIMIT_NICE`, keeps RT policies recorded-only (D10), and validates atomically before committing `t.sched` (D61) (0ddd8d50, ee941aed)
- **D74** — `Kernel::open_files_matching` deduplicates fd tables via a pointer `HashSet` and clones only matching handles (predicates must not re-entrantly borrow `RefCell` state held by the scan), keeping `open_files()` for whole-kernel scans (b38371ff)
- **D75** — `Fast` caches namespace-translated `ns_tgid`, `ns_ppid`, `ns_tid`, `uid`, `euid`, `gid` and `egid` for BKL-free read-only ID syscalls gated by `fast_epoch`, so every mutation to creds, tids, live `ThreadGroup::ppid` or `uid_map`/`gid_map` must call `fast_changed()` (a1fe8a19, de152464)
- **D76** — `TaskSync` is 64-byte aligned, non-sleeping fast syscalls stay `InGuest` (skipping `KernelEntry`, `in_guest` toggling, `resume_checks` and TLB reloads; single-stepped tasks must still `Fallback`), full guest entry uses relaxed `in_guest` plus a `SeqCst` fence, and `post_syscall_sweeps` is dirty-flag gated so every producer must set its dirty flag (da5ba1ef)
- **D77** — `Bkl::drop` skips `bug::catch` when `has_closed()` and `has_pending_wakeups()` are false, retains cleared `PENDING` capacity after `flush_wakeups`, and isolates `Hold::held` on its own 64-byte cache line ahead of `HoldInfo` (keep `kernel/bug` synchronized) (de152464)
- **D78** — `Machine::wait_deadline` resolves at most one optional `wake::Object` lazily under the BKL only when blocking (console reads now bypass the BKL per D92); generalize back to a slice if a future `Machine` helper waits on multiple objects (2f321b12)

> Full text of D79–D90: `git show 89ba8a770027e4ed9a8ee508d3a42604139b5add:.agents/decisions/kernel/process.md`

- **D79** — `Machine::port_mappings` copies active mappings under one BKL hold inside `bug::host_call`, preserving `None` (host-call failure) vs `Some([])` (empty registry) (46f3f5e5)
- **D80** — Arm64 dispatch routes 430–433 (mount context, re-exporting `FsContextFile`), 452 (`fchmodat2`), 454–456 (futex2), 457–458 (`statmount`/`listmount`), 459–461 (LSM, narrowing attribute IDs/flags/setter size to 32 bits while preserving 64-bit pointers), and 462 (`mseal`), while 453 (`map_shadow_stack`) returns uncounted `ENOSYS` (9123f950, fa4ebff0, 894f6e83, d72bdef7, e40b0937)
- **D81** — `pidfd_open` accepts `PIDFD_THREAD` (`O_EXCL`, preserved across `F_SETFL`/`F_GETFL` even on a leader), `CLONE_PIDFD|CLONE_THREAD` creates a thread pidfd, `pidfd_getfd` uses the named task's fd table, `waitid(P_PIDFD)`/`process_mrelease` require a leader (`ECHILD`/`ESRCH`), and leader-takeover exec wakes `wake::EXITED` for the retired worker identity (b184f51c)
- **D82** — `PR_SET_MDWE` rejects changes once enabled (`EPERM`), `PR_GET_AUXV` copies a bounded prefix and returns `mm.auxv` byte length (accepting any pointer at length 0), and arm64 shadow-stack prctl options 74–76 return explicit uncounted `EINVAL` (d72bdef7)
- **D83** — Scheduling queries preserve all 10 guest I/O priority hint bits (level 0 for `NONE`, host receives only mapped class/level) and report `[0, 0]` for disabled `SCHED_EXT`, which `sched_setscheduler`/`sched_setattr` must reject with `EINVAL` (3dbd72b8)
- **D84** — `PR_{SET,GET}_MEMORY_MERGE` uses a per-mm flag, and `PR_SET_VMA_ANON_NAME` validates and reads the name before alignment/overflow checks (unreadable name yields `EFAULT` even if misaligned, distinguishing NULL clear from empty string) (3dbd72b8, 44857822)
- **D85** — `CLONE_THREAD` shares credential identity while non-thread clone, exec, and `Cx::set_cred` mint a fresh identity, with exec copying the same new identity into both `Task.cred` and `ThreadGroup.cred` (D48) (44857822)
- **D86** — `task::start` inserts a new leader's `ThreadGroup` into `Kernel::groups` after host-thread spawn and before calling `cgroup::task_changed`, keeping the BKL held through post-start initialization so no half-initialized group is visible (380ff224)
- **D87** — `Fast` caches `Weak<FastPipe>` slots below fd 1024 validated by per-`FdTable` `pipe_epoch` under `Shared`'s cache-line-isolated `FastPipeSync` gate (`Bkl::drop` refreshes `pipe_watch_mask()`), so every `FdTable` mutation must bump `pipe_epoch` and every new pipe watcher registry must join `pipe_watch_mask()` (24b01bad)
- **D88** — `task::load_disk` borrows `&mut images` under the BKL for prewarming and transfers ownership to `pending.cache.finish_load(images)` right after unlock so no early return drops multi-MB `DbtCacheImage` buffers under lock (dd20574e)
- **D89** — `kernel::bkl_holder()` compiles unconditionally across release and debug profiles for crate-internal ownership checks like `FastPipe`, requiring `Pipe::new` to run under the owning kernel's BKL (16281f69)
- **D90** — `Machine::set_routes` calls `netdev::invalidate_host_interfaces()` (acquiring only the leaf `HOST_INTERFACES` mutex before locking the BKL) alongside updating `host_routes` so Android network changes refresh immediately (b0e174f1)

> Full text of D91–D101: `git show e70850fcbe70e380541152d6ca6f6abebe823347:.agents/decisions/kernel/process.md`

- **D91** — `Fast::paths` runs for all initial-user-namespace credentials (`cred.in_init_user_ns()`), passing `eaccess_cred` into `Cached::{stat,readlink}` while keeping `Paths::faccessat` gated on `searches_all()`, so every `in_init_user_ns()`/`fsuid`/capability mutation must call `fast_changed` (52f254c5)
- **D92** — `Shared` stores `consoles_out`, `console_meta_epoch`, and `shutting_down` for lock-free `Machine::read_console*` draining, while `Fast` caches `ttys` and `pgid` under `FastPipeGate` + `FdTable::pipe_epoch` for BKL-free foreground slave `write`/`writev` (<= 8 iovecs / 4096 B stack-staged); process-group, session, exec, comm, and termios mutations must bump `console_meta_changed()`/`fast_changed()` (3fb3c170)
- **D93** — Lock-free `Machine::read_console*` methods wrap in `Machine::on_console_unlocked` (catching panics off-BKL and locking only on unwind to hang up the console), and debug/`test-hooks`-only `Kernel::wake_all_consoles` clones `consoles_out` values before waking (9e8077b7)
- **D94** — `.agents/maps/kernel/process.md` stays unsplit (keeping `syscall/fast.rs` and `syscall/{sched,misc}.rs` in place, continuing D60), to be re-evaluated only if growth pushes it past 75% of one read (5980ca1d, f4140be4)
- **D95** — `fast.rs` uses `MaybeUninit<u8>` buffers (256 B `readlinkat` path), `#[inline(always)] Fast::dispatch` with `#[inline(never)]` `tty_write`/`tty_writev`/`futex` (keep large stack buffers out of `Fast::dispatch` to avoid 4 KiB stack probes), inline `Wanted::{Any, Inline([Object; 2], u8), Many}` waits, and batched `Machine::poll` returning `HostPoll` (0dbe5b03)
- **D96** — `Kernel::audio` holds optional `Arc<AudioCard>` alongside `Kernel::gpu`, and `core/kernel/src/syscall/mod.rs` declares `mod audio` (becaa503)
- **D97** — `Fast` caches `inets` and `nofile_soft` (bumping `fast_epoch` on `RLIMIT_NOFILE` mutations) for `#[inline(never)]` BKL-free non-blocking `ppoll` (<= 64 inet/anon-pipe fds), `recvfrom` (`EAGAIN`), and `getpeername` (`ENOTCONN`), which must stay aligned with BKL validation order (a956e6b7)
- **D98** — Thread-local `tl_sweep::EPHEMERAL_CLOSED` gates deferred ephemeral memfd reclamation in `run_post_syscall_sweeps`, while `task::exit` and `exec` pass `&mut k` to `collect_unused`/`evict_unlinked_tmpfs`; off-syscall ephemeral drops must call `collect_unused` or note `EPHEMERAL_CLOSED` (3a3fe189)
- **D99** — `Machine::trim_memory()` snapshots live DBT spaces under BKL and drops BKL to run `DbtDiskCache::persist_live_spaces_for_trim` before `trim_dbt_pool()` (keeping Android's `trimWhenHidden` off the UI thread), `Kernel` owns `dbt_quiescent: QuiescentTracker`, and BKL-held `oom::reclaim_dbt_memory()` stays non-blocking (21881b15)
- **D100** — Thread-local `tl_sweep::ReleasedInos` (up to 16 unique inodes inline, gated on atomic `EVICTABLE_INODES != 0`) edge-triggers unlinked tmpfs eviction in `run_post_syscall_sweeps`, so every new store-inode release path must call `note_inode_released` (363206a6)
- **D101** — `Task::last_ro_regular_fd: Cell<Option<(i32, u64)>>` holds a non-owning per-thread hint for glibc canonical library reservations that `syscall::mem::mmap` must `.take()` and re-verify (`ino`, regular, readable, non-tmpfs, non-noexec) from `cx.fds()` (06556564)

> Full text of D102–D111: `git show 988c6c0c92fe344f1fe9938d526e735b2bb1b5e5:.agents/decisions/kernel/process.md`

- **D102** — Direct Arena is opt-in via `Tier::DirectArena` (`Tier::{uses_dbt,uses_direct_arena}`), allocating Direct Arena slots in `task.rs` only for Tier 2 while every `match tier` must cover `Tier::DirectArena` alongside `Tier::Dbt` (2ef5f4ed)
- **D103** — `Tier::Native` (`uses_native()`, `uses_dbt()`, `!uses_direct_arena()`) stores per-machine `native_guest` on `Kernel`/`RunOptions`, skips initial DBT `CodeSpace` allocation for native tasks, and falls back uniformly to Tier 1 DBT (d6b72c7a)
- **D104** — BKL-protected `ThreadGroup::native_proc` (must be updated/cleared across spawn, fork, exec, and `finish_group`), packed `TaskSync::native_host_ids`, eager `host_tid` refresh, `do_clone` `MAX_PROCS`/`killed` checks, `SYS_setregid`/multi-thread cred ID-cache sync, and off-BKL `NativeProc` drop coordinate Tier 3 lifecycle (5fbcb237)
- **D105** — `Task::attach_native_main` and `Mm::fork_native` centralize native main-thread attach and clone setup, while `task::run` relies on `space == (None, None)` for native tasks (9702ecdc)
- **D106** — `task::exit` scopes its BKL-held body in an inner block with `let mut k = shared.lock()` before all `Rc` locals and moves `task.native` into an outer `Send` `exiting_native` binding so every `Rc` drops under BKL while `NativeProc::drop` runs unlocked (eb21c3fe)
- **D107** — `Machine::trim_memory` calls `native::clear_exec_cache()` right after `trim_dbt_pool()` to reclaim unused cached `ExecMemfdCache` shmem handles without affecting already-mapped running helpers (d5d4ff0a)
- **D108** — `OverlayStatCache` invalidation checks `OpenFile::node()` for `fchmod`/`fchown` (so Store FIFOs and device nodes invalidate) and `OvlWritableMapHold::for_regular` propagates persistent-store `HostWriterState` across peer `Machine`s (keep `OvlWritableMapHold::new` `#[cfg(test)]`-only) (254f0694)
- **D109** — `OvlMutationGuard`/`Shared::ovl_mutation_guard`, `should_skip_ovl_invalidate`, extracted `fast.rs` native-stat helpers, and shared `NATIVE_INLINE_{PATH,OUT}_MAX` unify overlay invalidation and BKL-free native stat dispatch while preserving atomic orderings and guard scopes (f29e6ad7)
- **D110** — `Cx::write_user` short-circuits `data.is_empty()` without flushing staged inline outputs (preserving sticky `flush_fault` and VA checks; never rely on 0-byte writes as flush barriers) and `syscall::dispatch` traces syscalls after flush-fault overrides (ba3a47b7)
- **D111** — `Cx::{try_inline_read,try_inline_write}` skips empty flushes, isolates the 4096 B copy buffer into `#[inline(never)] fn flush_staged_out_slices`, guards `Cx::unlocked` on `native_inline_active.get()`, and extracts `finalize_native_inline_io`/`is_restart_errno` in `syscall/mod.rs` (62e1521c)

> Full text of D112–D114: `git show f4e0c6b853eb42301ad847dd907cd4dc1ac38d83:.agents/decisions/kernel/process.md`

- **D112** — `Kernel::direct_arenas` wraps `ArenaOwners` in BKL-only `Rc<RefCell<_>>`, `task::run` reloads grown Direct Arena windows via `SpaceAttachment` (`now.3 != seen.3`), and `Machine::trim_memory` trims idle secondary superblocks off-BKL via `direct_arena::trim_idle_superblocks()` (8351a7f3)
- **D113** — `task::run` stamps `generations.arena_activity` lock-free on `LeftGuest`/`Fallback`, checks `mm.maybe_promote_direct_arena` on `Flow::Continue` for `Tier::DirectArena`, and `Machine::trim_memory` reclaims sleeping arena owners under BKL (preserving `Rc` drop order before `Bkl::drop`) prior to trimming DBT pools and idle superblocks (69b27513)
- **D114** — `task::run` gates `Flow::Continue` lazy Tier 2 promotion on `!cx.task.vfork.get()` (keeping `Task::vfork` accurate across `CLONE_VFORK` and `release_mm`) and passes a lazy `|| cx.task.cpu_ns()` closure into `Mm::maybe_promote_direct_arena` (8e723fcd)

## Active (full detail)

### D6: A few hot syscalls run without the BKL
- **What**: stat, clock reads, futex wait/wake, nanosleep and sched_yield (D49) have a lock-free fast path that falls back to the BKL path when it cannot finish.
- **Why**: Parallel `lstat` (git's default) and runtime thread pools were serialised by the BKL, making `git status` slower than single-threaded, and spinning threads' sched_yield took the BKL only to return 0.
- **Tradeoffs**: Per-thread caches must be invalidated by a global epoch whenever root, cwd, credentials, mounts or namespaces change.
- **Watch out**: The fast path must stay "in guest" while touching guest memory so shootdowns wait for it, and a call that stops counting as running guest code (sched_yield) must not touch guest memory afterwards.
- **Source**: rounds 25 (`25-stat-without-bkl`), 38 (`38-split-bkl`); 78b3284

### D11: A dedicated timer thread delivers timers and runs periodic checks
- **What**: One host thread in `Machine` sleeps until the earliest deadline and handles interval and POSIX timers, CPU limits, the memory limit, load average, DNS stub answers, eventfd-signalling AIO polls (waiting on their host fds and timerfd deadlines, and off after a kernel-layer panic; kernel/vfs D42), the next expiry of timerfds behind `EPOLLEXCLUSIVE` gates (kernel/poll D4) and other periodic work.
- **Why**: Timer expiry, limits and AIO polls that signal an eventfd (which must complete while no thread is in `io_getevents`) cannot rely on guest threads, and the memory limit can only be checked periodically because the host kernel handles guest page faults directly; when every thread waits, memory cannot grow, so the periodic checks stop.
- **Tradeoffs**: Its work runs under the BKL and competes with guest syscalls; a finite `RLIMIT_CPU` keeps a 10 ms tick; while such AIO polls are pending it listens on every wake channel, so every kernel change wakes it.
- **Watch out**: Anything that changes a deadline or hands it work (the DNS threads, new AIO polls, exclusive gates) must signal its event, and programs keeping many eventfd-signalling polls pending load it.
- **Source**: rounds 19 (`19-deferred`), 20 (`20-robustness`); fe4bb2b, fffe1c1, f5c09f7

### D13: Time namespaces follow Linux 6.1 plus the 6.2 relaxations
- **What**: Monotonic and boottime offsets apply to clock reads and absolute waits; threads and vfork children enter at execve; entering one with offsets (at fork, execve or setns) puts svc stubs over the host vDSO's clock entries so clock reads reach the kernel layer, which adds the offsets (D40).
- **Why**: dockerd adds a time namespace when `/proc/<pid>/ns/time` exists and runc then requires `timens_offsets`; since all clocks (including the vDSO stubs) then passed through the kernel layer, offsets were cheap, and it was the last namespace type missing.
- **Tradeoffs**: Diverges slightly from the 6.1 contract where 6.2 relaxed it, and processes in a namespace with offsets read clocks through svc stubs, slower than the host's vDSO.
- **Watch out**: The fast path caches the offsets and must be invalidated on namespace entry, and a new way to enter a time namespace must patch the vDSO too.
- **Source**: round 162 (`162-time-namespaces`); 16364c0

### D14: kernel/process owns task execution, dispatch, the BKL, waits and accounting
- **What**: kernel/process owns tasks, processes, the BKL, syscall dispatch, the fast path, waits, scheduling and accounting (full source-verified map refresh in `a1dc6e27` covering Direct Arena dispatch, Tier 3 handoff, `OverlayStatCache`, and `Cx` inline I/O), while bug containment, kill reports, test hooks and the BKL watchdog belong to `kernel/bug`, time and periodic checks to `kernel/time`, machine lifecycle and PID 1 to `kernel/boot`, and the existing exec, namespace, futex and credential boundaries remain.
- **Why**: Even after five splits, `kernel/process.md` remained 42,070 B (91.3% of one read) while still carrying standalone bug-containment and BKL-watchdog files, and subsequent Direct Arena, Tier 3, and fast-path additions required a full source-verified refresh (`a1dc6e27`).
- **Tradeoffs**: Shared files (`kernel.rs`, `machine.rs`, `syscall/mod.rs`) carry explicit exceptions in `.agents/MODULES.md`, cross-boundary changes consult several maps, pre-split decisions stay here, and vDSO construction belongs to `kernel/vdso`.
- **Watch out**: BKL acquisition and task entry/exit paths must keep updating `Hold` and calling `kernel::doing`/`done` and `bug::catch` as `kernel/bug` requires, alongside preserving `fast_sleep` handover, BKL charging and vfork freezer accounting, and high cross-module coupling in `task.rs` and `syscall/fast.rs` requires targeted map refreshes on future edits.
- **Source**: dd6c288, d2b1dc3, b320f8e (bug list since updated by 1459292, 4e64e74, ce8a9ce and d9e1f0c, and shortened by D29, D30, D32, D43, D44, D52, D53, D54, D61 and D63); cf029f9a, 8a17e4a9; d053be24; 60790c14; 39e55b4b; e4d7bbe5; a1dc6e27

### D38: A watchdog thread reports long BKL holds without waiting for the BKL
- **What**: Every BKL acquisition records its holder (count, host tid, guest tid, tgid, comm, `Doing` and pc) in the cache-line `Hold`; a `bkl-watchdog` thread samples it every fifth of the threshold (10 s by default, `APPINE_BKL_WATCHDOG` in seconds, 0 off), reports a hold unchanged that long on stderr and in `Shared::stall` (which `Machine::stall` reads without the BKL), and queues end-of-hold lines in `Mutex<PendingLog>` for at most one on-demand `bkl-watchdog-log` drainer thread that acquires the BKL, writes all queued KERN_ERR records to `klog::printk` in FIFO order under `bug::catch`, and exits when empty; nothing is killed.
- **Why**: A hold that never ended froze everything without saying where, taking the BKL inside `ended` blocked the watcher, and spawning a separate logger thread per ended stall let consecutive loggers race for the BKL and write kernel log records out of order.
- **Tradeoffs**: Each acquisition pays a few relaxed stores and each entry a 40-byte thread-local write, durations are accurate only to one look (2 s by default), release-and-retake loops are not caught, and a failed drainer spawn clears and drops queued kernel-log records (while stderr and `Machine::stall` still carry the line).
- **Watch out**: Anything added to `Hold` must stay on its cache line as a plain store, a drainer blocked on an unreleased BKL holds `Arc<Shared>` until freed, a stall storm queues lines in memory while the BKL is contended, and an unending hold still blocks `Machine`'s drop.
- **Source**: 64a6107, d20fd3c (the blocking `ended` recorded in d9e1f0c), 1e6c63a9

### D115: `task::release_mm` feeds `execve` exit stats into `ArenaOwners::record_exec_exit`

- **What**: Pass `direct_arenas` into `task::release_mm` (and its `exit`/`exec` call sites) so when the final user detaches, `Mm::take_exec_exit_stats()` and `task.cpu_ns()` are recorded via `ArenaOwners::record_exec_exit`.
- **Why**: Short-lived Tier 2 command deferral needs the final exit of an `execve`d address space together with its accumulated CPU time, which `Drop for Mm` cannot read directly.
- **Tradeoffs**: Widens `task::release_mm` by one `&Rc<RefCell<ArenaOwners>>` parameter.
- **Watch out**: `take_exec_exit_stats` consumes `exec_arena_key` only once `mm.users` becomes empty, so callers must continue running `release_mm` under the BKL.
- **Source**: 6926254b

### D116: `do_clone` forwards custom fork `stack` and `CLONE_SETTLS` into `NativeThread::new_fork_child`

- **What**: Pass `stack` and `(flags & CLONE_SETTLS != 0).then_some(tls)` explicitly from `do_clone` into `NativeThread::new_fork_child` for `!CLONE_VM` Tier 3 clones.
- **Why**: `do_clone` wrote custom fork-child stack and TLS values into `child_cpu` without forwarding them to the native helper, breaking non-`CLONE_VM` clones that set a custom stack or TLS.
- **Tradeoffs**: Adds two parameters to `NativeThread::new_fork_child` while keeping ordinary `fork()` (`stack == 0, tls == None`) on a zero-overhead fast resume path without register diffing.
- **Watch out**: Keep `CLONE_SETTLS` handling aligned between `fork_tls` and `child_cpu.state_mut().tpidr_el0`.
- **Source**: 7984a6c4

### D117: `TaskSync::native_host_ids` packs `NATIVE_KICK_BIT` in bit 63 to eliminate startup kick races

- **What**: Pack `NATIVE_KICK_BIT` (`1 << 63`) into `TaskSync::native_host_ids` (D104), decode via `unpack_native_ids`, preserve the bit across same-`pid` `set_native_ids` updates (clearing on `pid` change or `clear_native_kick()`), and short-circuit `kick_native()` with a read-only check when `pid <= 0`.
- **Why**: Kicks targeting a newly spawned Tier 3 clone child before `refresh_slot_host_tid` observed its `host_tid` were previously lost when `native_host_ids` stored only `(host_pid, host_tid)`.
- **Tradeoffs**: Preserves `TaskSync`'s 64-byte cache-line layout and avoids atomic RMWs for DBT tasks, relying on positive 31-bit signed host `pid_t` values (`<= i32::MAX`).
- **Watch out**: Call `clear_native_kick()` only after the kernel thread has observed the helper back in guest RPC (never on non-guest `RPC_UNMAP_NOTIFY`) so concurrent kicks cannot be dropped.
- **Source**: c3f36461

### D118: `Task::native` stays single-thread owned with helper CPU snapshots, nice forwarding, and synchronous traced native clones

- **What**: Enforce single-thread ownership of `Task::native` (routing cross-thread queries through `ThreadGroup::native_proc`), track helper CPU via `Task::{native_cpu_offset,native_cpu_frozen}` and `snapshot_native_cpu`/`snapshot_native_cpu_for_exit`/`native_cpu_pair()` (calling `release_for_exit` in `task::exit` before `finish_group`), forward `apply_host` nice to native helper `ntid`, deduplicate native ELF labeling in `label_image`, and invoke `execute_clone_thread_sync` before `ptrace::event` in `do_clone`.
- **Why**: Cross-thread `task.native.borrow()` panicked with `RefCell already borrowed`, native CPU and nice accounting lagged or double-counted RPC threads, and traced `PTRACE_EVENT_CLONE`/`VFORK` native threads deadlocked before reaching `SIGSTOP`.
- **Tradeoffs**: Single-threaded native helpers read exact host `MAKE_PROCESS_CPUCLOCK` while multi-threaded helpers fall back to tick-resolution `/proc/<pid>/task/<tid>/stat`.
- **Watch out**: Never reintroduce cross-thread `task.native.borrow()` under the BKL; route all cross-thread inspection through `ThreadGroup::native_proc`.
- **Source**: deac282a

## Superseded

- ~~Deadlines stay plain `Instant`s (D15 in part, 96cd8bd)~~ → replaced by **D19** in 63b9e59 (2026-11-07)
- ~~PI futexes stay `ENOSYS` (D33's tradeoff, 5d7b936)~~ → replaced by **D44** in edd7f95 (2026-11-09)
- ~~bug.rs, debug.rs and syscall/mod.rs are filed in kernel/process though the registry does not list them (D18 in part, 0758e3c)~~ → replaced by **D14** in d2b1dc3 (2026-11-10)
- ~~The futex handler re-reads the timeout of an interrupted wait, and only relative deadlines are handed over (9593bae's tradeoff)~~ → replaced by **D52** in 27609fe (2026-11-10, no SUPERSEDES declared)
- ~~kernel/process also covers execve and the ELF loader, futexes and namespaces (D14, dd6c288, d2b1dc3)~~ → replaced by **D14** in b320f8e (2026-11-11)
- ~~D14 ownership of timers, periodic checks and PID 1~~ → replaced by **D14** in 8a17e4a9 (2026-11-14)
- ~~Comparing observations at each checkpoint under D47~~ → narrowed by **D47 and kernel/cgroup D2** in 0f5c5132 (2026-11-17).
- ~~Spawning a separate `bkl-watchdog-log` thread per ended stall under D38 in d20fd3c~~ → replaced by **D38** in 1e6c63a9 (2026-11-21).
- ~~D14 ownership of bug containment and the BKL watchdog (dd6c288, d2b1dc3, 8a17e4a9)~~ → replaced by **D14** and kernel/bug **D1** in e4d7bbe5 (2026-11-22).
- ~~`sched_setattr` applies policy before validating nice (D27's caveat, 70c1bc6, dcacfb6)~~ → replaced by **D61** in 849bf98a (2026-11-23, no SUPERSEDES declared).
- ~~Keeping `getppid` on the BKL path because reparenting did not bump `fast_epoch` (a1fe8a19)~~ → replaced by **D75** in de152464 (2026-11-27, no SUPERSEDES declared).
- ~~Recording `TaskSync::KernelEntry` on non-sleeping fast-path syscalls (D55 in part, f1212d8)~~ → narrowed by **D76** in da5ba1ef (2026-11-27, no SUPERSEDES declared).
- ~~Keeping `Hold::held` and `HoldInfo` on one 64-byte cache line (D38 in part, 64a6107) and entering `bug::catch` unconditionally on every `Bkl::drop` (D63 in part, 15347732)~~ → refined by **D77** in de152464 (2026-11-27, no SUPERSEDES declared).
- ~~Clearing an anonymous VMA name on an empty string and checking its address range before reading the name (3dbd72b8)~~ → replaced by **D84** in 44857822 (2026-12-02)
- ~~BKL-guarded `Machine::wait_deadline` console read path (D78 in part, 2f321b12)~~ → replaced by **D92** in 3fb3c170 (2026-12-05)
