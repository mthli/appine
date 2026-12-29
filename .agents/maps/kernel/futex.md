# kernel/futex Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/futex.md` for the paired decision history.
>
> Verified: 2026-12-29 (Phase 1 research across keys/classic, futex2/PI, and robust/fast paths; Phase 2 verification 7 confirmed, 1 partial patched, 1 confirmed bug recorded)
>
> Maintained: 2026-12-30 (targeted verification only since the full mapping; latest change: Tier 3 native `exit_robust_list` cross-process CAS + host wake return, `HDR_FLAG_KERNEL_FUTEX`, and single-owner `clear_child_tid`)

## Responsibilities

Userspace synchronization primitives across classic `futex(2)`, `futex2` (`futex_waitv`, `futex_wake`, `futex_wait`, `futex_requeue`), simplified priority-inheritance (`LOCK_PI`, `LOCK_PI2`, `TRYLOCK_PI`, `UNLOCK_PI`, `pi_owners_exited`), robust futex lists (`set_robust_list`, `get_robust_list`, `exit_robust_list`), and the BKL-free futex fast path (`syscall::fast::futex`), backed by `Shared::futexes` and direct `Task::event` signaling.

## Key types

- `futex::Futexes` (`core/kernel/src/futex.rs`) — Sharded `256`-bucket wait-queue table owned by `Shared::futexes` (exposed via `FutexesRef<'a>`), holding `next_id: AtomicU64`, global `pi_count: AtomicUsize`, and `#[repr(align(64))]` cache-line-aligned `Bucket`s (`entries: Mutex<Vec<Entry>>`, per-bucket `pi_count`).
- `futex::Key` — Wait-queue identity: `Private { mm: u64, addr: u64, shared: bool }`, `Host(usize)`, or `File { dev: u64, ino: u64, offset: u64 }`.
- `futex::Entry` / `WaiterSlot` / `Waiter` / `Enqueued` / `TwoBuckets` — Queued waiter state (`bitset`, `event: Arc<Event>`, `slot: Arc<WaiterSlot>` with `woken: AtomicBool` & `bucket: AtomicUsize`, `pi: Option<PiWaiter>`), RAII unqueue guard with single-waiter lock-free `leave()`, and ascending-index two-bucket lock guard.
- `futex::WaitvEntry` & `futex::PiWaiter` — Validated 24-byte `struct futex_waitv` entry and PI waiter record `{ tid, addr }`.
- `misc::Restart::Futex` (`core/kernel/src/syscall/misc.rs`) — Restart-block state saved on interrupted timed classic waits (`ERESTART_RESTARTBLOCK`).
- `syscall::fast::Fast` / `FastOutcome` / `Done` (`core/kernel/src/syscall/fast.rs`) — BKL-free fast-path dispatcher state (`mm`, `shared_maps`, `time[0]`) and outcome (`InGuest`, `LeftGuest`, `Fallback`).
- `Task::robust_list`, `TaskState::clear_child_tid`, `TaskState::fast_sleep` (`core/kernel/src/task.rs`).

## Public entry points

- Syscall dispatch (`syscall/mod.rs` + `syscall/misc.rs`): `#98` (`futex`), `#99` (`set_robust_list`), `#100` (`get_robust_list`, `pid` translated via `pid_args`), `#128` (`restart_syscall` consuming `Restart::Futex`), `#449` (`futex_waitv`), `#454` (`futex_wake`), `#455` (`futex_wait`), `#456` (`futex_requeue`).
- BKL-free fast path (`syscall/fast.rs`): `Fast::syscall` -> `Fast::dispatch` -> `fast::futex` for `#98` on DBT threads (`task::run_loop`), handing interrupted timed/untimed deadlines to `TaskState::fast_sleep`.
- Process/thread lifecycle (`futex.rs`, `mm.rs`, `task.rs`, `syscall/proc.rs`): `Mm::futex_key`, `futex::exit_robust_list` (in `task::release_mm`), `futex::pi_owners_exited` (in `task::exit` and `execve`/`execveat`).

## Data flow / lifecycle

### Keys and bucket locking

- `misc::futex_key` requires 4-byte alignment (`EINVAL`), then calls `Mm::futex_key` (`None` -> `EFAULT`).
- When `private == true` (`FUTEX_PRIVATE_FLAG` or `FUTEX2_PRIVATE`), `Mm::futex_key` checks only `addr.checked_add(4)? <= 1 << VA_BITS` and returns `Key::Private { mm, addr, shared: false }` without requiring a mapping.
- When `private == false`, `Mm::futex_key` translates `addr` (`prot::READ`) and maps `(Backing::Shared, Some((dev, ino, off)))` -> `Key::File` (when `fstat` populated `file_id` at `mmap`), `(Backing::Shared, None)` -> `Key::Host`, and private VMAs -> `Key::Private { mm, addr, shared: true }`.
- Multi-bucket operations (`enqueue_many_if`, `requeue_if`, `wake_op`) deduplicate and lock distinct buckets in strictly ascending index order (`TwoBuckets`). Cross-bucket moves update `WaiterSlot::bucket` (`Release`) while `Futexes::remove` retries until the locked index matches.

### Wait and wake mechanics

- `Kernel` holds no futex state (`Futexes` lives on `Shared::futexes`). Futex waiters never join `Kernel::waiters` or use `wake::Object`/`wake::*` channels: BKL waits call `Cx::wait_alone` (`interest = 0`) and fast-path waits call `fast::sleep` directly on `Task::event`.
- `Entry::wake` sets `WaiterSlot::woken = true` (`Release`) under the bucket lock and queues `&self.event` via `signal_later` (flushed on `Bkl::drop` or immediately by `fast::futex`). `Enqueued::leave` returns `Ok` whenever a concurrent wake set `woken` or dequeued the waiter, overriding `ETIMEDOUT` or signal errors.

### Classic `futex(2)` commands

- `misc::futex` consumes `cx.t.fast_sleep.take()`, pre-validates non-null `timeout` via `read_timespec` when `fast_sleep` is `None` for `WAIT`, `LOCK_PI`, `LOCK_PI2`, `WAIT_BITSET`, and `WAIT_REQUEUE_PI`, and rejects `FUTEX_CLOCK_REALTIME` (`ENOSYS` without `Stub::Futex`) except on `WAIT_BITSET`, `WAIT_REQUEUE_PI`, and `LOCK_PI2`.
- `WAIT` / `WAIT_BITSET`: require non-zero `bitset` (`EINVAL`); check `*uaddr == val` (`EAGAIN`) under bucket lock; fire `Trap::FutexWait`; return `ETIMEDOUT`, `ERESTART_RESTARTBLOCK` (`Restart::Futex`) for timed waits, or `ERESTARTSYS` for untimed waits.
- `WAKE` / `WAKE_BITSET`: `wake_count` maps `<= 0` to `1`, waking FIFO non-PI waiters with matching key and intersecting bitset.
- `REQUEUE` / `CMP_REQUEUE`: reject negative `(val as i32)` / `(timeout as u32 as i32)` (`EINVAL`), check `*uaddr == val3` (`CMP_REQUEUE`), wake up to `val` non-PI waiters (`bitset = u32::MAX`), move up to `timeout as u32` non-PI waiters preserving bitsets/FIFO order, and return `woken + moved`.
- `WAKE_OP`: locks both buckets, obtains `writable_word` on `uaddr2`, applies atomic `SeqCst` op (`0..=4`, `ENOSYS` before update if invalid), evaluates comparison (`0..=5`, `ENOSYS` *after* update if invalid), and wakes `wake_count(val)` on `key` plus `wake_count(nr2)` on `key2` if matched (`bitset = u32::MAX`).
- Unsupported commands (`FUTEX_WAIT_REQUEUE_PI`, `FUTEX_CMP_REQUEUE_PI`, `FUTEX_FD`, unknown ops) record `Stub::Futex(cmd)` and return `ENOSYS` (if not rejected earlier by `FUTEX_CLOCK_REALTIME`). Note `Stub::Futex`'s doc comment in `stub.rs` still mentions priority-inheritance futexes even though `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI` no longer hit it.

### `futex2` and `futex_waitv`

- `futex2_private` accepts only `FUTEX2_SIZE_U32` (`0x02`) and optional `FUTEX2_PRIVATE` (`0x80`) (`FUTEX2_VALID_MASK = 0x83`; U8/U16/U64/`NUMA`/`MPOL` -> `EINVAL`). `futex2_deadline` ignores `clock` when `timeout == 0` and accepts `CLOCK_MONOTONIC`/`CLOCK_REALTIME` otherwise.
- `futex_waitv`: checks `flags == 0 && waiters != 0` and `1 <= nr <= 128`, reads/validates all `nr` 24-byte entries (`__reserved == 0`, `val <= u32::MAX`, `futex2_private`), resolves all keys, atomically verifies and enqueues across sorted deduplicated buckets via `enqueue_many_if` (`bitset = u32::MAX`), fires `Trap::FutexWait`, waits via `Cx::wait_alone`, and returns the lowest woken index (`ERESTARTSYS` / `ETIMEDOUT` otherwise, concurrent wake winning).
- `futex_wake`, `futex_wait` (`futex2_deadline` before `mask == 0`, `restart_block = false` -> `ERESTARTSYS`), and `futex_requeue` (two 24-byte `WaitvEntry` descriptors, equal `private`, non-negative counts, checking `*src.uaddr == src.val` even when counts are zero) share `Futexes` and `Mm::futex_key`.

### Priority-inheritance futexes (simplified)

- `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI`, and `FUTEX_UNLOCK_PI` implement user-space PI lock-word CAS protocol (`FUTEX_WAITERS`, `FUTEX_OWNER_DIED`, `FUTEX_TID_MASK` in caller's `PidNs`) with FIFO `PiWaiter` queuing and **no** host scheduling priority inheritance.
- `futex_lock_pi` locks the bucket, gets `writable_word`, checks self-ownership (`EDEADLK`), claims unowned words (preserving `FUTEX_OWNER_DIED` and `FUTEX_WAITERS` if `has_pi`), sets `FUTEX_WAITERS` and validates owner liveness in caller's `PidNs` (`ESRCH`, leaving `FUTEX_WAITERS` set), fires `Trap::FutexWait`, and waits with `ERESTARTNOINTR` (even when timed).
- `futex_unlock_pi` requires `cur & FUTEX_TID_MASK == me` (`EPERM`), clears `FUTEX_OWNER_DIED`, hands ownership (`FUTEX_WAITERS | waiter_vnr`) to `first_pi` via `hand_over`, or clears word to `0` if empty.
- `pi_owners_exited` (invoked on thread exit with `None` and `execve`/`execveat` with `Some(tid)`) fast-paths on global/bucket `pi_count == 0`, checks `pi_heads()` owner liveness in the waiter's `PidNs`, and performs one non-retrying `compare_exchange` to `FUTEX_OWNER_DIED | me | FUTEX_WAITERS` + `hand_over`.

### Robust lists, `clear_child_tid`, and BKL-free fast path

- `set_robust_list` (`len == 24` only) stores `(head, len)` on `Task::robust_list`; `get_robust_list` translates `pid` via `pid_args` (`INIT` returns `(0, 0)` with `ruid == 0 || CAP_SYS_PTRACE`).
- `task::release_mm` clears `task.robust_list` and `st.clear_child_tid` and runs `exit_robust_list` (`ROBUST_LIST_LIMIT = 2048`, deferred `pending` skipped on unreadable `next`, `FUTEX_OWNER_DIED` CAS + wake on non-PI waiters; returns `Vec<u64>` guest wake addresses for native `Mm` so the exiting helper can also wake host-kernel waiters) for both soft-MMU and Tier 3 native tasks. In `Tier::Native`, `futex2`/PI calls set `HDR_FLAG_KERNEL_FUTEX` (via `enable_kernel_futex`) to share the kernel wait queue; `prepare_exit` zeroes and wakes `clear_child_tid` kernel-side when `NativeProc::uses_kernel_futex()` holds, otherwise delegates it once to `ACT_EXIT_THREAD` on the host kernel.
- `Fast::dispatch` routes DBT syscall `#98` to `fast::futex` when `FUTEX_PRIVATE_FLAG` is set (skipping `shared_maps.read()`) or `!in_shared_map(uaddr)` for `WAIT`/`WAKE`/`WAIT_BITSET`/`WAKE_BITSET` on 4-byte-aligned writable pages (`Key::Private`). `WAKE*` calls `kernel::flush_signals()` staying `InGuest`; `WAIT*` calls `fast::sleep` (writing `KernelEntry` before clearing `in_guest`) and falls back to `misc::futex` via `TaskState::fast_sleep` on signal/clock-jump/EINTR (`task::handle` clears unconsumed `fast_sleep`).

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process` & `kernel/exec` — `#98`, `#99`, `#100`, `#128`, `#449`, `#454`–`#456`, `#96` (`set_tid_address`), DBT `Fast::syscall` / `task::run_loop` / `task::handle`, `task::release_mm`, `task::exit`, `syscall::proc::{exec, do_clone}`.

### Outbound

- `kernel/mm`, `kernel/cow`, `kernel/mmu` — `Mm::{futex_key, translate, read, write, cow_break, fault_in, shared_maps, shared_with_others, is_native, has_fills}`.
- `kernel/process`, `kernel/time`, `kernel/ns` — `Shared::futexes`, `Cx::{wait_alone, read_user, interrupted, time_offset}`, `signal_later`, `flush_signals`, `Task::event`, `TaskState::fast_sleep`, `Expiry`, `PidNs::{vnr, find}`, `cap::SYS_PTRACE`.
- `kernel/signal`, `kernel/bug` — `stub::hit(Stub::Futex)`, `ERESTARTSYS`/`ERESTART_RESTARTBLOCK`/`ERESTARTNOINTR`, `bug::trap(Trap::FutexWait)` & `bug::catch`.

## Invariants and gotchas

- **Lock ordering & requeue retry**: Lock order is strictly `BKL -> ascending bucket indices` (`enqueue_many_if`, `requeue_if`, `wake_op`); cross-bucket `move_entries` updates `WaiterSlot::bucket` (`Release`) before `remove` locks and retries.
- **Zero `Kernel` wait-queue subscription**: `Cx::wait_alone` passes `interest = 0`, so futex waiters stay off `Kernel::waiters` and are never woken by `request_wake*` or `wake::Object`; `Entry::wake` + `flush_signals()` is mandatory.
- **Private vs shared key & `MAP_GROWSDOWN`**: `Mm::futex_key(..., true)` checks only VA bounds (so private `FUTEX_WAKE` on unmapped VA returns `0` and private `FUTEX_WAIT` can grow stacks in `get`), whereas `private == false` requires `translate(READ)` (`EFAULT` on unmapped pages or un-grown stacks). Shared VMAs without `file_id` map to `Key::Host`.
- **Restart & error-ordering quirks**: Classic timed waits use `ERESTART_RESTARTBLOCK` (`Restart::Futex`); `futex2` `futex_wait`/`futex_waitv` use `ERESTARTSYS`; `futex_lock_pi` uses `ERESTARTNOINTR` (even when timed). `FUTEX_WAKE_OP` returns `ENOSYS` *after* updating `*uaddr2` on invalid `cmp`. `FUTEX_REQUEUE` returns `woken + moved`. `FUTEX_LOCK_PI` `ESRCH` leaves `FUTEX_WAITERS` set. `futex_waitv`/`futex_wait` ignore `clock` when `timeout == 0` (running `futex2_deadline` before `mask == 0`). `pi_owners_exited` makes one non-retrying CAS per head waiter.
- **Unwrapped `exit_robust_list` offsets & panic recovery**: `exit_robust_list` reads `head + 8`/`head + 16` without `checked_add`, and `task::exit` panic recovery skips `exit_robust_list`/`clear_child_tid` while still running `pi_owners_exited`.
- **Tier 3 native futex coordination**: `writable_word` supports native `Mm` cross-process reads/CAS; once `HDR_FLAG_KERNEL_FUTEX` (or `HDR_FLAG_NO_LOCAL_SYSCALLS`) is set, native `SYS_futex` routes through `core/kernel` and `prepare_exit` clears `clear_child_tid` kernel-side (passing `0` to `ACT_EXIT_THREAD`) so `clear_child_tid` is never zeroed twice.

## Confirmed bugs / technical debt

None.

## Open questions

None.
