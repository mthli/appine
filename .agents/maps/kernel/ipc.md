# kernel/ipc Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/ipc.md` for the paired decision history.
>
> Verified: 2026-12-29 (Phase 1 research across SysV msg/sem, shm, and POSIX mqueues; Phase 2 verification 8 confirmed, 3 partial patched, 4 confirmed bugs/debt items recorded)
>
> Maintained: 2026-12-31 (targeted verification only since the full mapping; latest change: Tier 3 native SysV shm backing via SharedMemory::new_with_tier, PendingAction::MapFd shmat, and native_detach_shm shmdt)

## Responsibilities

Per-IPC-namespace System V IPC (`msg`, `sem`, `shm`) and POSIX message queues (`mqueue`), including `SEM_UNDO`, `/proc/sysvipc/*`, `/proc/sys/kernel/{msg*,sem,shm*}`, `/proc/sys/fs/mqueue/*`, mqueue VFS nodes, `RLIMIT_MSGQUEUE` quota tracking, and IPC namespace teardown.

## Key types

### IPC namespace and SysV primitives

- `Ipc` (`core/kernel/src/ipc.rs`) — Per-namespace state inside `Kernel::ipcs`: SysV tables `msg: Table<MsgQueue>`, `sem: Table<SemSet>`, `shm: Table<ShmSeg>`, `undo: BTreeMap<(u64, i32), Vec<i32>>` keyed by `(undo_id, semid)`, SysV `tunables: Tunables`, plus POSIX mqueue state (`mqueues`, `mq_limits`, `mq_dir`).
- `Table<T>` — Slot table (`slots: Vec<Option<(Perm, T)>>`, `seqs: Vec<u16>`, `IPCMNI = 32768`); encodes 32-bit IDs as `seq * IPCMNI + index` with per-slot sequence wrap modulo `65535`.
- `Perm` — `struct ipc64_perm` (`key`, `uid`, `gid`, `cuid`, `cgid`, `mode` with low 9 bits + `SHM_DEST` / `SHM_LOCKED`, `seq`).
- `Tunables` — SysV sysctl state (`msgmax`, `msgmnb`, `msgmni`, `sem[4]`, `shmmax`, `shmall`, `shmmni`).
- `MsgQueue` / `Msg` — SysV message queue (`msgs: VecDeque<Msg>`, `qbytes`, `cbytes`, timestamps, `lspid`/`lrpid`).
- `SemSet` / `SemOp` / `SemUndo` — SysV semaphore array (`vals`, `pids`, `ncnt`, `zcnt`), operation descriptor, and process/thread `Rc<SemUndo>` sharing handle (`TaskState::sem_undo`).
- `ShmSeg` / `ShmKey` — SysV shared memory segment (`mem: SharedMemory`, requested `size`, timestamps, `cpid`/`lpid`) and attachment tag `(ipc_ns_id, shmid)` stored alongside `attach_base` in `Mm` `Vma::shm` (or `NativeMapEntry::shm` on Tier 3 native).

### POSIX message queues

- `MessageQueue` (`core/kernel/src/syscall/mqueue.rs`) — In-memory POSIX queue holding `_charge: QueueCharge`, global `ino`, `ns` id, DAC metadata/times, `maxmsg`, `msgsize`, priority-ordered `messages`, single-shot `notify: Option<Notify>`, blocked `receivers`, and `sent`/`received` counters; wrapped in `FileKind::MessageQueue` and pinned on `O_PATH` fds via `OpenFile::mq_path`.
- `MqUsage` / `QueueCharge` — Shared `Kernel::mq_usage` map (`(user_ns.id, ruid) -> bytes`) and RAII reservation guarding `RLIMIT_MSGQUEUE` and ancestor `UserNs::mq_max`.
- `Notify` / `Registrant` — `SIGEV_NONE`, `SIGEV_SIGNAL`, or `SIGEV_THREAD` (netlink cookie socket) registration pinned to `(tgid, Weak<RefCell<ThreadGroup>>)` so numeric PID reuse cannot spoof liveness.
- `MqLimits` (`Limits`) / `MqDir` — `/proc/sys/fs/mqueue/*` bounds and per-IPC-ns root directory (`S_ISVTX | 0o777`).

## Public entry points

### Syscalls

- SysV message queues: `msgget`, `msgctl`, `msgrcv`, `msgsnd`.
- SysV semaphores: `semget`, `semctl`, `semtimedop`, `semop`.
- SysV shared memory: `shmget`, `shmat`, `shmdt`, `shmctl`.
- POSIX message queues: `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr`.

### Lifecycle, VFS, procfs, and poll hooks

- SysV exit, namespace, shm, and procfs/sysctl hooks: `ipc::exit`, `ipc::leave_undo`, `ipc::reap_shm`, `ipc::proc_listing`, `Tunables::{read, write}`, `Kernel::new_ipc_ns`, `Kernel::collect_ipc`, and `Mm::{attach_shm, detach_shm, native_detach_shm, shm_attachments}`.
- POSIX mqueue hooks: `mqueue::{new_queue, insert_queue, remove_queue, find, closed}`, `MessageQueue::{readiness, arrivals, status, stat, set_mode, set_owner, set_times}`, `MqDir::{new, stat}`, `MqLimits::{get, set}`, and `wake::of`.

## Data flow / lifecycle

### IPC namespaces and SysV tables

- `Kernel::new_ipc_ns` creates an `Ipc` entry keyed by `IpcNs.id`. When the last `Rc<IpcNs>` drops (tasks, mqueue mounts via `Mount::pin`, nsfs fds, or `PseudoNode::IpcSysctl`), `Kernel::ipc_dead` is set and `Kernel::collect_ipc` reaps dead namespaces on `Bkl::drop`, `run_post_syscall_sweeps`, and `task::exit`.
- `Table::get_or_create` looks up non-`IPC_PRIVATE` keys by scan, validates `IPC_CREAT | IPC_EXCL` and `existing`, checks `Perm::check`, enforces `len() >= max` (`ENOSPC`) *before* `create()`, and allocates the lowest free slot (`IPCMNI = 32768`), incrementing `seqs[i] % 65535`.
- `Perm::check` folds access bits and checks owner (`uid`/`cuid`), supplementary-inclusive group (`cred.in_group`), or `ns_capable(owner, cap::IPC_OWNER)` (`EACCES`). `Perm::may_change` requires owner or `ns_capable(owner, cap::SYS_ADMIN)` (`EPERM`).

### SysV messages, semaphores, and `SEM_UNDO`

- `msgsnd` / `msgrcv` block via `Cx::wait(None, &mut [])` under `wake::ALL`, returning `ERESTARTNOHAND` on signal interruption (restarted only when no signal handler runs, else `EINTR`). `msgrcv` dequeues and wakes waiters *before* copying payload via `copy_result`.
- `semtimedop` validates `nsops` (`< 1` -> `EINVAL`, `> semopm` -> `E2BIG`), checks `SEMVMX`/`SEMAEM` (`32767`) via `SemSet::apply` on cloned values/undo, tracks `ncnt`/`zcnt`, and returns `EINTR` (never restarted) or `EAGAIN` on timeout/`IPC_NOWAIT`.
- `clone` shares `Rc<SemUndo>` only with `CLONE_SYSVSEM` (`CLONE_NEWIPC | CLONE_SYSVSEM` -> `EINVAL`). `unshare`/`setns` call `ipc::leave_undo` before switching namespaces; thread/group exit calls `ipc::exit` across `k.ipcs` when the last `Rc<SemUndo>` drops, applying negated undo adjustments and waking `wake::ALL`.
- `msgctl` `IPC_SET` and `Table::remove` wake `wake::ALL`, while `semctl`/`shmctl` `IPC_SET` do not; `SETVAL`/`SETALL` validate `0..=SEMVMX`, clear matching `undo` entries, and wake `wake::ALL`.

### SysV shared memory

- `shmget` calls `reap_shm` first, checks `shmmni` (in `Table::get_or_create`), validates `SHMMIN..=shmmax` and `!SHM_HUGETLB`, checks `shmall`, and backs segments via `SharedMemory::new_with_tier(size, direct_arena, uses_native)` (dedicated `MAP_SHARED` host `memfd` aligned to `host_page_size().max(PAGE_SIZE)` and exposed via `SharedMemory::shm_fd()` under Tier 3 native so native helpers and DBT fallback tasks share physical pages zero-copy; else Direct Arena memfd pool when enabled/eligible, or anonymous `HostRegion`).
- `shmat` validates alignment (`SHM_RND`), rejects `(addr == 0 && SHM_REMAP)`, enforces `below_min_addr`, `Perm::check`, and `mm.lock_future` (`RLIMIT_MEMLOCK` via `check_memlock_future`). When `cx.mm().is_native()`, it runs `check_mmap_prot`, requires `mem.shm_fd()` (`ENOMEM`), checks `addr + mem.len() <= GUEST_VA_LIMIT` (`EINVAL`) when `addr != 0`, maps `SHM_REMAP` to `MAP_FIXED` vs `MAP_FIXED_NOREPLACE`, stages `PendingAction::MapFd` via `NativeThread::stage_map_fd` (labeled `/SYSV<id:08x> (deleted)` with `shm: Some((ns, id))`), updates `atime`/`lpid`, and returns `Ok(0)` for the `kernel/native` RPC handshake; non-native tasks install a `Backing::Shared` VMA tagged with `shm = Some(((ns, id), start))` (`may_write = true`).
- `shmdt` detaches native tasks via `Mm::native_detach_shm(addr)` (removing contiguous `native_maps` entries matching `Some((id, addr))`), updates `dtime`/`lpid` in the attach-time namespace if still live, runs `reap_shm`, and stages `PendingAction::Unmap` via `NativeThread::stage_unmap`; non-native tasks remove contiguous VMAs via `Mm::detach_shm`, update `dtime`/`lpid`, and run `reap_shm`.
- `nattch` computes attachments dynamically across live `k.tasks` `Mm`s (deduplicated by `Mm` pointer and attachment `base` across both `vmas` and `native_maps`). `shmctl(IPC_RMID)` marks `SHM_DEST` + `IPC_PRIVATE` and removes immediately iff `nattch == 0`; otherwise `reap_shm` frees unattached `SHM_DEST` segments on `shmget`, `shmdt`, `shmctl`, `munmap`, `mremap`, `MAP_FIXED mmap`, `execve`, and `task::exit`. `SHM_LOCK`/`SHM_UNLOCK` toggle `SHM_LOCKED` on `Perm::mode` only.

### POSIX message queues

- `QueueCharge::reserve` charges `maxmsg * msgsize + maxmsg * 48 + min(maxmsg, 32768) * 48` (`EOVERFLOW`) against `(cred.user_ns.id, cred.ruid)` using soft `RLIMIT_MSGQUEUE` and against `(parent.id, child.owner)` using `child.mq_max` for `cred.user_ns` and every non-root ancestor `UserNs` (each capped at `i64::MAX`, `EMFILE` on overrun; root `UserNs::mq_max` is never read), released on `Drop` (including when dead `IpcNs` tables are collected and no open/`O_PATH` fds remain).
- `mq_open` and VFS mqueue creation (`PseudoNode::MqRoot` / `PseudoNode::Mq`) validate queue names, limits (`msg_max`, `msgsize_max`, `queues_max` unless `CAP_SYS_RESOURCE`), and sticky `01777` `MqDir` permissions (`Vfs::walk_in` and `Vfs::resolve_parent_open` also enforce `NAME_MAX = 255` `ENAMETOOLONG` before `open_create_target` reaches `PseudoNode::MqRoot`). `O_PATH` sets `OpenFile::mq_path` (supporting `fstat` and `/proc/<pid>/fd/<n>` `readlink` while rejecting `mq_*` and `fchmod`/`fchown`/`futimens` with `EBADF`).
- `mq_timedsend` enforces priority `< 32768` (`EINVAL`), and both `mq_timedsend` and `mq_timedreceive` use `CLOCK_REALTIME` absolute deadlines (`ETIMEDOUT` / `ERESTARTSYS`) and wake per-queue `wake::of(&q)` objects. When `was_empty && receivers == 0`, `mq_timedsend` delivers single-shot `SIGEV_SIGNAL` or `SIGEV_THREAD` (`NOTIFY_WOKENUP = 1`); `remove_notification` sends `NOTIFY_REMOVED = 2` on `mq_notify` cancel/dead-registrant replace or via `mqueue::closed` on fd close, replacement, `execve` cloexec, or last-`FdTable`-holder exit.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process`, `kernel/ns`, `kernel/exec` — syscall dispatch, `Bkl::drop`/`post_syscall_sweeps`/`task::exit` (`collect_ipc`, `reap_shm`, `ipc::exit`, `mqueue::closed`), `clone`/`unshare`/`setns`/`execve`.
- `kernel/mm` — `mmap(MAP_FIXED)`, `mremap`, `munmap` (`reap_shm`, `Vma::shm` tracking).
- `kernel/vfs`, `kernel/files`, `kernel/fileio` — mqueue fs create/open/stat/unlink/chmod/chown/utimensat, `close`/`dup3`/`close_range` (`mqueue::closed`), `OpenFile::mq_path`.
- `kernel/procfs`, `kernel/sysctl`, `kernel/poll` — `/proc/sysvipc/*`, `/proc/sys/kernel/{msg*,sem,shm*}`, `/proc/sys/fs/mqueue/*`, `fdinfo` status, poll/epoll readiness & arrivals.

### Outbound

- `kernel/hostmem` — `SharedMemory::{new_with_tier, shm_fd}`.
- `kernel/mm` — `Mm::{attach_shm, detach_shm, native_detach_shm, shm_attachments, check_mmap_prot}`, `below_min_addr`, `check_memlock_future`.
- `kernel/native` — `NativeThread::{stage_map_fd, stage_unmap}`, `MapFdArgs`, `GUEST_VA_LIMIT`.
- `kernel/process`, `kernel/cred`, `kernel/ns` — `Kernel`, `Cx`, `UserNs`, `Cred`, `PidNs::vnr`, capabilities (`IPC_OWNER`, `SYS_ADMIN`, `IPC_LOCK`, `SYS_RESOURCE`, `SYS_RAWIO`, `FOWNER`).
- `kernel/signal`, `kernel/netlink`, `kernel/time`, `kernel/files` — `ERESTARTNOHAND`/`SIGEV_SIGNAL`, `NetlinkSocket::enqueue`, `Expiry` (`CLOCK_REALTIME`), `OpenFile`/`FileKind`, `appine_hal::clock_gettime`.

## Invariants and gotchas

- **SysV `wake::ALL` vs POSIX `wake::of(&q)`**: All blocking SysV ops sleep on broadcast `wake::ALL` without wake objects and re-check lookup/`Perm::check` on wake (no FIFO ordering; mid-wait `IPC_SET` can fail waiters with `EACCES`), whereas POSIX mqueues use per-queue `wake::of(&q)` wake objects and `arrivals()` counters for `EPOLLET`.
- **Lowest-index SysV IDs & `ENOSPC` priority**: `Table<T>` reuses lowest free slots (not cyclic Linux allocation) and checks `len() >= max` (`ENOSPC`) before running `create()`, so full tables return `ENOSPC` even on `nsems == 0` or invalid `shmget` size.
- **Unreaped `SHM_REMAP` edge & `SHM_RDONLY` `may_write`**: `shmat(..., SHM_REMAP)` calls `Mm::munmap` inside `attach_shm` without calling `reap_shm`, deferring reclamation of an overwritten `SHM_DEST` mapping until the next `reap_shm` site; `attach_shm` sets `may_write = true` even for `SHM_RDONLY`.
- **Dequeue-before-copy loss**: Both `msgrcv` and `mq_timedreceive` remove the message and wake waiters before copying to user memory (`copy_result`), losing the message if copy fails terminally (e.g., FUSE `EINTR`/fault -> `EFAULT`).
- **`semtimedop` `ERANGE` & `leave_undo` boundary**: `semtimedop` inserts `Ipc::undo` entries before `SemSet::apply` (so `ERANGE` can leave an empty `Vec` until exit/prune); `leave_undo` operates only on the current IPC namespace, relying on running at every IPC-namespace exit/switch (`ipc::exit` scans all `k.ipcs`).
- **mqueue read timestamp & `SIGEV_SIGNAL` UID retargeting**: `local_read` on `FileKind::MessageQueue` does not call `MessageQueue::touch_read()` (only `mq_notify` and `mq_getsetattr` do). `mq_timedsend` applies `.sent_by(&cred)` on a `SigInfo` whose UID was already translated into the registrant's user namespace, causing double user-ns mapping when sender and registrant are in different user namespaces.
- **mqueue `O_PATH`, `nlink`, and unlinked count**: Unlinked-but-open queues still count in `MqUsage` until closed, do not count against `queues_max`, and always report `nlink: 1` while open; `O_PATH` `mq_path` fds are excluded from `fast_ro_reg_entry` and `fstat` caching.
- **Procfs dynamic vs pinned IPC namespace**: `/proc/sysvipc/*` dynamically uses the reader's `ps.ns().ipc.id`, whereas `/proc/sys/kernel/*` and `/proc/sys/fs/mqueue/*` sysctl pseudo-nodes pin the lookup-time `IpcNs`.

## Confirmed bugs / technical debt

- `shmat(..., SHM_REMAP)` calls `Mm::munmap` inside `Mm::attach_shm` without calling `reap_shm`, leaving an overwritten last attachment of a `SHM_DEST` segment in `Ipc::shm` until the next `reap_shm` site.
- `mq_timedsend` `SIGEV_SIGNAL` calls `.sent_by(&cred)` on a `SigInfo` whose UID was already translated into the registrant's user namespace, causing double user-namespace UID mapping when sender and registrant differ in user namespace.
- `follow_fd` returns `PseudoNode::Mq` rather than `PseudoNode::OpenFd` for `FileKind::Path` mqueue descriptors, so reopening `/proc/<pid>/fd/<n>` on an unlinked `O_PATH` mqueue fd fails with `ENOENT` instead of using `OpenFile::mq_path`.
- `local_read` on `FileKind::MessageQueue` does not call `MessageQueue::touch_read()` despite its doc comment (only `mq_notify` and `mq_getsetattr` update read time).

## Open questions

- Should SysV blocking waits migrate from broadcast `wake::ALL` (`request_wake()`) to per-object `request_wake_object`?
- Should `shmat` (`SHM_REMAP`) call `reap_shm` and `local_read` call `MessageQueue::touch_read()`?
