# kernel/fuse Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/fuse.md` for the paired decision history.
>
> Verified: 2026-12-12 (full refresh: 16 adversarial claims checked by independent verifier — 16 confirmed, 0 partial, 0 refuted; 2 confirmed source bugs and protocol debt recorded below)
>
> Maintained: 2026-12-12 (targeted verification only since the full mapping; latest change: readdir bounds/termination handling and zero-byte notify::STORE FillPages resizing)

## Responsibilities

Linux 6.12 FUSE (`fs/fuse`) client letting guest daemons serve filesystems by reading requests and
writing replies or cache notifications on an attached `/dev/fuse`.

- `core/kernel/src/vfs/fuse.rs` owns the wire format, `Conn`, `DevFile`, `Fuses` node cache,
  `FUSE_RETRY` queries, open/forget accounting, notifications, and periodic mapped-page writeback.
- `core/kernel/src/syscall/fuse.rs` owns file, directory, attribute, xattr, socket-bind, mapping
  fill/writeback, prefault, flush, and node-sweep operations around waits that drop the BKL.

## Key types

- `Conn` owns `dev`, `Options`, mounter `user_ns`/`pid_ns`, `InitState` (`Waiting`/`Ready`/`Refused`),
  `aborted`, negotiated `minor`/`flags`/`max_write`/`max_read`, `no` bitmask of `ENOSYS` opcodes,
  `devs` count, `pending`/`interrupts`/`forgets` queues, `requests` map, `forget_batch`, `opens`
  refcounts, `doomed` node-ID set, and `rename_busy`. `Req` holds `message`, `ReqState`
  (`Pending`/`Sent`/`Done`), `background`, `force`, `interrupted`, and optional `BgWriteback`.
- `DevFile` holds optional `conn`, device `ino`, and `opener_ns`.
- `Fuses` indexes `conns` by device, `nodes` by monotonic `FuseId`, `by_nodeid` by `(dev, nodeid)`,
  adaptive `sweep_at`, `mapped` node set, and `next_writeback`. `Node::Fuse(mnt, id)` adds mount
  identity. `Node` holds `parent`/`name`, `Attr` (with optional `btime_ns`), validity deadlines and
  syscall tokens, `attr_seen`, `children`, single-syscall `link`, `io_busy`/`dir_busy`/`dir_waiters`,
  weak `pages: Weak<FillPages>`, `retry_writeback`, `nlookup`, weak `path_pin`/`sock_pin`,
  `unlinked`, `no_sec` (`S_NOSEC` hint), and `seen` clock.
- `Query` (`Lookup`, `LookupWalk`, `Getattr`, `Statx`, `Readlink`, `Program`, `FileCaps`) records a
  syscall miss. `Handle` tracks open `fh`/`open_flags`/`flags`/`dir`/`no_release` and extracts a
  borrow-free `Io`. `Released` carries deferred drop accounting.
- `Fill` pins an open file, `FillPages` shares mapped memfd backing across opens/links/binds, and
  `BgWriteback` owns an in-flight background write's bytes and clears `bg_busy` on drop.
  `FuseExe` retains executed-node identity; `FileKind::FuseSnapshot` serves reopened deleted images.

## Public entry points

| Caller | Principal entry points |
| --- | --- |
| Mount, device, poll | `Options::parse`, `send_init`, `dev_read` / `dev_read_with`, `dev_write`, `dev_ioctl`, `DevFile::readiness`, `Conn::abort` |
| Walker, dispatcher | `cached_child`, `cached_attr` / `cached_attr_fh`, `cached_statx`, `new_syscall`, `need`, `serve`, `prefault`, `sweep` |
| File and namespace syscalls | `open`, `create`, `read`, `write`, `lseek`, `fill_dir`, `fsync`, `fallocate`, `stat_fh`, `statfs`, `access`, `may_chdir`, `setattr`, `truncate`, `ftruncate`, `xattr_permission`, `set_xattr`, `mkdir`, `mknod`, `symlink`, `link`, `unlink`, `rename_at`, `bind_socket` |
| MM, exec, teardown | `map_fill`, `fill`, `fill_for_dump`, `sync_mapping`, `remove_mapped`, `flush_mappings`, `flush_dirty`, `program`, `file_caps`, `flush` / `flush_as` / `flush_all`, `flush_at_exit`, `flush_released` |

## Data flow / lifecycle

### Establishing an instance

`/dev/fuse` (misc `10:229`, mode `0666`) opens unattached; `dup` shares the `DevFile`. Unattached
read/write gives `EPERM`, poll `POLLERR`, seek `ESPIPE`.

`fuse_mount` parses options before fd lookup: decimal `fd`/`user_id`/`group_id`/`max_read`, octal
`rootmode` with valid `S_IFMT`, kernel-mapped `user_id`/`group_id`, valueless `allow_other` and
`default_permissions`, required-value `source=`, empty fields, and bare `ro`/`rw`/`sync`/`async`/
`dirsync`/`mand`/`nomand`/`lazytime`/`nolazytime`. Unknown options, bad numbers, unmapped IDs, and
`blksize` give `EINVAL`. `fuse.<subtype>` needs a nonempty suffix; suffix plus `subtype=` or
duplicate `subtype=` gives `EINVAL`; plain `fuse` allows one empty `subtype=`. Mountinfo shows
`.subtype` if set, connection-namespace `user_id`/`group_id`, enabled permission flags, and
`max_read` (floor 4096, omitted when `u32::MAX`).

- Missing/unopened fd gives `EINVAL`. An attached `FuseDev` mounts its registered instance root
  again keeping original options and connection owner (`ENOTCONN` if collected, `EBUSY` on
  `CMD_CREATE_EXCL`).
- Fresh instances require `rootmode`, `user_id`, `group_id`, and a `FuseDev` opened in caller's
  user namespace. VFS allocates dev/mount, sets superblock flags/owner, creates self-parented root
  node `1` with `rootmode` and `attr_seen = false`, attaches `DevFile`, queues background
  `FUSE_INIT` without waiting, and bumps `fast_changed`.

`FUSE_INIT` offers protocol `7.41`, 128 KiB `max_readahead`, and a 64-byte payload (reserved zero).
Offered low flags: `ATOMIC_O_TRUNC`, `EXPORT_SUPPORT`, `BIG_WRITES`, `DONT_MASK`, `AUTO_INVAL_DATA`,
`NO_OPEN_SUPPORT`, `PARALLEL_DIROPS`, `HANDLE_KILLPRIV`, `MAX_PAGES`, `NO_OPENDIR_SUPPORT`,
`INIT_EXT`. High word offers only `HAS_EXPIRE_ONLY` (bit 35). Passthrough ioctls return `ENOTTY`;
`ASYNC_READ`, `WRITEBACK_CACHE`, `READDIRPLUS`, remote locks, and splice flags are unoffered.

`init_reply` presets `InitState::Refused`, rejects `body.len() > 64` or error with nonempty body
(`EINVAL`, still consuming INIT), and zero-fills short replies to 64 bytes. Nonzero error or
`major != 7` leaves `Refused` (later RPCs get `ECONNREFUSED` until abort takes precedence) while
succeeding the device write. Otherwise stores `minor` verbatim; `minor < 6` negotiates zero flags,
else intersects offered 64-bit flags (reading `flags2` only when daemon returns `INIT_EXT`). Page
ceiling is 32, or daemon `max_pages` clamped to `1..=256` with `MAX_PAGES`. `max_write` is 4096 for
`minor < 5`, else clamped to `4096..=ceiling*4096`; `max_read` clamps mount `max_read` to the same
range.

### Request and device state

After INIT becomes `Ready`, `call` maps `fsuid`/`fsgid` through `conn.user_ns` (`OVERFLOW_ID` if
unmapped) and `tid` through `conn.pid_ns` (0 if invisible). `call_as` uses supplied `Cred` (real
IDs for `access` without `AT_EACCESS`); background calls send zero credentials. The 40-byte LE
header carries `len`, `opcode`, `unique`, `nodeid`, `uid`, `gid`, `pid`, `padding`. Normal uniques
start at 2 and step by 2. Enqueue appends to `pending`, wakes `readers`, drops BKL, and waits on
separate `answers`.

During `wait_init`, a kill aborts ordinary waits (`EINTR`), while forced waits proceed unless
`stopping`. In `wait_answer`, signals mark interruptible requests: `Sent` requests immediately queue
`FUSE_INTERRUPT` (unless `no::INTERRUPT`) with `unique | 1` and original unique in body; `Pending`
requests set `interrupted` so commit queues it on delivery. Kill retracts unread ordinary requests
(`EINTR`); sent or forced requests keep waiting, and killed forced callers send no new interrupt.
On shutdown (`stopping`), a killed waiter abandoning a pending/sent request marks it `background`
and returns `EINTR`.

| Device operation | Contract |
| --- | --- |
| Read (`dev_read_with`) | Checks `len >= max(8192, 80 + max_write)` (`EINVAL`) before `aborted` (`ENODEV`). Stages live `Sent` interrupts, eligible forgets, then oldest pending request. Empty nonblock → `EAGAIN`; interrupted empty blocking read → `ERESTARTSYS`. |
| Forget | Drains freely when `pending` is empty. With both active, alternates 16 forget messages and 8 ordinary requests (`forget_batch`). Single entry or `minor < 16` sends `FUSE_FORGET`; else `FUSE_BATCH_FORGET` packs as many `(nodeid, nlookup)` pairs as fit. Consumes one unique, no reply slot. |
| Oversized request | Skipped in `stage_read`: foreground `SETXATTR` gets `E2BIG`, other foreground gets `EIO`, background is dropped (triggering `note_request_done`). |
| Write (`dev_write`) | Requires ≥16-byte header and exact `len == data.len()` (`EINVAL`), then checks `aborted` (`ENOENT`). `unique == 0` dispatches notification. Valid errors are `-511..=-1` (`EINVAL` otherwise). Matches `orig = unique & !1` against `Sent` requests (`ENOENT`). Handles `INIT` reply (if low bit 0) before error-body check. Interrupt reply (`unique & 1 != 0`) must be header-only: `ENOSYS` sets `no::INTERRUPT`, `EAGAIN` requeues. |
| Completion | Foreground waiter removes `Done` result; device write consumes background `INIT`, `RELEASE`/`RELEASEDIR`, and `BgWriteback` replies. `ENOSYS` sets `Conn::no` for `OPEN`/`OPENDIR`, `FLUSH`, `ACCESS`, `CREATE`, `FSYNC`/`FSYNCDIR`, xattr ops, `LSEEK`, `FALLOCATE`, `RENAME2`, `STATX`. |
| Poll and clone | Live borrowable device reports `POLLOUT\|POLLWRNORM`, plus `POLLIN\|POLLRDNORM` for pending, forgets, or live `Sent` interrupts. Unattached/aborted gives `POLLERR`; borrow conflict returns writable bits only. `FUSE_DEV_IOC_CLONE` (`0x8004_e500`) attaches an unattached `DevFile` to source fd's connection when `opener_ns` matches (`EINVAL` otherwise; unknown ioctl `ENOTTY`). |

Scalar/vector `/dev/fuse` I/O caps at `FUSE_CHUNK` (8 MiB). Writes may dispatch multiple chunks.
Empty scalar write or zero-total `readv` returns 0 before device checks. Scalar/vector reads commit
(`commit_read`) only after full copy to user memory; `/dev/fuse`-to-pipe `splice` (using device
`O_NONBLOCK`) requires `ceil(msg_len / PIPE_BUF)` free pipe slots and commits after push. Faults
(`EFAULT`, even after prefix copy) or insufficient pipe slots (`EIO`) leave queues, `next_unique`,
and `forget_batch` intact. Pipe-to-device splice snapshots available pipe data up to `len` and
validates framing before consuming.

### Notifications

- `INVAL_INODE`: rejects trailing bytes (`EINVAL`), stales attrs on known `(dev, nodeid)` (`ENOENT`
  if missing). Negative offset stops there; else revokes overlapping mapped pages across all mms
  (through EOF when `len <= 0`).
- `INVAL_ENTRY` and `DELETE`: check `namelen <= 1024` and terminating NUL at `namelen` (`EINVAL`;
  trailing bytes ignored). `INVAL_ENTRY` with `EXPIRE_ONLY` (`1`) stales parent attrs and zeroes
  child deadline/token (`ENOENT` if parent or child missing), keeping open dentries/proc-fd paths
  so only the next walk sends `LOOKUP`. Plain `INVAL_ENTRY` and `DELETE` (which discards `child`
  ID and ignores flags) forget the name, stale parent attrs, disconnect matching open descriptions
  (`dentry_unlinked`), and return `Ok(())` even if absent.
- `STORE`: validates `data.len() == size`, `offset + size` overflow (`EINVAL`), and node existence
  (`ENOENT`). With live `FillPages`, calls `notify_store` before updating `attr.size` when
  `end > attr.size`: zero-byte stores past EOF resize `FillPages` and return `Ok(false)` without
  code invalidation; nonempty stores also advance generation, fill complete cold pages and EOF
  tails, update partial materialized pages and clean baselines, leave partial cold pages cold, and
  invalidate overlapping Tier 1 executable code when materialized pages change.
- `POLL` returns `Ok(())`; `RETRIEVE` returns `ENOSYS`; unknown codes return `EINVAL`. Guest
  inotify events originate at syscall level.

### Walks and retries

`new_syscall` advances the global thread `TOKEN` and clears thread-local `LOOKUP_ERRORS`,
`PROGRAMS`, and `FILE_CAPS` (`STATX_REPLY` is keyed by `token()`). Cached names/attrs stay valid
until their deadline or through the fetching syscall even at zero TTL; symlink targets last one
token. Walks read cached type, parent (`..`), and link target.

On miss, `need` stores `Query` and returns internal `FUSE_RETRY` (600). Names >1024 B give
`ENAMETOOLONG`. `Vfs::lookup_walk` batches consecutive plain components (stopping before empty, `.`,
`..`, or >1024 B) into `Query::LookupWalk` (or `Query::Lookup` for one name). `serve` replays
cached children and sends one `LOOKUP` per miss in one pass, checking kill, mount crossings,
directory type, and search permission (`may_search_in_walk`, fetching attrs directly if needed)
before each subsequent step.

`LOOKUP` `ENOENT` caches absence for the current token; node ID 0 caches negative validity. Other
non-`EINTR` errors enter `LOOKUP_ERRORS` by `(dir, name)` for replay (fresh cache entries take
precedence; `enter`/`enter_negative`/`forget_child` clear the error). Empty or NUL-containing
`READLINK` replies give `EIO`.

On `FUSE_RETRY`, syscall dispatch first services `mm::take_wanted()` via `fuse::fill` (`EINTR` →
`ERESTARTSYS`, other errors → `EFAULT`), else `fuse::serve`. Success replays with the same token;
missing query or >16,384 retries (`FUSE_RETRIES`) gives `EIO`.

### Node identity and eviction

`enter` rejects `ROOT_ID` (`1`) as a child (`EIO`). Same-type known `(dev, nodeid)` increments
`nlookup` and clears `doomed`; a directory moving under itself returns `ELOOP` after incrementing
`nlookup`. Different-type reuse allocates a fresh `FuseId` and clears `doomed`. Success updates
`seen`, clears `unlinked` and `link`, updates `parent`/`name` (non-root), caches attrs/entry for
token, and clears lookup errors. `moved` updates non-root `parent`/`name` unless cyclic. A node
tracks only one `parent`/`name` even with hard links.

`fuse::key(id) = 3 << 62 | id` (`id_of` decodes) identifies the node in locks, `executing`,
inotify, and AF_UNIX; daemon `st_ino` may use all 64 bits.

`syscall::fuse::sweep` (gated in `post_syscall_sweeps` by `mm::has_unmapped_fills() || SWEEP`)
drains unmapped shared fill ranges first, then checks `SWEEP` and `DROP`. `in_use` retains task
roots/cwds, open fd nodes (including `O_PATH`), distinct mms' `exe` and `mapped_inos` keys, live
groups' `ExeFile::fuse`, `vfs.mount_nodes()`, and inotify watch keys; any borrow conflict re-arms
`SWEEP` (and `DROP`). `Fuses::evict` returns 0 without re-arming if a `Conn` is borrowed. It adds
roots, `path_pin`/`sock_pin`/`opens`, locked or waited nodes (`io_busy`/`dir_busy`/`dir_waiters`),
and `busy_nodeids` (including secondary IDs of `RENAME`/`RENAME2`/`LINK`), then retains all
ancestors.

- Last `unlink`, `rmdir`, or non-exchange last-link overwrite marks non-root node `unlinked` and
  `doomed` and sets `SWEEP` (decrementing cached `nlink` for files, zeroing for dirs). Completing a
  request on a doomed node with no opens, or final drop without a queued `RELEASE` (or on refused/
  aborted conn), re-arms `SWEEP`.
- `evict` first removes unused doomed nodes and their unused cached descendants leaves-first. Bulk
  LRU trimming runs on `DROP` (`vm.drop_caches` bit 2 → target 0) or when `nodes.len() > 16384`
  (target `12288`), forgetting oldest-`seen` eligible leaves first and updating
  `sweep_at = max(16384, live + max(live / 4, 4096))` (or shrinking `sweep_at` when nodes drop).
- On `DROP`, nodes kept solely by an in-flight `RELEASE`/`RELEASEDIR` lose entries in their
  recorded parent and enter `doomed`. Forgetting removes the node, `mapped`, and matching
  `by_nodeid`, queues `(nodeid, nlookup)` on non-aborted conns, prunes gone/expired child entries,
  and wakes `readers`. `Fuses::remove` drops an unmounted instance directly and wakes lock waiters
  if any removed node was locked.

### Permissions and metadata reads

`Conn::allows` gates even root: with `allow_other`, caller's `UserNs` must be `conn.user_ns` or a
descendant, compared by namespace id (`is_ancestor_of`), never `Rc` identity — the initial
namespace is a fresh copy per host-spawned process, so a daemon and a shell spawned separately
hold different allocations of it (the /sdcard mount's every operation was `EACCES` until this was
fixed); otherwise real/effective/saved UIDs and GIDs must all match `user_id`/`group_id`. With
`default_permissions`, `Vfs::fuse_permission` checks cached attrs (skipping attr fetch for
directory search if `searches_all()`). Without `default_permissions`, executing a regular file
still requires an execute bit (`0o111`). `access` and `may_chdir` (`chdir`/`fchdir`/`chroot`) use
`FUSE_ACCESS` when `!default_permissions` (`ENOSYS` succeeds).

Stat denial gives `EACCES`; statfs denial returns `[FUSE_SUPER_MAGIC, 0, ...]`. Stat uses mount
device, daemon `ino`, mapped kernel owners, and daemon `blksize` if nonzero. `Attr::parse` rejects
invalid `S_IFMT` or `atime_nsec`/`mtime_nsec >= 1e9` (`EIO`); `GETATTR`/`SETATTR`/`STATX` reject
type changes (`EIO`).

`stat_fh` routes to `cached_statx` when `force_sync` or `STATX_BTIME` is requested, else
`cached_attr_fh`. `fetch_statx` waits for INIT, sends `op::STATX` (52) when `STATX_BTIME` is
requested and `minor >= 39 && no & no::STATX == 0`, else falls back to `getattr` (`ENOSYS` sets
`no::STATX` and falls back). `statx_out` requires exact 288-byte (`32 + 256`) reply, checks
`valid_type` and `< 1e9` nanoseconds on validity and all 4 timestamps, and sets `btime_ns` only if
reply mask includes `STATX_BTIME`. `STATX_REPLY` retains the result (even lacking `btime_ns` or at
zero TTL) for the current syscall token.

`Handle::fh()` returns `Some(fh)` whenever `!no_release` (including numeric `fh == 0`), supplying
`FUSE_GETATTR_FH` to fstat, empty-path/proc-fd stats, `copy_file_range` size checks, first mmap
backing creation, `lseek`, `ftruncate`, append writes, and fd-based `setattr`. Directories,
`O_PATH`, and synthetic opens supply `None`.

### Open and create

- Symlink open gives `ELOOP`; directory with write/`O_CREAT`/`O_TRUNC` gives `EISDIR`. Regular
  `O_TRUNC` requires writable mount/sb (`EROFS`) and adds `MAY_WRITE`. Char/block opens give
  `EACCES` on `MS_NODEV` or `conn.user_ns.level > 0` (`SB_I_NODEV`), then check nonzero `rdev`
  against cgroup device BPF. `O_NOATIME` requires `cred.owns` (`EPERM`); regular write needs
  writable mount; writing/truncating an executing image gives `ETXTBSY`; `O_DIRECTORY` requires
  directory; `O_DIRECT` on FIFO/char gives `EINVAL`; `S_IFSOCK` gives `ENXIO`.
- `fuse::open` strips `O_CREAT`/`O_EXCL`/`O_NOCTTY`, plus `O_TRUNC` unless `ATOMIC_O_TRUNC`.
  `ENOSYS` yields a counted synthetic handle (`fh = 0`, `KEEP_CACHE`, `no_release = true`). With
  `O_TRUNC`, atomic mode holds `with_io` across `fuse::open` and `resize_mapping(0)`; non-atomic
  calls `fuse::open` then holds `with_io` for `truncate_with_killpriv_locked(0)`; both stale attrs.
- `create` checks writable mount and parent `MAY_WRITE | MAY_EXEC`, then holds `with_dir_lock`
  across `FUSE_CREATE` (flags less `O_NOCTTY`, mode, umask; `DONT_MASK` leaves masking to daemon;
  expects regular entry + 128-byte offset `fuse_open_out`) or `MKNOD` fallback (`make_node_locked`,
  avoiding duplicate `IN_CREATE`). `EEXIST` without `O_EXCL` forgets child and triggers
  `Query::Lookup` retry. After unlocking `dir_busy`, `CREATE` with retained `O_TRUNC` resizes any
  existing `FillPages` under `with_io`; `MKNOD` fallback calls `fuse::open` without `O_TRUNC`.
- `finish_open` invalidates mapped pages on regular non-truncating opens lacking `KEEP_CACHE` and
  increments `Conn::opens`. Special opens (`S_IFIFO`/`S_IFCHR`/`S_IFBLK`) dispatch in-process
  without `FUSE_OPEN` (FIFO/char pin the node across dispatch).

### File and directory I/O

Regular `READ`/`WRITE` loop at negotiated `max_read`/`max_write` and stop on short reply (scalar
staging caps at 8 MiB). Errors after a completed chunk return the partial count. `READ` clips
excess and overlays dirty mapped bytes (taking `with_io` when mapped). `WRITE` count exceeding
submitted length gives `EIO`; accepted bytes grow/update `FillPages` and expire attrs.

`PosGuard` serializes implicit position and `lseek` per description. `FOPEN_STREAM` reads/writes at
offset 0 without advancing; `STREAM`/`NONSEEKABLE` reject explicit offsets and `lseek` (`ESPIPE`);
native AIO ignores offset on them. `write` clears `O_APPEND` on wire `io.flags` and re-ORs
`file.flags & O_APPEND` only when `append` is active (honoring `F_SETFL` and `RWF_NOAPPEND`); for
nonempty writes it clears privileges before `with_io`, then under `with_io` fetches EOF via
`getattr` when `append` is true, enforces `RLIMIT_FSIZE` (`fsize_room`), and writes.

`FIONREAD` on live regular FUSE and `FuseSnapshot` uses wrapping `size - pos` narrowed to `i32`.
`lseek` `SEEK_END` uses `getattr`; `SEEK_DATA`/`SEEK_HOLE` tries `FUSE_LSEEK` on regular files
unless `no::LSEEK`, falling back to data-to-EOF / hole-at-EOF (`ENXIO` for `< 0` or `>= EOF`).
Negative result or overflow gives `EINVAL`.

`READDIR` fetches 4 KiB pages from offset 0 until an empty reply or a page yielding no complete
entry, matching Linux `parse_dirfile`: rejecting empty, `/`-containing, or >1024-byte names
(`EIO`), breaking cleanly on trailing incomplete headers (<24 B) or records whose 8-byte-aligned
size exceeds remaining bytes, and caching the full `Vec<DirEntry>` per description. Directory
`lseek` uses cached size or handle-free `getattr` (never `FUSE_LSEEK`); seeking to 0 clears cached
entries.

`write_sync` sends `FUSE_FSYNC` for `O_SYNC`/`O_DSYNC`/`RWF_SYNC`/`RWF_DSYNC` regular writes
(`sync_handle` ignores `ENOSYS`). `fsync` writes back the whole inode before `FSYNC`; directories
use `FSYNCDIR`. Range copies use kernel read/write loops.

### Directory changes and Unix sockets

Lock hierarchy: `RenameGuard` → `DirGuard(lo)` → `DirGuard(hi)`, never held with `io_busy` or
`pos_busy`. `DirWaiter` increments `dir_waiters` to pin both parents before waiting; waits check
kill/stopping/abort (`ENOTCONN` on abort). Guard drops unlock and wake `wake::LOCK`.

| Operation | Checks and effects |
| --- | --- |
| `mkdir`, `mknod`, `symlink` | Check `.`/`..`, parent search, existence (`EEXIST`), ro, parent `W\|X`. `mkdir` keeps `0o1777`; device `mknod` checks `CAP_MKNOD` then cgroup `ACC_MKNOD` except char `0:0` whiteout. `make_node_locked` checks reply type (`EIO`), stales parent, enters child; `make` emits `IN_CREATE`. |
| `link` | Checks `.`/`..`, existence, ro, same mount (`EXDEV`), `protected_hardlinks`, parent `W\|X`, non-dir (`EPERM`). Emits `IN_ATTRIB` + `IN_CREATE`, stales source. |
| `unlink` / `rmdir` | Checks `.`/`..`, ro, child lookup, trailing slash, parent `W\|X`, sticky (`default_permissions`), type, local mount point (`EBUSY`). Drops name, stales parent/child, accounts `unlinked`, emits inotify. |
| `rename_at` | Checks mount (`EXDEV`), `.`/`..`, ro, lookups, `NOREPLACE`/`EXCHANGE`, parent perms/sticky, types, mount points, loop (`EINVAL`, rechecked under locks). Flags select `RENAME2` (`ENOSYS` → `EINVAL`), else `RENAME`. Forgets both names, stales affected nodes, calls `moved` (both on exchange) or `unlinked` (on replace), emits paired move/delete inotify. |
| `bind_socket` | `MKNOD` with `S_IFSOCK`, `0o777` + umask policy. `.`/`..`/collision → `EADDRINUSE`; trailing slash → `EADDRINUSE` if exists else lookup error. Installs weak `sock_pin` preventing eviction while bound. |

### Attributes, xattrs and privilege clearing

`setattr` takes `with_io`, maps `uid`/`gid` up through `conn.user_ns`, encodes `FATTR_*`, rejects
type change (`EIO`, staling attrs), caches reply, and resizes `FillPages` using the returned size
when `set.size.is_some()`. `fallocate` allows `0`, `KEEP_SIZE`, or `KEEP_SIZE | PUNCH_HOLE`
(`EOPNOTSUPP` otherwise or on `ENOSYS`), checks `RLIMIT_FSIZE` when potentially growing, stales
attrs, and punches/grows `FillPages` under `with_io`. Path `truncate` checks `RLIMIT_FSIZE` up
front; `ftruncate` checks `len > limit && len > getattr()?.size` (`SIGXFSZ`/`EFBIG`) inside the
same `with_io` lock as `truncate_with_killpriv_locked`.

`xattr_permission` enforces `CAP_SYS_ADMIN` for `trusted.*` (read `ENODATA`, write `EPERM`),
regular/dir + mount R/W (plus `cred.owns` on sticky dir writes) for `user.*`, `CAP_SETFCAP` over
file for `security.capability`, and `CAP_SYS_ADMIN` for other `security.*` writes. `size == 0`
`GET`/`LIST` returns length; oversized reply gives `ERANGE`; `ENOSYS` maps to `EOPNOTSUPP`.

When `!HANDLE_KILLPRIV`: nonempty writes clear set-id via `setattr` and remove caps before
`with_io`; non-atomic truncates combine mode + size in `SETATTR` then strip caps; chown applies its
mode rule and strips caps. `remove_file_caps` probes length via `getxattr(..., 0)` before
`REMOVEXATTR` when supported, using `Node::no_sec` (`S_NOSEC`) to skip repeat probes (updated by
explicit `security.capability` set/remove and `Query::FileCaps` absence).

### Mappings and executable images

#### Demand paging and invalidation

`map_fill` refuses shared mmap of `FOPEN_DIRECT_IO` handles (`ENODEV`), reuses or creates one
sparse memfd `FillPages` per node (via `cached_attr_fh` for size), tracks it in `Fuses::mapped`,
and registers writable opens as writers. Shared write (and `mprotect` upgrade) requires a writable
fd; private stores use host CoW.

`fill_page` takes `with_io`, refreshes stale size (`refresh_mapping_size` using generation-checked
`getattr_no_inval` to avoid recursive invalidation), and reads the window (up to 32 pages default,
512 sequential readahead). Short read-around stores complete pages and restarts via `window_from`
if the faulted page is still missing; forward reads loop until a full page, `fill.size()`, or
0-byte EOF. Generation changes discard overtaken replies. `FillPages::store` merges dirty local
bytes against clean baselines.

`invalidate_pages` revokes overlapping translations in every distinct mm and expires filled ranges
under the BKL without waiting for `io_busy`. With `AUTO_INVAL_DATA`, same-type `LOOKUP`, `GETATTR`,
or `STATX` showing changed `size` or `mtime_ns` after `attr_seen` invalidates `FillPages`. Shrink
calls `truncating` before resize; hole punching clears affected resident bytes.

`prefault` fills cold FUSE pages before side-effecting syscalls (`epoll_pwait`/`epoll_pwait2`,
`pipe2`, `getdents64`, scalar/vector read/write, `sendfile`, `pselect6`, `ppoll`, `vmsplice`,
`splice`, `copy_file_range`, `socketpair`, `sendto`, `getsockopt`, `sendmsg`, `sendmmsg`), leaving
errors for the syscall. `fill_for_dump` forces fills (up to `FUSE_RETRIES + 1` iterations),
returning `ENOTCONN` if `dump_owns_last_device` detects only the dying process holds a serving fd.

#### Writeback

Foreground `writeback` takes forced `with_io`, refreshes stale size, clips dirty runs against
`pages.size()`, sends forced `FUSE_WRITE` with `FUSE_WRITE_CACHE` through a retained writer,
acknowledges only accepted bytes, and returns `EIO` on short write. Whole-inode success clears
`retry_writeback`. `sync_mapping` (`MS_SYNC`) writes back the range then sends data-only `FSYNC`;
`fsync` and `flush_as` write back `[0, u64::MAX)`. Unmap/fixed replacement queues removed shared
ranges flushed in `sweep`; exec and exit call `flush_mappings`; failures retain `retry_writeback`.

Machine timer calls `flush_dirty` under the BKL honoring `vm.dirty_writeback_centisecs` (default
500 = 5 s, `<= 0` disables). When due, `queue_next_bg_writeback` sends one bounded background
`FUSE_WRITE` for an idle ready node, setting `bg_busy` via `BgWriteback` (blocking foreground
`with_io`). Valid replies acknowledge accepted bytes, stale attrs, and chain another run if full;
dropping `BgWriteback` clears `bg_busy` and wakes `wake::LOCK`.

#### Exec, procfs and inotify

`process::open_fuse` checks regular executable, `fuse_permission(..., MAY_EXEC)`, and no
`MS_NOEXEC`, tagging `st.ino = fuse::key(id)`. `Query::Program` opens read-only, reports logical
open (`ExecOpens::fuse_opened`), fetches size, and snapshots into a memfd (stopping at short read),
caching in `PROGRAMS` across retries.

`mnt_may_suid` requires no `MS_NOSUID` and caller in `conn.user_ns` or a descendant. Eligible
images run `Query::FileCaps` (up to 64 B `security.capability`; `ENODATA`/`EOPNOTSUPP` sets
`no_sec` and caches `Ok(None)`; `ERANGE` → `EINVAL`; `EINTR` propagates), parsed in `conn.user_ns`.

`ExeFile::fuse` stores mount, `FuseId`, stat, `blksize`, and saved caps alongside `ExeFile::host`.
Linked `/proc/<pid>/exe` follows `Node::Fuse`; unlinked or vanished nodes select `OpenExe` and
reopen as `FileKind::FuseSnapshot` (`nlink = 0`, refreshing attrs if still cached, checking
`allows`/`default_permissions`/`O_NOATIME`/ro/dir, rejecting write opens with `ETXTBSY` if
executing else `ENOENT`). Ordinary live mmaps carry daemon inodes and share path allocation with
their `Fill::source`; `mapped_paths` distinguishes them from `FuseSnapshot`/program image keys in
`/proc/<pid>/maps`.

Inotify uses `fuse::key(id)` and emits syscall-layer create, attrib, delete, paired rename,
move-self, and unlink (`IN_EXCL_UNLINK`) events. `ExecOpens` deduplicates exec open/access events
across `FUSE_RETRY` passes and closes on failure.

### Close, abort and collection

`flush_as` captures `no_release`/`FOPEN_NOFLUSH`, runs whole-inode `writeback`, then sends forced
`FUSE_FLUSH` with `lock_owner(table)` unless skipped or `no::FLUSH`. `close(2)` surfaces errors;
dup replacement, `close_range`, CLOEXEC, and `flush_at_exit` (when `Rc::strong_count(&cx.t.fds) <= 2`)
ignore them. Directories skip `FUSE_FLUSH`.

`Handle::drop` decrements `Conn::opens` and queues background `RELEASE`/`RELEASEDIR` (when
`!no_release`). If `conn` is borrowed, it pushes `Released` to thread-local `RELEASED` and sets
`tl_sweep::FUSE_RELEASED`; `flush_released` retries at syscall end and thread exit. `ReleasedQueue`'s
TLS destructor leaks residual items (`mem::forget`) to avoid non-atomic `Rc` drops outside the BKL.

Closing the last attached `DevFile` aborts `Conn`. `umount2(MNT_FORCE)` aborts before busy checks.
`Vfs::collect` removes instances absent from both attached and retained detached mounts via
`Fuses::remove` (aborting if borrowable, else waking `readers`/`answers`). `Conn::abort` clears
pending/interrupt/forget queues, drops background requests, ends unanswered foreground requests
with `ECONNABORTED`, and wakes `readers`, `answers`, and `wake::LOCK`.

## Dependencies (inbound / outbound)

### Inbound

- VFS, mount, and syscall dispatch own walks, mounts, `FUSE_RETRY` loop, `prefault`, and gated
  `post_syscall_sweeps` (`FUSE_RELEASED` → `flush_released`; `has_unmapped_fills || SWEEP` →
  `sweep`). File, pipe, poll, xattr, and AF_UNIX dispatch route by `Node::Fuse` / `FileKind::Fuse*`.
- MM, faults, remote copies, core dumps, and machine timer request fills or writeback. Exec
  consumes `Query::Program`/`FileCaps` and `FuseSnapshot`. Procfs reads `mapped_paths`, options,
  and lists `nodev fuse`. Inotify consumes `fuse::key` and syscall events.

### Outbound

- Credentials/namespaces and cgroup BPF supply ID mapping, DAC, and device checks. Mount tables
  supply flags, holders, and ro state. Waits use `wake::Object` and `wake::LOCK`.
- File helpers supply `PosGuard`, `RLIMIT_FSIZE`, `executing`, `write_sync`, and special-device
  opens. HAL supplies memfds. MM supplies `FillPages` and translation/code invalidation.

## Invariants and gotchas

- Propagate `FUSE_RETRY` through existence/permission checks before mutations, or fill locally.
- Drop all `RefCell` borrows before waiting; another thread can sweep or unmount meanwhile. Retain
  a handle, `path_pin`, guard, request, or scanned holder across waits and recheck node existence.
- `dev_read_with` delivery callbacks must retain the BKL without yielding so no concurrent reader
  stages the same message before `commit_read`.
- `path_pin` follows its `OpenFile` (including `open_tree` and `O_PATH` in AF_UNIX transit). Node
  eviction and mount collection scan different holder sets. Acyclic parents are required by
  `is_within`, `getcwd`, and `/proc/<pid>/exe`.

## Confirmed bugs / technical debt

- POSIX, OFD, and flock locks are local. Guest lacks `fuseblk`, `fusectl`, `IOCTL`, `POLL`,
  `COPY_FILE_RANGE`, `TMPFILE`, `READDIRPLUS`, passthrough backing, and `notify::RETRIEVE`.
- First `getdents64` reads the entire directory before returning entries; memory and initial
  latency grow with listing size.

## Open questions

- Can normal teardown reach the borrow conflicts where `DevFile::drop` skips decrementing `devs` or
  `Fuses::remove` wakes waiters without setting `aborted`?
- Would `READDIRPLUS` reduce lookup traffic enough to justify its lookup accounting?

## To verify

- Compare forced/interrupt waits, forget interleaving, and insufficient splice capacity against a
  native Linux 6.12 daemon trace.
- Compare shared direct-I/O mapping refusal, short fault reads, and partial cold-page `STORE` on
  Linux 6.12 with identical negotiated flags.
