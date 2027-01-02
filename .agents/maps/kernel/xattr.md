# kernel/xattr Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/xattr.md` for the paired decision history.
>
> Verified: 2026-12-29 (Phase 1 research across xattr perms/routing, POSIX ACLs, and file capabilities; Phase 2 verification 7 confirmed, 3 partial patched, 2 confirmed FUSE bug items recorded)
>
> Maintained: 2027-01-02 (targeted verification only since the full mapping; latest change: f*xattr validates closed/O_PATH fds with EBADF before flags/name/value and listxattr resolves node_of once)

## Responsibilities

Linux extended-attribute syscalls (`setxattr`, `lsetxattr`, `fsetxattr`, `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr`, `flistxattr`, `removexattr`, `lremovexattr`, `fremovexattr`) and POSIX ACL (`vfs::acl`) semantics:

- **Namespace & permission enforcement**: validates `XATTR_CREATE`/`XATTR_REPLACE`, name/size limits (`255`/`65536` B), prefixes (`security.`, `system.`, `trusted.`, `user.`), `inode_flags::PROTECTED`, capabilities (`CAP_SETFCAP`, `CAP_SYS_ADMIN`), sticky-dir ownership, and VFS DAC permissions.
- **Filesystem routing**: routes mutations/reads across `Node::Store` (ext4/tmpfs/`memfd`), `Node::Overlay` (pre-copy-up validation and private xattr blocking), `Node::Fuse`, and `Node::Pseudo` (`Fs::Sys`/`Fs::Cgroup` `ENODATA` vs `EOPNOTSUPP`), plus `IN_ATTRIB` notifications.
- **POSIX ACLs & mode synchronization** (`vfs::acl`): parses/validates little-endian v2 `system.posix_acl_{access,default}`, translates kernel IDs across user namespaces, synchronizes mode/SGID bits on `setxattr`/`removexattr`/`chmod`, inherits default ACLs on creation (with umask bypass), and evaluates non-owner DAC checks (`Cred::permission`).
- **File capabilities (`security.capability`)**: validates v2/v3 payloads, converts/translates `rootid` (`xattr_to_store`/`xattr_for_reader`), and coordinates capability privilege clearing (`remove_privs`, `chown`, `execve`).

## Key types

- `xattr::Target` (`core/kernel/src/syscall/xattr.rs`) — `Path(u64, bool)` (`follow` flag) or `Fd(i32)` (`O_PATH` -> `EBADF`, non-FS fd -> `EOPNOTSUPP`).
- `acl::AclEntry` (`core/kernel/src/vfs/acl.rs`) — `(u16 tag, u16 perm, u32 id)` (`USER_OBJ`, `USER`, `GROUP_OBJ`, `GROUP`, `MASK`, `OTHER`; `ACL_UNDEFINED_ID = u32::MAX`).
- `Node` & `Stat` (`core/kernel/src/vfs/{mod,store}.rs`) — `Store`, `Overlay`, `Fuse`, `Pseudo`; `Stat` caches kernel-ID `access_acl`/`default_acl` and `inode_flags::PROTECTED` (`IMMUTABLE | APPEND`).
- `FileCaps` (`core/kernel/src/cred.rs`) — Parsed `{ permitted, inheritable, effective }` for `security.capability` v1/v2/v3.

## Public entry points

- Syscalls (`syscall/mod.rs` `#5`–`#16`, all holding `OvlMutationGuard`; `#463`–`#466` `*xattrat` hit `Stub::Syscall` -> `ENOSYS`):
  - `xattr::setxattr`, `xattr::getxattr`, `xattr::listxattr`, `xattr::removexattr`.
- ACL primitives (`vfs::acl`): `acl_entries`, `acl_valid`, `acl_encode`, `mode_bits`, `apply_mode`, `extended`, `allows`, `inherit`.
- Capability helpers (`cred.rs`): `FileCaps::{valid_xattr, xattr_to_store, xattr_for_reader, parse, parse_in}`.
- VFS / store / exec / privilege-clearing hooks: `Cred::{permission, new_owner, exec}`, `CachedCred::{can_search, check_dac}` (used by `Cached`), `Store::{set_mode, set_owner, remove_privs, has_file_caps}`, `fs::remove_privs`, `fuse::{xattr_permission, set_xattr, remove_file_caps}`.

## Data flow / lifecycle

### Argument checks and target resolution

- `setxattr`, `getxattr`, and `removexattr` call `check_target_fd` first so `Target::Fd` rejects closed and `O_PATH` descriptors with `EBADF` before `flags`, `name`, or `value` checks (matching Linux 6.12 `fdget`); `setxattr` then validates `flags` (`EINVAL`), `name` (`<= 255` B non-empty `ERANGE`, allowed prefix `EOPNOTSUPP`), `size <= 65536` (`E2BIG`), and guest `value` (`EFAULT`) *before* `node_of` (`EOPNOTSUPP` on non-FS fds). `listxattr` calls `node_of` once at entry.
- `node_of` resolves `Path` via `lookup_at` or `Fd` via `OpenFile::node()` (`O_PATH` -> `EBADF`, non-FS fd kinds -> `EOPNOTSUPP`; `memfd_create` maps to `Node::Store(ROOT_MOUNT, ino)`).

### Permission model and `security.capability`

- On Store/Overlay/Pseudo: `write` rejects `inode_flags::PROTECTED` (`EPERM`). `trusted.*` requires initial-ns `CAP_SYS_ADMIN` (`EPERM` write, `ENODATA` read, hidden in store/overlay `listxattr`); `user.*` requires `S_IFREG | S_IFDIR` (`EPERM` write, `ENODATA` read), sticky-dir `cred.owns`, and `Cred::permission(MAY_READ|MAY_WRITE)`; `security.capability` write requires `cred.capable_wrt(st, CAP_SETFCAP)`; other `security.*` writes require initial-ns `CAP_SYS_ADMIN`; `security.*`/`system.*` reads are unrestricted.
- Non-empty `security.capability` writes validate v2/v3 via `FileCaps::valid_xattr` (`EINVAL`, before `CAP_SETFCAP` and copy-up) and store kernel `rootid` v3 (or v2 with initial-ns `CAP_SETFCAP`) via `FileCaps::xattr_to_store`; zero-length writes skip validation and store `b""`. `getxattr` converts via `FileCaps::xattr_for_reader` (v3 with nonzero mapped rootid, v2 if `cred.root_owns`, else `EOVERFLOW`; `EINVAL` on stored empty/v1).
- During `execve`, `proc::file_caps` checks `Store::has_file_caps` or FUSE `Query::FileCaps`/`FuseExe.caps` (`parse`/`parse_in` accept v1/v2/v3 unless `MS_NOSUID`), evaluated by `Cred::exec`. Store/overlay `write*`/`open(O_TRUNC)`/`truncate`/`ftruncate`/`fallocate`/`copy_regular`/`try_share` (`FICLONE`/`copy_file_range`), `chown` (even `chown(-1, -1)` when `has_file_caps`), and `open_provider_object` clear `security.capability`; `chmod` preserves it.

### POSIX ACLs (`system.*` routing and `change_acl`)

- `system.*` writes/removals (outside FUSE) enter `change_acl`: checks `EROFS`, `PROTECTED`, `is_acl` (`EOPNOTSUPP`), `acl_from_user` (maps `ACL_USER`/`ACL_GROUP` via `uid_in`/`gid_in` -> `EINVAL`, treating `[]` and 4-byte v2 headers as removal), `shown.ok_or(EOPNOTSUPP)` (rejects `Node::Pseudo`), non-symlink (`EOPNOTSUPP`), `ACL_DEFAULT` on non-dir (`EACCES` on set, `Ok(0)` no-op on remove), `cred.owns` (`EPERM`), `acl_valid` (`EINVAL`), and for lower-only overlay removals with `!clear_sgid`, probes `store.get_xattr(real, name)` before copy-up (`ENODATA`).
- Inside `store.transaction`: `update_mode` holds for `ACL_ACCESS` when setting, on tmpfs, or on overlay (direct ext4 removals keep mode/SGID); strips `S_ISGID` if `!in_group && !capable_wrt(FSETID)`, sets `mode` from `acl::mode_bits`, filters `ACL_ACCESS` with `acl::extended` (storing extended-only, removing base-only), stores `ACL_DEFAULT` unfiltered, and notifies `IN_ATTRIB`.
- On `chmod` (`Store::set_mode`): persistent SQLite inodes update `inodes.mode` + invalidate cache (`touch_ino`) without rewriting `xattrs`, while `query_row_with_target` calls `acl::apply_mode(..., false)` on every persistent `ACL_ACCESS` row load (and `Store::get_xattr` encodes `attrs().access_acl`); ephemeral/tmpfs `set_mode` -> `set_owner_mode` and `EphemeralStore::set_xattr` apply `apply_mode(..., false)` directly to `Stat.access_acl`.
- Creation (`open(O_CREAT)`, `O_TMPFILE`, `mkdirat`, `mknodat`, `AF_UNIX` `bind_addr`, not `symlinkat`): `Cred::new_owner` bypasses `umask` when `dir.default_acl.is_some()`, and `acl::inherit` copies `ACL_DEFAULT` on dirs, intersects `st.mode` via `apply_mode(..., true)`, updates `st.mode`, and stores extended `ACL_ACCESS`. `Cred::permission` calls `acl::allows` (masking by `(st.mode >> 3) & 7`), and `CachedCred::{can_search, check_dac}` (used by `Cached`) fall back to BKL for non-owner `st.access_acl.is_some()` checks not overridden by capabilities, with `check_dac` also falling back for `CAP_DAC_OVERRIDE` non-directory `MAY_EXEC` checks when `st.mode & 0o111 == 0 && st.access_acl.is_some()`.

### Overlay, FUSE, Pseudo, and `IN_ATTRIB`

- **Overlay**: `readable_ino` rejects the mount's active private prefix (`user.overlay.*` when `userxattr` is enabled, else `trusted.overlay.*`) with `EOPNOTSUPP` and resolves `ovl.node(o).real()` (topmost layer only); `setxattr` runs all validation/`xattr_to_store` checks before `copy_up(..., CopyUp::All)`, while `removexattr` checks `permission` pre-copy-up and again post-copy-up. `Overlays::upper_of` copies non-private xattrs raw (`Store::get_xattr`) during copy-up.
- **FUSE**: `fuse_change` checks `EROFS` and `fuse::xattr_permission(..., true)`, translates empty/4-byte-v2 ACLs to `FUSE_REMOVEXATTR`, and forwards all non-empty xattrs raw with `flags = 0` (updating `n.no_sec`). `getxattr` checks `fuse::xattr_permission(..., false)` and forwards daemon replies raw. `listxattr` checks `fuse_permission(cred, id, 0)` and forwards raw without filtering `trusted.*`. Note `fuse::xattr_permission` skips `fuse_permission` for `trusted.*` and skips `cred.owns` / `PROTECTED` for `system.*`.
- **Pseudo (`Node::Pseudo`)**: `getxattr` returns `ENODATA` for `Fs::Sys | Fs::Cgroup` and `EOPNOTSUPP` for `Proc`/`Pts`/`Nsfs`/`Mqueue` (after `system.*` `EOPNOTSUPP` and `permission`); `listxattr` returns empty; writes check `EROFS` (and `acl_from_user` for ACLs) before returning `EOPNOTSUPP`.
- **`attrib`**: re-reads guest path if `Target::Path` and `inotify::active`, emitting `IN_ATTRIB` via `attrib_at`/`attrib_fd`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process` & `kernel/exec` — `#5`–`#16` syscall dispatch (`OvlMutationGuard`), `Cached` fast path, `execve` `file_caps`/`Cred::exec`.
- `kernel/cred`, `kernel/vfs`, `kernel/fileio`, `kernel/unix`, `kernel/store`, `kernel/store-host` — `Cred::permission`/`new_owner`, creation/chmod/chown/write/truncate `remove_privs`, `bind_addr`, `Store` ACL caching, PAX `import`/`export`.

### Outbound

- `kernel/vfs`, `kernel/store`, `kernel/overlay`, `kernel/fuse` — `lookup_at`, `Vfs::readonly`, `Store` xattr/ACL/stat/mode ops, `copy_up`, `is_private_xattr`, `fuse::{xattr_permission, set_xattr, getxattr, remove_file_caps}`.
- `kernel/cred`, `kernel/procfs`, `kernel/inotify`, `kernel/files` — `Cred`, `FileCaps`, `pseudo::{stat, fs_of}`, `inotify::active`, `OpenFile::node`.

## Invariants and gotchas

- **Stored kernel IDs & raw internal copies**: `Store` and `Stat` store kernel UIDs/GIDs for ACLs and v3 `security.capability`; user-ns translation happens only at syscall `setxattr`/`getxattr` (`acl_from_user` / `xattr_to_store` / `xattr_for_reader`), while `Overlays::upper_of`, `Store::adopt_tmpfile`, and `vfs/export.rs` read raw bytes via `Store::get_xattr`.
- **Pre-copy-up validation & empty-ACL overlay probe**: Overlay `setxattr`, `removexattr`, and `change_acl` validate permissions, `PROTECTED`, `valid_xattr`, `xattr_to_store`, `acl_valid`, and absent lower ACLs (`!clear_sgid`) before triggering `copy_up`.
- **`memfd_create` xattr routing**: Because `OpenFile::node()` maps `memfd_create` fds to `Node::Store(ROOT_MOUNT, ino)`, `f*xattr` succeeds on memfds, checks `ROOT_MOUNT` read-only status, and gets `backing_tmpfs_dev == None` in `change_acl`.
- **Value read before `node_of`**: For `Target::Path` and valid non-`O_PATH` fds, `setxattr` reads guest `value` before `node_of` (`EFAULT` before `ENOENT`/`EOPNOTSUPP`), while closed and `O_PATH` fds fail `EBADF` first via `check_target_fd`. `Node::Pseudo` ACL writes validate `acl_from_user` before `shown.ok_or(EOPNOTSUPP)`.
- **Persistent `chmod` SQLite lag & ACL mask invariant**: Persistent `Store::set_mode` leaves the `xattrs` SQLite table untouched; `query_row_with_target` (`apply_mode(..., false)`) and `Store::get_xattr` (`attrs().access_acl`) preserve consistency for `acl::allows`, which reads `(st.mode >> 3) & 7`.
- **FUSE vs Store permission/capability asymmetries**: FUSE `listxattr` does not filter `trusted.*`, and FUSE `fallocate`, `FUSE_ATOMIC_O_TRUNC`, and `FUSE_CREATE` with `O_TRUNC` do not invoke `remove_file_caps`.

## Confirmed bugs / technical debt

- `fuse_change` forwards `security.capability` raw to the FUSE daemon without `FileCaps::valid_xattr` or `FileCaps::xattr_to_store` and forwards non-empty POSIX ACLs raw without `acl_from_user`/`acl_valid`; FUSE `getxattr` returns `security.capability` and POSIX ACLs raw without `FileCaps::xattr_for_reader` or user-namespace ID translation.
- `fuse::xattr_permission` skips `vfs.fuse_permission(cred, id, 0)` on `trusted.*` (bypassing `allow_other`/mounter `Conn::allows` checks for initial-namespace `CAP_SYS_ADMIN`) and skips `cred.owns` (and `inode_flags::PROTECTED`) on `system.*`, letting non-owners reach `FUSE_SETXATTR`/`FUSE_REMOVEXATTR` on `system.posix_acl_*`.

## Open questions

None.
