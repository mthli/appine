# android/documents Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/documents.md` for the paired decision history.
>
> Verified: 2026-12-17 (full refresh: 10 claims independently verified — 8 confirmed, 2 partial patched, 0 refuted)

## Responsibilities

`android/documents` is the exported `DocumentsProvider` (`${applicationId}.documents`) that exposes the guest rootfs store to Android's Storage Access Framework (Files app and pickers) and resolves terminal `file:` links:

- exposing up to two roots, both gated behind default-off `Settings.fileAccess` (overridden by privacy mode): the login account's home (writable) and the whole system (read-only outside home);
- managing generation-checked canonical guest-path document IDs, `%XX` encoding/decoding matching native `browse`, columns, literal-path capability flags, ancestry/path queries (`isChildDocument`, `findDocumentPath`), and MIME detection with batched UTF-8 content sniffing;
- serving direct store reads, home-confined writes/creates/deletes/renames/moves, and breadth-first search via `Native.browse*` under `Rootfs.access.read`, without starting a kernel;
- revoking URI grants (`revokeAccess`, `revokeTree`/`grantedUnder`) and propagating change notifications in both directions (provider -> running kernel inotify, kernel/lifecycle -> Files app);
- resolving terminal OSC 8 `file:` hyperlinks (`Documents.fileLink`);
- serving Android shared storage live at guest `/sdcard` (`StorageBridge` endpoint plus the pure `StorageFiles` operation core): the guest FUSE daemon `appine-sdcardd` bridges over an authenticated loopback socket and the host performs `java.io.File` operations under `Environment.getExternalStorageDirectory()` (`/storage/emulated/0`), under the all-files-access permission (`MANAGE_EXTERNAL_STORAGE`). The guest command `appine-setup-storage` requests the grant and creates the `~/storage` symlinks. This diverges from docs/design/15-rejected.md (Play does not approve that permission for terminal apps) at the user's request, for sideloaded builds; the design doc's decision is unchanged.

Root: `android/app/src/main/java/io/github/mthli/appine/Documents.kt` (and its `<provider>` entry in `android/app/src/main/AndroidManifest.xml`), plus `StorageBridge.kt` and `StorageFiles.kt`. The guest daemon and setup command (`hosts/android/sdcardd.c`, installed as `/usr/local/libexec/appine-sdcardd` and `/usr/local/bin/appine-setup-storage`) and the daemon supervisor in `TerminalService` (`android/service`) are outside this module; the endpoint configuration is written per start by `android/setup` to `/etc/appine/storage`.

Outside the module: store-side browse implementation, real-path confinement, collision numbering, sniffing limits, and ownership (`kernel/store-host`); the 2 s poll delivering guest directory changes (`android/service`); account resolution and `Rootfs.access` (`android/setup`); JNI wrappers (`android/native`); `TerminalLinks` UI dispatch (`android/terminal`); terminal file import (`android/file-import`); privacy mode orchestration (`android/privacy`).

## Key types

- `Documents : DocumentsProvider` — exported SAF provider (`MANAGE_DOCUMENTS`, `grantUriPermissions="true"`, `DOCUMENTS_PROVIDER` intent filter); defines `ROOT_HOME = "home"`, `ROOT_SYSTEM = "system"`, `SEARCH_LIMIT = 200`, `CACHE_MS = 5_000L`, lazy `closer: Handler` on `HandlerThread("documents-close")`, and companion `@Volatile cache: HomeCache?` guarded by `cacheGeneration: AtomicLong`.
- `Documents.Home(account, uid, gid, path)` — resolved login account and non-`/` canonical home document ID, cached for 5 s per `(cacheGeneration, Settings.login)` value (`HomeCache`).
- `Documents.AutoRootsWatcher(machine)` — per-kernel watcher polled on `TerminalService`'s worker that checks `/etc/passwd` metadata (reusing pre-sampled `loginRuleInputs` elements 4..7 when supplied by `Native.poll`, else calling `Native.loginRuleInputs`) and the auto account's home parent in `changedDirs`, calling `rootsChanged` only when `fileAccess` is on, `login` is `"auto"`, and the resolved `Home` changes.
- `Documents.FileLink` — sealed interface returned by `fileLink`: `Found(uri, mime)`, `Remote(host)`, `Hidden`, `Missing`.
- `StorageBridge` — per-kernel authenticated loopback endpoint for the guest `/sdcard` daemon (see Live `/sdcard` below); `permissionGranted()`/`storageUsable()` probe the all-files-access grant and its actual usability in this process.
- `StorageFiles` — pure (no Android APIs) operation core over a storage root directory, JVM-unit-tested by `StorageFilesTest`.

## Public entry points

- Framework overrides: `onCreate` (not `@Synchronized`) and the 11 `@Synchronized` query/mutation overrides (`queryRoots`, `queryDocument`, `queryChildDocuments`, `querySearchDocuments`, `isChildDocument`, `findDocumentPath`, `openDocument`, `createDocument`, `deleteDocument`, `renameDocument`, `moveDocument`); `getDocumentType`, `copyDocument`, `removeDocument`, `queryRecentDocuments`, and `openDocumentThumbnail` are not overridden, and `getType` delegates to `queryDocument`.
- Companion APIs: `authority`, `rootsChanged`, `revokeAccess`, `dirsChanged`, `fileLink`, `grantedUnder`, `documentId`, `canonical`, `child`, `parent`, `within`, `fileName`, `displayName`, `mimeType`, `guessType`.

## Data flow / lifecycle

### Roots, IDs, flags, and MIME detection

- Access gate: `Settings.fileAccess` (`!privacyMode && file_access`, default false; legacy `system_documents` ignored) gates every operation. When disabled or when privacy mode is active, `queryRoots` returns an empty cursor without setting a notification URI, `isChildDocument` returns `false`, and all other provider methods throw `FileNotFoundException`.
- Home resolution and roots: `home(context)` returns `null` when `!Rootfs.isReady(context)`; otherwise checks the 5 s companion `HomeCache` keyed by `(cacheGeneration, Settings.login)` (caching `null` too, cleared by `rootsChanged`). On miss, under `Rootfs.access.read`, it calls `Rootfs.loginAccount`, encodes `account.home` via `documentId`, rejects `/` (so the whole system cannot become writable) and non-canonical paths, and confirms the target exists as a directory (`meta.startsWith("d\t")`) via `Native.browseStat`. `queryRoots` adds `home` (`"account · distro"`, flags local-only, is-child, search, create) when resolved, and always adds `system` (`"/"`, same flags without create) with free space from `StorageManager.getAllocatableBytes`, then calls `setNotificationUri` on `buildRootsUri`.
- Document IDs: canonical absolute guest paths optionally prefixed by their decimal generation (`<gen>/...` when `generation > 0`, raw path when `0`). `canonical(path)` enforces leading `/`, no trailing `/`, no empty/`.``/..` segments, no NUL bytes, and exact round-trip equality with `documentId(percentDecode(path))`, rejecting encoded `/` or `.` (`%2F`/`%2E`) and non-canonical escapes. `documentId` + `utf8Length` mirror native `browse::encode_path` (valid UTF-8 passes literally except `%` and ISO control characters `U+0000..001F`/`U+007F..009F`, which along with invalid UTF-8 bytes encode as uppercase `%XX`); `displayName` decodes the last segment via `percentDecode` (invalid UTF-8 becomes `U+FFFD`).
- Columns and capability flags: rows provide ID, display name, MIME type, size (`null` for dirs), last-modified ms, and literal-path flags (`home == null` -> `0`; `path == home` -> `FLAG_DIR_SUPPORTS_CREATE` only for dirs; strict child of `home` -> delete, rename, move, plus create for dirs or write for files; elsewhere `0`). `queryChildDocuments` ignores `sortOrder` (native SQLite orders by name) and calls `setNotificationUri` on `buildChildDocumentsUri`.
- MIME detection: directories use `MIME_TYPE_DIR`; files check `MimeTypeMap` by lowercased extension after the last `.` (dotfiles like `.bashrc` usually miss). Unknown-extension regular files are batched in one `Native.browseSniff` call (native side caps at 1000 files, reads up to 4 KB following symlinks, and classifies valid UTF-8 without NUL as `text/plain`, else `application/octet-stream`).
- Ancestry and path lookup: with file access enabled, `isChildDocument` validates both IDs against current store generations and checks strict containment via `within`. `findDocumentPath` builds the generation-tagged ancestor ID list from `parentDocumentId` if supplied, else from `home` if `within(home, child)`, else from `system` (`"/"`), throwing `FileNotFoundException` if `child` is not under `top`.

### Operations, locking, and grant revocation

- Locking and error mapping: all 11 query/mutation `DocumentsProvider` overrides are `@Synchronized` and run every `Native.browse*` call (including generation validation) inside `Rootfs.access.read`, opening a short-lived `Store` connection per JNI call (flushing any running kernel's deferred commits, then closing). `FileNotFoundException` (`ENOENT`/`ENOTDIR`) propagates; `AccessDeniedException` (`EACCES`) maps to `SecurityException`; other `IOException`s (`FileAlreadyExistsException`, `ENOSPC`, `EISDIR`, `EINVAL`, `EIO`) map to `IllegalStateException`. Non-writable targets throw `UnsupportedOperationException`. During `Rootfs.reset` or backup export/import, `Rootfs.access.write` blocks provider calls until complete.
- `openDocument`: `MODE_READ_ONLY` checks visibility and adopts the host fd returned by `Native.browseOpen` (follows symlinks without home confinement; regular files only). Any non-read-only mode requires a strict child of `home`, passes `truncate` and `append` to `Native.browseOpenWrite` (`MODE_CREATE` ignored; real path confined strictly inside `home`, unshares held objects, clears guest file capabilities, marks `HOST_WRITERS`, replays `Change::Opened`), and wraps the adopted fd with `ParcelFileDescriptor.wrap(..., closer)` on `documents-close` so closing invokes `Native.browseWritten` (clearing `HOST_WRITERS` and emitting `IN_MODIFY` + `IN_CLOSE_WRITE`). If `wrap` throws `IOException`, the already-detached fd is re-adopted by number without close events.
- Mutations and search:
  - `createDocument`: allowed under `home` (`top = true`); `fileName` maps `/` and NUL to `_`, empty/`.``/..` to `_`, and appends a `MimeTypeMap` extension for non-octet-stream files when the name's MIME differs; native `browse::create` sets `0644`/`0755` owned by `(uid, gid)` with collision numbering up to 100.
  - `deleteDocument`: strict child of `home`; native `browse::remove` confines parent by real path, does not follow a final symlink, and removes trees recursively.
  - `renameDocument`: strict child of `home`; `fileName(displayName, "", true)` adds no extension; native `browse::rename` never overwrites.
  - `moveDocument`: strict child of `home` into `home` (`top = true`), also validating `sourceParentDocumentId`; native `browse::move_to` refuses overwrites and moving a directory into itself.
  - `querySearchDocuments`: breadth-first case-insensitive substring search under `home` or `system` (`SEARCH_LIMIT = 200`, native budget 50,000 entries, skips symlinked dirs, batch-sniffs unknown extensions).
- Grant revocation:
  - `revokeAccess(context)` calls `revokeUriPermission` on `content://<authority>` for read and write (revoking persisted and transient grants provider-wide; invoked by `TerminalService.setFileAccess(false)`, `TerminalService.replace`, `TerminalService.startBackup`/`runBackup`, and `Privacy.changeMode(true)`).
  - `deleteDocument`, `renameDocument` (when path changed), and `moveDocument` call `revokeTree`, revoking the source ID directly and enumerating `outgoingPersistedUriPermissions` through `grantedUnder` to revoke persisted grants on descendants (document and tree URIs). Retiring the source entry's generation in the same SQLite transaction invalidates stale IDs across recreated paths, aliases, and unenumerable transient grants.

### Live `/sdcard` (shared storage)

- **Shape**: no sync and no copies — the guest FUSE daemon (`appine-sdcardd daemon`,
  supervised by android/service) mounts `/sdcard` and forwards each filesystem operation
  over one long-lived authenticated loopback TCP connection to `StorageBridge`, which
  performs it directly on Android shared storage (`Environment.getExternalStorageDirectory()`,
  `/storage/emulated/0`) through `StorageFiles`. Setup commands use short connections to
  the same endpoint. Like the browser endpoint, the port and a random UUID token are
  written per kernel start to `/etc/appine/storage` in the guest, so any guest program can
  read the token; the guest is the user's own system, and that exposure is accepted.
- **Wire protocol** (fixed, shared with the daemon): frames are a big-endian u32 payload
  length plus payload, at most 1 MiB (larger closes the connection). A request is a u8 op
  plus fields; a response is a big-endian i32 Linux errno plus fields present only on
  success. Strings are u16 length plus UTF-8; paths are relative to the storage root,
  `/`-joined, `""` for the root. The first frame must authenticate with the token or the
  connection closes after `EACCES`. Ops cover stat, list, open/read/write/release/flush,
  unlink, mkdir, rmdir, rename (NOREPLACE; EXCHANGE is `EINVAL`), truncate (by handle or
  path), utimens, fsync, statfs, access, chmod, readlink, symlink, setup/status, and diag
  (op 23: a plain-text report — grant, privacy, probe, root/canonical paths, and
  stat/list/access errno+source for the root and `Download`, plus the last refusal —
  which `appine-setup-storage` prints on failure and for `--diag`, so the exact refusal
  source is pasteable from the terminal without adb/logcat).
  Each connection is a thread with its own `StorageFiles`, so open handles are
  connection-local and close when it disconnects. A listing too large for one frame is
  truncated to the entries that fit; reads are capped to fit a frame (a short read).
- **Permission and privacy gate**: file operations need all-files access
  (`Environment.isExternalStorageManager()`, `MANAGE_EXTERNAL_STORAGE` in the manifest);
  while it is missing or privacy mode locks the app, operations fail with `EACCES` (the
  grant is checked per operation, never cached: a cached pre-grant false would refuse
  every operation on a mount started because the grant had just turned true). Setup/status are
  not gated: they answer granted / permission-missing / privacy-locked /
  restart-required, and setup can ask the service to open the system
  all-files-access screen. A grant given while the app process was already
  running does not take effect for direct file access until the process
  restarts (the storage mount namespace is set up at process start), even
  though `isExternalStorageManager()` already reports true; the bridge
  therefore probes actual usability (create a temp directory and file at the
  root and see both through a root listing — creating an own file alone is
  not evidence, as scoped storage allows that while refusing listings;
  cached once true) and reports restart-required — and the supervisor does
  not mount — until the probe passes, instead of mounting a filesystem whose
  every operation fails with `EACCES`. Refused operations are logged to
  logcat (`AppineStorage`: op, path, errno, source — gate, containment with
  canonical paths, or the Android operation itself; never contents), sampled
  after the first fifty. When setup finds the mount present but unusable it
  kills the daemon once so the supervisor remounts a fresh generation and
  re-verifies, instead of only telling the user to reopen the app. Play does not approve this
  permission for terminal apps (docs/design/15-rejected.md), so builds carrying it are for
  sideloading — a deliberate divergence at the user's request, recorded here; the design
  doc is not edited.
- **Setup command and symlinks**: `appine-setup-storage` in the guest asks the bridge for
  setup (opening the permission screen when missing), and once granted creates the
  Termux-style `~/storage` symlinks (`shared`, `downloads`, `dcim`, `pictures`, `music`,
  `movies`, `documents`, `external-1` where applicable) pointing into `/sdcard`. The
  symlink creation is the guest daemon binary's own mode, not host code. The service
  supervisor starts the daemon whenever the grant is present and privacy is unlocked, so
  `/sdcard` appears without running the command; the command is for the grant flow and
  the symlinks.
- **Confinement**: wire paths must be relative with no empty, `.` or `..` segments and no
  NUL. Containment then refuses (`EACCES`) any operation that would follow
  a symlink — final or intermediate — out of the storage root. The check walks the
  lexical components under the root and resolves only symlink components (accepted
  when the target lands back inside by lexical/canonical prefix or ancestor identity):
  Android canonical paths for the root and a child are not always prefix-consistent
  (bind mounts, emulated-storage aliases) and `Files.isSameFile` on those ancestors
  can throw `AccessDeniedException` even with all-files access, so canonical-prefix
  containment refused every child on such devices while the root listed fine.
  Operations on such a link
  itself (unlink, rename, readlink, listing it) stay allowed, and creating an outward
  symlink is allowed but following it is not. The check and the operation are not atomic
  against a hostile local app swapping components; shared storage is world-writable by
  design. Parts of the tree (notably other apps' `Android/data` and `Android/obb`) stay
  restricted by Android even with all-files access; those refusals surface as errno.
- **Semantics and limits**: modes are synthetic (directories `040777`, files `0100666`
  plus `0111` when executable, symlinks `0120777`) because emulated storage keeps no Unix
  permissions; `chmod` is best-effort and always succeeds, `access` is existence plus
  containment only (the mount deliberately omits `default_permissions`: synthetic
  777 modes make kernel cached-attr checks pure `EACCES` risk, and the daemon's
  `FUSE_ACCESS` answer is the bridge check;
  host `canRead/canWrite/canExecute` on emulated storage manufacture false `EACCES`),
  ownership is not reported, and
  there are no hard links. Inode numbers are a stable FNV-1a hash of the absolute path
  (root is 1). Atime/ctime come from `BasicFileAttributes` when available, else mtime;
  utimens sets mtime only. Opening a directory is `EISDIR` (the daemon lists instead);
  rename replaces files and empty directories POSIX-style, with a copy-and-delete
  fallback when `renameTo` refuses, so a replaced target can be briefly absent. Statfs
  reports block counts from `StatFs` and zero inode counts. Executing a program from
  `/sdcard` goes through the FUSE mount like any read; the kernel may snapshot it as it
  does other files. `StorageFiles` has no Android APIs and is JVM-unit-tested
  (`StorageFilesTest`) against a temporary directory, including path-escape rejection.

### Terminal `file:` links and bidirectional notifications

- `Documents.fileLink(context, link)` (invoked off the main thread by `TerminalLinks`):
  - Checks `link.host`: empty, `"localhost"` (case-insensitive), or `/etc/hostname` (read via `Native.readFile` under `Rootfs.access.read`) passes; otherwise returns `FileLink.Remote(host)` before checking `fileAccess`.
  - Normalizes `link.encodedPath` (requiring leading `/`, dropping empty and `.` segments, rejecting `..` as `Missing`, validating via `canonical`), fetches its current generation ID (`currentId`), and queries `contentResolver.getType(uri)`. Non-null returns `FileLink.Found(uri, mime)`; null falls back to `Native.browseStat` under `Rootfs.access.read`, returning `FileLink.Hidden` if it exists or `FileLink.Missing` otherwise.
- Provider -> kernel: mutating `Native.browse*` calls run inside `appine_kernel::browse_changing`, replaying `Change` records into live kernels sharing that store path under their BKL (`machine::store_changed` -> `inotify::host_change`).
- Provider -> Files app: `createDocument`, `deleteDocument`, `renameDocument`, and `moveDocument` notify affected parent `buildChildDocumentsUri`s (`childrenChanged`).
- Kernel/lifecycle -> Files app: `TerminalService`'s 2 s `Native.poll` enables changed-dir tracking only while `Settings.fileAccess` is true and batches drained directory IDs through `Documents.dirsChanged` (`contentResolver.notifyChange(uris, null, 0)`). The same tick polls `Documents.AutoRootsWatcher` (reusing `batch.loginRuleInputs` and `batch.changedDirs`) to invoke `rootsChanged` when `login` is `"auto"`, `fileAccess` is on, and resolved `Home` changes. `rootsChanged` also fires on kernel start, login change, backup/replace, file-access toggle, and privacy-mode toggle.

## Dependencies (inbound / outbound)

### Inbound

- Android SAF / Files app (manifest `<provider>`, `MANAGE_DOCUMENTS`, `DOCUMENTS_PROVIDER`).
- `android/service` (`TerminalService`: `dirsChanged`, `rootsChanged`, `revokeAccess`, `AutoRootsWatcher`).
- `android/privacy` (`Privacy.changeMode`: `revokeAccess`, `rootsChanged`).
- `android/terminal` (`TerminalLinks`: `fileLink`, `FileLink`, read-only `ACTION_VIEW` grant).
- `android/file-import` (`TerminalFiles`: `documentId`, `fileName`, `child`, `displayName`, `dirsChanged`).
- `android/settings` (storage-access row and permission intent).
- `android/tests` (`MachineTest`, `BackupTest`, `TerminalFilesTest`, `StorageFilesTest`).

### Outbound

- `android/native` -> `kernel/store-host` (`Native.browse*`, `Native.readFile`, `Native.loginRuleInputs`).
- `android/setup` (`Rootfs.isReady`, `Rootfs.installed`, `Rootfs.store`, `Rootfs.access`, `Rootfs.loginAccount`).
- `android/service` (`Settings.fileAccess`, `Settings.login`).
- `android/vt` (`ConsolePty.LOGIN_AUTO`).
- `android/terminal` (`R.string.app_name`, `R.string.documents_home`, `R.string.documents_system`, `R.mipmap.ic_launcher`).

## Invariants and gotchas

- Read-only `openDocument` follows symlinks without home confinement (no guest permission checks apply), whereas all writes and namespace mutations enforce real-path home confinement in native `browse.rs` (Kotlin `flags` and `writable` check literal paths only).
- `Documents.documentId` + `utf8Length` must match native `browse::encode_path`; both Kotlin `percentDecode` and native `decode_path` require two ASCII hex digits after `%`, and `canonical` enforces `documentId(percentDecode(path)) == path` with no NUL bytes so `%2F`, `%2E`, and non-canonical escapes are rejected everywhere.
- `fileLink` matches `link.host` against `/etc/hostname` in the store (not the running UTS hostname) before checking `fileAccess`, and returns `Hidden` whenever `getType` returns null while direct `browseStat` succeeds (including when privacy mode disables `fileAccess`).
- `ParcelFileDescriptor.wrap` detaches `fd` before creating its socket pair; on `IOException`, re-adopting `fd` keeps the write usable but skips `browseWritten` (no `IN_MODIFY`/`IN_CLOSE_WRITE` and `HOST_WRITERS` stays marked until exit).
- `queryRoots` returns early before `setNotificationUri` when `fileAccess` is off or the rootfs store is not ready.

## Open questions

None.

## To verify

- Live `/sdcard` on a real device: `appine-setup-storage` grant flow and `~/storage` symlinks, daemon mount and respawn, Arabic names, large files, permission revoked while mounted, privacy lock gating, `Android/` subtree restrictions, symlinks pointing out of shared storage, and executing a program from `/sdcard`.
- Persisted and picker-issued grant revocation, `fileLink`, `findDocumentPath`, and empty `queryRoots` behavior across real physical devices, OEM file managers, and Android versions.
