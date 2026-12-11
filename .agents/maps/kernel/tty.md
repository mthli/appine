# kernel/tty Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/tty.md` for the paired decision history.
>
> Verified: 2026-12-12 (full refresh: direct source inspection of `tty.rs`, `syscall/tty.rs`, `terminal.rs`, and `Fast`/`Machine` call sites; 14 adversarial claims independently verified — 12 confirmed and 2 partial, corrected below; 1 new source bug confirmed in `Tty::start_output`)

## Responsibilities

`kernel/tty` implements pseudo-terminals entirely inside the kernel layer:

- PTY pairs and devpts mount options (`PtsOptions`): allocation via `/dev/ptmx`, opening slaves,
  `/dev/tty` (5:0) and `/dev/console` (5:1), `TIOCGPTPEER`, closing, hangup, and `vhangup`;
- the line discipline, a port of Linux's `n_tty` (flip-buffer input, `IXON` lookahead, canonical
  editing, echo queue, flow control, signal characters, output processing, `VMIN`/`VTIME`) and
  `termios`/`termios2`;
- packet mode (`TIOCPKT`);
- job control: controlling terminals, sessions, foreground groups, background-access checks, and
  terminal-generated signals;
- the host console: kernel-held masters, lock-free `TtyOutput` streaming for Android tabs,
  foreground-process/password-input inspection, and the `appine-run` bridge.

Root: `core/kernel/src/tty.rs`, `core/kernel/src/syscall/tty.rs`, `core/kernel/src/terminal.rs`.

Outside the module: devpts filesystem nodes/stat (`kernel/procfs`), mount plumbing (`kernel/mount`),
device-number dispatch on open (`kernel/files`), read/write dispatch (`kernel/fileio`), BKL-free
syscall fast-path dispatch (`kernel/process`, `syscall/fast.rs` + `FastTtyFd` in `fd.rs`), signal
delivery and orphaned-group rules (`kernel/signal`), `setsid`/`setpgid` and exit-time `release_ctty`
(`kernel/process`), `Machine::*console*` wrappers (`kernel/process`), host terminal raw mode and
resize pipes (`harness/cli`, `hal`), and the Android terminal stack (`android/vt`, `android/vtcore`).

## Key types

- `PtsOptions` — devpts mount options (`uid`, `gid`, `mode`, `ptmxmode`, `max`); `PtsOptions::BOOT`
  is `gid=5, mode=0620, ptmxmode=0666, max=1<<20` (`PTY_MAX`); `parse` defaults to
  `mode=0600, ptmxmode=000`.
- `Tty` — shared state of one PTY pair: `fs` (devpts device id) and `index`; `masters`/`slaves`
  counts, `slave_closed`, `locked`, `hung_up`, per-side `exclusive: [bool; 2]`, `vhangups: [u32; 2]`
  generations, `hupped: [bool; 2]`; `termios` (the slave's, the only one) and `winsize`; buffers
  `unprocessed: VecDeque<InputByte>` (64 KiB flip buffer, each byte carrying `flow_handled`),
  `lookahead` prefix scanned for `IXON`, `editing` (canonical line), `lines` (completed `Line`s with
  `eof` and `injected` flags), `raw` (non-canonical / `EXTPROC` queue), `echoes` (up to 4096 pending
  `Echo` ops), and `output: Arc<TtyOutput>`; `lnext`, `erasing` (open `ECHOPRT` erase), `signals`;
  flow flags (`stopped`, `tco_stopped`, `master_stopped`); `packet` and `pktstatus`; `session` and
  `fg`; `owner`, `mode`, `atime_ns`/`mtime_ns`/`ctime_ns` (`mtime_ns()` folds coalesced 8-second
  `fast_mtime_sec`); `arrivals: [u64; 2]` (slave input and packet status; `arrivals_of(true)` adds
  `TtyOutput::arrivals` for master `EPOLLET`). Pure line-discipline logic lives here; blocking,
  `VMIN`/`VTIME` timing, signals, and job control live in `syscall/tty.rs`.
- `TtyOutput` / `TtyOutputState` — `Arc`-shared `Mutex<TtyOutputState>` plus `kernel_id` and
  optional per-console `host_wake: Arc<Event>` (allocated only for consoles via `Tty::new_console`).
  Holds the 64 KiB output ring (`buf`, cumulative `taken`, non-foreground `background` ranges,
  `column`, `canon_column`, output `arrivals`), mirrored BKL-owned flags (`oflag`, `iflag`,
  `stopped`, `echoes_pending`, `fg`, `masters`, `slaves`, `hung_up`, `slave_vhangup`), console
  lifecycle/wake flags (`console_attached`, `console_ended`, `console_closed`, `host_waiters`,
  `host_signaled`, `guest_waiting`), epoch-stamped `CachedConsoleMeta`, and `fast_mtime_sec`.
  Implements lock-free `read_blocking` (returning `ConsoleDrain`) and BKL-free `try_fast_write`.
- `Echo` — echo buffer operations: `Char(u8)` (through output processing except `0xff`), `Ctrl(u8)`
  (`^X`, 2 cols, bypasses `OPOST`), `EraseTab { columns, after_tab }`, `SetCanonColumn`,
  `MoveBackColumn`.
- `PtyEnd` — one open file end: `tty`, `master`, `mnt`, `pin` (keeps devpts mount busy), optional
  `dev_ino` (set for `/dev/tty` 5:0 and `/dev/console` 5:1 so stat/fstatfs/fd links report the
  opened device node instead of `/dev/pts/N`), optional `lock_ino`, and `born` (vhangup generation
  at open). `new` and `Drop` maintain `masters`/`slaves` (mirrored to `TtyOutput`), slave reopen
  clears `slave_closed`/`hupped[0]`/`console_ended`, last-slave close marks `console_ended` and
  wakes `host_wake`, last-master close pushes onto thread-local `CLOSED`, and every drop wakes
  `wake::of(&self.tty)`.
- `Termios` (`ktermios` / 44-byte `struct termios2`: four flag words, `line`, 19 `cc`, `ispeed`,
  `ospeed`), `flags`/`cc`/`pkt` constants, and `Winsize` (`Default` is 24×80 for consoles; new PTYs
  start 0×0).
- `terminal::Console` (`master: PtyEnd`, `attached: bool`) in `Kernel::consoles`;
  `terminal::Terminal` (host fds `input`, `output`, `size`, `resize`); `ConsoleRead`,
  `ConsoleForeground`, `ConsoleForegroundKey`.
- `Kernel::ptys` (`(fs, index) -> Weak<Tty>`), `ThreadGroup.ctty` (strong `Rc`), and session leader
  `tty_old_pgrp` (in `kernel/process`).

## Public entry points

- **Devpts & helpers**: `PtsOptions::{BOOT, parse, show}`, `tty::{has_closed, take_closed, wall_ns}`,
  `TtyOutput::{read_blocking, try_fast_write, mark_console_closed, update_cached_meta, wake_host}`
  (`wake_host` cfg-gated to debug/`test-hooks`).
- **Opening** (from `kernel/files`): `open_ptmx` (via `new_pty`), `open_slave`, `open_peer`
  (`TIOCGPTPEER`), `open_ctty` (5:0 and 5:1).
- **I/O and control**: `syscall::tty::{read, write, readiness, ioctl, signal_fg}`, `hang_up`,
  `vhangup`, `vhangup_ctty` (`vhangup(2)`), `hang_up_closed` (run on `Bkl::drop`).
- **Host console**: `terminal::{open, attach, detach, wake_object, take_output, ended,
  refresh_console_meta, wake_guest_writer, input_room, feed, fg_pgrp, fg_process, fg_cwd,
  password_input, resize, close, initial_size, bridge}` (plus `#[cfg(test)] take_output_run_state`),
  wrapped by `Machine::{open_console, read_console, read_console_run, read_console_run_timeout,
  read_console_run_state, write_console, resize_console, close_console, console_foreground,
  console_foreground_process, console_cwd, console_password_input}`, `Stdio::Console`, and
  `Machine::run`.

## Data flow / lifecycle

### Allocation and opening

- `/dev/ptmx` -> `open_ptmx` -> `new_pty`: prunes dead `Kernel::ptys` entries, reads the devpts
  instance's `PtsOptions`, returns `ENOSPC` at `opts.max`, picks the lowest free index, sets owner
  from `opts.uid`/`opts.gid` or caller `fsuid`/`fsgid` and `mode = opts.mode`. A new PTY starts
  locked with `winsize` 0×0 and `masters = 1`.
- Master-only ioctls: `TIOCSPTLCK`/`TIOCGPTLCK`, `TIOCGPTN`, `TIOCPKT`/`TIOCGPKT`, `TIOCSIG`
  (`SIGINT`/`SIGQUIT`/`SIGTSTP`; others `EINVAL`), and `TIOCGPTPEER` (`open_peer`: returns `EIO` on
  a slave or hung master; with `O_PATH` returns a `FileKind::Path` descriptor keeping raw `flags`
  including `O_CLOEXEC`; otherwise calls `open_slave` through the master's mount — enforcing
  exclusivity, lock, master-open, and ctty-acquisition rules — keeping `O_ACCMODE | O_APPEND |
  O_NONBLOCK`, unconditionally setting `O_LARGEFILE`, and honouring `O_CLOEXEC` on install).
- `open_slave`: missing entry -> `ENOENT`; slave `exclusive[0]` without initial-namespace
  `CAP_SYS_ADMIN` -> `EBUSY`; `locked || masters == 0` -> `EIO`. Without `O_NOCTTY`, a readable
  open (`O_RDONLY` or `O_RDWR`) by a session leader with no `ctty` acquires an unowned terminal
  (`session = sid`, `fg = pgid`, `tty_old_pgrp = None`, bumps `console_meta_changed()`).
- `/dev/tty` (5:0) and `/dev/console` (5:1) both call `open_ctty`, opening the caller's controlling
  terminal as a slave end (`ENXIO` without one), checking `exclusive[0]`, and recording `dev_ino`
  so metadata, `fstatfs`, `/proc/<pid>/fd`, and `fdinfo` see the opened device node rather than
  `/dev/pts/N` (and pin its mount, not devpts). They skip lock and master checks and never acquire
  a ctty. Routing `/dev/console` to the controlling terminal is intentional in Appine's console-less
  design (boot/inittab logs go to `/var/log/boot.log` and each tab owns an independent PTY).

### Input (master writes, host console feed)

- Master writes and host `feed` enqueue into `unprocessed` up to `UNPROCESSED_MAX` (64 KiB;
  `input_room` is 0 while `master_stopped`), blocking or returning `EAGAIN`/short count when full.
  `process_input` drains `unprocessed` into the 4096-byte (`INPUT_MAX`) line discipline while
  `ldisc_room() > 0`. `ldisc_room` counts completed lines (including `eof` markers), `editing`, and
  `raw`, divides free space by 3 (ceil) under `PARMRK`, and reserves one slot; in canonical mode
  with no completed line it still grants 1 byte so erases, signals, and terminators work at
  capacity. Ordinary characters echo even on canonical overflow, while only the first 4095 data
  bytes are stored (which can split a doubled `0xff` under `PARMRK`). `IMAXBEL` has no effect.
- With `IXON`, `process_input` scans newly queued `unprocessed` bytes beyond `lookahead` and acts
  on raw `VSTART`/`VSTOP` immediately (recording `flow_handled = true` and emitting packet status)
  while leaving the bytes queued so quoting (`VLNEXT`), mapping, and termios changes still apply
  when room opens; recognized flow characters are then consumed without repeating their action.
  `IXANY` restarts output only when a non-flow, non-signal byte (ordinary or special) is actually
  processed by the line discipline (never during lookahead or under `EXTPROC`).
- Per-byte processing (`input_char`, Linux `n_tty_receive_buf_standard`): `ISTRIP`, then
  `IUCLC && IEXTEN` (Latin-1 `to_lower`); after `VLNEXT` the byte is ordinary; with `EXTPROC` it
  goes straight to `raw` with no editing or echo; bytes in `special()` (non-NUL CR/NL when
  translated, canonical editing/line-end chars — `VWERASE`/`VLNEXT`/`VEOL2` gated by `IEXTEN`,
  `VREPRINT` also by `ECHO` — flow chars under `IXON`, signal chars under `ISIG`) go to
  `receive_special`, others to `receive`.
- `receive_special` order: `IXON` (`VSTART`/`VSTOP`) -> `ISIG` (`VINTR`/`VQUIT`/`VSUSP`) -> `IXANY`
  -> `IGNCR`/`ICRNL`/`INLCR` -> canonical `VERASE`/`VKILL`/`VWERASE` (`erase`), `VLNEXT` (echoes
  `^\b` with `ECHO && ECHOCTL`), `VREPRINT` (echoes char, `\n`, and `editing`), `\n` (echoes with
  `ECHO || ECHONL`), `VEOF` (completes line with `eof = true`), `VEOL`/`VEOL2` (echoes like
  ordinary without closing an `ECHOPRT` erase; doubles `0xff` under `PARMRK`). Anything else echoes
  (with `\n` as `\n`, others via `echo_char`) and calls `put`.
- `receive` (ordinary char): `IXANY`, closes `ECHOPRT` with `/`, marks canonical line start, echoes
  (`^X` for C0/DEL except tab under `ECHOCTL`), and queues (doubling `0xff` under `PARMRK`).
- `signal_char`: appends signal; unless `NOFLSH`, clears waiting `echoes` (updating
  `echoes_pending`), clears all unread output, flushes line-discipline input (leaving `unprocessed`
  intact for later processing), and reports `FLUSHREAD|FLUSHWRITE` in packet mode; then `IXON`
  restarts output and `ECHO` echoes the character.
- `erase`: no-op on empty `editing`; `VKILL` without `ECHO` clears silently, and without all of
  `ECHOK && ECHOKE && ECHOE` clears, closes `ECHOPRT`, echoes `VKILL` (plus `\n` if `ECHOK`);
  otherwise erases char-by-char (whole UTF-8 chars under `IUTF8`, stopping at a stray leading
  continuation byte), `VWERASE` over one run of Latin-1 alnum/`_` after non-word chars. Echo per
  erased char: `ECHOPRT` opens `\` then char (+ `MoveBackColumn` for extra UTF-8 bytes); single
  `VERASE` without `ECHOE` echoes `VERASE`; tab emits `EraseTab`; otherwise `\b \b` per column (2
  for `^X`, 0 for control chars without `ECHOCTL`).
- `commit_echoes` trims `echoes` to `ECHO_MAX` (4096, dropping oldest), writes whole echoes while
  output is not stopped and `OUTPUT_MAX` has room (mirroring `echoes_pending` into `TtyOutput`,
  bumping `TtyOutput::arrivals`, and signaling `host_wake` outside the lock), and runs at the end
  of every input batch (master write, slave read, `set_termios`), on slave `TIOCSTI` with room, on
  `start()`, and ahead of slave writes (`echoes_before_write`).
- Each batch taking >= 1 byte (or slave `TIOCSTI` with room, or `inject_eof`) increments slave
  `arrivals[0]` once for `EPOLLET`.
- `TIOCSTI` checks `dev.tty.legacy_tiocsti` (default 0 -> `EIO` without `CAP_SYS_ADMIN`) before
  checking master/non-ctty (`EPERM` without `CAP_SYS_ADMIN`) and before reading the user byte
  (`EFAULT`). Slave injection goes straight into `input_char` ahead of `unprocessed` (dropped if
  full); privileged master injection appends to output ignoring `OUTPUT_MAX`.
- `VDISCARD` is ordinary input (never toggles `FLUSHO`), and explicit `FLUSHO` does not suppress
  PTY output.

### Reading on the slave

- `slave_read` checks `hung(false, born)` (returns 0), then runs `check_background(TTIN)` before
  inspecting queues.
- Canonical (`ICANON && !EXTPROC`): at most one line per read. A `VEOF`-terminated line discards
  its marker when the buffer has room beyond the data; filling the buffer exactly leaves the marker
  so the next read returns 0 (EOF).
- Non-canonical (or `ICANON && EXTPROC`, which behaves as `VMIN=1, VTIME=0`): `VMIN=0, VTIME=0`
  returns 0 immediately when empty; `VMIN=0, VTIME>0` times from read start; `VMIN>0, VTIME=0`
  waits for `min(VMIN, buf.len()).max(1)` bytes; `VMIN>0, VTIME>0` starts/restarts an inter-byte
  `VTIME` deadline whenever `raw_len()` changes and clears it if emptied. Nonblocking reads return
  any available bytes even below `VMIN`. `poll_readable` requires `VMIN` bytes when non-canonical
  with `VTIME == 0 && VMIN > 0`, else any readable data.
- Each read drains `unprocessed` via `process_input` and delivers any resulting signals to `fg`.
  When no data can be returned: `masters == 0` -> `EIO`, `nonblock` -> `EAGAIN`, `interrupted` ->
  `ERESTARTSYS`, else waits on `wake::of(tty)`. Non-zero reads call `touch(false)` (atime updated
  on 8-second boundaries, seconds only). Slave `FIONREAD` counts completed line bytes (excluding
  `VEOF`) or `raw.len()`.

### Output (slave writes, master reads)

- **BKL slave write (`slave_write`)**: checks `hung` (`EIO`) and `TOSTOP` (`check_background(TTOU)`),
  commits held echoes (`echoes_before_write`), then calls `write_background` when
  `t.fg.is_some_and(|fg| fg != pgid)` (recording merged `[from..to)` byte ranges in
  `TtyOutputState::background`; echoes are never marked) else `write_output`. Output processing
  clamps per character against `OUTPUT_MAX` (64 KiB; 0 while `stopped`) after `ONLCR`/`XTABS`
  expansion: `!OPOST` bulk-extends without tracking columns; `OPOST && !OLCUC` bulk-extends
  printable ASCII (`0x20..=0x7e`) with inline `ONLCR` handling and delegates remaining bytes to
  `processed_len` + `output_char` (`OCRNL`, `ONOCR`, `ONLRET`, `XTABS`, `\b`, control chars,
  `IUTF8` continuations); `OPOST && OLCUC` runs bytewise. Sets `guest_waiting = true` if any input
  bytes could not fit, signals `host_wake` outside `TtyOutput::state`, wakes `wake::of(tty)` only
  for non-consoles or when `has_object_watchers` is true, and updates `mtime` (8-second buckets) on
  non-zero writes.
- **BKL-free foreground slave write (`Fast::tty_write` / `tty_writev` -> `TtyOutput::try_fast_write`)**:
  for writable slave PTY fds `< FAST_PIPE_MAX_FD` up to 4096 bytes (`FAST_TTY_MAX`) and 8 iovecs
  (`FAST_TTY_IOV_MAX`), when `fast_epoch` and `fd_epoch` match, `FastPipeGate` is acquired without
  BKL contention, no watcher bit is set on the TTY's wake object, and `TtyOutput::try_fast_write`
  verifies `kernel_id`, `try_lock()`, `masters > 0`, `!hung_up`, `slave_vhangup == born`,
  `!stopped`, `!echoes_pending`, foreground (`fg.is_none_or(|fg| fg == pgid)`), `!OLCUC`, and
  `can_fit_all(data)`. Stamps coalesced 8-second `fast_mtime_sec` and returns `host_wake` to be
  signaled after dropping `FastPipeGate`; any failed check falls back cleanly to BKL `slave_write`.
- Echoes wait while stopped or while `OUTPUT_MAX` lacks room for the whole echo; `TCIOFF`/`TCION`
  (`send_xchar`) bypasses `^S` stop (re-reporting `pkt::STOP` if stopped) but drops under `TCOOFF`
  or a full output queue. Master reads never commit held echoes.
- **Master reads**: `hung(true, born)` or empty buffer -> 0; pending `pktstatus` returns 1 status
  byte alone; otherwise `TIOCPKT_DATA` (if `packet`) plus output (waking `wake::of(tty)`). Once a
  slave has been opened and all slaves closed (`slave_closed`), master reads return `EIO` after
  draining and poll reports `POLLHUP`; a never-opened slave blocks normally. Master `FIONREAD` caps
  at `PASSED_ON` (4095) data bytes (excluding packet headers/status); `TIOCOUTQ` is always 0.
- **Packet status**: `FLUSHREAD`/`FLUSHWRITE` (signal chars, slave `TCFLSH`, `TCSETS*F`),
  `STOP`/`START` (mutually clearing; `^S`/`^Q`, `TCOOFF`/`TCOON`, `IXANY`, signal char, clearing
  `IXON`), `DOSTOP`/`NOSTOP` (default `^S`/`^Q` under `IXON` changing), `IOCTL` (old or new termios
  has `EXTPROC`). Enabling `TIOCPKT` clears stale `pktstatus`; pending status adds
  `POLLPRI | POLLIN | POLLRDNORM`.

### Job control

- **Acquire**: `terminal::attach` assigns the console to its spawned session leader; `open_slave`
  without `O_NOCTTY` with read access assigns an unowned PTY to a session leader without a ctty;
  `TIOCSCTTY` returns `EPERM` for non-leaders, 0 if already caller's ctty, `EPERM` if leader has
  another ctty, steals another session's terminal only with `arg == 1` and initial-namespace
  `CAP_SYS_ADMIN` (clearing that session's `ctty`), and requires `readable` or `CAP_SYS_ADMIN`
  (`EPERM`).
- **Foreground**: `TIOCSPGRP` runs `check_background(TTOU)` (turning `EIO` into `ENOTTY`), reads
  the `i32` (`EFAULT`) and rejects `< 0` (`EINVAL`) before checking ctty + matching `session`
  (`ENOTTY`), rejects 0 (`ESRCH`), translates via `pid_in`, returns `ESRCH` if unknown or `EPERM` if
  no group with that `pgid` is in the caller's session, then calls `set_fg` and
  `console_meta_changed()`. `TIOCGPGRP`/`TIOCGSID` require ctty on slaves but answer any master
  holder (`TIOCGSID` without a session is `ENOTTY`), translating out via `pid_out` (0 when
  invisible). `TIOCNOTTY` on a master is `ENOTTY`.
- **Background check (`check_background`)**: runs when the terminal is caller's ctty and
  `fg.is_some_and(|fg| fg != pgid)`. Ignored or blocked signal -> `EIO` for `SIGTTIN`, `Ok(())` for
  `SIGTTOU`; orphaned group -> `EIO`; otherwise signals caller's `pgid` and returns `ERESTARTSYS`.
  Callers: `slave_read`, `slave_write` (with `TOSTOP`), slave `TCSETS*`/`TCSETA*`/`TCSETS2*`,
  `TCFLSH`, `TCXONC`, `TCSBRK`/`TCSBRKP`/`TIOCSBRK`/`TIOCCBRK`, `TIOCSETD`, and `TIOCSPGRP`.
- **Signals**: line-discipline signals, `TIOCSTI`, master `TCXONC`, host `feed`, and `TIOCSIG`
  target `fg`; `TIOCSWINSZ` and host `resize` send `SIGWINCH` to `fg` only when `winsize` changes.
- **Give up**: `setsid` clears only the caller's `ctty`; `TIOCNOTTY` by a non-leader clears its own
  `ctty`, by the leader clears the whole session's `ctty` and `session`/`fg` and sends `SIGHUP`
  then `SIGCONT` to `fg`; session-leader exit (`release_ctty` in `kernel/process`) with a live ctty
  clears the session and sends only `SIGHUP` to `fg`, or if already hung up sends `SIGHUP` then
  `SIGCONT` to `tty_old_pgrp`.

### Hangup

- **Last master close**: `PtyEnd::drop` queues `Weak<RefCell<Tty>>` on thread-local `CLOSED`;
  `Bkl::drop` runs `hang_up_closed` (panic-contained), calling `hang_up`, which calls
  `mark_hung_up()` (setting `hung_up`, clearing `session`/`fg`, mirroring to `TtyOutput`), bumps
  `console_meta_changed()`, removes `(fs, index)` from `Kernel::ptys` (freeing the index and
  removing `/dev/pts/N`), clears all matching `ThreadGroup.ctty`, saves `fg` in the leader's
  `tty_old_pgrp`, sends `SIGHUP` then `SIGCONT` to the session leader only, and wakes
  `wake::of(tty)`.
- **Hung ends**: reads return 0, writes and ioctls return `EIO` (`TIOCSPGRP` returns `ENOTTY`), and
  poll reports `POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDNORM | POLLWRNORM`. In the brief
  window between last-master close and deferred `hang_up_closed`, slave reads still return ready
  data and otherwise `EIO`, writes return `EIO`, and poll reports `POLLHUP | POLLIN`.
- **`vhangup(2)` / `TIOCVHANGUP`**: require initial-namespace `CAP_SYS_TTY_CONFIG` (`vhangup(2)`,
  no-op without ctty) and `CAP_SYS_ADMIN` (`TIOCVHANGUP`). `vhangup(k, tty, master)` bumps
  `vhangups[side]` (mirrored to `TtyOutput::slave_vhangup` for slaves) and sets `hupped[side]`;
  earlier ends become hung while `/dev/pts/N` remains reopenable. Master vhangup clears output;
  slave vhangup flushes `unprocessed` + line-discipline input, clears `pktstatus`, detaches the
  session, and bumps `console_meta_changed()`. A side can be vhung again only after a slave reopen
  clears `hupped[0]` (master `hupped[1]` is never cleared).

### termios and control ioctls

- Supported on either side: `TCGETS`/`TCGETS2`/`TCGETA`, `TCSETS*`/`TCSETA*`/`TCSETS2*` (forces
  `CS8 | CREAD`, clears `PARENB`, preserves `ADDRB`; recomputes `ispeed`/`ospeed` from `CBAUD`/
  `CIBAUD` or keeps `BOTHER` values; `W` variants do not drain; `F` variants flush slave input and
  report `FLUSHREAD`; delivers any signals from newly drained `unprocessed` input; bumps
  `console_meta_changed()`), `TIOCGWINSZ`/`TIOCSWINSZ`, `TCFLSH`, `TCXONC` (slave: `TCOOFF`/
  `TCOON`, `TCIOFF`/`TCION` via `send_xchar`; master: toggles `master_stopped`, `TCIOFF`/`TCION`
  feeds slave's `VSTOP`/`VSTART` via `write_input` bypassing `input_room`),
  `TCSBRK`/`TCSBRKP`/`TIOCSBRK`/`TIOCCBRK` (no-ops after slave background check; no break event for
  `BRKINT`/`IGNBRK`), `TIOCEXCL`/`TIOCNXCL`/`TIOCGEXCL`, `TIOCGETD` (0 = `N_TTY`), `TIOCSETD`
  (slave background check first, then reads `i32`, accepts 0, else `EINVAL`), `FIONREAD`,
  `TIOCOUTQ` (0), `TIOCSTI`, and `TIOCGDEV` (encodes `136:index`, even on master or `/dev/tty`).
  Unknown requests record an unimplemented terminal ioctl (`kernel/signal`) and return `ENOTTY`.
- `TCFLSH` follows `pty_flush_buffer`: slave `TCIFLUSH` discards `unprocessed` + line-discipline
  input, `TCOFLUSH` truncates output to `PASSED_ON` (4095), both reported in packet mode; master
  `TCIFLUSH` clears all output, `TCOFLUSH` discards `unprocessed`, neither reported.
- Mode switches (`ICANON` without `EXTPROC`) clear `lnext`/`erasing` and convert queued input:
  canonical -> non-canonical appends lines into `raw` (`eof` becomes NUL, or old `VEOF` if
  `injected`), then `editing`; non-canonical -> canonical packs all `raw` into one completed line
  (trailing NUL becomes `eof = true`). Clearing `IXON` restarts `^S`-stopped output. Defaults match
  Linux `tty_std_termios`; `HUPCL` starts clear and round-trips with no hangup difference; `cc == 0`
  is disabled.

### Host console

- `terminal::open` creates a console PTY on `BOOT_PTS` (lowest free index without pruning dead
  `Kernel::ptys` entries or checking `opts.max`, unlocked, caller `winsize`, default `root:tty`
  `0620`), registers `TtyOutput` in `Kernel::consoles_out`, inserts `Console` into
  `Kernel::consoles`, and bumps `console_meta_changed()`.
- `terminal::attach` (from `Machine::spawn`) rejects unknown id (`ENOENT`) or live `session`
  (`EBUSY`), assigns `session = fg = leader`, marks `attached = true` and `console_attached = true`,
  and returns one slave `OpenFile` (`/dev/pts/<id>`) installed on fds 0–2 and as `ctty`. On spawn
  failure, `terminal::detach` clears `session`/`fg` if still `leader` and restores prior `attached`
  state.
- Lock-free host reads (`Machine::read_console*`): look up `Arc<TtyOutput>` in
  `Shared::consoles_out` and call `TtyOutput::read_blocking` without taking the BKL, copying
  directly into the caller's buffer (in `run_mode`, stopping at foreground/background boundaries)
  and parking on `host_wake` (with RAII `HostWaitGuard`). Inside `read_blocking`,
  `bug::host_call_armed()` is checked under `TtyOutput::state` and the guard is dropped before
  calling `bug::trap(Trap::HostCall, HOST)`. `ConsoleRead` metadata (`password_input`, `fg_pgrp`,
  `ConsoleForegroundKey`) is cached in `TtyOutput` keyed by `Shared::console_meta_epoch` (bumped by
  `Kernel::console_meta_changed()` on termios/fg/session/pgid/exec/comm/group changes) and refreshed
  under BKL (`refresh_console_meta`) only on epoch mismatch. If draining clears `guest_waiting`
  (set by full slave writes or `output_room_watch`), the caller takes the BKL to call
  `wake_guest_writer`. Last-slave close sets `console_ended` and signals `host_wake` (producing
  `ConsoleDrain::Eof` once drained); `terminal::close` and `Kernel::close_all_consoles` set
  `console_closed` and wake all parked readers (`ENOENT`). Any panic in a console call (including
  lock-free reads via `on_console_unlocked`) closes the console and returns `EIO`.
- BKL console calls: `write_console`/`feed` (fail `EIO` once `terminal::ended`), `resize`,
  `fg_pgrp` (`ESRCH` if none), `fg_process` (resolves group leader or first live member, reads
  `comm` and up to 512 B of `mm.args`, classifies `interactive_shell` across 19 shells including
  `busybox <applet>`), `fg_cwd`, `password_input` (`ICANON && !ECHO`), and `close` (unregisters
  `TtyOutput`, marks `console_closed`, drops `Console`, calls `hang_up`, bumps
  `console_meta_changed()`, and calls `request_wake()`).
- `terminal::bridge` (`appine-run`): starts at host `TIOCGWINSZ` (else 24×80), loops under the BKL
  draining 64 KiB chunks via `take_output` (dropping on host write error) and multiplexing
  `term.input` (only when `input_room > 0` and before host EOF), `term.resize`, and
  `wake_object(id)` via `block_for`. On host EOF or read error, waits until `!input_pending()` then
  injects `VEOF` once (`Tty::inject_eof`; skipped if `VEOF == 0`; in canonical mode with empty
  `editing`/`unprocessed`, queues an `injected` empty `VEOF` line so switching to raw mode yields
  the `VEOF` byte rather than NUL). Stops when the console closes, the session ends, or the watched
  process exited and `k.tasks.is_empty()`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/files` (open by device/devpts, `TIOCGPTPEER`, ioctl dispatch), `kernel/fileio`
  (read/write dispatch), `kernel/process` (BKL-free `Fast::tty_write`/`tty_writev`, `fork` copying
  `ctty`, `setsid`, `release_ctty` on exit, `Machine::*console*` and `Stdio::Console`),
  `kernel/poll` (`readiness`, `arrivals_of`), `Bkl::drop` (`hang_up_closed`), `kernel/bug` (console
  of killed process, `Trap::HostCall` wakeup), `kernel/procfs` (`/dev/pts/N` stat, `tty_nr`/`tpgid`),
  `kernel/mount` (`PtsOptions::parse`/`show`), `harness/cli` (`bridge`), `android/vt` &
  `android/vtcore` (console API).
- `pty` differential group and 83 recorded `line-discipline` scenarios (`harness/diff`).

### Outbound

- `kernel/signal` (`send_to_pgrp`, `send_to_group`, `pgrp_orphaned`, `SigInfo`, unimplemented ioctl
  counter), `kernel/bug` (`host_call_armed`, `trap`), `kernel/process` (wake objects, `block_for`,
  `wait_objects`, `FastPipeGate`, `console_meta_changed`, `pid_in`/`pid_out`), `kernel/cred`
  (`capable`), `kernel/vfs` (`devpts_options`, `path_of`, fd installation), `appine_hal` (`Event`,
  host read/write/drain/ioctl, wall clock).

## Invariants and gotchas

- Strict lock order for `TtyOutput`: **BKL -> `TtyOutput::state`** always. Non-BKL callers
  (`read_blocking`, `try_fast_write`) must never take the BKL while holding `TtyOutput::state`,
  must drop `TtyOutput::state` before calling `bug::trap`, and must signal `host_wake` only after
  releasing `TtyOutput::state` and `FastPipeGate`.
- Every BKL-owned flag mirrored into `TtyOutputState` (`oflag`, `iflag`, `stopped`,
  `echoes_pending`, `fg`, `masters`, `slaves`, `hung_up`, `slave_vhangup`) must stay synchronized
  on every mutation or `try_fast_write` sees stale state.
- One `Tty` and one `Termios` serve both ends; the master has no line discipline of its own, and
  `is_ctty` holds for either end (`TIOCSTI` and `TIOCNOTTY` explicitly exclude masters).
- Hangup never runs inside `Drop`; closing the last master must enqueue on `CLOSED` or call
  `hang_up` directly (`terminal::close`). A deferred hangup whose `Weak<RefCell<Tty>>` no longer
  upgrades is skipped; `new_pty` prunes the dead `Kernel::ptys` entry later.
- `/dev/tty` and `/dev/console` opens count as slaves, affecting `slave_closed` and console EOF.
- `session` and `fg` are bare `Tid`s; `ThreadGroup.ctty` is a strong `Rc<RefCell<Tty>>`.
- Slave writes clamp per character after expansion (`ONLCR`, `XTABS`) so they cannot overshoot
  `OUTPUT_MAX`; privileged master `TIOCSTI` ignores `OUTPUT_MAX`, and master `TCXONC(TCIOFF|TCION)`
  ignores `input_room`.
- Input can enter the line discipline during slave reads, `set_termios`, or `TIOCSTI`, not only
  master writes, so all of those paths must deliver `take_signals()`.
- Signal characters clear all unread output (unlike Linux's asynchronous workqueue split), matching
  the recorded scenarios deterministically.
- `ConsoleForegroundKey` detects `execve`/`PR_SET_NAME` via `mm_id`, `mm.args`, and `comm`, so
  in-place guest `argv` overwrites without `execve` do not invalidate cached `ConsoleForeground`.
- `Echo`, `commit_echoes`, `erase`, `echo_erased`, and `output_char` derive from Fuchsia Starnix's
  `lib/line_discipline` and carry The Fuchsia Authors' BSD notice in `tty.rs` matched by
  `android/build` (`android/licenses/fuchsia-LICENSE`); moving that code moves the notice with it.

## Confirmed bugs / technical debt

- At canonical overflow, Appine preserves the stored line prefix even with `PARMRK`; Linux can
  overwrite earlier input when a doubled `0xff` crosses the end of its circular buffer.
- Only `N_TTY` (0) is implemented; `TIOCGETD` always returns 0 and `TIOCSETD` returns `EINVAL` for
  every other discipline.
- `Tty::start_output` (slave `TCXONC(TCOON)`) gates `self.start()` on `if self.tco_stopped`, so
  unlike its doc comment and Linux's `n_tty`/`__start_tty`, `TCOON` does not restart output stopped
  by `^S` (`stopped == true, tco_stopped == false`).

## Open questions

- None.

## To verify

- Whether Linux notifies an edge-triggered slave watcher again for each input batch while an unread
  line waits, as Appine does.
