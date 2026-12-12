# android/vtcore Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/vtcore.md` for the paired decision history (pre-split decisions D1, D3, D4 and the parsing side of D5–D7 stay in `.agents/decisions/android/vt.md`; earlier terminal implementation decisions D2, D5, D6, D8, D16, D17, D32, D33, D35–D39 and D42–D49 stay in `.agents/decisions/android/terminal.md`).
>
> Verified: 2026-11-26 (full refresh: 18 adversarial claims checked by independent verifier — 13 confirmed, 5 partial corrected below, 0 refuted; confirmed bugs and debts recorded)
>
> Maintained: 2026-12-12 (targeted verification only since the full mapping; latest change: libghostty-vt 1.1.0 upgrade, mouseShiftCapture JNI, TRACK_LAST_CELL in wrap and XTSHIFTESCAPE reset in settle)

## Responsibilities

The native per-tab terminal owns handles/locks, console pumping, protocol effects, shell marks
and timing, terminal options, PNG decoding, messages, save/restore, clear/reset, compression
and image trimming. It spans `android/app/src/main/java/io/github/mthli/appine/VtNative.kt`,
all JNI in `hosts/android/src/vt.rs`, and `hosts/android/src/vt.c` with three exclusions:

- `android/vtrender`: frame-format specification and Frames.
- `android/vtview`: Input, Paste, `appine_vt_focus` in Mouse and focus, and Search.
- `android/vtgestures`: `appine_vt_mouse` and `appine_vt_mouse_shift_capture` in Mouse and focus, Selection, Links and Taps on the prompt.

Kotlin session/login lifecycle belongs to `android/vt`, service policy to `android/service`
and the activity to `android/terminal`.

## Key types

| Owner | State |
| --- | --- |
| `TABS`, `Tab` | Mutex-guarded `BTreeMap<jlong, Arc<Tab>>`; per-tab ID, kernel handle, console #, separate terminal/render mutexes, atomic `dirty`, atomic `frame_dirty` (lock-free clean-frame skip), `frame_waiting`/`frame_gate` priority handoff, lock-free `last_output_ms`. |
| `Term`, `TermGuard` | Opaque `AppineVt` ptr + optional Rust fallback title; `Tab::term()` returns guard checking compression on drop. |
| `AppineVt` | Ghostty terminal, geometry, encoders/events, reply/text/search buffers, gesture/selection/output refs, hold/password/resize/prompt/timing state, OSC/DCS scanners, effects, compression/save flags. |
| `Render`, `AppineVtRender` | Ghostty render state, row/cell/image iterators, frame/extras/grapheme buffers, search marks, placement list (generation/validity), locked `FrameSnap`. |
| `AppineVtEffects`, `RawEffects`, `Effects` | C struct + Rust C-layout mirror borrowing payload buffers; `Term::take_effects` copies into owned Rust values incl. ordered `StatusReport`s. |
| `PromptState`, `PumpRead`, `FallbackTracker` | Locked prompt sample; data/timeout with effects, title, newline flags; pump-local PGID/timing, explicit-title flag, probe index. |
| `COMPRESS`, `COMPRESSOR`, `Due` | Handle-keyed schedule (next step + original scheduling time), served by one lazy worker + condvar; `COMPRESSOR` (`Mutex<bool>`) retries spawn if a prior attempt failed. |

## Public entry points

### JNI surface and callers

All 52 `@JvmStatic external` declarations have matching `Java_io_github_mthli_appine_VtNative_*`
exports.

| Caller or role | Functions |
| --- | --- |
| Session lifetime and app output | `create`, `restore`, `setCursor`, `setTheme`, `print`, `pump`, `destroy` |
| Terminal state and save/trim | `title`, `atPrompt`, `busy`, `clear`, `reset`, `message`, `transcript`, `snapshot`, `version`, `recentlyActive`, `compressAll`, `dropImages` |
| Display and input | `frame`, `image`, `passwordInput`, `resize`, `key`, `paste`, `mouse`, `mouseShiftCapture`, `focus`, `scroll`, `jumpPrompt` |
| Touch and pointer selection | `gesturePress`, `gestureDrag`, `gestureEnd`, `mousePress`, `mouseDrag`, `mouseRelease`, `selectContext`, `selectGrab`, `selectTo`, `selectAdjust`, `selectRectangle`, `selectAll` |
| Output, links and search | `outputAt`, `selectOutput`, `selectClear`, `copy`, `link`, `promptClick`, `search`, `searchSelect`, `searchRows`, `searchEnd` |

`pump` runs on `VtSession`'s `vt-pump`; session controls, input, frames, `setTheme`, and bitmap reads run on main; service worker calls `transcript`/`snapshot` (any-thread), `dropImages`, `compressAll`; `Tabs` reads `version` lazily; instrumentation uses `atPrompt`, production close checks use `busy`.

### Constants and JNI values

The 15 integer constants: `CURSOR_BAR=0`, `CURSOR_BLOCK=1`, `CURSOR_UNDERLINE=2`, `CURSOR_HOLLOW=3`, `CURSOR_LOCK=4`; `GESTURE_WORD=1`, `GESTURE_LINE=2`; `ADJUST_LEFT=0`, `ADJUST_RIGHT=1`, `ADJUST_UP=2`, `ADJUST_DOWN=3`, `ADJUST_HOME=4`, `ADJUST_END=5`, `ADJUST_PAGE_UP=6`, `ADJUST_PAGE_DOWN=7`. Settings offer bar/block/underline; frames may report hollow or Appine-only password lock (Ghostty accepts hollow as default via JNI; other styles/gestures/adjustments match Ghostty enums).

Paste: null requests consent, empty means encoding failed. Prompt taps: null inapplicable, empty no movement. Key/mouse/focus use 128/64/16 B buffers (empty mouse/focus may mean no report). Search rows start with selected row or −1, then distinct match rows newest first, copied before unlock.

## Data flow / lifecycle

### Opening and releasing a tab

`VtNative` initializes `Native` to load the `.so`; `ConsolePty` opens the console and spawns login. Both constructors check kernel handle, clamp grid to 1–65,535 and cell px to `>=1`; stopped kernels throw I/O exception. `create` throws on alloc failure; `restore` returns 0 on conversion/decode/alloc failure. `register` owns terminal before render alloc (freeing on failure). IDs increase atomically from 1 (no free list); new tabs start clean.

Calls clone `Arc<Tab>` under `TABS`; kernel ops look up a temporary `Arc<Machine>` (holding one in `Tab` would pin the old store across reboot/tier/distro changes). Service releases sessions before shutdown; closing console wakes blocked reads. `destroy` removes handle, then drops its ref outside `TABS`; in-flight calls (incl. pump) keep both C objects alive until last drop.

### Terminal options and system callbacks

`appine_vt_new` creates a Ghostty terminal; restore decodes and settles one. Both call `wrap`: allocate encoders/events, `pthread_once(&sys_once, install_sys)`, resize for pixel dimensions, enable `GHOSTTY_MOUSE_ENCODER_OPT_TRACK_LAST_CELL`, install userdata/callbacks/options. If first terminal is restored, decode/settle precede system log install. Kotlin applies user cursor before pending messages and pump start (transcript fallback replay in `createTerminal` precedes that cursor call).

| Setting | Contract on create and restore |
| --- | --- |
| Scrollback | 10,000 lines or 10 MiB, pruning oldest whole pages (~400 KiB; byte cap dominates >~120 cols; ~1,000/580/190 rows/page at 45/80/250 cols; C default 10,000 B raised to fit active pages + 1). |
| Colours/cursor | Dark defaults (white fg, black bg); `setTheme` switches dark/light colours, light ANSI palette (`pthread_once`), and colour-scheme answer, returning any mode 2031 report for immediate PTY delivery. OSC 10/11 queries, reverse video, and rendered overrides use defaults; OSC 12 defaults to fg. Blinking enabled over Ghostty's default block. `setCursor` updates defaults immediately unless program chose style; CSI 0 q, DECSTR, RIS restore defaults. |
| Grid/modes | Mode 2027 (grapheme clustering) enabled now and by default (emoji widths may disagree with `wcwidth`; programs can disable). New render states request 1 overscan row below, 0 above. |
| Device replies | Stored grid/cell size, theme's light/dark colour scheme, DA1 VT220 (132 cols/selective erase/ANSI colour/clipboard 52), DA2 1/1/0, DA3 0, XTVERSION `appine`, XTGETTCAP `TN` matching login `TERM=xterm-256color` (others use Ghostty built-in). |
| Graphics | 32 MiB decoded Kitty data/screen (Ghostty default 320 MB). Direct data only: file/shm disabled, temp-file handler null (`EINVAL: unsupported medium`). Alternate inherits policy; RIS retains it. Glyph Protocol off (C API cannot retrieve glyphs). |
| Parser/effects | 64 KiB snapshot continuation tracking, 1 MiB aggregate clipboard write, 16 B unknown OSC/APC. Hooks: PTY replies, size/colour/DA/version, hold, title, bell, clipboard write, notification, progress, status, semantic prompt, reset, unknown sequences. |

`install_sys` registers Wuffs PNG decoding and logging via `ghostty_sys_set` (Kitty PNG `f=100` fails `EINVAL` without a decoder). `decode_png` rejects zero dimensions or >32 MiB RGBA before Ghostty-allocating pixels (Wuffs returns straight alpha; bitmap delivery uses premultiplied); error paths free pixels and scratch.

Library warnings/errors (incl. unimplemented CSI/ESC) go to stderr/logcat. Unknown-string hook logs leading decimal OSC digits, first alphabetic APC byte, or “(unnamed)” to limit payload exposure. Both hooks share 20 lines/monotonic second across tabs/threads (possible second-boundary race).

### Console output and JNI delivery

1. `vt-pump` reads one fg/bg run into a reusable 64 KiB buffer via `Machine::read_console_run_state`, sampling `password_input` (ICANON on, ECHO off), `fg_pgrp`, and `ConsoleForegroundKey` under one BKL hold. The view still polls `passwordInput` while showing the lock cursor in case echo returns without output.
2. `vt-pump` records `last_output_ms` and feeds fg runs in 8 KiB chunks (`PUMP_FEED_CHUNK`), keeping one `Tab.term` lock while no frame waits; if UI sets `frame_waiting` in `VtNative.frame`, `vt-pump` drains replies after the chunk, unlocks `Tab.term`, and yields on `frame_gate` (<=8 ms) until `frame` acquires `Tab.term`. Bg runs feed in one slice. `ghostty_terminal_vt_write_until` stops at OSC/DCS starts/ends; scanners keep 64/5 prefix bytes across reads and count full content excluding terminator. Overlong OSC skips manual recognition; boundary-API error bulk-writes remainder and clears OSC/DCS/tmux tracking. Armed ash LFs are handled below.
3. After unlock `Tab::write` loops over partial writes until all replies (DA, DSR, size, tmux CR) reach the console or fail; paste/prompt-click adapters drain the same C buffer. Timeouts sample prompt state without feeding. After data/timeout, `console_foreground_process` is skipped when `at_prompt` or `PROMPT_FULL` (using `fg_pgrp` for report expiry), cached locally while `ConsoleForegroundKey` matches, and queried fresh only on key change or probe timeout; pump then drops `Machine` and updates fallback.
4. Only data runs swap `dirty` to true; only false→true calls `onOutput` (invalidating attached view; hidden tabs keep pumping). Then `onTitle` (explicit/fallback changes), batch effects, fallback completion, and `onForeground`. Timeouts never dirty frames.
5. Missing handle/kernel, EOF, console I/O error, failed JNI delivery, or guarded panic stops pump; timeouts keep running. JNI string refs (clipboard, notification, each status) are deleted per call; failed delivery short-circuits remaining callbacks and clears pending Java exceptions before exit.

### Effects and clipboard generations

`appine_vt_take_effects` captures a batch under the lock and drains pending counts, flags
and queue length. Rust owns all payloads before calling Java in this order:

| Callback | Contents per read |
| --- | --- |
| `onBell` | One for any number of BELs. |
| `onClipboard` | Last accepted OSC 52/1337/5522 write (any location): first `text/plain*` MIME up to 256 KiB; 0 representations clears. Unsupported MIME, oversize, or copy failure returns unsupported/denied/I/O error (exposed only by OSC 5522; >1 MiB aggregate write -> EFBIG). |
| `onNotification` | Last OSC 9 body or OSC 777 title/body, capped at 4 KiB each (may split UTF-8; Rust decodes lossily). |
| `onProgress`, `onStatus` | Last OSC 9;4 state/percentage (−1 if absent); every OSC 7501 status in order (Ghostty validates/decodes and answers capability query when callback installed). |
| `onClipboardReset`, `onClipboardRead` | Reset first, then kind/count for subsequent reads, sharing captured generation. |
| `onCommandFinished`, `onTmuxDetached` | Last timed command end (+ optional exit code), then normal end of recognized tmux control string. |

The 7 B status header holds state, kind, signed progress, 1 B ID/title lengths, and LE 16-bit message length, followed by strings (protocol maxima 128/192/2,048 B; Rust stops at truncated entries). State 255 with zero lengths expires transient records in queue order.

`osc_ended` recognizes complete, uncancelled `52;<locations>;?` within the prefix limit (locations empty or any `c,p,q,s,0–7` without separators; reads use first location of last accepted query: `p`/`s`, else `c`). RIS increments `clipboard_generation`, drops earlier reads, and sets `clipboard_reset`; taking effects consumes flag/count but preserves generation. Kotlin observes resets on pump thread before posting cleanup, rejects stale reads on enqueue, and checks reply tokens on writer (a write past final check can still cross reset). Ghostty's sync read callback stays unset so user approval runs outside `Tab.term`.

`print` feeds app bytes as fg and drains replies/effects: RIS still advances generation, `title_changed` stays for next pump data run, and printing a tmux header cannot send detach CR.

### Tmux and report expiry

The first write chunk completing DCS prefix `1000p` calls `tmux_started`, which reserves 1 byte in `vt->replies` before arming `tmux_control` and appending CR (even if string ends in same read; reservation failure returns early without arming); `tmux -CC` detaches on empty command, leaving session running. Only ST end sets `tmux_detached` (C accepts ST_ESC/ST_C1, though after this header 0x9C is payload so normal ST reports at ESC); CAN/SUB or app cancel suppresses notice. Other DCS (DECRQSS, XTGETTCAP, tmux passthrough) cost 2 stops. Service shows yellow `[appine]` `tmux attach` notice unless on alternate (no retry).

Progress/status sets `reported_since_prompt`. At command end or primary semantic prompt start, `expire_reports` sets progress to removal and tries appending transient expiry even without a timer (keeping expiry pending if alloc fails); later reports in that read replace progress or follow marker. On data with progress/queued statuses, pump records sampled fg PGID; a later report-free **data** read seeing a different/missing PGID fires `onForeground` once (timeouts skip comparison). Kotlin expires progress and working/blocked/idle statuses; done/error survive until seen; shell exit or explicit reset clears all.

### Shell marks and line feeds

OSC 133 assigns prompt/input/output semantics to rows and cells. Bash's PS0 and zsh's preexec
mark output start. The setup hooks cover multiline continuations and nested shells, bootstrap
Debian login zsh via `/etc/appine/zsh/.zshenv` and nested zsh via `/etc/zsh/zshrc`, and wrap
RPROMPT/RPS2 to exclude right prompts from input. BusyBox ash marks prompts/input and delegates
line-feed recognition. Packaged Alpine `doas -s` preserves its `ENV` hook. Fish 4 and nushell
can supply all four marks themselves. Fish requests click events; nushell need not declare a
tap action. Marks support prompt jumps, command-output selection (including Ctrl+triple-click
and the context menu), taps and strict prompt detection.

On the primary screen the manual A/P scanner reads the first pair for each option key.
On A, `click_events=1` requests absolute mouse coordinates and 2 prompt-relative. Otherwise,
`cl` values `line`, `m`, `v` and `w` request arrows. Unrecognized or missing options retain the previous click
mode. A or P with `appine_lf=output` selects ASH and arms LF handling. A without it selects
FULL and disarms; P without it preserves the setting. Reset clears both modes and the resumed row.

- While armed outside OSC/DCS, a foreground LF after ≥2 CRs means ash broke a long line (CR LF
  plus ONLCR). The next row continues the input. Count up to two trailing foreground CRs across
  reads, ignoring other writers. Any other LF disarms; if at a prompt, write LF then synthetic
  OSC 133 C to mark the row as output. A completion list or Ctrl-C echo can also take this path.
- A nonempty background run starting at an armed prompt outside open OSC/DCS gets a tracked
  cursor reference and C before the bytes. If an OSC/DCS remains open, skip resumption.
  Otherwise compare page node and row: same row gets B alone; a different/indeterminate row
  gets P with `k=s` then B, tracking column zero there as `lf_resumed` if possible. Typed
  text is input again; while the resumed row is trackable and the cursor is at or below it,
  taps above that row are rejected, and that row is excluded from ash's line-break count.
  Rearming, a new primary prompt, an ending LF, real C/D or reset can drop it.

### Timing, busy state and fallback titles

A real C sets FULL and starts/restarts monotonic timing. `lf_marking` suppresses this for
injected C. At **feed end**, a transition from `was_at_prompt` to away starts timing if no
timer exists. D expires reports, drops the resumed row and records elapsed whole milliseconds
and optional exit code only with a start time. A primary-kind prompt-start event (A/N/P
according to `k`, primary by default) expires reports and abandons any timer. A redraw can
therefore produce D without completion. Only the last marked completion per read is delivered.
`reset_prompt_state` (invoked by both `on_reset` RIS and `appine_vt_reset`) clears `command_start`
and `was_at_prompt` alongside prompt/LF tracking; resize, clear and message do not update
`was_at_prompt`. Old edited ash profiles using OSC 133 I without the LF option can mistake
background output for departure from a prompt.

`atPrompt` queries Ghostty for a cursor in a marked prompt or its input on primary. For a
live tab `busy` returns false there, then true on alternate or in FULL away from a prompt.
In NONE/ASH it releases the guard before querying the kernel. An interactive foreground shell
on primary counts idle in NONE; ASH also requires noncanonical input. Ash's raw line editor
can recover idle with overwritten PS1 while a canonical builtin like `read` remains busy.
Missing sample means busy, missing tab means false. Kotlin also requires a running session.
Background jobs alone do not make a marked prompt busy.

`FallbackTracker` clears tracking and title immediately at a marked prompt or in FULL.
Otherwise it times a sampled non-shell PGID from discovery. Without an explicit OSC 0/2 change
for this command it uses the trimmed cmdline (`comm` if absent/multiline), skips login wrappers
and empty text, replaces controls with `?` and caps at 256 UTF-8 bytes on a character boundary.
`title()` prefers stored fallback; explicit change suppresses it, revealing Ghostty's title; either change notifies `onTitle`. `pump` caches last fallback title synced into `Term.1` with `Tab::title_reset_epoch` (bumped under `term` by `VtNative.reset`) to skip re-locking `Tab::term` when `update.title` is unchanged.

A foreground run containing LF while the shell still holds foreground can arm **successive**
15/35/75 ms waits to catch fork/handoff/exec, including silent commands. While a tracked
command returns to a still-canonical ash shell, any new output can rearm; the final timeout
there clears stale tracking/title. Otherwise idle reads block indefinitely once probes run
out. A sampled transition back to an idle interactive shell away from a marked prompt delivers
`onCommandFinished(false, 0, millis)` unless the batch already contains a marked completion.
A return directly to a marked prompt just clears the tracker. The notification threshold is
10 s for a tab outside the foreground.

### Resize, frame capture and synchronized output

`resize` updates the emulator and drains replies under the guard, then calls `resize_console`
(SIGWINCH). Kotlin writes any mode 2048 size report immediately. A restarted search catches up
and re-selects the old index from newest, scrolling only on the last step. A resize at a marked
prompt can erase prompt rows for shell redraw (only the last with bash's `redraw=last`).
Shells that fail to redraw can lose visible input until the next prompt.

Only a changed grid sets `resize_pending` and zeros `resize_output_at`; each nonempty feed refreshes it. Frame begin clears pending only after a feed, ≥32 ms quiet, successful `VT_GROUND` (incl. UTF-8 state), and clear host hold. Frame bit 7 = pending **or** held. Height-shrink preview has a 200 ms cap even without output; resize/SIGWINCH never wait, and later redraws can follow a quiet gap.

`frame` swaps `frame_dirty` to false lock-free first and returns null without locking `render` or `term` when `full == 0` and `frame_dirty` was false; `frame_dirty` starts true and is armed under `Tab.term` by every terminal- or viewport-mutating JNI path (`feed`, `setCursor`, `setTheme`, `print`, `passwordInput`, `resize`, `scroll`, `jumpPrompt`, `gesture*`, `mouse*`, `select*`, `search*`, `clear`, `reset`, successful `message`, `dropImages`). Otherwise `frame` clears `dirty` before capture. Under render then term lock, `appine_vt_frame_begin` samples state, images, animation, search, and headers; `appine_vt_frame_end` finishes deferred styles and encodes rows under render alone. While `render` is held, `vt.rs` inspects header flags bits 6–7 (`FLAG_SEARCH_PENDING | FLAG_OUTPUT_PENDING`) and `animation_ms` and re-arms `frame_dirty` if either is nonzero (or on any capture/buffer failure). JNI unlocks render before wrapping the direct buffer (main must consume it before the next frame). Mode 2026's `on_render_hold` records only `held`/`held_since` without touching `GhosttyRenderState` (leaving terminal dirty flags intact); while held, `frame_begin` freezes `render->state` and skips image/search updates (setting `FLAG_SKIP_ROWS` only if dimensions mismatch) so post-`CSI ? 2026 l` updates incrementally. Begin forces >1 s holds off.

### App messages, clear and reset

`cancel_sequence` writes CAN if a successful `VT_GROUND` query finds incomplete input,
then clears `osc_open`, `dcs_open` and `tmux_control` unconditionally. This prevents an open
OSC/DCS/APC swallowing app text or reporting detach. Partial UTF-8 can leave U+FFFD.
`write_own` cancels first, preserves the previous reply length across its write and invalidates
both saves. Explicit reset also cancels because Ghostty's direct reset preserves its parser.

| Action | Screen and caller contract |
| --- | --- |
| `message` | Session may queue a kill report before startup. On primary: compute rows from per-codepoint width/cols (min 1, max height−1 on multirow grids), write LFs, move up, save cursor (overwriting program's saved cursor), CR, insert lines, write yellow text, reset attrs, restore cursor, move down. Moves prompt/half-typed input unless 1-row grid or restrictive margins (where Ghostty ignores `IL`), still returning true. Alternate returns false before cancel/write. |
| `clear` | −1 on alternate/missing tab. Primary clears selection: at marked prompt, ED 2 then ED 3 removes display+history (incl. rows ED 2 pushed) and returns 1 (Kotlin sends FF); else ED 3 then DL from top for rows above cursor (restoring column on top row), quiet Kitty delete clearing screen placements + unplaced images, returns 0. Both scroll to bottom. |
| `reset` | Either screen: sample prompt, clear selection, cancel, `ghostty_terminal_reset` (resets screens, history, modes, palette, title, images; keeps app options & OSC 10/11/12 dynamic colours). Drops hold, prompt/LF tracking, fallback title; increments generation directly, zeroes buffered reads, clears pending reset flag. |
| Reset result | 0 for missing tab; else generation masked to 63 bits (min magnitude 1), positive iff previously at prompt. Kotlin invalidates local clipboard work before waiting, adopts abs result, sends FF iff positive, clears progress/status, signals title change. Stream RIS triggers progress-removal/status-clear callbacks and increments generation in `on_reset`. |

### Scrollback compression and image trimming

Cold primary pages lie wholly in history outside the viewport. Alternate has no scrollback.
Earlier host measurements put compressed size near one fifth of a ~400 KiB page; history limits
charge the uncompressed size. Drawing a scrolled viewport and formatting text can restore
pages. Search preserves compressed storage. Android decommits page-allocator mappings using
`MADV_DONTNEED`; 4 KiB minimum alignment can meet a 16 KiB kernel that rounds the advised
length up. Separate page mappings matter.

`compression_activity` tracks history growth, resize and scroll, but reads can restore pages
without changing it. Set `compress_touched` for prompt jumps/taps, select-all, output lookup
and selection (including Ctrl+triple-click), selection adjustment, copy, text-link lookup,
transcript and snapshot. The snapshot mark is conservative: pinned Ghostty decodes temporary
copies of cold pages without changing their storage.

On guard drop `appine_vt_compress_wanted` compares activity/touched, marking work scheduled once/tab; `compress_later` queues ID 250 ms out. `vt-compress` pops earliest due, unlocks `COMPRESS` before tab lookup and raw term lock (deferring 1 ms without locking `Tab.term` if `frame_waiting` is set). Changed activity defers 250 ms while age <5 s (never past 5 s). Pending incremental steps requeue 1 ms later when idle or 25 ms (`COMPRESS_ACTIVE_STEP_GAP`) if output arrived within 250 ms, unlocking between steps (no total-runtime cap). Completion/error clears scheduled/touched and frees text buffer if capacity >64 KiB; requeue preserves original schedule time; closed handles drop at lookup.

`compressAll(exclude)` clones tabs under `TABS` (skipping nonzero `exclude` so foreground pressure does not stall visible tab), fully compresses each under its mutex, and frees oversized text buffers (existing scheduled pass survives; else updates token & clears touched). `recentlyActive(tab, withinMs)` reads `last_output_ms` lock-free for periodic save deferral. `dropImages` lowers each screen's Kitty limit to 4 MiB then restores 32 MiB, evicting unplaced before placed, transient before durable, then oldest transmission (removing placements even if visible/in history; saved snapshot may keep evicted images, avoiding full history traversal).

The service trims background images after 60 s without UI or on memory pressure, keeping `<=2` recently left tabs 60 s while switching, trimming older sooner, and re-trimming previously trimmed unseen tabs at periodic saves. Current tab skips image trim but joins full scrollback compression (also covers Android 14+ lacking foreground running-low callbacks).

### Transcripts, snapshots and restore

`changed` invalidates `transcribed` and `snapshot` on feed, resize, own writes, and explicit reset (independent of `dirty`). `transcript` formats primary's trailing plain text (`TRANSCRIPT_MAX_UTF16` = 256 Ki UTF-16 code units in C before JNI; tries tail selection first on deep scrollback so cold pages stay compressed, falling back to full history for sparse lines) with soft wraps joined and trailing blanks trimmed. Empty screen -> `""`; alternate/unchanged/failed -> null; Kotlin caches on service worker (avoiding decompressing cold pages).

Binary snapshots capture both screens, history, images, colours, modes, title, and parser continuation. `changed()` increments `snapshot_seq` alongside marking `SNAPSHOT_STALE`. From `SNAPSHOT_STALE`, `appine_vt_snapshot` records `*seq = vt->snapshot_seq`, marks touched and sets `NONE` before encoding; success at **≤16 MiB** leaves `SNAPSHOT_STALE` (returning 1), and Rust copies to a JNI `byte[]` after unlock, frees the native buffer, and calls `appine_vt_snapshot_committed(vt, seq)` only if the `byte[]` is non-null, promoting `SNAPSHOT_STALE -> SNAPSHOT_TAKEN` only when `snapshot_seq` still matches. Subsequent unchanged calls or missing tabs return null (keep previous file). Failure (incl. unfinished sequence >**64 KiB** continuation cap) or >16 MiB returns empty (drop saved ref); `NONE` returns empty without retry until invalidation.

`Tabs` stores content-addressed deflated bytes gated on library version (no cross-version ABI promise; historical Mac full-colour sample ~1.5 MB, ~1 ms encode, ~3 ms decode; Kotlin caps inflation at 16 MiB). Native restore enables compressed history and sets 32 MiB/screen image limit **on decoder before decode**, then frees it; on native failure Kotlin logs and can replay saved transcript into a fresh terminal.

`settle` prepares decoded state for a new shell with no callbacks installed (no app effects or console replies):

1. Prepend CAN if off ground, DECRST 1049 if on alternate, and DECSTR (cursor, margins, attrs, cursor/keypad modes, palette).
2. Reset private modes `5,9,1000,1002,1003,1004,1005,1006,1015,1016,2004,2026,2031,2048,5522,9001` (reverse video, mouse tracking/formats, focus, bracketed paste, sync output, colour/size reports, Kitty paste, win32-input-mode; omit unsupported 1001). Set alt scroll 1007, reset XTSHIFTESCAPE (`CSI > 0 s`), pop Kitty kbd flags (`CSI <99u`), close OSC 8, empty OSC 0 title, reset OSC 22 pointer to text (full reset alone keeps pointer).
3. Write OSC 133 C separately to mark what follows as output (protecting restored prompt rows from resize), query cursor X, CR LF only if X > 0, ED 0, clear selection, scroll to bottom.
4. `wrap` resizes and reapplies options/callbacks; Kotlin applies user cursor defaults. History survives.

## Dependencies (inbound / outbound)

### Inbound

- `VtSession`/`ConsolePty` supply the console, manage terminal lifetime, cache transcript text
  and send form feeds, resize replies and asynchronous clipboard answers.
- `TerminalService` schedules save/trim; `Tabs` owns files and version checks.
- `VtView` calls JNI for frames, input, password, search and gestures. `VtImages` requests a
  frame's ID/generation. JNI locks RGBA_8888 bitmap pixels and passes dimensions and stride
  to the copy under `Tab.term`.

### Outbound

- `android/native` supplies `machine`, JNI string/exception helpers and `guarded!` panic
  containment. `kernel/tty` provides console I/O, resize, writer classification, password and
  foreground-process queries. `android/setup` supplies guest prompt hooks.
- `android/build` pins and links libghostty-vt 1.1.0 with Wuffs into `libappine.so`. JNI
  uses NDK `libjnigraphics`. Native rendering/interaction use the sibling-owned C sections.
- `VtSession.on*` runs on the pump thread. Kotlin posts UI/service work to main, coalesces
  reports, handles clipboard approval and checks session lifetime. Service policy routes effects,
  including `VtView.bell` for the foreground tab.

## Invariants and gotchas

- Lock order: `Tab.render` → `Tab.term` → `COMPRESS` / `frame_gate`. `TermGuard::drop` tests/enqueues compression **before** unlocking `Tab.term`; `FrameWait::drop` clears `frame_waiting` and notifies `frame_gate` right after `frame` acquires `Tab.term` (`vt-pump` waits on `frame_gate` holding no locks). Worker and `compressAll` lock directly to avoid self-rescheduling. Poisoned guards recover via `into_inner`; release `Tab.term` before kernel locks or session callbacks.
- Keep `AppineVtEffects`/`RawEffects` field order, widths, pointer/length pairs, booleans and
  padding in sync. The status wire header and frame format are distinct contracts. JNI copies
  title/copy/link/transcript under the terminal guard before text can be reused or freed.
  Pump and reset must agree on clipboard generation conversion.
- Ghostty get/set keys use untyped pointers. Recheck each C value type on upgrades;
  `GHOSTTY_TERMINAL_OPT_USERDATA` takes the pointer itself. Reinstall non-serialized options
  and callbacks after decode.
- Keep writes bypassing `appine_vt_feed` consistent with its OSC/DCS/tmux scanners. New
  text-changing and history-reading paths need the appropriate save/compression flags.
- ED 0 leaves images. ED 2 removes placements intersecting the active screen; ED 3 removes
  those in erased history. Trim can evict a visible image while text and the saved file survive.

## Confirmed bugs / technical debt

- Unmarked shells (dash, mksh, tcsh, elvish, ash with overwritten PS1) lack prompt jumps, output selection, and tap targets; sampling misses short commands and cannot recover exit codes or remote ssh shell boundaries.
- ENQ, CSI 21 t (title), CSI 8 t (resize), and DECRQCRA go unanswered (Ghostty defaults); XTCHECKSUM is ignored with reporting off. OSC 5522 reads are refused and Kitty paste events unavailable (wiring sync reads would also require classifying multiline IME commits as text, not clipboard pastes).
- Unused Ghostty surfaces: VT/HTML formatting with colours/OSC 8, memory/processing-error queries, OSC 133 command/error text, KAM (mode 2), standalone parsers/encoders, WASM/JSON helpers, X11 colour names, stepped snapshot decode, macOS Option-as-Alt, manual title/dir setters (local cwd comes from kernel); unset hooks/limits: OSC 7, resize pulling scrollback rows, APC limits, `getrandom` callback.
- Missing embedding features: visibility control (mode 2033 reports all tabs visible), native password flag, Kitty DnD (OSC 72), OSC 66/99/hierarchical contexts, full tmux control mode (without Oniguruma, can detach but not show tmux windows/tabs).
- `appine_vt_snapshot_committed` marks `TAKEN` after JNI `byte[]` copy succeeds, before Kotlin's `Tabs.writeSnapshot` writes the file; a disk write failure still prevents retry until next terminal change (restore falls back to transcript).
- `appine_vt_message` returns true on primary even on a 1-row grid or outside scrolling margins (where Ghostty ignores `IL`).
- Ash's bg-output wrapper checks only `osc_open`/`dcs_open`, so unfinished CSI, APC, or UTF-8 can be interrupted by synthetic prompt marks.

## Open questions

None currently.

## To verify

- Historical coverage: Pixel 4a API 34 (4 KiB), API 37 (16 KiB) prompt expiry, macOS C harnesses. Exercise real interactive zsh, Debian bash, fish 4.6/nushell 0.104 marks, and sudo/passwd/ssh/doas password prompts (synthetic/host runs hit different paths).
- Idle mode 2031 program receives immediate theme-change report on switch (`VtNative.setTheme` -> `VtSession.write`).
- Light theme on device: grid, generated ANSI palette, tab/search/system bars, extra keys, tab list, and live light/dark switch during fullscreen apps.
- Tmux detach beyond 3.5a/3.7c and app fallback after Glyph Protocol probes.
- Reclamation/battery on physical 16 KiB-page devices; restore with images, bash marks, saved alternate screen, and transcript fallback across a library upgrade.
