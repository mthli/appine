# Wayland compositor (wayland) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: wayland"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)

## Active

### D1: Pure-Rust compositor core runs off-BKL with zero external dependencies and `SIGBUS`-safe `wl_shm`

- **What**: `core/wayland` (`appine-wayland`) depends only on `appine-kernel`, `appine-hal`, and `libc`, running `DisplayBackend`/`DisplayConnection` on a dedicated `appine-wayland` worker thread with zero-copy read-only `MAP_SHARED` for `F_SEAL_SHRINK` pools, `fstat`/`pread` fallback for unsealed pools, per-attach `BufferReleaseToken`s, a static US evdev XKB keymap memfd, and modular `state/` handlers.
- **Why**: The compositor must avoid kernel BKL stalls, third-party crate bloat, and process-wide `SIGBUS` handlers that conflict with Android ART and `guard.c` while keeping buffer releases accurate when clients reuse SHM buffers.
- **Tradeoffs**: Editing `core/kernel` triggers `appine-wayland` rebuilds during tests, unsealed unguarded pools pay a `pread` copy, and the embedded keymap covers US evdev only (relying on `zwp_text_input_v3` for non-ASCII input).
- **Watch out**: Version-gating, configure ordering, or keymap assumptions outside the embedded US evdev layout can still surface incompatibilities in new Wayland toolkits.
- **Source**: 2b0c46c8

### D2: `wl_data_device_manager` v3 bridges host and guest clipboards off-lock with server-allocated offers

- **What**: `state/data_device.rs` implements `wl_data_device_manager` v3 (`wl_data_device`, `wl_data_source`, `wl_data_offer`) with server-allocated offer IDs (`>= 0xff00_0000`, omitting `wl_display.delete_id`), keyboard-focus selection enforcement, host-epoch revocation with identical-text deduplication, direct guest-to-guest fd forwarding, and off-lock 1 MiB / 2 s async pipe threads (`appine-clip-rx` / `appine-clip-tx`) with thread-local `SIGPIPE` blocking.
- **Why**: Production Wayland clients such as `foot` require `wl_data_device_manager` to start, and bridging UTF-8 Android clipboard sync alongside arbitrary-MIME guest-to-guest copy/paste must never block the compositor thread or raise `SIGPIPE` under ART.
- **Tradeoffs**: Host-originated clipboard offers expose only UTF-8 text MIME types (rich/binary formats work only guest-to-guest), payloads over 1 MiB truncate at a UTF-8 boundary, and `start_drag` cancels the drag source rather than implementing drag-and-drop.
- **Watch out**: Rapidly repeating large guest copies spawns short-lived `appine-clip-rx` helper threads (capped in D6 and exited on generation mismatch or 2 s timeout), and server-allocated IDs must never emit `wl_display.delete_id`.
- **Source**: de5bb148, 23a6ba8d

### D3: `zwp_text_input_v3` drives native IME with `wl_keyboard` fallback and compositor-side cursor controls

- **What**: `state/text_input.rs` implements `zwp_text_input_manager_v3` and `zwp_text_input_v3` (v1) with double-buffered commit state, per-object `commit_serial` `done` handshakes, focus `enter`/`leave`, UTF-16-to-UTF-8 surrounding deletion, and automatic `wl_keyboard` ASCII/Backspace/Enter/modified-combo fallback, while `seat.rs` and `scene_build.rs` add `pointer_motion_delta`, `set_cursor_visible`, fallback-cursor redraw signaling, and `wl_pointer.axis` auto-enter.
- **Why**: Android CJK/Unicode IME preedit and commit must work alongside legacy/Xwayland clients that lack text-input support, while virtual touchpad motion and direct-touch cursor hiding need compositor-owned pointer state.
- **Tradeoffs**: Clients that omit `surrounding_text` (such as `foot`) fall back to synthetic `KEY_BACKSPACE`/`KEY_DELETE` events for surrounding deletions, and `set_text_change_cause`/`set_content_type` are parsed and ignored.
- **Watch out**: Clients relying on `content_type` hints (such as password fields) will not receive them, and rapid focus changes must keep per-object `commit_serial` handshakes synchronized.
- **Source**: 9de424ff

### D4: Adversarial hardening enforces popup-parent, subsurface-grab, transport, focus-leave, and buffer-release invariants

- **What**: Core protocol and transport paths reject self-parented or role-less `xdg_popup` parents with depth caps (`MAX_POPUP_DEPTH = 16`), walk `subsurface_parent` (depth 32) for pointer/touch popup grabs, re-check `stopped` under `pending_accepts`, preserve queued fds on zero-byte `ClientTransport::recv`, flush cached commits across all direct and empty-cache sync subsurfaces, preserve `keyboard_focus` into `reconcile_focus` on `wl_surface.destroy`, release overwritten pending buffers in `attach`, and ignore unfocused `wl_pointer.set_cursor`.
- **Why**: Independent adversarial verification uncovered crash, grab-dismissal, fd-drop, stale-subsurface, missing-focus-leave, and leaked-buffer-release edge cases across `core/wayland`.
- **Tradeoffs**: Parent commits perform slightly more subsurface child traversal, stricter popup/cursor validation rejects non-compliant requests, and `wl_surface.offset`, `buffer_transform`, missing-anchor positioner checks, and reactive popup reconfiguration remain deferred.
- **Watch out**: Clients that attempt to set a cursor surface before receiving `wl_pointer.enter` will have that early `set_cursor` ignored until pointer focus enters.
- **Source**: d61dc77c

### D5: Guarded zero-copy `wl_shm`, sparse multi-rect damage, batched upload acks, and visible-only VSync cut draw overhead

- **What**: `ShmPool`/`ShmBuffer` add kernel `ShmGuard`-backed zero-copy mappings (`new_with_guard`, `verify_backing_size`, `try_with_mapped_bytes`) and single-`fstat` wide-rect `pread` compaction for unsealed unguarded fds, `SceneLayer::upload_damage_rects` keeps up to 8 sparse rects (collapsing above 8 or at >= 75% bbox area), `Compositor::finish_frame_upload` batches releases with VSync, and `on_vsync` fires `wl_surface.frame` callbacks only for visible mapped surfaces.
- **Why**: Unsealed SHM reads, bounding-box damage amplification, separate release/VSync lock acquisitions, and animating hidden background windows wasted CPU and texture upload bandwidth.
- **Tradeoffs**: Hidden background windows pause `wl_surface.frame`-driven animation until re-activated, and `upload_damage_rects` runs an `O(N^2)` containment pass bounded by `MAX_UPLOAD_DAMAGE_RECTS = 8`.
- **Watch out**: Pathological clients submitting more than 8 disjoint small damage rectangles still fall back to full bounding-box upload.
- **Source**: 5c5ec746

### D6: Deterministic wire/stateful fuzzing, hard resource caps, and WLCS xdg-shell checks harden client isolation

- **What**: `core/wayland/tests/fuzz.rs` (`tests/fuzz/`) adds a zero-dependency SplitMix64 wire and structure-aware stateful fuzzer across all 11 globals and 33 object kinds with canary and `/proc/self/fd` leak checks, while `core/wayland/src/` caps `s2c_msgs` (`4 MiB` / `8192` msgs / `256` fds with monotonic `server_eof`), `rx_fds` (128), `wl_region` (2048), damage rects (256), `pending_serials` (256), `MAX_CLIPBOARD_THREADS` (16), and error strings, hardens geometry/cycle/NaN checks, and adds three WLCS xdg-shell validations.
- **Why**: An in-process compositor must survive hostile or malformed guest clients without unbounded host memory/fd/thread growth and pass spec-mandatory `libwayland-client` xdg-shell checks.
- **Tradeoffs**: Deterministic PRNG fuzzing lacks coverage-guided corpus mutation compared to `libFuzzer`, and hard per-client caps disconnect severely stalled clients (`ECONNRESET`) or collapse dense regions to a bounding box.
- **Watch out**: New Wayland globals or request handlers must be wired into `stateful_actions.rs` to stay fuzzed, and bursty legitimate clients must remain under the `s2c_msgs` cap.
- **Source**: ac392ed7

### D7: Callback-only commits emit `request_vsync()` and `DrawPlan` culls occluded opaque layers

- **What**: `DisplaySink::request_vsync(&self)` (defaulting to `request_frame()`) receives callback-only or redundant commits detected via `apply_change` surface-state diffs in `commit.rs`, while `DrawPlan` (`SceneSnapshot::{draw_plan, draw_plan_with}`, reused by `render_rgba()`) culls off-screen and fully occluded layers beneath opaque fullscreen surfaces.
- **Why**: Frame-callback-only commits previously triggered full render/swap passes (37–80% no-op swaps on Android), and stacked opaque fullscreen surfaces such as Firefox's toplevel plus subsurface lacked shared occlusion culling.
- **Tradeoffs**: `wl_surface.commit` performs extra pending-vs-committed comparisons and exposes `DrawPlan` in `appine_wayland`'s public API.
- **Watch out**: Any future visual property added to `SurfacePending` must participate in `visual_change` in `commit.rs`, or commits modifying only that property with a frame callback will emit `request_vsync()` instead of `request_frame()`.
- **Source**: d6fe729e

### D8: `pointer_axis_frame` batches dual-axis scrolls atomically and `pointer_axis_stop` signals scroll termination

- **What**: `Compositor::pointer_axis_frame` filters zero/non-finite axes, auto-enters on focus mismatch, emits `axis_source` once (v5+), per-axis `axis_value120`/`axis_discrete` plus `axis`, and a single `wl_pointer.frame` (with `pointer_axis` delegating to it), while `Compositor::pointer_axis_stop` emits `axis_source`, `axis_stop`, and `frame` on v5+ focused pointers without auto-entering.
- **Why**: Single-axis `pointer_axis` split diagonal scrolls across two `wl_pointer.frame`s and lacked `wl_pointer.axis_stop`, preventing GTK3 and Firefox APZ from detecting finger-scroll termination and kinetic fling.
- **Tradeoffs**: Retains the thin single-axis `pointer_axis` wrapper alongside `pointer_axis_frame` and relies on hosts to supply accurate `axis_stop` notifications rather than tracking active scroll state in the compositor.
- **Watch out**: If pointer focus changes mid-scroll without an intervening stop, the subsequent `axis_stop` may land on the newly focused surface, which would require per-focus active-axis tracking if any toolkit reacts poorly.
- **Source**: 6c2037fc

### D9: `wl_surface.commit` tolerates non-multiple `buffer_scale` via ceiling division

- **What**: When `wp_viewport` is unset, `core/wayland/src/state/commit.rs` replaces fatal `wl_surface::ERR_INVALID_SIZE` rejection of non-multiple `buffer_scale` buffers with overflow-safe ceiling division (`div_ceil`) on buffer width and height, matching Weston, Mutter, KWin, and wlroots.
- **Why**: Chromium Ozone/Wayland attaches Adwaita's 9x16 I-beam XCursor bitmap at `buffer_scale = 2` without a `wp_viewport`, which previously disconnected Chromium as soon as the pointer hovered over page text.
- **Tradeoffs**: Relaxes strict Wayland `wl_surface.commit` validation for non-multiple `buffer_scale` dimensions and rounds odd sizes up by one logical pixel (for example, 9 px at 2x becomes 5 logical px).
- **Watch out**: A future conformance test explicitly asserting `wl_surface::ERR_INVALID_SIZE` on non-multiple `buffer_scale` would fail, while `surface_damage_to_buffer` clamps mapped damage to buffer bounds so trailing pixels remain safe.
- **Source**: a6f5d3a4

### D10: Destination-only `wp_viewport` scales `wl_surface.damage` across the full buffer

- **What**: `surface_damage_to_buffer` in `core/wayland/src/state/commit.rs` takes `viewport_dst.is_some()` and treats an unset `src_buf` with `viewport_dst` present as an implicit full-buffer `FRect` source per `wp_viewporter`, while preserving the integer `buffer_scale` path when `wp_viewport` is unset.
- **Why**: Fractional-scale Chromium and Electron clients keep `buffer_scale = 1` with destination-only `wp_viewport`, so scaling `wl_surface.damage` by `buffer_scale` previously clipped incremental GL uploads to the top-left quadrant on 2x Android displays.
- **Tradeoffs**: Adds a boolean parameter to `surface_damage_to_buffer` and performs floating-point ratio scaling with outward `floor`/`ceil` rounding for destination-only viewports.
- **Watch out**: Non-normal `buffer_transform` rotations and flips remain unapplied in `surface_damage_to_buffer` (tracked in `.agents/maps/wayland.md`), and commits changing only `viewport_dst` without new buffer dimensions still rely on `generation` mismatch when `damage_buffer` is empty.
- **Source**: 5218cc9e

### D11: `wp_single_pixel_buffer_manager_v1` adds `SurfaceBuffer::SinglePixel` with non-panicking `as_shm`

- **What**: `wp_single_pixel_buffer_manager_v1` v1 stores premultiplied 32-bit RGBA `SinglePixelBuffer`s as `SurfaceBuffer::SinglePixel` (opaque when alpha is `u32::MAX`) alongside `SurfaceBuffer::Shm` in surface state, `client.buffers`, and `SceneLayer`, dispatching attach, validation, and pixel reads through `SurfaceBuffer` while making `as_shm` return `Option<&ShmBuffer>`.
- **Why**: Nested Wayland compositors such as KWin 6.6.6 draw solid surfaces from single-pixel buffers scaled with `wp_viewport` and refuse to start without this global, and client buffer-kind choices must never panic the compositor.
- **Tradeoffs**: 32-bit channels round to 8 bits for rendering, and callers expecting `&Arc<ShmBuffer>` must handle `Option<&ShmBuffer>` returning `None` for non-SHM buffers.
- **Watch out**: Callers relying on `wl_shm`-only paths such as zero-copy mapping must branch cleanly on `as_shm()` returning `None` rather than assuming every `SurfaceBuffer` is SHM-backed.
- **Source**: 6e03a293

### D12: `wp_presentation` v2 tracks per-commit presentation feedback with supersession discarding

- **What**: `wp_presentation` v2 tags each applied surface state with `CompositorState::commit_seq` (exposed on `SceneSnapshot`) and queues `QueuedPresentationFeedback { id, commit_seq, superseded_at }` so `Compositor::frame_presented` reports `presented` (`CLOCK_MONOTONIC`, `KIND_VSYNC`, `sync_output`, `seq` 0) only for visible un-superseded updates (`superseded_at` absent or `> frame_seq`), discards overwritten cached sync-subsurface feedbacks in `merge_pending` via `SurfacePending::has_content_update` and all feedback while `set_presenting(false)` holds, requests VSync on feedback-only commits, and exits `frame_presented` early when `!presentation_pending()`.
- **Why**: Nested compositors such as KWin wait on `wp_presentation_feedback` to finish every output frame, requiring feedback to reflect real host presentation without misreporting updates superseded by later non-feedback or cached sync-subsurface commits or walking visible surfaces when idle.
- **Tradeoffs**: `seq` stays 0 without `HW_CLOCK`/`HW_COMPLETION`/`ZERO_COPY` flags, hosts must drive `set_presenting(true)` and `frame_presented` or clients only receive `discarded`, and each queued feedback carries an extra `Option<u64>` `superseded_at` field.
- **Watch out**: Any new visual field added to `SurfacePending` must also update `has_content_update` so cached synchronized-subsurface feedback is discarded on replacement, and hosts that compose without calling `frame_presented` will leave feedback queued per surface.
- **Source**: 380577fb, 2e32f806

### D13: `zwp_pointer_constraints_v1` and `zwp_relative_pointer_manager_v1` enforce visible lock/confinement and relative motion

- **What**: `state/seat.rs` stores double-buffered `PointerConstraintState` locks and confinements per client, activates at most one constraint on the focused surface or its nearest constrained `wl_subsurface` ancestor only while both surfaces are visible in `build_layers_with_keys()` (re-evaluated on motion, commit, and `reconcile_focus`), delivers relative deltas via `(rp_id, pointer_id)` pairs silenced on `wl_pointer.release`, clamps confined motion to the region, routes explicit lock-destroy `cursor_position_hint` warps through `host_pointer_pos = None` plus `move_pointer`, and reports unknown `lifetime` errors on `WL_DISPLAY_ID` (and duplicate constraints via `ERR_ALREADY_CONSTRAINED`).
- **Why**: Nested compositors such as KWin require both globals to start and offer pointer lock, while focus changes, window covering/unmaps, `cursor_position_hint` warps, error object IDs, and released `wl_pointer` handles must stay protocol-accurate.
- **Tradeoffs**: Relative motion emits host logical deltas with millisecond timestamps rather than raw hardware deltas, synchronized-subsurface constraint edits apply on that subsurface's own commit, compositor-initiated deactivation (focus loss or covering) skips `cursor_position_hint` warping, and `wanted_pointer_constraint` builds scene layers when a constraint is active or present on the focused client.
- **Watch out**: Android does not request OS pointer capture so locked clients receive motion only while the view gets pointer events, and clients expecting `cursor_position_hint` to warp on compositor-initiated deactivation (such as popup or dialog focus transitions) will keep the pre-lock cursor position.
- **Source**: a6e5dbc8, 5b595468

### D14: `BufferReleaseToken` adds a GPU-read state to defer superseded dma-buf release

- **What**: `BufferReleaseToken` uses a three-state `AtomicU8` (`pending`, `reading`, `released`) where `begin_gpu_read` marks an in-flight host GPU copy so a superseding commit releases only pending tokens (`claim_release_unless_reading`) and leaves in-flight dma-buf releases to the renderer's post-EGL-fence ack, while `wl_shm` tokens never enter `reading`.
- **Why**: Releasing a replaced dma-buf immediately on `wl_surface.commit` would let the guest overwrite memory still being read by an asynchronous host GPU copy.
- **Tradeoffs**: A superseded dma-buf receives `wl_buffer.release` slightly later than an equivalent `wl_shm` buffer.
- **Watch out**: Keep `begin_gpu_read` paired with renderer upload-ack release delivery so an in-flight dma-buf token cannot stall unreleased (covered by `release_waits_for_the_renderers_gpu_read`).
- **Source**: 1d0f939e

### D15: `zwp_linux_dmabuf_v1` rejects non-LINEAR modifiers with `INVALID_FORMAT`

- **What**: `zwp_linux_buffer_params_v1` validation rejects modifiers other than `DRM_FORMAT_MOD_LINEAR` with `INVALID_FORMAT` rather than `OUT_OF_BOUNDS`, accepting `DRM_FORMAT_MOD_INVALID` (implicit modifier) only for clients bound below version 4.
- **Why**: Under `zwp_linux_dmabuf_v1` v4 semantics, an unadvertised format/modifier pair is a format error (`INVALID_FORMAT`) rather than a geometry bounds error.
- **Tradeoffs**: None beyond strictly requiring explicit `DRM_FORMAT_MOD_LINEAR` on v4 binds instead of accepting `DRM_FORMAT_MOD_INVALID`.
- **Watch out**: None identified beyond keeping modifier validation aligned with the advertised format table if non-LINEAR modifiers are added later.
- **Source**: 1d0f939e

### D16: `zwp_linux_dmabuf_v1` cleanup tightens AHB layout checks, disconnect superseding, and dma-buf fuzzing

- **What**: `core/wayland` enforces `width <= desc_stride` in `ahb_layout_fits`, reuses `shm::bgra_to_rgba_in_place` in `DmaBufBuffer::read_full_rgba`, removes the `None => 0` sentinel in `handle_dmabuf_params` and unused `FrameUploads::add`, marks committed buffers superseded via `claim_release_unless_reading` in `disconnect_client`, shares `tests/common/mod.rs` (`fake_dmabuf` using `appine_hal::{page_size, unmap}`), and fixes `act_dmabuf` match-arm shadowing plus `(id, version)` and `EVT_CREATED` tracking in the stateful fuzzer.
- **Why**: Duplicated pixel loops and hardcoded 4096-byte test fixtures, shadowed fuzzer match arms and missing version gating starved adversarial `dmabuf_params` coverage, while `ahb_layout_fits` and `disconnect_client` needed tighter bounds and buffer-superseding cleanup.
- **Tradeoffs**: Changing `act_dmabuf` arm partitioning alters the `fuzz_layer_b_stateful_dmabuf` PRNG sequence while leaving `fuzz_layer_b_stateful_protocol` unchanged.
- **Watch out**: Removing `pub fn FrameUploads::add` assumes no external crate or host caller depends on it (verified workspace-wide).
- **Source**: 9c63d02b

### D17: `.agents/maps/wayland.md` stays a single condensed map rather than splitting across protocol and rendering

- **What**: Keep `wayland` as one single-file module map (full-refreshed and tightened in place from `34,171 B` to `29,506 B` / `64.0%` with 16/16 claims confirmed) rather than splitting protocol and compositor/rendering into child maps.
- **Why**: Internal `core/wayland` subsystems co-change at 71%–100%, so splitting would force routine protocol changes to consult multiple maps while in-place tightening recovers single-read headroom.
- **Tradeoffs**: Condenses per-request detail in `.agents/maps/wayland.md` to recover ~4.7 KB of headroom instead of introducing child maps.
- **Watch out**: Additional Wayland protocol extensions may push `.agents/maps/wayland.md` back toward the 75%–80% single-read budget band.
- **Source**: 00d2f8df

### D18: `wl_output.mode` clamps non-zero `refresh_mhz` to `i32::MAX` through shared `OutputConfig::with_refresh_mhz` and `send_output_mode_event`

- **What**: Clamp non-zero `refresh_mhz` to `i32::MAX as u32` in `OutputConfig::with_refresh_mhz`, `CompositorState::new`, `set_output`, `set_output_refresh_mhz`, and shared `ClientState::send_output_mode_event`, covered by `decode_output_modes`, `TestClient::bind_output`, and `output_refresh_rate_set_output_preservation_v1_and_clamping` in `core/wayland/tests/compositor.rs`.
- **Why**: Public Rust callers passing `refresh_mhz > i32::MAX` previously produced negative `wl_output.mode` wire values, while `set_output`/`set_output_refresh_mhz` and `EVT_MODE` encoding duplicated clamping and event serialization.
- **Tradeoffs**: Implausibly large `refresh_mhz` values clamp silently to `i32::MAX` (~2.14 MHz) instead of returning an error, matching existing non-fallible output setters.
- **Watch out**: Keep any new `wl_output.mode` emitters or constructors routed through `OutputConfig::with_refresh_mhz` and `send_output_mode_event` so wire values stay positive and `refresh_ns` math remains overflow-free.
- **Source**: 51a62378, 051fd4ef

### D19: Output rotation compositor tests reuse `decode_output_modes` and stay grouped with `wl_output` tests

- **What**: `output_rotation_updates_wl_output_mode_and_toplevel_configure` sits directly after `output_refresh_rate_set_output_preservation_v1_and_clamping` in `core/wayland/tests/compositor.rs`, reusing `decode_output_modes` and looping over both portrait and landscape dimensions with `MODE_FLAGS`.
- **Why**: Keeping `wl_output` tests grouped and sharing `decode_output_modes` removes duplicated inline decoders and copy-pasted portrait/landscape assertion blocks.
- **Tradeoffs**: Uses a compact loop-driven test structure with identical protocol coverage.
- **Watch out**: Keep new `wl_output` tests grouped alongside `output_refresh_rate_*` and `output_rotation_*` using `decode_output_modes` so mode-event assertions stay consistent.
- **Source**: e2494a45, 95e33df9

### D20: `CompositorState::touch_down` hides the cursor via `set_cursor_visible(false)` without clearing `pointer_focus`

- **What**: `CompositorState::touch_down` merges `self.set_cursor_visible(false)` after its finite-coordinate guard (leaving `pointer_focus` untouched), covered across fallback cursors, non-finite inputs, `pointer_motion_delta` restore, and `wl_pointer.set_cursor` layers in `touch_down_hides_cursor_and_requests_frame`.
- **Why**: Centralizing cursor-visibility transitions in `set_cursor_visible` removes duplicate state handling and closes test gaps around client cursor layers and non-finite touch coordinates.
- **Tradeoffs**: Leaving `pointer_focus` intact means a caller issuing `pointer_button` or `pointer_axis_frame` after `touch_down` without a prior `pointer_motion` keeps the cursor hidden.
- **Watch out**: Host frontends must emit `pointer_motion` (or `pointer_motion_delta`) before mouse button or wheel input if they expect the cursor to reappear after touch input.
- **Source**: 2cd8b814

### D21: `Compositor::has_vsync_work()` uses a shared zero-alloc `visit_visible_surfaces` visitor, `appine_hal::gettid()`, and `PresentTime::as_nanos()`

- **What**: `Compositor::has_vsync_work()` checks pending presentation feedback and visible frame callbacks under a single state lock via a shared const-generic `visit_visible_surfaces<SORT_POPUPS>` visitor (`SORT_POPUPS = true` for `visible_surface_keys()`, `false` for zero-allocation `has_pending_frame_callbacks()`), captures `worker_tid` with `appine_hal::gettid()`, and exposes saturating `PresentTime::as_nanos()`.
- **Why**: Per-VSync host queries must avoid repeated state-lock acquisitions, per-tick `Vec` allocations, raw `SYS_gettid` syscalls, duplicated visible-surface traversal logic, and manual sec/nsec math, while `worker_tid()` tests need bounded polling to avoid startup races.
- **Tradeoffs**: Uses a const-generic `visit_visible_surfaces` helper inside `state/scene_build.rs` so `visible_surface_keys()` preserves popup sorting while `has_pending_frame_callbacks()` avoids heap allocations.
- **Watch out**: Future changes to visible-surface rules (such as new window layers or visibility predicates) must stay centralized in `visit_visible_surfaces` so scene keys and VSync work checks remain synchronized.
- **Source**: 11984331, 6130b0d9

### D22: `reconcile_focus` emits `xdg_toplevel.configure` only when `STATE_ACTIVATED` changes via `ToplevelState::configured_active`

- **What**: `state/xdg.rs`, `state/scene_build.rs`, and `state/commit.rs` track `ToplevelState::configured_active: Option<bool>` (updated in `send_toplevel_configure` and cleared to `None` on null-buffer unmap) and replace unconditional `window_stack` reconfiguration in `reconcile_focus` with `CompositorState::reconfigure_toplevel_if_active_changed` (sharing `is_top_window`), verified by `focus_reconcile_reconfigures_only_toplevels_whose_active_state_changes` in `core/wayland/tests/compositor.rs`.
- **Why**: Because initial unmapped configures already grant `STATE_ACTIVATED`, unconditionally reconfiguring every `window_stack` entry on first map emitted a redundant `[STATE_MAXIMIZED, STATE_ACTIVATED]` configure that raced with immediate follow-up requests such as WLCS's `xdg_toplevel.set_fullscreen`.
- **Tradeoffs**: Adds one `Option<bool>` field per `ToplevelState` that must stay synchronized with every path that resets `xdg_surface` configure state.
- **Watch out**: Clients expecting an unconditional post-map configure despite unchanged size and states no longer receive one, and any future configure-reset path outside null-buffer unmap must also clear `configured_active`.
- **Source**: 7c279a48

## Superseded

- ~~Advertising minimal no-op `wl_data_device_manager` (v3) without `wl_data_offer` or clipboard bridging (`de5bb148`)~~ → replaced by **D2** in 23a6ba8d (2026-12-13, no SUPERSEDES declared)
- ~~Answering the newest queued `wp_presentation_feedback` per surface as `presented` without tracking superseding non-feedback or cached sync-subsurface commits (`380577fb`)~~ → replaced by **D12** in 2e32f806 (2026-12-23, no SUPERSEDES declared)
- ~~Keeping pointer constraints active across window switches/unmaps, warping `cursor_position_hint` directly on any unlock, raising unknown-lifetime errors on the constraint manager, and continuing relative motion after `wl_pointer.release` (`a6e5dbc8`)~~ → replaced by **D13** in 5b595468 (2026-12-23, no SUPERSEDES declared)
- ~~Duplicated visible-surface traversal helpers in `state/scene_build.rs` alongside `visible_surface_keys()` (`11984331`)~~ → replaced by **D21** in 6130b0d9 (2026-12-26)
