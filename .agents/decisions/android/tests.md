# Android instrumentation (android/tests) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/tests"`
>
> Last distilled: 2026-12-31 (HEAD = 71622d60)
>
> Decisions on android/tests made before it was split from android/native keep their `android/native` tags and live in `.agents/decisions/android/native.md`: D5, D8, the test portions of D9, D12–D14, D16, D19 and D23–D32.

## Constraint index (compressed active decisions)

> Full text of D2–D22: `git show f4e0c6b853eb42301ad847dd907cd4dc1ac38d83:.agents/decisions/android/tests.md`

- **D2** — `GpuTest` exercises packaged Alpine and Debian Venus+llvmpipe discovery, Venus-only `appine-gpu`, concurrent clients, and allocator/retirement worker teardown on peer death; keep llvmpipe in fixtures and note vendor-driver allocations are untracked (87c7d9db, 9cafc90b, e94c49df)
- **D3** — `MachineTest` and `LicenseTest` test offline Alpine OpenRC first-login (`osclock`), cache cleanup, user removal, and dependency-only upgrade migrations; verify Docker interoperability and custom `apk` sets separately (d0ff9a31, 7e85e8dc)
- **D4** — Non-GPU instrumentation tests pass `gpu = false` while `GpuTest` checks the default-off Settings toggle and restart against the real store and service (requires an unlocked screen; permanently unsupported hardware untested) (b605a0a3)
- **D5** — `MachineTest` verifies Alpine bash `.bashrc`/`/etc/skel` seeding across fresh imports and existing regular, homeless, symlinked-`.profile`, and `/bin/sh` accounts (verified on 4 KB API 36 only; 16 KB and live `TerminalService` upgrade untested) (9f3e93ed, 125f3d00)
- **D6** — Provider tests use isolated accounts and documents to verify invalid homes, noncanonical paths, and retired/alias grants while keeping an unaffected sibling control against overbroad revocation (6e9bd7a7, 68b70897)
- **D7** — Terminal input tests synchronize on visible session state via shared event fixtures for console ownership, focus, stale paste/clipboard controls, and IME composition, asserting both preedit and a single final write (6f2776f3, 3a90a0ef, d10f2973, 1dab8c16, ae1e05e0)
- **D8** — Import tests check publication only after stream close, race competing names, verify reset/cancellation survival, and preserve callback exception identity (f6a9510b, f495f2cc)
- **D9** — Setup tests edit account files in place and check failed rule refreshes, SIGINT, tarball cleanup, and JNI errno translation for both ordinary and missing-file errors (d5b808e8, 9b179de1)
- **D10** — Mirror-import tests inject completed and pending probe results with ordered console status reports to verify selection policy deterministically; Debian coverage requires its tarball and `network=true` (568b6a48)
- **D11** — Shell integration tests exercise real prompt boundaries across literal/symlinked directories, multiline zsh prompts, ash background output, and doas/overwritten PS1, checking post-command restore and sync-hold capture (4309ef58, acc5a7a0, 6e0c0f16)
- **D12** — Service and provider tests check large JNI directory listings, passwd-driven root changes, listen-event formatting/fallback, remapped-port notifications, and locked clipboard denial (heads-up display, vendor networks, and biometrics untested) (ae1e05e0, 58c1ea37, 118e3d96)
- **D13** — `StartConfigTest` (JVM `Harness`) and `MachineTest.degradedPerStartConfigAllowsExistingStoreToBoot` test fresh-import abort, degraded per-start steps, bridge closure, and symlink obstructions (instrumentation compile- and lint-checked only) (12ac97cf, f7d164db)
- **D14** — `MachineTest` verifies `StartPreparation` (`openRcDone == false`) while `StartConfigTest` (`FakeStoreAccess`) checks unchanged-asset skipping, upgrade rewrites, and obstructed marker fallback (instrumentation compile- and lint-checked only) (641769ab)
- **D15** — `TerminalResizeTest` keeps software `sameAs()` preview tests and adds `hardwareRecordingPopulatesAndRecoversAfterDiscard` for viewport `RenderNode` recording and discard recovery (display-list check only; compile- and lint-checked only) (e98ff62c)
- **D16** — `VtShellIntegrationTest.twoPhaseFrameCaptureHandlesSyncHoldAndConcurrentOutput` asserts incremental `dirty != DIRTY_FULL`/`rowCount < rows` after sync holds and tests the clean-frame `null` fast path (compile-checked only) (2f321b12, 0dbe5b03)
- **D17** — Package-source tests switch Alpine presets (preserving guest edits, symlinks, and deletions) and Debian source URIs in isolated stores; Debian requires its tarball and tests do not check live mirror reachability (b7f8f58f)
- **D18** — Bash history tests `SIGKILL` Bash in an isolated Alpine store, restart the guest, and recall the command with Up in a fresh login; app-level force-stop restoration needs separate verification (35c0736b)
- **D19** — `TerminalInputTest` covers mirrored `editable` IME shadow-buffer `replaceText` diffs, `setComposingRegion`, selection swipe-to-delete, surrogate pairs, CJK composition, key sync, and unsafe replacement confirmation (AVDs only; physical devices and third-party IMEs untested) (9de434e3)
- **D20** — `TerminalInputTest` and `SearchExtraKeysInstrumentedTest` verify default-off `englishKeyboard` persistence and `EditorInfo.hintLocales` without `IME_FLAG_FORCE_ASCII` (compile-checked only; real Gboard/CJK IME layouts need manual verification) (30970360)
- **D21** — `BackupUnitTest`, `TerminalServiceLifecycleTest`, and `BackupTest` cover atomic store swaps, wake locks, round-trip boot, rollback, Privacy/store-lock isolation, and `Notice.toast` flags (`Uri.fromFile` only; SAF, biometrics, and `Notice.toast` rendering untested) (7c8c57c9, 8ec2095f)
- **D22** — `AudioTest` covers offline device/teardown checks plus `network=true` Alpine ALSA (`aplay`/`amixer`/`sox`/`ffmpeg`, MMAP, mixing, `SIGKILL`) and PulseAudio suites; Bluetooth routes, lockscreen, Debian, and 16 KiB need separate checks and Alpine CLI strings may drift (314b2709)

## Active (full detail)

### D1: Android instrumentation has its own maintenance boundary

- **What**: android/tests owns instrumentation source and verification entry points, while runtime behavior and build configuration retain their existing owners.
- **Why**: The extracted subsystem needs a focused architecture reference with explicit integration boundaries.
- **Tradeoffs**: Pre-split decisions remain in the parent snapshot and related changes may require several maps.
- **Watch out**: The `2026-12-12` full source-verified refresh (`5980ca1d`) replaced the split-only baseline, though per-class test counts drift quickly and must stay synchronized as suites grow.
- **Source**: 60790c14; 39e55b4b; 5980ca1d

### D23: `DisplayTest` verifies Wayland rendering, input/IME, clipboard, scaling, privacy, and rootful Xwayland end to end

- **What**: `DisplayTest` checks default-off state, lazy `appine-gles` lifecycle, `profile.sh`/`appine-x11` setup, `SettingsActivity` toggles, `PixelCopy` rendering of `weston-simple-shm` and `foot` on Alpine (`network=true`) and Debian (`guiDebian=true`), live `foot` hardware keys/`zwp_text_input_v3` IME/extra keys/touchpad/Direct Touch, bidirectional clipboard/manual scaling/multi-window switcher/Privacy Mode, rootful `Xwayland`, and teardown waiting for `TerminalService.isIdle` (D28) and thread reclamation.
- **Why**: Real Wayland client rendering, input/IME routing, clipboard/privacy hardening, rootful X11 integration, and 4 KiB/16 KiB-page behavior cannot be established solely by headless Rust or JVM unit tests.
- **Tradeoffs**: Network-gated cases install Alpine/Debian packages on first run, share the app store for live `TerminalService` flows, and drive synthetic Android input events rather than physical peripherals or Gboard UI.
- **Watch out**: `debianFootAndWestonRenderPixels` switches the real app store to Debian (requiring Alpine switch-back afterward), mirror slowness or Alpine `Xwayland` package splits can disrupt runs, and physical mobile GPU drivers remain untested until real-device runs.
- **Source**: de5bb148, 9de424ff, 23a6ba8d, 984a1f99

### D24: Heavy desktop `DisplayTest` cases run under `guiHeavy=true` with optional `guestProxy` and `axis_stop` coverage

- **What**: Four `guiHeavy=true` + `network=true` `DisplayTest` cases exercise GTK3 `mousepad`/GTK4 `gtk4-demo`, `mpv`+ALSA, `appine-x11` (`openbox`/`xclock`/`xterm`), and native Wayland Firefox (including atomic `Native.displayPointerAxis` paired with `Native.displayPointerAxisStop`), supported by an optional `guestProxy` runner argument and shared `awaitDisplayActivity`/`closeWindowsAndAwaitExit` helpers.
- **Why**: Real desktop Wayland and X11 workloads need repeatable instrumentation verification—including live Firefox `wl_pointer.axis_stop` handling—without slowing down default `network=true` runs.
- **Tradeoffs**: Heavy regressions are detected only when `guiHeavy=true` is passed, first runs download large Alpine desktop trees, and Firefox `axis_stop` checks acceptance rather than asserting kinetic fling distance.
- **Watch out**: Upstream Alpine 3.24 package renames or renderer default changes (such as GTK4 or Firefox) can break `guiHeavy=true` runs independently of Appine changes, and kinetic scroll distance regressions are not caught by the bitmap-diff check alone.
- **Source**: d61dc77c, 6c2037fc

### D25: `DisplayTest` verifies Alpine `CHROMIUM_USER_FLAGS` export and override preservation

- **What**: `DisplayTest#lazyThreadLifecycleAndProfileEnv` asserts that sourcing `/etc/profile.d/appine.sh` exports `CHROMIUM_USER_FLAGS=--disable-gpu-sandbox` on Alpine and confirms a subshell with `CHROMIUM_USER_FLAGS='--custom'` preserves its pre-set value.
- **Why**: Instrumentation needs to verify both the default Alpine Chromium GPU-sandbox workaround and non-clobbering of user overrides in a real Alpine guest shell.
- **Tradeoffs**: Defers full end-to-end Chromium rendering checks (`DisplayTest#alpineChromiumWayland`) to a later phase rather than bundling them into this config change.
- **Watch out**: The updated `DisplayTest` was compile-checked only (`:app:compileDebugAndroidTestKotlin`) without an attached emulator or device, so runtime execution remains pending.
- **Source**: 0dec6ca9

### D26: `AudioTest` verifies ALSA capture nodes and `RECORD_AUDIO` open gating

- **What**: Extend `AudioTest.audioDevicesAndCleanShutdown` to assert `/dev/snd/pcmC0D0c`, `116:24`, `/proc/asound/card0/pcm0c/*`, and open results (`EACCES` vs. success) matching `MicrophonePermission.granted(context)`, and add `arecord -l` to `alpineAlsaPlaybackMixerConcurrentAndKill`.
- **Why**: Capture device nodes, sysfs/procfs entries, and live `RECORD_AUDIO` open gating require regression coverage alongside playback in `AudioTest`.
- **Tradeoffs**: Offline `AudioTest` adapts to the device's current grant state rather than toggling permissions via shell instrumentation, so end-to-end `arecord` capture still requires a `pm grant` run.
- **Watch out**: The updated `AudioTest` was compile- and lint-checked only (`compileDebugAndroidTestKotlin`, `lintDebug`) and still needs physical-device execution.
- **Source**: 4a106a98

### D27: `NativeExecTest` and `TierSettingsTest` verify Tier 3 in-APK native execution, 16 KiB `AT_PAGESZ`, and Tier 1 isolation

- **What**: `NativeExecTest` (using shared `checkedExec` and `NATIVE_ET_DYN_BASE_PREFIX` helpers with `try/finally` console cleanup and `Locale.ROOT` hex formatting) verifies zero extracted `.so` files in `nativeLibraryDir`, Tier 3 direct `Native.spawn` and shell execution (`APPINE_NATIVE_EXEC=1`/`0`/`auto`, Fast-SVC and `SIGSYS`), `< 256 GiB` `ET_DYN` mappings hiding `linker64`/APK/stub, strict forked child PID/PPID/mapping checks, host-matching native `AT_PAGESZ` versus DBT 4 KiB, an allocating `busybox awk` stress workload, and Tier 1 staying in DBT even with `APPINE_NATIVE_EXEC=1`, while `TierSettingsTest` covers Tier 3 normalization, UI helpers, and diagnostics formatting.
- **Why**: Seamless DBT fallback would let ordinary tests pass if in-APK `linker64` launch, 16 KiB page sizing, native `fork`, or Tier 1/Tier 3 separation regressed.
- **Tradeoffs**: Adds an isolated-store Alpine instrumentation test (~1 s on device) with two `Native.start`/`stop` cycles and depends on `busybox od` and `awk` remaining in the bundled Alpine rootfs fixture.
- **Watch out**: Hardened `NativeExecTest` passed on both a 4 KiB Android 16 phone (`SM-S9110`) and a 16 KiB Android 17 emulator (`Qenix_16K_API_37`), though the `9702ecdc` helper refactor was compile- and lint-checked only.
- **Source**: b06dc000, f3f7aafe, d6b72c7a, 5fbcb237, 9702ecdc

### D28: Live-service instrumentation teardown waits for `TerminalService.isIdle` before unbinding

- **What**: `DisplayTest.withBoundService` and `GpuTest.toggleRestartsKernel` poll `s.isIdle` for up to 35 s (above `SHUTDOWN_TIMEOUT = 30 s`) after `s.exitAll()` before calling `unbindService`.
- **Why**: `exitAll()` zeroes `machine` synchronously before asynchronous OpenRC shutdown finishes on `appine-worker`, causing early unbinds to overlap teardown with subsequent tests.
- **Tradeoffs**: Teardown blocks until full guest shutdown completes (~1–2 s normally) rather than returning immediately after `detach()`.
- **Watch out**: Back-to-back `DisplayTest` cases passed 3/3 on Samsung `SM-S9110`, while `GpuTest.toggleRestartsKernel` was compile- and lint-checked without on-device execution in that pass.
- **Source**: 984a1f99

### D29: `MachineTest` parameterizes core runs via `supportedTiers()` and adds five Tier 2 Direct Arena cases

- **What**: `MachineTest.kt` parameterizes `busyboxRunsUnderBothTiers`, `guestCpuTimeTracksRunningAndExitedThreads`, `bugsKillOnlyTheGuestProcess`, and `trimMemoryKeepsTheMachineWorking` over `supportedTiers()` and adds five `assumeTrue(Settings.isTier2Supported())`-gated tests covering Tier 2 Direct Arena layout, fork promotion, `trimMemory` wake-up, ART `libsigchain` isolation, and `.dbt` v4 persistence.
- **Why**: Previously `MachineTest.kt` exercised only Tier 0 and Tier 1, leaving Tier 2 Direct Arena behavior and ART signal-chaining isolation uncovered in Android instrumentation.
- **Tradeoffs**: Newly added Tier 2 instrumentation cases were initially compile- and unit-test checked locally (`compileDebugAndroidTestKotlin testDebugUnitTest`) pending physical 4 KiB ARM64 device runs.
- **Watch out**: Tier 2 cases are gated by `Settings.isTier2Supported()`, so 16 KiB hosts skip them cleanly while Tier 0/1 coverage remains unaffected.
- **Source**: 7e1ac748

### D30: `MachineTest` flushes the global `DbtSpace` pool and tests explicit `dbtCacheDir` persistence in `cacheDir`

- **What**: `MachineTest.withMachine` accepts an optional `dbtCacheDir: String? = null` parameter, and `tier2DbtCachePersistsAndReloadsAcrossRestarts` calls `Native.trimMemory` before both cold (`m1`) and warm (`m2`) runs while persisting and reloading v4 `.dbt` files in `File(context.cacheDir, "dbt-cache-tier2-test")` and asserting `<store>/dbt-cache` is not created.
- **Why**: Lingering pooled `busybox` `DbtSpace` entries from earlier Tier 2 tests in the same process previously prevented cold `.dbt` export, and Android instrumentation needed end-to-end verification of the explicit `Native.start(..., dbtCacheDir)` override.
- **Tradeoffs**: Adds two millisecond-scale `Native.trimMemory` calls inside the test and leaves the default `<store>/dbt-cache` JNI fallback covered only implicitly by other `MachineTest` cases.
- **Watch out**: `Native.trimMemory` clears the process-global `DbtSpace` pool for subsequent test methods, and the `cacheDir` override assertions were compiled and linted rather than run on physical ARM64 hardware in `768ab333`.
- **Source**: 424dafa8, 768ab333

### D31: Tier 3 instrumentation coverage spans `MachineTest`, `NativeExecTest`, `DisplayTest`, `GpuTest`, and `AudioTest`

- **What**: `MachineTest::supportedTiers()` and `trimMemoryKeepsTheMachineWorking()` add `Settings.isTier3Supported()`-gated Tier 3 runs (handling host `getconf PAGESIZE` in `busyboxRunsUnderBothTiers` and forcing `APPINE_NATIVE_EXEC=0` on `engine-fault` while running `kernel-panic`/`host-call` natively), `NativeExecTest` adds pool-saturation (`APPINE_NATIVE_ZYGOTE=0`, `APPINE_NATIVE_MAX_PROCS=2`), 64 KiB-aligned native `SIGSEGV`/`SIGILL` ART `libsigchain`, and concurrent fork + `Native.trimMemory` cases, and `DisplayTest` (`withBoundService` tier save/restore), `GpuTest`, and `AudioTest` share helper bodies for Tier 3 GUI, Venus, and ALSA coverage.
- **Why**: Relying on a single `NativeExecTest` method left multi-tier `MachineTest` checks, pool-saturation DBT fallback, native ART fault isolation, `trimMemory` recovery, and Wayland/Venus/ALSA zero-copy integration untested under Tier 3.
- **Tradeoffs**: Adds 9 `@Test` methods across five instrumentation classes (`165` -> `174`), increasing on-device test duration when `network=true`, `guiHeavy=true`, or `gpuDistro` are active.
- **Watch out**: All five modified instrumentation classes were initially compile- and unit-test checked locally (`:app:compileDebugAndroidTestKotlin :app:testDebugUnitTest`) and require physical 4 KiB, 16 KiB, and Android 17 device execution.
- **Source**: 53c44809

### D32: `NativeExecTest` hardens AVD `/proc/self/maps` and BusyBox scripts and adds stock Phantom Process Killer stress coverage

- **What**: `NativeExecTest.kt` tightens the sigreturn-stub check to `3ff8000000-`, replaces copied `slotprobe`/`nworker` BusyBox binaries and `head /proc/self/maps` with direct `APPINE_NATIVE_EXEC=1 /bin/busybox` invocations using shell built-in `IFS= read -r first < /proc/self/maps`, and adds `nativePhantomProcessBudgetUnderStockAndroidLimit` stressing default Android 16-slot pools with 24 concurrent workers across 3 waves.
- **Why**: Running `NativeExecTest` on real 4 KiB and 16 KiB Android 17 AVDs exposed false-positive `[vdso]` end-address substring matches, BusyBox `argv[0]` applet failures, `head` inspecting a child process rather than the shell, and missing coverage of Android's stock Phantom Process Killer budget.
- **Tradeoffs**: Pool-saturation and Phantom Process cases invoke `/bin/busybox` under `APPINE_NATIVE_EXEC=1` rather than copied non-blocklist binaries (leaving default `auto` routing covered by `/tmp/tac` in the first test).
- **Watch out**: Heavily loaded slow emulators may approach the 8 s wave readiness barrier or 120 s overall timeout across the three 24-worker waves.
- **Source**: 99145b23

## Superseded

- ~~Running `NativeExecTest` native checks under Tier 1 before Tier 3 existed (b06dc000)~~ → replaced by **D27** in d6b72c7a (2026-12-26, implicit refinement)
- ~~Waiting only for `machine == 0L` in `DisplayTest.withBoundService` teardown (D23 in part, de5bb148) and unbinding without an idle wait in `GpuTest.toggleRestartsKernel` (D4 in part, b605a0a3)~~ → replaced by **D28** in 984a1f99 (2026-12-26, implicit refinement)
- ~~Testing `MachineTest#tier2DbtCachePersistsAndReloadsAcrossRestarts` against `<store>/dbt-cache` without flushing the process-global `DbtSpace` pool (D29 in part, 7e1ac748)~~ → replaced by **D30** in 424dafa8 and 768ab333 (2026-12-29, implicit refinement)
- ~~Unhyphenated `3ff8000000` sigreturn-stub checks, copied BusyBox `slotprobe`/`nworker` binaries, and `head /proc/self/maps` in `NativeExecTest` (**D27**/**D31** in part, b06dc000, 53c44809)~~ → replaced by **D32** in 99145b23 (2026-12-30, implicit refinement)
