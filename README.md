# <img src="website/dist/favicon.svg" width="36" height="36" align="absmiddle" alt=""> Appine

Appine is a high-performance Linux environment for Android.

Install packages, edit code, and build projects on your phone or tablet without rooting it.

Alpine Linux comes bundled with the app. Debian is available from **Settings**.

**[Get Appine on Google Play](https://play.google.com/store/apps/details?id=io.github.mthli.appine)** · **[Download the APK from GitHub Releases](https://github.com/mthli/appine/releases)**

Requires Android 11 or later on a 64-bit ARM device.

## Features

<!-- The 128px dividers give all five columns the same minimum width on narrow screens. -->
<table>
  <tr>
    <td width="20%" align="center" valign="top">
      <a href="docs/screenshots/codex-cli.png"><img src="docs/screenshots/codex-cli.png" width="160" alt="Codex CLI open in the Appine project directory"></a>
      <hr width="128">
      <p>Use <strong>Codex CLI</strong> to work on a local project from your Android terminal.</p>
    </td>
    <td width="20%" align="center" valign="top">
      <a href="docs/screenshots/vim.png"><img src="docs/screenshots/vim.png" width="160" alt="Vim welcome screen in the second terminal tab"></a>
      <hr width="128">
      <p>Edit code and configuration files in <strong>Vim</strong>.</p>
    </td>
    <td width="20%" align="center" valign="top">
      <a href="docs/screenshots/languages.png"><img src="docs/screenshots/languages.png" width="160" alt="Version output for Python, Clang, Java, Node.js, Go, and Rust"></a>
      <hr width="128">
      <p>Run Python scripts, compile C and C++, or develop with Java, Node.js, Go, and Rust.</p>
    </td>
    <td width="20%" align="center" valign="top">
      <a href="docs/screenshots/docker.png"><img src="docs/screenshots/docker.png" width="160" alt="A running Nginx container serving its welcome page on port 8080"></a>
      <hr width="128">
      <p>Run <strong>Docker</strong> containers on your device, for example to host an Nginx web server.</p>
    </td>
    <td width="20%" align="center" valign="top">
      <a href="docs/screenshots/kitty-graphics.png"><img src="docs/screenshots/kitty-graphics.png" width="160" alt="Two landscape photos displayed inline by chafa"></a>
      <hr width="128">
      <p>View images in terminal programs that use the <strong>Kitty graphics protocol</strong>.</p>
    </td>
  </tr>
</table>

## Try Codex CLI

### Alpine Linux (default)

```sh
apk update
apk add nodejs npm
npm install -g @openai/codex
```

### Debian

```sh
apt update
apt install nodejs npm
npm install -g @openai/codex
```

## How it works

Modern Android blocks apps from executing binaries written to their data
directory, caps child processes with the phantom process killer, and restricts
Linux primitives such as hard links, `chown`, and namespaces. Google Play also
disallows directly executing downloaded binaries outside an interpreter or
virtual machine.

To work within those constraints without root, Appine runs unmodified ARM64
Linux binaries inside the Android app process. Its CPU engine translates ARM64
instructions into ARM64 code and uses an interpreter for instructions it does
not translate. A user-space kernel handles Linux system calls, processes,
filesystems, and namespaces.

## Performance

Appine offers three execution modes in **Settings**, letting you trade off
in-process translation against native CPU execution while keeping the same
user-space Linux kernel:

- **Tier 1 (default)** translates ARM64 code in-process with a software TLB and
  works on both 4 KiB and 16 KiB Android devices.
- **Tier 2 (Direct Arena, 4 KiB-page devices)** mirrors guest memory into a
  reserved host address window, cutting build and compute times by ~15–33%
  without spawning extra host processes.
- **Tier 3 (Native execution, 4 KiB and 16 KiB devices)** runs heavier binaries
  natively on the ARM64 CPU inside sandboxed (`seccomp-bpf`) helper processes
  while keeping lightweight shells and coreutils in Tier 1, bringing compute
  and C/C++ builds close to native speed while keeping Appine's advantage on
  shell spawning and filesystem-heavy commands.

Values below are relative to native ARM64 Linux (`1.0×`, lower is faster) in a
warm session on an 8-core ARM64 Linux VM (`scripts/bench-proot --tier2 --tier3`,
release build):

| Workload | Appine (Tier 1) | Appine (Tier 2) | Appine (Tier 3) | PRoot (`seccomp`, `-l`) |
|---|---:|---:|---:|---:|
| `gcc -O2` (`-j4`, 15 C files) | 2.8× | 2.1× | 1.0× | 1.0× |
| `go build` (cold build) | 2.6× | 2.0× | 2.1× | fails\* |
| `node` compute (V8 JIT) | 1.9× | 1.7× | 1.1× | 1.1× |
| `python3` sieve + JSON | 3.0× | 2.5× | 1.2× | 1.6× |
| `gzip` (16 MiB) | 1.7× | 1.4× | 1.7×† | 1.0× |
| `tar` + `cp -r` + `rm -rf` (1,023 files) | 2.5× | 2.4× | 2.5× | 25.8× |
| `git status` (1,023-file repo) | 1.8× | 1.9× | 3.7× | 22.4× |
| `find /usr -type f` | 1.1× | 1.2× | 1.2× | 37.9× |
| Shell spawning (`100× /bin/true`) | 1.5× | 1.4× | 1.5× | 3.9× |

On Tier 3, `gcc`, `lua`, `python3`, `node`, `sqlite`, and `java` run at
1.0–1.4× native speed, while shell pipelines, `find`, and `tar`/`cp`/`rm` stay
at Tier 1 speed because Tier 3's default `auto` policy keeps short-lived shells
and BusyBox utilities in-process (on Alpine, `gzip` is BusyBox, so it runs on
Tier 1 by default; forcing native execution gives `1.2×`, †). Short-lived
native commands such as `git status` pay a few milliseconds of helper-process
startup (`9.3 ms` vs `4.5 ms` on Tier 1), still ~6× faster than PRoot (`56.3 ms`).

PRoot is run with `seccomp` acceleration enabled and `-l` (`--link2symlink`),
matching Android usage where hard links are restricted. Because Appine runs as
a persistent app process on Android, warm in-session times reflect interactive
use; cold CLI startup adds ~15–17 ms to open the store. On narrower mobile
cores, Tier 1/2 translation overhead is slightly higher while Tier 3 avoids
translation altogether (and bounds its helper pool to stay well under Android's
phantom process limit); Android's `link2symlink`, SELinux, and phantom process
limits affect PRoot more heavily. See the
[PRoot benchmark report](docs/proot-benchmark.md) for methodology, full
results, and the `go build` failure note (\*).

## Development

- [Development guide](docs/development.md) for building the Android app and
  testing, benchmarking, and profiling the runtime.
- [Android build guide](android/README.md#building) for Android Studio setup,
  release builds, and device tests.
- [Architecture overview](docs/design/README.md#3-overall-architecture) and
  [module index](.agents/MODULES.md) for navigating the source.
- [Module maps](.agents/maps) for current behavior and tests, and
  [design decisions](.agents/decisions) for the reasoning behind changes.
- [Development milestones](docs/milestones.md) for earlier measurements and implementation history.
- Coding agents should start with [AGENTS.md](AGENTS.md).

## License

Appine is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).

Copyright (C) 2026 Matthew Lee.

Parts of the terminal line discipline in `core/kernel/src/tty.rs` are adapted from
Fuchsia's Starnix and remain under [The Fuchsia Authors' BSD-style license](android/licenses/fuchsia-LICENSE).

The Android app bundles third-party libraries, fonts, and system packages under their
respective licenses. Full notices are available in **Settings → Open source licenses**
and under [`android/app/src/main/assets/notices`](android/app/src/main/assets/notices).
