//! Native Execution Backend (`APPINE_NATIVE_EXEC=auto|1|0`, default `auto`).
//!
//! Reuses Appine's Rust `core/kernel` (VFS, FDs, pipes, sockets, procfs, signals, process tree)
//! while executing unmodified ARM64 Linux binaries natively inside a freestanding Bionic-free
//! static-PIE helper (`libappine_native_guest.so`) with IP-filtered stacked `seccomp-bpf`
//! (`SECCOMP_RET_TRAP` for `pc < 0x40_0000_0000`), load-time Fast-SVC trampoline rewriting, and
//! adaptive short-spin-then-futex shared-memory RPC.

use std::ffi::{CStr, CString, OsStr};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};

use appine_engine::{Cpu, CpuState, PAGE_SIZE};
use appine_hal::Event;

use crate::errno::Errno;
use crate::kernel::{Cx, Doing, Entry, Kernel, Shared, Tid};
use crate::loader::{self, Args, LoadError, NativeElfPlan, Prepared};
use crate::process::{Signal, Tier};
use crate::signal::{self, SigInfo, code};
use crate::syscall::{self, Flow};
use crate::task::{Task, TaskSync};

// ---- Shared ABI constants (must match core/kernel/native_guest/protocol.h) ----

const NATIVE_SHM_MAGIC: u32 = 0x4150_4E56;
const NATIVE_SHM_VERSION: u32 = 1;
const NATIVE_MAX_SLOTS: usize = 128;

pub(crate) const GUEST_VA_MIN: u64 = 0x0000_010000;
pub(crate) const GUEST_VA_LIMIT: u64 = 0x40_0000_0000;
pub(crate) const ET_DYN_BASE: u64 = 0x04_0000_0000;
pub(crate) const MMAP_FLOOR: u64 = 0x10_0000_0000;
const MMAP_TOP: u64 = 0x37_0000_0000;
pub(crate) const INTERP_BASE: u64 = 0x38_0000_0000;
pub(crate) const STACK_TOP: u64 = 0x3f_f000_0000;
pub(crate) const STACK_SIZE: u64 = 8 << 20;
pub(crate) const SIGRET_STUB_VA: u64 = 0x3f_f800_0000;

const SYS_RT_SIGRETURN: u64 = 139;
const HELPER_SO: &str = "libappine_native_guest.so";

const NATIVE_FD_SHM: RawFd = 3;
const NATIVE_FD_CTRL: RawFd = 4;

const SLOT_FREE: u32 = 0;
const SLOT_IDLE: u32 = 1;
const SLOT_REQ_READY: u32 = 2;
const SLOT_RESP_READY: u32 = 3;

const RPC_SYSCALL: u32 = 1;
const RPC_KICK: u32 = 2;
const RPC_FAULT: u32 = 3;
const RPC_VFORK_WAIT: u32 = 5;
const RPC_MAP_DONE: u32 = 7;

const ACT_RESUME: u32 = 1;
const ACT_EXIT_THREAD: u32 = 2;
const ACT_EXIT_GROUP: u32 = 3;
const ACT_MAP_FD: u32 = 4;
const ACT_MAP_ANON: u32 = 5;
const ACT_CLONE_THREAD: u32 = 6;
const ACT_FORK_PROC: u32 = 7;
const ACT_DELIVER_SIG: u32 = 8;
const ACT_SIGRETURN: u32 = 9;

const MAP_FD_FLAG_PINNED: u32 = 1 << 8;
const MAP_FD_FLAG_ACK_VA: u32 = 1 << 9;
const MAP_FD_FLAG_NO_REWRITE: u32 = 1 << 10;

pub(crate) const NATIVE_INLINE_IN_MAX: usize = 4096;
pub(crate) const NATIVE_INLINE_OUT_MAX: usize = 4096;
pub(crate) const NATIVE_INLINE_MAX_SLICES: usize = 4;
const INLINE_FLAG_OUT_VALID: u32 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct NativeInlineSlice {
    pub va: u64,
    pub off: u16,
    pub len: u16,
    pub _pad: u32,
}

/// Host-owned staging state for one native `RPC_SYSCALL`, populated from untrusted shared memory
/// once on RPC entry via [`SlotRef::load_inline_io`] and written back via
/// [`SlotRef::write_inline_out`] on `ACT_RESUME`.
///
/// Keeping both slice metadata and byte buffers in host-private memory eliminates shared-memory
/// TOCTOU and avoids creating `&[u8]` / `&mut [u8]` references over `MAP_SHARED` guest memory.
pub(crate) struct NativeInlineIo {
    pub(crate) in_cnt: u8,
    pub(crate) out_cap_cnt: u8,
    pub(crate) out_cnt: u8,
    pub(crate) out_used: u16,
    pub(crate) flush_fault: Option<Errno>,
    pub(crate) in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) in_buf: [u8; NATIVE_INLINE_IN_MAX],
    pub(crate) out_buf: [u8; NATIVE_INLINE_OUT_MAX],
}

impl Default for NativeInlineIo {
    fn default() -> Self {
        Self {
            in_cnt: 0,
            out_cap_cnt: 0,
            out_cnt: 0,
            out_used: 0,
            flush_fault: None,
            in_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_caps: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            in_buf: [0u8; NATIVE_INLINE_IN_MAX],
            out_buf: [0u8; NATIVE_INLINE_OUT_MAX],
        }
    }
}

impl NativeInlineIo {
    pub(crate) fn clear_all(&mut self) {
        self.in_cnt = 0;
        self.out_cap_cnt = 0;
        self.out_cnt = 0;
        self.out_used = 0;
        self.flush_fault = None;
    }

    pub(crate) fn clear_staged(&mut self) {
        self.out_cnt = 0;
        self.out_used = 0;
    }

    pub(crate) fn try_read(&self, addr: u64, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return false;
        }
        for s in &self.in_slices[..usize::from(self.in_cnt)] {
            if let Some(off) = addr.checked_sub(s.va).and_then(|d| usize::try_from(d).ok())
                && off
                    .checked_add(dst.len())
                    .is_some_and(|e| e <= usize::from(s.len))
            {
                let start = usize::from(s.off) + off;
                let end = start + dst.len();
                dst.copy_from_slice(&self.in_buf[start..end]);
                return true;
            }
        }
        false
    }

    pub(crate) fn try_stage_write(&mut self, addr: u64, data: &[u8]) -> bool {
        // Any write invalidates cached inline inputs so subsequent reads see fresh memory.
        self.in_cnt = 0;
        if self.out_cap_cnt == 0 || data.is_empty() {
            return false;
        }
        let covered = self.out_caps[..usize::from(self.out_cap_cnt)]
            .iter()
            .any(|c| {
                addr.checked_sub(c.va)
                    .and_then(|d| usize::try_from(d).ok())
                    .and_then(|off| off.checked_add(data.len()))
                    .is_some_and(|e| e <= usize::from(c.len))
            });
        if !covered {
            return false;
        }
        let used = usize::from(self.out_used);
        let Some(next_used) = used.checked_add(data.len()) else {
            return false;
        };
        if next_used > NATIVE_INLINE_OUT_MAX {
            return false;
        }
        if self.out_cnt > 0 {
            let last = &mut self.out_slices[usize::from(self.out_cnt - 1)];
            if last.va.checked_add(u64::from(last.len)) == Some(addr)
                && usize::from(last.off) + usize::from(last.len) == used
            {
                self.out_buf[used..next_used].copy_from_slice(data);
                last.len = (usize::from(last.len) + data.len()) as u16;
                self.out_used = next_used as u16;
                return true;
            }
        }
        if usize::from(self.out_cnt) >= NATIVE_INLINE_MAX_SLICES {
            return false;
        }
        self.out_buf[used..next_used].copy_from_slice(data);
        self.out_slices[usize::from(self.out_cnt)] = NativeInlineSlice {
            va: addr,
            off: used as u16,
            len: data.len() as u16,
            _pad: 0,
        };
        self.out_cnt += 1;
        self.out_used = next_used as u16;
        true
    }
}

struct InlineIoGuard<'a>(&'a Task);

impl Drop for InlineIoGuard<'_> {
    fn drop(&mut self) {
        self.0.native_inline_active.set(false);
    }
}

const BOOT_GO_FLAG_FAST_SVC: u32 = 1 << 0;

const BOOT_CMD_MAP_SEG: u32 = 1;
const BOOT_CMD_MAP_STACK: u32 = 2;
const BOOT_CMD_GO: u32 = 3;

const DEFAULT_MAX_NATIVE_PROCS: usize = 16;

/// Host Linux kernel page size (4 KiB, 16 KiB, or 64 KiB) used by the native helper.
#[inline]
pub(crate) fn host_page_size() -> u64 {
    let p = appine_hal::page_size() as u64;
    if p >= PAGE_SIZE && p.is_power_of_two() {
        p
    } else {
        PAGE_SIZE
    }
}

// Mask out BTI (bit 17), MTE (bit 18), and MTE3 (bit 22) from guest AT_HWCAP2 while preserving
// SME1 and all other hardware capabilities natively.
const HWCAP2_BTI: u64 = 1 << 17;
const HWCAP2_MTE: u64 = 1 << 18;
const HWCAP2_MTE3: u64 = 1 << 22;
const HWCAP2_MASK: u64 = HWCAP2_BTI | HWCAP2_MTE | HWCAP2_MTE3;

#[inline]
fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[inline]
fn last_errno(fallback: i32) -> Errno {
    Errno(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(fallback),
    )
}

fn create_ctrl_socketpair() -> Result<(OwnedFd, OwnedFd), Errno> {
    let mut pair = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(Errno::EAGAIN);
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) })
}

const AT_SYSINFO_EHDR: u64 = 33;
const AT_MINSIGSTKSZ: u64 = 51;
const AT_HWCAP: u64 = 16;
const AT_PAGESZ: u64 = 6;
const AT_CLKTCK: u64 = 17;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;
const AT_PLATFORM: u64 = 15;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct BootHello {
    magic: u32,
    version: u32,
    host_pid: i32,
    host_tid: i32,
    hwcap: u64,
    hwcap2: u64,
    host_vdso: u64,
    helper_base: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct BootMsg {
    cmd: u32,
    prot: u32,
    vaddr: u64,
    memsz: u64,
    file_off: u64,
    filesz: u64,
    aux0: u64,
    aux1: u64,
}

#[repr(C)]
struct NativeShmHeader {
    magic: u32,
    version: u32,
    max_slots: u32,
    id_valid: AtomicU32,
    ids: [AtomicU32; 6],
    reserved: [u64; 3],
}

#[repr(C)]
struct NativeSlot {
    state: AtomicU32,
    host_wait: AtomicU32,
    guest_wait: AtomicU32,
    op: u32,
    action: u32,
    aux_u32: u32,
    host_tid: AtomicI32,
    guest_tid: i32,
    nr: u64,
    ret: u64,
    _pad0: [u64; 2],

    args: [u64; 6],
    aux0: u64,
    aux1: u64,

    aux2: u64,
    aux3: u64,
    aux4: u64,
    aux5: u64,
    pc: u64,
    sp: u64,
    tpidr: u64,
    pstate: u64,

    x: [u64; 31],
    fpcr: u32,
    fpsr: u32,
    regs_valid: u32,
    _pad1: u32,
    _align_v: u64,
    v: [u64; 64],
    _pad2: [u64; 6],

    inline_in_cnt: u8,
    inline_out_cap_cnt: u8,
    inline_out_cnt: u8,
    _pad_inline0: u8,
    inline_flags: u32,
    inline_in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    _pad_inline1: [u8; 56],
    inline_in: [u8; NATIVE_INLINE_IN_MAX],
    inline_out: [u8; NATIVE_INLINE_OUT_MAX],
}

#[repr(C)]
struct NativeShm {
    hdr: NativeShmHeader,
    slots: [NativeSlot; NATIVE_MAX_SLOTS],
}

const _: () = assert!(std::mem::size_of::<NativeShmHeader>() == 64);
const _: () = assert!(std::mem::size_of::<NativeInlineSlice>() == 16);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in_cnt) == 1024);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in_slices) == 1032);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out_caps) == 1096);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out_slices) == 1160);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in) == 1280);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out) == 5376);
const _: () = assert!(std::mem::size_of::<NativeSlot>() == 9472);
const _: () = assert!(std::mem::size_of::<BootHello>() == 48);
const _: () = assert!(std::mem::size_of::<BootMsg>() == 56);

// ---- Global native backend state ----

static ACTIVE_PROCS: AtomicUsize = AtomicUsize::new(0);
static HOST_HWCAP: AtomicU64 = AtomicU64::new(0);
static HOST_HWCAP2: AtomicU64 = AtomicU64::new(0);

/// Returns the real host `AT_HWCAP` observed from a spawned native helper (falls back to host
/// `getauxval` or engine `guest_hwcap`).
pub(crate) fn host_hwcap() -> u64 {
    let cached = HOST_HWCAP.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v = unsafe { libc::getauxval(libc::AT_HWCAP) };
        if v != 0 {
            HOST_HWCAP.store(v, Ordering::Relaxed);
            return v;
        }
    }
    appine_engine::guest_hwcap()
}

/// Returns the real host `AT_HWCAP2` (with BTI/MTE masked off, SME1 preserved).
pub(crate) fn host_hwcap2() -> u64 {
    let cached = HOST_HWCAP2.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v = unsafe { libc::getauxval(libc::AT_HWCAP2) } & !HWCAP2_MASK;
        if v != 0 {
            HOST_HWCAP2.store(v, Ordering::Relaxed);
            return v;
        }
    }
    appine_engine::guest_hwcap2()
}

/// `APPINE_NATIVE_EXEC` mode:
/// - `Auto` (`auto`, default): run compute, compiler, runtime, and GUI ELFs natively within
///   `APPINE_NATIVE_MAX_PROCS` while keeping lightweight shells, coreutils, and system/session
///   plumbing daemons in DBT.
/// - `Always` (`1`, `true`, `on`, `all`): run all eligible processes natively within
///   `APPINE_NATIVE_MAX_PROCS`.
/// - `Disabled` (`0`, `false`, `off`, `disabled`): force pure DBT execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeMode {
    Disabled,
    Always,
    Auto,
}

fn resolve_env_with_host<T>(
    envp: &[Vec<u8>],
    prefix: &[u8],
    host_val: Option<&[u8]>,
    parse: fn(&[u8]) -> Option<T>,
    default: T,
) -> T {
    let mut found = None;
    for entry in envp {
        if let Some(val) = entry.strip_prefix(prefix) {
            found = parse(val);
        }
    }
    if let Some(v) = found {
        return v;
    }
    if let Some(v) = host_val.and_then(parse) {
        return v;
    }
    default
}

fn resolve_env<T>(
    envp: &[Vec<u8>],
    var_name: &str,
    prefix: &[u8],
    parse: fn(&[u8]) -> Option<T>,
    default: T,
) -> T {
    let host = std::env::var_os(var_name);
    resolve_env_with_host(
        envp,
        prefix,
        host.as_deref().map(OsStr::as_encoded_bytes),
        parse,
        default,
    )
}

fn parse_mode(val: &[u8]) -> Option<NativeMode> {
    let val = val.strip_suffix(b"\0").unwrap_or(val).trim_ascii();
    if val == b"1"
        || val.eq_ignore_ascii_case(b"true")
        || val.eq_ignore_ascii_case(b"on")
        || val.eq_ignore_ascii_case(b"all")
    {
        Some(NativeMode::Always)
    } else if val == b"0"
        || val.eq_ignore_ascii_case(b"false")
        || val.eq_ignore_ascii_case(b"off")
        || val.eq_ignore_ascii_case(b"disabled")
    {
        Some(NativeMode::Disabled)
    } else if val.eq_ignore_ascii_case(b"auto") {
        Some(NativeMode::Auto)
    } else {
        None
    }
}

fn parse_toggle(val: &[u8]) -> Option<bool> {
    match parse_mode(val) {
        Some(NativeMode::Always) => Some(true),
        Some(NativeMode::Disabled) => Some(false),
        _ => None,
    }
}

#[cfg(test)]
fn mode_for_envp_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> NativeMode {
    resolve_env_with_host(
        envp,
        b"APPINE_NATIVE_EXEC=",
        host_val,
        parse_mode,
        NativeMode::Auto,
    )
}

/// Resolves `APPINE_NATIVE_EXEC` from guest `envp` (or host env override when guest `envp` does
/// not explicitly set a non-empty value). Defaults to `NativeMode::Auto`.
fn mode_for_envp(envp: &[Vec<u8>]) -> NativeMode {
    resolve_env(
        envp,
        "APPINE_NATIVE_EXEC",
        b"APPINE_NATIVE_EXEC=",
        parse_mode,
        NativeMode::Auto,
    )
}

#[cfg(test)]
fn fast_svc_enabled_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> bool {
    resolve_env_with_host(
        envp,
        b"APPINE_NATIVE_FAST_SVC=",
        host_val,
        parse_toggle,
        true,
    )
}

/// Whether Phase 2 Fast-SVC load-time ELF `.text` rewriting is enabled (default `true`; set
/// `APPINE_NATIVE_FAST_SVC=0` to force `SIGSYS`-only mode for A/B benchmarking or debugging).
pub(crate) fn fast_svc_enabled(envp: &[Vec<u8>]) -> bool {
    resolve_env(
        envp,
        "APPINE_NATIVE_FAST_SVC",
        b"APPINE_NATIVE_FAST_SVC=",
        parse_toggle,
        true,
    )
}

/// In `APPINE_NATIVE_EXEC=auto`, keep tiny shells, short-lived coreutils, and background
/// init/container/session plumbing daemons in DBT so the `APPINE_NATIVE_MAX_PROCS` helper pool is
/// reserved for compilers, language runtimes, benchmarks, and Wayland/Vulkan/GUI applications.
fn is_auto_eligible(exe_path: &[u8]) -> bool {
    let base = exe_path.rsplit(|&b| b == b'/').next().unwrap_or(exe_path);
    if base.is_empty() {
        return false;
    }
    const LIGHTWEIGHT: &[&[u8]] = &[
        // Shells and multi-call shell binaries
        b"sh",
        b"dash",
        b"ash",
        b"bash",
        b"zsh",
        b"fish",
        b"csh",
        b"tcsh",
        b"ksh",
        b"busybox",
        b"toybox",
        // Trivial coreutils, text/file filters, and short-lived procps/util-linux commands
        b"env",
        b"true",
        b"false",
        b"echo",
        b"printf",
        b"cat",
        b"ls",
        b"dir",
        b"vdir",
        b"mkdir",
        b"rm",
        b"rmdir",
        b"cp",
        b"mv",
        b"chmod",
        b"chown",
        b"chgrp",
        b"ln",
        b"touch",
        b"mktemp",
        b"install",
        b"sync",
        b"dd",
        b"stat",
        b"readlink",
        b"realpath",
        b"dirname",
        b"basename",
        b"sed",
        b"awk",
        b"mawk",
        b"gawk",
        b"grep",
        b"egrep",
        b"fgrep",
        b"cut",
        b"tr",
        b"head",
        b"tail",
        b"wc",
        b"sort",
        b"uniq",
        b"tee",
        b"xargs",
        b"find",
        b"diff",
        b"cmp",
        b"comm",
        b"paste",
        b"join",
        b"fold",
        b"fmt",
        b"nl",
        b"od",
        b"hexdump",
        b"xxd",
        b"test",
        b"[",
        b"expr",
        b"seq",
        b"yes",
        b"date",
        b"sleep",
        b"timeout",
        b"watch",
        b"nice",
        b"nohup",
        b"setsid",
        b"flock",
        b"id",
        b"whoami",
        b"groups",
        b"uname",
        b"hostname",
        b"nproc",
        b"pwd",
        b"tty",
        b"stty",
        b"clear",
        b"tput",
        b"reset",
        b"ps",
        b"pgrep",
        b"pkill",
        b"kill",
        b"killall",
        b"pidof",
        b"which",
        b"whereis",
        b"getent",
        b"mount",
        b"umount",
        b"mountpoint",
        b"ip",
        b"ss",
        b"chroot",
        b"nsenter",
        b"unshare",
        // Init, login/auth wrappers, and system/container plumbing daemons
        b"init",
        b"openrc",
        b"openrc-init",
        b"openrc-run",
        b"openrc-shutdown",
        b"supervise-daemon",
        b"start-stop-daemon",
        b"rc-service",
        b"rc-status",
        b"agetty",
        b"getty",
        b"login",
        b"su",
        b"sudo",
        b"doas",
        b"runuser",
        b"dbus-daemon",
        b"dbus-launch",
        b"dbus-run-session",
        b"dbus-broker",
        b"dbus-broker-launch",
        b"systemd",
        b"udevd",
        b"syslogd",
        b"klogd",
        b"udhcpc",
        b"cron",
        b"crond",
        b"sshd",
        b"sftp-server",
        b"ssh-agent",
        b"gpg-agent",
        b"docker",
        b"dockerd",
        b"docker-init",
        b"docker-proxy",
        b"containerd",
        b"runc",
        b"crun",
        b"conmon",
        b"podman",
        b"bwrap",
        // Idle desktop session, portal, accessibility, and audio plumbing daemons
        b"dconf-service",
        b"gvfsd",
        b"pipewire",
        b"pipewire-pulse",
        b"wireplumber",
        b"pulseaudio",
        b"xdg-desktop-portal",
        b"xdg-document-portal",
        b"xdg-permission-store",
        b"at-spi-bus-launcher",
        b"at-spi2-registryd",
        b"startplasma-wayland",
        b"plasma_session",
        b"kwin_wayland_wrapper",
        b"kded5",
        b"kded6",
        b"ksmserver",
        b"kglobalacceld",
        b"kactivitymanagerd",
        b"ksecretd",
        b"kwalletd5",
        b"kwalletd6",
        b"kscreen_backend_launcher",
        b"kaccess",
        b"kclockd",
        b"org_kde_powerdevil",
        b"gmenudbusmenuproxy",
        b"xembedsniproxy",
        b"ksystemstats",
        b"kiod5",
        b"kiod6",
        b"kioworker",
        b"baloo_file",
        b"baloo_file_extractor",
        b"polkit-kde-authentication-agent-1",
        b"polkitd",
        b"udisksd",
        b"geoclue",
        b"fusermount3",
    ];
    if LIGHTWEIGHT.contains(&base) {
        return false;
    }
    if base == b"agent"
        && exe_path
            .windows(b"/geoclue-".len())
            .any(|w| w == b"/geoclue-")
    {
        return false;
    }
    const LIGHTWEIGHT_PREFIXES: &[&[u8]] = &[
        b"systemd-",
        b"containerd-shim",
        b"gvfsd-",
        b"xdg-desktop-portal-",
        b"at-spi",
    ];
    if LIGHTWEIGHT_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return false;
    }
    true
}

/// Returns true only for libc and dynamic-linker shared objects where syscall wrappers live.
/// Other shared libraries skip load-time `.text` `svc #0` scanning; `seccomp-bpf` stays 100%
/// armed as fallback for any rare inline `svc #0`.
pub(crate) fn should_scan_fast_svc_lib(path: Option<&[u8]>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    base.starts_with(b"libc.so")
        || (base.starts_with(b"libc-") && base.ends_with(b".so"))
        || base.starts_with(b"ld-linux")
        || base.starts_with(b"ld-musl")
        || base.starts_with(b"libpthread.so")
}

fn parse_max_procs(val: &[u8]) -> Option<usize> {
    let val = val.strip_suffix(b"\0").unwrap_or(val).trim_ascii();
    std::str::from_utf8(val).ok()?.parse::<usize>().ok()
}

#[cfg(test)]
fn max_native_procs_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> usize {
    resolve_env_with_host(
        envp,
        b"APPINE_NATIVE_MAX_PROCS=",
        host_val,
        parse_max_procs,
        DEFAULT_MAX_NATIVE_PROCS,
    )
}

fn max_native_procs(envp: &[Vec<u8>]) -> usize {
    resolve_env(
        envp,
        "APPINE_NATIVE_MAX_PROCS",
        b"APPINE_NATIVE_MAX_PROCS=",
        parse_max_procs,
        DEFAULT_MAX_NATIVE_PROCS,
    )
}

/// Race-free reservation of one active native helper slot against `APPINE_NATIVE_MAX_PROCS`.
/// Dropping without calling `commit()` automatically releases the slot.
pub(crate) struct ProcReservation {
    cap: usize,
    committed: bool,
}

impl ProcReservation {
    fn try_acquire(cap: usize) -> Option<Self> {
        if cap == 0 {
            ACTIVE_PROCS.fetch_add(1, Ordering::AcqRel);
            return Some(Self {
                cap,
                committed: false,
            });
        }
        let mut cur = ACTIVE_PROCS.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return None;
            }
            match ACTIVE_PROCS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        cap,
                        committed: false,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn cap(&self) -> usize {
        self.cap
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ProcReservation {
    fn drop(&mut self) {
        if !self.committed {
            ACTIVE_PROCS.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn helper_path_anchor() {}

const ANDROID_LINKER64: &CStr = c"/system/bin/linker64";

/// How to `execve` `libappine_native_guest.so`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperLaunch {
    /// Direct `execve(exe, [exe, NULL], envp)` for an extracted or host-filesystem binary.
    Direct { exe: CString },
    /// In-APK launch via `/system/bin/linker64 <apk>!/lib/<abi>/libappine_native_guest.so` when
    /// `jniLibs.useLegacyPackaging = false` stores native libraries uncompressed inside the APK.
    AndroidLinker { linker: CString, target: CString },
}

/// Derives the sibling `libappine_native_guest.so` path or `<apk>!/<entry>` spec from the
/// `dladdr` `dli_fname` of `libappine.so`.
fn sibling_helper_spec(so_path: &str) -> Option<String> {
    if let Some((apk, entry)) = so_path.split_once("!/") {
        if apk.is_empty() {
            return None;
        }
        return match entry.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => Some(format!("{apk}!/{dir}/{HELPER_SO}")),
            _ => Some(format!("{apk}!/{HELPER_SO}")),
        };
    }
    if so_path.ends_with(".apk") {
        return Some(format!("{so_path}!/lib/arm64-v8a/{HELPER_SO}"));
    }
    Path::new(so_path)
        .parent()?
        .join(HELPER_SO)
        .to_str()
        .map(str::to_owned)
}

fn resolve_helper_spec_with(
    spec: &str,
    linker_path: &CStr,
    mut access_ok: impl FnMut(&CStr, libc::c_int) -> bool,
) -> Option<HelperLaunch> {
    if spec.is_empty() {
        return None;
    }
    if let Some((apk, entry)) = spec.split_once("!/") {
        if apk.is_empty() || entry.is_empty() {
            return None;
        }
        let apk_c = CString::new(apk).ok()?;
        let target = CString::new(spec).ok()?;
        if access_ok(&apk_c, libc::R_OK) && access_ok(linker_path, libc::X_OK) {
            return Some(HelperLaunch::AndroidLinker {
                linker: linker_path.to_owned(),
                target,
            });
        }
        return None;
    }
    let exe = CString::new(spec).ok()?;
    access_ok(&exe, libc::X_OK).then_some(HelperLaunch::Direct { exe })
}

fn resolve_helper_spec(spec: &str) -> Option<HelperLaunch> {
    resolve_helper_spec_with(spec, ANDROID_LINKER64, |path, mode| unsafe {
        libc::access(path.as_ptr(), mode) == 0
    })
}

/// Resolves the launch target for `libappine_native_guest.so`.
/// When `override_path` is provided (via `--native-guest` / `MachineOptions::native_guest`),
/// only that path or `<apk>!/<entry>` spec is validated (no fallback to auto-discovery).
/// Otherwise discovers the sibling `libappine_native_guest.so` beside the loaded host library
/// via `dladdr` (supporting both uncompressed `<apk>!/lib/<abi>/libappine_native_guest.so` via
/// `/system/bin/linker64` and extracted filesystem paths).
pub(crate) fn resolve_helper_launch(override_path: Option<&Path>) -> Option<HelperLaunch> {
    if let Some(p) = override_path {
        return p.to_str().and_then(resolve_helper_spec);
    }
    // Discover the APK or nativeLibraryDir containing this loaded library.
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    if unsafe { libc::dladdr(helper_path_anchor as *const libc::c_void, &mut info) } != 0
        && !info.dli_fname.is_null()
        && let Ok(so_path) = unsafe { CStr::from_ptr(info.dli_fname) }.to_str()
        && let Some(spec) = sibling_helper_spec(so_path)
    {
        return resolve_helper_spec(&spec);
    }
    None
}

/// Whether this host supports Tier 3 (`Tier::Native`) with the auto-discovered helper beside the
/// host library (for example `libappine_native_guest.so` packaged alongside `libappine.so`).
pub fn is_supported() -> bool {
    cfg!(target_arch = "aarch64")
        && appine_engine::Dbt::is_supported()
        && resolve_helper_launch(None).is_some()
}

/// Checks whether a given `execve` or `Machine::spawn` should launch under Tier 3
/// (`Tier::Native`) and atomically reserves a slot in the bounded helper pool (returning `None`
/// for seamless Tier 1 DBT fallback).
pub(crate) fn reserve_for_exec(
    tier: Tier,
    helper: Option<&Arc<HelperLaunch>>,
    envp: &[Vec<u8>],
    exe_path: &[u8],
    task: Option<&Task>,
) -> Option<(ProcReservation, Arc<HelperLaunch>)> {
    if !tier.uses_native() {
        return None;
    }
    let helper = helper?.clone();
    match mode_for_envp(envp) {
        NativeMode::Disabled => return None,
        NativeMode::Always => {}
        NativeMode::Auto => {
            if !is_auto_eligible(exe_path) {
                return None;
            }
        }
    }
    if let Some(task) = task
        && (crate::ptrace::traced(task) || task.seccomp_on.load(Ordering::Relaxed))
    {
        return None;
    }
    let cap = max_native_procs(envp);
    let Some(reservation) = ProcReservation::try_acquire(cap) else {
        crate::debug::log(format_args!(
            "native_exec: active cap ({cap}) reached; falling back to DBT"
        ));
        return None;
    };
    Some((reservation, helper))
}

/// Sends `SIGUSR2` to a native helper thread to interrupt user code or host futex/sleep.
pub(crate) fn kick_thread(host_pid: i32, host_tid: i32) {
    if host_pid > 0 && host_tid > 0 {
        unsafe {
            libc::syscall(libc::SYS_tgkill, host_pid, host_tid, libc::SIGUSR2);
        }
    }
}

// ---- Cross-process guest memory access (process_vm_readv / process_vm_writev) ----

#[inline]
fn check_guest_va_range(addr: u64, len: usize) -> Result<(), Errno> {
    let len = len as u64;
    if addr >= GUEST_VA_LIMIT || len > GUEST_VA_LIMIT - addr {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

pub(crate) fn vm_read(host_pid: i32, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
    check_guest_va_range(addr, dst.len())?;
    if dst.is_empty() {
        return Ok(());
    }
    let mut done = 0usize;
    while done < dst.len() {
        let local = libc::iovec {
            iov_base: dst[done..].as_mut_ptr().cast(),
            iov_len: dst.len() - done,
        };
        let remote = libc::iovec {
            iov_base: addr.checked_add(done as u64).ok_or(Errno::EFAULT)? as *mut libc::c_void,
            iov_len: dst.len() - done,
        };
        let n = unsafe { libc::process_vm_readv(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return Err(Errno::EFAULT);
        }
        done += n as usize;
    }
    Ok(())
}

pub(crate) fn vm_write(host_pid: i32, addr: u64, data: &[u8]) -> Result<(), Errno> {
    check_guest_va_range(addr, data.len())?;
    if data.is_empty() {
        return Ok(());
    }
    let mut done = 0usize;
    while done < data.len() {
        let local = libc::iovec {
            iov_base: data[done..].as_ptr().cast_mut().cast(),
            iov_len: data.len() - done,
        };
        let remote = libc::iovec {
            iov_base: addr.checked_add(done as u64).ok_or(Errno::EFAULT)? as *mut libc::c_void,
            iov_len: data.len() - done,
        };
        let n = unsafe { libc::process_vm_writev(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return Err(Errno::EFAULT);
        }
        done += n as usize;
    }
    Ok(())
}

fn vm_read_cstr_chunks(
    host_pid: i32,
    addr: u64,
    max: usize,
    mut on_chunk: impl FnMut(&[u8]) -> Result<bool, Errno>,
) -> Result<bool, Errno> {
    let mut total = 0usize;
    let mut cur = addr;
    let mut page_buf = [0u8; PAGE_SIZE as usize];
    loop {
        if cur >= GUEST_VA_LIMIT {
            return Err(Errno::EFAULT);
        }
        let avail = (GUEST_VA_LIMIT - cur) as usize;
        let chunk = ((PAGE_SIZE - cur % PAGE_SIZE) as usize).min(avail);
        vm_read(host_pid, cur, &mut page_buf[..chunk])?;
        let bytes = &page_buf[..chunk];
        if let Some(n) = bytes.iter().position(|&b| b == 0) {
            total += n;
            if total > max {
                return Err(Errno::ENAMETOOLONG);
            }
            return on_chunk(&bytes[..n]);
        }
        total += chunk;
        if total > max {
            return Err(Errno::ENAMETOOLONG);
        }
        if !on_chunk(bytes)? {
            return Ok(false);
        }
        cur = cur.checked_add(chunk as u64).ok_or(Errno::EFAULT)?;
    }
}

pub(crate) fn vm_read_cstr_into(
    host_pid: i32,
    addr: u64,
    buf: &mut [u8],
    max: usize,
) -> Result<Option<usize>, Errno> {
    let mut out_len = 0usize;
    let fitted = vm_read_cstr_chunks(host_pid, addr, max, |bytes| {
        let next = out_len + bytes.len();
        if next > buf.len() {
            return Ok(false);
        }
        buf[out_len..next].copy_from_slice(bytes);
        out_len = next;
        Ok(true)
    })?;
    Ok(fitted.then_some(out_len))
}

pub(crate) fn vm_read_cstr(host_pid: i32, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    vm_read_cstr_chunks(host_pid, addr, max, |bytes| {
        out.extend_from_slice(bytes);
        Ok(true)
    })?;
    Ok(out)
}

// ---- Low-level futex & SCM_RIGHTS helpers ----

fn futex_wake(addr: &AtomicU32, n: i32) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr as *const AtomicU32,
            libc::FUTEX_WAKE,
            n,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0u32,
        );
    }
}

fn send_ctrl_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<(), Errno> {
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    let iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cbuf = CmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fd_bytes = std::mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
        assert!(space <= cbuf.0.len());
        msg.msg_control = cbuf.0.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        unsafe {
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cm), fd_bytes);
        }
    }

    loop {
        let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
        if n == payload.len() as isize {
            return Ok(());
        }
        if n < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        return Err(Errno::EIO);
    }
}

/// Duplicates `host_fd` into a `CLOEXEC` `OwnedFd` suitable for passing to the helper via
/// `ACT_MAP_FD`. When `readonly_only` is true (read-only or write-sealed `MAP_SHARED`), ensures
/// the returned FD is opened `O_RDONLY` (reopening `/proc/self/fd/<fd>` if needed) so helper-local
/// `mprotect(PROT_WRITE)` cannot escalate `VM_MAYWRITE`.
fn dup_for_map(host_fd: RawFd, readonly_only: bool) -> Result<OwnedFd, Errno> {
    if readonly_only {
        let fl = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
        if fl < 0 {
            return Err(Errno::EBADF);
        }
        if (fl & libc::O_ACCMODE) != libc::O_RDONLY {
            let path = format!("/proc/self/fd/{host_fd}\0");
            let ro = unsafe { libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if ro >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(ro) });
            }
            return Err(Errno::EACCES);
        }
    }
    let duped = unsafe { libc::fcntl(host_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(last_errno(libc::EMFILE));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn recv_ctrl_exact(sock: RawFd, dst: &mut [u8]) -> Result<(), Errno> {
    let iov = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
        if n == dst.len() as isize {
            return Ok(());
        }
        if n < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        return Err(Errno::EIO);
    }
}

// ---- Shared memory allocation ----

struct ShmMapping {
    fd: OwnedFd,
    ptr: NonNull<NativeShm>,
    map_len: usize,
}

unsafe impl Send for ShmMapping {}
unsafe impl Sync for ShmMapping {}

#[inline]
unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    let mut i = 0usize;
    let len = dst.len();
    let dst_ptr = dst.as_mut_ptr();
    if ((src as usize) | (dst_ptr as usize)) & 7 == 0 {
        while i + 8 <= len {
            let w = unsafe { src.add(i).cast::<u64>().read_volatile() };
            unsafe { dst_ptr.add(i).cast::<u64>().write(w) };
            i += 8;
        }
    }
    while i < len {
        unsafe { *dst_ptr.add(i) = src.add(i).read_volatile() };
        i += 1;
    }
}

#[inline]
unsafe fn volatile_copy_to_shm(src: &[u8], dst: *mut u8) {
    let mut i = 0usize;
    let len = src.len();
    let src_ptr = src.as_ptr();
    if ((src_ptr as usize) | (dst as usize)) & 7 == 0 {
        while i + 8 <= len {
            let w = unsafe { src_ptr.add(i).cast::<u64>().read() };
            unsafe { dst.add(i).cast::<u64>().write_volatile(w) };
            i += 8;
        }
    }
    while i < len {
        unsafe { dst.add(i).write_volatile(*src_ptr.add(i)) };
        i += 1;
    }
}

/// Raw-pointer handle to one `NativeSlot` in shared memory.
///
/// Using raw field projections (`addr_of!` / `addr_of_mut!`) instead of `&mut NativeSlot` avoids
/// creating aliased unique references while the helper process concurrently touches atomic sync
/// fields or during handoff across `wake_guest_slot`.
#[derive(Clone, Copy)]
struct SlotRef<'a> {
    ptr: *mut NativeSlot,
    _shm: PhantomData<&'a ShmMapping>,
}

impl<'a> SlotRef<'a> {
    #[inline]
    fn state(self) -> &'a AtomicU32 {
        unsafe { &*std::ptr::addr_of!((*self.ptr).state) }
    }

    #[inline]
    fn host_wait(self) -> &'a AtomicU32 {
        unsafe { &*std::ptr::addr_of!((*self.ptr).host_wait) }
    }

    #[inline]
    fn guest_wait(self) -> &'a AtomicU32 {
        unsafe { &*std::ptr::addr_of!((*self.ptr).guest_wait) }
    }

    #[inline]
    fn host_tid(self) -> &'a AtomicI32 {
        unsafe { &*std::ptr::addr_of!((*self.ptr).host_tid) }
    }

    #[inline]
    fn read_op(self) -> u32 {
        unsafe { std::ptr::addr_of!((*self.ptr).op).read() }
    }

    #[inline]
    fn read_nr(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).nr).read() }
    }

    #[inline]
    fn read_args(self) -> [u64; 6] {
        unsafe { std::ptr::addr_of!((*self.ptr).args).read() }
    }

    #[inline]
    fn read_aux0(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).aux0).read() }
    }

    #[inline]
    fn read_aux1(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).aux1).read() }
    }

    #[inline]
    fn read_pc(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).pc).read() }
    }

    #[inline]
    fn read_sp(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).sp).read() }
    }

    fn load_into_cpu(self, st: &mut CpuState) {
        unsafe {
            if std::ptr::addr_of!((*self.ptr).regs_valid).read() != 0 {
                st.x = std::ptr::addr_of!((*self.ptr).x).read();
                st.fpcr = std::ptr::addr_of!((*self.ptr).fpcr).read() as u64;
                st.fpsr = std::ptr::addr_of!((*self.ptr).fpsr).read() as u64;
                let v = std::ptr::addr_of!((*self.ptr).v).read();
                for i in 0..32 {
                    st.v[i] = [v[i * 2], v[i * 2 + 1]];
                }
            } else {
                st.x[..6].copy_from_slice(&std::ptr::addr_of!((*self.ptr).args).read());
                st.x[8] = std::ptr::addr_of!((*self.ptr).nr).read();
            }
            st.sp = std::ptr::addr_of!((*self.ptr).sp).read();
            st.pc = std::ptr::addr_of!((*self.ptr).pc).read();
            st.tpidr_el0 = std::ptr::addr_of!((*self.ptr).tpidr).read();
            st.nzcv = std::ptr::addr_of!((*self.ptr).pstate).read() & 0xf000_0000;
        }
    }

    fn store_cpu(self, st: &CpuState) {
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).x).write(st.x);
            std::ptr::addr_of_mut!((*self.ptr).sp).write(st.sp);
            std::ptr::addr_of_mut!((*self.ptr).pc).write(st.pc);
            std::ptr::addr_of_mut!((*self.ptr).tpidr).write(st.tpidr_el0);
            std::ptr::addr_of_mut!((*self.ptr).pstate).write(crate::ptrace::pstate_of(st));
            std::ptr::addr_of_mut!((*self.ptr).fpcr).write(st.fpcr as u32);
            std::ptr::addr_of_mut!((*self.ptr).fpsr).write(st.fpsr as u32);
            let mut v = [0u64; 64];
            for i in 0..32 {
                v[i * 2] = st.v[i][0];
                v[i * 2 + 1] = st.v[i][1];
            }
            std::ptr::addr_of_mut!((*self.ptr).v).write(v);
            std::ptr::addr_of_mut!((*self.ptr).regs_valid).write(1);
        }
    }

    /// Loads and validates guest-staged inline I/O descriptors and input payload bytes from
    /// untrusted shared memory into host-private `io`, using volatile single-reads to prevent
    /// LLVM reloading/TOCTOU and copying without creating references into shared memory.
    fn load_inline_io(self, io: &mut NativeInlineIo) {
        io.clear_all();
        let raw_in_cnt =
            usize::from(unsafe { std::ptr::addr_of!((*self.ptr).inline_in_cnt).read_volatile() });
        if raw_in_cnt <= NATIVE_INLINE_MAX_SLICES {
            let mut in_used = 0usize;
            for i in 0..raw_in_cnt {
                let s =
                    unsafe { std::ptr::addr_of!((*self.ptr).inline_in_slices[i]).read_volatile() };
                let off = usize::from(s.off);
                let len = usize::from(s.len);
                if len == 0
                    || s.va < GUEST_VA_MIN
                    || check_guest_va_range(s.va, len).is_err()
                    || off
                        .checked_add(len)
                        .is_none_or(|end| end > NATIVE_INLINE_IN_MAX)
                    || in_used
                        .checked_add(len)
                        .is_none_or(|end| end > NATIVE_INLINE_IN_MAX)
                {
                    continue;
                }
                unsafe {
                    let src_base = std::ptr::addr_of!((*self.ptr).inline_in).cast::<u8>();
                    volatile_copy_from_shm(
                        src_base.add(off),
                        &mut io.in_buf[in_used..in_used + len],
                    );
                }
                io.in_slices[usize::from(io.in_cnt)] = NativeInlineSlice {
                    va: s.va,
                    off: in_used as u16,
                    len: s.len,
                    _pad: 0,
                };
                io.in_cnt += 1;
                in_used += len;
            }
        }
        let raw_cap_cnt = usize::from(unsafe {
            std::ptr::addr_of!((*self.ptr).inline_out_cap_cnt).read_volatile()
        });
        if raw_cap_cnt <= NATIVE_INLINE_MAX_SLICES {
            for i in 0..raw_cap_cnt {
                let s =
                    unsafe { std::ptr::addr_of!((*self.ptr).inline_out_caps[i]).read_volatile() };
                let len = usize::from(s.len);
                if len == 0
                    || len > NATIVE_INLINE_OUT_MAX
                    || s.va < GUEST_VA_MIN
                    || check_guest_va_range(s.va, len).is_err()
                {
                    continue;
                }
                io.out_caps[usize::from(io.out_cap_cnt)] = NativeInlineSlice {
                    va: s.va,
                    off: 0,
                    len: s.len,
                    _pad: 0,
                };
                io.out_cap_cnt += 1;
            }
        }
    }

    fn write_inline_out(
        self,
        buf: &[u8],
        slices: &[NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
        cnt: u8,
    ) {
        debug_assert!(usize::from(cnt) <= NATIVE_INLINE_MAX_SLICES);
        debug_assert!(buf.len() <= NATIVE_INLINE_OUT_MAX);
        unsafe {
            let dst_base = std::ptr::addr_of_mut!((*self.ptr).inline_out).cast::<u8>();
            if !buf.is_empty() {
                volatile_copy_to_shm(buf, dst_base);
            }
            for (i, &s) in slices.iter().enumerate().take(usize::from(cnt)) {
                std::ptr::addr_of_mut!((*self.ptr).inline_out_slices[i]).write_volatile(s);
            }
            std::ptr::addr_of_mut!((*self.ptr).inline_out_cnt).write_volatile(cnt);
            std::ptr::addr_of_mut!((*self.ptr).inline_flags).write_volatile(INLINE_FLAG_OUT_VALID);
        }
    }

    fn clear_inline_out(self) {
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).inline_out_cnt).write_volatile(0);
            std::ptr::addr_of_mut!((*self.ptr).inline_flags).write_volatile(0);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_reply(
        self,
        action: u32,
        ret: u64,
        aux_u32: u32,
        aux0: u64,
        aux1: u64,
        aux2: u64,
        aux3: u64,
    ) {
        self.clear_inline_out();
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).action).write(action);
            std::ptr::addr_of_mut!((*self.ptr).ret).write(ret);
            std::ptr::addr_of_mut!((*self.ptr).aux_u32).write(aux_u32);
            std::ptr::addr_of_mut!((*self.ptr).aux0).write(aux0);
            std::ptr::addr_of_mut!((*self.ptr).aux1).write(aux1);
            std::ptr::addr_of_mut!((*self.ptr).aux2).write(aux2);
            std::ptr::addr_of_mut!((*self.ptr).aux3).write(aux3);
        }
    }

    #[inline]
    fn write_simple_reply(self, action: u32, ret: u64, aux0: u64) {
        self.write_reply(action, ret, 0, aux0, 0, 0, 0);
    }
}

impl ShmMapping {
    fn create() -> Result<Self, Errno> {
        let map_len = std::mem::size_of::<NativeShm>().next_multiple_of(host_page_size() as usize);
        let fd: OwnedFd = appine_hal::memfd(c"appine-native-shm")
            .map_err(Errno)?
            .into();
        let size = libc::off_t::try_from(map_len).map_err(|_| Errno::ENOMEM)?;
        loop {
            if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } == 0 {
                break;
            }
            let err = last_errno(libc::ENOMEM);
            if err != Errno::EINTR {
                return Err(err);
            }
        }
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(last_errno(libc::ENOMEM));
        }
        let ptr = NonNull::new(raw.cast::<NativeShm>()).ok_or(Errno::ENOMEM)?;
        unsafe {
            let shm = ptr.as_ptr();
            std::ptr::addr_of_mut!((*shm).hdr.magic).write(NATIVE_SHM_MAGIC);
            std::ptr::addr_of_mut!((*shm).hdr.version).write(NATIVE_SHM_VERSION);
            std::ptr::addr_of_mut!((*shm).hdr.max_slots).write(NATIVE_MAX_SLOTS as u32);
            (*std::ptr::addr_of!((*shm).hdr.id_valid)).store(0, Ordering::Release);
            // Initialize slot 0 to SLOT_IDLE before the SHM fd can be shared with any helper so
            // `NativeProc::new_with_reservation` never clobbers a forked child's early
            // `SLOT_REQ_READY` (RPC_FORK_DONE). Slots 1..NATIVE_MAX_SLOTS stay SLOT_FREE (0).
            (*std::ptr::addr_of!((*shm).slots[0].state)).store(SLOT_IDLE, Ordering::Release);
        }
        Ok(Self { fd, ptr, map_len })
    }

    fn hdr(&self) -> &NativeShmHeader {
        unsafe { &*std::ptr::addr_of!((*self.ptr.as_ptr()).hdr) }
    }

    fn slot(&self, idx: usize) -> SlotRef<'_> {
        assert!(
            idx < NATIVE_MAX_SLOTS,
            "native slot index {idx} out of bounds"
        );
        let slots =
            unsafe { std::ptr::addr_of_mut!((*self.ptr.as_ptr()).slots) as *mut NativeSlot };
        SlotRef {
            ptr: unsafe { slots.add(idx) },
            _shm: PhantomData,
        }
    }
}

impl Drop for ShmMapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.map_len);
        }
    }
}

// ---- NativeProc & NativeThread ----

#[derive(Default)]
struct IdCacheState {
    /// Count of distinct guest thread groups currently borrowing this helper process
    /// (`CLONE_VFORK` or non-thread `CLONE_VM`). While > 0, `hdr.id_valid` stays 0.
    shared_tg_count: u32,
    /// Permanently disabled once per-thread credentials diverge in a multi-threaded process.
    disabled: bool,
    /// Whether `set_ids` has populated `hdr.ids`.
    populated: bool,
}

/// Shared ownership of one running helper process (`libappine_native_guest.so`).
pub(crate) struct NativeProc {
    host_pid: i32,
    direct_child: bool,
    max_procs: usize,
    reaped: AtomicBool,
    clean_exit: AtomicBool,
    exit_status: AtomicI32,
    active_threads: AtomicU32,
    shm: ShmMapping,
    /// Serializes all `SCM_RIGHTS` control-socket handshakes (`send_ctrl -> wake_guest_slot ->
    /// wait_slot_req`) so concurrent threads never interleave FDs on `ctrl`.
    ctrl_op: Mutex<OwnedFd>,
    id_state: Mutex<IdCacheState>,
    slot_alloc: Mutex<[bool; NATIVE_MAX_SLOTS]>,
}

impl NativeProc {
    fn new_with_reservation(
        host_pid: i32,
        direct_child: bool,
        shm: ShmMapping,
        ctrl: OwnedFd,
        reservation: ProcReservation,
    ) -> Arc<Self> {
        let max_procs = reservation.cap();
        reservation.commit();
        let mut slots = [false; NATIVE_MAX_SLOTS];
        slots[0] = true;
        Arc::new(Self {
            host_pid,
            direct_child,
            max_procs,
            reaped: AtomicBool::new(false),
            clean_exit: AtomicBool::new(false),
            exit_status: AtomicI32::new(-1),
            active_threads: AtomicU32::new(0),
            shm,
            ctrl_op: Mutex::new(ctrl),
            id_state: Mutex::new(IdCacheState::default()),
            slot_alloc: Mutex::new(slots),
        })
    }

    fn mark_clean_exit(&self) {
        self.clean_exit.store(true, Ordering::Release);
    }

    /// Populates the shared immutable ID cache (`[pid, ppid, uid, euid, gid, egid]`) and enables
    /// lock-free userspace Fast-SVC reads when no foreign thread group is sharing this helper.
    pub(crate) fn set_ids(&self, ids: [u32; 6]) {
        let mut st = lock_unpoison(&self.id_state);
        let hdr = self.shm.hdr();
        hdr.id_valid.store(0, Ordering::Release);
        for (slot, val) in hdr.ids.iter().zip(ids) {
            slot.store(val, Ordering::Relaxed);
        }
        st.populated = true;
        if !st.disabled && st.shared_tg_count == 0 {
            hdr.id_valid.store(1, Ordering::Release);
        }
    }

    /// Updates cached `ppid` (e.g. when the parent exits and the process is reparented).
    pub(crate) fn update_ppid(&self, ppid: u32) {
        let _st = lock_unpoison(&self.id_state);
        self.shm.hdr().ids[1].store(ppid, Ordering::Release);
    }

    /// Updates cached credential IDs (`uid`, `euid`, `gid`, `egid`) after a cred-mutating syscall.
    pub(crate) fn update_creds(&self, uid: u32, euid: u32, gid: u32, egid: u32) {
        let _st = lock_unpoison(&self.id_state);
        let hdr = self.shm.hdr();
        hdr.ids[2].store(uid, Ordering::Release);
        hdr.ids[3].store(euid, Ordering::Release);
        hdr.ids[4].store(gid, Ordering::Release);
        hdr.ids[5].store(egid, Ordering::Release);
    }

    /// Permanently disables the process-global Fast-SVC ID cache (used when per-thread credentials
    /// diverge in a multi-threaded process).
    pub(crate) fn disable_id_cache(&self) {
        let mut st = lock_unpoison(&self.id_state);
        st.disabled = true;
        self.shm.hdr().id_valid.store(0, Ordering::Release);
    }

    /// Increments the count of foreign thread groups sharing this helper (`CLONE_VFORK` /
    /// non-thread `CLONE_VM`), disabling `id_valid` until all of them detach.
    fn acquire_shared_tg(&self) {
        let mut st = lock_unpoison(&self.id_state);
        st.shared_tg_count = st.shared_tg_count.saturating_add(1);
        self.shm.hdr().id_valid.store(0, Ordering::Release);
    }

    /// Decrements the foreign thread-group share count and re-enables `id_valid` once no foreign
    /// thread group remains (unless permanently disabled).
    fn release_shared_tg(&self) {
        let mut st = lock_unpoison(&self.id_state);
        st.shared_tg_count = st.shared_tg_count.saturating_sub(1);
        if st.shared_tg_count == 0 && !st.disabled && st.populated {
            self.shm.hdr().id_valid.store(1, Ordering::Release);
        }
    }

    pub(crate) fn host_pid(&self) -> i32 {
        self.host_pid
    }

    pub(crate) fn is_multithreaded(&self) -> bool {
        self.active_threads.load(Ordering::Acquire) > 1
    }

    fn alloc_slot(&self) -> Option<usize> {
        for attempt in 0..64 {
            let mut draining = false;
            {
                let mut slots = lock_unpoison(&self.slot_alloc);
                for (i, used) in slots.iter_mut().enumerate() {
                    if !*used {
                        let slot = self.shm.slot(i);
                        if slot.state().load(Ordering::Acquire) == SLOT_FREE {
                            *used = true;
                            slot.host_tid().store(0, Ordering::Release);
                            slot.state().store(SLOT_IDLE, Ordering::Release);
                            return Some(i);
                        }
                        draining = true;
                    }
                }
            }
            if !draining {
                return None;
            }
            if attempt < 32 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        None
    }

    fn free_slot(&self, idx: usize, reset_to_free: bool) {
        let mut slots = lock_unpoison(&self.slot_alloc);
        if let Some(used) = slots.get_mut(idx) {
            if reset_to_free {
                let slot = self.shm.slot(idx);
                slot.host_tid().store(0, Ordering::Release);
                slot.state().store(SLOT_FREE, Ordering::Release);
            }
            *used = false;
        }
    }

    /// Signals a child Rust thread waiting on `idx` that its helper thread was never created so it
    /// wakes immediately and exits instead of blocking forever.
    fn abort_slot(&self, idx: usize) {
        let slot = self.shm.slot(idx);
        slot.host_tid().store(-1, Ordering::Release);
        slot.state().store(SLOT_REQ_READY, Ordering::SeqCst);
        futex_wake(slot.state(), 1);
    }
}

impl Drop for NativeProc {
    fn drop(&mut self) {
        ACTIVE_PROCS.fetch_sub(1, Ordering::AcqRel);
        if self.host_pid > 0 && !self.reaped.swap(true, Ordering::AcqRel) {
            // Never SIGKILL a non-direct forked helper that already received a clean
            // ACT_EXIT_GROUP: its PID may already have been reaped by host init and reused.
            let skip_kill = !self.direct_child && self.clean_exit.load(Ordering::Acquire);
            if !skip_kill {
                unsafe {
                    libc::kill(self.host_pid, libc::SIGKILL);
                }
            }
            if self.direct_child {
                let mut status: libc::c_int = 0;
                loop {
                    let r = unsafe { libc::waitpid(self.host_pid, &mut status, 0) };
                    if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

/// Aborts a newly started `CLONE_VM` child `Task` whose `ACT_CLONE_THREAD` was never delivered
/// (or failed on the helper), unblocking both the child Rust thread and any `vfork_done` waiter.
pub(crate) fn abort_unstarted_clone_child(
    k: &Kernel,
    proc: &NativeProc,
    child_slot: usize,
    child_tid: Tid,
    vfork_done: Option<Arc<AtomicBool>>,
) {
    if let Some(done) = vfork_done {
        done.store(true, Ordering::Release);
    }
    if let Some(child_task) = k.tasks.get(&child_tid) {
        child_task.killed.set(true);
        child_task.vfork.set(false);
        crate::kernel::signal_later(&child_task.event);
    }
    proc.abort_slot(child_slot);
}

/// Pending specialized reply queued by a syscall handler (`mmap`, `clone`) to be delivered to the
/// helper by `run_loop`.
enum PendingAction {
    MapFd {
        fd: OwnedFd,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        offset: u64,
        label: Option<(Option<Vec<u8>>, u64)>,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
        scan_fast_svc: bool,
    },
    MapAnon {
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
    },
    CloneThread {
        child_slot: usize,
        stack: u64,
        tls: u64,
        flags: u64,
        parent_vtid: i32,
        child_vtid: i32,
        child_tid: Tid,
        child_sync: Arc<TaskSync>,
        vfork_done: Option<Arc<AtomicBool>>,
    },
}

/// Per-thread native execution handle stored in `Task::native`.
pub(crate) struct NativeThread {
    proc: Arc<NativeProc>,
    slot_idx: usize,
    /// True when this thread belongs to a distinct guest thread group borrowing its parent's
    /// helper process (`CLONE_VFORK` or non-thread `CLONE_VM`).
    shared_tg: bool,
    /// True once this thread's exit has been subtracted from `proc.active_threads`.
    counted_exit: bool,
    /// True if the slot never ran a helper thread (or was aborted), so `free_slot` resets it to
    /// `SLOT_FREE` immediately instead of waiting for the helper's `ACT_EXIT_THREAD`.
    reset_slot_on_drop: bool,
    /// True if this thread was created by `fork()` and must first receive child's `RPC_FORK_DONE`
    /// and reply `ACT_RESUME(0)`.
    pending_fork_resume: bool,
    /// True if this thread currently has a helper thread blocked waiting for an RPC reply.
    in_rpc: bool,
    pending_action: Option<PendingAction>,
}

// `NativeThread` (and `PendingAction`) are dropped outside the BKL in `task::exit` and across
// off-BKL RPC waits in `run_loop`, so they must never hold a BKL-bound `Rc` or `RefCell`.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<NativeThread>();
};

impl NativeThread {
    fn new(
        proc: Arc<NativeProc>,
        slot_idx: usize,
        shared_tg: bool,
        reset_slot_on_drop: bool,
        pending_fork_resume: bool,
    ) -> Self {
        proc.active_threads.fetch_add(1, Ordering::AcqRel);
        if shared_tg {
            proc.acquire_shared_tg();
        }
        Self {
            proc,
            slot_idx,
            shared_tg,
            counted_exit: false,
            reset_slot_on_drop,
            pending_fork_resume,
            in_rpc: false,
            pending_action: None,
        }
    }

    pub(crate) fn new_main(proc: Arc<NativeProc>) -> Self {
        Self::new(proc, 0, false, false, false)
    }

    pub(crate) fn new_fork_child(proc: Arc<NativeProc>) -> Self {
        Self::new(proc, 0, false, false, true)
    }

    pub(crate) fn new_clone_child(proc: Arc<NativeProc>, slot_idx: usize, shared_tg: bool) -> Self {
        Self::new(proc, slot_idx, shared_tg, true, false)
    }

    pub(crate) fn proc(&self) -> &Arc<NativeProc> {
        &self.proc
    }

    pub(crate) fn has_pending_action(&self) -> bool {
        self.pending_action.is_some()
    }

    pub(crate) fn alloc_child_slot(&self) -> Option<usize> {
        self.proc.alloc_slot()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_map_fd(
        &mut self,
        host_fd: RawFd,
        readonly_only: bool,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        offset: u64,
        label: Option<(Option<Vec<u8>>, u64)>,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
        scan_fast_svc: bool,
    ) -> Result<(), Errno> {
        let fd = dup_for_map(host_fd, readonly_only)?;
        self.pending_action = Some(PendingAction::MapFd {
            fd,
            addr,
            len,
            prot,
            flags,
            offset,
            label,
            pinned,
            scan_fast_svc,
        });
        Ok(())
    }

    pub(crate) fn stage_map_anon(&mut self, addr: u64, len: u64, prot: u32, flags: u32) {
        self.pending_action = Some(PendingAction::MapAnon {
            addr,
            len,
            prot,
            flags,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_clone_thread(
        &mut self,
        child_slot: usize,
        stack: u64,
        tls: u64,
        flags: u64,
        parent_vtid: i32,
        child_vtid: i32,
        child_tid: Tid,
        child_sync: Arc<TaskSync>,
        vfork_done: Option<Arc<AtomicBool>>,
    ) {
        self.pending_action = Some(PendingAction::CloneThread {
            child_slot,
            stack,
            tls,
            flags,
            parent_vtid,
            child_vtid,
            child_tid,
            child_sync,
            vfork_done,
        });
    }

    pub(crate) fn slot_idx(&self) -> usize {
        self.slot_idx
    }

    fn release_accounting(&mut self) {
        if self.shared_tg {
            self.shared_tg = false;
            self.proc.release_shared_tg();
        }
        if !self.counted_exit {
            self.counted_exit = true;
            self.proc.active_threads.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn reply_exit(&mut self, allow_group_exit: bool, clear_tid: u64) {
        if self.in_rpc {
            let act = if allow_group_exit
                && self.proc.active_threads.load(Ordering::Acquire) <= 1
                && !self.shared_tg
            {
                self.proc.mark_clean_exit();
                ACT_EXIT_GROUP
            } else {
                ACT_EXIT_THREAD
            };
            self.reset_slot_on_drop = false;
            self.reply_simple(act, 0, clear_tid);
            self.in_rpc = false;
        }
    }

    /// Terminates the old helper cleanly when `execve` replaces this task's address space,
    /// returning the `Send` `Arc<NativeProc>` so the caller can drop the last reference (and any
    /// blocking `waitpid`) outside the BKL.
    pub(crate) fn finish_for_exec_into_proc(mut self) -> Arc<NativeProc> {
        self.reply_exit(true, 0);
        self.pending_action = None;
        self.release_accounting();
        let proc = self.proc.clone();
        drop(self);
        proc
    }

    fn reply_simple(&self, action: u32, ret: u64, aux0: u64) {
        let slot = self.proc.shm.slot(self.slot_idx);
        slot.write_simple_reply(action, ret, aux0);
        wake_guest_slot(slot);
    }
}

/// Performs the synchronous `fork()` handshake with the parent helper (called outside BKL).
/// Serializes `proc.ctrl_op` across the entire `send_ctrl -> wake_guest_slot -> wait_slot_req`
/// handshake and enforces `APPINE_NATIVE_MAX_PROCS` via `ProcReservation`.
pub(crate) fn execute_fork(
    proc: &NativeProc,
    slot_idx: usize,
) -> Result<(Arc<NativeProc>, i32), Errno> {
    let reservation = ProcReservation::try_acquire(proc.max_procs).ok_or(Errno::EAGAIN)?;
    let child_shm = ShmMapping::create()?;
    let (child_host_ctrl, child_guest_ctrl) = create_ctrl_socketpair()?;

    let child_host_pid = {
        let sock = lock_unpoison(&proc.ctrl_op);
        send_ctrl_fds(
            sock.as_raw_fd(),
            &[0u8],
            &[child_shm.fd.as_raw_fd(), child_guest_ctrl.as_raw_fd()],
        )?;
        drop(child_guest_ctrl);

        let slot = proc.shm.slot(slot_idx);
        slot.write_simple_reply(ACT_FORK_PROC, 0, 0);
        wake_guest_slot(slot);

        // Wait for parent helper's RPC_FORK_DONE while holding `ctrl_op` so no concurrent thread
        // can interleave another SCM_RIGHTS message before the helper finishes `recv_ctrl`.
        if wait_slot_req(proc, slot_idx, None, None) != WaitResult::Ready {
            return Err(Errno::EAGAIN);
        }
        slot.read_aux0() as i64
    };
    if child_host_pid <= 0 {
        let err = if child_host_pid < 0 {
            Errno((-child_host_pid) as i32)
        } else {
            Errno::EAGAIN
        };
        return Err(err);
    }
    let child_proc = NativeProc::new_with_reservation(
        child_host_pid as i32,
        false,
        child_shm,
        child_host_ctrl,
        reservation,
    );
    Ok((child_proc, child_host_pid as i32))
}

impl Drop for NativeThread {
    fn drop(&mut self) {
        self.reply_exit(false, 0);
        self.release_accounting();
        self.proc.free_slot(self.slot_idx, self.reset_slot_on_drop);
    }
}

fn wake_guest_slot(slot: SlotRef<'_>) {
    slot.state().store(SLOT_RESP_READY, Ordering::SeqCst);
    if slot.guest_wait().load(Ordering::SeqCst) != 0 {
        futex_wake(slot.state(), 1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitResult {
    Ready,
    Aborted,
    HelperDead,
}

/// Refreshes `sync`'s cached `host_tid` from `slot.host_tid` without waiting for a trapped
/// syscall; relays any pending kick signaled while `host_tid` was still 0.
/// Returns `false` if the slot was aborted (`host_tid < 0`).
#[inline]
fn refresh_slot_host_tid(
    proc: &NativeProc,
    slot: SlotRef<'_>,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
) -> bool {
    let htid = slot.host_tid().load(Ordering::Acquire);
    if htid < 0 {
        return false;
    }
    if htid > 0
        && let Some(s) = sync
    {
        let prev = s.native_ids().1;
        if prev != htid {
            s.set_native_ids(proc.host_pid(), htid);
            if prev == 0 && event.is_some_and(Event::is_signaled) {
                kick_thread(proc.host_pid(), htid);
            }
        }
    }
    true
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn host_cntvct() -> u64 {
    let v: u64;
    unsafe {
        std::arch::asm!(
            "isb",
            "mrs {}, cntvct_el0",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

#[cfg(target_arch = "aarch64")]
fn host_spin_ticks_us(us: u64) -> u64 {
    static FREQ: OnceLock<u64> = OnceLock::new();
    let frq = *FREQ.get_or_init(|| {
        let v: u64;
        unsafe {
            std::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        if v == 0 { 19_200_000 } else { v }
    });
    let q = frq / 1_000_000;
    let r = frq % 1_000_000;
    q.saturating_mul(us)
        .saturating_add((r.saturating_mul(us)) / 1_000_000)
        .max(16)
}

#[inline]
fn slot_ready_result(slot: SlotRef<'_>) -> WaitResult {
    if slot.host_tid().load(Ordering::Acquire) < 0 {
        WaitResult::Aborted
    } else {
        WaitResult::Ready
    }
}

#[inline]
fn poll_slot_req(
    proc: &NativeProc,
    slot: SlotRef<'_>,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
) -> Option<WaitResult> {
    if !refresh_slot_host_tid(proc, slot, sync, event) {
        return Some(WaitResult::Aborted);
    }
    if slot.state().load(Ordering::Acquire) == SLOT_REQ_READY {
        return Some(slot_ready_result(slot));
    }
    None
}

fn helper_exited(proc: &NativeProc) -> bool {
    if proc.direct_child && !proc.reaped.load(Ordering::Acquire) {
        let mut st: libc::c_int = 0;
        let wr = unsafe { libc::waitpid(proc.host_pid, &mut st, libc::WNOHANG) };
        if wr == proc.host_pid {
            proc.exit_status.store(st, Ordering::Release);
            proc.reaped.store(true, Ordering::Release);
            return true;
        }
        return false;
    }
    proc.reaped.load(Ordering::Acquire) || unsafe { libc::kill(proc.host_pid, 0) } != 0
}

/// Adaptive time-bounded short-spin-then-futex wait for the helper thread to post `SLOT_REQ_READY`.
fn wait_slot_req(
    proc: &NativeProc,
    slot_idx: usize,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
) -> WaitResult {
    let slot = proc.shm.slot(slot_idx);
    #[cfg(target_arch = "aarch64")]
    let mut spin_ticks = host_spin_ticks_us(40);
    loop {
        if let Some(res) = poll_slot_req(proc, slot, sync, event) {
            return res;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let deadline = host_cntvct().wrapping_add(spin_ticks);
            loop {
                for _ in 0..16 {
                    if let Some(res) = poll_slot_req(proc, slot, sync, event) {
                        return res;
                    }
                    std::hint::spin_loop();
                }
                if (host_cntvct().wrapping_sub(deadline) as i64) >= 0 {
                    break;
                }
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            for _ in 0..2000 {
                if let Some(res) = poll_slot_req(proc, slot, sync, event) {
                    return res;
                }
                std::hint::spin_loop();
            }
        }
        slot.host_wait().store(1, Ordering::SeqCst);
        let cur = slot.state().load(Ordering::SeqCst);
        if cur == SLOT_REQ_READY {
            slot.host_wait().store(0, Ordering::Relaxed);
            return slot_ready_result(slot);
        }
        if !refresh_slot_host_tid(proc, slot, sync, event) {
            slot.host_wait().store(0, Ordering::Relaxed);
            return WaitResult::Aborted;
        }
        // Check if helper process is still alive before sleeping.
        if helper_exited(proc) {
            slot.host_wait().store(0, Ordering::Relaxed);
            return if slot.state().load(Ordering::Acquire) == SLOT_REQ_READY {
                slot_ready_result(slot)
            } else {
                WaitResult::HelperDead
            };
        }
        // Use a short 2 ms timeout until a newly cloned thread publishes `slot.host_tid`, then
        // 200 ms so an unexpected helper death never hangs forever.
        let need_tid = sync.is_some_and(|s| s.native_ids().1 == 0);
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: if need_tid { 2_000_000 } else { 200_000_000 },
        };
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                slot.state() as *const AtomicU32,
                libc::FUTEX_WAIT,
                cur,
                &ts as *const libc::timespec,
                std::ptr::null::<u32>(),
                0u32,
            );
        }
        slot.host_wait().store(0, Ordering::Relaxed);
        #[cfg(target_arch = "aarch64")]
        {
            spin_ticks = host_spin_ticks_us(5);
        }
    }
}

// ---- Persistent process-lifetime helper-spawner thread ----

struct SpawnReq {
    helper: HelperLaunch,
    shm_raw: RawFd,
    gctrl_raw: RawFd,
    reply: mpsc::SyncSender<Result<i32, Errno>>,
}

/// Lazily starts a persistent process-lifetime OS thread that performs `fork()` + `execve()` for
/// `spawn_and_load`, ensuring helper `PR_SET_PDEATHSIG(SIGKILL)` is bound to a host thread that
/// lives for the lifetime of the Appine process rather than a transient caller or guest thread.
fn spawn_helper_process(
    helper: &HelperLaunch,
    shm_raw: RawFd,
    gctrl_raw: RawFd,
) -> Result<i32, Errno> {
    static SPAWNER: OnceLock<Mutex<mpsc::Sender<SpawnReq>>> = OnceLock::new();
    let tx_lock = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnReq>();
        std::thread::Builder::new()
            .name("native-spawner".into())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    let res = fork_and_exec_helper(&req.helper, req.shm_raw, req.gctrl_raw);
                    let _ = req.reply.send(res);
                }
            })
            .expect("failed to spawn native-spawner thread");
        Mutex::new(tx)
    });
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let req = SpawnReq {
        helper: helper.clone(),
        shm_raw,
        gctrl_raw,
        reply: reply_tx,
    };
    lock_unpoison(tx_lock)
        .send(req)
        .map_err(|_| Errno::EAGAIN)?;
    reply_rx.recv().map_err(|_| Errno::EAGAIN)?
}

fn fork_and_exec_helper(
    helper: &HelperLaunch,
    shm_raw: RawFd,
    gctrl_raw: RawFd,
) -> Result<i32, Errno> {
    let (exec_prog, argv): (*const libc::c_char, [*const libc::c_char; 3]) = match helper {
        HelperLaunch::Direct { exe } => (
            exe.as_ptr(),
            [exe.as_ptr(), std::ptr::null(), std::ptr::null()],
        ),
        HelperLaunch::AndroidLinker { linker, target } => (
            linker.as_ptr(),
            [linker.as_ptr(), target.as_ptr(), std::ptr::null()],
        ),
    };
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];

    // Query RLIMIT_NOFILE before fork() so the close_range fallback path stays async-signal-safe.
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
        rlim.rlim_cur.clamp(1024, 65536) as RawFd
    } else {
        4096
    };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(last_errno(libc::EAGAIN));
    }
    if pid == 0 {
        // Async-signal-safe child path ONLY!
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        }
        let mut c_fd = gctrl_raw;
        if c_fd == NATIVE_FD_SHM {
            // Pick any unused FD >= 5 so we never collide with `shm_raw` (e.g. if shm_raw == 10).
            c_fd = unsafe { libc::fcntl(gctrl_raw, libc::F_DUPFD, 5) };
            if c_fd < 0 {
                unsafe { libc::_exit(126) };
            }
        }
        if shm_raw != NATIVE_FD_SHM {
            if unsafe { libc::dup2(shm_raw, NATIVE_FD_SHM) } < 0 {
                unsafe { libc::_exit(126) };
            }
        } else {
            unsafe { libc::fcntl(NATIVE_FD_SHM, libc::F_SETFD, 0) };
        }
        if c_fd != NATIVE_FD_CTRL {
            if unsafe { libc::dup2(c_fd, NATIVE_FD_CTRL) } < 0 {
                unsafe { libc::_exit(126) };
            }
        } else {
            unsafe { libc::fcntl(NATIVE_FD_CTRL, libc::F_SETFD, 0) };
        }
        // Close all other inherited fds (>= 5) so the helper holds no Appine store/socket fds.
        let cr = unsafe {
            libc::syscall(436 /* SYS_close_range */, 5u32, u32::MAX, 0u32)
        };
        if cr != 0 {
            for fd in 5..max_fd {
                unsafe { libc::close(fd) };
            }
        }
        unsafe {
            libc::execve(exec_prog, argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid)
}

// ---- Spawning and bootstrapping a new native helper process ----

pub(crate) struct SpawnedNative {
    pub proc: Arc<NativeProc>,
    pub host_pid: i32,
    pub host_tid: i32,
    pub entry: u64,
    pub sp: u64,
    pub main_range: (u64, u64),
    pub interp: Option<(Vec<u8>, u64, u64)>,
    pub code: (u64, u64),
    pub data: (u64, u64),
    pub args_range: (u64, u64),
    pub env_range: (u64, u64),
    pub auxv: Rc<[u64]>,
}

fn recv_boot_hello(proc: &NativeProc) -> Result<BootHello, LoadError> {
    let mut hello = BootHello::default();
    let hello_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut hello as *mut BootHello).cast::<u8>(),
            std::mem::size_of::<BootHello>(),
        )
    };
    {
        let sock = lock_unpoison(&proc.ctrl_op);
        recv_ctrl_exact(sock.as_raw_fd(), hello_bytes).map_err(LoadError::Memory)?;
    }
    if hello.magic != NATIVE_SHM_MAGIC
        || hello.version != NATIVE_SHM_VERSION
        || hello.helper_base < GUEST_VA_LIMIT
    {
        crate::debug::log(format_args!(
            "native_exec: invalid BootHello (magic={:#x} base={:#x})",
            hello.magic, hello.helper_base
        ));
        return Err(LoadError::Memory(Errno::EINVAL));
    }
    Ok(hello)
}

fn map_plan_segments(
    proc: &NativeProc,
    plan: &NativeElfPlan,
    fast_flag: u64,
) -> Result<(), LoadError> {
    // Always scan the dynamic linker and static binaries; for dynamically linked mains only scan
    // segments <= 4 MiB so large C++/Qt/LLVM executables skip pointless `.text` scanning (seccomp
    // stays 100% armed as fallback).
    let has_interp = plan.interp_path.is_some();
    for seg in &plan.segments {
        let mut temp_memfd: Option<OwnedFd> = None;
        let send_fd = if seg.filesz > 0 {
            if let Some(ref f) = seg.host_file {
                Some(f.as_raw_fd())
            } else if let Some(ref data) = seg.fallback_bytes {
                let mfd: OwnedFd = appine_hal::memfd(c"appine-native-seg")
                    .map_err(|e| LoadError::Memory(Errno(e)))?
                    .into();
                let mut written = 0;
                while written < data.len() {
                    let n = appine_hal::pwrite(mfd.as_raw_fd(), &data[written..], written as u64)
                        .map_err(|e| LoadError::Memory(Errno(e)))?;
                    written += n;
                }
                let raw = mfd.as_raw_fd();
                temp_memfd = Some(mfd);
                Some(raw)
            } else {
                None
            }
        } else {
            None
        };

        let scan_seg =
            temp_memfd.is_none() && (seg.is_interp || !has_interp || seg.filesz <= 4 * 1024 * 1024);
        let msg = BootMsg {
            cmd: BOOT_CMD_MAP_SEG,
            prot: seg.prot,
            vaddr: seg.vaddr,
            memsz: seg.memsz,
            file_off: if temp_memfd.is_some() {
                0
            } else {
                seg.file_off
            },
            filesz: seg.filesz,
            aux0: if scan_seg { fast_flag } else { 0 },
            aux1: 0,
        };
        send_boot_cmd(proc, &msg, send_fd).map_err(LoadError::Memory)?;
        drop(temp_memfd);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn setup_initial_stack(
    proc: &NativeProc,
    pid: i32,
    plan: &NativeElfPlan,
    args: &Args<'_>,
    host_page: u64,
    host_vdso: u64,
    guest_hwcap: u64,
    guest_hwcap2: u64,
) -> Result<loader::NativeStackImage, LoadError> {
    let stack_base = STACK_TOP - STACK_SIZE;
    let stack_msg = BootMsg {
        cmd: BOOT_CMD_MAP_STACK,
        prot: (libc::PROT_READ | libc::PROT_WRITE) as u32,
        vaddr: stack_base,
        memsz: STACK_SIZE,
        ..BootMsg::default()
    };
    send_boot_cmd(proc, &stack_msg, None).map_err(LoadError::Memory)?;

    let mut random = [0u8; 16];
    appine_hal::fill_random(&mut random).map_err(|e| LoadError::Memory(Errno(e)))?;

    let mut auxv = Vec::with_capacity(21);
    if host_vdso != 0 {
        auxv.push((AT_SYSINFO_EHDR, host_vdso));
    }
    auxv.extend_from_slice(&[
        (AT_MINSIGSTKSZ, crate::signal::MIN_SIGSTKSZ),
        (AT_HWCAP, guest_hwcap),
        (AT_PAGESZ, host_page),
        (AT_CLKTCK, loader::CLOCK_TICKS),
        (AT_PHDR, plan.main_phdr),
        (AT_PHENT, 56),
        (AT_PHNUM, plan.main_phnum),
        (AT_BASE, plan.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, plan.main_entry),
        (AT_UID, args.ids[0] as u64),
        (AT_EUID, args.ids[1] as u64),
        (AT_GID, args.ids[2] as u64),
        (AT_EGID, args.ids[3] as u64),
        (AT_SECURE, args.secure as u64),
        (AT_RANDOM, 0),
        (AT_HWCAP2, guest_hwcap2),
        (AT_EXECFN, 0),
        (AT_PLATFORM, 0),
    ]);

    let stack_img = loader::build_native_stack(STACK_TOP, args, &auxv, &random)?;
    if stack_img.sp < stack_base {
        return Err(LoadError::ArgumentsTooLong);
    }
    vm_write(pid, stack_img.sp, &stack_img.bytes).map_err(LoadError::Memory)?;
    Ok(stack_img)
}

/// Spawns `libappine_native_guest.so`, maps ELF + interpreter segments, builds and writes the
/// initial stack with real host `AT_HWCAP`/`AT_HWCAP2` (including SME1!), populates the immutable
/// ID cache, and arms seccomp (plus Fast-SVC load-time ELF `.text` rewriting when enabled).
/// Called OUTSIDE the BKL.
pub(crate) fn spawn_and_load(
    prepared: &Prepared<'_>,
    args: &Args<'_>,
    guest_tid: i32,
    initial_ids: [u32; 6],
    fast_svc: bool,
    reservation: ProcReservation,
    helper: &HelperLaunch,
) -> Result<SpawnedNative, LoadError> {
    let host_page = host_page_size();
    let plan: NativeElfPlan = prepared.plan_native_with_page_size(host_page)?;

    let shm = ShmMapping::create().map_err(LoadError::Memory)?;
    let (host_ctrl, guest_ctrl) = create_ctrl_socketpair().map_err(LoadError::Memory)?;

    let pid = spawn_helper_process(helper, shm.fd.as_raw_fd(), guest_ctrl.as_raw_fd())
        .map_err(LoadError::Memory)?;
    drop(guest_ctrl);

    // Wrap immediately in NativeProc so any early error reaps `pid` and releases the reservation!
    let proc = NativeProc::new_with_reservation(pid, true, shm, host_ctrl, reservation);
    proc.set_ids(initial_ids);
    let fast_flag = if fast_svc {
        u64::from(BOOT_GO_FLAG_FAST_SVC)
    } else {
        0
    };

    // 1. Receive BootHello from helper and cache real host HWCAP/HWCAP2.
    let hello = recv_boot_hello(&proc)?;
    let guest_hwcap = hello.hwcap;
    let guest_hwcap2 = hello.hwcap2 & !HWCAP2_MASK;
    HOST_HWCAP.store(guest_hwcap, Ordering::Relaxed);
    HOST_HWCAP2.store(guest_hwcap2, Ordering::Relaxed);

    // 2. Map every PT_LOAD segment of main ELF and interpreter ELF.
    map_plan_segments(&proc, &plan, fast_flag)?;

    // 3–4. Map and populate the initial guest stack + auxv.
    let stack_img = setup_initial_stack(
        &proc,
        pid,
        &plan,
        args,
        host_page,
        hello.host_vdso,
        guest_hwcap,
        guest_hwcap2,
    )?;

    // 5. Send BOOT_CMD_GO -> helper arms sigaltstack, signal handlers, seccomp, and jumps to guest!
    let go_msg = BootMsg {
        cmd: BOOT_CMD_GO,
        prot: fast_flag as u32,
        vaddr: plan.entry,
        memsz: stack_img.sp,
        file_off: plan.main_end,
        filesz: MMAP_TOP,
        aux0: guest_tid as u64,
        aux1: SIGRET_STUB_VA,
    };
    send_boot_cmd(&proc, &go_msg, None).map_err(LoadError::Memory)?;

    Ok(SpawnedNative {
        proc,
        host_pid: pid,
        host_tid: hello.host_tid,
        entry: plan.entry,
        sp: stack_img.sp,
        main_range: (plan.main_start, plan.main_end),
        interp: plan
            .interp_path
            .zip(plan.interp_range)
            .map(|(p, (s, e))| (p, s, e)),
        code: plan.main_code,
        data: plan.main_data,
        args_range: stack_img.args,
        env_range: stack_img.env,
        auxv: stack_img.auxv,
    })
}

fn send_boot_cmd(proc: &NativeProc, msg: &BootMsg, fd: Option<RawFd>) -> Result<(), Errno> {
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (msg as *const BootMsg).cast::<u8>(),
            std::mem::size_of::<BootMsg>(),
        )
    };
    let sock = lock_unpoison(&proc.ctrl_op);
    send_ctrl_fds(sock.as_raw_fd(), bytes, fd.as_slice())?;
    let mut st_bytes = [0u8; 4];
    recv_ctrl_exact(sock.as_raw_fd(), &mut st_bytes)?;
    let status = i32::from_ne_bytes(st_bytes);
    if status < 0 {
        return Err(Errno(-status));
    }
    Ok(())
}

// ---- Main per-thread Native Execution RPC Loop ----

pub(crate) enum NativeExit {
    Exit,
    ToDbt,
}

fn fault_sig_info(sig_nr: i32, addr: u64, si_code: i32, esr: u64) -> (Signal, SigInfo) {
    let sig = Signal::new(sig_nr).unwrap_or(Signal::SEGV);
    let c = if si_code != 0 {
        si_code
    } else {
        match sig {
            Signal::SEGV => code::SEGV_MAPERR,
            Signal::BUS => code::BUS_ADRERR,
            Signal::ILL => code::ILL_ILLOPC,
            Signal::TRAP => code::TRAP_BRKPT,
            _ => code::SI_KERNEL,
        }
    };
    (sig, SigInfo::fault(c, addr, esr))
}

fn handle_helper_death(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    proc: &NativeProc,
    slot_idx: usize,
) -> NativeExit {
    let wstatus = proc.exit_status.load(Ordering::Acquire);
    let slot = proc.shm.slot(slot_idx);
    let (op, nr, pc, sp) = (
        slot.read_op(),
        slot.read_nr(),
        slot.read_pc(),
        slot.read_sp(),
    );
    {
        let _k = shared.lock();
        if !task.killed.get() {
            eprintln!(
                "appine: native_exec: helper pid {} died (wstatus={:#x} last_op={} last_nr={} last_pc={:#x} last_sp={:#x}) for tid {}",
                proc.host_pid(),
                wstatus,
                op,
                nr,
                pc,
                sp,
                task.tid.get()
            );
            let sig = if wstatus >= 0 && libc::WIFSIGNALED(wstatus) {
                Signal::new(libc::WTERMSIG(wstatus)).unwrap_or(Signal::KILL)
            } else {
                Signal::SEGV
            };
            task.exit_status.set(crate::process::ExitStatus::Signaled {
                signal: sig,
                core_dumped: false,
                fault_addr: None,
                pc: Some(pc),
            });
        }
    }
    detach_native_thread(task, false)
}

fn detach_native_thread(task: &Rc<Task>, reset_slot_on_drop: bool) -> NativeExit {
    if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.in_rpc = false;
        nt.reset_slot_on_drop = reset_slot_on_drop;
        nt.release_accounting();
    }
    task.sync.clear_native_ids();
    NativeExit::Exit
}

fn handle_slot_aborted(task: &Rc<Task>) -> NativeExit {
    detach_native_thread(task, true)
}

fn reply_exit_for_task(
    task: &Rc<Task>,
    exit_is_group: bool,
    clear_tid_for_exit: u64,
) -> NativeExit {
    if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.reply_exit(exit_is_group, clear_tid_for_exit);
        nt.release_accounting();
    }
    task.sync.clear_native_ids();
    NativeExit::Exit
}

fn prepare_exit(cx: &mut Cx<'_>) -> (bool, u64) {
    let clear_tid = cx.t.clear_child_tid;
    let exit_is_group = cx.t.group.borrow().threads.len() <= 1;
    crate::syscall::flush_at_exit(cx);
    (exit_is_group, clear_tid)
}

fn flush_inline_out_via_vm(host_pid: i32, io: &NativeInlineIo) -> Result<(), Errno> {
    for s in &io.out_slices[..usize::from(io.out_cnt)] {
        let start = usize::from(s.off);
        let end = start + usize::from(s.len);
        vm_write(host_pid, s.va, &io.out_buf[start..end])?;
    }
    Ok(())
}

fn reply_cpu_state(
    slot: SlotRef<'_>,
    cur: &CpuState,
    old_pc: u64,
    old_sp: u64,
    is_sigreturn: bool,
    inline_out: Option<&NativeInlineIo>,
    host_pid: i32,
) {
    if is_sigreturn || cur.pc != old_pc || cur.sp != old_sp {
        debug_assert!(
            inline_out.is_none_or(|io| io.out_cnt == 0),
            "staged inline output must be flushed before pc/sp redirect"
        );
        if let Some(io) = inline_out
            && io.out_cnt > 0
        {
            let _ = flush_inline_out_via_vm(host_pid, io);
        }
        slot.store_cpu(cur);
        let act = if is_sigreturn {
            ACT_SIGRETURN
        } else {
            ACT_DELIVER_SIG
        };
        slot.write_simple_reply(act, 0, 0);
    } else {
        slot.write_simple_reply(ACT_RESUME, cur.x[0], 0);
        if let Some(io) = inline_out
            && io.out_cnt > 0
        {
            slot.write_inline_out(
                &io.out_buf[..usize::from(io.out_used)],
                &io.out_slices,
                io.out_cnt,
            );
        }
    }
    wake_guest_slot(slot);
}

#[inline]
fn mutates_creds_or_ns(nr: u64) -> bool {
    matches!(nr, 143..=152 | 97 | 268)
}

fn wait_slot_or_exit(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    proc: &NativeProc,
    slot_idx: usize,
) -> Result<(), NativeExit> {
    match wait_slot_req(proc, slot_idx, Some(&task.sync), Some(&task.event)) {
        WaitResult::Ready => Ok(()),
        WaitResult::Aborted => Err(handle_slot_aborted(task)),
        WaitResult::HelperDead => Err(handle_helper_death(shared, task, proc, slot_idx)),
    }
}

/// Runs deferred `signal::deliver` under the BKL after a multi-step helper action (`ACT_MAP_FD`
/// or `CLONE_VFORK`) produces the true guest return value `ret_val`, then sends `ACT_EXIT_*`,
/// `ACT_DELIVER_SIG`, or `ACT_RESUME(ret_val)`.
#[allow(clippy::too_many_arguments)]
fn finish_deferred_reply(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    cpu: &mut Cpu,
    proc: &NativeProc,
    slot_idx: usize,
    old_pc: u64,
    old_sp: u64,
    ret_val: u64,
    on_bkl: impl FnOnce(&mut Cx<'_>),
) -> Option<NativeExit> {
    cpu.state_mut().x[0] = ret_val;
    let mut clear_tid_for_exit = 0u64;
    let mut exit_is_group = false;
    let flow = crate::bug::catch(|| {
        let k = shared.lock();
        if let Some(nt) = task.native.borrow_mut().as_mut() {
            nt.in_rpc = true;
        }
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(shared, k, task, &mut state);
        on_bkl(&mut cx);
        cx.task.sync.entry.forget_syscall(cpu.state());
        let flow = signal::deliver(&mut cx, cpu, false);
        if let Flow::Exit = flow {
            (exit_is_group, clear_tid_for_exit) = prepare_exit(&mut cx);
        }
        flow
    });
    let flow = flow.unwrap_or_else(|| {
        task.sleeping.store(false, Ordering::SeqCst);
        crate::bug::kill(
            &shared.lock(),
            task,
            old_pc,
            format_args!("kernel panic delivering signal after native action"),
        );
        Flow::Exit
    });
    if let Flow::Exit = flow {
        return Some(reply_exit_for_task(task, exit_is_group, clear_tid_for_exit));
    }
    if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.in_rpc = false;
    }
    reply_cpu_state(
        proc.shm.slot(slot_idx),
        cpu.state(),
        old_pc,
        old_sp,
        false,
        None,
        proc.host_pid(),
    );
    None
}

fn complete_fork_child_handshake(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    proc: &NativeProc,
    slot_idx: usize,
) -> Result<(), NativeExit> {
    wait_slot_or_exit(shared, task, proc, slot_idx)?;
    let htid = proc.shm.slot(slot_idx).host_tid().load(Ordering::Acquire);
    if htid > 0 {
        task.sync.set_native_ids(proc.host_pid(), htid);
    }
    {
        let _k = shared.lock();
        let st = task.state.borrow();
        let g = st.group.borrow();
        let pid = g.pid_ns.vnr(g.tgid).unwrap_or(g.tgid) as u32;
        let ppid = g.pid_ns.vnr(g.ppid).unwrap_or(0) as u32;
        let c = &g.cred;
        proc.set_ids([
            pid,
            ppid,
            c.uid_out(c.ruid),
            c.uid_out(c.euid),
            c.gid_out(c.rgid),
            c.gid_out(c.egid),
        ]);
    }
    let slot = proc.shm.slot(slot_idx);
    slot.write_simple_reply(ACT_RESUME, 0, 0);
    wake_guest_slot(slot);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_pending_map_fd(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    cpu: &mut Cpu,
    proc: &NativeProc,
    slot_idx: usize,
    old_pc: u64,
    old_sp: u64,
    fd: OwnedFd,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    offset: u64,
    label: Option<(Option<Vec<u8>>, u64)>,
    pinned: Option<Arc<dyn crate::gpu::Mapping>>,
    scan_fast_svc: bool,
) -> Result<(), NativeExit> {
    // Always request MAP_FD_FLAG_ACK_VA and hold `proc.ctrl_op` across the entire
    // `send_ctrl -> wake_guest_slot -> wait_slot_req(RPC_MAP_DONE)` handshake so concurrent
    // threads never interleave SCM_RIGHTS FDs.
    let mut aux_flags = (prot & 7) | MAP_FD_FLAG_ACK_VA;
    if pinned.is_some() {
        aux_flags |= MAP_FD_FLAG_PINNED | MAP_FD_FLAG_NO_REWRITE;
    } else if !scan_fast_svc {
        aux_flags |= MAP_FD_FLAG_NO_REWRITE;
    }
    let wait_res = {
        let ctrl = lock_unpoison(&proc.ctrl_op);
        if send_ctrl_fds(ctrl.as_raw_fd(), &[0u8], &[fd.as_raw_fd()]).is_err() {
            drop(ctrl);
            return Err(handle_helper_death(shared, task, proc, slot_idx));
        }
        drop(fd);
        let slot = proc.shm.slot(slot_idx);
        slot.write_reply(ACT_MAP_FD, 0, aux_flags, addr, len, offset, flags as u64);
        wake_guest_slot(slot);
        wait_slot_req(proc, slot_idx, Some(&task.sync), Some(&task.event))
    };
    match wait_res {
        WaitResult::Ready => {}
        WaitResult::Aborted => return Err(handle_slot_aborted(task)),
        WaitResult::HelperDead => return Err(handle_helper_death(shared, task, proc, slot_idx)),
    }
    let slot = proc.shm.slot(slot_idx);
    let (map_op, map_res, map_len) = (slot.read_op(), slot.read_aux0() as i64, slot.read_aux1());
    if let Some(exit) = finish_deferred_reply(
        shared,
        task,
        cpu,
        proc,
        slot_idx,
        old_pc,
        old_sp,
        map_res as u64,
        |cx| {
            if map_op == RPC_MAP_DONE && map_res >= 0 && (label.is_some() || pinned.is_some()) {
                let (name, ino) = label.unwrap_or((None, 0));
                cx.mm_mut()
                    .native_record_map(map_res as u64, map_len, offset, name, ino, pinned);
            }
        },
    ) {
        return Err(exit);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_pending_clone_thread(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    cpu: &mut Cpu,
    proc: &NativeProc,
    slot_idx: usize,
    old_pc: u64,
    old_sp: u64,
    kick_after_pending: bool,
    child_slot: usize,
    stack: u64,
    tls: u64,
    flags: u64,
    parent_vtid: i32,
    child_vtid: i32,
    child_tid: Tid,
    child_sync: Arc<TaskSync>,
    vfork_done: Option<Arc<AtomicBool>>,
) -> Result<bool, NativeExit> {
    let is_vfork = vfork_done.is_some();
    let slot = proc.shm.slot(slot_idx);
    slot.write_reply(
        ACT_CLONE_THREAD,
        child_vtid as u64,
        child_slot as u32,
        stack,
        tls,
        flags,
        u64::from(is_vfork),
    );
    wake_guest_slot(slot);

    let Some(done) = vfork_done else {
        if kick_after_pending {
            task.sync.kick_native();
        }
        return Ok(false);
    };

    let wait_res = wait_slot_req(proc, slot_idx, Some(&task.sync), Some(&task.event));
    if wait_res != WaitResult::Ready {
        let k = shared.lock();
        abort_unstarted_clone_child(&k, proc, child_slot, child_tid, Some(done));
        drop(k);
        return Err(match wait_res {
            WaitResult::Aborted => handle_slot_aborted(task),
            WaitResult::HelperDead => handle_helper_death(shared, task, proc, slot_idx),
            WaitResult::Ready => unreachable!(),
        });
    }
    let slot = proc.shm.slot(slot_idx);
    let vop = slot.read_op();
    let vaux0 = slot.read_aux0() as i64;
    if vop != RPC_VFORK_WAIT {
        // Helper returned an error directly to the parent guest without sending RPC_VFORK_WAIT;
        // abort the unstarted child task and process this next guest RPC on the next iteration.
        let k = shared.lock();
        abort_unstarted_clone_child(&k, proc, child_slot, child_tid, Some(done));
        drop(k);
        return Ok(true);
    }
    if vaux0 <= 0 {
        // Helper reported ACT_CLONE_THREAD failure via RPC_VFORK_WAIT.
        let err_ret = if vaux0 < 0 {
            vaux0 as u64
        } else {
            Errno::EAGAIN.to_syscall_return()
        };
        if let Some(exit) = finish_deferred_reply(
            shared,
            task,
            cpu,
            proc,
            slot_idx,
            old_pc,
            old_sp,
            err_ret,
            |cx| {
                abort_unstarted_clone_child(cx.kr(), proc, child_slot, child_tid, Some(done));
            },
        ) {
            return Err(exit);
        }
        return Ok(false);
    }
    // Child host thread is running: populate its host_tid immediately.
    child_sync.set_native_ids(proc.host_pid(), vaux0 as i32);

    // Sleep under BKL until the vfork child calls execve or exits.
    let mut clear_tid = 0u64;
    let mut is_group_exit = false;
    let waited = {
        let k = shared.lock();
        if let Some(nt) = task.native.borrow_mut().as_mut() {
            nt.in_rpc = true;
        }
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(shared, k, task, &mut state);
        crate::cgroup::enter_frozen(&cx);
        let r = loop {
            if done.load(Ordering::Acquire) || cx.task.killed.get() {
                break Ok(());
            }
            if let Err(e) = cx.wait_alone(None) {
                break Err(e);
            }
        };
        if !cx.t.group.borrow().frozen {
            cx.task.frozen.set(false);
        }
        if cx.task.killed.get() || r.is_err() {
            (is_group_exit, clear_tid) = prepare_exit(&mut cx);
        }
        r
    };
    if task.killed.get() || waited.is_err() {
        return Err(reply_exit_for_task(task, is_group_exit, clear_tid));
    }
    if let Some(exit) = finish_deferred_reply(
        shared,
        task,
        cpu,
        proc,
        slot_idx,
        old_pc,
        old_sp,
        parent_vtid as u64,
        |_| {},
    ) {
        return Err(exit);
    }
    Ok(false)
}

/// Runs a native guest thread until it exits or execs back into DBT.
pub(crate) fn run_loop(shared: &Arc<Shared>, task: &Rc<Task>, cpu: &mut Cpu) -> NativeExit {
    let entry = |doing, pc| Entry {
        tid: task.tid.get(),
        tgid: task.tgid,
        comm: task.comm.get(),
        doing,
        pc,
    };

    let mut preloaded_rpc = false;

    loop {
        let (proc, slot_idx, pending_fork) = {
            let mut nb = task.native.borrow_mut();
            let Some(nt) = nb.as_mut() else {
                task.sync.clear_native_ids();
                return NativeExit::ToDbt;
            };
            let pf = std::mem::take(&mut nt.pending_fork_resume);
            (nt.proc.clone(), nt.slot_idx, pf)
        };

        // If this is a newly forked child, wait for its RPC_FORK_DONE, populate its immutable ID
        // cache, and reply ACT_RESUME(0).
        if pending_fork
            && let Err(exit) = complete_fork_child_handshake(shared, task, &proc, slot_idx)
        {
            return exit;
        }

        // Wait outside the BKL for the helper thread to trap a syscall / kick / fault.
        if !preloaded_rpc {
            shared.resume_checks();
            task.sync.entry.leave();
            if let Err(exit) = wait_slot_or_exit(shared, task, &proc, slot_idx) {
                return exit;
            }
        } else {
            preloaded_rpc = false;
        }

        // Once the helper has trapped on this slot, the helper owns transitioning it to SLOT_FREE.
        if let Some(nt) = task.native.borrow_mut().as_mut() {
            nt.reset_slot_on_drop = false;
        }

        // Refresh host_tid (especially on first RPC of a cloned thread).
        let htid = proc.shm.slot(slot_idx).host_tid().load(Ordering::Acquire);
        if htid > 0 {
            task.sync.set_native_ids(proc.host_pid(), htid);
        }

        let (op, nr, fault_addr, fault_code, fault_esr, kick_restart, old_pc, old_sp) = {
            let slot = proc.shm.slot(slot_idx);
            slot.load_into_cpu(cpu.state_mut());
            let args = slot.read_args();
            (
                slot.read_op(),
                slot.read_nr(),
                args[0],
                args[1] as i32,
                args[2],
                slot.read_aux0(),
                slot.read_pc(),
                slot.read_sp(),
            )
        };

        let doing = match op {
            RPC_SYSCALL => Doing::Syscall(nr),
            RPC_FAULT => Doing::Fault,
            _ => Doing::Kick,
        };
        crate::kernel::doing(entry(doing, old_pc));
        task.sync.entry.enter(cpu.state(), op == RPC_SYSCALL);

        let mut clear_tid_for_exit = 0u64;
        let mut exit_is_group = false;
        let mut pending_action: Option<PendingAction> = None;
        let mut kick_after_pending = false;

        let flow = crate::bug::catch(|| {
            let k = shared.lock();
            if let Some(nt) = task.native.borrow_mut().as_mut() {
                nt.in_rpc = true;
            }
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(shared, k, task, &mut state);
            let _inline_guard = InlineIoGuard(cx.task);
            let mut flow = if cx.task.killed.get() {
                Flow::Exit
            } else {
                match op {
                    RPC_SYSCALL => {
                        {
                            let mut slot_io = cx.task.native_inline_io.borrow_mut();
                            let io =
                                slot_io.get_or_insert_with(|| Box::new(NativeInlineIo::default()));
                            proc.shm.slot(slot_idx).load_inline_io(io);
                        }
                        cx.task.native_inline_active.set(true);
                        let f = syscall::dispatch(&mut cx, cpu);
                        // Refresh cached credential IDs after any cred/ns-mutating syscall
                        // (including SYS_setregid = 143). In multi-threaded processes, per-thread
                        // creds can diverge, so disable the process-wide Fast-SVC cache instead.
                        if mutates_creds_or_ns(nr)
                            && let Some(nt) = cx.task.native.borrow().as_ref()
                        {
                            if cx.t.group.borrow().threads.len() == 1 {
                                let c = cx.cred();
                                nt.proc().update_creds(
                                    c.uid_out(c.ruid),
                                    c.uid_out(c.euid),
                                    c.gid_out(c.rgid),
                                    c.gid_out(c.egid),
                                );
                            } else {
                                nt.proc().disable_id_cache();
                            }
                        }
                        f
                    }
                    RPC_KICK => {
                        if kick_restart != 0 {
                            let st = cpu.state_mut();
                            st.orig_x0 = fault_addr;
                            st.x[0] = Errno::ERESTARTSYS.to_syscall_return();
                            signal::deliver(&mut cx, cpu, true)
                        } else {
                            signal::deliver(&mut cx, cpu, false)
                        }
                    }
                    RPC_FAULT => {
                        let (sig, info) =
                            fault_sig_info(nr as i32, fault_addr, fault_code, fault_esr);
                        signal::show_unhandled(&mut cx, cpu, sig, info.esr, "native fault");
                        signal::force(&mut cx, sig, info);
                        signal::deliver(&mut cx, cpu, false)
                    }
                    _ => Flow::Continue,
                }
            };
            if let Flow::Continue = flow
                && let Some(nt) = cx.task.native.borrow_mut().as_mut()
            {
                pending_action = nt.pending_action.take();
                // If killed before an mmap PendingAction is sent to the helper, drop the staged
                // action cleanly without touching `proc.ctrl_op` and exit immediately.
                if cx.task.killed.get()
                    && matches!(
                        pending_action,
                        Some(PendingAction::MapFd { .. } | PendingAction::MapAnon { .. })
                    )
                {
                    pending_action = None;
                    flow = Flow::Exit;
                } else if pending_action.is_some() {
                    debug_assert!(
                        !cx.has_native_staged_out(),
                        "PendingAction syscalls must not hold staged inline output"
                    );
                    if cx.invalidate_native_inline_io().is_err() {
                        let _ = cx.take_native_flush_fault();
                    }
                    kick_after_pending = cx.interrupted() || cx.task.killed.get();
                }
            }
            if let Flow::Exit = flow {
                (exit_is_group, clear_tid_for_exit) = prepare_exit(&mut cx);
            }
            flow
        });

        let flow = flow.unwrap_or_else(|| {
            task.sleeping.store(false, Ordering::SeqCst);
            crate::bug::kill(
                &shared.lock(),
                task,
                old_pc,
                format_args!("kernel panic in native syscall {nr}"),
            );
            Flow::Exit
        });

        match flow {
            Flow::Exit => {
                if let Some(io) = task.native_inline_io.borrow_mut().as_mut() {
                    io.clear_all();
                }
                return reply_exit_for_task(task, exit_is_group, clear_tid_for_exit);
            }
            Flow::Exec => {
                if let Some(io) = task.native_inline_io.borrow_mut().as_mut() {
                    io.clear_all();
                }
                // `execve` already replied ACT_EXIT_* to the old helper and installed the new one
                // (or cleared `native` if switching back to DBT).
                if !task.native_exec.get() {
                    task.sync.clear_native_ids();
                    return NativeExit::ToDbt;
                }
                continue;
            }
            Flow::Continue => {
                if let Some(nt) = task.native.borrow_mut().as_mut() {
                    nt.in_rpc = false;
                }
                match pending_action {
                    Some(PendingAction::MapFd {
                        fd,
                        addr,
                        len,
                        prot,
                        flags,
                        offset,
                        label,
                        pinned,
                        scan_fast_svc,
                    }) => {
                        if let Err(exit) = handle_pending_map_fd(
                            shared,
                            task,
                            cpu,
                            &proc,
                            slot_idx,
                            old_pc,
                            old_sp,
                            fd,
                            addr,
                            len,
                            prot,
                            flags,
                            offset,
                            label,
                            pinned,
                            scan_fast_svc,
                        ) {
                            return exit;
                        }
                    }
                    Some(PendingAction::MapAnon {
                        addr,
                        len,
                        prot,
                        flags,
                    }) => {
                        let slot = proc.shm.slot(slot_idx);
                        slot.write_reply(ACT_MAP_ANON, 0, prot, addr, len, 0, flags as u64);
                        wake_guest_slot(slot);
                        if kick_after_pending {
                            task.sync.kick_native();
                        }
                    }
                    Some(PendingAction::CloneThread {
                        child_slot,
                        stack,
                        tls,
                        flags,
                        parent_vtid,
                        child_vtid,
                        child_tid,
                        child_sync,
                        vfork_done,
                    }) => {
                        match handle_pending_clone_thread(
                            shared,
                            task,
                            cpu,
                            &proc,
                            slot_idx,
                            old_pc,
                            old_sp,
                            kick_after_pending,
                            child_slot,
                            stack,
                            tls,
                            flags,
                            parent_vtid,
                            child_vtid,
                            child_tid,
                            child_sync,
                            vfork_done,
                        ) {
                            Ok(preloaded) => preloaded_rpc = preloaded,
                            Err(exit) => return exit,
                        }
                    }
                    None => {
                        let is_sigreturn = op == RPC_SYSCALL && nr == SYS_RT_SIGRETURN;
                        let mut io_borrow = task.native_inline_io.borrow_mut();
                        reply_cpu_state(
                            proc.shm.slot(slot_idx),
                            cpu.state(),
                            old_pc,
                            old_sp,
                            is_sigreturn,
                            io_borrow.as_deref(),
                            proc.host_pid(),
                        );
                        if let Some(io) = io_borrow.as_deref_mut() {
                            io.clear_all();
                        }
                    }
                }
            }
        }
    }
}

// ---- Unified /proc/<pid>/maps mirroring for native processes ----

/// Formats `/proc/<pid>/maps` for a native helper process by reading the host kernel's live
/// `/proc/<host_pid>/maps`, keeping strictly guest VMAs (`< GUEST_VA_LIMIT`), hiding helper
/// stubs, and overlaying Appine guest paths/inodes from `mm`.
pub(crate) fn read_proc_maps(host_pid: i32, mm: &crate::mm::Mm) -> String {
    let raw = std::fs::read_to_string(format!("/proc/{host_pid}/maps")).unwrap_or_default();
    filter_and_overlay_proc_maps(&raw, mm, host_page_size())
}

fn filter_and_overlay_proc_maps(raw: &str, mm: &crate::mm::Mm, host_page: u64) -> String {
    use std::fmt::Write;
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page);
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms), Some(_), Some(_), Some(_)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Some((s_str, e_str)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(s_str, 16),
            u64::from_str_radix(e_str, 16),
        ) else {
            continue;
        };
        if start >= GUEST_VA_LIMIT || end > GUEST_VA_LIMIT || end <= start {
            continue;
        }
        // Excise the internal rt_sigreturn stub even if the host kernel merged it with an
        // adjacent guest r-xp VMA.
        let mut pieces = [(0u64, 0u64); 2];
        let mut npieces = 0usize;
        if end <= stub_start || start >= stub_end {
            pieces[0] = (start, end);
            npieces = 1;
        } else {
            if start < stub_start {
                pieces[npieces] = (start, stub_start);
                npieces += 1;
            }
            if end > stub_end {
                pieces[npieces] = (stub_end, end);
                npieces += 1;
            }
        }
        for &(seg_start, seg_end) in &pieces[..npieces] {
            let mut cur = seg_start;
            while cur < seg_end {
                if let Some((entry_start, entry)) = mm.native_label_for(cur, seg_end) {
                    let sub_end = seg_end.min(entry.end);
                    let off = entry.offset.saturating_add(cur - entry_start);
                    let dev = if entry.ino != 0 { "08:01" } else { "00:00" };
                    let prefix = format!(
                        "{cur:08x}-{sub_end:08x} {perms} {off:08x} {dev} {} ",
                        entry.ino
                    );
                    match &entry.name {
                        Some(name) => {
                            let name = String::from_utf8_lossy(name);
                            let _ = writeln!(out, "{prefix:<73}{name}");
                        }
                        None => {
                            let _ = writeln!(out, "{prefix}");
                        }
                    }
                    cur = sub_end;
                } else {
                    let sub_end = mm
                        .native_next_map_after(cur)
                        .map_or(seg_end, |next| next.min(seg_end));
                    // Mask host file offset/dev/ino on unlabeled mappings so host filesystem or
                    // memfd metadata never leaks into guest `/proc/<pid>/maps`.
                    let _ = writeln!(out, "{cur:08x}-{sub_end:08x} {perms} 00000000 00:00 0 ");
                    cur = sub_end;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes unit tests that mutate the process-global `ACTIVE_PROCS` counter so parallel
    /// test execution is deterministic.
    static ACTIVE_PROCS_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn native_exec_mode_parsing() {
        // Test against an explicit `None` host env so live developer shell vars never perturb tests.
        assert_eq!(mode_for_envp_with_host(&[], None), NativeMode::Auto);
        assert_eq!(
            mode_for_envp_with_host(&[b"APPINE_NATIVE_EXEC=".to_vec()], None),
            NativeMode::Auto
        );
        assert_eq!(mode_for_envp_with_host(&[], Some(b"1")), NativeMode::Always);
        assert_eq!(
            mode_for_envp_with_host(&[b"APPINE_NATIVE_EXEC=0".to_vec()], Some(b"1")),
            NativeMode::Disabled
        );

        // Explicit Always overrides: 1, true, on, all
        for val in [b"1".as_slice(), b"true", b"on", b"all", b"ALL"] {
            let entry = [b"APPINE_NATIVE_EXEC=".as_slice(), val].concat();
            assert_eq!(
                mode_for_envp_with_host(std::slice::from_ref(&entry), None),
                NativeMode::Always
            );
        }

        // Explicit Disabled escape hatches: 0, false, off, disabled
        for val in [b"0".as_slice(), b"false", b"off", b"disabled", b"DISABLED"] {
            let entry = [b"APPINE_NATIVE_EXEC=".as_slice(), val].concat();
            assert_eq!(
                mode_for_envp_with_host(std::slice::from_ref(&entry), None),
                NativeMode::Disabled
            );
        }

        // Explicit Auto and last-entry-wins precedence
        assert_eq!(
            mode_for_envp_with_host(&[b"APPINE_NATIVE_EXEC=auto".to_vec()], None),
            NativeMode::Auto
        );
        assert_eq!(
            mode_for_envp_with_host(
                &[
                    b"APPINE_NATIVE_EXEC=1".to_vec(),
                    b"APPINE_NATIVE_EXEC=0".to_vec(),
                ],
                None,
            ),
            NativeMode::Disabled
        );
        assert_eq!(
            mode_for_envp_with_host(
                &[
                    b"APPINE_NATIVE_EXEC=0".to_vec(),
                    b"APPINE_NATIVE_EXEC=auto".to_vec(),
                ],
                None,
            ),
            NativeMode::Auto
        );
    }

    #[test]
    fn fast_svc_toggle_and_lib_filter() {
        // Fast-SVC defaults on, honors explicit disable and host fallback
        assert!(fast_svc_enabled_with_host(&[], None));
        assert!(!fast_svc_enabled_with_host(
            &[b"APPINE_NATIVE_FAST_SVC=0".to_vec()],
            None
        ));
        assert!(fast_svc_enabled_with_host(
            &[b"APPINE_NATIVE_FAST_SVC=1".to_vec()],
            Some(b"0")
        ));

        // Fast-SVC library scanning targets only libc and dynamic-linker shared objects.
        for scanned in [
            b"/lib/aarch64-linux-gnu/libc.so.6".as_slice(),
            b"/lib/aarch64-linux-gnu/libc-2.31.so",
            b"/lib/ld-linux-aarch64.so.1",
            b"/lib/ld-musl-aarch64.so.1",
            b"/lib/aarch64-linux-gnu/libpthread.so.0",
        ] {
            assert!(
                should_scan_fast_svc_lib(Some(scanned)),
                "expected Fast-SVC scan for {}",
                String::from_utf8_lossy(scanned)
            );
        }
        assert!(!should_scan_fast_svc_lib(None));
        for skipped_lib in [
            b"/usr/lib/aarch64-linux-gnu/libQt6Core.so.6".as_slice(),
            b"/usr/lib/aarch64-linux-gnu/libLLVM-19.so.1",
            b"/usr/lib/aarch64-linux-gnu/libvulkan_virtio.so",
            b"/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
        ] {
            assert!(
                !should_scan_fast_svc_lib(Some(skipped_lib)),
                "expected Fast-SVC skip for {}",
                String::from_utf8_lossy(skipped_lib)
            );
        }
    }

    #[test]
    fn auto_eligible_exe_filter() {
        // Auto mode keeps tiny shells, coreutils, and system/session plumbing in DBT
        for skipped in [
            b"/bin/sh".as_slice(),
            b"/usr/bin/bash",
            b"/bin/dash",
            b"/bin/busybox",
            b"/usr/bin/env",
            b"/bin/true",
            b"/bin/false",
            b"/usr/bin/dirname",
            b"/usr/bin/basename",
            b"/usr/bin/cat",
            b"/usr/bin/dbus-daemon",
            b"/lib/systemd/systemd-journald",
            b"/usr/bin/dockerd",
            b"/usr/bin/containerd",
            b"/usr/bin/containerd-shim-runc-v2",
            b"/usr/bin/kded6",
            b"/usr/libexec/xdg-desktop-portal-kde",
            b"/usr/bin/pipewire",
            b"/usr/libexec/udisks2/udisksd",
            b"/usr/libexec/geoclue",
            b"/usr/libexec/geoclue-2.0/demos/agent",
            b"/usr/bin/fusermount3",
        ] {
            assert!(
                !is_auto_eligible(skipped),
                "expected DBT for {}",
                String::from_utf8_lossy(skipped)
            );
        }

        // Auto mode runs compilers, runtimes, benchmarks, and GUI/Wayland/Vulkan/KDE apps natively
        for native in [
            b"/usr/bin/gcc".as_slice(),
            b"/usr/bin/clang-19",
            b"/usr/bin/rustc",
            b"/usr/bin/cargo",
            b"/usr/bin/ld",
            b"/usr/bin/python3",
            b"/usr/bin/node",
            b"/usr/bin/java",
            b"/usr/bin/sqlite3",
            b"/usr/bin/openssl",
            b"/usr/local/bin/geekbench_aarch64",
            b"/usr/local/bin/diag-arm64",
            b"/usr/local/bin/vk_venus_probe_arm64",
            b"/usr/bin/kwin_wayland",
            b"/usr/bin/plasmashell",
            b"/usr/bin/foot",
            b"/usr/bin/kalk",
        ] {
            assert!(
                is_auto_eligible(native),
                "expected native for {}",
                String::from_utf8_lossy(native)
            );
        }
    }

    #[test]
    fn max_native_procs_parsing() {
        // Max procs default is 16, 0 means unlimited, last-entry-wins, strips trailing NUL.
        assert_eq!(max_native_procs_with_host(&[], None), 16);
        assert_eq!(
            max_native_procs_with_host(&[b"APPINE_NATIVE_MAX_PROCS=8".to_vec()], None),
            8
        );
        assert_eq!(
            max_native_procs_with_host(&[b"APPINE_NATIVE_MAX_PROCS=0".to_vec()], None),
            0
        );
        assert_eq!(
            max_native_procs_with_host(
                &[
                    b"APPINE_NATIVE_MAX_PROCS=8".to_vec(),
                    b"APPINE_NATIVE_MAX_PROCS=4\0".to_vec(),
                ],
                None,
            ),
            4
        );
        assert_eq!(
            max_native_procs_with_host(&[b"APPINE_NATIVE_MAX_PROCS=12\0".to_vec()], Some(b"2")),
            12
        );
        assert_eq!(max_native_procs_with_host(&[], Some(b"6")), 6);
    }

    #[test]
    fn proc_reservation_enforces_cap_and_releases_on_drop() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let base = ACTIVE_PROCS.load(Ordering::Acquire);
        let cap = base + 2;
        let r1 = ProcReservation::try_acquire(cap).expect("slot 1");
        let r2 = ProcReservation::try_acquire(cap).expect("slot 2");
        assert!(
            ProcReservation::try_acquire(cap).is_none(),
            "3rd acquisition must gracefully fall back to DBT when cap reached"
        );
        // Unlimited cap=0 still succeeds
        let r_unlim = ProcReservation::try_acquire(0).expect("unlimited");
        drop(r_unlim);
        drop(r1);
        let r3 = ProcReservation::try_acquire(cap).expect("slot freed after drop");
        drop(r2);
        drop(r3);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base);
    }

    #[test]
    fn shm_id_cache_updates_shared_tg_refcount_and_slot_reuse() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let shm = ShmMapping::create().expect("memfd shm");
        assert_eq!(shm.hdr().id_valid.load(Ordering::Acquire), 0);
        assert_eq!(shm.slot(0).state().load(Ordering::Acquire), SLOT_IDLE);
        assert_eq!(shm.slot(1).state().load(Ordering::Acquire), SLOT_FREE);
        // Simulate a forked child helper posting RPC_FORK_DONE before NativeProc wraps `shm`:
        // `new_with_reservation` must preserve `SLOT_REQ_READY` on slot 0.
        shm.slot(0).state().store(SLOT_REQ_READY, Ordering::Release);
        let pair = create_ctrl_socketpair().unwrap();
        let res = ProcReservation::try_acquire(0).unwrap();
        let proc = NativeProc::new_with_reservation(0, false, shm, pair.0, res);
        assert_eq!(
            proc.shm.slot(0).state().load(Ordering::Acquire),
            SLOT_REQ_READY
        );
        proc.set_ids([42, 7, 1000, 1000, 1000, 1000]);
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 1);
        assert_eq!(proc.shm.hdr().ids[0].load(Ordering::Acquire), 42);
        assert_eq!(proc.shm.hdr().ids[1].load(Ordering::Acquire), 7);

        proc.update_ppid(1);
        assert_eq!(proc.shm.hdr().ids[1].load(Ordering::Acquire), 1);

        proc.update_creds(0, 0, 0, 0);
        assert_eq!(proc.shm.hdr().ids[2].load(Ordering::Acquire), 0);
        assert_eq!(proc.shm.hdr().ids[3].load(Ordering::Acquire), 0);

        // Concurrent vfork refcount: id_valid stays 0 until ALL foreign thread groups release.
        proc.acquire_shared_tg();
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 0);
        proc.acquire_shared_tg();
        proc.release_shared_tg();
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 0);
        proc.release_shared_tg();
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 1);

        // Permanent disable stays disabled even after subsequent set_ids / release_shared_tg.
        proc.disable_id_cache();
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 0);
        proc.set_ids([42, 1, 0, 0, 0, 0]);
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 0);

        // Slot allocator must not reuse a slot freed without resetting while state != SLOT_FREE.
        let s1 = proc.alloc_slot().expect("slot 1");
        assert_eq!(s1, 1);
        proc.free_slot(s1, false);
        let s2 = proc.alloc_slot().expect("slot 2 while slot 1 draining");
        assert_eq!(s2, 2);
        proc.shm
            .slot(s1)
            .state()
            .store(SLOT_FREE, Ordering::Release);
        let s1_reused = proc.alloc_slot().expect("slot 1 reusable once SLOT_FREE");
        assert_eq!(s1_reused, 1);
        proc.free_slot(s1_reused, true);
        proc.free_slot(s2, true);

        drop(proc);
        drop(pair.1);
    }

    #[test]
    fn proc_maps_filter_hides_helper_overlays_guest_labels_and_drops_pinned_mapping() {
        struct DropTracker {
            base: NonNull<u8>,
            dropped: Arc<AtomicBool>,
        }
        unsafe impl Send for DropTracker {}
        unsafe impl Sync for DropTracker {}
        unsafe impl crate::gpu::Mapping for DropTracker {
            fn base(&self) -> NonNull<u8> {
                self.base
            }
            fn size(&self) -> usize {
                PAGE_SIZE as usize
            }
        }
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let mapping: Arc<dyn crate::gpu::Mapping> = Arc::new(DropTracker {
            base: NonNull::dangling(),
            dropped: dropped.clone(),
        });

        let mut mm = crate::mm::Mm::new();
        mm.set_native(12345);
        mm.native_record_map(
            0x0400000000,
            0x20000,
            0,
            Some(b"/usr/bin/demo".to_vec()),
            99,
            None,
        );
        mm.native_record_map(
            0x36fff00000,
            0x10000,
            0,
            Some(b"/dev/dri/renderD128".to_vec()),
            777,
            Some(mapping),
        );

        let fake_host_maps = "\
0400000000-0400010000 r-xp 00000000 00:00 0 \n\
0500000000-0500010000 rw-p 00003000 fd:02 99999 /memfd:host_secret\n\
36fff00000-36fff10000 rw-s 00000000 00:01 1234 /memfd:venus\n\
3ff8000000-3ff8001000 r-xp 00000000 00:00 0 \n\
55a0000000-55a0010000 r-xp 00000000 fd:00 555 /data/app/libappine_native_guest.so\n";

        let rendered = filter_and_overlay_proc_maps(fake_host_maps, &mm, PAGE_SIZE);
        assert!(rendered.contains("/usr/bin/demo"));
        assert!(rendered.contains("/dev/dri/renderD128"));
        assert!(!rendered.contains("libappine_native_guest.so"));
        assert!(!rendered.contains("3ff8000000"));
        // Unlabeled mappings must mask host offset/dev/ino and never leak host paths.
        assert!(rendered.contains("500000000-500010000 rw-p 00000000 00:00 0 "));
        assert!(!rendered.contains("fd:02"));
        assert!(!rendered.contains("99999"));
        assert!(!rendered.contains("host_secret"));
        assert!(!dropped.load(Ordering::SeqCst));

        // Merged VMA starting BEFORE a labeled entry (start < entry_start) must not mislabel
        // the leading unlabeled part, and merged SIGRET_STUB_VA must be excised cleanly.
        let merged_maps = "\
03ffff0000-0400010000 r-xp 00000000 00:00 0 \n\
3ff7ff0000-3ff8008000 r-xp 00000000 00:00 0 \n";
        let rendered_merged = filter_and_overlay_proc_maps(merged_maps, &mm, 16384);
        assert!(rendered_merged.contains("3ffff0000-400000000 r-xp 00000000 00:00 0 \n"));
        assert!(rendered_merged.contains("400000000-400010000 r-xp 00000000 08:01 99 "));
        assert!(rendered_merged.contains("3ff7ff0000-3ff8000000 r-xp 00000000 00:00 0 \n"));
        assert!(rendered_merged.contains("3ff8004000-3ff8008000 r-xp 00000000 00:00 0 \n"));
        assert!(!rendered_merged.contains("3ff8000000-3ff8004000"));

        // Unmapping the pinned GPU VA releases Arc<dyn Mapping> immediately
        mm.native_unmap(0x36fff00000, 0x10000);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn fast_svc_arm64_branch_range_and_skip_pattern_invariants() {
        const SVC0: u32 = 0xd400_0001;
        const MOV_X8_SIGRET: u32 = 0xd280_1168;
        const MOV_X8_CLONE: u32 = 0xd280_1b88;
        const MOV_X8_CLONE3: u32 = 0xd280_3668;

        let should_patch = |words: &[u32], idx: usize| -> bool {
            if words[idx] != SVC0 {
                return false;
            }
            if idx > 0 && matches!(words[idx - 1], MOV_X8_SIGRET | MOV_X8_CLONE | MOV_X8_CLONE3) {
                return false;
            }
            true
        };

        let sample = [
            0xd280_1588,
            SVC0, // mov x8, #172 (getpid); svc #0 -> PATCH
            MOV_X8_SIGRET,
            SVC0, // rt_sigreturn -> SKIP
            MOV_X8_CLONE,
            SVC0, // clone -> SKIP
            MOV_X8_CLONE3,
            SVC0,        // clone3 -> SKIP
            0xd503_201f, // nop -> SKIP
        ];
        assert!(should_patch(&sample, 1));
        assert!(!should_patch(&sample, 3));
        assert!(!should_patch(&sample, 5));
        assert!(!should_patch(&sample, 7));
        assert!(!should_patch(&sample, 8));

        // Verify signed 26-bit AArch64 B/BL range bounds (+/-128 MiB)
        let in_range = |pc: u64, target: u64| -> bool {
            let diff = target.wrapping_sub(pc) as i64;
            (diff & 3) == 0 && (-(1i64 << 27)..(1i64 << 27)).contains(&diff)
        };
        assert!(in_range(0x1000_0000, 0x17ff_fffc));
        assert!(!in_range(0x1000_0000, 0x1800_0000));
        assert!(in_range(0x1800_0000, 0x1000_0000));
        assert!(!in_range(0x1800_0000, 0x0fff_fffc));
    }

    #[test]
    fn process_vm_read_write_and_cstr_enforce_va_limit_and_work_below_ceiling() {
        let pid = std::process::id() as i32;
        let mut dst = [0u8; 20];

        // Addresses at, above, or straddling GUEST_VA_LIMIT must be rejected with EFAULT.
        assert_eq!(vm_read(pid, GUEST_VA_LIMIT, &mut dst), Err(Errno::EFAULT));
        assert_eq!(
            vm_read(pid, GUEST_VA_LIMIT - 4, &mut dst[..8]),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            vm_read(pid, u64::MAX - 2, &mut dst[..8]),
            Err(Errno::EFAULT)
        );
        assert_eq!(vm_read(pid, GUEST_VA_LIMIT, &mut []), Err(Errno::EFAULT));
        assert_eq!(vm_write(pid, GUEST_VA_LIMIT, b"hello"), Err(Errno::EFAULT));
        assert_eq!(
            vm_write(pid, GUEST_VA_LIMIT - 2, b"hello"),
            Err(Errno::EFAULT)
        );
        assert_eq!(vm_read_cstr(pid, GUEST_VA_LIMIT, 64), Err(Errno::EFAULT));
        let mut small = [0u8; 32];
        assert_eq!(
            vm_read_cstr_into(pid, GUEST_VA_LIMIT, &mut small, 64),
            Err(Errno::EFAULT)
        );

        // Map a scratch page strictly below GUEST_VA_LIMIT to exercise real process_vm_readv/writev.
        let page = host_page_size() as usize;
        let ptr = unsafe {
            libc::mmap(
                0x2000_0000usize as *mut libc::c_void,
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        let addr = ptr as u64;
        if addr + (page as u64) <= GUEST_VA_LIMIT {
            let src = b"hello-native-backend\0trailing";
            unsafe {
                std::ptr::copy_nonoverlapping(src.as_ptr(), ptr.cast::<u8>(), src.len());
            }

            vm_read(pid, addr, &mut dst).unwrap();
            assert_eq!(&dst, b"hello-native-backend");

            let s = vm_read_cstr(pid, addr, 64).unwrap();
            assert_eq!(s, b"hello-native-backend");

            let n = vm_read_cstr_into(pid, addr, &mut small, 64).unwrap();
            assert_eq!(n, Some(20));
            assert_eq!(&small[..20], b"hello-native-backend");

            vm_write(pid, addr, b"WORLD").unwrap();
            let mut verify = [0u8; 5];
            unsafe {
                std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), verify.as_mut_ptr(), 5);
            }
            assert_eq!(&verify, b"WORLD");
        }
        unsafe {
            libc::munmap(ptr, page);
        }
    }

    #[test]
    fn helper_launch_resolves_apk_zip_path_via_linker64_and_direct_paths() {
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/split_config.arm64_v8a.apk!/lib/arm64-v8a/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/split_config.arm64_v8a.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec("/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk"),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/lib/arm64/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/lib/arm64/libappine_native_guest.so"
                    .to_owned()
            )
        );

        let apk = "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk";
        let zip_spec = "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so";
        let launch = resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
            let s = p.to_str().unwrap();
            (s == apk && mode == libc::R_OK) || (s == "/system/bin/linker64" && mode == libc::X_OK)
        });
        assert_eq!(
            launch,
            Some(HelperLaunch::AndroidLinker {
                linker: CString::new("/system/bin/linker64").unwrap(),
                target: CString::new(zip_spec).unwrap(),
            })
        );

        // Missing linker64 or unreadable APK returns None cleanly for DBT fallback
        assert_eq!(
            resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == apk && mode == libc::R_OK
            }),
            None
        );
        assert_eq!(
            resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == "/system/bin/linker64" && mode == libc::X_OK
            }),
            None
        );

        // Extracted or host-filesystem executable uses Direct launch
        let direct_spec = "/tmp/libappine_native_guest.so";
        assert_eq!(
            resolve_helper_spec_with(direct_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == direct_spec && mode == libc::X_OK
            }),
            Some(HelperLaunch::Direct {
                exe: CString::new(direct_spec).unwrap(),
            })
        );

        // Explicit missing override must return None rather than falling back to dladdr
        assert_eq!(
            resolve_helper_launch(Some(Path::new(
                "/nonexistent/appine_native_guest_missing.so"
            ))),
            None
        );
    }

    #[test]
    fn reserve_for_exec_only_activates_on_tier_3() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let helper = Arc::new(HelperLaunch::Direct {
            exe: CString::new("/tmp/libappine_native_guest.so").unwrap(),
        });
        let force_env = [
            b"APPINE_NATIVE_EXEC=1".to_vec(),
            b"APPINE_NATIVE_MAX_PROCS=16".to_vec(),
        ];
        for non_native in [Tier::Interpreter, Tier::Dbt, Tier::DirectArena] {
            assert!(
                reserve_for_exec(
                    non_native,
                    Some(&helper),
                    &force_env,
                    b"/usr/bin/python3",
                    None
                )
                .is_none(),
                "{non_native:?} must never enter native execution"
            );
        }
        assert!(
            reserve_for_exec(Tier::Native, None, &force_env, b"/usr/bin/python3", None).is_none(),
            "Tier::Native without resolved helper must stay in DBT"
        );
        let reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &force_env,
            b"/bin/busybox",
            None,
        );
        assert!(
            reserved.is_some(),
            "Tier::Native with APPINE_NATIVE_EXEC=1 should reserve"
        );
        drop(reserved);

        // Tier::Native in explicit auto mode still filters lightweight commands to Tier 1 DBT.
        let auto_env = [
            b"APPINE_NATIVE_EXEC=auto".to_vec(),
            b"APPINE_NATIVE_MAX_PROCS=16".to_vec(),
        ];
        assert!(
            reserve_for_exec(
                Tier::Native,
                Some(&helper),
                &auto_env,
                b"/bin/busybox",
                None
            )
            .is_none()
        );
        let auto_reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &auto_env,
            b"/usr/bin/python3",
            None,
        );
        assert!(auto_reserved.is_some());
        drop(auto_reserved);
    }

    #[test]
    fn inline_io_boundary_sizes_coalescing_and_multi_slice_limits() {
        let mut io = NativeInlineIo::default();
        let base_in = 0x10_0000u64;
        let base_out = 0x20_0000u64;

        // Input boundary sizes: 0, 1, 4095, 4096 (exact fit) vs 4097 (overflow fallback).
        let pattern: Vec<u8> = (0..=4096usize).map(|i| (i * 31 + 7) as u8).collect();
        io.in_buf[..4096].copy_from_slice(&pattern[..4096]);
        io.in_slices[0] = NativeInlineSlice {
            va: base_in,
            off: 0,
            len: 4096,
            _pad: 0,
        };
        io.in_cnt = 1;

        assert!(!io.try_read(base_in, &mut []));
        let mut b1 = [0u8; 1];
        assert!(io.try_read(base_in, &mut b1));
        assert_eq!(b1[0], pattern[0]);
        let mut b4095 = vec![0u8; 4095];
        assert!(io.try_read(base_in + 1, &mut b4095));
        assert_eq!(&b4095[..], &pattern[1..4096]);
        let mut b4096 = vec![0u8; 4096];
        assert!(io.try_read(base_in, &mut b4096));
        assert_eq!(&b4096[..], &pattern[..4096]);
        let mut b4097 = vec![0u8; 4097];
        assert!(!io.try_read(base_in, &mut b4097));

        // Output staging boundary sizes: 0, 1, 4095, 4096 (exact fit) vs 4097 (fallback).
        io.out_caps[0] = NativeInlineSlice {
            va: base_out,
            off: 0,
            len: 4096,
            _pad: 0,
        };
        io.out_cap_cnt = 1;

        assert!(!io.try_stage_write(base_out, &[]));
        // Any write attempt invalidates cached inputs.
        assert_eq!(io.in_cnt, 0);
        assert!(io.try_stage_write(base_out, &pattern[..1]));
        assert!(io.try_stage_write(base_out + 1, &pattern[1..4096]));
        // Contiguous writes coalesce into 1 slice totaling 4096 B.
        assert_eq!(io.out_cnt, 1);
        assert_eq!(io.out_used, 4096);
        assert_eq!(io.out_slices[0].va, base_out);
        assert_eq!(io.out_slices[0].off, 0);
        assert_eq!(io.out_slices[0].len, 4096);
        assert_eq!(&io.out_buf[..4096], &pattern[..4096]);
        // Byte 4097 exceeds capacity -> rejects cleanly so caller flushes & falls back.
        assert!(!io.try_stage_write(base_out, &[0xaa]));

        // > 4 non-contiguous slices within covered caps: first 4 stage, 5th triggers fallback.
        io.clear_staged();
        assert!(io.try_stage_write(base_out, b"AAAA"));
        assert!(io.try_stage_write(base_out + 16, b"BBBB"));
        assert!(io.try_stage_write(base_out + 32, b"CCCC"));
        assert!(io.try_stage_write(base_out + 48, b"DDDD"));
        assert_eq!(io.out_cnt, 4);
        assert!(!io.try_stage_write(base_out + 64, b"EEEE"));
        assert_eq!(io.out_cnt, 4);

        // Uncovered VA rejects cleanly.
        io.clear_staged();
        assert!(!io.try_stage_write(0x90_0000, b"NOPE"));
    }

    #[test]
    fn slot_ref_rejects_untrusted_shm_bounds_and_eliminates_toctou() {
        let shm = ShmMapping::create().expect("memfd shm");
        let slot = shm.slot(0);
        let mut io = NativeInlineIo::default();

        // 1. Out-of-range slice counts (> 4 and 255) are rejected cleanly without panic or OOB.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(5);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(255);
        }
        slot.load_inline_io(&mut io);
        assert_eq!(io.in_cnt, 0);
        assert_eq!(io.out_cap_cnt, 0);

        // 2. Mixed malicious input slices: zero-len, OOB offset+len, u16 overflow, VA below min,
        //    VA at/above GUEST_VA_LIMIT, and VA straddling GUEST_VA_LIMIT -> all skipped.
        let bad_in = [
            NativeInlineSlice {
                va: 0x10_0000,
                off: 0,
                len: 0, // zero length
                _pad: 0,
            },
            NativeInlineSlice {
                va: 0x10_0000,
                off: 4090,
                len: 10, // off + len = 4100 > 4096
                _pad: 0,
            },
            NativeInlineSlice {
                va: 0x10_0000,
                off: u16::MAX,
                len: 16, // off + len > 4096
                _pad: 0,
            },
            NativeInlineSlice {
                va: GUEST_VA_LIMIT - 4,
                off: 0,
                len: 8, // straddles GUEST_VA_LIMIT
                _pad: 0,
            },
        ];
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write(bad_in);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps).write([
                NativeInlineSlice {
                    va: GUEST_VA_MIN - 1,
                    off: 0,
                    len: 8,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x10_0000,
                    off: 0,
                    len: 4097, // > NATIVE_INLINE_OUT_MAX
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: GUEST_VA_LIMIT,
                    off: 0,
                    len: 16,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x10_0000,
                    off: 0,
                    len: 0,
                    _pad: 0,
                },
            ]);
        }
        slot.load_inline_io(&mut io);
        assert_eq!(io.in_cnt, 0);
        assert_eq!(io.out_cap_cnt, 0);

        // 3. Overlapping SHM slices whose combined length exceeds 4096 B: first 2 fit (4096 B),
        //    3rd and 4th are cleanly skipped without overflowing host `in_buf`.
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::write_bytes(in_base, 0x5a, 2048);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice {
                    va: 0x10_0000,
                    off: 0,
                    len: 2048,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x20_0000,
                    off: 0,
                    len: 2048,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x30_0000,
                    off: 0,
                    len: 1,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x40_0000,
                    off: 0,
                    len: 16,
                    _pad: 0,
                },
            ]);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(0);
        }
        slot.load_inline_io(&mut io);
        assert_eq!(io.in_cnt, 2);

        // 4. Anti-TOCTOU: mutating SHM payload AFTER `load_inline_io` must not affect `try_read`.
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::write_bytes(in_base, 0xee, 2048);
        }
        let mut check = [0u8; 16];
        assert!(io.try_read(0x10_0000, &mut check));
        assert_eq!(check, [0x5a; 16]);
        assert!(!io.try_read(0x30_0000, &mut check[..1]));

        // 5. `write_inline_out` sets INLINE_FLAG_OUT_VALID + payload; `write_simple_reply` clears it.
        let slices = [
            NativeInlineSlice {
                va: 0x50_0000,
                off: 0,
                len: 11,
                _pad: 0,
            },
            NativeInlineSlice::default(),
            NativeInlineSlice::default(),
            NativeInlineSlice::default(),
        ];
        slot.write_inline_out(b"hello-world", &slices, 1);
        unsafe {
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_flags).read(),
                INLINE_FLAG_OUT_VALID
            );
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 1);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_out_slices[0]).read(),
                slices[0]
            );
            let mut got = [0u8; 11];
            let src = std::ptr::addr_of!((*slot.ptr).inline_out).cast::<u8>();
            std::ptr::copy_nonoverlapping(src, got.as_mut_ptr(), 11);
            assert_eq!(&got, b"hello-world");
        }
        slot.write_simple_reply(ACT_DELIVER_SIG, 0, 0);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_flags).read(), 0);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 0);
        }
    }

    #[test]
    fn cx_inline_io_enforces_write_ordering_and_efault_flush_propagation() {
        use crate::uaccess::UserSlice;

        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, _) = crate::pseudo::tests::add_task(&mut kernel, 30, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        let k = shared.lock();
        let task = k.tasks[&proc.pid].clone();
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(&shared, k, &task, &mut state);

        // Map one RW page and one RO page in the task's Mm.
        let map_flags = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32;
        let rw_va = cx
            .mm_mut()
            .mmap(
                0,
                PAGE_SIZE,
                (libc::PROT_READ | libc::PROT_WRITE) as u32,
                map_flags,
                None,
            )
            .expect("rw page");
        let ro_va = cx
            .mm_mut()
            .mmap(0, PAGE_SIZE, libc::PROT_READ as u32, map_flags, None)
            .expect("ro page");
        let unmapped_va = 0x30_0000u64;

        // 1. Strict read-after-write coherence & multi-slice write-ordering:
        //    stage writes into RW page (including overlapping write), then read_user must flush
        //    staged writes in order BEFORE reading from Mm so the new bytes are visible.
        let mut io = Box::new(NativeInlineIo::default());
        io.in_buf[..8].copy_from_slice(b"OLD_DATA");
        io.in_slices[0] = NativeInlineSlice {
            va: rw_va,
            off: 0,
            len: 8,
            _pad: 0,
        };
        io.in_cnt = 1;
        io.out_caps[0] = NativeInlineSlice {
            va: rw_va,
            off: 0,
            len: 64,
            _pad: 0,
        };
        io.out_cap_cnt = 1;
        *cx.task.native_inline_io.borrow_mut() = Some(io);
        cx.task.native_inline_active.set(true);

        let mut buf = [0u8; 8];
        cx.read_user(UserSlice::new(rw_va, 8), &mut buf).unwrap();
        assert_eq!(&buf, b"OLD_DATA");

        // Stage two overlapping writes; order must make slice 1 overwrite bytes [4..8].
        cx.write_user(UserSlice::new(rw_va, 8), b"12345678")
            .unwrap();
        cx.write_user(UserSlice::new(rw_va + 4, 8), b"WXYZ9999")
            .unwrap();
        assert!(cx.has_native_staged_out());

        // Reading back flushes staged writes in strict order and returns "1234WXYZ9999".
        let mut after = [0u8; 12];
        cx.read_user(UserSlice::new(rw_va, 12), &mut after).unwrap();
        assert!(!cx.has_native_staged_out());
        assert_eq!(&after, b"1234WXYZ9999");

        // 2. >4 non-contiguous slices flush slices 0..4 in order before writing slice 5.
        for i in 0u64..5 {
            cx.write_user(UserSlice::new(rw_va + i * 10, 4), &[b'A' + i as u8; 4])
                .unwrap();
        }
        // 5th write triggered flush of slices 0..4 and wrote slice 5 directly.
        assert!(!cx.has_native_staged_out());
        for i in 0u64..5 {
            let mut got = [0u8; 4];
            cx.mm()
                .read(UserSlice::new(rw_va + i * 10, 4), &mut got)
                .unwrap();
            assert_eq!(got, [b'A' + i as u8; 4]);
        }

        // 3. EFAULT propagation on read-only guest buffer during flush triggered by overflow write.
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.out_caps[0] = NativeInlineSlice {
                va: ro_va,
                off: 0,
                len: 64,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        // Staged optimistically (simulating concurrent mprotect(PROT_READ) after probe).
        cx.write_user(UserSlice::new(ro_va, 8), b"RO_WRITE")
            .unwrap();
        // Uncovered write forces flush of ro_va -> must propagate EFAULT and NOT write rw_va!
        cx.mm().write(UserSlice::new(rw_va, 4), b"KEEP").unwrap();
        assert_eq!(
            cx.write_user(UserSlice::new(rw_va, 4), b"CLOB"),
            Err(Errno::EFAULT)
        );
        let mut keep = [0u8; 4];
        cx.mm().read(UserSlice::new(rw_va, 4), &mut keep).unwrap();
        assert_eq!(&keep, b"KEEP");
        // Sticky fault also prevents write_user_partial from writing subsequent data.
        assert_eq!(cx.write_user_partial(rw_va, b"PART"), 0);
        assert_eq!(cx.take_native_flush_fault(), Some(Errno::EFAULT));

        // 4. EFAULT propagation on unmapped guest buffer during `cx.unlocked(...)`.
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.out_caps[0] = NativeInlineSlice {
                va: unmapped_va,
                off: 0,
                len: 64,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        cx.write_user(UserSlice::new(unmapped_va, 8), b"UNMAPPED")
            .unwrap();
        cx.unlocked(|| ());
        assert!(cx.has_native_flush_fault());
        assert_eq!(
            cx.read_user(UserSlice::new(rw_va, 4), &mut keep),
            Err(Errno::EFAULT)
        );
        assert_eq!(cx.take_native_flush_fault(), Some(Errno::EFAULT));

        cx.task.native_inline_active.set(false);
    }

    #[test]
    fn cx_inline_io_syscall_layouts_for_read_write_ppoll_sendmsg_recvmsg_ioctl() {
        use crate::uaccess::UserSlice;

        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 31, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        let k = shared.lock();
        let task = k.tasks[&proc.pid].clone();
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(&shared, k, &task, &mut state);

        // Allocate 2 RW pages (8192 B) so we can exercise <=4096 B inline vs 4097 B fallback.
        let mem = cx
            .mm_mut()
            .mmap(
                0,
                PAGE_SIZE * 2,
                (libc::PROT_READ | libc::PROT_WRITE) as u32,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32,
                None,
            )
            .expect("8 KiB guest scratch");

        let run_sc = |cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]| -> i64 {
            let st = cpu.state_mut();
            st.x[8] = nr;
            st.x[..6].copy_from_slice(&args);
            let _ = syscall::dispatch(cx, cpu);
            cpu.state().x[0] as i64
        };

        // Create a pipe via SYS_pipe2(59) and exercise write/read/ppoll with inline staging.
        let fds_va = mem;
        assert_eq!(run_sc(&mut cx, &mut cpu, 59, [fds_va, 0, 0, 0, 0, 0]), 0);
        let mut fd_raw = [0u8; 8];
        cx.mm()
            .read(UserSlice::new(fds_va, 8), &mut fd_raw)
            .unwrap();
        let rfd = i32::from_le_bytes(fd_raw[..4].try_into().unwrap()) as u64;
        let wfd = i32::from_le_bytes(fd_raw[4..8].try_into().unwrap()) as u64;

        let buf_va = mem + 64;
        // 1. Small write (4096 B) via inline_in: guest Mm holds zeros, inline_in holds real payload!
        let payload: Vec<u8> = (0..4096usize).map(|i| (i * 13 + 3) as u8).collect();
        let mut io = Box::new(NativeInlineIo::default());
        io.in_buf[..4096].copy_from_slice(&payload);
        io.in_slices[0] = NativeInlineSlice {
            va: buf_va,
            off: 0,
            len: 4096,
            _pad: 0,
        };
        io.in_cnt = 1;
        *cx.task.native_inline_io.borrow_mut() = Some(io);
        cx.task.native_inline_active.set(true);
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 64, [wfd, buf_va, 4096, 0, 0, 0]),
            4096
        );
        cx.task.native_inline_active.set(false);

        // 2. Small ppoll (1 pollfd) staged in BOTH inline_in and out_caps: revents staged inline!
        let pfd_va = mem + 16;
        let mut pfd_bytes = [0u8; 8];
        pfd_bytes[..4].copy_from_slice(&(rfd as i32).to_le_bytes());
        pfd_bytes[4..6].copy_from_slice(&libc::POLLIN.to_le_bytes());
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.in_buf[..8].copy_from_slice(&pfd_bytes);
            io.in_slices[0] = NativeInlineSlice {
                va: pfd_va,
                off: 0,
                len: 8,
                _pad: 0,
            };
            io.in_cnt = 1;
            io.out_caps[0] = NativeInlineSlice {
                va: pfd_va,
                off: 0,
                len: 8,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        cx.task.native_inline_active.set(true);
        // Zero timeout pointer (0) -> pipe already readable -> returns immediately with staged revents.
        assert_eq!(run_sc(&mut cx, &mut cpu, 73, [pfd_va, 1, 0, 0, 8, 0]), 1);
        {
            let b = cx.task.native_inline_io.borrow();
            let io = b.as_deref().unwrap();
            assert_eq!(io.out_cnt, 1);
            assert_eq!(io.out_slices[0].va, pfd_va);
            assert_eq!(io.out_slices[0].len, 8);
            let revents = i16::from_le_bytes([io.out_buf[6], io.out_buf[7]]);
            assert_eq!(revents, libc::POLLIN);
        }
        cx.task.native_inline_active.set(false);

        // 3. Small read (4096 B) via inline out_cap: staged into out_buf (not Mm).
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.out_caps[0] = NativeInlineSlice {
                va: buf_va,
                off: 0,
                len: 4096,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        cx.task.native_inline_active.set(true);
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 63, [rfd, buf_va, 4096, 0, 0, 0]),
            4096
        );
        {
            let b = cx.task.native_inline_io.borrow();
            let io = b.as_deref().unwrap();
            assert_eq!(io.out_cnt, 1);
            assert_eq!(io.out_used, 4096);
            assert_eq!(&io.out_buf[..4096], &payload[..]);
        }
        cx.task.native_inline_active.set(false);

        // 4. >4096 B (4097 B) write & read fallback via Mm (no inline slices).
        let big_payload: Vec<u8> = (0..4097usize).map(|i| (i * 7 + 1) as u8).collect();
        cx.mm()
            .write(UserSlice::new(buf_va, 4097), &big_payload)
            .unwrap();
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            b.as_deref_mut().unwrap().clear_all();
        }
        cx.task.native_inline_active.set(true);
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 64, [wfd, buf_va, 4097, 0, 0, 0]),
            4097
        );
        let big_dst = buf_va;
        cx.mm()
            .write(UserSlice::new(big_dst, 4097), &vec![0u8; 4097])
            .unwrap();
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 63, [rfd, big_dst, 4097, 0, 0, 0]),
            4097
        );
        assert!(!cx.has_native_staged_out());
        let mut big_got = vec![0u8; 4097];
        cx.mm()
            .read(UserSlice::new(big_dst, 4097), &mut big_got)
            .unwrap();
        assert_eq!(big_got, big_payload);
        cx.task.native_inline_active.set(false);

        // 5. AF_UNIX socketpair sendmsg (2 iovecs) + recvmsg (msghdr + 2 iovecs) inline!
        let sp_va = mem + 32;
        assert_eq!(
            run_sc(
                &mut cx,
                &mut cpu,
                199, /* SYS_socketpair */
                [
                    libc::AF_UNIX as u64,
                    libc::SOCK_DGRAM as u64,
                    0,
                    sp_va,
                    0,
                    0
                ]
            ),
            0
        );
        let mut sp_raw = [0u8; 8];
        cx.mm().read(UserSlice::new(sp_va, 8), &mut sp_raw).unwrap();
        let s0 = i32::from_le_bytes(sp_raw[..4].try_into().unwrap()) as u64;
        let s1 = i32::from_le_bytes(sp_raw[4..8].try_into().unwrap()) as u64;

        let hdr_va = mem + 128;
        let iov_va = mem + 256;
        let p0_va = mem + 320;
        let p1_va = mem + 384;
        let mut mh = [0u8; 56];
        mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
        mh[24..32].copy_from_slice(&2u64.to_le_bytes());
        let mut iovs = [0u8; 32];
        iovs[0..8].copy_from_slice(&p0_va.to_le_bytes());
        iovs[8..16].copy_from_slice(&5u64.to_le_bytes());
        iovs[16..24].copy_from_slice(&p1_va.to_le_bytes());
        iovs[24..32].copy_from_slice(&6u64.to_le_bytes());

        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.in_buf[0..56].copy_from_slice(&mh);
            io.in_buf[56..88].copy_from_slice(&iovs);
            io.in_buf[88..93].copy_from_slice(b"hello");
            io.in_buf[93..99].copy_from_slice(b"-world");
            io.in_slices = [
                NativeInlineSlice {
                    va: hdr_va,
                    off: 0,
                    len: 56,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: iov_va,
                    off: 56,
                    len: 32,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: p0_va,
                    off: 88,
                    len: 5,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: p1_va,
                    off: 93,
                    len: 6,
                    _pad: 0,
                },
            ];
            io.in_cnt = 4;
        }
        cx.task.native_inline_active.set(true);
        assert_eq!(run_sc(&mut cx, &mut cpu, 211, [s0, hdr_va, 0, 0, 0, 0]), 11);
        cx.task.native_inline_active.set(false);

        // recvmsg: msghdr + iov in inline_in, msghdr + p0 + p1 in out_caps.
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.in_buf[0..56].copy_from_slice(&mh);
            io.in_buf[56..88].copy_from_slice(&iovs);
            io.in_slices[0] = NativeInlineSlice {
                va: hdr_va,
                off: 0,
                len: 56,
                _pad: 0,
            };
            io.in_slices[1] = NativeInlineSlice {
                va: iov_va,
                off: 56,
                len: 32,
                _pad: 0,
            };
            io.in_cnt = 2;
            io.out_caps[0] = NativeInlineSlice {
                va: hdr_va,
                off: 0,
                len: 56,
                _pad: 0,
            };
            io.out_caps[1] = NativeInlineSlice {
                va: p0_va,
                off: 0,
                len: 5,
                _pad: 0,
            };
            io.out_caps[2] = NativeInlineSlice {
                va: p1_va,
                off: 0,
                len: 6,
                _pad: 0,
            };
            io.out_cap_cnt = 3;
        }
        cx.task.native_inline_active.set(true);
        assert_eq!(run_sc(&mut cx, &mut cpu, 212, [s1, hdr_va, 0, 0, 0, 0]), 11);
        {
            let b = cx.task.native_inline_io.borrow();
            let io = b.as_deref().unwrap();
            // Slices: p0 ("hello"), p1 ("-world"), hdr+40..52 (coalesced controllen + flags)!
            assert_eq!(io.out_cnt, 3);
            let mut got_p0 = [0u8; 5];
            let mut got_p1 = [0u8; 6];
            for s in &io.out_slices[..usize::from(io.out_cnt)] {
                let data = &io.out_buf[usize::from(s.off)..usize::from(s.off) + usize::from(s.len)];
                if s.va == p0_va {
                    got_p0.copy_from_slice(data);
                } else if s.va == p1_va {
                    got_p1.copy_from_slice(data);
                }
            }
            assert_eq!(&got_p0, b"hello");
            assert_eq!(&got_p1, b"-world");
        }
        cx.task.native_inline_active.set(false);

        // 6. Real _IOC_READ|_IOC_WRITE ioctl (`SYNC_IOC_FILE_INFO` = 0xc0383e04) on a GpuFence
        //    with inline input (`sync_file_info`) and 2-slice inline output (`sync_fence_info` +
        //    updated `sync_file_info`), matching guest.c's `SYS_ioctl` staging layout.
        let (pr, pw) = appine_hal::pipe_nonblock().unwrap();
        appine_hal::write(pw.as_raw_fd(), b"1").unwrap();
        drop(pw);
        let info_va = mem + 512;
        let fences_va = mem + 640;
        let mut sfi = [0u8; 56];
        sfi[40..44].copy_from_slice(&1u32.to_le_bytes()); // num_fences = 1
        sfi[48..56].copy_from_slice(&fences_va.to_le_bytes()); // sync_fence_info ptr
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.in_buf[..56].copy_from_slice(&sfi);
            io.in_slices[0] = NativeInlineSlice {
                va: info_va,
                off: 0,
                len: 56,
                _pad: 0,
            };
            io.in_cnt = 1;
            io.out_caps[0] = NativeInlineSlice {
                va: info_va,
                off: 0,
                len: 56,
                _pad: 0,
            };
            io.out_caps[1] = NativeInlineSlice {
                va: fences_va,
                off: 0,
                len: 80,
                _pad: 0,
            };
            io.out_cap_cnt = 2;
        }
        cx.task.native_inline_active.set(true);
        // Exercise `gpu::fence_info` directly to verify the 2-slice inline staging path without
        // requiring host Vulkan.
        assert_eq!(
            crate::syscall::gpu::fence_info(&mut cx, pr.as_raw_fd(), info_va),
            Ok(0)
        );
        drop(pr);
        {
            let b = cx.task.native_inline_io.borrow();
            let io = b.as_deref().unwrap();
            assert_eq!(io.out_cnt, 2);
            assert_eq!(io.out_slices[0].va, fences_va);
            assert_eq!(io.out_slices[0].len, 80);
            assert_eq!(io.out_slices[1].va, info_va);
            assert_eq!(io.out_slices[1].len, 56);
            let f_off = usize::from(io.out_slices[0].off);
            let i_off = usize::from(io.out_slices[1].off);
            assert_eq!(&io.out_buf[f_off..f_off + 10], b"virtio_gpu");
            assert_eq!(
                i32::from_le_bytes(io.out_buf[f_off + 64..f_off + 68].try_into().unwrap()),
                1
            );
            assert_eq!(&io.out_buf[i_off..i_off + 10], b"virtio_gpu");
            assert_eq!(
                u32::from_le_bytes(io.out_buf[i_off + 40..i_off + 44].try_into().unwrap()),
                1
            );
        }
        cx.task.native_inline_active.set(false);

        // 7. fstat on pipe fd stages 128 B struct stat inline.
        let stat_va = mem + 768;
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.out_caps[0] = NativeInlineSlice {
                va: stat_va,
                off: 0,
                len: 128,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        cx.task.native_inline_active.set(true);
        assert_eq!(run_sc(&mut cx, &mut cpu, 80, [rfd, stat_va, 0, 0, 0, 0]), 0);
        {
            let b = cx.task.native_inline_io.borrow();
            let io = b.as_deref().unwrap();
            assert_eq!(io.out_cnt, 1);
            assert_eq!(io.out_slices[0].va, stat_va);
            assert_eq!(io.out_slices[0].len, 128);
        }
        cx.task.native_inline_active.set(false);
    }

    #[test]
    fn scatter_partial_and_ppoll_and_vm_flush_propagate_efault_strictly() {
        use crate::uaccess::UserSlice;

        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 32, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        let k = shared.lock();
        let task = k.tasks[&proc.pid].clone();
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(&shared, k, &task, &mut state);

        let map_flags = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32;
        let rw_va = cx
            .mm_mut()
            .mmap(
                0,
                PAGE_SIZE * 2,
                (libc::PROT_READ | libc::PROT_WRITE) as u32,
                map_flags,
                None,
            )
            .expect("rw pages");
        let ro_va = cx
            .mm_mut()
            .mmap(0, PAGE_SIZE, libc::PROT_READ as u32, map_flags, None)
            .expect("ro page");

        let run_sc = |cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]| -> i64 {
            let st = cpu.state_mut();
            st.x[8] = nr;
            st.x[..6].copy_from_slice(&args);
            let _ = syscall::dispatch(cx, cpu);
            cpu.state().x[0] as i64
        };

        // 1. Regression test for `scatter_partial` honoring sticky `flush_fault`:
        //    AF_UNIX SOCK_STREAM recvmsg with iov[0] (2048 B, RO) staged + iov[1] (2049 B, RW)
        //    overflowing 4096 B must NOT write iov[1] out of order and must return -EFAULT without
        //    consuming the queued stream bytes!
        let sp_va = rw_va;
        assert_eq!(
            run_sc(
                &mut cx,
                &mut cpu,
                199, /* SYS_socketpair */
                [
                    libc::AF_UNIX as u64,
                    libc::SOCK_STREAM as u64,
                    0,
                    sp_va,
                    0,
                    0
                ]
            ),
            0
        );
        let mut sp_raw = [0u8; 8];
        cx.mm().read(UserSlice::new(sp_va, 8), &mut sp_raw).unwrap();
        let s0 = i32::from_le_bytes(sp_raw[..4].try_into().unwrap()) as u64;
        let s1 = i32::from_le_bytes(sp_raw[4..8].try_into().unwrap()) as u64;

        let stream_data = vec![0x42u8; 4097];
        cx.mm()
            .write(UserSlice::new(rw_va + 256, 4097), &stream_data)
            .unwrap();
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 64, [s0, rw_va + 256, 4097, 0, 0, 0]),
            4097
        );

        let hdr_va = rw_va + 64;
        let iov_va = rw_va + 128;
        let iov1_va = rw_va + 4096;
        cx.mm()
            .write(UserSlice::new(iov1_va, 2049), &vec![0x11u8; 2049])
            .unwrap();
        let mut mh = [0u8; 56];
        mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
        mh[24..32].copy_from_slice(&2u64.to_le_bytes());
        let mut iovs = [0u8; 32];
        iovs[0..8].copy_from_slice(&ro_va.to_le_bytes());
        iovs[8..16].copy_from_slice(&2048u64.to_le_bytes());
        iovs[16..24].copy_from_slice(&iov1_va.to_le_bytes());
        iovs[24..32].copy_from_slice(&2049u64.to_le_bytes());

        let mut io = Box::new(NativeInlineIo::default());
        io.in_buf[0..56].copy_from_slice(&mh);
        io.in_buf[56..88].copy_from_slice(&iovs);
        io.in_slices[0] = NativeInlineSlice {
            va: hdr_va,
            off: 0,
            len: 56,
            _pad: 0,
        };
        io.in_slices[1] = NativeInlineSlice {
            va: iov_va,
            off: 56,
            len: 32,
            _pad: 0,
        };
        io.in_cnt = 2;
        io.out_caps[0] = NativeInlineSlice {
            va: ro_va,
            off: 0,
            len: 2048,
            _pad: 0,
        };
        io.out_caps[1] = NativeInlineSlice {
            va: iov1_va,
            off: 0,
            len: 2049,
            _pad: 0,
        };
        io.out_cap_cnt = 2;
        *cx.task.native_inline_io.borrow_mut() = Some(io);
        cx.task.native_inline_active.set(true);
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 212, [s1, hdr_va, 0, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return() as i64
        );
        cx.task.native_inline_active.set(false);
        // iov1_va must remain completely untouched (0x11 sentinel)!
        let mut iov1_after = vec![0u8; 2049];
        cx.mm()
            .read(UserSlice::new(iov1_va, 2049), &mut iov1_after)
            .unwrap();
        assert!(iov1_after.iter().all(|&b| b == 0x11));

        // 2. Regression test: `ppoll` with pending signal + RO `fds` out_cap must override
        //    `EINTR` with `EFAULT` when flushing staged `revents` before `signal::deliver`.
        let pfd_va = ro_va;
        let mut pfd = [0u8; 8];
        pfd[..4].copy_from_slice(&(s1 as i32).to_le_bytes());
        pfd[4..6].copy_from_slice(&libc::POLLIN.to_le_bytes());
        {
            let mut b = cx.task.native_inline_io.borrow_mut();
            let io = b.as_deref_mut().unwrap();
            io.clear_all();
            io.in_buf[..8].copy_from_slice(&pfd);
            io.in_slices[0] = NativeInlineSlice {
                va: pfd_va,
                off: 0,
                len: 8,
                _pad: 0,
            };
            io.in_cnt = 1;
            io.out_caps[0] = NativeInlineSlice {
                va: pfd_va,
                off: 0,
                len: 8,
                _pad: 0,
            };
            io.out_cap_cnt = 1;
        }
        // Queue an ignored signal so `pending.set() != 0` triggers the pre-`signal::deliver`
        // flush without terminating the test task.
        cx.task
            .pending
            .borrow_mut()
            .add(Signal::CHLD, SigInfo::kernel(), true);
        cx.task.native_inline_active.set(true);
        assert_eq!(
            run_sc(&mut cx, &mut cpu, 73, [pfd_va, 1, 0, 0, 8, 0]),
            Errno::EFAULT.to_syscall_return() as i64
        );
        cx.task.native_inline_active.set(false);

        // 3. Regression test: `flush_inline_out_via_vm` stops on the first failing slice and
        //    does not write subsequent slices out of order.
        let pid = std::process::id() as i32;
        let page = host_page_size() as usize;
        let ptr = unsafe {
            libc::mmap(
                0x2100_0000usize as *mut libc::c_void,
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        let good_va = ptr as u64;
        if good_va + (page as u64) <= GUEST_VA_LIMIT {
            unsafe {
                std::ptr::write_bytes(ptr.cast::<u8>(), 0xaa, 16);
            }
            let mut vm_io = NativeInlineIo::default();
            vm_io.out_buf[0..4].copy_from_slice(b"FAIL");
            vm_io.out_buf[4..8].copy_from_slice(b"LATE");
            vm_io.out_slices[0] = NativeInlineSlice {
                va: GUEST_VA_LIMIT, // guaranteed EFAULT
                off: 0,
                len: 4,
                _pad: 0,
            };
            vm_io.out_slices[1] = NativeInlineSlice {
                va: good_va,
                off: 4,
                len: 4,
                _pad: 0,
            };
            vm_io.out_cnt = 2;
            vm_io.out_used = 8;
            assert_eq!(flush_inline_out_via_vm(pid, &vm_io), Err(Errno::EFAULT));
            let mut verify = [0u8; 4];
            unsafe {
                std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), verify.as_mut_ptr(), 4);
            }
            assert_eq!(verify, [0xaa; 4]);
        }
        unsafe {
            libc::munmap(ptr, page);
        }
    }
}
